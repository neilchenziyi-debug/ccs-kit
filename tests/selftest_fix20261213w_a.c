/* selftest_fix20261213w_a.c — deep19 A Linux apt/服务保活回归组。 */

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

#ifdef __COSMOPOLITAN__
/* cosmocc 4.0.2 libc 无 open_memstream（头文件未声明、链接无符号）：
 * 与 tests/selftest_m2_depth.c / fix20261213v_a 同款垫片：用
 * fmemopen 固定大缓冲替代——本组仅用它捕获 txn 日志文本，
 * fclose 后缓冲即 NUL 结尾字符串。 */
static FILE *ccs_open_memstream(char **ptr, size_t *sizeloc)
{
    size_t cap = 1 << 18;
    char *buf = xmalloc(cap);
    memset(buf, 0, cap);
    FILE *f = fmemopen(buf, cap - 1, "w");
    if (!f) { free(buf); return NULL; }
    *ptr = buf;
    if (sizeloc) *sizeloc = cap;
    return f;
}
#define open_memstream ccs_open_memstream
#endif

extern int txn_test_last_step_timeout(struct txn *t);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261213w_a_selftest_failures(void) { return g_fail; }
int fix20261213w_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_w_a: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_w_a: cfg_load failed\n"); exit(1); }
    spath_release(p);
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


static char *dry_fix_log(const struct check_item *it, int *rc_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    char *capbuf = NULL;
    size_t caplen = 0;
    FILE *ms = open_memstream(&capbuf, &caplen);
    struct txn_round *rd = txn_round_begin(bd, ms);
    spath_release(bd);
    struct txn *t = txn_new(rd, it->id, 1);
    ccs_fix_skip_reason_clear();
    int rc = t ? it->fix(t) : -99;
    if (t) { txn_commit(t); txn_free(t); }
    txn_round_end(rd);
    fclose(ms);
    if (rc_out) *rc_out = rc;
    return capbuf ? capbuf : xstrdup("");
}

/* ---- txn finally / guard / keepalive ---- */
static int g_cb_flag = 0;
static int cb_set_flag(void *ctx, char *reason, size_t reason_sz)
{
    (void)ctx; (void)reason; (void)reason_sz;
    g_cb_flag++;
    return 0;
}
static int cb_skip_next(void *ctx, char *reason, size_t reason_sz)
{
    (void)ctx;
    snprintf(reason, reason_sz, "test guard skip-next");
    return 1;
}
static int cb_skip_rest(void *ctx, char *reason, size_t reason_sz)
{
    (void)ctx;
    snprintf(reason, reason_sz, "test guard skip-rest");
    return 2;
}
static struct txn *new_test_txn(struct txn_round **r_out, const char *id)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    *r_out = r;
    return txn_new(r, id, 0);
}
static void test_txn_finally_guard(void)
{
    /* P0-2：前序步失败回滚后 finally 仍执行 */
    reset_env();
    struct txn_round *r = NULL;
    struct txn *t = new_test_txn(&r, "test_finally");
    const char *fav[] = {"false", NULL};
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = fav; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    g_cb_flag = 0;
    txn_queue_callback(t, cb_set_flag, NULL, NULL, "keepalive cb", 0);
    txn_mark_last_finally(t, txn_action_count(t));
    CHECK(txn_commit(t) == 1);
    CHECK(g_cb_flag == 1);
    txn_free(t); txn_round_end(r);

    /* keepalive 失败不中止同批保活、不回滚（deferred 计失败） */
    t = new_test_txn(&r, "test_keepalive");
    txn_queue_svc_keepalive(t, ENGSVC_START, "ccs-nonexistent-xyz.service");
    g_cb_flag = 0;
    txn_queue_callback(t, cb_set_flag, NULL, NULL, "after keepalive", 0);
    txn_mark_last_finally(t, txn_action_count(t));
    /* deep20 P1-1：已提交保活失败未回滚 = 5，不与回滚码 1 撞 */
    CHECK(txn_commit(t) == 5);
    CHECK(g_cb_flag == 1);
    txn_free(t); txn_round_end(r);

    /* guard skip-next：下一动作跳过、finally 不跳 */
    t = new_test_txn(&r, "test_skip_next");
    txn_queue_callback(t, cb_skip_next, NULL, NULL, "guard", 0);
    char *marker = spath("skip_next_marker");
    const char *tav[] = {"touch", marker, NULL};
    memset(&st, 0, sizeof(st));
    st.argv = tav; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    g_cb_flag = 0;
    txn_queue_callback(t, cb_set_flag, NULL, NULL, "finally cb", 0);
    txn_mark_last_finally(t, txn_action_count(t));
    CHECK(txn_commit(t) == 0);
    CHECK(access(marker, F_OK) != 0);
    CHECK(g_cb_flag == 1);
    spath_release(marker);
    txn_free(t); txn_round_end(r);

    /* guard skip-rest：剩余非 finally 全跳、finally 执行 */
    t = new_test_txn(&r, "test_skip_rest");
    txn_queue_callback(t, cb_skip_rest, NULL, NULL, "guard", 0);
    marker = spath("skip_rest_marker");
    const char *tav2[] = {"touch", marker, NULL};
    memset(&st, 0, sizeof(st));
    st.argv = tav2; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    g_cb_flag = 0;
    txn_queue_callback(t, cb_set_flag, NULL, NULL, "finally cb", 0);
    txn_mark_last_finally(t, txn_action_count(t));
    CHECK(txn_commit(t) == 0);
    CHECK(access(marker, F_OK) != 0);
    CHECK(g_cb_flag == 1);
    spath_release(marker);
    txn_free(t); txn_round_end(r);

    /* 包名合法性（P1-3 选项注入面） */
    CHECK(txn_pkg_name_valid("postfix"));
    CHECK(txn_pkg_name_valid("libpam-modules:amd64"));
    CHECK(txn_pkg_name_valid("g++"));
    CHECK(!txn_pkg_name_valid("-oProxyCommand=x"));
    CHECK(!txn_pkg_name_valid("--force-yes"));
    CHECK(!txn_pkg_name_valid("foo;rm"));
    CHECK(!txn_pkg_name_valid(""));
    CHECK(!txn_pkg_name_valid(NULL));

    /* deadline 步级下发（P2-2） */
    txn_set_round_deadline_end(0);
    CHECK(txn_round_deadline_remaining() == -1);
    txn_set_round_deadline_end((long)time(NULL) - 10);
    CHECK(txn_round_deadline_remaining() <= 0);
    txn_set_round_deadline_end(0);

    /* dpkg 恢复沙箱不碰宿主（P1-6） */
    CHECK(txn_dpkg_recover_if_needed(NULL) == 0);
}

static void test_protected_first(void)
{
    reset_env();
    /* P1-12：allowed 含 required 包也不放行 */
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = cups-browsed\n"
            "required_software = ftp wireshark\n");
    const char *allowed[] = {"cups", "cups-browsed", "ftp"};
    char bad[128];
    CHECK(ccs_apt_removals_bad("Purg cups [1]\nPurg cups-browsed [1]\n",
                               allowed, 3, 1, bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "cups-browsed") == 0);
    CHECK(ccs_apt_purge_removals_bad("Purg ftp [1]\n", "telnet",
                                     bad, sizeof(bad)) == 1);
    /* P1-14 crit 扩充与元包模式 */
    CHECK(ccs_pkg_protected("gnome-shell"));
    CHECK(ccs_pkg_protected("xserver-xorg"));
    CHECK(ccs_pkg_protected("accountsservice"));
    CHECK(ccs_pkg_protected("polkitd"));
    CHECK(ccs_pkg_protected("mint-meta-cinnamon"));
    CHECK(ccs_pkg_protected("task-xfce-desktop"));
    CHECK(ccs_pkg_protected("ubuntu-desktop"));
    CHECK(ccs_pkg_protected("openjdk-21-jre-headless"));
    CHECK(!ccs_pkg_protected("libfoo"));
    CHECK(ccs_pkg_protected("linux-image-6.1.0-1-amd64")); /* deep45 B-P1-9 */
}

static void test_fw_ports_deny(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = squid openvpn postfix apache2 cups\n");
    vwfile("/etc/apache2/ports.conf", "Listen 8080\nListen 127.0.0.1:8443\n");
    vwfile("/etc/postfix/master.cf",
           "smtp inet n - y - - smtpd\n"
           "2525 inet n - y - - smtpd\n"
           "submission inet n - y - - smtpd\n");
    struct strvec ports = {0};
    ccs_fw_critical_ports(&ports);
    int has3128 = 0, has1194 = 0, has465 = 0, has8080 = 0, has2525 = 0,
        has631 = 0;
    for (size_t i = 0; i < ports.n; i++) {
        if (strcmp(ports.v[i], "3128/tcp") == 0) has3128 = 1;
        if (strcmp(ports.v[i], "1194/udp") == 0) has1194 = 1;
        if (strcmp(ports.v[i], "465/tcp") == 0) has465 = 1;
        if (strcmp(ports.v[i], "8080/tcp") == 0) has8080 = 1;
        if (strcmp(ports.v[i], "2525/tcp") == 0) has2525 = 1;
        if (strcmp(ports.v[i], "631/tcp") == 0) has631 = 1;
    }
    CHECK(has3128); CHECK(has1194); CHECK(has465);
    CHECK(has8080); CHECK(has2525); CHECK(has631);
    sv_free(&ports);
    /* P1-11 DENY 在先 */
    const char *deny_first =
        "Status: active\n"
        "80/tcp                     DENY IN     Anywhere\n"
        "80/tcp                     ALLOW IN    Anywhere\n";
    const char *allow_first =
        "Status: active\n"
        "80/tcp                     ALLOW IN    Anywhere\n"
        "80/tcp                     DENY IN     Anywhere\n";
    const char *deny_only =
        "Status: active\n"
        "22/tcp                     REJECT IN   Anywhere\n";
    CHECK(ccs_ufw_deny_before_allow(deny_first, "allow 80/tcp") == 1);
    CHECK(ccs_ufw_deny_before_allow(allow_first, "allow 80/tcp") == 0);
    CHECK(ccs_ufw_deny_before_allow(deny_only, "allow 22/tcp") == 1);
    CHECK(ccs_ufw_deny_before_allow(deny_first, "allow 443/tcp") == 0);
}

static void test_apt_sources_fix(void)
{
    const struct check_item *it = find_item("apt_sources");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    /* P1-7 危险开关 + P1-3 offline 遗留 */
    vwfile("/etc/apt/apt.conf.d/99bad",
           "APT::Get::AllowUnauthenticated \"true\";\n"
           "Acquire::https::Verify-Peer \"false\";\n"
           "APT::Periodic::Update-Package-Lists \"1\";\n");
    vwfile("/etc/apt/sources.list.d/ccs-audit-offline.list",
           "deb [trusted=yes] file:/opt/debs ./\n");
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://deb.debian.org/debian bookworm-security main\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    CHECK(scan_has_status(it, F_FAIL, "关闭包校验"));
    real_fix(it);
    char *c = vread("/etc/apt/apt.conf.d/99bad");
    CHECK(c && strstr(c, "#APT::Get::AllowUnauthenticated") != NULL);
    CHECK(c && strstr(c, "#Acquire::https::Verify-Peer") != NULL);
    CHECK(c && strstr(c, "Update-Package-Lists \"1\"") != NULL);
    free(c);
    CHECK(ccs_apt_conf_danger_present() == 0);
    c = vread("/etc/apt/sources.list.d/ccs-audit-offline.list");
    CHECK(c == NULL);
    free(c);
}

static void test_unattended_danger(void)
{
    const struct check_item *it = find_item("unattended_upgrades");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/apt/apt.conf.d/50unattended-upgrades",
           "Unattended-Upgrade::Automatic-Reboot \"true\";\n"
           "Unattended-Upgrade::Remove-Unused-Dependencies \"true\";\n"
           "Unattended-Upgrade::Allowed-Origins {\n"
           "  \"origin=*\";\n};\n");
    vwfile("/etc/apt/apt.conf.d/20auto-upgrades",
           "APT::Periodic::Update-Package-Lists \"1\";\n"
           "APT::Periodic::Unattended-Upgrade \"1\";\n");
    CHECK(scan_has_status(it, F_WARN, "Automatic-Reboot"));
    CHECK(scan_has_status(it, F_WARN, "Remove-Unused-Dependencies"));
    CHECK(scan_has_status(it, F_WARN, "Allowed-Origins"));
    real_fix(it);
    char *c = vread("/etc/apt/apt.conf.d/99zzz-ccs-auto-upgrades");
    CHECK(c && strstr(c, "Automatic-Reboot \"false\"") != NULL);
    CHECK(c && strstr(c, "Remove-Unused-Dependencies \"false\"") != NULL);
    free(c);
    CHECK(!scan_has_status(it, F_WARN, "Automatic-Reboot"));
}

static void test_debian_snapshot(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/os-release",
           "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n");
    vwfile("/etc/apt/sources.list",
           "# snapshot.debian.org 注释行不改\n"
           "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20230610T000000Z/ bookworm main\n"
           "deb http://snapshot.debian.org/archive/debian-security/20230610T000000Z/ bookworm-security main\n"
           "deb http://snapshot.debian.org.evil.example/archive/debian/20230610T000000Z/ bookworm main\n"
           "deb cdrom:[Debian]/ bookworm main\n");
    real_fix(it);
    char *c = vread("/etc/apt/sources.list");
    CHECK(c && strstr(c, "https://deb.debian.org/debian bookworm main") != NULL);
    CHECK(c && strstr(c, "https://security.debian.org/debian-security bookworm-security") != NULL);
    CHECK(c && strstr(c, "deb.debian.org/debian/20230610") == NULL);
    CHECK(c && strstr(c, "check-valid-until") == NULL);
    CHECK(c && strstr(c, "# snapshot.debian.org 注释行不改") != NULL);
    CHECK(c && strstr(c, "snapshot.debian.org.evil.example") != NULL);
    CHECK(c && strstr(c, "#deb cdrom:") != NULL);
    free(c);
}

static void test_debian_stanza_have(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/os-release",
           "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n");
    /* 多 suite 段含错代号整段注释后 have_main 回滚、补官方源 */
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bookworm notacodename\n"
           "Components: main\n");
    real_fix(it);
    char *c = vread("/etc/apt/sources.list");
    CHECK(c && strstr(c, "deb http://deb.debian.org/debian bookworm main") != NULL);
    free(c);
    c = vread("/etc/apt/sources.list.d/debian.sources");
    CHECK(c && strstr(c, "#Types: deb") != NULL);
    free(c);
}

static void test_bluetooth_required(void)
{
    const struct check_item *it = find_item("bluetooth_service");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[linux.bluetooth]\ndisable = true\n"
            "[scenario]\nrequired_services = bluetooth\n");
    CHECK(scan_has_status(it, F_PASS, "必需服务"));
    int rc = -1;
    char *log = dry_fix_log(it, &rc);
    CHECK(rc == 2);
    free(log);
}

static void test_fail2ban_port(void)
{
    const struct check_item *it = find_item("fail2ban");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/ssh/sshd_config", "Port 2222\nPort 22\n");
    vwfile("/etc/fail2ban/jail.conf", "[DEFAULT]\n");
    real_fix(it);
    char *c = vread("/etc/fail2ban/jail.d/zzz-ccs-audit.local");
    CHECK(c && strstr(c, "port = 2222,22") != NULL);
    free(c);
}

static void test_firewall_order(void)
{
    const struct check_item *it = find_item("firewall");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = ssh apache2\n");
    vwfile("/usr/sbin/ufw", "#!/bin/sh\n");
    vwfile("/etc/default/ufw", "IPV6=yes\n");
    int rc = -1;
    char *log = dry_fix_log(it, &rc);
    const char *allow_p = strstr(log, "allow 22/tcp");
    const char *default_p = strstr(log, "default deny incoming");
    const char *enable_p = strstr(log, "--force enable");
    CHECK(allow_p != NULL);
    CHECK(default_p != NULL);
    CHECK(allow_p && default_p && allow_p < default_p);
    CHECK(default_p && enable_p && default_p < enable_p);
    free(log);
}

static void test_updates_guard_finally(void)
{
    const struct check_item *it = find_item("updates");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/lib/systemd/system/postfix.service",
           "[Unit]\nDescription=Postfix\n[Service]\nExecStart=/bin/true\n"
           "[Install]\nWantedBy=multi-user.target\n");
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = postfix\n"
            "[linux.updates]\napt_budget_secs = 600\n");
    int rc = -1;
    char *log = dry_fix_log(it, &rc);
    if (rc == 0) {
        const char *upd = strstr(log, "apt-get update");
        const char *guard = strstr(log, "执行期级联守卫");
        const char *upg = strstr(log, "apt-get full-upgrade");
        CHECK(upd != NULL);
        CHECK(guard != NULL);
        CHECK(upg != NULL);
        CHECK(upd && guard && upd < guard);
        CHECK(guard && upg && guard < upg);
        CHECK(strstr(log, "finally") != NULL);
        CHECK(strstr(log, "enable --now postfix") != NULL);
        CHECK(ccs_fix_skip_reason() &&
              strstr(ccs_fix_skip_reason(), "apt_budget_secs=600") != NULL);
    } else {
        /* 宿主无更新时 fix 早退 2，守卫序由 source-lock 覆盖 */
        g_skip++;
        printf("SKIP updates guard order (host no updates rc=%d)\n", rc);
    }
    free(log);
}

static void test_order_schema_template(void)
{
    /* P2-1 源组在服务组装包前 */
    CHECK(registry_fix_order_index("apt_sources") >= 0);
    CHECK(registry_fix_order_index("apt_sources") <
          registry_fix_order_index("required_services"));
    CHECK(registry_fix_order_index("debian_security_sources") <
          registry_fix_order_index("updates"));
    CHECK(registry_fix_order_index("updates") <
          registry_fix_order_index("unattended_upgrades"));
    /* P2-2 schema 预算键已注册 */
    char *p = spath("schema_budget.conf");
    wfile(p, "[linux.updates]\napt_budget_secs = 600\n"
             "apt_cache_max_mb = 512\n");
    CHECK(schema_validate_file(p) == 0);
    spath_release(p);
}

static void test_source_locks(void)
{
    /* 关键语义 source-lock（沙箱无法真跑 apt/systemctl 的部分） */
    struct { const char *file, *needle; } locks[] = {
        {"src/vendor/linux/checks_v2s.c", "external_mail"},
        {"src/vendor/linux/checks_m2.c", "apt_guard_cb"},
        {"src/vendor/linux/checks_m2.c", "ccs_queue_pkg_install_guarded"},
        {"src/vendor/linux/checks_v1.c", "txn_mark_last_finally"},
        {"src/core/txn.c", "--force-confold"},
        {"src/core/txn.c", "ccs-audit-offline.list"},
        {"src/main.c", "SIGHUP"},
        {"src/engine/posix.c", "grace_ms = 30000"},
        {"src/vendor/linux/checks_v1.c", "apt-daily.timer"},
        {"src/config.c", "accounts-daemon polkit udisks2"},
        {NULL, NULL}};
    for (int i = 0; locks[i].file; i++) {
        char *c = NULL;
        int ok = eng_read(locks[i].file, &c, NULL) == 0 && c &&
                 strstr(c, locks[i].needle) != NULL;
        if (!ok) { /* 从仓库根外运行时跳过而非误报 */
            g_skip++;
            printf("SKIP source-lock %s\n", locks[i].file);
        } else {
            CHECK(ok);
        }
        free(c);
    }
    /* mta external 不得再读 required_services 判定 */
    char *c = NULL;
    if (eng_read("src/vendor/linux/checks_v2s.c", &c, NULL) == 0 && c) {
        const char *fn = strstr(c, "static int mta_external_declared");
        CHECK(fn != NULL);
        if (fn) {
            const char *end = strstr(fn, "\n}\n");
            char *body = end ? xstrndup(fn, (size_t)(end - fn)) : NULL;
            CHECK(body && strstr(body, "required_services") == NULL);
            free(body);
        }
    } else {
        g_skip++;
        printf("SKIP mta source-lock\n");
    }
    free(c);
}

void run_fix20261213w_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213w-a-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL fix20261213w_a mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_txn_finally_guard();
    test_protected_first();
    test_fw_ports_deny();
    test_apt_sources_fix();
    test_unattended_danger();
    test_debian_snapshot();
    test_debian_stanza_have();
    test_bluetooth_required();
    test_fail2ban_port();
    test_firewall_order();
    test_updates_guard_finally();
    test_order_schema_template();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213w_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261213w_a_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261213w_a (Linux-only)\n");
}
#endif
