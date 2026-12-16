/* selftest_fix20261213u_a.c — deep17 回归组（Linux/main/core）。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/core/schema.h"
#include "../src/report.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261213u_a_selftest_failures(void) { return g_fail; }
int fix20261213u_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_u_a: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_u_a: cfg_load failed\n"); exit(1); }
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
static char *read_repo(const char *rel)
{
    char *c = NULL;
    if (eng_read(rel, &c, NULL) != 0) return NULL;
    return c;
}

static void test_alias(void)
{
    char buf[128];
    ccs_svc_canonical("apache", buf, sizeof(buf));
    CHECK(strcmp(buf, "apache2") == 0);
    ccs_svc_canonical("mail.service", buf, sizeof(buf));
    CHECK(strcmp(buf, "postfix") == 0);
    ccs_svc_canonical("GDM", buf, sizeof(buf));
    CHECK(strcmp(buf, "gdm3") == 0);
    ccs_svc_canonical("dns", buf, sizeof(buf));
    CHECK(strcmp(buf, "bind9") == 0);
    ccs_svc_canonical("ModemManager", buf, sizeof(buf));
    CHECK(strcmp(buf, "ModemManager") == 0);
    CHECK(ccs_svc_name_eq("apache", "apache2.service"));
    CHECK(!ccs_svc_name_eq("apache", "nginx"));
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "required_services = apache mail gdm dns ftp sshd\n");
    CHECK(ccs_required_service_has("apache2"));
    CHECK(ccs_required_service_has("postfix"));
    CHECK(ccs_required_service_has("gdm3"));
    CHECK(ccs_required_service_has("bind9"));
    CHECK(ccs_required_service_has("vsftpd"));
    CHECK(ccs_required_service_has("ssh"));
}

static void test_apache_options(void)
{
    const struct check_item *svc = find_item("svc_config");
    CHECK(svc != NULL); if (!svc) return;
    reset_env();
    cfg_ev("checks.svc_config.expected_values.apache_harden = true\n"
           "checks.svc_config.expected_values.scope = warn-only");
    vwfile("/etc/apache2/conf-available/security.conf",
           "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n"
           "Options -Indexes\n");
    vwfile("/etc/apache2/apache2.conf",
           "<Directory /var/www/>\nOptions Indexes FollowSymLinks\n</Directory>\n"
           "# Options Indexes (comment only)\n");
    vwfile("/etc/apache2/sites-enabled/000-default.conf",
           "<Directory /srv>\nOptions +Indexes +FollowSymLinks\n</Directory>\n");
    CHECK(scan_has_status(svc, F_FAIL, "Indexes"));
    CHECK(scan_has_status(svc, F_FAIL, "security.conf"));
    real_fix(svc);
    char *c = vread("/etc/apache2/apache2.conf");
    CHECK(c && strstr(c, "Options FollowSymLinks") != NULL);
    CHECK(c && strstr(c, "-Indexes FollowSymLinks") == NULL);
    free(c);
    c = vread("/etc/apache2/sites-enabled/000-default.conf");
    CHECK(c && strstr(c, "-Indexes") != NULL);
    CHECK(c && strstr(c, "+Indexes") == NULL);
    free(c);
    /* conf-enabled link created by fix */
    char *lp = vpath("/etc/apache2/conf-enabled/security.conf");
    struct stat st;
    CHECK(lstat(lp, &st) == 0);
    free(lp);
}

static void test_postfix_mynetworks(void)
{
    const struct check_item *mta = find_item("mta_local_only");
    CHECK(mta != NULL); if (!mta) return;
    reset_env();
    cfg_ev("checks.mta_local_only.expected_values.postfix_harden = true");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = loopback-only\n"
           "mynetworks = 127.0.0.0/8 172.17.0.0/16\n"
           "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n");
    CHECK(scan_has_status(mta, F_FAIL, "mynetworks"));
    reset_env();
    cfg_ev("checks.mta_local_only.expected_values.postfix_harden = true");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = loopback-only\n"
           "mynetworks = 127.0.0.0/8,\n"
           "    192.168.0.0/16\n"
           "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n");
    CHECK(scan_has_status(mta, F_FAIL, "mynetworks"));
    reset_env();
    cfg_ev("checks.mta_local_only.expected_values.postfix_harden = true");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = loopback-only\n"
           "mynetworks = $mynetworks_style\n"
           "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n");
    CHECK(scan_has_status(mta, F_FAIL, "mynetworks"));
    reset_env();
    cfg_ev("checks.mta_local_only.expected_values.postfix_harden = true");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = loopback-only\n"
           "mynetworks = 127.0.0.0/8 [::1]/128\n"
           "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n");
    vwfile("/etc/postfix/master.cf",
           "smtp inet n - y - - smtpd -o mynetworks=0.0.0.0/0\n");
    CHECK(scan_has_status(mta, F_FAIL, "master.cf"));
}

static void test_sshd_include(void)
{
    const struct check_item *svc = find_item("svc_config");
    CHECK(svc != NULL); if (!svc) return;
    reset_env();
    cfg_ev("checks.svc_config.expected_values.scope = warn-only");
    vwfile("/etc/ssh/sshd_config",
           "Include /etc/ssh/sshd_config.d/a.conf /etc/ssh/sshd_config.d/b.conf # comment\n"
           "PermitRootLogin no # trailing comment\n");
    vwfile("/etc/ssh/sshd_config.d/a.conf", "Include /etc/ssh/sshd_config.d/c.conf\n");
    vwfile("/etc/ssh/sshd_config.d/b.conf", "X11Forwarding no\n");
    vwfile("/etc/ssh/sshd_config.d/c.conf", "Include /etc/ssh/sshd_config.d/d.conf\n");
    vwfile("/etc/ssh/sshd_config.d/d.conf", "Include /etc/ssh/sshd_config.d/e.conf\n");
    vwfile("/etc/ssh/sshd_config.d/e.conf", "Include /etc/ssh/sshd_config.d/f.conf\n");
    vwfile("/etc/ssh/sshd_config.d/f.conf", "PermitRootLogin yes\n");
    CHECK(scan_has_status(svc, F_FAIL, "PermitRootLogin") ||
          scan_has_status(svc, F_WARN, "PermitRootLogin"));
}

static void test_skip_reason_accum(void)
{
    ccs_fix_skip_reason_clear();
    ccs_fix_skip_reason_set("reason-one");
    ccs_fix_skip_reason_set("reason-two");
    ccs_fix_skip_reason_set("reason-one");
    const char *r = ccs_fix_skip_reason();
    CHECK(r && strstr(r, "reason-one") && strstr(r, "reason-two"));
    ccs_fix_skip_reason_clear();
}

static void test_config_comment_and_typo(void)
{
    reset_env();
    set_cfg("[scenario]\nauthorized_users = # just a comment\n");
    int n = -1;
    char **list = cfg_get_list("scenario", "authorized_users", &n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    /* typo scenario key = schema error */
    char *p = spath("typo.conf");
    wfile(p, "[scenario]\nauthorized_user = alice\n");
    CHECK(schema_validate_file(p) != 0);
    spath_release(p);
}

static void test_sudoers_sim(void)
{
    /* %admin nonmember must not count */
    reset_env();
    vwfile("/etc/sudoers", "%admin ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* admin member counts */
    reset_env();
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:\nadmin:x:999:alice\nalice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/sudoers", "%admin ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* later !ALL negates */
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* comma subjects + User_Alias */
    reset_env();
    vwfile("/etc/sudoers",
           "User_Alias ADMINS = alice, bob\n"
           "root,ADMINS ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* includedir */
    reset_env();
    vwfile("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/10-alice", "alice ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* faillock locked admin not usable (deep37: tally alone
     * without a pam_faillock line does not lock; declare the
     * real line + include stacks) */
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/security/faillock.conf", "deny = 1\nunlock_time = 600\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
    {
        char tally[217];
        memset(tally, 'x', 216);
        tally[216] = '\0';
        vwfile("/var/run/faillock/alice", tally);
    }
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
}

static void test_source_locks(void)
{
    char *c = read_repo("src/engine/posix.c");
    CHECK(c && strstr(c, "\"reload-or-restart\"") == NULL);
    free(c);
    c = read_repo("src/vendor/linux/checks.c");
    CHECK(c && strstr(c, "\"Purg\"") != NULL);
    free(c);
    c = read_repo("src/main.c");
    CHECK(c && strstr(c, "未计成功") != NULL);
    free(c);
}

static void test_eng_read_nul(void)
{
    reset_env();
    char *p = vpath("/etc/nul.conf");
    FILE *f = fopen(p, "wb");
    CHECK(f != NULL);
    if (f) { fputs("good=1", f); fputc(0, f); fputs("evil=1\n", f); fclose(f); }
    char *buf = NULL;
    CHECK(eng_read(p, &buf, NULL) != 0);
    size_t len = 0;
    CHECK(eng_read(p, &buf, &len) == 0 && len > 6);
    free(buf);
    free(p);
}

void run_fix20261213u_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213u-a-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL fix20261213u_a mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_alias();
    test_apache_options();
    test_postfix_mynetworks();
    test_sshd_include();
    test_skip_reason_accum();
    test_config_comment_and_typo();
    test_sudoers_sim();
    test_source_locks();
    test_eng_read_nul();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213u_a: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261213u_a_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261213u_a (Linux-only)\n");
}
#endif
