/* selftest_fix20261212s.c — deep15 回归组。 */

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

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261212s_selftest_failures(void) { return g_fail; }
int fix20261212s_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_s: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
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
static void vchmod(const char *abs, int mode)
{
    char *p = vpath(abs); chmod(p, (mode_t)mode); free(p);
}
static unsigned vmode(const char *abs)
{
    char *p = vpath(abs); struct stat st;
    unsigned m = stat(p, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0;
    free(p); return m;
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name); wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_s: cfg_load failed\n"); exit(1); }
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
static int scan_has_fail(const struct check_item *it)
{
    struct findings f = {0}; it->scan(&f); int found = 0;
    for (int i = 0; i < f.n; i++) if (f.v[i].status == F_FAIL) found = 1;
    findings_free(&f); return found;
}
static int __attribute__((unused)) count_occ(const char *hay, const char *needle)
{
    int c = 0; if (!hay) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) c++;
    return c;
}
static int __attribute__((unused)) dry_fix(const struct check_item *it, char **log_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 1);
    if (!t) { txn_round_end(r); return -99; }
    FILE *lf = tmpfile();
    if (lf) txn_set_log(t, lf);
    ccs_fix_skip_reason_clear();
    int rc = it->fix(t);
    if (rc == 0) txn_commit(t);
    txn_free(t); txn_round_end(r);
    if (log_out) {
        *log_out = NULL;
        if (lf) {
            fflush(lf); long sz = ftell(lf); rewind(lf);
            if (sz > 0) {
                *log_out = xmalloc((size_t)sz + 1);
                size_t got = fread(*log_out, 1, (size_t)sz, lf);
                (*log_out)[got] = '\0';
            }
        }
        if (!*log_out) *log_out = xstrdup("");
    }
    if (lf) fclose(lf);
    return rc;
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
static void test_gates(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[profile.effective]\n"
            "checks.persistence_systemd.expected_values.cp_accounts = true\n"
            "checks.persistence_systemd.expected_values.cp_destructive = true\n");
    CHECK(ccs_destructive_gate_class("accounts") == 1);
    CHECK(ccs_destructive_gate_class("services") == 0);
    CHECK(ccs_destructive_gate_class("permissions") == 0);
    CHECK(ccs_destructive_gate_class("persistence") == 1);
    CHECK(ccs_destructive_gate_class("quarantine") == 1);
    CHECK(ccs_destructive_gate_class("") == 0);
    set_cfg("[core]\ndestructive = true\n");
    CHECK(ccs_destructive_gate_class("services") == 1);
}
static void test_admin_invariant(void)
{
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    char *excl[] = {(char *)"alice"};
    CHECK(ccs_usable_admin_path_excluding(NULL, 0, 1) == 1);
    CHECK(ccs_usable_admin_path_excluding(excl, 1, 1) == 0);
    /* expire 已过 */
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7::10000:\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    CHECK(ccs_usable_admin_path_excluding(NULL, 0, 1) == 0);
    /* lastchg=0 强制改密不算 */
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:0:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    CHECK(ccs_usable_admin_path_excluding(NULL, 0, 1) == 0);
    /* sudoers 无授权 + sudo 二进制在场 */
    reset_env();
    vwfile("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n");
    vwfile("/usr/bin/sudo", "x"); vchmod("/usr/bin/sudo", 0755);
    CHECK(ccs_usable_admin_path_excluding(NULL, 0, 1) == 0);
    /* 陈旧 autologin（DM 未启用）不计数 */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:!:19000:7:90:7:::\n"
           "bob:!:19000:7:90:7:::\n");
    vwfile("/etc/gdm3/custom.conf",
           "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=alice\n");
    CHECK(ccs_usable_admin_path_excluding(NULL, 0, 0) == 0);
}
static void test_server_source_locks(void)
{
    char *cp = read_repo("configs/profiles/cp-server2022.conf");
    char *ws = read_repo("configs/profiles/windows-server.conf");
    char *srv = read_repo("src/vendor/windows/checks_server.c");
    char *wind = read_repo("src/vendor/windows/checks_win_d.c");
    char *win = read_repo("src/vendor/windows/checks.c");
    CHECK(cp && ws && srv && wind && win);
    if (cp) {
        CHECK(strstr(cp, "confirm_dc_policy_fix = 0"));
        CHECK(strstr(cp, "audit-only") != NULL);
    }
    if (ws) {
        CHECK(!strstr(ws, "win_cis_baseline win"));
        CHECK(strstr(ws, "enabled_checks =") != NULL);
    }
    if (srv) {
        CHECK(strstr(srv, "Set-NetFirewallProfile") != NULL);
        CHECK(!strstr(srv, "blockinbound,allowoutbound"));
        CHECK(strstr(srv, "CCS-ABSENT-KEY") != NULL);
        CHECK(strstr(srv, "auditpol backup failed") != NULL);
        CHECK(strstr(srv, "Get-SmbShareAccess") != NULL);
        CHECK(strstr(srv, "win_server_cis_audit_full") != NULL);
    }
    if (wind) {
        CHECK(strstr(wind, "ScRemoveOption") != NULL);
        CHECK(strstr(wind, "Winlogon") != NULL);
        CHECK(strstr(wind, "Services\\\\LDAP") ||
              strstr(wind, "LDAPClientIntegrity"));
        CHECK(strstr(wind, "WinRM\\\\Service\\\\WinRS") ||
              strstr(wind, "AllowRemoteShellAccess"));
    }
    if (win) CHECK(strstr(win, "win_dc_policy_guard") != NULL);
    free(cp); free(ws); free(srv); free(wind); free(win);
}
static void test_chmod_intersection(void)
{
    const struct check_item *it = find_item("cis_file_access");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/apt/auth.conf.d/a.conf", "x"); vchmod("/etc/apt/auth.conf.d/a.conf", 0600);
    vwfile("/etc/apt/auth.conf.d/b.conf", "x"); vchmod("/etc/apt/auth.conf.d/b.conf", 0666);
    CHECK(real_fix(it) == 0);
    CHECK(vmode("/etc/apt/auth.conf.d/a.conf") == 0600);
    CHECK(vmode("/etc/apt/auth.conf.d/b.conf") == 0640);
    const struct check_item *ssh = find_item("ssh_host_key_perms");
    CHECK(ssh != NULL); if (!ssh) return;
    reset_env();
    vwfile("/etc/ssh/ssh_host_rsa_key", "x"); vchmod("/etc/ssh/ssh_host_rsa_key", 0400);
    vwfile("/etc/ssh/ssh_host_rsa_key.pub", "x"); vchmod("/etc/ssh/ssh_host_rsa_key.pub", 0666);
    CHECK(real_fix(ssh) == 0);
    CHECK(vmode("/etc/ssh/ssh_host_rsa_key") == 0400);
    CHECK(vmode("/etc/ssh/ssh_host_rsa_key.pub") == 0644);
}
static void test_pwquality_dropin_mount_auditd(void)
{
    const struct check_item *it = find_item("pwquality_config");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/security/pwquality.conf", "minlen = 14\n");
    vwfile("/etc/security/pwquality.conf.d/10-weak.conf", "minlen = 8\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3\n"
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n"
           "password requisite pam_deny.so\npassword required pam_permit.so\n");
    CHECK(scan_has_fail(it));
    const struct check_item *mnt = find_item("mount_options");
    CHECK(mnt != NULL); if (!mnt) return;
    reset_env();
    vwfile("/etc/fstab",
           "tmpfs /tmp tmpfs defaults 0 0\n"
           "tmpfs /tmp tmpfs nodev,nosuid,noexec 0 0\n");
    CHECK(scan_has_status(mnt, F_FAIL, "重复"));
    const struct check_item *aud = find_item("auditd_config");
    CHECK(aud != NULL); if (!aud) return;
    reset_env();
    vwfile("/etc/audit/auditd.conf",
           "space_left_action = email\naction_mail_acct = admin\n"
           "admin_space_left_action = rotate\nmax_log_file_action = rotate\n"
           "max_log_file = 32\nnum_logs = 5\nspace_left = 75\nadmin_space_left = 50\n");
    CHECK(real_fix(aud) == 0);
    char *c = vread("/etc/audit/auditd.conf");
    CHECK(c && strstr(c, "space_left_action = email"));
    CHECK(c && strstr(c, "action_mail_acct = admin"));
    free(c);
}
static void test_services_alias_docs_bsd(void)
{
    const struct check_item *it = find_item("services_deny");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    set_cfg("[linux.services]\ndeny_services = ftp apache dns dhcp\n"
            "[scenario]\nrequired_services = vsftpd apache2 bind9 isc-dhcp-server\n");
    CHECK(!scan_has_fail(it));
    char *mint = read_repo("docs/cis-coverage-mint.md");
    CHECK(mint && strstr(mint, "world_writable_dirs_sticky"));
    CHECK(mint && strstr(mint, "deep15 状态语义"));
    free(mint);
    char *bsd = read_repo("src/vendor/bsd/checks.c");
    CHECK(bsd && strstr(bsd, "bsd_pam_files"));
    CHECK(bsd && strstr(bsd, "IPv4+IPv6"));
    free(bsd);
    char *prof = read_repo("src/core/profile.c");
    CHECK(prof && strstr(prof, "cp-server2022"));
    CHECK(prof && strstr(prof, "CCS_ALLOW_PROFILE_MISMATCH"));
    free(prof);
}
void run_fix20261212s_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212s-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL fix20261212s mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_gates();
    test_admin_invariant();
    test_server_source_locks();
    test_chmod_intersection();
    test_pwquality_dropin_mount_auditd();
    test_services_alias_docs_bsd();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261212s: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261212s_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261212s (Linux-only)\n");
}
#endif
