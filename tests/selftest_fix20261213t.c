/* selftest_fix20261213t.c — deep16 回归组。 */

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
#include "../src/vendor/windows/checks_win_d.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261213t_selftest_failures(void) { return g_fail; }
int fix20261213t_selftest_skips(void) { return g_skip; }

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
static unsigned __attribute__((unused)) vmode(const char *abs)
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
static int __attribute__((unused)) scan_has_fail(const struct check_item *it)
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
static void test_manual_semantics(void)
{
    struct findings f = {0};
    findings_add(&f, F_PASS, "ok");
    findings_add(&f, F_MANUAL, "manual");
    CHECK(findings_status(&f) == F_MANUAL);
    findings_add(&f, F_WARN, "warn");
    CHECK(findings_status(&f) == F_MANUAL);
    findings_add(&f, F_FAIL, "fail");
    CHECK(findings_status(&f) == F_FAIL);
    findings_free(&f);
    CHECK(strcmp(status_name(F_MANUAL), "MANUAL") == 0);
    struct findings g = {0};
    findings_add(&g, F_MANUAL, "only manual");
    CHECK(findings_status(&g) != F_FAIL);
    findings_free(&g);
}
static void test_scenario_comments_ev_operator(void)
{
    reset_env();
    set_cfg("[scenario]\nauthorized_users = root alice # ReadMe list\n"
            "admins = alice ; comment\noperator_user = alice\n");
    int n = 0;
    char **list = cfg_get_list("scenario", "authorized_users", &n);
    CHECK(n == 2);
    int bad = 0;
    for (int i = 0; i < n; i++)
        if (strchr(list[i], '#') || strcmp(list[i], "ReadMe") == 0) bad = 1;
    CHECK(!bad);
    cfg_free_list(list, n);
    unsetenv("SUDO_USER");
    const char *op = ccs_scenario_operator_user();
    CHECK(op && strcmp(op, "alice") == 0);
    set_cfg("[scenario]\noperator_user = root\n");
    CHECK(ccs_scenario_operator_user() == NULL);
    CHECK(schema_ev_known("persistence_systemd", "cp_accounts"));
    CHECK(schema_ev_known("persistence_systemd", "cp_services"));
    CHECK(schema_ev_known("persistence_systemd", "cp_permissions"));
    CHECK(schema_ev_known("persistence_systemd", "cp_files"));
    CHECK(schema_ev_known("persistence_systemd", "cp_network"));
    CHECK(schema_ev_known("persistence_systemd", "cp_software"));
    CHECK(schema_ev_known("persistence_systemd", "cp_persistence"));
    CHECK(schema_ev_known("services_deny", "deny_services_extra"));
    CHECK(schema_ev_known("user_password_age", "reset_last_change"));
}
static void test_users_gate_typo(void)
{
    const struct check_item *it = find_item("users");
    CHECK(it != NULL); if (!it) return;
    /* admins only: no deletion queued, scan warns */
    reset_env();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "mallory:x:1002:1002:M:/home/mallory:/bin/bash\n");
    set_cfg("[core]\ndestructive = true\n[scenario]\nadmins = alice\n"
            "operator_user = alice\n");
    CHECK(scan_has_status(it, F_WARN, "authorized_users"));
    char *log = NULL;
    dry_fix(it, &log);
    CHECK(log && !strstr(log, "userdel"));
    free(log);
    /* authorized declared: deletion of mallory queued */
    reset_env();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "mallory:x:1002:1002:M:/home/mallory:/bin/bash\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    set_cfg("[core]\ndestructive = true\n[scenario]\n"
            "authorized_users = root alice\nadmins = alice\n"
            "operator_user = alice\n");
    log = NULL;
    dry_fix(it, &log);
    CHECK(log && strstr(log, "mallory"));
    free(log);
    /* typo brake: alic vs alice */
    reset_env();
    set_cfg("[core]\ndestructive = true\n[scenario]\n"
            "authorized_users = root alice alic\nadmins = alice\n"
            "operator_user = alice\n");
    CHECK(scan_has_status(it, F_WARN, "alic"));
    log = NULL;
    dry_fix(it, &log);
    CHECK(log && !strstr(log, "useradd"));
    const char *reason = ccs_fix_skip_reason();
    CHECK(reason && strstr(reason, "alic"));
    free(log);
}
static void test_password_age_consent(void)
{
    const struct check_item *it = find_item("user_password_age");
    CHECK(it != NULL); if (!it) return;
    /* stale alice, max too wide, no consent: scan wording */
    reset_env();
    long today = (long)(time(NULL) / 86400);
    char shadow[512];
    snprintf(shadow, sizeof(shadow),
             "root:!:19000:0:99999:7:::\n"
             "alice:$6$salt$hash:%ld:7:90:7:::\n"
             "bob:$6$salt$hash:%ld:7:90:7:::\n",
             today - 200, today - 10);
    vwfile("/etc/shadow", shadow);
    set_cfg("[core]\ndestructive = false\n");
    CHECK(scan_has_status(it, F_FAIL, "alice") ||
          scan_has_status(it, F_WARN, "alice"));
    /* with scenario consent wording changes */
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "reset_last_change_users = alice\n");
    struct findings f = {0};
    it->scan(&f);
    int consent_mentioned = 0;
    for (int i = 0; i < f.n; i++)
        if (strstr(f.v[i].detail, "reset_last_change") &&
            strstr(f.v[i].detail, "alice"))
            consent_mentioned = 1;
    findings_free(&f);
    CHECK(consent_mentioned);
}
static void test_auditd_mount(void)
{
    const struct check_item *aud = find_item("auditd_config");
    CHECK(aud != NULL); if (!aud) return;
    reset_env();
    vwfile("/etc/audit/auditd.conf",
           "space_left_action = email\naction_mail_acct = admin\n"
           "admin_space_left_action = rotate\nmax_log_file_action = rotate\n"
           "max_log_file = 32\nnum_logs = 5\nspace_left = 60\nadmin_space_left = 75\n");
    CHECK(real_fix(aud) == 0);
    char *c = vread("/etc/audit/auditd.conf");
    CHECK(c && strstr(c, "space_left = 100"));
    free(c);
    const struct check_item *mnt = find_item("mount_options");
    CHECK(mnt != NULL); if (!mnt) return;
    reset_env();
    /* very long device field: line must be preserved, not truncated */
    char longdev[1200];
    memset(longdev, 'a', sizeof(longdev) - 1);
    longdev[sizeof(longdev) - 1] = '\0';
    char *fstab = str_fmt("%s /tmp tmpfs defaults 0 0\n", longdev);
    vwfile("/etc/fstab", fstab);
    free(fstab);
    real_fix(mnt);
    c = vread("/etc/fstab");
    CHECK(c && strstr(c, longdev));
    free(c);
}
static void test_aide_motd(void)
{
    const struct check_item *aide = find_item("aide_integrity");
    CHECK(aide != NULL); if (!aide) return;
    reset_env();
    vwfile("/usr/bin/aide", "x"); vchmod("/usr/bin/aide", 0755);
    vwfile("/etc/aide/aide.conf", "database=file:/var/lib/aide/aide.db\n");
    vwfile("/var/lib/aide/aide.db", "db");
    real_fix(aide);
    char *timer = vread("/etc/systemd/system/aidecheck.timer");
    CHECK(timer && strstr(timer, "OnCalendar"));
    free(timer);
    char *svc = vread("/etc/systemd/system/aidecheck.service");
    CHECK(svc && strstr(svc, "aide --check"));
    free(svc);
    const struct check_item *ban = find_item("login_banners");
    CHECK(ban != NULL); if (!ban) return;
    reset_env();
    vwfile("/etc/pam.d/common-session",
           "session required pam_unix.so\n");
    vwfile("/lib/x86_64-linux-gnu/security/pam_motd.so", "x");
    vwfile("/etc/motd", "Authorized use only\n");
    vwfile("/etc/issue", "Authorized use only\n");
    vwfile("/etc/issue.net", "Authorized use only\n");
    real_fix(ban);
    char *cs = vread("/etc/pam.d/common-session");
    CHECK(cs && strstr(cs, "session optional pam_motd.so"));
    free(cs);
    real_fix(ban);
    cs = vread("/etc/pam.d/common-session");
    CHECK(cs && count_occ(cs, "pam_motd.so") == 1);
    free(cs);
}
static void test_txn_inverse_note(void)
{
    reset_env();
    char *bd = spath("bk-inverse");
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, "test-inverse", 0);
    CHECK(t != NULL); if (!t) { txn_round_end(r); return; }
    char *marker = spath("inverse-ran");
    char *cmd1 = str_fmt("touch %s", marker);
    char *cmd2 = str_fmt("rm -f %s", marker);
    const char *av1[] = {"/bin/sh", "-c", cmd1, NULL};
    const char *inv1[] = {"/bin/sh", "-c", cmd2, NULL};
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av1; st.inverse_argv = inv1; st.onfail = ONFAIL_ABORT;
    CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
    CHECK(txn_queue_manifest_note(t, "test-note", "backup at /tmp/x") == 0);
    CHECK(txn_queue_manifest_note(t, "bad\tkind", "x") != 0);
    /* second step fails -> rollback runs inverse */
    const char *av2[] = {"reg.exe", "add", "HKLM\\X", "/v", "Y", "/f", NULL};
    struct txn_step st2;
    memset(&st2, 0, sizeof(st2));
    st2.argv = av2; st2.onfail = ONFAIL_ABORT;
    CHECK(txn_queue_run_steps(t, &st2, 1, 1) == 0);
    int rc = txn_commit(t);
    CHECK(rc != 0);
    struct stat sb;
    CHECK(stat(marker, &sb) != 0); /* inverse removed it */
    CHECK(txn_last_rollback_unreversed(t) >= 1); /* /bin/false no inverse? actually executed irreversible-class? sh/false not classified; may be 0 */
    txn_free(t);
    txn_round_end(r);
    free(cmd1); free(cmd2); spath_release(marker);
}
/* deep17 B-P0-1: cross-table compare with NO allowlist. Same
 * CIS number + same value name must agree on registry key
 * (case-insensitive), accepted-value set (sampled over the
 * DWORD domain), and write target. The single write-target
 * divergence is named with its reason, not number-exempted:
 * 18.10.16.1 AllowTelemetry - both benchmarks accept {0,1};
 * Win11 writes 1 (required diagnostic data), Server writes 0
 * (diagnostic data off). Accepted sets are identical. */
static const char *const SRV_CIS_IDS[] = {
    "win_server_cis_security_options", "win_server_cis_network_policy",
    "win_server_cis_system_policy", "win_server_cis_components_policy",
    NULL
};
static const struct win_cis_reg *find_win_row(const char *cis,
                                              const char *name)
{
    int n = 0;
    const struct win_cis_reg *tab = win_cis_baseline_table(&n);
    for (int i = 0; i < n; i++)
        if (strcmp(tab[i].cis, cis) == 0 &&
            strcasecmp(tab[i].name, name) == 0)
            return &tab[i];
    return NULL;
}
static int find_srv_row(const char *cis, const char *name,
                        struct win_server_cis_reg_row *out)
{
    for (int k = 0; SRV_CIS_IDS[k]; k++) {
        int cnt = win_server_cis_row_count(SRV_CIS_IDS[k]);
        for (int i = 0; i < cnt; i++) {
            struct win_server_cis_reg_row row;
            if (win_server_cis_reg_row_at(SRV_CIS_IDS[k], i, &row) != 0)
                continue;
            if (strcmp(row.cis, cis) == 0 &&
                strcasecmp(row.name, name) == 0) {
                *out = row;
                return 1;
            }
        }
    }
    return 0;
}
static void test_cis_cross_table(void)
{
    int n = 0;
    const struct win_cis_reg *tab = win_cis_baseline_table(&n);
    CHECK(tab && n > 50);
    const struct win_cis_reg *oracle = find_win_row("18.9.4.1",
                                                    "AllowEncryptionOracle");
    const struct win_cis_reg *ntlm = find_win_row("2.3.11.11",
                                                  "AuditReceivingNTLMTraffic");
    CHECK(oracle != NULL);
    if (oracle) {
        CHECK(strstr(oracle->key, "CredSSP") != NULL);
        CHECK(strstr(oracle->key, "CredentialsDelegation") == NULL);
        CHECK(oracle->scenario_tag &&
              strcmp(oracle->scenario_tag, "credssp") == 0);
    }
    CHECK(ntlm && ntlm->audit == 0 && ntlm->want == 2);
    static const long SAMPLES[] = {0, 1, 2, 3, 4, 5, 7, 8, 11, 14, 15,
                                   16, 30, 31, 100, 255, 256, 287,
                                   785, 900000, 16384, 2147483640L};
    int found = 0, key_mismatch = 0, set_mismatch = 0;
    int write_mismatch = 0, compared = 0;
    for (int k = 0; SRV_CIS_IDS[k]; k++) {
        int cnt = win_server_cis_row_count(SRV_CIS_IDS[k]);
        for (int i = 0; i < cnt; i++) {
            struct win_server_cis_reg_row row;
            if (win_server_cis_reg_row_at(SRV_CIS_IDS[k], i, &row) != 0)
                continue;
            if (strcmp(row.cis, "18.9.4.1") == 0) found = 1;
            for (int j = 0; j < n; j++) {
                if (strcmp(tab[j].cis, row.cis) != 0) continue;
                if (strcasecmp(tab[j].name, row.name) != 0) continue;
                compared++;
                if (strcasecmp(tab[j].key, row.key) != 0)
                    key_mismatch++;
                if (tab[j].want_sz || row.mode == 6) {
                    if (!tab[j].want_sz || row.mode != 6 || !row.sz ||
                        strcasecmp(tab[j].want_sz, row.sz) != 0)
                        set_mismatch++;
                    continue;
                }
                if (row.mode == 7 || row.mode == 8) {
                    set_mismatch++;
                    continue;
                }
                for (size_t v = 0;
                     v < sizeof(SAMPLES) / sizeof(SAMPLES[0]); v++) {
                    int win_ok = win_cis_reg_verdict(&tab[j], 1,
                                                     SAMPLES[v]) == 0;
                    int srv_ok = win_server_cis_row_verdict(
                                     row.mode, row.target, row.target2,
                                     row.target3, 1, SAMPLES[v]) == 0;
                    if (win_ok != srv_ok) set_mismatch++;
                }
                /* Write target: only when both sides auto-write. */
                if (!tab[j].audit && !row.audit &&
                    tab[j].want != row.target &&
                    !(strcmp(row.cis, "18.10.16.1") == 0 &&
                      strcmp(row.name, "AllowTelemetry") == 0))
                    write_mismatch++;
            }
        }
    }
    CHECK(found);
    CHECK(compared > 40);
    CHECK(key_mismatch == 0);
    CHECK(set_mismatch == 0);
    CHECK(write_mismatch == 0);
    /* deep17 numbering integrity: 18.9.20.1.x differs between
     * benchmarks; each table must use its own numbering with
     * the matching implementation (title-impl mismatch lock). */
    const struct win_cis_reg *w9 = find_win_row(
        "18.9.20.1.9", "DisableContentFileUpdates");
    CHECK(w9 && strstr(w9->key, "SearchCompanion") != NULL);
    const struct win_cis_reg *w10 = find_win_row("18.9.20.1.10",
                                                 "NoOnlinePrintsWizard");
    CHECK(w10 && strstr(w10->key, "CurrentVersion\\Policies\\Explorer")
                     != NULL);
    CHECK(find_win_row("18.9.20.1.9", "NoOnlinePrintsWizard") == NULL);
    struct win_server_cis_reg_row srow;
    CHECK(find_srv_row("18.9.20.1.8", "DisableContentFileUpdates",
                       &srow) &&
          strstr(srow.key, "SearchCompanion") != NULL);
    CHECK(find_srv_row("18.9.20.1.9", "NoOnlinePrintsWizard", &srow) &&
          strstr(srow.key, "CurrentVersion\\Policies\\Explorer") != NULL);
    const struct win_cis_reg *store = find_win_row("18.10.66.4",
                                                   "RemoveWindowsStore");
    CHECK(store && strcasecmp(store->key,
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsStore") == 0);
    CHECK(find_win_row("18.9.20.1.1", "NoUseStoreOpenWith") != NULL);
    /* The 15 deep17 keys, spot-locked at the CIS text path. */
    static const struct { const char *cis, *name, *key; } KEYS[] = {
        {"18.6.4.1", "EnableMDNS",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient"},
        {"18.1.3", "AllowOnlineTips",
         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"},
        {"18.9.3.1", "ProcessCreationIncludeCmdLine_Enabled",
         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit"},
        {"18.9.27.1", "AllowCustomSSPsAPs",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System"},
        {"18.9.29.1", "BlockUserFromShowingAccountDetailsOnSignin",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System"},
        {"18.9.29.2", "DontDisplayNetworkSelectionUI",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System"},
        {"18.10.6.1", "MSAOptional",
         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"},
        {"18.10.8.2", "NoAutorun",
         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"},
        {"18.10.56.1", "DisablePushToInstall",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\PushToInstall"},
        {"18.10.81.1", "AllowSuggestedAppsInWindowsInkWorkspace",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace"},
        {"18.10.81.2", "AllowWindowsInkWorkspace",
         "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace"},
        {"18.10.83.2", "DisableAutomaticRestartSignOn",
         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"},
        {NULL, NULL, NULL}
    };
    for (int i = 0; KEYS[i].cis; i++) {
        const struct win_cis_reg *w = find_win_row(KEYS[i].cis,
                                                   KEYS[i].name);
        CHECK(w && strcasecmp(w->key, KEYS[i].key) == 0);
    }
    CHECK(find_srv_row("18.9.38.1", "EnableAuthEpResolution", &srow) &&
          strcasecmp(srow.key,
              "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Rpc") == 0);
    CHECK(find_srv_row("18.9.38.2", "RestrictRemoteClients", &srow) &&
          strcasecmp(srow.key,
              "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Rpc") == 0);
    /* 18.10.81.2 accepts {0,1} on Win11 (was over-strict). */
    const struct win_cis_reg *ink = find_win_row(
        "18.10.81.2", "AllowWindowsInkWorkspace");
    CHECK(ink && win_cis_reg_verdict(ink, 1, 0) == 0 &&
          win_cis_reg_verdict(ink, 1, 1) == 0 &&
          win_cis_reg_verdict(ink, 1, 2) != 0);
}
static void test_cis_multi_and_gates(void)
{
    /* deep17 P0-2 multi-string verdicts. */
    CHECK(win_server_cis_multi_verdict("LSARPC|NETLOGON|SAMR", 0, 1,
          "LSARPC\\0NETLOGON\\0SAMR") == 0);
    CHECK(win_server_cis_multi_verdict("LSARPC|NETLOGON|SAMR", 0, 1,
          "samr,lsarpc,netlogon") == 0);
    CHECK(win_server_cis_multi_verdict("LSARPC|NETLOGON|SAMR", 0, 1,
          "LSARPC\\0NETLOGON") != 0);
    CHECK(win_server_cis_multi_verdict("LSARPC|NETLOGON|SAMR", 0, 1,
          "LSARPC\\0NETLOGON\\0SAMR\\0BROWSER") != 0);
    CHECK(win_server_cis_multi_verdict("LSARPC|NETLOGON|SAMR", 0, 0,
          "") != 0); /* absent DC pipes must not pass */
    CHECK(win_server_cis_multi_verdict("BROWSER", 1, 1, "") == 0);
    CHECK(win_server_cis_multi_verdict("BROWSER", 1, 0, "") == 0);
    CHECK(win_server_cis_multi_verdict("BROWSER", 1, 1,
          "BROWSER") == 0);
    CHECK(win_server_cis_multi_verdict("BROWSER", 1, 1,
          "LSARPC") != 0);
    CHECK(win_server_cis_multi_verdict(NULL, 2, 1, "") == 0);
    CHECK(win_server_cis_multi_verdict(NULL, 2, 0, "") == 0);
    CHECK(win_server_cis_multi_verdict(NULL, 2, 1, "Share1") != 0);
    /* Table locks: CIS_ABSENT only where CIS says value must
     * not exist; CIS_MULTI rows all audit-only (fix hard lock
     * in cis_fix_rows additionally refuses to write/delete). */
    int absent = 0, multi = 0, audit_rows = 0;
    for (int k = 0; SRV_CIS_IDS[k]; k++) {
        int cnt = win_server_cis_row_count(SRV_CIS_IDS[k]);
        for (int i = 0; i < cnt; i++) {
            struct win_server_cis_reg_row row;
            if (win_server_cis_reg_row_at(SRV_CIS_IDS[k], i, &row) != 0)
                continue;
            if (row.audit) audit_rows++;
            if (row.mode == 7) {
                absent++;
                CHECK(strcmp(row.name, "VulnerableChannelAllowList") == 0 ||
                      strcmp(row.name, "DisableBkGndGroupPolicy") == 0);
                CHECK(strcmp(row.name, "NullSessionPipes") != 0);
            }
            if (row.mode == 8) {
                multi++;
                CHECK(row.audit == 1);
            }
        }
    }
    CHECK(absent == 2);
    CHECK(multi == 5);
    /* Remaining MANUAL rows: VulnerableChannelAllowList, 5
     * multi, Kerberos enc types, IPv6, VBS x5, DevicePKInit x2,
     * LAPS BackupDirectory, RestrictRemoteSAM DC = 17. */
    CHECK(audit_rows == 17);
    /* Scenario-gated conversions (audit=0 + tag). */
    static const struct { const char *cis, *name, *tag; } GATED[] = {
        {"18.10.90.2.2", "AllowAutoConfig", "winrm"},
        {"18.10.91.1", "AllowRemoteShellAccess", "winrm"},
        {"18.9.38.2", "RestrictRemoteClients", "rpc"},
        {"18.6.7.1", "MinSmb2Dialect", "smb"},
        {"18.6.8.2", "RequireEncryption", "smb"},
        {"9.3.4", "AllowLocalPolicyMerge", "firewall"},
        {"9.3.5", "AllowLocalIPsecPolicyMerge", "firewall"},
        {"18.9.53.1.2", "Enabled", "ntp"},
        {"18.9.26.2", "PasswordExpirationProtectionEnabled", "laps"},
        {"18.9.26.3", "ADPasswordEncryptionEnabled", "laps"},
        {"18.9.26.4", "PasswordComplexity", "laps"},
        {"18.9.26.5", "PasswordLength", "laps"},
        {"18.9.26.6", "PasswordAgeDays", "laps"},
        {"18.9.26.7", "PostAuthenticationResetDelay", "laps"},
        {"18.9.26.8", "PostAuthenticationActions", "laps"},
        {NULL, NULL, NULL}
    };
    struct win_server_cis_reg_row srow;
    for (int i = 0; GATED[i].cis; i++) {
        CHECK(find_srv_row(GATED[i].cis, GATED[i].name, &srow) &&
              srow.audit == 0 && srow.scenario_tag &&
              strcmp(srow.scenario_tag, GATED[i].tag) == 0);
    }
    /* LAPS BackupDirectory stays MANUAL; LAPS scope is MS. */
    CHECK(find_srv_row("18.9.26.1", "BackupDirectory", &srow) &&
          srow.audit == 1 && srow.scope == 2);
    CHECK(find_srv_row("18.9.26.5", "PasswordLength", &srow) &&
          srow.scope == 2);
    /* RestrictRemoteSAM: MS auto, DC MANUAL (two rows). */
    int sam_ms = 0, sam_dc = 0;
    for (int k = 0; SRV_CIS_IDS[k]; k++) {
        int cnt = win_server_cis_row_count(SRV_CIS_IDS[k]);
        for (int i = 0; i < cnt; i++) {
            struct win_server_cis_reg_row row;
            if (win_server_cis_reg_row_at(SRV_CIS_IDS[k], i, &row) != 0)
                continue;
            if (strcmp(row.name, "RestrictRemoteSAM") != 0) continue;
            if (row.scope == 2 && row.audit == 0) sam_ms++;
            if (row.scope == 1 && row.audit == 1) sam_dc++;
        }
    }
    CHECK(sam_ms == 1 && sam_dc == 1);
    /* Win11 RPC/SMB gated like Server. */
    const struct win_cis_reg *rpc = find_win_row("18.9.38.2",
                                                 "RestrictRemoteClients");
    CHECK(rpc && rpc->audit == 0 && rpc->scenario_tag &&
          strcmp(rpc->scenario_tag, "rpc") == 0);
    const struct win_cis_reg *smb = find_win_row("18.6.8.7",
                                                 "RequireEncryption");
    CHECK(smb && smb->audit == 0 && smb->scenario_tag &&
          strcmp(smb->scenario_tag, "smb") == 0 &&
          strstr(smb->key, "LanmanWorkstation") != NULL);
}
static void test_source_locks(void)
{
    char *txn = read_repo("src/core/txn.c");
    CHECK(txn && strstr(txn, "CCS_NO_SELFTEST"));
    free(txn);
    char *mk = read_repo("Makefile");
    CHECK(mk && strstr(mk, "cosmo-prod"));
    CHECK(mk && strstr(mk, "CP_MF_ARTIFACT_SELFTEST_RC"));
    free(mk);
    char *prof = read_repo("configs/profiles/cp-win11.conf");
    CHECK(prof && !strstr(prof, "checks.user_rights.fix_tier_override = audit-only"));
    free(prof);
    char *srv = read_repo("src/vendor/windows/checks_server.c");
    /* bx: Deny append covers 113/114, secedit rc contract */
    CHECK(srv && strstr(srv, "deny_missing_sids"));
    CHECK(srv && strstr(srv, "S-1-5-114"));
    CHECK(srv && strstr(srv, "foreach($sid in ($want[$n]"));
    CHECK(srv && strstr(srv, "return manual_bad ? -1 : 0;"));
    CHECK(srv && !strstr(srv, "MANUAL unified"));
    char *chk = read_repo("src/vendor/windows/checks.c");
    /* bx: Relax=1 unified, secedit snapshot epoch, RID dedup */
    CHECK(chk && strstr(chk, "\"RelaxMinimumPasswordLengthLimits\", 1)"));
    CHECK(chk && !strstr(chk, "\"RelaxMinimumPasswordLengthLimits\", 0)"));
    CHECK(chk && strstr(chk, "epoch != txn_commit_epoch()"));
    free(chk);
    char *wina = read_repo("src/vendor/windows/checks_win_a.c");
    /* bx: reg probe epoch, svc probe dedup, group cur_sid hoist */
    CHECK(wina && strstr(wina, "cache_epoch != txn_commit_epoch()"));
    CHECK(wina && strstr(wina, "win_a_svc_probe_of"));
    CHECK(wina && !strstr(wina, "win_a_svc_start_type"));
    free(wina);
    char *txnc = read_repo("src/core/txn.c");
    CHECK(txnc && strstr(txnc, "g_commit_epoch++"));
    free(txnc);
    CHECK(srv && strstr(srv, "ClearTextPassword"));
    CHECK(srv && strstr(srv, "S-1-5-32-546"));
    CHECK(srv && strstr(srv, "win-registry-backup"));
    free(srv);
    char *prof_c = read_repo("src/core/profile.c");
    CHECK(prof_c && strstr(prof_c, "missing embedded"));
    free(prof_c);
}
void run_fix20261213t_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213t-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL fix20261213t mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_manual_semantics();
    test_scenario_comments_ev_operator();
    test_users_gate_typo();
    test_password_age_consent();
    test_auditd_mount();
    test_aide_motd();
    test_txn_inverse_note();
    test_cis_cross_table();
    test_cis_multi_and_gates();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213t: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261213t_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261213t (Linux-only)\n");
}
#endif
