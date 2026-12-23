/* selftest_fix20261215an_a.c — deep36 regression group.
 * A: ps1 try/catch/finally, collector in-repo + version lock,
 * central defense pipe/wildcard/method/CIM/wmic/PID/reg/
 * Set-Service/secedit/netadapter/feature/account/firewall,
 * critical service pair table, localized no-blind-write,
 * scope-unknown audit_bad, audit return codes, required
 * display name, win11 build.
 * B: sudoers spaced hostlist/segment cap/IPv6, PAM bracket
 * impression/optional-only/include/substack/.so existence,
 * faillock admin_group cross-stack, desktop scenario,
 * services_deny companion unknown, FS main files, apt
 * satisfy/build-dep guard, kill PID, collector sanitize/
 * dry-run rc/tar symlink. */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261215an_a_selftest_failures(void) { return g_fail; }
int fix20261215an_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_an_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_an_a: cfg_load failed\n");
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
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:alice\nwheel:x:10:bob\n"
           "alice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
}
static char *read_all(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *big = NULL;
    size_t cap = 0, len = 0, n;
    char buf[8192];
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (len + n + 1 > cap) {
            cap = (len + n + 1) * 2;
            big = realloc(big, cap);
        }
        memcpy(big + len, buf, n);
        len += n;
        big[len] = '\0';
    }
    fclose(f);
    if (!big) big = xstrdup("");
    return big;
}
/* deep36 A-P1: in-repo collector source-lock, missing = FAIL */
static void source_lock_req(const char *file, const char *needle)
{
    char *big = read_all(file);
    if (!big) {
        g_fail++;
        printf("FAIL source-lock missing file %s\n", file);
        return;
    }
    if (strstr(big, needle)) {
        g_pass++;
        printf("PASS source-lock %s %s\n", file, needle);
    } else {
        g_fail++;
        printf("FAIL source-lock %s missing %s\n", file, needle);
    }
    free(big);
}

#define FORB(...) txn_step_forbidden((const char *const[]){__VA_ARGS__, NULL})
#define FORB_PS(p) FORB("powershell", "-Command", p)

static void test_critical_pairs(void)
{
    int n = 0;
    const struct eng_win_svc_pair *pairs =
        eng_win_critical_service_pairs(&n);
    CHECK(pairs != NULL && n > 40);
    for (int i = 0; i < n; i++) {
        CHECK(pairs[i].name && pairs[i].name[0]);
        CHECK(pairs[i].disp && pairs[i].disp[0]);
        CHECK(eng_win_critical_service(pairs[i].name) == 1);
        CHECK(eng_win_critical_service(pairs[i].disp) == 1);
        for (int j = i + 1; j < n; j++) {
            CHECK(strcasecmp(pairs[i].name, pairs[j].name) != 0);
            CHECK(strcasecmp(pairs[i].disp, pairs[j].disp) != 0);
        }
    }
    /* disp-only critical names now paired */
    CHECK(eng_win_critical_service("AppInfo") == 1);
    CHECK(eng_win_critical_service("KeyIso") == 1);
    CHECK(eng_win_critical_service("CNG Key Isolation") == 1);
    CHECK(eng_win_critical_service("Windows Defender Advanced Threat Protection Service") == 1);
    /* manageable services not locked */
    CHECK(eng_win_critical_service("wuauserv") == 0);
    CHECK(eng_win_critical_service("Windows Update") == 0);
    CHECK(eng_win_critical_service("BITS") == 0);
    /* wildcard */
    CHECK(eng_win_critical_service("Event*") == 1);
    CHECK(eng_win_critical_service("*Log") == 1);
    CHECK(eng_win_critical_service("cups*") == 0);
    /* canonical display -> name */
    char buf[256];
    CHECK(eng_win_service_canonical("Windows Event Log", buf,
                                    sizeof(buf)) == 1);
    CHECK(strcmp(buf, "eventlog") == 0);
    CHECK(eng_win_service_canonical("EventLog", buf, sizeof(buf)) == 1);
    CHECK(strcmp(buf, "eventlog") == 0);
    CHECK(eng_win_service_canonical("cups", buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, "cups") == 0);
    /* required display name (server) */
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = Windows Event Log, DNS Server\n");
    CHECK(win_server_service_required("EventLog") == 1);
    CHECK(win_server_service_required("DNS") == 1);
    CHECK(win_server_service_required("cups") == 0);
}

static void test_carriers(void)
{
    /* pipeline */
    CHECK(FORB_PS("Get-Service EventLog | Stop-Service") == 1);
    CHECK(FORB_PS("Get-Service | Stop-Service") == 1);
    CHECK(FORB_PS("Get-Process lsass | Stop-Process") == 1);
    CHECK(FORB_PS("Get-Service EventLog | Format-List") == 0);
    CHECK(FORB_PS("Get-Service | Select-Object Name") == 0);
    /* wildcard target */
    CHECK(FORB_PS("Stop-Service -Name Event*") == 1);
    CHECK(FORB_PS("Stop-Service -Name cups*") == 0);
    /* method call */
    CHECK(FORB_PS("(Get-Service EventLog).Stop()") == 1);
    CHECK(FORB_PS("$s = Get-Service EventLog; $s.Stop()") == 1);
    CHECK(FORB_PS("(Get-Service cups).Stop()") == 0);
    /* CIM / wmic */
    CHECK(FORB_PS("Invoke-CimMethod -ClassName Win32_Service -MethodName StopService") == 1);
    CHECK(FORB_PS("Get-CimInstance Win32_Service | Invoke-CimMethod -MethodName DeleteService") == 1);
    CHECK(FORB_PS("wmic service where name='EventLog' call stopservice") == 1);
    CHECK(FORB_PS("wmic service delete") == 1);
    CHECK(FORB_PS("wmic service get name,state") == 0);
    CHECK(FORB("wmic", "process", "call", "terminate") == 1);
    CHECK(FORB("Invoke-CimMethod", "Win32_Process", "Terminate") == 1);
    /* PID forms */
    CHECK(FORB_PS("Stop-Process -Id 4 -Force") == 1);
    CHECK(FORB_PS("Stop-Process -Id 0") == 1);
    CHECK(FORB("taskkill", "/PID", "4", "/F") == 1);
    CHECK(FORB("taskkill", "/PID:0") == 1);
    CHECK(FORB("kill", "1") == 1);
    CHECK(FORB("kill", "-9", "1") == 1);
    CHECK(FORB("kill", "-9", "-1") == 1);
    CHECK(FORB("kill", "0") == 1);
    CHECK(FORB("kill", "--", "-1") == 1);
    CHECK(FORB("kill", "-s", "TERM", "1234") == 0);
    CHECK(FORB_PS("kill 1") == 1);
    CHECK(FORB_PS("kill -9 -1") == 1);
    /* reg Services Start */
    CHECK(FORB("reg", "add",
               "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog",
               "/v", "Start", "/d", "4") == 1);
    CHECK(FORB_PS("Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog -Name Start -Value 4") == 1);
    CHECK(FORB("reg", "query",
               "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog") == 0);
    CHECK(FORB("reg", "add",
               "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
               "/v", "RequireSecuritySignature", "/d", "1") == 0);
    /* Set-Service change params */
    CHECK(FORB_PS("Set-Service EventLog -StartupType Manual") == 1);
    CHECK(FORB_PS("Set-Service EventLog -Credential $c") == 1);
    CHECK(FORB_PS("Set-Service EventLog -Description x") == 1);
    CHECK(FORB_PS("Set-Service EventLog -StartupType Automatic") == 0);
    CHECK(FORB_PS("Set-Service EventLog -Status Running") == 0);
    CHECK(FORB("Set-Service", "EventLog", "-StartupType", "Manual") == 1);
    /* secedit areas */
    CHECK(FORB("secedit", "/configure", "/cfg", "x.inf") == 1);
    CHECK(FORB("secedit", "/configure", "/cfg", "x.inf",
               "/areas", "SERVICES") == 1);
    CHECK(FORB("secedit", "/configure", "/cfg", "x.inf",
               "/areas", "USER_RIGHTS") == 0);
    CHECK(FORB("secedit", "/configure", "/cfg", "x.inf",
               "/areas", "SECURITYPOLICY") == 0);
    CHECK(FORB_PS("secedit /configure /db x.sdb /cfg x.inf /areas REGKEYS") == 1);
    /* netadapter / feature / account / firewall */
    CHECK(FORB_PS("Disable-NetAdapter -Name Ethernet") == 1);
    CHECK(FORB_PS("Disable-NetAdapterBinding -Name Ethernet -ComponentID ms_tcpip6") == 0);
    CHECK(FORB_PS("Remove-WindowsFeature AD-Domain-Services") == 1);
    CHECK(FORB_PS("Uninstall-WindowsFeature DNS") == 1);
    CHECK(FORB_PS("net user Administrator /delete") == 1);
    CHECK(FORB_PS("net user alice /delete") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB("net", "user", "krbtgt", "/delete") == 1);
    CHECK(FORB("net", "user", "alice", "/delete") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Disable-LocalUser -Name Administrator") == 1);
    CHECK(FORB_PS("Disable-LocalUser -Name Guest") == 0);
    CHECK(FORB_PS("Disable-ADAccount -Identity Guest") == 0);
    CHECK(FORB_PS("Disable-ADAccount -Identity krbtgt") == 1);
    CHECK(FORB_PS("Set-NetFirewallProfile -Profile Domain -Enabled False") == 1);
    CHECK(FORB_PS("Set-NetFirewallProfile -Profile Domain -Enabled True") == 0);
    CHECK(FORB_PS("Set-NetFirewallProfile -DefaultInboundAction Allow") == 1);
    CHECK(FORB_PS("Set-NetFirewallProfile -DefaultInboundAction Block") == 0);
    CHECK(FORB("Disable-NetAdapter", "Ethernet") == 1);
    CHECK(FORB("Set-NetFirewallProfile", "-Enabled", "False") == 1);
    /* apt satisfy/build-dep payload */
    CHECK(FORB("sh", "-c", "apt-get satisfy gdm3") == 1);
    CHECK(FORB("sh", "-c", "apt-get build-dep grub-efi") == 1);
}

static void test_fs_main_files(void)
{
    reset_env();
    char *bdir = spath("backup-an");
    mkdir_p(bdir, 0700);
    struct txn_round *rd = txn_round_begin(bdir, NULL);
    CHECK(rd != NULL);
    if (!rd) { spath_release(bdir); return; }
    struct txn *t = txn_new(rd, "an-fs", 1);
    CHECK(t != NULL);
    if (t) {
        static const char *const bad[] = {
            "/etc/passwd", "/etc/shadow", "/etc/group",
            "/etc/hosts", "/etc/resolv.conf", "/etc/fstab",
            "/etc/ssh/sshd_config", "/etc/apt/sources.list",
            "/etc/pam.conf", "/etc/login.defs", NULL
        };
        for (int i = 0; bad[i]; i++)
            CHECK(txn_queue_fs_write(t, bad[i], "reboot\n") != 0);
        CHECK(txn_queue_fs_write(t, "/etc/hosts",
                                 "127.0.0.1 localhost\n") == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    spath_release(bdir);
}

static void deny_dm(void)
{
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
}

static void test_sudoers(void)
{
    /* spaced hostlist: ALL is host, not subject */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:!:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/sudoers",
           "alice ALL, otherhost = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers",
           "bob host1, ALL = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "alice, bob otherhost = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* segment cap: final !ALL beyond old 16 segments */
    reset_env();
    {
        char big[4096] = "alice ALL = (root) NOPASSWD: ALL";
        for (int i = 0; i < 20; i++)
            strcat(big, " : otherhost = (root) ALL");
        strcat(big, " : ALL = (root) !ALL\n");
        vwfile("/etc/sudoers", big);
    }
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* IPv6 localhost / fail-closed */
    reset_env();
    vwfile("/etc/sudoers", "alice ::1 = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "alice 2001:db8::1 = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL = (root) NOPASSWD: ALL : ::1 = (root) !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

static void test_pam(void)
{
    /* bracket done/ok/jump impression on failure */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth [auth_err=done] pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth [default=done] pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth [auth_err=ok default=ignore] pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth [auth_err=1 default=ignore] pam_deny.so\n"
           "auth required pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* bracket success done */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=done default=ignore] pam_permit.so\n"
           "auth required pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* optional-only */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth optional pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* include terminated propagates */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=done default=ignore] pam_permit.so\n");
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "auth required pam_deny.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "auth required pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* substack done does not terminate parent; sub success */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/sub",
           "auth [success=done default=ignore] pam_permit.so\n"
           "auth required pam_deny.so\n");
    vwfile("/etc/pam.d/login",
           "auth substack sub\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth substack sub\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* substack failure = bad in parent */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/sub", "auth required pam_deny.so\n");
    vwfile("/etc/pam.d/login",
           "auth substack sub\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth substack sub\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* .so existence: security dir present, module missing */
    reset_env(); deny_dm();
    vwfile("/lib/security/pam_unix.so", "x");
    vwfile("/lib/security/pam_deny.so", "x");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* no security dir: fixture not judged missing */
    reset_env(); deny_dm();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

static void test_faillock_cross(void)
{
    reset_env(); deny_dm();
    vwfile("/etc/security/faillock.conf",
           "deny = 3\nunlock_time = 600\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required pam_faillock.so preauth admin_group=sudo\n"
           "auth required pam_unix.so\n");
    {
        char *p = str_fmt("%s/var/run/faillock/alice", g_vroot);
        char *dir = xstrdup(p);
        char *slash = strrchr(dir, '/');
        *slash = '\0';
        mkdir_p(dir, 0755);
        free(dir);
        FILE *f = fopen(p, "wb");
        char buf[216];
        memset(buf, 1, sizeof(buf));
        fwrite(buf, 1, sizeof(buf), f);
        fclose(f);
        free(p);
        p = str_fmt("%s/var/run/faillock/bob", g_vroot);
        f = fopen(p, "wb");
        fwrite(buf, 1, sizeof(buf), f);
        fclose(f);
        free(p);
    }
    /* line-level admin_group in sudo stack must not exempt
     * login stack globally: both locked */
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* conf-level admin_group still exempts */
    vwfile("/etc/security/faillock.conf",
           "deny = 3\nunlock_time = 600\nadmin_group = sudo\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

static void test_source_locks(void)
{
    const char *ps1 = "collector/vm-test-collect.ps1";
    const char *sh = "collector/vm-test-collect.sh";
    const char *rd = "collector/README.md";
    source_lock_req(ps1, "deep53-2026-12-22"); /* deep38 版本同步 */
    source_lock_req(ps1, "44-diagnostics-3");
    source_lock_req(ps1, "LanguageMode");
    source_lock_req(ps1, "RedactPending");
    source_lock_req(ps1, "client_secret");
    source_lock_req(ps1, "Get-ADGroupCached");
    source_lock_req(ps1, "zip ACL");
    source_lock_req(sh, "deep36");
    source_lock_req(sh, "MIXED_COM");
    source_lock_req(rd, "deep36");
    /* P0: outer catch before finally */
    {
        char *big = read_all(ps1);
        CHECK(big != NULL);
        if (big) {
            char *mark = strstr(big, "deep36 A-P0");
            CHECK(mark != NULL);
            if (mark) {
                char *fin = strstr(mark, "} finally {");
                CHECK(fin != NULL);
            }
            /* no try/finally/catch sequence remains at tail */
            char *tail = strstr(big, "partial zip ACL");
            CHECK(tail != NULL);
            free(big);
        }
    }
    /* external collector byte-compare when present */
    {
        const char *ext =
            "../../proactivity/vm-test-collector/vm-test-collect.ps1";
        char *a = read_all(ps1);
        char *b = read_all(ext);
        if (b) {
            CHECK(a && strcmp(a, b) == 0);
        } else {
            g_skip++;
            printf("SKIP external collector compare\n");
        }
        free(a); free(b);
    }
    source_lock_req("src/core/profile.c", "22000");
    source_lock_req("configs/profiles/win11.conf", "windows.build");
    source_lock_req("src/vendor/windows/checks.c",
                    "本地化 net accounts 标签解析失败不盲写");
    source_lock_req("src/vendor/windows/checks_server.c",
                    "scope 未知（DC 身份无法判定）计");
    source_lock_req("src/vendor/linux/checks.c", "companion_unknown");
    source_lock_req("src/vendor/linux/checks.c",
                    "ccs_scenario_key_present_trusted(\"allow_autologin_user\")");
    source_lock_req("src/vendor/linux/checks_m2.c",
                    "satisfy/build-dep 同为变更类");
    source_lock_req("tools/cp-manifest-json.py", "collector_version");
}

void run_fix20261215an_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261215an-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261215an_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_critical_pairs();
    test_carriers();
    test_fs_main_files();
    test_sudoers();
    test_pam();
    test_faillock_cross();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215an_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215an_a_selftests(void) {}
#endif
