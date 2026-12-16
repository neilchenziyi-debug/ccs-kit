/* selftest_fix20261215ao_a.c — deep37 regression group.
 * A: collector README/ps1 scenario + unknown args + secedit
 * temp/redaction + sensitive-name unification; central
 * defense DisplayName full table, variable-carried order-
 * independent scan, Win native carriers (netsh/schtasks/
 * rundll32/wscript/cscript/mshta/runas/forfiles), group
 * removal / SID RID; collector P2 source-locks.
 * B: NOPASSWD bypasses PAM auth only, sudo binary probe,
 * shadow expire/hash form, dry-run rc whitelist, apt
 * deadline; guard/static/common-include/sudoers four
 * asymmetries/PAM corners/collector confirm screen and
 * cancel/manifest version, ignore anchoring, Makefile
 * mint/server/clean/COSMOCC, version sync, selftest host
 * coupling. Production-legal actions must stay allowed. */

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

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261215ao_a_selftest_failures(void) { return g_fail; }
int fix20261215ao_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ao_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep37: fixture mode explicit, umask-proof */
}
static void vwfile(const char *abs, const char *content)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    wfile(p, content);
    free(p);
}
static void vchmod(const char *abs, mode_t mode)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    chmod(p, mode);
    free(p);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_ao_a: cfg_load failed\n");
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
    /* isolate from any DM autologin path */
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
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

/* B-P1-3: shadow expire=0 and hash form */
static void test_shadow(void)
{
    long today = 20000;
    CHECK(ccs_shadow_pw_usable_days("$6$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$6$x", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$6$salt$hash", 19000, 99999, -1, 0, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("$6$salt$hash", 19000, 99999, -1, today, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("$6$salt$hash", 19000, 99999, -1, today + 1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$1$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$5$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$7$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$y$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$gy$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$2a$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$2b$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$2x$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("$2y$salt$hash", 19000, 99999, -1, -1, today) == 1);
    CHECK(ccs_shadow_pw_usable_days("aB3./xY9zQwEr", 19000, 99999, -1, -1, today) == 1); /* DES 13 */
    CHECK(ccs_shadow_pw_usable_days("plaintext", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("x", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("NP", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("$9$salt$hash", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("$6$", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("shortdes12", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("!locked", 19000, 99999, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("", 19000, 99999, -1, -1, today) == 0);
}

/* B-P1-1/B-P2: NOPASSWD bypasses auth only; common only via include */
static void test_pam_split(void)
{
    /* baseline */
    reset_env();
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* NOPASSWD + sudo account deny: account still vetoes */
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account required pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* NOPASSWD + sudo auth deny + account permit: bypassed */
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/pam.d/sudo",
           "auth required pam_deny.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* PASSWD grant + sudo auth deny: vetoed */
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(root) ALL\n");
    vwfile("/etc/pam.d/sudo",
           "auth required pam_deny.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* common-account deny but login/sudo do not include it */
    reset_env();
    vwfile("/etc/pam.d/common-account",
           "account required pam_deny.so\n");
    vwfile("/etc/pam.d/login", "auth include common-auth\n");
    vwfile("/etc/pam.d/sudo", "auth include common-auth\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* same deny reached through a real account include */
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/sudoers", "alice ALL=(root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* common-auth deny not included by login/sudo */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_deny.so\n");
    vwfile("/etc/pam.d/login",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* bracket unknown module without module_unknown/default = ignore */
    reset_env();
    vwfile("/etc/pam.d/login",
           "auth [success=ok auth_err=ignore] pam_nope_xyz.so\n"
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth [success=ok auth_err=ignore] pam_nope_xyz.so\n"
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* explicit module_unknown=die still denies */
    vwfile("/etc/pam.d/login",
           "auth [success=ok module_unknown=die] pam_nope_xyz.so\n"
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth [success=ok module_unknown=die] pam_nope_xyz.so\n"
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* relative subpath security/pam_unix.so resolves via module dirs */
    reset_env();
    vwfile("/lib/x86_64-linux-gnu/security/pam_unix.so", "x");
    vwfile("/lib/x86_64-linux-gnu/security/pam_permit.so", "x");
    vwfile("/lib/x86_64-linux-gnu/security/pam_deny.so", "x");
    vwfile("/etc/pam.d/login",
           "auth required security/pam_unix.so\n"
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required security/pam_unix.so\n"
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* security dir present but relative module truly missing */
    reset_env();
    vwfile("/lib/x86_64-linux-gnu/security/pam_deny.so", "x");
    vwfile("/etc/pam.d/login",
           "auth required security/pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required security/pam_unix.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

/* B-P2: faillock tally alone (no pam_faillock line) does not lock */
static void write_tally(const char *user)
{
    char *p = str_fmt("%s/var/run/faillock/%s", g_vroot, user);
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
    chmod(p, 0644);
    free(p);
}
static void test_faillock(void)
{
    reset_env();
    vwfile("/etc/security/faillock.conf",
           "deny = 3\nunlock_time = 600\n");
    write_tally("alice");
    write_tally("bob");
    /* no pam_faillock line anywhere: tally alone must not lock */
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* with the line in the included auth stack it locks again */
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

/* B-P2: sudoers four asymmetries */
static void test_sudoers(void)
{
    /* !Cmnd_Alias containing ALL vetoes a root grant */
    reset_env();
    vwfile("/etc/sudoers",
           "Cmnd_Alias ROOTALL = ALL\n"
           "alice ALL=(root) NOPASSWD: ALL, !ROOTALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* positive alias grant still works */
    reset_env();
    vwfile("/etc/sudoers",
           "Cmnd_Alias ROOTALL = ALL\n"
           "alice ALL=(root) NOPASSWD: ROOTALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* nested !SUBALIAS containing ALL vetoes */
    reset_env();
    vwfile("/etc/sudoers",
           "Cmnd_Alias INNER = ALL\n"
           "Cmnd_Alias OUTER = INNER\n"
           "alice ALL=(root) NOPASSWD: ALL, !OUTER\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* !ALL under a non-root runas does not veto the root grant */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL=(root) NOPASSWD: ALL\n"
           "alice ALL=(bob) NOPASSWD: !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* !ALL under root runas still vetoes */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL=(root) NOPASSWD: ALL, !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* deep38 B-P2-8: bad drop-in syntax poisons globally
     * (sudo parse error on any included file rejects all) */
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/bad", "this is not sudoers !!!\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* bad drop-in permissions: only that file is skipped */
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/worldwritable",
           "alice ALL=(root) NOPASSWD: !ALL\n");
    vchmod("/etc/sudoers.d/worldwritable", 0666);
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* bad main file still poisons globally */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL=(root) NOPASSWD: ALL\n"
           "this is not sudoers !!!\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* negated wildcard / CIDR host conservatively vetoes */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL, !*.example.com = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL, !10.0.0.0/8 = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* negated Host_Alias whose member is a wildcard vetoes */
    reset_env();
    vwfile("/etc/sudoers",
           "Host_Alias BADH = *.example.com\n"
           "alice ALL, !BADH = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* positive CIDR alone is not guessed into a grant */
    reset_env();
    vwfile("/etc/sudoers",
           "alice 10.0.0.0/8 = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

/* A-P1-5/6: DisplayName full table + variable-carried scan */
static void test_central_names(void)
{
    int n = 0;
    const struct eng_win_svc_pair *pairs =
        eng_win_critical_service_pairs(&n);
    CHECK(pairs != NULL && n > 40);
    for (int i = 0; i < n; i++) {
        if (strchr(pairs[i].disp, ' ')) {
            char payload[512];
            snprintf(payload, sizeof(payload),
                     "net stop \"%s\"", pairs[i].disp);
            CHECK(FORB_PS(payload) == 1);
            snprintf(payload, sizeof(payload),
                     "Stop-Service -DisplayName '%s'", pairs[i].disp);
            CHECK(FORB_PS(payload) == 1);
        }
    }
    /* single-word display names are not unconditional substrings */
    CHECK(FORB_PS("Write-Host server power workstation") == 0);
    /* aliases */
    CHECK(FORB_PS("net stop \"windows firewall\"") == 1);
    CHECK(FORB_PS("net stop \"microsoft dtc\"") == 1);
    /* variable-carried, either order */
    CHECK(FORB_PS("$x = 'EventLog'; Stop-Service $x") == 1);
    CHECK(FORB_PS("Stop-Service $x; $x = 'EventLog'") == 1);
    CHECK(FORB_PS("$x = 'cups'; Stop-Service $x") == 0);
    CHECK(FORB_PS("$s = 'EventLog'; Set-Service $s -StartupType Disabled") == 1);
    CHECK(FORB_PS("sc.exe config $x start= disabled; $x = 'EventLog'") == 1);
    CHECK(FORB_PS("$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog'; Set-ItemProperty $k Start 4") == 1);
    CHECK(FORB_PS("Remove-Item C:\\Temp\\scratch.tmp; Write-Host EventLog") == 1);
    /* production-legal services stay allowed */
    CHECK(FORB_PS("Stop-Service wuauserv") == 0);
    CHECK(FORB_PS("Stop-Service BITS") == 0);
    CHECK(FORB("net", "stop", "wuauserv") == 0);
    CHECK(FORB("secedit", "/configure", "/cfg", "x.inf",
               "/areas", "USER_RIGHTS") == 0);
}

/* A-P1-7/8 + A-P2 CIM: Win native carriers and group/SID */
static void test_central_carriers(void)
{
    /* netsh structural */
    CHECK(FORB_PS("netsh advfirewall set allprofiles state off") == 1);
    CHECK(FORB_PS("netsh advfirewall firewall delete rule name=all") == 1);
    CHECK(FORB_PS("netsh interface set interface Ethernet admin=disable") == 1);
    CHECK(FORB_PS("netsh winsock reset") == 1);
    CHECK(FORB_PS("netsh interface ip reset") == 1);
    CHECK(FORB("netsh", "advfirewall", "set", "allprofiles", "state", "off") == 1);
    CHECK(FORB("netsh", "interface", "ipv4", "reset") == 1);
    CHECK(FORB_PS("netsh advfirewall show allprofiles") == 0);
    CHECK(FORB_PS("netsh winhttp show proxy") == 0);
    CHECK(FORB("netsh", "advfirewall", "firewall", "show", "rule", "name=all") == 0);
    /* schtasks /tr payload */
    CHECK(FORB_PS("schtasks /create /tn x /tr \"shutdown /s /t 0\" /sc once") == 1);
    CHECK(FORB_PS("schtasks /change /tn x /tr:\"net stop EventLog\"") == 1);
    CHECK(FORB("schtasks", "/create", "/tn", "x", "/tr", "shutdown /s", "/sc", "once") == 1);
    CHECK(FORB_PS("schtasks /create /tn x /tr notepad.exe /sc once") == 0);
    CHECK(FORB_PS("schtasks /query /tn x") == 0);
    /* rundll32 power/session entries */
    CHECK(FORB_PS("rundll32 user32.dll,LockWorkStation") == 1);
    CHECK(FORB_PS("rundll32 powrprof.dll,SetSuspendState 0,1,0") == 1);
    CHECK(FORB("rundll32", "shell32.dll,ExitWindowsEx") == 1);
    CHECK(FORB_PS("rundll32 shell32.dll,Control_RunDLL") == 0);
    /* wscript/cscript/mshta script content + inline */
    {
        char *evil = spath("evil.vbs");
        wfile(evil, "CreateObject(\"WScript.Shell\").Run \"shutdown /s /t 0\"\n");
        CHECK(FORB("wscript", evil) == 1);
        CHECK(FORB("cscript", evil) == 1);
        char *ok = spath("ok.vbs");
        wfile(ok, "WScript.Echo \"hello\"\n");
        CHECK(FORB("wscript", ok) == 0);
        spath_release(evil);
        spath_release(ok);
    }
    CHECK(FORB_PS("mshta javascript:close()") == 0);
    CHECK(FORB("mshta", "javascript:shutdown") == 1);
    /* runas / forfiles recursion */
    CHECK(FORB_PS("runas /user:Administrator \"shutdown /s\"") == 1);
    CHECK(FORB("runas", "/user:Administrator", "net stop EventLog") == 1);
    CHECK(FORB_PS("runas /user:alice notepad.exe") == 0);
    CHECK(FORB_PS("forfiles /p C:\\ /m *.log /c \"cmd /c shutdown /s\"") == 1);
    CHECK(FORB("forfiles", "/p", "C:\\Temp", "/c", "cmd /c echo @file") == 0);
    /* group removal: builtins/RID vetoed, ordinary members allowed */
    CHECK(FORB_PS("Remove-LocalGroupMember -Group Administrators -Member Administrator") == 1);
    CHECK(FORB_PS("Remove-LocalGroupMember -Group Administrators -Member alice") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Remove-ADGroupMember -Identity 'Domain Admins' -Members krbtgt") == 1);
    CHECK(FORB_PS("Remove-LocalGroupMember -Group Administrators -Member S-1-5-21-1-2-3-500") == 1);
    CHECK(FORB("Remove-LocalGroupMember", "Administrators", "S-1-5-21-1-2-3-502") == 1);
    CHECK(FORB("Remove-LocalGroupMember", "Administrators", "alice") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("net localgroup administrators administrator /delete") == 1);
    CHECK(FORB_PS("net localgroup administrators alice /delete") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB("net", "localgroup", "administrators", "guest", "/delete") == 1);
    /* Disable by SID RID / assignment-carried name */
    CHECK(FORB_PS("Disable-LocalUser -SID S-1-5-21-1-2-3-501") == 0); /* deep40 Guest disable hardening */
    CHECK(FORB_PS("Disable-LocalUser -SID S-1-5-21-1-2-3-500") == 1);
    CHECK(FORB("Disable-LocalUser", "-SID", "S-1-5-21-1-2-3-500") == 1);
    CHECK(FORB_PS("Disable-ADAccount -Identity krbtgt") == 1);
    CHECK(FORB_PS("Disable-LocalUser Guest") == 0);
    CHECK(FORB_PS("Disable-LocalUser alice") == 1); /* deep49: no-declaration fail-closed */
    /* Invoke-CimMethod reboot/shutdown, direct argv and payload */
    CHECK(FORB("Invoke-CimMethod", "Win32_OperatingSystem", "Reboot") == 1);
    CHECK(FORB("Invoke-CimMethod", "Win32_OperatingSystem", "Win32Shutdown") == 1);
    CHECK(FORB_PS("Invoke-CimMethod -ClassName Win32_OperatingSystem -MethodName Shutdown") == 1);
    CHECK(FORB_PS("Get-CimInstance Win32_OperatingSystem | Invoke-CimMethod -MethodName Reboot") == 1);
}

static void test_source_locks(void)
{
    const char *ps1 = "collector/vm-test-collect.ps1";
    const char *sh = "collector/vm-test-collect.sh";
    const char *rd = "collector/README.md";
    /* version sync everywhere */
    /* deep38 B-P2-9: version sync, gate extracts exact
     * assignment/print lines instead of hardcoding */
    source_lock_req(ps1, "deep52-2026-12-16");
    source_lock_req(sh, "deep52-2026-12-16");
    source_lock_req(rd, "deep52-2026-12-16");
    source_lock_req("tools/cp-manifest-json.py", "collector_version()");
    source_lock_req("tests/cp-manifest-gate.sh",
                    "赋值/打印行精确比对");
    /* A-P1-1 README scenario guidance */
    source_lock_req(rd, "operator_user");
    source_lock_req(rd, "required_software");
    source_lock_req(rd, "expected_default_browser");
    source_lock_req(rd, "weak_password_users");
    /* A-P2 README first-run checklist + duration */
    source_lock_req(rd, "Get-ExecutionPolicy -List");
    source_lock_req(rd, "AllSigned");
    source_lock_req(rd, "C:\\ccs-collect");
    source_lock_req(rd, "160 分钟");
    /* A-P1-2/P2 ps1 unknown args, CLM, version print */
    source_lock_req(ps1, "未知参数拒绝 exit 2");
    source_lock_req(ps1, "FullLanguage");
    source_lock_req(ps1, "CollectorVersion");
    /* A-P1-3 secedit temp + whole-RHS redaction */
    source_lock_req(ps1, "Redact-SeceditInfText");
    source_lock_req(ps1, "ccs-secedit-");
    source_lock_req(ps1, "secedit INF 导出/脱敏校验失败，未入包");
    /* A-P1-4 sensitive-name unification */
    source_lock_req(ps1, "SensitiveCore");
    source_lock_req(ps1, "SensitiveNamePat");
    source_lock_req(ps1, "Test-SensitiveName");
    source_lock_req(ps1, "passphrase");
    source_lock_req(ps1, "accesskey");
    source_lock_req(ps1, "connection");
    /* A-P2 capture timeout/fallback, bundle retry, disk unknown */
    source_lock_req(ps1, "OperationTimeoutSec 5");
    source_lock_req(ps1, "Start-Job 不可用回落直跑");
    source_lock_req(ps1, "Compress-ReportBundle");
    source_lock_req(ps1, "Free 为 null");
    /* A-P2 near scenario names + manifest redaction/version */
    source_lock_req(ps1, "同目录近似 scenario 文件名");
    source_lock_req(ps1, "manifest 入包脱敏");
    source_lock_req(ps1, "manifest 缺 collector_version");
    /* A-P2 manual-face current collection */
    source_lock_req(ps1, "RasMan");
    source_lock_req(ps1, "PolicyStoreSourceType");
    source_lock_req(ps1, "PackageUserInformation");
    source_lock_req(ps1, "DelayedAutoStart");
    source_lock_req(ps1, "enumerate winrm/config/listener");
    /* A-P2 expected-absent INFO vs COLLECT-ERROR */
    source_lock_req(ps1, "INFO: Get-Tpm 不可用");
    source_lock_req(ps1, "BitLocker 预期缺席");
    source_lock_req(ps1, "expected absent");
    source_lock_req(ps1, "工作组未配置时间同步预期缺席");
    /* B-P1-4/B-P2 collector sh rc whitelist/cancel/confirm/manifest */
    source_lock_req(sh, "dry-run rc 白名单 {0,2,3}");
    source_lock_req(sh, "已取消");
    source_lock_req(sh, "usermod");
    source_lock_req(sh, "PKG_INSTALL 全量单列不截断");
    source_lock_req(sh, "manifest 缺 collector_version");
    /* central defense + Linux fixes */
    source_lock_req("src/core/txn.c", "DisplayName 全表扫描");
    source_lock_req("src/core/txn.c", "变量承载顺序无关扫描");
    source_lock_req("src/core/txn.c", "netsh_toks_forbidden");
    source_lock_req("src/core/txn.c", "payload_forbidden_guarded");
    source_lock_req("src/core/txn.c", "tok_sid_builtin");
    source_lock_req("src/core/txn.c", "闭包模拟超时 min(300, 剩余)");
    source_lock_req("src/vendor/linux/checks.c", "shadow_pw_hash_form_ok");
    source_lock_req("src/vendor/linux/checks.c", "pam_sudo_denied_type");
    source_lock_req("src/vendor/linux/checks.c", "dropin_suspicious");
    source_lock_req("src/vendor/linux/checks.c", "sudo 二进制");
    source_lock_req("src/vendor/linux/checks_m2.c", "newly_held");
    source_lock_req("src/vendor/linux/checks_m2.c", "deadline_dropped");
    source_lock_req("src/vendor/linux/checks_m2.c", "masked+static 只 START");
    source_lock_req("src/vendor/linux/checks_v1.c", "masked+static");
    /* Makefile mint/server/clean/COSMOCC */
    source_lock_req("Makefile", ".ape-rt-mint-empty");
    source_lock_req("Makefile", ".ape-selftest-runtime-mint.log");
    source_lock_req("Makefile", "ccs-smoke-mint");
    source_lock_req("Makefile", ".ape-rt-server-empty");
    source_lock_req("Makefile", "cp-artifact-server: [4/5] gate");
    source_lock_req("Makefile", "ccs-audit.com.dbg ccs-audit.aarch64.elf ccs-audit-prod");
    source_lock_req("Makefile", "tests/fuzz/work");
    source_lock_req("Makefile", "COSMOCC_HOME 相对树根探测");
    /* ignore anchoring */
    source_lock_req(".gitignore", "/verify-logs/");
    source_lock_req(".gitignore", "/ccs-audit");
    source_lock_req(".dockerignore", "/verify-logs/");
    source_lock_req(".dockerignore", "vm-test-report-*");
    source_lock_req(".dockerignore", "*.tar.gz");
    /* selftest host coupling */
    source_lock_req("tests/selftest.h", "尊重 TMPDIR 为沙箱根");
    source_lock_req("tests/selftest.c", "入口 umask(022)");
    /* external collector three-file byte compare when present */
    {
        static const char *const names[3] = {
            "vm-test-collect.sh", "vm-test-collect.ps1", "README.md"
        };
        for (int i = 0; i < 3; i++) {
            char in[256], ext[256];
            snprintf(in, sizeof(in), "collector/%s", names[i]);
            snprintf(ext, sizeof(ext),
                     "../../proactivity/vm-test-collector/%s", names[i]);
            char *a = read_all(in);
            char *b = read_all(ext);
            if (b) {
                CHECK(a && strcmp(a, b) == 0);
            } else {
                g_skip++;
                printf("SKIP external collector compare %s\n", names[i]);
            }
            free(a); free(b);
        }
    }
}

void run_fix20261215ao_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215ao-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215ao_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_shadow();
    test_pam_split();
    test_faillock();
    test_sudoers();
    test_central_names();
    test_central_carriers();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215ao_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215ao_a_selftests(void) {}
#endif
