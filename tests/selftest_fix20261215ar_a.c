/* selftest_fix20261215ar_a.c -- deep40 regression group.
 * A: ps1 residual no-raw + caller re-redact locks, browser
 * norm both directions, account cmdlets both carriers,
 * required_services multiword DisplayName raw scan,
 * dism/optional-feature per-feature, own-zip exclusion,
 * Cookie/Authorization any-scheme/XML comment redaction.
 * B: update-before-simulate locks, runtime convergence,
 * pam_time negated fields, pam_listfile fnmatch/err=fail,
 * rootpw root faillock, env split-string separated/
 * watch/script/preload vars, collector sha-bind/symlink. */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks_win_b.h"
static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;
int fix20261215ar_a_selftest_failures(void) { return g_fail; }
int fix20261215ar_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "ar: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "ar cfg_load\n"); exit(1); }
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
           "root:$6$salt$hash:19000:7:99999:7:::\n"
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
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
    mkdir_p("/tmp", 0755);
    {
        char *h = str_fmt("%s/home/alice", g_vroot);
        mkdir_p(h, 0755); free(h);
        h = str_fmt("%s/home/bob", g_vroot);
        mkdir_p(h, 0755); free(h);
        h = str_fmt("%s/root", g_vroot);
        mkdir_p(h, 0755); free(h);
    }
}
static char *read_all(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *big = NULL; size_t cap = 0, len = 0, n;
    char buf[8192];
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (len + n + 1 > cap) { cap = (len + n + 1) * 2; big = realloc(big, cap); }
        memcpy(big + len, buf, n); len += n; big[len] = '\0';
    }
    fclose(f);
    if (!big) big = xstrdup("");
    return big;
}
static void lock_req(const char *file, const char *needle)
{
    char *big = read_all(file);
    if (big && strstr(big, needle)) {
        g_pass++; printf("PASS lock %s %s\n", file, needle);
    } else {
        g_fail++; printf("FAIL lock %s missing %s\n", file, needle);
    }
    free(big);
}
static void lock_absent(const char *file, const char *needle)
{
    char *big = read_all(file);
    if (big && !strstr(big, needle)) {
        g_pass++; printf("PASS lock-absent %s %s\n", file, needle);
    } else {
        g_fail++; printf("FAIL lock-absent %s has %s\n", file, needle);
    }
    free(big);
}
#define FORB(...) txn_step_forbidden((const char *const[]){__VA_ARGS__, NULL})
#define FORB_PS(s) FORB("powershell", "-Command", s)
#define FORB_SH(s) FORB("bash", "-c", s)

static void test_browser(void)
{
    CHECK(win_b_browser_match("ChromeHTML", "chrome") == 1);
    CHECK(win_b_browser_match("chrome", "ChromeHTML") == 1);
    CHECK(win_b_browser_match("MSEdgeHTM", "edge") == 1);
    CHECK(win_b_browser_match("FirefoxURL", "Mozilla Firefox") == 1);
    CHECK(win_b_browser_match("ChromeHTML", "edge") == 0);
    CHECK(win_b_browser_match("BraveHTML", "brave") == 1);
    CHECK(win_b_browser_match("OperaStable", "opera") == 1);
}
static void test_acct_cmdlets(void)
{
    /* payload carrier */
    CHECK(FORB_PS("Remove-LocalUser -Name Administrator") == 1);
    CHECK(FORB_PS("Remove-LocalUser -Name alice") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Disable-LocalUser -Name Administrator") == 1);
    CHECK(FORB_PS("Disable-LocalUser -Name Guest") == 0);
    CHECK(FORB_PS("Enable-LocalUser -Name Guest") == 1);
    CHECK(FORB_PS("Enable-ADAccount -Identity Guest") == 1);
    CHECK(FORB_PS("Disable-ADAccount -Identity krbtgt") == 1);
    CHECK(FORB_PS("Disable-ADAccount -Identity S-1-5-21-1-2-3-501") == 0);
    CHECK(FORB_PS("Set-LocalUser -Name Administrator -Password $sec") == 1);
    CHECK(FORB_PS("Set-LocalUser -Name alice -PasswordNeverExpires $false") == 0);
    CHECK(FORB_PS("Set-ADAccountPassword -Identity Administrator -Reset") == 1);
    CHECK(FORB_PS("Add-LocalGroupMember -Group Administrators -Member Guest") == 1);
    CHECK(FORB_PS("Add-LocalGroupMember -Group Administrators -Member alice") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Remove-ADGroupMember -Identity 'Domain Admins' -Members Administrator") == 1);
    CHECK(FORB_PS("Remove-LocalGroup -Name Administrators") == 1);
    CHECK(FORB_PS("New-LocalUser -Name Guest -Password $sec") == 1);
    CHECK(FORB_PS("New-LocalUser -Name carol -Password $sec") == 1); /* deep49: no-declaration fail-closed */
    /* direct argv carrier */
    CHECK(FORB("Remove-LocalUser", "-Name", "Administrator") == 1);
    CHECK(FORB("Disable-ADAccount", "-Identity", "krbtgt") == 1);
    CHECK(FORB("Enable-LocalUser", "-Name", "Guest") == 1);
    CHECK(FORB("Add-ADGroupMember", "-Identity", "Domain Admins",
               "-Members", "Guest") == 1);
    CHECK(FORB("Set-LocalUser", "-Name", "alice",
               "-PasswordNeverExpires", "$false") == 0);
}
static void test_required_multiword(void)
{
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = WinRM, W3SVC\n");
    CHECK(FORB_PS("Stop-Service 'Windows Remote Management'") == 1);
    CHECK(FORB_PS("Stop-Service 'Windows Remote Management (WS-Management)'") == 1);
    CHECK(FORB("Stop-Service", "Windows Remote Management") == 1);
    CHECK(FORB_PS("Stop-Service 'World Wide Web Publishing Service'") == 1);
    CHECK(FORB_PS("Restart-Service 'Windows Remote Management'") == 0);
    CHECK(FORB_PS("Stop-Service Spooler") == 0);
    /* declaration written as DisplayName protects Name form */
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = \"Windows Remote Management\"\n");
    CHECK(FORB_PS("Stop-Service WinRM") == 1);
    reset_env();
}
static void test_features(void)
{
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol") == 0);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol,Microsoft-Hyper-V") == 1);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol Microsoft-Hyper-V") == 1);
    CHECK(FORB("dism", "/Online", "/Disable-Feature",
               "/FeatureName:SMB1Protocol",
               "/FeatureName:Microsoft-Hyper-V") == 1);
    CHECK(FORB("dism", "/Online", "/Disable-Feature",
               "/FeatureName:SMB1Protocol,TelnetClient") == 1); /* deep52 */
    CHECK(FORB("dism", "/Online", "/Remove-Package",
               "/PackageName:SMB1Protocol",
               "/PackageName:Some-Package") == 1);
    CHECK(FORB_PS("Set-MpPreference -MAPSReporting Disabled") == 1);
    CHECK(FORB_PS("Set-MpPreference -SubmitSamplesConsent NeverSend") == 1);
    CHECK(FORB_PS("Set-MpPreference -EnableControlledFolderAccess AuditMode") == 1);
}
static void test_env_watch_script(void)
{
    CHECK(FORB("env", "--split-string", "systemctl isolate rescue.target") == 1);
    CHECK(FORB("env", "--split-string=systemctl isolate rescue.target") == 1);
    CHECK(FORB("env", "-iS", "reboot") == 1);
    CHECK(FORB("env", "--split-string", "echo hi") == 0);
    CHECK(FORB_SH("env -S reboot") == 1);
    CHECK(FORB("watch", "systemctl isolate rescue.target") == 1);
    CHECK(FORB("watch", "-n", "1", "systemctl", "isolate", "rescue.target") == 1);
    CHECK(FORB("watch", "date") == 0);
    CHECK(FORB("script", "-c", "reboot", "/dev/null") == 1);
    CHECK(FORB("script", "--command=reboot") == 1);
    CHECK(FORB("env", "LD_PRELOAD=/tmp/x.so", "id") == 1);
    CHECK(FORB("env", "BASH_ENV=/tmp/x", "bash") == 1);
    CHECK(FORB("systemd-run", "--setenv=LD_AUDIT=/tmp/x.so", "id") == 1);
    CHECK(FORB("env", "FOO=bar", "id") == 0);
}
static void test_pam(void)
{
    /* pam_time negated user field: !alice applies to bob */
    reset_env();
    vwfile("/etc/security/time.conf", "login;tty*;!alice;!Al0000-2359\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_time.so\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    /* alice exempt, bob denied by time; usable via alice */
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* now negate bob instead: alice denied, bob not admin-sudo
       (wheel) -- usable may still pass via bob/wheel; use
       exclude bob to isolate alice denial */
    vwfile("/etc/security/time.conf", "login;tty*;!bob;!Al0000-2359\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    /* pam_listfile fnmatch deny * */
    reset_env();
    vwfile("/etc/security/denyusers", "*\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_listfile.so item=user sense=deny file=/etc/security/denyusers\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    /* err=fail with missing file denies */
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_listfile.so item=user sense=allow file=/etc/security/missing err=fail\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* succeed_if colon OR + use_uid + shell/home */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_succeed_if.so use_uid uid = 0:uid >= 1000\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_succeed_if.so shell = /bin/bash home = /home/alice\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    reset_env();
}
static void test_rootpw_faillock(void)
{
    reset_env();
    /* rootpw sudo, alice PASSWD grant; root faillock tally
       with even_deny_root -> root pw path unusable */
    vwfile("/etc/sudoers",
           "Defaults rootpw\n"
           "alice ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth deny=3 even_deny_root\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    {
        char *d = str_fmt("%s/var/run/faillock", g_vroot);
        mkdir_p(d, 0755); free(d);
        char tally[72 * 3];
        memset(tally, 1, sizeof(tally));
        char *p = str_fmt("%s/var/run/faillock/root", g_vroot);
        FILE *f = fopen(p, "wb");
        if (f) { fwrite(tally, 1, sizeof(tally), f); fclose(f); }
        free(p);
    }
    /* alice login denied? faillock tally only root; alice
       usable requires rootpw root not locked -> 0.
       root direct login also faillock-locked. */
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
}
static void test_locks(void)
{
    lock_req("collector/vm-test-collect.ps1", "Safe-ErrMsg");
    lock_absent("collector/vm-test-collect.ps1", "Min(60, $rl.Length)");
    lock_req("collector/vm-test-collect.ps1", "vm-test-report-.*\\.zip");
    lock_req("collector/vm-test-collect.ps1", "(?:Set-)?Cookie");
    lock_req("collector/vm-test-collect.ps1", "Authorization\\s*:\\s*[A-Za-z]");
    lock_req("collector/vm-test-collect.ps1", "<!--");
    lock_req("collector/vm-test-collect.sh", "(?:Set-)?Cookie");
    lock_req("collector/vm-test-collect.sh", "DRYRUN_ARTIFACT_SHA");
    lock_req("collector/vm-test-collect.sh", "SYMLINK_INPUT");
    lock_req("collector/vm-test-collect.ps1", "状态未知/不存在，收集器不拉起 WinRM");
    lock_req("collector/vm-test-collect.ps1", "仅警告，不计收集错误");
    lock_req("collector/vm-test-collect.ps1", "SecureBoot 已禁用");
    lock_req("collector/vm-test-collect.ps1", "媒体扫描未扫根");
    lock_req("collector/vm-test-collect.ps1", "Cleanup-SensitiveTemp\n    $script:Completed");
    lock_req("collector/vm-test-collect.ps1", "Protected Users");
    lock_req("src/engine/winutil.c", "enabled-runtime");
    lock_req("src/engine/winutil.c", "masked-runtime is not persistent");
    lock_req("src/engine/posix.c", "eng_apt_update_once");
    lock_req("src/core/txn.c", "update before simulate");
    lock_req("src/vendor/linux/checks_m2.c", "eng_apt_update_once();");
    lock_req("collector/README.md", "deep40 收集口径补充");
    lock_req(".gitignore", "/tools/cosmocc/*");
    lock_req("tools/build-input-hash.py", "anchor walk to repo root");
}
void run_fix20261215ar_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215ar-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215ar_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_browser();
    test_acct_cmdlets();
    test_required_multiword();
    test_features();
    test_env_watch_script();
    test_pam();
    test_rootpw_faillock();
    test_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215ar_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215ar_a_selftests(void) {}
#endif
