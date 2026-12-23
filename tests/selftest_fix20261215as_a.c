/* selftest_fix20261215as_a.c -- deep41 regression group.
 * A: pipe full-target, variable/splatting, Set-NetFirewallRule
 * + SMB/feature-enable reverse table, PS param prefix abbrev,
 * direct-argv Guest SID parity, ps1/sh redaction table,
 * Safe-ErrMsg/DC RID/INFO locks, checks_server detail locks.
 * B: systemd runtime exact mapping, autologin default.target,
 * collector redact/symlink/mixed/confirm locks, apt update
 * accounting + lists fresh, pam_succeed_if exact/step3,
 * apt_conf multi-statement, packaging suspicious/hash. */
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
int fix20261215as_a_selftest_failures(void) { return g_fail; }
int fix20261215as_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "as: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "as cfg_load\n"); exit(1); }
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

static void test_pipe(void)
{
    CHECK(FORB_PS("Get-LocalUser | Remove-LocalUser") == 1);
    CHECK(FORB_PS("Get-LocalUser -Name alice | Remove-LocalUser") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Get-LocalUser -Name Administrator | Remove-LocalUser") == 1);
    CHECK(FORB_PS("Get-ADUser -Filter * | Remove-ADUser") == 1);
    CHECK(FORB_PS("Get-ADUser -Filter \"Name -eq 'alice'\" | Remove-ADUser") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Get-LocalGroupMember Administrators | Remove-LocalGroupMember") == 1);
    CHECK(FORB_PS("Get-NetFirewallRule | Disable-NetFirewallRule") == 1);
    CHECK(FORB_PS("Get-NetFirewallRule -DisplayName 'Block SMB' | Disable-NetFirewallRule") == 0);
    CHECK(FORB_PS("Get-Service | Set-Service -StartupType Disabled") == 1);
    CHECK(FORB_PS("Get-Service Spooler | Stop-Service") == 0);
    CHECK(FORB_PS("Get-Service | Stop-Service") == 1);
    CHECK(FORB_PS("Get-ScheduledTask | Disable-ScheduledTask") == 1);
    CHECK(FORB_PS("Get-ScheduledTask -TaskName 'MyTask' | Disable-ScheduledTask") == 0);
    CHECK(FORB_PS("Get-AppxPackage | Remove-AppxPackage") == 1);
    CHECK(FORB_PS("Get-AppxPackage -Name 'Contoso.App' | Remove-AppxPackage") == 0);
    CHECK(FORB_PS("Get-LocalUser | Where-Object Name -eq 'alice' | Remove-LocalUser") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Get-LocalUser | Where-Object Name -ne 'alice' | Remove-LocalUser") == 1);
    CHECK(FORB_PS("Get-LocalUser -Name Guest | Disable-LocalUser") == 0);
    CHECK(FORB_PS("Get-Process | Stop-Process") == 1);
    CHECK(FORB_PS("$u = Get-LocalUser; Remove-LocalUser $u") == 1);
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = WinRM\n");
    CHECK(FORB_PS("Get-Service WinRM | Restart-Service") == 0);
    CHECK(FORB_PS("Get-Service WinRM | Stop-Service") == 1);
    reset_env();
}
static void test_var_splat(void)
{
    CHECK(FORB_PS("$u='Administrator'; Disable-LocalUser $u") == 1);
    CHECK(FORB_PS("$u='Guest'; Disable-LocalUser $u") == 0);
    CHECK(FORB_PS("$u='Guest'; Enable-LocalUser $u") == 1);
    CHECK(FORB_PS("$p=@{Name='Administrator'}; Remove-LocalUser @p") == 1);
    CHECK(FORB_PS("$p=@{Name='alice'}; Remove-LocalUser @p") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("$p=@{ExclusionPath='C:\\x'}; Set-MpPreference @p") == 1);
    CHECK(FORB_PS("$f='SMB1Protocol'; Disable-WindowsOptionalFeature -Online -FeatureName $f") == 0);
    CHECK(FORB_PS("$f='Microsoft-Hyper-V'; Disable-WindowsOptionalFeature -Online -FeatureName $f") == 1);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -FeatureName $f") == 1);
    CHECK(FORB_PS("$f='SMB1Protocol'; Enable-WindowsOptionalFeature -Online -FeatureName $f") == 1);
}
static void test_fw_smb_enable(void)
{
    CHECK(FORB_PS("Set-NetFirewallRule -All -Enabled False") == 1);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName * -Enabled $false") == 1);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName 'Block SMB' -Enabled False") == 0);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName 'Allow Web' -Action Allow -RemoteAddress Any") == 1);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName 'Allow Web' -Action Allow -RemoteAddress 10.0.0.0/8") == 0);
    CHECK(FORB_PS("New-NetFirewallRule -DisplayName x -Action Allow -RemoteAddress Any") == 1);
    CHECK(FORB_PS("Set-SmbServerConfiguration -EnableSMB1Protocol $true") == 1);
    CHECK(FORB_PS("Set-SmbServerConfiguration -EnableSMB1Protocol $false") == 0);
    CHECK(FORB_PS("Set-SmbClientConfiguration -RequireSecuritySignature $false") == 1);
    CHECK(FORB_PS("Set-SmbServerConfiguration -EncryptData $false") == 1);
    CHECK(FORB_PS("Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol") == 1);
    CHECK(FORB_PS("Enable-WindowsOptionalFeature -Online -FeatureName TelnetClient") == 1);
    CHECK(FORB("dism", "/Online", "/Enable-Feature",
               "/FeatureName:SMB1Protocol") == 1);
    /* deep51: dism enable-feature needs /NoRestart */
    CHECK(FORB("dism", "/Online", "/Enable-Feature",
               "/FeatureName:Microsoft-Hyper-V") == 1);
    CHECK(FORB("dism", "/Online", "/Enable-Feature",
               "/FeatureName:Microsoft-Hyper-V",
               "/NoRestart") == 0);
    CHECK(FORB_PS("Install-WindowsFeature Telnet-Server") == 1);
    CHECK(FORB_PS("Install-WindowsFeature DNS") == 1); /* deep51: NoRestart required */
    CHECK(FORB_PS("Install-WindowsFeature DNS -Restart:$false") == 0);
}
static void test_abbrev_argv(void)
{
    CHECK(FORB_PS("Set-NetFirewallProfile -En False") == 1);
    CHECK(FORB_PS("Set-MpPreference -Excl C:\\x") == 1);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -Feat SMB1Protocol") == 0);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -Feat Microsoft-Hyper-V") == 1);
    CHECK(FORB_PS("Set-LocalUser -Name alice -PasswordNeverExpires $false") == 0);
    CHECK(FORB_PS("Set-LocalUser -Name Administrator -Pass $sec") == 1);
    CHECK(FORB("Disable-LocalUser", "-Name", "S-1-5-21-1-2-3-501") == 0);
    CHECK(FORB("Disable-LocalUser", "-Name", "S-1-5-21-1-2-3-500") == 1);
    CHECK(FORB_PS("Disable-LocalUser -Name S-1-5-21-1-2-3-501") == 0);
    CHECK(FORB("Remove-LocalGroupMember", "-Group", "Administrators",
               "-Member", "alice") == 1); /* deep49 no-decl */
    CHECK(FORB("Remove-LocalGroupMember", "-Group", "Administrators",
               "-Member", "Administrator") == 1);
}
static void test_systemd_map(void)
{
    CHECK(eng_systemd_unitfile_state("enabled") == 1);
    CHECK(eng_systemd_unitfile_state("enabled-runtime") == 5);
    CHECK(eng_systemd_unitfile_state("masked") == 3);
    CHECK(eng_systemd_unitfile_state("masked-runtime") == 4); /* deep48 */
    CHECK(eng_systemd_unitfile_state("linked-runtime") == 5);
    CHECK(eng_systemd_unitfile_state("transient") == 0);
    CHECK(eng_systemd_unitfile_state("static") == 2);
    CHECK(eng_systemd_unitfile_state("disabled") == 0);
    CHECK(eng_systemd_unitfile_state("not-found") == -1);
    CHECK(eng_systemd_unitfile_state("") == -1);
    CHECK(eng_systemd_active_state("active") == 1);
    CHECK(eng_systemd_active_state("inactive") == 0);
    CHECK(eng_systemd_active_state("failed") == 0);
    CHECK(eng_systemd_active_state("bogus") == -1);
}
static void test_pam_succeed(void)
{
    /* shell exact string: /bin/sh is not /bin/bash */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_succeed_if.so shell = /bin/sh\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_succeed_if.so shell = /bin/bash\n"
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    reset_env();
}
static void test_locks(void)
{
    /* ps1/sh redaction table */
    lock_req("collector/vm-test-collect.ps1", "Proxy-)?Authorization");
    lock_req("collector/vm-test-collect.ps1", "plink|pscp|psftp");
    lock_req("collector/vm-test-collect.ps1", "auth|pin|otp|mfa|totp");
    lock_req("collector/vm-test-collect.sh", "Proxy-)?Authorization");
    lock_req("collector/vm-test-collect.sh", "plink|pscp|psftp");
    lock_req("collector/vm-test-collect.sh", "auth|pin|otp|mfa|totp");
    lock_req("collector/vm-test-collect.sh", "redact_inplace");
    lock_req("collector/vm-test-collect.sh", "SYMLINK_ARTIFACT");
    lock_req("collector/vm-test-collect.sh", "SCENARIO_EXEC");
    lock_req("collector/vm-test-collect.sh", "[dry-run]");
    lock_req("collector/vm-test-collect.sh", "deep53-2026-12-22");
    lock_req("collector/vm-test-collect.ps1", "deep53-2026-12-22");
    lock_req("collector/README.md", "deep41 收集口径补充");
    lock_req("collector/README.md", "53 项");
    /* ps1 Safe-ErrMsg / DC RID / INFO */
    lock_req("collector/vm-test-collect.ps1", "Cloneable Domain Controllers");
    lock_req("collector/vm-test-collect.ps1", "Get-HotFix");
    /* linux */
    lock_req("src/vendor/linux/checks.c", "default_target_graphical");
    lock_req("src/vendor/linux/checks.h", "ccs_lightdm_conf_files");
    lock_req("src/engine/posix.c", "eng_apt_lists_fresh");
    lock_req("src/engine/posix.c", "eng_apt_update_last_error");
    lock_absent("src/vendor/linux/checks_m2.c", "apt_lists_fresh_m2");
    lock_req("src/vendor/linux/checks_v1.c", "AllowWeakRepositories");
    lock_req("src/vendor/linux/checks.c", "sudoers_fingerprint");
    /* windows detail */
    lock_req("src/vendor/windows/checks_server.c", "wrong-type:");
    lock_req("src/vendor/windows/checks_server.c", "role_svc_detail");
    /* packaging */
    lock_req(".dockerignore", "/tools/cosmocc/*");
    lock_absent(".dockerignore", "//tools");
    lock_req("tools/cp-manifest-json.py", "control");
    lock_req("tools/build-input-hash.py", "tools/cosmocc");
    lock_req("tools/build-input-hash.py", ".yaml");
    lock_req("src/main.c", "control characters");
    lock_req("tests/cp-manifest-gate.sh", "sub/x.conf");
}
void run_fix20261215as_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215as-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215as_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_pipe();
    test_var_splat();
    test_fw_smb_enable();
    test_abbrev_argv();
    test_systemd_map();
    test_pam_succeed();
    test_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215as_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215as_a_selftests(void) {}
#endif
