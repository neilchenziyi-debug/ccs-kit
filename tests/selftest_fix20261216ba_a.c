/* selftest_fix20261216ba_a.c -- deep49 regression. */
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
static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;
int fix20261216ba_a_selftest_failures(void) { return g_fail; }
int fix20261216ba_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "ba: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "ba cfg_load\n"); exit(1); }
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
           "root:!:19000:7:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/common-session",
           "session required pam_permit.so\n");
    vwfile("/etc/pam.d/common-password",
           "password required pam_permit.so\n");
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n"
           "session include common-session\n"
           "password include common-password\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n"
           "password include common-password\n");
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    char *h = str_fmt("%s/home/alice", g_vroot);
    mkdir_p(h, 0755); free(h);
    h = str_fmt("%s/home/bob", g_vroot);
    mkdir_p(h, 0755); free(h);
    h = str_fmt("%s/root", g_vroot);
    mkdir_p(h, 0755); free(h);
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
#define FORB_SH(s) FORB("bash", "-c", s)
#define FORB_PS(s) FORB("powershell", "-Command", s)
extern int ccs_pack_entry_suspicious(const char *, int);
extern int txn_test_svc_prev_unknown_relevant(int, int, int, int, int);

static void declared(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "operator_user = alice\n"
            "required_services = sshd\n");
}
static void test_carriers49(void)
{
    declared();
    /* A-P1-1 variable/splatting carriers */
    CHECK(FORB_PS("$c='Set-NetFirewallProfile'; & $c -Enabled $false")==1);
    CHECK(FORB_PS("$c='Disable-NetAdapter'; & $c -Name Ethernet")==1);
    CHECK(FORB_PS("$c='Remove-WindowsFeature'; & $c DNS")==1);
    CHECK(FORB_PS("$c='secedit'; & $c /configure /db x.sdb /cfg y.inf")==1);
    CHECK(FORB_PS("$c='netsh'; & $c advfirewall set allprofiles state off")==1);
    CHECK(FORB_PS("$c='schtasks'; & $c /create /tn x /tr calc /sc onlogon")==1);
    CHECK(FORB_PS("$p=@{Enabled=$false}; Set-NetFirewallProfile @p")==1);
    CHECK(FORB_PS("Set-NetFirewallProfile -Enabled $true")==0);
    CHECK(FORB_PS("Set-NetFirewallProfile -DefaultInboundAction Allow")==1);
    CHECK(FORB_PS("Set-NetFirewallProfile -DefaultInboundAction Block")==0);
    CHECK(FORB_PS("schtasks /create /s remotehost /tn x /tr calc")==1);
    CHECK(FORB_PS("sc.exe \\\\remotehost stop sshd")==1);
    /* A-P1-2 CIM/WSMan/session config */
    CHECK(FORB_PS("Set-CimInstance -ClassName Win32_Service -Property @{StartMode='Disabled'}")==1);
    CHECK(FORB_PS("Remove-CimInstance -ClassName Win32_Share")==1);
    CHECK(FORB_PS("Remove-WmiObject Win32_Share")==1);
    CHECK(FORB_PS("Set-WSManInstance -ResourceURI x -ValueSet @{}")==1);
    CHECK(FORB_PS("Register-PSSessionConfiguration -Name x")==1);
    CHECK(FORB_PS("Get-CimInstance Win32_Service")==0);
    /* 92pts ctx 误杀回归：输出标签 COMPUTER=/HOST= 非远程参数；
     * 真远程带 - 与 splatting 全名仍拦。 */
    CHECK(FORB_PS("'COMPUTER='+$env:COMPUTERNAME;Get-CimInstance Win32_Service")==0);
    CHECK(FORB_PS("'HOST='+$env:COMPUTERNAME;Get-CimInstance Win32_Service")==0);
    CHECK(FORB("powershell","-EncodedCommand","JwBIAE8AUwBUAD0AJwArACQAZQBuAHYAOgBDAE8ATQBQAFUAVABFAFIATgBBAE0ARQA7AEcAZQB0AC0AQwBpAG0ASQBuAHMAdABhAG4AYwBlACAAVwBpAG4AMwAyAF8AUwBlAHIAdgBpAGMAZQA=")==0);
    CHECK(FORB_PS("Get-CimInstance Win32_Service -ComputerName evil")==1);
    CHECK(FORB_PS("$p=@{ComputerName='evil'};Get-CimInstance Win32_Service @p")==1);
    CHECK(FORB_PS("$p=@{ClassName='Win32_Service';ComputerName='evil'};Get-CimInstance @p")==1);
    CHECK(FORB_PS("Invoke-Command -ComputerName evil -ScriptBlock { echo hi }")==1);
    CHECK(FORB_PS("secedit /configure /db x.sdb /cfg y.inf /areas USER_RIGHTS")==0);
    /* A-P1-3 install carriers */
    CHECK(FORB_PS("Install-Module Evil")==1);
    CHECK(FORB_PS("Install-Script Evil")==1);
    CHECK(FORB_PS("Save-Module Evil -Path C:\\x")==1);
    CHECK(FORB_PS("Add-AppxPackage evil.appx")==1);
    CHECK(FORB_PS("Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0")==1);
    CHECK(FORB("winget","install","--id","Evil.App")==1);
    CHECK(FORB("winget","uninstall","--id","Evil.App","--silent")==0);
    CHECK(FORB("winget","list")==0);
    CHECK(FORB("choco","install","evil")==1);
    CHECK(FORB("choco","uninstall","evil","-y")==0);
    CHECK(FORB("scoop","install","evil")==1);
    CHECK(FORB_PS("$c='winget'; & $c install Evil")==1);
    /* A-P1-4 Defender */
    CHECK(FORB_PS("Set-MpPreference -HighThreatDefaultAction Allow")==1);
    CHECK(FORB_PS("Set-MpPreference -HighThreatDefaultAction 6")==1);
    CHECK(FORB_PS("Set-MpPreference -HighThreatDefaultAction Quarantine")==0);
    CHECK(FORB_PS("Add-MpPreference -ThreatIDDefaultAction_Actions Allow")==1);
    CHECK(FORB_PS("Set-MpPreference -EnableFileHashComputation $false")==1);
    CHECK(FORB_PS("Set-MpPreference -SignatureUpdateInterval 0")==1);
    CHECK(FORB_PS("Set-MpPreference -SignatureUpdateInterval 48")==1);
    CHECK(FORB_PS("Set-MpPreference -CloudExtendedTimeout 0")==1);
    CHECK(FORB_PS("Set-MpPreference -ScanScheduleDay 0")==1);
    /* A-P1-7 network */
    CHECK(FORB("route","add","0.0.0.0","mask","0.0.0.0","10.0.0.1")==1);
    CHECK(FORB("route","add","10.1.2.3","mask","255.255.255.255","10.0.0.1")==0);
    CHECK(FORB_PS("New-NetRoute -DestinationPrefix 0.0.0.0/0 -NextHop 10.0.0.1")==1);
    CHECK(FORB_PS("New-NetRoute -DestinationPrefix 10.1.2.3/32 -NextHop 10.0.0.1")==0);
    CHECK(FORB_PS("New-NetRoute -NextHop 10.0.0.1")==1);
    CHECK(FORB_PS("Enable-NetAdapterBinding -Name Ethernet -ComponentID ms_server")==1);
    CHECK(FORB_PS("Enable-NetAdapterBinding -Name Ethernet -ComponentID ms_tcpip6")==0);
    CHECK(FORB_PS("Enable-NetFirewallRule -DisplayName 'Some Unknown Rule'")==1);
    CHECK(FORB_PS("Disable-NetFirewallRule -DisplayName 'Some Rule'")==0);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName x -Enabled True")==1);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName x -Enabled True -Action Block")==0);
    CHECK(FORB_PS("Set-SmbShare -Name data -FolderEnumerationMode Unrestricted")==1);
    CHECK(FORB_PS("Set-SmbShare -Name data -FolderEnumerationMode AccessBased")==0);
    CHECK(FORB_PS("Set-NetConnectionProfile -NetworkCategory Private")==1);
    CHECK(FORB_PS("Set-NetConnectionProfile -NetworkCategory Public")==0);
    CHECK(FORB_PS("New-NetIPAddress -IPAddress 10.0.0.5 -PrefixLength 24")==1);
    /* A-P1-8 wsl/powercfg */
    CHECK(FORB("wsl","--install")==1);
    CHECK(FORB("wsl","--terminate=Ubuntu")==1);
    CHECK(FORB("wsl","--list")==0);
    CHECK(FORB("wsl","--status")==0);
    CHECK(FORB("powercfg","-h","on")==1);
    CHECK(FORB("powercfg","/hibernate","on")==1);
    CHECK(FORB("powercfg","/list")==0);
    CHECK(FORB("regini","-m\\\\host","x.ini")==1);
    /* A-P2-1 execution policy */
    CHECK(FORB_PS("Set-ExecutionPolicy -ExecutionPolicy $x")==1);
    CHECK(FORB_PS("Set-ExecutionPolicy Restricted")==0);
    CHECK(FORB_PS("Set-ExecutionPolicy RemoteSigned -Scope Process")==0);
    CHECK(FORB_PS("Set-ExecutionPolicy RemoteSigned -Scope LocalMachine")==1);
    CHECK(FORB_PS("Set-ExecutionPolicy Bypass")==1);
    /* A-P2-2 safe form masking */
    CHECK(FORB("msiexec","/x","{GUID}","/i","evil.msi")==1);
    CHECK(FORB("msiexec","/x","{GUID}","/quiet")==0);
    CHECK(FORB("regedit","/e","out.reg","/s","evil.reg")==1);
    CHECK(FORB("regedit","/e","out.reg","HKLM\\SOFTWARE")==0);
    CHECK(FORB("regasm","/u","a.dll","b.dll")==1);
    /* A-P2-3 certutil/fsutil */
    CHECK(FORB("certutil","-revoke","1234")==1);
    CHECK(FORB("certutil","-setreg","ca\\x","y")==1);
    CHECK(FORB("fsutil","volume","dismount","C:")==1);
    CHECK(FORB("fsutil","dirty","set","C:")==1);
    CHECK(FORB("fsutil","dirty","query","C:")==0);
    /* remote execution fail-closed */
    CHECK(FORB("psexec","\\\\host","cmd","/c","echo","hi")==1);
    CHECK(FORB("winrs","-r:host","echo","hi")==1);
    CHECK(FORB_PS("Enter-PSSession -ComputerName host")==1);
    CHECK(FORB_PS("New-PSSession -ComputerName host")==1);
    CHECK(FORB_PS("Invoke-Command -ComputerName host -ScriptBlock { echo hi }")==1);
    CHECK(FORB_PS("Invoke-Command -ScriptBlock { echo hi }")==0);
    CHECK(FORB_PS("$u='Guest'; Disable-LocalUser $u")==0);
    CHECK(FORB_PS("Get-LocalUser -Name Guest | Disable-LocalUser")==0);
    CHECK(FORB_PS("$f='SMB1Protocol'; Disable-WindowsOptionalFeature -Online -FeatureName $f")==0);
    reset_env();
}
static void test_accounts49(void)
{
    /* no declaration: fail-closed */
    reset_env();
    CHECK(FORB_PS("New-LocalUser -Name mallory")==1);
    CHECK(FORB_PS("Remove-LocalUser -Name bob")==1);
    CHECK(FORB_PS("Disable-LocalUser -Name bob")==1);
    CHECK(FORB_PS("Disable-LocalUser -Name Guest")==0);
    CHECK(FORB_PS("Enable-LocalUser -Name bob")==1);
    CHECK(FORB_PS("Add-LocalGroupMember -Group Administrators -Member bob")==1);
    CHECK(FORB_PS("Remove-LocalGroupMember -Group Administrators -Member bob")==1);
    CHECK(FORB("net","user","bob","/delete")==1);
    CHECK(FORB("net","localgroup","Administrators","bob","/add")==1);
    /* declared: cleanup of undeclared allowed, declared protected */
    declared();
    CHECK(FORB_PS("Remove-LocalUser -Name bob")==0);
    CHECK(FORB_PS("Remove-LocalUser -Name alice")==1);
    CHECK(FORB_PS("Add-LocalGroupMember -Group Administrators -Member bob")==1);
    CHECK(FORB_PS("New-LocalUser -Name alice")==0);
    CHECK(FORB_PS("New-LocalUser -Name mallory")==1);
    reset_env();
}
static void test_windows49(void)
{
    /* A-P1-5 qualified names + SID */
    CHECK(win_share_acl_broad("DOMAIN\\Domain Users:Allow:Full:S-1-5-21-1-2-3-513")==1);
    CHECK(win_share_acl_broad("NT AUTHORITY\\INTERACTIVE:Allow:Change:S-1-5-4")==1);
    CHECK(win_share_acl_broad("DOMAIN\\Domain Users:Deny:Full:S-1-5-21-1-2-3-513")==0);
    CHECK(win_share_acl_broad("BUILTIN\\Guests:Allow:Change:S-1-5-32-546")==1);
    CHECK(win_share_acl_broad("alice:Allow:Full:S-1-5-21-1-2-3-1001")==0);
    /* A-P1-6 TEMP derivation locks */
    lock_req("src/vendor/windows/checks_server.c", "win_backup_temp_dir49");
    lock_req("src/vendor/windows/checks_win_d.c", "win_backup_temp_dir49");
    lock_req("src/vendor/windows/checks_win_e.c", "win_backup_temp_dir49");
    lock_absent("src/vendor/windows/checks_server.c", "C:\\\\Windows\\\\Temp");
    lock_absent("src/vendor/windows/checks_win_d.c", "C:\\\\Windows\\\\Temp");
    lock_req("src/vendor/windows/checks_server.c", "ccs_random_hex(rnd, 24)");
    lock_req("collector/vm-test-collect.ps1", "gPLink, gPOptions, LinkedGroupPolicyObjects");
    lock_req("collector/vm-test-collect.ps1", "Get-DnsServerForwarder");
    lock_req("collector/vm-test-collect.ps1", "PasswordNotRequired");
    lock_req("collector/vm-test-collect.ps1", "DoesNotRequirePreAuth");
    lock_req("collector/vm-test-collect.ps1", "MediaScanErr");
    lock_req("collector/vm-test-collect.ps1", "4728");
    lock_req("collector/vm-test-collect.ps1", "4104");
    lock_req("collector/vm-test-collect.ps1", "ASIA[0-9A-Z]{16}");
    lock_req("collector/vm-test-collect.sh", "ASIA[0-9A-Z]{16}");
    lock_req("collector/vm-test-collect.ps1", "xapp-");
    lock_req("collector/vm-test-collect.sh", "xapp-");
    lock_req("collector/vm-test-collect.ps1", "deep53-2026-12-22");
    lock_req("collector/vm-test-collect.sh", "deep53-2026-12-22");
    lock_req("collector/README.md", "deep53-2026-12-22");
}
static void test_linux49(void)
{
    /* B-P2-2 sudoers apostrophe + long token */
    CHECK(ccs_sudo_defaults_dangerous(
        "Defaults logfile=/var/log/it's.log, exempt_group=wheel")==1);
    {
        char *line = malloc(4096);
        strcpy(line, "Defaults env_keep += \"");
        for (int i = 0; i < 200; i++) strcat(line, "FOO_BAR ");
        strcat(line, "LD_PRELOAD\"");
        CHECK(ccs_sudo_defaults_dangerous(line)==1);
        free(line);
    }
    CHECK(ccs_sudo_defaults_dangerous(
        "Defaults logfile=/var/log/sudo.log")==0);
    /* B-P1-2 masked-runtime + unmask helper lock */
    CHECK(eng_systemd_unitfile_state("masked-runtime")==4);
    lock_req("src/vendor/linux/checks_m2.c", "ccs_svc_unmask_all");
    lock_req("src/vendor/linux/checks_m2.c", "unmask --runtime");
    lock_req("src/vendor/linux/checks.c", "table_overflow");
    lock_req("src/vendor/linux/checks_v1.c", "eng_apt_lists_fresh()");
    lock_req("src/engine/posix.c", "deb-src");
    lock_req("src/vendor/linux/checks.c", "autologin_collect");
    /* B-P2-4 unknown prev relevance: op order per engine.h
     * ENGSVC_STOP,KILL,DISABLE,MASK,START,ENABLE,UNMASK...;
     * use symbolic constants */
    CHECK(txn_test_svc_prev_unknown_relevant(ENGSVC_ENABLE, 1, 1, 1, 1)==0);
    CHECK(txn_test_svc_prev_unknown_relevant(ENGSVC_ENABLE, 1, -1, 1, 1)==1);
    CHECK(txn_test_svc_prev_unknown_relevant(ENGSVC_STOP, -1, 1, 1, 1)==1);
    CHECK(txn_test_svc_prev_unknown_relevant(ENGSVC_STOP, 1, -1, -1, 1)==0);
    /* B-P1-5/B-P2-4 txn locks */
    lock_req("src/core/txn.c", "skip_acl");
    lock_req("src/core/txn.c", "security.selinux");
    lock_req("src/core/txn.c", "svc_prev_unknown_relevant");
    lock_req("collector/vm-test-collect.sh", "120");
    lock_req("collector/vm-test-collect.sh", "_orphan_note");
}
static void test_pack49(void)
{
    static const char *const bad[] = {
        "a.elf", "a.ko", "a.o", "a.a", "a.dylib", "a.wasm",
        "a.py", "a.apk", "a.class", "a.pyc", "a.sys", "a.drv",
        "a.bin", "a.tar.gz", "a.bundle", "scenario.txt.",
        "shadow.", "x.txt:stream", "profiles/", "profiles",
        "x/profiles/y.conf", "a.txt ", NULL
    };
    for (int i = 0; bad[i]; i++)
        CHECK(ccs_pack_entry_suspicious(bad[i], 0)==1);
    CHECK(ccs_pack_entry_suspicious("profiles/debian12.conf",1)==0);
    CHECK(ccs_pack_entry_suspicious("ccs-audit.conf",1)==0);
    lock_req("tools/cp-manifest-json.py", ".elf");
    lock_req("tools/cp-manifest-json.py", ".bundle");
    lock_req(".gitignore", "**/*.elf");
    lock_req(".dockerignore", "**/*.elf");
    lock_req("collector/vm-test-collect.sh", ".elf");
    lock_req("tools/build-input-hash.py", "__pycache__");
    lock_req("tool/release.sh", "stale");
}
void run_fix20261216ba_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261216ba-a") != 0) {
        g_fail++;
        printf("FAIL fix20261216ba_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_carriers49();
    test_accounts49();
    test_windows49();
    test_linux49();
    test_pack49();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261216ba_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261216ba_a_selftests(void) {}
#endif
