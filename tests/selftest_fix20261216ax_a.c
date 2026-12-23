/* selftest_fix20261216ax_a.c -- deep46 regression.
 * A: scenario linkage, service/persistence creation,
 * registry string weakening, schtasks periodic, central
 * weakening families, root/top destruction, share $.
 * B: manifest append retry, link owner manifest,
 * system target/slice, collector stale/partial/redact. */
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
int fix20261216ax_a_selftest_failures(void) { return g_fail; }
int fix20261216ax_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "ax: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "ax cfg_load\n"); exit(1); }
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
#define FORB(...) txn_step_forbidden((const char *const[]){__VA_ARGS__, NULL})
#define FORB_SH(s) FORB("bash", "-c", s)
#define FORB_PS(s) FORB("powershell", "-Command", s)

static void test_scenario_linkage(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "operator_user = alice\nrequired_services = sshd, WinRM\n");
    CHECK(FORB("Remove-LocalUser","-Name","alice")==1);
    CHECK(FORB("Disable-LocalUser","-Name","alice")==1);
    CHECK(FORB("Remove-LocalGroupMember","-Group","Administrators","-Member","alice")==1);
    CHECK(FORB("net","user","alice","/active:no")==1);
    CHECK(FORB("net","user","alice","/delete")==1);
    CHECK(FORB("net","localgroup","Administrators","alice","/delete")==1);
    CHECK(FORB("Disable-ADAccount","-Identity","alice")==1);
    CHECK(FORB("Remove-ADUser","-Identity","alice")==1);
    CHECK(FORB("Add-LocalGroupMember","-Group","Administrators","-Member","mallory")==1);
    CHECK(FORB("Add-ADGroupMember","-Identity","Domain Admins","-Members","mallory")==1);
    CHECK(FORB("Add-LocalGroupMember","-Group","Administrators","-Member","alice")==0);
    CHECK(FORB("net","localgroup","Administrators","mallory","/add")==1);
    CHECK(FORB("net","group","Domain Admins","mallory","/add")==1);
    CHECK(FORB_PS("Remove-LocalUser alice")==1);
    CHECK(FORB_PS("Add-LocalGroupMember Administrators mallory")==1);
    CHECK(FORB("dsmod","user","CN=alice,DC=x","-disabled","yes")==1);
    CHECK(FORB("dsmod","group","CN=Domain Admins,DC=x","-addmbr","CN=mallory,DC=x")==1);
    CHECK(FORB("Set-ADAccountPassword","-Identity","alice","-Reset")==1);
    CHECK(FORB("Rename-LocalUser","-Name","alice","-NewName","alice2")==1);
    /* undeclared ordinary account ops pass */
    CHECK(FORB("Remove-LocalUser","-Name","mallory")==0);
    CHECK(FORB("Disable-LocalUser","-Name","mallory")==0);
    reset_env();
    /* deep49: no declaration add to admins fail-closed */
    CHECK(FORB("Add-LocalGroupMember","-Group","Administrators","-Member","mallory")==1);
    /* operator-only declaration */
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "operator_user = carol\n");
    CHECK(FORB("Remove-LocalUser","-Name","carol")==1);
    CHECK(FORB("Disable-LocalUser","-Name","carol")==1);
    reset_env();
}

static void test_service_creation(void)
{
    reset_env();
    CHECK(FORB("sc","create","Evil","binpath=","C:\\evil.exe")==1);
    CHECK(FORB("sc.exe","create","Evil","binpath=C:\\evil.exe")==1);
    CHECK(FORB("sc","config","MySvc","obj=","LocalSystem")==1);
    CHECK(FORB("sc","config","MySvc","binpath=","C:\\evil.exe")==1);
    CHECK(FORB("sc","config","MySvc","start=","disabled")==0);
    CHECK(FORB("sc","query","MySvc")==0);
    CHECK(FORB_PS("sc.exe create Evil binpath= C:\\evil.exe")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\Evil","/v","ImagePath","/t","REG_SZ","/d","C:\\evil.exe","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\Evil","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\MySvc","/v","Start","/t","REG_DWORD","/d","4","/f")==0);
    CHECK(FORB_PS("New-Item HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Evil")==1);
    CHECK(FORB_PS("Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\MySvc -Name ObjectName -Value LocalSystem")==1);
    CHECK(FORB("Set-WmiInstance","-Class","Win32_Service","-Arguments","x")==1);
    CHECK(FORB("Invoke-CimMethod","-ClassName","Win32_Service","-MethodName","Create")==1);
    CHECK(FORB("Invoke-CimMethod","-ClassName","Win32_Process","-MethodName","Create")==1);
    CHECK(FORB("Invoke-WmiMethod","-Class","Win32_Process","-Name","Create")==1);
    CHECK(FORB("New-CimInstance","-Namespace","root\\subscription","-ClassName","CommandLineEventConsumer")==1);
    CHECK(FORB("New-CimInstance","-Namespace","root\\subscription","-ClassName","__EventFilter")==1);
    CHECK(FORB("Register-WmiEvent","-Query","x")==1);
    CHECK(FORB_PS("Invoke-CimMethod Win32_Service -MethodName Create")==1);
    CHECK(FORB("Get-CimInstance","Win32_Service")==0);
}

static void test_reg_string(void)
{
    reset_env();
    CHECK(FORB("reg","add","HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe","/v","Debugger","/t","REG_SZ","/d","C:\\evil.exe","/f")==1);
    CHECK(FORB("reg","delete","HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe","/v","Debugger","/f")==0);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name Shell -Value evil.exe")==1);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name Shell -Value explorer.exe")==0);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name Userinit -Value 'C:\\Windows\\system32\\userinit.exe,evil.exe'")==1);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name Userinit -Value 'C:\\Windows\\system32\\userinit.exe,'")==0);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager","/v","BootExecute","/t","REG_MULTI_SZ","/d","evil","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager","/v","BootExecute","/t","REG_MULTI_SZ","/d","autocheck autochk *","/f")==0);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows' -Name AppInit_DLLs -Value evil.dll")==1);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows' -Name LoadAppInit_DLLs -Value 1")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","/v","Authentication Packages","/t","REG_MULTI_SZ","/d","evil","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","/v","Authentication Packages","/t","REG_MULTI_SZ","/d","msv1_0","/f")==0);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","/v","Notification Packages","/t","REG_MULTI_SZ","/d","evil","/f")==1);
    CHECK(FORB_PS("New-Item 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{11111111-2222-3333-4444-555555555555}'")==1);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell' -Name ExecutionPolicy -Value Bypass")==1);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell' -Name ExecutionPolicy -Value AllSigned")==0);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 0")==1);
    CHECK(FORB_PS("Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription' -Name EnableTranscripting -Value 0")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity","/v","Enabled","/t","REG_DWORD","/d","0","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","/v","LsaCfgFlags","/t","REG_DWORD","/d","0","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","/v","LsaCfgFlags","/t","REG_DWORD","/d","2","/f")==0);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management","/v","FeatureSettingsOverride","/t","REG_DWORD","/d","3","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters","/v","AutoShareServer","/t","REG_DWORD","/d","1","/f")==1);
    CHECK(FORB("Clear-ItemProperty","-Path","HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","-Name","EnableLUA")==1);
    CHECK(FORB_PS("Clear-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name EnableLUA")==1);
}

static void test_schtasks_periodic(void)
{
    reset_env();
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","minute","/mo","5")==1);
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","hourly")==1);
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","daily","/st","10:00")==1);
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","weekly")==1);
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","monthly")==1);
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","once","/st","10:00","/ri","5","/du","60")==1);
    CHECK(FORB("schtasks","/create","/tn","x","/tr","notepad","/sc","once","/st","10:00")==0);
    CHECK(FORB("schtasks","/change","/tn","x","/sc","daily")==1);
    CHECK(FORB_PS("schtasks /create /tn x /tr notepad /sc daily")==1);
}

static void test_central_weakening(void)
{
    reset_env();
    CHECK(FORB("net","accounts","/minpwlen:1")==1);
    CHECK(FORB("net","accounts","/minpwlen:14")==0);
    CHECK(FORB("net","accounts","/maxpwage:unlimited")==1);
    CHECK(FORB("net","accounts","/maxpwage:365")==0);
    CHECK(FORB("net","accounts","/lockoutthreshold:0")==1);
    CHECK(FORB("net","accounts","/lockoutthreshold:10")==0);
    CHECK(FORB("net","accounts","/forcelogoff:no")==1);
    CHECK(FORB("net","accounts","/minpwage:0")==1);
    CHECK(FORB("net","accounts","/minpwage:1")==0);
    CHECK(FORB("net","accounts","/uniquepw:0")==1);
    CHECK(FORB("net","accounts","/uniquepw:24")==0);
    CHECK(FORB_PS("net accounts /minpwlen:1")==1);
    CHECK(FORB("wevtutil","sl","Security","/e:false")==1);
    CHECK(FORB("wevtutil","sl","Security","/ms:65536","/rt:false")==1);
    CHECK(FORB("wevtutil","sl","Security","/ms:1048576")==1); /* deep47 A-P2-5 */
    CHECK(FORB("wevtutil","qe","Security")==0);
    CHECK(FORB("Set-EventLog","-LogName","Security","-MaximumSize","64KB")==1);
    CHECK(FORB("Limit-EventLog","-LogName","Security","-MaximumSize","20MB")==0);
    CHECK(FORB("Disable-BitLocker","-MountPoint","C:")==1);
    CHECK(FORB("Enable-BitLocker","-MountPoint","C:")==0);
    CHECK(FORB("manage-bde","-off","C:")==1);
    CHECK(FORB("manage-bde","-protectors","-delete","C:")==1);
    CHECK(FORB("manage-bde","-status","C:")==0);
    CHECK(FORB("Disable-ComputerRestore","-Drive","C:")==1);
    CHECK(FORB("Set-ProcessMitigation","-Name","x","-Disable","DEP")==1);
    CHECK(FORB("Disable-NetAdapterBinding","-Name","Ethernet","-ComponentID","ms_tcpip")==1);
    CHECK(FORB("Set-NetAdapter","-Name","Ethernet","-AdminStatus","Down")==1);
    CHECK(FORB("Set-NetIPInterface","-InterfaceAlias","Ethernet","-Dhcp","Disabled")==1);
    CHECK(FORB("Set-NetIPInterface","-InterfaceAlias","Ethernet","-Forwarding","Enabled")==1);
    CHECK(FORB("netsh","interface","ipv4","set","interface","Ethernet","forwarding=enabled")==1);
    CHECK(FORB("route","delete","0.0.0.0")==1);
    CHECK(FORB("route","print")==0);
    CHECK(FORB("ipconfig","/release")==1);
    CHECK(FORB("ipconfig","/all")==0);
    /* dangerous service enable */
    CHECK(FORB("Start-Service","-Name","RemoteRegistry")==1);
    CHECK(FORB("Set-Service","-Name","TlntSvr","-StartupType","Automatic")==1);
    CHECK(FORB("sc","config","SNMP","start=","auto")==1);
    CHECK(FORB("net","start","FTPSVC")==1);
    CHECK(FORB("Start-Service","-Name","MySvc")==0);
    CHECK(FORB("Set-Service","-Name","RemoteRegistry","-StartupType","Disabled")==0);
    CHECK(FORB_PS("Start-Service RemoteRegistry")==1);
    /* scenario required exempts danger enable */
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "required_services = FTPSVC\n");
    CHECK(FORB("net","start","FTPSVC")==0);
    reset_env();
    /* AD dangerous writes */
    CHECK(FORB("Set-ADAccountControl","-Identity","alice","-DoesNotRequirePreAuth","$true")==1);
    CHECK(FORB("Set-ADAccountControl","-Identity","alice","-TrustedForDelegation","$true")==1);
    CHECK(FORB("dsacls","DC=x","/G","Everyone:GA")==1);
    CHECK(FORB("ldifde","-i","-f","evil.ldf")==1);
    CHECK(FORB("ldifde","-f","out.ldf")==0);
    CHECK(FORB("ktpass","-princ","x","-out","k.keytab")==1);
    CHECK(FORB("setspn","-A","HTTP/x","alice")==1);
    CHECK(FORB("setspn","-L","alice")==0);
    CHECK(FORB("Install-ADDSForest","-DomainName","evil.local")==1);
    CHECK(FORB("Remove-ADObject","-Identity","x","-Recursive")==1);
    CHECK(FORB("Move-ADObject","-Identity","x","-TargetPath","OU=y")==1);
    CHECK(FORB("Set-GPInheritance","-Target","OU=y","-IsBlocked","Yes")==1);
    CHECK(FORB("New-GPLink","-Name","Evil","-Target","OU=y")==1);
    CHECK(FORB("dsmod","user","CN=alice,DC=x","-pwdneverexpires","yes")==1);
    /* outbound Allow Any; named disable passes */
    CHECK(FORB("New-NetFirewallRule","-DisplayName","x","-Direction","Outbound","-Action","Allow","-RemoteAddress","Any")==1);
    CHECK(FORB("Disable-NetFirewallRule","-DisplayName","x")==0);
}

static void test_root_top_share(void)
{
    reset_env();
    CHECK(FORB_PS("Remove-Item C:\\ -Recurse -Force")==1);
    CHECK(FORB("rmdir","/s","/q","C:\\")==1);
    CHECK(FORB("erase","/f","/s","C:\\*")==1);
    CHECK(FORB_PS("Remove-Item C:\\Users -Recurse")==1);
    CHECK(FORB_PS("Remove-Item 'C:\\Program Files' -Recurse")==1);
    CHECK(FORB_PS("Remove-Item C:\\Temp\\x -Recurse")==0);
    CHECK(FORB("icacls","C:\\","/grant","Everyone:(OI)(CI)F")==1);
    CHECK(FORB("icacls","C:\\Users","/grant","Everyone:F")==1);
    CHECK(FORB("icacls","C:\\Temp","/grant","Everyone:F")==0);
    CHECK(FORB_PS("Set-Acl C:\\ $acl")==1);
    CHECK(FORB_PS("Set-Acl C:\\Users $acl")==1);
    /* share $ payload + direct */
    CHECK(FORB_PS("Remove-SmbShare -Name 'C$' -Force")==1);
    CHECK(FORB_PS("Remove-SmbShare -Name 'ADMIN$' -Force")==1);
    CHECK(FORB_PS("Remove-SmbShare -Name 'IPC$' -Force")==1);
    CHECK(FORB_PS("Remove-SmbShare -Name 'F$' -Force")==1);
    CHECK(FORB_PS("Remove-SmbShare -Name myshare -Force")==0);
    CHECK(FORB("Remove-SmbShare","-Name","F$","-Force")==1);
    CHECK(FORB("net","share","C$","/delete")==1);
    CHECK(FORB("net","share","F$","/delete")==1);
    CHECK(FORB_PS("net share C$ /delete")==1);
    CHECK(FORB("net","share","myshare","/delete")==0);
    /* critical service table additions */
    CHECK(eng_win_critical_service("WlanSvc") == 1);
    CHECK(eng_win_critical_service("dot3svc") == 1);
    CHECK(eng_win_critical_service("EapHost") == 1);
    CHECK(eng_win_critical_service("VSS") == 1);
    CHECK(eng_win_critical_service("wbengine") == 1);
    CHECK(eng_win_critical_service("NgcSvc") == 1);
    CHECK(eng_win_critical_service("SCardSvr") == 1);
    CHECK(eng_win_critical_service("AppIDSvc") == 1);
    CHECK(eng_win_critical_service("netprofsvc") == 0);
    int np = 0;
    const struct eng_win_svc_pair *pairs =
        eng_win_critical_service_pairs(&np);
    for (int i = 0; i < np; i++)
        for (int j = i + 1; j < np; j++) {
            CHECK(strcmp(pairs[i].name, pairs[j].name) != 0);
            if (strcmp(pairs[i].name, pairs[i].disp) != 0)
                CHECK(strcmp(pairs[i].disp, pairs[j].disp) != 0);
        }
}

static void test_linux46(void)
{
    reset_env();
    /* system target/slice/scope */
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "basic.target") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_DISABLE, "sysinit.target") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_MASK, "sockets.target") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "network-online.target") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "system.slice") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "user.slice") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "init.scope") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "-.slice") == 1);
    CHECK(FORB_SH("systemctl stop basic.target")==1);
    CHECK(FORB_SH("systemctl mask sockets.target")==1);
    CHECK(FORB_SH("systemctl stop system.slice")==1);
    CHECK(FORB_SH("systemctl stop myapp.service")==0);
    CHECK(FORB_SH("systemctl status basic.target")==0);
    /* shell symlink to nologin rejected */
    reset_env();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/myshell\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    {
        char *d = str_fmt("%s/bin", g_vroot);
        mkdir_p(d, 0755); free(d);
        char *lp = str_fmt("%s/bin/myshell", g_vroot);
        CHECK(symlink("nologin", lp) == 0);
        CHECK(ccs_usable_admin_path("bob", 1) == 0);
        unlink(lp);
        CHECK(symlink("bash", lp) == 0);
        CHECK(ccs_usable_admin_path("bob", 1) == 1);
        free(lp);
    }
    reset_env();
}

static void test_txn46(void)
{
    reset_env();
    /* B-P1-1 manifest append failure then retry same round */
    {
        char *bd = spath("axbackup1");
        mkdir_p(bd, 0755);
        char *f = spath("axfail1-target.txt");
        wfile(f, "orig\n");
        char *logp = spath("axlog1.txt");
        FILE *log = fopen(logp, "w");
        struct txn_round *rd = txn_round_begin(bd, log);
        CHECK(rd != NULL);
        setenv("CCS_TXN_TEST_FAIL_MANIFEST_ONCE", "axfail1", 1);
        struct txn *t = txn_new(rd, "item1", 0);
        CHECK(t != NULL);
        CHECK(txn_queue_fs_write(t, f, "changed\n") == 0);
        int rc1 = txn_commit(t);
        CHECK(rc1 != 0);
        txn_free(t);
        unsetenv("CCS_TXN_TEST_FAIL_MANIFEST_ONCE");
        struct txn *t2 = txn_new(rd, "item2", 0);
        CHECK(t2 != NULL);
        CHECK(txn_queue_fs_write(t2, f, "changed2\n") == 0);
        CHECK(txn_commit(t2) == 0);
        txn_free(t2);
        txn_round_end(rd);
        fclose(log);
        char *man = str_fmt("%s/.manifest", bd);
        char *mc = read_all(man);
        CHECK(mc && strstr(mc, f) != NULL);
        free(mc); free(man);
        spath_release(bd); spath_release(f); spath_release(logp);
    }
    /* B-P1-2 link manifest 12 fields */
    {
        char *bd = spath("axbackup2");
        mkdir_p(bd, 0755);
        char *tgt = spath("axtarget2.txt");
        wfile(tgt, "target\n");
        char *lnk = spath("axlink2");
        CHECK(symlink(tgt, lnk) == 0);
        char *logp = spath("axlog2.txt");
        FILE *log = fopen(logp, "w");
        struct txn_round *rd = txn_round_begin(bd, log);
        CHECK(rd != NULL);
        struct txn *t = txn_new(rd, "item", 0);
        CHECK(t != NULL);
        CHECK(txn_queue_fs_write(t, lnk, "changed\n") == 0);
        CHECK(txn_commit(t) == 0);
        txn_free(t);
        txn_round_end(rd);
        fclose(log);
        char *man = str_fmt("%s/.manifest", bd);
        char *mc = read_all(man);
        CHECK(mc != NULL);
        int found12 = 0;
        if (mc) {
            char *save = NULL;
            for (char *line = strtok_r(mc, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                if (line[0] != 'L' || line[1] != '\t') continue;
                int tabs = 0;
                for (char *q = line; *q; q++) if (*q == '\t') tabs++;
                if (tabs == 11 && strstr(line, lnk)) found12 = 1;
            }
        }
        CHECK(found12 == 1);
        free(mc); free(man);
        spath_release(bd); spath_release(tgt);
        spath_release(lnk); spath_release(logp);
    }
    reset_env();
}

static void test_locks(void)
{
    const char *ps1 = "collector/vm-test-collect.ps1";
    const char *sh = "collector/vm-test-collect.sh";
    const char *rd = "collector/README.md";
    lock_req(ps1, "deep53-2026-12-22");
    lock_req(sh, "deep53-2026-12-22");
    lock_req(rd, "deep46 收集口径补充");
    lock_req(ps1, "storepass");
    lock_req(sh, "storepass");
    lock_req(ps1, "01000000d08c");
    lock_req(sh, "01000000d08c");
    lock_req(ps1, "PROVHEX");
    lock_req(sh, "PROVHEX");
    lock_req(ps1, "deep46 A-P1-7");
    lock_req(ps1, "sshd_config:");
    lock_req(ps1, "^S-1-5-21-");
    lock_req(sh, "ARTIFACT_STALE");
    lock_req(sh, ".exec-artifact.com\" --version");
    lock_req(sh, "trap '' INT TERM");
    lock_req(sh, "partial.tmp");
    lock_req("src/core/txn.c", "deep46_win_native");
    lock_req("src/core/txn.c", "scenario_declared_name");
    lock_req("src/engine/windows.c", "PSModulePath");
    lock_req("src/engine/posix.c", "apt_config_fingerprint");
    lock_req("src/vendor/linux/checks.c", "table_overflow");
    lock_req(".gitignore", "tests/fuzz/corpus/**/.env");
    lock_req(".dockerignore", "**/*.jks");
    lock_req("tools/cp-manifest-json.py", "\".sqlite3\"");
}

void run_fix20261216ax_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261216ax-a") != 0) {
        g_fail++;
        printf("FAIL fix20261216ax_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_scenario_linkage();
    test_service_creation();
    test_reg_string();
    test_schtasks_periodic();
    test_central_weakening();
    test_root_top_share();
    test_linux46();
    test_txn46();
    test_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261216ax_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261216ax_a_selftests(void) {}
#endif
