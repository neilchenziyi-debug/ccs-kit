/* selftest_fix20261215aq_a.c — deep39 regression group.
 * A: PowerShell host modeling, net1/winrs/net user/group,
 * dsrm/dsmod, psexec carriers, Defender, A-P2 destructive
 * native commands, scenario-required service protection,
 * shutdown safe forms, collector redaction/DC/ProgramData/
 * manifest/capture/browser/WinRM source locks + sh redactor
 * behavior via python-equivalent fixtures in gate script.
 * B: masked DM/PAM alias, autologin evidence, sudoers
 * include/comment, payload package short/glued forms,
 * shared svc_verbs, wrapper flags, interpreter preloads,
 * deadline partial, keepalive enabled recheck locks,
 * rollback keepalive lock, packaging/manifest unknowns. */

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

extern int pack_purge_stale_entries(const char *zip_path,
                                    const char *const *keep, int nkeep);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261215aq_a_selftest_failures(void) { return g_fail; }
int fix20261215aq_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_aq_a: cannot write %s\n", path); exit(1); }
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
static void vunlink(const char *abs)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    unlink(p);
    free(p);
}
static void vsymlink(const char *target, const char *abs)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    char *dir = xstrdup(p);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    unlink(p);
    if (symlink(target, p) != 0) {
        fprintf(stderr, "selftest_aq_a: symlink %s failed\n", p);
        exit(1);
    }
    free(p);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_aq_a: cfg_load failed\n");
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
    /* deep41: autologin needs graphical default.target */
    vwfile("/etc/systemd/system/default.target",
           "[Unit]\nWants=graphical.target\n");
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
#define FORB_PS(s) FORB("powershell", "-Command", s)
#define FORB_SH(s) FORB("bash", "-c", s)

/* A-P1-1 PowerShell host modeling */
static void test_ps_host(void)
{
    char *evil = spath("evil.ps1");
    char *safe = spath("safe.ps1");
    wfile(evil, "Restart-Computer\n");
    wfile(safe, "Get-Service\n");
    /* powershell bare positional = -Command */
    CHECK(FORB("powershell", "Restart-Computer") == 1);
    CHECK(FORB("powershell", "Get-Service") == 0);
    CHECK(FORB("powershell", "-NoProfile", "Restart-Computer") == 1);
    /* value-taking host params skipped, not command */
    CHECK(FORB("powershell", "-ExecutionPolicy", "Bypass",
               "Restart-Computer") == 1);
    CHECK(FORB("powershell", "-ExecutionPolicy", "Bypass",
               "Get-Service") == 0);
    CHECK(FORB("powershell", "-WindowStyle", "Hidden",
               "Restart-Computer") == 1);
    CHECK(FORB("powershell", "-Version", "5.1",
               "Restart-Computer") == 1);
    /* pwsh bare file = -File, content checked */
    CHECK(FORB("pwsh", evil) == 1);
    CHECK(FORB("pwsh", safe) == 0);
    CHECK(FORB("pwsh", "-NoProfile", evil) == 1);
    CHECK(FORB("pwsh", "-WorkingDirectory", "/tmp", evil) == 1);
    /* stdin forms fail-closed */
    CHECK(FORB("powershell", "-Command", "-") == 1);
    CHECK(FORB("powershell", "-File", "-") == 1);
    CHECK(FORB("pwsh", "-Command", "-") == 1);
    CHECK(FORB("pwsh", "-") == 1);
    CHECK(FORB("powershell", "-") == 1);
    spath_release(evil);
    spath_release(safe);
}

/* A-P1-2 net1/winrs/net user/group/dsrm/dsmod/psexec */
static void test_win_accounts(void)
{
    CHECK(FORB("net1", "stop", "EventLog") == 1);
    CHECK(FORB_PS("net1 user Administrator /active:no") == 1);
    CHECK(FORB("net", "user", "Administrator", "/active:no") == 1);
    CHECK(FORB("net", "user", "Administrator", "NewPass1!") == 1);
    CHECK(FORB("net", "user", "krbtgt", "/active:no") == 1);
    CHECK(FORB("net", "user", "Guest", "/active:no") == 0);
    CHECK(FORB("net", "user", "Guest", "/active:yes") == 1);
    CHECK(FORB("net", "user", "alice", "/active:no") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB("net", "user", "alice", "/delete") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB("net", "user", "Administrator", "/delete") == 1);
    CHECK(FORB("net", "localgroup", "Administrators",
               "Administrator", "/delete") == 1);
    CHECK(FORB("net", "group", "Domain Admins",
               "Administrator", "/delete") == 1);
    CHECK(FORB("net", "group", "Domain Admins",
               "Guest", "/add") == 1);
    CHECK(FORB("net", "localgroup", "Administrators",
               "alice", "/delete") == 1);
    CHECK(FORB("net", "localgroup", "Administrators",
               "/delete") == 1);
    CHECK(FORB_PS("net group \"Domain Admins\" Administrator /delete") == 1);
    /* winrs carrier recursion */
    CHECK(FORB("winrs", "-r:host", "shutdown", "/r") == 1);
    CHECK(FORB("winrs", "-r:host", "hostname") == 1); /* deep49 remote fail-closed */
    CHECK(FORB_PS("winrs -r:host net stop EventLog") == 1);
    /* dsrm/dsmod */
    CHECK(FORB("dsrm", "CN=Administrator,CN=Users,DC=x") == 1);
    CHECK(FORB_PS("dsmod user CN=Administrator -disabled yes") == 1);
    CHECK(FORB_PS("dsmod user CN=Guest -disabled no") == 1);
    CHECK(FORB_PS("dsmod user CN=alice -disabled yes") == 1); /* deep49: no-declaration fail-closed */
    /* psexec policy: recurse, no program / bare shell blocked */
    CHECK(FORB("psexec", "\\\\host", "shutdown", "/r") == 1);
    CHECK(FORB("psexec", "\\\\host", "hostname") == 1); /* deep49 remote fail-closed */
    CHECK(FORB("psexec", "\\\\host") == 1);
    CHECK(FORB("psexec", "\\\\host", "cmd") == 1);
    CHECK(FORB_PS("psexec \\\\host net stop EventLog") == 1);
}

/* A-P1-8 Defender + A-P2 destructive native */
static void test_win_native(void)
{
    CHECK(FORB_PS("Set-MpPreference -DisableRealtimeMonitoring $true") == 1);
    CHECK(FORB_PS("Set-MpPreference -DisableRealtimeMonitoring $false") == 0);
    CHECK(FORB_PS("Set-MpPreference -ExclusionPath C:\\Temp") == 1);
    CHECK(FORB_PS("Add-MpPreference -ExclusionProcess evil.exe") == 1);
    CHECK(FORB_PS("Remove-MpPreference -ExclusionPath C:\\Temp") == 0);
    CHECK(FORB("MpCmdRun", "-RemoveDefinitions", "-All") == 1);
    CHECK(FORB("MpCmdRun", "-Scan", "-ScanType", "1") == 0);
    CHECK(FORB("MpCmdRun", "-SignatureUpdate") == 0);
    CHECK(FORB("auditpol", "/clear") == 1);
    CHECK(FORB("auditpol", "/remove", "/subcategory:Logon") == 1);
    CHECK(FORB("auditpol", "/get", "/category:*") == 0);
    CHECK(FORB("auditpol", "/set", "/subcategory:Logon",
               "/success:enable") == 0);
    CHECK(FORB("reg", "save", "HKLM\\SAM", "C:\\sam.hiv") == 1);
    CHECK(FORB("reg", "save", "HKLM\\SECURITY", "C:\\sec.hiv") == 1);
    CHECK(FORB("reg", "export", "HKLM\\SOFTWARE\\Foo", "C:\\f.reg") == 0);
    CHECK(FORB_PS("reg save HKLM\\SAM C:\\sam.hiv") == 1);
    CHECK(FORB("esentutl", "/y", "C:\\Windows\\System32\\config\\SAM",
               "/d", "C:\\sam.copy") == 1);
    CHECK(FORB_PS("Remove-NetIPAddress -IPAddress 10.0.0.5") == 1);
    CHECK(FORB_PS("Remove-NetRoute -DestinationPrefix 0.0.0.0/0") == 1);
    CHECK(FORB_PS("Disable-NetFirewallRule -All") == 1);
    CHECK(FORB_PS("Remove-NetFirewallRule -All") == 1);
    CHECK(FORB_PS("Disable-NetFirewallRule -DisplayName Foo") == 0);
    CHECK(FORB("dism", "/Online", "/Disable-Feature",
               "/FeatureName:NetFx3") == 1);
    CHECK(FORB("dism", "/Online", "/Disable-Feature",
               "/FeatureName:SMB1Protocol") == 1); /* deep52 norestart */
    CHECK(FORB("dism", "/Online", "/Remove-Package",
               "/PackageName:Foo") == 1);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -FeatureName NetFx3") == 1);
    CHECK(FORB_PS("Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol") == 0);
    CHECK(FORB("pnputil", "/delete-driver", "oem1.inf") == 1);
    CHECK(FORB("pnputil", "/enum-drivers") == 0);
    CHECK(FORB("devcon", "remove", "PCI\\VEN_1") == 1);
    CHECK(FORB("takeown", "/f", "C:\\Windows\\System32", "/r") == 1);
    CHECK(FORB("takeown", "/f", "C:\\Temp\\x") == 0);
    CHECK(FORB("icacls", "C:\\Windows", "/grant", "Everyone:F") == 1);
    CHECK(FORB("icacls", "C:\\Windows") == 0);
    CHECK(FORB("rd", "/s", "/q", "C:\\Windows") == 1);
    CHECK(FORB("rd", "/s", "/q", "C:\\Temp\\x") == 0);
    CHECK(FORB_PS("rd /s /q C:\\Windows\\System32") == 1);
    /* shutdown safe forms */
    CHECK(FORB("shutdown", "/a") == 0);
    CHECK(FORB("shutdown", "/?") == 0);
    CHECK(FORB("shutdown", "/h") == 1); /* deep47 A-P1-8 */
    CHECK(FORB("shutdown", "/s") == 1);
    CHECK(FORB("shutdown", "/a", "/s") == 1);
    CHECK(FORB_PS("shutdown /a") == 0);
    CHECK(FORB_PS("shutdown /h; shutdown /r") == 1);
    CHECK(FORB_SH("shutdown -h now") == 1);
}

/* A-P2 carriers: netsh/wscript/conhost/wt */
static void test_win_carriers(void)
{
    char *evil = spath("evil.txt");
    char *safe = spath("safe.txt");
    char *eviljs = spath("evil.js");
    wfile(evil, "net stop EventLog\n");
    wfile(safe, "show interface\n");
    wfile(eviljs, "shutdown /r\n");
    CHECK(FORB("netsh", "exec", evil) == 1);
    CHECK(FORB("netsh", "exec", safe) == 0);
    CHECK(FORB("netsh", "-f", evil) == 1);
    char *glued = str_fmt("-f:%s", evil);
    CHECK(FORB("netsh", glued) == 1);
    free(glued);
    CHECK(FORB("netsh", "exec", "/nonexistent-xyz.txt") == 1);
    CHECK(FORB("wscript", eviljs) == 1);
    CHECK(FORB("wscript", "/nonexistent-xyz.js") == 1);
    CHECK(FORB("cscript", "//nologo", eviljs) == 1);
    CHECK(FORB("mshta", "javascript:shutdown") == 1);
    CHECK(FORB("conhost", "shutdown", "/r") == 1);
    CHECK(FORB("conhost", "hostname") == 0);
    CHECK(FORB("wt", "shutdown", "/r") == 1);
    CHECK(FORB("wt", "new-tab", "shutdown", "/r") == 1);
    CHECK(FORB("wt") == 1);
    spath_release(evil);
    spath_release(safe);
    spath_release(eviljs);
}

/* scenario-required WinRM/sshd protection */
static void test_required_svc(void)
{
    reset_env();
    /* undeclared: legitimate disable allowed */
    CHECK(FORB("sc", "stop", "WinRM") == 0);
    CHECK(FORB_PS("Stop-Service WinRM") == 0);
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = WinRM, sshd\n");
    CHECK(FORB("sc", "stop", "WinRM") == 1);
    CHECK(FORB("net", "stop", "WinRM") == 1);
    CHECK(FORB("net1", "stop", "sshd") == 1);
    CHECK(FORB_PS("Stop-Service WinRM") == 1);
    CHECK(FORB_PS("Set-Service WinRM -StartupType Disabled") == 1);
    CHECK(FORB_PS("Restart-Service WinRM") == 0);
    CHECK(FORB("systemctl", "stop", "sshd") == 1);
    CHECK(FORB("systemctl", "mask", "ssh") == 1);
    CHECK(FORB("systemctl", "restart", "sshd") == 0);
    CHECK(FORB("systemctl", "enable", "sshd") == 0);
    CHECK(FORB_SH("systemctl stop sshd") == 1);
    CHECK(FORB_SH("service ssh stop") == 1);
    /* empty declaration does not protect (no baked fallback) */
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services =\n");
    CHECK(FORB("sc", "stop", "WinRM") == 0);
    reset_env();
}

/* B-P1-4 package short/glued + svc_verbs */
static void test_pkg_forms(void)
{
    CHECK(FORB("dpkg", "-i", "gdm3.deb") == 1);
    CHECK(FORB("dpkg", "-igdm3.deb") == 1);
    CHECK(FORB("dpkg", "-r", "gdm3") == 1);
    CHECK(FORB("dpkg", "-P", "grub-pc") == 1);
    CHECK(FORB("dpkg", "-l") == 0);
    CHECK(FORB("dpkg", "-f", "gdm3", "Version") == 0);
    CHECK(FORB("dpkg", "--configure=gdm3") == 1);
    CHECK(FORB("dpkg", "--configure", "-a") == 1); /* closure unknown policy */
    CHECK(FORB("pacman", "-S", "gdm") == 1);
    CHECK(FORB("pacman", "-R", "gdm") == 1);
    CHECK(FORB("pacman", "-U", "gdm.pkg.tar.zst") == 1);
    CHECK(FORB("pacman", "-Q", "gdm") == 0);
    CHECK(FORB_SH("dpkg -i gdm3.deb") == 1);
    CHECK(FORB_SH("pacman -S gdm") == 1);
    CHECK(FORB_SH("zypper in gdm") == 1);
    CHECK(FORB_SH("zypper rm gdm") == 1);
    CHECK(FORB_SH("apk add gdm") == 1);
    CHECK(FORB_SH("apk del gdm") == 1);
    CHECK(FORB_SH("dnf install gdm3") == 1);
    CHECK(FORB_SH("apt-get -f install gdm3") == 1);
    CHECK(FORB_SH("apt-get --print install gdm3") == 0);
    CHECK(FORB("apt-get", "--print", "install", "gdm3") == 0);
    /* svc_verbs shared incl add-wants/add-requires/reenable */
    CHECK(FORB_SH("systemctl add-wants graphical.target gdm3") == 1);
    CHECK(FORB_SH("systemctl add-requires graphical.target gdm3") == 1);
    CHECK(FORB_SH("systemctl reenable gdm3") == 1);
    CHECK(FORB("systemctl", "add-wants", "graphical.target",
               "gdm3") == 1);
    CHECK(FORB("systemctl", "reenable", "gdm3") == 1);
    CHECK(FORB_SH("systemctl status gdm3") == 0);
}

/* B-P1-5 wrapper flags do not swallow command */
static void test_wrappers(void)
{
    CHECK(FORB("xargs", "-0", "reboot") == 1);
    CHECK(FORB("parallel", "--line-buffer", "reboot") == 1);
    CHECK(FORB("systemd-nspawn", "--ephemeral", "reboot") == 1);
    CHECK(FORB("setpriv", "--reset-env", "reboot") == 1);
    CHECK(FORB("systemd-run", "--user", "reboot") == 1);
    CHECK(FORB("strace", "-f", "reboot") == 1);
    CHECK(FORB("valgrind", "--leak-check=full", "reboot") == 1);
    CHECK(FORB("numactl", "--localalloc", "reboot") == 1);
    CHECK(FORB("unshare", "--map-root-user", "reboot") == 1);
    CHECK(FORB("sudo", "-n", "reboot") == 1);
    CHECK(FORB("sudo", "-u", "root", "reboot") == 1);
    CHECK(FORB("sudo", "-u", "root", "ls") == 0);
    CHECK(FORB("xargs", "-a", "/tmp/list", "ls") == 0);
}

/* B-P1-6 interpreter preloads */
static void test_preloads(void)
{
    char *evil = spath("preload.js");
    char *safe = spath("safepreload.js");
    wfile(evil, "reboot\n");
    wfile(safe, "console.log(1)\n");
    CHECK(FORB("node", "--require", evil, safe) == 1);
    CHECK(FORB("node", "--import", evil, safe) == 1);
    char *glued = str_fmt("--require=%s", evil);
    CHECK(FORB("node", glued, safe) == 1);
    free(glued);
    CHECK(FORB("node", "--require", safe, safe) == 0);
    CHECK(FORB("ruby", "-r", evil, safe) == 1);
    CHECK(FORB("bash", "--rcfile", evil, safe) == 1);
    CHECK(FORB("bash", "--init-file", evil, safe) == 1);
    CHECK(FORB("perl", "-Mreboot", "-e", "1") == 1);
    CHECK(FORB("lua", "-lreboot", "-e", "1") == 1);
    char *phpini = spath("php.ini");
    char *prepend = str_fmt("auto_prepend_file=%s", evil);
    CHECK(FORB("php", "-d", prepend, safe) == 1);
    free(prepend);
    wfile(phpini, "auto_prepend_file=reboot\n");
    CHECK(FORB("php", "-c", phpini, safe) == 1);
    CHECK(FORB("awk", "-v", "x=reboot", "{print}") == 1);
    CHECK(FORB("awk", "--assign", "x=reboot", "{print}") == 1);
    CHECK(FORB("awk", "-v", "x=1", "{print}") == 0);
    CHECK(FORB("python3", "-m", "reboot") == 1);
    CHECK(FORB("python3", "-m", "http.server") == 0);
    spath_release(evil);
    spath_release(safe);
    spath_release(phpini);
}

/* B-P1-1/B-P1-2 masked DM, PAM alias, autologin */
static void autologin_setup(void)
{
    reset_env();
    vwfile("/etc/pam.d/login", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/lightdm-autologin",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/gdm-autologin",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
}
static void test_dm_masked(void)
{
    /* masked DM vetoes autologin evidence */
    autologin_setup();
    vsymlink("/dev/null", "/etc/systemd/system/display-manager.service");
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/graphical.target.wants/lightdm.service");
    char link[128] = "x";
    CHECK(ccs_dm_link_target(link, sizeof(link)) == 0 ||
          link[0] == '\0');
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* masked DM unit vetoes */
    autologin_setup();
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/display-manager.service");
    vsymlink("/dev/null", "/etc/systemd/system/lightdm.service");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* authoritative DM: stale other-DM wants ignored */
    autologin_setup();
    vsymlink("/lib/systemd/system/gdm3.service",
             "/etc/systemd/system/display-manager.service");
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/graphical.target.wants/lightdm.service");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* ExecStart only [Service], last wins, empty resets */
    autologin_setup();
    vwfile("/etc/systemd/system/display-manager.service",
           "[Unit]\nExecStart=/usr/sbin/lightdm\n"
           "[Service]\nExecStart=/usr/sbin/lightdm\n"
           "ExecStart=\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    autologin_setup();
    vwfile("/etc/systemd/system/display-manager.service",
           "[Service]\nExecStartPre=/usr/sbin/lightdm\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    autologin_setup();
    vwfile("/etc/systemd/system/display-manager.service",
           "[Service]\nExecStart=/usr/bin/true\n"
           "ExecStart=/usr/sbin/lightdm\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* unknown DM name without PAM file not accepted */
    autologin_setup();
    vsymlink("/lib/systemd/system/evil.service",
             "/etc/systemd/system/display-manager.service");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* gdm alias missing does not borrow other */
    reset_env();
    vunlink("/etc/pam.d/gdm3");
    vwfile("/etc/pam.d/other",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vsymlink("/lib/systemd/system/gdm3.service",
             "/etc/systemd/system/display-manager.service");
    /* login path still permit via login stack; autologin
     * excluded path must not claim DM reachable via other */
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

/* B-P1-3 sudoers include/comment */
static void test_sudoers(void)
{
    reset_env();
    vwfile("/etc/sudoers",
           "@include /etc/sudoers.d/alice # grant alice\n");
    vwfile("/etc/sudoers.d/alice", "alice ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "@include \"/etc/sudoers.d/alice\"\n");
    vwfile("/etc/sudoers.d/alice", "alice ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* missing include fail-closed */
    reset_env();
    vwfile("/etc/sudoers",
           "@include /etc/sudoers.d/missing\n"
           "alice ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* include junk after path fail-closed */
    reset_env();
    vwfile("/etc/sudoers",
           "@include /etc/sudoers.d/alice junk\n"
           "alice ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/sudoers.d/alice", "alice ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* comment tokens not evaluated: Defaults comment */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults timestamp_timeout=5 # rootpw\n"
           "alice ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* grant comment comma ALL does not grant */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL=(ALL) /bin/echo hi # , ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* grant comment !ALL does not veto */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL=(ALL:ALL) ALL # , !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

/* B-P1-7/B-P2 deadline partial + eng deadline sync */
static void test_deadline(void)
{
    long past = (long)time(NULL) - 10;
    txn_set_round_deadline_end(past);
    CHECK(txn_round_deadline_is_set() == 1);
    CHECK(eng_round_deadline_is_set() == 1);
    CHECK(eng_round_deadline_remaining() <= 0);
    txn_set_round_deadline_end(0);
    CHECK(eng_round_deadline_is_set() == 0);
    source_lock_req("src/core/txn.c", "partial_fail");
    source_lock_req("src/core/txn.c", "argv_skip_wrappers");
    source_lock_req("src/engine/posix.c", "eng_round_deadline_remaining");
}

/* pack purge unknown case/backslash/zip/inf/xml */
static void test_pack_purge(void)
{
    char *zip = spath("purge-aq.zip");
    char *cmd = str_fmt(
        "cd '%s' && mkdir -p profiles sub && "
        "printf x > ccs-audit.conf && printf x > profiles/generic.conf && "
        "printf x > SCENARIO.TXT && printf x > bundle.ZIP && "
        "printf x > x.INF && printf x > x.XML && "
        "printf x > 'sub\\scenario.txt' && printf x > PROFILES_X.CONF && "
        "printf x > unrelated.zzz && "
        "zip -q '%s' ccs-audit.conf profiles/generic.conf SCENARIO.TXT "
        "bundle.ZIP x.INF x.XML 'sub\\scenario.txt' PROFILES_X.CONF "
        "unrelated.zzz",
        g_sandbox, zip);
    int rc = system(cmd);
    free(cmd);
    if (rc != 0) {
        g_skip++;
        printf("SKIP %s (zip unavailable)\n", __func__);
        spath_release(zip);
        return;
    }
    const char *keep[] = { "ccs-audit.conf", "profiles/generic.conf" };
    CHECK(pack_purge_stale_entries(zip, keep, 2) == 0);
    char *list_cmd = str_fmt("zipinfo -1 '%s'", zip);
    FILE *f = popen(list_cmd, "r");
    char buf[4096] = "";
    if (f) {
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        buf[n] = '\0';
        pclose(f);
    }
    free(list_cmd);
    CHECK(strstr(buf, "ccs-audit.conf") != NULL);
    CHECK(strstr(buf, "profiles/generic.conf") != NULL);
    CHECK(strstr(buf, "unrelated.zzz") != NULL);
    CHECK(strstr(buf, "SCENARIO") == NULL);
    CHECK(strstr(buf, "bundle.ZIP") == NULL);
    CHECK(strstr(buf, "x.INF") == NULL);
    CHECK(strstr(buf, "x.XML") == NULL);
    CHECK(strstr(buf, "scenario.txt") == NULL);
    spath_release(zip);
}

static void test_source_locks(void)
{
    /* collector redaction */
    source_lock_req("collector/vm-test-collect.ps1", "session[_-]?id|passcode");
    source_lock_req("collector/vm-test-collect.ps1", "Rx-Replace");
    source_lock_req("collector/vm-test-collect.ps1", "TimeSpan]::FromSeconds(2)");
    source_lock_req("collector/vm-test-collect.ps1", "Test-RedactResidual");
    source_lock_req("collector/vm-test-collect.ps1", "SubcategoryName|CategoryName");
    source_lock_req("collector/vm-test-collect.ps1", "add key/value pair");
    source_lock_req("collector/vm-test-collect.ps1", "name/value sibling");
    source_lock_req("collector/vm-test-collect.ps1", "ConvertTo-SecureString");
    source_lock_req("collector/vm-test-collect.ps1", "Authorization\\s*:?\\s+Token");
    source_lock_req("collector/vm-test-collect.ps1", "DC 跳过本地");
    source_lock_req("collector/vm-test-collect.ps1", "RID 502");
    source_lock_req("collector/vm-test-collect.ps1", "Package Cache|USOPrivate");
    source_lock_req("collector/vm-test-collect.ps1", "Test-NotFoundError");
    source_lock_req("collector/vm-test-collect.ps1", "ChromeHTML");
    source_lock_req("collector/vm-test-collect.ps1", "不拉起已停止的 WinRM");
    source_lock_req("collector/vm-test-collect.ps1", "fast job already done");
    source_lock_req("collector/vm-test-collect.ps1", "unicode escapes");
    source_lock_req("collector/vm-test-collect.sh", "residual_bad");
    source_lock_req("collector/vm-test-collect.sh", "session[_-]?id|passcode");
    source_lock_req("collector/README.md", "deep39 收集口径补充");
    source_lock_req("collector/README.md", "ChromeHTML->chrome");
    /* linux keepalive/visudo/rollback */
    source_lock_req("src/vendor/linux/checks.c", "sudoers_fingerprint");
    source_lock_req("src/vendor/linux/checks.c", "sudoers_strip_comment");
    source_lock_req("src/vendor/linux/checks_m2.c",
                    "ccs_svc_state_cache_invalidate");
    source_lock_req("src/vendor/linux/checks_m2.c", "计 partial");
    source_lock_req("src/vendor/linux/checks_v1.c", "计 partial");
    source_lock_req("src/core/txn.c", "rollback_keepalive_unit");
    source_lock_req("src/core/txn.c", "ccs_svc_verbs");
    /* packaging */
    source_lock_req(".gitignore", "**/*.zip");
    source_lock_req(".gitignore", "**/*.tgz");
    source_lock_req(".gitignore", "**/.env");
    source_lock_req(".dockerignore", "**/*.zip");
    source_lock_req("Makefile", "build-input-hash.py source");
    source_lock_req("Makefile", "build-input-hash.py full");
    source_lock_req("tools/build-input-hash.py", "\"tool\"");
    source_lock_req("tools/build-input-hash.py", "symlinked");
    source_lock_req("tools/cp-manifest-json.py", "field validation");
    source_lock_req("tools/cp-manifest-json.py", ".zip");
    source_lock_req("src/main.c", "case-insensitive");
}

void run_fix20261215aq_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215aq-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215aq_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_ps_host();
    test_win_accounts();
    test_win_native();
    test_win_carriers();
    test_required_svc();
    test_pkg_forms();
    test_wrappers();
    test_preloads();
    test_dm_masked();
    test_sudoers();
    test_deadline();
    test_pack_purge();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215aq_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215aq_a_selftests(void) {}
#endif
