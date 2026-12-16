/* selftest_fix20261216bd_a.c -- deep52 regression. */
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
int fix20261216bd_a_selftest_failures(void) { return g_fail; }
int fix20261216bd_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "bd: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "bd cfg_load\n"); exit(1); }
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
            "required_services = sshd, nginx\n"
            "weak_password_users = alice\n"
            "required_groups = queensguard\n"
            "required_group_members = alice:queensguard\n");
}
extern int txn_test_svc_runtime_inverse(int, int);
static void declared_op(void) __attribute__((unused));
static void declared_op(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice, bob\nadmins = alice\n"
            "operator_user = bob\n"
            "required_services = sshd, nginx\n"
            "weak_password_users = alice\n"
            "required_groups = queensguard\n"
            "required_group_members = alice:queensguard\n");
}
static void test_central52(void)
{
    declared();
    /* A-P1-1 member prefix + positional */
    CHECK(FORB_PS("Add-LocalGroupMember -Group Administrators -M mallory")==1);
    CHECK(FORB_PS("Add-LocalGroupMember -Group Administrators -Mem mallory")==1);
    CHECK(FORB_PS("Add-LocalGroupMember Administrators mallory")==1);
    CHECK(FORB_PS("Add-LocalGroupMember -Confirm:$false Administrators mallory")==1);
    CHECK(FORB_PS("Add-LocalGroupMember Administrators alice")==0);
    CHECK(FORB_PS("Add-ADPrincipalGroupMembership mallory -MemberOf 'Domain Admins'")==1);
    CHECK(FORB_PS("Add-ADPrincipalGroupMembership alice -MemberOf 'Domain Admins'")==0);
    /* A-P1-2 expiry / cannot-change */
    CHECK(FORB_PS("Set-LocalUser alice -AccountExpires (Get-Date).AddDays(-1)")==1);
    CHECK(FORB_PS("Set-LocalUser alice -AccountExpires $null")==0);
    CHECK(FORB_PS("Set-LocalUser alice -CannotChangePassword $true")==1);
    CHECK(FORB_PS("Set-LocalUser alice -CannotChangePassword $false")==0);
    CHECK(FORB_PS("Set-ADUser alice -UserMayChangePassword $false")==1);
    CHECK(FORB("net","user","alice","/expires:2020-01-01")==1);
    CHECK(FORB("net","user","alice","/expires:never")==0);
    CHECK(FORB("dsmod","user","cn=alice","-acctexpires","0")==1);
    CHECK(FORB("dsmod","user","cn=alice","-acctexpires","never")==0);
    CHECK(FORB_PS("Clear-ADAccountExpiration alice")==0);
    /* A-P1-3 reg whole-key */
    CHECK(FORB("reg","delete","HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","/f")==1);
    CHECK(FORB("reg","delete","HKLM\\SYSTEM\\CurrentControlSet\\Services\\sshd","/f")==1);
    CHECK(FORB("reg","delete","HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run","/v","evil","/f")==0);
    CHECK(FORB_PS("Remove-Item 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Recurse")==1);
    /* A-P1-4/5 carriers + payload */
    CHECK(FORB("setcap","cap_setuid+ep","/tmp/x")==1);
    CHECK(FORB("setcap","-r","/tmp/x")==0);
    CHECK(FORB("getcap","/usr/bin/ping")==0);
    CHECK(FORB("pkill","gnome-shell")==1);
    CHECK(FORB("pkill","-u","alice")==1);
    CHECK(FORB("pkill","-f","lightdm")==1);
    CHECK(FORB("pkill","nginx")==0);
    CHECK(FORB("update-initramfs","-d","-k","all")==1);
    CHECK(FORB("update-initramfs","-u")==0);
    CHECK(FORB("mkinitcpio","-D","linux")==1);
    CHECK(FORB("mkinitcpio","-P")==0);
    CHECK(FORB("uv","pip","install","evil")==1);
    CHECK(FORB("uv","--version")==0);
    CHECK(FORB("auditctl","-D")==1);
    CHECK(FORB("auditctl","-e","0")==1);
    CHECK(FORB("auditctl","-l")==0);
    CHECK(FORB("journalctl","--vacuum-time=1s")==1);
    CHECK(FORB("journalctl","-n","50")==0);
    CHECK(FORB("truncate","-s","0","/var/log/auth.log")==1);
    CHECK(FORB("shred","/var/log/syslog")==1);
    CHECK(FORB("rm","/var/log/wtmp")==1);
    CHECK(FORB("rm","/tmp/scratch")==0);
    CHECK(FORB("netdom","trust","x","/d:y")==1);
    CHECK(FORB("netdom","query","fsmo")==0);
    CHECK(FORB("ksetup","/addkdc","REALM","kdc")==1);
    CHECK(FORB("w32tm","/config","/manualpeerlist:x")==1);
    CHECK(FORB("w32tm","/resync")==0);
    CHECK(FORB("timedatectl","set-ntp","false")==1);
    CHECK(FORB("timedatectl","set-ntp","true")==0);
    CHECK(FORB("timedatectl","status")==0);
    CHECK(FORB("hwclock","--systohc")==1);
    CHECK(FORB("hwclock","--show")==0);
    CHECK(FORB("date","-s","2020-01-01")==1);
    CHECK(FORB("date","+%Y")==0);
    CHECK(FORB("date")==0);
    CHECK(FORB("env","LD_PRELOAD=/tmp/x.so","id")==1);
    CHECK(FORB("env","PATH=/tmp:/usr/bin","id")==1);
    CHECK(FORB("env","FOO=bar","id")==0);
    CHECK(FORB("env","PATH=/usr/bin:/bin","id")==0);
    CHECK(FORB_SH("export LD_PRELOAD=/tmp/x.so; id")==1);
    CHECK(FORB_SH("LD_PRELOAD=/tmp/x.so id")==1);
    CHECK(FORB_SH("export PATH=/tmp:$PATH; id")==1);
    CHECK(FORB_SH("forfiles /p C:\\ /c \"powershell -Command Restart-Computer\"")==1);
    /* A-P2-3/7 audit units: stop blocked, restart ok */
    CHECK(FORB("systemctl","stop","auditd")==1);
    CHECK(FORB("systemctl","mask","rsyslog")==1);
    CHECK(FORB("systemctl","restart","rsyslog")==0);
    CHECK(FORB("service","cron","stop")==1);
    CHECK(FORB("service","cron","restart")==0);
    CHECK(FORB_SH("systemctl disable systemd-timesyncd")==1);
    /* A-P1-8 cert/GPO/firewall/eventlog/dism */
    CHECK(FORB_PS("Import-Certificate -FilePath x.cer -CertStoreLocation Cert:\\LocalMachine\\Root")==1);
    CHECK(FORB_PS("Import-Certificate -FilePath x.cer -CertStoreLocation Cert:\\LocalMachine\\My")==0);
    CHECK(FORB_PS("Set-GPPermission -Name x -TargetName mallory -PermissionLevel GpoEdit")==1);
    CHECK(FORB_PS("Set-GPPermission -Name x -TargetName mallory -PermissionLevel GpoApply")==0);
    CHECK(FORB_PS("Disable-NetFirewallRule -Name sshd")==1);
    CHECK(FORB_PS("Disable-NetFirewallRule -Name telnet")==0);
    CHECK(FORB_PS("Set-WinEvent -LogName Security -Enabled $false")==1);
    CHECK(FORB_PS("Set-Date -Date '2020-01-01'")==1);
    CHECK(FORB("dism","/online","/disable-feature","/featurename:TelnetClient")==1);
    CHECK(FORB("dism","/online","/disable-feature","/featurename:TelnetClient","/norestart")==0);
    CHECK(FORB("dism","/online","/enable-feature","/featurename:TelnetClient","/norestart")==1);
    CHECK(FORB("dism","/online","/get-features")==0);
    /* A-P2-5 unlock declared only */
    CHECK(FORB("usermod","-U","alice")==0);
    CHECK(FORB("usermod","-U","mallory")==1);
    CHECK(FORB("passwd","-u","alice")==0);
    CHECK(FORB("passwd","-u","root")==1);
    CHECK(FORB("chage","-E","never","alice")==0);
    CHECK(FORB("chage","-E","0","alice")==1);
    CHECK(FORB_PS("Unlock-ADAccount alice")==0);
    /* A-P2-8 installutil */
    CHECK(FORB("installutil","/u","x.dll")==1);
    CHECK(FORB("installutil")==1);
    /* B-P1-1 apt DM/boot patterns (step surface) */
    CHECK(FORB("apt-get","purge","-y","gdm3-")==1);
    CHECK(FORB("apt-get","install","-y","gnome-desktop^")==1);
    CHECK(FORB("apt-get","install","-y","gnome-desktop")==0);
    CHECK(FORB("apt-get","purge","-y","g*")==1);
    CHECK(FORB("apt-get","purge","-y","foo*")==0);
    CHECK(FORB("apt-get","purge","-y","sudo*")==1);
    CHECK(FORB("apt-get","purge","-y","task-*")==1);
    CHECK(FORB("apt-get","install","-y","htop")==0);
}
static void test_locks52(void)
{
    /* version + collector tables */
    lock_req("collector/vm-test-collect.sh","deep52-2026-12-16");
    lock_req("collector/vm-test-collect.ps1","deep52-2026-12-16");
    lock_req("collector/README.md","deep52-2026-12-16");
    lock_absent("collector/vm-test-collect.sh","deep51-2026-12-16");
    lock_req("collector/vm-test-collect.ps1","拒绝打包");
    lock_req("collector/vm-test-collect.ps1","Get-ResidualSensitiveTemp");
    lock_absent("collector/vm-test-collect.ps1","return (Get-SystemRootPath)");
    lock_absent("collector/vm-test-collect.ps1","return (Get-PublicPath)");
    lock_absent("collector/vm-test-collect.ps1","return (Get-AppDataPath)");
    lock_req("collector/vm-test-collect.sh","vm-test-report-");
    lock_req("collector/vm-test-collect.sh","*.conf");
    lock_req("collector/vm-test-collect.ps1","qcow2");
    lock_req("tools/cp-manifest-json.py","README missing version");
    lock_req("Makefile","CP_ALLOW_EXTERNAL_PATH");
    lock_req("Makefile","build-provenance-");
    lock_absent(".gitignore","**/README");
    lock_absent(".dockerignore","**/README");
    /* pack/manifest parity carriers */
    CHECK(ccs_pack_entry_suspicious("x.conf",0)==1);
    CHECK(ccs_pack_entry_suspicious("x.cfg",0)==1);
    CHECK(ccs_pack_entry_suspicious("x.qcow2",0)==1);
    CHECK(ccs_pack_entry_suspicious("x.service",0)==1);
    CHECK(ccs_pack_entry_suspicious(".aws",0)==1);
    /* schema windows pass_min_len cap */
    lock_req("src/core/schema.c","deep52 A-P2-4");
    lock_req("src/vendor/linux/checks.c","ccs_apache_waived");
    lock_req("src/vendor/linux/checks.c","linux-image-generic");
    lock_req("src/core/txn.c","deep52_step_forbidden");
    lock_req("src/core/txn.c","pkg_pattern_forbidden");
}
static void test_collector_exec52(void)
{
    char *sh = read_all("collector/vm-test-collect.sh");
    CHECK(sh != NULL);
    if (!sh) return;
    char *start = strstr(sh, "\nredact_copy() {");
    CHECK(start != NULL);
    if (!start) { free(sh); return; }
    start++;
    char *pyend = strstr(start, "\nPYEOF\n");
    CHECK(pyend != NULL);
    if (!pyend) { free(sh); return; }
    char *fn_end = pyend + strlen("\nPYEOF\n");
    if (*fn_end == '}') fn_end++;
    char *fn = xstrndup(start, (size_t)(fn_end - start));
    free(sh);
    char *script = spath("redact_fn52.sh");
    wfile(script, fn);
    free(fn);
    char *sample = spath("sample52.txt");
    wfile(sample,
        "htpasswd -b /etc/htpasswd alice fakepw52a\n"
        "htpasswd -nb alice fakepw52b\n"
        "mongosh -u alice -p fakepw52c mongodb://host\n"
        "sqlcmd -S srv -U alice -P fakepw52d\n"
        "az login -u alice -p fakepw52e\n"
        "rman target alice/fakepw52f\n"
        "expdp alice/fakepw52g directory=D\n"
        "echo fakepw52h | docker login --password-stdin\n"
        "zip -P fakepw52i out.zip file\n"
        "7z a -pfakepw52j out.7z file\n"
        "ldapsearch -x -w fakepw52k -b dc=x\n"
        "smbclient //srv/share fakepw52l -U alice\n"
        "smbclient //srv/share -U alice%fakepw52m\n"
        "echo fakepw52n | kinit alice\n"
        "snmpwalk -v2c -c fakepw52o host\n"
        "snmpwalk -v2c host\n"
        "zip -r out.zip dir\n"
        "keyboard = us\n");
    char *outp = spath("sample52.out");
    char cmd[PATH_MAX * 3];
    snprintf(cmd, sizeof(cmd),
             "bash -c '. %s; redact_copy %s %s'",
             script, sample, outp);
    int rc = system(cmd);
    CHECK(rc == 0);
    char *out = read_all(outp);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "fakepw52") == NULL);
        CHECK(strstr(out, "snmpwalk -v2c host") != NULL);
        CHECK(strstr(out, "zip -r out.zip dir") != NULL);
        CHECK(strstr(out, "keyboard = us") != NULL);
        free(out);
    }
    spath_release(script);
    spath_release(sample);
    spath_release(outp);
}
void run_fix20261216bd_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261216bd-a") != 0) {
        g_fail++;
        printf("FAIL fix20261216bd_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_central52();
    test_locks52();
    test_collector_exec52();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261216bd_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261216bd_a_selftests(void) {}
#endif
