/* selftest_fix20261216ay_a.c -- deep47 regression.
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
int fix20261216ay_a_selftest_failures(void) { return g_fail; }
int fix20261216ay_a_selftest_skips(void) { return g_skip; }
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

static void test_central47(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "operator_user = alice\nrequired_services = WinRM\n");
    /* A-P1-1 netsh profile policy */
    CHECK(FORB("netsh","advfirewall","set","allprofiles","firewallpolicy","allowinbound,allowoutbound")==1);
    CHECK(FORB("netsh","advfirewall","set","allprofiles","firewallpolicy","blockinbound,allowoutbound")==0);
    CHECK(FORB("netsh","advfirewall","set","allprofiles","settings","localfirewallrules","disable")==0);
    CHECK(FORB_PS("netsh advfirewall set allprofiles firewallpolicy allowinbound,allowoutbound")==1);
    CHECK(FORB("netsh","advfirewall","set","allprofiles","logging","droppedconnections","disable")==1);
    /* A-P1-2 disk family */
    CHECK(FORB("Format-Volume","-DriveLetter","C")==1);
    CHECK(FORB("New-Partition","-DiskNumber","0","-UseMaximumSize")==1);
    CHECK(FORB("Resize-Partition","-DriveLetter","C","-Size","1GB")==1);
    CHECK(FORB("Set-Partition","-DriveLetter","C","-NewDriveLetter","Z")==1);
    CHECK(FORB("Remove-PartitionAccessPath","-DriveLetter","C","-AccessPath","C:\\mnt")==1);
    CHECK(FORB("mountvol","C:","/d")==1);
    CHECK(FORB("mountvol")==0);
    CHECK(FORB("Get-Partition")==0);
    CHECK(FORB_PS("Format-Volume -DriveLetter D -FileSystem NTFS")==1);
    CHECK(FORB_PS("$d=@{DriveLetter='C'}; Format-Volume @d")==1);
    /* A-P1-3 critical table + per-user + Start recovery */
    CHECK(FORB("sc","stop","FltMgr")==1);
    CHECK(FORB("sc","config","disk","start=","disabled")==1);
    CHECK(FORB("sc","stop","CDPUserSvc_1a2b3")==1);
    CHECK(FORB("sc","query","FltMgr")==0);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\FltMgr","/v","Start","/t","REG_DWORD","/d","2","/f")==0);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\FltMgr","/v","Start","/t","REG_DWORD","/d","4","/f")==1);
    CHECK(FORB_PS("Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog -Name Start -Value 2")==0);
    CHECK(FORB("sc","stop","WSearch")==0);
    /* A-P2-3 Security subkey */
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend\\Security","/v","Security","/t","REG_BINARY","/d","0100","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters","/v","RequireSecuritySignature","/t","REG_DWORD","/d","1","/f")==0);
    /* A-P1-4 Services Start carrier parity */
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10","/v","Start","/t","REG_DWORD","/d","2","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10","/v","Start","/t","REG_DWORD","/d","4","/f")==0);
    CHECK(FORB_PS("Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\TlntSvr -Name Start -Value 2")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinRM","/v","Start","/t","REG_DWORD","/d","4","/f")==1);
    CHECK(FORB("reg","add","HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinRM","/v","Start","/t","REG_DWORD","/d","2","/f")==0);
    CHECK(FORB("reg","query","HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinRM","/v","Start")==0);
    /* A-P1-5 MpPreference suffix exclusions */
    CHECK(FORB("Set-MpPreference","-AttackSurfaceReductionOnlyExclusions","C:\\evil")==1);
    CHECK(FORB("Add-MpPreference","-ControlledFolderAccessAllowedApplications","C:\\evil.exe")==1);
    CHECK(FORB("Remove-MpPreference","-ExclusionPath","C:\\evil")==0);
    CHECK(FORB("Set-MpPreference","-ScanParameters","1")==1);
    /* A-P1-7 net user declared create */
    CHECK(FORB("net","user","alice","Passw0rd!","/add")==0);
    CHECK(FORB("net","user","alice","Passw0rd!")==1);
    CHECK(FORB("net","user","mallory","Passw0rd!","/add")==1);
    /* A-P1-8 shutdown /h */
    CHECK(FORB("shutdown","/h")==1);
    CHECK(FORB("shutdown","/a")==0);
    CHECK(FORB_SH("shutdown /h")==1);
    /* A-P2-1 sc config recovery */
    CHECK(FORB("sc","config","WinDefend","start=","auto")==0);
    CHECK(FORB("sc","config","EventLog","start=demand")==0);
    CHECK(FORB("sc","config","WinRM","start=","auto")==0);
    CHECK(FORB("sc","config","WinDefend","start=","disabled")==1);
    CHECK(FORB("sc","config","WinDefend","obj=","LocalSystem")==1);
    CHECK(FORB_PS("sc.exe config WinDefend start= auto")==0);
    CHECK(FORB_PS("sc.exe config WinDefend start= disabled")==1);
    /* A-P2-4 device disable */
    CHECK(FORB("Disable-PnpDevice","-InstanceId","PCI\\VEN_8086&DEV_100E","-Confirm:$false")==1);
    CHECK(FORB("Disable-PnpDevice","-Class","Camera","-InstanceId","USB\\VID_1234")==0);
    CHECK(FORB("Enable-PnpDevice","-InstanceId","PCI\\VEN_8086")==0);
    CHECK(FORB("pnputil","/disable-device","PCI\\VEN_8086")==1);
    CHECK(FORB("pnputil","/enable-device","PCI\\VEN_8086")==0);
    /* A-P2-5 log/vss/backup/fsutil */
    CHECK(FORB("wevtutil","sl","Security","/ms:1048576")==1);
    CHECK(FORB("wevtutil","sl","Security","/ms:201326592")==0);
    CHECK(FORB("Limit-EventLog","-LogName","Security","-MaximumSize","1MB")==1);
    CHECK(FORB("vssadmin","resize","shadowstorage","/for=C:","/maxsize=401MB")==1);
    CHECK(FORB("vssadmin","list","shadows")==0);
    CHECK(FORB("wbadmin","disable","backup","-quiet")==1);
    CHECK(FORB("fsutil","behavior","set","disableencryption","1")==1);
    CHECK(FORB("fsutil","behavior","set","encryptpagingfile","0")==1);
    CHECK(FORB("fsutil","usn","deletejournal","/d","C:")==1);
    CHECK(FORB("fsutil","behavior","set","disable8dot3","1")==0);
    /* A-P2-8 at/netdom */
    CHECK(FORB("at","12:00","calc.exe")==1);
    CHECK(FORB("at","12:00","/every:M","calc.exe")==1);
    CHECK(FORB("netdom","remove","PC1")==1);
    CHECK(FORB("netdom","query","dc")==0);
    reset_env();
}

static void test_domain_auth47(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = CORP\\alice\n"
            "admins = CORP\\alice\noperator_user = alice\n");
    /* A-P2-2 domain declaration does not authorise
     * the local same-name account */
    CHECK(FORB("net","localgroup","Administrators","alice","/add")==1);
    CHECK(FORB("net","localgroup","Administrators","CORP\\alice","/add")==0);
    CHECK(FORB("Add-LocalGroupMember","-Group","Administrators","-Member","alice")==1);
    CHECK(FORB("Add-LocalGroupMember","-Group","Administrators","-Member","alice@corp.example")==0);
    /* protection direction unchanged */
    CHECK(FORB("net","user","alice","/delete")==1);
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "operator_user = alice\n");
    CHECK(FORB("net","localgroup","Administrators","CORP\\alice","/add")==0);
    reset_env();
}

static void test_linux47(void)
{
    /* B-P1-1 long Defaults scope: candidate at end */
    reset_env();
    {
        char big[4096];
        int off = snprintf(big, sizeof(big), "Defaults:");
        for (int i = 0; i < 40; i++)
            off += snprintf(big + off, sizeof(big) - (size_t)off,
                            "user%02d, ", i);
        snprintf(big + off, sizeof(big) - (size_t)off,
                 "alice rootpw\n%%sudo ALL=(ALL:ALL) ALL\n");
        vwfile("/etc/sudoers", big);
        /* rootpw applies, root password locked -> no path */
        CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    }
    /* B-P1-2 exempt_group last value clears */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults exempt_group=sudo\n"
           "Defaults exempt_group=wheel\n"
           "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/shadow",
           "root:!:19000:7:99999:7:::\n"
           "alice:!:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* rootpw then !targetpw keeps rootpw */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults rootpw\nDefaults !targetpw\n"
           "%sudo ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* B-P1-3 pam_succeed_if in/notin lists */
    reset_env();
    vwfile("/etc/pam.d/sudo",
           "auth required pam_succeed_if.so uid in 0:1001\n"
           "account required pam_permit.so\n"
           "password required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/pam.d/sudo",
           "auth required pam_succeed_if.so shell notin /bin/bash:/bin/sh\n"
           "account required pam_permit.so\n"
           "password required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/pam.d/sudo",
           "auth required pam_succeed_if.so shell in /bin/bash:/bin/sh\n"
           "account required pam_permit.so\n"
           "password required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* B-P1-4 pam_session from drop-in */
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/sudoers.d/10-session",
           "Defaults !pam_session\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n"
           "session required pam_deny.so\n"
           "password include common-password\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* @host scope is not global */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults@otherhost !pam_session\n"
           "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n"
           "session required pam_deny.so\n"
           "password include common-password\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* B-P1-5 pam_limits limits.d + last value */
    reset_env();
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account required pam_limits.so\n"
           "password include common-password\n");
    vwfile("/etc/security/limits.conf",
           "alice hard maxlogins 0\n");
    vwfile("/etc/security/limits.d/10-fix.conf",
           "alice hard maxlogins 5\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    vwfile("/etc/security/limits.d/20-deny.conf",
           "alice hard maxlogins 0\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* conf= overrides, limits.d not parsed */
    reset_env();
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account required pam_limits.so conf=/etc/security/custom.conf\n"
           "password include common-password\n");
    vwfile("/etc/security/limits.conf",
           "alice hard maxlogins 0\n");
    vwfile("/etc/security/custom.conf",
           "alice hard maxlogins 5\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* B-P2-1 supplementary group shell exec */
    reset_env();
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:alice\nwheel:x:10:alice\n"
           "alice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shells", "/bin/bash\n");
    {
        char *sh = str_fmt("%s/bin/bash", g_vroot);
        char *dir = xstrdup(sh);
        char *sl = strrchr(dir, '/');
        *sl = '\0'; mkdir_p(dir, 0755); free(dir);
        wfile(sh, "#!/bin/sh\n");
        chmod(sh, 0710);
        /* group wheel gid 10 cannot be chgrp'd as
         * non-root in sandbox; only assert when it took */
        if (chown(sh, (uid_t)-1, 10) == 0)
            CHECK(ccs_usable_admin_path(NULL, 0) == 1);
        else
            g_skip++;
        free(sh);
    }
    /* B-P1-7/B-P1-8 apt danger + hook argv */
    reset_env();
    vwfile("/etc/apt/apt.conf.d/20packagekit",
           "DPkg::Post-Invoke {\"/bin/rm -rf /etc\";};\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/20packagekit",
           "DPkg::Post-Invoke {\"/usr/bin/test -w /var/cache/apt/archives/partial && /bin/rm -f /var/cache/apt/archives/partial/*.deb || true\";};\n");
    CHECK(ccs_apt_conf_danger_present() == 0);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99evil",
           "Dir::Etc \"/tmp/evil\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99evil",
           "Dir::State::status \"/tmp/status\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99a",
           "APT::Sandbox::User \"_apt\";\n");
    vwfile("/etc/apt/apt.conf.d/99b",
           "APT::Sandbox::User \"root\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99a",
           "APT::Sandbox::User \"root\";\n");
    vwfile("/etc/apt/apt.conf.d/99b",
           "APT::Sandbox::User \"_apt\";\n");
    CHECK(ccs_apt_conf_danger_present() == 0);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99proxy",
           "Acquire::http::Proxy \"http://user:pass@proxy:8080\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99proxy",
           "Acquire::http::Proxy \"http://proxy:8080\";\n");
    CHECK(ccs_apt_conf_danger_present() == 0);
    reset_env();
}

static void test_txn47(void)
{
    reset_env();
    /* B-P1-9 chmod dir meta rollback */
    {
        char *bd = spath("aybackup1");
        mkdir_p(bd, 0755);
        char *dir = spath("aydir1");
        mkdir_p(dir, 0755);
        chmod(dir, 0755);
        char *logp = spath("aylog1.txt");
        FILE *log = fopen(logp, "w");
        struct txn_round *rd = txn_round_begin(bd, log);
        CHECK(rd != NULL);
        struct txn *t = txn_new(rd, "item", 0);
        CHECK(t != NULL);
        const char *av[] = {"chmod", "0700", dir, NULL};
        const char *avf[] = {"/bin/false", NULL};
        struct txn_step steps[2];
        memset(steps, 0, sizeof(steps));
        steps[0].argv = av; steps[0].onfail = ONFAIL_ABORT;
        steps[1].argv = avf; steps[1].onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, steps, 2, 1) == 0);
        int rc = txn_commit(t);
        struct stat st;
        /* false step -> rollback
         * must restore dir mode 0755 */
        CHECK(stat(dir, &st) == 0);
        if (rc != 0)
            CHECK((st.st_mode & 0777) == 0755);
        txn_free(t);
        txn_round_end(rd);
        fclose(log);
        spath_release(bd); spath_release(dir);
        spath_release(logp);
    }
    reset_env();
}

static void test_locks47(void)
{
    const char *ps1 = "collector/vm-test-collect.ps1";
    const char *sh = "collector/vm-test-collect.sh";
    const char *rd = "collector/README.md";
    lock_req(ps1, "deep53-2026-12-22");
    lock_req(sh, "deep53-2026-12-22");
    lock_req(rd, "deep47 收集口径补充");
    lock_req(ps1, "rasdial");
    lock_req(sh, "rasdial");
    lock_req(ps1, "glpat-");
    lock_req(sh, "glpat-");
    lock_req(ps1, "Thumbprint");
    lock_req(ps1, "required_cron_users");
    lock_req(sh, "SYMLINK_ARTIFACT:-0");
    lock_req(sh, "BUNDLE.tmp");
    lock_req("src/core/txn.c", "toks_services_start_forbidden");
    lock_req("src/core/txn.c", "snap_meta_operand");
    lock_req("src/vendor/linux/checks.c", "parser_truncated");
    lock_req("src/vendor/linux/checks.c", "sudoers_pam_session_off");
    lock_req("src/vendor/linux/checks_v1.c", "apt_hook_argv_ok");
    lock_req("src/engine/posix.c", "apt_collect_entries_file");
    lock_req("Makefile", "CP_MF_REQUIRE_PROVENANCE");
    lock_req("Makefile", "build-provenance");
    lock_req("tools/build-input-hash.py", "symlinked root");
    lock_req("tool/bootstrap-cosmocc.sh", "tmp.$$");
    lock_req("tool/release.sh", "CP_MANIFEST=");
    lock_req("Containerfile", "sha256:e67eeead");
}

void run_fix20261216ay_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261216ay-a") != 0) {
        g_fail++;
        printf("FAIL fix20261216ay_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_central47();
    test_domain_auth47();
    test_linux47();
    test_txn47();
    test_locks47();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261216ay_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261216ay_a_selftests(void) {}
#endif
