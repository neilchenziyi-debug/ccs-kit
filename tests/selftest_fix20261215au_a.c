/* selftest_fix20261215au_a.c -- deep43 regression group.
 * A P1: camel sensitive names, scenario tri-state,
 * firewall New/Set defaults+CIDR, central command groups.
 * A P2: multiline redact, proxy/binary, operator UPN,
 * RSAT/DnsAdmins, capture kill-tree, paths/ssh/Entra,
 * VSS/BITS guards, critical svc, group two-state, DC
 * secedit MANUAL, baseline marks, reg Run, scenario
 * UTF16BE/quoted-comma, HasError, ACL/README.
 * B P1: svc verbs, invoke-rc.d options, collector
 * PGID/TOCTOU. B P2: PAM session/password, home
 * ancestor/mount/groups, apt hosts/deb822/fingerprint,
 * apt option values, redact counter, ignore/manifest/
 * build-input tables, critical network units, manifest
 * single-fd, Makefile label logs. */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <utime.h>
#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks_win_a.h"
static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;
int fix20261215au_a_selftest_failures(void) { return g_fail; }
int fix20261215au_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "au: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "au cfg_load\n"); exit(1); }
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

/* A P1-3 firewall New/Set defaults, single-side, CIDR */
static void test_firewall(void)
{
    CHECK(FORB("New-NetFirewallRule", "-DisplayName", "x") == 1);
    CHECK(FORB("New-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Block") == 0);
    CHECK(FORB("New-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Allow", "-RemoteAddress",
               "10.0.0.0/8") == 0);
    CHECK(FORB("New-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Allow") == 1);
    CHECK(FORB("Set-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Allow") == 1);
    CHECK(FORB("Set-NetFirewallRule", "-DisplayName", "x",
               "-RemoteAddress", "Any") == 1);
    CHECK(FORB("Set-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Allow", "-RemoteAddress",
               "10.0.0.0/8") == 0);
    CHECK(FORB("Set-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Block", "-RemoteAddress",
               "Any") == 0);
    /* paired /1 union = Any */
    CHECK(FORB("New-NetFirewallRule", "-DisplayName", "x",
               "-Action", "Allow", "-RemoteAddress",
               "0.0.0.0/1,128.0.0.0/1") == 1);
    CHECK(FORB_PS("New-NetFirewallRule -DisplayName x "
                  "-Action Allow -RemoteAddress ::/0") == 1);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayName x "
                  "-Profile Any -Action Allow") == 1);
    CHECK(FORB_SH("New-NetFirewallRule -DisplayName x") == 1);
}

/* A P1-4 central command groups, three carriers */
static void test_central_cmds(void)
{
    CHECK(FORB("dnscmd", ".", "/zoneadd", "evil.example") == 1);
    CHECK(FORB("dnscmd", ".", "/enumzones") == 0);
    CHECK(FORB("Add-DnsServerPrimaryZone", "-Name", "x") == 1);
    CHECK(FORB("Set-DhcpServerv4Scope", "-ScopeId", "1") == 1);
    CHECK(FORB("New-SmbShare", "-Name", "s", "-Path", "C:\\x",
               "-FullAccess", "Everyone") == 1);
    CHECK(FORB("New-SmbShare", "-Name", "s", "-Path", "C:\\x",
               "-FullAccess", "alice") == 0);
    CHECK(FORB("Remove-SmbShare", "-Name", "s") == 0);
    CHECK(FORB("Remove-Computer", "-Force") == 1);
    CHECK(FORB("Rename-Computer", "-NewName", "x") == 1);
    CHECK(FORB("Set-ADDefaultDomainPasswordPolicy",
               "-MinPasswordLength", "4") == 1);
    CHECK(FORB("Set-ADDefaultDomainPasswordPolicy",
               "-MinPasswordLength", "14") == 0);
    CHECK(FORB("Move-ADDirectoryServerOperationMasterRole",
               "-Identity", "dc2") == 1);
    CHECK(FORB("Remove-GPO", "-Name", "x") == 1);
    CHECK(FORB("Enable-PSRemoting", "-Force") == 1);
    CHECK(FORB("Disable-PSRemoting") == 0);
    CHECK(FORB("Set-ExecutionPolicy", "Bypass") == 1);
    CHECK(FORB("Set-ExecutionPolicy", "Restricted") == 0);
    CHECK(FORB("certutil", "-delstore", "Root", "x") == 1);
    CHECK(FORB("certutil", "-store", "Root") == 0);
    CHECK(FORB("certutil", "-urlcache", "*", "delete") == 1);
    CHECK(FORB("Limit-EventLog", "-LogName", "Security",
               "-MaximumSize", "64KB") == 1);
    CHECK(FORB("msbuild", "evil.proj") == 1);
    CHECK(FORB("installutil", "/u", "x.dll") == 1); /* deep52 A-P2-8 */
    CHECK(FORB("msiexec", "/i", "x.msi") == 1);
    CHECK(FORB("msiexec", "/x", "x.msi") == 0);
    CHECK(FORB_PS("Enable-PSRemoting -Force") == 1);
    CHECK(FORB_SH("certutil -delstore Root x") == 1);
    CHECK(FORB_PS("$p=@{ExecutionPolicy='Bypass'}; "
                  "Set-ExecutionPolicy @p") == 1);
}

/* B P1-1/P1-2 svc verbs + invoke-rc.d options */
static void test_svc_verbs(void)
{
    CHECK(FORB("systemctl", "reload-or-try-restart",
               "dbus") == 1);
    CHECK(FORB("systemctl", "force-stop", "dbus") == 1);
    CHECK(FORB("systemctl", "preset", "dbus") == 1);
    CHECK(FORB("systemctl", "clean", "dbus") == 1);
    CHECK(FORB("systemctl", "reenable", "dbus") == 1);
    CHECK(FORB("systemctl", "start", "dbus") == 0);
    CHECK(FORB("service", "--full-restart", "dbus") == 1);
    CHECK(FORB("invoke-rc.d", "--force", "dbus", "stop") == 1);
    CHECK(FORB("invoke-rc.d", "--quiet", "--try-anyway",
               "dbus", "restart") == 1);
    CHECK(FORB("invoke-rc.d", "--force", "cups", "stop") == 0);
    CHECK(FORB_SH("invoke-rc.d --skip-systemd-native "
                  "systemd-logind stop") == 1);
    CHECK(FORB_SH("systemctl reload-or-try-restart dbus") == 1);
    /* B P2-7 network critical units */
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP,
          "systemd-udevd-control.socket") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP,
          "systemd-udevd-kernel.socket") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP,
          "NetworkManager") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP,
          "systemd-networkd") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP,
          "wpa_supplicant") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP,
          "systemd-resolved") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_START,
          "NetworkManager") == 0);
    CHECK(FORB_SH("pkill wpa_supplicant") == 1);
}

/* A P2-14 reg Run persistence + B P2-4 apt options */
static void test_reg_run_apt_opts(void)
{
    CHECK(FORB("reg", "add",
               "HKLM\\SOFTWARE\\Microsoft\\Windows\\"
               "CurrentVersion\\Run", "/v", "x", "/d",
               "evil.exe") == 1);
    CHECK(FORB("reg", "add",
               "HKCU\\SOFTWARE\\Microsoft\\Windows\\"
               "CurrentVersion\\RunOnce", "/v", "x") == 1);
    CHECK(FORB("reg", "delete",
               "HKLM\\SOFTWARE\\Microsoft\\Windows\\"
               "CurrentVersion\\Run", "/v", "x") == 0);
    CHECK(FORB("reg", "query",
               "HKLM\\SOFTWARE\\Microsoft\\Windows\\"
               "CurrentVersion\\Run") == 0);
    CHECK(FORB_PS("Set-ItemProperty -Path "
                  "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\"
                  "CurrentVersion\\Run' -Name x "
                  "-Value evil.exe") == 1);
    /* apt option values are not verbs/packages */
    CHECK(FORB("apt-get", "-t", "install", "update") == 0);
    CHECK(FORB("apt-get", "install", "-t", "gdm3") == 0);
    CHECK(FORB("apt-get", "-o", "x=-s", "install",
               "gdm3") == 1);
    CHECK(FORB("apt-get", "install", "gdm3") == 1);
    CHECK(FORB("apt-get", "-a", "amd64", "install",
               "htop") == 0);
    /* deep51: apt -c is config-file injection */
    CHECK(FORB_SH("apt-get install -c gdm3 htop") == 1);
}

/* A P1-2 scenario tri-state + A P2-14 quoted comma */
static void test_scenario_tristate(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nadmins =\n");
    char *v = win_a_scenario_list("win_admins", "admins");
    CHECK(v != NULL && v[0] == '\0'); /* explicit empty */
    free(v);
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nauthorized_users = alice\n");
    v = win_a_scenario_list("win_group_membership",
                            "expected_backup_operators");
    CHECK(v == NULL); /* undeclared */
    free(v);
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nadmins = alice, bob\n");
    v = win_a_scenario_list("win_admins", "admins");
    CHECK(v != NULL && strstr(v, "alice") != NULL);
    free(v);
    /* quoted comma stays one token */
    struct strvec tv = {0};
    win_csv_tokens("\"Smith, John\", alice", &tv);
    CHECK(tv.n == 2);
    CHECK(tv.n >= 1 && strcmp(tv.v[0], "Smith, John") == 0);
    sv_free(&tv);
    reset_env();
}

/* B P2-1 PAM session/password stacks */
static void test_pam_stacks(void)
{
    reset_env();
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    /* login session deny blocks */
    vwfile("/etc/pam.d/common-session",
           "session required pam_deny.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    reset_env();
    /* deep44 B-P2-3: sudo session deny blocks
     * (pam_session default on) */
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n"
           "session required pam_deny.so\n"
           "password include common-password\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    /* expired password + password stack deny = locked */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:7:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:30:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/pam.d/common-password",
           "password required pam_deny.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    vwfile("/etc/pam.d/common-password",
           "password required pam_permit.so\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    reset_env();
}

/* B P2-2 home ancestor x + mount restriction */
static void test_home_ancestor_mount(void)
{
    reset_env();
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    char *home_parent = str_fmt("%s/home", g_vroot);
    chmod(home_parent, 0600); /* no x for anyone */
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    chmod(home_parent, 0755);
    free(home_parent);
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    vwfile("/proc/mounts",
           "/dev/sda1 / ext4 rw,relatime 0 0\n"
           "/dev/sda2 /home ext4 rw,noexec,nosuid 0 0\n");
    /* deep44 B-P2-4: noexec/nosuid home still usable */
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    vwfile("/proc/mounts",
           "/dev/sda1 / ext4 rw,relatime 0 0\n"
           "/dev/sda2 /home ext4 rw,relatime 0 0\n");
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    reset_env();
}

/* B P2-3 apt hosts overflow + deb822 continuation */
static void test_apt_hosts(void)
{
    reset_env();
    /* deb822 URIs continuation host counts */
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           " http://security.debian.org/debian-security\n"
           "Suites: bookworm\n");
    {
        struct utimbuf tb;
        tb.actime = tb.modtime = time(NULL) - 120;
        char *sp = str_fmt("%s/etc/apt/sources.list.d/"
                           "debian.sources", g_vroot);
        utime(sp, &tb); free(sp);
    }
    char *lp = str_fmt("%s/var/lib/apt/lists/"
                       "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages",
                       g_vroot);
    wfile(lp, "x");
    { struct utimbuf tb; tb.actime = tb.modtime = time(NULL) - 60;
      utime(lp, &tb); }
    free(lp);
    /* continuation host lists missing -> not fresh */
    CHECK(eng_apt_lists_fresh() == 0);
    lp = str_fmt("%s/var/lib/apt/lists/"
                 "security.debian.org_debian-security_dists_bookworm_main_binary-amd64_Packages",
                 g_vroot);
    wfile(lp, "x");
    { struct utimbuf tb; tb.actime = tb.modtime = time(NULL) - 60;
      utime(lp, &tb); }
    free(lp);
    CHECK(eng_apt_lists_fresh() == 1);
    /* >64 hosts: overflow fail-closed even if global
     * lists are fresh */
    reset_env();
    {
        char *big = NULL; size_t cap = 0, len = 0;
        for (int i = 0; i < 70; i++) {
            char line[128];
            snprintf(line, sizeof(line),
                     "deb http://h%d.example/debian bookworm main\n", i);
            size_t ll = strlen(line);
            if (len + ll + 1 > cap) {
                cap = (len + ll + 1) * 2;
                big = realloc(big, cap);
            }
            memcpy(big + len, line, ll); len += ll; big[len] = '\0';
        }
        vwfile("/etc/apt/sources.list", big);
        free(big);
        struct utimbuf tb;
        tb.actime = tb.modtime = time(NULL) - 120;
        char *sp = str_fmt("%s/etc/apt/sources.list", g_vroot);
        utime(sp, &tb); free(sp);
        lp = str_fmt("%s/var/lib/apt/lists/"
                     "h0.example_debian_dists_bookworm_main_binary-amd64_Packages",
                     g_vroot);
        wfile(lp, "x");
        tb.modtime = time(NULL) - 60;
        utime(lp, &tb);
        free(lp);
    }
    CHECK(eng_apt_lists_fresh() == 0);
    reset_env();
}

static void test_locks(void)
{
    const char *ps1 = "collector/vm-test-collect.ps1";
    const char *sh = "collector/vm-test-collect.sh";
    /* A P1-1 camel sensitive + no false positives */
    lock_req(ps1, "CamelHeadAlt");
    lock_req(ps1, "CamelSuffixAlt");
    lock_req(ps1, "sessionCookie");
    lock_req(sh, "camel_head");
    lock_req(sh, "camel_suffix");
    lock_req(ps1, "deep52-2026-12-16");
    lock_req(sh, "deep52-2026-12-16");
    /* A P2 collector */
    lock_req(ps1, "262144");
    lock_req(ps1, "PRIVATE KEY");
    lock_req(ps1, "Format-RegBinary");
    lock_req(ps1, "ProxyServer");
    lock_req(ps1, "DnsAdmins 组不存在");
    lock_req(ps1, "OperationTimeoutSec 5");
    lock_req(ps1, "Get-ProfilesDirectory");
    lock_req(ps1, "authorized_keys2");
    lock_req(ps1, "administrators_authorized_keys");
    lock_req(ps1, "S-1-(5-21|12-1)-");
    lock_req(ps1, "ClassId");
    lock_req(ps1, "LogonType");
    lock_req(ps1, "VSS 服务未运行");
    lock_req(ps1, "BITS");
    lock_req(ps1, "Get-MemberProtectionNote");
    lock_req(ps1, "DC diff 核对范围");
    lock_req(ps1, "BigEndianUnicode");
    lock_req(ps1, "Split-ScenarioList");
    lock_req(ps1, "column-0 COLLECT-ERROR");
    lock_req(ps1, "桌面操作员 SID");
    lock_req("collector/README.md", "deep43 收集口径补充");
    lock_req("collector/README.md", "历史口径标注");
    /* B P1-3/P1-4 collector */
    lock_req(sh, "set -m"); /* deep44 B-P1-1: job control, no setsid */
    lock_absent(sh, "setsid sh");
    lock_req(sh, "verify_exec_inputs");
    lock_req(sh, "EXEC_SHA_MISMATCH");
    lock_req(sh, "done < <(find");
    /* A/B C locks */
    lock_req("src/vendor/windows/checks_win_a.c",
             "explicit empty");
    lock_req("src/vendor/windows/checks_win_a.c",
             "NOTFOUND=1");
    lock_req("src/vendor/windows/checks_win_a.c",
             "win_a_sid_never_remove");
    lock_req("src/vendor/windows/checks_server.c",
             "deep43 A-P2-12");
    lock_req("src/vendor/windows/checks_win_e.c",
             "deep43 A-P2-12");
    lock_req("src/engine/engine.h", "kdssvc");
    lock_req("src/engine/engine.h", "vmcompute");
    lock_req("src/core/txn.c", "fw_ipv4_parse");
    lock_req("src/core/txn.c", "win_native_cmd_known");
    lock_req("src/core/txn.c", "svc_unit_index");
    lock_req("src/core/txn.c", "tok_run_persistence_key");
    lock_req("src/core/txn.c", "apt_opt_value_kind");
    lock_req("src/core/schema.c", "operator_user");
    lock_req("src/vendor/linux/checks.c",
             "user_pw_expired_needs_change");
    lock_req("src/vendor/linux/checks.c",
             "home_mount_restricted");
    lock_req("src/engine/posix.c", "apt_collect_entries_file");
    lock_req("src/engine/posix.c", "total_entries");
    /* tables / packaging */
    lock_req(".gitignore", "**/id_ecdsa*");
    lock_req(".gitignore", "**/*.kdbx");
    lock_req(".dockerignore", "**/id_dsa*");
    lock_req(".dockerignore", "**/.netrc");
    lock_req("tools/cp-manifest-json.py", "sha256_stream");
    lock_req("tools/cp-manifest-json.py", "credentials");
    lock_req("tools/build-input-hash.py", "EXCLUDE_DIRS");
    lock_req("tools/build-input-hash.py", "tools/cosmocc");
    lock_req("Makefile", ".selftest-final-$$CP_LABEL.log");
    lock_req("Makefile", ".show-config-cp-artifact.smoke");
    lock_absent("Makefile", "dist/.show-config.smoke");
}

void run_fix20261215au_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215au-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215au_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_firewall();
    test_central_cmds();
    test_svc_verbs();
    test_reg_run_apt_opts();
    test_scenario_tristate();
    test_pam_stacks();
    test_home_ancestor_mount();
    test_apt_hosts();
    test_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215au_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215au_a_selftests(void) {}
#endif
