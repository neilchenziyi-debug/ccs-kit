/* selftest_fix20261216bb_a.c -- deep50 regression. */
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
int fix20261216bb_a_selftest_failures(void) { return g_fail; }
int fix20261216bb_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "bb: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "bb cfg_load\n"); exit(1); }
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
static void test_linux_accounts50(void)
{
    declared();
    /* B-P1-1 block */
    CHECK(FORB("useradd","-u","0","-o","evil")==1);
    CHECK(FORB("useradd","-G","sudo","evil")==1);
    CHECK(FORB("useradd","-m","--","mallory")==1);
    CHECK(FORB("usermod","-aG","sudo","evil")==1);
    CHECK(FORB("usermod","-u","0","evil")==1);
    CHECK(FORB("usermod","-p","$6$fakehash","root")==1);
    CHECK(FORB("usermod","-s","/bin/bash","root")==1);
    CHECK(FORB("passwd","-d","root")==1);
    CHECK(FORB("passwd","-u","root")==1);
    CHECK(FORB("userdel","-r","--","alice")==1);
    CHECK(FORB("gpasswd","-a","evil","sudo")==1);
    CHECK(FORB("adduser","evil","sudo")==1);
    CHECK(FORB("groupadd","-g","0","evil")==1);
    CHECK(FORB("chage","-E","-1","alice")==0); /* deep52 A-P2-5 */
    CHECK(FORB("pw","usermod","-n","evil","-G","wheel")==1);
    CHECK(FORB_SH("useradd -u 0 -o evil")==1);
    CHECK(FORB_SH("echo x | chpasswd")==1);
    /* production pass */
    CHECK(FORB("useradd","-m","--","alice")==0);
    CHECK(FORB("userdel","-r","--","mallory")==0);
    CHECK(FORB("usermod","-L","--","mallory")==0);
    CHECK(FORB("usermod","-s","/usr/sbin/nologin","-p!","--","mallory")==0);
    CHECK(FORB("usermod","-aG","sudo","--","alice")==0);
    CHECK(FORB("usermod","-aG","queensguard","--","alice")==0);
    CHECK(FORB("usermod","-g","users","--","alice")==0);
    CHECK(FORB("gpasswd","-d","mallory","sudo")==0);
    CHECK(FORB("groupadd","--","sudo")==0);
    CHECK(FORB("groupadd","--","queensguard")==0);
    CHECK(FORB("passwd","-l","root")==0);
    CHECK(FORB("chage","-d","19000","--","alice")==0);
    CHECK(FORB("chage","-M","90","--","alice")==0);
    CHECK(FORB("pw","useradd","-n","alice","-m","-s","/bin/sh")==0);
    CHECK(FORB("pw","userdel","-n","mallory","-r")==0);
    /* stdin chpasswd */
    {
        const char *av[] = {"chpasswd", NULL};
        CHECK(txn_step_forbidden_stdin(av, "alice:fakepw\n")==0);
        CHECK(txn_step_forbidden_stdin(av, "mallory:fakepw\n")==1);
        const char *av2[] = {"newusers", NULL};
        CHECK(txn_step_forbidden_stdin(av2, "alice:x:0:0::/home/alice:/bin/bash\n")==1);
    }
    reset_env();
}
static void test_file_remote_install50(void)
{
    declared();
    /* B-P1-3 block */
    CHECK(FORB("tee","/etc/cron.d/evil")==1);
    CHECK(FORB("cp","/tmp/x","/etc/sudoers.d/evil")==1);
    CHECK(FORB("install","/tmp/x","/etc/passwd")==1);
    CHECK(FORB("dd","if=/tmp/x","of=/etc/shadow")==1);
    CHECK(FORB("sed","-i","s/a/b/","/etc/passwd")==1);
    CHECK(FORB("ln","-sf","/tmp/x","/home/alice/.ssh/authorized_keys")==1);
    CHECK(FORB("chmod","777","/etc/shadow")==1);
    CHECK(FORB("chmod","u+s","/tmp/x")==1);
    CHECK(FORB("chown","evil","/etc/shadow")==1);
    CHECK(FORB_SH("echo x > /etc/cron.d/evil")==1);
    CHECK(FORB_PS("Add-Content C:\\Users\\alice\\.ssh\\authorized_keys x")==1);
    /* production pass */
    CHECK(FORB("ln","-sf","/dev/null","/etc/systemd/system/ctrl-alt-del.target")==0);
    CHECK(FORB("ln","-sf","../conf-available/security.conf","/etc/apache2/conf-enabled/security.conf")==0);
    CHECK(FORB("install","-d","-m","0755","/run/sshd")==0);
    CHECK(FORB("mv","/etc/ld.so.preload","/etc/ld.so.preload.disabled-by-mint-audit")==0);
    CHECK(FORB("chmod","600","/etc/shadow")==0);
    CHECK(FORB("chmod","go-rwx","/etc/shadow")==0);
    CHECK(FORB("chmod","1777","/tmp")==0);
    CHECK(FORB("chown","root:shadow","/etc/shadow")==0);
    /* B-P1-4 remote */
    CHECK(FORB("ssh","host","reboot")==1);
    CHECK(FORB("scp","x","host:/tmp/x")==1);
    CHECK(FORB("rsync","-a","/tmp/a/","host:/tmp/b/")==1);
    CHECK(FORB("rsync","-a","/tmp/a/","/tmp/b/")==0);
    CHECK(FORB("taskkill","/s","host","/im","x.exe")==1);
    CHECK(FORB("reg","add","\\\\host\\HKLM\\SOFTWARE\\X")==1);
    CHECK(FORB_PS("New-CimSession -ComputerName host")==1);
    CHECK(FORB_PS("Get-CimInstance Win32_Service")==0);
    CHECK(FORB_PS("Invoke-CimMethod -CimSession $s -MethodName Stop")==1);
    /* B-P1-5 install */
    CHECK(FORB("pip","install","evil")==1);
    CHECK(FORB("pip","list")==0);
    CHECK(FORB("npm","install","evil")==1);
    CHECK(FORB("docker","run","evil")==1);
    CHECK(FORB("docker","ps")==0);
    CHECK(FORB("git","clone","https://example.invalid/x")==1);
    CHECK(FORB("git","status")==0);
    CHECK(FORB("flatpak","install","evil")==1);
    CHECK(FORB("aria2c","https://example.invalid/x")==1);
    /* B-P2-2 unknown carriers */
    CHECK(FORB("./x.sh")==1);
    CHECK(FORB("/tmp/x")==1);
    CHECK(FORB("x.vbs")==1);
    CHECK(FORB("start","calc")==1);
    CHECK(FORB("cmd","/c","calc")==1);
    CHECK(FORB("cmd","/c","echo","hi")==0);
    CHECK(FORB("forfiles","/c","calc")==1);
    CHECK(FORB("rundll32","shell32.dll,ShellExec_RunDLL","calc")==1);
    CHECK(FORB("explorer","https://example.invalid")==1);
    CHECK(FORB("netplwiz")==1);
    CHECK(FORB("/usr/sbin/sshd","-t")==0);
    CHECK(FORB("/usr/sbin/visudo","-c")==0);
    reset_env();
}
static void test_win50(void)
{
    declared();
    /* B-P1-2 positional / NoPassword */
    CHECK(FORB_PS("New-LocalUser evil -NoPassword")==1);
    CHECK(FORB_PS("New-ADUser evil -Enabled $true")==1);
    CHECK(FORB_PS("New-LocalUser alice -NoPassword")==1);
    CHECK(FORB_PS("New-LocalUser -Name alice -Password $sec -AccountNeverExpires:$false")==0);
    /* B-P1-7 outbound allow any */
    CHECK(FORB_PS("New-NetFirewallRule -DisplayName x -Direction Outbound -Action Allow")==1);
    CHECK(FORB_PS("New-NetFirewallRule -DisplayName x -Direction Outbound -Action Block")==0);
    CHECK(FORB_PS("New-NetFirewallRule -DisplayName x -Direction Outbound -Action Allow -Program C:\\app.exe -RemotePort 443 -RemoteAddress 10.0.0.1/32")==0);
    /* B-P2-3 group selector */
    CHECK(FORB_PS("Disable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'")==1);
    CHECK(FORB_PS("Disable-NetFirewallRule -Name 'SomeRule'")==0);
    CHECK(FORB_PS("Set-NetFirewallRule -DisplayGroup x -Enabled False")==1);
    /* B-P2-1 residual carriers */
    CHECK(FORB_PS("Register-ScheduledJob -Name x -ScriptBlock { calc }")==1);
    CHECK(FORB_PS("Enable-ScheduledTask -TaskName x")==1);
    CHECK(FORB_PS("Start-ScheduledTask -TaskName x")==1);
    CHECK(FORB_PS("Disable-ScheduledTask -TaskName x")==0);
    CHECK(FORB_PS("New-LocalGroup evil")==1);
    CHECK(FORB_PS("Set-LocalGroup -Name x -Description y")==1);
    CHECK(FORB_PS("Unlock-ADAccount alice")==0); /* deep52 A-P2-5 */
    CHECK(FORB_PS("[Environment]::SetEnvironmentVariable('X','y','Machine')")==1);
    CHECK(FORB("setx","/M","X","y")==1);
    CHECK(FORB_PS("Start-Process calc")==1);
    CHECK(FORB_PS("$c='Register-ScheduledJob'; & $c -Name x")==1);
    reset_env();
}
static void test_fw_alias50(void)
{
    declared();
    char *req[] = {(char *)"bind9", (char *)"mysql",
                   (char *)"nginx", NULL};
    CHECK(ccs_svc_proc_alias_match("named", req, 3)==1);
    CHECK(ccs_svc_proc_alias_match("mysqld", req, 3)==1);
    CHECK(ccs_svc_proc_alias_match("nginx", req, 3)==1);
    CHECK(ccs_svc_proc_alias_match("evil", req, 3)==0);
    CHECK(ccs_svc_proc_is_deny("telnetd")==1);
    CHECK(ccs_svc_proc_is_deny("nginx")==0);
    struct strvec out = {0};
    ccs_fw_ports_from_ss_text(
        "tcp LISTEN 0 511 *:8080 *:* users:((\"nginx\",pid=1,fd=6))\n"
        "tcp LISTEN 0 511 *:9999 *:* users:((\"evil\",pid=2,fd=6))\n"
        "udp UNCONN 0 0 *:53 *:* users:((\"named\",pid=3,fd=6))\n",
        req, 3, &out);
    int has8080 = 0, has9999 = 0, has53 = 0;
    for (size_t i = 0; i < out.n; i++) {
        if (strcmp(out.v[i], "8080/tcp") == 0) has8080 = 1;
        if (strcmp(out.v[i], "9999/tcp") == 0) has9999 = 1;
        if (strcmp(out.v[i], "53/udp") == 0) has53 = 1;
    }
    CHECK(has8080==1);
    CHECK(has9999==0);
    CHECK(has53==1);
    sv_free(&out);
    /* unknown required */
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "required_services = customsvc\n");
    struct strvec unk = {0};
    CHECK(ccs_fw_unknown_required(&unk)==1);
    sv_free(&unk);
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "required_services = customsvc\n"
            "[linux.firewall]\nallow_ports = 8080/tcp\n");
    struct strvec unk2 = {0};
    CHECK(ccs_fw_unknown_required(&unk2)==1); /* deep51: allow_ports no blanket suppression */
    sv_free(&unk2);
    reset_env();
}
static void test_pack50(void)
{
    static const char *const bad[] = {
        "x.msix", "x.appx", "x.nupkg", "x.whl", "x.msu",
        "x.jse", "x.vbe", "x.scf", "x.url", "x.msc",
        "x.mof", "x.sct", "x.crx", "x.xpi", "x.vsix",
        "x.mobileconfig", "x.plist", ".pem", ".key", NULL
    };
    for (int i = 0; bad[i]; i++)
        CHECK(ccs_pack_entry_suspicious(bad[i], 0)==1);
    {
        char *longname = malloc(1100);
        memset(longname, 'a', 1090);
        memcpy(longname + 1090, ".pem", 5);
        CHECK(ccs_pack_entry_suspicious(longname, 0)==1);
        free(longname);
    }
    CHECK(ccs_pack_entry_suspicious("profiles/debian12.conf",1)==0);
    lock_req("tools/cp-manifest-json.py", ".msix");
    lock_req(".gitignore", "**/*.msix");
    lock_req(".gitignore", "**/SHADOW");
    lock_req(".dockerignore", "**/*.a");
    lock_req("collector/vm-test-collect.sh", "mixed_unknown_name");
    lock_req("collector/vm-test-collect.ps1", "deep52-2026-12-16");
    lock_req("collector/vm-test-collect.sh", "deep52-2026-12-16");
    lock_req("tool/release.sh", "CP_ARTIFACT");
    lock_req("Makefile", "production cosmo-prod");
    lock_req("Makefile", ".ccs-cflags");
    lock_absent("collector/vm-test-collect.sh", "deep50-2026-12-16");
}
/* B-P0-1 execution regression: extract redact_copy from
 * the collector sh and really run it */
static void test_collector_exec50(void)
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
    /* closing brace line */
    if (*fn_end == '}') fn_end++;
    char *fn = xstrndup(start, (size_t)(fn_end - start));
    free(sh);
    char *script = spath("redact_fn.sh");
    wfile(script, fn);
    free(fn);
    char *sample = spath("sample.txt");
    wfile(sample,
        "plain ordinary line here\n"
        "password = fakepw50\n"
        "sqlplus user/fakepw50@db\n"
        "rman target user/fakepw50@db\n"
        "ansible-vault encrypt_string fakepw50\n"
        "htpasswd -nb user fakepw50\n"
        "echo fakepw50 | passwd --stdin alice\n"
        "Set-LocalUser alice -Password (ConvertTo-SecureString fakepw50 -AsPlainText -Force)\n"
        "redis://:fakepw50@host:6379/0\n"
        "pepper: fakepw50\n"
        "csrf: fakepw50\n"
        "nonce: fakepw50\n"
        "code_verifier: fakepw50\n"
        "saml_response: fakepw50\n"
        "kerberos_ticket: fakepw50\n"
        "wpa_psk: fakepw50\n"
        "ftp://user:fakepw50@host/path\n"
        "password policy is enabled\n"
        "\"sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        "deadbeefdeadbeefdeadbeefdeadbeef\n"
        "ftp://host/path\n");
    char *outp = spath("sample.out");
    char cmd[PATH_MAX * 3];
    snprintf(cmd, sizeof(cmd),
             "bash -c '. %s; redact_copy %s %s'",
             script, sample, outp);
    int rc = system(cmd);
    CHECK(rc == 0);
    char *out = read_all(outp);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "fakepw50") == NULL);
        CHECK(strstr(out, "plain ordinary line") != NULL);
        CHECK(strstr(out, "sqlplus user/") != NULL);
        CHECK(strstr(out, "@db") != NULL);
        CHECK(strstr(out, "password policy is enabled") != NULL);
        CHECK(strstr(out, "ftp://host/path") != NULL);
        CHECK(strstr(out, "sha256") != NULL);
        free(out);
    }
    spath_release(script);
    spath_release(sample);
    spath_release(outp);
}
void run_fix20261216bb_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261216bb-a") != 0) {
        g_fail++;
        printf("FAIL fix20261216bb_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_linux_accounts50();
    test_file_remote_install50();
    test_win50();
    test_fw_alias50();
    test_pack50();
    test_collector_exec50();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261216bb_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261216bb_a_selftests(void) {}
#endif
