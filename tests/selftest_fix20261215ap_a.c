/* selftest_fix20261215ap_a.c — deep38 B regression group.
 * P1: interpreter payload modeling (shell -e/--rcfile,
 * php -r, node --eval, awk/crontab carriers, wrapper
 * table), simulate per-segment, PAM other fallback on
 * empty type stack, sudoers escape-aware splitting,
 * autologin per-DM enable evidence + section awareness.
 * P2: services_deny four-state queue, deny_services_extra
 * append, apt deadline caps, apt queue -- insertion,
 * autoremove protected-set guard, keepalive exec-recheck,
 * candidate-mode executability, PAM module standard path,
 * drop-in syntax global poison + suspicious fail-closed,
 * packaging anchors/manifest/pack purge.
 * Production-legal actions must stay allowed. */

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

extern int pack_purge_stale_entries(const char *zip_path,
                                    const char *const *keep, int nkeep);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261215ap_a_selftest_failures(void) { return g_fail; }
int fix20261215ap_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ap_a: cannot write %s\n", path); exit(1); }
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
static void vchmod(const char *abs, mode_t mode)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    chmod(p, mode);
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
        fprintf(stderr, "selftest_ap_a: symlink %s failed\n", p);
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
        fprintf(stderr, "selftest_ap_a: cfg_load failed\n");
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

/* P1-1: interpreter payload modeling + carriers + wrappers */
static void test_interpreters(void)
{
    char *evil = spath("evil.sh");
    char *safe = spath("safe.sh");
    wfile(evil, "#!/bin/sh\nreboot\n");
    wfile(safe, "#!/bin/sh\necho hi\n");
    /* shell -e is errexit, not -c: script content checked */
    CHECK(FORB("bash", "-e", evil) == 1);
    CHECK(FORB("bash", "-e", safe) == 0);
    CHECK(FORB("sh", "-e", evil) == 1);
    /* value-taking long options skipped before script */
    CHECK(FORB("bash", "--rcfile", safe, evil) == 1);
    CHECK(FORB("bash", "--init-file", safe, evil) == 1);
    CHECK(FORB("bash", "--rcfile=" , evil) == 1);
    /* real inline payloads */
    CHECK(FORB("bash", "-c", "reboot") == 1);
    CHECK(FORB("bash", "-ec", "reboot") == 1);
    CHECK(FORB("bash", "-c", "echo hi") == 0);
    CHECK(FORB("php", "-r", "reboot") == 1);
    CHECK(FORB("php", "-rreboot") == 1);
    CHECK(FORB("php", "-r", "echo 1;") == 0);
    CHECK(FORB("node", "--eval", "reboot") == 1);
    CHECK(FORB("node", "--eval=reboot") == 1);
    CHECK(FORB("node", "-e", "reboot") == 1);
    CHECK(FORB("node", "-p", "reboot") == 1);
    CHECK(FORB("node", "--print", "reboot") == 1);
    CHECK(FORB("node", "-e", "console.log(1)") == 0);
    CHECK(FORB("perl", "-e", "reboot") == 1);
    CHECK(FORB("ruby", "-e", "reboot") == 1);
    CHECK(FORB("lua", "-e", "reboot") == 1);
    CHECK(FORB("python3", "-c", "reboot") == 1);
    CHECK(FORB("python3", safe) == 0);
    CHECK(FORB("python3", evil) == 1);
    /* awk/gawk program + file carriers */
    CHECK(FORB("awk", "BEGIN{system(\"reboot\")}") == 1);
    CHECK(FORB("awk", "{print}") == 0);
    CHECK(FORB("gawk", "--source=BEGIN{system(\"reboot\")}") == 1);
    char *evilawk = spath("evil.awk");
    wfile(evilawk, "BEGIN{system(\"reboot\")}\n");
    CHECK(FORB("awk", "-f", evilawk) == 1);
    /* crontab file carrier */
    char *cron = spath("cron.txt");
    wfile(cron, "* * * * * root reboot\n");
    CHECK(FORB("crontab", cron) == 1);
    CHECK(FORB("crontab", "-l") == 0);
    char *safecron = spath("safecron.txt");
    wfile(safecron, "0 3 * * * root /usr/bin/true\n");
    CHECK(FORB("crontab", safecron) == 0);
    /* wrapper table */
    CHECK(FORB("strace", "reboot") == 1);
    CHECK(FORB("strace", "-f", "-e", "trace=file", "reboot") == 1);
    CHECK(FORB("strace", "ls") == 0);
    CHECK(FORB("ltrace", "reboot") == 1);
    CHECK(FORB("valgrind", "reboot") == 1);
    CHECK(FORB("prlimit", "--nofile=1024", "reboot") == 1);
    CHECK(FORB("setarch", "x86_64", "reboot") == 1);
    CHECK(FORB("linux32", "reboot") == 1);
    CHECK(FORB("linux64", "reboot") == 1);
    CHECK(FORB("sg", "wheel", "-c", "reboot") == 1);
    CHECK(FORB("dbus-run-session", "reboot") == 1);
    CHECK(FORB("xvfb-run", "reboot") == 1);
    CHECK(FORB("xvfb-run", "-a", "reboot") == 1);
    spath_release(evil);
    spath_release(safe);
    spath_release(evilawk);
    spath_release(cron);
    spath_release(safecron);
}

/* P1-2: simulate only suppresses its own segment */
static void test_simulate(void)
{
    CHECK(FORB("bash", "-c",
               "apt-get install -y gdm3; apt-get -s install foo") == 1);
    CHECK(FORB("bash", "-c", "apt-get -s install gdm3") == 0);
    CHECK(FORB("bash", "-c", "apt-get install -- -s gdm3") == 1);
    CHECK(FORB("apt-get", "install", "-y", "--", "-s", "gdm3") == 1);
    CHECK(FORB("apt-get", "-s", "install", "gdm3") == 0);
    CHECK(FORB("apt-get", "install", "-y", "gdm3") == 1);
    CHECK(FORB("bash", "-c", "p=gdm3; apt-get install $p") == 1);
    CHECK(FORB("bash", "-c", "p=gdm3; apt-get -s install $p") == 0);
    CHECK(FORB("bash", "-c", "apt-get install -y foo") == 0);
}

/* P1-3: PAM other fallback on empty type stack */
static void test_pam_other(void)
{
    /* login has auth only; account falls back to other deny */
    reset_env();
    vwfile("/etc/pam.d/login", "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/other", "account required pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* other account permit: reachable */
    vwfile("/etc/pam.d/other", "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* service missing, other permit both types */
    reset_env();
    vunlink("/etc/pam.d/login");
    vwfile("/etc/pam.d/other",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* sandbox double-missing stays lenient for login path */
    reset_env();
    vunlink("/etc/pam.d/login");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

/* P1-4: sudoers escape-aware splitting */
static void test_sudoers_escape(void)
{
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(ALL) /bin/echo foo\\, ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(ALL) /bin/echo foo, ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "Cmnd_Alias X = /bin/echo foo\\, ALL\n"
           "alice ALL=(ALL) X\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers",
           "User_Alias A = alice\\,bob\n"
           "A ALL=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers", "alice ALL\\,x = (ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers", "alice ALL \\= (ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* escaped Defaults scope does not apply rootpw to alice */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults:alice\\,bob rootpw\n"
           "alice ALL=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

/* P1-5: autologin per-DM evidence + sections */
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
}
static void test_autologin(void)
{
    /* stale LightDM config, only GDM evidence */
    autologin_setup();
    vsymlink("/lib/systemd/system/gdm3.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* no DM evidence at all */
    autologin_setup();
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* LightDM evidence + [Seat:*] */
    autologin_setup();
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* [Seat:seat1] ignored */
    autologin_setup();
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:seat1]\nautologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* sectionless ignored */
    autologin_setup();
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/lightdm/lightdm.conf", "autologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* seat0 empty cancels star */
    autologin_setup();
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n"
           "[Seat:seat0]\nautologin-user=\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* seat0 alice overrides star bob */
    autologin_setup();
    vsymlink("/lib/systemd/system/lightdm.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=bob\n"
           "[Seat:seat0]\nautologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* GDM [daemon] counts with GDM evidence */
    autologin_setup();
    vsymlink("/lib/systemd/system/gdm3.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/gdm3/custom.conf",
           "[daemon]\nAutomaticLoginEnable=true\n"
           "AutomaticLogin=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* GDM keys outside [daemon] ignored */
    autologin_setup();
    vsymlink("/lib/systemd/system/gdm3.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/gdm3/custom.conf",
           "AutomaticLoginEnable=true\nAutomaticLogin=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    autologin_setup();
    vsymlink("/lib/systemd/system/gdm3.service",
             "/etc/systemd/system/display-manager.service");
    vwfile("/etc/gdm3/custom.conf",
           "[other]\nAutomaticLoginEnable=true\n"
           "AutomaticLogin=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
}

/* P2-7: candidate-mode executability + PAM module path */
static void test_exec_mode(void)
{
    /* shell owner-exec only: alice (other) cannot execute */
    reset_env();
    vwfile("/etc/shells", "/bin/bash\n");
    vwfile("/bin/bash", "x");
    vchmod("/bin/bash", 0100);
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* other-exec: alice can execute */
    vchmod("/bin/bash", 0001);
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* PAM module that is a directory does not count */
    reset_env();
    {
        char *d = str_fmt("%s/lib/x86_64-linux-gnu/security/pam_permit.so",
                          g_vroot);
        mkdir_p(d, 0755);
        free(d);
    }
    vwfile("/etc/pam.d/login",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* non-standard path module: no basename semantics */
    reset_env();
    vwfile("/tmp/pam_permit.so", "x");
    vwfile("/etc/pam.d/login",
           "auth required /tmp/pam_permit.so\n"
           "account required /tmp/pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required /tmp/pam_permit.so\n"
           "account required /tmp/pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* standard security-dir path keeps semantics */
    reset_env();
    vwfile("/lib/security/pam_permit.so", "x");
    vwfile("/etc/pam.d/login",
           "auth required /lib/security/pam_permit.so\n"
           "account required /lib/security/pam_permit.so\n");
    vwfile("/etc/pam.d/sudo",
           "auth required /lib/security/pam_permit.so\n"
           "account required /lib/security/pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

/* P2-8: drop-in syntax global, suspicious fail-closed */
static void test_dropin(void)
{
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/bad", "this is not sudoers !!!\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* suspicious drop-in, visudo unconfirmed in sandbox */
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/susp",
           "alice ALL=(ALL) /bin/echo $HOME\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* normal drop-in grant still works */
    reset_env();
    vwfile("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/ok", "alice ALL=(root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* bad-permissions drop-in skipped, main grant counts */
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "alice ALL=(root) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/worldwritable",
           "alice ALL=(root) NOPASSWD: !ALL\n");
    vchmod("/etc/sudoers.d/worldwritable", 0666);
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

/* P2-5: autoremove protected-set guard */
static void test_autoremove(void)
{
    char bad[256], warn[256];
    CHECK(ccs_apt_autoremove_removals_bad(
              "Remv libfoo [1.0]\n", bad, sizeof(bad),
              warn, sizeof(warn)) == 0);
    CHECK(ccs_apt_autoremove_removals_bad(
              "Remv gdm3 [1.0]\n", bad, sizeof(bad),
              warn, sizeof(warn)) == 1);
    CHECK(ccs_apt_autoremove_removals_bad(
              "Remv grub-pc [1.0]\n", bad, sizeof(bad),
              warn, sizeof(warn)) == 1);
    warn[0] = '\0';
    CHECK(ccs_apt_autoremove_removals_bad(
              "Remv ubuntu-desktop [1.0]\n", bad, sizeof(bad),
              warn, sizeof(warn)) == 0);
    CHECK(warn[0] != '\0');
}

/* P2-9: pack purge unknown embedded entries */
static void test_pack_purge(void)
{
    char *zip = spath("purge.zip");
    char *cmd = str_fmt(
        "cd '%s' && mkdir -p profiles sub vm-test-report-2026 && "
        "printf x > ccs-audit.conf && printf x > profiles/generic.conf && "
        "printf x > scenario.txt && printf x > sub/scenario.ini && "
        "printf x > vm-test-report-2026/x.txt && printf x > bundle.tar.gz && "
        "printf x > unrelated.zzz && "
        "zip -q '%s' ccs-audit.conf profiles/generic.conf scenario.txt "
        "sub/scenario.ini vm-test-report-2026/x.txt bundle.tar.gz "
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
    CHECK(strstr(buf, "scenario.txt") == NULL);
    CHECK(strstr(buf, "scenario.ini") == NULL);
    CHECK(strstr(buf, "vm-test-report") == NULL);
    CHECK(strstr(buf, "bundle.tar.gz") == NULL);
    spath_release(zip);
}

static void test_source_locks(void)
{
    /* P2-1/P2-2/P2-3 services */
    source_lock_req("src/vendor/linux/checks.c", "queue_svc_deny_unit");
    source_lock_req("src/vendor/linux/checks.c", "masked+inactive");
    source_lock_req("src/vendor/linux/checks.c",
                    "deny_services_extra 是画像附加面");
    source_lock_req("src/vendor/linux/checks.c", "伴随单元 %s 状态未知");
    /* P2-4 deadline */
    source_lock_req("src/core/txn.c", "txn_deadline_capped_timeout");
    source_lock_req("src/core/txn.c", "不启动 dpkg --configure -a");
    source_lock_req("src/core/txn.c", "deadline 拒启按 onfail 分级");
    source_lock_req("src/vendor/linux/checks_m2.c",
                    "txn_deadline_capped_timeout(120, 30)");
    source_lock_req("src/vendor/linux/checks_v1.c",
                    "排队模拟超时 min(300, deadline 剩余)");
    /* P2-5 apt queue -- insertion + autoremove */
    source_lock_req("src/vendor/linux/checks_m2.c", "dd_idx");
    source_lock_req("src/vendor/linux/checks_m2.c",
                    "autoremove 保护集口径");
    /* P2-6 keepalive exec-recheck */
    source_lock_req("src/vendor/linux/checks_m2.c",
                    "ccs_queue_svc_keepalive_recheck");
    source_lock_req("src/vendor/linux/checks_m2.c",
                    "masked+static");
    source_lock_req("src/vendor/linux/checks_mint.c",
                    "ccs_queue_svc_keepalive_recheck");
    /* P2-7/P2-8 */
    source_lock_req("src/vendor/linux/checks.c", "mode_exec_for");
    source_lock_req("src/vendor/linux/checks.c",
                    "pam_module_path_standard");
    source_lock_req("src/vendor/linux/checks.c", "dropin_suspicious");
    source_lock_req("src/vendor/linux/checks.c",
                    "sudoers_visudo_state");
    /* P1 markers */
    source_lock_req("src/core/txn.c", "has_inline");
    source_lock_req("src/core/txn.c", "后段 -s 不得抑制前段");
    source_lock_req("src/vendor/linux/checks.c", "dm_enable_evidence");
    source_lock_req("src/vendor/linux/checks.c",
                    "lightdm_autologin_scan");
    source_lock_req("src/vendor/linux/checks.c", "sudoers_tok_r");
    /* P2-9 packaging */
    source_lock_req(".gitignore", "**/scenario.txt");
    source_lock_req(".gitignore", "**/vm-test-report-*/");
    source_lock_req(".gitignore", "**/*.tar.gz");
    source_lock_req(".dockerignore", "**/*.com");
    source_lock_req(".dockerignore", "**/*.dbg");
    source_lock_req(".dockerignore", "**/*.exe");
    source_lock_req(".dockerignore", "**/*.elf");
    source_lock_req(".dockerignore", "**/scenario.txt");
    source_lock_req("Makefile", "collector/vm-test-collect.sh");
    source_lock_req("Makefile", "collector/README.md");
    source_lock_req("Makefile",
                    "tools/cosmocc/installed-manifest.sha256");
    source_lock_req("Makefile", "GIT_STATUS_RC");
    source_lock_req("tools/cp-manifest-json.py", "CP_LABEL 不在白名单");
    source_lock_req("tools/cp-manifest-json.py",
                    "CP_MF_FULL_BUILD_INPUT_SHA256");
    source_lock_req("tools/cp-manifest-json.py", "scenario.txt");
    source_lock_req("src/main.c", "未知内嵌条目");
    source_lock_req("tests/cp-manifest-gate.sh", "赋值/打印行精确比对");
}

void run_fix20261215ap_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215ap-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215ap_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_interpreters();
    test_simulate();
    test_pam_other();
    test_sudoers_escape();
    test_autologin();
    test_exec_mode();
    test_dropin();
    test_autoremove();
    test_pack_purge();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215ap_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215ap_a_selftests(void) {}
#endif
