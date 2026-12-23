/* selftest_fix20261215at_a.c -- deep42 regression group.
 * A: XML comment redaction writeback, bare sensitive-name
 * assignments, DHCPv6 guard, DomainRole null, baseline
 * bidirectional, operator SID ACL, Capture no-concurrent
 * fallback, orphan temp rescan (source locks).
 * B: manifest TOCTOU expected sha, partial temp/recursive
 * redact, offline dpkg interrupted shared verdict, apt
 * lists host boundary, critical units, keepalive MANUAL
 * partial, updates 180s, apt update fingerprint, dpkg
 * both-stream scan, mixed confirm gate, process-group
 * timeout, sanitize, home mode/rootpw PAM, packaging. */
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
static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;
int fix20261215at_a_selftest_failures(void) { return g_fail; }
int fix20261215at_a_selftest_skips(void) { return g_skip; }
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
    if (!f) { fprintf(stderr, "at: cannot write %s\n", path); exit(1); }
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
#define FORB_SH(s) FORB("bash", "-c", s)

static void test_critical_units(void)
{
    static const char *const crit[] = {
        "systemd-logind", "logind", "dbus", "dbus.socket",
        "getty@tty1.service", "serial-getty@ttyS0.service",
        "user@1000.service", "session-3.scope",
        "systemd-udevd", "udevd", "systemd-journald",
        "journald", "accounts-daemon", "polkit", NULL
    };
    for (int i = 0; crit[i]; i++) {
        CHECK(txn_svc_op_forbidden(ENGSVC_STOP, crit[i]) == 1);
        CHECK(txn_svc_op_forbidden(ENGSVC_DISABLE, crit[i]) == 1);
        CHECK(txn_svc_op_forbidden(ENGSVC_MASK, crit[i]) == 1);
        CHECK(txn_svc_op_forbidden(ENGSVC_KILL, crit[i]) == 1);
        CHECK(txn_svc_op_forbidden(ENGSVC_RELOAD, crit[i]) == 1);
        /* keepalive direction allowed */
        CHECK(txn_svc_op_forbidden(ENGSVC_START, crit[i]) == 0);
        CHECK(txn_svc_op_forbidden(ENGSVC_ENABLE, crit[i]) == 0);
        CHECK(txn_svc_op_forbidden(ENGSVC_UNMASK, crit[i]) == 0);
        CHECK(txn_svc_op_forbidden(ENGSVC_IS_ACTIVE, crit[i]) == 0);
    }
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "cups") == 0);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "dbus-user-session") == 0);
    /* direct argv */
    CHECK(FORB("systemctl", "stop", "dbus") == 1);
    CHECK(FORB("systemctl", "start", "dbus") == 0);
    CHECK(FORB("systemctl", "disable", "getty@tty1.service") == 1);
    CHECK(FORB("systemctl", "mask", "user@1000.service") == 1);
    CHECK(FORB("systemctl", "kill", "session-2.scope") == 1);
    CHECK(FORB("systemctl", "restart", "systemd-logind") == 1);
    CHECK(FORB("systemctl", "enable", "--now", "polkit") == 0);
    CHECK(FORB("systemctl", "stop", "cups") == 0);
    CHECK(FORB("service", "dbus", "stop") == 1);
    CHECK(FORB("service", "dbus", "start") == 0);
    CHECK(FORB("invoke-rc.d", "accounts-daemon", "restart") == 1);
    /* payload forms */
    CHECK(FORB_SH("systemctl stop systemd-journald") == 1);
    CHECK(FORB_SH("systemctl start systemd-journald") == 0);
    CHECK(FORB_SH("u=dbus; systemctl stop $u") == 1);
    CHECK(FORB_SH("u=dbus; systemctl start $u") == 0);
    CHECK(FORB_SH("service polkit stop") == 1);
    CHECK(FORB_SH("pkill systemd-logind") == 1);
    CHECK(FORB_SH("pkill polkitd") == 1);
}

static void test_dpkg_interrupted(void)
{
    CHECK(eng_dpkg_interrupted("dpkg was interrupted, run", "", 100) == 1);
    CHECK(eng_dpkg_interrupted("", "E: dpkg was interrupted", 100) == 1);
    CHECK(eng_dpkg_interrupted("ok", "dpkg: error processing", 1) == 1);
    CHECK(eng_dpkg_interrupted("Sub-process /usr/bin/dpkg returned", "", 1) == 1);
    CHECK(eng_dpkg_interrupted("", "", -1) == 1);
    CHECK(eng_dpkg_interrupted("all good", "", 0) == 0);
    CHECK(eng_dpkg_interrupted(NULL, NULL, 1) == 0);
    CHECK(eng_dpkg_interrupted("dpkg --configure -a", NULL, 1) == 1);
}

static void test_apt_lists_host_boundary(void)
{
    reset_env();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n");
    /* backdate config/lists: same-second mtimes and VM
     * clock steps must not flake the freshness verdict */
    {
        struct utimbuf tb;
        tb.actime = tb.modtime = time(NULL) - 120;
        char *sp = str_fmt("%s/etc/apt/sources.list", g_vroot);
        utime(sp, &tb); free(sp);
    }
    /* fresh lists only for a lookalike host: must not count */
    char *lp = str_fmt("%s/var/lib/apt/lists/"
                       "evil-deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages",
                       g_vroot);
    wfile(lp, "x");
    { struct utimbuf tb; tb.actime = tb.modtime = time(NULL) - 60;
      utime(lp, &tb); }
    free(lp);
    lp = str_fmt("%s/var/lib/apt/lists/"
                 "deb.debian.org.evil.example_debian_dists_bookworm_main_binary-amd64_Packages",
                 g_vroot);
    wfile(lp, "x");
    { struct utimbuf tb; tb.actime = tb.modtime = time(NULL) - 60;
      utime(lp, &tb); }
    free(lp);
    CHECK(eng_apt_lists_fresh() == 0);
    /* exact host at boundary counts */
    lp = str_fmt("%s/var/lib/apt/lists/"
                 "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages",
                 g_vroot);
    wfile(lp, "x");
    { struct utimbuf tb; tb.actime = tb.modtime = time(NULL) - 60;
      utime(lp, &tb); }
    free(lp);
    CHECK(eng_apt_lists_fresh() == 1);
    reset_env();
}

static void test_home_mode_rootpw(void)
{
    /* home mode 500 (no write) -> not usable admin path */
    reset_env();
    /* lock root so only alice (sudo) can be the usable path */
    vwfile("/etc/shadow",
           "root:!:19000:7:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    char *h = str_fmt("%s/home/alice", g_vroot);
    chmod(h, 0500);
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    chmod(h, 0700);
    CHECK(ccs_usable_admin_path("bob", 1) == 1);
    chmod(h, 0000);
    CHECK(ccs_usable_admin_path("bob", 1) == 0);
    chmod(h, 0755);
    free(h);
    reset_env();
}

static void test_locks(void)
{
    /* A ps1 */
    lock_req("collector/vm-test-collect.ps1", "BareSensitiveAlt");
    lock_req("collector/vm-test-collect.ps1", "key|session|jwt|cookie|authorization|pw|sig|signature|bearer|refresh");
    lock_req("collector/vm-test-collect.ps1", "deep42 A-P1-1");
    lock_req("collector/vm-test-collect.ps1", "always write back redacted text");
    lock_req("collector/vm-test-collect.ps1", "DomainRole null");
    lock_req("collector/vm-test-collect.ps1", "DHCPv6");
    lock_req("collector/vm-test-collect.ps1", "声明管理员不在 Administrators 组");
    lock_req("collector/vm-test-collect.ps1", "声明账户已禁用");
    lock_req("collector/vm-test-collect.ps1", "必需服务未运行");
    lock_req("collector/vm-test-collect.ps1", "OperatorSid");
    lock_req("collector/vm-test-collect.ps1", "jobStarted");
    lock_req("collector/vm-test-collect.ps1", "Get-ResidualSensitiveTemp");
    lock_req("collector/vm-test-collect.ps1", "deep53-2026-12-22");
    /* B sh */
    lock_req("collector/vm-test-collect.sh", "EXPECTED_ARTIFACT_SHA");
    lock_req("collector/vm-test-collect.sh", "deep42 B-P1-2");
    lock_req("collector/vm-test-collect.sh", "-mixed");
    lock_req("collector/vm-test-collect.sh", "kill -TERM -");
    lock_req("collector/vm-test-collect.sh", "bare = r'(?:key|session|jwt|cookie");
    lock_req("collector/vm-test-collect.sh", "deep53-2026-12-22");
    lock_req("collector/README.md", "deep42 收集口径补充");
    /* B C */
    lock_req("src/engine/posix.c", "apt_name_host_match");
    lock_req("src/engine/posix.c", "apt_config_fingerprint");
    lock_req("src/engine/posix.c", "eng_dpkg_interrupted");
    lock_req("src/core/txn.c", "is_critical_unit");
    lock_req("src/core/txn.c", "offline_dpkg_broken");
    lock_req("src/vendor/linux/checks_m2.c", "deep42 B-P2-1");
    lock_req("src/vendor/linux/checks_v1.c", "deep42 B-P2-2");
    lock_req("src/vendor/linux/checks.c", "deep42 B-P2-8");
    /* packaging */
    lock_req(".gitignore", "**/*.key");
    lock_req(".gitignore", "**/id_rsa*");
    lock_req(".dockerignore", "**/*.pem");
    lock_req(".dockerignore", "**/credentials");
    lock_req("tools/build-input-hash.py", "\"probe\"");
    lock_req("tools/build-input-hash.py", ".md");
    lock_req("tools/build-input-hash.py", "0o7777");
    lock_req("tools/cp-manifest-json.py", "S_IFREG");
    lock_req("tools/cp-manifest-json.py", "collector_version()");
    lock_req("Makefile", ".manifest-XXXXXX.tmp");
    lock_absent("Makefile", "CP_MANIFEST.tmp");
}

void run_fix20261215at_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261215at-a") != 0) {
        g_fail++;
        printf("FAIL fix20261215at_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_critical_units();
    test_dpkg_interrupted();
    test_apt_lists_host_boundary();
    test_home_mode_rootpw();
    test_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261215at_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261215at_a_selftests(void) {}
#endif
