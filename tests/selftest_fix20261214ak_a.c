/* selftest_fix20261214ak_a.c — deep33 回归组。
 * A: 引擎防锁死门/期望管理员可用/HKCU 残余/source-lock。
 * B: custom cmd_empty 链式、argv 承载工具、payload 词表、
 * 可用管理员 PAM 路径析取/Cmnd_Alias/faillock/wheel/tally2、
 * 注册表严格解析。collector ps1/sh 以 source-lock 覆盖。 */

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
#include "../src/engine/winutil.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks.h"

#ifndef CCS_NO_SELFTEST
int custom_test_cmd_empty_forbidden(const char *cmd);
#endif

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261214ak_a_selftest_failures(void) { return g_fail; }
int fix20261214ak_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ak_a: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_ak_a: cfg_load failed\n");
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
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/login", "auth include common-auth\n");
    vwfile("/etc/pam.d/sudo", "auth include common-auth\n");
}
static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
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
    int hit = big && strstr(big, needle) != NULL;
    free(big);
    return hit;
}
static void source_lock(const char *file, const char *needle)
{
    if (!file_contains(file, needle)) {
        /* 源码相对路径不可达（解压树外）与真缺失无法区分时，
         * 以文件存在性判定：文件在场但无 needle 即 FAIL。 */
        FILE *f = fopen(file, "rb");
        if (!f) {
            g_skip++;
            printf("SKIP source-lock %s\n", file);
            return;
        }
        fclose(f);
        g_fail++;
        printf("FAIL source-lock %s missing %s\n", file, needle);
        return;
    }
    g_pass++;
    printf("PASS source-lock %s %s\n", file, needle);
}

static void test_custom_chaining(void)
{
#ifndef CCS_NO_SELFTEST
    CHECK(custom_test_cmd_empty_forbidden("cat /etc/hostname; reboot") == 1);
    CHECK(custom_test_cmd_empty_forbidden("echo x | shutdown -h now") == 1);
    CHECK(custom_test_cmd_empty_forbidden(
        "systemctl is-active lightdm; systemctl isolate graphical.target") == 1);
    CHECK(custom_test_cmd_empty_forbidden("service lightdm stop; echo status") == 1);
    CHECK(custom_test_cmd_empty_forbidden("printf x && telinit 3") == 1);
    CHECK(custom_test_cmd_empty_forbidden("test -f /etc/passwd || init 1") == 1);
    CHECK(custom_test_cmd_empty_forbidden("[ -f /etc/passwd ] ; win32shutdown") == 1);
    CHECK(custom_test_cmd_empty_forbidden("cat /etc/hostname") == 0);
    CHECK(custom_test_cmd_empty_forbidden("service lightdm status") == 0);
    CHECK(custom_test_cmd_empty_forbidden("service lightdm restart") == 1);
    CHECK(custom_test_cmd_empty_forbidden("service lightdm status extra") == 1);
#endif
}

#define FORB(...) txn_step_forbidden((const char *const[]){__VA_ARGS__, NULL})
static void test_txn_carriers(void)
{
    CHECK(FORB("find", "/tmp", "-exec", "reboot", "{}", ";") == 1);
    CHECK(FORB("find", "/tmp", "-execdir", "shutdown", "-h", "now", ";") == 1);
    CHECK(FORB("su", "-c", "reboot") == 1);
    CHECK(FORB("su", "root", "-c", "systemctl", "isolate", "graphical.target") == 1);
    CHECK(FORB("runuser", "-u", "root", "--", "reboot") == 1);
    CHECK(FORB("runuser", "-c", "reboot", "root") == 1);
    CHECK(FORB("capsh", "--command=reboot") == 1);
    CHECK(FORB("parallel", "reboot", ":::", "x") == 1);
    CHECK(FORB("systemd-nspawn", "-D", "/mnt", "reboot") == 1);
    CHECK(FORB("toybox", "reboot") == 1);
    CHECK(FORB("setpriv", "--reuid=0", "reboot") == 1);
    CHECK(FORB("s6-setuidgid", "root", "reboot") == 1);
    CHECK(FORB("chpst", "-u", "root", "reboot") == 1);
    CHECK(FORB("sudo", "FOO=bar", "reboot") == 1);
    CHECK(FORB("loginctl", "-H", "host", "terminate-session", "1") == 1);
    CHECK(FORB("machinectl", "--machine=vm", "terminate") == 1);
    CHECK(FORB("kill", "lightdm") == 1);
    CHECK(FORB("pkill", "gdm3") == 1);
    CHECK(FORB("systemctl", "daemon-reexec") == 1);
    CHECK(FORB("systemctl", "soft-reboot") == 1);
    CHECK(FORB("systemctl", "--no-block", "isolate", "graphical.target") == 1);
    CHECK(FORB("systemctl", "--root=/mnt", "set-default", "graphical.target") == 1);
    CHECK(FORB("init", "3") == 1);
    CHECK(FORB("telinit", "1") == 1);
    CHECK(FORB("init", "q") == 0);
    CHECK(FORB("apt-get", "install", "-y", "gdm3") == 1);
    CHECK(FORB("aptitude", "install", "lightdm") == 1);
    CHECK(FORB("dpkg", "-i", "/tmp/gdm3_1.0_amd64.deb") == 1);
    CHECK(FORB("dpkg", "--unpack", "/tmp/lightdm.deb") == 1);
    CHECK(FORB("apk", "add", "gdm") == 1);
    CHECK(FORB("emerge", "gdm") == 1);
    CHECK(FORB("xbps-install", "lightdm") == 1);
    CHECK(FORB("service", "lightdm", "stop") == 1);
    CHECK(FORB("invoke-rc.d", "gdm3", "restart") == 1);
    CHECK(FORB("update-alternatives", "--set", "x-session-manager",
               "/usr/bin/foo") == 1);
    CHECK(FORB("reagentc", "/boottore") == 1);
    CHECK(FORB("bcdboot", "C:\\Windows") == 1);
    CHECK(FORB("cmd", "/c", "Win32Shutdown") == 1);
    CHECK(FORB("grub2-set-default", "0") == 1);
    CHECK(FORB("systemctl", "restart", "lightdm@tty1.service") == 1);
    CHECK(FORB("systemctl", "is-active", "lightdm") == 0);
    CHECK(FORB("apt-get", "install", "-y", "vim") == 0);
    CHECK(FORB("apt-get", "-s", "install", "gdm3") == 0);
    CHECK(FORB("service", "lightdm", "status") == 0);
    CHECK(FORB("su", "alice") == 0);
    /* stdin 承载面 */
    CHECK(txn_step_forbidden_stdin(
        (const char *const[]){"su", NULL}, "reboot\n") == 1);
    CHECK(txn_step_forbidden_stdin(
        (const char *const[]){"at", "now", NULL}, "shutdown -h now\n") == 1);
    CHECK(txn_step_forbidden_stdin(
        (const char *const[]){"bash", NULL}, "echo hi\n") == 0);
    /* 解释器脚本文件内容 */
    char *bad = spath("bad.sh");
    wfile(bad, "#!/bin/sh\nreboot\n");
    CHECK(FORB("bash", bad) == 1);
    char *good = spath("good.sh");
    wfile(good, "#!/bin/sh\necho hi\n");
    CHECK(FORB("bash", good) == 0);
    spath_release(bad);
    spath_release(good);
    /* payload 动态执行 fail-closed */
    CHECK(FORB("powershell", "-Command", "iex $x") == 1);
    CHECK(FORB("powershell", "-Command",
               "[Convert]::FromBase64String("
               "'cmVib290OyBlY2hvIHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4')") == 1);
    CHECK(FORB("powershell", "-Command",
               "[Convert]::FromBase64String($x)") == 1);
}

static void test_pam_paths(void)
{
    /* login 路径拒绝但 DM 路径可达：析取而非合取 */
    reset_env();
    vwfile("/etc/pam.d/login", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/lightdm", "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* DM 与 login 均拒绝：真不可用 */
    reset_env();
    vwfile("/etc/pam.d/login", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* sudo 栈拒绝只否决 PASSWD grant，NOPASSWD 仍可用 */
    reset_env();
    vwfile("/etc/pam.d/sudo", "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/pam.d/sudo", "auth requisite pam_deny.so\n");
    vwfile("/etc/sudoers", "alice ALL=(ALL) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* Cmnd_Alias runas=other 不算 root grant */
    reset_env();
    vwfile("/etc/sudoers",
           "Cmnd_Alias X = (other) ALL\n"
           "alice ALL = X\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* alias 内 PASSWD 覆盖外层 NOPASSWD */
    reset_env();
    vwfile("/etc/pam.d/sudo", "auth requisite pam_deny.so\n");
    vwfile("/etc/sudoers",
           "Cmnd_Alias X = PASSWD: ALL\n"
           "alice ALL = NOPASSWD: X\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* alias 内 NOPASSWD 覆盖外层 PASSWD */
    reset_env();
    vwfile("/etc/pam.d/sudo", "auth requisite pam_deny.so\n");
    vwfile("/etc/sudoers",
           "Cmnd_Alias X = NOPASSWD: ALL\n"
           "alice ALL = PASSWD: X\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* pam_wheel：alice 不在 wheel，sudo 栈 wheel 拒绝 */
    reset_env();
    vwfile("/etc/pam.d/sudo",
           "auth required pam_wheel.so group=wheel\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* pam_tally2 tally 非空保守拒绝 */
    reset_env();
    vwfile("/var/log/tallylog", "x");
    vwfile("/etc/pam.d/sudo",
           "auth required pam_tally2.so file=/var/log/tallylog\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* required 2FA 未知模块否决 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_google_authenticator.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* deep40 B-P2: succeed_if shell 已建模命中 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth sufficient pam_succeed_if.so user = alice shell = /bin/bash\n"
           "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth sufficient pam_succeed_if.so user = alice shell = /bin/zsh\n"
           "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* pam_access ALL EXCEPT LOCAL 不匹配本地 */
    reset_env();
    vwfile("/etc/security/access.conf", "- : ALL : ALL EXCEPT LOCAL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_access.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* pam_time sshd-only 规则不否决本地 */
    reset_env();
    vwfile("/etc/security/time.conf", "sshd;*;alice;Al0000-0000\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_time.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

static void test_win_helpers(void)
{
    char *expected[] = {(char *)"alice", (char *)"bob"};
    CHECK(win_expected_admin_usable(
        "alice|True|S-1-5-21-1-1000|ok\n", expected, 2) == 1);
    CHECK(win_expected_admin_usable(
        "alice|False|S-1-5-21-1-1000|ok\n", expected, 2) == 0);
    CHECK(win_expected_admin_usable(
        "alice|True|S-1-5-21-1-1000|expired\n", expected, 2) == 0);
    CHECK(win_expected_admin_usable(
        "NestedGroup|unknown|S-1-5-21-1-1100|unknown\n", expected, 2) == 0);
    CHECK(win_expected_admin_usable(
        "carol|True|S-1-5-21-1-1002|ok\n", expected, 2) == 0);
    long v = -1;
    CHECK(win_parse_dword_data("0x1", &v) == 0 && v == 1);
    CHECK(win_parse_dword_data(" 42 \r\n", &v) == 0 && v == 42);
    CHECK(win_parse_dword_data("42junk", &v) != 0);
    CHECK(win_parse_dword_data("-1", &v) != 0);
    CHECK(win_parse_dword_data("4294967296", &v) != 0);
    CHECK(win_parse_dword_data("", &v) != 0);
    char name[128], type[64], data[256];
    CHECK(win_parse_reg_value_line(
        "    Foo REG_FOO Bar    REG_SZ    baz",
        name, sizeof(name), type, sizeof(type), data, sizeof(data)) == 0);
    CHECK(strcmp(name, "Foo REG_FOO Bar") == 0);
    CHECK(strcmp(type, "REG_SZ") == 0);
    CHECK(strcmp(data, "baz") == 0);
    CHECK(win_parse_reg_value_line(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Foo",
        name, sizeof(name), type, sizeof(type), data, sizeof(data)) != 0);
}

static void test_source_locks(void)
{
    source_lock("src/vendor/windows/checks.c", "win_expected_admin_usable");
    source_lock("src/vendor/windows/checks_win_a.c", "ObjectClass");
    source_lock("src/core/schema.c", "expected_account_operators");
    source_lock("configs/profiles/win11.conf", "detect.0.expect_contains = 10.0.");
    source_lock("src/vendor/linux/checks_v1.c", "Acquire::https::Pipeline-Depth=5");
    source_lock("src/engine/windows.c", "GetComputerNameA");
    /* collector 在仓库外：相对路径不可达时 SKIP，不误报 */
    source_lock("../proactivity/vm-test-collector/vm-test-collect.ps1",
                "Redact-SensitiveXmlText");
    source_lock("../proactivity/vm-test-collector/vm-test-collect.ps1",
                "37f-cis-diagnostic-blindspots");
    source_lock("../proactivity/vm-test-collector/vm-test-collect.sh",
                "63 键");
}

void run_fix20261214ak_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ak-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ak_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_custom_chaining();
    test_txn_carriers();
    test_pam_paths();
    test_win_helpers();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261214ak_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ak_a_selftests(void) {}
#endif
