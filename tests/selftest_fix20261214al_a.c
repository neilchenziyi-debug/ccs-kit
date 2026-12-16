/* selftest_fix20261214al_a.c — deep34 回归组。
 * A: 平台门/Windows 中央防线/受保护路径/collector source-lock。
 * B: PAM include/未知模块/分栈/pam_access、FS 内容检查、
 * sudoers 别名、重复账户首条、services 后缀。 */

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
#include "../src/core/registry.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261214al_a_selftest_failures(void) { return g_fail; }
int fix20261214al_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_al_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_al_a: cfg_load failed\n");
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
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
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

#define FORB(...) txn_step_forbidden((const char *const[]){__VA_ARGS__, NULL})

static void test_central_guard(void)
{
    /* A-P1-2 Windows 承载 */
    CHECK(FORB("logoff") == 1);
    CHECK(FORB("tsdiscon", "1") == 1);
    CHECK(FORB("sysprep", "/generalize") == 1);
    CHECK(FORB("taskkill", "/im", "winlogon.exe", "/f") == 1);
    CHECK(FORB("taskkill", "/im", "notepad.exe") == 0);
    CHECK(FORB("sc", "stop", "NTDS") == 1);
    CHECK(FORB("sc", "\\\\DC1", "stop", "Netlogon") == 1);
    CHECK(FORB("sc", "query", "NTDS") == 0);
    CHECK(FORB("sc", "start", "NTDS") == 0);
    CHECK(FORB("net", "stop", "dns") == 1);
    CHECK(FORB("net", "start", "dns") == 0);
    CHECK(FORB("powershell", "-Command", "logoff") == 1);
    CHECK(FORB("powershell", "-Command",
               "auditpol /set /subcategory:Logoff /success:enable") == 0);
    CHECK(FORB("powershell", "-Command",
               "Stop-Service -Name NTDS -Force") == 1);
    CHECK(FORB("busctl", "call", "org.freedesktop.login1",
               "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
               "PowerOff", "b", "false") == 1);
    CHECK(FORB("machinectl", "shell", "root@.host") == 1);
    CHECK(FORB("machinectl", "status") == 0);
    CHECK(FORB("ssh", "localhost", "reboot") == 1);
    CHECK(FORB("ssh", "example.com", "reboot") == 1); /* deep50 B-P1-4 */
    /* A-P1-3 受保护路径 */
    CHECK(FORB("rm", "-rf", "C:\\Windows\\SYSVOL") == 1);
    CHECK(FORB("rm", "C:\\Windows\\System32\\config\\SAM") == 1);
    CHECK(FORB("rm", "C:\\bootmgr") == 1);
    CHECK(FORB("dd", "if=/dev/zero", "of=/proc/sysrq-trigger") == 1);
    /* SVC 中央判定 */
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "NTDS") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_DISABLE, "dns") == 1);
    CHECK(txn_svc_op_forbidden(ENGSVC_START, "NTDS") == 0);
    CHECK(txn_svc_op_forbidden(ENGSVC_ENABLE, "NTDS") == 0);
    CHECK(txn_svc_op_forbidden(ENGSVC_IS_ACTIVE, "NTDS") == 0);
    CHECK(txn_svc_op_forbidden(ENGSVC_STOP, "cups") == 0);
}

static void test_fs_content(void)
{
    reset_env();
    char *bdir = spath("backup");
    mkdir_p(bdir, 0700);
    struct txn_round *rd = txn_round_begin(bdir, NULL);
    CHECK(rd != NULL);
    if (!rd) { spath_release(bdir); return; }
    struct txn *t = txn_new(rd, "al-fs", 1);
    CHECK(t != NULL);
    if (t) {
        /* B-P1-4 高风险路径写重启载荷拒绝排队 */
        CHECK(txn_queue_fs_write(t, "/etc/cron.d/evil",
                                 "* * * * * root reboot\n") != 0);
        CHECK(txn_queue_fs_write(t,
              "/etc/systemd/system/evil.service",
              "[Service]\nExecStart=/sbin/shutdown -h now\n") != 0);
        CHECK(txn_queue_fs_append(t, "/etc/profile.d/evil.sh",
                                  "reboot\n") != 0);
        /* 普通路径文档与 aide unit 放行 */
        CHECK(txn_queue_fs_write(t, "/etc/motd",
                                 "reboot maintenance window\n") == 0);
        CHECK(txn_queue_fs_write(t,
              "/etc/systemd/system/aidecheck.service",
              "[Service]\nExecStart=/usr/bin/aide --check\n"
              "[Install]\nWantedBy=timers.target\n") == 0);
        CHECK(txn_queue_fs_append(t, "/etc/profile.d/tmout.sh",
                                  "TMOUT=900\nreadonly TMOUT\n") == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    spath_release(bdir);
}

static void test_pam(void)
{
    /* B-P1-1 自定义 include 含 deny 否决 */
    reset_env();
    vwfile("/etc/pam.d/login", "auth include my-auth\n");
    vwfile("/etc/pam.d/my-auth", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* substack + @include */
    reset_env();
    vwfile("/etc/pam.d/login", "auth substack my-auth\n");
    vwfile("/etc/pam.d/my-auth", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/lightdm", "@include my-auth\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* 未知 required 模块否决；sufficient 未知不终止 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unknown_xyz.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth sufficient pam_unknown_xyz.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* auth/account 分栈：account deny 否决 */
    reset_env();
    vwfile("/etc/pam.d/common-account",
           "account requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* B-P1-2 pam_access 未入栈不套用 */
    reset_env();
    vwfile("/etc/security/access.conf", "-:ALL:ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* pam_access 入栈 + file= 自定义 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_access.so file=/etc/security/my-access.conf\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/security/my-access.conf", "-:alice:ALL\n");
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* origin tty + EXCEPT：alice 例外放行 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_access.so\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/security/access.conf", "-:ALL EXCEPT alice:tty*\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

static void test_sudoers_dup(void)
{
    /* B-P2-4 ALL 主体 / Runas/Host 别名 / 多定义 / !authenticate */
    reset_env();
    vwfile("/etc/sudoers", "ALL ALL=(ALL) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "Runas_Alias ROOTS = root, bob\n"
           "Host_Alias LOCAL = ALL\n"
           "alice LOCAL=(ROOTS) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "User_Alias ADMINS = alice : Cmnd_Alias SHELLS = ALL\n"
           "ADMINS ALL=(root) NOPASSWD: SHELLS\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults!authenticate\n"
           "alice ALL=(root) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* B-P2-5 重复账户首条：首条禁用口令、次条可用不算 */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:!:19000:7:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\n"
           "alice:x:1000:\nbob:x:1001:\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

static void test_source_locks(void)
{
    /* A-P1-1 平台门 */
    source_lock("src/main.c", "unsupported_platform_error");
    source_lock("src/core/txn.c", "eng_win_critical_service");
    source_lock("src/core/txn.c", "fs_content_forbidden");
    source_lock("src/vendor/linux/checks.c", "pam_stack_denied_rec");
    source_lock("src/vendor/linux/checks.c", "PAM_ORIGIN_DM");
    source_lock("configs/fix_tier_defaults.conf",
                "checks.win_server_dc_policy.fix_enabled = 0");
    /* collector 正确相对路径（仓库根 ../../proactivity） */
    source_lock("../../proactivity/vm-test-collector/vm-test-collect.ps1",
                "Domain-Missing-Module-Text");
    source_lock("../../proactivity/vm-test-collector/vm-test-collect.ps1",
                "DC 本地面不适用");
    source_lock("../../proactivity/vm-test-collector/vm-test-collect.ps1",
                "artifact 不是叶名");
    source_lock("../../proactivity/vm-test-collector/vm-test-collect.sh",
                "manifest_parse_strict");
    source_lock("../../proactivity/vm-test-collector/vm-test-collect.sh",
                "FIX_NO_TTY");
    source_lock("../../proactivity/vm-test-collector/README.md",
                "deep34 收集口径补充");
}

void run_fix20261214al_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214al-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214al_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_central_guard();
    test_fs_content();
    test_pam();
    test_sudoers_dup();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261214al_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214al_a_selftests(void) {}
#endif
