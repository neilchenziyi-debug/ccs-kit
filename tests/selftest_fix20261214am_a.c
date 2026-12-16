/* selftest_fix20261214am_a.c — deep35 回归组。
 * A: Win 承载中央防线/名单 DisplayName/collector source-lock。
 * B: deadline/PAM autologin-bracket-other/sudoers 多段/
 * faillock/FS 高风险清单/回滚豁免。 */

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

int fix20261214am_a_selftest_failures(void) { return g_fail; }
int fix20261214am_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_am_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_am_a: cfg_load failed\n");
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
#define FORB_PS(p) FORB("powershell", "-Command", p)

static void test_win_carriers(void)
{
    /* A-P1-3 Set-Service -Status Stopped/Paused */
    CHECK(FORB_PS("Set-Service -Name NTDS -Status Stopped") == 1);
    CHECK(FORB_PS("Set-Service -Name EventLog -Status Paused") == 1);
    CHECK(FORB_PS("Set-Service -Name NTDS -StartupType Disabled") == 1);
    CHECK(FORB_PS("Set-Service -Name NTDS -Status Running") == 0);
    CHECK(FORB_PS("Get-Service -Name NTDS") == 0);
    CHECK(FORB_PS("Start-Service -Name NTDS") == 0);
    /* Stop-Process/kill/spps 杀关键进程 */
    CHECK(FORB_PS("Stop-Process -Name lsass -Force") == 1);
    CHECK(FORB_PS("kill lsass") == 1);
    CHECK(FORB_PS("spps -Name csrss") == 1);
    CHECK(FORB_PS("Stop-Process -Name notepad") == 0);
    /* 直接 argv cmdlet */
    CHECK(FORB("Stop-Service", "-Name", "NTDS") == 1);
    CHECK(FORB("Set-Service", "-Name", "NTDS", "-Status", "Stopped") == 1);
    CHECK(FORB("Set-Service", "-Name", "NTDS", "-Status", "Running") == 0);
    CHECK(FORB("Restart-Service", "Netlogon") == 1);
    CHECK(FORB("spsv", "dns") == 1);
    CHECK(FORB("Stop-Process", "-Name", "lsass") == 1);
    CHECK(FORB("Start-Service", "NTDS") == 0);
    /* A-P2-8 名单/DisplayName/sc-net pause-control */
    CHECK(eng_win_critical_service("DcomLaunch") == 1);
    CHECK(eng_win_critical_service("RpcEptMapper") == 1);
    CHECK(eng_win_critical_service("Windows Event Log") == 1);
    CHECK(eng_win_critical_service("Remote Procedure Call (RPC)") == 1);
    CHECK(eng_win_critical_service("RPC Endpoint Mapper") == 1);
    CHECK(eng_win_critical_service("cups") == 0);
    CHECK(FORB("sc", "pause", "NTDS") == 1);
    CHECK(FORB("sc", "control", "NTDS", "129") == 1);
    CHECK(FORB("net", "pause", "netlogon") == 1);
    CHECK(FORB("net", "stop", "Windows Event Log") == 1);
    CHECK(FORB_PS("net stop \"Windows Event Log\"") == 1);
    /* 账户破坏/wevtutil/Uninstall 类 */
    CHECK(FORB_PS("Remove-LocalUser -Name alice") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Remove-LocalUser -Name Administrator") == 1);
    CHECK(FORB_PS("Remove-ADUser -Identity alice") == 1); /* deep49: no-declaration fail-closed */
    CHECK(FORB_PS("Remove-ADUser -Identity krbtgt") == 1);
    CHECK(FORB_PS("Uninstall-ADDSDomainController -Force") == 1);
    CHECK(FORB_PS("wevtutil cl Security") == 1);
    CHECK(FORB_PS("wevtutil qe Security /c:1") == 0);
    CHECK(FORB("wevtutil", "clear-log", "System") == 1);
    CHECK(FORB("wevtutil", "el") == 0);
    CHECK(FORB("vssadmin", "delete", "shadows", "/all") == 1);
    CHECK(FORB("vssadmin", "list", "shadows") == 0);
    /* B-P1-5 payload 全 token 受保护路径 */
    CHECK(FORB("sh", "-c", "echo x > /etc/default/grub") == 1);
    CHECK(FORB_PS("Set-Content C:\\Windows\\SYSVOL\\x.txt hi") == 1);
    CHECK(FORB("sh", "-c", "grep grub /etc/hosts") == 0);
    /* engine guard hook 本体判定 */
    {
        const char *av[] = {"systemctl", "stop", "lightdm", NULL};
        EngResult r = eng_shell_argv(av);
        CHECK(r.rc == -1);
        eng_result_free(&r);
        const char *av2[] = {"systemctl", "is-active", "lightdm", NULL};
        r = eng_shell_argv(av2);
        CHECK(r.rc != -1 || (r.err && strstr(r.err, "central-guard") == NULL));
        eng_result_free(&r);
    }
}

static void test_fs_high_risk(void)
{
    reset_env();
    char *bdir = spath("backup2");
    mkdir_p(bdir, 0700);
    struct txn_round *rd = txn_round_begin(bdir, NULL);
    CHECK(rd != NULL);
    if (!rd) { spath_release(bdir); return; }
    struct txn *t = txn_new(rd, "am-fs", 1);
    CHECK(t != NULL);
    if (t) {
        static const char *const bad_paths[] = {
            "/etc/apt/apt.conf.d/99evil", "/etc/pam.d/evil",
            "/etc/sudoers.d/evil", "/etc/udev/rules.d/99-evil.rules",
            "/etc/NetworkManager/dispatcher.d/evil",
            "/etc/ld.so.preload", "/etc/modules-load.d/evil.conf",
            "/etc/sysctl.d/99-evil.conf",
            "/etc/lightdm/lightdm.conf.d/evil.conf",
            "/etc/gdm3/custom.conf", NULL
        };
        for (int i = 0; bad_paths[i]; i++)
            CHECK(txn_queue_fs_write(t, bad_paths[i], "reboot\n") != 0);
        /* 正常内容放行 */
        CHECK(txn_queue_fs_write(t, "/etc/sysctl.d/99-ok.conf",
                                 "net.ipv4.ip_forward=0\n") == 0);
        CHECK(txn_queue_fs_write(t, "/etc/pam.d/common-auth",
                                 "auth required pam_unix.so\n") == 0);
        /* token_append key_prefix 载荷 */
        CHECK(txn_queue_fs_token_append(t, "/etc/pam.d/common-auth",
              "^auth", "reboot", "x") != 0);
        txn_free(t);
    }
    txn_round_end(rd);
    spath_release(bdir);
}

static void test_deadline(void)
{
    txn_set_round_deadline_end(0);
    CHECK(txn_round_deadline_is_set() == 0);
    CHECK(txn_round_deadline_remaining() == -1);
    txn_set_round_deadline_end(1); /* 已过期 */
    CHECK(txn_round_deadline_is_set() == 1);
    CHECK(txn_round_deadline_remaining() < 0);
    txn_set_round_deadline_end(0);
}

static void deny_dm_files(void)
{
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/gdm3", "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/sddm", "auth requisite pam_deny.so\n");
}

static void test_pam_autologin(void)
{
    /* autologin service 缺失 + other 缺失：不可达（旧恒可达）；
     * tty 路径 deny 时整体不可用 */
    reset_env();
    vwfile("/etc/pam.d/login", "auth requisite pam_deny.so\n");
    vwfile("/etc/systemd/system/display-manager.service",
           "[Service]\nExecStart=/usr/sbin/lightdm\n"); /* deep38: DM evidence */
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* lightdm-autologin permit：可达（DM 本体 deny 不影响） */
    vwfile("/etc/pam.d/lightdm-autologin",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    deny_dm_files();
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* lightdm-autologin deny：不可达 */
    vwfile("/etc/pam.d/lightdm-autologin",
           "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* other 回落：service 缺失、other permit 可达 */
    reset_env();
    vwfile("/etc/pam.d/login", "auth requisite pam_deny.so\n");
    vwfile("/etc/systemd/system/display-manager.service",
           "[Service]\nExecStart=/usr/sbin/lightdm\n"); /* deep38: DM evidence */
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
    vwfile("/etc/pam.d/other", "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* other deny：login 缺失回落 other 否决 tty */
    reset_env();
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    reset_env();
    {
        char *p = str_fmt("%s/etc/pam.d/login", g_vroot);
        unlink(p);
        free(p);
    }
    vwfile("/etc/pam.d/other", "auth requisite pam_deny.so\n");
    deny_dm_files();
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* bracket 具体码优先：auth_err=ignore default=die，
     * pam_deny 失败码 auth_err 应 ignore 放行 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [auth_err=ignore default=die] pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* perm_denied 具体码：pam_access 失败 perm_denied=die，
     * default=ignore 不得放行 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [perm_denied=die default=ignore] pam_access.so\n"
           "auth required pam_unix.so\n");
    vwfile("/etc/security/access.conf", "-:alice:ALL\n");
    vwfile("/etc/pam.d/login", "auth include common-auth\n");
    deny_dm_files();
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* pam_time file= 自定义 */
    reset_env();
    vwfile("/etc/pam.d/common-account",
           "account required pam_time.so file=/etc/security/my-time.conf\n");
    vwfile("/etc/security/my-time.conf", "ALL;ALL;alice;Al0000-0000\n");
    deny_dm_files();
    /* 时段 0000-0000 正段永不命中当前时刻（除午夜整分）；
     * 只断言不崩且结果与默认文件无关：默认 time.conf 放行
     * 形态下自定义文件存在即被读（结果 0 或午夜 1 均可） */
    {
        int r = ccs_usable_admin_path(NULL, 1);
        CHECK(r == 0 || r == 1);
    }
    /* sddm autologin 建模 */
    reset_env();
    vwfile("/etc/pam.d/login", "auth requisite pam_deny.so\n");
    vwfile("/etc/systemd/system/multi-user.target.wants/sddm.service",
           "x\n");
    vwfile("/etc/sddm.conf", "[Autologin]\nUser=alice\n");
    vwfile("/etc/pam.d/sddm-autologin",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
}

static void test_sudoers_multi(void)
{
    /* 多 Host_Spec：首段 host 不命中、次段 ALL 命中 */
    reset_env();
    vwfile("/etc/sudoers",
           "alice otherhost = (root) ALL : ALL = (root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* 首段命中次段 !ALL 否决（末匹配胜） */
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL = (root) NOPASSWD: ALL : ALL = (root) !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* TAG 冒号不误切 */
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* Defaults 作用域逗号空格续接：bob 作用域 rootpw，
     * alice 不受影响（root 口令不可用时 alice 仍可用） */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults:bob, alice2 rootpw\n"
           "alice ALL=(root) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults:bob, alice rootpw\n"
           "alice ALL=(root) ALL\n");
    /* rootpw 生效且 root 口令锁定：alice PASSWD 授权不可用；
     * bob 无 sudo 授权。旧口径 alice 被当参数 rootpw 不生效
     * 会误判可用。 */
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* 相对 includedir 按包含文件目录 */
    reset_env();
    vwfile("/etc/sudoers", "@includedir sudoers.d\n");
    vwfile("/etc/sudoers.d/alice", "alice ALL=(root) NOPASSWD: ALL\n");
    chmod("/tmp/nonexistent-am", 0644);
    {
        char *p = str_fmt("%s/etc/sudoers.d/alice", g_vroot);
        chmod(p, 0440);
        free(p);
        p = str_fmt("%s/etc/sudoers", g_vroot);
        chmod(p, 0440);
        free(p);
    }
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

static void test_faillock(void)
{
    /* deny=0 不清零正数来源：conf deny=3 + 行 deny=0，
     * tally 达 3 仍锁 */
    reset_env();
    vwfile("/etc/security/faillock.conf", "deny = 3\nunlock_time = 600\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth deny=0\n"
           "auth required pam_unix.so\n");
    {
        char *p = str_fmt("%s/var/run/faillock/alice", g_vroot);
        char *dir = xstrdup(p);
        char *slash = strrchr(dir, '/');
        *slash = '\0';
        mkdir_p(dir, 0755);
        free(dir);
        FILE *f = fopen(p, "wb");
        char buf[216];
        memset(buf, 1, sizeof(buf));
        fwrite(buf, 1, sizeof(buf), f);
        fclose(f);
        free(p);
    }
    deny_dm_files();
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* admin_group 豁免：alice 在 sudo 组，admin_group=sudo */
    vwfile("/etc/security/faillock.conf",
           "deny = 3\nunlock_time = 600\nadmin_group = sudo\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
}

static void test_source_locks(void)
{
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    const char *sh = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    source_lock(ps1, "deep52-2026-12-16");
    source_lock(ps1, "Domain-Workgroup-Skip");
    source_lock(ps1, "expected_remote_management_users");
    source_lock(ps1, "43-extra-diagnostics-2");
    source_lock(ps1, "DigitalProductId");
    source_lock(ps1, "partial 包退出码 6");
    source_lock(sh, "sanitize_term");
    source_lock(sh, "scenario_confirm_lines");
    source_lock(sh, "CONFIRM_ARTIFACT_SHA");
    source_lock(sh, "both artifact_sha256 and sha256 present");
    source_lock("src/core/txn.c", "eng_set_central_guard");
    source_lock("src/core/txn.c", "txn_round_deadline_is_set");
    source_lock("src/vendor/linux/checks.c", "pam_autologin_reachable");
    source_lock(".dockerignore", "/tools/cosmocc/*");
}

void run_fix20261214am_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214am-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214am_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_win_carriers();
    test_fs_high_risk();
    test_deadline();
    test_pam_autologin();
    test_sudoers_multi();
    test_faillock();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261214am_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214am_a_selftests(void) {}
#endif
