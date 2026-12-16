/* selftest_fix20261214ad_a.c — deep26 A/B 审查回归组。
 * A: systemd/cron/PAM/sudoers 基线面、可用管理员、AK options、
 *    文件能力、udev/模块、sshd CA/AKF。
 * B: dpkg 恢复/hold/lists 脏/Mint base（source-lock）、install
 *    删除集 strict、Win 停服拓扑序、保活执行期回调、collector。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;

int fix20261214ad_a_selftest_failures(void) { return g_fail; }
int fix20261214ad_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ad_a: cannot write %s\n", path); exit(1); }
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
static void vchmod(const char *abs, mode_t m)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    chmod(p, m);
    free(p);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_ad_a: cfg_load failed\n");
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
           "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
}
static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}
static int scan_has_status(const struct check_item *it, int status,
                           const char *needle)
{
    if (!it) return 0;
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle))
            found = 1;
    findings_free(&f);
    return found;
}
static int scan_has_fail(const struct check_item *it)
{
    if (!it) return 0;
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == F_FAIL) found = 1;
    findings_free(&f);
    return found;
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

/* A-P0-5 可用管理员纯判定 + nsswitch */
static void test_usable_admin_pure(void)
{
    long today = 20000;
    /* 单独过期 inactive 未超：强制改密仍可用 */
    CHECK(ccs_shadow_pw_usable_days("$6$x", 19000, 90, -1, -1, today) == 1);
    /* inactive 超限锁定 */
    CHECK(ccs_shadow_pw_usable_days("$6$x", 19000, 90, 30, -1, today) == 0);
    /* 未来 lastchg 不可证明 */
    CHECK(ccs_shadow_pw_usable_days("$6$x", 21000, 90, -1, -1, today) == 0);
    /* expire 到期 / lastchg=0 / 锁定 */
    CHECK(ccs_shadow_pw_usable_days("$6$x", 19900, 90, -1, 19999, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("$6$x", 0, 90, -1, -1, today) == 0);
    CHECK(ccs_shadow_pw_usable_days("!$6$x", 19900, 90, -1, -1, today) == 0);
    reset_env();
    CHECK(ccs_nsswitch_nonfiles() == 0);
    vwfile("/etc/nsswitch.conf",
           "passwd: files sss\ngroup: files sss\nshadow: files\n");
    CHECK(ccs_nsswitch_nonfiles() == 1);
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    vwfile("/etc/nsswitch.conf",
           "passwd: files systemd\ngroup: files systemd\nshadow: files\n");
    CHECK(ccs_nsswitch_nonfiles() == 0);
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
}

/* A-P0-1 systemd 基线面：drop-in/socket/user timer/generator/critical */
static void test_systemd_surface(void)
{
    const struct check_item *it = find_item("persistence_systemd");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/systemd/system/evil.service",
           "[Service]\nExecStart=/tmp/evil.sh\n");
    CHECK(scan_has_fail(it));
    reset_env();
    vwfile("/etc/systemd/system/ssh.service.d/override.conf",
           "[Service]\nExecStart=\nExecStart=/tmp/evil.sh\n");
    CHECK(scan_has_fail(it));
    reset_env();
    vwfile("/etc/systemd/system/evil.socket",
           "[Socket]\nListenStream=4444\n[Service]\nExecStart=/tmp/x\n");
    vwfile("/home/alice/.config/systemd/user/evil.timer",
           "[Timer]\nOnCalendar=daily\n[Unit]\nDescription=x\n");
    vwfile("/home/alice/.config/systemd/user/evil.service",
           "[Service]\nExecStart=/home/alice/evil.sh\n");
    CHECK(scan_has_fail(it));
    reset_env();
    vwfile("/etc/systemd/system-generators/evil-gen", "#!/bin/sh\n");
    vchmod("/etc/systemd/system-generators/evil-gen", 0755);
    CHECK(scan_has_fail(it));
    /* masked 单元不判 */
    reset_env();
    char *p = str_fmt("%s/etc/systemd/system/masked.service", g_vroot);
    char *dir = xstrdup(p);
    char *slash = strrchr(dir, '/');
    *slash = '\0';
    mkdir_p(dir, 0755);
    free(dir);
    CHECK(symlink("/dev/null", p) == 0);
    free(p);
    CHECK(!scan_has_status(it, F_FAIL, "masked.service"));
}

/* A-P0-2 cron 基线面 */
static void test_cron_surface(void)
{
    CHECK(ccs_cron_env_line_dangerous("PATH=/tmp:/usr/bin") == 1);
    CHECK(ccs_cron_env_line_dangerous("PATH=/usr/bin:/bin") == 0);
    CHECK(ccs_cron_env_line_dangerous("LD_PRELOAD=/tmp/x.so") == 1);
    CHECK(ccs_cron_env_line_dangerous("SHELL=/tmp/sh") == 1);
    CHECK(ccs_cron_line_level("*/5 * * * * root /tmp/evil.sh") == 2);
    CHECK(ccs_cron_line_level("*/5 * * * * root /usr/local/bin/job") == 1);
    CHECK(ccs_cron_line_level("*/5 * * * * root /usr/bin/true") == 0);
    const struct check_item *it = find_item("persistence_cron");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/anacrontab", "1 5 evil /tmp/evil.sh\n");
    CHECK(scan_has_fail(it));
    reset_env();
    vwfile("/var/spool/cron/atjobs/a0000101", "#!/bin/sh\n/tmp/evil.sh\n");
    CHECK(scan_has_fail(it));
    reset_env();
    vwfile("/etc/crontab", "PATH=/tmp:/usr/bin\n"
                           "17 * * * * root /usr/bin/run-parts /etc/cron.hourly\n");
    CHECK(scan_has_fail(it));
}

/* A-P0-3 PAM 结构 + A-P0-4 sudoers */
static void test_pam_sudoers(void)
{
    CHECK(ccs_sudo_defaults_dangerous("Defaults verifypw=never") == 1);
    CHECK(ccs_sudo_defaults_dangerous("Defaults !env_reset") == 1);
    CHECK(ccs_sudo_defaults_dangerous(
              "Defaults env_keep += \"LD_PRELOAD\"") == 1);
    CHECK(ccs_sudo_defaults_dangerous(
              "Defaults secure_path=/tmp:/usr/bin") == 1);
    CHECK(ccs_sudo_defaults_dangerous(
              "Defaults secure_path=/usr/local/sbin:/usr/bin:/bin") == 0);
    CHECK(ccs_sudo_defaults_dangerous("Defaults env_reset") == 0);
    const struct check_item *np = find_item("nopasswd_sudo");
    CHECK(np != NULL);
    reset_env();
    vwfile("/etc/sudoers", "@include /etc/sudoers.custom\n");
    vwfile("/etc/sudoers.custom", "alice ALL=(ALL) NOPASSWD: ALL\n");
    CHECK(scan_has_fail(np));
    /* sudo 忽略文件（含 . / ~ 结尾）不判定 */
    reset_env();
    vwfile("/etc/sudoers", "@includedir /etc/sudoers.d\n"
                           "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/sudoers.d/evil.bak", "alice ALL=(ALL) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/evil~", "alice ALL=(ALL) NOPASSWD: ALL\n");
    CHECK(!scan_has_status(np, F_FAIL, "NOPASSWD"));
    const struct check_item *sh = find_item("persistence_shell");
    CHECK(sh != NULL);
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=done default=ignore] /lib/security/pam_permit.so\n"
           "auth required pam_unix.so\n");
    CHECK(scan_has_fail(sh));
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "account required pam_unix.so\n");
    vwfile("/etc/pam.d/common-session",
           "session optional pam_exec.so /usr/libexec/pam_mkhomedir_helper\n");
    CHECK(!scan_has_status(sh, F_FAIL, "pam_exec"));
}

/* A-P1-3 AK options / A-P1-4 caps / A-P1-1 udev+模块 / A-P1-2 sshd */
static void test_ak_caps_udev_sshd(void)
{
    CHECK(ccs_ak_options_dangerous(
              "command=\"/tmp/x\" ssh-ed25519 AAAAC3 alice") == 1);
    CHECK(ccs_ak_options_dangerous(
              "environment=\"LD_PRELOAD=/tmp/x\" ssh-rsa AAAAB3 alice") == 1);
    CHECK(ccs_ak_options_dangerous("ssh-ed25519 AAAAC3 alice") == 0);
    CHECK(ccs_ak_options_dangerous(
              "restrict,pty ssh-ed25519 AAAAC3 alice") == 0);
    /* vfs_cap v2: magic+permitted[0] cap_setuid(7) */
    unsigned char capbuf[24] = {0};
    capbuf[0] = 0x01; /* revision low byte area filled below */
    memset(capbuf, 0, sizeof(capbuf));
    unsigned int magic = 0x02000001u; /* VFS_CAP_REVISION_2|effective */
    memcpy(capbuf, &magic, 4);
    unsigned int permitted = (1u << 7);
    memcpy(capbuf + 4, &permitted, 4);
    CHECK(ccs_cap_xattr_dangerous(capbuf, sizeof(capbuf)) == 1);
    permitted = (1u << 13); /* cap_net_raw 不算危险 */
    memcpy(capbuf + 4, &permitted, 4);
    CHECK(ccs_cap_xattr_dangerous(capbuf, sizeof(capbuf)) == 0);
    CHECK(ccs_sshd_akf_bad(".ssh/authorized_keys") == 0);
    CHECK(ccs_sshd_akf_bad("%h/.ssh/authorized_keys2") == 0);
    CHECK(ccs_sshd_akf_bad("/tmp/keys") == 1);
    CHECK(ccs_sshd_akf_bad(".ssh/authorized_keys /tmp/keys") == 1);
    CHECK(ccs_pwquality_key_present("enforce_for_root", "enforce_for_root") == 1);
    CHECK(ccs_pwquality_key_present("#enforce_for_root", "enforce_for_root") == 0);
    CHECK(ccs_pwquality_key_present("minlen = 12 # enforce_for_root",
                                    "enforce_for_root") == 0);
    const struct check_item *km = find_item("kernel_modules");
    CHECK(km != NULL);
    reset_env();
    vwfile("/etc/udev/rules.d/99-evil.rules",
           "SUBSYSTEM==\"net\", RUN+=\"/tmp/evil.sh\"\n");
    CHECK(scan_has_fail(km));
    reset_env();
    vwfile("/etc/modules-load.d/evil.conf", "usb-storage\n");
    CHECK(scan_has_fail(km));
    reset_env();
    vwfile("/etc/modprobe.d/evil.conf", "install usb-storage /tmp/evil.sh\n");
    CHECK(scan_has_fail(km));
    const struct check_item *sshd = find_item("sshd");
    CHECK(sshd != NULL);
    reset_env();
    vwfile("/etc/ssh/sshd_config",
           "Port 22\nTrustedUserCAKeys /tmp/ca.pub\n");
    CHECK(scan_has_fail(sshd));
}

/* B: install 删除集 strict / hard 表 Mint 面 / Win 拓扑序 */
static void test_b_pure(void)
{
    char bad[128] = "";
    const char *targets[] = {"aisleriot", NULL};
    const char *sim_ok = "Remv aisleriot [1.0]\n";
    const char *sim_meta =
        "Remv aisleriot [1.0]\nRemv mint-meta-cinnamon [1.0]\n";
    const char *sim_hard =
        "Remv aisleriot [1.0]\nRemv sudo [1.0]\n";
    CHECK(ccs_apt_install_removals_bad(sim_ok, targets, 1,
                                       bad, sizeof(bad)) == 0);
    CHECK(ccs_apt_install_removals_bad(sim_meta, targets, 1,
                                       bad, sizeof(bad)) == 1);
    CHECK(ccs_apt_install_removals_bad(sim_hard, targets, 1,
                                       bad, sizeof(bad)) == 1);
    CHECK(ccs_pkg_protected_hard("slick-greeter") == 1);
    CHECK(ccs_pkg_protected_hard("mintupdate") == 1);
    CHECK(ccs_pkg_protected_hard("nemo") == 1);
    CHECK(ccs_pkg_protected_hard("aisleriot") == 0);
    CHECK(ccs_win_svc_stop_rank("upnphost") <
          ccs_win_svc_stop_rank("SSDPSRV"));
    CHECK(ccs_win_svc_stop_rank("W3SVC") <
          ccs_win_svc_stop_rank("IISADMIN"));
    CHECK(ccs_win_svc_stop_rank("p2pimsvc") <
          ccs_win_svc_stop_rank("p2psvc"));
    CHECK(ccs_win_svc_stop_rank("p2psvc") <
          ccs_win_svc_stop_rank("PNRPsvc"));
}

/* B source-lock：dpkg 恢复无 once、hold 回滚、lists 脏、Mint base、
 * 保活执行期回调、collector 补采（仓库外，缺席 skip）。 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/core/txn.c", "g_dpkg_recovering"));
    CHECK(!file_contains("src/core/txn.c", "g_dpkg_recovered"));
    CHECK(file_contains("src/vendor/linux/checks_m2.c",
                        "ccs_apt_install_removals_bad"));
    CHECK(file_contains("src/vendor/linux/checks_m2.c", "reqsvc_cb"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c", "keepalive_cb"));
    CHECK(file_contains("src/vendor/linux/checks_mint.c",
                        "have_ubuntu_base"));
    const char *sh = "../proactivity/vm-test-collector/vm-test-collect.sh";
    const char *ps1 = "../proactivity/vm-test-collector/vm-test-collect.ps1";
    FILE *f = fopen(sh, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (sh not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(sh, "24b-apt-after"));
    CHECK(file_contains(sh, "ssh postfix"));
    CHECK(file_contains(ps1, "DependentServices"));
}

void run_fix20261214ad_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ad-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ad_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_usable_admin_pure();
    test_systemd_surface();
    test_cron_surface();
    test_pam_sudoers();
    test_ak_caps_udev_sshd();
    test_b_pure();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261214ad_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ad_a_selftests(void)
{
    printf("SKIP-GROUP fix20261214ad_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
