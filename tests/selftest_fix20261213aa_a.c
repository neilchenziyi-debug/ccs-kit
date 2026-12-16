/* selftest_fix20261213aa_a.c — deep23 真机 P0 回归组。
 * Debian TR2：baked cp-debian 预声明 required_services
 * ssh/postfix/gdm3 与 scenario sshd/lightdm 取并集，fix 装
 * gdm3 切 DM 并重启、登录循环锁死。修复口径：
 *  1. scenario 声明覆盖 baked/profile EV/config，不取并集
 *     （required_services/software、账户类、shares、hosts、
 *     Windows EV 优先同病）；
 *  2. fix 绝不重启、绝不切 DM：txn 中央拦截 reboot/DM 包/
 *     DM 服务变更，apt 模拟 DM Inst 硬拦，required DM
 *     audit-only；
 *  3. src_2 分层/按配置修复口径：grub/bootloader 类
 *     只查不改，txn 中央拦截引导配置写与 update-grub 类
 *     命令。 */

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
#include "../src/core/fix_tier.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks_win_a.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;
static int g_bkseq = 0;

int fix20261213aa_a_selftest_failures(void) { return g_fail; }
int fix20261213aa_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_aa_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_aa_a: cfg_load failed\n");
        exit(1);
    }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    unsetenv("CCS_FAKE_SYSTEMCTL_STATE");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
}
static int list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], s) == 0) return 1;
    return 0;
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
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle))
            found = 1;
    findings_free(&f);
    return found;
}
static struct txn *mk_txn(const char *item, struct txn_round **round_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

/* 1. scenario required_services 覆盖 baked EV（TR2 原样） */
static void test_required_override(void)
{
    reset_env();
    set_cfg("[scenario]\n"
            "required_services = sshd,lightdm\n"
            "required_software = firefox\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services = ssh postfix gdm3\n"
            "checks.required_software.expected_values.required_software = chromium\n");
    int n = 0;
    char **list = ccs_required_services_list(&n);
    CHECK(n == 2);
    CHECK(list_has(list, n, "ssh"));
    CHECK(list_has(list, n, "lightdm"));
    CHECK(!list_has(list, n, "postfix"));
    CHECK(!list_has(list, n, "gdm3"));
    cfg_free_list(list, n);
    list = ccs_required_software_list(&n);
    CHECK(n == 1 && list_has(list, n, "firefox"));
    CHECK(!list_has(list, n, "chromium"));
    cfg_free_list(list, n);

    /* scenario 未声明时回落 EV */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.required_services.expected_values.required_services = ssh postfix gdm3\n");
    list = ccs_required_services_list(&n);
    CHECK(n == 3 && list_has(list, n, "gdm3"));
    cfg_free_list(list, n);
}

/* 2. 账户类 scenario 覆盖 config 预声明 */
static void test_accounts_override(void)
{
    reset_env();
    set_cfg("[scenario]\n"
            "authorized_users = alice bob\n"
            "admins = alice\n"
            "required_group_members = bob:queensguard\n"
            "required_groups = queensguard\n"
            "weak_password_users = bob\n"
            "[linux.accounts]\n"
            "expected_users = mallory eve\n"
            "expected_admins = mallory\n"
            "required_group_members = mallory:sudo\n"
            "required_groups = oldgroup\n"
            "force_password_reset_users = mallory\n");
    int n = 0;
    char **list = ccs_scenario_authorized_users(&n);
    CHECK(n == 2 && list_has(list, n, "alice") && list_has(list, n, "bob"));
    CHECK(!list_has(list, n, "mallory") && !list_has(list, n, "eve"));
    cfg_free_list(list, n);
    list = ccs_scenario_admins(&n);
    CHECK(n == 1 && list_has(list, n, "alice"));
    CHECK(!list_has(list, n, "mallory"));
    cfg_free_list(list, n);
    list = ccs_scenario_group_members(&n);
    CHECK(n == 1 && list_has(list, n, "bob:queensguard"));
    cfg_free_list(list, n);
    list = ccs_scenario_required_groups(&n);
    CHECK(n == 1 && list_has(list, n, "queensguard"));
    cfg_free_list(list, n);
    list = ccs_scenario_weak_password_users(&n);
    CHECK(n == 1 && list_has(list, n, "bob"));
    cfg_free_list(list, n);

    /* 未声明回落 config */
    reset_env();
    set_cfg("[linux.accounts]\nexpected_users = mallory\n"
            "expected_admins = mallory\n");
    list = ccs_scenario_authorized_users(&n);
    CHECK(n == 1 && list_has(list, n, "mallory"));
    cfg_free_list(list, n);
    list = ccs_scenario_admins(&n);
    CHECK(n == 1 && list_has(list, n, "mallory"));
    cfg_free_list(list, n);
}

/* 3. Windows scenario 覆盖 EV（旧 EV 优先同病） */
static void test_windows_override(void)
{
    reset_env();
    set_cfg("[scenario]\nrequired_services = Spooler\n"
            "[profile.effective]\n"
            "checks.win_required_services.expected_values.required_services = Dhcp\n"
            "checks.win_scenario_baseline.expected_values.required_services = W32Time\n");
    char *l = win_a_scenario_list("win_required_services",
                                  "required_services");
    CHECK(l && strcmp(l, "Spooler") == 0);
    free(l);
    /* 未声明回落 EV */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.win_required_services.expected_values.required_services = Dhcp\n");
    l = win_a_scenario_list("win_required_services", "required_services");
    CHECK(l && strcmp(l, "Dhcp") == 0);
    free(l);
}

/* 4. txn 中央拦截：重启/DM 包/DM 服务 */
static void test_txn_guard(void)
{
    reset_env();
    struct txn_round *r = NULL;
    struct txn *t = mk_txn("aa_guard", &r);
    CHECK(t != NULL);
    if (!t) { txn_round_end(r); return; }
    const char *reboot[] = {"reboot", NULL};
    struct txn_step st = {0};
    st.argv = reboot;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *sys_reboot[] = {"systemctl", "reboot", NULL};
    st.argv = sys_reboot;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *sys_isolate[] = {"systemctl", "isolate",
                                 "graphical.target", NULL};
    st.argv = sys_isolate;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *apt_gdm[] = {"apt-get", "install", "-y", "gdm3", NULL};
    st.argv = apt_gdm;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *apt_purge_dm[] = {"apt-get", "purge", "-y",
                                  "lightdm", NULL};
    st.argv = apt_purge_dm;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *apt_sim[] = {"apt-get", "-s", "install", "gdm3", NULL};
    st.argv = apt_sim;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == 0);
    const char *apt_ok[] = {"apt-get", "install", "-y", "ufw", NULL};
    st.argv = apt_ok;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == 0);
    const char *sudo_reboot[] = {"sudo", "shutdown", "-r", "now", NULL};
    st.argv = sudo_reboot;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *debconf[] = {"debconf-set-selections", NULL};
    st.argv = debconf;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);

    const char *pkgs_dm[] = {"gdm3"};
    CHECK(txn_queue_pkg_install(t, pkgs_dm, 1, NULL) == -1);
    const char *pkgs_ok[] = {"ufw"};
    CHECK(txn_queue_pkg_install(t, pkgs_ok, 1, NULL) == 0);

    CHECK(txn_queue_svc(t, ENGSVC_START, "lightdm") == -1);
    CHECK(txn_queue_svc(t, ENGSVC_ENABLE, "gdm3.service") == -1);
    CHECK(txn_queue_svc(t, ENGSVC_STOP, "display-manager") == -1);
    CHECK(txn_queue_svc(t, ENGSVC_IS_ACTIVE, "lightdm") == 0);
    CHECK(txn_queue_svc(t, ENGSVC_START, "ssh") == 0);

    CHECK(txn_dm_pkg_forbidden("gdm3") == 1);
    CHECK(txn_dm_pkg_forbidden("lightdm:amd64") == 1);
    CHECK(txn_dm_pkg_forbidden("sddm") == 1);
    CHECK(txn_dm_pkg_forbidden("task-gnome-desktop") == 1);
    CHECK(txn_dm_pkg_forbidden("ufw") == 0);
    CHECK(txn_dm_pkg_forbidden("openssh-server") == 0);
    CHECK(txn_boot_pkg_forbidden("grub-common") == 1);
    CHECK(txn_boot_pkg_forbidden("grub-efi-amd64-signed") == 1);
    CHECK(txn_boot_pkg_forbidden("shim-signed") == 1);
    CHECK(txn_boot_pkg_forbidden("efibootmgr") == 1);
    CHECK(txn_boot_pkg_forbidden("ufw") == 0);

    /* grub/bootloader 只查不改 */
    const char *update_grub[] = {"update-grub", NULL};
    st.argv = update_grub;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *grub_install[] = {"/usr/sbin/grub-install", "/dev/sda", NULL};
    st.argv = grub_install;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *chmod_grub[] = {"chmod", "0600", "/boot/grub/grub.cfg", NULL};
    st.argv = chmod_grub;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *cp_to_grub[] = {"cp", "/tmp/grub.cfg", "/boot/grub/grub.cfg", NULL};
    st.argv = cp_to_grub;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *cp_backup[] = {"cp", "/boot/grub/grub.cfg", "/tmp/grub.cfg.bak", NULL};
    st.argv = cp_backup;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == 0);
    CHECK(txn_queue_fs_set(t, "/etc/default/grub",
                           "GRUB_CMDLINE_LINUX_DEFAULT",
                           "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"") == -1);
    CHECK(txn_queue_fs_write(t, "/boot/grub/grub.cfg", "menuentry x {}\n") == -1);
    CHECK(txn_queue_quarantine(t, "/etc/grub.d/40_custom") == -1);
    CHECK(txn_queue_fs_append(t, "/tmp/grub-notes.txt", "note\n") == 0);
    const char *apt_grub[] = {"apt-get", "install", "-y", "grub-common", NULL};
    st.argv = apt_grub;
    CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *boot_pkgs[] = {"grub-common"};
    CHECK(txn_queue_pkg_install(t, boot_pkgs, 1, NULL) == -1);
    txn_free(t);
    txn_round_end(r);
}

/* 5. apt 模拟 DM Inst 硬拦（新装与升级） */
static void test_apt_dm_inst(void)
{
    reset_env();
    char bad[256] = "";
    CHECK(ccs_apt_removals_bad(
              "Inst gdm3 (46.0-2 Debian:12/stable [amd64])\n"
              "Conf gdm3 (46.0-2 Debian:12/stable [amd64])\n",
              NULL, 0, 0, bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "gdm3") == 0);
    bad[0] = '\0';
    CHECK(ccs_apt_removals_bad(
              "Inst lightdm [1.26.0-8] (1.26.0-9 Debian:12/stable [amd64])\n",
              NULL, 0, 0, bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "lightdm") == 0);
    CHECK(ccs_apt_removals_bad(
              "Inst ufw (0.36.2-1 Debian:12/stable [all])\n",
              NULL, 0, 0, bad, sizeof(bad)) == 0);
}

/* 6. required_services DM audit-only：scan FAIL 明示、
 * fix 不排队装 DM/启 DM */
static void test_required_dm_audit(void)
{
    const struct check_item *it = find_item("required_services");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[scenario]\nrequired_services = sshd,lightdm\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services = ssh postfix gdm3\n");
    vwfile("/etc/os-release", "ID=debian\n");
    vwfile("/lib/systemd/system/ssh.service", "[Unit]\nDescription=SSH\n");
    char *state = spath("sysstate.txt");
    wfile(state, "ssh.service enabled active\n");
    setenv("CCS_FAKE_SYSTEMCTL_STATE", state, 1);
    spath_release(state);
    CHECK(scan_has_status(it, F_FAIL, "lightdm"));
    CHECK(scan_has_status(it, F_FAIL, "display manager 不自动安装"));
    CHECK(!scan_has_status(it, F_FAIL, "gdm3"));
    CHECK(!scan_has_status(it, F_FAIL, "postfix"));
    /* fix dry-run 清单不得含 DM/被覆盖 EV 服务动作 */
    {
        char bkname[64];
        snprintf(bkname, sizeof(bkname), "bklog%d", g_bkseq++);
        char *bd = spath(bkname);
        char *capbuf = NULL;
        /* open_memstream 在 cosmocc 下无声明，改 tmpfile 回读 */
        FILE *ms = tmpfile();
        struct txn_round *r = txn_round_begin(bd, ms);
        spath_release(bd);
        struct txn *t = txn_new(r, it->id, 1);
        CHECK(t != NULL);
        if (t) {
            it->fix(t);
            txn_commit(t);
            txn_free(t);
        }
        txn_round_end(r);
        if (ms) {
            long sz = ftell(ms);
            if (sz < 0) sz = 0;
            capbuf = xmalloc((size_t)sz + 1);
            rewind(ms);
            size_t rd = fread(capbuf, 1, (size_t)sz, ms);
            capbuf[rd] = '\0';
            fclose(ms);
        }
        CHECK(capbuf && !strstr(capbuf, "lightdm"));
        CHECK(capbuf && !strstr(capbuf, "gdm3"));
        CHECK(capbuf && !strstr(capbuf, "postfix"));
        free(capbuf);
    }
    unsetenv("CCS_FAKE_SYSTEMCTL_STATE");
}


/* 7. deep23 收尾残余 1-6 回归 */
static void test_residuals(void)
{
    reset_env();
    struct txn_round *r = NULL;
    struct txn *t = mk_txn("aa_residual", &r);
    CHECK(t != NULL);
    if (!t) { txn_round_end(r); return; }
    struct txn_step st = {0};
    /* 残余 4：reboot.target / 带值选项 / loginctl / env -S /
     * 解释器承载 */
    const char *a1[] = {"systemctl", "start", "reboot.target", NULL};
    st.argv = a1; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a2[] = {"systemctl", "--host", "foo", "reboot", NULL};
    st.argv = a2; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a3[] = {"systemctl", "-H", "foo", "poweroff", NULL};
    st.argv = a3; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a4[] = {"systemctl", "--root=/x", "halt", NULL};
    st.argv = a4; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a5[] = {"systemctl", "--global", "enable", "gdm3", NULL};
    st.argv = a5; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a6[] = {"loginctl", "reboot", NULL};
    st.argv = a6; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a7[] = {"machinectl", "poweroff", "vm1", NULL};
    st.argv = a7; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a8[] = {"loginctl", "list-sessions", NULL};
    st.argv = a8; CHECK(txn_queue_run_steps(t, &st, 1, 0) == 0);
    const char *a9[] = {"env", "-S", "systemctl reboot", NULL};
    st.argv = a9; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a10[] = {"sh", "-c", "reboot", NULL};
    st.argv = a10; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a11[] = {"python3", "-c", "import os;os.system('poweroff')", NULL};
    st.argv = a11; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a12[] = {"sh", "-c", "echo hello", NULL};
    st.argv = a12; CHECK(txn_queue_run_steps(t, &st, 1, 0) == 0);
    const char *a13[] = {"dpkg", "--configure", "-a", NULL};
    st.argv = a13; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    CHECK(txn_queue_svc(t, ENGSVC_START, "reboot.target") == -1);
    CHECK(txn_queue_svc(t, ENGSVC_START, "graphical.target") == -1);
    /* 残余 5：DM 选择面 FS 路径 */
    CHECK(txn_queue_fs_write(t, "/etc/X11/default-display-manager",
                             "/usr/sbin/gdm3\n") == -1);
    CHECK(txn_queue_fs_write(t,
        "/etc/systemd/system/display-manager.service", "x") == -1);
    CHECK(txn_queue_fs_write(t,
        "/etc/systemd/system/default.target", "x") == -1);
    CHECK(txn_queue_quarantine(t,
        "/etc/systemd/system/graphical.target.wants/display-manager.service") == -1);
    CHECK(txn_queue_fs_write(t, "/tmp/default.target", "x") == 0);
    const char *a14[] = {"ln", "-sf", "/lib/systemd/system/gdm3.service",
                         "/etc/systemd/system/display-manager.service", NULL};
    st.argv = a14; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    const char *a15[] = {"chmod", "0644",
                         "/etc/X11/default-display-manager", NULL};
    st.argv = a15; CHECK(txn_queue_run_steps(t, &st, 1, 0) == -1);
    txn_free(t);
    txn_round_end(r);

    /* 残余 3：Conf 行 + dpkg 待配置集 */
    char bad[256] = "";
    CHECK(ccs_apt_removals_bad(
              "Conf gdm3 (46.0-2 Debian:12/stable [amd64])\n",
              NULL, 0, 0, bad, sizeof(bad)) == 1);
    CHECK(ccs_apt_removals_bad(
              "Conf grub-common (2.06 Debian:12/stable [amd64])\n",
              NULL, 0, 0, bad, sizeof(bad)) == 1);
    CHECK(txn_dpkg_pending_forbidden(
              "ufw installed\ngdm3 half-configured\n") == 1);
    CHECK(txn_dpkg_pending_forbidden(
              "ufw installed\ngrub-common unpacked\n") == 1);
    CHECK(txn_dpkg_pending_forbidden(
              "ufw half-configured\ngdm3 installed\n") == 0);
    CHECK(txn_dpkg_pending_forbidden(NULL) == 1);

    /* 残余 1：scenario 部分声明时正向义务不回落 baked */
    reset_env();
    set_cfg("[core]\ndestructive = true\n"
            "[scenario]\nauthorized_users = alice\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services = ssh postfix\n"
            "checks.required_software.expected_values.required_software = chromium\n");
    CHECK(ccs_scenario_any_declared() == 1);
    const struct check_item *rs = find_item("required_services");
    const struct check_item *rw = find_item("required_software");
    CHECK(rs != NULL && rw != NULL);
    if (rs && rw) {
        struct txn_round *r2 = NULL;
        struct txn *t2 = mk_txn(rs->id, &r2);
        CHECK(rs->fix(t2) == 2);
        CHECK(txn_action_count(t2) == 0);
        txn_free(t2); txn_round_end(r2);
        r2 = NULL;
        t2 = mk_txn(rw->id, &r2);
        CHECK(rw->fix(t2) == 2);
        CHECK(txn_action_count(t2) == 0);
        txn_free(t2); txn_round_end(r2);
    }
    /* 残余 1/2 Windows：scenario 部分声明时正向 EV 不回落 */
    reset_env();
    set_cfg("[scenario]\nauthorized_users = alice\n"
            "[profile.effective]\n"
            "checks.win_browser_policies.expected_values.expected_default_browser = ChromeHTML\n"
            "checks.win_required_services.expected_values.required_services = Dhcp\n");
    char *l = win_a_scenario_list("win_browser_policies",
                                  "expected_default_browser");
    CHECK(l == NULL);
    free(l);
    l = win_a_scenario_list("win_required_services", "required_services");
    CHECK(l == NULL);
    free(l);

    /* 残余 6：fix_tier override 不得重开 grub */
    reset_env();
    set_cfg("[core]\nfix_tier = full\n"
            "[checks.grub]\nfix_tier_override = base\n"
            "[checks.bootloader_password]\nfix_tier_override = full\n"
            "[fix_tier_defaults.base]\nincludes = none\n"
            "checks.grub.fix_enabled = 1\n"
            "checks.bootloader_password.fix_enabled = 1\n");
    CHECK(fix_tier_evaluate() == 0);
    CHECK(fix_tier_check_enabled("grub") == 0);
    CHECK(fix_tier_check_enabled("bootloader_password") == 0);
    CHECK(fix_tier_check_tier("grub") == FIX_TIER_AUDIT_ONLY);
}

void run_fix20261213aa_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213aa-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261213aa_a mkdtemp\n");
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
    test_required_override();
    test_accounts_override();
    test_windows_override();
    test_txn_guard();
    test_apt_dm_inst();
    test_required_dm_audit();
    test_residuals();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213aa_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261213aa_a_selftests(void)
{
    printf("SKIP-GROUP fix20261213aa_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
