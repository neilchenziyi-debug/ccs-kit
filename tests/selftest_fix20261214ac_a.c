/* selftest_fix20261214ac_a.c — deep25 Mint/Win11/Server 审查回归组。
 * A: apt 守卫孤儿、hold 重模拟/回滚（source-lock）、LightDM
 *    seat0/manual、scenario 空声明/破豁免、家族收窄、LMDE/Xfce。
 * B: 嵌套组、desktop.ini、持久化分类/Winlogon、共享 ACL、
 *    collector 补采（source-lock，脚本在仓库外只锁关键串）。 */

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
#include "../src/vendor/windows/checks_win_a.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;
static int g_bkseq = 0;

int fix20261214ac_a_selftest_failures(void) { return g_fail; }
int fix20261214ac_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ac_a: cannot write %s\n", path); exit(1); }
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
static char *vread(const char *abs)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    FILE *f = fopen(p, "rb");
    free(p);
    if (!f) return NULL;
    char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return xstrdup(buf);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_ac_a: cfg_load failed\n");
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
static struct txn *mk_txn(const char *id, int dry, struct txn_round **rd_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    *rd_out = r;
    return txn_new(r, id, dry);
}

/* A-P1-1 守卫孤儿 + A-P2-10 mark 计数校验 */
static void test_apt_guard_orphan(void)
{
    reset_env();
    const char *gdm[] = {"apt-get", "purge", "-y", "gdm3", NULL};
    const char *ok[] = {"apt-get", "purge", "-y", "aisleriot", NULL};
    const char *reboot[] = {"systemctl", "reboot", NULL};
    CHECK(txn_step_forbidden(gdm) == 1);
    CHECK(txn_step_forbidden(reboot) == 1);
    CHECK(txn_step_forbidden(ok) == 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("ac_orphan", 1, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    int before = txn_action_count(t);
    /* DM purge 被预检拒绝：不留孤儿守卫，计数不变 */
    CHECK(ccs_queue_apt_step(t, gdm, ONFAIL_CONTINUE, 0, 900) == -1);
    CHECK(txn_action_count(t) == before);
    /* 下一包守卫+apt 步成对排队（守卫未被 skip_next 误伤） */
    CHECK(ccs_queue_apt_step(t, ok, ONFAIL_CONTINUE, 0, 900) == 0);
    CHECK(txn_action_count(t) == before + 2);
    /* mark 计数不符拒绝且不误标 */
    CHECK(txn_mark_last_independent(t, before + 1) == -1);
    CHECK(txn_mark_last_finally(t, before + 99) == -1);
    CHECK(txn_mark_last_independent(t, before + 2) == 0);
    /* drop_last_callback 只撤销队尾回调 */
    CHECK(txn_drop_last_callback(t, before + 2) == -1);
    txn_free(t);
    txn_round_end(rd);
}

/* A-P2-1/3/5 scenario 空声明、apache 破豁免、家族收窄 */
static void test_scenario_family(void)
{
    reset_env();
    CHECK(!ccs_pkg_family_related("gnome-games", "gnome"));
    CHECK(!ccs_pkg_family_related("steam-installer", "steam"));
    CHECK(ccs_pkg_family_related("wireshark-common", "wireshark"));
    CHECK(ccs_pkg_family_related("bluez-cups", "bluez"));
    set_cfg("[scenario]\nrequired_services =\n");
    CHECK(ccs_scenario_key_present_trusted("required_services") == 1);
    CHECK(ccs_scenario_declared_trusted("required_services") == 0);
    CHECK(ccs_scenario_any_declared() == 1);
    int n = -1;
    char **list = ccs_required_services_list(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    cfg_reset();
    set_cfg("[scenario]\nprohibited_items = apache2\n");
    CHECK(ccs_scenario_prohibited_has("apache2") == 1);
    CHECK(ccs_pkg_protected_hard("apache2") == 0);
    CHECK(ccs_pkg_protected_hard("sudo") == 1);
    CHECK(ccs_pkg_protected_hard("systemd") == 1);
    cfg_reset();
    set_cfg("[scenario]\nprohibited_items = apache2\n"
            "required_services = apache2\n");
    /* 两者都声明时 required 保护优先 */
    CHECK(ccs_scenario_required_has("apache2") == 1);
    CHECK(ccs_pkg_protected_hard("apache2") == 1);
}

/* A-P1-3 LightDM seat0/manual 收敛 + present 残留目录 */
static void test_lightdm_seat0_manual(void)
{
    reset_env();
    vwfile("/etc/os-release",
           "NAME=\"Linux Mint\"\nID=linuxmint\nVERSION_ID=\"21.2\"\n"
           "VERSION_CODENAME=victoria\nUBUNTU_CODENAME=jammy\n");
    vwfile("/etc/linuxmint/info",
           "RELEASE=21.2\nCODENAME=victoria\nEDITION=\"Cinnamon\"\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$hash:19000:0:99999:7:::\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\n");
    const struct check_item *it = find_item("lightdm_slick_security");
    CHECK(it != NULL);
    if (!it) return;
    /* 残留空目录不算已装 */
    {
        char *d = str_fmt("%s/etc/lightdm", g_vroot);
        mkdir_p(d, 0755);
        free(d);
    }
    CHECK(scan_has_status(it, F_UNSUPPORTED, "未安装 LightDM"));
    /* seat0 hide=true manual=false：fix 原地改 seat0 manual */
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:seat0]\n"
           "greeter-session=slick-greeter\n"
           "greeter-hide-users=true\n"
           "greeter-show-manual-login=false\n"
           "greeter-allow-guest=false\n"
           "allow-guest=false\n"
           "user-session=cinnamon\n");
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\n");
    CHECK(scan_has_status(it, F_WARN, "未开启手动登录"));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 0, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
    char *fixed = vread("/etc/lightdm/lightdm.conf");
    CHECK(fixed != NULL);
    if (fixed) {
        CHECK(strstr(fixed, "[Seat:seat0]") != NULL);
        CHECK(strstr(fixed, "greeter-show-manual-login=true") != NULL);
        CHECK(strstr(fixed, "greeter-show-manual-login=false") == NULL);
        free(fixed);
    }
    CHECK(!scan_has_status(it, F_WARN, "未开启手动登录"));
}

/* B 纯函数：嵌套组/desktop.ini/分类/Winlogon/ACL/任务 State */
static void test_windows_pure(void)
{
    char name[256];
    CHECK(win_admin_member_class("DOMAIN\\Domain Admins|Group|S-1-5-21-512",
                                 name, sizeof(name)) == 1);
    CHECK(strcmp(name, "DOMAIN\\Domain Admins") == 0);
    CHECK(win_admin_member_class("alice|User|S-1-5-21-1001",
                                 name, sizeof(name)) == 0);
    CHECK(win_admin_member_class("alice", name, sizeof(name)) == -1);
    CHECK(win_a_startup_ignored(
        "C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\"
        "Programs\\Startup\\desktop.ini") == 1);
    CHECK(win_a_startup_ignored(
        "C:\\Users\\a\\Startup\\DESKTOP.INI") == 1);
    CHECK(win_a_startup_ignored("C:\\Users\\a\\Startup\\evil.exe") == 0);
    CHECK(win_persistence_classify("C:\\tools\\svc.exe") == 2);
    CHECK(win_persistence_classify(
        "\"C:\\Program Files\\App\\app.exe\"") == 0);
    CHECK(win_persistence_classify(
        "powershell -EncodedCommand aQBmAA==") == 1);
    CHECK(win_winlogon_shell_bad("explorer.exe") == 0);
    CHECK(win_winlogon_shell_bad("explorer.exe, evil.exe") == 1);
    CHECK(win_winlogon_userinit_bad(
        "C:\\Windows\\system32\\userinit.exe,") == 0);
    CHECK(win_winlogon_userinit_bad(
        "C:\\Windows\\system32\\userinit.exe, C:\\tools\\evil.exe") == 1);
    CHECK(win_share_acl_broad("Everyone:Full") == 1);
    CHECK(win_share_acl_broad("Authenticated Users:Change") == 1);
    CHECK(win_share_acl_broad("Everyone:Read,Administrators:Full") == 0);
    CHECK(win_task_state_disabled("Disabled") == 1);
    CHECK(win_task_state_disabled("Ready") == 0);
}

/* source-lock：hold 重模拟/回滚、LMDE/Xfce、collector 关键串 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/vendor/linux/checks_m2.c", "showhold"));
    CHECK(file_contains("src/vendor/linux/checks_m2.c",
                        "hold 后重模拟"));
    CHECK(file_contains("src/vendor/linux/checks_m2.c", "\"unhold\""));
    CHECK(file_contains("src/vendor/linux/checks_mint.c",
                        "mint_is_lmde"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c",
                        "screenlock_xfce_present"));
    CHECK(file_contains("configs/profiles/mint21.conf",
                        "os_release.id"));
    CHECK(file_contains("src/vendor/windows/checks.c",
                        "SpecialAccounts"));
    CHECK(file_contains("src/vendor/windows/checks.c",
                        "Policies\\\\Explorer\\\\Run"));
    CHECK(file_contains("src/vendor/windows/checks_win_b.c",
                        "deep_scan"));
    CHECK(file_contains("src/vendor/windows/checks_server.c",
                        "Default Domain Policy"));
    /* collector 在仓库外：存在时锁关键串，不存在跳过不假绿 */
    const char *ps1 = "../proactivity/vm-test-collector/vm-test-collect.ps1";
    FILE *f = fopen(ps1, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (ps1 not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(ps1, "00-baseline-diff"));
    CHECK(file_contains(ps1, "SpecialAccounts"));
    CHECK(file_contains(ps1, "39-eventlog-forensics"));
    CHECK(file_contains(ps1, "40-suspicious-files"));
    CHECK(file_contains(ps1, "KeyProtectorTypes"));
    CHECK(!file_contains(ps1, "Get-BitLockerVolume -ErrorAction Stop | Format-List *"));
    CHECK(file_contains(ps1, "COLLECT-ERROR"));
}

void run_fix20261214ac_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ac-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ac_a mkdtemp\n");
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
    test_apt_guard_orphan();
    test_scenario_family();
    test_lightdm_seat0_manual();
    test_windows_pure();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261214ac_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ac_a_selftests(void)
{
    printf("SKIP-GROUP fix20261214ac_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
