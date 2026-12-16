/* selftest_fix20261214ae_a.c — deep26 A/B 审查回归组。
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
#include "../src/vendor/windows/checks_win_a.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;

int fix20261214ae_a_selftest_failures(void) { return g_fail; }
int fix20261214ae_a_selftest_skips(void) { return g_skip; }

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
    /* deep41: autologin needs graphical default.target */
    vwfile("/etc/systemd/system/default.target",
           "[Unit]\nWants=graphical.target\n");
    /* deep37 B-P2: common only via service include; fixtures
     * declare the real login/sudo include stacks explicitly */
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


static struct txn *mk_txn(const char *id, struct txn_round **rd_out)
{
    static int bkseq = 0;
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    *rd_out = r;
    return txn_new(r, id, 1);
}
static void set_cfg_layered(const char *text, int source)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load_layered(p, source) != 0) {
        fprintf(stderr, "selftest_ae_a: cfg_load_layered failed\n");
        exit(1);
    }
    spath_release(p);
}
static int list_has_str(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], s) == 0) return 1;
    return 0;
}

/* B-P1-1/P1-2/P1-3 + A-P2-1：账户/required 回落与来源 */
static void test_scenario_fallback(void)
{
    int n = 0;
    char **list;
    /* 空 admins + expected_admins 非空 -> 不回落 */
    reset_env();
    set_cfg("[scenario]\nadmins =\n"
            "[linux.accounts]\nexpected_admins = alice\n"
            "expected_users = alice bob\n");
    list = ccs_scenario_admins(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    /* 只声明 required_services + expected_users -> authorized 空 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh\n"
            "[linux.accounts]\nexpected_users = alice bob\n"
            "expected_admins = alice\n");
    list = ccs_scenario_authorized_users(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    list = ccs_scenario_admins(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    /* 完全无 scenario -> 旧 config 回落保留 */
    reset_env();
    set_cfg("[linux.accounts]\nexpected_admins = alice\n");
    list = ccs_scenario_admins(&n);
    CHECK(n == 1 && list_has_str(list, n, "alice"));
    cfg_free_list(list, n);
    /* baked 来源 [scenario] 名单视同未声明 */
    reset_env();
    set_cfg_layered("[scenario]\nadmins = alice\n"
                    "required_services = apache2\n", CFG_SRC_BAKED);
    list = ccs_scenario_admins(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    list = ccs_required_services_list(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    /* required EV：已注入未声明不回落；无 scenario 回落 */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.required_services.expected_values.required_services = apache2\n"
            "[scenario]\nauthorized_users = alice\n");
    list = ccs_required_services_list(&n);
    CHECK(n == 0);
    cfg_free_list(list, n);
    CHECK(ccs_required_service_has("apache2") == 0);
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.required_services.expected_values.required_services = apache2\n");
    list = ccs_required_services_list(&n);
    CHECK(n == 1 && list_has_str(list, n, "apache2"));
    cfg_free_list(list, n);
}

/* A-P1-6 DM validate 纯判定 + 链接目标 */
static void test_dm_validate(void)
{
    char reason[256] = "";
    CHECK(ccs_dm_validate_decide("lightdm", 1, 1, "lightdm.service",
                                 reason, sizeof(reason)) == 0);
    CHECK(ccs_dm_validate_decide("lightdm", 0, 1, "gdm3.service",
                                 reason, sizeof(reason)) == -1);
    CHECK(strstr(reason, "gdm3") != NULL);
    CHECK(ccs_dm_validate_decide("lightdm", 1, 0, "lightdm.service",
                                 reason, sizeof(reason)) == -1);
    CHECK(strstr(reason, "MANUAL") != NULL);
    CHECK(ccs_dm_validate_decide("lightdm", 0, 1, "",
                                 reason, sizeof(reason)) == -1);
    CHECK(ccs_dm_validate_decide("lightdm", 1, 2, "",
                                 reason, sizeof(reason)) == 0);
    reset_env();
    char *dir = str_fmt("%s/etc/systemd/system", g_vroot);
    mkdir_p(dir, 0755);
    free(dir);
    char *link = str_fmt("%s/etc/systemd/system/display-manager.service",
                         g_vroot);
    CHECK(symlink("/lib/systemd/system/lightdm.service", link) == 0);
    free(link);
    char buf[128] = "";
    CHECK(ccs_dm_link_target(buf, sizeof(buf)) == 1);
    CHECK(strcmp(buf, "lightdm.service") == 0);
}

/* B-P1-6 可用管理员假阳性：host 否定/pam_deny/sudoers 权限语法 */
static void test_usable_admin_false_positive(void)
{
    char hn[256] = "";
    gethostname(hn, sizeof(hn) - 1);
    reset_env();
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    if (hn[0]) {
        char *cfg = str_fmt("alice ALL, !%s = (ALL:ALL) ALL\n", hn);
        reset_env();
        vwfile("/etc/sudoers", cfg);
        free(cfg);
        CHECK(ccs_usable_admin_path(NULL, 1) == 0);
        cfg = str_fmt("alice !%s, ALL = (ALL:ALL) ALL\n", hn);
        reset_env();
        vwfile("/etc/sudoers", cfg);
        free(cfg);
        CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    }
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth sufficient pam_unix.so\n"
           "auth required pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    reset_env();
    vwfile("/etc/pam.d/common-account",
           "account required pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vchmod("/etc/sudoers", 0666);
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\nthis is broken\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

/* B-P1-7 autologin 最终值 + B-P2-1 faillock 三行合并 */
static void test_autologin_faillock(void)
{
    /* alice 口令锁定：可用性只靠 autologin+sudo 授权 */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:!:19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    char *dir = str_fmt("%s/etc/systemd/system", g_vroot);
    mkdir_p(dir, 0755);
    free(dir);
    char *link = str_fmt("%s/etc/systemd/system/display-manager.service",
                         g_vroot);
    CHECK(symlink("../../../lib/systemd/system/lightdm.service", link) == 0);
    free(link);
    vwfile("/lib/systemd/system/lightdm.service", "[Service]\n");
    /* deep35 B-P1-2：autologin 查 lightdm-autologin service，
     * 夹具补该文件（缺失+无 other 不再恒可达） */
    vwfile("/etc/pam.d/lightdm-autologin",
           "auth required pam_permit.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/lightdm/lightdm.conf.d/10-old.conf",
           "[Seat:*]\nautologin-user=alice\n");
    /* deep28 B-P1-7：alice 口令锁定 + PASSWD 型 sudo 不计可用；
     * NOPASSWD 授权才计。 */
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    vwfile("/etc/sudoers", "alice ALL=(ALL) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    /* 后写 drop-in 空值取消 -> 不再计可用 */
    vwfile("/etc/lightdm/lightdm.conf.d/90-new.conf",
           "[Seat:*]\nautologin-user=\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* 主文件覆盖为无 sudo 的 bob -> 不计 */
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=bob\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* faillock：deny 只写 authfail 行，tally 1 条即锁 alice */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth\n"
           "auth [default=die] pam_faillock.so authfail deny=1 unlock_time=600\n"
           "auth sufficient pam_unix.so\n");
    {
        char *td = str_fmt("%s/var/run/faillock", g_vroot);
        mkdir_p(td, 0755);
        free(td);
        char *tp = str_fmt("%s/var/run/faillock/alice", g_vroot);
        FILE *f = fopen(tp, "wb");
        CHECK(f != NULL);
        if (f) {
            char rec[72] = {0};
            fwrite(rec, 1, sizeof(rec), f);
            fclose(f);
        }
        free(tp);
    }
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

/* B-P1-4/P1-5 Windows roles/空声明/槽映射/rdp */
static void test_windows_scenario(void)
{
    char *s;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.win_server_role_baseline.expected_values.required_roles = Web-Server\n"
            "checks.win_server_role_baseline.expected_values.prohibited_roles = DNS\n"
            "[scenario]\nrequired_roles = DNS\n");
    s = win_server_scenario_roles("required_roles");
    CHECK(s && strcmp(s, "DNS") == 0);
    free(s);
    /* 空 prohibited_roles 不回落 EV */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.win_server_role_baseline.expected_values.prohibited_roles = DNS\n"
            "[scenario]\nprohibited_roles =\n");
    s = win_server_scenario_roles("prohibited_roles");
    CHECK(s != NULL && s[0] == '\0'); /* deep43 tri-state */
    free(s);
    /* 空 required_apps 不看槽键 required_software */
    reset_env();
    set_cfg("[scenario]\nrequired_apps =\nrequired_software = Foo\n");
    s = win_a_scenario_list("win_scenario_baseline", "required_apps");
    CHECK(s != NULL && s[0] == '\0'); /* deep43 tri-state */
    free(s);
    /* 空 prohibited_items 不回落 EV */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.win_scenario_baseline.expected_values.prohibited_items = Foo\n"
            "[scenario]\nprohibited_items =\n");
    s = win_a_scenario_list("win_scenario_baseline", "prohibited_items");
    CHECK(s != NULL && s[0] == '\0'); /* deep43 tri-state */
    free(s);
    /* rdp 已注入未声明不回落 EV；baked scenario 不认 */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.win_scenario_baseline.expected_values.rdp_requirement = enabled\n"
            "[scenario]\nauthorized_users = alice\n");
    s = win_a_scenario_list("win_scenario_baseline", "rdp_requirement");
    CHECK(s == NULL);
    free(s);
    reset_env();
    set_cfg_layered("[scenario]\nrequired_services = Spooler\n",
                    CFG_SRC_BAKED);
    CHECK(win_scenario_any_declared() == 0);
    s = win_a_scenario_list("win_scenario_baseline", "required_services");
    CHECK(s == NULL);
    free(s);
    /* B-P2-2/P2-3 纯函数 */
    CHECK(win_reg_query_classify(0, "", "") == 0);
    CHECK(win_reg_query_classify(1, "", "ERROR: The system was unable to find the specified registry key or value.") == -1);
    CHECK(win_reg_query_classify(1, "", "ERROR: Access is denied.") == -2);
    {
        static const char *const words[] = {"spooler", "print", NULL};
        CHECK(win_cis_alias_match("fingerprint", words) == 0);
        CHECK(win_cis_alias_match("Print Spooler", words) == 1);
        CHECK(win_cis_alias_match("Spooler", words) == 1);
    }
}

/* A-P2-6/P2-7 Mint Cinnamon 不适用 + vsftpd 可写根未声明修 */
static void test_mint_p2(void)
{
    const struct check_item *cin = find_item("cinnamon_security");
    CHECK(cin != NULL);
    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"21.3\"\n");
    vwfile("/etc/linuxmint/info", "RELEASE=21.3\nEDITION=\"MATE\"\n");
    CHECK(scan_has_status(cin, F_PASS, "不适用"));
    CHECK(!scan_has_status(cin, F_UNSUPPORTED, "Cinnamon"));
    const struct check_item *vs = find_item("mint_vsftpd_anon");
    CHECK(vs != NULL);
    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"21.3\"\n");
    vwfile("/etc/linuxmint/info", "RELEASE=21.3\n");
    vwfile("/etc/vsftpd.conf",
           "anonymous_enable=YES\nlocal_enable=NO\nanon_root=/var/ftp\n");
    {
        char *d = str_fmt("%s/var/ftp", g_vroot);
        mkdir_p(d, 0777);
        chmod(d, 0777);
        free(d);
    }
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("mint_vsftpd_anon", &rd);
    CHECK(t != NULL);
    if (t) {
        int fr = vs->fix(t);
        CHECK(fr == 0);
        CHECK(txn_action_count(t) > 0);
        txn_free(t);
    }
    txn_round_end(rd);
}

/* source-lock：collector/独立回调/家族豁免/取消码/JSON/空产出 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/vendor/linux/checks_m2.c",
                        "txn_mark_last_independent(t, before + 1)"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c",
                        "prohib_pi_match(pi, npi, pkg)"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c",
                        "updates 保活 MANUAL"));
    CHECK(file_contains("src/main.c", "deep27 A-P1-7"));
    CHECK(file_contains("src/main.c", "scan 无产出"));
    CHECK(file_contains("src/main.c", "deep27 B-P2-5"));
    CHECK(file_contains("src/report.c", "fs == F_PASS"));
    CHECK(file_contains("src/core/facts.c", "windows.roles_truncated"));
    const char *sh = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    FILE *f = fopen(sh, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (sh not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(sh, "exclusion_allowlist"));
    CHECK(file_contains(sh, "required_cron_users required_at_users"));
    CHECK(file_contains(sh, "deep27 A-P1-1"));
    CHECK(file_contains(sh, "CAPTURE_TIMEOUT=900\n        run_capture_here 23-scan-after"));
}

void run_fix20261214ae_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ae-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ae_a mkdtemp\n");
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
    test_scenario_fallback();
    test_dm_validate();
    test_usable_admin_false_positive();
    test_autologin_faillock();
    test_windows_scenario();
    test_mint_p2();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261214ae_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ae_a_selftests(void)
{
    printf("SKIP-GROUP fix20261214ae_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
