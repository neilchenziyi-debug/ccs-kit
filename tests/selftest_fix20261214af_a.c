/* selftest_fix20261214af_a.c — deep28 双审查 A/B 回归组。
 * A: LightDM seat0 覆盖、弱密码 MANUAL、scenario 名字/豁免
 *    WARN、版本标识、collector dry-run/确认屏。
 * B: reg 分类 err/中文、HKCU 归属、reg 截断、txn 符号链接
 *    protected、sudoers 形态/NOPASSWD/autologin、collector ps1。 */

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

int fix20261214af_a_selftest_failures(void) { return g_fail; }
int fix20261214af_a_selftest_skips(void) { return g_skip; }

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


static struct txn *mk_txn_real(const char *id, struct txn_round **rd_out)
{
    static int bkseq = 100;
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    *rd_out = r;
    return txn_new(r, id, 0);
}


/* A-P1-1：LightDM [Seat:seat0] 靠前 drop-in 坏值压通配好值 */
static void test_lightdm_seat0(void)
{
    const struct check_item *it = find_item("lightdm_slick_security");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"21.3\"\n");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\ngreeter-hide-users=true\nallow-guest=false\n");
    vwfile("/etc/lightdm/lightdm.conf.d/10-bad.conf",
           "[Seat:seat0]\ngreeter-hide-users=false\n");
    CHECK(scan_has_status(it, F_FAIL, "greeter-hide-users"));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn_real("lightdm_slick_security", &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 0);
        CHECK(txn_commit(t) == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    char *drop = str_fmt("%s/etc/lightdm/lightdm.conf.d/99-zzz-ccs-audit-slick.conf",
                         g_vroot);
    CHECK(file_contains(drop, "[Seat:seat0]"));
    CHECK(file_contains(drop, "greeter-hide-users=true"));
    free(drop);
    CHECK(!scan_has_status(it, F_FAIL, "greeter-hide-users"));
}

/* A-P1-3 弱密码 MANUAL + A-P2-3 名字 + A-P1-4 豁免 WARN */
static void test_weak_and_baseline(void)
{
    const struct check_item *pw = find_item("passwd_policy");
    const struct check_item *base = find_item("scenario_baseline");
    CHECK(pw != NULL && base != NULL);
    reset_env();
    vwfile("/etc/shadow",
           "root:!:21000:0:99999:7:::\n"
           "alice:$6$salt$hash:21000:7:99999:7:::\n"
           "bob:$6$salt$hash:21000:7:99999:7:::\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    set_cfg("[scenario]\nauthorized_users = alice\nadmins = alice\n"
            "required_services = lightdm\nweak_password_users = alice\n"
            "[profile.effective]\n"
            "checks.prohibited_software.expected_values.allowed_packages = wireshark\n"
            "checks.required_services.expected_values.required_services = apache2\n");
    CHECK(scan_has_status(pw, F_MANUAL, "弱密码"));
    CHECK(!scan_has_status(pw, F_FAIL, "弱密码"));
    CHECK(scan_has_status(base, F_PASS, "authorized_users"));
    CHECK(scan_has_status(base, F_PASS, "alice"));
    CHECK(scan_has_status(base, F_MANUAL, "wireshark"));
    CHECK(scan_has_status(base, F_MANUAL, "apache2"));
    /* prohibited 明示后豁免 WARN 消失 */
    reset_env();
    set_cfg("[scenario]\nauthorized_users = alice\nadmins = alice\n"
            "required_services = lightdm\nprohibited_items = wireshark\n"
            "[profile.effective]\n"
            "checks.prohibited_software.expected_values.allowed_packages = wireshark\n");
    CHECK(!scan_has_status(base, F_WARN, "baked 保护性豁免生效"));
}

/* B-P1-1 reg 分类 err/中文 + B-P2-1 截断 + B-P1-8 HKCU */
static void test_win_classify(void)
{
    CHECK(win_reg_query_classify(1, "", "ERROR: Access is denied.") == -2);
    CHECK(win_reg_query_classify(1, "ERROR: The system was unable to find the specified registry key or value.", "") == -1);
    CHECK(win_reg_query_classify(1, "", "错误: 系统找不到指定的注册表项或值。") == -1);
    CHECK(win_reg_query_classify(1, "", "错误: 拒绝访问。") == -2);
    /* 结构探针：沙箱无 reg.exe，文案不可判保持采集失败 */
    CHECK(win_reg_query_classify_key(1, "", "garbage",
          "HKLM\\SOFTWARE\\NoSuch\\Key") == -2);
    char type[64], data[16];
    const char *txt = "HKEY_LOCAL_MACHINE\\X\n    Val    REG_SZ    "
                      "0123456789abcdefghijklmnopqrstuvwxyz\n";
    CHECK(win_a_parse_reg_value(txt, "Val", type, sizeof(type),
                                data, sizeof(data)) == 1);
    char big[128];
    CHECK(win_a_parse_reg_value(txt, "Val", type, sizeof(type),
                                big, sizeof(big)) == 0);
    reset_env();
    set_cfg("[scenario]\noperator_user = DOMAIN\\alice\n");
    setenv("USERNAME", "bob", 1);
    char cur[64], op[64];
    CHECK(win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)) == 1);
    setenv("USERNAME", "alice", 1);
    /* deep30 B-P1-3：声明带域须域+名全等 */
    CHECK(win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)) == 1);
    setenv("USERDOMAIN", "DOMAIN", 1);
    /* deep33 B-P1-7：whoami 失败 env 回落未验证，即使
     * env 与声明一致也判不一致，不冒充 token 身份 */
    CHECK(win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)) == 1);
    unsetenv("USERDOMAIN");
    unsetenv("USERNAME");
}

/* B-P2-9 txn 符号链接指向 protected 拒绝写 */
static void test_txn_protected_link(void)
{
    reset_env();
    vwfile("/etc/default/grub", "GRUB_TIMEOUT=5\n");
    char *link = str_fmt("%s/etc/motd", g_vroot);
    char *dir = str_fmt("%s/etc", g_vroot);
    mkdir_p(dir, 0755);
    free(dir);
    char *target = str_fmt("%s/etc/default/grub", g_vroot);
    CHECK(symlink(target, link) == 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn_real("txn_protected_link", &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(txn_queue_fs_write(t, link, "GRUB_TIMEOUT=0\n") == 0);
        CHECK(txn_commit(t) != 0);
        txn_free(t);
    }
    txn_round_end(rd);
    CHECK(file_contains(target, "GRUB_TIMEOUT=5"));
    free(link);
    free(target);
}

/* B-P1-7 autologin 锁口令不计可用 + NOPASSWD 计可用；
 * B-P2-10 sudoers 形态坏不授权 */
static void test_autologin_usable(void)
{
    /* alice autologin + 锁口令 + PASSWD sudo -> 无可用管理员 */
    reset_env();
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
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:!$6$salt$hash:19000:7:90:7:::\n"
           "bob:!$6$salt$hash:19000:7:90:7:::\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* NOPASSWD 授权 -> 锁口令仍可用 */
    vwfile("/etc/sudoers", "alice ALL=(ALL) NOPASSWD: ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* sudoers 形态坏（DefaultsXYZ）-> 授权不计 */
    vwfile("/etc/sudoers", "DefaultsXYZ env_reset\n%sudo ALL=(ALL:ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
}

/* source-lock：collector/版本/门控/格式 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/main.c", "build %s"));
    CHECK(file_contains("Makefile", "CCS_BUILD_ID"));
    CHECK(file_contains("src/vendor/windows/checks_win_e.c",
                        "win_e_gate_open"));
    CHECK(file_contains("src/vendor/windows/checks_win_e.c",
                        "WIN_E_LSA_POLICY_KEY, \"RunAsPPL\""));
    CHECK(file_contains("src/vendor/windows/checks_win_d.c",
                        "现值=%ld"));
    CHECK(file_contains("src/core/profile.c", "scenario:"));
    CHECK(file_contains("configs/cp-server2022-baked.conf",
                        "require_signing = false"));
    const char *sh = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    FILE *f = fopen(sh, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(sh, "21b-fix-dry-run"));
    CHECK(file_contains(sh, "manifest-mint.json"));
    CHECK(file_contains(sh, "19b-readme-"));
    CHECK(file_contains(sh, "18b-dm-hold"));
    CHECK(!file_contains(sh, ". /etc/os-release"));
    CHECK(file_contains(ps1, "deep53-2026-12-22"));
    CHECK(file_contains(ps1, "Tee-Object -FilePath $partialFile"));
    CHECK(file_contains(ps1, "GetValueKind"));
    CHECK(file_contains(ps1, "PartOfDomain"));
    CHECK(file_contains(ps1, "SummaryWriteFailed"));
}

void run_fix20261214af_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214af-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214af_a mkdtemp\n");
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
    test_lightdm_seat0();
    test_weak_and_baseline();
    test_win_classify();
    test_txn_protected_link();
    test_autologin_usable();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261214af_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214af_a_selftests(void)
{
    printf("SKIP-GROUP fix20261214af_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
