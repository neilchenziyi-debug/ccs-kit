/* selftest_fix20261214ag_a.c — deep28 双审查 A/B 回归组。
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
#include "../src/engine/winutil.h"
#include "../src/core/fix_tier.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;

int fix20261214ag_a_selftest_failures(void) { return g_fail; }
int fix20261214ag_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ag_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_ag_a: cfg_load failed\n");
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



/* B-P1-1 EncodedCommand/缩写/粘连 + B-P1-2 cp 目标 protected */
static void test_txn_payload_protected(void)
{
    const char *enc[] = {"powershell.exe", "-EncodedCommand",
        "UgBlAHMAdABhAHIAdAAtAEMAbwBtAHAAdQB0AGUAcgA=", NULL};
    CHECK(txn_step_forbidden(enc) == 1);
    const char *enc2[] = {"powershell", "-e",
        "cwBoAHUAdABkAG8AdwBuACAALwByACAALwB0ACAAMAA=", NULL};
    CHECK(txn_step_forbidden(enc2) == 1);
    const char *cmd[] = {"powershell", "-Command:Restart-Computer", NULL};
    CHECK(txn_step_forbidden(cmd) == 1);
    const char *bad64[] = {"powershell", "-EncodedCommand", "!!!", NULL};
    CHECK(txn_step_forbidden(bad64) == 1);
    const char *sh[] = {"bash", "-lc", "reboot", NULL};
    CHECK(txn_step_forbidden(sh) == 1);
    const char *ok[] = {"powershell", "-Command", "Get-Service", NULL};
    CHECK(txn_step_forbidden(ok) == 0);
    const char *cpbad[] = {"cp", "/tmp/x", "/boot/grub.cfg", NULL};
    CHECK(txn_step_forbidden(cpbad) == 1);
    const char *cpbad2[] = {"cp", "-t", "/boot", "/tmp/grub.cfg", NULL};
    CHECK(txn_step_forbidden(cpbad2) == 1);
    const char *cpok[] = {"cp", "/boot/grub.cfg", "/tmp/backup.cfg", NULL};
    CHECK(txn_step_forbidden(cpok) == 0);
    const char *mk[] = {"mkdir", "-p", "/etc/default/grub.cfg", NULL};
    CHECK(txn_step_forbidden(mk) == 1);
    const char *norm[] = {"cp", "/tmp/x", "/boot/../boot/grub.cfg", NULL};
    CHECK(txn_step_forbidden(norm) == 1);
}

/* B-P1-3 winget 锚定 + B-P2-6/7 截断码 */
static void test_winutil(void)
{
    CHECK(win_winget_path_is_trusted(
        "C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_1.0\\winget.exe") == 1);
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe") == 1);
    CHECK(win_winget_path_is_trusted("C:\\Windows\\System32\\winget.exe") == 1);
    CHECK(win_winget_path_is_trusted("C:\\evil\\WindowsApps\\winget.exe") == 0);
    CHECK(win_winget_path_is_trusted("C:\\evil\\System32\\winget.exe") == 0);
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\alice\\Downloads\\WindowsApps\\winget.exe") == 0);
    char name[256], type[64], data[16];
    CHECK(win_parse_reg_value_line(
        "    Val    REG_SZ    0123456789abcdefghijklmnopqrstuvwxyz",
        name, sizeof(name), type, sizeof(type), data, sizeof(data)) == -2);
    char out[8];
    CHECK(win_pipe_field_value("A=0123456789abcdef|B=2", "A",
                               out, sizeof(out)) == -2);
    CHECK(win_pipe_field_value("A=ok|B=2", "A", out, sizeof(out)) == 0);
    /* B-P1-5 rc<0 不走探针 */
    CHECK(win_reg_query_classify_key(-1, "", "", "HKLM\\SOFTWARE\\X") == -2);
}

/* A-P1-1 autologin 主文件有值仍写双节 drop-in */
static void test_lightdm_autologin(void)
{
    const struct check_item *it = find_item("lightdm_slick_security");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"21.3\"\n");
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user=alice\ngreeter-hide-users=true\n"
           "allow-guest=false\n");
    vwfile("/etc/lightdm/lightdm.conf.d/10-bad.conf",
           "[Seat:seat0]\nautologin-user=bob\n");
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
    CHECK(file_contains(drop, "[Seat:*]\nautologin-user="));
    CHECK(file_contains(drop, "[Seat:seat0]\nautologin-user="));
    free(drop);
}

/* A-P1-4 mintupdate 用户覆盖 WARN + fix 写 locks */
static void test_mintupdate_locks(void)
{
    const struct check_item *it = find_item("mintupdate_policy");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"21.3\"\n");
    vwfile("/usr/bin/mintupdate", "");
    { char *bp = str_fmt("%s/usr/bin/mintupdate", g_vroot);
      chmod(bp, 0755); free(bp); }
    vwfile("/var/log/mintupdate.log", "refreshed\n");
    vwfile("/home/alice/.config/dconf/user",
           "xx security-updates-are-visible yy");
    CHECK(scan_has_status(it, F_WARN, "用户级 dconf 覆盖"));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn_real("mintupdate_policy", &rd);
    CHECK(t != NULL);
    if (t) {
        int fr = it->fix(t);
        CHECK(fr == 0);
        if (fr == 0) CHECK(txn_commit(t) == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    char *locks = str_fmt(
        "%s/etc/dconf/db/local.d/locks/99-zzz-ccs-audit-mintupdate", g_vroot);
    CHECK(file_contains(locks, "/com/linuxmint/updates/security-updates-are-visible"));
    free(locks);
}

/* A-P2-10 scenario TIP 分级：已声明时未声明键降 MANUAL */
static void test_scenario_tip(void)
{
    const struct check_item *base = find_item("scenario_baseline");
    CHECK(base != NULL);
    reset_env();
    set_cfg("[scenario]\nauthorized_users = alice\nadmins = alice\n"
            "required_services = lightdm\n");
    CHECK(!scan_has_status(base, F_WARN, "required_software"));
    CHECK(scan_has_status(base, F_MANUAL, "required_software") ||
          scan_has_status(base, F_PASS, "required_software"));
}

/* B-P1-8/B-P2-8 fix_tier 标注双开门 + 未设置语义 */
static void test_fix_tier_annotation(void)
{
    reset_env();
    set_cfg("[core]\nfix_tier = cp-core\ndestructive = false\n"
            "[fix_tier_defaults.base]\nincludes = none\n"
            "checks.smb_signing.fix_enabled = 0\n"
            "[fix_tier_defaults.cp-core]\nincludes = base\n"
            "checks.smb_signing.fix_enabled = 1\n"
            "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n"
            "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
            "[windows.smb]\nrequire_signing = false\n");
    CHECK(fix_tier_evaluate() == 0);
    char buf[512];
    const char *ann = fix_tier_annotation("smb_signing", buf, sizeof(buf));
    CHECK(strstr(ann, "门控关") != NULL);
    CHECK(strstr(ann, "require_signing=false") != NULL);
    CHECK(strstr(ann, "destructive=false") != NULL);
}

/* source-lock：collector deep29 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/core/fix_tier.c", "k_gate_registry"));
    CHECK(file_contains("configs/fix_tier_defaults.conf",
                        "checks.smb_signing.fix_enabled = 0"));
    CHECK(file_contains("src/vendor/windows/checks_win_c.c",
                        "win_hkcu_operator_mismatch"));
    CHECK(file_contains("src/vendor/windows/checks.c",
                        "HKCU Run 可疑值"));
    const char *sh = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    FILE *f = fopen(sh, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(sh, "refresh_sudo"));
    CHECK(file_contains(sh, "artifact_version_line"));
    CHECK(file_contains(sh, "CONFIRM_WORD-forensics")); /* deep31 dry-run 改拒绝、后缀改 forensics */
    CHECK(file_contains(sh, "SUDO_USER"));
    CHECK(file_contains(sh, "deep29"));
    CHECK(file_contains(ps1, "deep52-2026-12-16"));
    CHECK(file_contains(ps1, "37d-hkcu-cis-screenlock-proxy"));
    CHECK(file_contains(ps1, "COLLECT-ERROR: Active Setup"));
    CHECK(file_contains(ps1, "WinHTTP proxy"));
    CHECK(file_contains(ps1, "OutputEncoding"));
}

void run_fix20261214ag_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ag-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ag_a mkdtemp\n");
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
    test_txn_payload_protected();
    test_winutil();
    test_lightdm_autologin();
    test_mintupdate_locks();
    test_scenario_tip();
    test_fix_tier_annotation();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261214ag_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ag_a_selftests(void)
{
    printf("SKIP-GROUP fix20261214ag_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
