/* selftest_fix20261214ah_a.c — deep30 双审查 A/B 回归组。
 * A: collector 确认屏中文动词/未知键后缀/LMDE、telnet 去重、
 *    密码时效 min、updates 坏源。
 * B: 中央防线全路径/-Command 多 token/EncodedCommand 截断、
 *    fix_tier 门控注册表、HKCU 令牌归属、Server reg 三分类、
 *    winget 锚定、ps1 job 树/baseline/模块计错。 */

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
static int g_cfgseq = 0;

int fix20261214ah_a_selftest_failures(void) { return g_fail; }
int fix20261214ah_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ah_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_ah_a: cfg_load failed\n");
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
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n");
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

/* B-P0-2/P0-3/P1-1 中央防线全路径/多 token/解码截断/混淆 */
static void test_txn_central(void)
{
    const char *a1[] = {"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "-EncodedCommand", "UgBlAHMAdABhAHIAdAAtAEMAbwBtAHAAdQB0AGUAcgA=", NULL};
    CHECK(txn_step_forbidden(a1) == 1);
    const char *a2[] = {"C:\\Windows\\System32\\cmd.exe", "/c", "shutdown", "/r", NULL};
    CHECK(txn_step_forbidden(a2) == 1);
    const char *a3[] = {"C:\\Windows\\System32\\shutdown.exe", "/r", NULL};
    CHECK(txn_step_forbidden(a3) == 1);
    const char *a4[] = {"powershell.exe.", "-Command", "Restart-Computer", NULL};
    CHECK(txn_step_forbidden(a4) == 1);
    const char *a5[] = {"POWERS~1.EXE", "-Command", "Restart-Computer", NULL};
    CHECK(txn_step_forbidden(a5) == 1);
    const char *a6[] = {"bash.exe", "-c", "reboot", NULL};
    CHECK(txn_step_forbidden(a6) == 1);
    const char *a7[] = {"powershell", "-Command", "&", "shutdown.exe", "/r", "/t", "0", NULL};
    CHECK(txn_step_forbidden(a7) == 1);
    const char *a8[] = {"powershell", "-Command", "Restart", "-Computer", NULL};
    CHECK(txn_step_forbidden(a8) == 1);
    /* en-dash 参数 */
    const char *a9[] = {"powershell", "\xe2\x80\x93" "EncodedCommand",
        "UgBlAHMAdABhAHIAdAAtAEMAbwBtAHAAdQB0AGUAcgA=", NULL};
    CHECK(txn_step_forbidden(a9) == 1);
    const char *a10[] = {"powershell", "-Command", "Restart`-Computer", NULL};
    CHECK(txn_step_forbidden(a10) == 1);
    const char *a11[] = {"powershell", "-Command", "&('Restart'+'-Computer')", NULL};
    CHECK(txn_step_forbidden(a11) == 1);
    /* 中文注释占多数的 EncodedCommand 后段危险词 */
    const char *a12[] = {"powershell", "-EncodedCommand",
        "LU6HZehsypEtTodl6GzKkS1Oh2XobMqRLU6HZehsypEtTodl6GzKkTsAIABSAGUAcwB0AGEAcgB0AC0AQwBvAG0AcAB1AHQAZQByAA==",
        NULL};
    CHECK(txn_step_forbidden(a12) == 1);
    /* U+0100 低字节 0 不截断 */
    const char *a13[] = {"powershell", "-EncodedCommand",
        "AAEAAQABAAE7ACAAcwBoAHUAdABkAG8AdwBuACAALwByAA==", NULL};
    CHECK(txn_step_forbidden(a13) == 1);
    const char *ok[] = {"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "-Command", "Get-Service", "wuauserv", NULL};
    CHECK(txn_step_forbidden(ok) == 0);
    /* protected ADS/尾随点/efi 收窄 */
    const char *p1[] = {"cp", "/tmp/x", "/boot/grub.cfg:$DATA", NULL};
    CHECK(txn_step_forbidden(p1) == 1);
    const char *p2[] = {"cp", "/tmp/x", "C:\\Boot\\BCD.", NULL};
    CHECK(txn_step_forbidden(p2) == 1);
    const char *p3[] = {"cp", "/tmp/x", "/home/alice/efi/notes.txt", NULL};
    CHECK(txn_step_forbidden(p3) == 0);
    const char *p4[] = {"cp", "/tmp/x", "/efi/EFI/BOOT/BOOTX64.EFI", NULL};
    CHECK(txn_step_forbidden(p4) == 1);
    /* reg import 内容含 BCD hive */
    char *reg = spath("evil.reg");
    wfile(reg, "Windows Registry Editor Version 5.00\n"
               "[HKEY_LOCAL_MACHINE\\BCD00000000\\Objects]\n\"x\"=dword:1\n");
    const char *r1[] = {"reg.exe", "import", reg, NULL};
    CHECK(txn_step_forbidden(r1) == 1);
    const char *r2[] = {"reg.exe", "import", "/nonexistent/x.reg", NULL};
    CHECK(txn_step_forbidden(r2) == 1);
    spath_release(reg);
}

/* B-P1-7 winget 系统盘/profile 锚定 */
static void test_winget_anchor(void)
{
    setenv("SystemRoot", "C:\\Windows", 1);
    setenv("USERPROFILE", "C:\\Users\\alice", 1);
    CHECK(win_winget_path_is_trusted(
        "D:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_1.0\\winget.exe") == 0);
    CHECK(win_winget_path_is_trusted(
        "C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_1.0\\sub\\winget.exe") == 0);
    CHECK(win_winget_path_is_trusted(
        "C:\\Program Files\\WindowsApps\\Evil_1.0\\winget.exe") == 0);
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe") == 1);
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\bob\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe") == 0);
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\Public\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe") == 0);
    unsetenv("SystemRoot");
    unsetenv("USERPROFILE");
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\Public\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe") == 0);
}

/* B-P1-2 fix_tier 门控标注语义 */
static void test_fix_tier_gates(void)
{
    reset_env();
    set_cfg("[core]\nfix_tier = cp-core\ndestructive = false\n"
            "[fix_tier_defaults.base]\nincludes = none\n"
            "checks.win_service_baseline.fix_enabled = 0\n"
            "checks.smb_signing.fix_enabled = 0\n"
            "[fix_tier_defaults.cp-core]\nincludes = base\n"
            "checks.win_service_baseline.fix_enabled = 1\n"
            "checks.smb_signing.fix_enabled = 1\n"
            "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n"
            "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
            "[windows.services]\ndisable_services = true\n"
            "[checks.smb_signing]\nfix_tier_override = audit-only\n");
    CHECK(fix_tier_evaluate() == 0);
    char buf[512];
    const char *ann = fix_tier_annotation("win_service_baseline", buf, sizeof(buf));
    CHECK(strstr(ann, "cp_destructive=false") != NULL);
    CHECK(strstr(ann, "disable_services=true") != NULL);
    ann = fix_tier_annotation("smb_signing", buf, sizeof(buf));
    CHECK(strstr(ann, "audit-only") != NULL);
    CHECK(strstr(ann, "fix_tier_override") != NULL);
    ann = fix_tier_annotation("win_server_dc_policy", buf, sizeof(buf));
    CHECK(strstr(ann, "代码恒 MANUAL") != NULL);
    ann = fix_tier_annotation("win_firewall_rules", buf, sizeof(buf));
    CHECK(ann != NULL);
}

/* B-P1-3 HKCU 归属：未声明/域声明/裸名 */
static void test_hkcu_operator(void)
{
    reset_env();
    setenv("USERNAME", "alice", 1);
    setenv("USERDOMAIN", "MACHINE", 1);
    char cur[128], op[128];
    set_cfg("[scenario]\nauthorized_users = alice\nadmins = alice\n");
    CHECK(win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)) == 1);
    CHECK(strstr(op, "未声明") != NULL);
    set_cfg("[scenario]\noperator_user = OTHER\\alice\n");
    CHECK(win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)) == 1);
    set_cfg("[scenario]\noperator_user = alice\n");
    /* deep33 B-P1-7：env 回落未验证不算一致 */
    CHECK(win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)) == 1);
    unsetenv("USERNAME");
    unsetenv("USERDOMAIN");
}

/* A-P2-2 LMDE 身份 FAIL */
static void test_lmde_identity(void)
{
    const struct check_item *it = find_item("mint_release_identity");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"6\"\n");
    vwfile("/etc/linuxmint/info",
           "RELEASE=6\nCODENAME=faye\nEDITION=\"Cinnamon\"\n"
           "DESCRIPTION=\"Linux Mint Debian Edition 6 Faye\"\n");
    CHECK(scan_has_status(it, F_FAIL, "LMDE"));
}

/* source-lock：deep30 修复面 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/vendor/linux/checks.c", "deny_unit_suffix"));
    CHECK(file_contains("src/vendor/linux/checks_m2.c", "deep30 A-P2-3"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c", "deep30 A-P2-5"));
    CHECK(file_contains("src/vendor/windows/checks_server.c", "类型非 REG_DWORD"));
    CHECK(file_contains("src/vendor/windows/checks_server.c", "采集失败行不盲写"));
    CHECK(file_contains("src/core/fix_tier.c", "GATE_PARTIAL_CP"));
    CHECK(file_contains("src/core/profile.c", "白名单不含"));
    CHECK(file_contains("configs/fix_tier_defaults.conf",
                        "checks.win_forensics_files.fix_enabled = 0"));
    CHECK(file_contains("configs/cp-server2022-baked.conf",
                        "allowed_profiles = cp-server2022 cp-winsrv windows-server\n"));
    const char *sh = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    FILE *f = fopen(sh, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(sh, "停止服务|禁用服务|屏蔽服务"));
    CHECK(file_contains(sh, "CONFIRM_WORD-unknown"));
    CHECK(file_contains(sh, "IS_LMDE"));
    CHECK(file_contains(ps1, "deep52-2026-12-16")); /* deep31 版本升版同步 */
    CHECK(file_contains(ps1, "jobPid"));
    CHECK(file_contains(ps1, "同名待核"));
    CHECK(file_contains(ps1, "41a-extra-surfaces")); /* deep31 41 拆项同步 */
    CHECK(file_contains(ps1, "cpassword"));
    CHECK(!file_contains(ps1, "Name='powershell.exe'"));
}

void run_fix20261214ah_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ah-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ah_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_txn_central();
    test_winget_anchor();
    test_fix_tier_gates();
    test_hkcu_operator();
    test_lmde_identity();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261214ah_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ah_a_selftests(void) {}
#endif
