/* selftest_fix20261211l_sharde.c — deep9 分片 E 回归自检
 *（P1-3 裸命令名白名单、疑似1 参数注入、P2-40 winget upgrade/
 * Apache ServerSignature 解析、P2-41 必需软件精确匹配+路径校验）。
 *
 * 全部为纯函数断言（winutil.c / checks_win_b.c 暴露的解析与判定），
 * 无系统接触，任何宿主可跑；Windows 真机行为（CreateProcess 搜索
 * 顺序、where.exe/winget 实际输出）未验证，见 docs/release-checklist.md
 * RB-2。本组钉住的是代码级契约：白名单外裸名不得解析、不可信
 * winget 路径/id 与 WinRM 地址必须拒绝、子串不再冒充必需软件。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/engine/winutil.h"
#include "../src/vendor/windows/checks_win_b.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static void test_bare_exe_whitelist(void)
{
    /* 白名单内：解析为固定相对路径 */
    CHECK(win_system_exe_relpath("sc.exe") != NULL);
    CHECK(win_system_exe_relpath("CMD.EXE") != NULL);
    CHECK(win_system_exe_relpath("msiexec.exe") != NULL);
    CHECK(win_system_exe_relpath("powershell.exe") != NULL &&
          strstr(win_system_exe_relpath("powershell.exe"),
                 "WindowsPowerShell") != NULL);
    CHECK(win_system_exe_relpath("winrm") != NULL &&
          strstr(win_system_exe_relpath("winrm"), "winrm.cmd") != NULL);
    /* P1-3 核心：白名单外裸名一律不解析（run_process 据此拒绝） */
    CHECK(win_system_exe_relpath("winget") == NULL);
    CHECK(win_system_exe_relpath("winget.exe") == NULL);
    CHECK(win_system_exe_relpath("zip") == NULL);
    CHECK(win_system_exe_relpath("zipinfo") == NULL);
    CHECK(win_system_exe_relpath("cp") == NULL);
    CHECK(win_system_exe_relpath("evil.exe") == NULL);
    /* 非裸名（相对/绝对路径）不走白名单 */
    CHECK(win_system_exe_relpath(".\\sc.exe") == NULL);
    CHECK(win_system_exe_relpath("C:\\Windows\\System32\\sc.exe") == NULL);
    CHECK(win_system_exe_relpath("") == NULL);
    CHECK(win_system_exe_relpath(NULL) == NULL);
}

static void test_winget_path_trust(void)
{
    CHECK(win_winget_path_is_trusted(
        "C:\\Users\\u\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe"));
    CHECK(win_winget_path_is_trusted(
        "C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_1.0\\winget.exe"));
    CHECK(win_winget_path_is_trusted("C:\\Windows\\System32\\winget.exe"));
    /* CWD 相对 / 用户自建目录 / 同名伪造一律拒绝 */
    CHECK(!win_winget_path_is_trusted("winget.exe"));
    CHECK(!win_winget_path_is_trusted(".\\winget.exe"));
    CHECK(!win_winget_path_is_trusted("C:\\Users\\u\\Downloads\\winget.exe"));
    CHECK(!win_winget_path_is_trusted("C:\\tmp\\WindowsApps\\..\\winget.exe"));
    CHECK(!win_winget_path_is_trusted(
        "C:\\Users\\u\\AppData\\Local\\Microsoft\\WindowsApps\\winget.bat"));
    CHECK(!win_winget_path_is_trusted(NULL));
}

static void test_param_injection(void)
{
    /* winget id：合法形态通过，选项/注入形态拒绝 */
    CHECK(win_winget_id_is_valid("Microsoft.VisualStudioCode"));
    CHECK(win_winget_id_is_valid("Notepad++.Notepad++"));
    CHECK(!win_winget_id_is_valid("--silent"));
    CHECK(!win_winget_id_is_valid("-e"));
    CHECK(!win_winget_id_is_valid("a b"));
    CHECK(!win_winget_id_is_valid("a;b"));
    CHECK(!win_winget_id_is_valid("a\\b"));
    CHECK(!win_winget_id_is_valid("..\\evil"));
    CHECK(!win_winget_id_is_valid(""));
    CHECK(!win_winget_id_is_valid(NULL));
    /* WinRM 地址：IP/主机名/星号通过，selector 改写字符拒绝 */
    CHECK(win_winrm_address_is_valid("*"));
    CHECK(win_winrm_address_is_valid("192.168.1.10"));
    CHECK(win_winrm_address_is_valid("host.example.com"));
    CHECK(win_winrm_address_is_valid("fe80::1"));
    CHECK(!win_winrm_address_is_valid("1.2.3.4+Transport=HTTPS"));
    CHECK(!win_winrm_address_is_valid("*?Transport=HTTPS"));
    CHECK(!win_winrm_address_is_valid("a b"));
    CHECK(!win_winrm_address_is_valid("-evil"));
    CHECK(!win_winrm_address_is_valid(""));
    CHECK(!win_winrm_address_is_valid(NULL));
}

static struct win_b_app mk_app(const char *name, const char *loc)
{
    struct win_b_app a;
    a.name = (char *)name;
    a.ver = (char *)"";
    a.pub = (char *)"";
    a.uninst = (char *)"";
    a.loc = (char *)loc;
    a.winget_id = (char *)"";
    a.from_winget = 0;
    return a;
}

static void test_required_software_exact(void)
{
    struct win_b_app apps[3];
    apps[0] = mk_app("Google Chrome", "C:\\Program Files\\Google\\Chrome\\Application");
    apps[1] = mk_app("Notepad++ (64-bit x64)", "C:\\Program Files\\Notepad++");
    apps[2] = mk_app("Fake Chrome Helper", "C:\\Users\\u\\AppData\\Local\\Fake");
    char *req_chrome[] = { (char *)"Chrome" };
    char *req_full[] = { (char *)"Google Chrome" };
    char *req_npp[] = { (char *)"Notepad++" };
    char *req_path_ok[] = { (char *)"Google Chrome@C:\\Program Files\\Google\\Chrome" };
    char *req_path_bad[] = { (char *)"Google Chrome@C:\\Program Files\\Chrome" };
    char *req_evil[] = { (char *)"Fake Chrome Helper@C:\\Program Files" };
    /* P2-41 核心：子串不再命中（Chrome != Google Chrome） */
    CHECK(win_b_required_software_missing(apps, 3, req_chrome, 1, NULL) == 1);
    CHECK(win_b_required_software_missing(apps, 3, req_full, 1, NULL) == 0);
    /* 括号限定剥离后精确命中 */
    CHECK(win_b_required_software_missing(apps, 3, req_npp, 1, NULL) == 0);
    /* 路径前缀校验：对则过、错则缺失 */
    CHECK(win_b_required_software_missing(apps, 3, req_path_ok, 1, NULL) == 0);
    CHECK(win_b_required_software_missing(apps, 3, req_path_bad, 1, NULL) == 1);
    CHECK(win_b_required_software_missing(apps, 3, req_evil, 1, NULL) == 1);
    /* InstallLocation 为空：命中但未校验计数 */
    struct win_b_app noloc[1];
    noloc[0] = mk_app("Google Chrome", "");
    CHECK(win_b_required_software_missing(noloc, 1, req_full, 1, NULL) == 0);
    CHECK(win_b_required_software_unverified_loc(noloc, 1, req_full, 1) == 1);
    CHECK(win_b_required_software_unverified_loc(apps, 3, req_full, 1) == 0);
    /* 带路径前缀且 LOC 为空按缺失计 */
    CHECK(win_b_required_software_missing(noloc, 1, req_path_ok, 1, NULL) == 1);
}

static void test_winget_upgrade_parse(void)
{
    const char *two =
        "Name        Id              Version  Available Source\n"
        "-------------------------------------------------------\n"
        "Notepad++   Notepad++.Npp   8.0      8.9.8.1   winget\n"
        "Git         Git.Git         2.40     2.47      winget\n"
        "2 upgrades available.\n";
    const char *none = "No available upgrade found.\n";
    const char *junk = "something else entirely\n";
    CHECK(win_b_parse_winget_upgrade_count(two) == 2);
    CHECK(win_b_parse_winget_upgrade_count(none) == 0);
    CHECK(win_b_parse_winget_upgrade_count(junk) == -1);
    CHECK(win_b_parse_winget_upgrade_count(NULL) == -1);
}

static void test_apache_serversignature(void)
{
    CHECK(win_b_apache_serversignature_off("ServerSignature Off\n") == 1);
    CHECK(win_b_apache_serversignature_off("  serversignature   off  \n") == 1);
    CHECK(win_b_apache_serversignature_off("ServerSignature On\n") == 0);
    CHECK(win_b_apache_serversignature_off("# ServerSignature Off\n") == -1);
    CHECK(win_b_apache_serversignature_off("ServerTokens Prod\n") == -1);
    /* 后到覆盖先到 */
    CHECK(win_b_apache_serversignature_off(
              "ServerSignature Off\nServerSignature On\n") == 0);
    CHECK(win_b_apache_serversignature_off(NULL) == -1);
}

void run_fix20261211l_sharde_selftests(void)
{
    test_bare_exe_whitelist();
    test_winget_path_trust();
    test_param_injection();
    test_required_software_exact();
    test_winget_upgrade_parse();
    test_apache_serversignature();
    printf("selftest_fix20261211l_sharde: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
}

int fix20261211l_sharde_selftest_failures(void) { return g_fail; }
int fix20261211l_sharde_selftest_skips(void) { return g_skip; }
