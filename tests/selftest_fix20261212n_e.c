/* selftest_fix20261212n_e.c — deep10 分片 E（Windows win_a–f + server）
 * 回归自检（审查 docs/review-v3-deep10-2026-12-12.md）。
 * 纯解析器/判定函数 + 真实输出样本 fixture，跨平台可跑。
 * 覆盖 D-06/07/10/11/15/17/18/24/26/27/28/29/30/32/34/41/42/43/44
 * 的可纯测部分；PS 侧改动（D-23/25/33/37/39/45 等）靠静态正确性。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/vendor/windows/checks_win_a.h"
#include "../src/vendor/windows/checks_win_b.h"
#include "../src/vendor/windows/checks_win_c.h"
#include "../src/vendor/windows/checks_win_d.h"
#include "../src/vendor/windows/checks_win_e.h"
#include "../src/vendor/windows/checks_win_f.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int fix20261212n_e_selftest_failures(void) { return g_fail; }
int fix20261212n_e_selftest_skips(void) { return g_skip; }

/* D-07：reg query /ve 真实样本——(Default) 行、本地化默认值名、
 * 值名含空格、App Paths msedge.exe。 */
static void test_reg_default_value(void)
{
    char type[64], data[512];
    const char *apppaths =
        "\r\n"
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe\r\n"
        "    (Default)    REG_SZ    C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\r\n"
        "    Path    REG_SZ    C:\\Program Files (x86)\\Microsoft\\Edge\\Application\r\n";
    CHECK(win_a_parse_reg_value(apppaths, "", type, sizeof(type),
                                data, sizeof(data)) == 0);
    CHECK(strcmp(type, "REG_SZ") == 0);
    CHECK(strstr(data, "msedge.exe") != NULL);
    CHECK(win_a_parse_reg_value(apppaths, "(Default)", type, sizeof(type),
                                data, sizeof(data)) == 0);
    CHECK(win_a_parse_reg_value(apppaths, NULL, type, sizeof(type),
                                data, sizeof(data)) == 0);
    /* 本地化默认值名（中文 Windows 的 reg 输出） */
    const char *zh =
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe\n"
        "    (默认)    REG_SZ    C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\n";
    CHECK(win_a_parse_reg_value(zh, "", type, sizeof(type),
                                data, sizeof(data)) == 0);
    CHECK(strstr(data, "chrome.exe") != NULL);
    /* 值名含空格 */
    const char *spaced =
        "HKEY_CURRENT_USER\\Software\\Test\n"
        "    My Value Name    REG_SZ    hello world\n"
        "    Other    REG_DWORD    0x1\n";
    CHECK(win_a_parse_reg_value(spaced, "My Value Name", type, sizeof(type),
                                data, sizeof(data)) == 0);
    CHECK(strcmp(data, "hello world") == 0);
    CHECK(win_a_parse_reg_value(spaced, "My", type, sizeof(type),
                                data, sizeof(data)) != 0);
    /* win_c/win_d 共用解析器 */
    CHECK(win_c_parse_reg_sz(spaced, "My Value Name", data, sizeof(data)) == 0);
    CHECK(strcmp(data, "hello world") == 0);
    CHECK(win_d_parse_reg_sz(spaced, "My Value Name", data, sizeof(data)) == 0);
    long v = 0;
    const char *dw =
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security\n"
        "    Retention    REG_DWORD    0xffffffff\n";
    CHECK(win_a_parse_reg_dword(dw, "Retention", &v) == 0);
    CHECK(v == -1 || (unsigned long)v == 0xFFFFFFFFUL); /* LLP64 形 */
}

/* D-10：Get-LocalUser 真实样本——PasswordExpires 是日期/空，不是布尔。 */
static void test_local_users_real(void)
{
    const char *text =
        "USER=alice|ENABLED=True|PASSREQ=True|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=10\n"
        "USER=bob|ENABLED=True|PASSREQ=True|PASSEXP=|NEVEREXP=True|LASTSETDAYS=30\n";
    struct win_a_user *users = NULL;
    int n = 0;
    CHECK(win_a_parse_local_users(text, &users, &n) == 2 && n == 2);
    if (n == 2) {
        CHECK(users[0].never_expires == 0 && users[0].password_expires == 1);
        CHECK(users[1].never_expires == 1 && users[1].password_expires == 0);
    }
    win_a_free_users(users, n);
}

/* D-15：optional feature 状态全集。 */
static void test_feature_states(void)
{
    CHECK(win_a_feature_state("Enabled") == 1);
    CHECK(win_a_feature_state("Disabled") == 0);
    CHECK(win_a_feature_state("DisabledWithPayloadRemoved") == 0);
    CHECK(win_a_feature_state("EnablePending") == 2);
    CHECK(win_a_feature_state("DisablePending") == 3);
    CHECK(win_a_feature_state("enabled") == 1);
    CHECK(win_a_feature_state("") == -1);
    CHECK(win_a_feature_state(NULL) == -1);
    CHECK(win_a_feature_state("SomethingElse") == -1);
}

/* D-27：屏幕保护 Timeout 值域。 */
static void test_screensave_timeout(void)
{
    CHECK(win_a_screensave_timeout_verdict(0, 900) == 1);   /* 0=永不触发 FAIL */
    CHECK(win_a_screensave_timeout_verdict(600, 900) == 0);
    CHECK(win_a_screensave_timeout_verdict(900, 900) == 0);
    CHECK(win_a_screensave_timeout_verdict(1800, 900) == 1);
    CHECK(win_a_screensave_timeout_verdict(-1, 900) == 2);
}

/* D-37 同类：media 系统目录锚定。 */
static void test_path_system_dir(void)
{
    CHECK(win_a_path_is_system_dir("C:\\Windows\\System32\\x.mp4") == 1);
    CHECK(win_a_path_is_system_dir("D:\\Program Files\\App\\x.mp4") == 1);
    CHECK(win_a_path_is_system_dir("C:\\evil\\Windows\\x.mp4") == 0);
    CHECK(win_a_path_is_system_dir("C:\\Users\\Public\\x.mp4") == 0);
}

/* D-17/18/26/44：win_b 纯函数。 */
static void test_win_b_helpers(void)
{
    CHECK(win_b_path_is_system("C:\\Windows\\System32\\svchost.exe") == 1);
    CHECK(win_b_path_is_system("C:\\evil\\windows\\system32\\svchost.exe") == 0);
    CHECK(win_b_path_is_system("%SystemRoot%\\System32\\svchost.exe") == 1);
    CHECK(win_b_path_is_system("%SystemRoot%\\evil.exe") == 0);
    char out[512];
    /* 未加引号含空格服务路径 */
    CHECK(win_b_parse_service_path(
              "C:\\Program Files\\Vendor App\\svc.exe -k netsvcs",
              NULL, out, sizeof(out)) == 0);
    CHECK(strcmp(out, "C:\\Program Files\\Vendor App\\svc.exe") == 0);
    CHECK(win_b_parse_service_path(
              "\"C:\\Program Files\\Vendor App\\svc.exe\" -k x",
              NULL, out, sizeof(out)) == 0);
    CHECK(strcmp(out, "C:\\Program Files\\Vendor App\\svc.exe") == 0);
    CHECK(win_b_parse_service_path("%SystemRoot%\\System32\\svchost.exe -k x",
                                   "C:\\Windows", out, sizeof(out)) == 0);
    CHECK(strcmp(out, "C:\\Windows\\System32\\svchost.exe") == 0);
    /* 默认禁止清单词边界（AK #28–#30） */
    CHECK(win_b_default_prohibited_app("Wireshark") == 1);
    CHECK(win_b_default_prohibited_app("Wireshark 4.2.0 (64-bit)") == 1);
    CHECK(win_b_default_prohibited_app("WildTangent Games") == 1);
    CHECK(win_b_default_prohibited_app("WinDirStat") == 1);
    CHECK(win_b_default_prohibited_app("NotWireshark") == 0);
    CHECK(win_b_default_prohibited_app("Microsoft Edge") == 0);
    /* 监听 PID4 / UDP 临时端点 */
    CHECK(win_b_listener_is_system_or_ephemeral(4, "TCP", 445) == 1);
    CHECK(win_b_listener_is_system_or_ephemeral(1234, "UDP", 5353) == 0);
    CHECK(win_b_listener_is_system_or_ephemeral(1234, "UDP", 50000) == 1);
    CHECK(win_b_listener_is_system_or_ephemeral(1234, "TCP", 50000) == 0);
    /* D-24：ServerSignature 判定样本 */
    CHECK(win_b_apache_serversignature_off("ServerSignature Off\n") == 1);
    CHECK(win_b_apache_serversignature_off("ServerSignature On\n") == 0);
    CHECK(win_b_apache_serversignature_off("# ServerSignature Off\n") == -1);
}

/* D-11/41：win_e 值域与缺失语义。 */
static void test_win_e_verdicts(void)
{
    CHECK(win_e_def_tamper_verdict(5) == 0);
    CHECK(win_e_def_tamper_verdict(1) == 0);
    CHECK(win_e_def_tamper_verdict(4) == 1);
    CHECK(win_e_def_tamper_verdict(0) == 1);
    CHECK(win_e_def_tamper_verdict(-1) == 2);
    CHECK(win_e_smb_signing_verdict(-1, -1, -1, -1) == 2);
    CHECK(win_e_smb_signing_verdict(0, 1, 1, 1) == 1);
    CHECK(win_e_smb_signing_verdict(1, 1, 1, 1) == 0);
    /* LSA PPL：组策略显式 0 优先（疑似，需真机确认） */
    CHECK(win_e_lsa_ppl_combine(1, 0) == 0);
    CHECK(win_e_lsa_ppl_combine(0, 1) == 1);
    CHECK(win_e_lsa_ppl_combine(-1, -1) == -1);
    /* BitLocker 加密未完成 */
    struct win_e_bitlocker_vol partial = {
        "C:", "OperatingSystem", "On", "Unlocked", 42, "XtsAes256",
    };
    struct win_e_bitlocker_vol done = {
        "C:", "OperatingSystem", "On", "Unlocked", 100, "XtsAes256",
    };
    CHECK(win_e_bitlocker_vol_verdict(&partial, 0) == 2);
    CHECK(win_e_bitlocker_vol_verdict(&done, 0) == 0);
    /* D-32：user_rights fix 只移除违规持有者 */
    char *holders[] = { "BUILTIN\\Administrators", "NT AUTHORITY\\SYSTEM",
                        "CONTOSO\\svc-backup", "CONTOSO\\mallory" };
    char *kept = win_e_filter_holders(holders, 4,
                                      "BUILTIN\\Administrators,NT AUTHORITY\\SYSTEM",
                                      "CONTOSO\\svc-backup");
    CHECK(kept != NULL);
    if (kept) {
        CHECK(strstr(kept, "svc-backup") != NULL);
        CHECK(strstr(kept, "mallory") == NULL);
        CHECK(strstr(kept, "Administrators") != NULL);
    }
    free(kept);
    char *ok_holders[] = { "BUILTIN\\Administrators" };
    CHECK(win_e_filter_holders(ok_holders, 1,
                               "BUILTIN\\Administrators", NULL) == NULL);
}

/* D-28/29/30：win_d 判定。 */
static void test_win_d_verdicts(void)
{
    CHECK(win_d_ps_module_names_eval(1) == 0);
    CHECK(win_d_ps_module_names_eval(0) == 2);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 0, 1, 32768, 2592000) == 0);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, -1, 1, 32768, 2592000) == 1);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 86400, 1, 32768, 2592000) == 1);
    CHECK(win_d_legal_notice_eval("", "", 1, NULL, NULL) == 2);
    CHECK(win_d_legal_notice_eval("", "", 1, "Cap", "Text") == 1);
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, NULL, NULL) == 0);
}

/* D-17/34：IFEO 锚定、WOW6432Node、GlobalFlag、SilentProcessExit、
 * AppInit RequireSigned 与白名单过滤。 */
static void test_win_f_ifeo_appinit(void)
{
    CHECK(win_f_debugger_is_system("C:\\Windows\\System32\\vsjitdebugger.exe") == 1);
    CHECK(win_f_debugger_is_system("C:\\evil\\windows\\system32\\fake.exe") == 0);
    CHECK(win_f_debugger_is_system("%SystemRoot%\\System32\\ntsd.exe") == 1);
    CHECK(win_f_debugger_is_system("C:\\Temp\\dbg.exe") == 0);
    const char *ifeo =
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe\n"
        "    Debugger    REG_SZ    C:\\evil\\windows\\system32\\fake.exe\n"
        "    GlobalFlag    REG_DWORD    0x200\n"
        "\n"
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\calc.exe\n"
        "    Debugger    REG_SZ    C:\\Temp\\dbg.exe\n";
    struct win_f_ifeo *ents = NULL;
    int n = win_f_parse_ifeo(ifeo, &ents, NULL);
    CHECK(n == 2);
    if (n == 2) {
        CHECK(strcmp(ents[0].image, "notepad.exe") == 0);
        CHECK(ents[0].wow64 == 0);
        CHECK(ents[0].global_flag == 0x200);
        CHECK(win_f_ifeo_is_suspicious(&ents[0], NULL) == 1);
        CHECK(strcmp(ents[1].image, "calc.exe") == 0);
        CHECK(ents[1].wow64 == 1);
    }
    win_f_free_ifeo(ents, n);
    const char *silent =
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\svchost.exe\n"
        "    MonitorProcess    REG_SZ    C:\\Temp\\monitor.exe\n"
        "    ReportingMode    REG_DWORD    0x1\n";
    ents = NULL;
    n = win_f_parse_silent_exit(silent, &ents, NULL);
    CHECK(n == 1);
    if (n == 1) {
        CHECK(strcmp(ents[0].image, "svchost.exe") == 0);
        CHECK(strstr(ents[0].debugger, "monitor.exe") != NULL);
    }
    win_f_free_ifeo(ents, n);
    const char *appinit =
        "    AppInit_DLLs    REG_SZ    C:\\good\\keep.dll C:\\evil\\bad.dll\n"
        "    LoadAppInit_DLLs    REG_DWORD    0x1\n"
        "    RequireSignedAppInit_DLLs    REG_DWORD    0x0\n";
    struct win_f_appinit ai;
    memset(&ai, 0, sizeof(ai));
    CHECK(win_f_parse_appinit(appinit, &ai) == 0);
    CHECK(ai.load == 1);
    CHECK(ai.require_signed == 0 && ai.have_require_signed == 1);
    CHECK(strstr(ai.dlls, "keep.dll") != NULL);
    char *kept = win_f_filter_appinit_dlls(ai.dlls, "keep.dll");
    CHECK(kept != NULL && strstr(kept, "keep.dll") != NULL);
    CHECK(kept != NULL && strstr(kept, "bad.dll") == NULL);
    free(kept);
    win_f_free_appinit(&ai);
    /* WMI ExecutablePath 面 */
    const char *wmi =
        "Name : EvilFilter\n"
        "Query : SELECT * FROM __InstanceModificationEvent\n"
        "Name : EvilConsumer\n"
        "Class : CommandLineEventConsumer\n"
        "ExecutablePath : C:\\Temp\\evil.exe\n"
        "Filter : __EventFilter.Name=\"EvilFilter\"\n"
        "Consumer : CommandLineEventConsumer.Name=\"EvilConsumer\"\n";
    struct win_f_wmi_sub *subs = NULL;
    int ns = win_f_parse_wmi(wmi, &subs, NULL);
    CHECK(ns == 1);
    if (ns == 1) {
        CHECK(subs[0].complete == 1);
        CHECK(strstr(subs[0].cmd, "evil.exe") != NULL);
    }
    win_f_free_wmi_subs(subs, ns);
}

/* D-42/43/17/18：server 角色映射、路径、sc qc、WMI 三面、icacls DENY。 */
static void test_server(void)
{
    int n = 0;
    const char *const *svcs = win_server_role_services("AD-Domain-Services", &n);
    CHECK(svcs != NULL && n == 5); /* deep43 A-P2-10 补 KDSSVC */
    svcs = win_server_role_services("Web-Ftp-Server", &n);
    CHECK(svcs != NULL && n == 1 && strcmp(svcs[0], "FTPSVC") == 0);
    svcs = win_server_role_services("Print-Services", &n);
    CHECK(svcs != NULL && strcmp(svcs[0], "Spooler") == 0);
    svcs = win_server_role_services("Hyper-V", &n);
    CHECK(svcs != NULL && strcmp(svcs[0], "vmms") == 0);
    CHECK(win_server_path_is_system("%SystemRoot%\\System32\\svchost.exe",
                                    "C:\\Windows") == 1);
    CHECK(win_server_path_is_system("%SystemRoot%\\evil.exe",
                                    "C:\\Windows") == 0);
    CHECK(win_server_path_is_system("D:\\Program Files\\App\\svc.exe",
                                    "D:\\Windows") == 1);
    CHECK(win_server_path_is_system("C:\\Program Files\\App\\svc.exe",
                                    "D:\\Windows") == 0);
    char path[512];
    const char *qc =
        "[SC] QueryServiceConfig SUCCESS\n"
        "SERVICE_NAME: VendorSvc\n"
        "        BINARY_PATH_NAME   : C:\\Program Files\\Vendor App\\svc.exe -k x\n";
    CHECK(win_server_parse_sc_qc_path(qc, path, sizeof(path)) == 0);
    CHECK(strcmp(path, "C:\\Program Files\\Vendor App\\svc.exe") == 0);
    /* WMI：ScriptText 面 + 未绑定只计 orphan */
    const char *wmi =
        "BIND=__EventFilter.Name=\"F1\"=>CommandLineEventConsumer.Name=\"Bound\"\n"
        "CONSUMER=ActiveScriptEventConsumer|NAME=Bound|CMD=|SCRIPT=powershell -enc AAAA|EXE=\n"
        "CONSUMER=CommandLineEventConsumer|NAME=Orphan|CMD=C:\\Temp\\evil.exe|SCRIPT=|EXE=\n";
    int nb = 0, ns = 0, no = 0;
    char bad[512];
    CHECK(win_server_parse_wmi2(wmi, &nb, &ns, &no, bad, sizeof(bad)) == 0);
    CHECK(nb == 1 && ns == 1 && no == 1);
    /* icacls DENY 不命中、(F) 命中 */
    const char *acl_deny =
        "C:\\Windows\\System32\\dns NT AUTHORITY\\Authenticated Users:(DENY)(F)\n";
    char grant[256];
    CHECK(win_server_parse_icacls_wide(acl_deny, grant, sizeof(grant)) == 0);
    const char *acl_wide =
        "C:\\Windows\\System32\\dns Everyone:(OI)(CI)(F)\n";
    CHECK(win_server_parse_icacls_wide(acl_wide, grant, sizeof(grant)) == 1);
    /* hosts watchlist 域名边界（win_c 同类） */
    CHECK(win_c_hosts_row_hijack("update.microsoft.com") == 1);
    CHECK(win_c_hosts_row_hijack("microsoft.com.evil.example") == 0);
    CHECK(win_c_hosts_row_hijack("notmicrosoft.com") == 0);
}

void run_fix20261212n_e_selftests(void)
{
    test_reg_default_value();
    test_local_users_real();
    test_feature_states();
    test_screensave_timeout();
    test_path_system_dir();
    test_win_b_helpers();
    test_win_e_verdicts();
    test_win_d_verdicts();
    test_win_f_ifeo_appinit();
    test_server();
    printf("selftest_fix20261212n_e: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
}
