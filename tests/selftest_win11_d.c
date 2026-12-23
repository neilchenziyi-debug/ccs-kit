/* selftest_win11_d.c — v3 cp-win11 全补 C 片自检（设计 §1.2/§3.6）。
 * 暴露 void run_win11_d_selftests(void)（由协调员在 tests/selftest.c 接入）
 * 与 int win11_d_selftest_failures(void)。
 *
 * 覆盖 src/vendor/windows/checks_win_d.c 的 11 项批 C 检查：
 *   wdigest / anon_access / remote_registry / autoplay / smartscreen /
 *   remote_assist / ps_logging / print_hardening / firewall_logging /
 *   eventlog_retention / interactive_logon
 *
 *   1. 元数据：11 个 id 在注册表内（windows_win_d_checks 11 项，顺序与
 *      任务清单一致）、scan/fix 均非 NULL、group/risk 与注册表一致、
 *      id 在本表内唯一。
 *   2. 纯解析器正/反用例：reg DWORD、reg SZ、sc query/qc、netsh 防火墙
 *      日志、START_TYPE 名映射。
 *   3. 纯判定求值器正/反/缺失用例：11 项的 eval 辅助（含缺失键语义：
 *      wdigest 缺失 WARN、autoplay 缺失 FAIL、anon 缺失 FAIL、
 *      smartscreen 缺失 WARN、print 策略键缺失 WARN、eventlog 缺失 WARN、
 *      DisableCAD 缺失按系统默认处理见 scan 注释）。
 *   4. Linux 宿主 scan 门控：11 项 scan 返回 F_UNSUPPORTED（恰一条
 *      finding）、fix 返回 2 且零动作排队（dry-run txn；非 Linux 宿主时
 *      本组计 SKIP）。
 *
 * 纪律：本文件不把注册表总数、模板启用数写死为常量（只断言自己的 id
 * 与行为）；模板/难度表/类别表的接线由协调员中央完成，本文件不测它们。
 * 限制：scan/fix 的 Windows 真机语义在 Linux 宿主上无法执行——本组
 * 断言的是各检查在 Linux 宿主上的门控行为、纯解析器决定的判定语义与
 * txn 动词语义；真机 scan/fix 行为须 M7 在 Windows 上复核。
 *
 * 仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与 tests/selftest.c 的
 * _WIN32 守卫）；运行目录为工作树根（与既有 selftest 相同假设）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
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
#include "../src/vendor/windows/checks_win_d.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int win11_d_selftest_failures(void) { return g_fail; }
int win11_d_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 11 项批 C id（注册表顺序，即 checks_win_d.c 表顺序）。 */
static const char *const WIN_D_IDS[11] = {
    "wdigest", "anon_access", "remote_registry", "autoplay",
    "smartscreen", "remote_assist", "ps_logging", "print_hardening",
    "firewall_logging", "eventlog_retention", "interactive_logon",
};

/* ---- 1. 元数据 ---- */

static void test_metadata(void)
{
    CHECK(windows_win_d_checks_count == 12); /* deep14 G +win_cis_baseline */
    for (int i = 0; i < 11; i++) {
        CHECK(strcmp(windows_win_d_checks[i].id, WIN_D_IDS[i]) == 0);
        CHECK(windows_win_d_checks[i].scan != NULL);
        CHECK(windows_win_d_checks[i].fix != NULL);
    }
    /* 本表内 id 唯一。 */
    for (int i = 0; i < 11; i++)
        for (int j = i + 1; j < 11; j++)
            CHECK(strcmp(WIN_D_IDS[i], WIN_D_IDS[j]) != 0);

    /* group / risk 与注册表一致。 */
    static const char *const want_group[11] = {
        "security", "security", "security", "security",
        "security", "security", "logging", "security",
        "network", "logging", "accounts",
    };
    static const int want_risk[11] = {
        RISK_MED, RISK_MED, RISK_MED, RISK_MED,
        RISK_MED, RISK_MED, RISK_MED, RISK_MED,
        RISK_MED, RISK_MED, RISK_MED,
    };
    for (int i = 0; i < 11; i++) {
        CHECK(strcmp(windows_win_d_checks[i].group, want_group[i]) == 0);
        CHECK(windows_win_d_checks[i].risk == want_risk[i]);
    }
    /* registry_find 只查当前平台表：Linux 宿主上 Windows 项不可见，
     * 这是引擎既定语义（本表 id 均以 win_d_ 前缀的批 C 表为准）。 */
    if (eng_probe()->os == OS_LINUX)
        CHECK(registry_find("wdigest") == NULL);
}

/* ---- 2. 纯解析器 ---- */

static void test_parser_reg(void)
{
    long v = -1;
    /* 正常 DWORD 行（0x 十六进制）。 */
    CHECK(win_d_parse_reg_dword(
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\n"
        "    RestrictAnonymous    REG_DWORD    0x1\n", "RestrictAnonymous", &v) == 0);
    CHECK(v == 1);
    /* 十进制数据亦可解析。 */
    CHECK(win_d_parse_reg_dword(
        "    UseLogonCredential    REG_DWORD    0\n", "UseLogonCredential", &v) == 0);
    CHECK(v == 0);
    /* 大值：Retention 0xffffffff。 */
    CHECK(win_d_parse_reg_dword(
        "    Retention    REG_DWORD    0xffffffff\n", "Retention", &v) == 0);
    CHECK(v == 0xFFFFFFFFL);
    /* 键名大小写不敏感；同名多行取首个。 */
    CHECK(win_d_parse_reg_dword(
        "    restrictanonymous    REG_DWORD    0x1\n", "RestrictAnonymous", &v) == 0);
    CHECK(v == 1);
    /* 类型不符、键缺失、空文本、NULL 入参均返回 -1。 */
    CHECK(win_d_parse_reg_dword(
        "    RestrictAnonymous    REG_SZ    1\n", "RestrictAnonymous", &v) == -1);
    CHECK(win_d_parse_reg_dword(
        "    OtherValue    REG_DWORD    0x1\n", "RestrictAnonymous", &v) == -1);
    CHECK(win_d_parse_reg_dword("", "RestrictAnonymous", &v) == -1);
    CHECK(win_d_parse_reg_dword(NULL, "RestrictAnonymous", &v) == -1);
    CHECK(win_d_parse_reg_dword("    RestrictAnonymous    REG_DWORD    0x1\n",
                                NULL, &v) == -1);
    CHECK(win_d_parse_reg_dword("    RestrictAnonymous    REG_DWORD    0x1\n",
                                "RestrictAnonymous", NULL) == -1);
    /* 非数值数据返回 -1。 */
    CHECK(win_d_parse_reg_dword(
        "    RestrictAnonymous    REG_DWORD    xyz\n", "RestrictAnonymous", &v) == -1);

    /* REG_SZ：正常、EXPAND_SZ、值含空格、类型不符、缺失、截断保 NUL。 */
    char buf[64];
    CHECK(win_d_parse_reg_sz(
        "    legalnoticecaption    REG_SZ    Authorized use only\n",
        "legalnoticecaption", buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, "Authorized use only") == 0);
    CHECK(win_d_parse_reg_sz(
        "    ShellSmartScreenLevel    REG_EXPAND_SZ    Block\n",
        "ShellSmartScreenLevel", buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, "Block") == 0);
    CHECK(win_d_parse_reg_sz(
        "    legalnoticecaption    REG_DWORD    0x1\n",
        "legalnoticecaption", buf, sizeof(buf)) == -1);
    CHECK(win_d_parse_reg_sz(
        "    other    REG_SZ    x\n",
        "legalnoticecaption", buf, sizeof(buf)) == -1);
    CHECK(win_d_parse_reg_sz("", "legalnoticecaption", buf, sizeof(buf)) == -1);
    CHECK(win_d_parse_reg_sz(NULL, "legalnoticecaption", buf, sizeof(buf)) == -1);
    char tiny[4];
    /* deep28 B-P2-1：截断不再静默成功 */
    CHECK(win_d_parse_reg_sz(
        "    legalnoticecaption    REG_SZ    Authorized use only\n",
        "legalnoticecaption", tiny, sizeof(tiny)) == -1);
}

static void test_parser_sc(void)
{
    struct win_d_service svc;
    const char *q_run =
        "SERVICE_NAME: RemoteRegistry\n"
        "        TYPE               : 20  WIN32_SHARE_PROCESS\n"
        "        STATE              : 4  RUNNING\n"
        "                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\n";
    const char *qc_disabled =
        "SERVICE_NAME: RemoteRegistry\n"
        "        TYPE               : 20  WIN32_SHARE_PROCESS\n"
        "        START_TYPE         : 4   DISABLED\n"
        "        ERROR_CONTROL      : 1   NORMAL\n";
    const char *q_stop =
        "SERVICE_NAME: Spooler\n"
        "        TYPE               : 110  WIN32_OWN_PROCESS\n"
        "        STATE              : 1  STOPPED\n";
    const char *qc_auto =
        "SERVICE_NAME: Spooler\n"
        "        START_TYPE         : 2   AUTO_START\n";

    CHECK(win_d_parse_sc_status(q_run, qc_disabled, &svc) == 0);
    CHECK(svc.running == 1 && svc.start_type == 4);
    CHECK(win_d_parse_sc_status(q_stop, qc_auto, &svc) == 0);
    CHECK(svc.running == 0 && svc.start_type == 2);
    /* DEMAND 启动类型。 */
    const char *qc_demand =
        "SERVICE_NAME: RemoteRegistry\n"
        "        START_TYPE         : 3   DEMAND_START\n";
    CHECK(win_d_parse_sc_status(q_stop, qc_demand, &svc) == 0);
    CHECK(svc.running == 0 && svc.start_type == 3);
    /* 缺失 STATE / START_TYPE / NULL 入参均返回 -1。 */
    CHECK(win_d_parse_sc_status("SERVICE_NAME: X\n", qc_disabled, &svc) == -1);
    CHECK(win_d_parse_sc_status(q_run, "SERVICE_NAME: X\n", &svc) == -1);
    CHECK(win_d_parse_sc_status("", "", &svc) == -1);
    CHECK(win_d_parse_sc_status(NULL, qc_disabled, &svc) == -1);
    CHECK(win_d_parse_sc_status(q_run, NULL, &svc) == -1);
    CHECK(win_d_parse_sc_status(q_run, qc_disabled, NULL) == -1);
    /* 非数值 STATE 返回 -1。 */
    CHECK(win_d_parse_sc_status(
        "        STATE              : RUNNING\n", qc_disabled, &svc) == -1);

    /* START_TYPE 数值 → sc config 参数名。 */
    CHECK(win_d_start_type_name(2) != NULL &&
          strcmp(win_d_start_type_name(2), "auto") == 0);
    CHECK(win_d_start_type_name(3) != NULL &&
          strcmp(win_d_start_type_name(3), "demand") == 0);
    CHECK(win_d_start_type_name(4) != NULL &&
          strcmp(win_d_start_type_name(4), "disabled") == 0);
    CHECK(win_d_start_type_name(0) == NULL);
    CHECK(win_d_start_type_name(1) == NULL);
    CHECK(win_d_start_type_name(5) == NULL);
}

static void test_parser_fw_logging(void)
{
    struct win_d_fw_log logs[3];
    const char *text =
        "Domain Profile Settings:\n"
        "----------------------------------------------------------------------\n"
        "Logging Settings:\n"
        "----------------------------------------------------------------------\n"
        "File Name            C:\\Windows\\system32\\LogFiles\\Firewall\\pfirewall.log\n"
        "Max File Size        4096\n"
        "Log Dropped Packets  Yes\n"
        "Log Successful Connections  No\n"
        "\n"
        "Private Profile Settings:\n"
        "----------------------------------------------------------------------\n"
        "Logging Settings:\n"
        "----------------------------------------------------------------------\n"
        "File Name            C:\\Windows\\system32\\LogFiles\\Firewall\\pfirewall.log\n"
        "Max File Size        1024\n"
        "Log Dropped Packets  No\n"
        "Log Successful Connections  No\n"
        "\n"
        "Public Profile Settings:\n"
        "----------------------------------------------------------------------\n"
        "Logging Settings:\n"
        "----------------------------------------------------------------------\n"
        "File Name            C:\\Windows\\system32\\LogFiles\\Firewall\\pfirewall.log\n"
        "Max File Size        8192\n"
        "Log Dropped Packets  Yes\n"
        "Log Successful Connections  Yes\n";
    CHECK(win_d_parse_fw_logging(text, logs, 3) == 3);
    CHECK(strcmp(logs[0].profile, "domain") == 0);
    CHECK(contains(logs[0].filename, "pfirewall.log"));
    CHECK(logs[0].maxsize_kb == 4096);
    CHECK(logs[0].log_dropped == 1 && logs[0].log_success == 0);
    CHECK(strcmp(logs[1].profile, "private") == 0);
    CHECK(logs[1].maxsize_kb == 1024);
    CHECK(logs[1].log_dropped == 0 && logs[1].log_success == 0);
    CHECK(strcmp(logs[2].profile, "public") == 0);
    CHECK(logs[2].maxsize_kb == 8192);
    CHECK(logs[2].log_dropped == 1 && logs[2].log_success == 1);
    /* 单 profile、缺失字段保留哨兵。 */
    const char *one =
        "Domain Profile Settings:\n"
        "File Name            C:\\fw.log\n";
    CHECK(win_d_parse_fw_logging(one, logs, 3) == 1);
    CHECK(strcmp(logs[0].profile, "domain") == 0);
    CHECK(strcmp(logs[0].filename, "C:\\fw.log") == 0);
    CHECK(logs[0].maxsize_kb == -1);
    CHECK(logs[0].log_dropped == -1 && logs[0].log_success == -1);
    /* 无 profile 段、空文本、NULL 入参。 */
    CHECK(win_d_parse_fw_logging("nothing here\n", logs, 3) == 0);
    CHECK(win_d_parse_fw_logging("", logs, 3) == 0);
    CHECK(win_d_parse_fw_logging(NULL, logs, 3) == -1);
    CHECK(win_d_parse_fw_logging(text, NULL, 3) == -1);
    CHECK(win_d_parse_fw_logging(text, logs, 0) == -1);
    /* 容量不足时只解析前 max_n 段。 */
    CHECK(win_d_parse_fw_logging(text, logs, 1) == 1);
    CHECK(strcmp(logs[0].profile, "domain") == 0);
}

/* ---- 3. 纯判定求值器 ---- */

static void test_eval_generic_and_wdigest_autoplay(void)
{
    /* 通用 DWORD：缺失 WARN、相等 PASS、不等 FAIL。 */
    CHECK(win_d_eval_dword(1, 1, 1) == 0);
    CHECK(win_d_eval_dword(0, 1, 1) == 1);
    CHECK(win_d_eval_dword(0, 0, 1) == 2);
    CHECK(win_d_eval_dword(5, 0, 5) == 2);
    /* wdigest：1 FAIL、0 PASS、缺失 WARN、其他值 WARN（不猜测）。 */
    CHECK(win_d_wdigest_eval(1, 1) == 1);
    CHECK(win_d_wdigest_eval(0, 1) == 0);
    CHECK(win_d_wdigest_eval(0, 0) == 2);
    CHECK(win_d_wdigest_eval(1, 0) == 2);
    CHECK(win_d_wdigest_eval(2, 1) == 2);
    /* autoplay：255 PASS、其他 FAIL、缺失 FAIL（默认放行）。 */
    CHECK(win_d_autoplay_eval(255, 1) == 0);
    CHECK(win_d_autoplay_eval(0xFF, 1) == 0);
    CHECK(win_d_autoplay_eval(181, 1) == 1);
    CHECK(win_d_autoplay_eval(0, 1) == 1);
    CHECK(win_d_autoplay_eval(0, 0) == 1);
    CHECK(win_d_autoplay_eval(255, 0) == 1);
}

static void test_eval_smartscreen_remote_assist_ps(void)
{
    /* smartscreen：>=1 PASS、0 FAIL、缺失 WARN。 */
    CHECK(win_d_smartscreen_eval(1, 1) == 0);
    CHECK(win_d_smartscreen_eval(2, 1) == 0);
    CHECK(win_d_smartscreen_eval(0, 1) == 1);
    CHECK(win_d_smartscreen_eval(0, 0) == 2);
    CHECK(win_d_smartscreen_eval(1, 0) == 2);
    /* remote_assist：两 0 PASS；任一 1 FAIL；任一缺失 WARN。 */
    CHECK(win_d_remote_assist_eval(0, 1, 0, 1) == 0);
    CHECK(win_d_remote_assist_eval(1, 1, 0, 1) == 1);
    CHECK(win_d_remote_assist_eval(0, 1, 1, 1) == 1);
    CHECK(win_d_remote_assist_eval(1, 1, 1, 1) == 1);
    CHECK(win_d_remote_assist_eval(0, 0, 0, 1) == 2);
    CHECK(win_d_remote_assist_eval(0, 1, 0, 0) == 2);
    CHECK(win_d_remote_assist_eval(0, 0, 0, 0) == 2);
    /* 1 但缺失另一键：已给出的 1 仍判 FAIL（不因缺失降级）。 */
    CHECK(win_d_remote_assist_eval(1, 1, 0, 0) == 1);
    /* ps_logging：两 1 PASS；任一 0 FAIL；任一缺失 WARN。 */
    CHECK(win_d_ps_logging_eval(1, 1, 1, 1) == 0);
    CHECK(win_d_ps_logging_eval(0, 1, 1, 1) == 1);
    CHECK(win_d_ps_logging_eval(1, 1, 0, 1) == 1);
    CHECK(win_d_ps_logging_eval(0, 1, 0, 1) == 1);
    CHECK(win_d_ps_logging_eval(1, 0, 1, 1) == 2);
    CHECK(win_d_ps_logging_eval(1, 1, 1, 0) == 2);
    CHECK(win_d_ps_logging_eval(1, 0, 1, 0) == 2);
    CHECK(win_d_ps_logging_eval(0, 1, 1, 0) == 1);
}

static void test_eval_anon_remote_registry(void)
{
    /* anon：均达期望 PASS；任一低于期望 FAIL；任一缺失 FAIL（默认 0 放行）。 */
    CHECK(win_d_anon_eval(1, 1, 1, 1, 1, 1) == 0);
    CHECK(win_d_anon_eval(2, 1, 1, 1, 1, 1) == 0);
    CHECK(win_d_anon_eval(0, 1, 1, 1, 1, 1) == 1);
    CHECK(win_d_anon_eval(1, 1, 0, 1, 1, 1) == 1);
    CHECK(win_d_anon_eval(0, 0, 1, 1, 1, 1) == 1);
    CHECK(win_d_anon_eval(1, 1, 1, 0, 1, 1) == 1);
    CHECK(win_d_anon_eval(0, 0, 0, 0, 1, 1) == 1);
    /* 期望值本身为 0 时，0 即达标。 */
    CHECK(win_d_anon_eval(0, 1, 0, 1, 0, 0) == 0);
    /* remote_registry：停止+DISABLED 才 PASS；运行或非 DISABLED 即 FAIL。 */
    CHECK(win_d_remote_registry_eval(0, 4) == 0);
    CHECK(win_d_remote_registry_eval(1, 4) == 1);
    CHECK(win_d_remote_registry_eval(0, 2) == 1);
    CHECK(win_d_remote_registry_eval(0, 3) == 1);
    CHECK(win_d_remote_registry_eval(1, 2) == 1);
}

static void test_eval_print_fw_eventlog(void)
{
    /* print 策略键：全符 PASS；已给出不符 FAIL；任一缺失 WARN。 */
    CHECK(win_d_print_policy_eval(1, 1, 0, 1, 0, 1) == 0);
    CHECK(win_d_print_policy_eval(0, 1, 0, 1, 0, 1) == 1);
    CHECK(win_d_print_policy_eval(1, 1, 1, 1, 0, 1) == 1);
    CHECK(win_d_print_policy_eval(1, 1, 0, 1, 1, 1) == 1);
    CHECK(win_d_print_policy_eval(1, 0, 0, 1, 0, 1) == 2);
    CHECK(win_d_print_policy_eval(1, 1, 0, 0, 0, 1) == 2);
    CHECK(win_d_print_policy_eval(1, 1, 0, 1, 0, 0) == 2);
    CHECK(win_d_print_policy_eval(1, 0, 0, 0, 0, 0) == 2);
    /* 已给出不符优先于缺失（FAIL 不降级为 WARN）。 */
    CHECK(win_d_print_policy_eval(0, 1, 0, 0, 0, 1) == 1);
    /* firewall_logging 单 profile：达标 PASS；路径空/尺寸小/未知/丢包关 FAIL。 */
    struct win_d_fw_log e;
    memset(&e, 0, sizeof(e));
    snprintf(e.profile, sizeof(e.profile), "domain");
    snprintf(e.filename, sizeof(e.filename), "C:\\fw.log");
    e.maxsize_kb = 4096; e.log_dropped = 1; e.log_success = 0;
    CHECK(win_d_fw_log_eval(&e, 4096) == 1); /* deep14 G CIS 9.2.7 成功连接日志必开 */
    CHECK(win_d_fw_log_eval(&e, 8192) == 1);
    e.maxsize_kb = 1024;
    CHECK(win_d_fw_log_eval(&e, 4096) == 1);
    e.maxsize_kb = 4096; e.log_dropped = 0;
    CHECK(win_d_fw_log_eval(&e, 4096) == 1);
    e.log_dropped = -1;
    CHECK(win_d_fw_log_eval(&e, 4096) == 1);
    e.log_dropped = 1; e.filename[0] = '\0';
    CHECK(win_d_fw_log_eval(&e, 4096) == 1);
    e.maxsize_kb = -1;
    CHECK(win_d_fw_log_eval(&e, 4096) == 1);
    CHECK(win_d_fw_log_eval(NULL, 4096) == 2);
    /* log_success 不参与判定：只记录成功连接仍 PASS。 */
    snprintf(e.filename, sizeof(e.filename), "C:\\fw.log");
    e.maxsize_kb = 4096; e.log_dropped = 1; e.log_success = 1;
    CHECK(win_d_fw_log_eval(&e, 4096) == 0);
    /* eventlog：达标 PASS；尺寸小/Retention 0/过短 FAIL；缺失 WARN；
     * 0xFFFFFFFF 视为无限 PASS。 */
    /* deep10 D-29：0xffffffff 永不覆盖 → FAIL；Retention=0 随满覆盖 → PASS */
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 0xFFFFFFFFL, 1, 32768, 2592000) == 1);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, -1, 1, 32768, 2592000) == 1);
    CHECK(win_d_eventlog_eval(65536L * 1024, 1, 2592000, 1, 32768, 2592000) == 0);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 2592001, 1, 32768, 2592000) == 0);
    CHECK(win_d_eventlog_eval(20480L * 1024, 1, 0xFFFFFFFFL, 1, 32768, 2592000) == 1);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 0, 1, 32768, 2592000) == 0);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 86400, 1, 32768, 2592000) == 1);
    CHECK(win_d_eventlog_eval(32768L * 1024, 0, 0xFFFFFFFFL, 1, 32768, 2592000) == 2);
    CHECK(win_d_eventlog_eval(32768L * 1024, 1, 0xFFFFFFFFL, 0, 32768, 2592000) == 2);
    CHECK(win_d_eventlog_eval(0, 0, 0, 0, 32768, 2592000) == 2);
    /* 尺寸不足优先于缺失另一键吗：缺失任一即 WARN（fail-closed 的保守面）。 */
    CHECK(win_d_eventlog_eval(1024, 1, 0xFFFFFFFFL, 0, 32768, 2592000) == 2);
}

static void test_eval_legal_notice(void)
{
    /* 不要求声明 → PASS（无论内容）。 */
    CHECK(win_d_legal_notice_eval("", "", 0, NULL, NULL) == 0);
    CHECK(win_d_legal_notice_eval("", "", 0, "X", "Y") == 0);
    /* ed: half-config no exp text -> WARN(2), no permanent FAIL */
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, NULL, NULL) == 0);
    CHECK(win_d_legal_notice_eval("", "Text", 1, NULL, NULL) == 2);
    CHECK(win_d_legal_notice_eval("Cap", "", 1, NULL, NULL) == 2);
    /* deep10 D-30：要求声明但无期望文本且未配置 → WARN 不永久 FAIL */
    CHECK(win_d_legal_notice_eval("", "", 1, NULL, NULL) == 2);
    CHECK(win_d_legal_notice_eval(NULL, "Text", 1, NULL, NULL) == 2);
    CHECK(win_d_legal_notice_eval("Cap", NULL, 1, NULL, NULL) == 2);
    /* EV 精确文本：相符 PASS，不符 FAIL；EV 空串=只要求非空。 */
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, "Cap", "Text") == 0);
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, "Other", "Text") == 1);
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, "Cap", "Other") == 1);
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, "", "") == 0);
    CHECK(win_d_legal_notice_eval("Cap", "Text", 1, "", "Text") == 0);
}

/* ---- 4. Linux 宿主 scan/fix 门控 ---- */

static struct txn *mk_dry_txn(const char *item, struct txn_round **round_out)
{
    char *bd = spath("bk");
    FILE *devnull = fopen("/dev/null", "w");
    struct txn_round *r = txn_round_begin(bd, devnull ? devnull : stderr);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

static void test_linux_gate(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，门控断言不适用");
        return;
    }
    for (int i = 0; i < 11; i++) {
        const struct check_item *it = &windows_win_d_checks[i];
        /* scan：恰一条 F_UNSUPPORTED，不伪造 PASS/FAIL。 */
        struct findings f = {0};
        CHECK(it->scan(&f) == 0);
        CHECK(findings_status(&f) == F_UNSUPPORTED);
        CHECK(f.n == 1);
        if (f.n == 1) {
            CHECK(f.v[0].status == F_UNSUPPORTED);
            CHECK(contains(f.v[0].detail, "非 Windows 宿主"));
        }
        findings_free(&f);
        /* fix：dry-run txn 下返回 2（跳过），零动作排队。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(WIN_D_IDS[i], &r);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
}

void run_win11_d_selftests(void)
{
    char tmpl[] = "/tmp/win11-d-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_win11_d: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_metadata();
    test_parser_reg();
    test_parser_sc();
    test_parser_fw_logging();
    test_eval_generic_and_wdigest_autoplay();
    test_eval_smartscreen_remote_assist_ps();
    test_eval_anon_remote_registry();
    test_eval_print_fw_eventlog();
    test_eval_legal_notice();
    test_linux_gate();

    cfg_reset();
    printf("selftest_win11_d: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
