/* selftest_winengine.c — Windows 引擎执行 + Windows 检查端到端自检
 * （中-10 剩余半条：此前 windows.c 引擎与 20 项 Windows 检查在任何
 * 平台的自检里从未被执行过，CI windows job 绿只证明能编译+不崩）。
 *
 * 覆盖范围（仅 _WIN32 构建编译实代码，非 Windows 构建为空操作）：
 * 1. 引擎执行语义：eng_shell_argv 的退出码传播、stdout/stderr 分离
 *    捕获、CreateProcess 失败形态、eng_shell_argv_stdin 的 stdin
 *    载荷、eng_shell 的 PowerShell 路径，以及 eng_set_cmd_timeout
 *    的超时杀进程（高-2 Windows 侧首次执行级验证）。
 * 2. eng_service 只读查询（IS_ACTIVE / IS_ENABLED）：不存在服务经
 *    sc.exe 的 1060 约定映射为"假"(1) 而非错误(-1)；既有服务
 *    Dnscache 的启用/活动判定。变更类动词（STOP / DISABLE / MASK /
 *    RELOAD / KILL）会真实改变宿主服务状态，自检绝不执行——其真机
 *    行为留 M2 VM 验收，本文件不冒充覆盖。eng_fw_rule /
 *    eng_pkg_install 在 Windows 按设计恒负值，只断言契约本身。
 * 3. 注册表 20 项 Windows 检查全部经 registry_find 选中真实执行
 *    scan（只读系统查询 + 临时目录外的零写入），断言：返回 0、
 *    findings 结构正常（条数下限、每条 detail 非空）、总体状态为
 *    合法枚举且落在该项构造允许的集合内；构造上条数确定的项另
 *    断言精确条数。执行前先把 [windows.*] 配置键钉死为默认/空，
 *    使基线类检查走无基线分支、计数与宿主既有配置无关。
 *
 * Wine 预跑说明（本地交叉编译后用 Wine 9.0 预跑，CI windows job
 * 为最终验收）：Wine 的 sc.exe 桩不实现 1060 退出码约定且无真实
 * 服务数据库，powershell.exe 是无输出桩，netsh 桩无策略行——
 * 第 2 组的服务断言、eng_shell 的输出断言、firewall 精确条数
 * （Wine 5 vs 真机 7）在 Wine 下会失败，属已知桩伪影，不为迁就
 * Wine 改动真实 Windows 语义断言。findstr/ping/不存在 exe 走
 * System32 绝对路径（裸名不在引擎白名单内，CI run #27）。 */
#include "selftest_winengine.h"
#include "selftest.h"

#ifdef _WIN32

#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/engine/engine.h"
#include "../src/util.h"

static int g_pass = 0, g_fail = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); \
           ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "(%s)", #cond); } \
} while (0)

static int has_sub(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* System32 绝对路径：findstr/ping 不在引擎裸名白名单内（deep9
 * P1-3 fail-closed，CI run #27 真机必挂 5 条），自检改走绝对路径
 * 而非扩生产白名单。buf 须由调用方持有至 argv 用完。 */
static const char *sys32_path(char *buf, size_t cap, const char *exe)
{
    char dir[MAX_PATH];
    UINT n = GetSystemDirectoryA(dir, sizeof(dir));
    if (n == 0 || n >= sizeof(dir)) return exe;
    if (strlen(dir) + 1 + strlen(exe) + 1 > cap) return exe;
    snprintf(buf, cap, "%.200s\\%.32s", dir, exe);
    return buf;
}

/* ================= 1. 引擎执行语义 ================= */
static void test_win_engine_exec(void)
{
    /* 平台探测：Windows 构建必须自报 OS_WINDOWS */
    CHECK(eng_probe() != NULL && eng_probe()->os == OS_WINDOWS);

    /* 退出码传播：cmd /c exit 3 → rc 原样为 3，out/err 均已分配 */
    const char *av_exit[] = {"cmd.exe", "/c", "exit", "3", NULL};
    EngResult r = eng_shell_argv(av_exit);
    CHECK(r.rc == 3);
    CHECK(r.out != NULL && r.err != NULL);
    eng_result_free(&r);

    /* stdout 捕获 */
    const char *av_echo[] = {"cmd.exe", "/c", "echo", "ccs-probe-42", NULL};
    r = eng_shell_argv(av_echo);
    CHECK(r.rc == 0);
    CHECK(has_sub(r.out, "ccs-probe-42"));
    eng_result_free(&r);

    /* stderr 分离捕获：重定向令牌只出现在 err，不得漏进 out。
     * argv 拆 token 形态不依赖 cmd /c 引号剥除细则。 */
    const char *av_err[] = {"cmd.exe", "/c", "echo", "ccs-err-42", "1>&2", NULL};
    r = eng_shell_argv(av_err);
    CHECK(r.rc == 0);
    CHECK(has_sub(r.err, "ccs-err-42"));
    CHECK(!has_sub(r.out, "ccs-err-42"));
    eng_result_free(&r);

    /* 不存在的可执行文件：引擎层失败形态 rc=-1，err 指明
     * CreateProcess。须用 System32 绝对路径——裸名会被白名单
     * 拒绝、根本进不了 CreateProcess（CI run #27）。 */
    char noent_path[MAX_PATH];
    const char *av_noent[] = {
        sys32_path(noent_path, sizeof(noent_path),
                   "ccs-no-such-exe-42.exe"),
        NULL};
    /* findstr/ping/不存在 exe 不在 central-guard 已知安全表内
     * （未知命令 fail-closed 是产品语义）；本组测的是引擎执行
     * 语义，固定 argv 成对 bypass，guard 本身另有自检覆盖。 */
    eng_central_guard_bypass_begin();
    r = eng_shell_argv(av_noent);
    eng_central_guard_bypass_end();
    if (r.rc != -1 || !has_sub(r.err, "CreateProcess"))
        printf("DIAG noent path=%s rc=%d err=[%s]\n", noent_path, r.rc,
               r.err ? r.err : "(null)");
    CHECK(r.rc == -1);
    CHECK(has_sub(r.err, "CreateProcess"));
    eng_result_free(&r);

    /* stdin 载荷：findstr 只回显命中行，未命中行不得出现在 out */
    char fs_path[MAX_PATH];
    const char *av_fs[] = {
        sys32_path(fs_path, sizeof(fs_path), "findstr.exe"),
        "ccs-stdin-42", NULL};
    eng_central_guard_bypass_begin();
    r = eng_shell_argv_stdin(av_fs, "alpha\nbeta ccs-stdin-42 gamma\nomega\n");
    eng_central_guard_bypass_end();
    if (r.rc != 0 || !has_sub(r.out, "ccs-stdin-42"))
        printf("DIAG findstr path=%s rc=%d out=[%s] err=[%s]\n", fs_path,
               r.rc, r.out ? r.out : "(null)", r.err ? r.err : "(null)");
    CHECK(r.rc == 0);
    CHECK(has_sub(r.out, "ccs-stdin-42"));
    CHECK(!has_sub(r.out, "omega"));
    eng_result_free(&r);

    /* eng_shell 的 PowerShell -Command 路径：退出码 + 输出捕获。
     * Wine 的 powershell.exe 是无输出桩，此处输出断言在 Wine 下
     * 失败属已知伪影，以 CI windows job 为准（见文件头）。 */
    r = eng_shell("Write-Output ccs-shell-42");
    CHECK(r.rc == 0);
    CHECK(has_sub(r.out, "ccs-shell-42"));
    eng_result_free(&r);

    /* 超时（高-2 Windows 侧首次执行级验证）：ping -n 31 约 30 秒，
     * 超时设 2 秒——必须以 rc=-1 且 err 含 timeout 语义收尾，墙钟
     * 远小于载荷全长（被杀而非自然退出），且确实等到了超时点附近
     * （不是启动即失败）。测后 eng_set_cmd_timeout(0) 回落默认 60。 */
    eng_set_cmd_timeout(2);
    char ping_path[MAX_PATH];
    const char *av_ping[] = {
        sys32_path(ping_path, sizeof(ping_path), "ping.exe"),
        "-n", "31", "127.0.0.1", NULL};
    ULONGLONG t0 = GetTickCount64();
    eng_central_guard_bypass_begin();
    r = eng_shell_argv(av_ping);
    eng_central_guard_bypass_end();
    ULONGLONG dt = GetTickCount64() - t0;
    eng_set_cmd_timeout(0);
    CHECK(r.rc == -1);
    CHECK(has_sub(r.err, "timeout"));
    CHECK(dt >= 1200 && dt < 20000);
    eng_result_free(&r);
}

/* ================= 2. eng_service 只读查询 ================= */
static void test_win_engine_service(void)
{
    /* 空 / NULL unit：守卫拒绝，不接触系统 */
    CHECK(eng_service(ENGSVC_IS_ACTIVE, "", NULL) == -1);
    CHECK(eng_service(ENGSVC_IS_ACTIVE, NULL, NULL) == -1);

    /* 不存在的服务：sc.exe 以 1060（未安装）报告，引擎必须映射为
     * "假"(1) 而非错误(-1)——查询类返回协议要求"假"与"错"可区分。
     * Wine 的 sc.exe 桩不实现 1060 约定（恒 rc=1 且无输出），这两条
     * 在 Wine 下会得到 -1，属已知伪影，以 CI windows job 为准。 */
    EngResult diag;
    CHECK(eng_service(ENGSVC_IS_ACTIVE, "ccs-no-such-svc-42", &diag) == 1);
    eng_result_free(&diag);
    CHECK(eng_service(ENGSVC_IS_ENABLED, "ccs-no-such-svc-42", NULL) == 1);

    /* 既有服务只读查询：Dnscache（DNS Client）是 Windows 默认
     * 自动启动且运行中的系统服务——已启用(0) 且活动(0)。
     * Wine 无真实服务数据库，此两条同样以 CI 为准。 */
    CHECK(eng_service(ENGSVC_IS_ENABLED, "Dnscache", NULL) == 0);
    CHECK(eng_service(ENGSVC_IS_ACTIVE, "Dnscache", NULL) == 0);

    /* 按设计恒负值的契约（Windows 防火墙不走 eng_fw_rule 分派、
     * 无统一包管理器）：只断言契约本身，不产生任何系统变更。 */
    const char *pkgs[] = {"ccs-no-such-pkg", NULL};
    CHECK(eng_fw_rule(ENGFW_STATUS, "ccs-probe") == -1);
    CHECK(eng_pkg_install((const char *const *)pkgs, 1) == -1);

    /* 变更类动词 ENGSVC_STOP / DISABLE / MASK / RELOAD / KILL 不在
     * 自检执行之列：它们会真实改变宿主服务状态（禁用/停止系统
     * 服务），把 CI runner 当被测对象污染不可接受；其真机行为
     * （含 MASK/RELOAD 的降级 diag 文案）留 M2 VM 验收。 */
}

/* ================= 3. Windows 检查端到端 ================= */
/* 把 [windows.*] 相关键钉死为默认/空：cfg_load 是合并语义，
 * 显式写空值才能清掉先前用例组可能载入的同名键，使基线类检查
 * 走无基线分支、精确条数断言与宿主既有配置无关。 */
static void pin_config(void)
{
    char path[1024];
    char dir[512];
    int trc = ccs_win_temp_dir(dir, sizeof(dir));
    CHECK(trc == 0);
    if (trc != 0) return;
    snprintf(path, sizeof(path), "%s\\ccs-wineng-pin-%lu.conf", dir,
             (unsigned long)GetCurrentProcessId());
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (!f) return;
    fputs("# winengine selftest: pin windows.* keys to defaults/empty\n"
          "[windows.password]\n"
          "pass_min_len = 14\n"
          "pass_max_age_days = 365\n"
          "password_history = 24\n"
          "lockout_threshold = 5\n"
          "lockout_duration_min = 15\n"
          "lockout_window_min = 15\n"
          "[windows.accounts]\n"
          "expected_users =\n"
          "expected_admins =\n"
          "remove_unexpected_users = false\n"
          "remove_unexpected_admins = false\n"
          "[windows.services]\n"
          "deny_services =\n"
          "business_allowlist =\n"
          "[windows.network]\n"
          "lm_compatibility_level = 5\n"
          "[windows.persistence]\n"
          "allowed_tasks =\n"
          "runkey_allowlist =\n"
          "[windows.shares]\n"
          "allowed_shares =\n"
          "[windows.defender]\n"
          "exclusion_allowlist =\n"
          "[core]\n"
          "destructive = false\n", f);
    fclose(f);
    CHECK(cfg_load(path) == 0);
    remove(path);
}

#define ST_BIT(s) (1u << (s))
#define ST_ALL (ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN) | ST_BIT(F_UNSUPPORTED))

/* 执行一项检查的 scan 并断言结构：注册表可选中、scan 返回 0、
 * findings 至少 1 条且每条 detail 非空、总体状态合法且落在
 * status_mask 允许集合内；want_n>0 时另断言精确条数（该项在
 * 钉死配置下构造确定），want_n<0 时断言下限 -want_n（条数随
 * 宿主状态在小范围内变，如 autologin 3-4 条）。 */
static void check_one(const char *id, int want_n, unsigned status_mask)
{
    ccs_selftest_fail_context(id);
    const struct check_item *it = registry_find(id);
    CHECK(it != NULL);
    if (!it) { ccs_selftest_fail_context(NULL); return; }
    struct findings f = {0};
    int rc = it->scan(&f);
    CHECK(rc == 0);
    CHECK(f.n >= 1);
    int details_ok = 1;
    for (int i = 0; i < f.n; i++)
        if (!f.v[i].detail || !f.v[i].detail[0]) details_ok = 0;
    CHECK(details_ok);
    int st = findings_status(&f);
    CHECK(st >= F_PASS && st <= F_UNSUPPORTED && (status_mask & ST_BIT(st)) != 0);
    if (want_n > 0) CHECK(f.n == want_n);
    else if (want_n < 0) CHECK(f.n >= -want_n);
    /* 逐项留痕：CI 日志可直接点名每项检查真实执行后的条数与状态 */
    printf("RUN win-check %s: findings=%d status=%d\n", id, f.n, st);
    findings_free(&f);
    ccs_selftest_fail_context(NULL);
}

static void test_win_checks_e2e(void)
{
    /* hosts 项经 CCS_AUDIT_ROOT 拼路径：清掉先前用例组可能残留的
     * 沙箱根，保证读的是宿主真实 hosts（只读）。 */
    unsetenv("CCS_AUDIT_ROOT");
    pin_config();

    /* 注册表/文件类：构造条数确定，状态集合按各 scan 分支推导。
     * autologin 恒 3 条（AutoAdminLogon/ForceAutoLogon/
     * DefaultPassword）+ DefaultUserName 存在时 +1 条 INFO，
     * 故下限 3；查询未知合法产 WARN，掩码含之（CI run #27）。 */
    check_one("win_autologin", -3,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    check_one("win_smbv1_lanman", 3,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    check_one("win_auto_update", 2,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    /* 构造恒 3 条：Guest 启用判定 + 内置 Administrator 启用判定
     * + 管理员组成员判定（无基线时成员段恒一条汇总，枚举失败时
     * 恒一条 WARN，三段各恰一条，与宿主状态无关） */
    check_one("win_guest_admin_accounts", 3,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    /* llmnr 不断言条数：1 条 LLMNR 判定 + NetBIOS 面合并为一条
     * （全补 A 片：读 NodeType 值判定，LLMNR 与 NetBIOS 同时 FAIL 时
     * 合并为一条 finding，不再按 NetBT 接口逐条 FAIL；接口数随宿主变，
     * 但 finding 条数不再随接口数变） */
    check_one("win_llmnr_netbios", 0,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    /* uac 构造恒 9 条（4 项具名值 + uac_tab 五项，缺失也产一条）；
     * firewall 在 en-US runner 上恒 7 条（三 profile + private/
     * public 各入站默认与通知两条，netsh 策略行可解析时）——
     * Wine netsh 桩解析失败只有 5 条，属桩伪影（CI run #27）。 */
    check_one("win_uac", 9, ST_ALL);
    check_one("win_firewall_profiles", 7, ST_ALL);
    check_one("win_eventlog_cleared", 2, ST_ALL);
    /* baseline 在钉死配置下短路：无基线名单 → 单条 PASS 即返回，
     * 不枚举宿主账户，条数恒 1（与宿主账户集无关） */
    check_one("win_account_baseline", 1, ST_ALL);
    /* hosts 在任何 Windows 宿主上可读，结论必须是确定判定而非
     * F_UNSUPPORTED（读不到才 UNSUPPORTED，属环境异常） */
    check_one("win_hosts_hijack", 0,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    /* runkeys 合法产 WARN（弱信号落点/HKCU 归属不一致），掩码含之 */
    check_one("win_runkeys_persistence", 0,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));

    /* 工具枚举/策略类：失败分支落 F_UNSUPPORTED、成功分支逐项产出，
     * 条数随宿主状态变，只断言结构与状态合法 */
    check_one("win_password_policy", 0, ST_ALL);
    check_one("win_account_lockout", 0, ST_ALL);
    check_one("win_dangerous_services", 0,
              ST_BIT(F_PASS) | ST_BIT(F_FAIL) | ST_BIT(F_WARN));
    check_one("win_audit_policy", 0, ST_ALL);
    check_one("win_rdp_nla", 0, ST_ALL);
    check_one("win_schedtasks_persistence", 0, ST_ALL);
    check_one("win_shares", 0, ST_ALL);
    check_one("win_defender_status", 0, ST_ALL);
    check_one("win_defender_exclusions", 0, ST_ALL);

    /* 20/20 全部执行：本组即中-10 检查半条的补齐——不存在"仍未
     * 执行"的 Windows 检查项。未覆盖的只剩各 fix 路径（按设计
     * fix 真机执行不在自检/CI 内，设计 §9）与 eng_service 变更
     * 类动词（见第 2 组注释）。 */
}

int run_winengine_selftests(void)
{
    test_win_engine_exec();
    test_win_engine_service();
    test_win_checks_e2e();
    printf("winengine selftest: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    return g_fail; /* 失败数（供主 selftest 合并计数） */
}

#else /* !_WIN32 */

/* 非 Windows 构建：本组无对应物（engine 实现是 posix.c、检查表是
 * 其他平台的 vendor），空操作且不打印，POSIX 自检序列与总数
 * （1128 口径）逐字不变。 */
int run_winengine_selftests(void)
{
    return 0;
}

#endif /* _WIN32 */
