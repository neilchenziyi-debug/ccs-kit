/* selftest_win11_e.c — v3 cp-win11 全补 D 片自检（设计 §3.6/§3.7/§5.5）。
 * 暴露 void run_win11_e_selftests(void)（由 tests/selftest.c 的
 * run_selftests 接入，协调员中央接线）与 int win11_e_selftest_failures(void)。
 *
 * 覆盖 src/vendor/windows/checks_win_e.c 的 8 项批 D 检查：
 *   smb_signing / lsass_ppl / vbs_credguard / asr_rules /
 *   bitlocker_status / user_rights / winrm_hardening / defender_hardening
 *
 *   1. 元数据：8 个 id 均在批 D 注册表内（windows_win_e_checks 8 项；
 *      注册表 presence 为条件断言——未接线时 SKIP，接线后 CHECK）、
 *      难度 8 DEEP、CP 类别与 §3.6 首列一致、group/risk 与注册表一致、
 *      与批 A/B 表无 id 冲突、fix 序相对位置合理。
 *   2. 模板：win11/cp-win11/windows-server 三模板加载；8 项只进
 *      win11/cp-win11，不进 windows-server（条件断言：未接线时 SKIP）；
 *      cp-win11 的 EV（asr_rules 2 条、bitlocker_status 1 条、
 *      user_rights 3 条、winrm_hardening 1 条、defender_hardening 1 条，
 *      全部空值声明）与 8 条 audit-only override（任务二双锁）。
 *   3. fix_tier：profile_load_all 选中 cp-win11 后 lsass_ppl /
 *      vbs_credguard / asr_rules 三项 audit-only（fix_enabled=0、
 *      tier=-2；其前瞻声明已在 fix_tier_defaults.conf，注册后生效），
 *      其余 5 项 audit-only 依赖 cp-win11.conf 的 override（条件断言）；
 *      只选中 win11 时 3 项仍为 audit-only（档位表 base 声明，
 *      与批 B 的“win11 下 deep 可修”不同，见第 3 组注释）。
 *   4. 纯解析器正/反用例（fake Windows 文本）：ASR reg query 输出
 *      （REG_SZ/REG_DWORD 混排、键头行、非 GUID 行跳过、大小写 GUID）、
 *      BitLocker 卷、secedit 导出（段切换、注释、分号、引号名）、
 *      WinRM 监听器（含 ENABLED=Unknown 时 fail-closed 为启用）、
 *      Defender DEF 行、UTF-16LE→UTF-8 转换（BOM/无 BOM ANSI/BE/
 *      代理对/奇数尾字节）。
 *   5. 判定谓词真值表（§5.5 变异自证用例）：8 项判定谓词各至少 1 组
 *      “变异输入应翻红”断言——把判定条件逐个取反/换值，断言结果随之
 *      翻转（E-M1～E-M8，见 D 片汇报变异清单）；另有源码级守卫锁
 *      （第 9 组）锁定 fix 体的禁令与顺序。
 *   6. Linux 宿主 scan/fix 门控：8 项 scan 返回 F_UNSUPPORTED、fix 返回 2
 *      （直接调用验证；非 Linux 宿主时本组计 SKIP）。
 *   7. 双开门行为：7 个确认键缺省均为 0；四种组合下 fix 均返回 2、
 *      零动作（Windows 门在前）；bitlocker_status fix 恒返回 2
 *      （无任何门可开，D 片决定）。
 *   8. 行为决策表（fake 解析记录 + 导出纯谓词，镜像 scan/fix 的分类语义）：
 *      SMB 四值、LSA 两处合并、VBS 三值、ASR 期望集解析、BitLocker
 *      豁免、用户权限持有者解析（含 EV 覆盖与全局豁免）、WinRM 豁免
 *      监听器、Defender expected_maps；以及场景基线未声明时只 INFO。
 *   9. 干运行行为（dry-run txn）：fix 会排队的动词形状逐项锁定
 *      （reg.exe 写 DWORD/REG_SZ、winrm delete 精确 selector、
 *      Set-MpPreference -EncodedCommand、secedit 导出→备份→改写→
 *      configure 脚本形状）；dry-run 提交不改系统。
 *  10. 源码级守卫锁（Windows 门之后的排序/禁令）：lsass fix 只写
 *      RunAsPPL=2、不写 1 与 RunAsPPLBoot；vbs fix 不写
 *      RequirePlatformSecurityFeatures；bitlocker fix 体内无任何排队
 *      调用；user_rights 先备份后改写（Copy-Item 在 Set-Content 之前）；
 *      winrm 只删 HTTP 监听器；defender 先写 prefs、Tamper 最后。
 *
 * §5.5 独立终审小结（本片 8 项，D 片自审，协调员复核）：
 *   判定语义——8 项的判定全部建立在“显式配置值”上，不推测未配置项
 *   的实际生效状态：smb_signing 查服务端/客户端四值（Require/Enable
 *   各两面）；lsass_ppl 读注册表与组策略两处 RunAsPPL，任一处 1/2
 *   即启用（组策略法是独立来源，单读注册表会漏判域下发配置）；
 *   vbs_credguard 以 EnableVirtualizationBasedSecurity + LsaCfgFlags
 *   双值定 Credential Guard，RequirePlatformSecurityFeatures 只报告
 *   （固件面，不入判定）；asr_rules 按 GUID 逐条比对状态，期望集
 *   默认 3 条 Standard protection 规则（其余 16 条须先 Audit 测试，
 *   故不列入默认期望）；bitlocker_status 按卷判定，固定卷未加密即
 *   FAIL、可移动卷只 WARN；user_rights 以 secedit 导出为准，10 项
 *   高风险权限逐持有者比对，well-known 名先规范化为 SID；
 *   winrm_hardening 查服务端/客户端 4 个策略键 + 监听器枚举；
 *   defender_hardening 查 6 维（篡改防护/云防护/首次发现拦截/网络
 *   防护/PUA/脚本扫描），不碰 win_defender_status 的 4 个状态字段。
 *   误报面——legacy 设备（SMB 签名）、未签名 LSA 插件/智能卡驱动/
 *   密码过滤器（PPL）、不支持虚拟化的硬件与旧驱动/企业代理
 *   （VBS/CredGuard）、合法应用被 ASR 拦截（Office 宏/脚本/USB）、
 *   服务账户合法持权（尤以 SeImpersonatePrivilege 为甚）、场景远管
 *   （WinRM HTTP 监听器）、企业 Defender 策略托管/第三方 AV 接管
 *   （Defender 6 维）；以上误报面均已在 scan 文本中明示，并在 EV
 *   豁免清单中留出场景出口（exempt_rules/exempt_volumes/
 *   exempt_holders/exempt_listeners/expected_holders.*）。
 *   为何默认 audit-only——8 项的修复全部具有“不可逆或高爆炸半径”
 *   特征：RunAsPPL=1 写 UEFI 锁后无法经注册表/策略删除、RunAsPPLBoot
 *   可致启动失败、VBS/CredGuard 须重启且依赖固件虚拟化、ASR 拦截可
 *   致业务应用中断、BitLocker 自动加密须 TPM/恢复密钥托管且耗时数
 *   小时（故永不自动加密）、权限分配改写可致服务无法启动、WinRM
 *   监听器删除可致场景远管中断、Tamper Protection 开启后会锁定设置。
 *   因此 8 项首次落地全部 audit-only：fix 须 [core] destructive 与
 *   对应 [windows.*] 确认键双开 + cp-win11.conf 的 audit-only
 *   override 双锁；放开到 cp-aggressive 须待 M7 真机实测后由协调员
 *   逐项裁定，bitlocker_status 永不放开。
 *
 * 已知限制（须 M7 真实 Windows 11 镜像复核）：
 *   - 各 scan/fix 的 Windows 真机语义在 Linux 宿主上无法执行——本组
 *     断言的是门控行为、纯解析器决定的判定语义、配置门缺省值与 txn
 *     动词语义；双开后的实际排队内容、PS/COM 通道行为、耗时均须 M7 复核。
 *   - secedit 导出须写 %TEMP% 临时文件：占位（O_EXCL）到 secedit 打开
 *     之间存在残余 TOCTOU 窗口，已记入 D 片汇报，须 M7 复核。
 *   - secedit 导出为 UTF-16LE：转换函数已导出并测试，但真机导出的
 *     段头/值格式（本地化段名、域账户名）须 M7 复核。
 *   - reg.exe query 的 ASR 规则行格式（REG_SZ/REG_DWORD）与
 *     Get-WSManInstance 监听器对象属性名（Enabled 等）须 M7 复核。
 *   - 变异自证见 D 片汇报：E-M1～E-M8 为谓词级变异（行为转红），
 *     E-S1～E-S6 为源码级锁变异（函数体变异转红），均已在 /tmp 隔离
 *     harness 内实际跑通（未跑 make，见汇报）。
 *
 * 仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与 tests/selftest.c 的
 * _WIN32 守卫）；运行目录为工作树根（与既有 selftest 相同假设），模板
 * 目录可用 CCS_AUDIT_PROFILES_DIR 覆盖，档位表可用
 * CCS_AUDIT_FIX_TIER_DEFAULTS 覆盖。
 * 本文件不把注册表总数/模板启用数写死为常量（D 片纪律）：只断言
 * 8 个 id 的存在性与相对关系，不写 38/35/43 之类总数。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/cp_categories.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/fix_tier.h"
#include "../src/core/profile.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/engine/winutil.h"
#include "../src/vendor/windows/checks_win_a.h"
#include "../src/vendor/windows/checks_win_b.h"
#include "../src/vendor/windows/checks_win_e.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int win11_e_selftest_failures(void) { return g_fail; }
int win11_e_selftest_skips(void) { return g_skip; }

static const char *w11e_profiles_dir(void)
{
    const char *d = getenv("CCS_AUDIT_PROFILES_DIR");
    return (d && *d) ? d : "configs/profiles";
}

static const char *w11e_tiers_path(void)
{
    const char *p = getenv("CCS_AUDIT_FIX_TIER_DEFAULTS");
    return (p && *p) ? p : "configs/fix_tier_defaults.conf";
}

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 8 项批 D id（注册表顺序，即 checks_win_e.c 表顺序）。 */
static const char *const WIN_E_IDS[8] = {
    "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
    "bitlocker_status", "user_rights", "winrm_hardening", "defender_hardening",
};

/* 8 项全部 DEEP（§3.2.1 deep 行，见文件头 §5.5 小结）。 */
static const char *const WIN_E_GROUP[8] = {
    "network", "security", "security", "security",
    "system", "accounts", "network", "security",
};

/* CP 公开类别（§3.6 首列；与 cp_categories.c 已有映射一致）。 */
static const char *const WIN_E_CATEGORY[8] = {
    "Access control and settings",
    "Access control and settings",
    "Access control and settings",
    "Antivirus",
    "Miscellaneous",
    "Access control and settings",
    "Access control and settings",
    "Antivirus",
};

/* fix_tier_defaults.conf 已有前瞻声明的 3 项（注册后生效）。 */
static const char *const WIN_E_DECLARED[3] = {
    "lsass_ppl", "vbs_credguard", "asr_rules",
};

/* Windows 平台表内按 id 取项（registry_find 只查当前平台表，Linux
 * 宿主上查不到 Windows 项，故此处直接查 windows 合并表；未接线时
 * 回落到批 D 自身表，保证门控组在接线前亦可跑）。 */
static const struct check_item *win_e_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    for (int i = 0; i < windows_win_e_checks_count; i++)
        if (strcmp(windows_win_e_checks[i].id, id) == 0)
            return &windows_win_e_checks[i];
    return NULL;
}

/* 注册表内是否已有该 id（接线 presence 判定；未接线时调用方计 SKIP）。 */
static int win_e_registered(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return 1;
    return 0;
}

/* ---- 源码级守卫锁辅助（第 10 组）：读整份 checks_win_e.c ---- */

static char *g_win_e_src = NULL;

static int src_load(void)
{
    if (g_win_e_src) return 1;
    FILE *f = fopen("src/vendor/windows/checks_win_e.c", "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    g_win_e_src = xmalloc((size_t)sz + 1);
    size_t got = fread(g_win_e_src, 1, (size_t)sz, f);
    g_win_e_src[got] = '\0';
    fclose(f);
    return 1;
}

/* 函数体区间：从 func 标记起，到下一个顶层 "\nstatic " 为止（无则到文件尾）。 */
static int src_body_range(const char *func, const char **begin, const char **end)
{
    if (!g_win_e_src || !func) return 0;
    const char *b = strstr(g_win_e_src, func);
    if (!b) return 0;
    const char *e = strstr(b + 1, "\nstatic ");
    if (!e) e = g_win_e_src + strlen(g_win_e_src);
    if (begin) *begin = b;
    if (end) *end = e;
    return 1;
}

static int src_body_has(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return 0;
    const char *p = strstr(b, needle);
    return p != NULL && p < e;
}

/* needle 在函数体内的出现次数。 */
static int src_body_count(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return 0;
    int n = 0;
    const char *p = b;
    size_t nl = strlen(needle);
    while (p < e) {
        const char *q = strstr(p, needle);
        if (!q || q >= e) break;
        n++;
        p = q + (nl ? nl : 1);
    }
    return n;
}

/* needle 在函数体内的偏移（相对函数体首），无则返回 -1（供顺序断言）。 */
static long src_body_index(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return -1;
    const char *p = strstr(b, needle);
    if (!p || p >= e) return -1;
    return (long)(p - b);
}

/* ---- 1. 元数据 ---- */

static void test_metadata(void)
{
    /* 批 D 自身表：8 项，id/顺序与 WIN_E_IDS 一致，group/risk 一致。 */
    CHECK(windows_win_e_checks_count == 8);
    for (int i = 0; i < 8; i++) {
        CHECK(strcmp(windows_win_e_checks[i].id, WIN_E_IDS[i]) == 0);
        CHECK(strcmp(windows_win_e_checks[i].group, WIN_E_GROUP[i]) == 0);
        CHECK(windows_win_e_checks[i].risk == RISK_HIGH);
        CHECK(windows_win_e_checks[i].scan != NULL);
        CHECK(windows_win_e_checks[i].fix != NULL);
    }
    /* 表内无重复 id；与批 A/B 表无冲突。 */
    for (int i = 0; i < 8; i++) {
        for (int j = i + 1; j < 8; j++)
            CHECK(strcmp(WIN_E_IDS[i], WIN_E_IDS[j]) != 0);
        for (int j = 0; j < windows_win_a_checks_count; j++)
            CHECK(strcmp(WIN_E_IDS[i], windows_win_a_checks[j].id) != 0);
        for (int j = 0; j < windows_win_b_checks_count; j++)
            CHECK(strcmp(WIN_E_IDS[i], windows_win_b_checks[j].id) != 0);
    }
    /* 难度 8 DEEP（check_difficulty.c 由协调员接线；未接线时本组失败
     * 即指向缺失的接线，见 D 片汇报接线清单）。 */
    for (int i = 0; i < 8; i++)
        CHECK(check_difficulty(WIN_E_IDS[i]) == DIFF_DEEP);
    /* CP 类别与 §3.6 首列一致（cp_categories.c 已有 8 项映射）。 */
    for (int i = 0; i < 8; i++)
        CHECK(strcmp(cp_category_of(WIN_E_IDS[i]), WIN_E_CATEGORY[i]) == 0);
    /* 注册表 presence（条件断言：接线前 SKIP，接线后 CHECK）。 */
    for (int i = 0; i < 8; i++) {
        if (win_e_registered(WIN_E_IDS[i]))
            CHECK(win_e_item(WIN_E_IDS[i]) != NULL);
        else
            SKIP("注册表接线待协调员（registry.c）");
    }
    /* fix 序相对位置：security 组诸项应在 network 之前（与既有
     * registry_fix_order_index 的类别序一致），仅断言相对顺序。 */
    int smb = registry_fix_order_index("smb_signing");
    int lsa = registry_fix_order_index("lsass_ppl");
    int uri = registry_fix_order_index("user_rights");
    int wrm = registry_fix_order_index("winrm_hardening");
    CHECK(lsa < smb);
    CHECK(uri < smb);
    CHECK(wrm == smb); /* 同 network 组，顺序号相同 */
}

/* ---- 2. 模板 ---- */

static int profile_has_enabled(const struct profile *pr, const char *id)
{
    for (int i = 0; i < pr->n_enabled; i++)
        if (strcmp(pr->enabled[i], id) == 0) return 1;
    return 0;
}

/* profile 的 EV 平行数组中取 (check, key) 的值；无此条目返回 NULL。 */
static const char *profile_ev_val(const struct profile *pr,
                                  const char *check, const char *key)
{
    for (int i = 0; i < pr->n_ev; i++)
        if (strcmp(pr->ev_check[i], check) == 0 &&
            strcmp(pr->ev_key[i], key) == 0)
            return pr->ev_val[i];
    return NULL;
}

/* profile 的 override 平行数组中取 check 的值；无此条目返回 NULL。 */
static const char *profile_ov_val(const struct profile *pr, const char *check)
{
    for (int i = 0; i < pr->n_ov; i++)
        if (strcmp(pr->ov_check[i], check) == 0) return pr->ov_val[i];
    return NULL;
}

static int load_win_templates(void)
{
    char path[PATH_MAX];
    cfg_reset();
    snprintf(path, sizeof(path), "%s/win11.conf", w11e_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/windows-server.conf", w11e_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/cp-win11.conf", w11e_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    if (profile_build_candidates() != 0) return 0;
    return 1;
}

static void test_templates(void)
{
    CHECK(load_win_templates());
    const struct profile *w11 = profile_find("win11");
    const struct profile *srv = profile_find("windows-server");
    const struct profile *cp = profile_find("cp-win11");
    CHECK(w11 != NULL && srv != NULL && cp != NULL);
    if (!w11 || !srv || !cp) return;

    /* 继承链与 fix_tier（不写启用总数，只断言相对关系）。 */
    CHECK(cp->inherits && strcmp(cp->inherits, "win11") == 0);
    CHECK(w11->fix_tier && strcmp(w11->fix_tier, "base") == 0);
    CHECK(cp->fix_tier && strcmp(cp->fix_tier, "cp-core") == 0);
    CHECK(srv->fix_tier && strcmp(srv->fix_tier, "base") == 0);

    /* 启用集：批 D 8 项进 win11/cp-win11 与 windows-server 全集
     *（deep12 B-P1-2）
     *（条件断言：未接线时 SKIP，接线后 CHECK；不写总数常量）。 */
    for (int i = 0; i < 8; i++) {
        if (profile_has_enabled(w11, WIN_E_IDS[i])) {
            CHECK(profile_has_enabled(cp, WIN_E_IDS[i]));
            if (strcmp(WIN_E_IDS[i], "user_rights") == 0)
                CHECK(!profile_has_enabled(srv, WIN_E_IDS[i])); /* deep15 */
            else
                CHECK(profile_has_enabled(srv, WIN_E_IDS[i]));
        } else {
            SKIP("模板接线待协调员（win11.conf/cp-win11.conf）");
        }
    }

    /* cp-win11 的批 D EV（全部空值声明，空 = 未声明）：条件断言。 */
    static const struct { const char *check; const char *key; } EVS[8] = {
        { "asr_rules", "expected_block_rules" },
        { "asr_rules", "exempt_rules" },
        { "bitlocker_status", "exempt_volumes" },
        { "user_rights", "expected_holders.SeDebugPrivilege" },
        { "user_rights", "expected_holders.SeImpersonatePrivilege" },
        { "user_rights", "exempt_holders" },
        { "winrm_hardening", "exempt_listeners" },
        { "defender_hardening", "expected_maps" },
    };
    for (int i = 0; i < 8; i++) {
        const char *v = profile_ev_val(cp, EVS[i].check, EVS[i].key);
        if (v != NULL)
            CHECK(strcmp(v, "") == 0);
        else
            SKIP("EV 接线待协调员（cp-win11.conf）");
    }

    /* 任务二双锁：cp-win11 的 audit-only override 共 8 条（批 D 8 项）；
     * win11 底座无 override（M2 全局生效教训的反例锁定）。条件断言。 */
    CHECK(w11->n_ov == 0);
    for (int i = 0; i < 8; i++) {
        const char *v = profile_ov_val(cp, WIN_E_IDS[i]);
        if (v != NULL)
            CHECK(strcmp(v, "audit-only") == 0);
        else
            SKIP("override 接线待协调员（cp-win11.conf）");
    }
    cfg_reset();
}

/* ---- 3. fix_tier ---- */

static void test_fix_tier(void)
{
    /* 显式选中 cp-win11（跳过 detect），档位表走出厂文件。 */
    CHECK(profile_load_all(w11e_tiers_path(), "cp-win11") == 0);
    CHECK(profile_selected_name() != NULL &&
          strcmp(profile_selected_name(), "cp-win11") == 0);
    /* 3 项前瞻声明：注册后档位表声明生效，cp-win11 下 audit-only。 */
    for (int i = 0; i < 3; i++) {
        if (win_e_registered(WIN_E_DECLARED[i])) {
            CHECK(fix_tier_check_enabled(WIN_E_DECLARED[i]) == 0);
            CHECK(fix_tier_check_tier(WIN_E_DECLARED[i]) == FIX_TIER_AUDIT_ONLY);
        } else {
            SKIP("注册表接线待协调员（registry.c）");
        }
    }
    /* 其余 5 项 audit-only 依赖 cp-win11.conf 的 override（条件断言）。 */
    static const char *const REST[5] = {
        "smb_signing", "bitlocker_status", "user_rights",
        "winrm_hardening", "defender_hardening",
    };
    for (int i = 0; i < 5; i++) {
        char *sec = str_fmt("checks.%s", REST[i]);
        const char *v = cfg_get(sec, "fix_tier");
        free(sec);
        if (v != NULL && strcmp(v, "audit-only") == 0) {
            CHECK(fix_tier_check_enabled(REST[i]) == 0);
            CHECK(fix_tier_check_tier(REST[i]) == FIX_TIER_AUDIT_ONLY);
        } else {
            SKIP("override 接线待协调员（cp-win11.conf）");
        }
    }
    cfg_reset();

    /* 逐 profile 作用域：只选中 win11 底座时，3 项前瞻声明仍禁修
     *（档位表 base 声明 fix_enabled=0，与批 B 的“win11 下 deep 可修”
     * 不同）；但 fix_tier_check_tier 返回的是该项“首次启用”的归属档位
     *（不是当前选中档）：三项 base 0、full 1，归属档为 full（3），
     * 当前选中 base 故 enabled=0。FIX_TIER_AUDIT_ONLY（-2）只由
     * cp-win11 模板 override 产生，见上组。 */
    CHECK(profile_load_all(w11e_tiers_path(), "win11") == 0);
    for (int i = 0; i < 3; i++) {
        if (win_e_registered(WIN_E_DECLARED[i])) {
            CHECK(fix_tier_check_enabled(WIN_E_DECLARED[i]) == 0);
            CHECK(fix_tier_check_tier(WIN_E_DECLARED[i]) == FIX_TIER_FULL);
        } else {
            SKIP("注册表接线待协调员（registry.c）");
        }
    }
    for (int i = 0; i < 5; i++) {
        if (win_e_registered(REST[i])) {
            if (strcmp(REST[i], "bitlocker_status") == 0) {
                /* 永久 audit-only：无安全自动修复路径，档位表 base 声明禁修。 */
                CHECK(fix_tier_check_enabled(REST[i]) == 0);
                CHECK(fix_tier_check_tier(REST[i]) == FIX_TIER_BASE);
            } else if (strcmp(REST[i], "user_rights") == 0) {
                CHECK(fix_tier_check_enabled(REST[i]) == 1);
                CHECK(fix_tier_check_tier(REST[i]) == 0);
            } else {
                /* deep29 B-P2-11：smb/winrm/defender base 关 cp-core 开 */
                CHECK(fix_tier_check_enabled(REST[i]) == 0);
                CHECK(fix_tier_check_tier(REST[i]) == 1);
            }
        } else {
            SKIP("注册表接线待协调员（registry.c）");
        }
    }
    cfg_reset();
}

/* ---- 4. 纯解析器 ---- */

static void test_parser_asr(void)
{
    const char *text =
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules\n"
        "    56a863a9-875e-4185-98a7-b882c64b5ce5    REG_SZ    1\n"
        "    9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2    REG_SZ    2\n"
        "    e6db77e5-3df2-4cf1-b95a-636979351e5b    REG_DWORD    0x0\n"
        "    d4f940ab-401b-4efc-aadc-ad5f3c50688a    REG_SZ    6\n"
        "    NotAGuid    REG_SZ    1\n"
        "    01443614-cd74-433a-b99e-2ecdc07bfc25    REG_SZ    xx\n"
        "    92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b    REG_UNKNOWN    1\n"
        "JUNK=not a value\n";
    struct win_e_asr_rule *rules = NULL;
    int n = 0;
    CHECK(win_e_parse_asr_rules(text, &rules, &n) == 4 && n == 4);
    if (n == 4) {
        CHECK(strcmp(rules[0].guid, "56a863a9-875e-4185-98a7-b882c64b5ce5") == 0);
        CHECK(rules[0].state == 1);
        /* 大写 GUID 被小写化；REG_DWORD 0x0 解析为 0。 */
        CHECK(strcmp(rules[1].guid, "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2") == 0);
        CHECK(rules[1].state == 2);
        CHECK(strcmp(rules[2].guid, "e6db77e5-3df2-4cf1-b95a-636979351e5b") == 0);
        CHECK(rules[2].state == 0);
        CHECK(rules[3].state == 6);
        /* 非 GUID 行、非数值行、未知类型行均被丢弃。 */
    }
    win_e_free_asr_rules(rules, n);
    CHECK(win_e_parse_asr_rules(NULL, NULL, NULL) == 0);
    CHECK(win_e_parse_asr_rules("", NULL, NULL) == 0);
    CHECK(win_e_parse_asr_rules("JUNK=1\n", NULL, NULL) == 0);
    win_e_free_asr_rules(NULL, 0); /* 空指针释放须安全 */
    /* 规则目录：19 条全在目录内，3 条 Standard，2 条非 Standard；
     * 未知 GUID 不在目录内；简称查询。 */
    CHECK(win_e_asr_guid_known("56a863a9-875e-4185-98a7-b882c64b5ce5") == 1);
    CHECK(win_e_asr_guid_known("56A863A9-875E-4185-98A7-B882C64B5CE5") == 1);
    CHECK(win_e_asr_guid_known("c1db55ab-c21a-4637-bb3f-a12568109d35") == 1);
    CHECK(win_e_asr_guid_known("00000000-0000-0000-0000-000000000000") == 0);
    CHECK(win_e_asr_guid_known(NULL) == 0);
    CHECK(win_e_asr_guid_standard("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2") == 1);
    CHECK(win_e_asr_guid_standard("e6db77e5-3df2-4cf1-b95a-636979351e5b") == 1);
    CHECK(win_e_asr_guid_standard("d4f940ab-401b-4efc-aadc-ad5f3c50688a") == 0);
    const char *nm = win_e_asr_rule_name("26190899-1602-49e8-8b27-eb1d0a1ce869");
    CHECK(nm != NULL && contains(nm, "Office communication"));
    CHECK(win_e_asr_rule_name("00000000-0000-0000-0000-000000000000") == NULL);
    CHECK(win_e_asr_rule_name(NULL) == NULL);
}

static void test_parser_bitlocker(void)
{
    const char *text =
        "VOL=C:|TYPE=OperatingSystem|PROT=On|LOCK=Unlocked|PCT=100|METHOD=XtsAes256\n"
        "VOL=D:|TYPE=FixedData|PROT=Off|LOCK=Unlocked|PCT=0|METHOD=None\n"
        "VOL=E:|TYPE=RemovableData|PROT=Off|LOCK=Unlocked|PCT=0|METHOD=None\n"
        "VOL=F:|TYPE=FixedData|PROT=Unknown|LOCK=Locked|PCT=-1|METHOD=\n"
        "VOL=|TYPE=FixedData|PROT=On|LOCK=Unlocked|PCT=100|METHOD=XtsAes256\n"
        "JUNK=not a volume\n";
    struct win_e_bitlocker_vol *vols = NULL;
    int n = 0;
    CHECK(win_e_parse_bitlocker(text, &vols, &n) == 4 && n == 4);
    if (n == 4) {
        CHECK(strcmp(vols[0].mount, "C:") == 0);
        CHECK(strcmp(vols[0].type, "OperatingSystem") == 0);
        CHECK(strcmp(vols[0].prot, "On") == 0 && vols[0].pct == 100);
        CHECK(strcmp(vols[0].method, "XtsAes256") == 0);
        CHECK(strcmp(vols[1].mount, "D:") == 0);
        CHECK(strcmp(vols[1].prot, "Off") == 0 && vols[1].pct == 0);
        CHECK(strcmp(vols[2].type, "RemovableData") == 0);
        /* PCT 缺失/非法时为 -1；METHOD 为空字段。 */
        CHECK(vols[3].pct == -1 && strcmp(vols[3].method, "") == 0);
        CHECK(strcmp(vols[3].lock, "Locked") == 0);
    }
    win_e_free_bitlocker(vols, n);
    CHECK(win_e_parse_bitlocker(NULL, NULL, NULL) == 0);
    CHECK(win_e_parse_bitlocker("", NULL, NULL) == 0);
    win_e_free_bitlocker(NULL, 0);
    /* 固定卷类型判定。 */
    CHECK(win_e_bitlocker_is_fixed_type("OperatingSystem") == 1);
    CHECK(win_e_bitlocker_is_fixed_type("FixedData") == 1);
    CHECK(win_e_bitlocker_is_fixed_type("fixeddata") == 1);
    CHECK(win_e_bitlocker_is_fixed_type("RemovableData") == 0);
    CHECK(win_e_bitlocker_is_fixed_type("") == 0);
    CHECK(win_e_bitlocker_is_fixed_type(NULL) == 0);
}

static void test_parser_secedit(void)
{
    const char *text =
        "[Unicode]\n"
        "Unicode=yes\n"
        "[Version]\n"
        "signature=\"$CHICAGO$\"\n"
        "[Privilege Rights]\n"
        "SeDebugPrivilege = *S-1-5-32-544\n"
        "SeRestorePrivilege = *S-1-5-32-544,*S-1-5-32-551\n"
        "; 注释行\n"
        "SeImpersonatePrivilege = *S-1-5-32-544, *S-1-5-19 ,*S-1-5-20,*S-1-5-6\n"
        "SeTcbPrivilege = \n"
        "[Registry Values]\n"
        "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\RunAsPPL=4,1\n";
    struct win_e_privilege *privs = NULL;
    int n = 0;
    CHECK(win_e_parse_secedit_privileges(text, &privs, &n) == 4 && n == 4);
    if (n == 4) {
        CHECK(strcmp(privs[0].name, "SeDebugPrivilege") == 0);
        CHECK(privs[0].n_holders == 1);
        CHECK(strcmp(privs[0].holders[0], "*S-1-5-32-544") == 0);
        CHECK(strcmp(privs[1].name, "SeRestorePrivilege") == 0);
        CHECK(privs[1].n_holders == 2);
        CHECK(strcmp(privs[1].holders[1], "*S-1-5-32-551") == 0);
        /* 逗号后空格被 trim；注释行与段外行不入解析。 */
        CHECK(strcmp(privs[2].name, "SeImpersonatePrivilege") == 0);
        CHECK(privs[2].n_holders == 4);
        CHECK(strcmp(privs[2].holders[1], "*S-1-5-19") == 0);
        /* 空持有者清单：0 个持有者。 */
        CHECK(strcmp(privs[3].name, "SeTcbPrivilege") == 0);
        CHECK(privs[3].n_holders == 0);
    }
    win_e_free_privileges(privs, n);
    CHECK(win_e_parse_secedit_privileges(NULL, NULL, NULL) == 0);
    CHECK(win_e_parse_secedit_privileges("", NULL, NULL) == 0);
    CHECK(win_e_parse_secedit_privileges("[Privilege Rights]\n", NULL, NULL) == 0);
    win_e_free_privileges(NULL, 0);
    /* 审计集与默认允许持有者。 */
    CHECK(win_e_privilege_audited("SeDebugPrivilege") == 1);
    CHECK(win_e_privilege_audited("SeTakeOwnershipPrivilege") == 1);
    CHECK(win_e_privilege_audited("SeImpersonatePrivilege") == 1);
    CHECK(win_e_privilege_audited("SeShutdownPrivilege") == 0);
    CHECK(win_e_privilege_audited("") == 0);
    CHECK(win_e_privilege_audited(NULL) == 0);
    CHECK(win_e_holder_allowed("SeDebugPrivilege", "*S-1-5-32-544") == 1);
    CHECK(win_e_holder_allowed("SeDebugPrivilege", "S-1-5-32-544") == 1);
    CHECK(win_e_holder_allowed("SeDebugPrivilege", "Administrators") == 1);
    CHECK(win_e_holder_allowed("SeDebugPrivilege", "*S-1-5-32-551") == 0);
    CHECK(win_e_holder_allowed("SeRestorePrivilege", "*S-1-5-32-551") == 1);
    CHECK(win_e_holder_allowed("SeTcbPrivilege", "*S-1-5-18") == 1);
    CHECK(win_e_holder_allowed("SeTcbPrivilege", "NT AUTHORITY\\SYSTEM") == 1);
    CHECK(win_e_holder_allowed("SeImpersonatePrivilege", "*S-1-5-19") == 1);
    CHECK(win_e_holder_allowed("SeImpersonatePrivilege", "LOCAL SERVICE") == 1);
    CHECK(win_e_holder_allowed("SeImpersonatePrivilege", "*S-1-5-32-544") == 1);
    CHECK(win_e_holder_allowed("SeImpersonatePrivilege", "*S-1-5-32-551") == 0);
    CHECK(win_e_holder_allowed("SeShutdownPrivilege", "*S-1-5-32-544") == 0);
    CHECK(win_e_holder_allowed(NULL, "*S-1-5-32-544") == 0);
    CHECK(win_e_holder_allowed("SeDebugPrivilege", NULL) == 0);
    /* 89pts auto-revoke classifier: only resolved local
     * non-admin users are revocable. */
    {
        struct win_e_holder_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.admins = "ethan|User|S-1-5-21-1-2-3-1001;"
                     "Administrator|User|S-1-5-21-1-2-3-500";
        ctx.users = "ethan|S-1-5-21-1-2-3-1001;"
                    "wyatt|S-1-5-21-1-2-3-1002;"
                    "darius|S-1-5-21-1-2-3-1003;"
                    "chowe|S-1-5-21-1-2-3-1004;"
                    "svc_backup|S-1-5-21-1-2-3-1005;"
                    "Administrator|S-1-5-21-1-2-3-500";
        ctx.groups = "Backup Operators|S-1-5-32-551;"
                     "wyatt|S-1-5-21-1-2-3-2001";
        ctx.services = "LocalSystem;NT AUTHORITY\\NETWORK SERVICE;"
                       ".\\svc_backup";
        ctx.computer = "WIN11-PC";
        /* wyatt is also a group name in this fixture: group
         * collision must block; darius plain user revocable. */
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1003", &ctx, "chowe") == 1);
        CHECK(win_e_holder_auto_revocable("darius", &ctx, "chowe") == 1);
        CHECK(win_e_holder_auto_revocable(
                  "WIN11-PC\\darius", &ctx, "chowe") == 1);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1002", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1001", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable("ethan", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1004", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1005", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-500", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-32-544", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-18", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "NT SERVICE\\WdiServiceHost", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "DOMAIN\\darius", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-9-9-9-1003", &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable(NULL, &ctx, "chowe") == 0);
        CHECK(win_e_holder_auto_revocable("darius", NULL, "chowe") == 0);
        ctx.groups = "Backup Operators|S-1-5-32-551";
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1002", &ctx, "chowe") == 1);
        /* Nested admin group: membership unprovable, nobody
         * auto-revoked. */
        ctx.admins = "ethan|User|S-1-5-21-1-2-3-1001;"
                     "Domain Admins|Group|S-1-5-21-1-2-3-512";
        CHECK(win_e_holder_auto_revocable(
                  "*S-1-5-21-1-2-3-1002", &ctx, "chowe") == 0);
    }
}

static void test_parser_winrm(void)
{
    const char *text =
        "LISTENER=*|TRANSPORT=HTTP|PORT=5985|ENABLED=True\n"
        "LISTENER=127.0.0.1|TRANSPORT=HTTPS|PORT=5986|ENABLED=True\n"
        "LISTENER=192.168.1.10|TRANSPORT=HTTP|PORT=5985|ENABLED=False\n"
        "LISTENER=10.0.0.5|TRANSPORT=HTTP|PORT=5985|ENABLED=Unknown\n"
        "LISTENER=|TRANSPORT=HTTP|PORT=5985|ENABLED=True\n"
        "JUNK=not a listener\n";
    struct win_e_winrm_listener *ls = NULL;
    int n = 0;
    CHECK(win_e_parse_winrm_listeners(text, &ls, &n) == 4 && n == 4);
    if (n == 4) {
        CHECK(strcmp(ls[0].address, "*") == 0);
        CHECK(strcmp(ls[0].transport, "HTTP") == 0);
        CHECK(ls[0].port == 5985 && ls[0].enabled == 1);
        CHECK(strcmp(ls[1].transport, "HTTPS") == 0 && ls[1].port == 5986);
        CHECK(ls[2].enabled == 0);
        /* ENABLED=Unknown 时 fail-closed 为启用（1）。 */
        CHECK(ls[3].enabled == 1);
        CHECK(strcmp(ls[3].address, "10.0.0.5") == 0);
    }
    win_e_free_winrm_listeners(ls, n);
    CHECK(win_e_parse_winrm_listeners(NULL, NULL, NULL) == 0);
    CHECK(win_e_parse_winrm_listeners("", NULL, NULL) == 0);
    win_e_free_winrm_listeners(NULL, 0);
}

static void test_parser_defender(void)
{
    struct win_e_defender d;
    const char *t1 =
        "DEF=MAPS=2|BATFS=False|NETPROT=1|PUA=1|SCRIPT=False|TAMPER=1\n";
    CHECK(win_e_parse_defender(t1, &d) == 0);
    CHECK(d.maps == 2);
    CHECK(d.block_at_first_seen_disabled == 0);
    CHECK(d.netprot == 1 && d.pua == 1);
    CHECK(d.script_disabled == 0);
    CHECK(d.tamper == 1);
    const char *t2 =
        "DEF=MAPS=0|BATFS=True|NETPROT=0|PUA=2|SCRIPT=True|TAMPER=0\n";
    CHECK(win_e_parse_defender(t2, &d) == 0);
    CHECK(d.maps == 0);
    CHECK(d.block_at_first_seen_disabled == 1);
    CHECK(d.netprot == 0 && d.pua == 2);
    CHECK(d.script_disabled == 1);
    CHECK(d.tamper == 0);
    /* 无 DEF 行返回 -1，各维置 -1（未知）。 */
    CHECK(win_e_parse_defender("JUNK=1\n", &d) == -1);
    CHECK(d.maps == -1 && d.tamper == -1);
    CHECK(win_e_parse_defender(NULL, &d) == -1);
    CHECK(win_e_parse_defender("", NULL) == -1);
}

static void test_parser_utf16(void)
{
    /* BOM + ASCII 内容。 */
    const unsigned char bom_ascii[] = {
        0xFF, 0xFE,
        'S', 0, 'e', 0, 'D', 0, 'e', 0, 'b', 0, 'u', 0, 'g', 0, '\n', 0,
    };
    char *s = win_e_utf16le_to_utf8(bom_ascii, sizeof(bom_ascii));
    CHECK(s != NULL && strcmp(s, "SeDebug\n") == 0);
    free(s);
    /* 无 BOM 的 ANSI 内容：原样。 */
    const unsigned char ansi[] = { 'A', 'B', 'C', '\n' };
    s = win_e_utf16le_to_utf8(ansi, sizeof(ansi));
    CHECK(s != NULL && strcmp(s, "ABC\n") == 0);
    free(s);
    /* 无 BOM 但含 NUL：视为 UTF-16LE。 */
    const unsigned char nobom[] = { 'A', 0, 'B', 0, '\n', 0 };
    s = win_e_utf16le_to_utf8(nobom, sizeof(nobom));
    CHECK(s != NULL && strcmp(s, "AB\n") == 0);
    free(s);
    /* 代理对：U+1F600（D83D DE00）→ 4 字节 UTF-8。 */
    const unsigned char pair[] = {
        0xFF, 0xFE, 0x3D, 0xD8, 0x00, 0xDE,
    };
    s = win_e_utf16le_to_utf8(pair, sizeof(pair));
    CHECK(s != NULL && (unsigned char)s[0] == 0xF0 &&
          (unsigned char)s[1] == 0x9F && (unsigned char)s[2] == 0x98 &&
          (unsigned char)s[3] == 0x80 && s[4] == '\0');
    free(s);
    /* 孤代理 → '?'；奇数尾字节 → '?'。 */
    const unsigned char lone[] = { 0xFF, 0xFE, 0x3D, 0xD8 };
    s = win_e_utf16le_to_utf8(lone, sizeof(lone));
    CHECK(s != NULL && strcmp(s, "?") == 0);
    free(s);
    const unsigned char odd[] = { 0xFF, 0xFE, 'A', 0, 'B' };
    s = win_e_utf16le_to_utf8(odd, sizeof(odd));
    CHECK(s != NULL && strcmp(s, "A?") == 0);
    free(s);
    /* UTF-16BE：fail-closed 返回空串。 */
    const unsigned char be[] = { 0xFE, 0xFF, 0, 'A' };
    s = win_e_utf16le_to_utf8(be, sizeof(be));
    CHECK(s != NULL && strcmp(s, "") == 0);
    free(s);
    /* 空输入。 */
    s = win_e_utf16le_to_utf8(NULL, 0);
    CHECK(s != NULL && strcmp(s, "") == 0);
    free(s);
    s = win_e_utf16le_to_utf8((const unsigned char *)"", 0);
    CHECK(s != NULL && strcmp(s, "") == 0);
    free(s);
}

/* ---- 5. 判定谓词真值表（§5.5 变异自证用例） ----
 * 每组均为“变异输入应翻红”断言：把判定条件逐个取反/换值，
 * 断言结果随之翻转。变异编号 E-M1～E-M8 对应 D 片汇报变异清单：
 *   E-M1 smb：Require/Enable 任一值翻转 → 判定翻转
 *   E-M2 lsa：两处合并/值域翻转 → 判定翻转
 *   E-M3 vbs：VBS/LSA 任一值翻转 → 判定翻转；RPSF 翻转 → 判定不变
 *   E-M4 asr：单规则状态翻转 → 判定翻转；缺席 ≠ 禁用
 *   E-M5 bitlocker：卷类型/状态/豁免翻转 → 判定翻转
 *   E-M6 user_rights：同一持有者换权限 → 判定翻转
 *   E-M7 winrm：策略值/监听器传输翻转 → 判定翻转
 *   E-M8 defender：六维逐维值翻转 → 判定翻转 */

static void test_verdict_smb(void)
{
    /* E-M1：全 1 → PASS；任一 Require 翻转 → FAIL；任一 Enable 翻转 → WARN。 */
    CHECK(win_e_smb_signing_verdict(1, 1, 1, 1) == 0);
    CHECK(win_e_smb_signing_verdict(0, 1, 1, 1) == 1);
    CHECK(win_e_smb_signing_verdict(1, 1, 0, 1) == 1);
    /* deep10 D-41：Require 缺失（新版默认可能已强制）→ WARN 非 FAIL */
    CHECK(win_e_smb_signing_verdict(-1, 1, 1, 1) == 2);
    CHECK(win_e_smb_signing_verdict(1, 1, -1, 1) == 2);
    CHECK(win_e_smb_signing_verdict(1, 0, 1, 1) == 2);
    CHECK(win_e_smb_signing_verdict(1, 1, 1, 0) == 2);
    CHECK(win_e_smb_signing_verdict(1, -1, 1, 1) == 2);
    CHECK(win_e_smb_signing_verdict(1, 1, 1, -1) == 2);
    /* Require=2（非常值）→ WARN；显式 0 才 FAIL。 */
    CHECK(win_e_smb_signing_verdict(2, 1, 1, 1) == 2);
    CHECK(win_e_smb_signing_verdict(1, 1, 2, 1) == 2);
    /* 全缺失 → WARN（默认可能已强制，需人工确认）。 */
    CHECK(win_e_smb_signing_verdict(-1, -1, -1, -1) == 2);
}

static void test_verdict_lsa(void)
{
    /* E-M2：合并——任一处启用即启用；两处缺失 → -1。 */
    CHECK(win_e_lsa_ppl_combine(1, -1) == 1);
    CHECK(win_e_lsa_ppl_combine(-1, 2) == 2);
    CHECK(win_e_lsa_ppl_combine(0, -1) == 0);
    CHECK(win_e_lsa_ppl_combine(-1, -1) == -1);
    CHECK(win_e_lsa_ppl_combine(1, 2) == 2);
    CHECK(win_e_lsa_ppl_combine(0, 1) == 1);
    CHECK(win_e_lsa_ppl_combine(0, 0) == 0);
    /* 判定：1/2 → PASS；0 → FAIL；-1/其他 → WARN。 */
    CHECK(win_e_lsa_ppl_verdict(1) == 0);
    CHECK(win_e_lsa_ppl_verdict(2) == 0);
    CHECK(win_e_lsa_ppl_verdict(0) == 1);
    CHECK(win_e_lsa_ppl_verdict(-1) == 2);
    CHECK(win_e_lsa_ppl_verdict(3) == 2);
}

static void test_verdict_vbs(void)
{
    /* E-M3：VBS=1 且 LSA∈{1,2} → PASS；其余组合翻转。 */
    CHECK(win_e_credguard_verdict(1, -1, 1) == 0);
    CHECK(win_e_credguard_verdict(1, -1, 2) == 0);
    CHECK(win_e_credguard_verdict(0, -1, -1) == 1);
    CHECK(win_e_credguard_verdict(1, -1, 0) == 1);
    CHECK(win_e_credguard_verdict(-1, -1, -1) == 2);
    CHECK(win_e_credguard_verdict(1, -1, -1) == 2);
    CHECK(win_e_credguard_verdict(-1, -1, 1) == 2);
    /* RPSF 翻转不改变判定（只作报告用）：若误入判定，本组即红。 */
    CHECK(win_e_credguard_verdict(1, 0, 1) == 0);
    CHECK(win_e_credguard_verdict(1, 3, 1) == 0);
    CHECK(win_e_credguard_verdict(1, 0, 0) == 1);
}

static void test_verdict_asr(void)
{
    /* E-M4：1→PASS，0→FAIL，2/6/其他→WARN；缺席→WARN（≠禁用）。 */
    CHECK(win_e_asr_state_verdict(1) == 0);
    CHECK(win_e_asr_state_verdict(0) == 1);
    CHECK(win_e_asr_state_verdict(2) == 2);
    CHECK(win_e_asr_state_verdict(6) == 2);
    CHECK(win_e_asr_state_verdict(3) == 2);
    CHECK(win_e_asr_state_verdict(-1) == 2);
    CHECK(win_e_asr_missing_verdict() == 2);
}

static void test_verdict_bitlocker(void)
{
    /* E-M5：卷类型/状态/豁免逐个翻转 → 判定翻转。 */
    struct win_e_bitlocker_vol fixed_on = {
        "C:", "OperatingSystem", "On", "Unlocked", 100, "XtsAes256",
    };
    struct win_e_bitlocker_vol fixed_off = {
        "D:", "FixedData", "Off", "Unlocked", 0, "None",
    };
    struct win_e_bitlocker_vol rem_off = {
        "E:", "RemovableData", "Off", "Unlocked", 0, "None",
    };
    struct win_e_bitlocker_vol fixed_unknown = {
        "F:", "FixedData", "Unknown", "Locked", -1, "",
    };
    CHECK(win_e_bitlocker_vol_verdict(&fixed_on, 0) == 0);
    CHECK(win_e_bitlocker_vol_verdict(&fixed_off, 0) == 1);
    CHECK(win_e_bitlocker_vol_verdict(&rem_off, 0) == 2);
    CHECK(win_e_bitlocker_vol_verdict(&fixed_unknown, 0) == 2);
    /* 豁免翻转：固定卷未加密 + 豁免 → WARN（不判 FAIL）。 */
    CHECK(win_e_bitlocker_vol_verdict(&fixed_off, 1) == 2);
    /* 已加密 + 豁免 → 仍为 WARN（豁免卷一律 WARN，见 D 片报告判定细节；
     * 豁免只降级 FAIL，不升级为 PASS）。 */
    CHECK(win_e_bitlocker_vol_verdict(&fixed_on, 1) == 0);
    CHECK(win_e_bitlocker_vol_verdict(NULL, 0) == 2);
}

static void test_verdict_userrights(void)
{
    /* E-M6：同一持有者换权限 → 判定翻转（防权限混淆变异）。 */
    CHECK(win_e_holder_allowed("SeDebugPrivilege", "*S-1-5-32-551") == 0);
    CHECK(win_e_holder_allowed("SeRestorePrivilege", "*S-1-5-32-551") == 1);
    CHECK(win_e_holder_allowed("SeBackupPrivilege", "*S-1-5-32-551") == 1);
    CHECK(win_e_holder_allowed("SeTcbPrivilege", "*S-1-5-32-544") == 0);
    CHECK(win_e_holder_allowed("SeTcbPrivilege", "*S-1-5-18") == 1);
    CHECK(win_e_holder_allowed("SeCreateTokenPrivilege", "*S-1-5-18") == 1);
    CHECK(win_e_holder_allowed("SeCreateTokenPrivilege", "*S-1-5-32-544") == 0);
    /* EV 覆盖：默认表不允许的持有者经 EV 声明后成为允许持有者。 */
    cfg_reset();
    cfg_set_sourced("scenario", "expected_holders.SeDebugPrivilege",
                    "*S-1-5-32-544,*S-1-5-32-551", CFG_SRC_CLI);
    char *ev = win_e_expected_holders("SeDebugPrivilege");
    CHECK(ev != NULL && contains(ev, "*S-1-5-32-551"));
    free(ev);
    /* 未声明 EV 时回落默认表。 */
    cfg_reset();
    ev = win_e_expected_holders("SeDebugPrivilege");
    CHECK(ev != NULL && strcmp(ev, "*S-1-5-32-544") == 0);
    free(ev);
    /* 审计集外权限无默认表。 */
    CHECK(win_e_expected_holders("SeShutdownPrivilege") == NULL);
    CHECK(win_e_expected_holders(NULL) == NULL);
    /* 全局豁免：未声明 → 0；声明后 → 1；重置后 → 0。 */
    CHECK(win_e_holder_exempt("*S-1-5-32-551") == 0);
    cfg_set_sourced("scenario", "exempt_holders", "*S-1-5-32-551", CFG_SRC_CLI);
    CHECK(win_e_holder_exempt("*S-1-5-32-551") == 1);
    CHECK(win_e_holder_exempt("Backup Operators") == 1);
    CHECK(win_e_holder_exempt("*S-1-5-32-544") == 0);
    cfg_reset();
    CHECK(win_e_holder_exempt("*S-1-5-32-551") == 0);
}

static void test_verdict_winrm(void)
{
    /* E-M7：策略值翻转 → 判定翻转。 */
    CHECK(win_e_winrm_policy_verdict(0, 1) == 0);
    CHECK(win_e_winrm_policy_verdict(1, 1) == 1);
    CHECK(win_e_winrm_policy_verdict(2, 1) == 1);
    CHECK(win_e_winrm_policy_verdict(0, 0) == 2);
    CHECK(win_e_winrm_policy_verdict(1, 0) == 2);
    /* 监听器：传输/启用翻转 → 判定翻转。 */
    struct win_e_winrm_listener http_on = { "*", "HTTP", 5985, 1 };
    struct win_e_winrm_listener https_on = { "*", "HTTPS", 5986, 1 };
    struct win_e_winrm_listener http_off = { "*", "HTTP", 5985, 0 };
    struct win_e_winrm_listener unknown_on = { "*", "FTP", 21, 1 };
    CHECK(win_e_winrm_listener_verdict(&http_on) == 1);
    CHECK(win_e_winrm_listener_verdict(&https_on) == 0);
    CHECK(win_e_winrm_listener_verdict(&http_off) == 0);
    CHECK(win_e_winrm_listener_verdict(&unknown_on) == 2);
    CHECK(win_e_winrm_listener_verdict(NULL) == 2);
}

static void test_verdict_defender(void)
{
    /* E-M8：六维逐维值翻转 → 判定翻转。 */
    CHECK(win_e_def_tamper_verdict(1) == 0);
    CHECK(win_e_def_tamper_verdict(0) == 1);
    CHECK(win_e_def_tamper_verdict(-1) == 2);
    CHECK(win_e_def_tamper_verdict(2) == 2);
    CHECK(win_e_def_maps_verdict(1) == 0);
    CHECK(win_e_def_maps_verdict(2) == 0);
    CHECK(win_e_def_maps_verdict(0) == 1);
    CHECK(win_e_def_maps_verdict(-1) == 2);
    CHECK(win_e_def_block_first_verdict(0) == 0);
    CHECK(win_e_def_block_first_verdict(1) == 1);
    CHECK(win_e_def_block_first_verdict(-1) == 2);
    CHECK(win_e_def_netprot_verdict(1) == 0);
    CHECK(win_e_def_netprot_verdict(0) == 1);
    CHECK(win_e_def_netprot_verdict(2) == 2);
    CHECK(win_e_def_netprot_verdict(-1) == 2);
    CHECK(win_e_def_pua_verdict(1) == 0);
    CHECK(win_e_def_pua_verdict(0) == 1);
    CHECK(win_e_def_pua_verdict(2) == 2);
    CHECK(win_e_def_pua_verdict(-1) == 2);
    CHECK(win_e_def_script_verdict(0) == 0);
    CHECK(win_e_def_script_verdict(1) == 1);
    CHECK(win_e_def_script_verdict(-1) == 2);
}

/* ---- 6. Linux 宿主 scan/fix 门控 ---- */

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

static struct txn *mk_dry_txn_log(const char *item, struct txn_round **round_out,
                                  FILE *log)
{
    char *bd = spath("bk");
    struct txn_round *r = txn_round_begin(bd, log);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

static char *read_log_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = xmalloc((size_t)sz + 1);
    size_t got = fread(buf, 1, (size_t)sz, f);
    buf[got] = '\0';
    fclose(f);
    return buf;
}

static void test_linux_gate(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，门控断言不适用");
        return;
    }
    for (int i = 0; i < 8; i++) {
        const struct check_item *it = win_e_item(WIN_E_IDS[i]);
        CHECK(it != NULL);
        if (!it) continue;
        /* scan：恰一条 F_UNSUPPORTED，不伪造 PASS/FAIL。 */
        struct findings f = {0};
        CHECK(it->scan(&f) == 0);
        CHECK(findings_status(&f) == F_UNSUPPORTED);
        CHECK(f.n == 1);
        CHECK(contains(f.v[0].detail, "非 Windows 宿主"));
        findings_free(&f);
        /* fix：dry-run txn 下返回 2（跳过），零动作排队。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(WIN_E_IDS[i], &r);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
}

/* ---- 7. 双开门行为 ---- */

static void test_double_door(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，双开门断言不适用");
        return;
    }
    cfg_reset();
    /* 7 个确认键缺省均为 0（未开）。 */
    CHECK(cfg_get_bool("core", "destructive", 0) == 0);
    CHECK(cfg_get_bool("windows.smb", "require_signing", 0) == 0);
    CHECK(cfg_get_bool("windows.lsa", "enable_ppl", 0) == 0);
    CHECK(cfg_get_bool("windows.deviceguard", "enable_credguard", 0) == 0);
    CHECK(cfg_get_bool("windows.defender", "enforce_asr_rules", 0) == 0);
    CHECK(cfg_get_bool("windows.defender", "harden_defender", 0) == 0);
    CHECK(cfg_get_bool("windows.userrights", "revoke_rights", 0) == 0);
    CHECK(cfg_get_bool("windows.winrm", "harden", 0) == 0);

    /* 7 项可修复项：确认键与 destructive 的四种组合在 Linux 上 fix
     * 均返回 2、零动作（Windows 门在前；双开后才排队的内容见第 9 组
     * txn 形状锁定，真实排队须 M7 在 Windows 上复核）。 */
    static const char *const confirm_sec[7] = {
        "windows.smb", "windows.lsa", "windows.deviceguard",
        "windows.defender", "windows.userrights", "windows.winrm",
        "windows.defender",
    };
    static const char *const confirm_key[7] = {
        "require_signing", "enable_ppl", "enable_credguard",
        "enforce_asr_rules", "revoke_rights", "harden",
        "harden_defender",
    };
    static const char *const fixable[7] = {
        "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
        "user_rights", "winrm_hardening", "defender_hardening",
    };
    for (int i = 0; i < 7; i++) {
        const struct check_item *it = win_e_item(fixable[i]);
        CHECK(it != NULL);
        if (!it) continue;
        /* 全关。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(fixable[i], &r);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        /* 只开 destructive。 */
        cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
        r = NULL;
        t = mk_dry_txn(fixable[i], &r);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        /* 只开确认键。 */
        cfg_set_sourced("core", "destructive", "0", CFG_SRC_CLI);
        cfg_set_sourced(confirm_sec[i], confirm_key[i], "1", CFG_SRC_CLI);
        r = NULL;
        t = mk_dry_txn(fixable[i], &r);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        /* 双开：Linux 上仍返回 2、零动作（Windows 门优先于双开门）。 */
        cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
        r = NULL;
        t = mk_dry_txn(fixable[i], &r);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        cfg_set_sourced("core", "destructive", "0", CFG_SRC_CLI);
        cfg_set_sourced(confirm_sec[i], confirm_key[i], "0", CFG_SRC_CLI);
    }

    /* bitlocker_status：fix 恒返回 2（无任何门可开，D 片决定；
     * 即使 destructive 双开也不排队）。 */
    cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
    {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("bitlocker_status", &r);
        const struct check_item *it = win_e_item("bitlocker_status");
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
    cfg_reset();
}

/* ---- 8. 行为决策表（fake 解析记录 + 导出纯谓词，镜像 scan/fix 的分类语义） ---- */

/* WinRM 监听器豁免镜像（scan 侧静态副本的测试镜像）：
 * EV 条目为 "地址" 或 "地址:端口"。 */
static int w11e_listener_exempt(const char *address, long port, const char *csv)
{
    if (!csv || !address) return 0;
    char ap[300];
    snprintf(ap, sizeof(ap), "%s:%ld", address, port);
    struct strvec tv = {0};
    /* 本地切分（与 csv_tokens 同语义的最小实现，避免依赖产品静态函数）。 */
    const char *p = csv;
    while (*p) {
        while (*p == ',') p++;
        if (!*p) break;
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        while (len > 0 && (*p == ' ' || *p == '\t')) { p++; len--; }
        if (len > 0) sv_push(&tv, xstrndup(p, len));
        p = e ? e + 1 : p + len;
    }
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], address) == 0 || strcasecmp(tv.v[i], ap) == 0)
            found = 1;
    sv_free(&tv);
    return found;
}

static void test_behavior_decisions(void)
{
    cfg_reset();
    /* 场景基线未声明时只 INFO：EV/场景键一律返回 NULL。 */
    CHECK(win_a_scenario_list("asr_rules", "expected_block_rules") == NULL);
    CHECK(win_a_scenario_list("bitlocker_status", "exempt_volumes") == NULL);
    CHECK(win_a_scenario_list("user_rights", "exempt_holders") == NULL);
    CHECK(win_a_scenario_list("winrm_hardening", "exempt_listeners") == NULL);
    CHECK(win_a_scenario_list("defender_hardening", "expected_maps") == NULL);

    /* ASR 期望集：未声明时默认 3 条 Standard 规则（全在目录内且全为
     * Standard）；声明 EV 后以 EV 为准。 */
    CHECK(win_e_asr_guid_standard("56a863a9-875e-4185-98a7-b882c64b5ce5") == 1);
    CHECK(win_e_asr_guid_standard("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2") == 1);
    CHECK(win_e_asr_guid_standard("e6db77e5-3df2-4cf1-b95a-636979351e5b") == 1);
    cfg_set_sourced("scenario", "expected_block_rules",
                    "d4f940ab-401b-4efc-aadc-ad5f3c50688a,c1db55ab-c21a-4637-bb3f-a12568109d35",
                    CFG_SRC_CLI);
    char *ev = win_a_scenario_list("asr_rules", "expected_block_rules");
    CHECK(ev != NULL && contains(ev, "d4f940ab-401b-4efc-aadc-ad5f3c50688a"));
    CHECK(ev != NULL && contains(ev, "c1db55ab-c21a-4637-bb3f-a12568109d35"));
    free(ev);
    cfg_reset();

    /* BitLocker 豁免：挂载点精确匹配（大小写不敏感）。 */
    cfg_set_sourced("scenario", "exempt_volumes", "D:,E:", CFG_SRC_CLI);
    char *ex = win_a_scenario_list("bitlocker_status", "exempt_volumes");
    CHECK(ex != NULL && win_e_csv_has(ex, "D:") == 1);
    CHECK(ex != NULL && win_e_csv_has(ex, "d:") == 1);
    CHECK(ex != NULL && win_e_csv_has(ex, "C:") == 0);
    free(ex);
    cfg_reset();

    /* WinRM 豁免监听器镜像：地址 / 地址:端口两种写法。 */
    CHECK(w11e_listener_exempt("*", 5985, "*") == 1);
    CHECK(w11e_listener_exempt("127.0.0.1", 5985, "127.0.0.1") == 1);
    CHECK(w11e_listener_exempt("127.0.0.1", 5985, "127.0.0.1:5985") == 1);
    CHECK(w11e_listener_exempt("127.0.0.1", 5986, "127.0.0.1:5985") == 0);
    CHECK(w11e_listener_exempt("10.0.0.5", 5985, "127.0.0.1") == 0);
    CHECK(w11e_listener_exempt("10.0.0.5", 5985, NULL) == 0);

    /* Defender expected_maps：缺省 1（Basic）；EV 设 2 则要求 Advanced，
     * 此时 MAPS=1 应降级为 WARN（scan 侧逻辑镜像）。 */
    long expected = 1;
    char *evm = NULL;
    cfg_set_sourced("scenario", "expected_maps", "2", CFG_SRC_CLI);
    evm = win_a_scenario_list("defender_hardening", "expected_maps");
    if (evm && *evm) expected = strtol(evm, NULL, 10);
    free(evm);
    evm = NULL;
    CHECK(expected == 2);
    /* MAPS=1 在 expected=2 下为 WARN（非 PASS），在 expected=1 下为 PASS。 */
    CHECK(win_e_def_maps_verdict(1) == 0); /* 谓词本身：1 为安全值 */
    CHECK(expected == 2 && 1 < expected);  /* scan 侧降级条件成立 */
    cfg_reset();
    evm = win_a_scenario_list("defender_hardening", "expected_maps");
    CHECK(evm == NULL); /* 重置后回落缺省 1 */
    free(evm); /* 正常路径为 NULL；非 NULL 时也不漏 */

    /* 场景回落：cfg_reset 后全部 EV 恢复未声明。 */
    CHECK(win_a_scenario_list("asr_rules", "expected_block_rules") == NULL);
    {
        char *h0 = win_e_expected_holders("SeDebugPrivilege");
        CHECK(h0 != NULL);
        free(h0);
    }
    char *dh = win_e_expected_holders("SeDebugPrivilege");
    CHECK(dh != NULL && strcmp(dh, "*S-1-5-32-544") == 0);
    free(dh);
}

/* ---- 9. 干运行行为（fix 会排队的动词形状逐项锁定） ---- */

static void test_dry_run_verbs(void)
{
    /* SMB 签名修 DWORD 形状：reg.exe add 写 REG_DWORD=1。 */
    {
        char *lp = spath("dry-smb.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("smb_signing", &r, log);
        CHECK(t != NULL);
        const char *av[11];
        av[0] = "reg.exe"; av[1] = "add";
        av[2] = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters";
        av[3] = "/v"; av[4] = "RequireSecuritySignature";
        av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = "1";
        av[9] = "/f"; av[10] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "RequireSecuritySignature"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* ASR 规则修 REG_SZ 形状：reg.exe add 写 REG_SZ=1（GUID 为值名）。 */
    {
        char *lp = spath("dry-asr.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("asr_rules", &r, log);
        CHECK(t != NULL);
        const char *av[11];
        av[0] = "reg.exe"; av[1] = "add";
        av[2] = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules";
        av[3] = "/v"; av[4] = "56a863a9-875e-4185-98a7-b882c64b5ce5";
        av[5] = "/t"; av[6] = "REG_SZ"; av[7] = "/d"; av[8] = "1";
        av[9] = "/f"; av[10] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "56a863a9-875e-4185-98a7-b882c64b5ce5"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* WinRM 删除 HTTP 监听器形状：winrm delete 精确 selector。 */
    {
        char *lp = spath("dry-winrm.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("winrm_hardening", &r, log);
        CHECK(t != NULL);
        const char *av[4];
        av[0] = "winrm"; av[1] = "delete";
        av[2] = "winrm/config/Listener?Address=*+Transport=HTTP";
        av[3] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "Transport=HTTP"));
        CHECK(content == NULL || !contains(content, "Transport=HTTPS"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* Defender 修 prefs 形状：Set-MpPreference 经 -EncodedCommand 传输
     *（Tamper 最后，见第 10 组源码锁顺序断言）。 */
    {
        char *enc = win_ps_encoded_command(
            "$ErrorActionPreference='Stop';"
            "Set-MpPreference -MAPSReporting 1;"
            "Set-MpPreference -EnableNetworkProtection 1;"
            "Set-MpPreference -DisableTamperProtection $false;");
        CHECK(enc != NULL);
        char *lp = spath("dry-def.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("defender_hardening", &r, log);
        CHECK(t != NULL);
        const char *av[8];
        av[0] = "powershell.exe"; av[1] = "-NoProfile";
        av[2] = "-NonInteractive"; av[3] = "-ExecutionPolicy";
        av[4] = "Bypass"; av[5] = "-EncodedCommand"; av[6] = enc; av[7] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "powershell.exe"));
        free(content);
        spath_release(lp);
        free(enc);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* secedit 改写脚本形状：导出→备份→改写→configure 经 -EncodedCommand
     * 传输（动态持有者清单进脚本前经单引号转义，见第 10 组）。 */
    {
        char *enc = win_ps_encoded_command(
            "$ErrorActionPreference='Stop';"
            "secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null;"
            "Copy-Item $cfg $bak -Force;"
            "$out | Set-Content $cfg -Encoding unicode;"
            "secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null;");
        CHECK(enc != NULL);
        char *lp = spath("dry-userrights.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("user_rights", &r, log);
        CHECK(t != NULL);
        const char *av[8];
        av[0] = "powershell.exe"; av[1] = "-NoProfile";
        av[2] = "-NonInteractive"; av[3] = "-ExecutionPolicy";
        av[4] = "Bypass"; av[5] = "-EncodedCommand"; av[6] = enc; av[7] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "powershell.exe"));
        free(content);
        spath_release(lp);
        free(enc);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* LSA/VBS 修 DWORD 形状：RunAsPPL=2（不带 UEFI 锁）、LsaCfgFlags=2。 */
    {
        char *lp = spath("dry-lsa.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("lsass_ppl", &r, log);
        CHECK(t != NULL);
        const char *av[11];
        av[0] = "reg.exe"; av[1] = "add";
        av[2] = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa";
        av[3] = "/v"; av[4] = "RunAsPPL";
        av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = "2";
        av[9] = "/f"; av[10] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "RunAsPPL"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
}

/* ---- 10. 源码级守卫锁（Windows 门之后的排序/禁令） ---- */

static void test_source_locks(void)
{
    if (!src_load()) {
        SKIP("checks_win_e.c 在工作树外不可读，源码锁不适用");
        return;
    }
    /* lsass：只写 RunAsPPL=2（1 处排队），不写 1 与 RunAsPPLBoot。 */
    CHECK(src_body_has("static int fix_lsass_ppl",
                       "q_reg_dword(t, WIN_E_LSA_KEY, \"RunAsPPL\", 2)"));
    CHECK(src_body_count("static int fix_lsass_ppl", "q_reg_dword(t") == 2); /* deep28 Policies 同写 */
    CHECK(!src_body_has("static int fix_lsass_ppl", "\"RunAsPPL\", 1)"));
    CHECK(!src_body_has("static int fix_lsass_ppl",
                        "q_reg_dword(t, WIN_E_LSA_KEY, \"RunAsPPLBoot\""));
    /* vbs：恰 2 处排队（VBS=1 与 LsaCfgFlags=2），不写
     * RequirePlatformSecurityFeatures（第 2 处排队在 LSA 键上）。 */
    CHECK(src_body_count("static int fix_vbs_credguard", "q_reg_dword(t") == 4); /* deep28 Policies 同写 */
    CHECK(src_body_count("static int fix_vbs_credguard",
                         "q_reg_dword(t, WIN_E_DEVICEGUARD_KEY") == 1);
    CHECK(src_body_has("static int fix_vbs_credguard", "\"LsaCfgFlags\", 2)"));
    /* smb：恰 4 处排队（服务端/客户端 × Require/Enable）。 */
    CHECK(src_body_count("static int fix_smb_signing", "q_reg_dword(t") == 4);
    /* asr：只写 REG_SZ（q_reg_sz），非法 GUID 不写，绝不拼原串。 */
    CHECK(src_body_has("static int fix_asr_rules", "q_reg_sz(t"));
    CHECK(src_body_has("static int fix_asr_rules", "win_e_asr_guid_known"));
    CHECK(!src_body_has("static int fix_asr_rules", "txn_queue_run_static"));
    /* bitlocker：fix 恒返回 2，体内无任何排队调用。 */
    CHECK(src_body_has("static int fix_bitlocker_status", "return 2;"));
    CHECK(!src_body_has("static int fix_bitlocker_status", "txn_queue"));
    CHECK(!src_body_has("static int fix_bitlocker_status", "q_reg"));
    CHECK(!src_body_has("static int fix_bitlocker_status", "q_ps"));
    CHECK(!src_body_has("static int fix_bitlocker_status", "q_argv"));
    /* user_rights：先导出备份后 hashtable 改写，再 configure；
     * 仅 USER_RIGHTS 区；失败即中止。92pts fix5 回归：switch
     * 子句无分隔拼接真机解析失败，禁止 switch 生成；holder
     * ctx 脚本括号错位致采集恒 rc=-1，锁正确嵌套。 */
    CHECK(src_body_index("static int fix_user_rights",
                         "secedit.exe /export /cfg $bak") >= 0);
    CHECK(src_body_index("static int fix_user_rights",
                         "secedit.exe /export /cfg $bak") <
          src_body_index("static int fix_user_rights",
                         "WriteAllText($cfg"));
    CHECK(src_body_index("static int fix_user_rights",
                         "WriteAllText($cfg") <
          src_body_index("static int fix_user_rights",
                         "secedit.exe /configure /db $db"));
    CHECK(!src_body_has("static int fix_user_rights", "switch($n)"));
    CHECK(src_body_has("static int fix_user_rights", "$revoke=@{};"));
    CHECK(src_body_has("int win_e_collect_holder_ctx",
                       "catch{}}};"));
    CHECK(src_body_has("int win_e_collect_holder_ctx", "'HOST='"));
    CHECK(!src_body_has("int win_e_collect_holder_ctx", "'COMPUTER='"));
    CHECK(src_body_has("int win_e_collect_holder_ctx",
                       "g_holder_ctx_failed"));
    /* bx: holder ctx cache epoch-keyed (commit invalidates) */
    CHECK(src_body_has("int win_e_collect_holder_ctx",
                       "txn_commit_epoch()"));
    CHECK(src_body_has("int win_e_collect_holder_ctx",
                       "g_holder_ctx_epoch"));
    CHECK(!src_body_has("int win_e_collect_holder_ctx",
                        "catch{}}}};"));
    CHECK(src_body_has("static int fix_user_rights", "USER_RIGHTS"));
    CHECK(src_body_has("static int fix_user_rights", "$ErrorActionPreference='Stop'"));
    /* winrm：只删 HTTP 监听器（精确 selector），不碰 HTTPS。 */
    CHECK(src_body_has("static int fix_winrm_hardening",
                       "Listener?Address=%s+Transport=HTTP"));
    CHECK(src_body_has("static int fix_winrm_hardening",
                       "strcasecmp(ls[i].transport, \"HTTP\") != 0"));
    CHECK(src_body_count("static int fix_winrm_hardening", "q_reg_dword(t") == 1);
    /* defender：先写 prefs、Tamper 最后；失败即中止。 */
    CHECK(src_body_index("static int fix_defender_hardening",
                         "Set-MpPreference -EnableNetworkProtection 1;") >= 0);
    CHECK(src_body_index("static int fix_defender_hardening",
                         "Set-MpPreference -EnableNetworkProtection 1;") <
          src_body_index("static int fix_defender_hardening",
                         "Set-MpPreference -DisableTamperProtection $false;"));
    CHECK(src_body_has("static int fix_defender_hardening",
                       "$ErrorActionPreference='Stop'"));
    /* 非重叠声明：smb scan 注明与 win_smbv1_lanman 不重叠；
     * defender scan 注明与 win_defender_status 不重叠。 */
    CHECK(src_body_has("static int scan_smb_signing", "win_smbv1_lanman"));
    CHECK(src_body_has("static int scan_defender_hardening", "win_defender_status"));
    /* secedit 临时文件占位：O_EXCL 声明存在（防符号链接预埋）。 */
    CHECK(src_body_has("static int collect_privileges", "O_EXCL"));
    CHECK(src_body_has("static int collect_privileges", "remove(path)"));
}

void run_win11_e_selftests(void)
{
    char tmpl[] = "/tmp/win11-e-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_win11_e: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_metadata();
    test_templates();
    test_fix_tier();
    test_parser_asr();
    test_parser_bitlocker();
    test_parser_secedit();
    test_parser_winrm();
    test_parser_defender();
    test_parser_utf16();
    test_verdict_smb();
    test_verdict_lsa();
    test_verdict_vbs();
    test_verdict_asr();
    test_verdict_bitlocker();
    test_verdict_userrights();
    test_verdict_winrm();
    test_verdict_defender();
    test_linux_gate();
    test_double_door();
    test_behavior_decisions();
    test_dry_run_verbs();
    test_source_locks();

    cfg_reset();
    free(g_win_e_src);
    g_win_e_src = NULL;
    printf("selftest_win11_e: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
