/* selftest_fix20251205c_p01.c — 第三份审查（Devin，2026-12-05）
 * docs/review-v3-devin-2026-12-05.md §P0-1 回归自检：CI 检查项计数断言过期。
 *
 * 背景：CI 曾硬编码精确总数（linux 99 / windows 20 / bsd 10），而注册表
 * 早已长到 118 / 61 / 10——Linux 与 Windows 两条断言在当前树上必然失败，
 * CI 门禁名存实亡。精确总数是脆弱断言：每加一项检查就要同步改 CI，
 * 改漏即红，且总数本身不证明任何一项检查还在。
 *
 * 本组锁定的替代做法（与 .github/workflows/ci.yml、tests/ci-list-checks.sh
 * 同一套语义；关键 id 清单三处须同步，见下）：
 *   (A) 每平台表内 id 唯一（registry_check_unique_ids 已覆盖跨表，此处
 *       再验 registry_platform_all 返回的合并表本身无重复——合并表是
 *       list-checks 实际打印的表）；
 *   (B) 关键 id 集合存在：删/改名任一核心检查即 FAIL（linux 5 个、
 *       windows 4 个、bsd 3 个）；
 *   (C) 数量下限（floor），不是精确总数：linux >= 100、windows >= 50、
 *       bsd >= 10——当前实测 118 / 61 / 10，下限留有余量，新增检查不触
 *       发，整批误删才 FAIL；
 *   (D) 每项字段完备：id/name/group 非空、risk 在 RISK_LOW..RISK_HIGH 内。
 * 总数如需核对是“信息”，不是断言：本组打印每平台实测数；CI 脚本亦然。
 * 若将来有人想恢复精确总数断言，必须先把总数写进单一事实源并由本组
 * 读同一份源比对——不接受在 CI 里再写死一个数字。
 *
 * 关键 id 清单（三处同步）：
 *   tests/selftest_fix20251205c_p01.c（本文件，进程内断言）
 *   tests/ci-list-checks.sh（CLI 端到端断言，CI 直接调用）
 *   .github/workflows/ci.yml（注释中列出清单，不再内嵌数字）
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/core/registry.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

/* 每平台关键 id：删/改名即 FAIL（与 tests/ci-list-checks.sh 同步）。 */
static const char *const LINUX_KEY_IDS[] = {
    "users", "sshd", "firewall", "passwd_policy", "sudoers_hardening",
};
static const char *const WINDOWS_KEY_IDS[] = {
    "win_eventlog_cleared", "win_defender_exclusions",
    "win_uac", "win_firewall_profiles",
};
static const char *const BSD_KEY_IDS[] = {
    "bsd_sysctl", "bsd_cron_persistence", "bsd_sshd_baseline",
};

/* 数量下限（floor）：低于当前实测（118/61/10）但留有余量；新增检查不触发，
 * 整批误删才 FAIL。精确总数不在此断言（见文件头）。 */
static void test_platform_table(const char *plat, int floor,
                                const char *const *key_ids, int nkeys)
{
    int n = 0;
    const struct check_item *all = registry_platform_all(plat, &n);
    printf("selftest_fix20251205c_p01: platform %s count=%d (floor %d)\n",
           plat, n, floor);
    CHECK(all != NULL);
    CHECK(n >= floor);
    if (!all || n <= 0) return;
    /* 字段完备与表内唯一按平台聚合为各一条断言：逐项/逐对 CHECK 会打出
     * 近万行 PASS 日志（linux 119 项的成对比较即 7021 条），无信息量。 */
    int bad_fields = 0, dup = 0;
    for (int i = 0; i < n; i++) {
        if (!all[i].id || !all[i].id[0] || !all[i].name || !all[i].name[0] ||
            !all[i].group || !all[i].group[0] ||
            all[i].risk < RISK_LOW || all[i].risk > RISK_HIGH)
            bad_fields++;
        for (int j = i + 1; j < n; j++)
            if (strcmp(all[i].id, all[j].id) == 0) dup++;
    }
    if (bad_fields) printf("selftest_fix20251205c_p01: platform %s 字段不完备 %d 项\n", plat, bad_fields);
    if (dup) printf("selftest_fix20251205c_p01: platform %s 表内重复 id %d 对\n", plat, dup);
    CHECK(bad_fields == 0);
    CHECK(dup == 0);
    for (int k = 0; k < nkeys; k++) {
        int found = 0;
        for (int i = 0; i < n; i++)
            if (strcmp(all[i].id, key_ids[k]) == 0) { found = 1; break; }
        CHECK(found);
        if (!found)
            printf("FAIL selftest_fix20251205c_p01: platform %s 缺关键 id %s\n",
                   plat, key_ids[k]);
    }
}

int fix20251205c_p01_selftest_failures(void) { return g_fail; }
int fix20251205c_p01_selftest_skips(void) { return g_skip; }

void run_fix20251205c_p01_selftests(void)
{
    /* 跨表唯一性由主组 test_registry_unique() 锁定，此处只验合并表本身；
     * 本组在 Windows 宿主上同样可跑（registry_platform_all 是纯表操作，
     * 无 POSIX 语义），但按现有惯例接在 M1_TEST_SRC（非 MinGW 才编入）；
     * Windows CI 侧由 tests/ci-list-checks.sh（msys2）覆盖同一清单。 */
    test_platform_table("linux", 100, LINUX_KEY_IDS,
                        (int)(sizeof(LINUX_KEY_IDS) / sizeof(LINUX_KEY_IDS[0])));
    test_platform_table("windows", 50, WINDOWS_KEY_IDS,
                        (int)(sizeof(WINDOWS_KEY_IDS) / sizeof(WINDOWS_KEY_IDS[0])));
    test_platform_table("bsd", 10, BSD_KEY_IDS,
                        (int)(sizeof(BSD_KEY_IDS) / sizeof(BSD_KEY_IDS[0])));
    printf("selftest_fix20251205c_p01: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
}
