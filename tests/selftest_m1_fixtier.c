/* selftest_m1_fixtier.c — M1 fix_tier 预求值自检。
 * 模式与 tests/selftest_linux2.c 一致：mkdtemp 沙箱 + cfg_load 写沙箱
 * config，不依赖 profile 加载器；全部文件操作只发生在沙箱内。
 * 隔离：每次 load_and_eval 先 cfg_reset 再 cfg_load，各组互不干扰
 *（B 组“缺省 base”不再依赖进入时 [core] fix_tier 不存在）。
 *
 * 用例：
 *  A 纯函数 + 未求值查询；
 *  B 无显式档位时缺省 base（runner 入口先 cfg_reset，保证进入时
 *     [core] fix_tier 不存在；若仍存在则记 SKIP，不算 FAIL）；
 *  C 四档闭包：某项只在 full 声明为 1 时，base/cp-core/cp-aggressive
 *     下 fix_enabled=0、full 下为 1；
 *  D includes 链破坏被拒绝（有效链 + 显式违反包含；includes=none
 *     改链；失败后无半份写入）；
 *  E fix_tier_override=audit-only 在任何档位下都是 0；
 *  F override=cp-aggressive 时 cp-core 下 0、cp-aggressive/full 下 1；
 *  G 未声明项缺省 base、fix_enabled=0、来源 builtin-template
 *     （fail-closed，D4-P1-6；另含 Windows/BSD 项，覆盖三表并集）；
 *  H 幂等：重复求值结果一致；
 *  I 校验失败：非法档位值 / 非 0/1 值 / 非法 override 值 / 非法
 *     includes 值（以上四种脏数据都可被后一 config 同键覆写清洗，
 *     故排在未知 id 用例之前）；
 *  J 未知 check id 出现在 override 段里被拒绝；
 *  K 未知 check id 出现在 defaults 表里被拒绝（D4-P1-6：与 override
 *     段同口径硬拒绝；旧“警告跳过”语义已废弃——出厂表的前瞻 id 均
 *     已在注册表落地，拼写错误必须 loud fail）。
 *  L 出厂档位表改名对齐（M3-C）：apparmor_status / aide_integrity 已在
 *     注册表，cp-core 下禁用、full 下开放、归属 full，旧名已不在表中，
 *     四档严格包含未被破坏；另断言普通项（users/sshd）经出厂表显式
 *     声明在 base 档即启用（D4-P1-6 显式声明覆盖）。
 * 隔离：每次 load_and_eval 先 cfg_reset，各组互不干扰，J/K 顺序不限；
 * 唯一例外是 D 组 (c) 的“失败后旧值保留”断言，用 load_and_eval_keep
 * 不清表加载。接线时本函数仍排在 run_selftests 末尾（见 run_selftests 注释）。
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
#include "../src/core/fix_tier.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m1_fixtier: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 写沙箱 config、cfg_load、fix_tier_evaluate；cfg_load 失败返回 -2。
 * 每次加载前先 cfg_reset（config 子模块已提供），各组互不干扰：
 * 脏数据、未知 id 条目、[core] fix_tier 都不会残留到下一组。 */
static int load_and_eval_reset(const char *content, int reset)
{
    char *p = spath("t.conf");
    int rc;
    wfile(p, content);
    if (reset) cfg_reset();
    rc = cfg_load(p);
    spath_release(p);
    if (rc != 0) return -2;
    return fix_tier_evaluate();
}
static int load_and_eval(const char *content)
{
    return load_and_eval_reset(content, 1);
}
/* 同上但不清 cfg 表：仅 D 组 (c) 用——失败求值后上一次成功求值写回的
 * [checks.<id>] 条目须原样保留，reset 会清掉它们。 */
static int load_and_eval_keep(const char *content)
{
    return load_and_eval_reset(content, 0);
}

/* 四档 includes 默认链（每份测试 config 都显式写全，避免受先前
 * 用例残留的 includes 键影响）。 */
#define INCLUDES_DEFAULT \
    "[fix_tier_defaults.base]\nincludes = none\n\n" \
    "[fix_tier_defaults.cp-core]\nincludes = base\n\n" \
    "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n\n" \
    "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"

/* A：纯函数 + 未求值查询。 */
static void test_pure_and_unevaluated(void)
{
    CHECK(fix_tier_parse("base") == 0);
    CHECK(fix_tier_parse("cp-core") == 1);
    CHECK(fix_tier_parse("cp-aggressive") == 2);
    CHECK(fix_tier_parse("full") == 3);
    CHECK(fix_tier_parse("audit-only") == -1);
    CHECK(fix_tier_parse("banana") == -1);
    CHECK(fix_tier_parse("") == -1);
    CHECK(fix_tier_parse(NULL) == -1);
    CHECK(fix_tier_parse("BASE") == -1);
    CHECK(fix_tier_name(0) != NULL && strcmp(fix_tier_name(0), "base") == 0);
    CHECK(fix_tier_name(1) != NULL && strcmp(fix_tier_name(1), "cp-core") == 0);
    CHECK(fix_tier_name(2) != NULL && strcmp(fix_tier_name(2), "cp-aggressive") == 0);
    CHECK(fix_tier_name(3) != NULL && strcmp(fix_tier_name(3), "full") == 0);
    CHECK(fix_tier_name(-1) == NULL);
    CHECK(fix_tier_name(4) == NULL);
    CHECK(fix_tier_includes_ok(3, 0) == 1);
    CHECK(fix_tier_includes_ok(1, 2) == 0);
    CHECK(fix_tier_includes_ok(2, 2) == 1);
    CHECK(fix_tier_includes_ok(0, 0) == 1);
    CHECK(fix_tier_includes_ok(4, 0) == 0);
    CHECK(fix_tier_includes_ok(1, -1) == 0);
    /* 尚未求值：查询一律 -1。 */
    CHECK(fix_tier_check_enabled("users") == -1);
    CHECK(fix_tier_check_tier("users") == -1);
    CHECK(fix_tier_check_enabled(NULL) == -1);
    CHECK(fix_tier_check_tier(NULL) == -1);
    CHECK(fix_tier_check_enabled("no_such_check_xyz") == -1);
    CHECK(fix_tier_check_tier("no_such_check_xyz") == -1);
}

/* B：无显式档位时缺省 base。firewall 只在 full 声明为 1 → base 下为 0、
 * 归属 full；未声明的 users 缺省 base、fix_enabled=0（fail-closed，D4-P1-6）。 */
static void test_default_tier(void)
{
    const char *cfg =
        "[fix_tier_defaults.base]\nincludes = none\n\n"
        "[fix_tier_defaults.cp-core]\nincludes = base\n\n"
        "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n\n"
        "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
        "checks.firewall.fix_enabled = 1\n";
    if (cfg_get("core", "fix_tier") != NULL) {
        SKIP("[core] fix_tier 已被先前用例组写入，缺省 base 无法在进程内复测");
        return;
    }
    CHECK(load_and_eval(cfg) == 0);
    CHECK(fix_tier_check_enabled("firewall") == 0);
    CHECK(fix_tier_check_tier("firewall") == 3);
    CHECK(fix_tier_check_enabled("users") == 0);
    CHECK(fix_tier_check_tier("users") == 0);
}

/* C：四档闭包。firewall 只在 full 声明为 1。 */
static void test_closure(void)
{
    static const char *const tiers[4] = {
        "base", "cp-core", "cp-aggressive", "full"
    };
    int i;
    for (i = 0; i < 4; i++) {
        /* INCLUDES_DEFAULT 末尾已是 [fix_tier_defaults.full] 段，
         * 直接追加键即落入该段。 */
        char *cfg = str_fmt("[core]\nfix_tier = %s\n\n" INCLUDES_DEFAULT
                            "checks.firewall.fix_enabled = 1\n",
                            tiers[i]);
        CHECK(load_and_eval(cfg) == 0);
        free(cfg);
        if (i < 3) {
            CHECK(fix_tier_check_enabled("firewall") == 0);
        } else {
            CHECK(fix_tier_check_enabled("firewall") == 1);
        }
        CHECK(fix_tier_check_tier("firewall") == 3);
    }
    /* 归属档位是项的固有属性（opening tier）：hosts 在 base=0、full=1，
     * 在 cp-core 下 enabled=0 但归属仍为 full（不是 base）。 */
    {
        char *cfg = str_fmt("[core]\nfix_tier = cp-core\n\n" INCLUDES_DEFAULT
                            "[fix_tier_defaults.base]\nincludes = none\n"
                            "checks.hosts.fix_enabled = 0\n\n"
                            "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
                            "checks.hosts.fix_enabled = 1\n");
        CHECK(load_and_eval(cfg) == 0);
        free(cfg);
        CHECK(fix_tier_check_enabled("hosts") == 0);
        CHECK(fix_tier_check_tier("hosts") == 3);
        cfg = str_fmt("[core]\nfix_tier = full\n\n" INCLUDES_DEFAULT
                      "[fix_tier_defaults.base]\nincludes = none\n"
                      "checks.hosts.fix_enabled = 0\n\n"
                      "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
                      "checks.hosts.fix_enabled = 1\n");
        CHECK(load_and_eval(cfg) == 0);
        free(cfg);
        CHECK(fix_tier_check_enabled("hosts") == 1);
        CHECK(fix_tier_check_tier("hosts") == 3);
    }
}

/* D：includes 链破坏被拒绝；失败后无半份写入。 */
static void test_includes_break(void)
{
    /* (a) 有效链、显式违反包含：base users=1、cp-core users=0。 */
    const char *bad_closure =
        "[core]\nfix_tier = cp-core\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[fix_tier_defaults.cp-core]\nincludes = base\n"
        "checks.users.fix_enabled = 0\n";
    /* (b) cp-core.includes 改为 none，链本身断裂。 */
    const char *bad_chain =
        "[core]\nfix_tier = cp-core\n\n"
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[fix_tier_defaults.cp-core]\nincludes = none\n"
        "checks.users.fix_enabled = 0\n\n"
        "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n\n"
        "[fix_tier_defaults.full]\nincludes = cp-aggressive\n";
    /* (c) 先一次成功求值，再失败求值：结果不得被半份改写。 */
    const char *good =
        "[core]\nfix_tier = cp-core\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n";
    const char *before;
    CHECK(load_and_eval(bad_closure) == -1);
    CHECK(load_and_eval(bad_chain) == -1);
    CHECK(load_and_eval(good) == 0);
    CHECK(fix_tier_check_enabled("users") == 1);
    before = cfg_get("checks.users", "fix_enabled");
    CHECK(before != NULL && strcmp(before, "1") == 0);
    /* 失败求值不得半份改写：用 _keep 加载（不清表），上一次成功求值
     * 写回的 [checks.users] 条目须原样保留。 */
    CHECK(load_and_eval_keep(bad_closure) == -1);
    CHECK(fix_tier_check_enabled("users") == -1); /* 求值状态已失效 */
    before = cfg_get("checks.users", "fix_enabled");
    CHECK(before != NULL && strcmp(before, "1") == 0); /* 旧值原样保留 */
}

/* E：override=audit-only 在任何档位下都是 0、归属 -2。 */
static void test_audit_only(void)
{
    static const char *const tiers[2] = { "base", "full" };
    int i;
    for (i = 0; i < 2; i++) {
        char *cfg = str_fmt("[core]\nfix_tier = %s\n\n" INCLUDES_DEFAULT
                            "[checks.sshd]\nfix_tier_override = audit-only\n",
                            tiers[i]);
        CHECK(load_and_eval(cfg) == 0);
        free(cfg);
        CHECK(fix_tier_check_enabled("sshd") == 0);
        CHECK(fix_tier_check_tier("sshd") == FIX_TIER_AUDIT_ONLY);
    }
}

/* F：override=cp-aggressive 时 cp-core 下 0、cp-aggressive/full 下 1。 */
static void test_override_tier(void)
{
    static const char *const tiers[3] = { "cp-core", "cp-aggressive", "full" };
    static const int want[3] = { 0, 1, 1 };
    int i;
    for (i = 0; i < 3; i++) {
        char *cfg = str_fmt("[core]\nfix_tier = %s\n\n" INCLUDES_DEFAULT
                            "[checks.passwd_policy]\n"
                            "fix_tier_override = cp-aggressive\n",
                            tiers[i]);
        CHECK(load_and_eval(cfg) == 0);
        free(cfg);
        CHECK(fix_tier_check_enabled("passwd_policy") == want[i]);
        CHECK(fix_tier_check_tier("passwd_policy") == 2);
    }
}

/* G：未声明项缺省 base、fix_enabled=0、来源 builtin-template
 *（fail-closed，D4-P1-6）。sysctl（Linux）/ win_password_policy
 *（Windows）/ bsd_login_conf（BSD）在本组任何 config 里都未声明过。 */
static void test_undeclared_default(void)
{
    static const char *const ids[3] = {
        "sysctl", "win_password_policy", "bsd_login_conf"
    };
    int rc, i;
    const char *cfg =
        "[core]\nfix_tier = cp-core\n\n" INCLUDES_DEFAULT;
    rc = load_and_eval(cfg);
    CHECK(rc == 0);
    if (rc != 0) return;
    for (i = 0; i < 3; i++) {
        char *sec = str_fmt("checks.%s", ids[i]);
        const char *src;
        CHECK(fix_tier_check_enabled(ids[i]) == 0);
        CHECK(fix_tier_check_tier(ids[i]) == 0);
        src = cfg_get(sec, "fix_tier_source");
        CHECK(src != NULL && strcmp(src, "builtin-template") == 0);
        free(sec);
    }
}

/* H：幂等。 */
static void test_idempotent(void)
{
    const char *cfg =
        "[core]\nfix_tier = full\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[checks.sshd]\nfix_tier_override = audit-only\n";
    char *u_en1, *u_tier1, *s_en1, *s_tier1;
    const char *v;
    CHECK(load_and_eval(cfg) == 0);
    v = cfg_get("checks.users", "fix_enabled");
    u_en1 = v ? xstrdup(v) : NULL;
    v = cfg_get("checks.users", "fix_tier");
    u_tier1 = v ? xstrdup(v) : NULL;
    v = cfg_get("checks.sshd", "fix_enabled");
    s_en1 = v ? xstrdup(v) : NULL;
    v = cfg_get("checks.sshd", "fix_tier");
    s_tier1 = v ? xstrdup(v) : NULL;
    CHECK(u_en1 && s_en1 && u_tier1 && s_tier1);
    CHECK(load_and_eval(cfg) == 0);
    v = cfg_get("checks.users", "fix_enabled");
    CHECK(v != NULL && u_en1 != NULL && strcmp(v, u_en1) == 0);
    v = cfg_get("checks.users", "fix_tier");
    CHECK(v != NULL && u_tier1 != NULL && strcmp(v, u_tier1) == 0);
    v = cfg_get("checks.sshd", "fix_enabled");
    CHECK(v != NULL && s_en1 != NULL && strcmp(v, s_en1) == 0);
    v = cfg_get("checks.sshd", "fix_tier");
    CHECK(v != NULL && s_tier1 != NULL && strcmp(v, s_tier1) == 0);
    CHECK(fix_tier_check_enabled("users") == 1);
    CHECK(fix_tier_check_enabled("sshd") == 0);
    free(u_en1); free(u_tier1); free(s_en1); free(s_tier1);
}

/* I：校验失败（四种脏数据；每份 config 都先写清洁基线再追加脏行，
 * 同键后行覆写先行，保证每次失败只由当次脏数据触发）。 */
static void test_validation_errors(void)
{
    const char *clean =
        "[core]\nfix_tier = base\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[checks.sshd]\nfix_tier_override = base\n";
    char *cfg;
    /* (a) 非法档位值。 */
    cfg = str_fmt("%s\n[core]\nfix_tier = banana\n", clean);
    /* deep11 A：[core] 钉值键同文件重复在加载层拒绝（-2），
     * 不再等求值层报非法档位（-1）；两者均为拒绝。 */
    CHECK(load_and_eval(cfg) != 0);
    free(cfg);
    /* (b) 非 0/1 的 fix_enabled 值。 */
    cfg = str_fmt("%s\n[fix_tier_defaults.base]\nincludes = none\n"
                  "checks.users.fix_enabled = 2\n", clean);
    CHECK(load_and_eval(cfg) == -1);
    free(cfg);
    /* (c) 非法 override 值。 */
    cfg = str_fmt("%s\n[checks.sshd]\nfix_tier_override = banana\n", clean);
    CHECK(load_and_eval(cfg) == -1);
    free(cfg);
    /* (d) 非法 includes 值。 */
    cfg = str_fmt("%s\n[fix_tier_defaults.cp-core]\nincludes = banana\n", clean);
    CHECK(load_and_eval(cfg) == -1);
    free(cfg);
}

/* J：未知 check id 出现在 override 段里被拒绝。 */
static void test_unknown_override(void)
{
    const char *cfg =
        "[core]\nfix_tier = base\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[checks.sshd]\nfix_tier_override = base\n\n"
        "[checks.bogus_check_xyz]\nfix_tier_override = base\n";
    CHECK(load_and_eval(cfg) == -1);
}

/* K：未知 check id 出现在 defaults 表里被拒绝（D4-P1-6：与 override
 * 段未知 id 同口径硬拒绝）；求值失败后无半份写入。 */
static void test_unknown_defaults(void)
{
    const char *cfg =
        "[core]\nfix_tier = base\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
        "checks.no_such_check_xyz.fix_enabled = 1\n\n"
        "[checks.sshd]\nfix_tier_override = base\n";
    CHECK(load_and_eval(cfg) == -1);
}

/* L：出厂档位表改名对齐（M3-C）：apparmor_status / aide_integrity 已在
 * 注册表，cp-core 下禁用、full 下开放、归属 full；旧名 apparmor / aide
 * 已不在表中（查询 -1）；Windows 前向 id 仍只警告跳过，求值成功。 */
static void test_real_defaults_renamed_ids(void)
{
    const char *path = getenv("CCS_AUDIT_FIX_TIER_DEFAULTS");
    if (!path || !*path) path = "configs/fix_tier_defaults.conf";
    cfg_reset();
    CHECK(cfg_load(path) == 0);
    cfg_set_sourced("core", "fix_tier", "cp-core", CFG_SRC_CLI);
    CHECK(fix_tier_evaluate() == 0);
    CHECK(fix_tier_check_enabled("apparmor_status") == 0);
    CHECK(fix_tier_check_tier("apparmor_status") == 3);
    CHECK(fix_tier_check_enabled("aide_integrity") == 0);
    CHECK(fix_tier_check_tier("aide_integrity") == 3);
    CHECK(fix_tier_check_enabled("apparmor") == -1);
    CHECK(fix_tier_check_enabled("aide") == -1);
    /* lsass_ppl 已由全补 D 片在注册表落地（checks_win_e.c），不再是
     * 前瞻声明：cp-core 档下档位表 base 声明生效，fix_enabled=0。 */
    CHECK(fix_tier_check_enabled("lsass_ppl") == 0);
    /* D4-P1-6：普通项经出厂表显式声明，cp-core 档即启用（旧“未声明即
     * 启用”现为显式 base=1，行为不变；归属 base）。 */
    CHECK(fix_tier_check_enabled("users") == 1);
    CHECK(fix_tier_check_enabled("sshd") == 1);
    CHECK(fix_tier_check_tier("users") == 0);
    CHECK(fix_tier_check_tier("sshd") == 0);
    cfg_set_sourced("core", "fix_tier", "full", CFG_SRC_CLI);
    CHECK(fix_tier_evaluate() == 0);
    CHECK(fix_tier_check_enabled("apparmor_status") == 1);
    CHECK(fix_tier_check_enabled("aide_integrity") == 1);
    /* 严格包含未被破坏：base 仍全禁，cp-aggressive 只开 services_strict /
     * system_hardening，full 全开。 */
    cfg_set_sourced("core", "fix_tier", "base", CFG_SRC_CLI);
    CHECK(fix_tier_evaluate() == 0);
    CHECK(fix_tier_check_enabled("apparmor_status") == 0);
    CHECK(fix_tier_check_enabled("aide_integrity") == 0);
    CHECK(fix_tier_check_enabled("services_strict") == 0);
    CHECK(fix_tier_check_enabled("system_hardening") == 0);
    cfg_set_sourced("core", "fix_tier", "cp-aggressive", CFG_SRC_CLI);
    CHECK(fix_tier_evaluate() == 0);
    CHECK(fix_tier_check_enabled("apparmor_status") == 0);
    CHECK(fix_tier_check_enabled("services_strict") == 1);
    CHECK(fix_tier_check_enabled("system_hardening") == 1);
    cfg_reset();
}

int m1_fixtier_selftest_failures(void) { return g_fail; }
int m1_fixtier_selftest_skips(void) { return g_skip; }

void run_m1_fixtier_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest-m1ft-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m1_fixtier: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    /* 先清全局 cfg 表：接在本组之前的 M1 组可能留下了 [core] fix_tier，
     * B 组“缺省 base”要求进入时该键不存在。 */
    cfg_reset();

    test_pure_and_unevaluated();
    test_default_tier();
    test_closure();
    test_includes_break();
    test_audit_only();
    test_override_tier();
    test_undeclared_default();
    test_idempotent();
    test_validation_errors();
    test_unknown_override();
    test_unknown_defaults();
    test_real_defaults_renamed_ids();

    printf("selftest_m1_fixtier: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    if (g_skip) printf("，%d SKIP", g_skip);
    printf("\n");
    rm_rf(g_sandbox);
}
