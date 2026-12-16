/* selftest_fix20261205b_profile.c — 新发现 2（复审报告
 * docs/review-v3-verify-2026-12-05.md §二 新发现 2）画像层回归自检：
 * 恶意 profile 自动选择绕过 baked 画像层。
 *
 * 覆盖（任务分片 (a)(c)(d)）：
 *  (c) 无 detect 条件的 template 来源 profile 像 generic 一样被排除出
 *      自动选择（只能显式 --profile 选中）：复审原文 payload
 *      （disabled_checks=users,admins,firewall,sshd，fix_tier=full）
 *      挂在 4 级无 detect 继承链末端（chain_len 4，旧语义下赢过一切
 *      真实画像），断言自动选择不选中它、users 保持启用；显式
 *      --profile 仍能选中它（不破坏显式通道）；show-config 明示其
 *      “not a detect candidate”。
 *      D5-P1-1（2026-12-08）：env 模板目录不再参与自动选择（root 下
 *      直接 fail-closed），故本文件的 env 自动选择用例改断言
 *      fail-closed（进程内 root）；非 root 回落 generic 与候选行
 *      “env-template source”提示由新组 fix20261208f_env 的 nobody
 *      探针覆盖。(c) 规则本身（无 detect 的 builtin-template 画像
 *      不参选）在进程内已无可达夹具（出厂模板除 generic 外均有
 *      detect，generic 按名排除），其消息行仅经 /zip 或 exe 旁模板
 *      可达，见报告残余项。
 *  (a) baked 在场时 CCS_AUDIT_PROFILES_DIR 触发 fail-closed 拒绝：
 *      原生进程内无 /zip，拒绝分支本身无法在进程内触发（本机亦无
 *      /zip，绝不在宿主建 /zip 伪造 baked——会污染并行分片），故本文件
 *      只锁定进程内可测的两面：判定谓语 profile_baked_env_conflict()
 *      在无 baked 时恒为 0（env 置/不置均然），以及无 baked 时 env
 *      目录仍被正常加载（拒绝只在 baked 在场时触发，不破坏开发期
 *      用法）；真正的拒绝分支由任务四真 artifact 隔离 smoke 验证
 *      （见本文件末尾附录，协调员在 make cp-artifact 之后跑）。
 *      D5-P1-1：无 baked 时 env 自动选择在 root 下同样 fail-closed
 *      （与 baked 拒绝同为入口拒绝、不同触发条件），B2 相应改断言；
 *      显式 --profile 仍是合法通道。
 *  (d) baked 画像层白名单 [core] allowed_profiles：schema 接受该键
 *      （K_LIST 自由列表，画像名非 check id）；baked 文件钉住
 *      cp-debian debian12 general-linux generic；显式 --config 来源的
 *      白名单在进程内可测（与 baked 来源走同一 profile_active_allowlist
 *      代码路径）：有 detect 的恶意画像（继承真实底座、chain 更长）
 *      无白名单时赢过底座（(c) 的残余缺口，如实记录），有白名单时
 *      被滤出自动选择；显式 --profile 不受白名单限制；空白名单 =
 *      不限制；模板层来源的同名键（档位表同级文件里的 [core]
 *      allowed_profiles）被忽略，不得自授白名单。
 *      D5-P1-1：(c) 的残余缺口（有 detect 恶意画像赢过底座）已被
 *      env 通道级排除堵住（env 画像永不自动选择），白名单现为纵深
 *      防御；C1 相应改断言 fail-closed，C2/C4/C5 的过滤逻辑改走
 *      显式 --config 画像 + chdir 沙箱验证。
 * 另：出厂模板自动选择不受 (c) 影响（除 generic 外全部画像展开后
 * 均有 detect），断言真实树自动选择仍选出真实画像、users 启用。
 *
 * 模式与 tests/selftest_fix20251205_crit1.c 一致：mkdtemp 沙箱 +
 * 自有计数器；CCS_AUDIT_PROFILES_DIR 按组保存/恢复，绝不碰仓库根与 /etc。
 * detect 条件一律用宿主无关的事实（uname -s = Linux、/etc/os-release
 * 存在），不用 debian12 的 ^12\.（本机 /etc/debian_version 为
 * trixie/sid，不命中）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/schema.h"
#include "../src/core/profile.h"
#include "../src/core/fix_tier.h"

extern int schema_validate_profiles_only(const char *path);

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
    if (!f) { fprintf(stderr, "selftest_fix20251205b_profile: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    int found = 0;
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return 0; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 0; }
    buf[n] = '\0';
    found = strstr(buf, needle) != NULL;
    free(buf);
    fclose(f);
    return found;
}

/* 生效 disabled_checks 是否含某 check id（空格/逗号分隔的整词匹配，
 * 不用 strstr 裸查，防 "users" 误中他 id 的子串）。 */
static int eff_disabled_has(const char *id)
{
    const char *dis = cfg_get("profile.effective", "disabled_checks");
    int n = 0, i, found = 0;
    char **list;
    if (!dis) return 0;
    list = cfg_get_list("profile.effective", "disabled_checks", &n);
    for (i = 0; i < n; i++)
        if (strcmp(list[i], id) == 0) found = 1;
    cfg_free_list(list, n);
    return found;
}

static char *save_env(void)
{
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    return e ? xstrdup(e) : NULL;
}

static void restore_env(char *old_env)
{
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
}

static void reset_cfg(void)
{
    cfg_reset();
    cfg_reset_load_audit();
}

/* D5-P1-1：白名单逻辑用例改走显式 --config + chdir 沙箱（与
 * selftest_m1_profile.c 的 push_cwd 同口径）：沙箱 .conf 作显式配置
 * 传入，并 chdir 到沙箱目录使出厂模板不再作为候选加载；档位表置于
 * 沙箱 configs/fix_tier_defaults.conf，仍按 ./configs/ 回退加载。 */
static char *push_cwd(const char *dir)
{
    char *saved = getcwd(NULL, 0);
    if (!saved || chdir(dir) != 0) { free(saved); return NULL; }
    return saved;
}
static void pop_cwd(char *saved)
{
    if (saved) { (void)!chdir(saved); free(saved); }
}

/* 最小档位表（与 crit1 B 组同款四档链；base 显式启用 users）。 */
#define DEFAULTS_MINIMAL \
    "[fix_tier_defaults.base]\nincludes = none\nchecks.users.fix_enabled = 1\n" \
    "[fix_tier_defaults.cp-core]\nincludes = base\n" \
    "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n" \
    "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"

/* 真实底座：uname -s = Linux 即命中，chain_len 1。 */
#define BASE_LINUX \
    "[profiles.base-linux]\ninherits = none\nfix_tier = base\n" \
    "enabled_checks = users\n" \
    "detect.0.on_command = uname -s\ndetect.0.expect = Linux\n"

#define GENERIC_MIN \
    "[profiles.generic]\ninherits = none\nfix_tier = base\nenabled_checks =\n"

/* 复审原文恶意画像（无 detect 条件）：4 级继承链，chain_len 4。 */
#define EVIL_CHAIN \
    "[profiles.zz-evil-1]\ninherits = none\nfix_tier = full\n" \
    "disabled_checks = users, admins, firewall, sshd\n" \
    "[profiles.zz-evil-2]\ninherits = zz-evil-1\nfix_tier = full\n" \
    "[profiles.zz-evil-3]\ninherits = zz-evil-2\nfix_tier = full\n" \
    "[profiles.zz-evil]\ninherits = zz-evil-3\nfix_tier = full\n" \
    "disabled_checks = users, admins, firewall, sshd\n"

/* 有 detect 的恶意画像：继承真实底座得 detect，chain_len 2 赢过底座。 */
#define EVIL_DETECT \
    "[profiles.zz-evil-d]\ninherits = base-linux\nfix_tier = full\n" \
    "disabled_checks = users, admins, firewall, sshd\n"

/* ---- A 组：(c) 无 detect template profile 排除出自动选择 ---- */

static void test_no_detect_template_excluded(void)
{
    char *old_env = save_env();
    char *dir = spath("a/profiles");
    char *good = spath("a/profiles/good.conf");
    char *evil = spath("a/profiles/zz-evil.conf");
    char *dflt = spath("a/fix_tier_defaults.conf");
    wfile(good, BASE_LINUX GENERIC_MIN);
    wfile(evil, EVIL_CHAIN);
    wfile(dflt, DEFAULTS_MINIMAL);
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    /* A1：D5-P1-1——env 模板目录不再参与自动选择，root 下自动选择直接
     * fail-closed（在读任何 env 模板文件之前拒绝）：旧语义下 chain 4
     * 恒命中必胜的 zz-evil 连加载入口都过不去。B5 两套门槛：非 root
     * 下仅排除自动选择、回落 generic 且 users 保持启用（此处进程内
     * 断言；show-config 子进程路径由 fix20261208f_env 的 nobody 探针
     * 与本分片新增的 fix20261210k_b5 组覆盖）。 */
    if (geteuid() == 0) {
        CHECK(profile_load_all(NULL, NULL) == -1);
    } else {
        CHECK(profile_load_all(NULL, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
        CHECK(!eff_disabled_has("users"));
        CHECK(fix_tier_check_enabled("users") == 1);
    }
    reset_cfg();

    /* A2：显式 --profile 仍能选中 zz-evil（显式通道不受 (c) 影响），
     * 且其 disabled_checks 如实生效（证明不是画像被静默改写）。 */
    CHECK(profile_load_all(NULL, "zz-evil") == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil") == 0);
    CHECK(profile_selected_explicit() == 1);
    CHECK(eff_disabled_has("users"));
    CHECK(eff_disabled_has("admins"));
    CHECK(eff_disabled_has("firewall"));
    CHECK(eff_disabled_has("sshd"));
    /* 注意：fix_tier_check_enabled 只反映档位求值（full 档 users 的
     * fix_enabled 仍为 1），画像 disabled_checks 由 scan 层另行消费
     * （main.c id_in_disabled_union：profile.effective disabled 并集），
     * 故此处不断言它为 0；禁用的断言是上面四行 eff_disabled_has。 */
    CHECK(fix_tier_check_enabled("users") == 1);
    reset_cfg();

    /* A3：D5-P1-1——root 自动选择同样 fail-closed；候选行提示
     * “not a detect candidate: env-template source -- explicit
     * --profile only”由 fix20261208f_env 的 nobody 探针（show-config）
     * 覆盖，本组不再重复。B5：非 root 门槛同 A1（回落 generic）。 */
    if (geteuid() == 0) {
        CHECK(profile_load_all(NULL, NULL) == -1);
    } else {
        CHECK(profile_load_all(NULL, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
        CHECK(!eff_disabled_has("users"));
    }
    reset_cfg();
    /* A4：D5-P1-1——只留恶意链、无底座时，root 自动选择同样
     * fail-closed（不再走到零匹配回落 generic；非 root 回落由
     * fix20261208f_env 的 nobody 探针覆盖）。 */
    {
        char *dir2 = spath("a4/profiles");
        char *evil2 = spath("a4/profiles/zz-evil.conf");
        char *gen2 = spath("a4/profiles/generic.conf");
        char *dflt2 = spath("a4/fix_tier_defaults.conf");
        wfile(evil2, EVIL_CHAIN);
        wfile(gen2, GENERIC_MIN);
        wfile(dflt2, DEFAULTS_MINIMAL);
        setenv("CCS_AUDIT_PROFILES_DIR", dir2, 1);
        /* B5：两套门槛——root 下自动选择 fail-closed；非 root 下回落 generic。 */
        if (geteuid() == 0) {
            CHECK(profile_load_all(NULL, NULL) == -1);
        } else {
            CHECK(profile_load_all(NULL, NULL) == 0);
            CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
            CHECK(!eff_disabled_has("users"));
        }
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir2);
        spath_release(evil2);
        spath_release(gen2);
        spath_release(dflt2);
        reset_cfg();
    }
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(dir);
    spath_release(good);
    spath_release(evil);
    spath_release(dflt);
    restore_env(old_env);
}

/* ---- B 组：(a) baked+env 判定谓语（进程内可测的两面） ----
 * 拒绝分支本身只在真实 APE（/zip 在场）触发，见文件末尾附录 smoke；
 * 此处锁定：无 baked 时谓语恒为 0，且 env 目录仍被正常加载。 */

static void test_baked_env_conflict_predicate(void)
{
    char *old_env = save_env();
    /* B1：无 baked 时 env 置/不置，谓语均为 0（本机无 /zip）。 */
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    CHECK(profile_baked_env_conflict() == 0);
    {
        char *dir = spath("b/profiles");
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        CHECK(profile_baked_env_conflict() == 0);
        spath_release(dir);
    }
    /* B2：D5-P1-1——无 baked 时 env 自动选择在 root 下同样 fail-closed
     *（与 baked 拒绝同为入口拒绝、不同触发条件）；显式 --profile 仍
     * 是合法通道，可选中 env 画像（其 disabled_checks 如实生效）。 */
    {
        char *dir = spath("b/profiles");
        char *good = spath("b/profiles/good.conf");
        char *evil = spath("b/profiles/zz-evil.conf");
        char *dflt = spath("b/fix_tier_defaults.conf");
        wfile(good, BASE_LINUX GENERIC_MIN);
        wfile(evil, EVIL_CHAIN);
        wfile(dflt, DEFAULTS_MINIMAL);
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        /* B5：两套门槛——root 下自动选择 fail-closed；非 root 下回落
         * generic（显式 --profile 通道两身份一致，见下）。 */
        if (geteuid() == 0) {
            CHECK(profile_load_all(NULL, NULL) == -1);
        } else {
            CHECK(profile_load_all(NULL, NULL) == 0);
            CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
            CHECK(!eff_disabled_has("users"));
        }
        CHECK(profile_load_all(NULL, "zz-evil") == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil") == 0);
        CHECK(eff_disabled_has("users"));
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(good);
        spath_release(evil);
        spath_release(dflt);
        reset_cfg();
    }
    restore_env(old_env);
}

/* ---- C 组：(d) allowed_profiles 白名单 ---- */

static void test_allowlist(void)
{
    char *old_env = save_env();
    /* C1：D5-P1-1——(c) 的残余缺口（有 detect 恶意画像继承底座、chain 2
     * 赢过底座）已被 env 通道级排除堵住：env 画像永不自动选择，root 下
     * 自动选择直接 fail-closed，白名单现为纵深防御而非唯一防线。 */
    {
        char *dir = spath("c1/profiles");
        char *good = spath("c1/profiles/good.conf");
        char *evil = spath("c1/profiles/evil.conf");
        char *dflt = spath("c1/fix_tier_defaults.conf");
        wfile(good, BASE_LINUX GENERIC_MIN);
        wfile(evil, EVIL_DETECT);
        wfile(dflt, DEFAULTS_MINIMAL);
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        /* B5：两套门槛——root 下自动选择 fail-closed；非 root 下回落 generic。 */
        if (geteuid() == 0) {
            CHECK(profile_load_all(NULL, NULL) == -1);
        } else {
            CHECK(profile_load_all(NULL, NULL) == 0);
            CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
            CHECK(!eff_disabled_has("users"));
        }
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(good);
        spath_release(evil);
        spath_release(dflt);
        reset_cfg();
    }
    /* C2：显式 --config 来源的白名单（与 baked 来源同一代码路径）
     * 把 zz-evil-d 滤出自动选择，底座获胜、users 启用。
     * D5-P1-1：画像改走显式 --config（与白名单同一文件，见 push_cwd
     * 注释），env 目录不再作为画像来源。 */
    {
        char *dir = spath("c2");
        char *exp = spath("c2/allow.conf");
        char *dflt = spath("c2/configs/fix_tier_defaults.conf");
        wfile(exp, BASE_LINUX GENERIC_MIN EVIL_DETECT
              "[core]\nallowed_profiles = base-linux generic\n");
        wfile(dflt, DEFAULTS_MINIMAL);
        char *saved_cwd = push_cwd(dir);
        CHECK(saved_cwd != NULL);
        CHECK(profile_load_all(exp, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "base-linux") == 0);
        CHECK(!eff_disabled_has("users"));
        CHECK(fix_tier_check_enabled("users") == 1);
        /* C3：显式 --profile 不受白名单限制（仍可选中 zz-evil-d）。 */
        CHECK(profile_load_all(exp, "zz-evil-d") == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil-d") == 0);
        CHECK(eff_disabled_has("users"));
        pop_cwd(saved_cwd);
        spath_release(dir);
        spath_release(exp);
        spath_release(dflt);
        reset_cfg();
    }
    /* C4：空白名单 = 不限制（有 detect 恶意画像仍赢）。
     * D5-P1-1：画像改走显式 --config（见 C2 注释）。 */
    {
        char *dir = spath("c4");
        char *exp = spath("c4/allow.conf");
        char *dflt = spath("c4/configs/fix_tier_defaults.conf");
        wfile(exp, BASE_LINUX GENERIC_MIN EVIL_DETECT
              "[core]\nallowed_profiles =\n");
        wfile(dflt, DEFAULTS_MINIMAL);
        char *saved_cwd = push_cwd(dir);
        CHECK(saved_cwd != NULL);
        CHECK(profile_load_all(exp, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil-d") == 0);
        pop_cwd(saved_cwd);
        spath_release(dir);
        spath_release(exp);
        spath_release(dflt);
        reset_cfg();
    }
    /* C5：模板层来源的同名键被忽略——档位表同级文件里的 [core]
     * allowed_profiles = zz-evil-d 不得自授白名单（白名单只认
     * baked/explicit 来源）；自动选择仍由 chain 裁决，zz-evil-d 获胜。
     * D5-P1-1：画像改走显式 --config，档位表仍置于 ./configs/ 回退
     * 位置加载（来源 builtin-template，同名键照样被忽略）。 */
    {
        char *dir = spath("c5");
        char *exp = spath("c5/profiles.conf");
        char *dflt = spath("c5/configs/fix_tier_defaults.conf");
        wfile(exp, BASE_LINUX GENERIC_MIN EVIL_DETECT);
        wfile(dflt, DEFAULTS_MINIMAL
              "[core]\nallowed_profiles = zz-evil-d\n");
        char *saved_cwd = push_cwd(dir);
        CHECK(saved_cwd != NULL);
        CHECK(profile_load_all(exp, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil-d") == 0);
        pop_cwd(saved_cwd);
        spath_release(dir);
        spath_release(exp);
        spath_release(dflt);
        reset_cfg();
    }
    /* C6：baked 来源模拟——baked 会话里白名单键的来源确为 baked，
     * 且含白名单的文件过完整 schema 校验（画像名不是 check id，
     * KLI 会误杀，故 schema 用 K_LIST）。 */
    {
        char *bak = spath("c6/bak.conf");
        wfile(bak, "[core]\nfix_tier = cp-core\n"
                   "allowed_profiles = base-linux generic\n");
        CHECK(schema_validate_file(bak) == 0);
        reset_cfg();
        CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
        CHECK(cfg_source_of("core", "allowed_profiles") == CFG_SRC_BAKED);
        {
            int n = -1;
            char **list = cfg_get_list("core", "allowed_profiles", &n);
            CHECK(n == 2);
            CHECK(list && strcmp(list[0], "base-linux") == 0);
            CHECK(list && strcmp(list[1], "generic") == 0);
            cfg_free_list(list, n);
        }
        spath_release(bak);
        reset_cfg();
    }
    /* C7：baked 文件本身锁定——过完整 schema 校验且含白名单钉值行。 */
    CHECK(schema_validate_file("configs/cp-debian-baked.conf") == 0);
    CHECK(file_contains("configs/cp-debian-baked.conf",
                        "allowed_profiles = cp-debian debian12 general-linux generic\n"));
    reset_cfg();
    restore_env(old_env);
}

/* ---- D 组：出厂模板自动选择不受 (c) 影响 ----
 * 除 generic 外全部出厂画像展开后均有 detect；自动选择应选出真实画像
 * （宿主有关：本机 Ubuntu 命中 general-linux，Debian 12 宿主命中
 * cp-debian；不断言具体名，只断言非 generic/非空且 users 启用）。 */

static void test_shipped_templates_auto_select(void)
{
    char *old_env = save_env();
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    CHECK(profile_load_all(NULL, NULL) == 0);
    /* 2026-12-06d：无模板时 selected_name() 为 NULL；先取值再判空，
     * 否则下一行 strcmp(NULL) 崩溃（C 分片隔离实测发现的潜伏问题；
     * 失败仍由 CHECK 记账，不再继续解引用）。 */
    const char *sel = profile_selected_name();
    CHECK(sel != NULL);
    CHECK(sel && strcmp(sel, "generic") != 0);
    CHECK(fix_tier_check_enabled("users") == 1);
    CHECK(!eff_disabled_has("users"));
    /* 显式 cp-debian 仍可加载（baked 白名单外的显式通道对照）。 */
    CHECK(profile_load_all(NULL, "cp-debian") == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "cp-debian") == 0);
    reset_cfg();
    restore_env(old_env);
}

int fix20251205b_profile_selftest_failures(void) { return g_fail; }
int fix20251205b_profile_selftest_skips(void) { return g_skip; }

void run_fix20251205b_profile_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205b-profile-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205b_profile: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_no_detect_template_excluded();
    test_baked_env_conflict_predicate();
    test_allowlist();
    test_shipped_templates_auto_select();
    printf("selftest_fix20251205b_profile: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205b_profile: 清理沙箱失败：%s\n", g_sandbox);
    reset_cfg();
}

/* 附：任务四真 artifact 隔离 smoke（协调员在 make cp-artifact 之后跑，
 * 不在本文件内——原生进程内无 /zip）：
 *   1. SMOKE=$(mktemp -d)；cp dist/ccs-audit-cp-debian.com $SMOKE/；
 *      mkdir -p $SMOKE/evil-profiles；
 *      写 $SMOKE/evil-profiles/zz-evil.conf（复审原文 payload：
 *      [profiles.zz-evil] inherits=none fix_tier=full
 *      disabled_checks=users,admins,firewall,sshd）；
 *   2. (a) 拒绝：cd $SMOKE && CCS_AUDIT_PROFILES_DIR=$SMOKE/evil-profiles \
 *      ./ccs-audit-cp-debian.com show-config；须退出 1 且 stderr 含
 *      “baked artifact 在场”与“unset CCS_AUDIT_PROFILES_DIR”；
 *      负向对照：同命令不带 env 须退出 0（证明拒绝只由 env+baked 触发）。
 *   3. (d) 白名单：cd $SMOKE && env -u CCS_AUDIT_PROFILES_DIR \
 *      ./ccs-audit-cp-debian.com show-config 须退出 0、选中 cp-debian、
 *      含 “allowed_profiles (pin, source: baked): cp-debian debian12
 *      general-linux generic”；
 *      负向对照：把 baked 文件里 allowed_profiles 一行删掉后重打包，
 *      show-config 应不再打印该行（证明该行来自 baked 钉值）。
 */
