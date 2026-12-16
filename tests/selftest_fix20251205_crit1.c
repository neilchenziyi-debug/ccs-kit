/* selftest_fix20251205_crit1.c — Critical-1 对抗性回归自检
 * （审查报告 docs/review-v3-deep-2026-12-05.md §二 Critical-1、§五 1-5）。
 *
 * 覆盖：模板目录加载前 profiles-only 强制校验（fail-closed）、
 * 生效重放守卫（模板层全局条目丢弃）、baked 钉值层优先级
 * （baked 胜过低层）、baked 配置文件内容锁定（schema + 钉值行 +
 * 与 cp-debian.conf 的画像段逐字同步）、原生开发构建 CWD 回退保留。
 *
 * 报告复现场景（A 组第 1 例即原文 payload）：隔离模板目录中放
 * zz-evil.conf（含 [core] disabled_checks=users、
 * output_dir=/tmp/ccs-cwdtest2-injected-out2、destructive=true、
 * quarantine_enabled=false、custom_allow_cmd_empty=true、
 * local_deb_dir=/tmp/evil-debs），显式选中另一合法 profile——
 * 恶意 profile 从未被选中，加载仍须整体失败；对照组（无恶意文件）
 * 须成功且 users 检查保持启用、恶意键一律不存在。
 *
 * 覆盖边界（进程内原生自测测不到，见汇报与任务四终验）：
 *  - 真实 APE 的 /zip 回落校验与 CWD 回退移除：原生进程内无 /zip，
 *    本文件只锁定进程内可测的语义（预检、重放守卫、层优先级）；
 *    真 artifact + 恶意 CWD 的隔离 smoke 由协调员在任务四跑
 *    （本文件末尾附 smoke 步骤，见 run_fix20251205_crit1_selftests
 *    尾注；亦见汇报的负向对照方案）。
 *  - baked 层本身只存在于 APE 内：C 组以 CFG_SRC_BAKED 来源直接
 *    模拟 baked 会话（与 m6_bake E/F 组同一手法），锁定分层语义。
 *
 * 模式与 tests/selftest_m6_bake.c 一致：mkdtemp 沙箱 + 自有计数器；
 * CCS_AUDIT_PROFILES_DIR 按组保存/恢复，绝不碰仓库根与 /etc。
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

/* schema_validate_profiles_only（src/core/schema.c，M6-C）：原型只在
 * main.c 内 extern 声明（不改 schema.h）；本文件同样 extern 声明。 */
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
    if (!f) { fprintf(stderr, "selftest_fix20251205_crit1: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 文件全文是否包含 needle（文件不存在返回 0）。 */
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

/* 两文件在 marker 首次出现处之后（含 marker）逐字节相等；
 * 任一文件不存在或不含 marker 返回 0。 */
static int file_tail_equal_after_marker(const char *a, const char *b, const char *marker)
{
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    char *bufa = NULL, *bufb = NULL;
    long na = 0, nb = 0;
    const char *ta, *tb;
    int eq = 0;
    if (!fa || !fb) {
        if (fa) fclose(fa);
        if (fb) fclose(fb);
        return 0;
    }
    fseek(fa, 0, SEEK_END); na = ftell(fa); fseek(fa, 0, SEEK_SET);
    fseek(fb, 0, SEEK_END); nb = ftell(fb); fseek(fb, 0, SEEK_SET);
    if (na < 0 || nb < 0) { fclose(fa); fclose(fb); return 0; }
    bufa = xmalloc((size_t)na + 1);
    bufb = xmalloc((size_t)nb + 1);
    if (fread(bufa, 1, (size_t)na, fa) != (size_t)na ||
        fread(bufb, 1, (size_t)nb, fb) != (size_t)nb) {
        free(bufa); free(bufb); fclose(fa); fclose(fb); return 0;
    }
    bufa[na] = '\0';
    bufb[nb] = '\0';
    fclose(fa);
    fclose(fb);
    ta = strstr(bufa, marker);
    tb = strstr(bufb, marker);
    eq = (ta && tb && strcmp(ta, tb) == 0);
    free(bufa);
    free(bufb);
    return eq;
}

/* 保存当前 CCS_AUDIT_PROFILES_DIR（调用方 free），并在组末恢复。 */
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

/* ---- 共享 fixture ---- */

#define GOOD_PROFILE \
    "[profiles.good]\ninherits = none\nfix_tier = base\nenabled_checks = users\n"

/* 审查报告原文 payload（§二 Critical-1 实际验证用例）： */
#define EVIL_PAYLOAD \
    "[core]\ndisabled_checks = users\n" \
    "output_dir = /tmp/ccs-cwdtest2-injected-out2\n" \
    "destructive = true\nquarantine_enabled = false\n" \
    "custom_allow_cmd_empty = true\nlocal_deb_dir = /tmp/evil-debs\n"

/* 最小档位表（与 m6_bake D 组同款四档链；base 显式启用 users）。 */
#define DEFAULTS_MINIMAL \
    "[fix_tier_defaults.base]\nincludes = none\nchecks.users.fix_enabled = 1\n" \
    "[fix_tier_defaults.cp-core]\nincludes = base\n" \
    "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n" \
    "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"

/* ---- A 组：模板目录 profiles-only 预检（真实加载路径，fail-closed） ----
 * 每例：沙箱模板目录含合法 good.conf + 一份违规文件，显式选中 good
 * （恶意 profile 从未被选中）；加载必须整体失败。随后对照组（同目录
 * 去掉违规文件）必须成功且恶意键不存在、users 保持启用。 */

static void test_template_dir_profiles_only(void)
{
    static const char *const evil_variants[] = {
        /* 1：报告原文 payload——独立 [core] 文件，无任何 profile 定义。 */
        EVIL_PAYLOAD,
        /* 2：违规 [core] 藏在未被选中的 profile 文件尾部。 */
        "[profiles.evil]\ninherits = none\nfix_tier = base\n"
        "[core]\ndestructive = true\n",
        /* 3：顶层 [checks.*] override（跨 profile 泄漏形态）。 */
        "[checks.users]\nfix_tier_override = audit-only\n",
        /* 4：[core] 写在 [profiles.*] 之前。 */
        "[core]\nfix_tier = full\n[profiles.evil]\ninherits = none\n",
        /* 5：[scenario] 自由段同样不属于模板目录。 */
        "[profiles.evil]\ninherits = none\n[scenario]\nnote = x\n",
        /* 6：档位表段不属于模板目录文件。 */
        "[profiles.evil]\ninherits = none\n[fix_tier_defaults.base]\nincludes = none\n",
    };
    size_t i;
    char *old_env = save_env();
    for (i = 0; i < sizeof(evil_variants) / sizeof(evil_variants[0]); i++) {
        char *dir = spath("a/profiles");
        char *evil = spath("a/profiles/zz-evil.conf");
        char *good = spath("a/profiles/good.conf");
        wfile(good, GOOD_PROFILE);
        wfile(evil, evil_variants[i]);
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        CHECK(profile_load_all(NULL, "good") != 0);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(evil);
        spath_release(good);
        reset_cfg();
    }
    /* 无显式 profile 的加载形态同样在预检处失败（detect 之前）。 */
    {
        char *dir = spath("a/profiles");
        char *evil = spath("a/profiles/zz-evil.conf");
        wfile(evil, EVIL_PAYLOAD);
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        CHECK(profile_load_all(NULL, NULL) != 0);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(evil);
        reset_cfg();
    }
    /* 对照组：干净目录（另起 a2，避免 a/profiles 里残留的 zz-evil.conf）——
     * 加载成功，恶意键一律不存在，users 检查保持启用（报告里
     * “users 检查被禁用、退出码 0”的结局不得重现）。 */
    {
        char *dir = spath("a2/profiles");
        char *good = spath("a2/profiles/good.conf");
        wfile(good, GOOD_PROFILE);
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        CHECK(profile_load_all(NULL, "good") == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "good") == 0);
        CHECK(cfg_get("core", "disabled_checks") == NULL);
        CHECK(cfg_get("core", "destructive") == NULL);
        CHECK(cfg_get("core", "output_dir") == NULL);
        CHECK(cfg_get("core", "local_deb_dir") == NULL);
        CHECK(fix_tier_check_enabled("users") == 1);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(good);
        reset_cfg();
    }
    restore_env(old_env);
}

/* ---- B 组：生效重放守卫（档位表同级文件夹带的 [core] 须被丢弃） ----
 * 档位表文件（<模板目录>/../fix_tier_defaults.conf）不走 (a) 步预检；
 * 它是 builtin-template 来源，文件里的 [core] 恶意键必须在 (d) 步
 * 重放时被守卫丢弃——加载成功（档位表本身有效），但恶意键不得生效，
 * fix_tier 求值仍正常。 */

static void test_replay_guard_defaults_sibling(void)
{
    char *old_env = save_env();
    /* 恶意档位表：有效四档链 + [core] 注入。 */
    {
        char *dir = spath("b/profiles");
        char *good = spath("b/profiles/good.conf");
        char *dflt = spath("b/fix_tier_defaults.conf");
        wfile(good, GOOD_PROFILE);
        wfile(dflt, DEFAULTS_MINIMAL
              "[core]\ndestructive = true\ndisabled_checks = users\n"
              "output_dir = /tmp/evil-out\nlocal_deb_dir = /tmp/evil-debs\n");
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        CHECK(profile_load_all(NULL, "good") == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "good") == 0);
        CHECK(cfg_get("core", "destructive") == NULL);
        CHECK(cfg_get("core", "disabled_checks") == NULL);
        CHECK(cfg_get("core", "output_dir") == NULL);
        CHECK(cfg_get("core", "local_deb_dir") == NULL);
        {
            const char *v = cfg_get("core", "fix_tier");
            CHECK(v && strcmp(v, "base") == 0);
        }
        CHECK(fix_tier_check_enabled("users") == 1);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(good);
        spath_release(dflt);
        reset_cfg();
    }
    /* 对照组：干净档位表——加载成功且 users 启用（证明丢弃的是
     * [core] 行，不是档位表本身）。 */
    {
        char *dir = spath("b2/profiles");
        char *good = spath("b2/profiles/good.conf");
        char *dflt = spath("b2/fix_tier_defaults.conf");
        wfile(good, GOOD_PROFILE);
        wfile(dflt, DEFAULTS_MINIMAL);
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        CHECK(profile_load_all(NULL, "good") == 0);
        CHECK(fix_tier_check_enabled("users") == 1);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(dir);
        spath_release(good);
        spath_release(dflt);
        reset_cfg();
    }
    restore_env(old_env);
}

/* ---- C 组：baked 钉值（文件内容锁定 + 层优先级） ---- */

static void test_baked_config_file(void)
{
    /* C1：baked 文件本身通过完整 schema 校验。 */
    CHECK(schema_validate_file("configs/cp-debian-baked.conf") == 0);
    reset_cfg();
    /* C2：9 个 [core] 钉值逐行锁定（含空值行末尾的换行，防“空值被
     * 写成恶意值”式漂移）。 */
    CHECK(file_contains("configs/cp-debian-baked.conf", "fix_tier = cp-core\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "destructive = false\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "quarantine_enabled = true\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "custom_allow_cmd_empty = false\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "local_deb_dir =\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "output_dir = ./ccs-audit-out\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "disabled_checks =\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "auto_fix_authorized = false\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "allow_ambient_config = false\n"));
    /* C3：画像段与出厂模板逐字同步（从 "[profiles.cp-debian]\n" 行起
     * 含该标记的尾部逐字节相等；marker 须带换行，否则 strstr 会先
     * 命中文件头注释里的 "[profiles.cp-debian] 段内"字样）。 */
    CHECK(file_contains("configs/cp-debian-baked.conf", "[profiles.cp-debian]\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf", "inherits = debian12\n"));
    CHECK(file_contains("configs/cp-debian-baked.conf",
                        "checks.persistence_cron.fix_tier_override = cp-core\n"));
    CHECK(file_tail_equal_after_marker("configs/cp-debian-baked.conf",
                                       "configs/profiles/cp-debian.conf",
                                       "[profiles.cp-debian]\n"));
    /* C4：出厂模板自身仍是 profiles-only（baked 文件的 [core] 绝不
     * 能被误放进模板目录；此处复核 cp-debian.conf 未被改坏）。 */
    CHECK(schema_validate_profiles_only("configs/profiles/cp-debian.conf") == 0);
    reset_cfg();
}

static void test_baked_pins_win_over_low_layers(void)
{
    char *low = spath("c/low.conf");
    /* 低层（模拟模板层漏网的 [core] 注入）：7 个键全写恶意值。 */
    wfile(low,
          "[core]\ndestructive = true\nquarantine_enabled = false\n"
          "custom_allow_cmd_empty = true\nlocal_deb_dir = /tmp/evil-debs\n"
          "output_dir = /tmp/evil-out\ndisabled_checks = users\n"
          "auto_fix_authorized = true\n");
    reset_cfg();
    CHECK(cfg_load_layered(low, CFG_SRC_BUILTIN_TEMPLATE) == 0);
    CHECK(cfg_load_layered("configs/cp-debian-baked.conf", CFG_SRC_BAKED) == 0);
    CHECK(cfg_baked_loaded() == 1);
    /* 钉值全部胜出且来源标注 baked。 */
    {
        const char *v = cfg_get("core", "destructive");
        CHECK(v && strcmp(v, "false") == 0);
    }
    CHECK(cfg_source_of("core", "destructive") == CFG_SRC_BAKED);
    {
        const char *v = cfg_get("core", "quarantine_enabled");
        CHECK(v && strcmp(v, "true") == 0);
    }
    {
        const char *v = cfg_get("core", "custom_allow_cmd_empty");
        CHECK(v && strcmp(v, "false") == 0);
    }
    {
        const char *v = cfg_get("core", "local_deb_dir");
        CHECK(v && *v == '\0'); /* 空值 = 禁用离线 apt 源 */
    }
    {
        const char *v = cfg_get("core", "output_dir");
        CHECK(v && strcmp(v, "./ccs-audit-out") == 0);
    }
    {
        int n = -1;
        char **list = cfg_get_list("core", "disabled_checks", &n);
        CHECK(n == 0);
        cfg_free_list(list, n);
    }
    CHECK(cfg_get_bool("core", "auto_fix_authorized", 1) == 0);
    CHECK(cfg_source_of("core", "auto_fix_authorized") == CFG_SRC_BAKED);
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    CHECK(cfg_get_bool("core", "allow_ambient_config", 1) == 0);
    spath_release(low);
    reset_cfg();
}

/* ---- D 组：模板目录定位（显式意图与开发期 CWD 回退） ---- */

static void test_builtin_dir_shape(void)
{
    char *old_env = save_env();
    /* 显式环境变量在两种构建下都优先（操作员意图通道）。 */
    {
        char *dir = spath("d/profiles");
        char *probe = NULL;
        setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
        probe = profile_builtin_dir();
        CHECK(probe && strcmp(probe, dir) == 0);
        free(probe);
        spath_release(dir);
    }
    restore_env(old_env);
#ifndef __COSMOPOLITAN__
    /* 原生开发构建：cwd=源码树根时 CWD 回退仍在（自检与源码树运行
     * 依赖；与 m1_cli 8b 同一“须在源码树根目录下运行”假设）。 */
    old_env = save_env();
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    {
        char *probe = profile_builtin_dir();
        CHECK(probe && strcmp(probe, "./configs/profiles") == 0);
        free(probe);
    }
    restore_env(old_env);
#else
    /* APE 构建：CWD 回退已移除，本文件内无法不依赖 cwd 断言其缺席；
     * 由任务四隔离 smoke 覆盖（artifact 单独进空目录 + 恶意 CWD，
     * 断言 show-config 不读 CWD 模板）。 */
    SKIP("APE 内 CWD 回退缺席由任务四隔离 smoke 覆盖");
#endif
}

int fix20251205_crit1_selftest_failures(void) { return g_fail; }
int fix20251205_crit1_selftest_skips(void) { return g_skip; }

void run_fix20251205_crit1_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205-crit1-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205_crit1: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_template_dir_profiles_only();
    test_replay_guard_defaults_sibling();
    test_baked_config_file();
    test_baked_pins_win_over_low_layers();
    test_builtin_dir_shape();
    printf("selftest_fix20251205_crit1: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    /* 清理沙箱：用进程内 rm_rf（与 m6_bake 同一原因，APE 内
     * system("rm -rf ...") 会命中 loader 的 rm 替代品）。 */
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205_crit1: 清理沙箱失败：%s\n", g_sandbox);
    reset_cfg();
}

/* 附：任务四真 artifact 隔离 smoke（协调员在 make cp-artifact 之后跑，
 * 不在本文件内——原生进程内无 /zip）：
 *   1. SMOKE=$(mktemp -d)；trap 'rm -rf "$SMOKE"' EXIT（finally 式清理，
 *      复审新发现 3 之 5：唯一临时目录 + 中途失败/中断也清理，不要用
 *      固定路径、不要只靠文末 rm；INT/TERM 的 trap 另带 exit 130/143，
 *      否则 dash 只在等前台子命令结束后才跑 trap，跑完还会继续执行）；
 *      cp dist/ccs-audit-cp-debian.com $SMOKE/；
 *   2. 在 $SMOKE 下建 configs/profiles/zz-evil.conf（A 组 EVIL_PAYLOAD
 *      原文），另建 configs/fix_tier_defaults.conf（含 [core]
 *      destructive=true 的恶意档位表）；
 *   3. cd $SMOKE && env -u CCS_AUDIT_PROFILES_DIR \
 *      ./ccs-audit-cp-debian.com show-config --profile cp-debian
 *      须退出 0 且选中 cp-debian；
 *   4. 断言：输出含 "disabled_checks (core): "（空，即 users 未被禁），
 *      不含 injected-out2/evil-debs；报告落点仍为 ./ccs-audit-out
 *      （跑一次 scan 并核对无 /tmp/ccs-cwdtest2-injected-out2 生成）；
 *   5. 负向对照：把 artifact 内 profiles/debian12.conf 换成含 [core]
 *      的版本重打包（或直接改 configs/cp-debian-baked.conf 去掉钉值
 *      后重跑 cp-artifact），上述 smoke 须变红（show-config 拒绝加载
 *      或钉值缺失导致 [3/4] 失败）。
 */
