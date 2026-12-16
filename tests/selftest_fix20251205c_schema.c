/* selftest_fix20251205c_schema.c — P0-3（审查报告
 * docs/review-v3-devin-2026-12-05.md §P0-3）回归自检：
 * scan/show-config 运行时不做 schema 校验，非法配置被静默接受。
 *
 * 复审实证：非法配置
 *   [core] destructive = maybe、cmd_timeout_secs = abc、
 *   [unknown.section] foo = bar
 * 经 show-config --config bad.conf 退出码 0 静默接受，而同一文件经
 * pack --validate-only 退出码 1 拒绝 3 个错误。
 * 修复：profile_load_all() 分层加载完成（fix_tier 求值）后调
 * schema_validate_runtime()（src/core/schema.c，merged 语义）对合并
 * 生效配置做与 pack 路径同口径的校验；默认 strict 拒绝加载，开发
 * 模式可设 [core] schema_validation = warn 仅告警不拒绝；baked
 * artifact 下 warn 不生效、恒 strict；校验结果进 show-config 头部。
 *
 * 覆盖：
 *  (A) 复审非法样本原样（3 个错误）：strict 默认拒绝加载（显式
 *      --profile 与自动选择两路），退出码语义由调用方
 *      ccs_cli_load_config → load_config_or_die 承接（profile_load_all
 *      返回 -1 即 scan/show-config 退出非 0；同一函数是全部运行时
 *      入口的唯一加载路径，见 main.c:345）。
 *  (B) 三个错误逐个单独出现时各自拒绝（定位无串扰）。
 *  (C) 合法配置不受影响：加载成功，show-config 头部为
 *      "schema_validation: pass (mode: strict, ...)"，访问器
 *      validated=1 / warn_count=0 / mode=strict；显式写
 *      schema_validation=strict 同样通过。
 *  (D) warn 开关：3 错误样本 + schema_validation=warn → 加载成功，
 *      warn_count=3、mode=warn，show-config 头部为
 *      "schema_validation: warn (mode: warn, 3 warnings; ...)"；
 *      单错误样本 warn_count=1。
 *  (E) 开关值本身非法（schema_validation=maybe）：不认作 warn，
 *      按 strict 拒绝（fail-closed）。
 *  (F) 合并 store 的求值输出条目不得误杀合法配置：手写
 *      [profile.effective] 段（重放步骤丢弃）与手写
 *      [checks.users] fix_enabled（fix_tier 求值覆写）均不触发拒绝。
 *  (G) 跨字段规则在合并 store 上同样生效：危险组合
 *      destructive=true + quarantine_enabled=false +
 *      remove_unexpected_users=true 被拒绝，隔离开启则通过；未知
 *      check id 进 [core] disabled_checks 被拒绝。
 *  baked 形态（/zip 在场时 warn 强制 strict、baked 自身配置必须通
 *  过）进程内无法构造（本机绝不伪造 /zip，见
 *  selftest_fix20251205b_profile.c 同款说明）：由本文件末尾附录
 *  smoke 在 make cp-artifact 之后用真实 artifact 覆盖。
 *
 * 模式与 tests/selftest_fix20251205b_header.c 一致：mkdtemp 沙箱 +
 * 自有计数器；CCS_AUDIT_PROFILES_DIR 按组保存/恢复，绝不碰仓库根与 /etc。
 * detect 条件一律用宿主无关的事实（uname -s = Linux）。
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
#include "../src/core/profile.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20251205c_schema: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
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

/* 把 FILE*（tmpfile）内容读成 NUL 结尾字符串（调用方 free）。 */
static char *read_tmpfile(FILE *f)
{
    long sz;
    char *buf;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) return NULL;
    sz = ftell(f);
    if (sz < 0) return NULL;
    rewind(f);
    buf = xmalloc((size_t)sz + 1);
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    return buf;
}

/* 当前 show-config 文本（tmpfile 捕获；调用方 free）。 */
static char *show_config_text(void)
{
    FILE *f = tmpfile();
    char *s;
    if (!f) return NULL;
    profile_show_config(f);
    fflush(f);
    s = read_tmpfile(f);
    fclose(f);
    return s;
}

/* 最小档位表（与 fix20251205b_header.c 同款四档链）。 */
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

/* 复审非法样本原样（3 个错误：bool 非法、int 非法、未知段）。 */
#define BAD_SAMPLE \
    "[core]\ndestructive = maybe\ncmd_timeout_secs = abc\n" \
    "[unknown.section]\nfoo = bar\n"

/* 建一组沙箱模板目录（子目录名由调用方给），返回 profiles 目录路径
 * （调用方 free）；档位表放在 profiles 目录的父目录下（与
 * cfg_load_fix_tier_defaults 的查找口径一致）。不写显式配置文件，
 * 由各组自行写。 */
static char *setup_templates(const char *sub)
{
    char *dir = spath(sub);
    char *good_path = str_fmt("%s/profiles/good.conf", dir);
    char *dflt = str_fmt("%s/fix_tier_defaults.conf", dir);
    char *pdir;
    wfile(good_path, BASE_LINUX GENERIC_MIN);
    wfile(dflt, DEFAULTS_MINIMAL);
    free(good_path);
    free(dflt);
    /* profile_builtin_dir 取 CCS_AUDIT_PROFILES_DIR 直指 profiles 目录。 */
    pdir = str_fmt("%s/profiles", dir);
    spath_release(dir);
    return pdir;
}

static void teardown(char *old_env, char *dir)
{
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    free(dir);
    reset_cfg();
    restore_env(old_env);
}

/* ---- A 组：复审非法样本原样，strict 默认拒绝 ---- */

static void test_bad_sample_rejected(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("a");
    char *bad = spath("a/bad.conf");
    wfile(bad, BAD_SAMPLE);
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    /* 显式 --profile 路径。 */
    CHECK(profile_load_all(bad, "base-linux") == -1);
    reset_cfg();
    /* 自动选择路径（detect 命中 base-linux，但校验在选择之后、返回之前）。 */
    CHECK(profile_load_all(bad, NULL) == -1);
    reset_cfg();
    /* 无显式配置时同一模板目录加载成功——对照：拒绝确由坏配置触发。 */
    CHECK(profile_load_all(NULL, "base-linux") == 0);
    spath_release(bad);
    teardown(old_env, dir);
}

/* ---- B 组：三个错误逐个单独出现时各自拒绝 ---- */

static void test_single_errors_rejected(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("b");
    char *c1 = spath("b/c1.conf");
    char *c2 = spath("b/c2.conf");
    char *c3 = spath("b/c3.conf");
    wfile(c1, "[core]\ndestructive = maybe\n");
    wfile(c2, "[core]\ncmd_timeout_secs = abc\n");
    wfile(c3, "[unknown.section]\nfoo = bar\n");
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    CHECK(profile_load_all(c1, "base-linux") == -1);
    reset_cfg();
    CHECK(profile_load_all(c2, "base-linux") == -1);
    reset_cfg();
    CHECK(profile_load_all(c3, "base-linux") == -1);
    reset_cfg();
    spath_release(c1);
    spath_release(c2);
    spath_release(c3);
    teardown(old_env, dir);
}

/* ---- C 组：合法配置不受影响 + show-config 头部 pass 行 ---- */

static void test_legal_config_passes(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("c");
    char *good = spath("c/good.conf");
    char *strict = spath("c/strict.conf");
    char *s;
    wfile(good, "[core]\ndestructive = false\ncmd_timeout_secs = 30\n"
                "output_dir = /tmp/x\n");
    wfile(strict, "[core]\ndestructive = false\nschema_validation = strict\n");
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    CHECK(profile_load_all(good, "base-linux") == 0);
    CHECK(profile_schema_validated() == 1);
    CHECK(profile_schema_warn_count() == 0);
    CHECK(profile_schema_mode() && strcmp(profile_schema_mode(), "strict") == 0);
    s = show_config_text();
    CHECK(s != NULL);
    if (s) {
        CHECK(strstr(s, "schema_validation: pass (mode: strict, schema v3-m1, ") != NULL);
        free(s);
    }
    reset_cfg();
    /* 显式写 strict 与缺省同义，同样通过。 */
    CHECK(profile_load_all(strict, "base-linux") == 0);
    CHECK(profile_schema_validated() == 1);
    CHECK(profile_schema_warn_count() == 0);
    CHECK(profile_schema_mode() && strcmp(profile_schema_mode(), "strict") == 0);
    spath_release(good);
    spath_release(strict);
    teardown(old_env, dir);
}

/* ---- D 组：warn 开关只告警不拒绝 ---- */

static void test_warn_mode(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("d");
    char *warn3 = spath("d/warn3.conf");
    char *warn1 = spath("d/warn1.conf");
    char *s;
    wfile(warn3, "[core]\nschema_validation = warn\n"
                 "destructive = maybe\ncmd_timeout_secs = abc\n"
                 "[unknown.section]\nfoo = bar\n");
    wfile(warn1, "[core]\nschema_validation = warn\ndestructive = maybe\n");
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    CHECK(profile_load_all(warn3, "base-linux") == 0);
    CHECK(profile_schema_validated() == 1);
    CHECK(profile_schema_warn_count() == 3);
    CHECK(profile_schema_mode() && strcmp(profile_schema_mode(), "warn") == 0);
    s = show_config_text();
    CHECK(s != NULL);
    if (s) {
        CHECK(strstr(s, "schema_validation: warn (mode: warn, 3 warnings;") != NULL);
        free(s);
    }
    reset_cfg();
    CHECK(profile_load_all(warn1, "base-linux") == 0);
    CHECK(profile_schema_warn_count() == 1);
    CHECK(profile_schema_mode() && strcmp(profile_schema_mode(), "warn") == 0);
    spath_release(warn3);
    spath_release(warn1);
    teardown(old_env, dir);
}

/* ---- E 组：开关值本身非法时按 strict 拒绝 ---- */

static void test_bad_switch_value_rejected(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("e");
    char *bad = spath("e/bad.conf");
    wfile(bad, "[core]\nschema_validation = maybe\ndestructive = false\n");
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    CHECK(profile_load_all(bad, "base-linux") == -1);
    spath_release(bad);
    teardown(old_env, dir);
}

/* ---- F 组：求值输出条目不得误杀合法配置 ---- */

static void test_evaluation_outputs_not_flagged(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("f");
    char *eff = spath("f/eff.conf");
    char *fe = spath("f/fe.conf");
    char *s;
    /* 手写 [profile.effective]：重放步骤丢弃，合并 store 里只有求值
     * 写入的同名段，校验跳过该段。 */
    wfile(eff, "[profile.effective]\nfoo = bar\n");
    /* 手写 [checks.users] fix_enabled：fix_tier 求值统一覆写。 */
    wfile(fe, "[checks.users]\nfix_enabled = 0\n");
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    CHECK(profile_load_all(eff, "base-linux") == 0);
    CHECK(profile_schema_validated() == 1);
    reset_cfg();
    CHECK(profile_load_all(fe, "base-linux") == 0);
    CHECK(profile_schema_validated() == 1);
    s = show_config_text();
    CHECK(s != NULL);
    if (s) {
        CHECK(strstr(s, "schema_validation: pass (mode: strict,") != NULL);
        free(s);
    }
    spath_release(eff);
    spath_release(fe);
    teardown(old_env, dir);
}

/* ---- G 组：跨字段规则在合并 store 上同样生效 ---- */

static void test_cross_field_on_merged(void)
{
    char *old_env = save_env();
    char *dir = setup_templates("g");
    char *combo = spath("g/combo.conf");
    char *safe = spath("g/safe.conf");
    char *unknown_id = spath("g/unknown-id.conf");
    wfile(combo, "[core]\ndestructive = true\nquarantine_enabled = false\n"
                 "[linux.accounts]\nremove_unexpected_users = true\n");
    wfile(safe, "[core]\ndestructive = true\nquarantine_enabled = true\n"
                "[linux.accounts]\nremove_unexpected_users = true\n");
    wfile(unknown_id, "[core]\ndisabled_checks = no-such-check\n");
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    /* 危险组合：自动删除 + 无隔离兜底，拒绝。 */
    CHECK(profile_load_all(combo, "base-linux") == -1);
    reset_cfg();
    /* 同一组合开隔离即合法，通过。 */
    CHECK(profile_load_all(safe, "base-linux") == 0);
    CHECK(profile_schema_validated() == 1);
    reset_cfg();
    /* 未知 check id 进 disabled_checks，拒绝。 */
    CHECK(profile_load_all(unknown_id, "base-linux") == -1);
    reset_cfg();
    spath_release(combo);
    spath_release(safe);
    spath_release(unknown_id);
    teardown(old_env, dir);
}

int fix20251205c_schema_selftest_failures(void) { return g_fail; }
int fix20251205c_schema_selftest_skips(void) { return g_skip; }

void run_fix20251205c_schema_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205c-schema-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205c_schema: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_bad_sample_rejected();
    test_single_errors_rejected();
    test_legal_config_passes();
    test_warn_mode();
    test_bad_switch_value_rejected();
    test_evaluation_outputs_not_flagged();
    test_cross_field_on_merged();
    printf("selftest_fix20251205c_schema: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205c_schema: 清理沙箱失败：%s\n", g_sandbox);
    reset_cfg();
}

/* 附：baked artifact 端到端 smoke（协调员在 make cp-artifact 之后跑，
 * 不在本文件内——原生进程内无 /zip）：
 *   SMOKE=$(mktemp -d)；cp dist/ccs-audit-cp-debian.com $SMOKE/；cd $SMOKE
 *   1. baked 自身配置通过：env -u CCS_AUDIT_PROFILES_DIR
 *      ./ccs-audit-cp-debian.com show-config --profile cp-debian
 *      退出 0，头部含 "schema_validation: pass (mode: strict,"。
 *   2. 非法显式配置被拒绝：
 *      printf '[core]\ndestructive = maybe\ncmd_timeout_secs = abc\n[unknown.section]\nfoo = bar\n' > bad.conf
 *      env -u CCS_AUDIT_PROFILES_DIR
 *        ./ccs-audit-cp-debian.com show-config --config bad.conf
 *      退出非 0，stderr 含 "schema: (merged runtime config):" 与 3 个错误。
 *   3. baked 下 warn 不生效：bad.conf 追加 "schema_validation = warn"
 *      后同一命令仍退出非 0，stderr 含 "baked artifact 下
 *      schema_validation=warn 不生效"。
 *   4. JSON 纯净：env -u CCS_AUDIT_PROFILES_DIR
 *      ./ccs-audit-cp-debian.com scan --json --only users --profile cp-debian
 *      的 stdout 仍以 "[" 开头（校验通过时 stdout 无额外输出行）。
 */
