/* selftest_m1_profile.c — M1 config/profile 自检（config 分层来源、
 * profile inherits 合并、detect 合并、选择回落、--show-config 输出）。
 * 独立编译单元：只暴露 run_m1_profile_selftests()，由协调员接线进
 * run_selftests()。全部用例在 mkdtemp 沙箱内执行，只读写沙箱文件；
 * 模板目录经 CCS_AUDIT_PROFILES_DIR 指向沙箱（显式 --profile 用例），
 * 自动选择逻辑用例改走显式 --config + chdir 沙箱（D5-P1-1：env 模板
 * 目录不再参与自动选择，root 下直接 fail-closed）。
 * detect 求值走 detect 子模块的真实 detect_select（事实集由
 * profile_load_all 经 facts_collect() 采集后传入）。 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/profile.h"
#include "../src/core/fix_tier.h"
#include "../src/engine/engine.h"

static int g_pass = 0, g_fail = 0;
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
    if (!f) { fprintf(stderr, "selftest_m1_profile: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static int list_contains(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], s) == 0) return 1;
    return 0;
}

/* D5-P1-1：env 模板目录不再参与自动选择（root 下自动选择直接
 * fail-closed），自动选择逻辑用例改走显式 --config：沙箱 .conf 作显式
 * 配置传入，并 chdir 到沙箱目录使出厂模板不再作为候选加载（否则出厂
 * general-linux 会命中、回落断言失效）。无档位表时 fix_tier_evaluate
 * 按 fail-closed 缺省求值，本组断言只读画像自身值，不受影响。
 * push 失败返回 NULL（调用方 CHECK）；pop 恢复 cwd。 */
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

/* ---- 1. 分层来源标注 ---- */
static void test_layered_sources(void)
{
    cfg_reset();
    char *f1 = spath("layer1.conf");
    char *f2 = spath("layer2.conf");
    wfile(f1, "[core]\nfix_tier = base\n\n[scenario]\nauthorized_users = alice\n");
    wfile(f2, "[core]\nfix_tier = cp-core\n");
    CHECK(cfg_load_layered(f1, CFG_SRC_BUILTIN_TEMPLATE) == 0);
    CHECK(cfg_load_layered(f2, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_get("core", "fix_tier") && strcmp(cfg_get("core", "fix_tier"), "cp-core") == 0);
    CHECK(cfg_source_of("core", "fix_tier") == CFG_SRC_CONFIG);
    CHECK(cfg_source_of("scenario", "authorized_users") == CFG_SRC_BUILTIN_TEMPLATE);
    cfg_set_sourced("core", "fix_tier", "full", CFG_SRC_CLI);
    CHECK(strcmp(cfg_get("core", "fix_tier"), "full") == 0);
    CHECK(cfg_source_of("core", "fix_tier") == CFG_SRC_CLI);
    CHECK(cfg_source_of("core", "no_such_key") == -1);
    int nsec = 0;
    char **secs = cfg_list_sections(&nsec);
    CHECK(nsec == 2);
    CHECK(list_contains(secs, nsec, "core"));
    CHECK(list_contains(secs, nsec, "scenario"));
    cfg_free_list(secs, nsec);
    int nkeys = 0;
    char **keys = cfg_list_keys("core", &nkeys);
    CHECK(nkeys == 1);
    CHECK(list_contains(keys, nkeys, "fix_tier"));
    cfg_free_list(keys, nkeys);
    CHECK(cfg_list_keys("no_such_section", &nkeys) == NULL);
    CHECK(nkeys == 0);
    CHECK(strcmp(cfg_source_name(CFG_SRC_BUILTIN_TEMPLATE), "builtin-template") == 0);
    CHECK(strcmp(cfg_source_name(CFG_SRC_CONFIG), "config") == 0);
    CHECK(strcmp(cfg_source_name(CFG_SRC_BAKED), "baked") == 0);
    CHECK(strcmp(cfg_source_name(CFG_SRC_EXPLICIT), "explicit") == 0);
    CHECK(strcmp(cfg_source_name(CFG_SRC_CLI), "CLI") == 0);
    CHECK(strcmp(cfg_source_name(CFG_SRC_OVERRIDE), "override") == 0);
    CHECK(strcmp(cfg_source_name(99), "?") == 0);
    cfg_reset();
    CHECK(cfg_get("core", "fix_tier") == NULL);
    CHECK(cfg_entry_count() == 0);
    spath_release(f1);
    spath_release(f2);
}

/* ---- 2. inherits 合并：子覆写父、启停冲突子胜 ---- */
static void test_inherits_merge(void)
{
    cfg_reset();
    char *f = spath("merge.conf");
    wfile(f,
        "[profiles.p-base]\n"
        "fix_tier = base\n"
        "enabled_checks = users passwd_policy\n"
        "disabled_checks = firewall\n"
        "checks.users.expected_values.pass_min_len = 8\n"
        "scenario_prompts.welcome = base welcome\n"
        "detect.0.on_file = /etc/os-release\n"
        "detect.0.exists = true\n"
        "detect.1.on_command = uname -s\n"
        "detect.1.expect = Linux\n"
        "\n"
        "[profiles.p-child]\n"
        "inherits = p-base\n"
        "fix_tier = cp-core\n"
        "enabled_checks = firewall\n"
        "disabled_checks = passwd_policy\n"
        "checks.users.expected_values.pass_min_len = 14\n"
        "checks.firewall.expected_values.mode = deny\n"
        "scenario_prompts.welcome = child welcome\n"
        "detect.0.on_file = /etc/os-release\n"
        "detect.0.expect_regex = .*\n"
        "detect.1.on_command = uname -s\n"
        "detect.1.expect = Linux\n"
        "detect.2.on_file = /etc/debian_version\n"
        "detect.2.exists = true\n");
    CHECK(cfg_load_layered(f, CFG_SRC_EXPLICIT) == 0);
    CHECK(profile_build_candidates() == 0);
    CHECK(profile_candidate_count() == 2);
    const struct profile *child = profile_find("p-child");
    const struct profile *base = profile_find("p-base");
    CHECK(child != NULL);
    CHECK(base != NULL);
    if (!child || !base) { spath_release(f); return; }
    CHECK(child->fix_tier && strcmp(child->fix_tier, "cp-core") == 0);
    /* 启停冲突子胜：父禁用的 firewall 被子启用，父启用的 passwd_policy 被子禁用。 */
    CHECK(list_contains(child->enabled, child->n_enabled, "firewall"));
    CHECK(list_contains(child->enabled, child->n_enabled, "users"));
    CHECK(!list_contains(child->enabled, child->n_enabled, "passwd_policy"));
    CHECK(list_contains(child->disabled, child->n_disabled, "passwd_policy"));
    CHECK(!list_contains(child->disabled, child->n_disabled, "firewall"));
    /* expected_values 同名键子覆写父。 */
    CHECK(child->n_ev == 2);
    int got_len = 0, got_mode = 0;
    for (int i = 0; i < child->n_ev; i++) {
        if (strcmp(child->ev_check[i], "users") == 0 &&
            strcmp(child->ev_key[i], "pass_min_len") == 0 &&
            strcmp(child->ev_val[i], "14") == 0) got_len = 1;
        if (strcmp(child->ev_check[i], "firewall") == 0 &&
            strcmp(child->ev_key[i], "mode") == 0 &&
            strcmp(child->ev_val[i], "deny") == 0) got_mode = 1;
    }
    CHECK(got_len);
    CHECK(got_mode);
    /* scenario_prompts 子优先。 */
    CHECK(child->n_sp == 1);
    CHECK(child->sp_id && strcmp(child->sp_id[0], "welcome") == 0);
    CHECK(child->sp_text && strcmp(child->sp_text[0], "child welcome") == 0);
    /* detect：同目标子覆写父（os-release 谓词只剩 expect_regex），不同目标叠加。 */
    CHECK(child->n_detect == 3);
    CHECK(child->detect[0].kind == 1);
    CHECK(strcmp(child->detect[0].target, "/etc/os-release") == 0);
    CHECK(child->detect[0].expect_regex && strcmp(child->detect[0].expect_regex, ".*") == 0);
    CHECK(!child->detect[0].has_exists);
    CHECK(child->detect[1].kind == 0);
    CHECK(child->detect[2].kind == 1);
    CHECK(strcmp(child->detect[2].target, "/etc/debian_version") == 0);
    CHECK(profile_chain_len(child) == 2);
    CHECK(profile_chain_len(base) == 1);
    CHECK(child->source == CFG_SRC_EXPLICIT);
    spath_release(f);
}

/* ---- 3. 继承环检测失败 ---- */
static void test_inherits_cycle(void)
{
    cfg_reset();
    char *f = spath("cycle.conf");
    wfile(f,
        "[profiles.a]\n"
        "inherits = b\n"
        "fix_tier = base\n"
        "\n"
        "[profiles.b]\n"
        "inherits = a\n"
        "fix_tier = base\n");
    CHECK(cfg_load_layered(f, CFG_SRC_CONFIG) == 0);
    CHECK(profile_build_candidates() == -1);
    spath_release(f);
}

/* ---- 4. 未知父 profile 失败 ---- */
static void test_unknown_parent(void)
{
    cfg_reset();
    char *f = spath("unknown-parent.conf");
    wfile(f,
        "[profiles.x]\n"
        "inherits = no-such-parent\n"
        "fix_tier = base\n");
    CHECK(cfg_load_layered(f, CFG_SRC_CONFIG) == 0);
    CHECK(profile_build_candidates() == -1);
    spath_release(f);
}

/* ---- 5. 未知 check id 失败 ---- */
static void test_unknown_check(void)
{
    cfg_reset();
    char *f = spath("unknown-check.conf");
    wfile(f,
        "[profiles.y]\n"
        "fix_tier = base\n"
        "enabled_checks = users not_a_real_check_xyz\n");
    CHECK(cfg_load_layered(f, CFG_SRC_CONFIG) == 0);
    CHECK(profile_build_candidates() == -1);
    cfg_reset();
    wfile(f,
        "[profiles.y]\n"
        "fix_tier = base\n"
        "disabled_checks = users not_a_real_check_xyz\n");
    CHECK(cfg_load_layered(f, CFG_SRC_CONFIG) == 0);
    CHECK(profile_build_candidates() == -1);
    spath_release(f);
}

/* ---- 6. detect 索引不连续失败 ---- */
static void test_detect_index_gap(void)
{
    cfg_reset();
    char *f = spath("gap.conf");
    wfile(f,
        "[profiles.g]\n"
        "fix_tier = base\n"
        "detect.0.on_file = /etc/os-release\n"
        "detect.0.exists = true\n"
        "detect.2.on_file = /etc/debian_version\n"
        "detect.2.exists = true\n");
    CHECK(cfg_load_layered(f, CFG_SRC_CONFIG) == 0);
    CHECK(profile_build_candidates() == -1);
    spath_release(f);
}

/* ---- 7. detect 同目标覆写 / 不同目标叠加（独立用例） ---- */
static void test_detect_merge_targets(void)
{
    cfg_reset();
    char *f = spath("detect-merge.conf");
    wfile(f,
        "[profiles.dp-base]\n"
        "fix_tier = base\n"
        "detect.0.on_command = uname -s\n"
        "detect.0.expect = Linux\n"
        "\n"
        "[profiles.dp-child]\n"
        "inherits = dp-base\n"
        "fix_tier = base\n"
        "detect.0.on_command = uname -s\n"
        "detect.0.expect_regex = ^Linux$\n"
        "detect.1.fact = os_release.id\n"
        "detect.1.expect = debian\n");
    CHECK(cfg_load_layered(f, CFG_SRC_CONFIG) == 0);
    CHECK(profile_build_candidates() == 0);
    const struct profile *child = profile_find("dp-child");
    CHECK(child != NULL);
    if (!child) { spath_release(f); return; }
    CHECK(child->n_detect == 2);
    CHECK(child->detect[0].kind == 0);
    CHECK(child->detect[0].expect == NULL);
    CHECK(child->detect[0].expect_regex &&
          strcmp(child->detect[0].expect_regex, "^Linux$") == 0);
    CHECK(child->detect[1].kind == 2);
    CHECK(strcmp(child->detect[1].target, "os_release.id") == 0);
    spath_release(f);
}

/* ---- 8. 显式选择跳过探测 ---- */
static void test_explicit_skips_detect(void)
{
    char *tpl = spath("templates-explicit");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.p-a]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = users\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n"
        "\n"
        "[profiles.p-b]\n"
        "fix_tier = base\n"
        "enabled_checks = firewall\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    /* 探测本应零匹配；显式指定直接选中。 */
    CHECK(profile_load_all(NULL, "p-a") == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "p-a") == 0);
    CHECK(profile_selected_explicit() == 1);
    CHECK(profile_selection_ambiguous() == 0);
    CHECK(cfg_get("profile.effective", "fix_tier") &&
          strcmp(cfg_get("profile.effective", "fix_tier"), "cp-core") == 0);
    CHECK(cfg_get("core", "fix_tier") &&
          strcmp(cfg_get("core", "fix_tier"), "cp-core") == 0);
    /* 显式指定不存在的 profile 失败。 */
    CHECK(profile_load_all(NULL, "no-such-profile") == -1);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    free(tf);
    spath_release(tpl);
}

/* ---- 9. 零匹配回落 generic（generic 不参与 detect 竞选，故其 detect
 * 行与否不影响回落；本例保留一条未命中 detect 行，验证即使 generic 带
 * detect 也不会被误当成候选。真实 detect 实现为空 AND 取真，故无 detect
 * 条件的 profile 若参选会恒命中——这正是 generic 必须被排除的原因） ---- */
static void test_zero_match_fallback_generic(void)
{
    char *tpl = spath("templates-generic");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.generic]\n"
        "fix_tier = base\n"
        "enabled_checks = users\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n"
        "\n"
        "[profiles.p-x]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = firewall\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n");
    /* D5-P1-1：自动选择改走显式 --config + chdir 沙箱（见文件头注释）。 */
    char *saved_cwd = push_cwd(tpl);
    CHECK(saved_cwd != NULL);
    CHECK(profile_load_all(tf, NULL) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
    CHECK(profile_selected_explicit() == 0);
    CHECK(profile_selection_ambiguous() == 0);
    CHECK(cfg_get("profile.effective", "enabled_checks") &&
          strcmp(cfg_get("profile.effective", "enabled_checks"), "users") == 0);
    pop_cwd(saved_cwd);
    free(tf);
    spath_release(tpl);
}

/* ---- 10. 无 generic 时零匹配回落为“无 profile”（v2 行为） ---- */
static void test_zero_match_no_generic(void)
{
    char *tpl = spath("templates-nogeneric");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.p-x]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = firewall\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n");
    /* D5-P1-1：自动选择改走显式 --config + chdir 沙箱（见文件头注释）。 */
    char *saved_cwd = push_cwd(tpl);
    CHECK(saved_cwd != NULL);
    CHECK(profile_load_all(tf, NULL) == 0);
    CHECK(profile_selected() == NULL);
    CHECK(profile_selected_name() == NULL);
    CHECK(cfg_get("profile.effective", "fix_tier") == NULL);
    pop_cwd(saved_cwd);
    free(tf);
    spath_release(tpl);
}

/* ---- 11. 多匹配歧义回落 generic 并标注 ---- */
static void test_ambiguous_fallback_generic(void)
{
    char *tpl = spath("templates-ambig");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.generic]\n"
        "fix_tier = base\n"
        "enabled_checks = users\n"
        "\n"
        "[profiles.p-one]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = firewall\n"
        "detect.0.on_file = /etc/os-release\n"
        "detect.0.exists = true\n"
        "\n"
        "[profiles.p-two]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = sshd\n"
        "detect.0.on_file = /etc/os-release\n"
        "detect.0.exists = true\n");
    /* D5-P1-1：自动选择改走显式 --config + chdir 沙箱（见文件头注释）。 */
    char *saved_cwd = push_cwd(tpl);
    CHECK(saved_cwd != NULL);
    CHECK(profile_load_all(tf, NULL) == 0);
    CHECK(profile_selection_ambiguous() == 1);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
    pop_cwd(saved_cwd);
    free(tf);
    spath_release(tpl);
}

/* ---- 12. 模板层与显式层的 profile 来源：取链上最高来源；显式值仍按层顺序获胜 ----
 * D5-P1-1：env 模板来源为最高值（7，见 config.h），故 p-t 同时定义于
 * env 模板（fix_tier=base）与显式配置（fix_tier=cp-core）时，画像来源
 * 标注为 env-template（链上最不可信的定义层 wins，防显式层把 env 内容
 * 洗成可信来源）；值仍按层顺序取显式层（后加载胜出，cp-core）。 */
static void test_profile_source_layers(void)
{
    char *tpl = spath("templates-src");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.p-t]\n"
        "fix_tier = base\n"
        "enabled_checks = users\n");
    char *ef = spath("explicit-src.conf");
    wfile(ef,
        "[profiles.p-t]\n"
        "fix_tier = cp-core\n");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    CHECK(profile_load_all(ef, "p-t") == 0);
    const struct profile *sel = profile_selected();
    CHECK(sel != NULL);
    if (sel) {
        CHECK(sel->source == CFG_SRC_ENV_TEMPLATE);
        CHECK(sel->fix_tier && strcmp(sel->fix_tier, "cp-core") == 0);
    }
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    free(tf);
    spath_release(ef);
    spath_release(tpl);
}

/* ---- 13. --show-config 输出：selected_profile、来源标注、秘密脱敏 ---- */
static void test_show_config(void)
{
    char *tpl = spath("templates-show");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.p-sec]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = users\n"
        "checks.users.expected_values.default_password = hunter2\n"
        "scenario_prompts.note = hello\n");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    CHECK(profile_load_all(NULL, "p-sec") == 0);
    char *outp = spath("show-config.txt");
    FILE *f = fopen(outp, "w");
    CHECK(f != NULL);
    if (f) {
        profile_show_config(f);
        fclose(f);
    }
    CHECK(file_contains(outp, "schema_version: v3-m1"));
    CHECK(file_contains(outp, "selected_profile: p-sec"));
    CHECK(file_contains(outp, "selected_explicit: yes"));
    CHECK(file_contains(outp, "builtin-template"));
    /* D5-P1-1：选中画像来自 env 目录，来源如实标 env-template。 */
    CHECK(file_contains(outp, "env-template"));
    CHECK(file_contains(outp, "fix_tier: cp-core"));
    CHECK(file_contains(outp, "candidates:"));
    CHECK(file_contains(outp, "checks.users.expected_values.default_password = ***"));
    CHECK(!file_contains(outp, "hunter2"));
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    free(tf);
    spath_release(outp);
    spath_release(tpl);
}

/* ---- 14. fact 探测选择：os_release.id 与 facts_collect 所读同一份
 * os-release 比对（取数路径与 facts_rooted 一致：ccs_audit_root() 有
 * 效时加前缀，否则读真实 /etc/os-release）。 ---- */
static char *read_os_release_id(void)
{
    const char *root = ccs_audit_root();
    char *path = (root && *root) ? str_fmt("%s/etc/os-release", root)
                                 : xstrdup("/etc/os-release");
    FILE *f = fopen(path, "r");
    free(path);
    if (!f) return NULL;
    char line[512];
    char *id = NULL;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "ID=", 3) != 0) continue;
        char *v = trim(line + 3);
        size_t n = strlen(v);
        while (n > 0 && (v[n - 1] == '\n' || v[n - 1] == '\r' ||
                         v[n - 1] == ' ' || v[n - 1] == '\t')) v[--n] = '\0';
        if (n >= 2 && ((v[0] == '"' && v[n - 1] == '"') ||
                       (v[0] == '\'' && v[n - 1] == '\''))) {
            v[n - 1] = '\0';
            v++;
        }
        if (*v) id = xstrdup(v);
        break;
    }
    fclose(f);
    return id;
}

static void test_fact_detect_select(void)
{
    char *id = read_os_release_id();
    if (!id) {
        printf("SKIP test_fact_detect_select (no os-release ID)\n");
        return;
    }
    char *tpl = spath("templates-fact");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    char *content = str_fmt(
        "[profiles.generic]\n"
        "fix_tier = base\n"
        "enabled_checks = users\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n"
        "\n"
        "[profiles.p-fact]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = firewall\n"
        "detect.0.fact = os_release.id\n"
        "detect.0.expect = %s\n",
        id);
    wfile(tf, content);
    /* D5-P1-1：自动选择改走显式 --config + chdir 沙箱（见文件头注释）。 */
    char *saved_cwd = push_cwd(tpl);
    CHECK(saved_cwd != NULL);
    CHECK(profile_load_all(tf, NULL) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "p-fact") == 0);
    CHECK(profile_selected_explicit() == 0);
    CHECK(profile_selection_ambiguous() == 0);
    pop_cwd(saved_cwd);
    free(content);
    free(tf);
    spath_release(tpl);
    free(id);
}

/* ---- 15. generic 不参与 detect 竞选（M1 协调员补测，见 profile.c
 * 选择步骤注释）：出厂 generic.conf 无 detect 行，空 AND 恒真；若参选，
 * 会在任何链长 1 的唯一匹配上制造平局，使 detect 永远选不出底座。
 * (a) generic（无 detect）+ 唯一命中底座 → 选中底座，不歧义；
 * (b) 底座 detect 改为永不命中 → 零匹配仍回落 generic。---- */
static void test_generic_not_a_detect_candidate(void)
{
    char *osid = read_os_release_id();
    if (!osid) {
        printf("SKIP test_generic_not_a_detect_candidate (no os-release)\\n");
        return;
    }
    free(osid);
    char *tpl = spath("templates-gen-nocand");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.generic]\n"
        "fix_tier = base\n"
        "enabled_checks = users\n"
        "\n"
        "[profiles.p-base]\n"
        "fix_tier = base\n"
        "enabled_checks = firewall\n"
        "detect.0.on_file = /etc/os-release\n"
        "detect.0.exists = true\n");
    /* D5-P1-1：自动选择改走显式 --config + chdir 沙箱（见文件头注释）。
     * 注意：generic 在此仍按名字排除（与来源无关），p-base 的 detect
     * 命中与否决定选中底座还是回落 generic。 */
    char *saved_cwd = push_cwd(tpl);
    CHECK(saved_cwd != NULL);
    CHECK(profile_load_all(tf, NULL) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "p-base") == 0);
    CHECK(profile_selection_ambiguous() == 0);
    wfile(tf,
        "[profiles.generic]\n"
        "fix_tier = base\n"
        "enabled_checks = users\n"
        "\n"
        "[profiles.p-base]\n"
        "fix_tier = base\n"
        "enabled_checks = firewall\n"
        "detect.0.on_file = /nonexistent-xyz-123\n"
        "detect.0.exists = true\n");
    CHECK(profile_load_all(tf, NULL) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
    CHECK(profile_selection_ambiguous() == 0);
    pop_cwd(saved_cwd);
    free(tf);
    spath_release(tpl);
}

/* ---- 16. profile 内 fix_tier_override：解析、继承覆写与校验（M3-C） ---- */
static void test_profile_fix_tier_override(void)
{
    cfg_reset();
    char *f = spath("ov.conf");
    wfile(f,
        "[profiles.ov-base]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = users\n"
        "checks.persistence_cron.fix_tier_override = audit-only\n"
        "checks.sshd.fix_tier_override = base\n"
        "\n"
        "[profiles.ov-child]\n"
        "inherits = ov-base\n"
        "fix_tier = cp-core\n"
        "checks.persistence_cron.fix_tier_override = cp-aggressive\n"
        "checks.firewall.fix_tier_override = audit-only\n");
    CHECK(cfg_load_layered(f, CFG_SRC_EXPLICIT) == 0);
    CHECK(profile_build_candidates() == 0);
    const struct profile *child = profile_find("ov-child");
    const struct profile *base = profile_find("ov-base");
    CHECK(child != NULL);
    CHECK(base != NULL);
    if (child && base) {
        /* 子覆写父：同 check 取子值；父独有项继承；子新增项累加。 */
        CHECK(child->n_ov == 3);
        int got_pc = 0, got_sshd = 0, got_fw = 0;
        for (int i = 0; i < child->n_ov; i++) {
            if (strcmp(child->ov_check[i], "persistence_cron") == 0 &&
                strcmp(child->ov_val[i], "cp-aggressive") == 0) got_pc = 1;
            if (strcmp(child->ov_check[i], "sshd") == 0 &&
                strcmp(child->ov_val[i], "base") == 0) got_sshd = 1;
            if (strcmp(child->ov_check[i], "firewall") == 0 &&
                strcmp(child->ov_val[i], "audit-only") == 0) got_fw = 1;
        }
        CHECK(got_pc);
        CHECK(got_sshd);
        CHECK(got_fw);
        /* 父不受子影响。 */
        CHECK(base->n_ov == 2);
        int base_pc = 0, base_sshd = 0;
        for (int i = 0; i < base->n_ov; i++) {
            if (strcmp(base->ov_check[i], "persistence_cron") == 0 &&
                strcmp(base->ov_val[i], "audit-only") == 0) base_pc = 1;
            if (strcmp(base->ov_check[i], "sshd") == 0 &&
                strcmp(base->ov_val[i], "base") == 0) base_sshd = 1;
        }
        CHECK(base_pc);
        CHECK(base_sshd);
    }
    /* 未知 check id 的 override 建候选失败。 */
    cfg_reset();
    wfile(f,
        "[profiles.ov-bad]\n"
        "fix_tier = base\n"
        "checks.no_such_check_xyz.fix_tier_override = audit-only\n");
    CHECK(cfg_load_layered(f, CFG_SRC_EXPLICIT) == 0);
    CHECK(profile_build_candidates() == -1);
    /* 非法档位值的 override 建候选失败。 */
    cfg_reset();
    wfile(f,
        "[profiles.ov-bad2]\n"
        "fix_tier = base\n"
        "checks.sshd.fix_tier_override = banana\n");
    CHECK(cfg_load_layered(f, CFG_SRC_EXPLICIT) == 0);
    CHECK(profile_build_candidates() == -1);
    /* 形如 checks.<id>.fix_tier_override.extra 的键仍非法。 */
    cfg_reset();
    wfile(f,
        "[profiles.ov-bad3]\n"
        "fix_tier = base\n"
        "checks.sshd.fix_tier_override.extra = audit-only\n");
    CHECK(cfg_load_layered(f, CFG_SRC_EXPLICIT) == 0);
    CHECK(profile_build_candidates() == -1);
    spath_release(f);
}

/* ---- 17. profile 内 override 生效与跨 profile 不泄漏（M3-C） ----
 * 沙箱模板 + 出厂模板双重锁定：选 p-a 时 audit-only 生效、选 p-b 时
 * 不泄漏；显式顶层 override 覆盖 profile 内值；出厂 cp-debian/cp-mint
 * 仍 audit-only；general-linux 亦钉死（M3 协调员裁决：M2 全局生效消除
 * 后，为不让 fallback 画像缺省开放高危后门 fix，底座内同样钉死）。 */
static void test_profile_override_effective(void)
{
    char *tpl = spath("templates-ov");
    mkdir_p(tpl, 0755);
    char *tf = str_fmt("%s/a.conf", tpl);
    wfile(tf,
        "[profiles.p-a]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = users\n"
        "checks.persistence_cron.fix_tier_override = audit-only\n"
        "\n"
        "[profiles.p-b]\n"
        "fix_tier = cp-core\n"
        "enabled_checks = users\n");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    /* 选 p-a：override 生效。 */
    CHECK(profile_load_all(NULL, "p-a") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 0);
    CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_AUDIT_ONLY);
    {
        const char *src = cfg_get("checks.persistence_cron", "fix_tier_source");
        /* D5-P1-1：override 来自 env 目录画像，来源如实标 env-template。 */
        CHECK(src != NULL && strcmp(src, "env-template") == 0);
    }
    /* --show-config：override 来源标注为 profile 名。 */
    char *outp = spath("show-ov.txt");
    FILE *of = fopen(outp, "w");
    CHECK(of != NULL);
    if (of) {
        profile_show_config(of);
        fclose(of);
    }
    CHECK(file_contains(outp,
        "checks.persistence_cron.fix_tier_override = audit-only (source: p-a)"));
    /* 选 p-b：不泄漏，缺省为出厂默认表 audit-only（fix_enabled=0）。
     * M6-B 生产路径回落加载 ./configs/fix_tier_defaults.conf（自检在
     * 仓库根目录运行，表必然读入），表中 persistence_cron 各档均为 0，
     * 故缺省不再开放；p-a 的 override 未泄漏的证据是档位仍为 base
     *（下行），而非 FIX_TIER_AUDIT_ONLY。终审修正：旧期望 ==1 是默认
     * 表从未被加载时的缺省语义，已随 M6-B 接入而失效。 */
    CHECK(profile_load_all(NULL, "p-b") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 0);
    CHECK(fix_tier_check_tier("persistence_cron") == 0);
    /* 显式顶层 override 覆盖 profile 内值（显式 > profile）。 */
    char *ef = spath("explicit-ov.conf");
    wfile(ef,
        "[checks.persistence_cron]\n"
        "fix_tier_override = base\n");
    CHECK(profile_load_all(ef, "p-a") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 1);
    CHECK(fix_tier_check_tier("persistence_cron") == 0);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(ef);
    spath_release(outp);
    free(tf);
    spath_release(tpl);

    /* 出厂模板：cp-debian/cp-mint 自 deep13 B 起 cp-core 放行后门 fix
     * （audit-only 使真机 netcat/zod 永不修复）；general-linux 仍钉死
     * （M3 协调员裁决，2026-12-02：M2 时该 override 全局生效，迁移为逐
     * profile 作用域后，若底座缺省开放，后门 fix（pkill + 隔离二进制）
     * 会在 fallback 画像 general-linux 下默认进入修复候选，与 §5.5 保
     * 守默认相悖；故在 general-linux 内同样钉死，cp-debian/cp-mint
     * 经继承得到，自身段内亦有同值行）。 */
    setenv("CCS_AUDIT_PROFILES_DIR", "configs/profiles", 1);
    CHECK(profile_load_all(NULL, "cp-debian") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 1);
    CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_CP_CORE);
    CHECK(profile_load_all(NULL, "cp-mint") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 1);
    CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_CP_CORE);
    CHECK(profile_load_all(NULL, "general-linux") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 0);
    CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_AUDIT_ONLY);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- 18. 生产路径读出厂 fix_tier 默认值表（审查 P0 回归） ----
 * profile_load_all 必须加载与模板目录同级的 fix_tier_defaults.conf；
 * 否则表中危险项在生产中全部缺省开放（fix_enabled=1）。此处走真实
 * 出厂模板目录（非沙箱），断言 generic（无 override 的 fallback 画像）
 * 与 cp-debian 下 6 项危险项均为 fix_enabled=0。仅在仓库根目录运行
 * 自检时出厂模板存在；否则跳过（不计 CHECK）。 */
static void test_production_fix_tier_defaults_loaded(void)
{
    if (!eng_exists("configs/fix_tier_defaults.conf")) {
        printf("SKIP test_production_fix_tier_defaults_loaded: no factory templates\n");
        return;
    }
    setenv("CCS_AUDIT_PROFILES_DIR", "configs/profiles", 1);
    /* generic：无 override，表中 base=0 必须经生产路径生效。 */
    CHECK(profile_load_all(NULL, "generic") == 0);
    CHECK(fix_tier_check_enabled("apparmor_status") == 0);
    CHECK(fix_tier_check_enabled("auditd_rules") == 0);
    CHECK(fix_tier_check_enabled("aide_integrity") == 0);
    CHECK(fix_tier_check_enabled("services_strict") == 0);
    CHECK(fix_tier_check_enabled("system_hardening") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 0);
    /* cp-debian：fix_tier=cp-core；危险加固项只在 cp-aggressive/full
     * 开放、当前档位下仍须为 0；persistence_cron 自 deep13 B 起经
     * profile override cp-core 放行（真机后门须可修）。 */
    CHECK(profile_load_all(NULL, "cp-debian") == 0);
    CHECK(fix_tier_check_enabled("apparmor_status") == 0);
    CHECK(fix_tier_check_enabled("auditd_rules") == 1);
    /* deep14 B：aide 安全栈回 cp-core（cp 画像 override 重开） */
    CHECK(fix_tier_check_enabled("aide_integrity") == 1);
    CHECK(fix_tier_check_enabled("security_tools") == 1);
    CHECK(fix_tier_check_enabled("fail2ban") == 1);
    CHECK(fix_tier_check_enabled("auditd_config") == 1);
    CHECK(fix_tier_check_enabled("services_strict") == 0);
    CHECK(fix_tier_check_enabled("system_hardening") == 1);
    CHECK(fix_tier_check_enabled("persistence_cron") == 1);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

int m1_profile_selftest_failures(void) { return g_fail; }

void run_m1_profile_selftests(void)
{
    char tmpl[] = "/tmp/ccs-m1-profile-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m1_profile: mkdtemp failed\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_layered_sources();
    test_inherits_merge();
    test_inherits_cycle();
    test_unknown_parent();
    test_unknown_check();
    test_detect_index_gap();
    test_detect_merge_targets();
    test_explicit_skips_detect();
    test_zero_match_fallback_generic();
    test_zero_match_no_generic();
    test_ambiguous_fallback_generic();
    test_profile_source_layers();
    test_show_config();
    test_fact_detect_select();
    test_generic_not_a_detect_candidate();
    test_profile_fix_tier_override();
    test_profile_override_effective();
    test_production_fix_tier_defaults_loaded();

    printf("m1_profile selftest: %d/%d PASS\n", g_pass, g_pass + g_fail);
    /* 恢复干净全局状态，供后续自检组使用。 */
    cfg_reset();
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    profile_build_candidates();
    rm_rf(g_sandbox);
}
