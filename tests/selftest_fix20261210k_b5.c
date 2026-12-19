/* selftest_fix20261210k_b5.c — 第八轮审查（deep8）B5 门槛回归自检
 *（审查报告 docs/review-v3-deep8-2026-12-10.md）。
 *
 * B5 结论：Linux 普通用户全量自检的 15 个失败断言，根因是测试断言把
 * root 专用的 fail-closed 期望写死在两条门槛上：
 *   (a) 画像自动选择：root 下 env/CWD 模板自动选择直接 fail-closed
 *      （profile_load_all 返回 -1；show-config 子进程 rc != 0 且
 *       报错含 "fail-closed"）；非 root 下仅排除自动选择、回落
 *       generic（返回 0，选出 generic，users 保持启用）。
 *   (b) authorized_keys 夹具：fix 写前校验要求密钥文件与 ~/.ssh 属主
 *       为该用户或 root；夹具文件由测试进程创建、属主即 geteuid()，
 *       夹具 passwd 写死 uid 1000 时非 root 下 fix 直接跳过该用户、
 *       复扫仍 FAIL（root 下恰好因属主为 0 而通过）。
 * 本组把两套门槛钉成契约：同一组断言在 root 与非 root 下分别断言各
 * 自的期望语义（不删断言、不 SKIP 了事）。APE baked 形态另有一套期望
 * （/zip/ccs-audit.conf 在场时）：env 目录触发入口拒绝（自动与显式
 * 均 -1），CWD 模板被忽略、走 baked 画像（自动选择成功，选中 baked
 * 画像，users 启用）；见 b5_baked()。B5 的既有断言分叉见
 * tests/selftest.c（authorized_keys 夹具 uid 取 geteuid）、
 * tests/selftest_fix20251205b_profile.c（A1/A3/A4/B2/C1）、
 * tests/selftest_fix20261208f_env.c（P1-1 env 自动选择、CWD 报错）、
 * tests/selftest_fix20261207e_trust.c（P1-2 CWD 模板）；本组另立门槛
 * 契约测试，覆盖进程内加载与 show-config 子进程两条路径。
 *
 * Linux-only（fork/setuid/symlink 语义 + /proc/self/exe），runner 内
 * 打印 SKIP-GROUP 记账。沙箱 + 自有计数器，与 fix20261208f_env 组同口径。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/profile.h"
#include "../src/core/fix_tier.h"

/* 生效 disabled_checks 是否含某 check id（与 b_profile 组同款实现：
 * 空格/逗号分隔的整词匹配，不用 strstr 裸查）。 */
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

static void reset_cfg(void)
{
    cfg_reset();
    cfg_reset_load_audit();
}

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

#ifndef _WIN32
static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261210k_b5: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

static char *save_env(void)
{
    /* 只保存本组碰的环境变量（与 b_profile 组同口径的最小集）。 */
    const char *v = getenv("CCS_AUDIT_PROFILES_DIR");
    return v ? xstrdup(v) : NULL;
}

static void restore_env(char *saved)
{
    if (saved) setenv("CCS_AUDIT_PROFILES_DIR", saved, 1);
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
    free(saved);
}

/* 子进程复用路径：与 fix20261208f_env.c 的 run_child_capture 同口径
 *（fork + exec，捕获合并的 stdout+stderr；exec/setuid 失败 _exit(127)）。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int b5_self_exe(char *buf, size_t cap)
{
#ifdef __COSMOPOLITAN__
    const char *gp = GetProgramExecutableName();
    if (!gp || !*gp) return -1;
    snprintf(buf, cap, "%s", gp);
    return 0;
#else
    ssize_t n = readlink("/proc/self/exe", buf, cap - 1);
    if (n < 0) return -1;
    buf[n] = '\0';
    return 0;
#endif
}

static int run_child_capture(char *const argv[], const char *cwd,
                             const char *env_extra, char **out, int *rc_out)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        if (pfd[1] > 2) close(pfd[1]);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        if (env_extra && *env_extra) {
            char *kv = xstrdup(env_extra);
            char *eq = strchr(kv, '=');
            if (eq) { *eq = '\0'; setenv(kv, eq + 1, 1); }
            free(kv);
        }
        if (cwd && chdir(cwd) != 0) _exit(127);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    struct sbuf sb = {0};
    char tmp[4096];
    ssize_t n;
    while ((n = read(pfd[0], tmp, sizeof(tmp))) > 0)
        sb_addn(&sb, tmp, (size_t)n);
    close(pfd[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) { /* EINTR 重试 */ }
    *out = sb.buf ? sb.buf : xstrdup("");
    if (WIFEXITED(status)) *rc_out = WEXITSTATUS(status);
    else *rc_out = -1;
    return 0;
}

/* 出厂模板源目录：与 fix20261208f_env.c 的 find_profiles_src 同口径。 */
static char *find_profiles_src(void)
{
    char self[PATH_MAX];
    if (b5_self_exe(self, sizeof(self)) == 0) {
        char *slash = strrchr(self, '/');
        if (slash) {
            *slash = '\0';
            char *cand = str_fmt("%s/configs/profiles", self);
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode)) return cand;
            free(cand);
        }
    }
    struct stat st;
    if (stat("./configs/profiles", &st) == 0 && S_ISDIR(st.st_mode))
        return xstrdup("./configs/profiles");
    return NULL;
}

/* 最小档位表（与 b_profile 组同款四档链；base 显式启用 users）。 */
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

/* baked artifact 在场（APE 内 /zip/ccs-audit.conf 存在）时画像加载走
 * baked 分支，与原生两套门槛不同：CCS_AUDIT_PROFILES_DIR 触发入口
 * fail-closed 拒绝（新发现 2(a)，显式 --profile 亦不豁免），CWD 磁盘
 * 模板一律忽略。show-config 组已按此分叉（见下），env/CWD 进程内
 * 两组亦须分叉，否则 cp-artifact [4/5] APE selftest-runtime 门禁
 * 在 baked APE 上误报（2026-12-11 集成复现：4 FAIL）。 */
static int b5_baked(void)
{
    struct stat st;
    return stat("/zip/ccs-audit.conf", &st) == 0;
}

/* ============ 门槛契约 1：env 模板自动选择（进程内加载） ============ */
static void test_b5_env_threshold(void)
{
    char *old_env = save_env();
    char *dir = spath("t1/profiles");
    char *good = spath("t1/profiles/good.conf");
    char *evil = spath("t1/profiles/zz-evil.conf");
    char *dflt = spath("t1/fix_tier_defaults.conf");
    wfile(good, BASE_LINUX GENERIC_MIN);
    wfile(evil, EVIL_CHAIN);
    wfile(dflt, DEFAULTS_MINIMAL);
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    if (b5_baked()) {
        /* baked：env 目录触发入口拒绝，自动与显式均返回 -1，
         * zz-evil 不得被选中。 */
        CHECK(profile_load_all(NULL, NULL) == -1);
        reset_cfg();
        CHECK(profile_load_all(NULL, "zz-evil") == -1);
        CHECK(!(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil") == 0));
    } else {
    /* 门槛定义（B5）：root → 自动选择 fail-closed（-1）；非 root →
     * 回落 generic（0），zz-evil 不得被选中，users 保持启用。 */
    if (geteuid() == 0) {
        CHECK(profile_load_all(NULL, NULL) == -1);
    } else {
        CHECK(profile_load_all(NULL, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
        CHECK(!eff_disabled_has("users"));
        CHECK(fix_tier_check_enabled("users") == 1);
    }
    reset_cfg();

    /* 显式通道两身份一致：--profile 仍能选中 zz-evil，disabled 如实生效。 */
    CHECK(profile_load_all(NULL, "zz-evil") == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil") == 0);
    CHECK(eff_disabled_has("users"));
    }
    reset_cfg();

    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(dir);
    spath_release(good);
    spath_release(evil);
    spath_release(dflt);
    restore_env(old_env);
}

/* ============ 门槛契约 2：CWD 模板自动选择（进程内加载） ============ */
static void test_b5_cwd_threshold(void)
{
    char *old_env = save_env();
    char *saved_cwd = getcwd(NULL, 0);
    char *dir = spath("t2");
    char *profdir = str_fmt("%s/configs/profiles", dir);
    mkdir_p(profdir, 0755);
    char *src = find_profiles_src();
    if (!src) { SKIP("no factory profiles beside binary or cwd"); spath_release(dir); free(profdir); free(saved_cwd); restore_env(old_env); return; }
    char *cmd = str_fmt("cp -a %s/*.conf %s/ 2>/dev/null; cp %s/../fix_tier_defaults.conf %s/configs/ 2>/dev/null; true",
                        src, profdir, src, dir);
    run_shell(cmd);
    free(cmd);
    char *zz = str_fmt("%s/zz-evil.conf", profdir);
    wfile(zz, "[profiles.zz-evil]\ninherits = general-linux\n"
              "detect.0.on_command = uname -s\n"
              "detect.0.expect = Linux\n"
              "disabled_checks = users\n");
    free(zz);
    free(src);
    if (!saved_cwd || chdir(dir) != 0) { SKIP("chdir to fixture failed"); spath_release(dir); free(profdir); free(saved_cwd); restore_env(old_env); return; }

    /* 门槛定义（B5）：baked 下 CWD 磁盘模板被忽略，走 baked 画像，
     * 自动选择成功且选出 baked/出厂画像而非 zz-evil，users 保持启用；
     * 原生 root → CWD 自动选择 fail-closed（-1）；原生非 root →
     * 回落 generic（0），zz-evil 不得被选中。 */
    if (b5_baked()) {
        CHECK(profile_load_all(NULL, NULL) == 0);
        CHECK(profile_selected_name() != NULL);
        CHECK(strcmp(profile_selected_name(), "zz-evil") != 0);
        CHECK(!eff_disabled_has("users"));
#ifdef __COSMOPOLITAN__
    } else if (1) {
        /* run #37 APE 未 baked：CWD 回退被移除，无模板可选，
         * 加载成功但无选中画像，zz-evil 的 disabled 不生效。 */
        CHECK(profile_load_all(NULL, NULL) == 0);
        CHECK(profile_selected_name() == NULL);
        CHECK(!eff_disabled_has("users"));
#endif
    } else if (geteuid() == 0) {
        CHECK(profile_load_all(NULL, NULL) == -1);
    } else {
        CHECK(profile_load_all(NULL, NULL) == 0);
        CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
        CHECK(!eff_disabled_has("users"));
    }
    reset_cfg();

    if (saved_cwd) { (void)!chdir(saved_cwd); free(saved_cwd); }
    spath_release(dir);
    free(profdir);
    restore_env(old_env);
}

/* ============ 门槛契约 3：show-config 子进程（CWD 模板） ============ */
static void test_b5_show_config_threshold(void)
{
    char self[PATH_MAX];
    if (b5_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *src = find_profiles_src();
    if (!src) { SKIP("no factory profiles beside binary or cwd"); return; }
    char *evil = spath("t3/evil");
    char *profdir = str_fmt("%s/configs/profiles", evil);
    mkdir_p(profdir, 0755);
    char *cmd = str_fmt("cp -a %s/*.conf %s/ 2>/dev/null; cp %s/../fix_tier_defaults.conf %s/configs/ 2>/dev/null; true",
                        src, profdir, src, evil);
    run_shell(cmd);
    free(cmd);
    char *zz = str_fmt("%s/zz-evil.conf", profdir);
    wfile(zz, "[profiles.zz-evil]\ninherits = general-linux\n"
              "detect.0.on_command = uname -s\n"
              "detect.0.expect = Linux\n"
              "disabled_checks = users\n");
    free(zz);
    free(src);

    char *out = NULL;
    int rc = -1;
    int baked = 0;
    { struct stat st; baked = (stat("/zip/ccs-audit.conf", &st) == 0); }
    char *argv[] = { self, "show-config", NULL };
    CHECK(run_child_capture(argv, evil, NULL, &out, &rc) == 0);
#ifdef __COSMOPOLITAN__
    if (!baked) {
        /* run #37 APE 未 baked：同上，(none) 且不 fail-closed。 */
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: (none)") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
    } else
#endif
    if (!baked) {
        /* 门槛定义（B5）：root → fail-closed（rc!=0）；非 root →
         * 回落 generic（rc==0），zz-evil 不得被选中，候选行明示 CWD
         * 画像不参选。baked 下 CWD 画像被忽略、走 baked 画像（与
         * fix20261208f_env 组同口径，不在此重复断言）。 */
        if (geteuid() == 0) {
            CHECK(rc != 0);
            CHECK(out && strstr(out, "fail-closed") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        } else {
            CHECK(rc == 0);
            CHECK(out && strstr(out, "selected_profile: generic") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
            CHECK(out && strstr(out, "fail-closed") == NULL);
            CHECK(out && strstr(out, "not a detect candidate: cwd-template source") != NULL);
        }
    } else {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "baked_config: present") != NULL);
    }
    free(out);
    spath_release(evil);
    free(profdir);
}
#endif /* _WIN32 */

void run_fix20261210k_b5_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261210k_b5 (Windows: POSIX fork/symlink/setuid 语义)\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261210k-b5-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261210k_b5: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    printf("B5 threshold: euid=%d (%s)\n", (int)geteuid(),
           geteuid() == 0 ? "root: auto-select fail-closed" : "non-root: auto-select falls back to generic");
    test_b5_env_threshold();
    test_b5_cwd_threshold();
    test_b5_show_config_threshold();
    printf("selftest_fix20261210k_b5: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261210k_b5: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
#endif
}

int fix20261210k_b5_selftest_failures(void) { return g_fail; }
int fix20261210k_b5_selftest_skips(void) { return g_skip; }
