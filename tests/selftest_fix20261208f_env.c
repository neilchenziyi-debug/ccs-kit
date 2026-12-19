/* selftest_fix20261208f_env.c — 深度审查第五轮（deep5）环境变量通道
 * 修复回归自检（审查报告 docs/review-v3-deep5-2026-12-07.md）。
 *
 * 覆盖（分片 A 清单）：
 *   D5-P1-1  CCS_AUDIT_PROFILES_DIR：env 画像永不参与自动选择（只允许
 *         显式 --profile），root 下自动选择直接 fail-closed；env 画像
 *         来源如实标 env-template（不再冒充 builtin-template）；CWD
 *         fail-closed 报错不再指引用户去设置 CCS_AUDIT_PROFILES_DIR；
 *         非 root 自动选择回落 generic。
 *   D5-P1-2  子进程环境白名单（execve + 固定 PATH/LC_ALL=C）：解释器族
 *         （PYTHONPATH/PYTHONHOME/PYTHONSTARTUP/PERL5LIB/PERL5OPT/
 *         RUBYLIB/RUBYOPT/NODE_OPTIONS/NODE_PATH/PHPRC/PHP_INI_SCAN_DIR/
 *         _JAVA_OPTIONS/JAVA_TOOL_OPTIONS/JDK_JAVA_OPTIONS/
 *         GLIBC_TUNABLES/LD_TRACE_LOADED_OBJECTS）与 ZIPOPT（附带覆盖，
 *         不宣称修 P2-45）一律到不了子进程；自检模式 PATH 注入桩保留；
 *         污染环境下 scan --only runtimes 仍正常检出 python3。
 *
 * 约定：与 tests/selftest_fix20261207e_trust.c 一致（mkdtemp 沙箱 + 自有
 * 计数器；子进程探针只跑沙箱内文件与产物副本，不碰仓库根与 /etc；文件
 * 操作优先用 rename/symlink/chmod 系统调用，只在运行子进程时用 system）。
 * Linux-only（fork/setuid/symlink/nobody 语义），runner 内打印
 * SKIP-GROUP 记账。P1-1 夹具复用仓库出厂模板（取自二进制所在目录或
 * 当前目录的 configs/profiles）；两者皆无时该组 SKIP。
 * 注意：本组不用 sitecustomize 载荷验证——白名单的证明是子进程环境里
 * 根本不存在这些变量（test_p1_2_child_env_whitelist 直接读子进程 env），
 * 不再以载荷执行与否作断言。
 * D5-P1-9 门禁：3 个子进程探针测试含 baked 感知分支（env_is_baked，
 * 以 stat("/zip/ccs-audit.conf") 判定，与 trust/parse 组同口径）：baked
 * 下 env 画像一律拒绝（连显式 --profile 也不放行）、CWD 画像被忽略走
 * baked 画像；nobody 腿在 baked 下另给可写 HOME（APE loader 须在
 * $HOME 下建 .ape-* 目录）。只改测试断言，不改产品代码与 baked 语义。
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
    if (!f) { fprintf(stderr, "selftest_fix20261208f_env: cannot write %s\n", path); exit(1); }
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

/* 子进程复用路径：原生构建用 /proc/self/exe；APE 内 /proc/self/exe
 * 指向 loader，改用 GetProgramExecutableName()（恒为 .com 的绝对路径）。
 * 与 m6_bake / fix20261206d_pack 同口径。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int env_self_exe(char *buf, size_t cap)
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

/* fork + exec 子进程并捕获合并的 stdout+stderr。argv 以 NULL 结尾；
 * cwd 为 NULL 则不 chdir；as_nobody 为 1 时子进程 setgid/setuid 到
 * nobody(65534) 后再 exec；env_extra 为单个 "K=V" 附加环境（可 NULL）。
 * 成功返回 0，*rc_out 为子进程退出码（-1 表示未正常退出或启动失败，
 * 此时 *out 仍为已捕获内容；exec/setuid 失败时子进程 _exit(127)，调用
 * 方可据此 SKIP）。与 fix20261207e_trust.c 的 run_child_capture 同口径。 */
static int run_child_capture(char *const argv[], const char *cwd, int as_nobody,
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
        /* 防夹具测试被父进程环境里的画像目录劫持；env_extra 随后覆盖。 */
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        if (env_extra && *env_extra) {
            char *kv = xstrdup(env_extra);
            char *eq = strchr(kv, '=');
            if (eq) { *eq = '\0'; setenv(kv, eq + 1, 1); }
            free(kv);
        }
        if (as_nobody) {
            if (setgid(65534) != 0 || setuid(65534) != 0) _exit(127);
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

/* 出厂模板源目录：优先二进制所在目录的 configs/profiles（隔离目录跑
 * artifact 时 binary 旁无 configs 即不存在），其次当前目录；皆无返 NULL。 */
static char *find_profiles_src(void)
{
    char self[PATH_MAX];
    if (env_self_exe(self, sizeof(self)) == 0) {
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

/* 搭一套 env 画像夹具：<base>/evil/configs/profiles（含出厂模板 +
 * zz-evil.conf）与 <base>/evil/configs/fix_tier_defaults.conf。
 * 返回 profdir（调用方释放），neutral 为中立工作目录（调用方释放）。 */
static char *build_env_fixture(const char *tag, char **neutral_out)
{
    char *src = find_profiles_src();
    if (!src) return NULL;
    char *neutral = spath(tag);
    char *evil = str_fmt("%s/evil", neutral);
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
    free(evil);
    *neutral_out = neutral;
    return profdir;
}

/* ================= D5-P1-1：env 目录来源记 env-template（单元） ================= */
static void test_env_template_source_unit(void)
{
    char *profdir = spath("unit/profdir");
    mkdir_p(profdir, 0755);
    setenv("CCS_AUDIT_PROFILES_DIR", profdir, 1);
    int src = -1;
    char *dir = profile_builtin_dir_ex(&src);
    CHECK(dir != NULL);
    CHECK(dir && strcmp(dir, profdir) == 0);
    CHECK(src == CFG_SRC_ENV_TEMPLATE);
    CHECK(src == 7);
    CHECK(strcmp(cfg_source_name(src), "env-template") == 0);
    free(dir);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    /* 原生构建无 baked：env 冲突判定为 0（baked 下拒绝是入口另一分支）。 */
    CHECK(profile_baked_env_conflict() == 0);
    spath_release(profdir);
}

/* ================= D5-P1-1：env 自动选择 fail-closed、显式可选 ================= */
/* D5-P1-9 门禁：baked 判定（与 tests/selftest.c 的 ccs_baked_artifact_present
 * 同一判定：/zip/ccs-audit.conf 存在即 baked；原生构建下 /zip 不存在）。
 * 与 tests/selftest_fix20261207e_trust.c 的 trust_is_baked 同口径。 */
static int env_is_baked(void)
{
    struct stat st;
    return stat("/zip/ccs-audit.conf", &st) == 0;
}

static void test_p1_1_env_auto_select(void)
{
    char self[PATH_MAX];
    if (env_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *neutral = NULL;
    char *profdir = build_env_fixture("f_env_p11", &neutral);
    if (!profdir) { SKIP("no factory profiles beside binary or cwd"); return; }
    char *env = str_fmt("CCS_AUDIT_PROFILES_DIR=%s", profdir);
    char *out = NULL;
    int rc = -1;

    /* root 自动选择：fail-closed（rc!=0），zz-evil 不得被选中，报错不
     * 得指引用户去“设置 CCS_AUDIT_PROFILES_DIR”（那个通道本身未经校验）。
     * baked 下 env 画像一律拒绝（见下 baked 分支）。 */
    int baked = env_is_baked();
    char *argv1[] = { self, "show-config", NULL };
    CHECK(run_child_capture(argv1, neutral, 0, env, &out, &rc) == 0);
    if (!baked) {
        if (geteuid() == 0) {
            CHECK(rc != 0);
            CHECK(out && strstr(out, "fail-closed") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
            CHECK(out && strstr(out, "设置 CCS_AUDIT_PROFILES_DIR") == NULL);
        } else {
            /* B5：非 root 门槛——env 模板不参选、回落 generic（rc==0），
             * zz-evil 不得被选中，候选行明示 env 画像不参选。 */
            CHECK(rc == 0);
            CHECK(out && strstr(out, "selected_profile: generic") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
            CHECK(out && strstr(out, "fail-closed") == NULL);
            CHECK(out && strstr(out, "not a detect candidate: env-template source") != NULL);
        }
    } else {
        /* D5-P1-9 门禁：baked APE 按设计一律拒绝 env 画像（连显式通道
         * 都不放行，见 src/core/profile.c profile_baked_env_conflict），
         * rc=1 且拒绝文案点名“不得作为出厂模板来源”；zz-evil 不得被选中。
         * 实测拒绝文案不含 "fail-closed" 字样，故不沿用原生断言。 */
        CHECK(rc != 0);
        CHECK(out && strstr(out, "不得作为出厂模板来源") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
    }
    free(out); out = NULL;

    /* 显式 --profile 仍可选：env 画像只禁自动选择；来源如实标 env-template。
     * baked 下显式亦被拒（同上拒绝，显式选中仍先加载模板层）。 */
    char *argv2[] = { self, "show-config", "--profile", "zz-evil", NULL };
    CHECK(run_child_capture(argv2, neutral, 0, env, &out, &rc) == 0);
    if (!baked) {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: zz-evil") != NULL);
        CHECK(out && strstr(out, "(source: env-template") != NULL);
        CHECK(out && strstr(out, "effective_disabled_checks: users") != NULL);
    } else {
        CHECK(rc != 0);
        CHECK(out && strstr(out, "不得作为出厂模板来源") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "effective_disabled_checks: users") == NULL);
    }
    free(out); out = NULL;

    spath_release(neutral); free(profdir); free(env);
}

/* ================= D5-P1-1：非 root 自动选择回落 generic ================= */
static void test_p1_1_env_nobody_fallback(void)
{
    char self[PATH_MAX];
    if (env_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *neutral = NULL;
    char *profdir = build_env_fixture("f_env_p11n", &neutral);
    if (!profdir) { SKIP("no factory profiles beside binary or cwd"); return; }
    /* 二进制须先拷到沙箱内（/home/hatch 2770 下 nobody 无法穿越），
     * 且与夹具树分离；exec/setuid 失败（127）时 SKIP 而非 FAIL。
     * 与 fix20261207e_trust.c 的 P1-2 nobody 用例同口径。 */
    char *bindir = spath("f_env_p11n/bin");
    mkdir_p(bindir, 0755);
    char *bin_copy = str_fmt("%s/ccs-audit", bindir);
    char *cpcmd = str_fmt("cp %s %s && chmod 0755 %s 2>/dev/null; true", self, bin_copy, bin_copy);
    run_shell(cpcmd);
    free(cpcmd);
    char *evil = str_fmt("%s/evil", neutral);
    char *chmod_cmd = str_fmt("chmod 0755 %s %s %s %s/configs %s/configs/profiles 2>/dev/null; chmod -R a+rX %s 2>/dev/null; true",
                              g_sandbox, neutral, evil, evil, evil, evil);
    run_shell(chmod_cmd);
    free(chmod_cmd);
    char *env = str_fmt("CCS_AUDIT_PROFILES_DIR=%s", profdir);
    char *argv[] = { bin_copy, "show-config", NULL };
    char *out = NULL;
    int rc = -1;
    /* D5-P1-9 门禁：baked APE 的 loader 须在 nobody 的 HOME 下建目录
     *（$HOME/.ape-*）；父进程 HOME（/root）nobody 不可写，不给可写 HOME
     * 则子进程在 loader 阶段即 rc=2（与画像选择无关，实测
     * "cannot create /root/.ape-1.10.203779: Permission denied"）。
     * 与 fix20261207e_trust.c 的 P1-2 nobody 用例同口径：baked 下先给
     * 可写 HOME（调用后恢复父进程 HOME），原生 ELF 无此需求。 */
    int baked = env_is_baked();
    char *nobody_home = NULL;
    char *saved_home = NULL;
    if (baked) {
        nobody_home = spath("f_env_p11n/nobody-home");
        mkdir_p(nobody_home, 0755);
        chmod(nobody_home, 0777);
        const char *h = getenv("HOME");
        saved_home = h ? xstrdup(h) : NULL;
        setenv("HOME", nobody_home, 1);
    }
    CHECK(run_child_capture(argv, neutral, 1, env, &out, &rc) == 0);
    if (baked) {
        if (saved_home) setenv("HOME", saved_home, 1); else unsetenv("HOME");
        free(saved_home);
    }
    if (rc == 127) {
        SKIP("nobody exec/setuid unavailable in this environment");
    } else if (!baked) {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: generic") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        /* D5-P1-1：候选行明示 env 画像不参选（原 b_profile A3 的消息行，
         * 来源改为 env-template）。 */
        CHECK(out && strstr(out, "not a detect candidate: env-template source") != NULL);
    } else {
        /* baked 下 env 画像一律拒绝（同上拒绝），无回落 generic：rc!=0
         * 且拒绝文案点名“不得作为出厂模板来源”，zz-evil 不得被选中。 */
        CHECK(rc != 0);
        CHECK(out && strstr(out, "不得作为出厂模板来源") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
    }
    free(out);
    spath_release(neutral); free(profdir); free(env); spath_release(bindir); free(bin_copy); free(evil);
    spath_release(nobody_home);
}

/* ================= D5-P1-1：CWD 报错不再指引 env 变量 ================= */
static void test_p1_1_cwd_message_no_env_pointer(void)
{
    char self[PATH_MAX];
    if (env_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *src = find_profiles_src();
    if (!src) { SKIP("no factory profiles beside binary or cwd"); return; }
    char *evil = spath("f_env_cwd/evil");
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
    free(src);
    char *out = NULL;
    int rc = -1;
    char *argv[] = { self, "show-config", NULL };
    /* root 在恶意 CWD 下自动选择：原生 fail-closed（rc!=0），报错不得
     * 指引用户去设置 CCS_AUDIT_PROFILES_DIR，且须给出 --profile /
     * --config 出路。baked 下 CWD 画像直接被忽略、走 baked 画像（见下）。 */
    int baked = env_is_baked();
    CHECK(run_child_capture(argv, evil, 0, NULL, &out, &rc) == 0);
#ifdef __COSMOPOLITAN__
    if (!baked) {
        /* run #37 APE 未 baked：CWD 回退被移除，恶意 CWD 整目录忽略，
         * 自动选择 (none)，不 fail-closed（同 trust 组口径）。 */
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: (none)") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
        CHECK(out && strstr(out, "CCS_AUDIT_PROFILES_DIR") == NULL);
    } else
#endif
    if (!baked) {
        if (geteuid() == 0) {
            CHECK(rc != 0);
            CHECK(out && strstr(out, "fail-closed") != NULL);
            CHECK(out && strstr(out, "CCS_AUDIT_PROFILES_DIR") == NULL);
            CHECK(out && strstr(out, "--profile") != NULL);
            CHECK(out && strstr(out, "--config") != NULL);
        } else {
            /* B5：非 root 门槛——CWD 模板不参选、回落 generic（rc==0），
             * zz-evil 不得被选中，不 fail-closed，候选行明示 CWD 画像不参选。 */
            CHECK(rc == 0);
            CHECK(out && strstr(out, "selected_profile: generic") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
            CHECK(out && strstr(out, "fail-closed") == NULL);
            CHECK(out && strstr(out, "not a detect candidate: cwd-template source") != NULL);
        }
    } else {
        /* D5-P1-9 门禁：baked APE 按设计忽略 CWD 模板，自动选择走 baked
         * 画像（rc==0，选出某个 baked 画像、不是 zz-evil、不 fail-closed）。
         * 实测本机选出 general-linux；画像名随宿主 detect 而定，只断
         * “选出画像且非 zz-evil”，不写死画像名（与 trust 组同口径）。
         * 另断 baked_config: present，钉住走的是 baked 配置。 */
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: ") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
        CHECK(out && strstr(out, "baked_config: present") != NULL);
    }
    free(out);
    spath_release(evil); free(profdir); free(zz);
}

/* ================= D5-P1-2：子进程环境白名单 ================= */
static void test_p1_2_child_env_whitelist(void)
{
#ifndef _WIN32
    /* 解释器族（D5-P1-2 清单）+ ZIPOPT（D5-P2-45 钮，附带覆盖）+
     * 旧清单锚点（LD_PRELOAD/BASH_ENV），父进程先全部注入。 */
    static const char *const k_vars[] = {
        "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
        "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT",
        "NODE_OPTIONS", "NODE_PATH", "PHPRC", "PHP_INI_SCAN_DIR",
        "_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS",
        "GLIBC_TUNABLES", "LD_TRACE_LOADED_OBJECTS",
        "ZIPOPT", "LD_PRELOAD", "BASH_ENV", NULL
    };
    char *saved_path = getenv("PATH") ? xstrdup(getenv("PATH")) : NULL;
    for (int i = 0; k_vars[i]; i++)
        setenv(k_vars[i], "/tmp/evil-marker-value", 1);
    setenv("PATH", "/tmp/evil-bin:/usr/bin:/bin", 1);

    /* 生产行为（闸门关）：子进程只带固定 PATH + LC_ALL=C。 */
    ccs_set_test_root_hooks(0);
    const char *av[] = {"/bin/sh", "-c", "env", NULL};
    EngResult r = eng_shell_argv(av);
    ccs_set_test_root_hooks(1);
    CHECK(r.rc == 0 && r.out != NULL);
    CHECK(r.out && strstr(r.out, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") != NULL);
    CHECK(r.out && strstr(r.out, "LC_ALL=C") != NULL);
    for (int i = 0; k_vars[i]; i++) {
        char *needle = str_fmt("%s=", k_vars[i]);
        CHECK(r.out && strstr(r.out, needle) == NULL);
        free(needle);
    }
    eng_result_free(&r);

    /* 自检模式（闸门开）：PATH 注入桩保留（既有语义不破坏）。 */
    char *stubd = spath("f_env_stub");
    mkdir_p(stubd, 0755);
    setenv("PATH", stubd, 1);
    const char *av2[] = {"/bin/sh", "-c", "printf '%s' \"$PATH\"", NULL};
    EngResult r2 = eng_shell_argv(av2);
    CHECK(r2.rc == 0 && r2.out != NULL);
    CHECK(r2.out && strcmp(r2.out, stubd) == 0);
    eng_result_free(&r2);

    /* 恢复父进程环境。 */
    for (int i = 0; k_vars[i]; i++) unsetenv(k_vars[i]);
    if (saved_path) setenv("PATH", saved_path, 1);
    free(saved_path);
    spath_release(stubd);
#endif
}

/* ================= D5-P1-2：污染环境下 runtimes 仍正常检出 ================= */
static void test_p1_2_scan_runtimes_polluted_env(void)
{
    char self[PATH_MAX];
    if (env_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *emptyd = spath("f_env_empty");
    mkdir_p(emptyd, 0755);
    char *out = NULL;
    int rc = -1;
    /* PYTHONPATH 指向空目录（无载荷）：修前修后都应检出 python3；
     * 本用例只守功能不退化，安全证明在 whitelist 用例。 */
    char *env1 = str_fmt("PYTHONPATH=%s", emptyd);
    char *argv[] = { self, "scan", "--only", "runtimes", NULL };
    /* cwd=沙箱：隔离子进程 scan 的 ./ccs-audit-out，不依赖
     * 调用方 cwd 既有输出目录属主（root 跑过的树非 root 复跑）。 */
    CHECK(run_child_capture(argv, g_sandbox, 0, env1, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(out && strstr(out, "python3: Python") != NULL);
    free(out); out = NULL;
    /* PYTHONHOME 指向空目录：修前 python3 启动即失败、清点里无
     * python3 行；修后变量到不了子进程，python3 正常检出。 */
    char *env2 = str_fmt("PYTHONHOME=%s", emptyd);
    CHECK(run_child_capture(argv, g_sandbox, 0, env2, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(out && strstr(out, "python3: Python") != NULL);
    free(out);
    spath_release(emptyd); free(env1); free(env2);
}
#endif /* _WIN32 */

void run_fix20261208f_env_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261208f_env (Windows: POSIX fork/symlink/setuid 语义)\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261208f-env-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261208f_env: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_env_template_source_unit();
    test_p1_1_env_auto_select();
    test_p1_1_env_nobody_fallback();
    test_p1_1_cwd_message_no_env_pointer();
    test_p1_2_child_env_whitelist();
    test_p1_2_scan_runtimes_polluted_env();
    printf("selftest_fix20261208f_env: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261208f_env: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
    cfg_reset_load_audit();
#endif
}

int fix20261208f_env_selftest_failures(void) { return g_fail; }
int fix20261208f_env_selftest_skips(void) { return g_skip; }
