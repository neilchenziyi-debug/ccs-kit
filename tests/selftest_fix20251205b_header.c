/* selftest_fix20251205b_header.c — 新发现 2 (b)（复审报告
 * docs/review-v3-verify-2026-12-05.md §二 新发现 2）回归自检：
 * scan/report 输出头部始终显示 selected_profile 及其来源。
 *
 * 背景：复审动态实证——scan/report 输出完全不提及当前选中的
 * profile（main.c/report.c 只有 show-config 提及 selected_profile），
 * 恶意画像被自动选中后操作者无任何信号。修复：新增
 * profile_print_selected_header()（src/core/profile.c，与 show-config
 * 同一口径同一行格式：selected_profile: <名> (source: <来源>,
 * explicit: yes/no)，来源取选中画像的定义层 cfg_source_name），
 * cmd_scan 在 load_config 后即打印（--json 时走 stderr，保 stdout
 * 为单一 JSON 数组）；report_write_text 在标题行后打印同一行。
 * 头部经 fprintf_term 输出（画像名来自配置文件，须过
 * sanitize_terminal；复审新发现 1 的同族面）。
 *
 * 覆盖：
 *  (A) 自动选择：头部为 base-linux（source: explicit,
 *      explicit: no），行格式逐字相等。D5-P1-1：模板自动选择经 env
 *      目录在 root 下已 fail-closed，改走显式 --config 自动选择。
 *  (B) 显式 --profile：头部为 zz-evil（source: env-template,
 *      explicit: yes）——来源是画像定义层，显式与否另由 explicit
 *      标志表达（与 show-config 的 selected_explicit 同一数据）。
 *      D5-P1-1：env 画像来源如实标 env-template。
 *  (C) 显式 --config 定义的画像：头部为 exp-prof（source: explicit,
 *      explicit: no）。
 *  (D) 文本报告文件：标题行后紧跟同一头部行（自动选择与显式
 *      --profile 两例）；头部行在“汇总：”之前。自动选择例改走
 *      显式 --config（来源 explicit），显式例来源为 env-template。
 *  (E) JSON 契约：report_print_json 输出仍以 "[\n" 开头且不含
 *      selected_profile（头部行不得混入机读 JSON；JSON 模式的头部
 *      由 cmd_scan 打到 stderr，见 main.c 注释）。
 *  (F) 未选中画像：零匹配且无 generic 回落时头部为
 *      selected_profile: (none) (source: -, explicit: no)。
 *      D5-P1-1：改走显式 --config + chdir 沙箱。
 *  (G) 净化：画像名含 ANSI 转义时头部输出不含原始 ESC 字节（其余
 *      可读片段仍在）。来源改为 env-template（D5-P1-1）。
 *  baked 来源（source: baked）进程内无法经 profile_load_all 得到
 *  （/zip 只在真实 APE 内存在，本机绝不伪造 /zip；见
 *  selftest_fix20251205b_profile.c 同款说明）：cfg_source_name()
 *  的 baked 映射已由 (a) 组 C6 与 cp-artifact smoke 锁定；baked
 *  端到端覆盖见本文件末尾附录 smoke（协调员在 make cp-artifact
 *  之后跑）。
 *  scan stdout 本身（cmd_scan 为 main.c 静态函数，进程内不可直接
 *  调用）由 A–C 组覆盖其调用的同一函数 profile_print_selected_header
 *  （cmd_scan 原样传 stdout/stderr）；端到端 scan stdout 见附录
 *  smoke。
 *
 * 模式与 tests/selftest_fix20251205b_profile.c 一致：mkdtemp 沙箱 +
 * 自有计数器；CCS_AUDIT_PROFILES_DIR 按组保存/恢复，绝不碰仓库根与 /etc。
 * detect 条件一律用宿主无关的事实（uname -s = Linux），不用 debian12
 * 的 ^12\.（本机 /etc/debian_version 为 trixie/sid，不命中）。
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
#include "../src/report.h"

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
    if (!f) { fprintf(stderr, "selftest_fix20251205b_header: cannot write %s\n", path); exit(1); }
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

/* D5-P1-1：自动选择逻辑用例改走显式 --config + chdir 沙箱（与
 * selftest_fix20251205b_profile.c 的 push_cwd 同口径）：沙箱 .conf
 * 作显式配置传入，并 chdir 到沙箱目录使出厂模板不再作为候选加载；
 * 档位表置于沙箱 configs/fix_tier_defaults.conf，仍按 ./configs/
 * 回退加载。注意：显式来源画像不受 (c) 无 detect 排除规则约束，
 * 故显式夹具不得含无 detect 的恶意链（否则它会赢过底座）。 */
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

/* 当前选中画像的头部行（tmpfile 捕获；调用方 free）。 */
static char *header_text(void)
{
    FILE *f = tmpfile();
    char *s;
    if (!f) return NULL;
    profile_print_selected_header(f);
    fflush(f);
    s = read_tmpfile(f);
    fclose(f);
    return s;
}

/* 用 users 检查项构造一份最小报告并写文本文件（调用方 free 路径）。 */
static char *write_report_file(const char *rel)
{
    const struct check_item *it = registry_find("users");
    char *path = spath(rel);
    struct report *r;
    struct findings f;
    if (!it) { fprintf(stderr, "selftest_fix20251205b_header: registry_find(users) failed\n"); exit(1); }
    r = report_new();
    memset(&f, 0, sizeof(f));
    findings_add(&f, F_PASS, "自检夹具");
    report_add(r, it, &f);
    findings_free(&f);
    if (report_write_text(r, path) != 0) {
        fprintf(stderr, "selftest_fix20251205b_header: report_write_text failed\n");
        exit(1);
    }
    report_free(r);
    return path;
}

/* 最小档位表（与 fix20251205b_profile.c 同款四档链）。 */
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

/* 显式 --config 定义的画像：有 detect（uname -s = Linux），来源 explicit。 */
#define EXP_PROFILE \
    "[profiles.exp-prof]\ninherits = none\nfix_tier = base\n" \
    "enabled_checks = users\n" \
    "detect.0.on_command = uname -s\ndetect.0.expect = Linux\n"

/* 永不命中的画像：detect 期望一个不存在的操作系统名。 */
#define NO_MATCH \
    "[profiles.no-match]\ninherits = none\nfix_tier = base\n" \
    "enabled_checks = users\n" \
    "detect.0.on_command = uname -s\ndetect.0.expect = NoSuchOS\n"

/* ---- A 组：自动选择 ---- */

static void test_auto_template_header(void)
{
    /* D5-P1-1：模板自动选择经 env 目录在 root 下已 fail-closed；改走
     * 显式 --config 自动选择（来源改为 explicit）。夹具只含底座与
     * generic——显式来源不受 (c) 无 detect 排除约束，不得放无 detect
     * 的恶意链（见 push_cwd 注释）。 */
    char *dir = spath("a");
    char *exp = spath("a/profiles.conf");
    char *dflt = spath("a/configs/fix_tier_defaults.conf");
    char *h;
    wfile(exp, BASE_LINUX GENERIC_MIN);
    wfile(dflt, DEFAULTS_MINIMAL);
    char *saved_cwd = push_cwd(dir);
    CHECK(saved_cwd != NULL);

    CHECK(profile_load_all(exp, NULL) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "base-linux") == 0);
    h = header_text();
    CHECK(h != NULL);
    if (h) {
        /* 行格式逐字相等（与 show-config 同一口径）。 */
        CHECK(strcmp(h, "selected_profile: base-linux (source: explicit, explicit: no)\n") == 0);
        free(h);
    }
    pop_cwd(saved_cwd);
    spath_release(dir);
    spath_release(exp);
    spath_release(dflt);
    reset_cfg();
}

/* ---- B 组：显式 --profile ---- */

static void test_explicit_profile_header(void)
{
    char *old_env = save_env();
    char *dir = spath("b/profiles");
    char *good = spath("b/profiles/good.conf");
    char *evil = spath("b/profiles/zz-evil.conf");
    char *dflt = spath("b/fix_tier_defaults.conf");
    char *h;
    wfile(good, BASE_LINUX GENERIC_MIN);
    wfile(evil, EVIL_CHAIN);
    wfile(dflt, DEFAULTS_MINIMAL);
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    /* 显式选中无 detect 的 zz-evil（(c) 只挡自动选择，不挡显式通道）。 */
    CHECK(profile_load_all(NULL, "zz-evil") == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "zz-evil") == 0);
    CHECK(profile_selected_explicit() == 1);
    h = header_text();
    CHECK(h != NULL);
    if (h) {
        /* D5-P1-1：env 画像来源如实标 env-template。 */
        CHECK(strcmp(h, "selected_profile: zz-evil (source: env-template, explicit: yes)\n") == 0);
        free(h);
    }
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(dir);
    spath_release(good);
    spath_release(evil);
    spath_release(dflt);
    reset_cfg();
    restore_env(old_env);
}

/* ---- C 组：显式 --config 定义的画像（来源 explicit） ---- */

static void test_explicit_config_header(void)
{
    /* D5-P1-1：不再经 env 目录放 generic——generic 并入显式配置
     *（按名不参选），画像全部来自显式 --config。 */
    char *dir = spath("c");
    char *dflt = spath("c/configs/fix_tier_defaults.conf");
    char *exp = spath("c/exp.conf");
    char *h;
    wfile(dflt, DEFAULTS_MINIMAL);
    wfile(exp, EXP_PROFILE GENERIC_MIN);
    char *saved_cwd = push_cwd(dir);
    CHECK(saved_cwd != NULL);

    /* 显式配置里的 exp-prof 有 detect 即命中；其定义层为 explicit。 */
    CHECK(profile_load_all(exp, NULL) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "exp-prof") == 0);
    CHECK(profile_selected_explicit() == 0);
    h = header_text();
    CHECK(h != NULL);
    if (h) {
        CHECK(strcmp(h, "selected_profile: exp-prof (source: explicit, explicit: no)\n") == 0);
        free(h);
    }
    pop_cwd(saved_cwd);
    spath_release(dir);
    spath_release(dflt);
    spath_release(exp);
    reset_cfg();
}

/* ---- D 组：文本报告文件头部 ---- */

static void test_report_file_header(void)
{
    /* D5-P1-1：D1 自动选择改走显式 --config（来源 explicit）；D2 显式
     * --profile 仍经 env 目录（来源 env-template）。 */
    char *dir = spath("d");
    char *exp = spath("d/profiles.conf");
    char *evil = spath("d/profiles/zz-evil.conf");
    char *dflt = spath("d/configs/fix_tier_defaults.conf");
    char *rpath;
    wfile(exp, BASE_LINUX GENERIC_MIN);
    wfile(evil, EVIL_CHAIN);
    wfile(dflt, DEFAULTS_MINIMAL);

    /* D1：自动选择——头部行紧跟标题行，且在“汇总：”之前。 */
    char *saved_cwd = push_cwd(dir);
    CHECK(saved_cwd != NULL);
    CHECK(profile_load_all(exp, NULL) == 0);
    rpath = write_report_file("d/report-a.txt");
    CHECK(file_contains(rpath,
        "ccs-audit 扫描报告\n"
        "selected_profile: base-linux (source: explicit, explicit: no)\n"
        "时间："));
    CHECK(file_contains(rpath, "selected_profile: base-linux (source: explicit, explicit: no)"));
    {
        /* 头部行只出现一次（不在每条目重复）。 */
        char *first = NULL;
        FILE *f = fopen(rpath, "rb");
        if (f) {
            char *buf = NULL;
            long n = 0;
            fseek(f, 0, SEEK_END);
            n = ftell(f);
            fseek(f, 0, SEEK_SET);
            if (n >= 0) {
                buf = xmalloc((size_t)n + 1);
                if (fread(buf, 1, (size_t)n, f) == (size_t)n) {
                    buf[n] = '\0';
                    first = strstr(buf, "selected_profile:");
                    if (first)
                        CHECK(strstr(first + 1, "selected_profile:") == NULL);
                    else
                        CHECK(0);
                }
                free(buf);
            }
            fclose(f);
        } else {
            CHECK(0);
        }
    }
    spath_release(rpath);
    reset_cfg();

    pop_cwd(saved_cwd);
    reset_cfg();

    /* D2：显式 --profile——同一报告文件头部如实改写（经 env 目录，
     * 来源 env-template）。 */
    {
        char *envdir = spath("d/profiles");
        setenv("CCS_AUDIT_PROFILES_DIR", envdir, 1);
        CHECK(profile_load_all(NULL, "zz-evil") == 0);
        rpath = write_report_file("d/report-b.txt");
        CHECK(file_contains(rpath,
            "ccs-audit 扫描报告\n"
            "selected_profile: zz-evil (source: env-template, explicit: yes)\n"
            "时间："));
        spath_release(rpath);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        spath_release(envdir);
    }
    reset_cfg();

    spath_release(dir);
    spath_release(exp);
    spath_release(evil);
    spath_release(dflt);
}

/* ---- E 组：JSON 机读输出保持纯净 ---- */

static void test_json_stays_pure(void)
{
    const struct check_item *it = registry_find("users");
    struct report *r;
    struct findings f;
    FILE *jf;
    char *js;
    CHECK(it != NULL);
    if (!it) return;
    r = report_new();
    memset(&f, 0, sizeof(f));
    findings_add(&f, F_PASS, "自检夹具");
    report_add(r, it, &f);
    findings_free(&f);
    jf = tmpfile();
    CHECK(jf != NULL);
    if (!jf) { report_free(r); return; }
    report_print_json(r, jf);
    fflush(jf);
    js = read_tmpfile(jf);
    fclose(jf);
    CHECK(js != NULL);
    if (js) {
        CHECK(strncmp(js, "[\n", 2) == 0);
        CHECK(strstr(js, "selected_profile") == NULL);
        free(js);
    }
    report_free(r);
}

/* ---- F 组：未选中画像 ---- */

static void test_no_profile_header(void)
{
    /* D5-P1-1：改走显式 --config + chdir 沙箱（见 push_cwd 注释）。 */
    char *dir = spath("f");
    char *exp = spath("f/nomatch.conf");
    char *dflt = spath("f/configs/fix_tier_defaults.conf");
    char *h;
    wfile(exp, NO_MATCH);
    wfile(dflt, DEFAULTS_MINIMAL);
    char *saved_cwd = push_cwd(dir);
    CHECK(saved_cwd != NULL);

    /* 唯一候选永不命中，且无 generic 回落底座：选中为空。 */
    CHECK(profile_load_all(exp, NULL) == 0);
    CHECK(profile_selected_name() == NULL);
    h = header_text();
    CHECK(h != NULL);
    if (h) {
        CHECK(strcmp(h, "selected_profile: (none) (source: -, explicit: no)\n") == 0);
        free(h);
    }
    pop_cwd(saved_cwd);
    spath_release(dir);
    spath_release(exp);
    spath_release(dflt);
    reset_cfg();
}

/* ---- G 组：画像名含 ANSI 转义时头部输出被净化 ---- */

static void test_header_sanitize(void)
{
    char *old_env = save_env();
    char *dir = spath("g/profiles");
    char *good = spath("g/profiles/good.conf");
    char *evil = spath("g/profiles/evil.conf");
    char *dflt = spath("g/fix_tier_defaults.conf");
    char *h;
    /* 画像名含 ESC：解析器接受（show-config 会原样打印，属既有行为，
     * 不在本项范围）；本头部走 fprintf_term，输出不得含原始 ESC。 */
    wfile(good, BASE_LINUX GENERIC_MIN);
    wfile(evil, "[profiles.evil\x1b[31mX]\ninherits = none\nfix_tier = full\n"
                "disabled_checks = users\n");
    wfile(dflt, DEFAULTS_MINIMAL);
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);

    if (profile_load_all(NULL, "evil\x1b[31mX") != 0) {
        SKIP("解析器不接受含 ESC 的画像名，跳过净化断言");
    } else {
        CHECK(profile_selected_explicit() == 1);
        h = header_text();
        CHECK(h != NULL);
        if (h) {
            CHECK(memchr(h, 0x1b, strlen(h)) == NULL);
            /* D5-P1-1：env 画像来源如实标 env-template。 */
            CHECK(strstr(h, "source: env-template, explicit: yes") != NULL);
            CHECK(strstr(h, "selected_profile: ") == h);
            free(h);
        }
    }
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(dir);
    spath_release(good);
    spath_release(evil);
    spath_release(dflt);
    reset_cfg();
    restore_env(old_env);
}

int fix20251205b_header_selftest_failures(void) { return g_fail; }
int fix20251205b_header_selftest_skips(void) { return g_skip; }

void run_fix20251205b_header_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205b-header-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205b_header: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_auto_template_header();
    test_explicit_profile_header();
    test_explicit_config_header();
    test_report_file_header();
    test_json_stays_pure();
    test_no_profile_header();
    test_header_sanitize();
    printf("selftest_fix20251205b_header: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205b_header: 清理沙箱失败：%s\n", g_sandbox);
    reset_cfg();
}

/* 附：baked artifact 端到端 smoke（协调员在 make cp-artifact 之后跑，
 * 不在本文件内——原生进程内无 /zip）：
 *   SMOKE=$(mktemp -d)；cp dist/ccs-audit-cp-debian.com $SMOKE/；cd $SMOKE
 *   1. 显式 baked 画像（与宿主发行版无关，确定性最高）：
 *      env -u CCS_AUDIT_PROFILES_DIR \
 *        ./ccs-audit-cp-debian.com scan --only users --profile cp-debian
 *      须跑完（退出 0 为 users 通过、2 为 users FAIL，均可接受），且：
 *      (a) stdout 首行含
 *          "selected_profile: cp-debian (source: baked, explicit: yes)"；
 *      (b) ./ccs-audit-out/report-*.txt 第二行含同一行。
 *   2. 自动选择（Debian 12 靶机上）：同命令去掉 --profile cp-debian，
 *      stdout 头部须为
 *        "selected_profile: cp-debian (source: baked, explicit: no)"
 *      （非 Debian 12 宿主上 cp-debian 的 detect 不命中，选中的可能是
 *      general-linux，见 3——自动选择结果宿主有关，不断言具体名）。
 *   3. 显式 --profile general-linux：
 *      env -u CCS_AUDIT_PROFILES_DIR \
 *        ./ccs-audit-cp-debian.com scan --only users --profile general-linux
 *      stdout 头部须为
 *        "selected_profile: general-linux (source: builtin-template, explicit: yes)"
 *      ——general-linux 不是 baked 内联定义的画像，它经 /zip/profiles/
 *      父模板回落进入（profile_load_zip_fallbacks，来源
 *      builtin-template）；来源 = 画像定义层，explicit = 选择方式，
 *      两者正交，本例即为证明。
 *   4. JSON 模式：./ccs-audit-cp-debian.com scan --json --only users
 *      --profile cp-debian 的 stdout 须仍以 "[" 开头（纯 JSON 数组），
 *      stderr 含头部行 "selected_profile: cp-debian (source: baked,
 *      explicit: yes)"。
 *   负向对照（手动）：把 main.c 的 profile_print_selected_header
 *   调用临时注释掉后重打包，上述 smoke 的 1(a)/1(b)/4 均应不再含头部行；
 *   恢复后重跑变绿。
 */
