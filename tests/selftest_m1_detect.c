/* selftest_m1_detect.c — v3 M1 facts + 声明式 detect 求值器自检。
 * 暴露 void run_m1_detect_selftests(void)（由协调员接进
 * tests/selftest.c 的 run_selftests；本文件不改 tests/selftest.c）。
 * 另暴露 int m1_detect_selftest_failures(void) 供接线方汇总失败数。
 *
 * 覆盖：三类原语命中/未命中、expect/expect_contains/expect_regex/
 * expect_exit、on_file exists 与内容正则、fact 命中/缺失/非法键、
 * 白名单外命令求值错误、选择语义（唯一/最长链/平局/零匹配/
 * detect_any OR）。profile/detect_pred 全部栈上手工构造，不依赖
 * profile 加载器。
 *
 * 注意：on_command 正向断言用本机真实命令输出（uname/hostname/
 * lsb_release），只在 Linux 上跑（CHECK_LINUX）；on_file 与
 * os-release 事实用 mkdtemp 假根（CCS_AUDIT_ROOT）做确定性断言。
 * 继承链长度断言用真实 profile 模块：test_select_longest_chain 经
 * cfg + profile_build_candidates 建三候选再调 detect_select（共享树
 * 形态）；私有副本桩形态（编译时定义 CCS_M1_DETECT_TEST_STUB）保留
 * 栈上手工 profile + profile_stub 注册表分支。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/facts.h"
#include "../src/core/detect.h"
#include "../src/core/profile.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define CHECK_LINUX(cond) do { \
    if (eng_probe()->os != OS_LINUX) { \
        g_skip++; printf("SKIP %s:%d (non-Linux)\n", __func__, __LINE__); \
    } else if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int m1_detect_selftest_failures(void) { return g_fail; }
int m1_detect_selftest_skips(void) { return g_skip; }

/* ---- 构造辅助 ---- */

static struct detect_pred mk_pred(int kind, char *target)
{
    struct detect_pred p;
    memset(&p, 0, sizeof(p));
    p.kind = kind;
    p.target = target;
    return p;
}

static struct profile mk_profile(char *name, char *inherits,
                                 struct detect_pred *det, int n_det,
                                 struct detect_pred *any, int n_any)
{
    struct profile pr;
    memset(&pr, 0, sizeof(pr));
    pr.name = name;
    pr.inherits = inherits;
    pr.detect = det;
    pr.n_detect = n_det;
    pr.detect_any = any;
    pr.n_detect_any = n_any;
    return pr;
}

/* 谓词求值：返回码 + detail（调用方释放）。detail 为 NULL 时只看返回码。 */
static int ev(struct detect_pred *p, struct fact_set *fs, char **detail)
{
    return detect_eval_pred(p, fs, detail);
}

/* ---- 沙箱（假根） ---- */

static char g_sandbox[PATH_MAX];
static char *g_old_root = NULL;
static int g_had_old_root = 0;

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m1_detect: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void setup_fake_root(void)
{
    char tmpl[] = "/tmp/ccs-m1detect-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m1_detect: mkdtemp failed\n");
        exit(1);
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    ccs_enable_test_root_hooks();
    const char *old = getenv("CCS_AUDIT_ROOT");
    g_had_old_root = old != NULL;
    g_old_root = old ? xstrdup(old) : NULL;
    setenv("CCS_AUDIT_ROOT", g_sandbox, 1);

    char *p = str_fmt("%s/etc/os-release", g_sandbox);
    wfile(p, "NAME=\"Fake Linux\"\n"
             "PRETTY_NAME=\"Fake Linux 99\"\n"
             "ID=fakelinux\n"
             "ID_LIKE='debian'\n"
             "VERSION_ID=\"99\"\n"
             "VERSION_CODENAME=fake\n"
             "HOME_URL=\"https://example.invalid/\"\n");
    free(p);
    p = str_fmt("%s/etc/probe.txt", g_sandbox);
    wfile(p, "hello world\nfoo=bar\n");
    free(p);
}

static void teardown_fake_root(void)
{
    if (g_had_old_root) setenv("CCS_AUDIT_ROOT", g_old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    free(g_old_root);
    g_old_root = NULL;
    rm_rf(g_sandbox);
}

/* ---- facts ---- */

static void test_facts_fake_root(void)
{
    struct fact_set *fs = facts_collect();
    CHECK(fact_get(fs, "os_release.id") &&
          strcmp(fact_get(fs, "os_release.id"), "fakelinux") == 0);
    CHECK(fact_get(fs, "os_release.version_id") &&
          strcmp(fact_get(fs, "os_release.version_id"), "99") == 0);
    /* 引号剥离：双引号 PRETTY_NAME、单引号 ID_LIKE 均去引号 */
    CHECK(fact_get(fs, "os_release.id_like") &&
          strcmp(fact_get(fs, "os_release.id_like"), "debian") == 0);
    CHECK(fact_get(fs, "os_release.version_codename") &&
          strcmp(fact_get(fs, "os_release.version_codename"), "fake") == 0);
    CHECK(fact_get(fs, "os_release.pretty_name") &&
          strcmp(fact_get(fs, "os_release.pretty_name"), "Fake Linux 99") == 0);
    CHECK(fact_get(fs, "os_release.name") &&
          strcmp(fact_get(fs, "os_release.name"), "Fake Linux") == 0);
    /* 全字段收录：os-release 其余字段同样进事实表 */
    CHECK(fact_get(fs, "os_release.home_url") &&
          strcmp(fact_get(fs, "os_release.home_url"),
                 "https://example.invalid/") == 0);
    /* 未知键返回 NULL */
    CHECK(fact_get(fs, "os_release.no_such_key") == NULL);
    CHECK(fact_get(fs, "no_such_fact") == NULL);
    CHECK(fact_get(NULL, "os.name") == NULL);
    /* 平台事实来自 eng_probe()，假根不影响 */
    CHECK_LINUX(fact_get(fs, "os.name") &&
                strcmp(fact_get(fs, "os.name"), "Linux") == 0);
    CHECK(fact_get(fs, "default_shell") && *fact_get(fs, "default_shell"));
    CHECK(fact_get(fs, "pkg_manager") && *fact_get(fs, "pkg_manager"));
    CHECK(fact_get(fs, "service_manager") && *fact_get(fs, "service_manager"));
    CHECK(fact_get(fs, "firewall_backend") && *fact_get(fs, "firewall_backend"));
    facts_free(fs);
    facts_free(NULL); /* 空指针释放须安全 */
}

static void test_facts_real_root(void)
{
    /* 假根撤掉后读真实 /etc/os-release：id 应与 eng_probe 的 distro 一致 */
    teardown_fake_root();
    struct fact_set *fs = facts_collect();
    const char *distro = eng_probe()->distro;
    CHECK_LINUX(fact_get(fs, "os_release.id") && distro && *distro &&
                strcmp(fact_get(fs, "os_release.id"), distro) == 0);
    CHECK_LINUX(fact_get(fs, "os.name") &&
                strcmp(fact_get(fs, "os.name"), "Linux") == 0);
    /* os.version 在非 Windows 平台恒非空（Linux 取 eng_probe 版本，
     * BSD 取 uname release）；Windows 下为空串 */
    if (eng_probe()->os != OS_WINDOWS)
        CHECK(fact_get(fs, "os.version") && *fact_get(fs, "os.version"));
    else
        CHECK(fact_get(fs, "os.version") != NULL);
    facts_free(fs);
    /* 恢复假根供后续 on_file/fact 用例使用 */
    setup_fake_root();
}

/* ---- on_command ---- */

static void test_on_command(void)
{
    char *detail = NULL;
    struct detect_pred p;
    struct fact_set *fs = facts_collect(); /* on_command 不用事实，仅占位 */

    /* expect 精确相等（stdout 去尾部换行） */
    p = mk_pred(0, "uname -s");
    p.expect = "Linux";
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect = "Windows";
    CHECK_LINUX(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* expect_contains */
    p = mk_pred(0, "uname -s");
    p.expect_contains = "inu";
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_contains = "zzz-no-such-substring";
    CHECK_LINUX(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* expect_regex（ERE，^/$ 按行锚定） */
    p = mk_pred(0, "uname -s");
    p.expect_regex = "^Linux$";
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_regex = "^Windows$";
    CHECK_LINUX(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;
    p.expect_regex = "in.x";
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;

    /* 正则编译失败是求值错误（-1），不是未命中 */
    p.expect_regex = "(";
    CHECK(ev(&p, fs, &detail) == -1);
    CHECK(detail && *detail);
    free(detail); detail = NULL;

    /* expect_exit：uname -s 退出码为 0 */
    p = mk_pred(0, "uname -s");
    p.expect = "Linux";
    p.has_expect_exit = 1;
    p.expect_exit = 0;
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_exit = 1;
    CHECK_LINUX(ev(&p, fs, &detail) == 0); /* expect 命中但退出码不符 → 未命中 */
    free(detail); detail = NULL;
    p.expect = "Windows";
    p.expect_exit = 0;
    CHECK_LINUX(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* hostname / lsb_release 白名单内命令 */
    p = mk_pred(0, "hostname");
    p.expect_regex = ".+";
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p = mk_pred(0, "lsb_release -i");
    p.expect_contains = "Distributor ID:"; /* 不硬编码 Ubuntu：Debian 宿主亦然 */
    /* P1-18 同类：最小容器镜像可无 lsb_release——先探针命令是否存在
     * 且能跑，缺失是环境前提问题不是求值器回归，SKIP 而非 FAIL。 */
    {
        const char *probe[] = { "lsb_release", "-i", NULL };
        EngResult pr = eng_shell_argv(probe);
        int avail = pr.rc == 0 && pr.out && strstr(pr.out, "Distributor ID:");
        eng_result_free(&pr);
        if (eng_probe()->os == OS_LINUX && !avail)
            SKIP("lsb_release 不可用（最小镜像无此命令），on_command 正向断言跳过");
        else
            CHECK_LINUX(ev(&p, fs, &detail) == 1);
    }
    free(detail); detail = NULL;

    /* hostname 只放行只读调用：改名 / -F 写文件一律求值错误（审查 P1） */
    p = mk_pred(0, "hostname evil-new-name");
    p.expect_regex = ".+";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(0, "hostname -F /tmp/x");
    p.expect_regex = ".+";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(0, "hostname --set-hostname");
    p.expect_regex = ".+";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    /* 只读参数仍放行 */
    p = mk_pred(0, "hostname -f");
    p.expect_regex = ".+";
    /* P1-18 同类：--network=none 容器里主机名不可解析时 hostname -f
     * 退出非零、stdout 为空——环境前提缺失，探针后 SKIP。 */
    {
        const char *probe[] = { "hostname", "-f", NULL };
        EngResult pr = eng_shell_argv(probe);
        int avail = pr.rc == 0 && pr.out && *pr.out && *pr.out != '\n';
        eng_result_free(&pr);
        if (eng_probe()->os == OS_LINUX && !avail)
            SKIP("hostname -f 不可解析（容器无 hosts 条目），on_command 正向断言跳过");
        else
            CHECK_LINUX(ev(&p, fs, &detail) == 1);
    }
    free(detail); detail = NULL;
    p = mk_pred(0, "hostname --help");
    p.expect_regex = ".+";
    CHECK_LINUX(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;

    /* 白名单外命令一律求值错误 */
    p = mk_pred(0, "echo hello");
    p.expect = "hello";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(0, "ls /");
    p.expect_regex = ".+";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(0, "unamex -s");
    p.expect = "Linux";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    /* cmd 仅白名单 ["cmd","/c","ver"]：参数不同即拒绝 */
    p = mk_pred(0, "cmd /c echo hi");
    p.expect = "hi";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;

    /* 非法谓词 */
    CHECK(ev(NULL, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(0, "");
    p.expect = "x";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(0, "uname -s"); /* 无任何匹配键 */
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(99, "uname -s");
    p.expect = "Linux";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;

    /* detail_out 为 NULL 时不写说明也能求值 */
    p = mk_pred(0, "uname -s");
    p.expect = "Linux";
    CHECK_LINUX(ev(&p, fs, NULL) == 1);

    facts_free(fs);
}

/* ---- on_file ---- */

static void test_on_file(void)
{
    char *detail = NULL;
    struct detect_pred p;
    struct fact_set *fs = facts_collect();

    p = mk_pred(1, "/etc/probe.txt");
    p.has_exists = 1; p.exists = 1;
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.exists = 0;
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    p = mk_pred(1, "/etc/no-such-file-xyz");
    p.has_exists = 1; p.exists = 0;
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.exists = 1;
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* 内容正则（REG_NEWLINE：^/$ 按行锚定） */
    p = mk_pred(1, "/etc/probe.txt");
    p.expect_regex = "foo=bar";
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_regex = "^hello world$";
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_regex = "no-such-content";
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* exists + 内容正则同时出现时全部必须满足 */
    p = mk_pred(1, "/etc/probe.txt");
    p.has_exists = 1; p.exists = 1;
    p.expect_regex = "foo=bar";
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_regex = "no-such-content";
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* 不可读文件 + 内容正则 → 求值错误；坏正则 → 求值错误 */
    p = mk_pred(1, "/etc/no-such-file-xyz");
    p.expect_regex = "x";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(1, "/etc/probe.txt");
    p.expect_regex = "(";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;

    /* 无匹配键 / 空目标 → 求值错误 */
    p = mk_pred(1, "/etc/probe.txt");
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(1, "");
    p.has_exists = 1; p.exists = 1;
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;

    facts_free(fs);
}

/* ---- fact ---- */

static void test_fact(void)
{
    char *detail = NULL;
    struct detect_pred p;
    struct fact_set *fs = facts_collect(); /* 假根：ID=fakelinux */

    p = mk_pred(2, "os_release.id");
    p.expect = "fakelinux";
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect = "ubuntu";
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    p = mk_pred(2, "os_release.id");
    p.expect_regex = "^fake";
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_regex = "^real";
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;
    p.expect_regex = "(";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;

    /* 事实键存在但值不匹配 expect_regex 与 expect 组合 */
    p = mk_pred(2, "os_release.version_id");
    p.expect = "99";
    p.expect_regex = "^9";
    CHECK(ev(&p, fs, &detail) == 1);
    free(detail); detail = NULL;
    p.expect_regex = "^8";
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* 事实不存在 → 未命中（0），不是错误 */
    p = mk_pred(2, "os_release.no_such_key");
    p.expect = "x";
    CHECK(ev(&p, fs, &detail) == 0);
    free(detail); detail = NULL;

    /* 事实键格式非法 → 求值错误 */
    p = mk_pred(2, "bad key with spaces");
    p.expect = "x";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(2, "nodotkey");
    p.expect = "x";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(2, ".leading.dot");
    p.expect = "x";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p = mk_pred(2, "double..dot");
    p.expect = "x";
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;

    /* 无匹配键 / 无事实集 → 求值错误 */
    p = mk_pred(2, "os_release.id");
    CHECK(ev(&p, fs, &detail) == -1);
    free(detail); detail = NULL;
    p.expect = "fakelinux";
    CHECK(ev(&p, NULL, &detail) == -1);
    free(detail); detail = NULL;

    facts_free(fs);
}

/* ---- 选择语义 ---- */

static void test_select_unique_zero(void)
{
    struct fact_set *fs = facts_collect(); /* 假根事实：os.name=Linux */
    struct detect_pred pa_det[1], pb_det[1];
    struct detect_candidate_result *cr;
    struct detect_select_result res;

    /* 唯一匹配 */
    pa_det[0] = mk_pred(2, "os.name");
    pa_det[0].expect = "Linux";
    pb_det[0] = mk_pred(2, "os.name");
    pb_det[0].expect = "Windows";
    struct profile pa = mk_profile("prof-a", NULL, pa_det, 1, NULL, 0);
    struct profile pb = mk_profile("prof-b", NULL, pb_det, 1, NULL, 0);
    const struct profile *cands[2] = { &pa, &pb };
    CHECK(detect_select(cands, 2, fs, &res) == 0);
    CHECK_LINUX(res.selected == &pa);
    CHECK(res.ambiguous == 0);
    CHECK(res.n_cands == 2);
    cr = &res.cands[0];
    CHECK_LINUX(cr->matched == 1 && cr->n_cond == 1 && cr->cond_hit[0] == 1);
    cr = &res.cands[1];
    CHECK_LINUX(cr->matched == 0 && cr->n_cond == 1 && cr->cond_hit[0] == 0);
    detect_select_result_free(&res);
    CHECK(res.cands == NULL && res.n_cands == 0 && res.selected == NULL);

    /* 零匹配（用不可能出现的事实值，与宿主平台无关） */
    pb_det[0].expect = "NoSuchOS-2";
    pa_det[0].expect = "NoSuchOS-1";
    struct profile pc = mk_profile("prof-c", NULL, pa_det, 1, NULL, 0);
    struct profile pd = mk_profile("prof-d", NULL, pb_det, 1, NULL, 0);
    const struct profile *cands0[2] = { &pc, &pd };
    CHECK(detect_select(cands0, 2, fs, &res) == 0);
    CHECK(res.selected == NULL);
    CHECK(res.ambiguous == 0);
    detect_select_result_free(&res);

    /* 空候选集 */
    CHECK(detect_select(NULL, 0, fs, &res) == 0);
    CHECK(res.selected == NULL && res.ambiguous == 0 && res.n_cands == 0);
    detect_select_result_free(&res);

    /* 参数非法 */
    CHECK(detect_select(cands, 2, fs, NULL) == -1);
    CHECK(detect_select(NULL, 2, fs, &res) == -1);

    facts_free(fs);
}

static void test_select_tie(void)
{
    struct fact_set *fs = facts_collect();
    struct detect_pred d1[1], d2[1];
    d1[0] = mk_pred(2, "os.name");
    d1[0].expect = "Linux";
    d2[0] = mk_pred(2, "os.name");
    d2[0].expect = "Linux";
    /* 两候选均无父（链长均为 1）且均匹配 → 平局 ambiguous */
    struct profile p1 = mk_profile("tie-a", NULL, d1, 1, NULL, 0);
    struct profile p2 = mk_profile("tie-b", NULL, d2, 1, NULL, 0);
    const struct profile *cands[2] = { &p1, &p2 };
    struct detect_select_result res;
    CHECK(detect_select(cands, 2, fs, &res) == 0);
    CHECK_LINUX(res.selected == NULL);
    CHECK_LINUX(res.ambiguous == 1);
    detect_select_result_free(&res);
    facts_free(fs);
}

static void test_select_longest_chain(void)
{
#ifdef CCS_M1_DETECT_TEST_STUB
    /* 私有副本桩：profile_chain_len 经测试注册表解析 inherits 名 */
    struct fact_set *fs = facts_collect();
    struct detect_pred dpar[1], dchild[1], dflat[1];
    dpar[0] = mk_pred(2, "os.name");
    dpar[0].expect = "Linux";
    dchild[0] = mk_pred(2, "os.name");
    dchild[0].expect = "Linux";
    dflat[0] = mk_pred(2, "os.name");
    dflat[0].expect = "Linux";
    struct profile par = mk_profile("chain-parent", NULL, dpar, 1, NULL, 0);
    struct profile child = mk_profile("chain-child", "chain-parent", dchild, 1, NULL, 0);
    struct profile flat = mk_profile("chain-flat", NULL, dflat, 1, NULL, 0);
    profile_stub_reset();
    profile_stub_register(&par);
    profile_stub_register(&child);
    profile_stub_register(&flat);
    const struct profile *cands[3] = { &par, &flat, &child };
    struct detect_select_result res;
    CHECK(detect_select(cands, 3, fs, &res) == 0);
    CHECK_LINUX(res.selected == &child); /* 链长 2 胜过两个链长 1 */
    CHECK(res.ambiguous == 0);
    CHECK(res.cands[0].chain_len == 1);
    CHECK(res.cands[1].chain_len == 1);
    CHECK(res.cands[2].chain_len == 2);
    detect_select_result_free(&res);
    profile_stub_reset();
    facts_free(fs);
#else
    /* 共享树：真实 profile 模块。经 cfg + profile_build_candidates 建三候选：
     * chain-parent（链长 1）、chain-child（继承 parent，链长 2）、
     * chain-flat（链长 1），三者 detect 均命中 fact os.name=Linux；
     * detect_select 应选链最长的 child。 */
    {
        struct fact_set *fs = facts_collect();
        char tmpl[] = "/tmp/ccs-m1detect-chain-XXXXXX";
        char *cfgpath;
        const struct profile *par, *child, *flat;
        const struct profile *cands[3];
        struct detect_select_result res;
        if (!mkdtemp(tmpl)) {
            fprintf(stderr, "selftest_m1_detect: mkdtemp failed\n");
            g_fail++;
            facts_free(fs);
            return;
        }
        cfgpath = str_fmt("%s/chain.conf", tmpl);
        wfile(cfgpath,
              "[profiles.chain-parent]\n"
              "inherits = none\n"
              "fix_tier = base\n"
              "detect.0.fact = os.name\n"
              "detect.0.expect = Linux\n"
              "\n"
              "[profiles.chain-child]\n"
              "inherits = chain-parent\n"
              "fix_tier = base\n"
              "detect.0.fact = os.name\n"
              "detect.0.expect = Linux\n"
              "\n"
              "[profiles.chain-flat]\n"
              "inherits = none\n"
              "fix_tier = base\n"
              "detect.0.fact = os.name\n"
              "detect.0.expect = Linux\n");
        cfg_reset();
        CHECK(cfg_load(cfgpath) == 0);
        CHECK(profile_build_candidates() == 0);
        par = profile_find("chain-parent");
        child = profile_find("chain-child");
        flat = profile_find("chain-flat");
        CHECK(par != NULL && child != NULL && flat != NULL);
        CHECK(profile_chain_len(par) == 1);
        CHECK(profile_chain_len(child) == 2);
        CHECK(profile_chain_len(flat) == 1);
        cands[0] = par;
        cands[1] = flat;
        cands[2] = child;
        CHECK(detect_select(cands, 3, fs, &res) == 0);
        CHECK_LINUX(res.selected == child); /* 链长 2 胜过两个链长 1 */
        CHECK(res.ambiguous == 0);
        CHECK(res.cands[0].chain_len == 1);
        CHECK(res.cands[1].chain_len == 1);
        CHECK(res.cands[2].chain_len == 2);
        detect_select_result_free(&res);
        facts_free(fs);
        free(cfgpath);
        rm_rf(tmpl);
    }
#endif
}

static void test_select_any_or(void)
{
    struct fact_set *fs = facts_collect();
    struct detect_pred top[1], any[2];
    struct detect_select_result res;

    /* detect_any 组内一个命中即组命中 */
    top[0] = mk_pred(2, "os.name");
    top[0].expect = "Linux";
    any[0] = mk_pred(2, "os.name");
    any[0].expect = "Windows";
    any[1] = mk_pred(2, "os.name");
    any[1].expect = "Linux";
    struct profile p = mk_profile("any-hit", NULL, top, 1, any, 2);
    const struct profile *cands[1] = { &p };
    CHECK(detect_select(cands, 1, fs, &res) == 0);
    CHECK_LINUX(res.selected == &p);
    CHECK_LINUX(res.cands[0].matched == 1);
    /* cond_hit 顺序：detect 在前、detect_any 在后 */
    CHECK(res.cands[0].n_cond == 3);
    CHECK_LINUX(res.cands[0].cond_hit[0] == 1);
    CHECK(res.cands[0].cond_hit[1] == 0);
    CHECK_LINUX(res.cands[0].cond_hit[2] == 1);
    detect_select_result_free(&res);

    /* 组内全不命中 → 候选不匹配 */
    any[0].expect = "Windows";
    any[1].expect = "FreeBSD";
    struct profile p2 = mk_profile("any-miss", NULL, top, 1, any, 2);
    const struct profile *cands2[1] = { &p2 };
    CHECK(detect_select(cands2, 1, fs, &res) == 0);
    CHECK(res.selected == NULL && res.ambiguous == 0);
    CHECK(res.cands[0].matched == 0);
    detect_select_result_free(&res);

    /* 顶层条件未命中时，即使 any 组命中候选也不匹配 */
    top[0].expect = "Windows";
    any[0].expect = "Windows";
    any[1].expect = "Linux";
    struct profile p3 = mk_profile("any-top-miss", NULL, top, 1, any, 2);
    const struct profile *cands3[1] = { &p3 };
    CHECK(detect_select(cands3, 1, fs, &res) == 0);
    CHECK_LINUX(res.selected == NULL);
    CHECK_LINUX(res.cands[0].matched == 0);
    detect_select_result_free(&res);

    /* 求值错误的谓词记 cond_hit=-1，且不使候选命中 */
    struct detect_pred bad[1];
    bad[0] = mk_pred(0, "echo hello"); /* 白名单外 → -1 */
    bad[0].expect = "hello";
    struct profile p4 = mk_profile("any-err", NULL, bad, 1, NULL, 0);
    const struct profile *cands4[1] = { &p4 };
    CHECK(detect_select(cands4, 1, fs, &res) == 0);
    CHECK(res.selected == NULL);
    CHECK(res.cands[0].matched == 0);
    CHECK(res.cands[0].cond_hit[0] == -1);
    detect_select_result_free(&res);

    facts_free(fs);
}

/* ---- 入口 ---- */

void run_m1_detect_selftests(void)
{
    g_pass = 0; g_fail = 0; g_skip = 0;
    setup_fake_root();
    test_facts_fake_root();
    test_facts_real_root();
    test_on_command();
    test_on_file();
    test_fact();
    test_select_unique_zero();
    test_select_tie();
    test_select_longest_chain();
    test_select_any_or();
    teardown_fake_root();
    printf("m1_detect selftest: %d PASS, %d FAIL, %d SKIP\n",
           g_pass, g_fail, g_skip);
}
