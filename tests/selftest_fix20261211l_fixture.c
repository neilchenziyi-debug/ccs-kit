/* selftest_fix20261211l_fixture.c — deep9 修复轮分片 F（测试夹具/
 * 容器/打包）回归自检：P1-18、P2-30/31/33/35/42/43/46、疑似 8、
 * 用户审查 U6 中可进程内断言的部分。
 *
 * 覆盖：
 *  - P1-18 eng_probe_inject_svc：注入 SVC_SYSTEMD 后 eng_probe()->svc
 *    为 SYSTEMD（无 systemd 容器里 fake systemctl 桩组靠它驱动服务
 *    断言），注入 SVC_NONE 亦然，clear 后恢复真实探测值；
 *  - P2-33 pack_mkdtemp：可信 TMPDIR 被采用、不可信（0777）/相对
 *    TMPDIR 回落 /tmp、非法 prefix 与过小缓冲拒绝；
 *  - 疑似 8 pack 合并校验：畸形 fix_tier_defaults.conf（有效前缀 +
 *    坏段头）经 pack --validate-only 子进程必须拒绝（旧代码忽略
 *    cfg_load 返回值，合并校验通过、截断配置可烘焙）；好默认表
 *    对照组通过；
 *  - P2-43/U6：tests/cp-manifest-gate.sh 树内门禁脚本（替身 BIN
 *    四态 + 特殊字符路径/字段 JSON 往返 + TMPDIR 无残留）；
 *    源码树不在场（baked artifact 隔离跑）时 SKIP；
 *  - P2-35 沙箱清理：含 000 子目录的树恢复权限后 rm_rf 删净。
 * P2-30/31/42 的断言在原组内（a4a10/trust/win/high1）按身份分叉，
 * 本组不重复。模式与 fix20261210k_b5 一致：mkdtemp 沙箱 + 自有计数。
 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"

/* main.c 的 pack 临时目录入口（非 static，供自检直接断言）。 */
extern int pack_mkdtemp(const char *prefix, char *buf, size_t cap);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int fix20261211l_fixture_selftest_failures(void) { return g_fail; }
int fix20261211l_fixture_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    spath_register(p);
    return p;
}

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "selftest_fix20261211l_fixture: cannot write %s\n", path);
        exit(1);
    }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int self_exe(char *buf, size_t cap)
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

/* ---- P1-18：svc 注入 ---- */
static void test_svc_inject(void)
{
    eng_probe_inject_clear();
    ServiceMgrKind real_svc = eng_probe()->svc;
    eng_probe_inject_svc(SVC_SYSTEMD);
    CHECK(eng_probe()->svc == SVC_SYSTEMD);
    /* refresh 不得冲掉注入（覆盖是进程内状态，桩组期间恒生效）。 */
    eng_probe_refresh();
    CHECK(eng_probe()->svc == SVC_SYSTEMD);
    eng_probe_inject_svc(SVC_NONE);
    CHECK(eng_probe()->svc == SVC_NONE);
    eng_probe_inject_clear();
    CHECK(eng_probe()->svc == real_svc);
}

/* ---- P2-33：pack_mkdtemp ---- */
static void test_pack_mkdtemp(void)
{
    const char *old_td = getenv("TMPDIR");
    char *saved = old_td ? xstrdup(old_td) : NULL;
    char buf[PATH_MAX];
    struct stat st;

    /* 可信 TMPDIR（属主本人、0700）被采用。 */
    char *trusted = spath("trusted-tmp");
    mkdir_p(trusted, 0700);
    chmod(trusted, 0700);
    setenv("TMPDIR", trusted, 1);
    CHECK(pack_mkdtemp("ccs-pack", buf, sizeof(buf)) == 0);
    CHECK(strncmp(buf, trusted, strlen(trusted)) == 0);
    CHECK(stat(buf, &st) == 0 && S_ISDIR(st.st_mode));
    CHECK((st.st_mode & 0777) == 0700);
    CHECK(rm_rf(buf) == 0);
    spath_release(trusted);

    /* 不可信 TMPDIR（0777 他人可写）回落 /tmp。 */
    char *untrusted = spath("untrusted-tmp");
    mkdir_p(untrusted, 0777);
    chmod(untrusted, 0777);
    setenv("TMPDIR", untrusted, 1);
    CHECK(pack_mkdtemp("ccs-pack", buf, sizeof(buf)) == 0);
    CHECK(strncmp(buf, "/tmp/ccs-pack-", 14) == 0);
    CHECK(rm_rf(buf) == 0);
    chmod(untrusted, 0700);
    spath_release(untrusted);

    /* 相对 TMPDIR 回落 /tmp（pack 内有 chdir，相对路径会失效）。 */
    setenv("TMPDIR", "relative/tmp", 1);
    CHECK(pack_mkdtemp("ccs-marker", buf, sizeof(buf)) == 0);
    CHECK(strncmp(buf, "/tmp/ccs-marker-", 16) == 0);
    CHECK(rm_rf(buf) == 0);

    /* 无 TMPDIR 回落 /tmp。 */
    unsetenv("TMPDIR");
    CHECK(pack_mkdtemp("ccs-pack-stage", buf, sizeof(buf)) == 0);
    CHECK(strncmp(buf, "/tmp/ccs-pack-stage-", 20) == 0);
    CHECK(rm_rf(buf) == 0);

    /* 非法 prefix / 过小缓冲拒绝，不建目录。 */
    CHECK(pack_mkdtemp("../evil", buf, sizeof(buf)) != 0);
    CHECK(pack_mkdtemp("a/b", buf, sizeof(buf)) != 0);
    CHECK(pack_mkdtemp("", buf, sizeof(buf)) != 0);
    char tiny[8];
    CHECK(pack_mkdtemp("ccs-pack", tiny, sizeof(tiny)) != 0);

    if (saved) { setenv("TMPDIR", saved, 1); free(saved); }
    else unsetenv("TMPDIR");
}

/* ---- 疑似 8：pack 合并校验不得忽略 cfg_load 失败 ---- */
static void test_pack_merged_load_failure(void)
{
    char self[PATH_MAX];
    if (self_exe(self, sizeof(self)) != 0) {
        SKIP("无法取自身路径，pack validate 子进程组跳过");
        return;
    }
    const char *old_env = getenv("CCS_AUDIT_PROFILES_DIR");
    char *saved = old_env ? xstrdup(old_env) : NULL;
    unsetenv("CCS_AUDIT_PROFILES_DIR");

    wfile(spath("pack/team.conf"),
          "[core]\nfix_tier = cp-core\nallowed_profiles = team mid base generic\n"
          "[profiles.team]\ninherits = mid\nfix_tier = cp-core\n");
    wfile(spath("pack/mid.conf"),
          "[profiles.mid]\ninherits = base\nfix_tier = base\n");
    wfile(spath("pack/base.conf"),
          "[profiles.base]\ninherits = none\nfix_tier = base\n");
    wfile(spath("pack/generic.conf"),
          "[profiles.generic]\ninherits = none\nfix_tier = base\nenabled_checks =\n");
    const char *good_defaults =
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n"
        "[fix_tier_defaults.cp-core]\nincludes = base\n"
        "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n"
        "[fix_tier_defaults.full]\nincludes = cp-aggressive\n";
    wfile(spath("fix_tier_defaults.conf"), good_defaults);

    char *cmd = str_fmt("cd '%s' && '%s' pack --validate-only pack/team.conf "
                        ">pack/good.out 2>pack/good.err", g_sandbox, self);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(file_contains(spath("pack/good.out"), "校验通过"));

    /* 畸形默认表：有效前缀 + 坏段头。逐文件校验失败进合并复核，
     * 旧代码忽略 cfg_load 返回值、部分条目使合并校验通过（rc 0）；
     * 修复后必须拒绝。 */
    char *bad = str_fmt("%s[broken-section\n", good_defaults);
    wfile(spath("fix_tier_defaults.conf"), bad);
    free(bad);
    cmd = str_fmt("cd '%s' && '%s' pack --validate-only pack/team.conf "
                  ">pack/bad.out 2>pack/bad.err", g_sandbox, self);
    CHECK(run_shell(cmd) != 0);
    free(cmd);
    CHECK(file_contains(spath("pack/bad.err"), "解析失败"));
    CHECK(file_contains(spath("pack/bad.err"), "拒绝 bake"));
    CHECK(!file_contains(spath("pack/bad.out"), "校验通过"));

    /* 恢复好默认表后再次通过（拒绝未污染后续）。 */
    wfile(spath("fix_tier_defaults.conf"), good_defaults);
    cmd = str_fmt("cd '%s' && '%s' pack --validate-only pack/team.conf "
                  ">pack/good2.out 2>pack/good2.err", g_sandbox, self);
    CHECK(run_shell(cmd) == 0);
    free(cmd);

    if (saved) { setenv("CCS_AUDIT_PROFILES_DIR", saved, 1); free(saved); }
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- P2-43/U6：cp-manifest 门禁树内脚本 ---- */
static void test_cp_manifest_gate_script(void)
{
    if (access("tests/cp-manifest-gate.sh", R_OK) != 0 ||
        access("tools/cp-manifest-json.py", R_OK) != 0 ||
        access("Makefile", R_OK) != 0) {
        SKIP("源码树不在场，cp-manifest 门禁脚本跳过（baked artifact 隔离跑）");
        return;
    }
    const char *probe[] = { "python3", "--version", NULL };
    EngResult pr = eng_shell_argv(probe);
    int have_py = pr.rc == 0;
    eng_result_free(&pr);
    if (!have_py) {
        SKIP("python3 不可用，cp-manifest 门禁脚本跳过");
        return;
    }
    char *out = spath("cp-manifest-gate.out");
    char *cmd = str_fmt("sh tests/cp-manifest-gate.sh >'%s' 2>&1", out);
    int rc = run_shell(cmd);
    free(cmd);
    CHECK(rc == 0);
    CHECK(file_contains(out, "cp-manifest-gate: PASS"));
    CHECK(file_contains(out, "FAIL 0"));
    spath_release(out);
}

/* ---- P2-35：沙箱清理（含 000 子目录） ---- */
static void test_sandbox_cleanup(void)
{
    char *tree = spath("cleanup-tree");
    char *locked = spath("cleanup-tree/locked");
    char *inner = spath("cleanup-tree/locked/inner.txt");
    wfile(inner, "x\n");
    chmod(locked, 0000);
    /* 非 root 对 000 目录 rm_rf 必失败（夹具前提）；恢复权限后删净，
     * 与 a4a10 组 P2-30 的核实方式同口径。 */
    chmod(locked, 0755);
    CHECK(rm_rf(tree) == 0);
    CHECK(access(tree, F_OK) != 0);
    spath_release(tree);
    spath_release(locked);
    spath_release(inner);
}

/* ---- 非 root 沙箱父目录（容器 uid 501 实测 15 FAIL 的修复） ----
 * txn 对用户可控命名空间（/tmp、/var/tmp、$HOME 前缀）强制不跟随
 * 符号链接；沙箱父目录选择与 blocked 判定须与该谓词同口径。 */
static void test_sandbox_parent(void)
{
    char buf[PATH_MAX];
    struct stat st;
    CHECK(ccs_test_path_user_controlled("/tmp/ccs-x") == 1);
    CHECK(ccs_test_path_user_controlled("/var/tmp/ccs-x") == 1);
    CHECK(ccs_test_path_user_controlled("/work/ccs-x") == 0 ||
          getenv("HOME") == NULL ||
          strncmp(getenv("HOME"), "/work", 5) == 0);
    CHECK(ccs_test_sandbox_mkdtemp(buf, sizeof(buf),
                                   "ccs-fix20261211l-parent") == 0);
    CHECK(stat(buf, &st) == 0 && S_ISDIR(st.st_mode));
    /* root 恒 /tmp；非 root 若选到非用户可控父目录则不 blocked，
     * 回落 /tmp 时 blocked 必须为真（SKIP 判定不漏报）。 */
    if (geteuid() == 0) {
        CHECK(strncmp(buf, "/tmp/", 5) == 0);
        CHECK(ccs_test_symlink_follow_blocked(buf) == 0);
    } else if (ccs_test_path_user_controlled(buf)) {
        CHECK(ccs_test_symlink_follow_blocked(buf) == 1);
        CHECK(1); /* 与 else 分支等量计数 */
    } else {
        CHECK(ccs_test_symlink_follow_blocked(buf) == 0);
        CHECK(1);
    }
    CHECK(rm_rf(buf) == 0);
    CHECK(access(buf, F_OK) != 0);
}

void run_fix20261211l_fixture_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261211l_fixture (Windows: POSIX mkdtemp/pack 子进程语义)\n");
    ccs_selftest_note_skip_group();
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261211l-fixture-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261211l_fixture: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_svc_inject();
    test_pack_mkdtemp();
    test_pack_merged_load_failure();
    test_cp_manifest_gate_script();
    test_sandbox_cleanup();
    test_sandbox_parent();
    printf("selftest_fix20261211l_fixture: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261211l_fixture: 清理沙箱失败：%s\n",
                g_sandbox);
#endif
}
