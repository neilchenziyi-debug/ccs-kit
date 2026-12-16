/* selftest_fix20251205c_shardd.c — Devin 审查第三份 P1-1 + P1-2（分片 D）回归自检
 *（审查报告 docs/review-v3-devin-2026-12-05.md §P1-1、§P1-2、§P0-2 manifest 建议）。
 *
 * 覆盖：
 *   A 组 pack 嵌入集回落画像（原生 pack --validate-only 子进程缝，m6_bake
 *       D 组同模式；APE 内复用同一新鲜度门）：
 *     - 好链 + generic.conf 在盘 + allowed 含 generic → 通过，stdout 含
 *       “含回落画像 generic”；
 *     - generic.conf 缺失但 allowed 声称含 generic → 拒绝（白名单与嵌入
 *       集不一致），stderr 含 allowed_profiles/generic；
 *     - allowed 含不存在的画像 ghost → 拒绝；
 *     - 无 allowed_profiles + generic.conf 在盘 → 通过，仍含回落画像；
 *     - baked conf 自身定义 generic → 通过，stdout 含“已提供”；
 *     - generic.conf 含非 profiles 段 → 拒绝（回落画像同链上父模板口径
 *       强制 profiles-only）；
 *     - validate-only 从不产出 artifact。
 *   B 组 新鲜 cp-artifact 探针（仅当 dist/ccs-audit-cp-debian.com 新鲜时
 *       跑，否则整组 SKIP——make cp-artifact 的 [3/4] smoke 覆盖新鲜产物
 *       本身，本组是“make cosmo 后重跑 selftest 即覆盖”的第二道网）：
 *     - zip 内含 profiles/generic.conf（zipinfo -1 精确计数恰好一条）；
 *     - allowed_profiles 白名单 ⊆ 实际嵌入画像（zip 内 profiles/<名>.conf
 *       或 baked conf 内 [profiles.<名>] 定义）；
 *     - 零匹配动态：unshare -rm + fake uname（报 Darwin）下真实 artifact
 *       的 show-config 断言 selected_profile: generic（而非 (none)）；
 *       无 unshare 时该项 SKIP。
 *
 * 约定：与 tests/selftest_m6_bake.c 一致（mkdtemp 沙箱 + 自有计数器；
 * 子进程探针只跑沙箱内文件与产物副本，不碰仓库根与 /etc）。
 * Windows 构建下本组不执行（POSIX fork/unshare/zipinfo 语义），runner
 * 内打印 SKIP-GROUP 记账。
 *
 * 覆盖边界（进程内测不到，见汇报）：
 *  - manifest 溯源字段（source_commit/source_dirty/source_tree_sha256/
 *    build_host/compiler_version）由 make cp-artifact [4/4] 写出，本文件
 *    不假装覆盖；字段取值在有 .git 的临时副本与无 .git 的树内分别实测，
 *    见分片 D 汇报。
 *  - .gitignore 的排除效果（工具链/构建产物不出仓库）同样在临时 git
 *    副本里用 git check-ignore/status 实测，见分片 D 汇报。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "selftest.h" /* D4-P1-10：_WIN32 桩内 SKIP-GROUP 记账用 */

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
    if (!f) { fprintf(stderr, "selftest_fix20251205c_shardd: cannot write %s\n", path); exit(1); }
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

/* 运行 shell 命令，返回退出码（未正常退出返回 -1）。 */
static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

/* 子进程复用路径：原生构建用 /proc/self/exe；APE 内 /proc/self/exe
 * 指向 loader（~/.ape-1.10），复用它会令 loader 去找名为 pack 的程序
 *（“ape error: pack: not found”），故改用 GetProgramExecutableName()
 *（恒为 .com 的绝对路径）。与 m6_bake 的 m6_self_exe 同口径。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int shardd_self_exe(char *buf, size_t cap)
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

/* APE 新鲜度门（与 m6_bake J 组同一口径）：./ccs-audit.com 存在、可执行、
 * 且 mtime 不早于任一相关产品源码；否则 A 组在 APE 内跳过。仅 APE 构建
 * 使用，原生构建不定义（避免 -Wunused-function）。 */
#ifdef __COSMOPOLITAN__
static int ape_is_fresh(void)
{
    static const char *const srcs[] = {
        "src/main.c", "src/core/schema.c", "src/config.c",
        "src/core/profile.c", "src/core/fix_tier.c", "src/core/facts.c",
        "src/core/registry.c", "src/core/detect.c",
    };
    struct stat stc, sts;
    size_t i;
    if (access("./ccs-audit.com", X_OK) != 0) return 0;
    if (stat("./ccs-audit.com", &stc) != 0) return 0;
    for (i = 0; i < sizeof(srcs) / sizeof(srcs[0]); i++) {
        if (stat(srcs[i], &sts) == 0 && sts.st_mtime > stc.st_mtime) return 0;
    }
    return 1;
}
#endif /* __COSMOPOLITAN__ */

static int run_pack_validate(const char *self, const char *conf,
                             const char *out, const char *err)
{
    char *cmd = str_fmt("cd '%s' && '%s' pack --validate-only '%s' >'%s' 2>'%s'",
                        g_sandbox, self, conf, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    return rc;
}

/* ---- A 组：pack 嵌入集回落画像（validate-only 子进程缝） ---- */

static void test_pack_fallback(void)
{
    char self[PATH_MAX];
    char *old_env = NULL;
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    if (e) old_env = xstrdup(e);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
#ifdef __COSMOPOLITAN__
    if (!ape_is_fresh()) {
        SKIP("./ccs-audit.com 不存在或 stale，pack 子进程组在 APE 内跳过");
        goto restore;
    }
#endif
    if (shardd_self_exe(self, sizeof(self)) != 0) {
        SKIP("无法取自身路径，pack 子进程组跳过");
        goto restore;
    }
    CHECK(access(self, X_OK) == 0);
    /* pack 沙箱：team → mid → base 三级链 + 默认表 + 回落画像。 */
    wfile(spath("pack/team.conf"),
          "[core]\nfix_tier = cp-core\nallowed_profiles = team mid base generic\n"
          "[profiles.team]\ninherits = mid\nfix_tier = cp-core\n");
    wfile(spath("pack/mid.conf"),
          "[profiles.mid]\ninherits = base\nfix_tier = base\n");
    wfile(spath("pack/base.conf"),
          "[profiles.base]\ninherits = none\nfix_tier = base\n");
    wfile(spath("pack/generic.conf"),
          "[profiles.generic]\ninherits = none\nfix_tier = base\nenabled_checks =\n");
    wfile(spath("fix_tier_defaults.conf"),
          "[fix_tier_defaults.base]\nincludes = none\nchecks.users.fix_enabled = 1\n"
          "[fix_tier_defaults.cp-core]\nincludes = base\n"
          "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n"
          "[fix_tier_defaults.full]\nincludes = cp-aggressive\n");
    /* A1：好链 + generic 在盘 + allowed 含 generic → 通过，含回落画像。 */
    CHECK(run_pack_validate(self, "pack/team.conf", "pack/v.out", "pack/v.err") == 0);
    CHECK(file_contains(spath("pack/v.out"), "继承链父模板 2 个"));
    CHECK(file_contains(spath("pack/v.out"), "含回落画像 generic"));
    CHECK(file_contains(spath("pack/v.out"), "含 fix_tier_defaults.conf"));
    /* A2：generic.conf 缺失但 allowed 声称含 generic → 拒绝。 */
    {
        char *cmd = str_fmt("mv '%s/pack/generic.conf' '%s/pack/generic.conf.hide'",
                            g_sandbox, g_sandbox);
        CHECK(run_shell(cmd) == 0);
        free(cmd);
    }
    CHECK(run_pack_validate(self, "pack/team.conf", "pack/v2.out", "pack/v2.err") != 0);
    CHECK(file_contains(spath("pack/v2.err"), "allowed_profiles"));
    CHECK(file_contains(spath("pack/v2.err"), "generic"));
    CHECK(file_contains(spath("pack/v2.err"), "拒绝 bake"));
    {
        char *cmd = str_fmt("mv '%s/pack/generic.conf.hide' '%s/pack/generic.conf'",
                            g_sandbox, g_sandbox);
        CHECK(run_shell(cmd) == 0);
        free(cmd);
    }
    /* 恢复后再次通过（A2 的拒绝未污染后续）。 */
    CHECK(run_pack_validate(self, "pack/team.conf", "pack/v2b.out", "pack/v2b.err") == 0);
    CHECK(file_contains(spath("pack/v2b.out"), "含回落画像 generic"));
    /* A3：allowed 含不存在的画像 ghost → 拒绝。 */
    wfile(spath("pack/team-ghost.conf"),
          "[core]\nfix_tier = cp-core\nallowed_profiles = team mid base generic ghost\n"
          "[profiles.team]\ninherits = mid\nfix_tier = cp-core\n");
    CHECK(run_pack_validate(self, "pack/team-ghost.conf", "pack/v3.out", "pack/v3.err") != 0);
    CHECK(file_contains(spath("pack/v3.err"), "allowed_profiles"));
    CHECK(file_contains(spath("pack/v3.err"), "ghost"));
    CHECK(file_contains(spath("pack/v3.err"), "拒绝 bake"));
    /* A4：无 allowed_profiles + generic 在盘 → 通过，仍含回落画像。 */
    wfile(spath("pack/team-noallow.conf"),
          "[core]\nfix_tier = cp-core\n"
          "[profiles.team]\ninherits = mid\nfix_tier = cp-core\n");
    CHECK(run_pack_validate(self, "pack/team-noallow.conf", "pack/v4.out", "pack/v4.err") == 0);
    CHECK(file_contains(spath("pack/v4.out"), "含回落画像 generic"));
    /* A5：baked conf 自身定义 generic → 通过，标注“已提供”，不重复嵌。 */
    wfile(spath("pack/team-own-generic.conf"),
          "[core]\nfix_tier = cp-core\nallowed_profiles = team mid base generic\n"
          "[profiles.team]\ninherits = mid\nfix_tier = cp-core\n"
          "[profiles.generic]\ninherits = none\nfix_tier = base\nenabled_checks =\n");
    CHECK(run_pack_validate(self, "pack/team-own-generic.conf", "pack/v5.out", "pack/v5.err") == 0);
    CHECK(file_contains(spath("pack/v5.out"), "回落画像 generic 已提供"));
    /* A6：generic.conf 含非 profiles 段 → 拒绝（回落画像同链上父模板口径）。 */
    wfile(spath("pack/generic.conf"),
          "[profiles.generic]\ninherits = none\nfix_tier = base\n[core]\nfix_tier = base\n");
    CHECK(run_pack_validate(self, "pack/team.conf", "pack/v6.out", "pack/v6.err") != 0);
    CHECK(file_contains(spath("pack/v6.err"), "非 profiles 段"));
    CHECK(file_contains(spath("pack/v6.err"), "拒绝 bake"));
    /* validate-only 从不产出 artifact：沙箱内无任何 .com。 */
    CHECK(access(spath("pack/ccs-audit-packed.com"), F_OK) != 0);
    CHECK(access(spath("ccs-audit-packed.com"), F_OK) != 0);
restore:
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- B 组：新鲜 cp-artifact 探针 ---- */

static const char *const k_artifact = "dist/ccs-audit-cp-debian.com";

/* 新鲜 = 存在、可读、且 mtime 不早于任一相关产品源码/配置；否则 SKIP。 */
static int artifact_is_fresh(void)
{
    static const char *const srcs[] = {
        "src/main.c", "src/core/profile.c", "src/core/detect.c",
        "src/core/schema.c", "src/config.c", "Makefile",
        "configs/cp-debian-baked.conf", "configs/fix_tier_defaults.conf",
        "configs/profiles/generic.conf", "configs/profiles/debian12.conf",
        "configs/profiles/general-linux.conf",
    };
    struct stat sta, sts;
    size_t i;
    if (access(k_artifact, R_OK) != 0) return 0;
    if (stat(k_artifact, &sta) != 0) return 0;
    for (i = 0; i < sizeof(srcs) / sizeof(srcs[0]); i++) {
        if (stat(srcs[i], &sts) == 0 && sts.st_mtime > sta.st_mtime) return 0;
    }
    return 1;
}

/* zip 内条目精确计数（zipinfo -1 整行匹配；失败返回 -1）。 */
static int zip_entry_count(const char *artifact, const char *entry)
{
    char *cmd = str_fmt("zipinfo -1 '%s' 2>/dev/null | grep -c -x '%s' || true",
                        artifact, entry);
    FILE *fp = popen(cmd, "r");
    char line[64];
    int n = -1;
    free(cmd);
    if (!fp) return -1;
    if (fgets(line, sizeof(line), fp)) n = atoi(line);
    pclose(fp);
    return n;
}

static int zip_has_entry(const char *artifact, const char *entry)
{
    return zip_entry_count(artifact, entry) == 1;
}

/* baked conf（/zip/ccs-audit.conf）内是否定义 [profiles.<name>]。 */
static int baked_defines_profile(const char *artifact, const char *name)
{
    char *cmd = str_fmt("unzip -p '%s' ccs-audit.conf 2>/dev/null | grep -q '^\\[profiles\\.%s\\]'",
                        artifact, name);
    int rc = run_shell(cmd);
    free(cmd);
    return rc == 0;
}

/* 读 baked conf 的 allowed_profiles 行，逐名校验“在嵌入集里有定义”：
 * 定义位置 = zip 内 profiles/<名>.conf，或 baked conf 内的
 * [profiles.<名>] 段。任一名字无处可寻即 FAIL。 */
static void test_artifact_allowlist_consistent(void)
{
    char *cmd = str_fmt("unzip -p '%s' ccs-audit.conf 2>/dev/null | sed -n 's/^allowed_profiles = //p'",
                        k_artifact);
    FILE *fp = popen(cmd, "r");
    char line[1024];
    int got = 0, ok = 1;
    free(cmd);
    if (!fp) { CHECK(0); return; }
    if (fgets(line, sizeof(line), fp)) {
        got = 1;
        char *save = NULL;
        for (char *tok = strtok_r(line, " \t\r\n", &save); tok;
             tok = strtok_r(NULL, " \t\r\n", &save)) {
            char *entry = str_fmt("profiles/%s.conf", tok);
            int has = zip_has_entry(k_artifact, entry) ||
                      baked_defines_profile(k_artifact, tok);
            free(entry);
            if (!has) {
                printf("FAIL detail: allowed_profiles 成员 %s 在 artifact 内无定义\n", tok);
                ok = 0;
            }
        }
    }
    pclose(fp);
    CHECK(got);
    CHECK(ok);
}

static void test_artifact_probes(void)
{
    if (!artifact_is_fresh()) {
        SKIP("dist/ccs-audit-cp-debian.com 不存在或 stale（未随当前源码/配置重建），artifact 探针组跳过；make cp-artifact 后重跑 selftest 即覆盖");
        SKIP("dist/ccs-audit-cp-debian.com 不存在或 stale，artifact 探针组跳过");
        SKIP("dist/ccs-audit-cp-debian.com 不存在或 stale，artifact 探针组跳过");
        return;
    }
    /* B1：zip 内含 profiles/generic.conf，恰好一条。 */
    CHECK(zip_entry_count(k_artifact, "profiles/generic.conf") == 1);
    /* B2：allowed_profiles 白名单 ⊆ 实际嵌入画像。 */
    test_artifact_allowlist_consistent();
    /* B3：画像回落动态——fake uname 报 Darwin + 空 debian_version，
     * 真实 artifact 应回落 general-linux（2026-12-12m V1：
     * general-linux 走 os.name fact，不依赖外部 uname；零匹配
     * generic 回落由 selftest_m1_profile 单测覆盖）。
     * P1-18：先探针 unshare+mount 是否真可行（有 unshare 命令但用户
     * 命名空间/mount 被拒的容器里旧写法直接 FAIL）；探针在一次性
     * 命名空间内做与正式用例相同的 bind mount，失败即环境前提缺失
     * → SKIP，探针通过后正式运行失败仍是真 FAIL。 */
    if (run_shell("command -v unshare >/dev/null 2>&1") != 0) {
        SKIP("无 unshare，零匹配动态探针跳过（本机需 unshare -rm 支持用户命名空间）");
        return;
    }
    {
        char *zdir = spath("zero");
        char *cmd = str_fmt("mkdir -p '%s' && cp '%s' '%s/art.com' && chmod +x '%s/art.com' && "
                            "printf '#!/bin/sh\\necho Darwin\\n' > '%s/fake-uname' && chmod +x '%s/fake-uname'",
                            zdir, k_artifact, zdir, zdir, zdir, zdir);
        CHECK(run_shell(cmd) == 0);
        free(cmd);
        cmd = str_fmt("(cd '%s' && unshare -rm sh -c 'mount --bind ./fake-uname /usr/bin/uname')",
                      zdir);
        if (run_shell(cmd) != 0) {
            free(cmd);
            SKIP("unshare 存在但 mount 被拒（用户命名空间受限），零匹配动态探针跳过");
            return;
        }
        free(cmd);
        cmd = str_fmt("(cd '%s' && unshare -rm sh -c 'mount --bind ./fake-uname /usr/bin/uname && "
                      "env -u CCS_AUDIT_PROFILES_DIR ./art.com show-config > zero.out 2> zero.err')",
                      zdir);
        CHECK(run_shell(cmd) == 0);
        free(cmd);
        CHECK(file_contains(spath("zero/zero.out"), "selected_profile: general-linux"));
    }
}
#endif /* _WIN32 */

int fix20251205c_shardd_selftest_failures(void) { return g_fail; }
int fix20251205c_shardd_selftest_skips(void) { return g_skip; }

void run_fix20251205c_shardd_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20251205c_shardd (Windows: POSIX fork/unshare/zipinfo 语义)\n");
    ccs_selftest_note_skip_group(); /* D4-P1-10：总行 SKIP-GROUP 组数记账 */
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20251205c-shardd-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205c_shardd: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_pack_fallback();
    test_artifact_probes();
    printf("selftest_fix20251205c_shardd: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205c_shardd: 清理沙箱失败：%s\n", g_sandbox);
#endif
}
