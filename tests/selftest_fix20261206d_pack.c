/* selftest_fix20261206d_pack.c — 深度审查第三轮 H1 + M1（分片 D：pack 安全）回归自检
 *（审查报告 docs/review-v3-deep3-2026-12-06.md §二 H1、§三 M1）。
 *
 * 覆盖：
 *   A 组 M1 validate-only（原生子进程缝；原生与 APE 均跑）：
 *     - 完整嵌入集 → 0；
 *     - 缺 fix_tier_defaults.conf → 非零，stderr 含 INCOMPLETE + fix_tier_defaults.conf + “拒绝 bake”；
 *     - 缺 generic.conf → 非零，stderr 含 INCOMPLETE + generic + “拒绝 bake”；
 *     - 两者皆缺 → 非零，INCOMPLETE 同时列出两件；
 *     - 缺件 + --allow-incomplete-artifact 时 validate-only 仍非零且标 INCOMPLETE
 *       （该旗标只放行“产出”，不放行“完整性验证”）；
 *     - allowed 声称 ghost 但 generic 由 baked 自带 → 拒绝（P1-1 保留，M1 不抢先）。
 *   B 组 H1 检查函数直测（进程内；原生与 APE 均跑）：
 *     - pack_check_out_target_nofollow：不存在/常规文件通过；符号链接（含悬空）、目录、空路径拒绝；
 *     - pack_check_out_parent_trusted：0700/0755 属主目录通过；组可写、他人可写、
 *       父目录为符号链接、父目录不存在拒绝；
 *     - pack_make_out_temp：在父目录内建 0600 临时文件。
 *   C 组 H1 完整 pack 子进程（只在 APE 内跑；原生构建无 pack 写路径，整组 SKIP）：
 *     - 审查复现：out.com -> victim.txt 预置时 pack 失败且 victim 内容不变、链接仍在、无残留临时文件；
 *     - 父目录为符号链接时拒绝，目标目录内无产物；
 *     - 父目录组可写时拒绝；
 *     - 正常 pack 成功：常规文件、可执行、zip 条目恰好各一条；
 *     - 覆盖已存在常规文件成功（原子替换）；
 *     - schema 失败时既有目标原样保留（失败只删临时文件）；
 *     - pack-from-packed 成功且 ccs-audit.conf 恰好一条（zip -d 幂等逻辑保留）；
 *     - --bake-marker 仍写入 ccs-audit.cp。
 *   D 组 M1 完整 pack 子进程（只在 APE 内跑）：
 *     - 缺默认表/缺 generic 时 pack 拒绝且无产物；
 *     - 缺件 + --allow-incomplete-artifact 时 pack 成功，产物缺对应条目、stderr 有警告、stdout 注明不完整。
 *
 * 约定：与 tests/selftest_m6_bake.c、tests/selftest_fix20251205c_shardd.c 一致
 *（mkdtemp 沙箱 + 自有计数器；子进程探针只跑沙箱内文件与产物副本，
 * 不碰仓库根与 /etc；文件操作优先用 rename/symlink/chmod 系统调用，
 * 只在运行子进程时用 system）。Windows 构建下本组不执行
 *（POSIX fork/symlink/zipinfo 语义），runner 内打印 SKIP-GROUP 记账。
 *
 * 覆盖边界（进程内测不到，见汇报）：
 *  - rename 前复核目标的 TOCTOU 窗口：复核与 rename 之间仍有竞态，
 *    但 rename 本身不跟随符号链接，攻击者至多让 rename 替换掉链接
 *    本身——而复核已在前一刻拒绝过链接；残余窗口只影响“拒绝与否”，
 *    不影响“覆盖目标文件内容”。
 *  - 父目录检查在 rename 前只做一次：与 scan 输出目录 ensure_out_dir()
 *    同口径（检查时可信即放行），不做持续监控。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "selftest.h" /* D4-P1-10：_WIN32 桩内 SKIP-GROUP 记账用 */

/* H1 检查函数（src/main.c，非 static，供自检直接断言；与
 * count_zip_entries 同口径）。 */
extern int count_zip_entries(const char *zip_path, const char *needle);
extern int pack_check_out_parent_trusted(const char *outp);
extern int pack_check_out_target_nofollow(const char *outp);
extern int pack_make_out_temp(const char *outp, char *tmp_out, size_t cap);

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
    if (!f) { fprintf(stderr, "selftest_fix20261206d_pack: cannot write %s\n", path); exit(1); }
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

/* 目录内是否存在以 prefix 开头的文件名（H1：失败后无残留临时文件）。 */
static int dir_has_prefix(const char *dir, const char *prefix)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    size_t n;
    int found = 0;
    if (!d) return 0;
    n = strlen(prefix);
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, prefix, n) == 0) { found = 1; break; }
    }
    closedir(d);
    return found;
}

/* 子进程复用路径：原生构建用 /proc/self/exe；APE 内 /proc/self/exe
 * 指向 loader（~/.ape-1.10），复用它会令 loader 去找名为 pack 的程序
 *（“ape error: pack: not found”），故改用 GetProgramExecutableName()
 *（恒为 .com 的绝对路径）。与 m6_bake 的 m6_self_exe 同口径。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int dpack_self_exe(char *buf, size_t cap)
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
 * 且 mtime 不早于任一相关产品源码；否则子进程组在 APE 内跳过。
 * 仅 APE 构建使用，原生构建不定义（避免 -Wunused-function）。 */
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

/* pack 沙箱固件：team → mid → base 三级链 + 默认表 + 回落画像
 *（与 shardd A 组同款 team.conf，allowed 含 generic）。 */
static void write_pack_fixtures(void)
{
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
}

/* 藏起/恢复沙箱内文件（rename 系统调用，不经 shell）。 */
static int hide_file(const char *rel)
{
    char *a = spath(rel);
    char *b = str_fmt("%s.hide", a);
    int rc = rename(a, b);
    spath_release(a);
    free(b);
    return rc;
}

static int unhide_file(const char *rel)
{
    char *a = spath(rel);
    char *b = str_fmt("%s.hide", a);
    int rc = rename(b, a);
    spath_release(a);
    free(b);
    return rc;
}

static int run_pack_validate(const char *self, const char *conf, const char *extra,
                             const char *out, const char *err)
{
    char *cmd = str_fmt("cd '%s' && '%s' pack --validate-only %s '%s' >'%s' 2>'%s'",
                        g_sandbox, self, extra, conf, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    return rc;
}

static int run_pack(const char *self, const char *conf, const char *outflag,
                    const char *extra, const char *out, const char *err)
{
    char *cmd = str_fmt("cd '%s' && '%s' pack '%s' -o '%s' %s >'%s' 2>'%s'",
                        g_sandbox, self, conf, outflag, extra, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    return rc;
}

/* ---- A 组：M1 validate-only（原生与 APE 均跑） ---- */

static void test_m1_validate_only(void)
{
    char self[PATH_MAX];
    char *old_env = NULL;
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    if (e) old_env = xstrdup(e);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
#ifdef __COSMOPOLITAN__
    /* APE 内子进程即磁盘上的 .com：须新鲜，否则跳过本组（J 组同门）。 */
    if (!ape_is_fresh()) {
        SKIP("./ccs-audit.com 不存在或 stale，M1 validate-only 子进程组在 APE 内跳过");
        goto restore;
    }
#endif
    if (dpack_self_exe(self, sizeof(self)) != 0) {
        SKIP("无法取自身路径，M1 validate-only 子进程组跳过");
        goto restore;
    }
    CHECK(access(self, X_OK) == 0);
    write_pack_fixtures();
    /* A1：完整嵌入集 → 0。 */
    CHECK(run_pack_validate(self, "pack/team.conf", "", "pack/v.out", "pack/v.err") == 0);
    CHECK(file_contains(spath("pack/v.out"), "含回落画像 generic"));
    CHECK(file_contains(spath("pack/v.out"), "含 fix_tier_defaults.conf"));
    /* A2：缺默认表 → 非零，INCOMPLETE + 缺件名 + “拒绝 bake”，无产物。 */
    CHECK(hide_file("fix_tier_defaults.conf") == 0);
    CHECK(run_pack_validate(self, "pack/team.conf", "", "pack/v2.out", "pack/v2.err") != 0);
    CHECK(file_contains(spath("pack/v2.err"), "INCOMPLETE"));
    CHECK(file_contains(spath("pack/v2.err"), "fix_tier_defaults.conf"));
    CHECK(file_contains(spath("pack/v2.err"), "拒绝 bake"));
    CHECK(access(spath("pack/ccs-audit-packed.com"), F_OK) != 0);
    /* A3：缺默认表 + --allow-incomplete-artifact → validate-only 仍非零且标 INCOMPLETE。 */
    CHECK(run_pack_validate(self, "pack/team.conf", "--allow-incomplete-artifact", "pack/v3.out", "pack/v3.err") != 0);
    CHECK(file_contains(spath("pack/v3.err"), "INCOMPLETE"));
    CHECK(file_contains(spath("pack/v3.err"), "fix_tier_defaults.conf"));
    /* A4：恢复默认表，缺 generic → 非零，INCOMPLETE + generic + “拒绝 bake”。 */
    CHECK(unhide_file("fix_tier_defaults.conf") == 0);
    CHECK(hide_file("pack/generic.conf") == 0);
    CHECK(run_pack_validate(self, "pack/team.conf", "", "pack/v4.out", "pack/v4.err") != 0);
    CHECK(file_contains(spath("pack/v4.err"), "INCOMPLETE"));
    CHECK(file_contains(spath("pack/v4.err"), "generic"));
    CHECK(file_contains(spath("pack/v4.err"), "拒绝 bake"));
    /* A5：缺 generic + --allow-incomplete-artifact → 仍非零且标 INCOMPLETE。 */
    CHECK(run_pack_validate(self, "pack/team.conf", "--allow-incomplete-artifact", "pack/v5.out", "pack/v5.err") != 0);
    CHECK(file_contains(spath("pack/v5.err"), "INCOMPLETE"));
    /* A6：两者皆缺 → 非零，INCOMPLETE 同时列出两件。 */
    CHECK(hide_file("fix_tier_defaults.conf") == 0);
    CHECK(run_pack_validate(self, "pack/team.conf", "", "pack/v6.out", "pack/v6.err") != 0);
    CHECK(file_contains(spath("pack/v6.err"), "INCOMPLETE"));
    CHECK(file_contains(spath("pack/v6.err"), "fix_tier_defaults.conf"));
    CHECK(file_contains(spath("pack/v6.err"), "generic"));
    /* 恢复后再次通过（拒绝未污染后续）。 */
    CHECK(unhide_file("fix_tier_defaults.conf") == 0);
    CHECK(unhide_file("pack/generic.conf") == 0);
    CHECK(run_pack_validate(self, "pack/team.conf", "", "pack/v7.out", "pack/v7.err") == 0);
    CHECK(file_contains(spath("pack/v7.out"), "含回落画像 generic"));
    /* A8：P1-1 保留——baked 自带 generic，allowed 声称 ghost → 拒绝，M1 不抢先。 */
    wfile(spath("pack/team-ghost.conf"),
          "[core]\nfix_tier = cp-core\nallowed_profiles = team mid base generic ghost\n"
          "[profiles.team]\ninherits = mid\nfix_tier = cp-core\n"
          "[profiles.generic]\ninherits = none\nfix_tier = base\nenabled_checks =\n");
    CHECK(run_pack_validate(self, "pack/team-ghost.conf", "", "pack/v8.out", "pack/v8.err") != 0);
    CHECK(file_contains(spath("pack/v8.err"), "allowed_profiles"));
    CHECK(file_contains(spath("pack/v8.err"), "ghost"));
    CHECK(file_contains(spath("pack/v8.err"), "拒绝 bake"));
restore:
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- B 组：H1 检查函数直测（进程内；原生与 APE 均跑） ---- */

static void test_h1_helpers(void)
{
    /* B1：目标 nofollow 检查。 */
    CHECK(pack_check_out_target_nofollow(spath("h1/no-such.com")) == 0);
    wfile(spath("h1/regular.com"), "plain");
    CHECK(pack_check_out_target_nofollow(spath("h1/regular.com")) == 0);
    CHECK(symlink("regular.com", spath("h1/link.com")) == 0);
    CHECK(pack_check_out_target_nofollow(spath("h1/link.com")) != 0);
    CHECK(symlink("no-such-target", spath("h1/dangling.com")) == 0);
    CHECK(pack_check_out_target_nofollow(spath("h1/dangling.com")) != 0);
    CHECK(mkdir(spath("h1/adir"), 0755) == 0);
    CHECK(pack_check_out_target_nofollow(spath("h1/adir")) != 0);
    CHECK(pack_check_out_target_nofollow("") != 0);
    /* B2：父目录信任检查（沙箱根为 mkdtemp 0700 属主目录）。 */
    CHECK(pack_check_out_parent_trusted(spath("h1/out.com")) == 0);
    CHECK(mkdir(spath("h1/okdir"), 0755) == 0);
    CHECK(pack_check_out_parent_trusted(spath("h1/okdir/out.com")) == 0);
    CHECK(mkdir(spath("h1/pubdir"), 0755) == 0);
    CHECK(chmod(spath("h1/pubdir"), 0775) == 0);
    CHECK(pack_check_out_parent_trusted(spath("h1/pubdir/out.com")) != 0);
    CHECK(chmod(spath("h1/pubdir"), 0755) == 0);
    CHECK(mkdir(spath("h1/otherdir"), 0755) == 0);
    CHECK(chmod(spath("h1/otherdir"), 0707) == 0);
    CHECK(pack_check_out_parent_trusted(spath("h1/otherdir/out.com")) != 0);
    CHECK(chmod(spath("h1/otherdir"), 0755) == 0);
    CHECK(mkdir(spath("h1/realdir"), 0755) == 0);
    CHECK(symlink("realdir", spath("h1/linkdir")) == 0);
    CHECK(pack_check_out_parent_trusted(spath("h1/linkdir/out.com")) != 0);
    CHECK(pack_check_out_parent_trusted(spath("h1/no-such-dir/out.com")) != 0);
    /* B3：父目录内 mkstemp 临时文件（0600、与目标同目录）。 */
    {
        char tmp[PATH_MAX];
        struct stat st;
        CHECK(pack_make_out_temp(spath("h1/okdir/out.com"), tmp, sizeof(tmp)) == 0);
        CHECK(stat(tmp, &st) == 0);
        CHECK(S_ISREG(st.st_mode));
        CHECK((st.st_mode & 0777) == 0600);
        CHECK(strncmp(tmp, g_sandbox, strlen(g_sandbox)) == 0);
        CHECK(strstr(tmp, "/h1/okdir/.ccs-audit-pack-") != NULL);
        CHECK(unlink(tmp) == 0);
    }
}

/* ---- C 组：H1 完整 pack 子进程（只在 APE 内跑） ---- */

static void test_h1_full_pack(void)
{
    char self[PATH_MAX];
    char *old_env = NULL;
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    if (e) old_env = xstrdup(e);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
#ifdef __COSMOPOLITAN__
    if (!ape_is_fresh()) {
        SKIP("./ccs-audit.com 不存在或 stale，H1 完整 pack 子进程组在 APE 内跳过");
        goto restore;
    }
#else
    SKIP("原生构建无 pack 写路径，H1 完整 pack 子进程组跳过（只在 APE 内跑）");
    goto restore;
#endif
    if (dpack_self_exe(self, sizeof(self)) != 0) {
        SKIP("无法取自身路径，H1 完整 pack 子进程组跳过");
        goto restore;
    }
    CHECK(access(self, X_OK) == 0);
    write_pack_fixtures();
    /* C1：审查复现——out.com -> victim.txt 预置时 pack 失败且 victim 完好。 */
    wfile(spath("victim.txt"), "SENTINEL\n");
    CHECK(symlink("victim.txt", spath("out.com")) == 0);
    CHECK(run_pack(self, "pack/team.conf", "out.com", "", "c1.out", "c1.err") != 0);
    CHECK(file_contains(spath("victim.txt"), "SENTINEL"));
    {
        struct stat st;
        CHECK(lstat(spath("out.com"), &st) == 0);
        CHECK(S_ISLNK(st.st_mode));
    }
    CHECK(!dir_has_prefix(g_sandbox, ".ccs-audit-pack-"));
    CHECK(unlink(spath("out.com")) == 0);
    /* C2：父目录为符号链接时拒绝，目标目录内无产物。 */
    CHECK(mkdir(spath("realdir"), 0755) == 0);
    CHECK(symlink("realdir", spath("linkdir")) == 0);
    CHECK(run_pack(self, "pack/team.conf", "linkdir/out.com", "", "c2.out", "c2.err") != 0);
    CHECK(access(spath("realdir/out.com"), F_OK) != 0);
    CHECK(file_contains(spath("c2.err"), "符号链接"));
    /* C3：父目录组可写时拒绝。 */
    CHECK(mkdir(spath("pubdir"), 0755) == 0);
    CHECK(chmod(spath("pubdir"), 0775) == 0);
    CHECK(run_pack(self, "pack/team.conf", "pubdir/out.com", "", "c3.out", "c3.err") != 0);
    CHECK(access(spath("pubdir/out.com"), F_OK) != 0);
    CHECK(chmod(spath("pubdir"), 0755) == 0);
    /* C4：正常 pack 成功——常规文件、可执行、zip 条目恰好各一条、无残留临时文件。 */
    CHECK(run_pack(self, "pack/team.conf", "out.com", "", "c4.out", "c4.err") == 0);
    {
        struct stat st;
        CHECK(lstat(spath("out.com"), &st) == 0);
        CHECK(S_ISREG(st.st_mode));
    }
    CHECK(access(spath("out.com"), X_OK) == 0);
    CHECK(count_zip_entries(spath("out.com"), "ccs-audit.conf") == 1);
    CHECK(count_zip_entries(spath("out.com"), "profiles/generic.conf") == 1);
    CHECK(count_zip_entries(spath("out.com"), "fix_tier_defaults.conf") == 1);
    CHECK(file_contains(spath("c4.out"), "已把"));
    CHECK(!dir_has_prefix(g_sandbox, ".ccs-audit-pack-"));
    /* C5：覆盖已存在常规文件成功（原子替换）。 */
    wfile(spath("out2.com"), "ZZJUNKZZ9");
    CHECK(run_pack(self, "pack/team.conf", "out2.com", "", "c5.out", "c5.err") == 0);
    CHECK(count_zip_entries(spath("out2.com"), "ccs-audit.conf") == 1);
    CHECK(!file_contains(spath("out2.com"), "ZZJUNKZZ9"));
    /* C6：schema 失败时既有目标原样保留（失败只删临时文件）。 */
    wfile(spath("pack/team-badid.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.teambadid]\ninherits = parentbadid\nfix_tier = cp-core\n");
    wfile(spath("pack/parentbadid.conf"),
          "[profiles.parentbadid]\ninherits = none\nfix_tier = base\nenabled_checks = no_such_check_xyz\n");
    wfile(spath("out3.com"), "ZZKEEPZZ9");
    CHECK(run_pack(self, "pack/team-badid.conf", "out3.com", "", "c6.out", "c6.err") != 0);
    CHECK(file_contains(spath("out3.com"), "ZZKEEPZZ9"));
    /* C7：pack-from-packed——产物自身再 pack，ccs-audit.conf 恰好一条。 */
    {
        char *cmd = str_fmt("cd '%s' && './out.com' pack 'pack/team.conf' -o 'out4.com' >'c7.out' 2>'c7.err'",
                            g_sandbox);
        CHECK(run_shell(cmd) == 0);
        free(cmd);
    }
    CHECK(count_zip_entries(spath("out4.com"), "ccs-audit.conf") == 1);
    /* C8：--bake-marker 仍写入 ccs-audit.cp。 */
    CHECK(run_pack(self, "pack/team.conf", "out5.com", "--bake-marker", "c8.out", "c8.err") == 0);
    CHECK(count_zip_entries(spath("out5.com"), "ccs-audit.cp") == 1);
    CHECK(count_zip_entries(spath("out5.com"), "ccs-audit.conf") == 1);
restore:
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- D 组：M1 完整 pack 子进程（只在 APE 内跑） ---- */

static void test_m1_full_pack(void)
{
    char self[PATH_MAX];
    char *old_env = NULL;
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    if (e) old_env = xstrdup(e);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
#ifdef __COSMOPOLITAN__
    if (!ape_is_fresh()) {
        SKIP("./ccs-audit.com 不存在或 stale，M1 完整 pack 子进程组在 APE 内跳过");
        goto restore;
    }
#else
    SKIP("原生构建无 pack 写路径，M1 完整 pack 子进程组跳过（只在 APE 内跑）");
    goto restore;
#endif
    if (dpack_self_exe(self, sizeof(self)) != 0) {
        SKIP("无法取自身路径，M1 完整 pack 子进程组跳过");
        goto restore;
    }
    CHECK(access(self, X_OK) == 0);
    write_pack_fixtures();
    /* D1：缺默认表 → pack 拒绝且无产物。 */
    CHECK(hide_file("fix_tier_defaults.conf") == 0);
    CHECK(run_pack(self, "pack/team.conf", "dout.com", "", "d1.out", "d1.err") != 0);
    CHECK(file_contains(spath("d1.err"), "fix_tier_defaults.conf"));
    CHECK(file_contains(spath("d1.err"), "拒绝 bake"));
    CHECK(access(spath("dout.com"), F_OK) != 0);
    /* D2：缺默认表 + --allow-incomplete-artifact → 成功，产物缺默认表条目。 */
    CHECK(run_pack(self, "pack/team.conf", "dout.com", "--allow-incomplete-artifact", "d2.out", "d2.err") == 0);
    CHECK(count_zip_entries(spath("dout.com"), "fix_tier_defaults.conf") == 0);
    CHECK(count_zip_entries(spath("dout.com"), "profiles/generic.conf") == 1);
    CHECK(count_zip_entries(spath("dout.com"), "ccs-audit.conf") == 1);
    CHECK(file_contains(spath("d2.err"), "警告"));
    CHECK(file_contains(spath("d2.out"), "不完整"));
    CHECK(unlink(spath("dout.com")) == 0);
    CHECK(unhide_file("fix_tier_defaults.conf") == 0);
    /* D3：缺 generic → pack 拒绝且无产物。 */
    CHECK(hide_file("pack/generic.conf") == 0);
    CHECK(run_pack(self, "pack/team.conf", "dout.com", "", "d3.out", "d3.err") != 0);
    CHECK(file_contains(spath("d3.err"), "generic"));
    CHECK(file_contains(spath("d3.err"), "拒绝 bake"));
    CHECK(access(spath("dout.com"), F_OK) != 0);
    /* D4：缺 generic + --allow-incomplete-artifact → 成功，产物缺回落画像条目。 */
    CHECK(run_pack(self, "pack/team.conf", "dout.com", "--allow-incomplete-artifact", "d4.out", "d4.err") == 0);
    CHECK(count_zip_entries(spath("dout.com"), "profiles/generic.conf") == 0);
    CHECK(count_zip_entries(spath("dout.com"), "fix_tier_defaults.conf") == 1);
    CHECK(file_contains(spath("d4.err"), "警告"));
    CHECK(file_contains(spath("d4.out"), "不完整"));
    CHECK(unhide_file("pack/generic.conf") == 0);
restore:
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
}

#endif /* _WIN32 */

int fix20261206d_pack_selftest_failures(void) { return g_fail; }
int fix20261206d_pack_selftest_skips(void) { return g_skip; }

void run_fix20261206d_pack_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261206d_pack (Windows: POSIX fork/symlink/zipinfo 语义)\n");
    ccs_selftest_note_skip_group(); /* D4-P1-10：总行 SKIP-GROUP 组数记账 */
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261206d-pack-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261206d_pack: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_m1_validate_only();
    test_h1_helpers();
    test_h1_full_pack();
    test_m1_full_pack();
    printf("selftest_fix20261206d_pack: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261206d_pack: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
    cfg_reset_load_audit();
#endif
}
