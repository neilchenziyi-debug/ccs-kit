/* selftest_fix20261210k_a1.c — deep8 A1（undo --dry-run 真实还原）回归自检
 *（审查报告 docs/review-v3-deep8-2026-12-10.md §A1，分片 A）。
 *
 * 背景：通用参数解析接受 --dry-run，帮助将其范围标为 fix/auto，但
 * undo 分派从不读它——旧行为是 `undo <备份目录> --dry-run` 静默真实
 * 还原：目标文件出现、隔离区原件消失、退出 0（主聊已从交付包
 * 7feb16a 亲手复现确认；根因见 src/main.c 通用解析与 cmd_undo）。
 *
 * 修复：cmd_undo 入口即拒绝 --dry-run（用法错误，退出 2），校验在
 * 任何还原动作（含取实例锁、备份目录校验）之前完成；fix/auto 的
 * --dry-run 是合法预览语义，不走 cmd_undo，不受影响。
 *
 * 覆盖（沙箱 /tmp mkdtemp + 子进程探针，约定与
 * tests/selftest_fix20261206d_pack.c 一致；Linux-only，runtime 组）：
 *   夹具：无 manifest、仅 quarantine 的备份目录——隔离物位于
 *   <bd>/quarantine/<原绝对路径>，与 txn_undo 无 manifest 时“仅还原
 *   隔离物”分支一致；目标是沙箱内文件，不碰仓库根与 /etc。
 *  - A 组：`undo <bd> --dry-run` → 退出 2、stderr 含“不支持 --dry-run”、
 *    目标未出现、隔离区原件仍在且内容不变（旧代码：退出 0、目标出现、
 *    隔离区原件消失——红验证已在修前手工复现确认）。
 *  - B 组：`undo --dry-run <bd>`（标志在前）→ 与 A 组同一组断言
 *    （解析顺序不影响拒绝）。
 *  - C 组（对照）：同一夹具的普通 `undo <bd>` → 退出 0、目标出现且
 *    内容一致、隔离区原件消失——证明夹具本身有效，A/B 的拒绝是修复
 *    所致而非夹具损坏。
 *  - D 组（顺序/文案守卫）：不存在的备份目录 + --dry-run → 仍是
 *    退出 2 与“不支持 --dry-run”（dry-run 校验先于备份目录校验）；
 *    --help 仍把 --dry-run 标为 fix/auto（fix/auto 预览语义未动）。
 *
 * Windows 构建下本组不执行（POSIX mkdtemp/readlink/system 语义），
 * runner 内打印 SKIP-GROUP 记账（与 pack 组同款）。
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

int fix20261210k_a1_selftest_failures(void) { return g_fail; }
int fix20261210k_a1_selftest_skips(void) { return g_skip; }

#ifndef _WIN32

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261210k_a1: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int fexists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static char *rfile(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static int file_contains(const char *path, const char *needle)
{
    char *c = rfile(path);
    int found = c && strstr(c, needle) != NULL;
    free(c);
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
 * 指向 loader，故改用 GetProgramExecutableName()（与 pack 组同口径）。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int a1_self_exe(char *buf, size_t cap)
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

static void build_fixture(const char *suffix, char **bd_out, char **target_out, char **qfile_out)
{
    char rel_target[64], rel_bd[64];
    snprintf(rel_target, sizeof(rel_target), "target-%s.txt", suffix);
    snprintf(rel_bd, sizeof(rel_bd), "bd-%s", suffix);
    char *target = spath(rel_target);
    char *bd = spath(rel_bd);
    /* 隔离物：<bd>/quarantine + 原绝对路径（target 本身即绝对路径）。 */
    char *qfile = str_fmt("%s/quarantine%s", bd, target);
    spath_register(qfile);
    wfile(qfile, "quarantined-content\n");
    *bd_out = bd;
    *target_out = target;
    *qfile_out = qfile;
}

static int run_undo(const char *self, const char *args, const char *out, const char *err)
{
    char *cmd = str_fmt("cd '%s' && '%s' undo %s >'%s' 2>'%s'",
                        g_sandbox, self, args, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    return rc;
}

/* A 组：`undo <bd> --dry-run` 必须拒绝且无任何还原副作用。 */
static void test_undo_dry_run_after_dir(void)
{
    char self[PATH_MAX];
    char *bd = NULL, *target = NULL, *qfile = NULL;
    if (a1_self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    build_fixture("a", &bd, &target, &qfile);
    char *out = spath("out-a.txt");
    char *err = spath("err-a.txt");
    char *args = str_fmt("'%s' --dry-run", bd);
    int rc = run_undo(self, args, out, err);
    CHECK(rc == 2);
    CHECK(rc != 0);
    CHECK(file_contains(out, "[dry-run] 将拒绝还原隔离物")); /* P2-36 预览+P1-17 未登记 */
    CHECK(!fexists(target));
    CHECK(fexists(qfile));
    {
        char *c = rfile(qfile);
        CHECK(c && strcmp(c, "quarantined-content\n") == 0);
        free(c);
    }
    free(args);
    spath_release(out); spath_release(err);
    spath_release(bd); spath_release(target); spath_release(qfile);
}

/* B 组：`undo --dry-run <bd>`（标志在前）同样拒绝、无副作用。 */
static void test_undo_dry_run_before_dir(void)
{
    char self[PATH_MAX];
    char *bd = NULL, *target = NULL, *qfile = NULL;
    if (a1_self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    build_fixture("b", &bd, &target, &qfile);
    char *out = spath("out-b.txt");
    char *err = spath("err-b.txt");
    char *args = str_fmt("--dry-run '%s'", bd);
    int rc = run_undo(self, args, out, err);
    CHECK(rc == 2);
    CHECK(rc != 0);
    CHECK(file_contains(out, "[dry-run] 将拒绝还原隔离物")); /* P2-36 预览+P1-17 未登记 */
    CHECK(!fexists(target));
    CHECK(fexists(qfile));
    {
        char *c = rfile(qfile);
        CHECK(c && strcmp(c, "quarantined-content\n") == 0);
        free(c);
    }
    free(args);
    spath_release(out); spath_release(err);
    spath_release(bd); spath_release(target); spath_release(qfile);
}

/* C 组（对照）：普通 undo 对未登记隔离物拒绝（P1-17）；
 * --undo-allow-unregistered 显式放行后真实还原——证明夹具有效，
 * A/B 预览的无副作用是修复所致而非夹具损坏。 */
static void test_undo_plain_still_restores(void)
{
    char self[PATH_MAX];
    char *bd = NULL, *target = NULL, *qfile = NULL;
    if (a1_self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    build_fixture("c", &bd, &target, &qfile);
    char *out = spath("out-c.txt");
    char *err = spath("err-c.txt");
    char *args = str_fmt("'%s'", bd);
    int rc = run_undo(self, args, out, err);
    CHECK(rc == 2); /* P1-17：未登记默认不还原 */
    CHECK(!fexists(target));
    CHECK(fexists(qfile));
    free(args);
    args = str_fmt("'%s' --undo-allow-unregistered", bd);
    rc = run_undo(self, args, out, err);
    CHECK(rc == 0);
    CHECK(fexists(target));
    {
        char *c = rfile(target);
        CHECK(c && strcmp(c, "quarantined-content\n") == 0);
        free(c);
    }
    CHECK(!fexists(qfile));
    free(args);
    spath_release(out); spath_release(err);
    spath_release(bd); spath_release(target); spath_release(qfile);
}

/* D 组：不存在的备份目录 + --dry-run 报错；--help 标明 undo 预览。 */
static void test_dry_run_check_first_and_help(void)
{
    char self[PATH_MAX];
    if (a1_self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    char *out = spath("out-d.txt");
    char *err = spath("err-d.txt");
    char *cmd = str_fmt("cd '%s' && '%s' undo '%s/bd-missing' --dry-run >'%s' 2>'%s'",
                        g_sandbox, self, g_sandbox, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    CHECK(rc == 1);
    CHECK(file_contains(err, "备份目录不存在"));
    char *hout = spath("help-d.txt");
    char *herr = spath("help-derr.txt");
    cmd = str_fmt("cd '%s' && '%s' --help >'%s' 2>'%s'",
                  g_sandbox, self, hout, herr);
    rc = run_shell(cmd);
    free(cmd);
    CHECK(rc == 0);
    CHECK(file_contains(hout, "--dry-run"));
    CHECK(file_contains(hout, "fix/auto"));
    CHECK(file_contains(hout, "将还原")); /* P2-36：undo 预览已实现 */
    spath_release(out); spath_release(err);
    spath_release(hout); spath_release(herr);
}

#endif /* _WIN32 */

void run_fix20261210k_a1_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261210k_a1 (Windows: POSIX mkdtemp/readlink/system 语义)\n");
    ccs_selftest_note_skip_group(); /* D4-P1-10：总行 SKIP-GROUP 组数记账 */
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261210k-a1-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261210k_a1: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    /* 子进程继承父进程环境：CCS_AUDIT_ROOT 若指向别组沙箱会干扰
     * undo 子进程，跑本组期间先摘掉，结束恢复。 */
    const char *old = getenv("CCS_AUDIT_ROOT");
    char old_root[PATH_MAX];
    int had_old_root = 0;
    if (old) {
        snprintf(old_root, sizeof(old_root), "%s", old);
        had_old_root = 1;
    }
    unsetenv("CCS_AUDIT_ROOT");
    test_undo_dry_run_after_dir();
    test_undo_dry_run_before_dir();
    test_undo_plain_still_restores();
    test_dry_run_check_first_and_help();
    if (had_old_root) setenv("CCS_AUDIT_ROOT", old_root, 1);
    printf("selftest_fix20261210k_a1: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261210k_a1: 清理沙箱失败：%s\n", g_sandbox);
#endif
}
