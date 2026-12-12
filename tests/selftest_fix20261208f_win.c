/* selftest_fix20261208f_win.c — 深度审查第五轮（deep5）Windows 引擎
 * 分片 D 回归自检（审查报告 docs/review-v3-deep5-2026-12-07.md）。
 *
 * 覆盖：
 *   D5-P1-6  pack_gid_is_private 缺 _WIN32 守卫（MinGW 构建在 src/main.o
 *     报 struct passwd/struct group 未定义硬错误）：本文件在原生构建下
 *     以 pack_check_out_parent_trusted 重钉 D4-P1-12 的 0770 口径——
 *     0770 私有组放行，共享组/0775/0707//tmp 拒绝。守卫本身无法在 Linux
 *     原生自检里直接断言（_WIN32 形态只在桩头语法检查里跑），由
 *     tests/win32-syntax-check.sh 的门禁集覆盖（src/main.c 在表内，
 *     修前报 main.c:1901/1902/1905/1912/1914 五处错误，修后清零）；
 *     本组保证守卫引入时 0770 逻辑没有回退。
 *   D5-P1-7  SystemRoot 取自进程环境变量：调用点（checks_server.c 的
 *     服务二进制路径面与 ACL 面）改走经校验的系统根
 *     win_verified_system_root；Windows 行为本身无法在本机验证（无
 *     Windows/MinGW/虚拟化），本组只断言原生可跑的部分——
 *     win_server_path_is_system 忠实采用调用方传入的 sysroot 参数
 *     （而非硬编码 C:\Windows 缺省）：以非默认盘 D:\Windows 为根，
 *     同一路径在不同 sysroot 下判定相反，证明修复后的调用点传什么根、
 *     判据就用什么根。
 *     刻意不测 "%SystemRoot%" 前缀分支：其无条件返 1 是 D5-P2-32（P2，
 *     本轮不修）；断言它等于 1 会把缺口写进回归，断言等于 0 会在现有
 *     代码上失败，两者都不做。
 *
 * 约定：与 tests/selftest_fix20261207e_trust.c 一致（mkdtemp 沙箱 +
 * 自有计数器）。Linux-only（0770 用例需 getpwent/chown/nogroup 语义），
 * runner 内打印 SKIP-GROUP 记账；_WIN32 下整组 SKIP（见 runner）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifndef _WIN32
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "../src/util.h"
#include "../src/vendor/windows/checks_server.h"

/* main.c 的检查函数（非 static，供自检直接断言）。 */
extern int pack_check_out_parent_trusted(const char *outp);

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

/* ================= D5-P1-6：0770 口径回退钉 ================= */

/* P2-31：与 main.c pack_gid_is_private 同口径的期望判定——当前用户
 * 主组是否私有（passwd 中以该 gid 为主组者仅本人、gr_mem 无他人）。
 * 旧用例只查 gid 0 是否仅 root，非 root（nobody/nogroup 共用组）下
 * 放行断言恒假；现按真实私有性分叉断言：私有→放行，共享→拒绝，
 * 两身份都验证同一条规则，不 SKIP 了事。 */
static int test_gid_is_private_for_me(gid_t gid)
{
    struct passwd *pw = getpwuid(geteuid());
    if (!pw || !pw->pw_name) return 0;
    const char *me = pw->pw_name;
    struct group *gr = getgrgid(gid);
    if (!gr) return 0;
    for (char **m = gr->gr_mem; m && *m; m++)
        if (strcmp(*m, me) != 0) return 0;
    int nprimary = 0;
    struct passwd *e;
    setpwent();
    while ((e = getpwent()) != NULL) {
        if (e->pw_gid == gid) {
            nprimary++;
            if (strcmp(e->pw_name, me) != 0) { endpwent(); return 0; }
        }
    }
    endpwent();
    return nprimary == 1;
}

static void test_p1_6_pack_parent_0770(void)
{
    char *base = spath("p1_6");
    mkdir_p(base, 0755);

    /* 0770 + 当前用户主组：私有组放行、共享组（如 nobody/nogroup）
     * 拒绝——期望由 test_gid_is_private_for_me 按运行身份现算。 */
    char *d770 = str_fmt("%s/d770", base);
    mkdir_p(d770, 0755);
    chmod(d770, 0770);
    char *out770 = str_fmt("%s/out.com", d770);
    if (test_gid_is_private_for_me(getegid())) {
        CHECK(pack_check_out_parent_trusted(out770) == 0);
    } else {
        CHECK(pack_check_out_parent_trusted(out770) != 0);
    }

    /* 0770 + 共享组（nogroup：nobody 的主组）拒绝。 */
    char *d770s = str_fmt("%s/d770s", base);
    mkdir_p(d770s, 0755);
    if (chown(d770s, 0, 65534) != 0) {
        SKIP("chown to nogroup failed");
    } else {
        chmod(d770s, 0770);
        char *out770s = str_fmt("%s/out.com", d770s);
        CHECK(pack_check_out_parent_trusted(out770s) != 0);
        free(out770s);
    }

    /* 0775 / 0707 仍拒绝；/tmp（1777）仍拒绝。 */
    char *d775 = str_fmt("%s/d775", base);
    mkdir_p(d775, 0755);
    chmod(d775, 0775);
    char *out775 = str_fmt("%s/out.com", d775);
    CHECK(pack_check_out_parent_trusted(out775) != 0);
    char *d707 = str_fmt("%s/d707", base);
    mkdir_p(d707, 0755);
    chmod(d707, 0707);
    char *out707 = str_fmt("%s/out.com", d707);
    CHECK(pack_check_out_parent_trusted(out707) != 0);
    CHECK(pack_check_out_parent_trusted("/tmp/out.com") != 0);

    spath_release(base); free(d770); free(out770); free(d770s); free(d775); free(out775);
    free(d707); free(out707);
}
#endif /* _WIN32 */

/* ================= D5-P1-7：sysroot 参数被忠实采用 =================
 * 平台无关纯函数，_WIN32 下同样可跑；但本组整体按 Linux-only 注册
 * （0770 用例只在 Linux 跑），见 runner。 */
static void test_p1_7_sysroot_param_honored(void)
{
    /* 非默认盘根：同一路径在不同 sysroot 下判定相反，证明传入的根
     *（修复后调用点传的是经校验的系统根）驱动判据，而非硬编码缺省。 */
    CHECK(win_server_path_is_system("D:\\Windows\\System32\\sc.exe", "D:\\Windows") == 1);
    CHECK(win_server_path_is_system("C:\\Windows\\System32\\sc.exe", "D:\\Windows") == 0);
    /* sysroot 尾部反斜杠归一化。 */
    CHECK(win_server_path_is_system("D:\\Windows\\System32\\sc.exe", "D:\\Windows\\") == 1);
    /* SysWOW64 分支同样跟随传入的根。 */
    CHECK(win_server_path_is_system("D:\\Windows\\SysWOW64\\x.exe", "D:\\Windows") == 1);
    /* 非 System32/SysWOW64 的系统根下路径仍拒绝（未放宽匹配口径）。 */
    CHECK(win_server_path_is_system("D:\\Windows\\evil.exe", "D:\\Windows") == 0);
    CHECK(win_server_path_is_system("D:\\evil.exe", "D:\\Windows") == 0);
}

void run_fix20261208f_win_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261208f_win (Windows: 0770 用例需 POSIX 语义)\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261208f-win-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261208f_win: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_p1_6_pack_parent_0770();
    test_p1_7_sysroot_param_honored();
    printf("selftest_fix20261208f_win: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261208f_win: 清理沙箱失败：%s\n", g_sandbox);
#endif
}

int fix20261208f_win_selftest_failures(void) { return g_fail; }
int fix20261208f_win_selftest_skips(void) { return g_skip; }
