/* selftest_fix20261209j_win.c — 深度审查第七轮（deep7）F1 分片 B 回归自检
 *（审查报告 docs/review-v3-deep7-2026-12-09.md；对象 commit 6926372）。
 *
 * 覆盖（本分片改动）：
 *   txn.c  Windows 分支 open_path_nofollow 去掉 O_CLOEXEC（MinGW 无此
 *     标志）；copy_file_bytes_checked 补 Windows 等价实现（两处共享调用
 *     点在 Windows 下可链接）；restore_entry 两处双参数 mkdir 改走
 *     txn_mkdir（MinGW _mkdir 单参数）；测试缝 txn_test_copy_checked
 *     移到 #endif 后的共享区（双分支均有定义）。
 *   vendor/linux/checks.c  O_NOFOLLOW/fsync/uid_t 的 MinGW 补齐；
 *     vendor/bsd/checks.c  uid_t 补齐。
 *   profile.c  补 `#define getline ccs_getline`（与 custom.c/ops.c/
 *     ui.c/config.c 同模式）；F7：删 profile_zip_entry_profiles_only
 *     里从未被读的 llen 死存储（clang DeadStores）。
 *
 * 能在 Linux 自检里验证的部分（本组断言）：
 *   copy_file_bytes_checked 的共享契约——经测试缝 txn_test_copy_checked
 *     直测：正向复制内容一致、sha256 稳定且随内容变化、空文件 sha 为
 *     已知常量、目标 0600；负向：源不存在、expect 尺寸/模式被改、源为
 *     符号链接时拒绝。Windows 版实现与 POSIX 版同名同契约（见 txn.c
 *     内注释），本组钉住契约，防任一分支回退。
 * 不能在本机验证的部分（本组记 SKIP，见 test_win_only_skips）：
 *   Windows 分支本体（O_CLOEXEC 去掉后的 open、_mkdir、_commit、
 *     ccs_getline 映射、checks.c 的 O_NOFOLLOW/fsync/uid_t 垫片）——
 *     它们只在 _WIN32 下编译，本机无 MinGW/真机；其形态由
 *     tests/win32-syntax-check.sh 覆盖（profile.c 已进 GATED；
 *     txn.c 与两份 checks.c 因既有桩头缺口暂留 INFO，见该脚本头注释）。
 *   F7 的 llen 删除：Linux 下行为与改前同一（只删了一次从未被读的存
 *     储）；getline 映射在 Linux 下是 no-op（#ifdef _WIN32 内）。
 *   注意（平台差异，非回归）：符号链接源在 POSIX 分支被拒绝（lstat
 *     判非普通文件），在 Windows 模型下则跟随复制——Windows 无符号
 *     链接概念（util.h lstat→stat、S_ISLNK 恒假），属既定模型差异。
 *
 * 约定：与 tests/selftest_fix20261208f_win.c 一致（mkdtemp 沙箱 +
 * 自有计数器；只跑沙箱内文件，不碰仓库根与 /etc；Linux-only，
 * runner 内打印 SKIP-GROUP 记账；_WIN32 下整组 SKIP）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/* deep9 P2-44：<sys/stat.h> 必须无条件包含——下方 extern 声明用
 * struct stat，真实 MinGW 下该类型只在 <sys/stat.h> 声明；旧写法
 * _WIN32 下不包含，参数表内声明 struct stat 在 -Werror 下报错
 * （桩头全量复核 105/107 的唯一非桩头缺口 FAIL）。 */
#include <sys/stat.h>
#include <sys/types.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "../src/util.h"

/* txn.c 的测试缝（POSIX 与 _WIN32 双分支均有定义，见 txn.c）。 */
extern int txn_test_copy_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65]);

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

static int write_file(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (len > 0 && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    return fclose(f) != 0 ? -1 : 0;
}

static char *read_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long n = ftell(f);
    if (n < 0) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[n] = '\0';
    if (len_out) *len_out = (size_t)n;
    return buf;
}

/* ================= F1：copy_file_bytes_checked 共享契约 ================= */
static void test_copy_checked_contract(void)
{
    char *base = spath("copy");
    mkdir_p(base, 0755);

    const char content[] = "hello ccs-kit deep7 F1\nsecond line\n";
    char *src = spath("copy/src.txt");
    CHECK(write_file(src, content, sizeof(content) - 1) == 0);
    struct stat st;
    CHECK(stat(src, &st) == 0);

    /* 正向：复制成功、内容一致、目标 0600、sha 稳定。 */
    char sha1[65] = {0}, sha2[65] = {0};
    char *dst = spath("copy/dst.txt");
    CHECK(txn_test_copy_checked(src, dst, &st, sha1) == 0);
    size_t got_len = 0;
    char *got = read_file(dst, &got_len);
    CHECK(got && got_len == sizeof(content) - 1 && memcmp(got, content, got_len) == 0);
    free(got);
    struct stat dst_st;
    CHECK(stat(dst, &dst_st) == 0 && (dst_st.st_mode & 0777) == 0600);
    CHECK(sha1[0] != '\0' && strlen(sha1) == 64);
    char *dst2 = spath("copy/dst2.txt");
    CHECK(txn_test_copy_checked(src, dst2, &st, sha2) == 0);
    CHECK(strcmp(sha1, sha2) == 0);

    /* 内容不同则 sha 不同（sha 确与内容绑定，非固定值）。 */
    const char other[] = "different content\n";
    char *src2 = spath("copy/src2.txt");
    CHECK(write_file(src2, other, sizeof(other) - 1) == 0);
    char sha3[65] = {0};
    char *dst3 = spath("copy/dst3.txt");
    CHECK(txn_test_copy_checked(src2, dst3, NULL, sha3) == 0);
    CHECK(strcmp(sha1, sha3) != 0);

    /* 空文件：复制成功，sha 为 SHA-256("") 的已知常量。 */
    char *empty = spath("copy/empty.txt");
    CHECK(write_file(empty, "", 0) == 0);
    char sha_empty[65] = {0};
    char *dst_empty = spath("copy/dst_empty.txt");
    CHECK(txn_test_copy_checked(empty, dst_empty, NULL, sha_empty) == 0);
    CHECK(strcmp(sha_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* 负向：源不存在。 */
    char *missing = spath("copy/no-such-file.txt");
    char *dst_missing = spath("copy/dst_missing.txt");
    char sha_missing[65] = {0};
    CHECK(txn_test_copy_checked(missing, dst_missing, NULL, sha_missing) != 0);

    /* 负向：expect 尺寸/模式被改（快照瞬间源被换掉的检测口）。 */
    struct stat bad_size = st;
    bad_size.st_size += 1;
    char *dst_bad1 = spath("copy/dst_bad1.txt");
    CHECK(txn_test_copy_checked(src, dst_bad1, &bad_size, NULL) != 0);
    struct stat bad_mode = st;
    bad_mode.st_mode ^= 0777;
    char *dst_bad2 = spath("copy/dst_bad2.txt");
    CHECK(txn_test_copy_checked(src, dst_bad2, &bad_mode, NULL) != 0);

    /* 负向（POSIX 口径）：源为符号链接时拒绝跟随复制。Windows 模型
     * 下无符号链接概念（stat 即 lstat），同调用会跟随复制，属既定
     * 模型差异，非回归（见文件头注释）。 */
    char *link = spath("copy/link.txt");
    CHECK(symlink(src, link) == 0);
    char *dst_link = spath("copy/dst_link.txt");
    CHECK(txn_test_copy_checked(link, dst_link, NULL, NULL) != 0);
}

/* ============ F1：Windows-only 分支（本机无 MinGW，记 SKIP） ============ */
static void test_win_only_skips(void)
{
    SKIP("Windows open_path_nofollow 去 O_CLOEXEC：_WIN32 专属，本机无 MinGW；形态由 win32-syntax-check 覆盖");
    SKIP("txn_mkdir/_mkdir：_WIN32 专属，本机无 MinGW；形态由 win32-syntax-check 覆盖");
    SKIP("Windows copy_file_bytes_checked 体（eng_read/_commit）：_WIN32 专属，本机无 MinGW；共享契约由 test_copy_checked_contract 钉住");
    SKIP("profile.c getline→ccs_getline 映射：_WIN32 专属，本机无 MinGW；profile.c 已进 win32-syntax-check GATED");
    SKIP("vendor linux/bsd checks.c O_NOFOLLOW/fsync/uid_t 垫片：_WIN32 专属，本机无 MinGW；形态见 win32-syntax-check INFO（桩头缺口待修）");
    SKIP("profile.c F7 llen 死存储删除：Linux 下只删一次从未被读的存储，行为与改前同一；无 clang，本机以 gcc -fanalyzer 复核无告警");
}
#endif /* _WIN32 */

void run_fix20261209j_win_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261209j_win (Windows: copy 契约组需 POSIX 语义)\\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261209j-win-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261209j_win: mkdtemp failed\\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_copy_checked_contract();
    test_win_only_skips();
    printf("selftest_fix20261209j_win: PASS %d FAIL %d SKIP %d\\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261209j_win: 清理沙箱失败：%s\\n", g_sandbox);
#endif
}

int fix20261209j_win_selftest_failures(void) { return g_fail; }
int fix20261209j_win_selftest_skips(void) { return g_skip; }
