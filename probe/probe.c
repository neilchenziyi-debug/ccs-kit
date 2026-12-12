/* D5-P1-9 微探针：隔离 Cosmopolitan libc 在近 PATH_MAX 路径下的行为。
 * 复现 test_p202_link_target_ctrl 的 4094 字符用例的各系统调用步骤，
 * 不依赖 txn.c。分别用 gcc 与 cosmocc 编译，对照输出。
 * 用法：./probe <workdir>（workdir 须为空目录，探针自建自清）。 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (cond) printf("PASS " __VA_ARGS__); \
    else { fails++; printf("FAIL " __VA_ARGS__); printf("  errno=%d (%s)\n", errno, strerror(errno)); } \
    printf("\n"); } while (0)

static void mkdir_p(const char *path)
{
    char tmp[8192];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: probe <workdir>\n"); return 2; }
    printf("PATH_MAX=%d\n", PATH_MAX);
    /* 工作目录须为绝对路径（与自检沙箱 mkdtemp /tmp/... 同构；相对路径会
     * 让 realpath/openat walk 的解析基准错位，与被测行为无关）。 */
    char workdir[8192];
    if (!realpath(argv[1], workdir)) { perror("realpath workdir"); return 2; }
    char base[8192];
    snprintf(base, sizeof(base), "%s/deep", workdir);
    mkdir_p(base);
    /* 与 make_long_target(4094) 同构：250 字符段 + 末段补齐至 4094。 */
    while (strlen(base) + 251 + 2 <= 4094) {
        char seg[251];
        memset(seg, 'a', 250); seg[250] = 0;
        char nb[8192];
        snprintf(nb, sizeof(nb), "%s/%s", base, seg);
        mkdir(nb, 0755);
        snprintf(base, sizeof(base), "%s", nb);
    }
    int rem = 4094 - (int)strlen(base) - 1;
    printf("deep dir len=%zu rem=%d\n", strlen(base), rem);
    char name[256];
    memset(name, 'a', (size_t)rem); name[rem] = 0;
    char target[8192];
    snprintf(target, sizeof(target), "%s/%s", base, name);
    printf("target len=%zu\n", strlen(target));
    FILE *f = fopen(target, "wb");
    if (!f) { perror("fopen target"); return 2; }
    fputs("KEY orig\n", f); fclose(f);

    char link[8192];
    snprintf(link, sizeof(link), "%s/link", workdir);
    unlink(link);
    CHECK(symlink(target, link) == 0, "symlink(4094-char target)");

    /* 1. realpath(link) */
    {
        char resolved[4096];
        errno = 0;
        char *r = realpath(link, resolved);
        CHECK(r != NULL, "realpath(link, PATH_MAX buf)");
        if (r) printf("  resolved len=%zu\n", strlen(resolved));
    }
    /* 2. realpath(target) 直接 */
    {
        char resolved[4096];
        errno = 0;
        char *r = realpath(target, resolved);
        CHECK(r != NULL, "realpath(target, PATH_MAX buf)");
        if (r) printf("  resolved len=%zu\n", strlen(resolved));
    }
    /* 3. readlink(link) */
    {
        char lb[4096];
        errno = 0;
        ssize_t n = readlink(link, lb, sizeof(lb) - 1);
        CHECK(n == 4094, "readlink(link) n=%zd", n);
    }
    /* 4. plain open(target) */
    {
        errno = 0;
        int fd = open(target, O_RDONLY);
        CHECK(fd >= 0, "open(target 4094) plain");
        if (fd >= 0) close(fd);
    }
    /* 5. openat 逐段 walk（open_path_nofollow 同构） */
    {
        errno = 0;
        int dfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int ok = dfd >= 0;
        const char *p = target + 1;
        int fd = -1;
        while (ok) {
            const char *slash = strchr(p, '/');
            size_t len = slash ? (size_t)(slash - p) : strlen(p);
            char comp[4096];
            if (len == 0 || len >= PATH_MAX) { ok = 0; break; }
            memcpy(comp, p, len); comp[len] = 0;
            if (!slash) {
                fd = openat(dfd, comp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                close(dfd);
                if (fd < 0) ok = 0;
                break;
            }
            int nd = openat(dfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(dfd);
            if (nd < 0) { ok = 0; break; }
            dfd = nd;
            p = slash + 1;
        }
        CHECK(ok, "openat walk (open_path_nofollow clone)");
        if (fd >= 0) close(fd);
    }
    /* 6. mkstemp 长模板 + rename 到 4094 目标（atomic_write_impl 同构） */
    {
        const char *slash = strrchr(target, '/');
        char tmpl[4096];
        int tn = snprintf(tmpl, sizeof(tmpl), "%.*s/.ccs-tmp-XXXXXX",
                          (int)(slash - target), target);
        printf("tmpl snprintf=%d tmpl len=%zu\n", tn, strlen(tmpl));
        CHECK(tn >= 0 && (size_t)tn < sizeof(tmpl), "tmpl fits PATH_MAX");
        errno = 0;
        int fd = mkstemp(tmpl);
        CHECK(fd >= 0, "mkstemp(4070-char tmpl)");
        if (fd >= 0) {
            const char *data = "KEY newer\n";
            ssize_t w = write(fd, data, strlen(data));
            CHECK(w == (ssize_t)strlen(data), "write tmp");
            CHECK(fsync(fd) == 0, "fsync tmp");
            CHECK(close(fd) == 0, "close tmp");
            errno = 0;
            CHECK(rename(tmpl, target) == 0, "rename(tmp, 4094-char target)");
        }
    }
    /* 7. 读回验证 */
    {
        FILE *rf = fopen(target, "rb");
        char buf[64] = {0};
        if (rf) { size_t n = fread(buf, 1, sizeof(buf) - 1, rf); (void)n; fclose(rf); }
        CHECK(strcmp(buf, "KEY newer\n") == 0, "target content after rename == KEY newer");
    }
    /* 8. 对照：4095 字符目标 realpath 应失败（ENAMETOOLONG） */
    {
        char long4095[8192];
        snprintf(long4095, sizeof(long4095), "%sa", target);
        char resolved[4096];
        errno = 0;
        char *r = realpath(long4095, resolved);
        printf("control realpath(4095-char nonexistent): r=%p errno=%d (%s)\n",
               (void *)r, errno, strerror(errno));
    }
    printf("probe: %s (%d FAIL)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
