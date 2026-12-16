/* selftest_fix20251205_high1.c — High-1 回归自检（审查报告 §二 High-1 / §五第 4 项）。
 *
 * 覆盖：config/custom 信任校验的 stat()+fopen() TOCTOU 修复——
 *   A 组 cfg_privileged_file_trust_ok：符号链接文件拒绝（即使目标
 *       本身 root-owned 600）、目录/FIFO 拒绝、缺失文件仍返回 1
 *       （交给加载方报打开错误，旧行为保留）、root 下 666/非 root
 *       属主文件拒绝、root-owned 644 仍放行；
 *   B 组 cfg_open_nofollow：好文件可打开并读到原文、符号链接文件/
 *       符号链接父目录/嵌套符号链接成分均 ELOOP、父目录 fd 与真实
 *       父目录同 inode、FIFO 不阻塞打开、相对路径（fork+chdir 子进程）；
 *   C 组 cfg_load_layered(CFG_SRC_CONFIG) 受信加载：好配置加载、
 *       符号链接（文件/父目录）拒绝且恶意内容不进配置 store、检查
 *       通过后替换为符号链接再加载仍拒绝且旧值保留、显式 cfg_load
 *       仍允许符号链接（设计决策锁定）；
 *   D 组 custom_load_file：好文件加载、符号链接文件/父目录拒绝、
 *       父目录模式规则（0777 非粘滞拒绝、1777 粘滞 root 所有放行、
 *       1777 粘滞非 root 所有拒绝）、加载后替换为符号链接再加载拒绝；
 *   E 组 TOCTOU 同 fd 语义：打开后替换路径为符号链接，持有 fd 读到
 *       的仍是打开时那个对象；替换后新检查/新加载均拒绝；0666 替换
 *       后旧信任不残留，恢复好文件后加载重新通过。
 *
 * 约定：与 tests/selftest_m6_bake.c 一致（mkdtemp 沙箱 + 自有计数器）。
 * root 才能断言的特权拒绝项以 geteuid()==0 守卫，非 root 时 SKIP；
 * 符号链接拒绝与同 fd 语义与 euid 无关，任何身份下都断言。
 * Windows 构建下本组不执行（POSIX nofollow/fstat 语义），runner 内
 * 打印 SKIP-GROUP 记账。
 *
 * 覆盖边界（进程内测不到，见汇报）：
 *  - openat2 与逐级 openat 退路的切换：openat2 路径由 A/C/E 组
 *    （parent_fd_out==NULL）覆盖，逐级 openat 由 B/D 组
 *    （parent_fd_out!=NULL）覆盖；老内核 ENOSYS 退路本身无
 *    Linux 7.0 上的触发条件，由代码走查确认退路与主路同等拒绝 symlink。
 *  - Windows 侧（config.c 的 GetNamedSecurityInfoA 路径式校验 +
 *    fopen）未改：本分片无 MinGW 交叉工具链可验证，见汇报缺口。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
#include <fcntl.h>
#include <errno.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/custom.h"
#include "selftest.h" /* D4-P1-10：_WIN32 桩内 SKIP-GROUP 记账用 */

#ifndef _WIN32
/* config.c 的 High-1 原语（config.h 不在本分片可改范围，extern 声明；
 * 与 selftest_m6_bake.c 对 schema_validate_profiles_only 的做法一致）。 */
extern int cfg_open_nofollow(const char *path, int *parent_fd_out);
extern int cfg_privileged_fd_trust_ok(int fd, const char *path);
#endif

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
    if (!f) { fprintf(stderr, "selftest_fix20251205_high1: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 写文件并指定确切 mode（wfile 的默认 mode 受 umask 影响，不够精确）。 */
static void wfile_mode(const char *path, const char *content, mode_t mode)
{
    wfile(path, content);
    if (chmod(path, mode) != 0) {
        fprintf(stderr, "selftest_fix20251205_high1: chmod %s failed\n", path);
        exit(1);
    }
}

#ifndef _WIN32

/* ---- A 组：信任谓语 cfg_privileged_file_trust_ok ---- */

static void test_trust_predicate(void)
{
    char *good, *link, *link2, *missing, *dir, *fifo, *f666, *f644, *fother;
    good = spath("a-good.conf");
    link = spath("a-link.conf");
    link2 = spath("a-link2.conf");
    missing = spath("a-missing.conf");
    dir = spath("a-dir");
    fifo = spath("a-fifo");
    f666 = spath("a-666.conf");
    f644 = spath("a-644.conf");
    fother = spath("a-other.conf");
    wfile_mode(good, "[core]\nhigh1_probe = good\n", 0600);
    CHECK(cfg_privileged_file_trust_ok(good) == 1); /* 合法 root-owned 600 仍可加载 */
    /* 符号链接文件被拒绝，即使目标本身 owner/mode 合法。 */
    CHECK(symlink(good, link) == 0);
    CHECK(cfg_privileged_file_trust_ok(link) == 0);
    CHECK(symlink(link, link2) == 0);
    CHECK(cfg_privileged_file_trust_ok(link2) == 0); /* 链接链同样拒绝 */
    CHECK(cfg_privileged_file_trust_ok(missing) == 1); /* 不存在：交给加载方报打开错误 */
    CHECK(mkdir(dir, 0755) == 0);
    CHECK(cfg_privileged_file_trust_ok(dir) == 0); /* 目录不是普通文件 */
#ifndef __COSMOPOLITAN__
    /* Cosmopolitan 头文件无 mkfifo 声明：该断言只在原生构建跑，APE 构建跳过。 */
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(cfg_privileged_file_trust_ok(fifo) == 0); /* FIFO 拒绝（且不阻塞，见 O_NONBLOCK） */
#else
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 拒绝断言跳过（原生自检覆盖）");
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 拒绝断言跳过（原生自检覆盖）");
#endif
    wfile_mode(f644, "[core]\nhigh1_probe = good\n", 0644);
    CHECK(cfg_privileged_file_trust_ok(f644) == 1); /* root-owned 644 仍放行（非组/他人可写） */
    if (geteuid() == 0) {
        wfile_mode(f666, "[core]\nhigh1_probe = good\n", 0666);
        CHECK(cfg_privileged_file_trust_ok(f666) == 0); /* root 下他人可写 → 拒绝 */
        wfile_mode(fother, "[core]\nhigh1_probe = good\n", 0600);
        /* P2-42：userns-remap 容器里 65534 不在 subuid 映射内，
         * chown-to-nobody 恒 EINVAL——环境前提缺失，SKIP 而非 FAIL
         * （宿主 root 仍全量断言）。 */
        int chown_rc = chown(fother, 65534, 65534);
        if (chown_rc != 0) {
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
        } else {
            CHECK(chown_rc == 0);
            CHECK(cfg_privileged_file_trust_ok(fother) == 0); /* root 下非 root 属主 → 拒绝 */
        }
    } else {
        SKIP("非 root 运行：特权拒绝断言（666/非 root 属主）跳过");
        SKIP("非 root 运行：特权拒绝断言（666/非 root 属主）跳过");
    }
    spath_release(good); spath_release(link); spath_release(link2); spath_release(missing); spath_release(dir);
    spath_release(fifo); spath_release(f666); spath_release(f644); spath_release(fother);
}

/* ---- B 组：cfg_open_nofollow ---- */

static void test_open_nofollow(void)
{
    char *good, *link, *ldir, *real, *nested, *missing, *fifo;
    good = spath("b-good.txt");
    link = spath("b-link.txt");
    ldir = spath("b-linkdir");
    real = spath("b-real");
    nested = spath("b-a");
    missing = spath("b-missing.txt");
    fifo = spath("b-fifo");
    wfile_mode(good, "GOOD\n", 0600);
    /* 好文件：打开 + 同一 fd 读到原文 + 父目录 fd 正确。 */
    {
        int pfd = -1;
        int fd = cfg_open_nofollow(good, &pfd);
        CHECK(fd >= 0);
        CHECK(pfd >= 0);
        if (fd >= 0) {
            char buf[16];
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            CHECK(n == 5);
            if (n >= 0) { buf[n] = '\0'; CHECK(strcmp(buf, "GOOD\n") == 0); }
            close(fd);
        }
        if (pfd >= 0) {
            struct stat pst, rst;
            CHECK(fstat(pfd, &pst) == 0);
            CHECK(S_ISDIR(pst.st_mode));
            CHECK(stat(g_sandbox, &rst) == 0);
            CHECK(pst.st_ino == rst.st_ino); /* 父目录 fd 就是沙箱目录本身 */
            close(pfd);
        }
    }
    /* 符号链接文件：ELOOP。 */
    CHECK(symlink(good, link) == 0);
    {
        int fd = cfg_open_nofollow(link, NULL);
        CHECK(fd < 0);
        CHECK(errno == ELOOP);
    }
    /* 符号链接父目录：ELOOP（即使目标目录与文件本身都合法）。 */
    CHECK(mkdir(real, 0755) == 0);
    wfile_mode(spath("b-real/c.txt"), "GOOD\n", 0600);
    CHECK(symlink(real, ldir) == 0);
    {
        char *via = spath("b-linkdir/c.txt");
        int fd = cfg_open_nofollow(via, NULL);
        CHECK(fd < 0);
        CHECK(errno == ELOOP);
        spath_release(via);
    }
    /* 嵌套符号链接成分：a 为符号链接，a/b/c.txt 同样 ELOOP。 */
    CHECK(mkdir(spath("b-real2"), 0755) == 0);
    wfile_mode(spath("b-real2/c.txt"), "GOOD\n", 0600);
    CHECK(symlink(spath("b-real2"), nested) == 0);
    {
        char *via = spath("b-a/c.txt");
        int fd = cfg_open_nofollow(via, NULL);
        CHECK(fd < 0);
        CHECK(errno == ELOOP);
        spath_release(via);
    }
    /* 不存在：ENOENT。 */
    {
        int fd = cfg_open_nofollow(missing, NULL);
        CHECK(fd < 0);
        CHECK(errno == ENOENT);
    }
    /* FIFO：O_NONBLOCK 打开不阻塞，随后 fstat 可判定为非普通文件。
     * Cosmopolitan 头文件无 mkfifo 声明：该断言只在原生构建跑，APE 构建跳过。 */
#ifndef __COSMOPOLITAN__
    CHECK(mkfifo(fifo, 0600) == 0);
    {
        int fd = cfg_open_nofollow(fifo, NULL);
        CHECK(fd >= 0);
        if (fd >= 0) {
            struct stat st;
            CHECK(fstat(fd, &st) == 0);
            CHECK(!S_ISREG(st.st_mode));
            close(fd);
        }
    }
#else
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 打开断言跳过（原生自检覆盖）");
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 打开断言跳过（原生自检覆盖）");
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 打开断言跳过（原生自检覆盖）");
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 打开断言跳过（原生自检覆盖）");
#endif
    spath_release(good); spath_release(link); spath_release(ldir); spath_release(real); spath_release(nested);
    spath_release(missing); spath_release(fifo);
}

/* 相对路径分支（open(".") 起点 + openat2 AT_FDCWD）：子进程内 chdir
 * 进沙箱，父进程 cwd 不动，不影响其它组。 */
static void test_relative_open(void)
{
    char *reldir, *relfile, *rellink;
    reldir = spath("rel");
    relfile = spath("rel/c.conf");
    rellink = spath("rel-link");
    CHECK(mkdir(reldir, 0755) == 0);
    wfile_mode(relfile, "GOOD\n", 0600);
    CHECK(symlink(reldir, rellink) == 0);
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        SKIP("fork 失败，相对路径组跳过");
        goto out;
    }
    if (pid == 0) {
        if (chdir(g_sandbox) != 0) _exit(10);
        int fd = cfg_open_nofollow("rel/c.conf", NULL);
        if (fd < 0) _exit(11);
        char buf[16];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n < 0) _exit(12);
        buf[n] = '\0';
        if (strcmp(buf, "GOOD\n") != 0) _exit(13);
        int pfd = -1;
        fd = cfg_open_nofollow("rel/c.conf", &pfd);
        if (fd < 0 || pfd < 0) _exit(14);
        close(fd);
        close(pfd);
        fd = cfg_open_nofollow("rel-link/c.conf", NULL);
        if (fd >= 0) { close(fd); _exit(15); }
        if (errno != ELOOP) _exit(16);
        _exit(0);
    }
    {
        int status = 0;
        if (waitpid(pid, &status, 0) < 0) {
            g_fail++;
            printf("FAIL %s:%d  (waitpid)\n", __func__, __LINE__);
        } else {
            CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
            if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
                printf("  (相对路径子进程退出码 %d)\n",
                       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        }
    }
out:
    spath_release(reldir); spath_release(relfile); spath_release(rellink);
}

/* ---- C 组：cfg_load_layered(CFG_SRC_CONFIG) 受信加载 ---- */

static void test_trusted_config_load(void)
{
    char *good, *evil, *link, *ldir, *real, *f666;
    good = spath("c-good.conf");
    evil = spath("c-evil.conf");
    link = spath("c-link.conf");
    ldir = spath("c-linkdir");
    real = spath("c-real");
    f666 = spath("c-666.conf");
    wfile_mode(good, "[core]\nhigh1_probe = good\n", 0600);
    wfile_mode(evil, "[core]\nhigh1_evil = yes\n", 0600);
    /* 好配置加载。 */
    cfg_reset();
    CHECK(cfg_load_layered(good, CFG_SRC_CONFIG) == 0);
    {
        const char *v = cfg_get("core", "high1_probe");
        CHECK(v && strcmp(v, "good") == 0);
    }
    /* 符号链接文件：拒绝，且恶意内容不进配置 store。 */
    CHECK(symlink(evil, link) == 0);
    cfg_reset();
    CHECK(cfg_load_layered(link, CFG_SRC_CONFIG) != 0);
    CHECK(cfg_get("core", "high1_evil") == NULL);
    /* 符号链接父目录：拒绝。 */
    CHECK(mkdir(real, 0755) == 0);
    wfile_mode(spath("c-real/in.conf"), "[core]\nhigh1_probe = good\n", 0600);
    CHECK(symlink(real, ldir) == 0);
    cfg_reset();
    {
        char *via = spath("c-linkdir/in.conf");
        CHECK(cfg_load_layered(via, CFG_SRC_CONFIG) != 0);
        spath_release(via);
    }
    /* 检查通过后替换为符号链接：再加载拒绝，旧值保留、恶意值不进。 */
    cfg_reset();
    CHECK(cfg_load_layered(good, CFG_SRC_CONFIG) == 0);
    CHECK(unlink(good) == 0);
    CHECK(symlink(evil, good) == 0);
    CHECK(cfg_load_layered(good, CFG_SRC_CONFIG) != 0);
    {
        const char *v = cfg_get("core", "high1_probe");
        CHECK(v && strcmp(v, "good") == 0);
    }
    CHECK(cfg_get("core", "high1_evil") == NULL);
    if (geteuid() == 0) {
        wfile_mode(f666, "[core]\nhigh1_probe = good\n", 0666);
        cfg_reset();
        CHECK(cfg_load_layered(f666, CFG_SRC_CONFIG) != 0); /* root 下他人可写 → 拒绝 */
    } else {
        SKIP("非 root 运行：受信加载 666 拒绝断言跳过");
    }
    /* 对照：显式 cfg_load 仍允许符号链接（设计决策锁定，非信任边界）。 */
    cfg_reset();
    CHECK(cfg_load(link) == 0);
    {
        const char *v = cfg_get("core", "high1_evil");
        CHECK(v && strcmp(v, "yes") == 0);
    }
    cfg_reset();
    spath_release(good); spath_release(evil); spath_release(link); spath_release(ldir); spath_release(real); spath_release(f666);
}

/* ---- D 组：custom_load_file ---- */

static void test_custom_trust_nofollow(void)
{
    char *good, *evil, *link, *ldir, *real, *f666, *d777, *d1777, *d1777other;
    const char *item = "c1|file_absent|path=/tmp/h1-absent-xyz|quarantine\n";
    const char *evil_item = "evil1|file_absent|path=/tmp/h1-absent-xyz|quarantine\n";
    good = spath("d-good.txt");
    evil = spath("d-evil.txt");
    link = spath("d-link.txt");
    ldir = spath("d-linkdir");
    real = spath("d-real");
    f666 = spath("d-666.txt");
    d777 = spath("d-777");
    d1777 = spath("d-1777");
    d1777other = spath("d-1777other");
    wfile_mode(good, item, 0600);
    wfile_mode(evil, evil_item, 0600);
    /* 好文件加载。 */
    CHECK(custom_load_file(good) == 0);
    CHECK(custom_checks_count() == 1);
    /* 符号链接文件：拒绝，且 specs 已清空（恶意项不注册）。 */
    CHECK(symlink(good, link) == 0);
    CHECK(custom_load_file(link) == -1);
    CHECK(custom_checks_count() == 0);
    /* 符号链接父目录：拒绝。 */
    CHECK(mkdir(real, 0755) == 0);
    wfile_mode(spath("d-real/in.txt"), item, 0600);
    CHECK(symlink(real, ldir) == 0);
    {
        char *via = spath("d-linkdir/in.txt");
        CHECK(custom_load_file(via) == -1);
        spath_release(via);
    }
    /* 加载后替换为符号链接：再加载拒绝，恶意项不注册。 */
    CHECK(custom_load_file(good) == 0);
    CHECK(custom_checks_count() == 1);
    CHECK(unlink(good) == 0);
    CHECK(symlink(evil, good) == 0);
    CHECK(custom_load_file(good) == -1);
    CHECK(custom_checks_count() == 0);
    if (geteuid() == 0) {
        /* 父目录 0777 非粘滞（root 所有）：拒绝。 */
        CHECK(mkdir(d777, 0755) == 0);
        CHECK(chmod(d777, 0777) == 0);
        wfile_mode(spath("d-777/in.txt"), item, 0600);
        {
            char *via = spath("d-777/in.txt");
            CHECK(custom_load_file(via) == -1);
            spath_release(via);
        }
        CHECK(chmod(d777, 0755) == 0);
        /* 父目录 1777 粘滞 + root 所有：放行。 */
        CHECK(mkdir(d1777, 0755) == 0);
        CHECK(chmod(d1777, 01777) == 0);
        wfile_mode(spath("d-1777/in.txt"), item, 0600);
        {
            char *via = spath("d-1777/in.txt");
            CHECK(custom_load_file(via) == 0);
            spath_release(via);
        }
        CHECK(chmod(d1777, 0755) == 0);
        /* 父目录 1777 粘滞但非 root 所有：拒绝。 */
        CHECK(mkdir(d1777other, 0755) == 0);
        int chown_rc = chown(d1777other, 65534, 65534);
        if (chown_rc != 0) {
            /* P2-42：同上，65534 未映射时 SKIP（5 条断言等量 SKIP）。 */
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
            SKIP("chown to nobody unavailable (uid 65534 unmapped in this userns)");
            chmod(d1777other, 0755);
        } else {
            CHECK(chown_rc == 0);
            CHECK(chmod(d1777other, 01777) == 0);
            wfile_mode(spath("d-1777other/in.txt"), item, 0600);
            {
                char *via = spath("d-1777other/in.txt");
                CHECK(custom_load_file(via) == -1);
                spath_release(via);
            }
            CHECK(chmod(d1777other, 0755) == 0);
            CHECK(chown(d1777other, 0, 0) == 0);
        }
        /* 文件本身 666：拒绝。 */
        wfile_mode(f666, item, 0666);
        CHECK(custom_load_file(f666) == -1);
    } else {
        SKIP("非 root 运行：custom 父目录/666 断言跳过");
        SKIP("非 root 运行：custom 父目录/666 断言跳过");
        SKIP("非 root 运行：custom 父目录/666 断言跳过");
        SKIP("非 root 运行：custom 父目录/666 断言跳过");
    }
    spath_release(good); spath_release(evil); spath_release(link); spath_release(ldir); spath_release(real);
    spath_release(f666); spath_release(d777); spath_release(d1777); spath_release(d1777other);
}

/* ---- E 组：TOCTOU 同 fd 语义 ---- */

static void test_toctou_fd_pinning(void)
{
    char *good, *evil, *link;
    good = spath("e-good.txt");
    evil = spath("e-evil.txt");
    link = spath("e-link.txt");
    wfile_mode(good, "ORIGINAL\n", 0600);
    wfile_mode(evil, "EVIL\n", 0600);
    /* 打开后把路径替换为符号链接：持有 fd 读到的仍是打开时那个对象。 */
    {
        int fd = cfg_open_nofollow(good, NULL);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK(unlink(good) == 0);
            CHECK(symlink(evil, good) == 0);
            char buf[32];
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            CHECK(n == 9);
            if (n >= 0) { buf[n] = '\0'; CHECK(strcmp(buf, "ORIGINAL\n") == 0); }
            close(fd);
        }
    }
    /* 替换后：新检查与新加载都拒绝，而不是读到新目标内容。 */
    CHECK(cfg_privileged_file_trust_ok(good) == 0);
    cfg_reset();
    CHECK(cfg_load_layered(good, CFG_SRC_CONFIG) != 0);
    /* 恢复好文件：信任与加载重新通过（无粘滞失败态）。 */
    CHECK(unlink(good) == 0);
    wfile_mode(good, "[core]\nhigh1_probe = good\n", 0600);
    CHECK(cfg_privileged_file_trust_ok(good) == 1);
    cfg_reset();
    CHECK(cfg_load_layered(good, CFG_SRC_CONFIG) == 0);
    {
        const char *v = cfg_get("core", "high1_probe");
        CHECK(v && strcmp(v, "good") == 0);
    }
    /* 旧信任不残留：好文件检查通过后换成 0666 文件，重新检查/加载均拒绝。 */
    CHECK(cfg_privileged_file_trust_ok(good) == 1);
    CHECK(unlink(good) == 0);
    wfile_mode(good, "[core]\nhigh1_probe = good\n", 0666);
    if (geteuid() == 0) {
        CHECK(cfg_privileged_file_trust_ok(good) == 0);
        cfg_reset();
        CHECK(cfg_load_layered(good, CFG_SRC_CONFIG) != 0);
    } else {
        SKIP("非 root 运行：0666 替换后拒绝断言跳过");
        SKIP("非 root 运行：0666 替换后拒绝断言跳过");
    }
    cfg_reset();
    spath_release(good); spath_release(evil); spath_release(link);
}

#endif /* _WIN32 */

int fix20251205_high1_selftest_failures(void) { return g_fail; }
int fix20251205_high1_selftest_skips(void) { return g_skip; }

void run_fix20251205_high1_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20251205_high1 (Windows: POSIX nofollow/fstat 语义)\n");
    ccs_selftest_note_skip_group(); /* D4-P1-10：总行 SKIP-GROUP 组数记账 */
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-high1-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205_high1: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_trust_predicate();
    test_open_nofollow();
    test_relative_open();
    test_trusted_config_load();
    test_custom_trust_nofollow();
    test_toctou_fd_pinning();
    printf("selftest_fix20251205_high1: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    /* 清理沙箱（与 m6_bake 一致：进程内 rm_rf，不用 system("rm -rf")）。 */
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205_high1: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
    cfg_reset_load_audit();
#endif
}
