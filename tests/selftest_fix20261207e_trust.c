/* selftest_fix20261207e_trust.c — 深度审查第四轮（deep4）信任边界 / 取证 /
 * 终端修复回归自检（审查报告 docs/review-v3-deep4-2026-12-06.md）。
 *
 * 覆盖（工人 B 清单）：
 *   P1-1  forensics --output 硬链接/符号链接拒绝、--force 覆盖、正常写 0600；
 *   P1-2  CWD 模板 zz-evil：root 自动选择 fail-closed、显式 --profile 可选、
 *         nobody 自动选择回落 generic；
 *   P1-3  含换行/伪造 [PASS] 的全局可写文件名不再裸露伪造行；
 *   P1-11 guesser --time-budget 极小预算即停并注明预算耗尽；
 *   P1-12 pack 父目录 0770（属主可信单用户组放行、共享组拒绝）、/tmp 拒绝、
 *         pack_chmod_temp（常规文件设模式、链接/硬链接拒绝）；
 *   P2-10 init-config 符号链接拒绝、正常生成 0600；
 *   P2-11 show-config 画像名含 ANSI：终端无裸 ESC 字节、名字净化后显示；
 *   P2-12/13 output_dir / pack 父路径中间分量符号链接拒绝；
 *   P2-14 CCS_AUDIT_OUT_DIR 不再影响副作用文件（.shadowfp 等）——行为由
 *         selftest.c 已更新的 shadowfp 用例覆盖（P2-14 改动时同步改写），
 *         本组不重复；
 *   P2-15 tool_exists 生产行为用固定系统 PATH（自检桩只在闸门开启时生效）；
 *   P2-16 ccs_fopen_nofollow（链接/硬链接拒绝、excl 语义、0600）；
 *   P2-17 watch_runtimes 非法条目（/ 开头、- 开头）跳过并告警；
 *   P2-18 子进程环境净化补清 LD_DEBUG / GCONV_PATH / LOCPATH /
 *         HOSTALIASES / SHELLOPTS / BASHOPTS / PS4 / MALLOC_*；
 *   P2-19 mask_secrets PEM 私钥块脱敏；P2-29 mask_url_query 查询串脱敏；
 *   P2-21 pack_chmod_temp（见 P1-12 组内）；
 *   P2-22 txn_new 备份目录信任检查（链接父目录拒绝、正常目录放行）；
 *   S7  不可信 TMPDIR 被忽略并告警；S8 eng_write 链接/硬链接/0444 拒绝。
 *
 * 约定：与 tests/selftest_fix20261206d_pack.c 一致（mkdtemp 沙箱 + 自有
 * 计数器；子进程探针只跑沙箱内文件与产物副本，不碰仓库根与 /etc；文件
 * 操作优先用 rename/symlink/chmod 系统调用，只在运行子进程时用 system）。
 * Linux-only（fork/setuid/symlink/nobody 语义），runner 内打印
 * SKIP-GROUP 记账。P1-2 夹具复用仓库出厂模板（取自二进制所在目录或
 * 当前目录的 configs/profiles）；两者皆无时该组 SKIP（隔离目录跑
 * artifact 自检时即如此）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/txn.h"

/* main.c 的检查函数（非 static，供自检直接断言）。 */
extern int pack_check_out_parent_trusted(const char *outp);
extern int pack_chmod_temp(const char *workp, unsigned mode);
extern int path_components_nofollow_ok(const char *path);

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
    if (!f) { fprintf(stderr, "selftest_fix20261207e_trust: cannot write %s\n", path); exit(1); }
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

static int file_mode(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int)(st.st_mode & 07777);
}

static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

/* 子进程复用路径：原生构建用 /proc/self/exe；APE 内 /proc/self/exe
 * 指向 loader，改用 GetProgramExecutableName()（恒为 .com 的绝对路径）。
 * 与 m6_bake / fix20261206d_pack 同口径。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int trust_self_exe(char *buf, size_t cap)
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

/* fork + exec 子进程并捕获合并的 stdout+stderr。argv 以 NULL 结尾；
 * cwd 为 NULL 则不 chdir；as_nobody 为 1 时子进程 setgid/setuid 到
 * nobody(65534) 后再 exec；env_extra 为单个 "K=V" 附加环境（可 NULL）。
 * 成功返回 0，*rc_out 为子进程退出码（-1 表示未正常退出或启动失败，
 * 此时 *out 仍为已捕获内容；exec/setuid 失败时子进程 _exit(127)，调用
 * 方可据此 SKIP）。 */
static int run_child_capture(char *const argv[], const char *cwd, int as_nobody,
                             const char *env_extra, char **out, int *rc_out)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    /* 子进程写端设为 close-on-exec 之外的管道：父进程读端保留。 */
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        if (pfd[1] > 2) close(pfd[1]);
        /* 防夹具测试被父进程环境里的画像目录劫持；env_extra 随后覆盖。 */
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        if (env_extra && *env_extra) {
            char *kv = xstrdup(env_extra);
            char *eq = strchr(kv, '=');
            if (eq) { *eq = '\0'; setenv(kv, eq + 1, 1); }
            free(kv);
        }
        if (as_nobody) {
            if (setgid(65534) != 0 || setuid(65534) != 0) _exit(127);
        }
        if (cwd && chdir(cwd) != 0) _exit(127);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    struct sbuf sb = {0};
    char tmp[4096];
    ssize_t n;
    while ((n = read(pfd[0], tmp, sizeof(tmp))) > 0)
        sb_addn(&sb, tmp, (size_t)n);
    close(pfd[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) { /* EINTR 重试 */ }
    *out = sb.buf ? sb.buf : xstrdup("");
    if (WIFEXITED(status)) *rc_out = WEXITSTATUS(status);
    else *rc_out = -1;
    return 0;
}

/* 出厂模板源目录：优先二进制所在目录的 configs/profiles（隔离目录跑
 * artifact 时 binary 旁无 configs 即不存在），其次当前目录；皆无返 NULL。 */
static char *find_profiles_src(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) == 0) {
        char *slash = strrchr(self, '/');
        if (slash) {
            *slash = '\0';
            char *cand = str_fmt("%s/configs/profiles", self);
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode)) return cand;
            free(cand);
        }
    }
    struct stat st;
    if (stat("./configs/profiles", &st) == 0 && S_ISDIR(st.st_mode))
        return xstrdup("./configs/profiles");
    return NULL;
}

/* ================= P1-1：forensics --output 链接拒绝 ================= */
static void test_p1_1_forensics_output_links(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *dir = spath("p1_1");
    mkdir_p(dir, 0755);
    char *victim = str_fmt("%s/victim.txt", dir);
    wfile(victim, "VICTIM-DATA\n");
    char *out = NULL;
    int rc = -1;
    char *hard = NULL, *sym = NULL, *plain = NULL, *fresh = NULL;

    /* 硬链接目标：拒绝且受害文件完好（修复前：O_TRUNC 后才验 nlink，
     * 受害内容被清零）。 */
    hard = str_fmt("%s/report.txt", dir);
    unlink(hard);
    if (link(victim, hard) != 0) { SKIP("link() failed"); goto done; }
    char *argv1[] = { self, "forensics", "report", "--output", hard, NULL };
    CHECK(run_child_capture(argv1, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc != 0);
    CHECK(file_contains(victim, "VICTIM-DATA"));
    free(out); out = NULL;

    /* 符号链接目标：拒绝且受害文件完好。 */
    sym = str_fmt("%s/report2.txt", dir);
    unlink(sym);
    if (symlink("victim.txt", sym) != 0) { SKIP("symlink() failed"); goto done; }
    char *argv2[] = { self, "forensics", "report", "--output", sym, NULL };
    CHECK(run_child_capture(argv2, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc != 0);
    CHECK(file_contains(victim, "VICTIM-DATA"));
    free(out); out = NULL;

    /* 已存在常规文件无 --force：拒绝。 */
    plain = str_fmt("%s/report3.txt", dir);
    wfile(plain, "OLD\n");
    char *argv3[] = { self, "forensics", "report", "--output", plain, NULL };
    CHECK(run_child_capture(argv3, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc != 0);
    CHECK(file_contains(plain, "OLD"));
    free(out); out = NULL;

    /* 已存在常规文件 + --force：放行并覆盖。 */
    char *argv4[] = { self, "forensics", "report", "--output", plain, "--force", NULL };
    CHECK(run_child_capture(argv4, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(!file_contains(plain, "OLD"));
    free(out); out = NULL;

    /* 全新输出：成功且 0600。 */
    fresh = str_fmt("%s/report4.txt", dir);
    char *argv5[] = { self, "forensics", "report", "--output", fresh, NULL };
    CHECK(run_child_capture(argv5, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(file_mode(fresh) == 0600);
    free(out); out = NULL;

done:
    spath_release(dir); free(victim); free(hard); free(sym); free(plain); free(fresh);
}

/* ================= P1-2：CWD 模板 zz-evil ================= */
/* D5-P1-9：baked 判定（与 tests/selftest.c 的 ccs_baked_artifact_present
 * 同一判定：/zip/ccs-audit.conf 存在即 baked；原生构建下 /zip 不存在）。 */
static int trust_is_baked(void)
{
    struct stat st;
    return stat("/zip/ccs-audit.conf", &st) == 0;
}

static void test_p1_2_cwd_template(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *src = find_profiles_src();
    if (!src) { SKIP("no factory profiles beside binary or cwd"); return; }
    char *evil = spath("p1_2/evil");
    char *profdir = str_fmt("%s/configs/profiles", evil);
    mkdir_p(profdir, 0755);
    /* 复用出厂模板 + 恶意画像 + fix_tier 默认表（审查报告场景）。
     * src 为 <root>/configs/profiles 或 ./configs/profiles，故
     * src/../fix_tier_defaults.conf 即 <root>/configs/ 下的默认表。 */
    char *cmd = str_fmt("cp -a %s/*.conf %s/ 2>/dev/null; cp %s/../fix_tier_defaults.conf %s/configs/ 2>/dev/null; true",
                        src, profdir, src, evil);
    run_shell(cmd);
    free(cmd);
    char *zz = str_fmt("%s/zz-evil.conf", profdir);
    wfile(zz, "[profiles.zz-evil]\ninherits = general-linux\n"
              "detect.0.on_command = uname -s\n"
              "detect.0.expect = Linux\n"
              "disabled_checks = users\n");
    free(src);

    char *out = NULL;
    int rc = -1;
    /* root 自动选择：原生 fail-closed（rc!=0），且 users 不被禁用——拒绝
     * 消息须点名 fail-closed。baked 则走 baked 画像（见下）。 */
    int baked = trust_is_baked();
    /* run #37 APE 未 baked：profile.c 对 APE 直接移除 CWD 回退，
     * 模板只能来自 /zip/env/显式 config——恶意 CWD 画像整目录被
     * 忽略，自动选择无画像 (none)、显式 zz-evil 找不到。旧断言只
     * 分 native/baked，APE 未 baked 被误当 native（linux job APE
     * selftest 首跑暴露，10 FAIL 全此同类）。 */
#ifdef __COSMOPOLITAN__
    int ape_unbaked = !baked;
#else
    int ape_unbaked = 0;
#endif
    char *argv1[] = { self, "show-config", NULL };
    CHECK(run_child_capture(argv1, evil, 0, NULL, &out, &rc) == 0);
    if (ape_unbaked) {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: (none)") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
    } else if (!baked) {
        if (geteuid() == 0) {
            CHECK(rc != 0);
            CHECK(out && strstr(out, "fail-closed") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        } else {
            /* B5：非 root 门槛——CWD 模板不参选、回落 generic（rc==0），
             * zz-evil 不得被选中，不 fail-closed，候选行明示 CWD 画像不参选。 */
            CHECK(rc == 0);
            CHECK(out && strstr(out, "selected_profile: generic") != NULL);
            CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
            CHECK(out && strstr(out, "fail-closed") == NULL);
            CHECK(out && strstr(out, "not a detect candidate: cwd-template source") != NULL);
        }
    } else {
        /* D5-P1-9：baked APE 按设计忽略 CWD 模板，自动选择走 baked 画像
         *（rc==0，选出某个 baked 画像、不是 zz-evil、不 fail-closed）。
         * 实测本机选出 general-linux；画像名随宿主 detect 而定，只断
         * “选出画像且非 zz-evil”，不写死画像名。 */
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: ") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
        CHECK(out && strstr(out, "fail-closed") == NULL);
    }
    free(out); out = NULL;

    /* 显式 --profile 仍可选：CWD 模板只禁自动选择。baked 下 zz-evil 不
     * 在 allowed_profiles 内，显式指定亦失败。 */
    char *argv2[] = { self, "show-config", "--profile", "zz-evil", NULL };
    CHECK(run_child_capture(argv2, evil, 0, NULL, &out, &rc) == 0);
    if (ape_unbaked) {
        CHECK(rc != 0);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
    } else if (!baked) {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: zz-evil") != NULL);
        CHECK(out && strstr(out, "effective_disabled_checks: users") != NULL);
    } else {
        CHECK(rc != 0);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
    }
    free(out); out = NULL;

    /* nobody 自动选择：回落 generic，zz-evil 不得被选中。夹具与沙箱须
     * 对 nobody 可读；二进制须先拷到沙箱内（/home/hatch 2770 下 nobody
     * 无法穿越，见 AGENTS 教训）且与夹具树分离（own-tree 判别才生效）。
     * exec/setuid 失败（127）时 SKIP 而非 FAIL。 */
    char *bindir = spath("p1_2/bin");
    mkdir_p(bindir, 0755);
    char *bin_copy = str_fmt("%s/ccs-audit", bindir);
    char *cpcmd = str_fmt("cp %s %s && chmod 0755 %s 2>/dev/null; true", self, bin_copy, bin_copy);
    run_shell(cpcmd);
    free(cpcmd);
    char *chmod_cmd = str_fmt("chmod 0755 %s %s %s/configs %s/configs/profiles 2>/dev/null; chmod -R a+rX %s 2>/dev/null; true",
                              g_sandbox, spath("p1_2"), evil, evil, evil);
    run_shell(chmod_cmd);
    free(chmod_cmd);
    /* D5-P1-9：baked APE 的 loader 须在 nobody 的 HOME 下建目录；passwd
     * 里 nobody 的 HOME 是 /nonexistent（不可写），不给可写 HOME 则子进程
     * 在 loader 阶段即 rc=1（与画像选择无关，实测 mkdir /nonexistent
     * 失败）。原生 ELF 无此需求，不传 HOME。 */
    char *nobody_home = NULL;
    char *nobody_env = NULL;
    if (baked) {
        nobody_home = spath("p1_2/nobody-home");
        mkdir_p(nobody_home, 0755);
        chmod(nobody_home, 0777);
        nobody_env = str_fmt("HOME=%s", nobody_home);
    }
    char *argv3[] = { bin_copy, "show-config", NULL };
    CHECK(run_child_capture(argv3, evil, 1, nobody_env, &out, &rc) == 0);
    if (rc == 127) {
        SKIP("nobody exec/setuid unavailable in this environment");
    } else if (ape_unbaked) {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: (none)") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
    } else if (!baked) {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: generic") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
    } else {
        CHECK(rc == 0);
        CHECK(out && strstr(out, "selected_profile: ") != NULL);
        CHECK(out && strstr(out, "selected_profile: zz-evil") == NULL);
    }
    free(out); out = NULL;
    spath_release(nobody_home); free(nobody_env);
    spath_release(evil); free(profdir); free(zz); spath_release(bindir); free(bin_copy);
}

/* ================= P1-3：换行文件名不再裸露伪造行 ================= */
static void test_p1_3_newline_filename(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *dir = spath("p1_3/ww");
    mkdir_p(dir, 0755);
    /* 文件名含换行 + 伪造 [PASS] 行（审查报告场景）。 */
    char *evil = str_fmt("%s/evil\n[PASS] FORGED-LOG-LINE", dir);
    wfile(evil, "x");
    chmod(evil, 0666);
    char *conf = spath("p1_3/c.conf");
    char *conftext = str_fmt("[linux.files]\nworld_writable_scan_dirs = %s\n", dir);
    wfile(conf, conftext);
    free(conftext);
    char *argv[] = { self, "scan", "--config", conf, "--only", "world_writable_files", NULL };
    char *out = NULL;
    int rc = -1;
    /* cwd=沙箱：子进程 scan 的 ./ccs-audit-out 落沙箱内，不依赖
     * 调用方 cwd 里既有输出目录的属主（root 跑过的树非 root 复跑
     * 会被输出目录信任门禁挡下，与本用例无关）。 */
    CHECK(run_child_capture(argv, g_sandbox, 0, NULL, &out, &rc) == 0);
    CHECK(out != NULL);
    /* 转义后：文件名内的 \n 以字面量 "\\n" 出现（同一行内）；伪造行
     * 永不在行首出现。 */
    CHECK(out && strstr(out, "evil\\n[PASS] FORGED-LOG-LINE") != NULL);
    CHECK(out && strstr(out, "\n[PASS] FORGED-LOG-LINE") == NULL);
    free(out);
    spath_release(dir); free(evil); spath_release(conf);
}

/* ================= P1-11：guesser 极小预算 ================= */
static void test_p1_11_guesser_tiny_budget(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *argv[] = { self, "guesser", "--time-budget", "0.001", NULL };
    char *out = NULL;
    int rc = -1;
    CHECK(run_child_capture(argv, NULL, 0, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(out && strstr(out, "时间预算耗尽") != NULL);
    free(out);
}

/* ================= P1-12：pack 父目录 0770 与 pack_chmod_temp ================= */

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

static void test_p1_12_pack_parent_0770(void)
{
    char *base = spath("p1_12");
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

    /* 0775 / 0707 仍拒绝（H1 修复不削弱）；/tmp（1777）仍拒绝。 */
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

    /* pack_chmod_temp：常规文件设模式；符号链接/硬链接拒绝且受害完好。 */
    char *victim = str_fmt("%s/victim.txt", base);
    wfile(victim, "VICTIM-DATA\n");
    char *reg = str_fmt("%s/reg.tmp", base);
    wfile(reg, "x");
    CHECK(pack_chmod_temp(reg, 0755) == 0);
    CHECK(file_mode(reg) == 0755);
    char *sym = str_fmt("%s/sym.tmp", base);
    unlink(sym);
    CHECK(symlink("victim.txt", sym) == 0);
    CHECK(pack_chmod_temp(sym, 0755) != 0);
    CHECK(file_contains(victim, "VICTIM-DATA"));
    char *hard = str_fmt("%s/hard.tmp", base);
    unlink(hard);
    CHECK(link(victim, hard) == 0);
    CHECK(pack_chmod_temp(hard, 0755) != 0);
    CHECK(file_contains(victim, "VICTIM-DATA"));

    spath_release(base); free(d770); free(out770); free(d770s); free(d775); free(out775);
    free(d707); free(out707); free(victim); free(reg); free(sym); free(hard);
}

/* ================= P2-10：init-config 符号链接拒绝 ================= */
static void test_p2_10_init_config_link(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *dir = spath("p2_10");
    mkdir_p(dir, 0755);
    char *victim = str_fmt("%s/victim.txt", dir);
    wfile(victim, "VICTIM\n");
    char *linkpath = str_fmt("%s/ccs-audit.conf", dir);
    unlink(linkpath);
    if (symlink("victim.txt", linkpath) != 0) { SKIP("symlink() failed"); goto done; }
    char *argv1[] = { self, "init-config", NULL };
    char *out = NULL;
    int rc = -1;
    CHECK(run_child_capture(argv1, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc != 0);
    CHECK(file_contains(victim, "VICTIM"));
    free(out); out = NULL;
    /* 正常生成：成功且 0600。 */
    unlink(linkpath);
    char *argv2[] = { self, "init-config", NULL };
    CHECK(run_child_capture(argv2, dir, 0, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(file_mode(linkpath) == 0600);
    free(out);
done:
    spath_release(dir); free(victim); free(linkpath);
}

/* ================= P2-11：show-config 画像名 ANSI 净化 ================= */
static void test_p2_11_show_config_ansi(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *src = find_profiles_src();
    if (!src) { SKIP("no factory profiles beside binary or cwd"); return; }
    char *pdir = spath("p2_11/profiles");
    mkdir_p(pdir, 0755);
    char *cmd = str_fmt("cp %s/general-linux.conf %s/ 2>/dev/null; true", src, pdir);
    run_shell(cmd);
    free(cmd);
    /* 画像名来自文件内的 [profiles.<名>] 段，不是文件名：段名须含 ESC
     * 字节，候选名才是 evil<ESC>[31mX；显示时净化为 evilX。 */
    char *escname = str_fmt("%s/evil\x1b[31mX.conf", pdir);
    wfile(escname,
          "[profiles.evil\x1b[31mX]\n"
          "inherits = general-linux\n"
          "detect.0.on_command = uname -s\n"
          "detect.0.expect = Linux\n");
    free(src);
    char *env = str_fmt("CCS_AUDIT_PROFILES_DIR=%s", pdir);
    char *argv[] = { self, "show-config", "--profile", "evil\x1b[31mX", NULL };
    char *out = NULL;
    int rc = -1;
    CHECK(run_child_capture(argv, NULL, 0, env, &out, &rc) == 0);
    if (!trust_is_baked()) {
        /* deep11 A-P2-6：画像名限 [A-Za-z0-9_-]，含 ESC 的段名在
         * 加载层拒绝；报错输出同样不得含裸 ESC。 */
        CHECK(rc != 0);
        CHECK(out && strchr(out, '\x1b') == NULL);
    } else {
        /* D5-P1-9：baked 形态拒绝 env 画像目录，画像根本未被加载；断言
         * 通道被拒（rc!=0），且报错输出同样不含裸 ESC 字节（ANSI 净化
         * 在报错路径上仍成立，实测报错只含 env 目录路径、不含画像名）。 */
        CHECK(rc != 0);
        CHECK(out && strchr(out, '\x1b') == NULL);
    }
    free(out);
    spath_release(pdir); free(escname); free(env);
}

/* ================= P2-12/13：中间分量符号链接 ================= */
static void test_p2_12_13_path_components(void)
{
    char *base = spath("p2_12");
    char *real = str_fmt("%s/real", base);
    char *realsub = str_fmt("%s/real/sub", base);
    mkdir_p(realsub, 0755);
    char *linkdir = str_fmt("%s/linkdir", base);
    unlink(linkdir);
    CHECK(symlink("real", linkdir) == 0);

    char *ok = str_fmt("%s/real/sub", base);
    CHECK(path_components_nofollow_ok(ok) == 1);
    char *bad = str_fmt("%s/linkdir/sub", base);
    CHECK(path_components_nofollow_ok(bad) == 0);
    char *missing = str_fmt("%s/nope/sub", base);
    CHECK(path_components_nofollow_ok(missing) == 0);
    char *filecomp = str_fmt("%s/real/sub/file.txt", base);
    wfile(filecomp, "x");
    CHECK(path_components_nofollow_ok(filecomp) == 0);
    CHECK(path_components_nofollow_ok("") == 0);
    CHECK(path_components_nofollow_ok(NULL) == 0);

    /* P2-13：pack 父路径中间段为链接时拒绝。 */
    char *outp = str_fmt("%s/linkdir/sub/out.com", base);
    CHECK(pack_check_out_parent_trusted(outp) != 0);
    char *outp2 = str_fmt("%s/real/sub/out.com", base);
    CHECK(pack_check_out_parent_trusted(outp2) == 0);

    spath_release(base); free(real); free(realsub); free(linkdir);
    free(ok); free(bad); free(missing); free(filecomp); free(outp); free(outp2);
}

/* ================= P2-15：tool_exists 固定系统 PATH ================= */
/* 固定系统 PATH（与 src/engine/posix.c tool_exists 生产分支同值）上
 * 实际存在的防火墙工具，按 eng_probe 同款优先级折算期望值。宿主无
 * 任何防火墙工具时返回 FW_NONE，调用方 SKIP 而不是硬断言 FW_NFT。 */
static FirewallKind fixed_path_fw_expected(void)
{
    static const char *const fixed_path =
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    char *copy = xstrdup(fixed_path);
    int have_ufw = 0, have_fwcmd = 0, have_nft = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ":", &save); tok;
         tok = strtok_r(NULL, ":", &save)) {
        char *full;
        full = str_fmt("%s/ufw", tok);
        if (access(full, X_OK) == 0) have_ufw = 1;
        free(full);
        full = str_fmt("%s/firewall-cmd", tok);
        if (access(full, X_OK) == 0) have_fwcmd = 1;
        free(full);
        full = str_fmt("%s/nft", tok);
        if (access(full, X_OK) == 0) have_nft = 1;
        free(full);
    }
    free(copy);
    if (have_ufw) return FW_UFW;
    if (have_fwcmd) return FW_FIREWALLD;
    if (have_nft) return FW_NFT;
    return FW_NONE;
}

static void test_p2_15_tool_exists_fixed_path(void)
{
#ifndef _WIN32
    char *stubd = spath("p2_15/stub");
    mkdir_p(stubd, 0755);
    char *fake = str_fmt("%s/firewall-cmd", stubd);
    wfile(fake, "#!/bin/sh\nexit 0\n");
    chmod(fake, 0755);
    char *stub0 = spath("p2_15/empty");
    mkdir_p(stub0, 0755);
    char *saved = getenv("PATH") ? xstrdup(getenv("PATH")) : NULL;

    /* 自检闸门开启：PATH 桩仍生效（test_engine_fw 同款语义）。 */
    setenv("PATH", stubd, 1);
    eng_probe_refresh();
    CHECK(eng_probe()->fw == FW_FIREWALLD);

    /* 闸门关闭（生产行为）：同名桩被忽略，探测走固定系统 PATH；期望
     * 值按固定 PATH 上实际存在的工具动态折算（ufw > firewall-cmd >
     * nft），宿主无任何防火墙工具时 SKIP 而非硬断言 FW_NFT。 */
    FirewallKind want_fw = fixed_path_fw_expected();
    ccs_set_test_root_hooks(0);
    eng_probe_refresh();
    if (want_fw == FW_NONE) {
        SKIP("no firewall tool on fixed system PATH; fixed-path probe case skipped");
    } else {
        CHECK(eng_probe()->fw == want_fw);
    }
    setenv("PATH", stub0, 1);
    eng_probe_refresh();
    if (want_fw == FW_NONE) {
        SKIP("no firewall tool on fixed system PATH; empty-stub probe case skipped");
    } else {
        CHECK(eng_probe()->fw == want_fw); /* 空桩目录也不得导致 FW_NONE */
    }

    /* 恢复。 */
    ccs_set_test_root_hooks(1);
    if (saved) setenv("PATH", saved, 1);
    eng_probe_refresh();
    free(saved); spath_release(stubd); free(fake); spath_release(stub0);
#endif
}

/* ================= P2-16：ccs_fopen_nofollow ================= */
static void test_p2_16_ccs_fopen_nofollow(void)
{
    char *base = spath("p2_16");
    mkdir_p(base, 0755);
    char *victim = str_fmt("%s/victim.txt", base);
    wfile(victim, "VICTIM-DATA\n");

    char *sym = str_fmt("%s/sym.txt", base);
    unlink(sym);
    CHECK(symlink("victim.txt", sym) == 0);
    FILE *f = ccs_fopen_nofollow(sym, 0);
    CHECK(f == NULL);
    CHECK(file_contains(victim, "VICTIM-DATA"));

    char *hard = str_fmt("%s/hard.txt", base);
    unlink(hard);
    CHECK(link(victim, hard) == 0);
    f = ccs_fopen_nofollow(hard, 0);
    CHECK(f == NULL);
    CHECK(file_contains(victim, "VICTIM-DATA"));

    /* excl=1：已存在常规文件拒绝，且内容不动。 */
    char *plain = str_fmt("%s/plain.txt", base);
    wfile(plain, "OLD\n");
    f = ccs_fopen_nofollow(plain, 1);
    CHECK(f == NULL);
    CHECK(file_contains(plain, "OLD"));

    /* excl=0：已存在常规文件可覆盖（unlink + O_EXCL 重建）。 */
    f = ccs_fopen_nofollow(plain, 0);
    CHECK(f != NULL);
    if (f) { fputs("NEW\n", f); fclose(f); }
    CHECK(file_contains(plain, "NEW"));
    CHECK(!file_contains(plain, "OLD"));

    /* 全新文件：0600。 */
    char *fresh = str_fmt("%s/fresh.txt", base);
    f = ccs_fopen_nofollow(fresh, 1);
    CHECK(f != NULL);
    if (f) { fputs("x", f); fclose(f); }
    CHECK(file_mode(fresh) == 0600);

    spath_release(base); free(victim); free(sym); free(hard); free(plain); free(fresh);
}

/* ================= P2-17：watch_runtimes 非法条目 ================= */
static void test_p2_17_watch_runtimes(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *conf = spath("p2_17/c.conf");
    wfile(conf, "[linux.apps]\nwatch_runtimes = python3, /bin/evil, -badname\n");
    char *argv[] = { self, "scan", "--config", conf, "--only", "runtimes", NULL };
    char *out = NULL;
    int rc = -1;
    /* cwd=沙箱：同 p1_3，隔离子进程 scan 的输出目录。 */
    CHECK(run_child_capture(argv, g_sandbox, 0, NULL, &out, &rc) == 0);
    CHECK(out && strstr(out, "watch_runtimes 条目无效") != NULL);
    CHECK(out && strstr(out, "已跳过") != NULL);
    CHECK(out && strstr(out, "/bin/evil") != NULL);
    CHECK(out && strstr(out, "-badname") != NULL);
    free(out);
    spath_release(conf);
}

/* ================= P2-18：子进程环境净化补清 ================= */
static void test_p2_18_child_env(void)
{
#ifndef _WIN32
    setenv("LD_DEBUG", "all", 1);
    setenv("LD_DEBUG_OUTPUT", "/tmp/x", 1);
    setenv("GCONV_PATH", "/tmp/evil", 1);
    setenv("LOCPATH", "/tmp/evil", 1);
    setenv("HOSTALIASES", "/tmp/evil", 1);
    setenv("SHELLOPTS", "xtrace", 1);
    setenv("BASHOPTS", "xtrace", 1);
    setenv("PS4", "EVIL ", 1);
    setenv("MALLOC_CHECK_", "3", 1);
    setenv("MALLOC_TRACE", "/tmp/evil", 1);
    setenv("MALLOC_PERTURB_", "255", 1);
    ccs_set_test_root_hooks(0);
    /* 用 env 打印更直接：sh -c 'printf' 读不到已 unset 的变量即为空。 */
    const char *av2[] = {"/bin/sh", "-c",
        "printf '[%s][%s][%s][%s][%s][%s][%s][%s][%s][%s]' "
        "\"$LD_DEBUG\" \"$LD_DEBUG_OUTPUT\" \"$GCONV_PATH\" \"$LOCPATH\" "
        "\"$HOSTALIASES\" \"$SHELLOPTS\" \"$BASHOPTS\" \"$PS4\" "
        "\"$MALLOC_CHECK_\" \"$MALLOC_TRACE\"",
        NULL};
    EngResult r = eng_shell_argv(av2);
    ccs_set_test_root_hooks(1);
    CHECK(r.rc == 0 && r.out != NULL);
    /* 断言口径：父进程注入值（/tmp/evil、xtrace、EVIL）一律缺席；其余
     * 槽为空。PS4 槽为例外：dash 启动时自设 PS4="+ "（默认值），故该槽
     * 非空是 shell 自身行为——只要父值 "EVIL " 不出现即证明已净化。 */
    CHECK(r.out && strncmp(r.out, "[][][][][][][]", 14) == 0);
    CHECK(r.out && strstr(r.out, "/tmp/evil") == NULL);
    CHECK(r.out && strstr(r.out, "xtrace") == NULL);
    CHECK(r.out && strstr(r.out, "EVIL") == NULL);
    CHECK(r.out && strlen(r.out) >= 4 &&
          strcmp(r.out + strlen(r.out) - 4, "[][]") == 0);
    eng_result_free(&r);
    unsetenv("LD_DEBUG"); unsetenv("LD_DEBUG_OUTPUT");
    unsetenv("GCONV_PATH"); unsetenv("LOCPATH"); unsetenv("HOSTALIASES");
    unsetenv("SHELLOPTS"); unsetenv("BASHOPTS"); unsetenv("PS4");
    unsetenv("MALLOC_CHECK_"); unsetenv("MALLOC_TRACE"); unsetenv("MALLOC_PERTURB_");
#endif
}

/* ================= P2-19 / P2-29：脱敏 ================= */
static void test_p2_19_29_masking(void)
{
    char *pem = mask_secrets("key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIESECRET\n"
                             "-----END RSA PRIVATE KEY-----\n");
    CHECK(pem != NULL);
    CHECK(pem && strstr(pem, "-----BEGIN RSA PRIVATE KEY-----") != NULL);
    CHECK(pem && strstr(pem, "-----END RSA PRIVATE KEY-----") != NULL);
    CHECK(pem && strstr(pem, "MIIESECRET") == NULL);
    free(pem);

    char *url = mask_url_query("GET https://example.com/dl?token=abc&x=1 done");
    CHECK(url != NULL);
    CHECK(url && strstr(url, "https://example.com/dl?***") != NULL);
    CHECK(url && strstr(url, "token=abc") == NULL);
    free(url);

    char *plain = mask_url_query("GET https://example.com/dl done");
    CHECK(plain && strcmp(plain, "GET https://example.com/dl done") == 0);
    free(plain);
}

/* ================= P2-22：txn_new 备份目录信任检查 ================= */
static void test_p2_22_txn_backup_dir(void)
{
    char *base = spath("p2_22");
    char *real = str_fmt("%s/real", base);
    mkdir_p(real, 0755);
    char *linkdir = str_fmt("%s/linkdir", base);
    unlink(linkdir);
    CHECK(symlink("real", linkdir) == 0);

    /* 备份父链含符号链接：txn_new 拒绝。 */
    char *bk1 = str_fmt("%s/linkdir/bk", base);
    struct txn_round *r1 = txn_round_begin(bk1, NULL);
    struct txn *t1 = txn_new(r1, "p22test", 0);
    CHECK(t1 == NULL);
    txn_round_end(r1);

    /* 正常目录：放行。 */
    char *bk2 = str_fmt("%s/real/bk", base);
    struct txn_round *r2 = txn_round_begin(bk2, NULL);
    struct txn *t2 = txn_new(r2, "p22test", 0);
    CHECK(t2 != NULL);
    if (t2) txn_free(t2);
    txn_round_end(r2);
    char *cmd = str_fmt("rm -rf %s", base);
    run_shell(cmd);
    free(cmd);
    spath_release(base); free(real); free(linkdir); free(bk1); free(bk2);
}

/* ================= S7：不可信 TMPDIR 忽略并告警 ================= */
static void test_s7_tmpdir_untrusted(void)
{
    char self[PATH_MAX];
    if (trust_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *td = spath("s7/tmpdir");
    mkdir_p(td, 0755);
    chmod(td, 0777); /* 他人可写 → 不可信 */
    char *env = str_fmt("TMPDIR=%s", td);
    char *argv[] = { self, "show-config", NULL };
    char *out = NULL;
    int rc = -1;
    CHECK(run_child_capture(argv, NULL, 0, env, &out, &rc) == 0);
    CHECK(out && strstr(out, "TMPDIR") != NULL);
    CHECK(out && strstr(out, "不可信") != NULL);
    free(out);
    spath_release(td); free(env);
}

/* ================= S8：eng_write 链接/硬链接/0444 拒绝 ================= */
static void test_s8_eng_write(void)
{
    char *base = spath("s8");
    mkdir_p(base, 0755);
    char *victim = str_fmt("%s/victim.txt", base);
    wfile(victim, "VICTIM-DATA\n");

    /* 正常写：新文件 0600；覆盖旧内容。 */
    char *fresh = str_fmt("%s/fresh.txt", base);
    CHECK(eng_write(fresh, "hello\n", 6) == 0);
    CHECK(file_contains(fresh, "hello"));
    CHECK(file_mode(fresh) == 0600);
    CHECK(eng_write(fresh, "world\n", 6) == 0);
    CHECK(file_contains(fresh, "world"));
    CHECK(!file_contains(fresh, "hello"));

    /* 符号链接：拒绝且受害完好。 */
    char *sym = str_fmt("%s/sym.txt", base);
    unlink(sym);
    CHECK(symlink("victim.txt", sym) == 0);
    CHECK(eng_write(sym, "EVIL\n", 5) != 0);
    CHECK(file_contains(victim, "VICTIM-DATA"));

    /* 硬链接：拒绝且受害完好。 */
    char *hard = str_fmt("%s/hard.txt", base);
    unlink(hard);
    CHECK(link(victim, hard) == 0);
    CHECK(eng_write(hard, "EVIL\n", 5) != 0);
    CHECK(file_contains(victim, "VICTIM-DATA"));

    /* 0444 只读文件：拒绝且内容完好（root 也不得穿透）。 */
    char *ro = str_fmt("%s/ro.txt", base);
    wfile(ro, "READONLY\n");
    chmod(ro, 0444);
    CHECK(eng_write(ro, "EVIL\n", 5) != 0);
    CHECK(file_contains(ro, "READONLY"));
    chmod(ro, 0644);

    spath_release(base); free(victim); free(fresh); free(sym); free(hard); free(ro);
}

void run_fix20261207e_trust_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261207e_trust (Windows: POSIX fork/symlink/setuid 语义)\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261207e-trust-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261207e_trust: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_p1_1_forensics_output_links();
    test_p1_2_cwd_template();
    test_p1_3_newline_filename();
    test_p1_11_guesser_tiny_budget();
    test_p1_12_pack_parent_0770();
    test_p2_10_init_config_link();
    test_p2_11_show_config_ansi();
    test_p2_12_13_path_components();
    test_p2_15_tool_exists_fixed_path();
    test_p2_16_ccs_fopen_nofollow();
    test_p2_17_watch_runtimes();
    test_p2_18_child_env();
    test_p2_19_29_masking();
    test_p2_22_txn_backup_dir();
    test_s7_tmpdir_untrusted();
    test_s8_eng_write();
    printf("selftest_fix20261207e_trust: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261207e_trust: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
    cfg_reset_load_audit();
#endif
}

int fix20261207e_trust_selftest_failures(void) { return g_fail; }
int fix20261207e_trust_selftest_skips(void) { return g_skip; }
#endif /* _WIN32 */
