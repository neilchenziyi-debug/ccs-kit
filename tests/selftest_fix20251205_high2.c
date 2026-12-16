/* selftest_fix20251205_high2.c — 2026-12-05 深度审查修复分片 C 自检。
 *
 * 覆盖：High-2（undo 备份目录/manifest/快照信任与完整性校验、denylist、
 * --yes、manifest 无记录 fallback 默认关闭、manifest v2 格式与旧格式
 * 拒绝）+ Medium-1（快照 nofollow 复制 + fstat 比对、openat 父目录
 * 校验、竞态回归）+ Medium-3（pack zip 条目 zipinfo -1 精确计数）。
 *
 * 模式与 tests/selftest_m6_bake.c 一致：mkdtemp 沙箱 + 自有计数器；
 * 全部用例在沙箱内执行，唯一真实系统接触是只读读 /etc/passwd 的
 * sha256（denylist 拒绝测试，绝不写它）。--yes 对敏感目标的端到端
 * 成功还原不在进程内测试（那会真实写 /etc/passwd），只测 denylist
 * 判定函数 + 无 --yes 时拒绝 + 有 --yes 时普通还原仍正常；敏感目标
 * 的 --yes 成功路径留待真机/VM 人工验证，见汇报。
 *
 * 注意：本文件不碰 tests/selftest.c 的注册（由协调员统一做）；
 * runner 为 run_fix20251205_high2_selftests(void)。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>

#include "../src/util.h"
#include "../src/core/txn.h"

/* 跨 TU 的被测符号（定义分别在 src/main.c 与 src/core/txn.c；
 * txn.h 未动，故在此 extern 声明，不改头文件）。 */
extern int count_zip_entries(const char *zip_path, const char *needle);
extern int txn_undo_target_needs_yes(const char *path);
extern void txn_undo_set_yes(int yes);
extern void txn_undo_set_allow_unregistered(int v);
extern int txn_test_copy_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65]);
extern int txn_test_open_parent_nofollow(const char *path);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static FILE *g_devnull = NULL;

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
    if (!f) { fprintf(stderr, "selftest_fix20251205_high2: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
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

static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

/* 运行命令并取其 stdout 第一 token（如 sha256sum 的 hex 串）。 */
static int cmd_first_token(const char *cmd, char *out, size_t cap)
{
    FILE *fp = popen(cmd, "r");
    char line[512];
    if (!fp) return -1;
    if (!fgets(line, sizeof(line), fp)) { pclose(fp); return -1; }
    pclose(fp);
    {
        char *sp = line;
        while (*sp && *sp != ' ' && *sp != '\t' && *sp != '\n' && *sp != '\r') sp++;
        *sp = '\0';
    }
    {
        size_t n = strlen(line);
        if (n >= cap) n = cap - 1;
        memcpy(out, line, n);
        out[n] = '\0';
    }
    return 0;
}

static int file_sha256(const char *path, char *out, size_t cap)
{
    char *cmd = str_fmt("sha256sum '%s'", path);
    int rc = cmd_first_token(cmd, out, cap);
    free(cmd);
    return rc;
}

/* ---- 手工构造 v2 备份（不依赖 txn 写路径，专供篡改测试） ----
 * 备份目录结构：<bd>/<target 绝对路径> 为镜像（0600），
 * <bd>/.manifest 为 v2 文本（0600），<bd>/.manifest.sha256 为摘要（0600）。
 * target 内容 orig；调用方随后可把 target 改成别的再 undo。 */
static void make_crafted_backup(const char *bd, const char *target, const char *orig,
                                const char *manifest_body /* 不含首行，或 NULL=单条 S */)
{
    char *mirror = str_fmt("%s%s", bd, target);
    wfile(mirror, orig);
    chmod(mirror, 0600);
    free(mirror);
    char sha[65];
    {
        char *mp = str_fmt("%s%s", bd, target);
        CHECK(file_sha256(mp, sha, sizeof(sha)) == 0);
        free(mp);
    }
    char *man = str_fmt("%s/.manifest", bd);
    {
        FILE *f = fopen(man, "w");
        if (!f) { fprintf(stderr, "make_crafted_backup: cannot write manifest\n"); exit(1); }
        fprintf(f, "V\t2\n");
        if (manifest_body) fputs(manifest_body, f);
        else fprintf(f, "S\t644\t%u\t%u\t%s\t%s\n",
                     (unsigned)geteuid(), (unsigned)getegid(), sha, target);
        fclose(f);
    }
    chmod(man, 0600);
    char dhex[65];
    CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
    {
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        FILE *f = fopen(dp, "w");
        if (!f) { fprintf(stderr, "make_crafted_backup: cannot write digest\n"); exit(1); }
        fprintf(f, "%s\n", dhex);
        fclose(f);
        chmod(dp, 0600);
        free(dp);
    }
    free(man);
    chmod(bd, 0700);
}

static char *make_backup_dir(const char *rel)
{
    char *bd = spath(rel);
    mkdir_p(bd, 0700);
    chmod(bd, 0700);
    return bd;
}

/* ---- H2-A：合法备份整轮 undo + 摘要展示 ---- */

static void test_h2_valid_backup(void)
{
    char *target = spath("h2a-victim.txt");
    char *bd = make_backup_dir("h2a-backup");
    wfile(target, "ORIGINAL\n");
    make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
    wfile(target, "TAMPERED\n");
    char *outp = spath("h2a.out");
    FILE *out = fopen(outp, "w");
    CHECK(out != NULL);
    int rc = txn_undo(bd, NULL, 0, out);
    fclose(out);
    CHECK(rc == 0);
    char *c = rfile(target);
    CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
    free(c);
    /* 摘要单独展示给用户：输出含 manifest sha256 行。 */
    CHECK(file_contains(outp, "undo: manifest sha256: "));
    CHECK(file_contains(outp, "摘要校验通过"));
    spath_release(target);
    spath_release(bd);
    spath_release(outp);
}

/* ---- H2-A：篡改备份被拒绝 ---- */

static void test_h2_tampered_backup(void)
{
    /* 1：manifest 被改（摘要未更新）→ 整轮拒绝，目标不动。 */
    {
        char *target = spath("h2b-victim.txt");
        char *bd = make_backup_dir("h2b-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        char *man = str_fmt("%s/.manifest", bd);
        char *mc = rfile(man);
        CHECK(mc != NULL);
        /* 改 sha 字段首字符（摘要随之失效）。 */
        char *s = strstr(mc, "\t644\t");
        CHECK(s != NULL);
        if (s) {
            char *sha = strchr(s + 1, '\t');
            sha = sha ? strchr(sha + 1, '\t') : NULL;
            sha = sha ? strchr(sha + 1, '\t') : NULL;
            if (sha) sha[1] = (sha[1] == 'a' ? 'b' : 'a');
        }
        wfile(man, mc);
        chmod(man, 0600);
        free(mc);
        free(man);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
    }
    /* 2：镜像内容被改（manifest+摘要完好）→ 该条 hash 不匹配被拒，目标不动。 */
    {
        char *target = spath("h2c-victim.txt");
        char *bd = make_backup_dir("h2c-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        char *mirror = str_fmt("%s%s", bd, target);
        wfile(mirror, "EVIL-MIRROR\n");
        chmod(mirror, 0600);
        free(mirror);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
    }
    /* 3：manifest hash 字段被改且摘要被攻击者重算→ 摘要通过，但条目
     * hash 仍不匹配，照样拒绝（摘要不是唯一防线）。 */
    {
        char *target = spath("h2d-victim.txt");
        char *bd = make_backup_dir("h2d-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        char *man = str_fmt("%s/.manifest", bd);
        char *mc = rfile(man);
        CHECK(mc != NULL);
        char *s = strstr(mc, "\t644\t");
        if (s) {
            char *sha = strchr(s + 1, '\t');
            sha = sha ? strchr(sha + 1, '\t') : NULL;
            sha = sha ? strchr(sha + 1, '\t') : NULL;
            if (sha) sha[1] = (sha[1] == 'a' ? 'b' : 'a');
        }
        wfile(man, mc);
        chmod(man, 0600);
        free(mc);
        /* 攻击者重算摘要。 */
        char dhex[65];
        CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        FILE *f = fopen(dp, "w");
        fprintf(f, "%s\n", dhex);
        fclose(f);
        chmod(dp, 0600);
        free(dp);
        free(man);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
    }
    /* 4：摘要文件缺失 → 整轮拒绝。 */
    {
        char *target = spath("h2e-victim.txt");
        char *bd = make_backup_dir("h2e-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        CHECK(unlink(dp) == 0);
        free(dp);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
    }
}

#ifndef _WIN32
static void test_h2_backup_dir_trust(void)
{
    /* 1：备份目录本身是 symlink → 拒绝，目标不动。 */
    {
        char *target = spath("h2f-victim.txt");
        char *bd = make_backup_dir("h2f-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        char *link = spath("h2f-backup-link");
        CHECK(symlink(bd, link) == 0);
        CHECK(txn_undo(link, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
        spath_release(link);
    }
    /* 2：备份目录他人可写（0777）→ 拒绝，目标不动。 */
    {
        char *target = spath("h2g-victim.txt");
        char *bd = make_backup_dir("h2g-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        CHECK(chmod(bd, 0777) == 0);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        CHECK(chmod(bd, 0700) == 0);
        spath_release(target);
        spath_release(bd);
    }
    /* 3：备份目录组可写（0770）→ 拒绝。 */
    {
        char *target = spath("h2h-victim.txt");
        char *bd = make_backup_dir("h2h-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        CHECK(chmod(bd, 0770) == 0);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        CHECK(chmod(bd, 0700) == 0);
        spath_release(target);
        spath_release(bd);
    }
}
#endif

/* ---- H2：旧格式 manifest 明确拒绝；字段格式错误整轮拒绝 ---- */

static void test_h2_old_manifest(void)
{
    /* 旧格式：无 V\t2 首行、S 行只有 mode+path（v2 之前格式）。 */
    {
        char *target = spath("h2i-victim.txt");
        char *bd = make_backup_dir("h2i-backup");
        wfile(target, "ORIGINAL\n");
        char *mirror = str_fmt("%s%s", bd, target);
        wfile(mirror, "ORIGINAL\n");
        chmod(mirror, 0600);
        free(mirror);
        char *man = str_fmt("%s/.manifest", bd);
        {
            char *mc = str_fmt("S\t644\t%s\n", target);
            wfile(man, mc);
            free(mc);
        }
        chmod(man, 0600);
        char dhex[65];
        CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        FILE *f = fopen(dp, "w");
        fprintf(f, "%s\n", dhex);
        fclose(f);
        chmod(dp, 0600);
        free(dp);
        free(man);
        wfile(target, "TAMPERED\n");
        char *outp = spath("h2i.out");
        FILE *out = fopen(outp, "w");
        CHECK(txn_undo(bd, NULL, 0, out) != 0);
        fclose(out);
        CHECK(file_contains(outp, "旧格式 manifest"));
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
        spath_release(outp);
    }
    /* v2 首行在，但 mode 字段含非八进制数字 → 整轮拒绝。 */
    {
        char *target = spath("h2j-victim.txt");
        char *bd = make_backup_dir("h2j-backup");
        wfile(target, "ORIGINAL\n");
        char *body = str_fmt("S\t888\t%u\t%u\t%s\t%s\n",
                             (unsigned)geteuid(), (unsigned)getegid(),
                             "0000000000000000000000000000000000000000000000000000000000000000",
                             target);
        make_crafted_backup(bd, target, "ORIGINAL\n", body);
        free(body);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
    }
    /* 同一路径重复登记 → 整轮拒绝。 */
    {
        char *target = spath("h2k-victim.txt");
        char *bd = make_backup_dir("h2k-backup");
        wfile(target, "ORIGINAL\n");
        char sha[65];
        {
            char *mirror = str_fmt("%s%s", bd, target);
            wfile(mirror, "ORIGINAL\n");
            chmod(mirror, 0600);
            CHECK(file_sha256(mirror, sha, sizeof(sha)) == 0);
            free(mirror);
        }
        char *body = str_fmt("S\t644\t%u\t%u\t%s\t%s\n"
                             "S\t644\t%u\t%u\t%s\t%s\n",
                             (unsigned)geteuid(), (unsigned)getegid(), sha, target,
                             (unsigned)geteuid(), (unsigned)getegid(), sha, target);
        make_crafted_backup(bd, target, "ORIGINAL\n", body);
        free(body);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(target);
        spath_release(bd);
    }
}

/* ---- H2：N/L 条目（新建删除、链接还原、悬空链接） ---- */

static void test_h2_n_and_link_entries(void)
{
    /* N 条目：修复时新建的文件，undo 整轮删除它。 */
    {
        char *nf = spath("h2n-new.txt");
        char *bd = make_backup_dir("h2n-backup");
        wfile(nf, "created by fix\n");
        char *body = str_fmt("N\t%s\n", nf);
        /* make_crafted_backup 会写一条镜像（无用）；N 条目不需要镜像，
         * 但 helper 总会写 mirror+sha：这里直接手写 manifest 更干净。 */
        char *man = str_fmt("%s/.manifest", bd);
        FILE *f = fopen(man, "w");
        fprintf(f, "V\t2\n");
        fputs(body, f);
        fclose(f);
        chmod(man, 0600);
        char dhex[65];
        CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        f = fopen(dp, "w");
        fprintf(f, "%s\n", dhex);
        fclose(f);
        chmod(dp, 0600);
        free(dp);
        free(man);
        free(body);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        CHECK(access(nf, F_OK) != 0);
        spath_release(nf);
        spath_release(bd);
    }
#ifndef _WIN32
    /* L 条目：链接被改指 + 目标内容被改，undo 恢复链接与目标内容，恶意目标不动。 */
    {
        char *orig = spath("h2l-orig.txt");
        char *evil = spath("h2l-evil.txt");
        char *link = spath("h2l-link.txt");
        char *bd = make_backup_dir("h2l-backup");
        wfile(orig, "ORIGINAL\n");
        wfile(evil, "EVIL\n");
        CHECK(symlink(orig, link) == 0);
        char sha[65];
        CHECK(file_sha256(orig, sha, sizeof(sha)) == 0);
        /* 镜像：backup + link 路径，内容为目标内容。 */
        char *mirror = str_fmt("%s%s", bd, link);
        wfile(mirror, "ORIGINAL\n");
        chmod(mirror, 0600);
        free(mirror);
        char *body = str_fmt("L\t644\t%u\t%u\t%s\t%s\t%s\n",
                             (unsigned)geteuid(), (unsigned)getegid(), sha, orig, link);
        char *man = str_fmt("%s/.manifest", bd);
        FILE *f = fopen(man, "w");
        fprintf(f, "V\t2\n");
        fputs(body, f);
        fclose(f);
        chmod(man, 0600);
        char dhex[65];
        CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        f = fopen(dp, "w");
        fprintf(f, "%s\n", dhex);
        fclose(f);
        chmod(dp, 0600);
        free(dp);
        free(man);
        free(body);
        /* 模拟修复后状态：链接改指 evil，orig 内容被改。 */
        CHECK(unlink(link) == 0);
        CHECK(symlink(evil, link) == 0);
        wfile(orig, "CHANGED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        char tb[PATH_MAX];
        ssize_t n = readlink(link, tb, sizeof(tb) - 1);
        CHECK(n > 0);
        tb[n] = '\0';
        CHECK(strcmp(tb, orig) == 0);
        char *c = rfile(orig);
        CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
        free(c);
        c = rfile(evil);
        CHECK(c && strcmp(c, "EVIL\n") == 0);
        free(c);
        spath_release(orig);
        spath_release(evil);
        spath_release(link);
        spath_release(bd);
    }
    /* L 悬空条目（sha "-"）：链接被删，undo 重建悬空链接。 */
    {
        char *gone = spath("h2m-gone.txt"); /* 目标不存在 */
        char *link = spath("h2m-link.txt");
        char *bd = make_backup_dir("h2m-backup");
        CHECK(symlink(gone, link) == 0);
        char *body = str_fmt("L\t777\t%u\t%u\t-\t%s\t%s\n",
                             (unsigned)geteuid(), (unsigned)getegid(), gone, link);
        char *man = str_fmt("%s/.manifest", bd);
        FILE *f = fopen(man, "w");
        fprintf(f, "V\t2\n");
        fputs(body, f);
        fclose(f);
        chmod(man, 0600);
        char dhex[65];
        CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        f = fopen(dp, "w");
        fprintf(f, "%s\n", dhex);
        fclose(f);
        chmod(dp, 0600);
        free(dp);
        free(man);
        free(body);
        CHECK(unlink(link) == 0);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        char tb[PATH_MAX];
        ssize_t n = readlink(link, tb, sizeof(tb) - 1);
        CHECK(n > 0);
        tb[n] = '\0';
        CHECK(strcmp(tb, gone) == 0);
        spath_release(gone);
        spath_release(link);
        spath_release(bd);
    }
#endif
}

/* ---- H2：denylist 与 --yes ---- */

/* 纯判定函数：不依赖外部工具，sha256sum 缺失时也可跑。 */
static void test_h2_denylist_predicate(void)
{
    /* 判定函数本身。 */
    CHECK(txn_undo_target_needs_yes("/etc/passwd") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/shadow") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/gshadow") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/passwd-") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/shadow-") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/sudoers") == 1);
    CHECK(txn_undo_target_needs_yes("/usr/bin/something") == 1);
    CHECK(txn_undo_target_needs_yes("/usr/sbin/sshd") == 1);
    CHECK(txn_undo_target_needs_yes("/bin/sh") == 1);
    CHECK(txn_undo_target_needs_yes("/sbin/init") == 1);
    CHECK(txn_undo_target_needs_yes("/usr/lib/libc.so.6") == 1);
    CHECK(txn_undo_target_needs_yes("/lib/x86_64-linux-gnu/libc.so.6") == 1);
    CHECK(txn_undo_target_needs_yes("/boot/vmlinuz") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/sudoers.d/evil") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/ssh/sshd_config") == 1);
    CHECK(txn_undo_target_needs_yes("/etc/ssh/ssh_host_rsa_key") == 1);
    CHECK(txn_undo_target_needs_yes("/usr/local/bin/tool") == 1);
    /* 非敏感目标不得误伤。 */
    CHECK(txn_undo_target_needs_yes("/etc/hostname") == 0);
    CHECK(txn_undo_target_needs_yes("/etc/passwdx") == 0);
    CHECK(txn_undo_target_needs_yes("/etc/shadowbak") == 0);
    CHECK(txn_undo_target_needs_yes("/tmp/x") == 0);
    CHECK(txn_undo_target_needs_yes("/home/u/f") == 0);
    CHECK(txn_undo_target_needs_yes("/var/www/html/index.html") == 0);
    CHECK(txn_undo_target_needs_yes("/usr/share/doc/x") == 0);
    CHECK(txn_undo_target_needs_yes(NULL) == 0);
}

/* denylist 的 undo 行为：须 sha256sum（读 /etc/passwd 前后摘要）。 */
static void test_h2_denylist(void)
{
    /* 无 --yes 时拒绝还原 /etc/passwd，且真实文件只读 untouched。 */
    {
        char before[65] = "";
        CHECK(file_sha256("/etc/passwd", before, sizeof(before)) == 0);
        char *bd = make_backup_dir("h2o-backup");
        char *mirror = str_fmt("%s/etc/passwd", bd);
        wfile(mirror, "FAKE-PASSWD\n");
        chmod(mirror, 0600);
        free(mirror);
        char sha[65];
        {
            char *mp = str_fmt("%s/etc/passwd", bd);
            CHECK(file_sha256(mp, sha, sizeof(sha)) == 0);
            free(mp);
        }
        char *body = str_fmt("S\t644\t%u\t%u\t%s\t/etc/passwd\n",
                             (unsigned)geteuid(), (unsigned)getegid(), sha);
        make_crafted_backup(bd, "/etc/passwd", "FAKE-PASSWD\n", body);
        free(body);
        txn_undo_set_yes(0);
        char *paths[1] = { "/etc/passwd" };
        CHECK(txn_undo(bd, paths, 1, g_devnull) != 0);
        char after[65] = "";
        CHECK(file_sha256("/etc/passwd", after, sizeof(after)) == 0);
        CHECK(strcmp(before, after) == 0); /* 真实 /etc/passwd 未被触碰 */
        spath_release(bd);
    }
    /* 有 --yes 时普通（非敏感）还原仍正常；随后复位。 */
    {
        char *target = spath("h2p-victim.txt");
        char *bd = make_backup_dir("h2p-backup");
        wfile(target, "ORIGINAL\n");
        make_crafted_backup(bd, target, "ORIGINAL\n", NULL);
        wfile(target, "TAMPERED\n");
        txn_undo_set_yes(1);
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
        free(c);
        txn_undo_set_yes(0);
        spath_release(target);
        spath_release(bd);
    }
}

/* ---- H2：manifest 无记录 fallback 默认关闭，opt-in 才开 ---- */

static void test_h2_unregistered_fallback(void)
{
    char *t1 = spath("h2q-t1.txt");
    char *t2 = spath("h2q-t2.txt");
    char *bd = make_backup_dir("h2q-backup");
    wfile(t1, "ONE\n");
    wfile(t2, "TWO\n");
    /* manifest 只登记 t1；t2 的镜像手工放进去。 */
    make_crafted_backup(bd, t1, "ONE\n", NULL);
    {
        char *mirror = str_fmt("%s%s", bd, t2);
        wfile(mirror, "TWO\n");
        chmod(mirror, 0600);
        free(mirror);
    }
    wfile(t1, "ONE-CHANGED\n");
    wfile(t2, "TWO-CHANGED\n");
    txn_undo_set_allow_unregistered(0);
    char *paths[1] = { t2 };
    CHECK(txn_undo(bd, paths, 1, g_devnull) != 0);
    char *c = rfile(t2);
    CHECK(c && strcmp(c, "TWO-CHANGED\n") == 0);
    free(c);
    /* opt-in 后按镜像还原。 */
    txn_undo_set_allow_unregistered(1);
    CHECK(txn_undo(bd, paths, 1, g_devnull) == 0);
    c = rfile(t2);
    CHECK(c && strcmp(c, "TWO\n") == 0);
    free(c);
    txn_undo_set_allow_unregistered(0);
    spath_release(t1);
    spath_release(t2);
    spath_release(bd);
}

/* ---- H2：真实 txn 写出的 v2 备份可被 undo 读回（写+读闭环） ---- */

static void test_h2_real_txn_roundtrip(void)
{
    char *f = spath("h2r.conf");
    char *nf = spath("h2r-new.txt");
    char *bd = spath("h2r-backup");
    wfile(f, "KEY orig\n");
    FILE *log = fopen("/dev/null", "w");
    CHECK(log != NULL);
    struct txn_round *rd = txn_round_begin(bd, log);
    CHECK(rd != NULL);
    struct txn *t = txn_new(rd, "item", 0);
    CHECK(t != NULL);
    CHECK(txn_queue_fs_set(t, f, "KEY", "KEY changed") == 0);
    CHECK(txn_queue_fs_write(t, nf, "created by fix\n") == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
    fclose(log);
    /* 写出的 manifest 须是 v2 首行，且摘要文件存在且与 sha256sum 一致。 */
    char *man = str_fmt("%s/.manifest", bd);
    char *mc = rfile(man);
    CHECK(mc && strncmp(mc, "V\t2\n", 4) == 0);
    CHECK(mc && strstr(mc, f) != NULL);
    CHECK(mc && strstr(mc, nf) != NULL);
    free(mc);
    char dhex_file[65] = "", dhex_real[65] = "";
    {
        char *dp = str_fmt("%s/.manifest.sha256", bd);
        char *dc = rfile(dp);
        CHECK(dc != NULL);
        if (dc) {
            size_t n = 0;
            while (dc[n] && dc[n] != '\n' && dc[n] != '\r') n++;
            CHECK(n == 64);
            memcpy(dhex_file, dc, 64);
            dhex_file[64] = '\0';
            free(dc);
        }
        free(dp);
    }
    CHECK(file_sha256(man, dhex_real, sizeof(dhex_real)) == 0);
    CHECK(strcmp(dhex_file, dhex_real) == 0);
    free(man);
    /* undo 整轮：修改还原 + 新建删除。 */
    CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
    char *c = rfile(f);
    CHECK(c && strcmp(c, "KEY orig\n") == 0);
    free(c);
    CHECK(access(nf, F_OK) != 0);
    spath_release(f);
    spath_release(nf);
    spath_release(bd);
}

/* ---- M1：快照复制竞态（确定性） ---- */

static void test_m1_copy_race(void)
{
    /* SHA-256 已知向量：copy 的同时校验实现本身（"abc" 的摘要）。 */
    {
        char *f = spath("m1a.txt");
        char *dst = spath("m1a-dst.txt");
        wfile(f, "abc");
        struct stat st;
        CHECK(lstat(f, &st) == 0);
        char sha[65] = "";
        CHECK(txn_test_copy_checked(f, dst, &st, sha) == 0);
        CHECK(strcmp(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
        char *c = rfile(dst);
        CHECK(c && strcmp(c, "abc") == 0);
        free(c);
        spath_release(f);
        spath_release(dst);
    }
#ifndef _WIN32
    /* lstat 是普通文件、打开前被换成 symlink → 失败，且 secret 未被复制。 */
    {
        char *victim = spath("m1b-victim.txt");
        char *secret = spath("m1b-secret.txt");
        char *dst = spath("m1b-dst.txt");
        wfile(victim, "GOOD\n");
        wfile(secret, "SECRET\n");
        struct stat st;
        CHECK(lstat(victim, &st) == 0);
        CHECK(unlink(victim) == 0);
        CHECK(symlink(secret, victim) == 0);
        char sha[65] = "";
        CHECK(txn_test_copy_checked(victim, dst, &st, sha) != 0);
        CHECK(access(dst, F_OK) != 0);
        /* 即使用新的 expect（lstat 看到的是 symlink）也失败。 */
        struct stat st2;
        CHECK(lstat(victim, &st2) == 0);
        CHECK(txn_test_copy_checked(victim, dst, &st2, sha) != 0);
        CHECK(access(dst, F_OK) != 0);
        spath_release(victim);
        spath_release(secret);
        spath_release(dst);
    }
    /* lstat 是普通文件、打开前被换成 hardlink（同内容不同 inode）→ 失败。 */
    {
        char *victim = spath("m1c-victim.txt");
        char *other = spath("m1c-other.txt");
        char *dst = spath("m1c-dst.txt");
        wfile(victim, "AAA\n");
        wfile(other, "BBB\n");
        struct stat st;
        CHECK(lstat(victim, &st) == 0);
        CHECK(unlink(victim) == 0);
        CHECK(link(other, victim) == 0);
        char sha[65] = "";
        CHECK(txn_test_copy_checked(victim, dst, &st, sha) != 0);
        CHECK(access(dst, F_OK) != 0);
        spath_release(victim);
        spath_release(other);
        spath_release(dst);
    }
    /* 未被篡改的普通文件：新 expect 下复制成功。 */
    {
        char *f = spath("m1d.txt");
        char *dst = spath("m1d-dst.txt");
        wfile(f, "STABLE\n");
        struct stat st;
        CHECK(lstat(f, &st) == 0);
        char sha[65] = "";
        CHECK(txn_test_copy_checked(f, dst, &st, sha) == 0);
        char *c = rfile(dst);
        CHECK(c && strcmp(c, "STABLE\n") == 0);
        free(c);
        spath_release(f);
        spath_release(dst);
    }
#endif
}

#ifndef _WIN32
/* M1：中间路径 openat 校验（确定性）：经符号链接目录的路径复制必须失败，
 * 直达路径复制成功。旧实现（plain open 跟随）会在此成功——这是 openat
 * 走法的负向对照靶子（对照 A）。注意：lstat 本身会跟随中间链接看到普通
 * 文件，故该用例隔离出 openat 一层，不被 lstat 门掩盖。 */
static void test_m1_copy_openat(void)
{
    char *real = spath("m1g-real");
    CHECK(mkdir_p(real, 0755) == 0);
    char *f = str_fmt("%s/file.txt", real);
    wfile(f, "GOOD\n");
    char *linkdir = spath("m1g-link");
    CHECK(symlink(real, linkdir) == 0);
    char *via_link = str_fmt("%s/file.txt", linkdir);
    char *dst = spath("m1g-dst.txt");
    char sha[65] = "";
    CHECK(txn_test_copy_checked(via_link, dst, NULL, sha) != 0);
    CHECK(access(dst, F_OK) != 0);
    /* 对照：直达同一文件复制成功。 */
    char *dst2 = spath("m1g-dst2.txt");
    CHECK(txn_test_copy_checked(f, dst2, NULL, sha) == 0);
    char *c = rfile(dst2);
    CHECK(c && strcmp(c, "GOOD\n") == 0);
    free(c);
    /* expect 比对分支（确定性）：lstat 后文件变大，旧 expect 即失效。 */
    struct stat st;
    CHECK(lstat(f, &st) == 0);
    wfile(f, "GOOD\nMORE\n");
    char *dst3 = spath("m1g-dst3.txt");
    CHECK(txn_test_copy_checked(f, dst3, &st, sha) != 0);
    CHECK(access(dst3, F_OK) != 0);
    spath_release(real);
    free(f);
    spath_release(linkdir);
    free(via_link);
    spath_release(dst);
    spath_release(dst2);
    spath_release(dst3);
}
#endif

#ifndef _WIN32
/* M1：并发替换竞态（4 个子进程持续切换 symlink/普通文件，父进程持续
 * 快照复制；断言：任何一次成功复制的内容都只能是 GOOD，绝不可能是
 * SECRET；不统计成功次数——成功 0 次也是合法的）。
 * 判定力说明：窗口是“lstat→open 之间约 100ns”；4 个切换进程把交换
 * 事件周期压到约 4us，父进程做 2000 次复制尝试，期望命中窗口数十次——
 * 若复制改回跟随 open/无 fstat 比对（负向对照），必有复制读到 SECRET
 * 而变红；修复后则一次 SECRET 也读不到。单靠“调用前已换好”的确定性
 * 用例只能覆盖 lstat 门，不能覆盖这个窗口，故保留本 soak 测试。 */
static void test_m1_copy_race_concurrent(void)
{
    char *good = spath("m1e-good.txt");
    char *secret = spath("m1e-secret.txt");
    char *victim = spath("m1e-victim.txt");
    wfile(good, "GOOD\n");
    wfile(secret, "SECRET\n");
    wfile(victim, "GOOD\n");
    char goodsha[65] = "";
    CHECK(file_sha256(good, goodsha, sizeof(goodsha)) == 0);
    pid_t kids[4];
    int nkids = 0;
    for (int k = 0; k < 4; k++) {
        pid_t pid = fork();
        if (pid == 0) {
            /* 普通文件侧用“写临时文件 + rename 原子替换”：victim 在任意时刻
             * 要么是完整 GOOD 文件、要么是 symlink、要么不存在，绝不出现
             * “fopen 后尚未写入的空文件”中间态。 */
            char *tmp = str_fmt("%s/m1e-tmp-%ld", g_sandbox, (long)getpid());
            for (int i = 0; i < 50000; i++) {
                unlink(victim);
                if (i % 2 == 0) (void)!symlink(secret, victim);
                else {
                    FILE *fp = fopen(tmp, "w");
                    if (fp) { fputs("GOOD\n", fp); fclose(fp); }
                    rename(tmp, victim);
                }
            }
            free(tmp);
            _exit(0);
        }
        if (pid < 0) break;
        kids[nkids++] = pid;
    }
    CHECK(nkids == 4);
    for (int i = 0; i < 2000; i++) {
        char *dst = str_fmt("%s/m1e-dst-%d", g_sandbox, i);
        char sha[65] = "";
        if (txn_test_copy_checked(victim, dst, NULL, sha) == 0) {
            CHECK(strcmp(sha, goodsha) == 0);
        }
        free(dst);
    }
    for (int k = 0; k < nkids; k++) {
        int status = 0;
        CHECK(waitpid(kids[k], &status, 0) == kids[k]);
    }
    /* 落盘的每个副本内容都必须是 GOOD。 */
    for (int i = 0; i < 2000; i++) {
        char *dst = str_fmt("%s/m1e-dst-%d", g_sandbox, i);
        char *c = rfile(dst);
        if (c) {
            CHECK(strcmp(c, "GOOD\n") == 0);
            free(c);
        }
        free(dst);
    }
    char *c = rfile(secret);
    CHECK(c && strcmp(c, "SECRET\n") == 0);
    free(c);
    spath_release(good);
    spath_release(secret);
    spath_release(victim);
}

/* M1：父目录 openat 校验（中间分量是 symlink 即失败）。 */
static void test_m1_openat_parent(void)
{
    char *real = spath("m1f-real");
    CHECK(mkdir_p(real, 0755) == 0);
    char *linkdir = spath("m1f-link");
    CHECK(symlink(real, linkdir) == 0);
    char *okpath = str_fmt("%s/file.txt", real);
    CHECK(txn_test_open_parent_nofollow(okpath) == 0);
    char *badpath = str_fmt("%s/file.txt", linkdir);
    CHECK(txn_test_open_parent_nofollow(badpath) != 0);
    /* 根下直接文件：父目录为 /，通过。 */
    CHECK(txn_test_open_parent_nofollow("/etc/hostname") == 0);
    spath_release(real);
    spath_release(linkdir);
    free(okpath);
    free(badpath);
}
#endif

/* ---- M3：zip 相似条目名精确匹配 ---- */

static void test_m3_zip_exact(void)
{
    if (run_shell("command -v zipinfo >/dev/null 2>&1") != 0) {
        SKIP("zipinfo 不可用，zip 精确计数测试跳过");
        return;
    }
    if (run_shell("command -v python3 >/dev/null 2>&1") != 0) {
        SKIP("python3 不可用，zip 夹具无法生成，跳过");
        return;
    }
    char *zip = spath("m3.zip");
    /* 用 python zipfile 造含混淆条目的 zip：ccs-audit.conf 与
     * xccs-audit.conf、profiles/ccs-audit.conf、backup/ccs-audit.conf
     * 共存；另含重复两条的 ccs-audit.conf（旧 strstr 逻辑会把前者
     * 数成 4 条、后者数成 5 条）。 */
    char *cmd = str_fmt("python3 -c \"import warnings, zipfile; warnings.filterwarnings('ignore'); z=zipfile.ZipFile('%s','w'); "
                        "[z.writestr(n, b'x') for n in ['ccs-audit.conf','xccs-audit.conf',"
                        "'profiles/ccs-audit.conf','backup/ccs-audit.conf','ccs-audit.cp',"
                        "'ccs-audit.conf']]\"", zip);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(count_zip_entries(zip, "ccs-audit.conf") == 2);
    CHECK(count_zip_entries(zip, "xccs-audit.conf") == 1);
    CHECK(count_zip_entries(zip, "profiles/ccs-audit.conf") == 1);
    CHECK(count_zip_entries(zip, "backup/ccs-audit.conf") == 1);
    CHECK(count_zip_entries(zip, "ccs-audit.cp") == 1);
    CHECK(count_zip_entries(zip, "no-such.conf") == 0);
    CHECK(count_zip_entries(zip, "ccs-audit.con") == 0);
    CHECK(count_zip_entries(zip, "ccs-audit.conf ") == 0);
    CHECK(count_zip_entries(zip, "profiles/ccs-audit.con") == 0);
    /* 不存在的 zip / 非 zip 文件：fail-closed 返回 -1。 */
    CHECK(count_zip_entries(spath("m3-nope.zip"), "ccs-audit.conf") == -1);
    char *notzip = spath("m3-notzip.txt");
    wfile(notzip, "not a zip\n");
    CHECK(count_zip_entries(notzip, "ccs-audit.conf") == -1);
    CHECK(count_zip_entries(NULL, "ccs-audit.conf") == -1);
    CHECK(count_zip_entries(zip, NULL) == -1);
    spath_release(zip);
    spath_release(notzip);
}

int fix20251205_high2_selftest_failures(void) { return g_fail; }
int fix20251205_high2_selftest_skips(void) { return g_skip; }

void run_fix20251205_high2_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205-high2-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205_high2: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) {
        fprintf(stderr, "selftest_fix20251205_high2: cannot open /dev/null\n");
        g_fail++;
        return;
    }
    if (run_shell("command -v sha256sum >/dev/null 2>&1") != 0) {
        SKIP("sha256sum 不可用，High-2/Medium-1 组跳过（仅 denylist 判定与 zip 组可跑）");
        test_h2_denylist_predicate();
        test_m3_zip_exact();
        goto done;
    }
    test_h2_valid_backup();
    test_h2_tampered_backup();
#ifndef _WIN32
    test_h2_backup_dir_trust();
#endif
    test_h2_old_manifest();
    test_h2_n_and_link_entries();
    test_h2_denylist_predicate();
    test_h2_denylist();
    test_h2_unregistered_fallback();
    test_h2_real_txn_roundtrip();
    test_m1_copy_race();
#ifndef _WIN32
    test_m1_copy_openat();
    test_m1_copy_race_concurrent();
    test_m1_openat_parent();
#endif
    test_m3_zip_exact();
done:
    /* 复位全局 undo 选项：不污染同一进程内后续自检组。 */
    txn_undo_set_yes(0);
    txn_undo_set_allow_unregistered(0);
    printf("selftest_fix20251205_high2: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    fclose(g_devnull);
    g_devnull = NULL;
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205_high2: 清理沙箱失败：%s\n", g_sandbox);
}
