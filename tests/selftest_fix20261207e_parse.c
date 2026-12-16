/* selftest_fix20261207e_parse.c — 审查第四份 D4-P1-6 / 解析器 P2 / S2 / S3
 * 回归自检（审查报告 docs/review-v3-deep4-2026-12-06.md，分片 C：解析器 /
 * 内存安全 + fix_tier）。
 *
 * 覆盖：
 *   P1-6 fail-closed（D4-P1-6，策略改为 (a) 未声明项默认禁用）：
 *     - 出厂表覆盖断言（CI 断言）：每个注册检查 id 必须在
 *       configs/fix_tier_defaults.conf 或画像 override 中出现；出厂表
 *       声明的每个 id 必须是注册 id（无拼写错误）；
 *     - defaults 表未知 id 硬拒绝（与 override 段同口径）；
 *     - 出厂表四档求值：普通项 base 即启用，危险项按档开放。
 *   P2-01 manifest 数字字段截断（txn_undo 真实路径，手工构造备份+摘要）：
 *     mode "100000000000"、uid/gid "4294967296" 均整轮拒绝；合法值对照通过。
 *   P2-02 链接目标含控制字符 / readlink 截断（txn 快照真实路径）：
 *     目标含 \t、\n 的链接快照失败（只拒该项，manifest 不被污染）；
 *     readlink 返回 PATH_MAX-1（4095 字符目标）按失败处理，4094 字符对照通过。
 *   P2-03 INI/自定义检查文件上限（cfg_load / custom_load_file 真实路径）：
 *     >64 MiB 文件拒绝、>64 KiB 行拒绝、恰 64 MiB / 恰 64 KiB 行对照通过。
 *   P2-07 parse_int_strict 截断（profile 加载真实路径）：
 *     detect expect_exit = 4294967296 / 2147483648 拒绝加载，
 *     = 2147483647 / 0 对照通过。
 *   P2-04/05/06/08、S2、S3（checks_v1.c 内 static helper）：
 *     树内既有模式是走真实触发路径；但审查报告明确写明这几处“目前不可
 *     触发”（调用方均传安全值），真实路径无法构造负向用例；任务要求每个
 *     guard 都有负向用例，故此处破例直接包含实现文件做单元测试——仅本
 *     文件内可见的副本；三个非 static 符号改名避免链接冲突。
 *     未覆盖（诚实记录）：P2-09 的 wb_reserve 溢出守卫需 EiB 级分配才
 *     可达，只做正向增长对照；ccs_getline 是 _WIN32 专属代码，本机
 *     Linux 无法编译执行；P2-03 的 ferror 分支无确定性触发手段。
 *
 * 约定与 tests/selftest_fix20261206d_json.c 一致：mkdtemp 沙箱 + 自有
 * 计数器；全部文件操作只发生在沙箱内，不碰仓库根与 /etc（S2/S3 的
 * fake /etc 经 CCS_AUDIT_ROOT 映射到沙箱内）。Linux-only 组。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/engine/winutil.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/core/fix_tier.h"
#include "../src/core/profile.h"
#include "../src/custom.h"

/* D4-P2-04/05/06/08、S2、S3 直测：见文件头说明。改名的非 static
 * 符号：ccs_test_run_cap（checks.h 声明）、linux_v1_checks 表、
 * linux_v1_checks_count、ccs_apt_conf_danger_present（deep19 A
 * P1-7 起非 static，checks.h 声明）。 */
#define ccs_test_run_cap ccs_test_run_cap__e_parse_test
#define linux_v1_checks linux_v1_checks__e_parse_test
#define linux_v1_checks_count linux_v1_checks_count__e_parse_test
#define ccs_apt_conf_danger_present ccs_apt_conf_danger_present__e_parse_test
#define ccs_sshd_akf_bad ccs_sshd_akf_bad__e_parse_test
#include "../src/vendor/linux/checks_v1.c"
#undef ccs_test_run_cap
#undef linux_v1_checks
#undef linux_v1_checks_count
#undef ccs_apt_conf_danger_present
#undef ccs_sshd_akf_bad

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
    if (!f) { fprintf(stderr, "selftest_fix20261207e_parse: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 写 total 字节、每行 linelen 字节（末字节 '\n'）的 '#' 注释行；
 * total 不是 linelen 倍数时末行补 '#'（无换行）。用于 P2-03 的
 * 文件大小上限测试：行长始终远小于上限，只测大小。 */
static void wfile_lines(const char *path, size_t total, size_t linelen)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261207e_parse: cannot write %s\n", path); exit(1); }
    char *line = xmalloc(linelen);
    memset(line, '#', linelen);
    line[linelen - 1] = '\n';
    size_t left = total;
    while (left >= linelen) {
        if (fwrite(line, 1, linelen, f) != linelen) { fclose(f); exit(1); }
        left -= linelen;
    }
    if (left > 0) {
        if (fwrite(line, 1, left, f) != left) { fclose(f); exit(1); }
    }
    free(line);
    fclose(f);
    chmod(path, 0644);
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

/* ---- 小集合：去重字符串表（P1-6 覆盖断言用） ---- */
struct strset { char **v; int n, cap; };
static void strset_add(struct strset *s, const char *str)
{
    int i;
    for (i = 0; i < s->n; i++) if (strcmp(s->v[i], str) == 0) return;
    if (s->n == s->cap) {
        s->cap = s->cap ? s->cap * 2 : 32;
        s->v = xrealloc(s->v, (size_t)s->cap * sizeof(char *));
    }
    s->v[s->n++] = xstrdup(str);
}
static int strset_has(struct strset *s, const char *str)
{
    int i;
    for (i = 0; i < s->n; i++) if (strcmp(s->v[i], str) == 0) return 1;
    return 0;
}
static void strset_free(struct strset *s)
{
    int i;
    for (i = 0; i < s->n; i++) free(s->v[i]);
    free(s->v);
    s->v = NULL; s->n = s->cap = 0;
}

/* ---- fix_tier 沙箱求值（同 tests/selftest_m1_fixtier.c） ---- */
static int load_and_eval(const char *content)
{
    char *p = spath("t.conf");
    int rc;
    wfile(p, content);
    cfg_reset();
    rc = cfg_load(p);
    spath_release(p);
    if (rc != 0) return -2;
    return fix_tier_evaluate();
}

#define INCLUDES_DEFAULT \
    "[fix_tier_defaults.base]\nincludes = none\n\n" \
    "[fix_tier_defaults.cp-core]\nincludes = base\n\n" \
    "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n\n" \
    "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"

/* ---- txn 沙箱（同 tests/selftest.c 的 mk_txn/end_txn） ---- */
static struct txn *mk_txn(const char *bkname, const char *item, struct txn_round **round_out)
{
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 0);
    if (round_out) *round_out = r;
    return t;
}

static void end_txn(struct txn *t, struct txn_round *r)
{
    txn_free(t);
    txn_round_end(r);
}

/* ================= P1-6：fix_tier fail-closed ================= */

/* CI 断言：每个注册检查 id 必须在 fix_tier_defaults.conf 或画像
 * override 中出现；出厂表声明的每个 id 必须是注册 id（无拼写错误）。
 * 仅在仓库根目录运行（出厂模板存在时）；否则 SKIP。 */
static void test_p16_factory_coverage(void)
{
    struct strset reg = {0}, decl = {0}, ovr = {0};
    static const char *const plats[3] = { "linux", "windows", "bsd" };
    int p, i, t;
    if (!eng_exists("configs/fix_tier_defaults.conf") || !eng_exists("configs/profiles")) {
        SKIP("no factory tree (not repo root)");
        return;
    }
    /* 注册 id 全集（三表并集）。 */
    for (p = 0; p < 3; p++) {
        int n = 0;
        const struct check_item *tab = registry_platform_all(plats[p], &n);
        for (i = 0; i < n; i++) strset_add(&reg, tab[i].id);
    }
    CHECK(reg.n >= 180); /* 189（118 linux + 61 windows + 10 bsd）；只断下限防漂移 */
    /* 出厂表声明 id：读四档段的 checks.<id>.fix_enabled 键。 */
    cfg_reset();
    CHECK(cfg_load("configs/fix_tier_defaults.conf") == 0);
    for (t = 0; t < 4; t++) {
        static const char *const tiers[4] = { "base", "cp-core", "cp-aggressive", "full" };
        char sec[64];
        char **keys = NULL;
        int nk = 0, k;
        snprintf(sec, sizeof(sec), "fix_tier_defaults.%s", tiers[t]);
        keys = cfg_list_keys(sec, &nk);
        if (!keys) continue;
        for (k = 0; k < nk; k++) {
            const char *key = keys[k];
            static const char prefix[] = "checks.";
            static const char suffix[] = ".fix_enabled";
            size_t kl = strlen(key), pl = sizeof(prefix) - 1, sl = sizeof(suffix) - 1;
            if (kl > pl + sl && strncmp(key, prefix, pl) == 0 &&
                strcmp(key + kl - sl, suffix) == 0) {
                char idbuf[128];
                size_t mid = kl - pl - sl;
                if (mid < sizeof(idbuf)) {
                    memcpy(idbuf, key + pl, mid);
                    idbuf[mid] = '\0';
                    strset_add(&decl, idbuf);
                }
            }
        }
        cfg_free_list(keys, nk);
    }
    /* 画像 override id：扫描 configs/profiles/ 下的 .conf 文件中形如
     * checks.<id>.fix_tier_override = ... 的点键（写在
     * [profiles.<name>] 段内，如 cp-debian 的 persistence_cron）。 */
    {
        DIR *d = opendir("configs/profiles");
        CHECK(d != NULL);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                const char *name = de->d_name;
                size_t nl = strlen(name);
                char *path, *content, *cur, *eol;
                if (nl < 6 || strcmp(name + nl - 5, ".conf") != 0) continue;
                path = str_fmt("configs/profiles/%s", name);
                content = rfile(path);
                free(path);
                if (!content) continue;
                cur = content;
                while (*cur) {
                    eol = strchr(cur, '\n');
                    size_t ll = eol ? (size_t)(eol - cur) : strlen(cur);
                    char *line = xstrndup(cur, ll);
                    char *x = trim(line);
                    if (strncmp(x, "checks.", 7) == 0) {
                        const char *dot = strstr(x + 7, ".fix_tier_override");
                        if (dot) {
                            size_t mid = (size_t)(dot - (x + 7));
                            char idbuf[128];
                            if (mid > 0 && mid < sizeof(idbuf)) {
                                memcpy(idbuf, x + 7, mid);
                                idbuf[mid] = '\0';
                                strset_add(&ovr, idbuf);
                            }
                        }
                    }
                    free(line);
                    cur = eol ? eol + 1 : cur + ll;
                }
                free(content);
            }
            closedir(d);
        }
    }
    /* 每个注册 id 必须在 defaults 表或画像 override 中出现。 */
    for (i = 0; i < reg.n; i++) {
        int covered = strset_has(&decl, reg.v[i]) || strset_has(&ovr, reg.v[i]);
        if (!covered)
            fprintf(stderr, "selftest_fix20261207e_parse: 注册 id \"%s\" 未在出厂表/画像 override 中声明\n", reg.v[i]);
        CHECK(covered);
    }
    /* 出厂表声明的每个 id 必须是注册 id（拼写错误即失败）。 */
    for (i = 0; i < decl.n; i++) CHECK(strset_has(&reg, decl.v[i]));
    strset_free(&reg);
    strset_free(&decl);
    strset_free(&ovr);
    cfg_reset();
}

/* defaults 表未知 id 硬拒绝（与 override 段同口径）。 */
static void test_p16_unknown_defaults_rejected(void)
{
    const char *cfg =
        "[core]\nfix_tier = base\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n\n"
        "[fix_tier_defaults.full]\nincludes = cp-aggressive\n"
        "checks.no_such_check_xyz.fix_enabled = 1\n";
    CHECK(load_and_eval(cfg) == -1);
    /* 对照：同表无未知 id 时求值成功。 */
    cfg = "[core]\nfix_tier = base\n\n" INCLUDES_DEFAULT
        "[fix_tier_defaults.base]\nincludes = none\n"
        "checks.users.fix_enabled = 1\n";
    CHECK(load_and_eval(cfg) == 0);
    CHECK(fix_tier_check_enabled("users") == 1);
}

/* 出厂表四档求值（仓库根目录运行；否则 SKIP）。 */
static void test_p16_factory_four_tiers(void)
{
    static const char *const tiers[4] = { "base", "cp-core", "cp-aggressive", "full" };
    static const int apparmor_want[4] = { 0, 0, 0, 1 };
    int t;
    const char *path = getenv("CCS_AUDIT_FIX_TIER_DEFAULTS");
    if (!path || !*path) path = "configs/fix_tier_defaults.conf";
    if (!eng_exists(path)) {
        SKIP("no factory table (not repo root)");
        return;
    }
    for (t = 0; t < 4; t++) {
        cfg_reset();
        CHECK(cfg_load(path) == 0);
        cfg_set_sourced("core", "fix_tier", tiers[t], CFG_SRC_CLI);
        CHECK(fix_tier_evaluate() == 0);
        CHECK(fix_tier_check_enabled("users") == 1);
        CHECK(fix_tier_check_enabled("sshd") == 1);
        CHECK(fix_tier_check_enabled("apparmor_status") == apparmor_want[t]);
        CHECK(fix_tier_check_enabled("persistence_cron") == 0);
        CHECK(fix_tier_check_enabled("services_strict") == (t >= 2 ? 1 : 0));
    }
    cfg_reset();
}

/* ================= P2-01：manifest 数字字段截断 ================= */

/* 手工构造 v2 备份（同 tests/selftest_fix20251205_high2.c 的
 * make_crafted_backup）：镜像 + .manifest + .manifest.sha256 摘要。
 * S 行数字字段由调用方指定（mode/uid/gid 均为十进制/八进制字符串）。 */
static void make_backup_s(const char *bd, const char *target, const char *orig,
                          const char *mode, const char *uid, const char *gid)
{
    char *mirror = str_fmt("%s%s", bd, target);
    wfile(mirror, orig);
    chmod(mirror, 0600);
    {
        char sha[65];
        CHECK(file_sha256(mirror, sha, sizeof(sha)) == 0);
        char *man = str_fmt("%s/.manifest", bd);
        FILE *f = fopen(man, "w");
        if (!f) { fprintf(stderr, "make_backup_s: cannot write manifest\n"); exit(1); }
        fprintf(f, "V\t2\n");
        fprintf(f, "S\t%s\t%s\t%s\t%s\t%s\n", mode, uid, gid, sha, target);
        fclose(f);
        chmod(man, 0600);
        {
            char dhex[65];
            CHECK(file_sha256(man, dhex, sizeof(dhex)) == 0);
            char *dp = str_fmt("%s/.manifest.sha256", bd);
            FILE *df = fopen(dp, "w");
            if (!df) { fprintf(stderr, "make_backup_s: cannot write digest\n"); exit(1); }
            fprintf(df, "%s\n", dhex);
            fclose(df);
            chmod(dp, 0600);
            free(dp);
        }
        free(man);
    }
    free(mirror);
    chmod(bd, 0700);
}

static void test_p201_manifest_numbers(void)
{
    char *target = spath("p201-victim.txt");
    char uidbuf[32], gidbuf[32];
    snprintf(uidbuf, sizeof(uidbuf), "%u", (unsigned)geteuid());
    snprintf(gidbuf, sizeof(gidbuf), "%u", (unsigned)getegid());
    /* 对照：合法值整轮 undo 成功。 */
    {
        char *bd = spath("p201-ok");
        mkdir_p(bd, 0700);
        wfile(target, "ORIGINAL\n");
        make_backup_s(bd, target, "ORIGINAL\n", "644", uidbuf, gidbuf);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
        free(c);
        spath_release(bd);
    }
    /* mode 八进制 "100000000000"：旧代码 strtoul 截断后 mode=0、绕过
     * mode > 07777 检查；新代码整轮拒绝，目标不动。 */
    {
        char *bd = spath("p201-mode");
        mkdir_p(bd, 0700);
        wfile(target, "ORIGINAL\n");
        make_backup_s(bd, target, "ORIGINAL\n", "100000000000", uidbuf, gidbuf);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(bd);
    }
    /* uid "4294967296"（2^32）：旧代码截断后 uid=0；新代码整轮拒绝。 */
    {
        char *bd = spath("p201-uid");
        mkdir_p(bd, 0700);
        wfile(target, "ORIGINAL\n");
        make_backup_s(bd, target, "ORIGINAL\n", "644", "4294967296", gidbuf);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(bd);
    }
    /* gid "4294967296"：同理。 */
    {
        char *bd = spath("p201-gid");
        mkdir_p(bd, 0700);
        wfile(target, "ORIGINAL\n");
        make_backup_s(bd, target, "ORIGINAL\n", "644", uidbuf, "4294967296");
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(bd);
    }
    /* mode "10000"（八进制 4096 > 07777）：新旧代码均拒绝（回归）。 */
    {
        char *bd = spath("p201-mode2");
        mkdir_p(bd, 0700);
        wfile(target, "ORIGINAL\n");
        make_backup_s(bd, target, "ORIGINAL\n", "10000", uidbuf, gidbuf);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) != 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "TAMPERED\n") == 0);
        free(c);
        spath_release(bd);
    }
    /* mode "7777"（上限合法值）：对照通过。 */
    {
        char *bd = spath("p201-mode3");
        mkdir_p(bd, 0700);
        wfile(target, "ORIGINAL\n");
        make_backup_s(bd, target, "ORIGINAL\n", "7777", uidbuf, gidbuf);
        wfile(target, "TAMPERED\n");
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        char *c = rfile(target);
        CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
        free(c);
        spath_release(bd);
    }
    spath_release(target);
}

/* ================= P2-02：链接目标控制字符 / readlink 截断 ================= */

/* 构造恰好 total_len 字符的已存在绝对目标路径（末段为文件），返回 malloc'd 路径。 */
static char *make_long_target(int total_len)
{
    char *base = spath("deep");
    mkdir_p(base, 0755);
    while ((int)strlen(base) + 251 + 2 <= total_len) {
        char seg[251];
        memset(seg, 'a', 250);
        seg[250] = '\0';
        char *nb = str_fmt("%s/%s", base, seg);
        mkdir(nb, 0755);
        spath_release(base);
        base = nb;
    }
    {
        int rem = total_len - (int)strlen(base) - 1; /* 末段文件名长度 */
        char *name, *file;
        CHECK(rem >= 1 && rem <= 255);
        name = xmalloc((size_t)rem + 1);
        memset(name, 'a', (size_t)rem);
        name[rem] = '\0';
        file = str_fmt("%s/%s", base, name);
        free(name);
        spath_release(base);
        wfile(file, "KEY orig\n");
        CHECK((int)strlen(file) == total_len);
        return file;
    }
}

static void test_p202_link_target_ctrl(void)
{
    /* 目标含 \t 的链接：快照失败 → commit 失败；manifest 不被污染。 */
    {
        char *tgt = spath("p202-real.txt");
        char *link = spath("p202-tab-link");
        struct txn_round *rd = NULL;
        struct txn *t;
        wfile(tgt, "KEY orig\n");
        unlink(link);
        CHECK(symlink("bad\ttarget", link) == 0);
        t = mk_txn("p202-tab", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) != 0);
        end_txn(t, rd);
        /* 目标文件原样（未被改写）；manifest 未被坏行污染。 */
        {
            char *c = rfile(tgt);
            CHECK(c && strcmp(c, "KEY orig\n") == 0);
            free(c);
        }
        {
            char *man = spath("p202-tab/.manifest");
            CHECK(!file_contains(man, "bad"));
            spath_release(man);
        }
        spath_release(tgt);
        spath_release(link);
    }
    /* 目标含 \n 的链接：同理。 */
    {
        char *tgt = spath("p202-real2.txt");
        char *link = spath("p202-nl-link");
        struct txn_round *rd = NULL;
        struct txn *t;
        wfile(tgt, "KEY orig\n");
        unlink(link);
        CHECK(symlink("bad\ntarget", link) == 0);
        t = mk_txn("p202-nl", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) != 0);
        end_txn(t, rd);
        {
            char *c = rfile(tgt);
            CHECK(c && strcmp(c, "KEY orig\n") == 0);
            free(c);
        }
        spath_release(tgt);
        spath_release(link);
    }
    /* 对照：正常链接快照 + 提交成功，目标被改写、链接本身保持为链接。 */
    {
        char *tgt = spath("p202-real3.txt");
        char *link = spath("p202-good-link");
        struct txn_round *rd = NULL;
        struct txn *t;
        struct stat st;
        wfile(tgt, "KEY orig\n");
        unlink(link);
        CHECK(symlink(tgt, link) == 0);
        if (ccs_test_symlink_follow_blocked(g_sandbox)) {
            /* 用户可控命名空间沙箱 + 非 root：跟随断言前提缺失，
             * 等量 SKIP（commit/内容/lstat/manifest 4 条）。 */
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            spath_release(tgt);
            spath_release(link);
        } else {
        t = mk_txn("p202-good", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) == 0);
        end_txn(t, rd);
        {
            char *c = rfile(tgt);
            CHECK(c && strcmp(c, "KEY newer\n") == 0);
            free(c);
        }
        CHECK(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
        /* manifest 含 L 行（链接项已登记）。 */
        {
            char *bd2 = spath("p202-good");
            char *man = str_fmt("%s/.manifest", bd2);
            CHECK(file_contains(man, "L\t"));
            spath_release(man);
            spath_release(bd2);
        }
        spath_release(tgt);
        spath_release(link);
        }
    }
    /* readlink 返回 PATH_MAX-1（4095 字符目标）：按失败处理。 */
    {
        char *long4094 = make_long_target(4094);
        char *tgt4095 = str_fmt("%sa", long4094); /* 4095 字符，不存在也可 */
        char *link = spath("p202-long-link");
        struct txn_round *rd = NULL;
        struct txn *t;
        CHECK((int)strlen(tgt4095) == 4095);
        unlink(link);
        CHECK(symlink(tgt4095, link) == 0);
        t = mk_txn("p202-long", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) != 0);
        end_txn(t, rd);
        free(tgt4095);
        spath_release(link);
        free(long4094);
    }
    /* 对照：4094 字符目标（恰好小于 PATH_MAX-1）快照 + 提交成功。 */
    {
        char *long4094 = make_long_target(4094);
        char *link = spath("p202-long-ok-link");
        struct txn_round *rd = NULL;
        struct txn *t;
        struct stat st;
        unlink(link);
        CHECK(symlink(long4094, link) == 0);
        if (ccs_test_symlink_follow_blocked(g_sandbox)) {
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            spath_release(link);
            free(long4094);
        } else {
        t = mk_txn("p202-long-ok", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) == 0);
        end_txn(t, rd);
        {
            char *c = rfile(long4094);
            CHECK(c && strcmp(c, "KEY newer\n") == 0);
            free(c);
        }
        CHECK(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
        spath_release(link);
        free(long4094);
        }
    }
}

/* ================= P2-03：INI / 自定义检查文件上限 ================= */

static void test_p203_ini_limits(void)
{
    /* cfg_load：超 64 MiB 文件拒绝（行长均 4096，只测大小上限）。 */
    {
        char *p = spath("p203-big.conf");
        wfile_lines(p, (size_t)CCS_CONFIG_MAX_FILE_SIZE + 1, 4096);
        CHECK(cfg_load(p) != 0);
        spath_release(p);
    }
    /* cfg_load：恰 64 MiB（全注释行）对照通过。 */
    {
        char *p = spath("p203-exact.conf");
        wfile_lines(p, (size_t)CCS_CONFIG_MAX_FILE_SIZE, 4096);
        /* 内容须为合法 INI 行：每行 "#..." 注释；最后一行无换行亦可。 */
        CHECK(cfg_load(p) == 0);
        spath_release(p);
    }
    /* cfg_load：超 64 KiB 单行拒绝。 */
    {
        char *p = spath("p203-longline.conf");
        char *line = xmalloc(70010);
        memset(line, 'x', 70000);
        line[70000] = '\0';
        char *content = str_fmt("[core]\nk = %s\n", line);
        wfile(p, content);
        CHECK(cfg_load(p) != 0);
        free(content);
        free(line);
        spath_release(p);
    }
    /* cfg_load：64 KiB 内长行对照通过（行 65005 字节 < 上限）。 */
    {
        char *p = spath("p203-okline.conf");
        char *line = xmalloc(65010);
        memset(line, 'x', 65000);
        line[65000] = '\0';
        char *content = str_fmt("[core]\nk = %s\n", line);
        wfile(p, content);
        CHECK(cfg_load(p) == 0);
        free(content);
        free(line);
        spath_release(p);
    }
    cfg_reset();
    /* custom_load_file：超 64 MiB 文件拒绝（行长均 4096，只测大小上限）。 */
    {
        char *p = spath("p203-big.custom");
        wfile_lines(p, (size_t)CCS_CONFIG_MAX_FILE_SIZE + 1, 4096);
        CHECK(custom_load_file(p) != 0);
        spath_release(p);
    }
    /* custom_load_file：恰 64 MiB 对照通过。 */
    {
        char *p = spath("p203-exact.custom");
        wfile_lines(p, (size_t)CCS_CONFIG_MAX_FILE_SIZE, 4096);
        CHECK(custom_load_file(p) == 0);
        spath_release(p);
    }
    /* custom_load_file：超 64 KiB 单行（注释行亦计）拒绝。 */
    {
        char *p = spath("p203-longline.custom");
        char *line = xmalloc(70010);
        memset(line, 'x', 70000);
        line[70000] = '\0';
        char *content = str_fmt("# %s\n", line);
        wfile(p, content);
        CHECK(custom_load_file(p) != 0);
        free(content);
        free(line);
        spath_release(p);
    }
    /* custom_load_file：64 KiB 内长行对照通过。 */
    {
        char *p = spath("p203-okline.custom");
        char *line = xmalloc(65010);
        memset(line, 'x', 65000);
        line[65000] = '\0';
        char *content = str_fmt("# %s\n", line);
        wfile(p, content);
        CHECK(custom_load_file(p) == 0);
        free(content);
        free(line);
        spath_release(p);
    }
}

/* ================= P2-07：parse_int_strict 截断 ================= */

static int e_parse_is_baked(void)
{
    struct stat st;
    return stat("/zip/ccs-audit.conf", &st) == 0;
}

/* 沙箱画像加载：expect_exit 为指定值时 profile_load_all 的返回值。 */
static int load_profile_with_expect_exit(const char *value)
{
    char *dir = spath("p207/profiles");
    char *good = spath("p207/profiles/good.conf");
    char *content = str_fmt("[profiles.good]\ninherits = none\nfix_tier = base\n"
                            "enabled_checks = users\n"
                            "detect.0.on_command = /bin/true\n"
                            "detect.0.expect_exit = %s\n", value);
    wfile(good, content);
    free(content);
    setenv("CCS_AUDIT_PROFILES_DIR", dir, 1);
    int rc = profile_load_all(NULL, "good");
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    cfg_reset();
    cfg_reset_load_audit();
    spath_release(dir);
    spath_release(good);
    return rc;
}

static void test_p207_expect_exit_range(void)
{
    if (e_parse_is_baked()) {
        /* D5-P1-9：baked 形态按设计拒绝 CCS_AUDIT_PROFILES_DIR 通道
         *（profile 日志：“baked artifact 在场时环境变量 … 不得作为出厂
         * 模板来源”），故六个值一律加载失败——此处断言“env 通道被拒”，
         * 而非原生解析行为；原生分支仍在下面覆盖数值边界。 */
        CHECK(load_profile_with_expect_exit("4294967296") != 0);
        CHECK(load_profile_with_expect_exit("2147483648") != 0);
        CHECK(load_profile_with_expect_exit("99999999999999999999") != 0);
        CHECK(load_profile_with_expect_exit("2147483647") != 0);
        CHECK(load_profile_with_expect_exit("0") != 0);
        CHECK(load_profile_with_expect_exit("abc") != 0);
        return;
    }
    /* 4294967296（2^32）：旧代码截断成 int 0、静默放行；新代码拒绝加载。 */
    CHECK(load_profile_with_expect_exit("4294967296") != 0);
    /* 2147483648（INT_MAX+1）：同样拒绝。 */
    CHECK(load_profile_with_expect_exit("2147483648") != 0);
    /* 99999999999999999999（strtol 饱和）：拒绝。 */
    CHECK(load_profile_with_expect_exit("99999999999999999999") != 0);
    /* deep11 A-P2-2：expect_exit 收窄为退出码域 0..255，
     * INT_MAX 拒绝、255 可加载。 */
    CHECK(load_profile_with_expect_exit("2147483647") != 0);
    CHECK(load_profile_with_expect_exit("255") == 0);
    CHECK(load_profile_with_expect_exit("0") == 0);
    /* 非数字仍拒绝（旧行为回归）。 */
    CHECK(load_profile_with_expect_exit("abc") != 0);
}

/* ================= P2-04/05/06/08、S2、S3（直测 static helper） ================= */

static void test_p204_replace_range(void)
{
    CHECK(replace_range(NULL, 0, 0, "x") == NULL);
    CHECK(replace_range("abc", 0, 1, NULL) == NULL);
    CHECK(replace_range("abc", 2, 1, "x") == NULL); /* b < a */
    CHECK(replace_range("abc", 0, 4, "x") == NULL); /* b > sl */
    CHECK(replace_range("abc", 3, 4, "x") == NULL); /* b > sl（a == sl） */
    {
        char *r = replace_range("abc", 1, 2, "XY");
        CHECK(r && strcmp(r, "aXYc") == 0);
        free(r);
    }
    {
        char *r = replace_range("abc", 0, 3, "");
        CHECK(r && strcmp(r, "") == 0);
        free(r);
    }
    {
        char *r = replace_range("abc", 3, 3, "Z");
        CHECK(r && strcmp(r, "abcZ") == 0);
        free(r);
    }
}

static void test_p205_json_null_guards(void)
{
    int f = -1;
    char buf[32];
    /* json_num_after：NULL 输入返回 0 且不解引用（guard 在 *found = 0
     * 之前返回，故 *found 保持原值——只断返回值，不碰 *found）。 */
    f = 99;
    CHECK(json_num_after(NULL, "k", &f) == 0 && f == 99);
    f = 99;
    CHECK(json_num_after("{\"k\":1}", NULL, &f) == 0 && f == 99);
    CHECK(json_num_after("{\"k\":1}", "k", NULL) == 0);
    /* json_bool_after：NULL 输入返回 -1（同上，*found 保持原值）。 */
    f = 99;
    CHECK(json_bool_after(NULL, "k", &f) == -1 && f == 99);
    f = 99;
    CHECK(json_bool_after("{\"k\":true}", NULL, &f) == -1 && f == 99);
    CHECK(json_bool_after("{\"k\":true}", "k", NULL) == -1);
    /* json_str_after：NULL 输入返回 0（既有 guard 回归）。 */
    CHECK(json_str_after(NULL, "k", buf, sizeof(buf)) == 0);
    CHECK(json_str_after("{\"k\":\"v\"}", NULL, buf, sizeof(buf)) == 0);
    CHECK(json_str_after("{\"k\":\"v\"}", "k", NULL, sizeof(buf)) == 0);
    CHECK(json_str_after("{\"k\":\"v\"}", "k", buf, 0) == 0);
}

static void test_p206_text_replace_empty_needle(void)
{
    char *r;
    /* 空 needle：返回原串拷贝（旧代码死循环挂起）。 */
    r = text_replace_all_dup("abcabc", "", "X");
    CHECK(r && strcmp(r, "abcabc") == 0);
    free(r);
    /* NULL needle：同上。 */
    r = text_replace_all_dup("abcabc", NULL, "X");
    CHECK(r && strcmp(r, "abcabc") == 0);
    free(r);
    /* NULL 输入：返回 NULL。 */
    CHECK(text_replace_all_dup(NULL, "a", "X") == NULL);
    /* 正常替换对照。 */
    r = text_replace_all_dup("aXbXc", "X", "YY");
    CHECK(r && strcmp(r, "aYYbYYc") == 0);
    free(r);
    r = text_replace_all_dup("aaa", "aa", "b");
    CHECK(r && strcmp(r, "ba") == 0);
    free(r);
}

static void test_p208_json_key_in_string(void)
{
    int f = 0;
    char buf[64];
    /* 键名出现在字符串值里：旧代码误读字符串内的 "key": N；新代码
     * 跳过字符串字面量，只认真正的键。 */
    const char *num_trap =
        "{\"note\": \"\\\"DefaultPopupsSetting\\\": 99\", \"DefaultPopupsSetting\": 1}";
    f = 0;
    CHECK(json_num_after(num_trap, "DefaultPopupsSetting", &f) == 1 && f == 1);
    /* 只有字符串值里出现键名、无真正的键：返回未找到。 */
    f = 0;
    CHECK(json_num_after("{\"note\": \"\\\"DefaultPopupsSetting\\\": 99\"}",
                         "DefaultPopupsSetting", &f) == 0 && f == 0);
    /* bool：同理。 */
    f = 0;
    CHECK(json_bool_after("{\"note\": \"\\\"enabled\\\": true\", \"enabled\": false}",
                          "enabled", &f) == 0 && f == 1);
    f = 0;
    CHECK(json_bool_after("{\"note\": \"\\\"enabled\\\": true\"}",
                          "enabled", &f) == -1 && f == 0);
    /* str：字符串值里的键名不被误认；真正的字符串值正常取出。 */
    memset(buf, 0, sizeof(buf));
    CHECK(json_str_after("{\"note\": \"\\\"version_min\\\": \\\"tls1\\\"\", \"version_min\": \"tls1.2\"}",
                         "version_min", buf, sizeof(buf)) == 1 &&
          strcmp(buf, "tls1.2") == 0);
    /* 正常 JSON 对照。 */
    f = 0;
    CHECK(json_num_after("{\"a\": 1, \"popups\": 2}", "popups", &f) == 2 && f == 1);
    f = 0;
    CHECK(json_bool_after("{\"credentials_enable_service\": true}",
                          "credentials_enable_service", &f) == 1 && f == 1);
    memset(buf, 0, sizeof(buf));
    CHECK(json_str_after("{\"default_directory\": \"/tmp\"}",
                         "default_directory", buf, sizeof(buf)) == 1 &&
          strcmp(buf, "/tmp") == 0);
    /* 非数字/非布尔/非字符串值：返回未找到。 */
    f = 0;
    CHECK(json_num_after("{\"k\": \"12\"}", "k", &f) == 0 && f == 0);
    f = 0;
    CHECK(json_bool_after("{\"k\": 1}", "k", &f) == -1 && f == 0);
    CHECK(json_str_after("{\"k\": 12}", "k", buf, sizeof(buf)) == 0);
}

static void test_s2_umask_range(void)
{
    /* 直接测 umask_check_file（fake 文件，不依赖 CCS_AUDIT_ROOT：
     * 本组不设该变量，RP 为恒等映射）。 */
    char *p = spath("s2-profile");
    int bu = 0, bp = 0;
    wfile(p, "umask 027\n");
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 0);
    wfile(p, "umask 077\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 0);
    /* umask 022（标准默认：组写/其他写均被屏蔽）：正常。 */
    wfile(p, "umask 022\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 0);
    /* umask 002（组写未屏蔽）：判坏。 */
    wfile(p, "umask 002\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 1);
    /* umask 000（组写/其他写均未屏蔽）：判坏。 */
    wfile(p, "umask 000\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 1);
    /* 天文数字 umask：strtol 饱和 LONG_MAX，旧代码 (v&0020)/(v&0002)
     * 恒为真判“正常”；新代码判坏。 */
    wfile(p, "umask 77777777777777777777\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 1);
    /* 不饱和但超限（八进制 7777777777 = 1073741823 > 07777）：同样判坏。 */
    wfile(p, "umask 7777777777\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 1);
    /* 上限合法值 07777：位检查通过（07777 屏蔽组/其他写）。 */
    wfile(p, "umask 07777\n");
    bu = bp = 0;
    umask_check_file(p, &bu, &bp);
    CHECK(bu == 0);
    spath_release(p);
}

static void test_s3_gr_load_gid(void)
{
    /* fake /etc/group 经 CCS_AUDIT_ROOT 映射到沙箱内。 */
    char *vroot = spath("s3-vroot");
    char *grp = str_fmt("%s/etc/group", vroot);
    char *pw = str_fmt("%s/etc/passwd", vroot);
    struct gr_list gl = {0};
    mkdir_p(vroot, 0755);
    wfile(pw, "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
              "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n");
    wfile(grp, "root:x:abc:alice\n"
               "sudo:x:27:bob\n"
               "empty:x::alice\n"
               "neg:x:-1:bob\n"
               "good:x:1000:erin\n");
    setenv("CCS_AUDIT_ROOT", vroot, 1);
    CHECK(gr_load(&gl) == 0);
    /* "abc" gid 行被跳过：root 组不存在（旧代码 gid=0 即 root 组）。 */
    CHECK(gr_find(&gl, "root") == NULL);
    /* 空 gid 与负 gid 行同样被跳过。 */
    CHECK(gr_find(&gl, "empty") == NULL);
    CHECK(gr_find(&gl, "neg") == NULL);
    /* 合法行照常加载。 */
    {
        const struct gr_ent *sudo = gr_find(&gl, "sudo");
        CHECK(sudo != NULL && sudo->gid == 27);
        CHECK(sudo != NULL && sudo->nmem == 1 && strcmp(sudo->members[0], "bob") == 0);
    }
    {
        const struct gr_ent *good = gr_find(&gl, "good");
        CHECK(good != NULL && good->gid == 1000);
        CHECK(good != NULL && good->nmem == 1 && strcmp(good->members[0], "erin") == 0);
    }
    gr_free(&gl);
    unsetenv("CCS_AUDIT_ROOT");
    free(grp);
    free(pw);
    spath_release(vroot);
}

/* ================= P2-09：倍增扩容守卫 ================= */

static void test_p209_growth_guards(void)
{
    /* sv_push：倍增增长仍正确（守卫只防溢出，不改变正常行为）。 */
    struct strvec sv = {0};
    int i;
    for (i = 0; i < 1000; i++) sv_push_dup(&sv, "x");
    CHECK(sv.n == 1000 && sv.cap >= 1000);
    CHECK(sv.v[0] && strcmp(sv.v[0], "x") == 0);
    CHECK(sv.v[999] && strcmp(sv.v[999], "x") == 0);
    sv_free(&sv);
    /* wb_reserve 经 win_build_cmdline 增长对照：100 KiB 参数可拼接。 */
    {
        char *big = xmalloc(100 * 1024 + 1);
        char *cmd;
        const char *argv[3];
        memset(big, 'a', 100 * 1024);
        big[100 * 1024] = '\0';
        argv[0] = "prog";
        argv[1] = big;
        argv[2] = NULL;
        cmd = win_build_cmdline(argv);
        /* 两参数均无空格/引号，win_quote_arg 不加引号：
         * cmd == "prog" + ' ' + big（共 4 + 1 + 100 KiB）。 */
        CHECK(cmd != NULL && strlen(cmd) == 4 + 1 + 100 * 1024);
        CHECK(cmd != NULL && strstr(cmd, big) != NULL);
        free(cmd);
        free(big);
    }
}

int fix20261207e_parse_selftest_failures(void) { return g_fail; }
int fix20261207e_parse_selftest_skips(void) { return g_skip; }

void run_fix20261207e_parse_selftests(void)
{
    char tmpl[PATH_MAX];
    if (ccs_test_sandbox_mkdtemp(tmpl, sizeof(tmpl),
                                 "ccs-selftest-e-parse") != 0) {
        fprintf(stderr, "selftest_fix20261207e_parse: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stderr;

    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("CCS_AUDIT_PROFILES_DIR");

    test_p16_factory_coverage();
    test_p16_unknown_defaults_rejected();
    test_p16_factory_four_tiers();
    test_p201_manifest_numbers();
    test_p202_link_target_ctrl();
    test_p203_ini_limits();
    test_p207_expect_exit_range();
    test_p204_replace_range();
    test_p205_json_null_guards();
    test_p206_text_replace_empty_needle();
    test_p208_json_key_in_string();
    test_s2_umask_range();
    test_s3_gr_load_gid();
    test_p209_growth_guards();

    printf("selftest_fix20261207e_parse: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    if (g_skip) printf("，%d SKIP", g_skip);
    printf("\n");
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    cfg_reset();
    rm_rf(g_sandbox);
    if (g_devnull != stderr) fclose(g_devnull);
}
