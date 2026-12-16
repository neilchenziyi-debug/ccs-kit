/* selftest_fix20261210k_a2a3.c — deep8 A2 + A3（Debian 软件源判定与修复）回归自检
 *（审查报告 docs/review-v3-deep8-2026-12-10.md §一 A2/A3，分片 B）。
 *
 * A2（高·实测）：停用的 deb822 安全源仍报 PASS。解析器只保留 URIs/Suites/
 * Types，不读 Enabled 字段，停用段的套件仍计入有效源。修复：按 deb822
 * 启用状态筛选整段（缺省启用；Enabled: no/false/0 整段跳过），再计算
 * 二进制包源可用性；停用的官方安全源段按 .list 注释行同款记 WARN
 * “官方安全源被注释禁用”，不自动恢复。
 * A3（高·实测）：修复会禁用合法第三方仓库。供应商源用自有 stable 套件，
 * 扫描既报“软件源代号不符”又报“用户自定义镜像已保留（不修改）”，dry-run
 * 却排入 FS_COMMENT。修复：把“Debian 发行版源”与“独立供应商仓库”分开——
 * 只有能 positively 认定为 Debian 发行版源的条目（URI 属 debian.org，或
 * 任一套件是已知 Debian 代号/代号派生套件）才判错代号并修；未明确归类
 * 的仓库只提示（记为自定义镜像保留），不进修复队列。cdrom、错发行版源
 * （Ubuntu/Mint）与 debian.org 上的错代号源仍按原规则修。
 *
 * 覆盖（沙箱 /tmp mkdtemp + CCS_AUDIT_ROOT 假根，约定与
 * tests/selftest_m3_debian.c 一致，自有计数器）：
 *  A2-1 仅停用安全源段 → 缺少安全源 FAIL，无“安全源存在”PASS（修前红：
 *       旧代码报 PASS）。
 *  A2-2 停用+启用 → 安全源 PASS；A2-3 未写 Enabled → 缺省启用 PASS。
 *  A2-4 Enabled 取值形态：No / 0 均视为停用（修前红）。
 *  A2-5 停用段的错代号/cdrom 不再判 FAIL（修前红：旧代码照常记错）。
 *  A3-1 供应商 .list（stable）→ 无代号 FAIL、整体 PASS、dry-run 0 动作
 *       且无 FS_COMMENT、真提交后文件字节不变（修前红：旧代码 1 条
 *       FS_COMMENT）。
 *  A3-2 供应商 deb822 段（stable）→ 同上，整段不被注释（修前红）。
 *  A3-3 已知错误 Debian 源（deb.debian.org + bullseye，.list）仍判 FAIL
 *       且仍能修（防矫枉过正；修前后均绿）。
 *  A3-4 已知错误 Debian 源（deb822 段）仍判 FAIL 且整段注释后复扫 PASS。
 *  A3-5 归类边界：第三方镜像 + 已知代号 bullseye 仍判错代号（Debian
 *       发行版源的积极信号）；供应商自有套件 acme-2.0 与 deb-src stable
 *       只提示不修。
 *
 * APT 对照（独立于本实现，见 shard-b/repro-a2a3.sh + repro-a2a3-apt.log，
 * apt 2.8.4，apt-get update --print-uris 离线）：仅停用段 → 0 条
 * bookworm-security URI；停用+启用 → 7 条；未写 Enabled → 7 条；供应商
 * stable 源 → apt 作为独立源读取 4 条 vendor URI。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/profile.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"

#ifdef __COSMOPOLITAN__
/* 与 tests/selftest_m3_debian.c 同款垫片：cosmocc 无 open_memstream。 */
static FILE *ccs_open_memstream(char **ptr, size_t *sizeloc)
{
    size_t cap = 1 << 18;
    char *buf = xmalloc(cap);
    memset(buf, 0, cap);
    FILE *f = fmemopen(buf, cap - 1, "w");
    if (!f) { free(buf); return NULL; }
    *ptr = buf;
    if (sizeloc) *sizeloc = cap;
    return f;
}
#define open_memstream ccs_open_memstream
#endif

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0;
static int g_cfgseq = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int fix20261210k_a2a3_selftest_failures(void) { return g_fail; }
int fix20261210k_a2a3_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }
static char *vpath(const char *abs) { return str_fmt("%s%s", g_vroot, abs); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261210k_a2a3: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void vwfile(const char *abs, const char *content)
{
    char *p = vpath(abs);
    wfile(p, content);
    free(p);
}

static void vmkdir(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    mkdir_p(p, (mode_t)mode);
    chmod(p, (mode_t)mode);
    free(p);
}

static char *vread(const char *abs)
{
    char *p = vpath(abs);
    char *c = NULL;
    if (eng_read(p, &c, NULL) != 0) c = NULL;
    free(p);
    return c;
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261210k_a2a3: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

static void reset_cfg(void)
{
    cfg_reset();
    set_cfg("[core]\n"
            "destructive = false\n"
            "quarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.debian_release_identity.expected_values.expected_release =\n"
            "checks.debian_release_identity.expected_values.expected_codename =\n"
            "checks.debian_security_sources.expected_values.security_suite =\n");
}

static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    reset_cfg();
}

static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

static int scan_status(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int s = findings_status(&f);
    findings_free(&f);
    return s;
}

static int scan_has(const struct check_item *it, const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f);
    return found;
}

static int scan_has_status(const struct check_item *it, int status, const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f);
    return found;
}

static struct txn *mk_txn3(const char *item, int dry, struct txn_round **round_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, dry);
    if (round_out) *round_out = r;
    return t;
}

static struct txn *mk_txn_log(const char *item, int dry, char **capbuf, size_t *caplen,
                              FILE **ms_out, struct txn_round **round_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bklog%d", g_bkseq++);
    char *bd = spath(bkname);
    FILE *ms = open_memstream(capbuf, caplen);
    struct txn_round *r = txn_round_begin(bd, ms);
    spath_release(bd);
    struct txn *t = txn_new(r, item, dry);
    if (ms_out) *ms_out = ms;
    if (round_out) *round_out = r;
    return t;
}

static int fix_returns(const struct check_item *it, int want)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    int rc = t ? it->fix(t) : -99;
    if (t) txn_free(t);
    txn_round_end(rd);
    return rc == want;
}

static int fix_dry_action_count(const struct check_item *it, int *rc_out)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    int rc = t ? it->fix(t) : -99;
    int n = t ? txn_action_count(t) : -1;
    if (t) txn_free(t);
    txn_round_end(rd);
    if (rc_out) *rc_out = rc;
    return n;
}

/* 真提交 fix 并返回 it->fix 的 rc（调用方自行断言 commit 结果）； */
static int real_fix(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 0, &rd);
    int rc = t ? it->fix(t) : -99;
    if (t) {
        int crc = txn_commit(t);
        CHECK(crc == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    return rc;
}

static void write_debian12(void)
{
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n"
                 "VERSION_CODENAME=bookworm\n"
                 "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n");
    vwfile("/etc/os-release", sb.buf ? sb.buf : "");
    sb_free(&sb);
    vwfile("/etc/debian_version", "12.7\n");
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}

static const char *DEB822_MAIN =
    "Types: deb\n"
    "URIs: http://deb.debian.org/debian\n"
    "Suites: bookworm bookworm-updates\n"
    "Components: main contrib\n";
static const char *DEB822_SEC =
    "Types: deb\n"
    "URIs: http://security.debian.org/debian-security\n"
    "Suites: bookworm-security\n"
    "Components: main contrib\n";
static const char *LIST_CLEAN =
    "deb http://deb.debian.org/debian bookworm main contrib non-free-firmware\n"
    "deb http://security.debian.org/debian-security bookworm-security main contrib non-free-firmware\n"
    "deb http://deb.debian.org/debian bookworm-updates main\n"; /* P2-16: Key 三仓 */

/* ================= A2：停用的 deb822 安全源 ================= */
static void test_a2_disabled_security(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL);
    if (!it) return;

    /* A2-1 仅停用：唯一安全源段 Enabled: no → 缺少安全源 FAIL，且不得报
     * “安全源存在”PASS；停用的官方安全源段记 WARN（与 .list 注释行同款）。 */
    reset_env();
    write_debian12();
    {
        struct sbuf sb;
        sb_init(&sb);
        sb_add(&sb, DEB822_MAIN);
        sb_add(&sb, "\n");
        sb_add(&sb, DEB822_SEC);
        sb_add(&sb, "Enabled: no\n");
        vwfile("/etc/apt/sources.list.d/debian.sources", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(!scan_has_status(it, F_PASS, "Debian 安全源存在"));
    CHECK(scan_has_status(it, F_WARN, "官方安全源已停用"));
    CHECK(scan_has_status(it, F_PASS, "Debian 主源存在"));

    /* A2-2 停用加一个启用：再加一段 Enabled: yes 的安全源 → PASS。 */
    reset_env();
    write_debian12();
    {
        struct sbuf sb;
        sb_init(&sb);
        sb_add(&sb, DEB822_MAIN);
        sb_add(&sb, "\n");
        sb_add(&sb, DEB822_SEC);
        sb_add(&sb, "Enabled: no\n");
        sb_add(&sb, "\n");
        sb_add(&sb, DEB822_SEC);
        sb_add(&sb, "Enabled: yes\n");
        vwfile("/etc/apt/sources.list.d/debian.sources", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_PASS, "Debian 安全源存在"));
    CHECK(!scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));

    /* A2-3 未写 Enabled：两段均无 Enabled 字段 → 缺省启用，PASS。 */
    reset_env();
    write_debian12();
    {
        struct sbuf sb;
        sb_init(&sb);
        sb_add(&sb, DEB822_MAIN);
        sb_add(&sb, "\n");
        sb_add(&sb, DEB822_SEC);
        vwfile("/etc/apt/sources.list.d/debian.sources", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_PASS, "Debian 安全源存在"));
    CHECK(!scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));

    /* A2-4 Enabled 取值形态：No（大小写）与 0 均视为停用。 */
    reset_env();
    write_debian12();
    {
        struct sbuf sb;
        sb_init(&sb);
        sb_add(&sb, DEB822_MAIN);
        sb_add(&sb, "\n");
        sb_add(&sb, DEB822_SEC);
        sb_add(&sb, "Enabled: No\n");
        vwfile("/etc/apt/sources.list.d/debian.sources", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(!scan_has_status(it, F_PASS, "Debian 安全源存在"));
    reset_env();
    write_debian12();
    {
        struct sbuf sb;
        sb_init(&sb);
        sb_add(&sb, DEB822_MAIN);
        sb_add(&sb, "\n");
        sb_add(&sb, DEB822_SEC);
        sb_add(&sb, "Enabled: 0\n");
        vwfile("/etc/apt/sources.list.d/debian.sources", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(!scan_has_status(it, F_PASS, "Debian 安全源存在"));

    /* A2-5 停用段的错代号/cdrom 不再判定：停用的 bullseye 段与 cdrom 段
     * 均不产生 FAIL（apt 根本不读它们）；主源仍在，整体不再报这些错。 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bookworm bookworm-updates\n"
           "Components: main\n"
           "\n"
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bullseye\n"
           "Components: main\n"
           "Enabled: no\n"
           "\n"
           "Types: deb\n"
           "URIs: cdrom:[Debian GNU/Linux 12 _Bookworm_]/\n"
           "Suites: bookworm\n"
           "Components: main\n"
           "Enabled: no\n");
    CHECK(!scan_has_status(it, F_FAIL, "含套件 bullseye"));
    CHECK(!scan_has_status(it, F_FAIL, "含过期 CD-ROM 条目"));
    CHECK(fix_returns(it, 0)); /* deep12 A-P1-5：缺安全源 fix 补官方行 */
}

/* ================= A3：第三方供应商源只提示、不禁用 ================= */
static void test_a3_vendor_sources(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL);
    if (!it) return;

    /* A3-1 供应商 .list（自有 stable 套件）：无代号 FAIL，整体 PASS；
     * dry-run 0 动作、无 FS_COMMENT、fix 返回 2；真提交后文件字节不变。 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", LIST_CLEAN);
    vwfile("/etc/apt/sources.list.d/vendor.list",
           "deb https://vendor.example.com/repo stable main\n");
    CHECK(!scan_has_status(it, F_FAIL, "含套件 stable"));
    CHECK(scan_has_status(it, F_PASS, "用户自定义镜像已保留"));
    CHECK(scan_has(it, "vendor.example.com"));
    CHECK(scan_status(it) == F_WARN); /* P2-38: 未归类第三方源 WARN 未校验 */
    {
        int rc = -99;
        CHECK(fix_dry_action_count(it, &rc) == 0);
        CHECK(rc == 2);
    }
    {
        struct txn_round *rd = NULL;
        char *capbuf = NULL; size_t caplen = 0;
        FILE *ms = NULL;
        struct txn *t = mk_txn_log(it->id, 1, &capbuf, &caplen, &ms, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
        fclose(ms);
        CHECK(capbuf && !strstr(capbuf, "FS_COMMENT"));
        CHECK(capbuf && !strstr(capbuf, "vendor.list"));
        free(capbuf);
    }
    {
        char *before = vread("/etc/apt/sources.list.d/vendor.list");
        char *before_main = vread("/etc/apt/sources.list");
        CHECK(real_fix(it) == 2);
        char *after = vread("/etc/apt/sources.list.d/vendor.list");
        char *after_main = vread("/etc/apt/sources.list");
        CHECK(before && after && strcmp(before, after) == 0);
        CHECK(before_main && after_main && strcmp(before_main, after_main) == 0);
        free(before); free(after); free(before_main); free(after_main);
    }

    /* A3-2 供应商 deb822 段（自有 stable 套件）：同上，整段不被注释。 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", LIST_CLEAN);
    vwfile("/etc/apt/sources.list.d/vendor.sources",
           "Types: deb\n"
           "URIs: https://vendor.example.com/repo\n"
           "Suites: stable\n"
           "Components: main\n");
    CHECK(!scan_has_status(it, F_FAIL, "含套件 stable"));
    CHECK(scan_status(it) == F_WARN); /* P2-38: 未归类第三方源 WARN 未校验 */
    {
        int rc = -99;
        CHECK(fix_dry_action_count(it, &rc) == 0);
        CHECK(rc == 2);
    }
    {
        char *before = vread("/etc/apt/sources.list.d/vendor.sources");
        CHECK(real_fix(it) == 2);
        char *after = vread("/etc/apt/sources.list.d/vendor.sources");
        CHECK(before && after && strcmp(before, after) == 0);
        free(before); free(after);
    }

    /* A3-3 已知错误 Debian 源（.list，deb.debian.org + bullseye）仍判
     * FAIL 且仍能修：dry-run 排队 FS_COMMENT，真提交注释该行，复扫 PASS，
     * 好行与镜像行原样保留。 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://security.debian.org/debian-security bookworm-security main\n"
           "deb http://deb.debian.org/debian bullseye main\n"
           "deb http://deb.debian.org/debian bookworm-updates main\n"
           "deb http://mirror.example.com/debian bookworm main\n");
    CHECK(scan_has_status(it, F_FAIL, "含套件 bullseye"));
    {
        struct txn_round *rd = NULL;
        char *capbuf = NULL; size_t caplen = 0;
        FILE *ms = NULL;
        struct txn *t = mk_txn_log(it->id, 1, &capbuf, &caplen, &ms, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 0);
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
        fclose(ms);
        CHECK(capbuf && strstr(capbuf, "FS_WRITE")); /* U1 行级精确改写 */
        CHECK(capbuf && strstr(capbuf, "sources.list"));
        free(capbuf);
    }
    CHECK(real_fix(it) == 0);
    CHECK(scan_status(it) == F_PASS);
    {
        char *c = vread("/etc/apt/sources.list");
        CHECK(c && strstr(c, "#deb http://deb.debian.org/debian bullseye"));
        CHECK(c && strstr(c, "\ndeb http://mirror.example.com/debian bookworm main\n"));
        free(c);
    }

    /* A3-4 已知错误 Debian 源（deb822 段，deb.debian.org + bullseye）仍判
     * FAIL，整段注释后复扫 PASS，好段原样保留。 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bookworm bookworm-updates\n"
           "Components: main\n"
           "\n"
           "Types: deb\n"
           "URIs: http://security.debian.org/debian-security\n"
           "Suites: bookworm-security\n"
           "Components: main\n"
           "\n"
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bullseye\n"
           "Components: main\n");
    CHECK(scan_has_status(it, F_FAIL, "含套件 bullseye"));
    CHECK(real_fix(it) == 0);
    CHECK(scan_status(it) == F_PASS);
    {
        char *c = vread("/etc/apt/sources.list.d/debian.sources");
        CHECK(c && strstr(c, "#Types: deb\n#URIs: http://deb.debian.org/debian\n#Suites: bullseye\n#Components: main"));
        CHECK(c && strstr(c, "URIs: http://deb.debian.org/debian\nSuites: bookworm bookworm-updates\nComponents: main"));
        free(c);
    }

    /* A3-5 归类边界：
     *  (a) 第三方镜像 + 已知代号 bullseye：积极的 Debian 发行版源信号，
     *      仍判错代号 FAIL（防把过期 Debian 镜像误作供应商源放过）；
     *  (b) 供应商自有套件 acme-2.0：只提示，不判 FAIL、不进修复队列；
     *  (c) 供应商 deb-src（stable）：同 (b)。
     *  (d) 错发行版源（Ubuntu）：两项 FAIL 并存（错发行版 + 错代号，
     *      与 m3 既有断言一致），仍能修。 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", LIST_CLEAN);
    vwfile("/etc/apt/sources.list.d/extra.list",
           "deb http://mirror.example.com/debian bullseye main\n");
    CHECK(scan_has_status(it, F_FAIL, "含套件 bullseye"));
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", LIST_CLEAN);
    vwfile("/etc/apt/sources.list.d/ubuntu.list",
           "deb http://security.ubuntu.com/ubuntu jammy-security main\n");
    CHECK(scan_has_status(it, F_FAIL, "含 security.ubuntu.com"));
    CHECK(scan_has_status(it, F_FAIL, "含套件 jammy-security"));
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", LIST_CLEAN);
    vwfile("/etc/apt/sources.list.d/vendor.list",
           "deb https://vendor.example.com/repo acme-2.0 main\n"
           "deb-src https://vendor.example.com/repo stable main\n");
    CHECK(!scan_has_status(it, F_FAIL, "含套件 acme-2.0"));
    CHECK(!scan_has_status(it, F_FAIL, "含套件 stable"));
    CHECK(scan_status(it) == F_WARN); /* P2-38: 未归类第三方源 WARN 未校验 */
    {
        int rc = -99;
        CHECK(fix_dry_action_count(it, &rc) == 0);
        CHECK(rc == 2);
    }
}

void run_fix20261210k_a2a3_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20261210k-a2a3-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261210k_a2a3: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = fopen("/dev/null", "w");

    setenv("CCS_AUDIT_ROOT", "", 1);
    {
        char *vr = spath("vroot");
        snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
        spath_release(vr);
    }
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    unsetenv("CCS_AUDIT_OUT_DIR");
    unsetenv("CCS_TEST_LISTENING_PORTS_FIXTURE");

    test_a2_disabled_security();
    test_a3_vendor_sources();

    reset_cfg();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    unsetenv("CCS_TEST_LISTENING_PORTS_FIXTURE");
    /* P2-35：组沙箱必须清理（旧 runner 成功跑完也泄漏 /tmp 残留）。 */
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest: 清理沙箱失败：%s\n", g_sandbox);
    printf("selftest_fix20261210k_a2a3: PASS %d / FAIL %d\n", g_pass, g_fail);
    if (g_devnull) fclose(g_devnull);
}
