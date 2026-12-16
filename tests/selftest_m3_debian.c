/* selftest_m3_debian.c — M3-B：CP19 TR2 Debian 12 fixture 化 + Debian 6 项检查自检。
 *
 * 模式仿照 tests/selftest_m2_cp19.c（fake root + set_cfg）与
 * tests/selftest_m2_mint.c（reset_env 每用例重建身份 + cfg_reset 隔离）：
 * mkdtemp 沙箱 + CCS_AUDIT_ROOT，每项覆盖正/反/不适用三类断言。
 * 实现在 src/vendor/linux/checks_debian.c（M3-A），本文件只测不改；
 * 发现实现问题向协调员汇报，不自行改实现。
 *
 * 夹具设计：每用例 reset_env() 后写一种 OS 身份（Debian 12/13/11/未来版/
 * Ubuntu/Mint/空根）再写该项所需文件；CP19 端到端另建一个 Debian 12
 * 全量根（见 write_cp19_debian12_root，构成见该函数注释）。
 * destructive 相关断言一律 dry-run；真实提交只用于 FS 安全 fix
 * （sources/gdm3/桌面），且只写沙箱内文件，永不碰宿主。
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
/* cosmocc 4.0.2 libc 无 open_memstream（头文件未声明、链接无符号）：
 * 与 tests/selftest.c 同款垫片：用 fmemopen 固定大缓冲替代——selftest
 * 仅用它捕获 txn 日志文本，fclose 后缓冲即 NUL 结尾字符串，语义足够。 */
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

static int g_pass = 0, g_fail = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0;
static int g_cfgseq = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }
static char *vpath(const char *abs) { return str_fmt("%s%s", g_vroot, abs); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m3_debian: cannot write %s\n", path); exit(1); }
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

static void vchmod(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_m3_debian: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

/* 中性基线：cfg_reset 后重建；Debian 期望值键一律留空（= 走内置缺省）。 */
static void reset_cfg(void)
{
    cfg_reset();
    set_cfg("[core]\n"
            "destructive = false\n"
            "quarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.debian_release_identity.expected_values.expected_release =\n"
            "checks.debian_release_identity.expected_values.expected_codename =\n"
            "checks.debian_security_sources.expected_values.security_suite =\n"
            "checks.debian_desktop_session_policy.expected_values.max_idle_minutes =\n"
            "checks.debian_desktop_session_policy.expected_values.max_lock_delay_seconds =\n"
            "checks.debian_desktop_session_policy.expected_values.max_lock_timeout_minutes =\n"
            "checks.debian_apparmor_enforce.expected_values.min_enforce_ratio_pct =\n");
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

static int scan_has_fail(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == F_FAIL) found = 1;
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

/* dry-run fix + memstream 日志捕获：调用方在 end 后 fclose(*ms_out) 再读 capbuf */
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

static void real_fix_ok(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 0, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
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

/* dry-run fix 的排队动作数（0 动作断言用）。 */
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

/* ---- OS 身份夹具 ---- */
/* deep15 P0-6: usable admin fixture (fail-closed invariant) */
static void write_admin_fixture(void)
{
    vwfile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n");
    vwfile("/etc/shadow", "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL\n");
}
static void write_os_release(const char *id, const char *version_id,
                             const char *codename, const char *id_like)
{
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "NAME=\"Test Linux\"\nID=%s\n", id);
    if (version_id) sb_addf(&sb, "VERSION_ID=\"%s\"\n", version_id);
    if (codename) sb_addf(&sb, "VERSION_CODENAME=%s\n", codename);
    if (id_like) sb_addf(&sb, "ID_LIKE=\"%s\"\n", id_like);
    sb_addf(&sb, "PRETTY_NAME=\"Test %s\"\n", id);
    vwfile("/etc/os-release", sb.buf ? sb.buf : "");
    sb_free(&sb);
}

/* Debian 身份：os-release + /etc/debian_version + 空 dpkg 库
 *（pkg_installed 走宿主 dpkg-query --admindir=<fake-root>，空库 = 未装任何包）。 */
static void write_debian_identity(const char *version_id, const char *codename,
                                  const char *debver)
{
    write_os_release("debian", version_id, codename, NULL);
    if (debver) vwfile("/etc/debian_version", debver);
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}

static void write_debian12(void) { write_debian_identity("12", "bookworm", "12.7\n"); }
static void write_debian13(void) { write_debian_identity("13", "trixie", "13.0\n"); }
static void write_debian11(void) { write_debian_identity("11", "bullseye", "11.9\n"); }
/* 未知未来版：主号 15，无已知代号映射。 */
static void write_debian_future(void) { write_debian_identity("15", NULL, "15.0\n"); }
static void write_ubuntu(void)
{
    write_os_release("ubuntu", "22.04", "jammy", "debian");
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}
static void write_mint(void)
{
    write_os_release("linuxmint", "21.2", "victoria", "ubuntu debian");
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}

/* ================= 1. debian_release_identity ================= */
static void test_debian_release_identity(void)
{
    const struct check_item *it = find_item("debian_release_identity");
    CHECK(it != NULL);
    if (!it) return;

    /* 正：Debian 12.7 bookworm，在支持期内 */
    reset_env();
    write_debian12();
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Debian 12.7（bookworm），在支持期内"));
    CHECK(fix_returns(it, 2)); /* 只读，无可修复内容 */

    /* 正：Debian 13——缺省期望 12 时只 WARN 非预期版本，不 FAIL；
     * 期望值改 13 后纯 PASS。 */
    reset_env();
    write_debian13();
    CHECK(scan_has_status(it, F_WARN, "当前为 Debian 13（trixie），非模板预期版本 12"));
    CHECK(scan_has_status(it, F_PASS, "Debian 13.0（trixie），在支持期内"));
    CHECK(!scan_has_fail(it));
    CHECK(scan_status(it) == F_WARN);
    set_cfg("[profile.effective]\n"
            "checks.debian_release_identity.expected_values.expected_release = 13\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Debian 13.0（trixie），在支持期内"));
    CHECK(!scan_has(it, "非模板预期版本"));

    /* 反：Debian 11——EOL WARN + 非预期版本 WARN，不 FAIL */
    reset_env();
    write_debian11();
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "Debian 11（bullseye）已过标准支持期"));
    CHECK(scan_has_status(it, F_WARN, "当前为 Debian 11（bullseye），非模板预期版本 12"));
    CHECK(!scan_has_fail(it));

    /* 不适用：Ubuntu / Mint / 空根一律 F_UNSUPPORTED */
    reset_env();
    write_ubuntu();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "非 Debian 环境"));
    reset_env();
    write_mint();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    reset_env();
    CHECK(scan_status(it) == F_UNSUPPORTED);

    /* 未知未来版不误判：主号 15——支持状态无法判定为 PASS，不 FAIL */
    reset_env();
    write_debian_future();
    CHECK(scan_has_status(it, F_PASS, "版本支持状态无法判定"));
    CHECK(!scan_has_fail(it));

    /* 边界：有 os-release、无 debian_version 文件时仍按 VERSION_ID 识别 */
    reset_env();
    write_os_release("debian", "12", "bookworm", NULL);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Debian 12（bookworm），在支持期内"));

    /* 审查 P2：debian_version 文件存在但为空、且无 VERSION_ID 时不得
     * 判“在支持期内”PASS，须 WARN 无法确认版本。 */
    reset_env();
    write_os_release("debian", NULL, NULL, NULL);
    vwfile("/etc/debian_version", "");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "无法确认版本"));
    CHECK(!scan_has(it, "在支持期内"));

    /* 边界：代号与主号不一致时 WARN，不 FAIL */
    reset_env();
    write_debian_identity("12", "bullseye", "12.7\n");
    CHECK(scan_has_status(it, F_WARN, "VERSION_CODENAME=bullseye 与版本主号 12 的已知代号 bookworm 不一致"));
    CHECK(!scan_has_fail(it));
}

/* ================= 2. debian_security_sources ================= */
static const char *SOURCES_CLEAN =
    "deb http://deb.debian.org/debian bookworm main contrib non-free-firmware\n"
    "deb http://security.debian.org/debian-security bookworm-security main contrib non-free-firmware\n"
    "deb http://deb.debian.org/debian bookworm-updates main\n";
/* M3-A 冒烟夹具同形：cdrom + Ubuntu 源 + 错代号 + 用户自定义镜像 */
static const char *EXTRA_BAD =
    "deb cdrom:[Debian GNU/Linux 12 _Bookworm_]/ bookworm main\n"
    "deb http://security.ubuntu.com/ubuntu jammy-security main\n"
    "deb http://mirror.example.com/debian bookworm main\n"
    "deb http://deb.debian.org/debian bullseye main\n";
static const char *SOURCES_DEB822_CLEAN =
    "Types: deb\n"
    "URIs: http://deb.debian.org/debian\n"
    "Suites: bookworm bookworm-updates\n"
    "Components: main contrib\n"
    "\n"
    "Types: deb\n"
    "URIs: http://security.debian.org/debian-security\n"
    "Suites: bookworm-security\n"
    "Components: main contrib\n";
static const char *SOURCES_DEB822_BAD =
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
    "URIs: http://security.ubuntu.com/ubuntu\n"
    "Suites: jammy-security\n"
    "Components: main\n"
    "\n"
    "Types: deb\n"
    "URIs: http://deb.debian.org/debian\n"
    "Suites: bullseye\n"
    "Components: main\n";

static void test_debian_security_sources(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL);
    if (!it) return;

    /* 正：legacy sources.list 主源 + 安全源齐全 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", SOURCES_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Debian 主源存在（代号 bookworm）"));
    CHECK(scan_has_status(it, F_PASS, "Debian 安全源存在（bookworm-security，security.debian.org）"));
    CHECK(fix_returns(it, 2)); /* 无明确错误行，无动作 */

    /* 正：deb822 .sources 两 stanza（主源 + 安全源） */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources", SOURCES_DEB822_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Debian 主源存在（代号 bookworm）"));
    CHECK(scan_has_status(it, F_PASS, "Debian 安全源存在（bookworm-security，security.debian.org）"));

    /* 反：缺失安全源 → FAIL；fix 补官方源（deep12 A-P1-5） */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n");
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(fix_returns(it, 0));

    /* 反：缺失主源 → FAIL */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://security.debian.org/debian-security bookworm-security main\n");
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 主源"));

    /* 反：cdrom + Ubuntu 源 + 错代号 bullseye 三 FAIL 并存；自定义镜像只记录不修 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list", SOURCES_CLEAN);
    vwfile("/etc/apt/sources.list.d/extra.list", EXTRA_BAD);
    CHECK(scan_has_status(it, F_FAIL, "含过期 CD-ROM 条目"));
    CHECK(scan_has_status(it, F_FAIL, "含 security.ubuntu.com"));
    CHECK(scan_has_status(it, F_FAIL, "含套件 bullseye"));
    CHECK(scan_has_status(it, F_PASS, "用户自定义镜像已保留"));
    CHECK(scan_has(it, "mirror.example.com"));
    /* fix dry-run：只排队 FS_WRITE 行级精确改写（U1），日志含错误文件、不含镜像 URI */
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
        CHECK(capbuf && strstr(capbuf, "FS_WRITE"));
        CHECK(capbuf && strstr(capbuf, "extra.list"));
        CHECK(capbuf && !strstr(capbuf, "mirror.example.com"));
        free(capbuf);
    }
    /* fix 真提交：恰好注释错误行，好行与镜像行原样保留；复扫 PASS */
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    {
        char *c = vread("/etc/apt/sources.list.d/extra.list");
        CHECK(c && strstr(c, "#deb cdrom:"));
        CHECK(c && strstr(c, "#deb http://security.ubuntu.com/ubuntu"));
        CHECK(c && strstr(c, "#deb http://deb.debian.org/debian bullseye"));
        CHECK(c && strstr(c, "\ndeb http://mirror.example.com/debian bookworm main\n"));
        free(c);
        char *s = vread("/etc/apt/sources.list");
        CHECK(s && strstr(s, "deb http://security.debian.org/debian-security bookworm-security"));
        free(s);
    }

    /* 反：deb822 坏 stanza（Ubuntu URIs + 错代号 Suites）→ FAIL；fix 后复扫 PASS */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources", SOURCES_DEB822_BAD);
    CHECK(scan_has_status(it, F_FAIL, "含 security.ubuntu.com"));
    CHECK(scan_has_status(it, F_FAIL, "含套件 jammy-security"));
    CHECK(scan_has_status(it, F_FAIL, "含套件 bullseye"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    {
        char *c = vread("/etc/apt/sources.list.d/debian.sources");
        /* 坏段整段注释（审查 P0）：两段坏段的 Types/URIs/Suites/Components
         * 行全部加 '#'；好段两段原样保留；无半注释段残留（未注释的
         * URIs: 与 Suites: 行数均为 2，即仅两段好段）。 */
        CHECK(c && strstr(c, "#Types: deb\n#URIs: http://security.ubuntu.com/ubuntu\n#Suites: jammy-security\n#Components: main"));
        CHECK(c && strstr(c, "#Types: deb\n#URIs: http://deb.debian.org/debian\n#Suites: bullseye\n#Components: main"));
        CHECK(c && strstr(c, "URIs: http://deb.debian.org/debian\nSuites: bookworm bookworm-updates\nComponents: main"));
        CHECK(c && strstr(c, "URIs: http://security.debian.org/debian-security"));
        CHECK(c && !strstr(c, "\nURIs: http://security.ubuntu.com"));
        CHECK(c && !strstr(c, "\nURIs: http://deb.debian.org/debian\nSuites: bullseye"));
        if (c) {
            int uris = 0, suites = 0;
            for (const char *p = c; (p = strstr(p, "\nURIs: ")) != NULL; p++, uris++)
                ;
            for (const char *p = c; (p = strstr(p, "\nSuites: ")) != NULL; p++, suites++)
                ;
            /* 首行亦可能为 URIs:/Suites:（本夹具首段好段首行即 Types:，故
             * 仅计 "\n" 前缀行；两段好段各贡献 1 行）。 */
            CHECK(uris == 2);
            CHECK(suites == 2);
        }
        free(c);
    }

    /* 反：deb-src-only 安全段不提供二进制安全源 → 仍 FAIL 缺少安全源 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bookworm\n"
           "Components: main\n"
           "\n"
           "Types: deb-src\n"
           "URIs: http://security.debian.org/debian-security\n"
           "Suites: bookworm-security\n"
           "Components: main\n");
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(scan_has_status(it, F_PASS, "Debian 主源存在"));

    /* 反：deb822 续行（URIs 跨行）仍被识别为错误发行版源 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: http://deb.debian.org/debian\n"
           "Suites: bookworm\n"
           "Components: main\n"
           "\n"
           "Types: deb\n"
           "URIs: http://security.\n"
           " ubuntu.com/ubuntu\n"
           "Suites: bookworm-security\n"
           "Components: main\n");
    CHECK(scan_has_status(it, F_FAIL, "含 security.ubuntu.com")); /* U2 host 边界：token 为实际 host */

    /* 反：deb822 cdrom URIs → FAIL；fix 整段注释后复扫 PASS */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\n"
           "URIs: cdrom:[Debian GNU/Linux 12 _Bookworm_]/\n"
           "Suites: bookworm\n"
           "Components: main\n");
    CHECK(scan_has_status(it, F_FAIL, "含过期 CD-ROM 条目"));
    real_fix_ok(it);
    /* 坏段注释 + fix 补官方三源（deep12 A-P1-5）：复扫不再缺源、不再报 cdrom。 */
    CHECK(!scan_has_status(it, F_FAIL, "缺少 Debian 主源"));
    CHECK(!scan_has_status(it, F_FAIL, "含过期 CD-ROM 条目"));
    {
        char *c = vread("/etc/apt/sources.list.d/debian.sources");
        CHECK(c && strstr(c, "#Types: deb\n#URIs: cdrom:"));
        CHECK(c && strstr(c, "#Suites: bookworm\n#Components: main"));
        free(c);
    }

    /* 边界：无任何源文件 → WARN（不是 FAIL），apt_sources 项复核 */
    reset_env();
    write_debian12();
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "未发现 apt 源配置文件"));

    /* 边界：官方安全源被注释禁用 → WARN + 缺失 FAIL；fix 补官方源行 */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "# deb http://security.debian.org/debian-security bookworm-security main\n");
    CHECK(scan_has_status(it, F_WARN, "官方安全源被注释禁用"));
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(fix_returns(it, 0));

    /* 边界：安全源走自定义镜像提供 → PASS（经自定义镜像提供，已保留） */
    reset_env();
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://mirror.example.com/debian-security bookworm-security main\n");
    CHECK(scan_has_status(it, F_PASS, "经自定义镜像提供，已保留"));

    /* 审查 P2：机器真实代号优先——trixie 机器配 trixie-security 源时，
     * 即使 profile 期望值写着 bookworm-security / bookworm 也不得误判缺失。 */
    reset_env();
    write_debian13();
    set_cfg("[profile.effective]\n"
            "checks.debian_security_sources.expected_values.security_suite = bookworm-security\n"
            "checks.debian_release_identity.expected_values.expected_codename = bookworm\n");
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian trixie main\n"
           "deb http://deb.debian.org/debian trixie-updates main\n"
           "deb http://security.debian.org/debian-security trixie-security main\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Debian 主源存在（代号 trixie）"));
    CHECK(scan_has_status(it, F_PASS, "Debian 安全源存在（trixie-security，security.debian.org）"));

    /* 不适用：Ubuntu 根（即使 sources.list 含 Ubuntu 源也不误判为 Debian 通过） */
    reset_env();
    write_ubuntu();
    vwfile("/etc/apt/sources.list",
           "deb http://archive.ubuntu.com/ubuntu jammy main\n"
           "deb http://security.ubuntu.com/ubuntu jammy-security main\n");
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(fix_returns(it, 2));
}

/* ================= 3. gdm3_security ================= */
static const char *GDM3_CLEAN =
    "[daemon]\n"
    "TimedLoginEnable=false\n"
    "WaylandEnable=true\n"
    "DefaultSession=gnome\n"
    "[security]\n"
    "DisallowTCP=true\n";
/* M3-A 冒烟夹具同形：定时登录 + Xorg + TCP 全违规 */
static const char *GDM3_BAD =
    "[daemon]\n"
    "TimedLoginEnable=true\n"
    "TimedLogin=alice\n"
    "WaylandEnable=false\n"
    "DefaultSession=gnome-xorg\n"
    "[security]\n"
    "DisallowTCP=false\n";

static void test_gdm3_security(void)
{
    const struct check_item *it = find_item("gdm3_security");
    CHECK(it != NULL);
    if (!it) return;

    /* 不适用：Debian 根但未装 GDM3 */
    reset_env();
    write_debian12();
    write_admin_fixture();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "未安装 GDM3"));
    CHECK(fix_returns(it, 2));

    /* 正：GDM3 已装且合规（生效文件是 daemon.conf） */
    reset_env();
    write_debian12();
    write_admin_fixture();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/daemon.conf", GDM3_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "GDM3 定时自动登录已关闭"));
    CHECK(scan_has_status(it, F_PASS, "GDM3 默认会话为 gnome"));
    CHECK(scan_has_status(it, F_PASS, "GDM3 X TCP 已禁"));
    CHECK(fix_returns(it, 2)); /* 无独占键违规，无动作 */

    /* 反：TimedLogin + DisallowTCP FAIL；Wayland/DefaultSession 只 WARN 不修 */
    reset_env();
    write_debian12();
    write_admin_fixture();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/daemon.conf", GDM3_BAD);
    CHECK(scan_has_status(it, F_FAIL, "GDM3 定时自动登录已启用：alice"));
    CHECK(scan_has_status(it, F_FAIL, "GDM3 允许 X TCP 连接"));
    CHECK(scan_has_status(it, F_WARN, "GDM3 以 Xorg 运行"));
    CHECK(scan_has_status(it, F_WARN, "GDM3 默认会话为 Xorg 会话"));
    /* fix dry-run：只排队 daemon.conf 一次 FS_WRITE */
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
        CHECK(capbuf && strstr(capbuf, "FS_WRITE"));
        CHECK(capbuf && strstr(capbuf, "daemon.conf"));
        CHECK(capbuf && !strstr(capbuf, "custom.conf"));
        free(capbuf);
    }
    /* fix 真提交：只改独占键，Wayland/DefaultSession 原样保留；复扫无 FAIL */
    real_fix_ok(it);
    CHECK(!scan_has_fail(it));
    {
        char *c = vread("/etc/gdm3/daemon.conf");
        CHECK(c && strstr(c, "TimedLoginEnable=false"));
        CHECK(c && strstr(c, "DisallowTCP=true"));
        CHECK(c && strstr(c, "WaylandEnable=false"));
        CHECK(c && strstr(c, "DefaultSession=gnome-xorg"));
        free(c);
    }

    /* 审查 P1：custom.conf 在 Debian 上不生效——只有它违规时不判 FAIL，
     * 只出“死配置”WARN，fix 无动作；daemon.conf 干净时结论为 PASS。 */
    reset_env();
    write_debian12();
    write_admin_fixture();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/custom.conf", GDM3_BAD);
    CHECK(!scan_has_fail(it));
    CHECK(scan_has_status(it, F_PASS, "GDM3 未配置定时自动登录"));
    CHECK(scan_has_status(it, F_WARN, "custom.conf 含 TimedLoginEnable=true，但 Debian GDM3 只读 daemon.conf"));
    CHECK(scan_has_status(it, F_WARN, "custom.conf 含 DisallowTCP=false，但 Debian GDM3 只读 daemon.conf"));
    CHECK(fix_returns(it, 2));

    /* 边界：违规键只在 daemon.conf 时，fix 只改 daemon.conf */
    reset_env();
    write_debian12();
    write_admin_fixture();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/daemon.conf",
           "[daemon]\nTimedLoginEnable=true\nTimedLogin=bob\n");
    CHECK(scan_has_status(it, F_FAIL, "GDM3 定时自动登录已启用：bob"));
    real_fix_ok(it);
    {
        char *c = vread("/etc/gdm3/daemon.conf");
        CHECK(c && strstr(c, "TimedLoginEnable=false"));
        CHECK(c && strstr(c, "#TimedLogin=bob")); /* deep14 残留行注释清理 */
        free(c);
    }
    CHECK(!scan_has_fail(it));

    /* deep14：只配 TimedLogin 用户、未启用 → 残留行 FAIL，fix 清理保留 GDM */
    reset_env();
    write_debian12();
    write_admin_fixture();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/daemon.conf",
           "[daemon]\nTimedLogin=alice\n");
    CHECK(scan_has_status(it, F_FAIL, "TimedLogin 残留行：alice"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it));

    /* 分工：AutomaticLoginEnable 是 desktop_autologin 的面，本项不重复 FAIL */
    reset_env();
    write_debian12();
    write_admin_fixture();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/daemon.conf",
           "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=alice\nTimedLoginEnable=false\n");
    CHECK(!scan_has_fail(it));
    CHECK(scan_has_status(it, F_PASS, "GDM3 定时自动登录已关闭"));

    /* 不适用：非 Debian 环境即使装了 GDM3 也不参评 */
    reset_env();
    write_ubuntu();
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/custom.conf", GDM3_BAD);
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 4. debian_desktop_session_policy ================= */
static const char *XFCE_SCREENSAVER_BAD =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<channel name=\"xfce4-screensaver\" version=\"1.0\">\n"
    "  <property name=\"lock-enabled\" type=\"bool\" value=\"false\"/>\n"
    "  <property name=\"idle-activation-delay\" type=\"uint\" value=\"30\"/>\n"
    "  <property name=\"lock-delay\" type=\"uint\" value=\"120\"/>\n"
    "</channel>\n";
static const char *XFCE_SCREENSAVER_CLEAN =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<channel name=\"xfce4-screensaver\" version=\"1.0\">\n"
    "  <property name=\"lock-enabled\" type=\"bool\" value=\"true\"/>\n"
    "  <property name=\"idle-activation-delay\" type=\"uint\" value=\"10\"/>\n"
    "  <property name=\"lock-delay\" type=\"uint\" value=\"30\"/>\n"
    "</channel>\n";
static const char *THUNAR_AUTOMOUNT =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<channel name=\"thunar-volman\" version=\"1.0\">\n"
    "  <property name=\"automount-drives\" type=\"bool\" value=\"true\"/>\n"
    "  <property name=\"automount-media\" type=\"bool\" value=\"true\"/>\n"
    "</channel>\n";
static const char *KDE_BAD =
    "[Daemon]\n"
    "Autolock=false\n"
    "Timeout=30\n"
    "LockOnResume=false\n";
static const char *KDE_CLEAN =
    "[Daemon]\n"
    "Autolock=true\n"
    "Timeout=10\n"
    "LockOnResume=true\n";

static void test_debian_desktop_session_policy(void)
{
    const struct check_item *it = find_item("debian_desktop_session_policy");
    CHECK(it != NULL);
    if (!it) return;

    /* 不适用：Debian 根但无图形桌面 */
    reset_env();
    write_debian12();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "未安装图形桌面会话"));
    CHECK(fix_returns(it, 2));

    /* 反：Xfce 三 FAIL + 自动挂载 WARN；fix 只改显式违规值 */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/xfce.desktop", "[Desktop Entry]\nName=Xfce\n");
    vwfile("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml", XFCE_SCREENSAVER_BAD);
    vwfile("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/thunar-volman.xml", THUNAR_AUTOMOUNT);
    CHECK(scan_has_status(it, F_FAIL, "Xfce 屏保锁定已关闭"));
    CHECK(scan_has_status(it, F_FAIL, "Xfce 屏保空闲延迟 30 分钟，超过上限 15 分钟"));
    CHECK(scan_has_status(it, F_FAIL, "Xfce 锁屏延迟 120 秒，超过上限 60 秒"));
    CHECK(scan_has_status(it, F_WARN, "Xfce 自动挂载已启用"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it));
    {
        char *c = vread("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml");
        CHECK(c && strstr(c, "name=\"lock-enabled\" type=\"bool\" value=\"true\""));
        CHECK(c && strstr(c, "name=\"idle-activation-delay\" type=\"uint\" value=\"15\""));
        CHECK(c && strstr(c, "name=\"lock-delay\" type=\"uint\" value=\"60\""));
        free(c);
        /* 自动挂载不在 fix 范围内：文件原样保留，WARN 仍在 */
        char *t = vread("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/thunar-volman.xml");
        CHECK(t && strstr(t, "name=\"automount-drives\" type=\"bool\" value=\"true\""));
        free(t);
    }
    CHECK(scan_has_status(it, F_WARN, "Xfce 自动挂载已启用"));

    /* 正：Xfce 合规 */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/xfce.desktop", "[Desktop Entry]\nName=Xfce\n");
    vwfile("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml", XFCE_SCREENSAVER_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Xfce 屏保锁定已启用"));
    CHECK(scan_has_status(it, F_PASS, "Xfce 屏保空闲延迟 10 分钟"));
    CHECK(fix_returns(it, 2));

    /* 边界：Xfce 已装但无系统级 screensaver 配置 → PASS，不误报 */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/xfce.desktop", "[Desktop Entry]\nName=Xfce\n");
    CHECK(scan_has_status(it, F_PASS, "Xfce 已安装但无系统级 xfce4-screensaver 配置"));
    CHECK(!scan_has_fail(it));

    /* 边界：期望值覆写 max_idle_minutes=5 时，空闲 10 分钟即 FAIL */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/xfce.desktop", "[Desktop Entry]\nName=Xfce\n");
    vwfile("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml", XFCE_SCREENSAVER_CLEAN);
    set_cfg("[profile.effective]\n"
            "checks.debian_desktop_session_policy.expected_values.max_idle_minutes = 5\n");
    CHECK(scan_has_status(it, F_FAIL, "Xfce 屏保空闲延迟 10 分钟，超过上限 5 分钟"));

    /* 反：KDE 两 FAIL + 恢复不锁定 WARN；fix 只改 Autolock/Timeout */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/plasma.desktop", "[Desktop Entry]\nName=KDE\n");
    vwfile("/etc/xdg/kscreenlockerrc", KDE_BAD);
    CHECK(scan_has_status(it, F_FAIL, "KDE 屏幕锁定已关闭"));
    CHECK(scan_has_status(it, F_FAIL, "KDE 锁屏超时 30 分钟，超过上限 15 分钟"));
    CHECK(scan_has_status(it, F_WARN, "KDE 从挂起恢复时不锁定屏幕"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it));
    {
        char *c = vread("/etc/xdg/kscreenlockerrc");
        CHECK(c && strstr(c, "Autolock=true"));
        CHECK(c && strstr(c, "Timeout=15"));
        CHECK(c && strstr(c, "LockOnResume=false"));
        free(c);
    }

    /* 正：KDE 合规 */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/plasma.desktop", "[Desktop Entry]\nName=KDE\n");
    vwfile("/etc/xdg/kscreenlockerrc", KDE_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "KDE 屏幕自动锁定已启用"));

    /* 分工：GNOME/MATE/Cinnamon/LightDM 只作适用性说明，不重复 FAIL */
    reset_env();
    write_debian12();
    vwfile("/usr/share/xsessions/gnome.desktop", "[Desktop Entry]\nName=GNOME\n");
    vwfile("/usr/share/xsessions/mate.desktop", "[Desktop Entry]\nName=MATE\n");
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\nName=Cinnamon\n");
    vmkdir("/etc/lightdm", 0755);
    CHECK(scan_has_status(it, F_PASS, "GNOME 锁屏与自动挂载由 screen_lock 项覆盖"));
    CHECK(scan_has_status(it, F_PASS, "MATE 锁屏由 screen_lock 项覆盖"));
    CHECK(scan_has_status(it, F_PASS, "Cinnamon 锁屏由 screen_lock 项覆盖"));
    CHECK(scan_has_status(it, F_PASS, "LightDM 自动登录/来宾由 desktop_autologin 项判定"));
    CHECK(scan_status(it) == F_PASS);
    CHECK(fix_returns(it, 2));

    /* 不适用：非 Debian 环境即使装了桌面也不参评 */
    reset_env();
    write_ubuntu();
    vwfile("/usr/share/xsessions/gnome.desktop", "[Desktop Entry]\nName=GNOME\n");
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 5. debian_apparmor_enforce ================= */
static void write_aa_profiles(const char *content)
{
    vwfile("/sys/kernel/security/apparmor/profiles", content);
}

static void test_debian_apparmor_enforce(void)
{
    const struct check_item *it = find_item("debian_apparmor_enforce");
    CHECK(it != NULL);
    if (!it) return;

    /* 不适用：无 profiles 文件、无 /etc/apparmor.d、无 aa-status */
    reset_env();
    write_debian12();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "未发现 AppArmor"));

    /* 不适用：profiles 不可读但有 /etc/apparmor.d → 由 apparmor_status 项判定 */
    reset_env();
    write_debian12();
    vmkdir("/etc/apparmor.d", 0755);
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "由 apparmor_status 项判定"));

    /* 正：全部 enforce + 关键服务已 enforce */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.sshd (enforce)\n"
                      "usr.sbin.apache2 (enforce)\n"
                      "usr.sbin.cupsd (enforce)\n");
    vwfile("/usr/sbin/sshd", "");
    vchmod("/usr/sbin/sshd", 0755);
    vwfile("/usr/sbin/apache2", "");
    vchmod("/usr/sbin/apache2", 0755);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "AppArmor 全部 3 个 profile 为 enforce 模式"));
    CHECK(scan_has_status(it, F_PASS, "关键服务 AppArmor profile 已 enforce：sshd、apache2"));

    /* 审查 P1：内核侧 dhclient 名是 "/{,usr/}sbin/dhclient"（usrmerge 交替
     * 前缀），归一化须按 /usr/ 侧取为 usr.sbin.dhclient，否则恒报缺失。 */
    reset_env();
    write_debian12();
    write_aa_profiles("/{,usr/}sbin/dhclient (enforce)\n"
                      "usr.sbin.sshd (enforce)\n");
    vwfile("/usr/sbin/dhclient", "");
    vchmod("/usr/sbin/dhclient", 0755);
    vwfile("/usr/sbin/sshd", "");
    vchmod("/usr/sbin/sshd", 0755);
    CHECK(scan_has_status(it, F_PASS, "关键服务 AppArmor profile 已 enforce：sshd、dhclient"));
    CHECK(!scan_has(it, "关键服务 dhclient 已安装但无 AppArmor profile"));
    /* 交替前缀的另一写法 "/{usr/,}" 同样归一化；complain 态须报 complain WARN */
    reset_env();
    write_debian12();
    write_aa_profiles("/{usr/,}sbin/dhclient (complain)\n"
                      "usr.sbin.sshd (enforce)\n");
    vwfile("/usr/sbin/dhclient", "");
    vchmod("/usr/sbin/dhclient", 0755);
    vwfile("/usr/sbin/sshd", "");
    vchmod("/usr/sbin/sshd", 0755);
    CHECK(scan_has_status(it, F_WARN, "关键服务 dhclient 的 AppArmor profile 为 complain 模式"));
    CHECK(!scan_has(it, "关键服务 dhclient 已安装但无 AppArmor profile"));

    /* 正：enforce 比例恰好 80%（缺省期望）→ PASS */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.sshd (enforce)\n"
                      "usr.sbin.apache2 (enforce)\n"
                      "usr.sbin.cupsd (enforce)\n"
                      "usr.sbin.dhclient (enforce)\n"
                      "usr.sbin.dnsmasq (complain)\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "enforce 比例 80%"));

    /* 反：60% < 80% → FAIL */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.sshd (enforce)\n"
                      "usr.sbin.apache2 (enforce)\n"
                      "usr.sbin.cupsd (enforce)\n"
                      "usr.sbin.dhclient (complain)\n"
                      "usr.sbin.dnsmasq (complain)\n");
    CHECK(scan_has_status(it, F_FAIL, "enforce 比例仅 60%"));
    CHECK(scan_has(it, "低于期望 80%"));

    /* 反：无一 enforce → FAIL */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.sshd (complain)\n"
                      "usr.sbin.apache2 (complain)\n");
    CHECK(scan_has_status(it, F_FAIL, "无一为 enforce 模式"));

    /* 反/边界：关键服务 profile 缺失 / complain → WARN（不升 FAIL）。
     * 注意比例分母：4 enforce + 1 complain = 80%，恰好达标，不触发比例 FAIL，
     * 才能干净地只断言两条 WARN。 */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.cupsd (enforce)\n"
                      "usr.sbin.dhclient (enforce)\n"
                      "usr.sbin.named (enforce)\n"
                      "usr.sbin.dovecot (enforce)\n"
                      "usr.sbin.apache2 (complain)\n");
    vwfile("/usr/sbin/sshd", "");
    vchmod("/usr/sbin/sshd", 0755);
    vwfile("/usr/sbin/apache2", "");
    vchmod("/usr/sbin/apache2", 0755);
    CHECK(scan_has_status(it, F_PASS, "enforce 比例 80%"));
    CHECK(scan_has_status(it, F_WARN, "关键服务 sshd 已安装但无 AppArmor profile"));
    CHECK(scan_has_status(it, F_WARN, "关键服务 apache2 的 AppArmor profile 为 complain 模式"));
    CHECK(!scan_has_fail(it));

    /* 边界：profiles 文件为空 → WARN */
    reset_env();
    write_debian12();
    write_aa_profiles("");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "profiles 文件为空"));

    /* 边界：期望值 min_enforce_ratio_pct=90 时，80% 即 FAIL */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.sshd (enforce)\n"
                      "usr.sbin.apache2 (enforce)\n"
                      "usr.sbin.cupsd (enforce)\n"
                      "usr.sbin.dhclient (enforce)\n"
                      "usr.sbin.dnsmasq (complain)\n");
    set_cfg("[profile.effective]\n"
            "checks.debian_apparmor_enforce.expected_values.min_enforce_ratio_pct = 90\n");
    CHECK(scan_has_status(it, F_FAIL, "低于期望 90%"));

    /* 只读：fix 恒返回 2 且 0 动作 */
    reset_env();
    write_debian12();
    write_aa_profiles("usr.sbin.sshd (complain)\n");
    {
        int rc = -99;
        int n = fix_dry_action_count(it, &rc);
        CHECK(rc == 2);
        CHECK(n == 0);
    }
    CHECK(fix_returns(it, 2));

    /* 不适用：非 Debian 环境即使 profiles 存在也不参评 */
    reset_env();
    write_ubuntu();
    write_aa_profiles("usr.sbin.sshd (enforce)\n");
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 6. debian_network_stack ================= */
static void write_resolv(const char *content) { vwfile("/etc/resolv.conf", content); }

static void test_debian_network_stack(void)
{
    const struct check_item *it = find_item("debian_network_stack");
    CHECK(it != NULL);
    if (!it) return;

    /* 正：NM + ifupdown + networkd 三后端并存，只作事实、不 FAIL */
    reset_env();
    write_debian12();
    vwfile("/usr/sbin/NetworkManager", "");
    vchmod("/usr/sbin/NetworkManager", 0755);
    vwfile("/lib/systemd/system/NetworkManager.service", "[Unit]\nDescription=NetworkManager\n");
    vwfile("/etc/network/interfaces",
           "auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n");
    vwfile("/lib/systemd/system/systemd-networkd.service", "[Unit]\nDescription=networkd\n");
    vwfile("/etc/systemd/network/10-dhcp.network", "[Match]\nName=eth0\n");
    write_resolv("nameserver 127.0.0.53\nnameserver 8.8.8.8\n");
    vwfile("/usr/sbin/nft", "");
    vchmod("/usr/sbin/nft", 0755);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "多种网络管理后端并存"));
    CHECK(scan_has_status(it, F_PASS, "DNS 经 systemd-resolved 存根解析"));
    CHECK(scan_has_status(it, F_PASS, "防火墙后端可用：nftables"));
    CHECK(fix_returns(it, 2)); /* 只读 */

    /* 反面形态：netplan 配置出现 → WARN（不 FAIL、不套用 Ubuntu 规则） */
    reset_env();
    write_debian12();
    vwfile("/usr/sbin/NetworkManager", "");
    vchmod("/usr/sbin/NetworkManager", 0755);
    vwfile("/etc/netplan/50-cloud-init.yaml", "network:\n  version: 2\n");
    write_resolv("nameserver 8.8.8.8\n");
    CHECK(scan_has_status(it, F_WARN, "发现 netplan 配置"));
    CHECK(scan_has_status(it, F_PASS, "DNS 直连解析（1 个 nameserver 行）"));
    CHECK(!scan_has_fail(it));
    CHECK(scan_status(it) == F_WARN); /* 无防火墙后端亦 WARN */

    /* 边界：只装 netplan 工具、无配置 → PASS 说明，不套用规则 */
    reset_env();
    write_debian12();
    vwfile("/usr/sbin/NetworkManager", "");
    vchmod("/usr/sbin/NetworkManager", 0755);
    vwfile("/usr/sbin/netplan", "");
    vchmod("/usr/sbin/netplan", 0755);
    write_resolv("nameserver 8.8.8.8\n");
    vwfile("/usr/sbin/iptables", "");
    vchmod("/usr/sbin/iptables", 0755);
    CHECK(scan_has_status(it, F_PASS, "已安装 netplan 工具但无 /etc/netplan 配置"));
    CHECK(scan_status(it) == F_PASS);

    /* 边界：networkd 仅单元、无 .network 文件 → PASS 说明（需另一后端在场，
     * 单元-only 文案才进入后端列表；见下条“仅单元单独存在”的实现观察）。 */
    reset_env();
    write_debian12();
    vwfile("/usr/sbin/NetworkManager", "");
    vchmod("/usr/sbin/NetworkManager", 0755);
    vwfile("/lib/systemd/system/systemd-networkd.service", "[Unit]\nDescription=networkd\n");
    write_resolv("nameserver 8.8.8.8\n");
    vwfile("/usr/sbin/nft", "");
    vchmod("/usr/sbin/nft", 0755);
    CHECK(scan_has_status(it, F_PASS, "仅单元，无 .network 配置"));
    CHECK(scan_status(it) == F_PASS);

    /* 边界：networkd 单元是唯一后端痕迹时，managers==0 仍 WARN，但 WARN
     * 文案须带上单元-only 事实（M3 协调员补报；原实现称“均无痕迹”与
     * 事实不符——单元本身即是一条后端痕迹）。 */
    reset_env();
    write_debian12();
    vwfile("/lib/systemd/system/systemd-networkd.service", "[Unit]\nDescription=networkd\n");
    write_resolv("nameserver 8.8.8.8\n");
    CHECK(scan_has_status(it, F_WARN, "未识别到网络管理后端"));
    CHECK(scan_has(it, "仅单元，无 .network 配置"));

    /* 边界：无后端 / 无 resolv.conf / 无防火墙后端 → 三 WARN，不 FAIL */
    reset_env();
    write_debian12();
    CHECK(scan_has_status(it, F_WARN, "未识别到网络管理后端"));
    CHECK(scan_has_status(it, F_WARN, "无 /etc/resolv.conf"));
    CHECK(scan_has_status(it, F_WARN, "未发现防火墙后端"));
    CHECK(!scan_has_fail(it));
    CHECK(scan_status(it) == F_WARN);
    CHECK(fix_returns(it, 2));

    /* 不适用：非 Debian 环境 */
    reset_env();
    write_ubuntu();
    vwfile("/usr/sbin/NetworkManager", "");
    vchmod("/usr/sbin/NetworkManager", 0755);
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 7. 六项不适用横切：Ubuntu / Mint / 空根 ================= */
static void test_debian_not_applicable_matrix(void)
{
    static const char *const debian_ids[] = {
        "debian_release_identity", "debian_security_sources", "gdm3_security",
        "debian_desktop_session_policy", "debian_apparmor_enforce", "debian_network_stack",
    };
    for (int env = 0; env < 3; env++) {
        reset_env();
        if (env == 0) write_ubuntu();
        else if (env == 1) write_mint();
        /* env == 2：空根，什么身份文件都不写 */
        for (size_t i = 0; i < sizeof(debian_ids) / sizeof(debian_ids[0]); i++) {
            const struct check_item *it = find_item(debian_ids[i]);
            CHECK(it != NULL);
            if (!it) continue;
            CHECK(scan_status(it) == F_UNSUPPORTED);
            CHECK(fix_returns(it, 2));
        }
    }
}

/* ================= 8. CP19 TR2 Debian 12 fixture 端到端 =================
 * 夹具构成（Debian 12 全量根，参考 M3-A /tmp/debroot-m3a 的内容组织，
 * 本文件内自建，不依赖 /tmp）：
 *   身份：os-release bookworm（ID=debian，VERSION_ID=12）、debian_version 12.7
 *   账户/CP19 基线：passwd/group/shadow（shadow 0640）、login.defs（PASS_MIN_DAYS 7）、
 *     pwquality minlen 12、sshd_config（PermitRootLogin no，0600）、
 *     pam faillock 三行、20auto-upgrades "1"
 *   Debian 面：sources.list（主源 + bookworm-security 官方源）、GDM3 合规、
 *     GNOME 会话、AppArmor 3 enforce（含 sshd）、NM + ifupdown + resolv + nft
 * 模板经 profile_load_all(NULL, "cp-debian") 从出厂 configs/profiles 加载
 * （显式指定，跳过 detect）；断言启用集、13 个 CP19 精确期望值与抽查扫描。 */
static void write_cp19_debian12_root(void)
{
    write_debian12();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
           "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n");
    vwfile("/etc/shadow",
           "root:*:19000:0:99999:7:::\n"
           "alice:$6$xyzabc:19000:0:99999:7:::\n");
    vchmod("/etc/shadow", 0640);
    /* A-P2-3：permissions 基线缺失即 FAIL，Debian 全量根补齐
     * gshadow/crontab/sudoers（passwd/group/shadow/sshd 已有，
     * sshd 0600 严于基线 0644 按不宽于口径 PASS）。 */
    vwfile("/etc/gshadow", "root:*::\n");
    vchmod("/etc/gshadow", 0640);
    vwfile("/etc/crontab", "# crontab\n");
    vchmod("/etc/crontab", 0644);
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
    vchmod("/etc/sudoers", 0440);
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf",
           "minlen = 12\n"
           "dcredit = -1\n"
           "ucredit = -1\n"
           "lcredit = -1\n"
           "ocredit = -1\n"
           "maxrepeat = 3\n");
    vwfile("/etc/ssh/sshd_config",
           "PermitRootLogin no\n"
           "PermitEmptyPasswords no\n"
           "X11Forwarding no\n"
           "MaxAuthTries 4\n");
    vchmod("/etc/ssh/sshd_config", 0600);
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_env.so\n"
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "auth [success=1 default=ignore] pam_unix.so nullok\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "auth sufficient pam_faillock.so authsucc\n"
           "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\naccount required pam_unix.so\n");
    /* deep13：cp-debian require_module（AK Q8 先装 libpam-pwquality）：
     * 合规夹具须含模块文件与 pam_pwquality 行，仅 pwquality.conf
     * minlen 不再算合规。 */
    vwfile("/lib/x86_64-linux-gnu/security/pam_pwquality.so", "");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/etc/apt/apt.conf.d/20auto-upgrades",
           "APT::Periodic::Update-Package-Lists \"1\";\n"
           "APT::Periodic::Unattended-Upgrade \"1\";\n");
    vwfile("/etc/apt/sources.list", SOURCES_CLEAN);
    vmkdir("/etc/gdm3", 0755);
    vwfile("/etc/gdm3/custom.conf", GDM3_CLEAN);
    vwfile("/usr/share/xsessions/gnome.desktop", "[Desktop Entry]\nName=GNOME\n");
    write_aa_profiles("usr.sbin.sshd (enforce)\n"
                      "usr.sbin.apache2 (enforce)\n"
                      "usr.sbin.cupsd (enforce)\n");
    vwfile("/usr/sbin/sshd", "");
    vchmod("/usr/sbin/sshd", 0755);
    vwfile("/usr/sbin/apache2", "");
    vchmod("/usr/sbin/apache2", 0755);
    vwfile("/usr/sbin/NetworkManager", "");
    vchmod("/usr/sbin/NetworkManager", 0755);
    vwfile("/lib/systemd/system/NetworkManager.service", "[Unit]\nDescription=NetworkManager\n");
    vwfile("/etc/network/interfaces",
           "auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n");
    write_resolv("nameserver 127.0.0.53\nnameserver 8.8.8.8\n");
    vwfile("/usr/sbin/nft", "");
    vchmod("/usr/sbin/nft", 0755);
    vmkdir("/home/alice", 0755);
}

static int profile_enabled_has(const struct profile *p, const char *id)
{
    if (!p) return 0;
    for (int i = 0; i < p->n_enabled; i++)
        if (strcmp(p->enabled[i], id) == 0) return 1;
    return 0;
}

static int ev_is(const char *check_id, const char *key, const char *want)
{
    const char *v = profile_expected_value(check_id, key);
    return v != NULL && strcmp(v, want) == 0;
}

static void test_cp19_debian12_fixture(void)
{
    static const char *const debian_ids[] = {
        "debian_release_identity", "debian_security_sources", "gdm3_security",
        "debian_desktop_session_policy", "debian_apparmor_enforce", "debian_network_stack",
    };
    static const char *const mint_ids[] = {
        "mint_sources_policy", "mintupdate_policy",
        "cinnamon_security", "lightdm_slick_security",
    };

    reset_env();
    write_cp19_debian12_root();

    /* 模板加载：显式 cp-debian（跳过 detect），出厂模板目录与 M1 一致 */
    setenv("CCS_AUDIT_PROFILES_DIR", "configs/profiles", 1);
    CHECK(profile_load_all(NULL, "cp-debian") == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "cp-debian") == 0);
    CHECK(profile_selected_explicit() == 1);
    const struct profile *sel = profile_selected();
    CHECK(sel != NULL);
    if (sel) {
        /* debian12/cp-debian 合并启用集 113 项（general-linux 107 + 6 Debian；
         * general-linux 含 B2 新增 required_software） */
        CHECK(sel->n_enabled == 114); /* deep14 F +cis_file_access */
        for (size_t i = 0; i < sizeof(debian_ids) / sizeof(debian_ids[0]); i++)
            CHECK(profile_enabled_has(sel, debian_ids[i]));
    }

    /* M2 的 13 个 CP19 精确期望值仍在（§7.5） */
    CHECK(ev_is("svc_config", "PermitRootLogin", "no"));
    CHECK(ev_is("passwd_policy", "PASS_MIN_DAYS", "7"));
    CHECK(ev_is("passwd_policy", "minlen", "12"));
    CHECK(ev_is("pwquality_config", "minlen", "12"));
    CHECK(ev_is("pwquality_config", "require_module", "true"));
    CHECK(ev_is("pam_lockout", "faillock_preauth",
               "auth required pam_faillock.so preauth silent deny=5 unlock_time=900"));
    CHECK(ev_is("pam_lockout", "faillock_authfail",
               "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900"));
    CHECK(ev_is("pam_lockout", "faillock_authsucc",
               "auth sufficient pam_faillock.so authsucc"));
    CHECK(ev_is("pam_unix_hardening", "nullok", "absent"));
    CHECK(ev_is("sysctl", "net.ipv4.tcp_syncookies", "1"));
    CHECK(ev_is("sysctl", "net.ipv4.ip_forward", "0"));
    CHECK(ev_is("unattended_upgrades", "Update-Package-Lists", "1"));
    /* 疑似6：Answer Key Q17 只要求 Update-Package-Lists，Unattended-Upgrade
     * 不再设 EV（缺失只 WARN）。 */
    CHECK(profile_expected_value("unattended_upgrades", "Unattended-Upgrade") == NULL);
    CHECK(ev_is("firewall", "require_ufw", "true"));
    CHECK(ev_is("permissions", "/etc/shadow", "640"));
    /* M3 Debian 差异项期望值也在 */
    CHECK(ev_is("debian_security_sources", "security_suite", "bookworm-security"));

    /* 6 项 Debian 检查在该夹具上全部参评且 PASS */
    for (size_t i = 0; i < sizeof(debian_ids) / sizeof(debian_ids[0]); i++) {
        const struct check_item *it = find_item(debian_ids[i]);
        CHECK(it != NULL);
        if (!it) continue;
        CHECK(scan_status(it) == F_PASS);
    }

    /* CP19 抽查扫描：svc_config / passwd_policy / pwquality / pam_lockout /
     * permissions（shadow 640）均 PASS */
    {
        const struct check_item *it = find_item("svc_config");
        CHECK(it != NULL);
        if (it) CHECK(scan_status(it) == F_PASS);
        it = find_item("passwd_policy");
        CHECK(it != NULL);
        if (it) CHECK(scan_status(it) == F_PASS);
        it = find_item("pwquality_config");
        CHECK(it != NULL);
        if (it) CHECK(scan_status(it) == F_PASS);
        it = find_item("pam_lockout");
        CHECK(it != NULL);
        if (it) CHECK(scan_status(it) == F_PASS);
        it = find_item("permissions");
        CHECK(it != NULL);
        if (it) {
            if (geteuid() == 0) {
                CHECK(scan_status(it) == F_PASS);
                CHECK(scan_has_status(it, F_PASS, "权限基线"));
            } else {
                /* 非 root 夹具属主为运行用户：模式/缺失面须全合规
                 *（无宽于基线、无缺失），仅属主如实 FAIL。 */
                CHECK(scan_status(it) == F_FAIL);
                CHECK(scan_has_status(it, F_FAIL, "属主"));
                CHECK(!scan_has_status(it, F_FAIL, "宽于基线"));
                CHECK(!scan_has_status(it, F_FAIL, "缺失"));
            }
        }
    }

    /* Ubuntu/Mint 规则不误套 Debian：4 项 Mint 检查一律 F_UNSUPPORTED */
    for (size_t i = 0; i < sizeof(mint_ids) / sizeof(mint_ids[0]); i++) {
        const struct check_item *it = find_item(mint_ids[i]);
        CHECK(it != NULL);
        if (!it) continue;
        CHECK(scan_status(it) == F_UNSUPPORTED);
    }

    /* debian_security_sources 不把 Ubuntu 源误判为通过：换 Ubuntu 源 → FAIL */
    {
        const struct check_item *it = find_item("debian_security_sources");
        CHECK(it != NULL);
        if (it) {
            vwfile("/etc/apt/sources.list",
                   "deb http://deb.debian.org/debian bookworm main\n"
                   "deb http://security.ubuntu.com/ubuntu jammy-security main\n");
            CHECK(scan_has_status(it, F_FAIL, "含 security.ubuntu.com"));
            CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
            CHECK(!scan_has_status(it, F_PASS, "Debian 安全源存在"));
            vwfile("/etc/apt/sources.list", SOURCES_CLEAN);
            CHECK(scan_status(it) == F_PASS);
        }
    }

    /* 清理：恢复中性配置，释放 fake root 与模板目录覆盖，避免污染后续自测组 */
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    reset_cfg();
}

void run_m3_debian_selftests(void)
{
    char tmpl[] = "/tmp/ccs-m3debian-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m3_debian: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = fopen("/dev/null", "w");

    setenv("CCS_AUDIT_ROOT", "", 1); /* 各用例经 reset_env 重建 vroot；见下 */
    /* 首个 reset_env 会 rm_rf(g_vroot)；先给 g_vroot 一个沙箱内初值 */
    {
        char *vr = spath("vroot");
        snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
        spath_release(vr);
    }
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    unsetenv("CCS_AUDIT_OUT_DIR");
    unsetenv("CCS_TEST_LISTENING_PORTS_FIXTURE");

    test_debian_release_identity();
    test_debian_security_sources();
    test_gdm3_security();
    test_debian_desktop_session_policy();
    test_debian_apparmor_enforce();
    test_debian_network_stack();
    test_debian_not_applicable_matrix();
    test_cp19_debian12_fixture();

    /* 清理：恢复中性配置，释放 fake root，避免污染后续自测组 */
    reset_cfg();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    unsetenv("CCS_TEST_LISTENING_PORTS_FIXTURE");
    /* P2-35：组沙箱必须清理（旧 runner 成功跑完也泄漏 /tmp 残留）。 */
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest: 清理沙箱失败：%s\n", g_sandbox);
    printf("selftest_m3_debian: PASS %d / FAIL %d\n", g_pass, g_fail);
    if (g_devnull) fclose(g_devnull);
}

int m3_debian_selftest_failures(void)
{
    return g_fail;
}
