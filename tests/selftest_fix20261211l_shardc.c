/* selftest_fix20261211l_shardc.c — deep9 分片 C + 用户审查 U1/U2 回归组。
 * 覆盖 P0-2、P1-5/6/7/8/11/15/16、P2-11/12/16/19/20/27/28/29/38、
 * 疑似 5/9/10 与 U1（suite 当 ERE）/U2（子串 host 判定）。
 * 全部 fake-root 夹具；服务项用状态化 systemctl 桩。 */
#include <stdio.h>
#include "selftest.h"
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
static int g_bkseq = 0, g_cfgseq = 0;
static char g_old_path[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int fix20261211l_shardc_selftest_failures(void) { return g_fail; }
int fix20261211l_shardc_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }
static char *vpath(const char *abs) { return str_fmt("%s%s", g_vroot, abs); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "shardc: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}
static void vwfile(const char *abs, const char *content)
{
    char *p = vpath(abs); wfile(p, content); free(p);
}
static void vmkdir(const char *abs, unsigned mode)
{
    char *p = vpath(abs); mkdir_p(p, (mode_t)mode); chmod(p, (mode_t)mode); free(p);
}
static char *vread(const char *abs)
{
    char *p = vpath(abs); char *c = NULL;
    if (eng_read(p, &c, NULL) != 0) c = NULL;
    free(p); return c;
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "shardc: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void reset_cfg(void)
{
    cfg_reset();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[linux.services]\ndeny_services =\nbusiness_allowlist =\n"
            "[scenario]\nrequired_services =\n"
            "[linux.sysctl]\nparams =\n"
            "[linux.permissions]\nfile_modes =\n"
            "[profile.effective]\n"
            "checks.debian_release_identity.expected_values.expected_release =\n"
            "checks.debian_release_identity.expected_values.expected_codename =\n"
            "checks.debian_security_sources.expected_values.security_suite =\n"
            "checks.mint_release_identity.expected_values.expected_ubuntu_codename =\n"
            "checks.passwd_policy.expected_values.minlen =\n"
            "checks.pwquality_config.expected_values.minlen =\n"
            "checks.sysctl.expected_values.net.ipv4.tcp_syncookies =\n"
            "checks.sysctl.expected_values.net.ipv4.ip_forward =\n"
            "checks.sysctl.expected_values.net.ipv4.tcp_rfc1337 =\n"
            "checks.permissions.expected_values./etc/shadow =\n");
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
static int fix_returns(const struct check_item *it, int want)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    int rc = t ? it->fix(t) : -99;
    if (t) txn_free(t);
    txn_round_end(rd);
    return rc == want;
}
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
static char *dry_fix_log(const struct check_item *it, int *rc_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bklog%d", g_bkseq++);
    char *bd = spath(bkname);
    char *capbuf = NULL; size_t caplen = 0;
    FILE *ms = open_memstream(&capbuf, &caplen);
    struct txn_round *r = txn_round_begin(bd, ms);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 1);
    int rc = t ? it->fix(t) : -99;
    if (t) { txn_commit(t); txn_free(t); }
    txn_round_end(r);
    fclose(ms);
    if (rc_out) *rc_out = rc;
    return capbuf;
}

static void write_debian12(void)
{
    vwfile("/etc/os-release",
           "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n"
           "VERSION_CODENAME=bookworm\n");
    vwfile("/etc/debian_version", "12.7\n");
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}
static void write_ubuntu(void)
{
    vwfile("/etc/os-release",
           "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n"
           "VERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n");
    vwfile("/etc/debian_version", "trixie/sid\n");
}
static void write_mint21(void)
{
    vwfile("/etc/os-release",
           "NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"
           "VERSION_ID=\"21.2\"\nVERSION_CODENAME=victoria\nUBUNTU_CODENAME=jammy\n");
    vwfile("/etc/debian_version", "bookworm/sid\n");
    vwfile("/etc/linuxmint/info",
           "RELEASE=21.2\nCODENAME=victoria\nEDITION=\"Cinnamon\"\n"
           "DESCRIPTION=\"Linux Mint 21.2 Victoria\"\n");
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}
static const char *DEB_CLEAN =
    "deb http://deb.debian.org/debian bookworm main\n"
    "deb http://deb.debian.org/debian bookworm-updates main\n"
    "deb http://security.debian.org/debian-security bookworm-security main\n";
static const char *MINT_CLEAN =
    "deb http://packages.linuxmint.com victoria main upstream import backport\n"
    "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\n"
    "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted universe multiverse\n"
    "deb http://security.ubuntu.com/ubuntu jammy-security main restricted universe multiverse\n";

/* ---------- P1-5 Ubuntu/Mint 误判 Debian；P2-28 支持表 ---------- */
static void test_debian_identity(void)
{
    const struct check_item *id_it = find_item("debian_release_identity");
    const struct check_item *src_it = find_item("debian_security_sources");
    CHECK(id_it != NULL && src_it != NULL);
    if (!id_it || !src_it) return;
    reset_env(); write_ubuntu();
    vwfile("/etc/apt/sources.list.d/ubuntu.sources",
           "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: noble noble-updates\nComponents: main\n");
    CHECK(scan_status(id_it) == F_UNSUPPORTED);
    CHECK(scan_status(src_it) == F_UNSUPPORTED);
    CHECK(fix_returns(src_it, 2));
    reset_env(); write_mint21();
    CHECK(scan_status(id_it) == F_UNSUPPORTED);
    CHECK(scan_status(src_it) == F_UNSUPPORTED);
    /* Debian 本体仍认；bullseye 已过 LTS（2026-08-31）WARN，bookworm PASS */
    reset_env(); write_debian12();
    CHECK(scan_has_status(id_it, F_PASS, "在支持期内"));
    reset_env();
    vwfile("/etc/os-release", "ID=debian\nVERSION_ID=\"11\"\nVERSION_CODENAME=bullseye\n");
    vwfile("/etc/debian_version", "11.11\n");
    CHECK(scan_has_status(id_it, F_WARN, "已过标准支持期"));
    reset_env();
    vwfile("/etc/os-release", "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n");
    vwfile("/etc/debian_version", "13.0\n");
    CHECK(scan_has_status(id_it, F_PASS, "在支持期内"));
}

/* ---------- U1/U2/P2-16/P2-38 Debian 源 ---------- */
static void test_debian_sources_u1u2(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL);
    if (!it) return;
    /* U1 用户夹具 + updates 行：只注释 bookworm+ 行，其余字节不变 */
    reset_env(); write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://deb.debian.org/debian bookworm-updates main\n"
           "deb http://security.debian.org/debian-security bookworm-security main\n"
           "deb http://deb.debian.org/debian bookworm+ main\n");
    CHECK(scan_has_status(it, F_FAIL, "bookworm+"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list");
        CHECK(c && strcmp(c,
            "deb http://deb.debian.org/debian bookworm main\n"
            "deb http://deb.debian.org/debian bookworm-updates main\n"
            "deb http://security.debian.org/debian-security bookworm-security main\n"
            "#deb http://deb.debian.org/debian bookworm+ main\n") == 0);
        free(c);
    }
    CHECK(scan_status(it) == F_PASS);
    /* U2 伪造域名 stable：第三方，只 WARN 未归类，不 FAIL、不修、字节不变 */
    reset_env(); write_debian12();
    vwfile("/etc/apt/sources.list", DEB_CLEAN);
    vwfile("/etc/apt/sources.list.d/evil.list",
           "deb https://debian.org.evil.example/repo stable main\n"
           "deb https://security.ubuntu.com.evil.example/ubuntu jammy-security main\n"
           "deb https://example.com/debian-security stable main\n");
    CHECK(!scan_has_status(it, F_FAIL, "stable"));
    CHECK(!scan_has_status(it, F_FAIL, "错误发行版"));
    CHECK(scan_has_status(it, F_WARN, "未归类"));
    CHECK(scan_has_status(it, F_WARN, "仿冒")); /* V5 */
    CHECK(fix_returns(it, 2));
    {
        char *before = vread("/etc/apt/sources.list.d/evil.list");
        CHECK(real_fix(it) == 2);
        char *after = vread("/etc/apt/sources.list.d/evil.list");
        CHECK(before && after && strcmp(before, after) == 0);
        free(before); free(after);
    }
    /* 真官方 stable 别名：官方 URI 按代号校验，FAIL 且只注释该行 */
    reset_env(); write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://deb.debian.org/debian bookworm-updates main\n"
           "deb http://security.debian.org/debian-security bookworm-security main\n"
           "deb http://deb.debian.org/debian stable main\n"
           "deb https://vendor.example.com/repo stable main\n");
    CHECK(scan_has_status(it, F_FAIL, "含套件 stable"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list");
        CHECK(c && strstr(c, "#deb http://deb.debian.org/debian stable main\n"));
        CHECK(c && strstr(c, "\ndeb https://vendor.example.com/repo stable main\n"));
        free(c);
    }
    /* P2-16 缺 -updates FAIL；齐全 PASS */
    reset_env(); write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://security.debian.org/debian-security bookworm-security main\n");
    CHECK(scan_has_status(it, F_FAIL, "bookworm-updates"));
    reset_env(); write_debian12();
    vwfile("/etc/apt/sources.list", DEB_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    /* 错发行版真域名仍 FAIL 且行级精确修（同文件好行不动） */
    reset_env(); write_debian12();
    {
        struct sbuf sb; sb_init(&sb); sb_add(&sb, DEB_CLEAN);
        sb_add(&sb, "deb http://archive.ubuntu.com/ubuntu jammy main\n");
        vwfile("/etc/apt/sources.list", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_FAIL, "错误发行版"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list");
        CHECK(c && strstr(c, "#deb http://archive.ubuntu.com/ubuntu jammy main\n"));
        CHECK(c && strstr(c, "deb http://deb.debian.org/debian bookworm main\n"));
        free(c);
    }
}

/* ---------- P1-6/8、P2-11/12/16/20 Mint 源 ---------- */
static void test_mint_sources(void)
{
    const struct check_item *it = find_item("mint_sources_policy");
    CHECK(it != NULL);
    if (!it) return;
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", MINT_CLEAN);
    CHECK(scan_status(it) == F_PASS);
    /* P2-16 缺 jammy-updates FAIL */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb http://packages.linuxmint.com victoria main upstream import backport\n"
           "deb http://archive.ubuntu.com/ubuntu jammy main\n"
           "deb http://security.ubuntu.com/ubuntu jammy-security main\n");
    CHECK(scan_has_status(it, F_FAIL, "jammy-updates"));
    /* P2-11 deb-src 不算仓库存在 */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb-src http://packages.linuxmint.com victoria main upstream\n"
           "deb-src http://security.ubuntu.com/ubuntu jammy-security main\n"
           "deb-src http://archive.ubuntu.com/ubuntu jammy-updates main\n");
    CHECK(scan_has_status(it, F_FAIL, "缺少 Mint 官方源"));
    CHECK(scan_has_status(it, F_FAIL, "缺少 Ubuntu 安全"));
    /* .sources Types: deb-src 同理；Enabled: no 不计入且不判错 */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/mint.sources",
           "Types: deb-src\nURIs: http://packages.linuxmint.com\n"
           "Suites: victoria\nComponents: main upstream\n"
           "\n"
           "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
           "Suites: jammy-security\nComponents: main\nEnabled: no\n"
           "\n"
           "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: focal focal-updates\nComponents: main\nEnabled: no\n");
    CHECK(scan_has_status(it, F_FAIL, "缺少 Mint 官方源"));
    CHECK(scan_has_status(it, F_FAIL, "缺少 Ubuntu 安全"));
    CHECK(!scan_has_status(it, F_FAIL, "含代号 focal"));
    /* deep13 B：缺失官方源由 fix 补齐（旧口径不自动修、返回 2） */
    CHECK(fix_returns(it, 0));
    /* P1-6 .sources 坏段整段注释、好段字节不变 */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", MINT_CLEAN);
    vwfile("/etc/apt/sources.list.d/bad.sources",
           "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: focal\nComponents: main\n"
           "\n"
           "Types: deb\nURIs: https://vendor.example.com/repo\n"
           "Suites: stable\nComponents: main\n");
    CHECK(scan_has_status(it, F_FAIL, "含代号 focal"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list.d/bad.sources");
        CHECK(c && strstr(c, "#Types: deb\n#URIs: http://archive.ubuntu.com/ubuntu\n#Suites: focal\n#Components: main\n"));
        CHECK(c && strstr(c, "\nTypes: deb\nURIs: https://vendor.example.com/repo\nSuites: stable\nComponents: main\n"));
        free(c);
    }
    /* cdrom .sources 整段注释 */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", MINT_CLEAN);
    vwfile("/etc/apt/sources.list.d/cdrom.sources",
           "Types: deb\nURIs: cdrom:[Linux Mint 21]/\nSuites: jammy\nComponents: main\n");
    CHECK(scan_has_status(it, F_FAIL, "CD-ROM"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list.d/cdrom.sources");
        CHECK(c && strstr(c, "#Types: deb\n#URIs: cdrom:"));
        CHECK(c && strstr(c, "#Suites: jammy\n#Components: main\n"));
        free(c);
    }
    /* P2-12/U2 第三方含 ubuntu 路径、伪造域名：不判错、不修；
     * 2026-12-12m V5 起伪造域名另给 WARN（此前 PASS 无告警） */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", MINT_CLEAN);
    vwfile("/etc/apt/sources.list.d/docker.list",
           "deb https://download.docker.com/linux/ubuntu jammy stable\n"
           "deb https://packages.linuxmint.com.evil.example victoria main\n"
           "deb https://security.ubuntu.com.evil.example/ubuntu focal-security main\n");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "仿冒"));
    CHECK(fix_returns(it, 2));
    /* U1 同类：jammy+ 只注释该行 */
    reset_env(); write_mint21();
    {
        struct sbuf sb; sb_init(&sb); sb_add(&sb, MINT_CLEAN);
        sb_add(&sb, "deb http://archive.ubuntu.com/ubuntu jammy+ main\n");
        vwfile("/etc/apt/sources.list.d/official-package-repositories.list", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_FAIL, "jammy+"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list.d/official-package-repositories.list");
        CHECK(c && strstr(c, "\ndeb http://archive.ubuntu.com/ubuntu jammy main"));
        CHECK(c && strstr(c, "#deb http://archive.ubuntu.com/ubuntu jammy+ main\n"));
        free(c);
    }
    /* P2-20/疑似9 事实优先：noble 事实 + EV jammy，noble 源不误判 */
    reset_env();
    vwfile("/etc/os-release",
           "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\n"
           "VERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n");
    vwfile("/etc/linuxmint/info", "RELEASE=22\nCODENAME=wilma\nEDITION=\"Cinnamon\"\n");
    set_cfg("[profile.effective]\n"
            "checks.mint_release_identity.expected_values.expected_ubuntu_codename = jammy\n");
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb http://packages.linuxmint.com wilma main upstream import backport\n"
           "deb http://archive.ubuntu.com/ubuntu noble main\n"
           "deb http://archive.ubuntu.com/ubuntu noble-updates main\n"
           "deb http://security.ubuntu.com/ubuntu noble-security main\n");
    CHECK(scan_status(it) == F_PASS);
}

/* ---------- P1-7 apt_sources .sources 整段处理 ---------- */
static void test_apt_sources_sources(void)
{
    const struct check_item *it = find_item("apt_sources");
    CHECK(it != NULL);
    if (!it) return;
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/bad.sources",
           "Types: deb\nURIs: cdrom:[Mint]/\nSuites: jammy\nComponents: main\n"
           "\n"
           "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: jammy jammy-security\nComponents: main\n"
           "\n"
           "Types: deb deb-src\nURIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: jammy-updates\nComponents: main\n"
           "\n"
           "Types: deb\nURIs: https://vendor.example.com/repo\n"
           "Suites: stable\nComponents: main\nTrusted: yes\n");
    CHECK(scan_has_status(it, F_FAIL, "cdrom"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/apt/sources.list.d/bad.sources");
        CHECK(c && strstr(c, "#Types: deb\n#URIs: cdrom:"));
        CHECK(c && strstr(c, "#Suites: jammy\n#Components: main\n"));
        CHECK(c && strstr(c, "\nTypes: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: jammy jammy-security\n"));
        CHECK(c && strstr(c, "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: jammy-updates\n"));
        CHECK(c && !strstr(c, "deb-src"));
        CHECK(c && strstr(c, "#Types: deb\n#URIs: https://vendor.example.com/repo\n#Suites: stable\n#Components: main\n#Trusted: yes\n"));
        free(c);
    }
    /* Enabled: no 段不判定、不修 */
    reset_env(); write_mint21();
    vwfile("/etc/apt/sources.list.d/off.sources",
           "Types: deb\nURIs: cdrom:[Mint]/\nSuites: jammy\nComponents: main\nEnabled: no\n"
           "\n"
           "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
           "Suites: jammy-security\nComponents: main\n");
    CHECK(!scan_has_status(it, F_FAIL, "cdrom"));
    CHECK(fix_returns(it, 2));
}

/* ---------- P0-2/P1-11 服务清单按平台拆分 ---------- */
static char *install_systemctl_stub(const char *name)
{
    char *stub = spath(name);
    mkdir_p(stub, 0755);
    struct sbuf sb; sb_init(&sb);
    sb_add(&sb, "#!/bin/sh\nd=\""); sb_add(&sb, stub);
    sb_add(&sb, "/svcstate\"\nmkdir -p \"$d\"\nop=\"$1\"\nunit=\"$3\"\n"
                "case \"$op\" in\n"
                " is-enabled) if [ -f \"$d/$unit.disabled\" ]; then echo disabled; exit 1; fi; echo enabled; exit 0;;\n"
                " is-active) if [ -f \"$d/$unit.stopped\" ]; then echo inactive; exit 3; fi; echo active; exit 0;;\n"
                " disable|mask) : > \"$d/$unit.disabled\"; exit 0;;\n"
                " stop) : > \"$d/$unit.stopped\"; exit 0;;\n"
                " *) exit 0;;\nesac\n");
    char *p = str_fmt("%s/systemctl", stub);
    wfile(p, sb.buf ? sb.buf : "");
    chmod(p, 0755);
    free(p); sb_free(&sb);
    const char *old = getenv("PATH");
    snprintf(g_old_path, sizeof(g_old_path), "%s", old ? old : "/usr/bin:/bin");
    char *np = str_fmt("%s:%s", stub, g_old_path);
    setenv("PATH", np, 1);
    free(np);
    eng_probe_refresh();
    return stub;
}
static void remove_systemctl_stub(char *stub)
{
    setenv("PATH", g_old_path, 1);
    eng_probe_refresh();
    spath_release(stub);
}
static int stub_disabled(const char *stub, const char *unit)
{
    char *p = str_fmt("%s/svcstate/%s.disabled", stub, unit);
    int ok = access(p, F_OK) == 0;
    free(p); return ok;
}
static void test_services_deny(void)
{
    const struct check_item *it = find_item("services_deny");
    CHECK(it != NULL);
    if (!it) return;
    if (eng_probe()->svc != SVC_SYSTEMD) { g_skip++; printf("SKIP services_deny no systemd\n"); return; }
    /* Mint 默认：vsftpd 保、nginx/squid/dovecot 禁 */
    reset_env(); write_mint21();
    {
        char *stub = install_systemctl_stub("svcstub-mint");
        CHECK(!scan_has_status(it, F_FAIL, "vsftpd"));
        CHECK(scan_has_status(it, F_FAIL, "nginx"));
        CHECK(scan_has_status(it, F_FAIL, "squid"));
        CHECK(scan_has_status(it, F_FAIL, "dovecot"));
        CHECK(real_fix(it) == 0);
        CHECK(!stub_disabled(stub, "vsftpd"));
        CHECK(stub_disabled(stub, "nginx"));
        CHECK(stub_disabled(stub, "squid"));
        CHECK(stub_disabled(stub, "dovecot"));
        CHECK(scan_status(it) == F_PASS);
        remove_systemctl_stub(stub);
    }
    /* deep15: 通用 Debian 不固定禁 apache2/vsftpd（scenario/
     * cp-debian EV deny_services_extra 决定），nginx 不在清单 */
    reset_env(); write_debian12();
    {
        char *stub = install_systemctl_stub("svcstub-deb");
        CHECK(!scan_has_status(it, F_FAIL, "apache2"));
        CHECK(!scan_has_status(it, F_FAIL, "vsftpd"));
        CHECK(!scan_has_status(it, F_FAIL, "nginx"));
        CHECK(real_fix(it) == 0);
        CHECK(!stub_disabled(stub, "apache2"));
        CHECK(!stub_disabled(stub, "vsftpd"));
        CHECK(!stub_disabled(stub, "nginx"));
        remove_systemctl_stub(stub);
    }
    /* cp-debian EV 声明后 apache2/vsftpd 禁 */
    reset_env(); write_debian12();
    set_cfg("[profile.effective]\n"
            "checks.services_deny.expected_values.deny_services_extra = apache2 vsftpd\n");
    {
        char *stub = install_systemctl_stub("svcstub-deb2");
        CHECK(scan_has_status(it, F_FAIL, "apache2"));
        CHECK(scan_has_status(it, F_FAIL, "vsftpd"));
        CHECK(real_fix(it) == 0);
        CHECK(stub_disabled(stub, "apache2"));
        CHECK(stub_disabled(stub, "vsftpd"));
        remove_systemctl_stub(stub);
    }
    /* required_services 豁免 deny（内部一致性） */
    reset_env(); write_mint21();
    set_cfg("[linux.services]\ndeny_services = vsftpd\n"
            "[scenario]\nrequired_services = vsftpd\n");
    {
        char *stub = install_systemctl_stub("svcstub-req");
        CHECK(scan_status(it) == F_PASS);
        CHECK(fix_returns(it, 2));
        remove_systemctl_stub(stub);
    }
}

/* ---------- P1-15/P2-19 sysctl 与 permissions 合并语义 ---------- */
static void write_sysctl_baseline(const char *rfc)
{
    vwfile("/proc/sys/net/ipv4/ip_forward", "0\n");
    vwfile("/proc/sys/net/ipv4/conf/all/send_redirects", "0\n");
    vwfile("/proc/sys/net/ipv4/conf/all/accept_redirects", "0\n");
    vwfile("/proc/sys/net/ipv4/conf/all/accept_source_route", "0\n");
    vwfile("/proc/sys/net/ipv4/conf/all/log_martians", "1\n");
    vwfile("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "1\n");
    vwfile("/proc/sys/net/ipv4/conf/all/rp_filter", "1\n");
    vwfile("/proc/sys/kernel/randomize_va_space", "2\n");
    vwfile("/proc/sys/fs/suid_dumpable", "0\n");
    vwfile("/proc/sys/fs/protected_hardlinks", "1\n");
    vwfile("/proc/sys/fs/protected_symlinks", "1\n");
    vwfile("/proc/sys/kernel/yama/ptrace_scope", "1\n");
    vwfile("/proc/sys/kernel/dmesg_restrict", "1\n");
    vwfile("/proc/sys/kernel/kptr_restrict", "2\n");
    vwfile("/proc/sys/net/ipv4/tcp_syncookies", "1\n");
    vwfile("/proc/sys/net/ipv4/tcp_rfc1337", rfc);
    /* A-P2-1：EV 键 + ASLR 加落盘核对，未落盘 WARN（scan 总状态
     * 不再 PASS）；夹具补正确落盘值。ip_forward 不写：Debian 子例
     * 用 params 覆盖其期望为 1，落盘 0 会与覆盖值冲突报 FAIL。 */
    vwfile("/etc/sysctl.d/99-ccs-audit.conf",
           "kernel.randomize_va_space = 2\n"
           "net.ipv4.tcp_syncookies = 1\n"
           "net.ipv4.tcp_rfc1337 = 1\n");
}
static void test_sysctl_permissions(void)
{
    const struct check_item *it = find_item("sysctl");
    CHECK(it != NULL);
    if (!it) return;
    /* Mint tcp_rfc1337=0 FAIL、=1 PASS（P1-15） */
    reset_env(); write_mint21(); write_sysctl_baseline("0\n");
    CHECK(scan_has_status(it, F_FAIL, "tcp_rfc1337"));
    reset_env(); write_mint21(); write_sysctl_baseline("1\n");
    /* deep17 P2-6：运行时合规未持久化 = WARN（不再 PASS） */
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "未落盘持久化"));
    /* Debian 无此项要求：rfc=0 不 FAIL */
    reset_env(); write_debian12(); write_sysctl_baseline("0\n");
    CHECK(!scan_has_status(it, F_FAIL, "tcp_rfc1337"));
    /* P2-19/疑似10 配置单条 params 不丢基线：基线错值仍 FAIL */
    reset_env(); write_debian12(); write_sysctl_baseline("1\n");
    vwfile("/proc/sys/net/ipv4/ip_forward", "1\n");
    set_cfg("[linux.sysctl]\nparams = net.ipv4.tcp_rfc1337=1\n");
    CHECK(scan_has_status(it, F_FAIL, "ip_forward"));
    /* 同键覆盖：params 改 ip_forward 期望为 1 后不再 FAIL 该键 */
    set_cfg("[linux.sysctl]\nparams = net.ipv4.ip_forward=1\n");
    CHECK(!scan_has_status(it, F_FAIL, "ip_forward"));
    /* permissions 单条 file_modes 不丢基线 */
    const struct check_item *pm = find_item("permissions");
    CHECK(pm != NULL);
    if (!pm) return;
    reset_env(); write_debian12();
    vwfile("/etc/shadow", "root:*:1:0:99999:7:::\n");
    { char *p = vpath("/etc/shadow"); chmod(p, 0666); free(p); }
    vwfile("/etc/custom.conf", "x\n");
    { char *p = vpath("/etc/custom.conf"); chmod(p, 0644); free(p); }
    set_cfg("[linux.permissions]\nfile_modes = /etc/custom.conf:644\n");
    CHECK(scan_has_status(pm, F_FAIL, "/etc/shadow"));
}

/* ---------- P1-16 vsftpd 仅匿名 ---------- */
static void test_vsftpd_anon(void)
{
    const struct check_item *it = find_item("mint_vsftpd_anon");
    CHECK(it != NULL);
    if (!it) return;
    reset_env(); write_mint21();
    set_cfg("[scenario]\nrequired_services = vsftpd\n");
    vwfile("/etc/vsftpd.conf",
           "listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nanon_root=/srv/ftp\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "anonymous_enable"));
    CHECK(scan_has_status(it, F_FAIL, "local_enable"));
    CHECK(scan_has_status(it, F_FAIL, "anon_root"));
    CHECK(real_fix(it) == 0);
    {
        char *c = vread("/etc/vsftpd.conf");
        CHECK(c && strstr(c, "anonymous_enable=YES"));
        CHECK(c && strstr(c, "local_enable=NO"));
        CHECK(c && strstr(c, "anon_root=/var/ftp"));
        free(c);
    }
    CHECK(scan_status(it) == F_PASS ||
          (scan_status(it) == F_WARN && scan_has_status(it, F_WARN, "属主")));
    /* 缺键补齐；非 Mint 不适用 */
    reset_env(); write_mint21();
    set_cfg("[scenario]\nrequired_services = vsftpd\n");
    vwfile("/etc/vsftpd.conf", "listen=YES\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(real_fix(it) == 0);
    CHECK(scan_status(it) == F_PASS ||
          (scan_status(it) == F_WARN && scan_has_status(it, F_WARN, "属主")));
    reset_env(); write_debian12();
    vwfile("/etc/vsftpd.conf", "anonymous_enable=NO\n");
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ---------- P2-29/疑似5 minlen/remember Mint 落点 ---------- */
static void test_pam_mint_landing(void)
{
    const struct check_item *pw = find_item("passwd_policy");
    const struct check_item *ph = find_item("pam_pwhistory");
    CHECK(pw != NULL && ph != NULL);
    if (!pw || !ph) return;
    reset_env(); write_mint21();
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf", "# pwquality\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3\n"
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n");
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.minlen = 10\n"
            "checks.pwquality_config.expected_values.minlen = 10\n");
    CHECK(real_fix(pw) == 0);
    {
        char *c = vread("/etc/pam.d/common-password");
        CHECK(c && strstr(c, "pam_unix.so obscure yescrypt minlen=10"));
        free(c);
    }
    CHECK(scan_has_status(pw, F_PASS, "minlen=10"));
    /* remember 写 pam_unix 行（Mint Key 方法），scan 认该落点 */
    CHECK(scan_status(ph) == F_FAIL);
    CHECK(real_fix(ph) == 0);
    {
        char *c = vread("/etc/pam.d/common-password");
        CHECK(c && strstr(c, "pam_unix.so obscure yescrypt minlen=10 remember=5"));
        free(c);
    }
    CHECK(scan_status(ph) == F_PASS);
    /* Debian 落点不变：minlen 在 pam_pwquality、remember 在 pam_pwhistory */
    reset_env(); write_debian12();
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf", "# pwquality\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3\n"
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n");
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.minlen = 12\n"
            "checks.pwquality_config.expected_values.minlen = 12\n");
    CHECK(real_fix(pw) == 0);
    CHECK(real_fix(ph) == 0);
    {
        char *c = vread("/etc/pam.d/common-password");
        CHECK(c && strstr(c, "pam_pwquality.so retry=3 minlen=12"));
        CHECK(c && strstr(c, "pam_pwhistory.so remember=5"));
        CHECK(c && !strstr(c, "pam_unix.so obscure yescrypt minlen"));
        free(c);
    }
}

/* ---------- P2-27 AppArmor 分母 ---------- */
static void test_apparmor_ratio(void)
{
    const struct check_item *it = find_item("debian_apparmor_enforce");
    CHECK(it != NULL);
    if (!it) return;
    reset_env(); write_debian12();
    {
        struct sbuf sb; sb_init(&sb);
        sb_add(&sb, "/usr/sbin/sshd (enforce)\n");
        for (int i = 0; i < 50; i++) sb_addf(&sb, "profile%d (unconfined)\n", i);
        vwfile("/sys/kernel/security/apparmor/profiles", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_status(it) == F_FAIL);
    CHECK(!scan_has_status(it, F_PASS, "全部"));
    reset_env(); write_debian12();
    {
        struct sbuf sb; sb_init(&sb);
        for (int i = 0; i < 9; i++) sb_addf(&sb, "profile%d (enforce)\n", i);
        sb_add(&sb, "profileX (complain)\n");
        vwfile("/sys/kernel/security/apparmor/profiles", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    CHECK(scan_has_status(it, F_PASS, "90%"));
}

/* ---------- U1 审计：配置字面量进 FS_COMMENT 模式须转义 ---------- */
static void test_fs_comment_escape(void)
{
    const struct check_item *km = find_item("kernel_modules");
    CHECK(km != NULL);
    if (km) {
        reset_env(); write_debian12();
        vwfile("/etc/modules", "foo\nfoo+bar\nfoobar\n");
        set_cfg("[linux.system]\ndangerous_modules = foo+bar\n");
        int rc = -99;
        char *log = dry_fix_log(km, &rc);
        CHECK(rc == 0);
        CHECK(log && strstr(log, "foo\\+bar"));
        free(log);
    }
    const struct check_item *hosts = find_item("hosts");
    CHECK(hosts != NULL);
    if (hosts) {
        reset_env(); write_debian12();
        vwfile("/etc/hosts", "127.0.0.1 localhost\n1.2.3.4 example.com\n1.2.3.5 exampleXcom\n");
        set_cfg("[core]\ndestructive = true\n"
                "[linux.network]\nhosts_watch_domains = example.com\n");
        int rc = -99;
        char *log = dry_fix_log(hosts, &rc);
        CHECK(log && strstr(log, "example\\.com"));
        free(log);
    }
}

void run_fix20261211l_shardc_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20261211l-shardc-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "shardc: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", "", 1);
    {
        char *vr = spath("vroot");
        snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
        spath_release(vr);
    }
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    unsetenv("CCS_AUDIT_OUT_DIR");

    test_debian_identity();
    test_debian_sources_u1u2();
    test_mint_sources();
    test_apt_sources_sources();
    test_services_deny();
    test_sysctl_permissions();
    test_vsftpd_anon();
    test_pam_mint_landing();
    test_apparmor_ratio();
    test_fs_comment_escape();

    reset_cfg();
    unsetenv("CCS_AUDIT_ROOT");
    printf("selftest_fix20261211l_shardc: PASS %d / FAIL %d / SKIP %d\n", g_pass, g_fail, g_skip);
    if (g_devnull) fclose(g_devnull);
}
