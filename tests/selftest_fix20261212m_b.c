/* selftest_fix20261212m_b.c — 2026-12-12m 分片 B：软件源解析 V2–V5 回归组。
 * V2 Enabled/Trusted 布尔取值补全 apt 集（on/off/enable/disable/with/without）
 *    + 无法识别值 fail-closed；V3 CRLF .sources/.list 不误判、fix+undo
 *    逐字节还原；V4 deb822 字段名大小写不敏感（含 legacy trusted 选项键）；
 *    V5 后缀仿冒官方域名 WARN（不自动修改），合法镜像不误伤。
 * 全部夹具在 mkdtemp 沙箱 fake-root 内，经 registry 按 id 找检查项。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0;
static int g_cfgseq = 0;

int fix20261212m_b_selftest_failures(void) { return g_fail; }
int fix20261212m_b_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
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
    if (!f) { fprintf(stderr, "selftest_fix20261212m_b: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212m_b: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    cfg_reset();
    set_cfg("[core]\n"
            "destructive = false\n"
            "quarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.debian_security_sources.expected_values.security_suite =\n");
}
static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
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
static int scan_status(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int s = findings_status(&f);
    findings_free(&f);
    return s;
}
/* dry-run fix：返回 fix 返回码，动作数经 n_out 带出。 */
static int fix_dry(const struct check_item *it, int *n_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 1);
    int rc = t ? it->fix(t) : -99;
    if (n_out) *n_out = t ? txn_action_count(t) : -1;
    if (t) txn_free(t);
    txn_round_end(r);
    return rc;
}

static void write_debian12(void)
{
    reset_env();
    vwfile("/etc/os-release",
           "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n"
           "VERSION_CODENAME=bookworm\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n");
    vwfile("/etc/debian_version", "12.7\n");
    char *p = vpath("/var/lib/dpkg");
    mkdir_p(p, 0755);
    free(p);
    vwfile("/var/lib/dpkg/status", "");
}
static void write_mint21(void)
{
    reset_env();
    vwfile("/etc/os-release",
           "NAME=\"Linux Mint\"\nVERSION=\"21.2 (Victoria)\"\nID=linuxmint\n"
           "ID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"21.2\"\n"
           "VERSION_CODENAME=victoria\nUBUNTU_CODENAME=jammy\n");
    vwfile("/etc/linuxmint/info",
           "RELEASE=21.2\nCODENAME=victoria\nEDITION=\"Cinnamon\"\n");
}

static const char *DEB_MAIN_STANZA =
    "Types: deb\n"
    "URIs: http://deb.debian.org/debian\n"
    "Suites: bookworm bookworm-updates\n"
    "Components: main\n"
    "\n";
static const char *MINT_CLEAN_LIST =
    "deb http://packages.linuxmint.com victoria main upstream import backport\n"
    "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\n"
    "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted universe multiverse\n"
    "deb http://security.ubuntu.com/ubuntu jammy-security main restricted universe multiverse\n";

/* ---- V2：Enabled 取值（Debian 安全源段）---- */
static void test_v2_debian_enabled(void)
{
    const struct check_item *it = find_item("debian_security_sources");
    CHECK(it != NULL);
    if (!it) return;
    static const char *const off_vals[] = {
        "off", "disable", "without", "OFF", "Disable", "WITHOUT", "no", "false", "0", NULL };
    static const char *const on_vals[] = {
        "on", "enable", "with", "ON", "Enable", "WITH", "yes", "true", "1", NULL };
    for (int i = 0; off_vals[i]; i++) {
        write_debian12();
        char *c = str_fmt("%sTypes: deb\nURIs: http://security.debian.org/debian-security\n"
                          "Suites: bookworm-security\nComponents: main\nEnabled: %s\n",
                          DEB_MAIN_STANZA, off_vals[i]);
        vwfile("/etc/apt/sources.list.d/debian.sources", c);
        free(c);
        CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
        CHECK(scan_has_status(it, F_WARN, "官方安全源已停用"));
        CHECK(!scan_has_status(it, F_PASS, "Debian 安全源存在"));
    }
    for (int i = 0; on_vals[i]; i++) {
        write_debian12();
        char *c = str_fmt("%sTypes: deb\nURIs: http://security.debian.org/debian-security\n"
                          "Suites: bookworm-security\nComponents: main\nEnabled: %s\n",
                          DEB_MAIN_STANZA, on_vals[i]);
        vwfile("/etc/apt/sources.list.d/debian.sources", c);
        free(c);
        CHECK(scan_has_status(it, F_PASS, "Debian 安全源存在"));
        CHECK(scan_status(it) == F_PASS);
    }
    /* 无法识别值：fail-closed——按停用处理（不计入安全源）+ WARN 明示 */
    write_debian12();
    char *c = str_fmt("%sTypes: deb\nURIs: http://security.debian.org/debian-security\n"
                      "Suites: bookworm-security\nComponents: main\nEnabled: maybe\n",
                      DEB_MAIN_STANZA);
    vwfile("/etc/apt/sources.list.d/debian.sources", c);
    free(c);
    CHECK(scan_has_status(it, F_FAIL, "缺少 Debian 安全源"));
    CHECK(scan_has_status(it, F_WARN, "Enabled"));
    CHECK(!scan_has_status(it, F_PASS, "Debian 安全源存在"));
}

/* ---- V2：Enabled 取值（Mint 侧 Ubuntu 安全源段）---- */
static void test_v2_mint_enabled(void)
{
    const struct check_item *it = find_item("mint_sources_policy");
    CHECK(it != NULL);
    if (!it) return;
    static const char *const off_vals[] = { "off", "disable", "without", NULL };
    static const char *const on_vals[] = { "on", "enable", "with", NULL };
    for (int i = 0; off_vals[i]; i++) {
        write_mint21();
        char *c = str_fmt(
            "Types: deb\nURIs: http://packages.linuxmint.com\nSuites: victoria\n"
            "Components: main upstream import backport\n\n"
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
            "Suites: jammy jammy-updates\nComponents: main\n\n"
            "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
            "Suites: jammy-security\nComponents: main\nEnabled: %s\n", off_vals[i]);
        vwfile("/etc/apt/sources.list.d/official.sources", c);
        free(c);
        CHECK(scan_has_status(it, F_FAIL, "缺少 Ubuntu 安全更新源"));
        CHECK(!scan_has_status(it, F_PASS, "Ubuntu 安全更新源存在"));
    }
    for (int i = 0; on_vals[i]; i++) {
        write_mint21();
        char *c = str_fmt(
            "Types: deb\nURIs: http://packages.linuxmint.com\nSuites: victoria\n"
            "Components: main upstream import backport\n\n"
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
            "Suites: jammy jammy-updates\nComponents: main\n\n"
            "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
            "Suites: jammy-security\nComponents: main\nEnabled: %s\n", on_vals[i]);
        vwfile("/etc/apt/sources.list.d/official.sources", c);
        free(c);
        CHECK(scan_has_status(it, F_PASS, "Ubuntu 安全更新源存在"));
        CHECK(scan_status(it) == F_PASS);
    }
    /* Mint 无法识别值同样 fail-closed */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official.sources",
           "Types: deb\nURIs: http://packages.linuxmint.com\nSuites: victoria\n"
           "Components: main upstream import backport\n\n"
           "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: jammy jammy-updates\nComponents: main\n\n"
           "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
           "Suites: jammy-security\nComponents: main\nEnabled: perhaps\n");
    CHECK(scan_has_status(it, F_FAIL, "缺少 Ubuntu 安全更新源"));
    CHECK(scan_has_status(it, F_WARN, "Enabled"));
}

/* ---- V2 同类：通用 apt_sources 的 Trusted / legacy trusted= / apt.conf 开关 ---- */
static void test_v2_apt_sources_bool(void)
{
    const struct check_item *it = find_item("apt_sources");
    CHECK(it != NULL);
    if (!it) return;
    /* deb822 Trusted: on/enable/with → 绕过签名校验 FAIL */
    static const char *const trusted_on[] = { "on", "enable", "with", "ON", NULL };
    for (int i = 0; trusted_on[i]; i++) {
        write_debian12();
        char *c = str_fmt("Types: deb\nURIs: http://deb.debian.org/debian\n"
                          "Suites: bookworm-security\nComponents: main\nTrusted: %s\n",
                          trusted_on[i]);
        vwfile("/etc/apt/sources.list.d/x.sources", c);
        free(c);
        CHECK(scan_has_status(it, F_FAIL, "trusted"));
    }
    /* Trusted: off/disable/without → 不判 */
    static const char *const trusted_off[] = { "off", "disable", "without", NULL };
    for (int i = 0; trusted_off[i]; i++) {
        write_debian12();
        char *c = str_fmt("Types: deb\nURIs: http://deb.debian.org/debian\n"
                          "Suites: bookworm-security\nComponents: main\nTrusted: %s\n",
                          trusted_off[i]);
        vwfile("/etc/apt/sources.list.d/x.sources", c);
        free(c);
        CHECK(!scan_has_status(it, F_FAIL, "trusted"));
    }
    /* Trusted 无法识别值：fail-closed 按 trusted 判 */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/x.sources",
           "Types: deb\nURIs: http://deb.debian.org/debian\n"
           "Suites: bookworm-security\nComponents: main\nTrusted: maybe\n");
    CHECK(scan_has_status(it, F_FAIL, "trusted"));
    /* Enabled: off 段内 Trusted: yes 不判（apt 不读停用段） */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/x.sources",
           "Types: deb\nURIs: http://deb.debian.org/debian\n"
           "Suites: bookworm-security\nComponents: main\nTrusted: yes\nEnabled: off\n");
    CHECK(!scan_has_status(it, F_FAIL, "trusted"));
    /* legacy [trusted=on] / [Trusted=YES] / [arch=amd64 trusted=enable] → FAIL */
    static const char *const legacy_bad[] = {
        "deb [trusted=on] http://deb.debian.org/debian bookworm-security main\n",
        "deb [Trusted=YES] http://deb.debian.org/debian bookworm-security main\n",
        "deb [arch=amd64 trusted=enable] http://deb.debian.org/debian bookworm-security main\n",
        "deb [trusted=maybe] http://deb.debian.org/debian bookworm-security main\n",
        NULL };
    for (int i = 0; legacy_bad[i]; i++) {
        write_debian12();
        vwfile("/etc/apt/sources.list", legacy_bad[i]);
        CHECK(scan_has_status(it, F_FAIL, "trusted"));
    }
    /* legacy [trusted=off]/[trusted=disable] → 不判；注释行不判 */
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb [trusted=off] http://deb.debian.org/debian bookworm-security main\n"
           "# deb [trusted=yes] http://deb.debian.org/debian bookworm main\n");
    CHECK(!scan_has_status(it, F_FAIL, "trusted"));
    /* apt.conf.d 布尔开关的 apt 取值：AllowUnauthenticated on/yes/1、
     * Verify-Peer off/disable 均应判 FAIL */
    static const char *const conf_bad[] = {
        "APT::Get::AllowUnauthenticated \"on\";\n",
        "Acquire::AllowInsecureRepositories \"enable\";\n",
        "Acquire::https::Verify-Peer \"off\";\n",
        "Acquire::https::Verify-Host \"disable\";\n",
        NULL };
    for (int i = 0; conf_bad[i]; i++) {
        write_debian12();
        vwfile("/etc/apt/sources.list",
               "deb http://security.debian.org/debian-security bookworm-security main\n");
        vwfile("/etc/apt/apt.conf.d/99bad", conf_bad[i]);
        CHECK(scan_has_status(it, F_FAIL, "关闭包校验"));
    }
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://security.debian.org/debian-security bookworm-security main\n");
    vwfile("/etc/apt/apt.conf.d/99ok",
           "APT::Get::AllowUnauthenticated \"off\";\n"
           "Acquire::https::Verify-Peer \"on\";\n");
    CHECK(!scan_has_status(it, F_FAIL, "关闭包校验"));
}

/* ---- V3：CRLF ---- */
static void test_v3_crlf(void)
{
    const struct check_item *deb = find_item("debian_security_sources");
    const struct check_item *mint = find_item("mint_sources_policy");
    CHECK(deb != NULL && mint != NULL);
    if (!deb || !mint) return;
    /* CRLF deb822 三仓全 PASS */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\r\nURIs: http://deb.debian.org/debian\r\n"
           "Suites: bookworm bookworm-updates\r\nComponents: main\r\n"
           "\r\n"
           "Types: deb\r\nURIs: http://security.debian.org/debian-security\r\n"
           "Suites: bookworm-security\r\nComponents: main\r\n");
    CHECK(scan_status(deb) == F_PASS);
    CHECK(scan_has_status(deb, F_PASS, "Debian 主源存在"));
    CHECK(scan_has_status(deb, F_PASS, "Debian 更新源存在"));
    CHECK(scan_has_status(deb, F_PASS, "Debian 安全源存在"));
    /* CRLF legacy .list 三仓全 PASS */
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\r\n"
           "deb http://deb.debian.org/debian bookworm-updates main\r\n"
           "deb http://security.debian.org/debian-security bookworm-security main\r\n");
    CHECK(scan_status(deb) == F_PASS);
    /* 混合行尾 */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\nURIs: http://deb.debian.org/debian\r\n"
           "Suites: bookworm bookworm-updates\nComponents: main\r\n"
           "\n"
           "Types: deb\r\nURIs: http://security.debian.org/debian-security\n"
           "Suites: bookworm-security\r\nComponents: main\n");
    CHECK(scan_status(deb) == F_PASS);
    /* Mint CRLF deb822 */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official.sources",
           "Types: deb\r\nURIs: http://packages.linuxmint.com\r\nSuites: victoria\r\n"
           "Components: main upstream import backport\r\n\r\n"
           "Types: deb\r\nURIs: http://archive.ubuntu.com/ubuntu\r\n"
           "Suites: jammy jammy-updates\r\nComponents: main\r\n\r\n"
           "Types: deb\r\nURIs: http://security.ubuntu.com/ubuntu\r\n"
           "Suites: jammy-security\r\nComponents: main\r\n");
    CHECK(scan_status(mint) == F_PASS);
    /* Mint CRLF legacy */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb http://packages.linuxmint.com victoria main upstream import backport\r\n"
           "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\r\n"
           "deb http://archive.ubuntu.com/ubuntu jammy-updates main\r\n"
           "deb http://security.ubuntu.com/ubuntu jammy-security main\r\n");
    CHECK(scan_status(mint) == F_PASS);
}

/* CRLF 文件 fix 后 undo 逐字节还原 */
static void test_v3_crlf_fix_undo(void)
{
    const struct check_item *deb = find_item("debian_security_sources");
    CHECK(deb != NULL);
    if (!deb) return;
    write_debian12();
    static const char *orig =
        "deb http://deb.debian.org/debian bookworm main\r\n"
        "deb http://deb.debian.org/debian bookworm-updates main\r\n"
        "deb http://security.debian.org/debian-security bookworm-security main\r\n"
        "deb cdrom:[Debian GNU/Linux 12]/ bookworm main\r\n";
    vwfile("/etc/apt/sources.list", orig);
    CHECK(scan_has_status(deb, F_FAIL, "CD-ROM"));
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    struct txn *t = txn_new(r, deb->id, 0);
    CHECK(t != NULL);
    if (!t) { txn_round_end(r); spath_release(bd); return; }
    CHECK(deb->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(r);
    char *after = vread("/etc/apt/sources.list");
    CHECK(after != NULL && strstr(after, "#deb cdrom:") != NULL);
    free(after);
    CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
    char *restored = vread("/etc/apt/sources.list");
    CHECK(restored != NULL && strcmp(restored, orig) == 0);
    free(restored);
    spath_release(bd);
}

/* ---- V4：deb822 字段名大小写 ---- */
static void test_v4_field_case(void)
{
    const struct check_item *deb = find_item("debian_security_sources");
    const struct check_item *mint = find_item("mint_sources_policy");
    const struct check_item *apt = find_item("apt_sources");
    CHECK(deb != NULL && mint != NULL && apt != NULL);
    if (!deb || !mint || !apt) return;
    /* 全小写 */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "types: deb\nuris: http://deb.debian.org/debian\n"
           "suites: bookworm bookworm-updates\ncomponents: main\n\n"
           "types: deb\nuris: http://security.debian.org/debian-security\n"
           "suites: bookworm-security\ncomponents: main\nenabled: yes\n");
    CHECK(scan_status(deb) == F_PASS);
    /* 全大写 */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "TYPES: deb\nURIS: http://deb.debian.org/debian\n"
           "SUITES: bookworm bookworm-updates\nCOMPONENTS: main\n\n"
           "TYPES: deb\nURIS: http://security.debian.org/debian-security\n"
           "SUITES: bookworm-security\nCOMPONENTS: main\nENABLED: yes\n");
    CHECK(scan_status(deb) == F_PASS);
    /* 混合大小写 + enabled: off 小写字段名停用安全源 */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "TyPeS: deb\nUrIs: http://deb.debian.org/debian\n"
           "SuItEs: bookworm bookworm-updates\nCoMpOnEnTs: main\n\n"
           "TyPeS: deb\nUrIs: http://security.debian.org/debian-security\n"
           "SuItEs: bookworm-security\neNaBlEd: off\n");
    CHECK(scan_has_status(deb, F_FAIL, "缺少 Debian 安全源"));
    CHECK(scan_has_status(deb, F_PASS, "Debian 主源存在"));
    /* Mint 全小写字段名 */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official.sources",
           "types: deb\nuris: http://packages.linuxmint.com\nsuites: victoria\n"
           "components: main upstream import backport\n\n"
           "types: deb\nuris: http://archive.ubuntu.com/ubuntu\n"
           "suites: jammy jammy-updates\ncomponents: main\n\n"
           "types: deb\nuris: http://security.ubuntu.com/ubuntu\n"
           "suites: jammy-security\ncomponents: main\n");
    CHECK(scan_status(mint) == F_PASS);
    /* 通用 apt_sources：小写 trusted 字段名仍判 */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/x.sources",
           "types: deb\nuris: http://deb.debian.org/debian\n"
           "suites: bookworm-security\ncomponents: main\ntrusted: yes\n");
    CHECK(scan_has_status(apt, F_FAIL, "trusted"));
}

/* ---- V5：后缀仿冒域名 WARN ---- */
static void test_v5_lookalike(void)
{
    const struct check_item *deb = find_item("debian_security_sources");
    const struct check_item *mint = find_item("mint_sources_policy");
    CHECK(deb != NULL && mint != NULL);
    if (!deb || !mint) return;
    /* Debian：仿冒安全源域名（legacy 行）→ WARN，且不算官方、fix 不动它 */
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://deb.debian.org/debian bookworm-updates main\n"
           "deb http://security.debian.org/debian-security bookworm-security main\n"
           "deb http://security.debian.org.evil.example/debian-security bookworm-security main\n");
    CHECK(scan_has_status(deb, F_WARN, "仿冒"));
    CHECK(scan_has_status(deb, F_WARN, "security.debian.org.evil.example"));
    CHECK(scan_status(deb) == F_WARN);
    int nact = -1;
    int rc = fix_dry(deb, &nact);
    CHECK(rc == 2 && nact == 0); /* fix 行为不变：不自动注释仿冒行 */
    /* debian.org.evil.example（官方域名在首部）同样 WARN（deb822 段） */
    write_debian12();
    vwfile("/etc/apt/sources.list.d/debian.sources",
           "Types: deb\nURIs: http://deb.debian.org/debian\n"
           "Suites: bookworm bookworm-updates\nComponents: main\n\n"
           "Types: deb\nURIs: http://security.debian.org/debian-security\n"
           "Suites: bookworm-security\nComponents: main\n\n"
           "Types: deb\nURIs: http://debian.org.evil.example/debian\n"
           "Suites: bookworm\nComponents: main\n");
    CHECK(scan_has_status(deb, F_WARN, "仿冒"));
    /* 合法自定义镜像（含 debian 字样但非完整标签序列）不 WARN */
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb http://deb.debian.org/debian bookworm-updates main\n"
           "deb http://mirror.example.com/debian-security bookworm-security main\n"
           "deb http://debian-mirror.example.com/debian bookworm main\n"
           "deb http://mydebian.org.evil.example/debian bookworm main\n");
    CHECK(!scan_has(deb, "仿冒"));
    CHECK(scan_has_status(deb, F_PASS, "Debian 安全源存在"));
    /* Mint：仿冒 Mint/Ubuntu 官方域名 → WARN，fix 不动 */
    write_mint21();
    char *c = str_fmt("%s"
                      "deb http://packages.linuxmint.com.evil.example victoria main upstream\n"
                      "deb http://security.ubuntu.com.evil.example/ubuntu jammy-security main\n",
                      MINT_CLEAN_LIST);
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", c);
    free(c);
    CHECK(scan_has_status(mint, F_WARN, "仿冒"));
    CHECK(scan_has_status(mint, F_WARN, "packages.linuxmint.com.evil.example"));
    CHECK(scan_has_status(mint, F_WARN, "security.ubuntu.com.evil.example"));
    CHECK(scan_status(mint) == F_WARN);
    nact = -1;
    rc = fix_dry(mint, &nact);
    CHECK(rc == 2 && nact == 0);
    /* Mint 合法镜像不 WARN、真官方源 PASS */
    write_mint21();
    c = str_fmt("%sdeb http://ubuntu-mirror.example.com/ubuntu jammy main\n"
                "deb http://linuxmint-mirror.example.com victoria main\n",
                MINT_CLEAN_LIST);
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", c);
    free(c);
    CHECK(!scan_has(mint, "仿冒"));
    /* deep31 A-P2-7：合法镜像不报仿冒，但非官方 host 镜像记 WARN */
    CHECK(scan_has_status(mint, F_WARN, "非官方 host 镜像"));
    CHECK(scan_status(mint) == F_WARN);
}


/* ---- 共享实现单元断言 + legacy trusted 真 fix ---- */
static void test_unit_helpers(void)
{
    static const char *const tvals[] = {
        "true", "yes", "on", "1", "with", "enable", "TRUE", "On", "ENABLE", " with ", NULL };
    static const char *const fvals[] = {
        "false", "no", "off", "0", "without", "disable", "FALSE", "Off", "DISABLE", NULL };
    static const char *const xvals[] = { "maybe", "", "2", "truex", "enabled", NULL };
    for (int i = 0; tvals[i]; i++) { int b = -1; CHECK(ccs_parse_bool(tvals[i], &b) == 1 && b == 1); }
    for (int i = 0; fvals[i]; i++) { int b = -1; CHECK(ccs_parse_bool(fvals[i], &b) == 1 && b == 0); }
    for (int i = 0; xvals[i]; i++) { int b = -1; CHECK(ccs_parse_bool(xvals[i], &b) == 0 && b == -1); }
    { int b = -1; CHECK(ccs_parse_bool(NULL, &b) == 0 && b == -1); }
    /* 仿冒判定边界 */
    CHECK(ccs_host_lookalike_domain("security.debian.org.evil.example", "debian.org") == 1);
    CHECK(ccs_host_lookalike_domain("debian.org.evil.example", "debian.org") == 1);
    CHECK(ccs_host_lookalike_domain("packages.linuxmint.com.evil.example", "linuxmint.com") == 1);
    CHECK(ccs_host_lookalike_domain("security.debian.org", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("debian.org", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("deb.debian.org.", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("debian-mirror.example.com", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("mydebian.org.evil.example", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("debian.organic.example", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("mirror.example.com", "debian.org") == 0);
    CHECK(ccs_host_lookalike_domain("SECURITY.DEBIAN.ORG.EVIL.EXAMPLE", "debian.org") == 1);
    /* legacy [trusted=on] 真 fix 注释该行、复扫干净 */
    const struct check_item *apt = find_item("apt_sources");
    CHECK(apt != NULL);
    if (!apt) return;
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb [trusted=on] http://deb.debian.org/debian bookworm main\n"
           "deb http://security.debian.org/debian-security bookworm-security main\n");
    CHECK(scan_has_status(apt, F_FAIL, "trusted"));
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, apt->id, 0);
    CHECK(t != NULL);
    if (t) {
        CHECK(apt->fix(t) == 0);
        CHECK(txn_commit(t) == 0);
        txn_free(t);
    }
    txn_round_end(r);
    char *after = vread("/etc/apt/sources.list");
    CHECK(after != NULL && strstr(after, "#deb [trusted=on]") != NULL);
    free(after);
    CHECK(!scan_has_status(apt, F_FAIL, "trusted"));
    /* 同文件 trusted+deb-src+cdrom 三坏行：一次 fix 全注释
     * （行范围整文件写回，不得与 FS_COMMENT 互相覆盖） */
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb [trusted=on] http://mirror.example/debian bookworm main\n"
           "deb-src http://deb.debian.org/debian bookworm main\n"
           "deb cdrom:[Debian GNU/Linux 12]/ bookworm main\n"
           "deb http://security.debian.org/ bookworm-security main\n");
    CHECK(scan_has_status(apt, F_FAIL, "trusted"));
    CHECK(scan_has_status(apt, F_FAIL, "deb-src"));
    CHECK(scan_has_status(apt, F_FAIL, "cdrom"));
    {
        char bkn[64];
        snprintf(bkn, sizeof(bkn), "bk%d", g_bkseq++);
        char *bd2 = spath(bkn);
        struct txn_round *r2 = txn_round_begin(bd2, g_devnull);
        spath_release(bd2);
        struct txn *t2 = txn_new(r2, apt->id, 0);
        CHECK(t2 != NULL);
        if (t2) {
            CHECK(apt->fix(t2) == 0);
            CHECK(txn_commit(t2) == 0);
            txn_free(t2);
        }
        txn_round_end(r2);
    }
    CHECK(!scan_has_status(apt, F_FAIL, "trusted"));
    CHECK(!scan_has_status(apt, F_FAIL, "deb-src"));
    CHECK(!scan_has_status(apt, F_FAIL, "cdrom"));
    /* apt.conf AllowDowngradeToInsecureRepositories 同族开关 */
    write_debian12();
    vwfile("/etc/apt/sources.list",
           "deb http://security.debian.org/debian-security bookworm-security main\n");
    vwfile("/etc/apt/apt.conf.d/99bad",
           "Acquire::AllowDowngradeToInsecureRepositories \"yes\";\n");
    CHECK(scan_has_status(apt, F_FAIL, "关闭包校验"));
}

#endif /* _WIN32 */

void run_fix20261212m_b_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP fix20261212m_b (Windows: POSIX 夹具语义)\n");
    ccs_selftest_note_skip_group();
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261212m-b-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261212m_b: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) { g_fail++; return; }
    ccs_enable_test_root_hooks();
    const char *old = getenv("CCS_AUDIT_ROOT");
    char old_root[PATH_MAX];
    int had_old = 0;
    if (old) { snprintf(old_root, sizeof(old_root), "%s", old); had_old = 1; }
    {
        char *vr = spath("vroot");
        snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
        spath_release(vr);
    }
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_v2_debian_enabled();
    test_v2_mint_enabled();
    test_v2_apt_sources_bool();
    test_v3_crlf();
    test_v3_crlf_fix_undo();
    test_v4_field_case();
    test_v5_lookalike();
    test_unit_helpers();
    reset_env();
    if (had_old) setenv("CCS_AUDIT_ROOT", old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    printf("selftest_fix20261212m_b: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
    fclose(g_devnull);
    g_devnull = NULL;
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261212m_b: 清理沙箱失败：%s\n", g_sandbox);
#endif
}
