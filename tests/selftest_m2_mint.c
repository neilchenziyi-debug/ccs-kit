/* selftest_m2_mint.c — M2 cp-mint 6 项自检（v3 设计文档 §3.4）。
 *
 * 模式与 tests/selftest_linux3.c 一致：mkdtemp 沙箱 + CCS_AUDIT_ROOT，
 * 经 registry 合并表按 id 找项（私有副本里注册表已接线 linux_mint_checks[]）。
 * 每项覆盖 positive / negative / not-applicable（非 Mint 环境不误报）三种夹具；
 * 可修复项另做真 commit 后复扫（仅 FS 安全 fix；svc/卸载类 fix 只做 dry-run
 * 或断言返回 2）。全部文件操作只发生在沙箱内。
 * void runner + int m2_mint_selftest_failures(void) getter（仿 M1 模式）。
 * 本 runner 在全量自检最后运行；每组测试开头 cfg_reset + reset_env，
 * 不依赖也不污染前面各组的配置与夹具。 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <utime.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"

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
    if (!f) { fprintf(stderr, "selftest_m2_mint: cannot write %s\n", path); exit(1); }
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

static void vchmod(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    chmod(p, (mode_t)mode);
    free(p);
}

static void vmkdir(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    mkdir_p(p, (mode_t)mode);
    chmod(p, (mode_t)mode);
    free(p);
}

static void vunlink(const char *abs)
{
    char *p = vpath(abs);
    unlink(p);
    free(p);
}

static void vsymlink(const char *target, const char *abs)
{
    char *p = vpath(abs);
    char *dir = xstrdup(p);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    unlink(p);
    if (symlink(target, p) != 0) { fprintf(stderr, "selftest_m2_mint: cannot symlink %s\n", p); exit(1); }
    free(p);
}

/* 把 fake-root 内文件 mtime 设为 days 天前（stale 夹具用）。 */
static void vage_days(const char *abs, long days)
{
    char *p = vpath(abs);
    struct utimbuf ub;
    ub.actime = ub.modtime = time(NULL) - days * 86400;
    if (utime(p, &ub) != 0) { fprintf(stderr, "selftest_m2_mint: cannot utime %s\n", p); exit(1); }
    free(p);
}

static char *vread(const char *abs)
{
    char *p = vpath(abs);
    FILE *f = fopen(p, "rb");
    free(p);
    if (!f) return NULL;
    char *buf = xmalloc(65536);
    size_t n = fread(buf, 1, 65535, f);
    fclose(f);
    buf[n] = '\0';
    return buf;
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_m2_mint: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

static void reset_cfg(void)
{
    cfg_reset();
    set_cfg("[core]\n"
            "destructive = false\n"
            "quarantine_enabled = true\n"
            "[linux.mint]\n"
            "allowed_sandbox_apps =\n"
            "prohibited_sandbox_apps =\n");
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

static struct txn *mk_txn(const char *item, int dry, struct txn_round **round_out)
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

static void real_fix_ok(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 0, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
}

/* ---- 环境夹具：每次 reset_env 后写一种 OS 身份 ---- */
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    reset_cfg();
}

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
static const char *OS_RELEASE_MINT21 =
    "NAME=\"Linux Mint\"\n"
    "VERSION=\"21.2 (Victoria)\"\n"
    "ID=linuxmint\n"
    "ID_LIKE=\"ubuntu debian\"\n"
    "PRETTY_NAME=\"Linux Mint 21.2\"\n"
    "VERSION_ID=\"21.2\"\n"
    "VERSION_CODENAME=victoria\n"
    "UBUNTU_CODENAME=jammy\n";
static const char *MINT_INFO_21 =
    "RELEASE=21.2\n"
    "CODENAME=victoria\n"
    "EDITION=\"Cinnamon\"\n"
    "DESCRIPTION=\"Linux Mint 21.2 Victoria\"\n"
    "DESKTOP=Gnome\n"
    "TOOLKIT=GTK\n"
    "GRUB_TITLE=Linux Mint 21.2 Cinnamon\n";
static const char *OS_RELEASE_MINT22 =
    "NAME=\"Linux Mint\"\n"
    "VERSION=\"22 (Wilma)\"\n"
    "ID=linuxmint\n"
    "ID_LIKE=\"ubuntu debian\"\n"
    "PRETTY_NAME=\"Linux Mint 22\"\n"
    "VERSION_ID=\"22\"\n"
    "VERSION_CODENAME=wilma\n"
    "UBUNTU_CODENAME=noble\n";
static const char *MINT_INFO_22 =
    "RELEASE=22\n"
    "CODENAME=wilma\n"
    "EDITION=\"Cinnamon\"\n"
    "DESCRIPTION=\"Linux Mint 22 Wilma\"\n"
    "DESKTOP=Gnome\n"
    "TOOLKIT=GTK\n"
    "GRUB_TITLE=Linux Mint 22 Cinnamon\n";
static const char *OS_RELEASE_UBUNTU =
    "NAME=\"Ubuntu\"\n"
    "VERSION=\"22.04.4 LTS (Jammy Jellyfish)\"\n"
    "ID=ubuntu\n"
    "ID_LIKE=debian\n"
    "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n"
    "VERSION_ID=\"22.04\"\n"
    "VERSION_CODENAME=jammy\n";

static void write_mint21(void)
{
    reset_env();
    vwfile("/etc/os-release", OS_RELEASE_MINT21);
    vwfile("/etc/linuxmint/info", MINT_INFO_21);
    /* deep31 A-P2-9 greeter-session 存在性检查夹具 */
    vwfile("/usr/share/xgreeters/slick-greeter.desktop", "[Desktop Entry]\n");
}

static void write_mint22(void)
{
    reset_env();
    vwfile("/etc/os-release", OS_RELEASE_MINT22);
    vwfile("/etc/linuxmint/info", MINT_INFO_22);
}

static void write_ubuntu(void)
{
    reset_env();
    vwfile("/etc/os-release", OS_RELEASE_UBUNTU);
}

/* ================= 1. mint_release_identity ================= */
static void test_release_identity(void)
{
    const struct check_item *it = find_item("mint_release_identity");
    CHECK(it != NULL);
    if (!it) return;
    write_mint21();
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "21.2"));
    CHECK(scan_has(it, "jammy"));
    CHECK(scan_has(it, "Victoria") || scan_has(it, "victoria"));
    write_mint22();
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has(it, "22"));
    CHECK(scan_has(it, "非模板预期版本 21"));
    write_ubuntu();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    write_mint21();
    vunlink("/etc/linuxmint/info");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has(it, "缺少 /etc/linuxmint/info"));
    /* fix 为只读：恒返回 2 */
    write_mint21();
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 2);
        txn_free(t);
    }
    txn_round_end(rd);
}

/* ================= 2. mintupdate_policy ================= */
static const char *MINTUPDATE_GOOD_DCONF =
    "[com/linuxmint/updates]\n"
    "autorefresh-days=0\n"
    "autorefresh-hours=2\n"
    "autorefresh-minutes=0\n"
    "refresh-days=0\n"
    "refresh-hours=0\n"
    "refresh-minutes=10\n"
    "security-updates-are-visible=true\n"
    "security-updates-are-safe=true\n"
    "level1-is-safe=true\n"
    "level2-is-safe=true\n"
    "level3-is-safe=true\n";
static const char *MINTUPDATE_BAD_DCONF =
    "[com/linuxmint/updates]\n"
    "autorefresh-days=0\n"
    "autorefresh-hours=0\n"
    "autorefresh-minutes=0\n"
    "refresh-days=0\n"
    "refresh-hours=0\n"
    "refresh-minutes=10\n"
    "security-updates-are-visible=true\n"
    "security-updates-are-safe=false\n"
    "level1-is-safe=false\n"
    "level2-is-safe=true\n"
    "level3-is-safe=true\n";

static void test_mintupdate_policy(void)
{
    const struct check_item *it = find_item("mintupdate_policy");
    CHECK(it != NULL);
    if (!it) return;
    /* positive：好配置 + 新鲜日志 */
    write_mint21();
    vwfile("/usr/bin/mintupdate", "");
    vwfile("/etc/dconf/db/local.d/00-aaa-test", MINTUPDATE_GOOD_DCONF);
    vwfile("/var/log/mintupdate.log", "refreshed\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "安全更新可见"));
    /* negative：安全更新不安全 + level1 不安全 + 自动刷新禁用 + 30 天未刷新 */
    write_mint21();
    vwfile("/usr/bin/mintupdate", "");
    vwfile("/etc/dconf/db/local.d/00-aaa-test", MINTUPDATE_BAD_DCONF);
    vwfile("/var/log/mintupdate.log", "old\n");
    vage_days("/var/log/mintupdate.log", 30);
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "安全更新未标记安全"));
    CHECK(scan_has_status(it, F_FAIL, "level1 未标记安全"));
    CHECK(scan_has_status(it, F_FAIL, "自动刷新已禁用"));
    CHECK(scan_has_status(it, F_FAIL, "长期未刷新"));
    /* fix 写 dconf 默认值；模拟一次刷新后复扫 PASS */
    real_fix_ok(it);
    char *fixed = vread("/etc/dconf/db/local.d/99-zzz-ccs-audit-mintupdate");
    CHECK(fixed != NULL);
    if (fixed) {
        CHECK(strstr(fixed, "security-updates-are-safe=true") != NULL);
        CHECK(strstr(fixed, "autorefresh-hours=uint32 2") != NULL);
        free(fixed);
    }
    vwfile("/var/log/mintupdate.log", "refreshed\n");
    CHECK(scan_status(it) == F_PASS);
    /* stale-only：配置好、仅 30 天未刷新 → fix 无配置可修，返回 2 */
    write_mint21();
    vwfile("/usr/bin/mintupdate", "");
    vwfile("/etc/dconf/db/local.d/00-aaa-test", MINTUPDATE_GOOD_DCONF);
    vwfile("/var/log/mintupdate.log", "old\n");
    vage_days("/var/log/mintupdate.log", 30);
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "长期未刷新"));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 2);
        txn_free(t);
    }
    txn_round_end(rd);
    /* legacy INI 路径：无 dconf，只有旧版 /etc/linuxmint/mintupdate.conf 且 security_safe=false */
    write_mint21();
    vwfile("/etc/linuxmint/mintupdate.conf",
           "[levels]\nsecurity_safe = False\nsecurity_visible = True\nlevel1_safe = True\n"
           "[refresh]\nautorefresh_days = 0\nautorefresh_hours = 2\nautorefresh_minutes = 0\n"
           "refresh_days = 0\nrefresh_hours = 0\nrefresh_minutes = 10\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "安全更新未标记安全"));
    /* mintupdate 完全缺失：WARN，不误报 FAIL */
    write_mint21();
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has(it, "未发现 mintupdate"));
    /* not-applicable：Ubuntu */
    write_ubuntu();
    vwfile("/usr/bin/mintupdate", "");
    vwfile("/etc/dconf/db/local.d/00-aaa-test", MINTUPDATE_BAD_DCONF);
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 3. mint_sources_policy ================= */
static const char *SOURCES_GOOD =
    "deb http://packages.linuxmint.com victoria main upstream import backport #id:linuxmint_main\n"
    "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\n"
    "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted universe multiverse\n"
    "deb http://archive.ubuntu.com/ubuntu jammy-backports main restricted universe multiverse\n"
    "deb http://security.ubuntu.com/ubuntu/ jammy-security main restricted universe multiverse\n";
static const char *SOURCES_BAD =
    "deb http://packages.linuxmint.com victoria main upstream import backport\n"
    "deb cdrom:[Linux Mint 21.2 _Victoria_ - Release amd64]/ victoria main\n"
    "deb http://archive.ubuntu.com/ubuntu noble main restricted universe multiverse\n"
    "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted universe multiverse\n";

static void test_mint_sources_policy(void)
{
    const struct check_item *it = find_item("mint_sources_policy");
    CHECK(it != NULL);
    if (!it) return;
    /* positive：标准 Mint 21 官方源 */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", SOURCES_GOOD);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "Mint 官方源存在"));
    CHECK(scan_has(it, "Ubuntu 安全更新源存在"));
    /* negative：cdrom + 错代号 noble + 缺安全源 */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", SOURCES_BAD);
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "CD-ROM"));
    CHECK(scan_has_status(it, F_FAIL, "代号"));
    CHECK(scan_has_status(it, F_FAIL, "缺少 Ubuntu 安全更新源"));
    real_fix_ok(it);
    /* 复扫：cdrom/错代号已注释，缺失安全源自 deep13 B 起由 fix 补齐 */
    CHECK(scan_status(it) != F_FAIL);
    CHECK(!scan_has_status(it, F_FAIL, "CD-ROM"));
    CHECK(!scan_has_status(it, F_FAIL, "代号"));
    CHECK(!scan_has_status(it, F_FAIL, "缺少 Ubuntu 安全更新源"));
    char *after = vread("/etc/apt/sources.list.d/official-package-repositories.list");
    CHECK(after != NULL);
    if (after) {
        int cdrom_commented = 0, noble_commented = 0;
        char *save = NULL;
        char *copy = xstrdup(after);
        for (char *ln = strtok_r(copy, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
            if (strstr(ln, "cdrom:") && ln[0] == '#') cdrom_commented = 1;
            if (strstr(ln, "noble") && ln[0] == '#') noble_commented = 1;
        }
        free(copy);
        CHECK(cdrom_commented);
        CHECK(noble_commented);
        free(after);
    }
    /* 仅缺安全源时 fix 无明确错误可修，返回 2 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 2);
        txn_free(t);
    }
    txn_round_end(rd);
    /* 被注释禁用的官方源：WARN；Mint 源缺 upstream 组件：WARN */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb http://packages.linuxmint.com victoria main import backport\n"
           "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\n"
           "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted universe multiverse\n"
           "deb http://security.ubuntu.com/ubuntu/ jammy-security main restricted universe multiverse\n"
           "# deb http://security.ubuntu.com/ubuntu/ jammy-security main restricted universe multiverse\n");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "缺少 upstream"));
    /* deep29 A-P2-3：安全源已启用补齐，被注释旧行不再 WARN */
    CHECK(!scan_has_status(it, F_WARN, "被注释/停用禁用"));
    /* deb822 .sources：双 stanza（Mint + Ubuntu 安全源）→ PASS */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official.sources",
           "Types: deb\n"
           "URIs: http://packages.linuxmint.com\n"
           "Suites: victoria\n"
           "Components: main upstream import backport\n"
           "\n"
           "Types: deb\n"
           "URIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: jammy jammy-updates\n"
           "Components: main restricted universe multiverse\n"
           "\n"
           "Types: deb\n"
           "URIs: http://security.ubuntu.com/ubuntu\n"
           "Suites: jammy-security\n"
           "Components: main restricted universe multiverse\n");
    CHECK(scan_status(it) == F_PASS);
    /* deb822 错代号 stanza → FAIL */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official.sources",
           "Types: deb\n"
           "URIs: http://packages.linuxmint.com\n"
           "Suites: victoria\n"
           "Components: main upstream import backport\n"
           "\n"
           "Types: deb\n"
           "URIs: http://archive.ubuntu.com/ubuntu\n"
           "Suites: noble\n"
           "Components: main\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "代号"));
    /* 缺 Mint 源 → FAIL */
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\n"
           "deb http://security.ubuntu.com/ubuntu/ jammy-security main restricted universe multiverse\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "缺少 Mint 官方源"));
    /* not-applicable：Ubuntu（即使源文件一模一样也不套 Mint 规则） */
    write_ubuntu();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list", SOURCES_BAD);
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 4. mint_snap_flatpak_policy ================= */
static void test_mint_snap_flatpak_policy(void)
{
    const struct check_item *it = find_item("mint_snap_flatpak_policy");
    CHECK(it != NULL);
    if (!it) return;
    /* positive：nosnap 屏蔽 snapd，无任何沙箱应用 */
    write_mint21();
    vwfile("/etc/apt/preferences.d/nosnap.pref",
           "Package: snapd\nPin: release a=*\nPin-Priority: -1\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "nosnap.pref"));
    /* negative：可疑 snap（nmap）+ 用户级可疑 flatpak（teamviewer） */
    write_mint21();
    vwfile("/usr/bin/snap", "");
    vwfile("/var/lib/snapd/snaps/nmap_7.94_amd64.snap", "");
    vwfile("/var/lib/snapd/snaps/hello-world_29_amd64.snap", "");
    vwfile("/home/alice/.local/share/flatpak/app/com.teamviewer.TeamViewer/.keep", "");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "snap:nmap"));
    CHECK(scan_has_status(it, F_FAIL, "flatpak:com.teamviewer.TeamViewer"));
    /* 只读清点：fix 恒返回 2（卸载需人工确认） */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 2);
        txn_free(t);
    }
    txn_round_end(rd);
    /* positive：干净 flatpak（gimp）→ PASS，清点无可疑 */
    write_mint21();
    vwfile("/var/lib/flatpak/app/org.gimp.GIMP/.keep", "");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "无可疑应用"));
    /* 场景白名单豁免：nmap 被 [linux.mint] allowed_sandbox_apps 声明后不报 */
    write_mint21();
    vwfile("/usr/bin/snap", "");
    vwfile("/var/lib/snapd/snaps/nmap_7.94_amd64.snap", "");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[linux.mint]\nallowed_sandbox_apps = nmap\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(!scan_has_status(it, F_FAIL, "snap:nmap"));
    /* not-applicable：Ubuntu（即使装着 nmap snap 也不套 Mint 规则） */
    write_ubuntu();
    vwfile("/usr/bin/snap", "");
    vwfile("/var/lib/snapd/snaps/nmap_7.94_amd64.snap", "");
    CHECK(scan_status(it) == F_UNSUPPORTED);
}

/* ================= 5. cinnamon_security ================= */
static const char *CINNAMON_GOOD_DCONF =
    "[org/cinnamon/desktop/screensaver]\n"
    "lock-enabled=true\n"
    "idle-activation-enabled=true\n"
    "lock-delay=uint32 0\n"
    "\n"
    "[org/cinnamon/desktop/session]\n"
    "idle-delay=uint32 300\n";
static const char *CINNAMON_BAD_DCONF =
    "[org/cinnamon/desktop/screensaver]\n"
    "lock-enabled=false\n"
    "idle-activation-enabled=false\n"
    "lock-delay=uint32 0\n"
    "\n"
    "[org/cinnamon/desktop/session]\n"
    "idle-delay=uint32 0\n"
    "\n"
    "[org/cinnamon/desktop/lockdown]\n"
    "disable-lock-screen=true\n";

static void test_cinnamon_security(void)
{
    const struct check_item *it = find_item("cinnamon_security");
    CHECK(it != NULL);
    if (!it) return;
    /* positive：Cinnamon + 好配置 */
    write_mint21();
    vwfile("/usr/bin/cinnamon-session", "");
    vchmod("/usr/bin/cinnamon-session", 0755);
    vwfile("/etc/dconf/db/local.d/00-aaa-test", CINNAMON_GOOD_DCONF);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "屏保锁定已启用"));
    CHECK(scan_has(it, "300"));
    /* negative：锁定关闭 + 空闲激活关闭 + idle-delay=0 + 禁用锁屏 */
    write_mint21();
    vwfile("/usr/bin/cinnamon-session", "");
    vchmod("/usr/bin/cinnamon-session", 0755);
    vwfile("/etc/dconf/db/local.d/00-aaa-test", CINNAMON_BAD_DCONF);
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "屏保锁定已关闭"));
    CHECK(scan_has_status(it, F_FAIL, "空闲激活已关闭"));
    CHECK(scan_has_status(it, F_FAIL, "永不启动"));
    CHECK(scan_has_status(it, F_FAIL, "禁用锁屏功能"));
    real_fix_ok(it);
    char *fixed = vread("/etc/dconf/db/local.d/99-zzz-ccs-audit-cinnamon");
    CHECK(fixed != NULL);
    if (fixed) {
        CHECK(strstr(fixed, "lock-enabled=true") != NULL);
        CHECK(strstr(fixed, "disable-lock-screen=false") != NULL);
        free(fixed);
    }
    CHECK(scan_status(it) == F_PASS);
    /* 空闲延迟过长（3600 秒 > 上限 900 秒）→ FAIL */
    write_mint21();
    vwfile("/usr/bin/cinnamon-session", "");
    vchmod("/usr/bin/cinnamon-session", 0755);
    vwfile("/etc/dconf/db/local.d/00-aaa-test",
           "[org/cinnamon/desktop/screensaver]\nlock-enabled=true\nidle-activation-enabled=true\n"
           "[org/cinnamon/desktop/session]\nidle-delay=uint32 3600\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "超过上限"));
    /* xscreensaver 替换 cinnamon-screensaver-command → WARN（语义不适用） */
    write_mint21();
    vwfile("/usr/bin/cinnamon-session", "");
    vchmod("/usr/bin/cinnamon-session", 0755);
    vwfile("/etc/dconf/db/local.d/00-aaa-test", CINNAMON_GOOD_DCONF);
    vsymlink("/usr/bin/xscreensaver-command", "/usr/bin/cinnamon-screensaver-command");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "xscreensaver"));
    /* not-applicable：Ubuntu */
    write_ubuntu();
    vwfile("/usr/bin/cinnamon-session", "");
    vchmod("/usr/bin/cinnamon-session", 0755);
    vwfile("/etc/dconf/db/local.d/00-aaa-test", CINNAMON_BAD_DCONF);
    CHECK(scan_status(it) == F_UNSUPPORTED);
    /* not-applicable：Mint 但非 Cinnamon 桌面（MATE/Xfce）——
     * deep27 A-P2-6 不计失败（旧 UNSUPPORTED 恒 exit 2） */
    write_mint21();
    vwfile("/etc/dconf/db/local.d/00-aaa-test", CINNAMON_BAD_DCONF);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "非 Cinnamon 桌面"));
}

/* ================= 6. lightdm_slick_security ================= */
static const char *LIGHTDM_GOOD =
    "[Seat:*]\n"
    "greeter-session=slick-greeter\n"
    "greeter-hide-users=true\n"
    "greeter-allow-guest=false\n"
    "greeter-show-manual-login=true\n"
    "allow-guest=false\n"
    "user-session=cinnamon\n";
static const char *LIGHTDM_BAD =
    "[Seat:*]\n"
    "greeter-session=slick-greeter\n"
    "greeter-hide-users=false\n"
    "greeter-allow-guest=true\n"
    "allow-guest=true\n"
    "autologin-user=alice\n"
    "autologin-user-timeout=0\n"
    "user-session=cinnamon\n";

static void test_lightdm_slick_security(void)
{
    const struct check_item *it = find_item("lightdm_slick_security");
    CHECK(it != NULL);
    if (!it) return;
    /* positive：好配置（cinnamon 桌面文件存在） */
    write_mint21();
    write_admin_fixture();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf", LIGHTDM_GOOD);
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "未启用用户自动登录"));
    CHECK(scan_has(it, "slick-greeter"));
    /* negative：主文件违规（自动登录 + guest + 暴露用户列表） */
    write_mint21();
    write_admin_fixture();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf", LIGHTDM_BAD);
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "自动登录已启用"));
    CHECK(scan_has_status(it, F_FAIL, "guest 登录已启用"));
    CHECK(scan_has_status(it, F_FAIL, "暴露用户列表"));
    real_fix_ok(it);
    char *fixed = vread("/etc/lightdm/lightdm.conf");
    CHECK(fixed != NULL);
    if (fixed) {
        CHECK(strstr(fixed, "autologin-user=") != NULL);
        CHECK(strstr(fixed, "autologin-user=alice") == NULL);
        CHECK(strstr(fixed, "allow-guest=false") != NULL);
        CHECK(strstr(fixed, "greeter-hide-users=true") != NULL);
        free(fixed);
    }
    CHECK(scan_status(it) == F_PASS);
    /* drop-in 违规：主文件干净，50-foo.conf 设 autologin-user=bob → fix 写 90- drop-in 后复扫 PASS */
    write_mint21();
    write_admin_fixture();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf", LIGHTDM_GOOD);
    vwfile("/etc/lightdm/lightdm.conf.d/50-foo.conf", "[Seat:*]\nautologin-user=bob\n");
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "autologin-user=bob"));
    real_fix_ok(it);
    char *dropin = vread("/etc/lightdm/lightdm.conf.d/99-zzz-ccs-audit-slick.conf");
    CHECK(dropin != NULL);
    if (dropin) {
        CHECK(strstr(dropin, "autologin-user=") != NULL);
        free(dropin);
    }
    CHECK(scan_status(it) == F_PASS);
    /* 场景豁免：profile 期望值声明 allow_autologin_user=alice（走真实 profile_expected_value 路径：写入 [profile.effective]；下一 fixture 的 write_mint21() 会 reset_cfg 清除） */
    write_mint21();
    write_admin_fixture();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf", LIGHTDM_GOOD);
    vwfile("/etc/lightdm/lightdm.conf.d/50-foo.conf", "[Seat:*]\nautologin-user=alice\n");
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\n");
    set_cfg("[profile.effective]\nchecks.lightdm_slick_security.expected_values.allow_autologin_user = alice\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "场景要求"));
    /* guest 未显式关闭：WARN（LightDM 默认允许 guest） */
    write_mint21();
    write_admin_fixture();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\ngreeter-session=slick-greeter\ngreeter-hide-users=true\n"
           "greeter-show-manual-login=true\nuser-session=cinnamon\n");
    vwfile("/usr/share/xsessions/cinnamon.desktop", "[Desktop Entry]\n");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "allow-guest 未显式关闭"));
    /* 默认会话无桌面文件：WARN */
    write_mint21();
    write_admin_fixture();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\ngreeter-session=slick-greeter\ngreeter-hide-users=true\n"
           "greeter-allow-guest=false\nallow-guest=false\nuser-session=gnome\n");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "无对应桌面文件"));
    /* not-applicable：Ubuntu */
    write_ubuntu();
    vmkdir("/etc/lightdm", 0755);
    vwfile("/etc/lightdm/lightdm.conf", LIGHTDM_BAD);
    CHECK(scan_status(it) == F_UNSUPPORTED);
    /* not-applicable：Mint 但未装 LightDM */
    write_mint21();
    write_admin_fixture();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has(it, "未安装 LightDM"));
}

/* ================= 注册表 ================= */
static void test_mint_registry(void)
{
    CHECK(find_item("mint_release_identity") != NULL);
    CHECK(find_item("mintupdate_policy") != NULL);
    CHECK(find_item("mint_sources_policy") != NULL);
    CHECK(find_item("mint_snap_flatpak_policy") != NULL);
    CHECK(find_item("cinnamon_security") != NULL);
    CHECK(find_item("lightdm_slick_security") != NULL);
    /* 难度映射（协调员补测）：两项解析类为 mid，其余缺省 base。 */
    CHECK(check_difficulty("mint_sources_policy") == DIFF_MID);
    CHECK(check_difficulty("mint_snap_flatpak_policy") == DIFF_MID);
    CHECK(check_difficulty("mint_release_identity") == DIFF_BASE);
    CHECK(check_difficulty("cinnamon_security") == DIFF_BASE);
    CHECK(registry_check_unique_ids() == 0);
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    int mint_n = 0;
    for (int i = 0; i < n; i++)
        if (strncmp(all[i].id, "mint_", 4) == 0 || strcmp(all[i].id, "cinnamon_security") == 0 ||
            strcmp(all[i].id, "lightdm_slick_security") == 0)
            mint_n++;
    CHECK(mint_n == 7); /* deep9 P1-16 新增 mint_vsftpd_anon */
}

int m2_mint_selftest_failures(void) { return g_fail; }

void run_m2_mint_selftests(void)
{
    char tmpl[] = "/tmp/m2-mint-test-XXXXXX";
    char *sb = mkdtemp(tmpl);
    if (!sb) { fprintf(stderr, "selftest_m2_mint: mkdtemp failed\n"); exit(1); }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", sb);
    snprintf(g_vroot, sizeof(g_vroot), "%s/vroot", sb);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    ccs_enable_test_root_hooks();
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) { fprintf(stderr, "selftest_m2_mint: cannot open /dev/null\n"); exit(1); }
    test_mint_registry();
    test_release_identity();
    test_mintupdate_policy();
    test_mint_sources_policy();
    test_mint_snap_flatpak_policy();
    test_cinnamon_security();
    test_lightdm_slick_security();
    fclose(g_devnull);
    unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("m2-mint: %d PASS, %d FAIL\n", g_pass, g_fail);
}
