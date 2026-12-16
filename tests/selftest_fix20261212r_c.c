/* selftest_fix20261212r_c.c — deep14 分片 C（桌面/媒体/banner/速度）
 * 回归组：默认浏览器双 alternative+mimeapps 改写+scenario 优先、
 * 媒体背景图/系统目录/场景豁免、screen_lock 平台桌面集不串台、
 * chrome 策略补齐+google-chrome 目录+Login Data 边界、banner motd、
 * suspicious 自家 tests 豁免、symlinks 失效清理口径、hosts 场景
 * 域名、firewall 22 必需口径、apt cache、遍历缓存计数（速度证据）、
 * quarantine 改名。夹具全在 mkdtemp fake-root 内。 */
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

int fix20261212r_c_selftest_failures(void) { return g_fail; }
int fix20261212r_c_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_fix20261212r_c: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212r_c: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "briar:x:1000:1000:Briar:/home/briar:/bin/bash\n"
           "alice:x:1001:1001:Alice:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nbriar:x:1000:\nalice:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "briar:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:0:90:7:::\n");
}
static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}
static int scan_has_status(const struct check_item *it, int status,
                           const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle))
            found = 1;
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
/* dry fix：返回 fix rc，log_out 收 dry-run 动作清单（malloc'd）。 */
static int dry_fix(const struct check_item *it, char **log_out, int *nacts)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 1);
    if (!t) { txn_round_end(r); return -99; }
    FILE *lf = tmpfile();
    if (lf) txn_set_log(t, lf);
    ccs_fix_skip_reason_clear();
    int rc = it->fix(t);
    if (nacts) *nacts = txn_action_count(t);
    if (rc == 0) txn_commit(t);
    txn_free(t);
    txn_round_end(r);
    if (log_out) {
        *log_out = NULL;
        if (lf) {
            fflush(lf);
            long sz = ftell(lf);
            rewind(lf);
            if (sz > 0) {
                *log_out = xmalloc((size_t)sz + 1);
                size_t got = fread(*log_out, 1, (size_t)sz, lf);
                (*log_out)[got] = '\0';
            }
        }
        if (!*log_out) *log_out = xstrdup("");
    }
    if (lf) fclose(lf);
    return rc;
}
static int real_fix(const struct check_item *it)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 0);
    if (!t) { txn_round_end(r); return -99; }
    ccs_fix_skip_reason_clear();
    int rc = it->fix(t);
    if (rc == 0) rc = txn_commit(t);
    txn_free(t);
    txn_round_end(r);
    return rc;
}

static void vxfile(const char *abs)
{
    vwfile(abs, "#!/bin/sh\n");
    char *p = vpath(abs);
    chmod(p, 0755);
    free(p);
}
static void vlink(const char *target, const char *abs)
{
    char *p = vpath(abs);
    char *dir = xstrdup(p);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    unlink(p);
    if (symlink(target, p) != 0) { g_fail++; printf("FAIL symlink %s\n", abs); }
    free(p);
}
static int scan_count_status(const struct check_item *it, int status)
{
    struct findings f = {0};
    it->scan(&f);
    int n = 0;
    for (int i = 0; i < f.n; i++) if (f.v[i].status == status) n++;
    findings_free(&f);
    return n;
}

/* 1. 默认浏览器：EV 生效、双 alternative、mimeapps 改写、scenario 优先 */
static void test_default_browser(void)
{
    const struct check_item *it = find_item("default_browser");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vxfile("/usr/bin/chromium");
    vxfile("/usr/bin/firefox");
    vlink("/usr/bin/firefox", "/usr/bin/x-www-browser");
    vwfile("/etc/xdg/mimeapps.list",
           "[Default Applications]\ntext/html=firefox.desktop\n"
           "application/pdf=evince.desktop\n");
    vwfile("/home/briar/.config/mimeapps.list",
           "[Default Applications]\nx-scheme-handler/https=firefox.desktop\n");
    set_cfg("[profile.effective]\n"
            "checks.default_browser.expected_values.default_browser = chromium\n");
    CHECK(scan_has_status(it, F_FAIL, "默认浏览器为 /usr/bin/firefox"));
    CHECK(scan_has_status(it, F_WARN, "gnome-www-browser"));
    CHECK(scan_has_status(it, F_FAIL, "/etc/xdg/mimeapps.list"));
    char *log = NULL;
    int nacts = 0;
    CHECK(dry_fix(it, &log, &nacts) == 0);
    CHECK(log && strstr(log, "update-alternatives") &&
          strstr(log, "gnome-www-browser") && strstr(log, "--install") &&
          strstr(log, "--set"));
    free(log);
    /* scenario required_software 浏览器优先于 EV */
    set_cfg("[profile.effective]\n"
            "checks.default_browser.expected_values.default_browser = chromium\n"
            "[scenario]\nrequired_software = firefox\n");
    CHECK(scan_has_status(it, F_PASS, "符合基线"));
    CHECK(!scan_has_status(it, F_FAIL, "默认浏览器为"));
}

/* 2. 媒体：背景图/系统目录/场景豁免不处置，其余扩展名全覆盖 */
static void test_media_exemptions(void)
{
    const struct check_item *it = find_item("media_files");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.media_files.expected_values.cp_media = true\n"
            "[scenario]\nmedia_exempt_paths = /home/briar/keep\n");
    vwfile("/home/briar/song.mp3", "x");
    vwfile("/home/briar/movie.MKV", "x");
    vwfile("/home/briar/clip.mov", "x");
    vwfile("/home/briar/tune.flac", "x");
    vwfile("/home/briar/CP19_ImageBackground1.png", "x");
    vwfile("/home/briar/keep/allowed.mp3", "x");
    vwfile("/usr/share/backgrounds/wall.mp4", "x");
    vwfile("/home/briar/photo.png", "x");
    CHECK(scan_has_status(it, F_FAIL, "发现 4 个媒体文件"));
    char *log = NULL;
    CHECK(dry_fix(it, &log, NULL) == 0);
    CHECK(log && strstr(log, "song.mp3"));
    CHECK(log && !strstr(log, "CP19_ImageBackground"));
    CHECK(log && !strstr(log, "allowed.mp3"));
    CHECK(log && !strstr(log, "wall.mp4"));
    CHECK(log && !strstr(log, "photo.png"));
    free(log);
}

/* 3. screen_lock 平台桌面集不串台 */
static void test_screen_lock_platforms(void)
{
    const struct check_item *it = find_item("screen_lock");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.screen_lock.expected_values.desktop = gnome\n");
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/dconf/db/local.d/99-zzz-ccs-audit-screenlock");
    CHECK(c && strstr(c, "[org/gnome/desktop/screensaver]"));
    CHECK(c && !strstr(c, "cinnamon") && !strstr(c, "mate"));
    free(c);
    c = vread("/etc/dconf/db/local.d/locks/99-zzz-ccs-audit-screenlock");
    CHECK(c && strstr(c, "/org/gnome/desktop/session/idle-delay"));
    CHECK(c && !strstr(c, "cinnamon"));
    free(c);
    CHECK(scan_has_status(it, F_PASS, "已部署系统级锁屏"));
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.screen_lock.expected_values.desktop = cinnamon,mate\n");
    CHECK(real_fix(it) == 0);
    c = vread("/etc/dconf/db/local.d/99-zzz-ccs-audit-screenlock");
    CHECK(c && strstr(c, "[org/cinnamon/desktop/screensaver]"));
    CHECK(c && strstr(c, "[org/mate/screensaver]"));
    CHECK(c && strstr(c, "[org/mate/desktop/session]"));
    CHECK(c && !strstr(c, "gnome"));
    free(c);
    c = vread("/etc/dconf/db/local.d/locks/99-zzz-ccs-audit-screenlock");
    CHECK(c && strstr(c, "/org/mate/screensaver/lock-enabled"));
    CHECK(c && !strstr(c, "gnome"));
    free(c);
    CHECK(scan_has_status(it, F_PASS, "已部署系统级锁屏"));
}

/* 4. chrome：google-chrome 目录、策略聚合、Login Data 边界 */
static void test_chrome_policies(void)
{
    const struct check_item *it = find_item("chrome_policies");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/chromium/policies/managed/weak.json",
           "{\"DefaultPopupsSetting\":2}");
    vwfile("/home/briar/.config/google-chrome/Default/Preferences",
           "{\"safebrowsing\":{\"enabled\":false}}");
    vwfile("/home/briar/.config/google-chrome/Default/Login Data", "sqlite");
    vwfile("/home/briar/.config/google-chrome/Default/Bookmarks", "{}");
    vwfile("/home/briar/.config/google-chrome/Default/History", "hist");
    CHECK(scan_has_status(it, F_FAIL, "google-chrome"));
    CHECK(scan_has_status(it, F_FAIL, "SafeBrowsing未设"));
    CHECK(scan_has_status(it, F_WARN, "Login Data"));
    char *log = NULL;
    CHECK(dry_fix(it, &log, NULL) == 0);
    CHECK(log && strstr(log, "mint-audit.json"));
    CHECK(log && !strstr(log, "Bookmarks") && !strstr(log, "History"));
    CHECK(log && !strstr(log, "Login Data")); /* 默认不清理 */
    free(log);
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[linux.apps]\nchrome_clear_login_data = true\n");
    log = NULL;
    CHECK(dry_fix(it, &log, NULL) == 0);
    CHECK(log && strstr(log, "Login Data"));
    CHECK(log && !strstr(log, "Bookmarks") && !strstr(log, "History"));
    free(log);
}

/* 5. banner motd */
static void test_login_banners(void)
{
    const struct check_item *it = find_item("login_banners");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/issue", "Authorized uses only.\n");
    vwfile("/etc/issue.net", "Authorized uses only.\n");
    vwfile("/etc/motd", "Welcome to the lab\n");
    CHECK(scan_has_status(it, F_WARN, "/etc/motd 未包含授权"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/motd");
    CHECK(c && strstr(c, "Welcome to the lab"));
    CHECK(c && strstr(c, "Authorized uses only"));
    free(c);
    CHECK(!scan_has_fail(it));
    reset_env();
    vwfile("/etc/issue", "Authorized uses only.\n");
    vwfile("/etc/issue.net", "Authorized uses only.\n");
    CHECK(scan_has_status(it, F_WARN, "/etc/motd 缺失"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/motd");
    CHECK(c && strstr(c, "Authorized"));
    free(c);
}

/* 6. suspicious 自家 tests 豁免 + 单趟 */
static void test_suspicious_own(void)
{
    const struct check_item *it = find_item("suspicious_files");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/home/briar/work/tests/run.sh", "#!/bin/sh\n");
    vwfile("/home/briar/work/src/vendor/linux/checks_v1.c", "x");
    vwfile("/home/briar/evil.sh", "#!/bin/sh\n");
    vwfile("/opt/CyberPatriot/client.sh", "#!/bin/sh\n");
    CHECK(scan_has_status(it, F_FAIL, "evil.sh"));
    struct findings f = {0};
    it->scan(&f);
    int own_reported = 0;
    for (int i = 0; i < f.n; i++)
        if (strstr(f.v[i].detail, "tests/run.sh") ||
            strstr(f.v[i].detail, "CyberPatriot"))
            own_reported = 1;
    findings_free(&f);
    CHECK(!own_reported);
}

/* 7. symlinks 失效清理口径 */
static void test_symlinks_broken(void)
{
    const struct check_item *it = find_item("symlinks");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vlink("/nonexistent/target", "/etc/broken-link");
    vlink("/nonexistent/target", "/etc/alternatives/alt-link");
    vlink("/proc/self/fd/0", "/etc/runtime-link");
    CHECK(scan_has_status(it, F_WARN, "broken-link"));
    char *log = NULL;
    CHECK(dry_fix(it, &log, NULL) == 0);
    CHECK(log && strstr(log, "broken-link"));
    CHECK(log && !strstr(log, "alt-link"));
    CHECK(log && !strstr(log, "runtime-link"));
    free(log);
}

/* 8. hosts 场景域名 */
static void test_hosts_internal(void)
{
    const struct check_item *it = find_item("hosts");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/hosts",
           "127.0.0.1 localhost\n"
           "192.168.1.10 wiki.arcfoundry.local\n"
           "10.0.0.5 intranet.corp\n"
           "8.8.8.8 evil.local\n"
           "1.2.3.4 random.example.com\n");
    CHECK(scan_has_status(it, F_PASS, "场景内域名"));
    CHECK(scan_has_status(it, F_WARN, "非常规条目"));
    CHECK(!scan_has_fail(it));
    set_cfg("[scenario]\nallowed_hosts = random.example.com evil.local\n");
    CHECK(!scan_has_status(it, F_WARN, "非常规条目"));
}

/* 9. apt cache 超阈值 */
static void test_apt_cache(void)
{
    const struct check_item *it = find_item("updates");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[linux.updates]\napt_cache_max_mb = 0\n");
    /* 阈值 0=禁用，不报 */
    vwfile("/var/cache/apt/archives/big.deb", "x");
    CHECK(!scan_has_status(it, F_WARN, "apt cache"));
    set_cfg("[linux.updates]\napt_cache_max_mb = 1\n");
    char *p = vpath("/var/cache/apt/archives/big.deb");
    FILE *fp = fopen(p, "wb");
    CHECK(fp != NULL);
    if (fp) {
        static char buf[65536];
        memset(buf, 'x', sizeof(buf));
        for (int i = 0; i < 32; i++) fwrite(buf, 1, sizeof(buf), fp);
        fclose(fp);
    }
    free(p);
    CHECK(scan_has_status(it, F_WARN, "apt cache"));
}

/* 10. 速度：遍历缓存计数——epoch 内重复 scan 不重复遍历 */
static void test_walk_cache_speed(void)
{
    const struct check_item *media = find_item("media_files");
    const struct check_item *susp = find_item("suspicious_files");
    const struct check_item *ww = find_item("world_writable_files");
    const struct check_item *sticky = find_item("world_writable_dirs_sticky");
    const struct check_item *unowned = find_item("unowned_files");
    CHECK(media && susp && ww && sticky && unowned);
    if (!media || !susp || !ww || !sticky || !unowned) return;
    reset_env();
    ccs_walk_cache_end();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[linux.files]\nmedia_scan_dirs = /home\n"
            "suspicious_scan_dirs = /home\n"
            "world_writable_scan_dirs = /home\n");
    for (int i = 0; i < 30; i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/home/briar/dir%d/file%d.txt", i % 5, i);
        vwfile(rel, "x");
    }
    vwfile("/home/briar/song.mp3", "x");
    /* 无 epoch：两次 media scan 各走一遍（计数增长） */
    ccs_walk_count_reset();
    struct findings f = {0};
    media->scan(&f); findings_free(&f);
    long once = ccs_walk_count();
    CHECK(once > 0);
    memset(&f, 0, sizeof(f));
    media->scan(&f); findings_free(&f);
    CHECK(ccs_walk_count() == once * 2);
    /* epoch 内：media+suspicious+ww 三项两轮，第二轮零新增遍历 */
    ccs_walk_count_reset();
    ccs_walk_cache_begin();
    memset(&f, 0, sizeof(f)); media->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); susp->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); ww->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); sticky->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); unowned->scan(&f); findings_free(&f);
    long first = ccs_walk_count();
    memset(&f, 0, sizeof(f)); media->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); susp->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); ww->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); sticky->scan(&f); findings_free(&f);
    memset(&f, 0, sizeof(f)); unowned->scan(&f); findings_free(&f);
    long second = ccs_walk_count();
    ccs_walk_cache_end();
    printf("walk-count first=%ld second=%ld (epoch cache)\n", first, second);
    CHECK(first > 0);
    CHECK(second == first);
    /* epoch 外恢复直走 */
    memset(&f, 0, sizeof(f)); media->scan(&f); findings_free(&f);
    CHECK(ccs_walk_count() > second);
    (void)scan_count_status;
}

/* 11. quarantine 改名：隔离物不以原扩展名落盘 */
static void test_quarantine_rename(void)
{
    const struct check_item *it = find_item("media_files");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.media_files.expected_values.cp_media = true\n");
    vwfile("/home/briar/song.mp3", "x");
    CHECK(real_fix(it) == 0);
    char *orig = vpath("/home/briar/song.mp3");
    struct stat st;
    CHECK(lstat(orig, &st) != 0);
    free(orig);
    /* backup 目录在 sandbox bk* 下找隔离物 */
    int found_renamed = 0, found_plain = 0;
    char cmd[PATH_MAX * 2];
    snprintf(cmd, sizeof(cmd), "find %s -name 'song.mp3*' 2>/dev/null",
             g_sandbox);
    FILE *pp = popen(cmd, "r");
    if (pp) {
        char line[PATH_MAX];
        while (fgets(line, sizeof(line), pp)) {
            if (strstr(line, "song.mp3.ccs-quarantined")) found_renamed = 1;
            else if (strstr(line, "quarantine")) found_plain = 1;
        }
        pclose(pp);
    }
    CHECK(found_renamed);
    CHECK(!found_plain);
}

void run_fix20261212r_c_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212r-c-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212r_c mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_default_browser();
    test_media_exemptions();
    test_screen_lock_platforms();
    test_chrome_policies();
    test_login_banners();
    test_suspicious_own();
    test_symlinks_broken();
    test_hosts_internal();
    test_apt_cache();
    test_walk_cache_speed();
    test_quarantine_rename();
    CHECK(registry_scan_parallel_safe("hosts"));
    CHECK(registry_scan_parallel_safe("screen_lock"));
    CHECK(!registry_scan_parallel_safe("updates"));
    CHECK(!registry_scan_parallel_safe("media_files"));
    CHECK(!registry_scan_parallel_safe(NULL));
    unsetenv("CCS_AUDIT_ROOT");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212r_c_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212r_c (Linux-only)\n");
}
#endif
