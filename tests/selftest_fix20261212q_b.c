/* selftest_fix20261212q_b.c — deep13 真机覆盖轮分片 B 回归组。
 * 背景：Debian 真机缺 UFW/每日自动更新/安全更新/MP3/aisleriot+
 * wireshark/netcat 后门；Mint 真机 61/100 缺 vsftpd 更新/OGG/
 * pyrdp/doona/xprobe/zod/FTP 匿名。共同根因：destructive=false 门、
 * persistence_cron audit-only、60 秒命令上限杀 apt、装包失败整项
 * 回滚、updates 排在软件源修复之前、vsftpd 重复键末行生效。
 * 全部 fake-root 夹具 + PATH 桩；pkill/apt 一律桩，不动宿主。 */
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

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int fix20261212q_b_selftest_failures(void) { return g_fail; }
int fix20261212q_b_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    spath_register(p);
    return p;
}
static char *vpath(const char *abs) { return str_fmt("%s%s", g_vroot, abs); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "q_b: cannot write %s\n", path); exit(1); }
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
static int vexists(const char *abs)
{
    char *p = vpath(abs);
    struct stat st;
    int ok = lstat(p, &st) == 0;
    free(p);
    return ok;
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "q_b: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n");
}
static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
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
static int scan_status(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int s = findings_status(&f);
    findings_free(&f);
    return s;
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
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bkreal%d", g_bkseq++);
    char *bd = spath(bkname);
    char *capbuf = NULL; size_t caplen = 0;
    FILE *ms = open_memstream(&capbuf, &caplen);
    struct txn_round *rd = txn_round_begin(bd, ms);
    spath_release(bd);
    struct txn *t = txn_new(rd, it->id, 0);
    int rc = t ? it->fix(t) : -99;
    if (t) {
        int crc = txn_commit(t);
        if (crc != 0) {
            fclose(ms);
            fprintf(stderr, "q_b real_fix %s commit rc=%d log:\n%s\n",
                    it->id, crc, capbuf ? capbuf : "");
            ms = NULL;
        }
        CHECK(crc == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    if (ms) fclose(ms);
    free(capbuf);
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
static char *path_push(const char *dir)
{
    const char *old = getenv("PATH");
    char *saved = old ? xstrdup(old) : xstrdup("");
    char *np = str_fmt("%s:%s", dir, saved);
    setenv("PATH", np, 1);
    free(np);
    return saved;
}
static void path_restore(char *saved)
{
    setenv("PATH", saved ? saved : "", 1);
    free(saved);
}
static void write_stub(const char *dir, const char *name, const char *script)
{
    char *p = str_fmt("%s/%s", dir, name);
    wfile(p, script);
    chmod(p, 0755);
    free(p);
}
static void write_mint21(void)
{
    vwfile("/etc/os-release",
           "NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"
           "VERSION_ID=\"21.2\"\nVERSION_CODENAME=victoria\nUBUNTU_CODENAME=jammy\n");
    vwfile("/etc/debian_version", "bookworm/sid\n");
    vwfile("/etc/linuxmint/info",
           "RELEASE=21.2\nCODENAME=victoria\nEDITION=\"Cinnamon\"\n");
    vmkdir("/var/lib/dpkg", 0755);
    vwfile("/var/lib/dpkg/status", "");
}

/* ---- 依赖序：软件源在 updates 之前 ---- */
static void test_fix_order_sources_first(void)
{
    int upd = registry_fix_order_index("updates");
    CHECK(registry_fix_order_index("apt_sources") < upd);
    CHECK(registry_fix_order_index("debian_security_sources") < upd);
    CHECK(registry_fix_order_index("mint_sources_policy") < upd);
    CHECK(registry_fix_order_index("mintupdate_policy") < upd);
    CHECK(upd < registry_fix_order_index("unattended_upgrades"));
}

/* ---- 长耗时步预算：全局 1 秒下 sleep 2 靠 long 预算完成 ---- */
static void test_long_timeout(void)
{
    const char *av[] = {"sleep", "2", NULL};
    eng_set_cmd_timeout(1);
    EngResult r1 = eng_shell_argv(av);
    CHECK(r1.rc != 0); /* 全局上限杀掉 */
    eng_result_free(&r1);
    EngResult r2 = eng_shell_argv_long(av, NULL, 10);
    CHECK(r2.rc == 0); /* 显式长预算放行 */
    eng_result_free(&r2);
    eng_set_cmd_timeout(60);
}

/* ---- 媒体：cp 下 quarantine 可达，/srv 排除区不动 ---- */
static void test_media_cp_quarantine(void)
{
    const struct check_item *it = find_item("media_files");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.media_files.expected_values.cp_media = true\n");
    vwfile("/home/beckett/Music/a/b/song.ogg", "x");
    vwfile("/home/dtargaryen/Music/song.mp3", "x");
    vwfile("/srv/ftp/Sales/keep.ogg", "x");
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    CHECK(!vexists("/home/beckett/Music/a/b/song.ogg"));
    CHECK(!vexists("/home/dtargaryen/Music/song.mp3"));
    CHECK(vexists("/srv/ftp/Sales/keep.ogg")); /* FTP 公共目录不删（罚分项） */
    /* 非 cp + destructive=false：仍门控跳过 */
    reset_env();
    vwfile("/home/u/Music/song.mp3", "x");
    CHECK(fix_returns(it, 2));
    CHECK(vexists("/home/u/Music/song.mp3"));
}

/* ---- 禁用软件：cp_purge 可达，Mint wireshark/必需软件豁免 ---- */
static void test_prohibited_cp_purge(void)
{
    const struct check_item *it = find_item("prohibited_software");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    char *stub = spath("qbstub");
    mkdir_p(stub, 0755);
    write_stub(stub, "dpkg-query",
               "#!/bin/sh\n"
               "printf '%s\\n' 'aisleriot install ok installed' "
               "'wireshark install ok installed' "
               "'wireshark-common install ok installed' "
               "'doona install ok installed' "
               "'xprobe install ok installed' "
               "'chromium install ok installed'\n");
    char *saved = path_push(stub);
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.prohibited_software.expected_values.cp_purge = true\n"
            "checks.prohibited_software.expected_values.allowed_packages = wireshark\n"
            "checks.required_software.expected_values.required_software = chromium\n"
            "checks.required_services.expected_values.required_services = vsftpd\n");
    vwfile("/usr/games/pyrdp-master.zip", "x");
    vwfile("/usr/bin/nc.traditional", "x");
    CHECK(scan_has_fail(it));
    int rc = -99;
    char *log = dry_fix_log(it, &rc);
    CHECK(rc == 0);
    CHECK(log && strstr(log, "apt-get purge -y"));
    CHECK(log && strstr(log, "aisleriot"));
    CHECK(log && strstr(log, "doona"));
    CHECK(log && strstr(log, "xprobe"));
    CHECK(log && !strstr(log, "wireshark")); /* Mint 授权豁免 */
    CHECK(log && !strstr(log, "chromium"));  /* 必需软件豁免 */
    CHECK(log && strstr(log, "pyrdp-master.zip"));
    CHECK(log && strstr(log, "nc.traditional"));
    free(log);
    /* 无 cp_purge + destructive=false：仍门控 */
    set_cfg("[core]\ndestructive = false\n[profile.effective]\n"
            "checks.prohibited_software.expected_values.cp_purge = false\n");
    CHECK(fix_returns(it, 2));
    path_restore(saved);
    spath_release(stub);
}

/* ---- 后门：cp 下删 cron 行 + 隔离载荷 + pkill，良性探针保留 ---- */
static void test_backdoor_cp(void)
{
    const struct check_item *it = find_item("persistence_cron");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    char *stub = spath("qbstub2");
    mkdir_p(stub, 0755);
    write_stub(stub, "pkill", "#!/bin/sh\nexit 0\n");
    char *saved = path_push(stub);
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.persistence_cron.expected_values.cp_backdoor = true\n");
    vwfile("/etc/crontab",
           "0 0 * * * root /usr/bin/apt-get update\n"
           "* * * * * root /usr/bin/nc.traditional -l -p 4444 -e /bin/sh\n"
           "@reboot root python3 /usr/share/zod/kneelB4zod.py\n"
           "*/5 * * * * root nc -z example.com 443\n");
    vwfile("/usr/bin/nc.traditional", "x");
    vwfile("/usr/share/zod/kneelB4zod.py", "x");
    CHECK(scan_has_fail(it));
    int rc = -99;
    char *log = dry_fix_log(it, &rc);
    CHECK(rc == 0);
    CHECK(log && strstr(log, "pkill -f"));
    CHECK(log && strstr(log, "QUARANTINE"));
    CHECK(log && strstr(log, "nc.traditional"));
    CHECK(log && strstr(log, "zod"));
    free(log);
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/crontab");
    CHECK(c && !strstr(c, "nc.traditional"));   /* 物理删行，无残留子串 */
    CHECK(c && !strstr(c, "kneelB4zod"));
    CHECK(c && strstr(c, "apt-get update"));    /* 正常行保留 */
    CHECK(c && strstr(c, "nc -z example.com")); /* 良性探针保留 */
    free(c);
    CHECK(!vexists("/usr/bin/nc.traditional"));
    CHECK(!vexists("/usr/share/zod"));
    CHECK(scan_status(it) == F_PASS);
    path_restore(saved);
    spath_release(stub);
}

/* ---- vsftpd 仅匿名：重复键末行坏值去重，/srv/ftp 不动 ---- */
static void test_vsftpd_anon_dedup(void)
{
    const struct check_item *it = find_item("mint_vsftpd_anon");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    write_mint21();
    set_cfg("[scenario]\nrequired_services = vsftpd\n");
    vwfile("/etc/vsftpd.conf",
           "anonymous_enable=YES\n"
           "local_enable=NO\n"
           "anon_root=/var/ftp\n"
           "pasv_min_port=40000\n"
           "pasv_max_port=40100\n"
           "anonymous_enable=NO\n"
           "local_enable=YES\n"
           "anon_root=/srv/ftp\n"
           "write_enable=YES\n");
    vwfile("/srv/ftp/Sales/override.txt", "keep");
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/vsftpd.conf");
    CHECK(c && strstr(c, "anonymous_enable=YES"));
    CHECK(c && !strstr(c, "anonymous_enable=NO"));
    CHECK(c && strstr(c, "local_enable=NO"));
    CHECK(c && !strstr(c, "local_enable=YES"));
    CHECK(c && strstr(c, "anon_root=/var/ftp"));
    CHECK(c && !strstr(c, "anon_root=/srv/ftp"));
    CHECK(c && strstr(c, "write_enable=NO"));
    CHECK(c && strstr(c, "pasv_min_port=40000")); /* 被动段钉值保留 */
    free(c);
    CHECK(vexists("/srv/ftp/Sales/override.txt")); /* 公共 FTP 文件不删 */
    CHECK(vexists("/var/ftp"));
    CHECK(!scan_has_fail(it));
}

/* ---- Mint 缺失官方源补齐（vsftpd 更新候选来源） ---- */
static void test_mint_sources_append(void)
{
    const struct check_item *it = find_item("mint_sources_policy");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    write_mint21();
    vwfile("/etc/apt/sources.list.d/official-package-repositories.list",
           "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse\n");
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/apt/sources.list.d/official-package-repositories.list");
    CHECK(c && strstr(c, "packages.linuxmint.com victoria"));
    CHECK(c && strstr(c, "jammy-updates"));
    CHECK(c && strstr(c, "jammy-security"));
    free(c);
    CHECK(!scan_has_fail(it));
}

/* ---- unattended：已装包不排队装包，20auto-upgrades 照写 ---- */
static void test_unattended_skip_install(void)
{
    const struct check_item *it = find_item("unattended_upgrades");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    char *stub = spath("qbstub3");
    mkdir_p(stub, 0755);
    write_stub(stub, "dpkg-query",
               "#!/bin/sh\necho 'install ok installed'\n");
    char *saved = path_push(stub);
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.unattended_upgrades.expected_values.Update-Package-Lists = 1\n");
    vwfile("/etc/apt/apt.conf.d/20auto-upgrades",
           "APT::Periodic::Update-Package-Lists \"0\";\n");
    int rc = -99;
    char *log = dry_fix_log(it, &rc);
    CHECK(rc == 0);
    CHECK(log && !strstr(log, "PKG_INSTALL"));
    CHECK(log && strstr(log, "20auto-upgrades"));
    free(log);
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/apt/apt.conf.d/20auto-upgrades");
    CHECK(c && strstr(c, "APT::Periodic::Update-Package-Lists \"1\";"));
    free(c);
    path_restore(saved);
    spath_release(stub);
}

/* ---- UFW：已装不排队装包，先放行关键端口再 enable ---- */
static void test_firewall_skip_install_allow_first(void)
{
    const struct check_item *it = find_item("firewall");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    char *stub = spath("qbstub4");
    mkdir_p(stub, 0755);
    write_stub(stub, "dpkg-query",
               "#!/bin/sh\necho 'install ok installed'\n");
    char *saved = path_push(stub);
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[profile.effective]\n"
            "checks.firewall.expected_values.require_ufw = true\n"
            "checks.required_services.expected_values.required_services = ssh\n");
    vwfile("/usr/sbin/ufw", "x");
    vwfile("/etc/default/ufw", "IPV6=yes\n");
    int rc = -99;
    char *log = dry_fix_log(it, &rc);
    CHECK(rc == 0);
    CHECK(log && !strstr(log, "PKG_INSTALL"));
    const char *allow = log ? strstr(log, "ufw allow") : NULL;
    const char *enable = log ? strstr(log, "ufw --force enable") : NULL;
    CHECK(allow != NULL);
    CHECK(enable != NULL);
    CHECK(allow && enable && allow < enable);
    free(log);
    path_restore(saved);
    spath_release(stub);
}

void run_fix20261212q_b_selftests(void)
{
    char tmpl[] = "/tmp/ccs-qb-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "q_b: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    snprintf(g_vroot, sizeof(g_vroot), "%s", g_sandbox);
    strncat(g_vroot, "/r", sizeof(g_vroot) - strlen(g_vroot) - 1);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    g_devnull = fopen("/dev/null", "w");

    test_fix_order_sources_first();
    test_long_timeout();
    test_media_cp_quarantine();
    test_prohibited_cp_purge();
    test_backdoor_cp();
    test_vsftpd_anon_dedup();
    test_mint_sources_append();
    test_unattended_skip_install();
    test_firewall_skip_install_allow_first();

    reset_env();
    unsetenv("CCS_AUDIT_ROOT");
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "q_b: 清理沙箱失败：%s\n", g_sandbox);
    printf("selftest_fix20261212q_b: PASS %d / FAIL %d\n", g_pass, g_fail);
    if (g_devnull) fclose(g_devnull);
}
