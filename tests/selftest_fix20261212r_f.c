/* selftest_fix20261212r_f.c — deep14 分片 F（CIS Debian12/Mint 覆盖）
 * 回归组：对照表行数/计数、cis_file_access 只收紧、permissions
 * 新基线、mount_options 扩点、journald ForwardToSyslog 平台
 * 分叉、accounts_hygiene shadow 组/nologin/主组/未来改密、
 * auditd_rules CIS 组+条件 watch、auditd_config 数值、
 * pwquality difok/maxsequence/dictcheck/enforce_for_root、
 * cron yearly+enable、rsyslog 远程接收、sysctl/deny/sshd/
 * legacy/ufw 源锁。读 repo docs/ 对照表，source 组。 */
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

int fix20261212r_f_selftest_failures(void) { return g_fail; }
int fix20261212r_f_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_fix20261212r_f: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212r_f: cfg_load failed\n"); exit(1); }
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



static void vchmod(const char *abs, int mode)
{
    char *p = vpath(abs);
    chmod(p, (mode_t)mode);
    free(p);
}
static unsigned vmode(const char *abs)
{
    char *p = vpath(abs);
    struct stat st;
    unsigned m = stat(p, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0;
    free(p);
    return m;
}
static char *read_repo(const char *rel)
{
    char *c = NULL;
    if (eng_read(rel, &c, NULL) != 0) return NULL;
    return c;
}
static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    const char *p = hay;
    size_t l = strlen(needle);
    while ((p = strstr(p, needle)) != NULL) { n++; p += l; }
    return n;
}

/* 1. 对照表：333/249 条不漏、三状态计数与表头一致 */
static void test_coverage_docs(void)
{
    char *d = read_repo("docs/cis-coverage-debian12.md");
    char *m = read_repo("docs/cis-coverage-mint.md");
    CHECK(d != NULL);
    CHECK(m != NULL);
    if (!d || !m) { free(d); free(m); return; }
    /* 表格行以 "| <编号> |" 开头；计数行含总数 */
    CHECK(strstr(d, "共 333 条") != NULL);
    CHECK(strstr(m, "共 249 条") != NULL);
    int dcov = count_substr(d, "| 已覆盖 |");
    int dnew = count_substr(d, "| 新增 |");
    int dna = count_substr(d, "| 不适用 |");
    CHECK(dcov + dnew + dna == 333);
    int mcov = count_substr(m, "| 已覆盖 |");
    int mnew = count_substr(m, "| 新增 |");
    int mna = count_substr(m, "| 不适用 |");
    CHECK(mcov + mnew + mna == 249);
    CHECK(dnew > 0 && mnew > 0);
    CHECK(strstr(m, "Mint 22→21") != NULL);
    CHECK(strstr(d, "cis_file_access") != NULL);
    free(d);
    free(m);
}

/* 2. cis_file_access：只收紧、属主 WARN、幂等 */
static void test_cis_file_access(void)
{
    const struct check_item *it = find_item("cis_file_access");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/apt/auth.conf.d/secret.conf", "machine x\n");
    vchmod("/etc/apt/auth.conf.d/secret.conf", 0666);
    vwfile("/etc/ssh/sshd_config.d/10-x.conf", "Port 22\n");
    vchmod("/etc/ssh/sshd_config.d/10-x.conf", 0644);
    vwfile("/etc/apt/sources.list.d/ok.list", "deb x y\n");
    vchmod("/etc/apt/sources.list.d/ok.list", 0600); /* 更严保留 */
    vwfile("/var/log/audit/audit.log", "x\n");
    vchmod("/var/log/audit/audit.log", 0664);
    vchmod("/var/log/audit", 0777);
    CHECK(scan_has_status(it, F_FAIL, "auth.conf.d/secret.conf"));
    CHECK(scan_has_status(it, F_FAIL, "sshd_config.d/10-x.conf"));
    CHECK(scan_has_status(it, F_FAIL, "/var/log/audit 目录"));
    CHECK(!scan_has_status(it, F_FAIL, "ok.list"));
    CHECK(real_fix(it) == 0);
    CHECK(vmode("/etc/apt/auth.conf.d/secret.conf") == 0640);
    CHECK(vmode("/etc/ssh/sshd_config.d/10-x.conf") == 0600);
    CHECK(vmode("/etc/apt/sources.list.d/ok.list") == 0600);
    CHECK(vmode("/var/log/audit/audit.log") == 0640);
    CHECK(vmode("/var/log/audit") == 0750);
    /* 幂等：复扫无 FAIL，fix 返回 2（无动作） */
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 2);
}

/* 3. permissions 新基线 + cron yearly/enable */
static void test_permissions_cron(void)
{
    const struct check_item *perm = find_item("permissions");
    const struct check_item *cron = find_item("cron_at_permissions");
    CHECK(perm != NULL && cron != NULL);
    if (!perm || !cron) return;
    reset_env();
    vwfile("/etc/shadow", "root:!:19000:0:99999:7:::\n");
    vchmod("/etc/shadow", 0640);
    vwfile("/etc/gshadow", "root:*::\n");
    vchmod("/etc/gshadow", 0640);
    vwfile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    vchmod("/etc/passwd", 0644);
    vwfile("/etc/group", "root:x:0:\n");
    vchmod("/etc/group", 0644);
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
    vchmod("/etc/sudoers", 0440);
    vwfile("/etc/shells", "/bin/bash\n");
    vchmod("/etc/shells", 0666);
    vwfile("/etc/motd", "hi\n");
    vchmod("/etc/motd", 0666);
    vwfile("/etc/apt/auth.conf.d/.keep", "");
    vchmod("/etc/apt/auth.conf.d", 0777);
    CHECK(scan_has_status(perm, F_FAIL, "/etc/shells"));
    CHECK(scan_has_status(perm, F_FAIL, "/etc/motd"));
    CHECK(scan_has_status(perm, F_FAIL, "/etc/apt/auth.conf.d"));
    CHECK(real_fix(perm) == 0);
    CHECK(vmode("/etc/shells") == 0644);
    CHECK(vmode("/etc/motd") == 0644);
    CHECK(vmode("/etc/apt/auth.conf.d") == 0750);

    reset_env();
    vwfile("/etc/cron.yearly/.keep", "");
    vchmod("/etc/cron.yearly", 0755);
    vwfile("/etc/cron.allow", "root\n");
    vwfile("/etc/at.allow", "root\n");
    CHECK(scan_has_status(cron, F_FAIL, "cron.yearly"));
    CHECK(scan_has_status(cron, F_FAIL, "cron 服务未启用"));
    /* fix 排 enable 前经 ccs_queue_svc_ensure_enabled 查服务状态
     * （eng_service→宿主 systemctl）：宿主 cron 已 enabled（CI
     * runner）时误判已启用、不排 enable 步，dry 日志无 systemctl。
     * 桩 systemctl 固定回答 disabled，使夹具与宿主状态无关。 */
    char *stubdir = spath("cronstub");
    mkdir_p(stubdir, 0755);
    char *stubp = str_fmt("%s/systemctl", stubdir);
    wfile(stubp,
          "#!/bin/sh\n"
          "case \"$1\" in\n"
          "  is-enabled) echo disabled; exit 1;;\n"
          "  is-active) echo inactive; exit 3;;\n"
          "  *) exit 0;;\n"
          "esac\n");
    chmod(stubp, 0755);
    free(stubp);
    const char *oldpath = getenv("PATH");
    char *savedpath = xstrdup(oldpath ? oldpath : "/usr/bin:/bin");
    char *newpath = str_fmt("%s:%s", stubdir, savedpath);
    setenv("PATH", newpath, 1);
    free(newpath);
    char *log = NULL;
    int dry_rc = dry_fix(cron, &log, NULL);
    setenv("PATH", savedpath, 1);
    free(savedpath);
    spath_release(stubdir);
    CHECK(dry_rc == 0);
    CHECK(log && strstr(log, "cron.yearly"));
    CHECK(log && strstr(log, "systemctl") && strstr(log, "cron"));
    free(log);
    /* wants 链接存在时不再报未启用 */
    vwfile("/etc/systemd/system/multi-user.target.wants/cron.service", "");
    CHECK(!scan_has_status(cron, F_FAIL, "cron 服务未启用"));
}

/* 4. mount_options 扩点：有条目查/修，无条目不报 */
static void test_mount_extra(void)
{
    const struct check_item *it = find_item("mount_options");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/fstab",
           "UUID=a /tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n"
           "UUID=b /var/tmp ext4 defaults,nodev,nosuid,noexec 0 2\n"
           "UUID=c /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n"
           "UUID=d /home ext4 defaults 0 2\n"
           "UUID=e /var/log ext4 defaults,nodev 0 2\n");
    CHECK(scan_has_status(it, F_FAIL, "/home 挂载选项缺 nodev"));
    CHECK(scan_has_status(it, F_FAIL, "/var/log 挂载选项缺 noexec"));
    CHECK(!scan_has_status(it, F_FAIL, "/var 挂载选项"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/fstab");
    CHECK(c && strstr(c, "/home ext4 defaults,nodev,nosuid"));
    CHECK(c && strstr(c, "/var/log ext4 defaults,nodev,nosuid,noexec"));
    free(c);
    CHECK(!scan_has_fail(it));
}

/* 5. journald ForwardToSyslog 平台分叉不串台 */
static void test_journald_platform(void)
{
    const struct check_item *it = find_item("journald_persistent");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
    vwfile("/etc/systemd/journald.conf",
           "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=no\n");
    CHECK(scan_has_status(it, F_FAIL, "ForwardToSyslog=no（目标 yes）"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/systemd/journald.conf");
    CHECK(c && strstr(c, "ForwardToSyslog=yes"));
    free(c);

    reset_env();
    vwfile("/etc/os-release", "ID=linuxmint\nVERSION_ID=\"21.2\"\n");
    vwfile("/etc/systemd/journald.conf",
           "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=yes\n");
    CHECK(scan_has_status(it, F_FAIL, "ForwardToSyslog=yes（目标 no）"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/systemd/journald.conf");
    CHECK(c && strstr(c, "ForwardToSyslog=no"));
    CHECK(c && !strstr(c, "ForwardToSyslog=yes"));
    free(c);
}

/* 6. accounts_hygiene：shadow 组/nologin/主组/未来改密 */
static void test_accounts_cis(void)
{
    const struct check_item *it = find_item("accounts_hygiene");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "ghost:x:1001:4242:G:/home/ghost:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nalice:x:1000:\nshadow:x:42:alice\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$s$h:99999:0:90:7:::\n");
    vwfile("/etc/shells", "/bin/bash\n/usr/sbin/nologin\n");
    CHECK(scan_has_status(it, F_FAIL, "shadow 组含成员"));
    CHECK(scan_has_status(it, F_FAIL, "nologin"));
    CHECK(scan_has_status(it, F_FAIL, "主组 gid=4242 不存在"));
    CHECK(scan_has_status(it, F_WARN, "最后改密日在未来"));
    CHECK(real_fix(it) == 0);
    char *g = vread("/etc/group");
    CHECK(g && strstr(g, "shadow:x:42:\n"));
    CHECK(g && !strstr(g, "shadow:x:42:alice"));
    free(g);
    char *sh = vread("/etc/shells");
    CHECK(sh && strstr(sh, "/bin/bash"));
    CHECK(sh && !strstr(sh, "nologin"));
    free(sh);
    /* 幂等：shadow/nologin 不再 FAIL（主组仍 audit FAIL） */
    CHECK(!scan_has_status(it, F_FAIL, "shadow 组含成员"));
    CHECK(!scan_has_status(it, F_FAIL, "列有 nologin"));
}

/* 7. auditd_rules CIS 组 + 条件 watch + auditd_config 数值 */
static void test_auditd_cis(void)
{
    const struct check_item *rules = find_item("auditd_rules");
    const struct check_item *cfg = find_item("auditd_config");
    CHECK(rules != NULL && cfg != NULL);
    if (!rules || !cfg) return;
    reset_env();
    vwfile("/etc/audit/auditd.conf",
           "space_left_action = syslog\naction_mail_acct = root\n"
           "admin_space_left_action = syslog\n"
           "max_log_file_action = keep_logs\nmax_log_file = 2\n");
    vwfile("/etc/audit/rules.d/10-base.rules", "-w /etc/passwd -p wa -k identity\n");
    vwfile("/etc/issue", "x\n");
    /* /etc/netplan 不存在：条件 watch 不得写入 */
    CHECK(scan_has_status(cfg, F_FAIL, "max_log_file=2"));
    CHECK(scan_has_status(cfg, F_FAIL, "num_logs"));
    CHECK(real_fix(cfg) == 0);
    char *c = vread("/etc/audit/auditd.conf");
    CHECK(c && strstr(c, "max_log_file = 32"));
    CHECK(c && strstr(c, "num_logs = 5"));
    CHECK(c && strstr(c, "admin_space_left = 50"));
    free(c);

    CHECK(real_fix(rules) == 0);
    c = vread("/etc/audit/rules.d/50-ccs-audit.rules");
    CHECK(c && strstr(c, "-k identity"));
    CHECK(c && strstr(c, "-k time-change"));
    CHECK(c && strstr(c, "-k perm_mod"));
    CHECK(c && strstr(c, "-k actions"));
    CHECK(c && strstr(c, "-w /etc/issue -p wa -k system-locale"));
    CHECK(c && !strstr(c, "/etc/netplan"));
    CHECK(c && !strstr(c, "-e 2"));
    free(c);
    CHECK(scan_has_status(rules, F_PASS, "CIS 6.2.3 关键组"));
}

/* 8. pwquality 新键 + rsyslog 远程接收 */
static void test_pwquality_rsyslog(void)
{
    const struct check_item *pw = find_item("pwquality_config");
    const struct check_item *rs = find_item("rsyslog_enabled");
    CHECK(pw != NULL && rs != NULL);
    if (!pw || !rs) return;
    reset_env();
    vwfile("/etc/security/pwquality.conf",
           "minlen = 12\ndcredit = -1\nucredit = -1\n"
           "lcredit = -1\nocredit = -1\nmaxrepeat = 3\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12 "
           "dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok\n");
    CHECK(scan_has_status(pw, F_FAIL, "difok 未设置"));
    CHECK(scan_has_status(pw, F_FAIL, "maxsequence 未设置"));
    CHECK(scan_has_status(pw, F_FAIL, "dictcheck 未设置"));
    CHECK(scan_has_status(pw, F_FAIL, "enforce_for_root 未设置"));
    CHECK(real_fix(pw) == 0);
    char *c = vread("/etc/security/pwquality.conf");
    CHECK(c && strstr(c, "difok = 2"));
    CHECK(c && strstr(c, "maxsequence = 4"));
    CHECK(c && strstr(c, "dictcheck = 1"));
    CHECK(c && strstr(c, "enforce_for_root"));
    free(c);
    CHECK(!scan_has_status(pw, F_FAIL, "difok"));

    reset_env();
    vwfile("/etc/rsyslog.conf",
           "$FileCreateMode 0640\nmodule(load=\"imtcp\")\n"
           "input(type=\"imtcp\" port=\"514\")\n");
    CHECK(scan_has_status(rs, F_FAIL, "远程接收"));
    CHECK(real_fix(rs) == 0);
    c = vread("/etc/rsyslog.conf");
    CHECK(c && strstr(c, "#module(load=\"imtcp\")"));
    free(c);
    CHECK(!scan_has_status(rs, F_FAIL, "远程接收"));
}

/* 9. 源锁：sysctl/deny/sshd/legacy/ufw/grub 补齐面 */
static void test_source_locks(void)
{
    char *checks = read_repo("src/vendor/linux/checks.c");
    char *v1 = read_repo("src/vendor/linux/checks_v1.c");
    char *v2s = read_repo("src/vendor/linux/checks_v2s.c");
    CHECK(checks != NULL && v1 != NULL && v2s != NULL);
    if (!checks || !v1 || !v2s) { free(checks); free(v1); free(v2s); return; }
    static const char *const sysctls[] = {
        "net.ipv4.conf.all.forwarding=0",
        "net.ipv4.icmp_ignore_bogus_error_responses=1",
        "net.ipv6.conf.all.accept_ra=0",
        "net.ipv6.conf.default.forwarding=0", NULL
    };
    for (int i = 0; sysctls[i]; i++) CHECK(strstr(checks, sysctls[i]) != NULL);
    static const char *const deny[] = {
        "\"autofs\"", "\"isc-dhcp-server\"", "\"bind9\"", "\"slapd\"",
        "\"nfs-kernel-server\"", "\"ypserv\"", "\"rpcbind\"",
        "\"smbd\"", "\"snmpd\"", "\"tftpd-hpa\"", "\"xinetd\"",
        "\"dnsmasq\"", "\"systemd-journal-remote\"", NULL
    };
    for (int i = 0; deny[i]; i++) CHECK(strstr(checks, deny[i]) != NULL);
    /* Mint Apache 豁免与 Debian apache2/vsftpd 不串台 */
    CHECK(strstr(checks, "deny_services_extra") != NULL);
    CHECK(strstr(checks, "MINT_DENY_EXTRA[] = { \"nginx\"") != NULL);
    CHECK(strstr(checks, "deny (incoming)") != NULL);
    CHECK(strstr(checks, "allow (outgoing)") != NULL);
    CHECK(strstr(v1, "\"DisableForwarding\", \"yes\"") != NULL);
    CHECK(strstr(v1, "chacha20-poly1305@openssh.com") != NULL);
    CHECK(strstr(v1, "curve25519-sha256") != NULL);
    CHECK(strstr(v1, "hmac-sha2-512-etm@openssh.com") != NULL);
    CHECK(strstr(v1, "audit_backlog_limit=8192") != NULL);
    CHECK(strstr(v2s, "\"rsh-client\"") != NULL);
    CHECK(strstr(v2s, "\"ldap-utils\"") != NULL);
    CHECK(strstr(v2s, "cis_file_access") != NULL);
    free(checks);
    free(v1);
    free(v2s);
    /* 注册面：新检查在注册表 + fix_tier + profile */
    CHECK(find_item("cis_file_access") != NULL);
    char *tier = read_repo("configs/fix_tier_defaults.conf");
    CHECK(tier && strstr(tier, "checks.cis_file_access.fix_enabled = 1"));
    free(tier);
    char *prof = read_repo("configs/profiles/general-linux.conf");
    CHECK(prof && strstr(prof, "cis_file_access"));
    free(prof);
}

void run_fix20261212r_f_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212r-f-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212r_f mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_coverage_docs();
    test_cis_file_access();
    test_permissions_cron();
    test_mount_extra();
    test_journald_platform();
    test_accounts_cis();
    test_auditd_cis();
    test_pwquality_rsyslog();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212r_f_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212r_f (Linux-only)\n");
}
#endif
