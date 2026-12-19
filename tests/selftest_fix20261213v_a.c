/* selftest_fix20261213v_a.c — deep18 A 账户/PAM 回归组。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <fcntl.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/core/schema.h"
#include "../src/report.h"

#ifdef __COSMOPOLITAN__
/* cosmocc 4.0.2 libc 无 open_memstream（头文件未声明、链接无符号）：
 * 与 tests/selftest_m2_depth.c 同款垫片：用 fmemopen 固定大缓冲替代——
 * 本组仅用它捕获 txn 日志文本，fclose 后缓冲即 NUL 结尾字符串。 */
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

int fix20261213v_a_selftest_failures(void) { return g_fail; }
int fix20261213v_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_v_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644);
}
static void vwfile(const char *abs, const char *content)
{
    char *p = vpath(abs); wfile(p, content); free(p);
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
    char *p = spath(name); wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_v_a: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void cfg_ev(const char *extra)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
             "[core]\ndestructive = false\nquarantine_enabled = true\n"
             "[profile.effective]\n%s\n", extra);
    set_cfg(buf);
}
static void reset_env(void)
{
    rm_rf(g_vroot); mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/gshadow", "root:*::\nsudo:*::alice\nalice:*::\nbob:*::\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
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
    struct findings f = {0}; it->scan(&f); int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f); return found;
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
    txn_free(t); txn_round_end(r);
    return rc;
}

static char *dry_fix_log(const struct check_item *it, int *rc_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    char *capbuf = NULL;
    size_t caplen = 0;
    FILE *ms = open_memstream(&capbuf, &caplen);
    struct txn_round *rd = txn_round_begin(bd, ms);
    spath_release(bd);
    struct txn *t = txn_new(rd, it->id, 1);
    ccs_fix_skip_reason_clear();
    int rc = t ? it->fix(t) : -99;
    if (t) { txn_commit(t); txn_free(t); }
    txn_round_end(rd);
    fclose(ms);
    if (rc_out) *rc_out = rc;
    return capbuf ? capbuf : xstrdup("");
}
static int count_occ(const char *hay, const char *needle)
{
    int c = 0;
    if (!hay) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) c++;
    return c;
}
static void vchmod(const char *abs, int mode)
{
    char *p = vpath(abs);
    chmod(p, (mode_t)mode);
    free(p);
}
static void set_mtime_age(const char *abs, long age_sec)
{
    char *p = vpath(abs);
    struct timespec ts[2];
    ts[0].tv_sec = time(NULL) - age_sec;
    ts[0].tv_nsec = 0;
    ts[1] = ts[0];
    utimensat(AT_FDCWD, p, ts, 0);
    free(p);
}


static void test_sudoers_surface(void)
{
    /* 受限命令不算完整管理员（host/runas ALL 不计） */
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) /usr/bin/id\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(bob) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(root) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    reset_env();
    vwfile("/etc/sudoers", "alice otherhost.invalid=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* Cmnd_Alias + 参数 ALL 不误计 */
    reset_env();
    vwfile("/etc/sudoers",
           "Cmnd_Alias FULL = ALL\n"
           "alice ALL=(ALL) FULL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    reset_env();
    vwfile("/etc/sudoers", "alice ALL=(ALL) /usr/bin/id ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* User_Alias 环路不挂死、不授权 */
    reset_env();
    vwfile("/etc/sudoers",
           "User_Alias A1 = A2\n"
           "User_Alias A2 = A1\n"
           "A1 ALL=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* 无 includedir 时 drop-in 不生效；位置决定末条胜 */
    reset_env();
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
    vwfile("/etc/sudoers.d/10-alice", "alice ALL=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/sudoers",
           "alice ALL=(ALL) ALL\n"
           "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/10-x", "alice ALL=(ALL) !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/sudoers",
           "@includedir /etc/sudoers.d\n"
           "alice ALL=(ALL) ALL\n");
    vwfile("/etc/sudoers.d/10-x", "alice ALL=(ALL) !ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* Defaults rootpw：root 口令锁定则 sudo 路径不可用 */
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults rootpw\n"
           "%sudo ALL=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/shadow",
           "root:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/sudoers",
           "Defaults:alice targetpw\n"
           "alice ALL=(ALL) ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* shell 未列入 /etc/shells 不计；列入但不可执行不计 */
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    vwfile("/etc/shells", "/bin/zsh\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    vwfile("/etc/shells", "/bin/bash\n");
    vwfile("/bin/bash", "not-a-shell");
    vchmod("/bin/bash", 0644);
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* pam_access：组主体拒绝、EXCEPT、首条胜（deep34：须入栈） */
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_access.so\n"
           "account required pam_permit.so\n");
    /* deep37 B-P2: common-account only via actual include */
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/security/access.conf", "-:(sudo):ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_access.so\n"
           "account required pam_permit.so\n");
    /* deep37 B-P2: common-account only via actual include */
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/security/access.conf", "-:ALL EXCEPT alice:ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_access.so\n"
           "account required pam_permit.so\n");
    /* deep37 B-P2: common-account only via actual include */
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/security/access.conf",
           "+:alice:ALL\n"
           "-:ALL:ALL\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    /* 名为 root 但 UID≠0 不算直登 */
    reset_env();
    vwfile("/etc/passwd",
           "root:x:1000:1000:root:/root:/bin/bash\n"
           "alice:x:1001:1001:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:1000:\nsudo:x:27:\nalice:x:1001:\n");
    vwfile("/etc/shadow",
           "root:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:!:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "root ALL=(ALL) /usr/bin/id\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
}

static void test_faillock_tally(void)
{
    char rec[72 * 5 + 1];
    memset(rec, 'x', sizeof(rec) - 1);
    rec[sizeof(rec) - 1] = '\0';
    /* 自定义 dir + deny=5：1 条记录未锁，5 条锁定 */
    reset_env();
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900 dir=/run/custom-faillock\n"
           "auth [success=1 default=ignore] pam_unix.so\n");
    rec[72] = '\0';
    vwfile("/run/custom-faillock/alice", rec);
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    memset(rec, 'x', 72 * 5);
    rec[72 * 5] = '\0';
    vwfile("/run/custom-faillock/alice", rec);
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* run #35 回归：tally mtime 在未来（时钟回拨）仍须判锁定，
     * 不得因 age<0 高估可用管理员 */
    set_mtime_age("/run/custom-faillock/alice", -3600);
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
    /* 年龄超过 unlock_time 已解锁；unlock=0 永不解锁 */
    set_mtime_age("/run/custom-faillock/alice", 1000);
    CHECK(ccs_usable_admin_path(NULL, 0) == 1);
    vwfile("/etc/security/faillock.conf", "deny = 5\nunlock_time = 0\ndir = /run/custom-faillock\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent\n"
           "auth [success=1 default=ignore] pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 0) == 0);
}

static void test_nopasswd_sole_grant(void)
{
    const struct check_item *np = find_item("nopasswd_sudo");
    CHECK(np != NULL); if (!np) return;
    /* 唯一授权 drop-in：不隔离，只剥 token 保留授权行 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/10-alice", "alice ALL=(ALL) NOPASSWD: ALL\n");
    real_fix(np);
    char *c = vread("/etc/sudoers.d/10-alice");
    CHECK(c != NULL);
    CHECK(c && strstr(c, "NOPASSWD") == NULL);
    CHECK(c && strstr(c, "alice ALL=(ALL)") != NULL);
    free(c);
    /* mintupdate 被改写成唯一 ALL 授权：同口径不整删 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/mintupdate", "alice ALL=(ALL) NOPASSWD: ALL\n");
    real_fix(np);
    c = vread("/etc/sudoers.d/mintupdate");
    CHECK(c != NULL);
    CHECK(c && strstr(c, "NOPASSWD") == NULL);
    CHECK(c && strstr(c, "alice ALL=(ALL)") != NULL);
    free(c);
    /* 两文件互相掩护：至多隔离一份，另一份保留授权 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/10-a", "alice ALL=(ALL) NOPASSWD: ALL\n");
    vwfile("/etc/sudoers.d/20-b", "alice ALL=(ALL) NOPASSWD: ALL\n");
    real_fix(np);
    char *ca = vread("/etc/sudoers.d/10-a");
    char *cb = vread("/etc/sudoers.d/20-b");
    CHECK((ca == NULL) != (cb == NULL));
    const char *kept = ca ? ca : cb;
    CHECK(kept && strstr(kept, "NOPASSWD") == NULL &&
          strstr(kept, "alice ALL=(ALL)") != NULL);
    free(ca); free(cb);
    /* 有其他可用管理员时 mintupdate 受限授权照常隔离 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/etc/sudoers",
           "%sudo ALL=(ALL) ALL\n"
           "@includedir /etc/sudoers.d\n");
    vwfile("/etc/sudoers.d/mintupdate",
           "alice ALL=(ALL) NOPASSWD: /usr/bin/mintupdate\n");
    real_fix(np);
    c = vread("/etc/sudoers.d/mintupdate");
    CHECK(c == NULL);
    free(c);
}

static void test_operator_union(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[scenario]\noperator_user = alice\nauthorized_users = alice\n"
            "admins = alice\n");
    setenv("SUDO_USER", "bob", 1);
    CHECK(ccs_operator_protected("alice"));
    CHECK(ccs_operator_protected("bob"));
    CHECK(!ccs_operator_protected("carol"));
    /* users：SUDO_USER bob 基线外也不删（清单不全整批拒绝） */
    const struct check_item *users = find_item("users");
    CHECK(users != NULL);
    if (users) {
        int rc = 0;
        char *log = dry_fix_log(users, &rc);
        CHECK(strstr(log, "userdel") == NULL);
        free(log);
    }
    /* empty_password：bob 空口令为 SUDO_USER 不锁 */
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n"
           "bob::19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    const struct check_item *ep = find_item("empty_password_fields");
    CHECK(ep != NULL);
    if (ep) {
        int rc = 0;
        char *log = dry_fix_log(ep, &rc);
        CHECK(strstr(log, "usermod") == NULL || strstr(log, "bob") == NULL);
        free(log);
    }
    unsetenv("SUDO_USER");
}

static void test_hidden_and_admins(void)
{
    const struct check_item *hidden = find_item("hidden_users");
    const struct check_item *admins = find_item("admins");
    CHECK(hidden != NULL && admins != NULL);
    if (!hidden || !admins) return;
    /* required 服务账户 postgres 豁免 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[scenario]\nrequired_services = postgresql\n"
            "authorized_users = alice\nadmins = alice\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "postgres:x:105:105:P:/var/lib/postgresql:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\npostgres:x:105:\nalice:x:1000:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "postgres:$6$salt$hash:19000:7:90:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    int rc = 0;
    char *log = dry_fix_log(hidden, &rc);
    CHECK(strstr(log, "postgres") == NULL);
    free(log);
    /* 声明授权系统账户豁免 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[scenario]\nauthorized_users = alice sysop\nadmins = alice\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "sysop:x:501:501:S:/home/sysop:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nsysop:x:501:\nalice:x:1000:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "sysop:$6$salt$hash:19000:7:90:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    log = dry_fix_log(hidden, &rc);
    CHECK(strstr(log, "sysop") == NULL);
    free(log);
    /* 唯一管理员是系统段账户：终态模拟拒绝锁定 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[scenario]\nauthorized_users = alice\nadmins = alice\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "evil:x:999:999:E:/home/evil:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:evil\nevil:x:999:\nalice:x:1000:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "evil:$6$salt$hash:19000:7:90:7:::\n"
           "alice:!:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    log = dry_fix_log(hidden, &rc);
    CHECK(strstr(log, "evil") == NULL);
    free(log);
    /* admins：required_group_members 强力组豁免 */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[scenario]\nadmins = alice\n"
            "required_group_members = bob:shadow\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:alice\nshadow:x:42:bob\n"
           "alice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
    log = dry_fix_log(admins, &rc);
    CHECK(strstr(log, "gpasswd") == NULL);
    free(log);
    /* admins：自定义 admin_groups 批量模拟（bob 唯一可用） */
    reset_env();
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
            "[linux.accounts]\nadmin_groups = sudo custom\n"
            "[scenario]\nadmins = alice\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:\ncustom:x:500:bob\n"
           "alice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:!:19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%custom ALL=(ALL) ALL\n");
    log = dry_fix_log(admins, &rc);
    CHECK(strstr(log, "gpasswd") == NULL);
    free(log);
    /* accounts_hygiene：rgm shadow/gid0 成员保留 */
    const struct check_item *hyg = find_item("accounts_hygiene");
    CHECK(hyg != NULL);
    if (hyg) {
        reset_env();
        set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n"
                "[scenario]\nrequired_group_members = bob:shadow alice:root\n");
        vwfile("/etc/group",
               "root:x:0:alice,carol\nsudo:x:27:alice\n"
               "shadow:x:42:bob,carol\nalice:x:1000:\nbob:x:1001:\n");
        vwfile("/etc/sudoers", "%sudo ALL=(ALL) ALL\n");
        real_fix(hyg);
        char *c = vread("/etc/group");
        CHECK(c && strstr(c, "shadow:x:42:bob") != NULL);
        CHECK(c && strstr(c, "root:x:0:alice") != NULL);
        CHECK(c && strstr(c, "carol") == NULL);
        free(c);
    }
}

static void test_faillock_params(void)
{
    const struct check_item *pl = find_item("pam_lockout");
    CHECK(pl != NULL); if (!pl) return;
    /* deny=1/unlock=7200 过严：scan FAIL，fix 收敛 EV 精确值，
     * account 行保留 dir=/conf= */
    reset_env();
    cfg_ev("checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "checks.pam_lockout.expected_values.faillock_authsucc = auth sufficient pam_faillock.so authsucc");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=1 unlock_time=7200 dir=/run/custom-faillock conf=/etc/security/custom.conf\n"
           "auth [success=2 default=ignore] pam_unix.so\n"
           "auth [default=die] pam_faillock.so authfail deny=1 unlock_time=7200 dir=/run/custom-faillock conf=/etc/security/custom.conf\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n"
           "auth sufficient pam_faillock.so authsucc dir=/run/custom-faillock conf=/etc/security/custom.conf\n");
    vwfile("/etc/security/custom.conf", "# custom faillock conf\n");
    vwfile("/etc/pam.d/common-account",
           "account optional pam_faillock.so dir=/run/custom-faillock conf=/etc/security/custom.conf\n"
           "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
           "account requisite pam_deny.so\n"
           "account required pam_permit.so\n");
    CHECK(scan_has_status(pl, F_FAIL, "deny=1") ||
          scan_has_status(pl, F_FAIL, "unlock_time=7200"));
    real_fix(pl);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && strstr(c, "deny=5") != NULL);
    CHECK(c && strstr(c, "deny=1") == NULL);
    CHECK(c && strstr(c, "unlock_time=900") != NULL);
    CHECK(c && strstr(c, "unlock_time=7200") == NULL);
    free(c);
    c = vread("/etc/pam.d/common-account");
    CHECK(c && strstr(c, "account required pam_faillock.so") != NULL);
    CHECK(c && strstr(c, "dir=/run/custom-faillock") != NULL);
    CHECK(c && strstr(c, "conf=/etc/security/custom.conf") != NULL);
    free(c);
    /* faillock.conf deny=2/unlock=7200 同类收敛 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent\n"
           "auth [success=2 default=ignore] pam_unix.so\n"
           "auth [default=die] pam_faillock.so authfail\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n"
           "auth sufficient pam_faillock.so authsucc\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_faillock.so\n"
           "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
           "account requisite pam_deny.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/security/faillock.conf", "deny = 2\nunlock_time = 7200\n");
    CHECK(scan_has_status(pl, F_FAIL, "deny=2") ||
          scan_has_status(pl, F_FAIL, "unlock_time=7200"));
    real_fix(pl);
    c = vread("/etc/security/faillock.conf");
    CHECK(c && strstr(c, "deny = 5") != NULL);
    CHECK(c && strstr(c, "unlock_time = 900") != NULL);
    free(c);
    /* tally reset 并集 */
    reset_env();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[scenario]\noperator_user = alice\n");
    setenv("SUDO_USER", "bob", 1);
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "auth [success=2 default=ignore] pam_unix.so\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n"
           "auth sufficient pam_faillock.so authsucc\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_faillock.so\n"
           "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
           "account requisite pam_deny.so\n"
           "account required pam_permit.so\n");
    int rc = 0;
    char *log = dry_fix_log(pl, &rc);
    CHECK(strstr(log, "alice") != NULL);
    CHECK(strstr(log, "bob") != NULL);
    free(log);
    unsetenv("SUDO_USER");
}

static void test_pam_profiles_disabled(void)
{
    const struct check_item *pl = find_item("pam_lockout");
    const struct check_item *pq = find_item("pwquality_config");
    const struct check_item *pu = find_item("pam_unix_hardening");
    CHECK(pl != NULL && pq != NULL && pu != NULL);
    if (!pl || !pq || !pu) return;
    /* 禁用 faillock profile 不算已维护；fix 建 ccs 三段式+清 seen */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "auth [success=2 default=ignore] pam_unix.so\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n"
           "auth sufficient pam_faillock.so authsucc\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_faillock.so\n"
           "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
           "account requisite pam_deny.so\n"
           "account required pam_permit.so\n");
    vwfile("/usr/share/pam-configs/faillock",
           "Name: Enable pam_faillock\n"
           "Default: no\n"
           "Priority: 512\n"
           "Auth-Type: Primary\n"
           "Auth:\n"
           "\trequired\tpam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "Account-Type: Primary\n"
           "Account:\n"
           "\trequired\tpam_faillock.so\n");
    vwfile("/var/lib/pam/seen", "unix\nfaillock\nccs-faillock-preauth\n");
    CHECK(scan_has_status(pl, F_FAIL, "profile"));
    real_fix(pl);
    char *c = vread("/usr/share/pam-configs/ccs-faillock-preauth");
    CHECK(c && strstr(c, "Default: yes") != NULL);
    free(c);
    c = vread("/var/lib/pam/seen");
    CHECK(c && strstr(c, "ccs-faillock") == NULL);
    CHECK(c && strstr(c, "unix") != NULL);
    free(c);
    /* 禁用 pwquality profile 的 minlen 不算同步；fix 建自有 profile */
    reset_env();
    vwfile("/usr/lib/x86_64-linux-gnu/security/pam_pwquality.so", "so");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=14 dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/etc/security/pwquality.conf",
           "minlen = 14\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nmaxrepeat = 3\n");
    vwfile("/usr/share/pam-configs/pwquality",
           "Name: Pwquality\n"
           "Default: no\n"
           "Priority: 1024\n"
           "Password-Type: Primary\n"
           "Password:\n"
           "\trequisite\tpam_pwquality.so retry=3 minlen=14\n");
    CHECK(scan_has_status(pq, F_FAIL, "profile"));
    real_fix(pq);
    c = vread("/usr/share/pam-configs/ccs-pwquality-password");
    CHECK(c && strstr(c, "Default: yes") != NULL);
    CHECK(c && strstr(c, "minlen=") != NULL);
    free(c);
    /* 禁用 profile 里的 nullok 不算会再生 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/usr/share/pam-configs/unix",
           "Name: Unix authentication\n"
           "Default: no\n"
           "Priority: 256\n"
           "Auth-Type: Primary\n"
           "Auth:\n"
           "\t[success=end default=ignore]\tpam_unix.so nullok\n"
           "Password-Type: Primary\n"
           "Password:\n"
           "\t[success=end default=ignore]\tpam_unix.so nullok\n");
    CHECK(!scan_has_status(pu, F_FAIL, "profile"));
}

static void test_pwquality_nullok_chage(void)
{
    const struct check_item *pq = find_item("pwquality_config");
    const struct check_item *pu = find_item("pam_unix_hardening");
    const struct check_item *age = find_item("user_password_age");
    CHECK(pq != NULL && pu != NULL && age != NULL);
    if (!pq || !pu || !age) return;
    /* pwquality 在 sufficient unix 后 + 重复弱行：fix 移前去重 */
    reset_env();
    vwfile("/usr/lib/x86_64-linux-gnu/security/pam_pwquality.so", "so");
    vwfile("/etc/pam.d/common-password",
           "password sufficient pam_unix.so obscure\n"
           "password requisite pam_pwquality.so minlen=6\n"
           "password optional pam_pwquality.so minlen=6\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/etc/security/pwquality.conf",
           "minlen = 14\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nmaxrepeat = 3\n");
    CHECK(scan_has_status(pq, F_FAIL, "pam_unix 之后"));
    CHECK(scan_has_status(pq, F_FAIL, "重复"));
    real_fix(pq);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && count_occ(c, "pam_pwquality.so") == 1);
    CHECK(c && strstr(c, "pam_pwquality.so") < strstr(c, "pam_unix.so"));
    CHECK(c && strstr(c, "use_authtok") != NULL);
    free(c);
    /* nullok_secure 漏检修复 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so nullok_secure\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    CHECK(scan_has_status(pu, F_FAIL, "nullok"));
    real_fix(pu);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strstr(c, "nullok") == NULL);
    free(c);
    /* 只有 pwhistory 在 unix 前：不要求 use_authtok */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwhistory.so remember=5\n"
           "password [success=1 default=ignore] pam_unix.so obscure\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    CHECK(!scan_has_status(pu, F_FAIL, "use_authtok"));
    /* chage expire/inactive 真实锁因 */
    reset_env();
    long today = (long)(time(NULL) / 86400);
    char shbuf[512];
    snprintf(shbuf, sizeof(shbuf),
             "root:!:19000:0:99999:7:::\n"
             "alice:$6$salt$hash:%ld:7:90:7::%ld:\n"
             "bob:$6$salt$hash:%ld:7:90:7:0::\n",
             today - 10, today - 1, today - 200);
    vwfile("/etc/shadow", shbuf);
    CHECK(scan_has_status(age, F_FAIL, "expire"));
    CHECK(scan_has_status(age, F_FAIL, "inactive"));
}

void run_fix20261213v_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213v-a-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL fix20261213v_a mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_sudoers_surface();
    test_faillock_tally();
    test_nopasswd_sole_grant();
    test_operator_union();
    test_hidden_and_admins();
    test_faillock_params();
    test_pam_profiles_disabled();
    test_pwquality_nullok_chage();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213v_a: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261213v_a_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261213v_a (Linux-only)\n");
}
#endif
