/* selftest_fix20261212r_a.c — deep14 分片 A（账户/PAM/防锁死）回归组。
 * 正式轮真实机经验：pwquality 已装未挂 common-password、隐藏
 * UID-0 被 process 1 占用 userdel 失败、faillock+密码老化组合
 * 锁死、PASS_MIN_DAYS CP=7 与基线 1 冲突、sudo !authenticate/
 * mintupdate NOPASSWD、root authorized_keys 残留、cron.allow、
 * 备份文件权限、GDM AllowRoot 带空格/AutomaticLogin 残留、
 * LightDM 同类、检查 ID 唯一性、三平台画像不串台。
 * 审查 deep14 P0：全局可用管理员路径不变量（空密码锁定三处、
 * root_lock+nopasswd+关 autologin 组合、faillock reset tally）、
 * P2 chage 不回拨、PAM 重写语法校验/孤儿行保留。
 * 夹具全在 mkdtemp fake-root；argv 类只 dry 验证排队顺序。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>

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
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261212r_a_selftest_failures(void) { return g_fail; }
int fix20261212r_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_r_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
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
static void vchmod(const char *abs, int mode)
{
    char *p = vpath(abs); chmod(p, (mode_t)mode); free(p);
}
static unsigned vmode(const char *abs)
{
    char *p = vpath(abs); struct stat st;
    unsigned m = stat(p, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0;
    free(p); return m;
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name); wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_r_a: cfg_load failed\n"); exit(1); }
    spath_release(p);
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
static int scan_has_fail(const struct check_item *it)
{
    struct findings f = {0}; it->scan(&f); int found = 0;
    for (int i = 0; i < f.n; i++) if (f.v[i].status == F_FAIL) found = 1;
    findings_free(&f); return found;
}
static int count_occ(const char *hay, const char *needle)
{
    int c = 0; if (!hay) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) c++;
    return c;
}
static int dry_fix(const struct check_item *it, char **log_out)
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
    if (rc == 0) txn_commit(t);
    txn_free(t); txn_round_end(r);
    if (log_out) {
        *log_out = NULL;
        if (lf) {
            fflush(lf); long sz = ftell(lf); rewind(lf);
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
    txn_free(t); txn_round_end(r);
    return rc;
}

/* 1. pwquality 已装未挂载 → 插入行、补参、幂等 */
static void test_pwquality_mount(void)
{
    const struct check_item *it = find_item("pwquality_config");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/lib/x86_64-linux-gnu/security/pam_pwquality.so", "");
    vwfile("/etc/security/pwquality.conf", "minlen = 14\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwhistory.so remember=5\n"
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n"
           "password requisite pam_deny.so\npassword required pam_permit.so\n");
    CHECK(scan_has_status(it, F_FAIL, "未挂载到 /etc/pam.d/common-password"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && count_occ(c, "pam_pwquality.so") == 1);
    CHECK(c && strstr(c, "minlen=14") && strstr(c, "dcredit=-1") &&
          strstr(c, "ucredit=-1") && strstr(c, "lcredit=-1") &&
          strstr(c, "ocredit=-1"));
    CHECK(c && strstr(c, "pam_pwhistory.so remember=5 use_authtok"));
    CHECK(c && strstr(c, "pam_unix.so obscure yescrypt use_authtok"));
    /* pwquality 在 pwhistory 之前 */
    { const char *a=strstr(c?c:"","pam_pwquality"),*b=strstr(c?c:"","pam_pwhistory"); CHECK(a&&b&&a<b); }
    free(c);
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 2); /* 幂等 */
    c = vread("/etc/pam.d/common-password");
    CHECK(c && count_occ(c, "pam_pwquality.so") == 1);
    free(c);
    /* 已有行参数不齐：只补参不重复插，强值不下调 */
    vwfile("/etc/security/pwquality.conf", "minlen = 14\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=14\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n");
    CHECK(scan_has_status(it, F_FAIL, "行参数不齐"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-password");
    CHECK(c && count_occ(c, "pam_pwquality.so") == 1);
    CHECK(c && strstr(c, "minlen=14") && strstr(c, "dcredit=-1"));
    free(c);
    CHECK(real_fix(it) == 2);
}

/* pwhistory remember + use_authtok 同类 */
static void test_pwhistory_authtok(void)
{
    const struct check_item *it = find_item("pam_pwhistory");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12 dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1\n"
           "password requisite pam_pwhistory.so remember=5\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n");
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && strstr(c, "remember=5") && strstr(c, "use_authtok"));
    free(c);
    CHECK(!scan_has_fail(it));
}

/* faillock unlock_time 合理值 + reset tally 排队 */
static void test_faillock_unlock_and_reset(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    setenv("SUDO_USER", "alice", 1);
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=0\n"
           "auth [success=2 default=ignore] pam_unix.so try_first_pass\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=0\n"
           "auth requisite pam_deny.so\nauth required pam_permit.so\n"
           "auth sufficient pam_faillock.so authsucc\n");
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
    CHECK(scan_has_status(it, F_FAIL, "unlock_time"));
    char *log = NULL;
    CHECK(dry_fix(it, &log) == 0);
    CHECK(log && strstr(log, "faillock") && strstr(log, "--reset"));
    CHECK(log && strstr(log, "alice"));
    free(log);
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && !strstr(c, "unlock_time=0") && strstr(c, "unlock_time=900"));
    free(c);
    unsetenv("SUDO_USER");
}

/* 2. 隐藏 UID-0 四文件移除 + 守卫 */
static void uid0_fixture(void)
{
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "dusk:x:0:0:D:/home/dusk:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "dusk:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n");
    vwfile("/etc/group", "root:x:0:dusk\nsudo:x:27:alice,dusk\ndusk:x:0:\nalice:x:1000:\n");
    vwfile("/etc/gshadow", "root:*::dusk\nsudo:*::alice,dusk\ndusk:*::\nalice:*::\n");
}
static void test_uid0_remove(void)
{
    const struct check_item *it = find_item("uid0");
    CHECK(it != NULL); if (!it) return;
    reset_env(); uid0_fixture();
    CHECK(scan_has_status(it, F_FAIL, "dusk"));
    /* 无 cp_remove 且 destructive=false：不删 */
    char *log = NULL;
    CHECK(dry_fix(it, &log) == 2);
    free(log);
    set_cfg("[profile.effective]\nchecks.uid0.expected_values.cp_remove = true\n");
    CHECK(dry_fix(it, &log) == 0);
    CHECK(log && !strstr(log, "userdel"));
    free(log);
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/passwd");
    CHECK(c && strstr(c, "root:x:0:0") && !strstr(c, "dusk"));
    free(c);
    c = vread("/etc/shadow");
    CHECK(c && strstr(c, "root:") && !strstr(c, "dusk"));
    free(c);
    c = vread("/etc/group");
    CHECK(c && strstr(c, "root:x:0:") && !strstr(c, "dusk"));
    free(c);
    c = vread("/etc/gshadow");
    CHECK(c && !strstr(c, "dusk"));
    free(c);
    CHECK(!scan_has_fail(it));
    /* 操作用户本人是隐藏 UID-0：不删 */
    reset_env(); uid0_fixture();
    set_cfg("[profile.effective]\nchecks.uid0.expected_values.cp_remove = true\n");
    setenv("SUDO_USER", "dusk", 1);
    CHECK(real_fix(it) == 2);
    c = vread("/etc/passwd");
    CHECK(c && strstr(c, "dusk"));
    free(c);
    unsetenv("SUDO_USER");
    /* 唯一可用管理员：alice 锁定、root 锁定 → 不删 */
    reset_env(); uid0_fixture();
    set_cfg("[profile.effective]\nchecks.uid0.expected_values.cp_remove = true\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "dusk:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:!:19000:7:90:7:::\n");
    CHECK(real_fix(it) == 2);
    c = vread("/etc/passwd");
    CHECK(c && strstr(c, "dusk"));
    free(c);
}

/* 3+4. 密码老化：先重置 lastchange 今天再同步 min/max */
static void test_password_age(void)
{
    const struct check_item *it = find_item("user_password_age");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.user_password_age.expected_values.min_days = 7\n"
            "checks.user_password_age.expected_values.max_days = 90\n");
    long today = (long)(time(NULL) / 86400);
    char sh[512];
    snprintf(sh, sizeof(sh),
             "root:!:19000:0:99999:7:::\n"
             "alice:$6$salt$hash:10000:0:99999:7:::\n"
             "bob:$6$salt$hash:0:0:99999:7:::\n");
    vwfile("/etc/shadow", sh);
    CHECK(scan_has_status(it, F_FAIL, "shadow min=0"));
    char *log = NULL;
    /* deep15: 无 reset 同意不重置 last-change（不取消强制改密），
     * 超龄用户 max 收紧跳过，只同步 min */
    CHECK(dry_fix(it, &log) == 0);
    CHECK(log && !strstr(log, "-d"));
    CHECK(log && strstr(log, "-m") && !strstr(log, "-M"));
    free(log);
    /* 明确同意后才先 -d 今天再同步 min/max */
    set_cfg("[profile.effective]\n"
            "checks.user_password_age.expected_values.min_days = 7\n"
            "checks.user_password_age.expected_values.max_days = 90\n"
            "checks.user_password_age.expected_values.reset_last_change = true\n");
    CHECK(dry_fix(it, &log) == 0);
    char today_s[32]; snprintf(today_s, sizeof(today_s), "%ld", today);
    const char *d_at = log ? strstr(log, "chage") : NULL;
    CHECK(d_at && strstr(log, "-d") && strstr(log, today_s));
    CHECK(log && strstr(log, "-m") && strstr(log, "-M"));
    const char *m_at = log ? strstr(log, "-m") : NULL;
    CHECK(d_at && m_at && d_at < m_at);
    CHECK(log && count_occ(log, "chage") >= 4);
    free(log);
    /* 非 CP 无 min EV：不 sync min */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:10000:0:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    CHECK(!scan_has_status(it, F_FAIL, "shadow min"));
    /* 超龄且无 reset 同意：max 收紧跳过，fix 返回 2 MANUAL */
    CHECK(dry_fix(it, &log) == 2);
    free(log);
}

/* PASS_MIN_DAYS min-days-only scope */
static void test_pass_min_days_scope(void)
{
    const struct check_item *it = find_item("passwd_policy");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.login_defs_scope = min-days-only\n"
            "checks.passwd_policy.expected_values.PASS_MIN_DAYS = 7\n"
            "checks.passwd_policy.expected_values.minlen = 10\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf", "minlen = 12\n");
    CHECK(scan_has_status(it, F_FAIL, "PASS_MIN_DAYS"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/login.defs");
    CHECK(c && strstr(c, "PASS_MIN_DAYS 7"));
    CHECK(c && strstr(c, "PASS_MAX_DAYS 99999")); /* MAX 不写 */
    free(c);
}

/* 5. sudo !authenticate / mintupdate / Defaults / sudoers.d 750 */
static void test_sudo(void)
{
    const struct check_item *np = find_item("nopasswd_sudo");
    const struct check_item *hd = find_item("sudoers_hardening");
    CHECK(np && hd); if (!np || !hd) return;
    reset_env();
    vwfile("/etc/sudoers",
           "Defaults env_reset\nDefaults !authenticate\n"
           "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/sudoers.d/mintupdate", "alice ALL=(ALL) NOPASSWD: /usr/bin/mintupdate\n");
    vchmod("/etc/sudoers.d", 0755);
    CHECK(scan_has_status(np, F_FAIL, "!authenticate"));
    CHECK(scan_has_status(np, F_FAIL, "mintupdate"));
    CHECK(scan_has_status(hd, F_FAIL, "免密"));
    CHECK(scan_has_status(hd, F_FAIL, "timestamp_timeout"));
    CHECK(scan_has_status(hd, F_FAIL, "passwd_tries"));
    CHECK(scan_has_status(hd, F_FAIL, "sudoers.d"));
    CHECK(real_fix(np) == 0);
    char *c = vread("/etc/sudoers");
    CHECK(c && !strstr(c, "!authenticate"));
    free(c);
    c = vread("/etc/sudoers.d/mintupdate");
    CHECK(!c || !strstr(c, "NOPASSWD")); /* 整文件隔离删除 */
    free(c);
    CHECK(real_fix(hd) == 0);
    c = vread("/etc/sudoers");
    CHECK(c && strstr(c, "timestamp_timeout=15"));
    CHECK(c && strstr(c, "passwd_tries=3"));
    free(c);
    CHECK(vmode("/etc/sudoers.d") == 0750);
    CHECK(scan_has_status(np, F_PASS, "sudo 需认证"));
    CHECK(!scan_has_fail(hd));
    /* 作用域 !authenticate */
    vwfile("/etc/sudoers.d/extra", "Defaults:alice !authenticate\n");
    CHECK(scan_has_status(np, F_FAIL, "!authenticate"));
    CHECK(real_fix(np) == 0);
    c = vread("/etc/sudoers.d/extra");
    CHECK(c && !strstr(c, "!authenticate"));
    free(c);
    /* 无口令管理员路径：不剥 NOPASSWD（组合锁死守卫） */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice::19000:7:90:7:::\n"
           "bob:!:19000:7:90:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n");
    CHECK(real_fix(np) == 2);
    c = vread("/etc/sudoers");
    CHECK(c && strstr(c, "NOPASSWD"));
    free(c);
}

/* 6. root keys / cron.allow / permissions 600 */
static void test_root_keys_cron_perms(void)
{
    const struct check_item *ak = find_item("authorized_keys");
    const struct check_item *cron = find_item("cron_at_permissions");
    const struct check_item *perm = find_item("permissions");
    CHECK(ak && cron && perm); if (!ak || !cron || !perm) return;
    reset_env();
    vwfile("/root/.ssh/authorized_keys", "ssh-ed25519 AAAATESTKEY residual\n");
    vchmod("/root/.ssh", 0700);
    CHECK(scan_has_status(ak, F_FAIL, "root 残留"));
    char *c;
    if (geteuid() == 0) {
        CHECK(real_fix(ak) == 0);
        c = vread("/root/.ssh/authorized_keys");
        CHECK(c && !strstr(c, "AAAATESTKEY"));
        free(c);
    } else {
        /* 非 root：假根密钥文件属主=euid≠root，fix 写前属主校验
         * 跳过（不写、不冒充清理成功），skip 原因明示 MANUAL，
         * 复扫仍 FAIL——守卫不因测试环境放宽。 */
        CHECK(real_fix(ak) == 2);
        CHECK(ccs_fix_skip_reason() &&
              strstr(ccs_fix_skip_reason(), "MANUAL"));
        c = vread("/root/.ssh/authorized_keys");
        CHECK(c && strstr(c, "AAAATESTKEY"));
        free(c);
        CHECK(scan_has_status(ak, F_FAIL, "root 残留"));
    }
    /* scenario 豁免保留 */
    vwfile("/root/.ssh/authorized_keys", "ssh-ed25519 AAAATESTKEY residual\n");
    set_cfg("[scenario]\nroot_authorized_keys = exempt\n");
    CHECK(!scan_has_status(ak, F_FAIL, "root 残留"));
    CHECK(real_fix(ak) == 2);
    c = vread("/root/.ssh/authorized_keys");
    CHECK(c && strstr(c, "AAAATESTKEY"));
    free(c);
    /* cron.allow 只留 root、缺失创建 */
    reset_env();
    vwfile("/etc/cron.allow", "root\nalice\n");
    CHECK(scan_has_status(cron, F_FAIL, "cron.allow"));
    CHECK(scan_has_status(cron, F_FAIL, "at.allow"));
    CHECK(real_fix(cron) == 0);
    c = vread("/etc/cron.allow");
    CHECK(c && strcmp(c, "root\n") == 0);
    free(c);
    c = vread("/etc/at.allow");
    CHECK(c && strcmp(c, "root\n") == 0);
    free(c);
    CHECK(!scan_has_status(cron, F_FAIL, "cron.allow"));
    /* permissions 600 */
    vwfile("/etc/passwd-", "root:x:0:0:root:/root:/bin/bash\n");
    vwfile("/etc/shadow-", "root:!:19000:0:99999:7:::\n");
    vwfile("/etc/ssh/sshd_config", "Port 22\n");
    vwfile("/boot/grub/grub.cfg", "menuentry x {}\n");
    vchmod("/etc/passwd-", 0644); vchmod("/etc/shadow-", 0644);
    vchmod("/etc/ssh/sshd_config", 0644); vchmod("/boot/grub/grub.cfg", 0644);
    CHECK(scan_has_fail(perm));
    CHECK(real_fix(perm) == 0);
    CHECK(vmode("/etc/passwd-") == 0600);
    CHECK(vmode("/etc/shadow-") == 0600);
    CHECK(vmode("/etc/ssh/sshd_config") == 0600);
    /* deep23：grub.cfg 只查不改，权限保持 0644 且 scan 明示 MANUAL */
    CHECK(vmode("/boot/grub/grub.cfg") == 0644);
    CHECK(scan_has_status(perm, F_FAIL, "grub/bootloader 只查不改"));
}

/* 7. GDM AllowRoot 空格 / 残留行 / LightDM 空格形态 */
static void test_desktop(void)
{
    const struct check_item *it = find_item("desktop_autologin");
    CHECK(it != NULL); if (!it) return;
    reset_env();
    vwfile("/etc/os-release", "ID=debian\n");
    vwfile("/etc/gdm3/daemon.conf",
           "[daemon]\nAutomaticLoginEnable=false\nAutomaticLogin = alice\n"
           "[security]\nAllowRoot = true\n");
    CHECK(scan_has_status(it, F_FAIL, "AllowRoot=true"));
    CHECK(scan_has_status(it, F_FAIL, "AutomaticLogin 残留"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/gdm3/daemon.conf");
    CHECK(c && strstr(c, "AllowRoot=false"));
    CHECK(c && strstr(c, "#AutomaticLogin"));
    CHECK(c && strstr(c, "[daemon]")); /* GDM 文件保留 */
    free(c);
    CHECK(!scan_has_fail(it));
    /* LightDM 空格形态 */
    reset_env();
    vwfile("/etc/lightdm/lightdm.conf",
           "[Seat:*]\nautologin-user = alice\nallow-guest = true\n"
           "greeter-hide-users = false\n");
    CHECK(scan_has_status(it, F_FAIL, "LightDM 已启用自动登录"));
    CHECK(scan_has_status(it, F_FAIL, "greeter-hide-users"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/lightdm/lightdm.conf");
    CHECK(c && strstr(c, "#autologin-user"));
    CHECK(c && strstr(c, "allow-guest=false"));
    CHECK(c && strstr(c, "greeter-hide-users=true"));
    free(c);
    /* 唯一 autologin 路径：无口令管理员时不关 */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice::19000:7:90:7:::\n"
           "bob:!:19000:7:90:7:::\n");
    vwfile("/etc/lightdm/lightdm.conf", "[Seat:*]\nautologin-user=alice\n");
    real_fix(it);
    c = vread("/etc/lightdm/lightdm.conf");
    CHECK(c && strstr(c, "autologin-user=alice") && !strstr(c, "#autologin-user"));
    free(c);
}

/* P0 空密码锁定守卫 + root_lock 守卫 */
static void test_empty_lock_guard(void)
{
    const struct check_item *ep = find_item("empty_password_fields");
    const struct check_item *rl = find_item("root_lock");
    CHECK(ep && rl); if (!ep || !rl) return;
    /* 操作用户空密码：不锁 */
    reset_env();
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice::19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
    setenv("SUDO_USER", "alice", 1);
    char *log = NULL;
    CHECK(dry_fix(ep, &log) == 2);
    CHECK(log && !strstr(log, "usermod"));
    free(log);
    unsetenv("SUDO_USER");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice,bob\nalice:x:1000:\nbob:x:1001:\n");
    /* 非操作用户空密码且有管理员路径：照锁 */
    CHECK(dry_fix(ep, &log) == 0);
    CHECK(log && strstr(log, "usermod") && strstr(log, "alice"));
    free(log);
    /* root_lock：无可用管理员不锁；有则锁 */
    reset_env();
    vwfile("/etc/shadow",
           "root:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:!:19000:7:90:7:::\n"
           "bob:!:19000:7:90:7:::\n");
    CHECK(dry_fix(rl, &log) == 2);
    free(log);
    vwfile("/etc/shadow",
           "root:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n"
           "bob:!:19000:7:90:7:::\n");
    CHECK(dry_fix(rl, &log) == 0);
    CHECK(log && strstr(log, "passwd"));
    free(log);
}

/* 8. registry ID 唯一 + required_services 不重复 + 画像不串台 */
static int table_dup(const char *plat)
{
    int n = 0;
    const struct check_item *all = registry_platform_all(plat, &n);
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (strcmp(all[i].id, all[j].id) == 0) return 1;
    return 0;
}
static char *read_repo(const char *rel)
{
    /* selftest 在仓根运行；回退 ../ */
    char *c = NULL;
    if (eng_read(rel, &c, NULL) == 0) return c;
    char *p = str_fmt("../%s", rel);
    if (eng_read(p, &c, NULL) != 0) c = NULL;
    free(p);
    return c;
}
static void test_registry_and_profiles(void)
{
    CHECK(registry_check_unique_ids() == 0);
    CHECK(!table_dup("linux"));
    CHECK(!table_dup("windows"));
    CHECK(!table_dup("bsd"));
    /* required_services 非空场景：恰出现一次 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh vsftpd\n");
    int n = 0, cnt = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, "required_services") == 0) cnt++;
    CHECK(cnt == 1);
    CHECK(!table_dup("linux"));
    /* 画像不串台：必装声明行口径 */
    char *mint = read_repo("configs/profiles/cp-mint.conf");
    char *deb = read_repo("configs/profiles/cp-debian.conf");
    char *mint_b = read_repo("configs/cp-mint-baked.conf");
    char *deb_b = read_repo("configs/cp-debian-baked.conf");
    CHECK(mint && deb && mint_b && deb_b);
    if (mint && deb && mint_b && deb_b) {
        CHECK(strstr(mint, "PASS_MIN_DAYS = 7") && strstr(mint_b, "PASS_MIN_DAYS = 7"));
        CHECK(strstr(deb, "PASS_MIN_DAYS = 7") && strstr(deb_b, "PASS_MIN_DAYS = 7"));
        CHECK(strstr(mint, "min_days = 7") && strstr(deb, "min_days = 7"));
        /* cp-mint 分组优化只预声明 apache2；DM 不必装/不预声明 */
        CHECK(strstr(mint, "required_services = apache2\n"));
        CHECK(!strstr(mint, "required_services = apache2 lightdm"));
        CHECK(!strstr(mint, "required_services = vsftpd"));
        CHECK(!strstr(mint, "required_services = gdm"));
        CHECK(!strstr(mint, "required_software = gdm"));
        /* cp-debian 必需服务 ssh（Postfix/GDM 平台），无 LightDM 必装 */
        CHECK(strstr(deb, "required_services = ssh"));
        CHECK(!strstr(deb, "required_services = lightdm"));
        CHECK(!strstr(deb, "required_software = lightdm"));
        CHECK(!strstr(deb, "required_services = apache"));
        CHECK(!strstr(mint, "required_services = postfix"));
    }
    free(mint); free(deb); free(mint_b); free(deb_b);
}

void run_fix20261212r_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212r-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++; printf("FAIL fix20261212r_a mkdtemp\n"); return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_pwquality_mount();
    test_pwhistory_authtok();
    test_faillock_unlock_and_reset();
    test_uid0_remove();
    test_password_age();
    test_pass_min_days_scope();
    test_sudo();
    test_root_keys_cron_perms();
    test_desktop();
    test_empty_lock_guard();
    test_registry_and_profiles();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212r_a_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261212r_a (Linux-only)\n");
}
#endif
