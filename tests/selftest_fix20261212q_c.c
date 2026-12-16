/* selftest_fix20261212q_c.c — deep13 分片 C（PAM/密码策略共性 +
 * Mint 口径预检）回归组。
 * 真机背景：Debian 47/100 与 Mint 61/100 均缺 nullok 移除（3 分）；
 * 根因是 pam_unix_hardening 空密码守卫见空密码账户（Mint root 空
 * 口令 / Debian 空密码账户）整项拦截去 nullok，且 fix 返 2 无原因、
 * main 只报“前置条件不适用”；empty_password_fields 又是 RISK_HIGH，
 * auto 无 --yes 先被跳过，两项互相等待。pwquality 同理：passwd_policy
 * 先把 minlen 写到 pam_unix 后 pwquality fix 返 2 无原因，libpam-
 * pwquality 未装无人提示。
 * 覆盖：cp 画像（EV nullok=absent）先锁空密码账户再剥 nullok+同步
 * profile / 无 EV 仍拦截且明示原因 / shadow 不可读拦截明示 /
 * pwquality require_module 未装判 FAIL+排队安装、已达标跳过明示 /
 * Mint 口径 minlen=10、remember=5、max_days=90、ASLR=2、SYN、
 * rfc1337 EV 生效 / faillock AK 布局+注释/空行不回归 / fix 依赖序。
 * 夹具全在 mkdtemp fake-root 内；usermod/chage/apt 类只 dry 验证排队。 */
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

int fix20261212q_c_selftest_failures(void) { return g_fail; }
int fix20261212q_c_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_fix20261212q_c: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212q_c: cfg_load failed\n"); exit(1); }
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

static const char *MINT_AUTH_NULLOK =
    "auth requisite pam_faillock.so preauth\n"
    "auth [success=2 default=ignore] pam_unix.so nullok try_first_pass\n"
    "auth [default=die] pam_faillock.so authfail\n"
    "auth requisite pam_deny.so\n"
    "auth required pam_permit.so\n"
    "auth required pam_faillock.so authsucc\n";
static const char *UNIX_PROFILE_NULLOK =
    "Name: Unix authentication\n"
    "Default: yes\n"
    "Priority: 256\n"
    "Auth-Type: Primary\n"
    "Auth:\n"
    "\t[success=end default=ignore]\tpam_unix.so nullok\n"
    "Auth-Initial:\n"
    "\t[success=end default=ignore]\tpam_unix.so nullok\n"
    "Password-Type: Primary\n"
    "Password:\n"
    "\t[success=end default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt\n";

/* deep13 核心：Mint 形态 root 空口令 + nullok + cp EV → 先锁后剥。 */
static void test_nullok_cp_locks_empty(void)
{
    const struct check_item *it = find_item("pam_unix_hardening");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pam_unix_hardening.expected_values.nullok = absent\n");
    vwfile("/etc/shadow",
           "root::19000:0:99999:7:::\n"
           "briar:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:0:90:7:::\n");
    vwfile("/etc/pam.d/common-auth", MINT_AUTH_NULLOK);
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt minlen=10 remember=5\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/usr/share/pam-configs/unix", UNIX_PROFILE_NULLOK);
    /* pam_lockout fix 已同步的 ccs faillock profile（否则 profile
     * 未维护 faillock 判 FAIL，与 nullok 剥除无关） */
    vwfile("/usr/share/pam-configs/ccs-faillock-preauth",
           "Name: Enable pam_faillock preauth (ccs-audit)\n"
           "Default: yes\nPriority: 512\nAuth-Type: Primary\nAuth:\n"
           "\trequired\tpam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "Account-Type: Primary\nAccount:\n"
           "\trequired\tpam_faillock.so\n");
    vwfile("/usr/share/pam-configs/ccs-faillock-authfail",
           "Name: Enable pam_faillock authfail (ccs-audit)\n"
           "Default: yes\nPriority: 0\nAuth-Type: Primary\nAuth:\n"
           "\t[default=die]\tpam_faillock.so authfail deny=5 unlock_time=900\n");
    vwfile("/usr/share/pam-configs/ccs-faillock-authsucc",
           "Name: Enable pam_faillock authsucc (ccs-audit)\n"
           "Default: yes\nPriority: 0\nAuth-Type: Additional\nAuth:\n"
           "\trequired\tpam_faillock.so authsucc\n");
    CHECK(scan_has_status(it, F_FAIL, "pam_unix.so 带 nullok"));
    CHECK(scan_has_status(it, F_WARN, "先 usermod -L 锁定"));
    char *log = NULL;
    int nacts = 0;
    CHECK(dry_fix(it, &log, &nacts) == 0);
    CHECK(nacts >= 3); /* usermod + common-auth 写 + profile 写 */
    const char *lock_at = log ? strstr(log, "usermod") : NULL;
    CHECK(lock_at != NULL);
    CHECK(log && strstr(log, "root") != NULL);
    const char *auth_at = log ? strstr(log, "common-auth") : NULL;
    CHECK(!lock_at || !auth_at || lock_at < auth_at); /* 先锁后剥 */
    free(log);
    /* 模拟真机执行后：root 已锁、nullok 已剥（文件+profile）→ 复扫 PASS，
     * 且 faillock AK 布局不被破坏。 */
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "briar:$6$salt$hash:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:0:90:7:::\n");
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && !strstr(c, "nullok") && strstr(c, "pam_faillock.so authfail"));
    free(c);
    c = vread("/usr/share/pam-configs/unix");
    CHECK(c && !strstr(c, "nullok"));
    free(c);
    CHECK(!scan_has_fail(it));
    const struct check_item *lock = find_item("pam_lockout");
    CHECK(lock && !scan_has_fail(lock));
}

/* 无 EV（通用画像）：空密码账户仍拦截，但跳过原因必须明示。 */
static void test_nullok_no_ev_blocked_with_reason(void)
{
    const struct check_item *it = find_item("pam_unix_hardening");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/shadow",
           "root::19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:0:90:7:::\n");
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so nullok\n"
           "auth requisite pam_deny.so\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n");
    char *log = NULL;
    int nacts = -1;
    CHECK(dry_fix(it, &log, &nacts) == 2);
    CHECK(nacts == 0);
    const char *reason = ccs_fix_skip_reason();
    CHECK(reason && strstr(reason, "空密码账户") != NULL);
    free(log);
    /* shadow 不可读：同样拦截+明示（fail-closed 不变）。 */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pam_unix_hardening.expected_values.nullok = absent\n");
    char *sh = vpath("/etc/shadow");
    unlink(sh);
    free(sh);
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so nullok\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n");
    CHECK(dry_fix(it, &log, &nacts) == 2);
    reason = ccs_fix_skip_reason();
    CHECK(reason && strstr(reason, "/etc/shadow") != NULL);
    free(log);
}

/* pwquality：Debian Q8 require_module 未装 → FAIL+排队安装；
 * 已达标（passwd_policy 先修形态）不再笼统跳过。Mint 不声明不装。 */
static void test_pwquality_require_module(void)
{
    const struct check_item *it = find_item("pwquality_config");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pwquality_config.expected_values.minlen = 12\n"
            "checks.pwquality_config.expected_values.require_module = true\n"
            "checks.pwquality_config.expected_values.credit_severity = warn\n");
    /* passwd_policy 已把 minlen 写到 pam_unix 的真机形态 */
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt minlen=12\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/etc/security/pwquality.conf", "minlen = 12\n");
    CHECK(scan_has_status(it, F_FAIL, "libpam-pwquality 未安装"));
    char *log = NULL;
    int rc = dry_fix(it, &log, NULL);
    if (eng_probe()->pkg == PKG_APT) {
        CHECK(rc == 0);
        CHECK(log && strstr(log, "libpam-pwquality") != NULL);
    } else {
        CHECK(rc == 2);
        const char *reason = ccs_fix_skip_reason();
        CHECK(reason && strstr(reason, "libpam-pwquality") != NULL);
    }
    free(log);
    /* 模块已装 + pwquality 行在位：无模块 FAIL，fix 跳过明示已达标。 */
    vwfile("/lib/x86_64-linux-gnu/security/pam_pwquality.so", "");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt minlen=12\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    CHECK(!scan_has_status(it, F_FAIL, "libpam-pwquality 未安装"));
    /* deep14：行已挂但参数不齐（无 minlen/credits）→ fix 补参
     * 不重复插；补齐后复扫无 FAIL、再 fix 跳过明示。 */
    CHECK(scan_has_status(it, F_FAIL, "行参数不齐"));
    CHECK(dry_fix(it, &log, NULL) == 0);
    free(log);
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
    CHECK(dry_fix(it, &log, NULL) == 2);
    const char *reason = ccs_fix_skip_reason();
    CHECK(!reason || strstr(reason, "无需修复") == NULL); /* deep17：已达标不走 skip_reason */
    free(log);
    /* Mint 形态：无 require_module、minlen=10 落 pam_unix → 不报模块缺失。 */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pwquality_config.expected_values.minlen = 10\n"
            "checks.pwquality_config.expected_values.credit_severity = warn\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt minlen=10 remember=5\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    CHECK(!scan_has_status(it, F_FAIL, "libpam-pwquality"));
    CHECK(scan_has_status(it, F_PASS, "pwquality minlen=10"));
}

/* Mint 口径：remember=5 EV / max_days=90 EV / ASLR+SYN+rfc1337 EV。 */
static void test_mint_ev_values(void)
{
    const struct check_item *hist = find_item("pam_pwhistory");
    const struct check_item *age = find_item("user_password_age");
    const struct check_item *sys = find_item("sysctl");
    CHECK(hist && age && sys);
    if (!hist || !age || !sys) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pam_pwhistory.expected_values.remember = 5\n"
            "checks.user_password_age.expected_values.max_days = 90\n"
            "checks.sysctl.expected_values.net.ipv4.tcp_syncookies = 1\n"
            "checks.sysctl.expected_values.net.ipv4.tcp_rfc1337 = 1\n"
            "checks.sysctl.expected_values.kernel.randomize_va_space = 2\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt minlen=10 remember=3\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    CHECK(scan_has_status(hist, F_FAIL, "remember=3"));
    CHECK(real_fix(hist) == 0);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && strstr(c, "remember=5") != NULL);
    free(c);
    CHECK(!scan_has_fail(hist));
    /* EV remember=3 时 remember=3 即达标（EV 真被消费，非写死 5） */
    set_cfg("[profile.effective]\n"
            "checks.pam_pwhistory.expected_values.remember = 3\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt remember=3\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    CHECK(scan_has_status(hist, F_PASS, "remember=3"));
    /* briar max=99999 → FAIL（AK Q7 chage -M 90 口径）；EV=30 更严亦 FAIL */
    set_cfg("[profile.effective]\n"
            "checks.user_password_age.expected_values.max_days = 90\n");
    CHECK(scan_has_status(age, F_FAIL, "briar"));
    set_cfg("[profile.effective]\n"
            "checks.user_password_age.expected_values.max_days = 30\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "briar:$6$salt$hash:19000:0:90:7:::\n"
           "alice:$6$salt$hash:19000:0:90:7:::\n");
    CHECK(scan_has_status(age, F_FAIL, "超过上限 30"));
    /* sysctl 三键运行时坏值 + ASLR 落盘坏值 */
    set_cfg("[profile.effective]\n"
            "checks.sysctl.expected_values.net.ipv4.tcp_syncookies = 1\n"
            "checks.sysctl.expected_values.net.ipv4.tcp_rfc1337 = 1\n"
            "checks.sysctl.expected_values.kernel.randomize_va_space = 2\n");
    vwfile("/proc/sys/net/ipv4/tcp_syncookies", "0\n");
    vwfile("/proc/sys/net/ipv4/tcp_rfc1337", "0\n");
    vwfile("/proc/sys/kernel/randomize_va_space", "0\n");
    vwfile("/etc/sysctl.conf",
           "net.ipv4.tcp_syncookies=0\n"
           "kernel.randomize_va_space=0\n");
    CHECK(scan_has_status(sys, F_FAIL, "net.ipv4.tcp_syncookies = 0"));
    CHECK(scan_has_status(sys, F_FAIL, "net.ipv4.tcp_rfc1337 = 0"));
    CHECK(scan_has_status(sys, F_FAIL, "kernel.randomize_va_space = 0"));
    char *log = NULL;
    CHECK(dry_fix(sys, &log, NULL) == 0);
    CHECK(log && strstr(log, "kernel.randomize_va_space=2") != NULL);
    CHECK(log && strstr(log, "net.ipv4.tcp_rfc1337=1") != NULL);
    free(log);
    /* 运行时对、落盘错：重启回退判 FAIL（ASLR AK Q15 持久化） */
    vwfile("/proc/sys/kernel/randomize_va_space", "2\n");
    CHECK(scan_has_status(sys, F_FAIL, "kernel.randomize_va_space 落盘值 0"));
}

/* faillock AK 布局 + 注释/空行：scan 无 FAIL、fix 逐字节不动（勿回归）。 */
static void test_faillock_ak_comments(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
            "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
            "checks.pam_lockout.expected_values.faillock_authsucc = auth sufficient pam_faillock.so authsucc\n");
    const char *layout =
        "# pam-auth-update 生成（注释含 pam_faillock.so authfail 字样）\n"
        "\n"
        "auth requisite pam_faillock.so preauth\n"
        "auth [success=2 default=ignore] pam_unix.so try_first_pass\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n"
        "auth required pam_faillock.so authsucc\n";
    vwfile("/etc/pam.d/common-auth", layout);
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, layout) == 0);
    free(c);
}

/* 依赖序：pam_unix_hardening 在 pwquality 装包之后、users 之前。 */
static void test_fix_order(void)
{
    CHECK(registry_fix_order_index("pam_unix_hardening") >
          registry_fix_order_index("pwquality_config"));
    CHECK(registry_fix_order_index("pam_unix_hardening") >
          registry_fix_order_index("pam_lockout"));
    CHECK(registry_fix_order_index("pam_unix_hardening") <
          registry_fix_order_index("users"));
}

void run_fix20261212q_c_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212q-c-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212q_c mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_nullok_cp_locks_empty();
    test_nullok_no_ev_blocked_with_reason();
    test_pwquality_require_module();
    test_mint_ev_values();
    test_faillock_ak_comments();
    test_fix_order();
    unsetenv("CCS_AUDIT_ROOT");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212q_c_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212q_c (Linux-only)\n");
}
#endif
