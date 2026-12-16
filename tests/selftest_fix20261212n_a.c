/* selftest_fix20261212n_a.c — deep10 分片 A 回归组。
 * B-P0-1 pam_lockout EV success 跳行落点（libpam 语义模拟断言）；
 * A-P1-1 faillock AK 形态语义判定不双写；A-P1-2/A-P1-3 minlen
 * 口径与 PAM token 优先级；A-P1-7/B-P1-2 sshd cp scope；
 * B-P1-1 firewall 关键服务端口；B-P1-9 su_wheel 布局/组校验；
 * A-P2-6 svc_config Match 块；A-P2-9 cp-mint EV 收窄；
 * B-P2-5 passwd_policy 不放宽；B-P2-6 pam_pwhistory 锚点。
 * 全部夹具在 mkdtemp 沙箱 fake-root 内。 */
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
static int g_bkseq = 0;
static int g_cfgseq = 0;

int fix20261212n_a_selftest_failures(void) { return g_fail; }
int fix20261212n_a_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)
#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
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
    if (!f) { fprintf(stderr, "selftest_fix20261212n_a: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212n_a: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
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
static int real_fix(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 0, &rd);
    if (!t) { txn_round_end(rd); return -99; }
    int rc = it->fix(t);
    if (rc == 0) rc = txn_commit(t);
    txn_free(t);
    txn_round_end(rd);
    return rc;
}
/* dry-run fix + 日志捕获；返回 fix rc，日志经 *log_out（调用方 free） */
static int dry_fix_log(const struct check_item *it, char **log_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bklog%d", g_bkseq++);
    char *bd = spath(bkname);
    char *capbuf = NULL;
    size_t caplen = 0;
    FILE *ms = open_memstream(&capbuf, &caplen);
    struct txn_round *r = txn_round_begin(bd, ms);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 1);
    int rc = t ? it->fix(t) : -99;
    if (t) { txn_commit(t); txn_free(t); }
    txn_round_end(r);
    fclose(ms);
    *log_out = capbuf;
    return rc;
}

static const char *EV_FAILLOCK_CFG =
    "[profile.effective]\n"
    "checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
    "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
    "checks.pam_lockout.expected_values.faillock_authsucc = auth sufficient pam_faillock.so authsucc\n";

/* libpam 语义模拟（B-P0-1 语义级断言）：按 auth 栈逐行求值——
 * pam_unix 成功走 [success=N] 跳 N 行、失败走 default=ignore 继续；
 * authfail [default=die] 在失败路径终止失败；authsucc sufficient
 * 成功终止；pam_deny requisite 失败终止；pam_permit required 成功。
 * 返回 1=认证成功。success=2 布局正确密码落 pam_deny → 0。 */
static int pam_stack_auth_ok(const char *content, int password_ok)
{
    int n = 0;
    char **lines = NULL;
    /* split_lines 是各 TU 静态函数，此处自备切分 */
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        sv_push(&sv, xstrndup(p, len));
        if (!nl) break;
        p = nl + 1;
    }
    lines = sv.v;
    n = (int)sv.n;
    int result = 0;
    for (int i = 0; i < n; i++) {
        const char *l = lines[i];
        while (*l == ' ' || *l == '\t') l++;
        if (!*l || *l == '#') continue;
        if (strncmp(l, "auth", 4) != 0) continue;
        if (strstr(l, "pam_faillock.so") && strstr(l, "preauth")) continue;
        if (strstr(l, "pam_unix.so")) {
            if (password_ok) {
                const char *sp = strstr(l, "success=");
                long jump = sp ? strtol(sp + 8, NULL, 10) : 0;
                i += (int)jump; /* for 循环再 +1：共跳 jump 行 */
                continue;
            }
            continue; /* default=ignore：失败继续到 authfail */
        }
        if (strstr(l, "pam_faillock.so") && strstr(l, "authfail")) {
            if (!password_ok) { result = 0; goto done; } /* default=die */
            continue;
        }
        if (strstr(l, "pam_faillock.so") && strstr(l, "authsucc")) {
            if (password_ok) { result = 1; goto done; } /* sufficient */
            continue;
        }
        if (strstr(l, "pam_deny.so")) { result = 0; goto done; }
        if (strstr(l, "pam_permit.so")) { result = password_ok; goto done; }
    }
    result = 0;
done:
    sv_free(&sv);
    return result;
}

/* B-P0-1 + A-P1-1：EV fix 不 bump、AK 形态认已配置不双写、
 * 已损坏 success=2 布局 scan FAIL 且 fix 修复。 */
static void test_pam_lockout(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_FAILLOCK_CFG);
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_env.so\n"
           "auth [success=1 default=ignore] pam_unix.so nullok\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account", "account required pam_unix.so\n");
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && strstr(c, "[success=1 default=ignore] pam_unix.so"));
    CHECK(c && !strstr(c, "success=2"));
    CHECK(c && pam_stack_auth_ok(c, 1) == 1); /* 正确密码成功 */
    CHECK(c && pam_stack_auth_ok(c, 0) == 0); /* 错误密码失败 */
    free(c);
    CHECK(scan_status(it) == F_PASS);

    /* AK 规范形态：语义 PASS（deny 缺失只 WARN），fix 不双写。
     * deep11 E-P1-1：authsucc 须 sufficient（或 success=done）——
     * required authsucc 在 pam_deny 前时正确密码也会落 deny 锁死，
     * 旧夹具写 required 并期望 PASS 正是该缺陷，o_e 组有语义求值
     * 与 libpam 实证覆盖 required 形态的 FAIL+fix 收敛。 */
    const char *ak =
        "auth requisite pam_faillock.so preauth\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    vwfile("/etc/pam.d/common-auth", ak);
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
    CHECK(!scan_has_fail(it));
    CHECK(scan_has_status(it, F_WARN, "deny="));
    CHECK(pam_stack_auth_ok(ak, 1) == 1);
    CHECK(pam_stack_auth_ok(ak, 0) == 0);
    char *log = NULL;
    CHECK(dry_fix_log(it, &log) == 0);
    CHECK(log && !strstr(log, "pam_faillock.so preauth silent"));
    free(log);
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, ak) == 0); /* 逐字节未动，不双写 */
    free(c);

    /* 旧版 fix 写出的 success=2 布局：scan FAIL 落点，fix 修回 1 */
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "auth [success=2 default=ignore] pam_unix.so nullok\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "auth sufficient pam_faillock.so authsucc\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    CHECK(scan_has_status(it, F_FAIL, "跳行落点错误"));
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && pam_stack_auth_ok(c, 1) == 0); /* 锁死布局语义实证 */
    free(c);
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strstr(c, "[success=1 default=ignore] pam_unix.so"));
    CHECK(c && pam_stack_auth_ok(c, 1) == 1);
    free(c);
    CHECK(scan_status(it) == F_PASS);
}

/* A-P1-2/A-P1-3：minlen PAM token 优先、注释/xminlen 不计、
 * pwquality 共用口径 + credit cp WARN。 */
static void test_minlen(void)
{
    const struct check_item *pp = find_item("passwd_policy");
    const struct check_item *pq = find_item("pwquality_config");
    CHECK(pp != NULL && pq != NULL);
    if (!pp || !pq) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.minlen = 12\n"
            "checks.pwquality_config.expected_values.minlen = 12\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/shadow", "root:*:19000:0:99999:7:::\n");
    /* conf 强 PAM 弱：生效 8，旧实现取 conf 报 PASS */
    vwfile("/etc/security/pwquality.conf", "minlen = 12\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=8\n");
    CHECK(scan_has_status(pp, F_FAIL, "minlen=8"));
    CHECK(scan_has_status(pq, F_FAIL, "minlen=8"));
    /* 行尾注释与 xminlen 不算数 */
    vwfile("/etc/security/pwquality.conf", "# minlen = 12\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 # minlen=12\n"
           "password [success=1 default=ignore] pam_unix.so xminlen=12\n");
    CHECK(scan_has_status(pp, F_FAIL, "minlen 未配置"));
    /* conf 弱 PAM 强：生效 12 */
    vwfile("/etc/security/pwquality.conf", "minlen = 8\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12\n");
    CHECK(scan_has_status(pp, F_PASS, "minlen=12"));
    /* Mint AK 形态：pam_unix minlen=10、无 pwquality.conf、credit WARN */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.minlen = 10\n"
            "checks.passwd_policy.expected_values.login_defs_scope = minlen-only\n"
            "checks.pwquality_config.expected_values.minlen = 10\n"
            "checks.pwquality_config.expected_values.credit_severity = warn\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 0\n");
    vwfile("/etc/shadow", "root:*:19000:0:99999:7:::\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure minlen=10 remember=5\n");
    CHECK(!scan_has_fail(pp)); /* login.defs 三键只 WARN（A-P2-9） */
    CHECK(!scan_has_fail(pq)); /* 无 conf 不 FAIL、credit 只 WARN */
    CHECK(scan_has_status(pq, F_WARN, "dcredit"));
    CHECK(scan_has_status(pq, F_PASS, "minlen=10"));
}

/* B-P2-5：passwd_policy fix 不放宽已更严配置。 */
static void test_passwd_no_relax(void)
{
    const struct check_item *pp = find_item("passwd_policy");
    CHECK(pp != NULL);
    if (!pp) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.PASS_MIN_DAYS = 7\n"
            "checks.passwd_policy.expected_values.minlen = 12\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 30\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 14\n");
    vwfile("/etc/security/pwquality.conf", "minlen = 12\n");
    vwfile("/etc/shadow", "root:*:19000:0:99999:7:::\n");
    CHECK(real_fix(pp) == 0);
    char *c = vread("/etc/login.defs");
    CHECK(c && strstr(c, "PASS_MAX_DAYS 30"));
    CHECK(c && strstr(c, "PASS_WARN_AGE 14"));
    CHECK(c && strstr(c, "PASS_MIN_DAYS 7"));
    CHECK(c && !strstr(c, "PASS_MAX_DAYS 90"));
    free(c);
}

/* A-P1-3 同类 + B-P2-6：pwhistory token 化与锚点大声失败。 */
static void test_pwhistory(void)
{
    const struct check_item *it = find_item("pam_pwhistory");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/pam.d/common-auth", "auth [success=1 default=ignore] pam_unix.so\n");
    /* 行尾注释 remember 不算数 */
    vwfile("/etc/pam.d/common-password",
           "password required pam_pwhistory.so use_authtok # remember=5\n");
    CHECK(scan_has_fail(it));
    /* 后行无 remember 重置先前值 */
    vwfile("/etc/pam.d/common-password",
           "password required pam_pwhistory.so remember=5 use_authtok\n"
           "password required pam_pwhistory.so use_authtok\n");
    CHECK(scan_has_fail(it));
    /* 无 pwquality 锚点但有 pam_unix：fix 落 unix 行，不假成功 */
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n");
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && strstr(c, "pam_unix.so obscure yescrypt remember=5"));
    free(c);
    CHECK(scan_status(it) == F_PASS);
    /* 无任何锚点：大声失败 rc=1 */
    vwfile("/etc/pam.d/common-password",
           "password required pam_deny.so\n");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t && it->fix(t) == 1);
    if (t) txn_free(t);
    txn_round_end(rd);
}

/* A-P1-7/B-P1-2 + A-P2-6：sshd/svc_config cp scope 与 Match。 */
static void test_sshd_scope(void)
{
    const struct check_item *sshd = find_item("sshd");
    const struct check_item *svc = find_item("svc_config");
    CHECK(sshd != NULL && svc != NULL);
    if (!sshd || !svc) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.sshd.expected_values.scope = permitrootlogin-only\n"
            "checks.svc_config.expected_values.scope = permitrootlogin-only\n"
            "checks.svc_config.expected_values.PermitRootLogin = no\n");
    vwfile("/etc/ssh/sshd_config",
           "Include /etc/ssh/sshd_config.d/*.conf\n"
           "PermitRootLogin yes\n"
           "PasswordAuthentication yes\n"
           "MaxAuthTries 9\n");
    vwfile("/etc/ssh/sshd_config.d/50-x.conf", "MaxAuthTries 9\nBanner /etc/issue.net\n");
    CHECK(scan_has_status(sshd, F_FAIL, "PermitRootLogin=yes"));
    CHECK(scan_has_status(sshd, F_WARN, "PasswordAuthentication=yes"));
    CHECK(!scan_has_status(sshd, F_FAIL, "PasswordAuthentication"));
    CHECK(real_fix(sshd) == 0);
    /* deep11 E-P2-4：fix 改写生效源文件（主文件首现行），不再写
     * 00-mint-audit.conf 猜 dropin 排序；scope 外参数不写。 */
    char *c = vread("/etc/ssh/sshd_config");
    CHECK(c && strstr(c, "PermitRootLogin no"));
    CHECK(c && strstr(c, "PasswordAuthentication yes"));
    free(c);
    c = vread("/etc/ssh/sshd_config.d/00-mint-audit.conf");
    CHECK(c == NULL);
    free(c);
    c = vread("/etc/ssh/sshd_config.d/50-x.conf");
    CHECK(c && strstr(c, "MaxAuthTries 9") && !strstr(c, "#MaxAuthTries"));
    free(c);
    CHECK(!scan_has_fail(sshd));

    /* Match 块：条件值不盖全局；fix 写全局段不落 Match */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.sshd.expected_values.scope = permitrootlogin-only\n"
            "checks.svc_config.expected_values.scope = permitrootlogin-only\n"
            "checks.svc_config.expected_values.PermitRootLogin = no\n");
    vwfile("/etc/ssh/sshd_config",
           "Match User alice\n"
           "PermitRootLogin no\n"
           "Match all\n"
           "PermitRootLogin yes\n"
           "PasswordAuthentication yes\n");
    CHECK(scan_has_status(svc, F_FAIL, "PermitRootLogin=yes"));
    CHECK(scan_has_status(sshd, F_FAIL, "PermitRootLogin=yes"));
    /* 无全局 PermitRootLogin、文件尾 Match：插入须在 Match 前 */
    vwfile("/etc/ssh/sshd_config",
           "PasswordAuthentication yes\n"
           "Match User alice\n"
           "X11Forwarding yes\n");
    CHECK(real_fix(sshd) == 0);
    c = vread("/etc/ssh/sshd_config");
    CHECK(c && strstr(c, "PermitRootLogin no\nMatch User alice"));
    CHECK(c && !strstr(c, "PasswordAuthentication no"));
    free(c);
    CHECK(!scan_has_fail(sshd));
}

/* B-P1-1：firewall fix 启用前放行关键服务端口。 */
static void test_firewall_ports(void)
{
    const struct check_item *it = find_item("firewall");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg("[scenario]\nrequired_services = vsftpd ssh\n");
    vwfile("/etc/os-release", "ID=linuxmint\n");
    vwfile("/etc/linuxmint/info", "RELEASE=21.2\n");
    vwfile("/etc/vsftpd.conf", "anonymous_enable=YES\npasv_min_port=30000\npasv_max_port=30100\n");
    vwfile("/etc/ssh/sshd_config", "Port 2222\nPermitRootLogin no\n");
    char *log = NULL;
    int rc = dry_fix_log(it, &log);
    if (rc == 2) { SKIP("非 apt 平台 firewall fix 按设计返回 2"); free(log); return; }
    CHECK(rc == 0);
    CHECK(log && strstr(log, "ufw allow 2222/tcp"));
    CHECK(log && strstr(log, "ufw allow 21/tcp"));
    CHECK(log && strstr(log, "ufw allow 30000:30100/tcp"));
    /* 放行在 enable 之前 */
    if (log) {
        char *allow = strstr(log, "ufw allow 21/tcp");
        char *enable = strstr(log, "--force enable");
        CHECK(allow && enable && allow < enable);
    }
    free(log);
}

/* B-P1-9：su_wheel 组校验、布局、cp 禁用。 */
static void test_su_wheel(void)
{
    const struct check_item *it = find_item("su_wheel_restriction");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    vwfile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\n");
    vwfile("/etc/pam.d/su",
           "auth sufficient pam_rootok.so\n"
           "@include common-auth\n");
    /* wheel 组不存在：fix 拒绝写入 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t && it->fix(t) == 1);
    if (t) txn_free(t);
    txn_round_end(rd);
    /* 组有成员：插入 include 之前 */
    vwfile("/etc/group", "root:x:0:\nwheel:x:10:alice\n");
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/su");
    CHECK(c && strstr(c, "auth required pam_wheel.so use_uid\n@include common-auth"));
    free(c);
    CHECK(scan_status(it) == F_PASS);
    /* 旧布局（include 之后）：scan FAIL，fix 移到 include 前 */
    vwfile("/etc/pam.d/su",
           "auth sufficient pam_rootok.so\n"
           "@include common-auth\n"
           "auth required pam_wheel.so use_uid\n");
    CHECK(scan_has_status(it, F_FAIL, "布局无效"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/su");
    CHECK(c && strstr(c, "pam_wheel.so use_uid\n@include common-auth"));
    free(c);
    CHECK(scan_status(it) == F_PASS);
    /* cp 禁用：只 WARN、fix 返回 2 不写 */
    set_cfg("[profile.effective]\nchecks.su_wheel_restriction.expected_values.mode = disabled\n");
    vwfile("/etc/pam.d/su", "auth sufficient pam_rootok.so\n@include common-auth\n");
    CHECK(scan_status(it) == F_WARN);
    t = mk_txn3(it->id, 1, &rd);
    CHECK(t && it->fix(t) == 2);
    if (t) txn_free(t);
    txn_round_end(rd);
}

/* A-P2-9：cp-mint 模板 EV 收窄（源码树在场时断言）。 */
static void test_cp_mint_template(void)
{
    char *c = NULL;
    if (eng_read("configs/profiles/cp-mint.conf", &c, NULL) != 0) {
        SKIP("configs/profiles/cp-mint.conf 不在场（非源码树运行）");
        return;
    }
    CHECK(strstr(c, "checks.passwd_policy.expected_values.minlen = 10") != NULL);
    CHECK(strstr(c, "PASS_MIN_DAYS = 7") != NULL); /* deep14 正式轮 CP=7 */
    CHECK(strstr(c, "net.ipv4.ip_forward") == NULL);
    CHECK(strstr(c, "checks.permissions.expected_values./etc/shadow") == NULL);
    CHECK(strstr(c, "Update-Package-Lists") == NULL);
    CHECK(strstr(c, "checks.sshd.expected_values.scope = warn-only") != NULL);
    free(c);
    c = NULL;
    if (eng_read("configs/profiles/cp-debian.conf", &c, NULL) == 0) {
        CHECK(strstr(c, "checks.sshd.expected_values.scope = permitrootlogin-only") != NULL);
        CHECK(strstr(c, "checks.passwd_policy.expected_values.minlen = 12") != NULL);
        free(c);
    }
}

void run_fix20261212n_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212n-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212n_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_pam_lockout();
    test_minlen();
    test_passwd_no_relax();
    test_pwhistory();
    test_sshd_scope();
    test_firewall_ports();
    test_su_wheel();
    test_cp_mint_template();
    unsetenv("CCS_AUDIT_ROOT");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212n_a_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212n_a (Linux-only)\n");
}
#endif
