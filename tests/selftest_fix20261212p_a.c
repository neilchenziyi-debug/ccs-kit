/* selftest_fix20261212p_a.c — deep12 分片 A（pam 语义簇）回归组。
 * C-P0-1 续行、C-P1-1 bracket 返回码、C-P1-2 include、C-P1-3
 * preauth 前绕过/大小写、C-P1-4 su_wheel、C-P1-5 pwhistory、
 * C-P1-6/A-P1-2 faillock 生效参数、A-P1-1 AK 布局、A-P1-4
 * pam-auth-update profile、A-P2-6 pam_unix_hardening、A-P2-7
 * passwd_policy、C-P2-1..4。夹具全在 mkdtemp fake-root 内；
 * 求值器按 libpam 返回码表独立实现（建议项），与生产判定互证。 */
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

int fix20261212p_a_selftest_failures(void) { return g_fail; }
int fix20261212p_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_fix20261212p_a: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212p_a: cfg_load failed\n"); exit(1); }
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
           "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n");
    vwfile("/etc/group",
           "root:x:0:\nwheel:x:10:alice\nadm:x:4:bob\nalice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$rounds=5000$salt$hash:19000:0:99999:7:::\n"
           "bob:$6$rounds=5000$salt$hash:19000:0:99999:7:::\n");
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
static int real_fix(const struct check_item *it)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 0);
    if (!t) { txn_round_end(r); return -99; }
    int rc = it->fix(t);
    if (rc == 0) rc = txn_commit(t);
    txn_free(t);
    txn_round_end(r);
    return rc;
}
static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    const char *p = hay;
    while (p && (p = strstr(p, needle)) != NULL) { n++; p += strlen(needle); }
    return n;
}

/* ---- libpam 返回码表求值器（独立实现，建议项） ---- */
struct pam_eval { int ok, n_preauth, n_authfail, n_authsucc; };
enum { ACT_IGNORE, ACT_BAD, ACT_DIE, ACT_OK, ACT_DONE, ACT_RESET, ACT_JUMP };
enum { RC_SUCCESS, RC_AUTH_ERR, RC_IGNORE, RC_PERM_DENIED };
static int bracket_act(const char *control, const char *key, long *jump)
{
    size_t kl = strlen(key);
    const char *p = control + 1, *found = NULL;
    while (*p && *p != ']') {
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ']') p++;
        if ((size_t)(p - st) > kl + 1 && strncmp(st, key, kl) == 0 &&
            st[kl] == '=')
            found = st + kl + 1;
    }
    if (!found) return -1;
    char act[32];
    size_t al = 0;
    while (found[al] && found[al] != ' ' && found[al] != '\t' &&
           found[al] != ']' && al < sizeof(act) - 1) {
        act[al] = found[al];
        al++;
    }
    act[al] = '\0';
    if (!strcmp(act, "ignore")) return ACT_IGNORE;
    if (!strcmp(act, "bad")) return ACT_BAD;
    if (!strcmp(act, "die")) return ACT_DIE;
    if (!strcmp(act, "ok")) return ACT_OK;
    if (!strcmp(act, "done")) return ACT_DONE;
    if (!strcmp(act, "reset")) return ACT_RESET;
    char *e = NULL;
    long v = strtol(act, &e, 10);
    if (e != act && *e == '\0' && v >= 0) { *jump = v; return ACT_JUMP; }
    return -1;
}
static int action_of(const char *control, int rc, long *jump)
{
    *jump = 0;
    if (control[0] != '[') {
        if (!strcmp(control, "required"))
            return rc == RC_SUCCESS ? ACT_OK : rc == RC_IGNORE ? ACT_IGNORE : ACT_BAD;
        if (!strcmp(control, "requisite"))
            return rc == RC_SUCCESS ? ACT_OK : rc == RC_IGNORE ? ACT_IGNORE : ACT_DIE;
        if (!strcmp(control, "sufficient"))
            return rc == RC_SUCCESS ? ACT_DONE : ACT_IGNORE;
        if (!strcmp(control, "optional"))
            return rc == RC_SUCCESS ? ACT_OK : ACT_IGNORE;
        return ACT_IGNORE;
    }
    const char *key = rc == RC_SUCCESS ? "success" : rc == RC_AUTH_ERR
                      ? "auth_err" : rc == RC_IGNORE ? "ignore" : "perm_denied";
    int act = bracket_act(control, key, jump);
    if (act < 0) act = bracket_act(control, "default", jump);
    return act < 0 ? ACT_IGNORE : act;
}
struct eval_entry { char control[256]; char module[96]; int action; };
static struct pam_eval pam_eval_stack(const char *content, int pw_ok, int locked)
{
    struct pam_eval ev;
    memset(&ev, 0, sizeof(ev));
    struct eval_entry *ents = NULL;
    int ne = 0, cap = 0;
    struct sbuf joined;
    sb_init(&joined);
    for (const char *p = content; *p; p++) {
        if (*p == '\\' && p[1] == '\n') { sb_add(&joined, " "); p++; continue; }
        sb_addn(&joined, p, 1);
    }
    const char *p = joined.buf ? joined.buf : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[2048];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#') continue;
        char type[32] = "", control[256] = "", module[160] = "";
        int off = 0;
        if (sscanf(s, "%31s %n", type, &off) != 1) continue;
        for (char *q = type; *q; q++)
            if (*q >= 'A' && *q <= 'Z') *q = (char)(*q - 'A' + 'a');
        const char *t = type[0] == '-' ? type + 1 : type;
        if (strcmp(t, "auth") != 0) continue;
        s += off;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '[') {
            const char *e = strchr(s, ']');
            if (!e) continue;
            snprintf(control, sizeof(control), "%.*s", (int)(e - s + 1), s);
            s = (char *)(e + 1);
        } else {
            if (sscanf(s, "%255s %n", control, &off) != 1) continue;
            s += off;
        }
        for (char *q = control; *q; q++)
            if (*q >= 'A' && *q <= 'Z') *q = (char)(*q - 'A' + 'a');
        while (*s == ' ' || *s == '\t') s++;
        if (sscanf(s, "%159s %n", module, &off) != 1) continue;
        s += off;
        const char *base = strrchr(module, '/');
        base = base ? base + 1 : module;
        if (ne >= cap) {
            cap = cap ? cap * 2 : 64;
            ents = xrealloc(ents, (size_t)cap * sizeof(struct eval_entry));
        }
        snprintf(ents[ne].control, sizeof(ents[ne].control), "%s", control);
        snprintf(ents[ne].module, sizeof(ents[ne].module), "%.95s", base);
        ents[ne].action = -1;
        if (!strcmp(base, "pam_faillock.so")) {
            ents[ne].action = 0;
            char *args = xstrdup(s), *save = NULL;
            for (char *tok = strtok_r(args, " \t", &save); tok;
                 tok = strtok_r(NULL, " \t", &save)) {
                if (tok[0] == '#') break;
                if (!strcmp(tok, "authfail")) ents[ne].action = 1;
                else if (!strcmp(tok, "authsucc")) ents[ne].action = 2;
            }
            free(args);
        }
        ne++;
    }
    sb_free(&joined);
    int fail_rec = 0, ok_rec = 0;
    for (int i = 0; i < ne; i++) {
        int rc;
        if (ents[i].action == 0) { ev.n_preauth++; rc = locked ? RC_AUTH_ERR : RC_SUCCESS; }
        else if (ents[i].action == 1) { ev.n_authfail++; rc = RC_IGNORE; }
        else if (ents[i].action == 2) { ev.n_authsucc++; rc = RC_SUCCESS; }
        else if (!strcmp(ents[i].module, "pam_unix.so")) rc = pw_ok ? RC_SUCCESS : RC_AUTH_ERR;
        else if (!strcmp(ents[i].module, "pam_deny.so")) rc = RC_PERM_DENIED;
        else if (!strcmp(ents[i].module, "pam_permit.so") ||
                 !strcmp(ents[i].module, "pam_env.so")) rc = RC_SUCCESS;
        else continue;
        long jump = 0;
        int act = action_of(ents[i].control, rc, &jump);
        if (act == ACT_BAD) fail_rec = 1;
        else if (act == ACT_DIE) { ev.ok = 0; free(ents); return ev; }
        else if (act == ACT_OK) ok_rec = 1;
        else if (act == ACT_DONE) {
            if (!fail_rec) { ev.ok = 1; free(ents); return ev; }
            ok_rec = 1;
        } else if (act == ACT_RESET) { fail_rec = 0; ok_rec = 0; }
        else if (act == ACT_JUMP) i += (int)jump;
    }
    ev.ok = (!fail_rec && ok_rec) ? 1 : 0;
    free(ents);
    return ev;
}
static int pam_semantics_ok(const char *content)
{
    if (!content) return 0;
    struct pam_eval a = pam_eval_stack(content, 1, 0);
    struct pam_eval b = pam_eval_stack(content, 0, 0);
    struct pam_eval c = pam_eval_stack(content, 1, 1);
    return a.ok && !b.ok && !c.ok && b.n_authfail == 1 &&
           b.n_authsucc == 0 && a.n_authsucc == 1 && a.n_preauth >= 1;
}

static const char *EV_CFG =
    "[profile.effective]\n"
    "checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
    "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
    "checks.pam_lockout.expected_values.faillock_authsucc = auth sufficient pam_faillock.so authsucc\n";
static const char *GOOD_AUTH =
    "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
    "auth [success=1 default=ignore] pam_unix.so nullok\n"
    "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
    "auth sufficient pam_faillock.so authsucc\n"
    "auth requisite pam_deny.so\n"
    "auth required pam_permit.so\n";
static void pam_fixture(const char *common_auth)
{
    vwfile("/etc/pam.d/common-auth", common_auth);
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
}
/* 坏布局通用断言：scan FAIL → fix → 语义成立 + 复扫无 FAIL + 幂等 */
static void bad_auth_case(const struct check_item *it, const char *layout)
{
    pam_fixture(layout);
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    if (!c || !pam_semantics_ok(c))
        printf("bad_auth_case content:\n%s\n", c ? c : "(null)");
    CHECK(c && pam_semantics_ok(c));
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c2 = vread("/etc/pam.d/common-auth");
    CHECK(c && c2 && strcmp(c, c2) == 0);
    free(c);
    free(c2);
}
static void good_auth_case(const struct check_item *it, const char *layout)
{
    pam_fixture(layout);
    CHECK(pam_semantics_ok(layout));
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, layout) == 0);
    free(c);
}

/* C-P0-1 续行 + 孤儿行；C-P2-1 动作非首位/冲突；C-P2-2 重复键；
 * C-P2-3 >256 模块；A-P1-1 AK 布局。 */
static void test_continuation_ak(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_CFG);
    /* 续行 authfail：合法布局 PASS 且 fix 逐字节不动 */
    good_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so \\\n"
        "    authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* 孤儿行（旧 fix 产物）：scan FAIL，fix 删除收敛不锁死 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "    authfail deny=5 unlock_time=900\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* 动作 token 非首位合法 */
    good_auth_case(it,
        "auth required pam_faillock.so silent preauth deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so deny=5 authfail unlock_time=900\n"
        "auth sufficient pam_faillock.so silent authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* 冲突动作同行 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so preauth authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* 重复 success= 末值胜：success=1 success=2 落 pam_deny */
    pam_fixture(
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 success=2 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    CHECK(scan_has_status(it, F_FAIL, "跳行落点错误"));
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
    /* AK 布局：authsucc 在 permit 后 required，success=2 落 permit */
    good_auth_case(it,
        "auth requisite pam_faillock.so preauth\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n"
        "auth required pam_faillock.so authsucc\n");
    /* >256 模块填充不截断 */
    {
        struct sbuf sb;
        sb_init(&sb);
        for (int i = 0; i < 260; i++)
            sb_add(&sb, "auth optional pam_env.so\n");
        sb_add(&sb, GOOD_AUTH);
        pam_fixture(sb.buf);
        CHECK(!scan_has_fail(it));
        CHECK(real_fix(it) == 0);
        char *c = vread("/etc/pam.d/common-auth");
        CHECK(c && strcmp(c, sb.buf) == 0);
        free(c);
        sb_free(&sb);
    }
}

/* C-P1-1 bracket 具体返回码三例 + 同类。 */
static void test_bracket_rc(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_CFG);
    /* preauth auth_err=ignore 绕过锁定 */
    bad_auth_case(it,
        "auth [success=ok auth_err=ignore default=die] pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* authfail ignore=ignore 后 authsucc 清计数 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [ignore=ignore default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* unix auth_err=done 使 authfail 永不执行 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 auth_err=done default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* unix user_unknown=done 同类 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 user_unknown=done default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* preauth ignore=done 同类 */
    bad_auth_case(it,
        "auth [success=ok ignore=done default=die] pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
}

/* C-P1-2 include 三例 + substack 合法；C-P1-3 preauth 前绕过。 */
static void test_include_bypass(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_CFG);
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth include other-stack\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth include other-stack\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "@include other-stack\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* substack 计 1 模块：success=2 落 authsucc 合法 */
    good_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth substack other-stack\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* preauth 前 sufficient pam_sss 绕过锁定 */
    bad_auth_case(it,
        "auth sufficient pam_sss.so\n"
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* 大写类型/控制字段不可见绕过 */
    bad_auth_case(it,
        "AUTH SUFFICIENT pam_permit.so\n"
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* reset 未知模块清失败记录 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=reset default=ignore] pam_sss.so\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
}

/* C-P1-6/A-P1-2 生效参数 + C-P2-4 account 段。 */
static void test_params_account(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_CFG);
    /* deny=-1 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=-1 unlock_time=0\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=-1 unlock_time=0\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* deny=100 大于 EV deny=5 */
    pam_fixture(
        "auth required pam_faillock.so preauth silent deny=100 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=100 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    CHECK(scan_has_status(it, F_FAIL, "deny=100"));
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
    /* unlock_time 过弱 */
    bad_auth_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=60\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=60\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    /* dir 不一致 */
    pam_fixture(
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900 dir=/run/faillock-a\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900 dir=/run/faillock-b\n"
        "auth sufficient pam_faillock.so authsucc dir=/run/faillock-a\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    CHECK(scan_has_status(it, F_FAIL, "dir 不一致"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && count_substr(c, "dir=/run/faillock-a") == 3);
    CHECK(c && !strstr(c, "faillock-b"));
    free(c);
    CHECK(!scan_has_fail(it));
    /* faillock.conf deny=0 + AK 无行内 deny */
    pam_fixture(
        "auth requisite pam_faillock.so preauth\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n"
        "auth required pam_faillock.so authsucc\n");
    vwfile("/etc/security/faillock.conf", "deny = 0\nunlock_time = 0\n");
    CHECK(scan_has_status(it, F_FAIL, "faillock.conf"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/security/faillock.conf");
    CHECK(c && strstr(c, "deny = 5"));
    free(c);
    CHECK(!scan_has_fail(it));
    /* conf= 指向 deny=0 */
    reset_env();
    set_cfg(EV_CFG);
    pam_fixture(
        "auth required pam_faillock.so preauth silent conf=/etc/security/custom-faillock.conf\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail conf=/etc/security/custom-faillock.conf\n"
        "auth sufficient pam_faillock.so authsucc conf=/etc/security/custom-faillock.conf\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    vwfile("/etc/security/custom-faillock.conf", "deny=0\n");
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
    /* account 缺 faillock */
    reset_env();
    set_cfg(EV_CFG);
    vwfile("/etc/pam.d/common-auth", GOOD_AUTH);
    vwfile("/etc/pam.d/common-account", "account required pam_unix.so\n");
    CHECK(scan_has_status(it, F_FAIL, "account"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-account");
    CHECK(c && strstr(c, "account required pam_faillock.so"));
    free(c);
    CHECK(!scan_has_fail(it));
    /* account sufficient unix 在 faillock 前使其永不执行 */
    vwfile("/etc/pam.d/common-auth", GOOD_AUTH);
    vwfile("/etc/pam.d/common-account",
           "account sufficient pam_unix.so\n"
           "account required pam_faillock.so\n");
    CHECK(scan_has_status(it, F_FAIL, "account"));
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
    /* account 文件缺失 */
    reset_env();
    set_cfg(EV_CFG);
    vwfile("/etc/pam.d/common-auth", GOOD_AUTH);
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
}

/* A-P1-4 pam-auth-update profile 同步。 */
static void test_profiles(void)
{
    const struct check_item *lock = find_item("pam_lockout");
    const struct check_item *hard = find_item("pam_unix_hardening");
    const struct check_item *hist = find_item("pam_pwhistory");
    const struct check_item *pp = find_item("passwd_policy");
    CHECK(lock && hard && hist && pp);
    if (!lock || !hard || !hist || !pp) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
            "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
            "checks.pam_lockout.expected_values.faillock_authsucc = auth sufficient pam_faillock.so authsucc\n"
            "[linux.password]\npass_min_len = 12\n");
    vwfile("/usr/share/pam-configs/unix",
           "Name: Unix authentication\n"
           "Default: yes\n"
           "Priority: 256\n"
           "Auth-Type: Primary\n"
           "Auth:\n"
           "\t[success=end default=ignore]\tpam_unix.so nullok\n"
           "Password-Type: Primary\n"
           "Password:\n"
           "\t[success=end default=ignore]\tpam_unix.so obscure use_authtok yescrypt\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "auth [success=1 default=ignore] pam_unix.so\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "auth sufficient pam_faillock.so authsucc\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12\n"
           "password required pam_pwhistory.so remember=5 use_authtok\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n"
           "password requisite pam_deny.so\n"
           "password required pam_permit.so\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf", "# pwquality\n");
    /* profile nullok / 无 faillock profile / remember/minlen 未同步 */
    CHECK(scan_has_status(hard, F_FAIL, "profile"));
    CHECK(scan_has_status(lock, F_FAIL, "profile"));
    CHECK(scan_has_status(hist, F_FAIL, "profile"));
    CHECK(scan_has_status(pp, F_FAIL, "profile"));
    CHECK(real_fix(hard) == 0);
    char *c = vread("/usr/share/pam-configs/unix");
    CHECK(c && !strstr(c, "nullok"));
    free(c);
    CHECK(!scan_has_fail(hard));
    CHECK(real_fix(lock) == 0);
    c = vread("/usr/share/pam-configs/ccs-faillock-preauth");
    CHECK(c && strstr(c, "pam_faillock.so preauth"));
    free(c);
    c = vread("/usr/share/pam-configs/ccs-faillock-authfail");
    CHECK(c && strstr(c, "pam_faillock.so authfail"));
    free(c);
    c = vread("/usr/share/pam-configs/ccs-faillock-authsucc");
    CHECK(c && strstr(c, "pam_faillock.so authsucc"));
    free(c);
    CHECK(!scan_has_fail(lock));
    CHECK(real_fix(hist) == 0);
    c = vread("/usr/share/pam-configs/unix");
    CHECK(c && strstr(c, "remember=5"));
    free(c);
    CHECK(!scan_has_fail(hist));
    CHECK(real_fix(pp) == 0);
    CHECK(!scan_has_fail(pp));
}

/* C-P1-4 su_wheel。 */
static void su_case(const struct check_item *it, const char *layout, int good)
{
    vwfile("/etc/pam.d/su", layout);
    if (good) {
        CHECK(!scan_has_fail(it));
        return;
    }
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    CHECK(!scan_has_fail(it));
    char *c = vread("/etc/pam.d/su");
    CHECK(c && count_substr(c, "pam_wheel.so") == 1);
    CHECK(c && !strstr(c, "deny use_uid") && !strstr(c, "group=adm"));
    free(c);
}
static void test_su_wheel(void)
{
    const struct check_item *it = find_item("su_wheel_restriction");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    su_case(it,
        "auth sufficient pam_rootok.so\n"
        "auth required pam_wheel.so use_uid\n"
        "@include common-auth\n", 1);
    su_case(it,
        "auth required pam_wheel.so deny use_uid\n"
        "@include common-auth\n", 0);
    su_case(it,
        "auth required pam_wheel.so group=adm use_uid\n"
        "@include common-auth\n", 0);
    su_case(it,
        "auth include system-auth\n"
        "auth required pam_wheel.so use_uid\n", 0);
    su_case(it,
        "auth sufficient pam_permit.so\n"
        "auth required pam_wheel.so use_uid\n"
        "@include common-auth\n", 0);
    su_case(it,
        "auth required pam_wheel.so use_uid\n"
        "auth required pam_wheel.so deny use_uid\n"
        "@include common-auth\n", 0);
    su_case(it,
        "auth required pam_wheel.so root_only use_uid\n"
        "@include common-auth\n", 0);
    /* ghost 成员：wheel 组只有不存在用户 */
    vwfile("/etc/group", "root:x:0:\nwheel:x:10:ghostuser\nadm:x:4:bob\n");
    vwfile("/etc/pam.d/su",
           "auth required pam_wheel.so use_uid\n@include common-auth\n");
    CHECK(scan_has_status(it, F_FAIL, "真实成员"));
    CHECK(real_fix(it) != 0); /* 无真实成员拒绝写入，防锁死 */
}

/* C-P1-5 pwhistory + A-P2-7 passwd_policy/minlen。 */
static void test_pwhistory_passwd(void)
{
    const struct check_item *hist = find_item("pam_pwhistory");
    const struct check_item *pp = find_item("passwd_policy");
    CHECK(hist && pp);
    if (!hist || !pp) return;
    reset_env();
    const char *bad_hist[] = {
        "password optional pam_pwhistory.so remember=5\n"
        "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n",
        "password [success=ok default=ignore] pam_pwhistory.so remember=5\n"
        "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n",
        "password sufficient pam_pwhistory.so remember=5 use_authtok\n"
        "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n",
        "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n"
        "password required pam_pwhistory.so remember=5 use_authtok\n",
        NULL
    };
    for (int i = 0; bad_hist[i]; i++) {
        vwfile("/etc/pam.d/common-password", bad_hist[i]);
        CHECK(scan_has_fail(hist));
        CHECK(real_fix(hist) == 0);
        CHECK(!scan_has_fail(hist));
        char *c = vread("/etc/pam.d/common-password");
        CHECK(c && strstr(c, "password required pam_pwhistory.so remember=5"));
        { const char *a=strstr(c?c:"","pam_pwhistory.so"),*b=strstr(c?c:"","pam_unix.so"); CHECK(a&&b&&a<b); }
        free(c);
    }
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12\n"
           "password required pam_pwhistory.so remember=5 use_authtok\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n");
    CHECK(!scan_has_fail(hist));
    /* login.defs 非数字/0 */
    vwfile("/etc/login.defs", "PASS_MAX_DAYS abc\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=14\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n");
    CHECK(scan_has_status(pp, F_FAIL, "PASS_MAX_DAYS=abc"));
    CHECK(real_fix(pp) == 0);
    CHECK(!scan_has_fail(pp));
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 0\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    CHECK(scan_has_status(pp, F_FAIL, "PASS_MAX_DAYS=0"));
    CHECK(real_fix(pp) == 0);
    CHECK(!scan_has_fail(pp));
    /* optional pwquality minlen 不强制 */
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf", "# pwquality\n");
    vwfile("/etc/pam.d/common-password",
           "password optional pam_pwquality.so retry=3 minlen=14\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n");
    CHECK(scan_has_fail(pp));
    CHECK(real_fix(pp) == 0);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && strstr(c, "password requisite pam_pwquality.so"));
    free(c);
    CHECK(!scan_has_fail(pp));
}

/* A-P2-6 pam_unix_hardening。 */
static void test_pam_unix_hardening(void)
{
    const struct check_item *it = find_item("pam_unix_hardening");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    /* 注释/session 子串不误判；无前置模块不要求 use_authtok */
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_permit.so # pam_unix.so nullok\n"
           "auth [success=1 default=ignore] pam_unix.so\n"
           "session required pam_unix.so nullok\n");
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt minlen=10 remember=5\n");
    CHECK(!scan_has_fail(it));
    /* 服务专用文件 nullok */
    vwfile("/etc/pam.d/sshd", "auth required pam_unix.so nullok\n");
    vwfile("/etc/pam.d/login", "auth required pam_unix.so nullok\n");
    CHECK(scan_has_status(it, F_FAIL, "sshd"));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/sshd");
    CHECK(c && !strstr(c, "nullok"));
    free(c);
    c = vread("/etc/pam.d/login");
    CHECK(c && !strstr(c, "nullok"));
    free(c);
    CHECK(!scan_has_fail(it));
    /* 前置 pwquality 时缺 use_authtok */
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12\n"
           "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n");
    CHECK(scan_has_status(it, F_FAIL, "use_authtok"));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-password");
    CHECK(c && strstr(c, "pam_unix.so obscure yescrypt use_authtok"));
    free(c);
    CHECK(!scan_has_fail(it));
}

void run_fix20261212p_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212p-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212p_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_continuation_ak();
    test_bracket_rc();
    test_include_bypass();
    test_params_account();
    test_profiles();
    test_su_wheel();
    test_pwhistory_passwd();
    test_pam_unix_hardening();
    unsetenv("CCS_AUDIT_ROOT");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212p_a_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212p_a (Linux-only)\n");
}
#endif
