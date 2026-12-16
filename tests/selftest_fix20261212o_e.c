/* selftest_fix20261212o_e.c — deep11 分片 E 回归组。
 * E-P0-1 pam_lockout 跳行计数（注释/空行/非 auth 行不计模块数）+
 * libpam 语义求值断言（正确密码不落 pam_deny、错误密码必失败且
 * authfail 恰执行一次、锁定时正确密码也被拒）；
 * E-P1-1..9、E-P2-1..7、建议 15/16/17。
 * Linux 夹具全部在 mkdtemp 沙箱 fake-root 内，ufw/systemctl 走
 * PATH 桩；Windows 项为纯判定/脚本形态断言（真机未验证）。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks.h"
#include "../src/vendor/windows/checks_win_a.h"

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
static char g_old_path[PATH_MAX];

int fix20261212o_e_selftest_failures(void) { return g_fail; }
int fix20261212o_e_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_fix20261212o_e: cannot write %s\n", path); exit(1); }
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
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261212o_e: cfg_load failed\n"); exit(1); }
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
static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    const char *p = hay;
    while (p && (p = strstr(p, needle)) != NULL) { n++; p += strlen(needle); }
    return n;
}
/* ---------- libpam 语义求值（独立实现，与生产判定互证） ----------
 * deep12 建议重写：按 libpam 返回码表求值（不再二值化）——
 * bracket 具体码键优先于 default、重复键末值胜、简单控制字段
 * 按等价 bracket 展开；续行拼接、类型/控制大小写不敏感、
 * faillock 动作 token 任意位置、模块数动态扩容。
 * 只对 auth 模块行计数：注释/空行/非 auth 行不是模块，[success=N]
 * 跳 N 个模块（libpam 实证：注释夹在 unix 与 authfail 间时
 * success=1 rc=0、success=2 rc=7；required authsucc 在 deny 前
 * rc=7；sufficient preauth 锁定可绕过 rc=0；auth_err=ignore
 * 绕过锁定 rc=0、ignore=ignore 使 authsucc 清计数 rc=0、
 * auth_err=done 使 authfail 不执行）。
 * 模块返回码：preauth SUCCESS/AUTH_ERR、authfail IGNORE、
 * authsucc SUCCESS、pam_unix SUCCESS/AUTH_ERR、pam_deny
 * PERM_DENIED、pam_permit/pam_env SUCCESS；未知模块中性跳过
 * （仍占模块序号）。 */
struct pam_eval {
    int ok;
    int n_preauth, n_authfail, n_authsucc, n_deny;
};
enum { ACT_IGNORE, ACT_BAD, ACT_DIE, ACT_OK, ACT_DONE, ACT_RESET, ACT_JUMP };
enum { RC_SUCCESS, RC_AUTH_ERR, RC_IGNORE, RC_PERM_DENIED };
struct pam_entry {
    char control[256];
    char module[96];
    int faillock_action; /* 0 preauth 1 authfail 2 authsucc -1 其他 */
};
static const char *rc_key(int rc)
{
    switch (rc) {
    case RC_SUCCESS: return "success";
    case RC_AUTH_ERR: return "auth_err";
    case RC_IGNORE: return "ignore";
    case RC_PERM_DENIED: return "perm_denied";
    default: return "default";
    }
}
static int bracket_action_of(const char *control, const char *key,
                             long *jump_out)
{
    size_t kl = strlen(key);
    const char *p = control + 1;
    const char *found = NULL;
    while (*p && *p != ']') {
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ']') p++;
        if ((size_t)(p - st) > kl + 1 && strncmp(st, key, kl) == 0 &&
            st[kl] == '=')
            found = st + kl + 1; /* 末值胜 */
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
    if (strcmp(act, "ignore") == 0) return ACT_IGNORE;
    if (strcmp(act, "bad") == 0) return ACT_BAD;
    if (strcmp(act, "die") == 0) return ACT_DIE;
    if (strcmp(act, "ok") == 0) return ACT_OK;
    if (strcmp(act, "done") == 0) return ACT_DONE;
    if (strcmp(act, "reset") == 0) return ACT_RESET;
    char *e = NULL;
    long v = strtol(act, &e, 10);
    if (e != act && *e == '\0' && v >= 0) { *jump_out = v; return ACT_JUMP; }
    return -1;
}
static int pam_action_of(const char *control, int rc, long *jump_out)
{
    *jump_out = 0;
    if (control[0] != '[') {
        if (strcmp(control, "required") == 0)
            return rc == RC_SUCCESS ? ACT_OK
                   : rc == RC_IGNORE ? ACT_IGNORE : ACT_BAD;
        if (strcmp(control, "requisite") == 0)
            return rc == RC_SUCCESS ? ACT_OK
                   : rc == RC_IGNORE ? ACT_IGNORE : ACT_DIE;
        if (strcmp(control, "sufficient") == 0)
            return rc == RC_SUCCESS ? ACT_DONE : ACT_IGNORE;
        if (strcmp(control, "optional") == 0)
            return rc == RC_SUCCESS ? ACT_OK : ACT_IGNORE;
        return ACT_IGNORE;
    }
    int act = bracket_action_of(control, rc_key(rc), jump_out);
    if (act < 0) act = bracket_action_of(control, "default", jump_out);
    return act < 0 ? ACT_IGNORE : act;
}
static void lower_str(char *s)
{
    for (; *s; s++)
        if (*s >= 'A' && *s <= 'Z') *s = (char)(*s - 'A' + 'a');
}
static struct pam_eval pam_eval_stack(const char *content, int pw_ok, int locked)
{
    struct pam_eval ev;
    memset(&ev, 0, sizeof(ev));
    struct pam_entry *ents = NULL;
    int ne = 0, cap = 0;
    /* 续行拼接为逻辑行 */
    struct sbuf joined;
    sb_init(&joined);
    for (const char *p = content; *p; p++) {
        if (*p == '\\' && p[1] == '\n') { sb_add(&joined, " "); p++; continue; }
        if (*p == '\\' && p[1] == '\r' && p[2] == '\n') {
            sb_add(&joined, " ");
            p += 2;
            continue;
        }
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
        if (len && line[len - 1] == '\r') line[len - 1] = '\0';
        p = nl ? nl + 1 : p + strlen(p);
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#') continue;
        char type[32] = "", control[256] = "", module[160] = "";
        if (*s == '[') continue;
        int off = 0;
        if (sscanf(s, "%31s %n", type, &off) != 1) continue;
        lower_str(type);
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
        lower_str(control);
        while (*s == ' ' || *s == '\t') s++;
        if (sscanf(s, "%159s %n", module, &off) != 1) continue;
        s += off;
        const char *base = strrchr(module, '/');
        base = base ? base + 1 : module;
        if (ne >= cap) {
            cap = cap ? cap * 2 : 64;
            ents = xrealloc(ents, (size_t)cap * sizeof(struct pam_entry));
        }
        snprintf(ents[ne].control, sizeof(ents[ne].control), "%s", control);
        snprintf(ents[ne].module, sizeof(ents[ne].module), "%.95s", base);
        ents[ne].faillock_action = -1;
        if (strcmp(base, "pam_faillock.so") == 0) {
            ents[ne].faillock_action = 0;
            char *save = NULL;
            char *args = xstrdup(s);
            for (char *tok = strtok_r(args, " \t", &save); tok;
                 tok = strtok_r(NULL, " \t", &save)) {
                if (tok[0] == '#') break;
                if (strcmp(tok, "authfail") == 0) ents[ne].faillock_action = 1;
                else if (strcmp(tok, "authsucc") == 0) ents[ne].faillock_action = 2;
                else if (strcmp(tok, "preauth") == 0) ents[ne].faillock_action = 0;
            }
            free(args);
        }
        ne++;
    }
    sb_free(&joined);
    int fail_rec = 0, ok_rec = 0;
    for (int i = 0; i < ne; i++) {
        const char *m = ents[i].module;
        int rc;
        if (ents[i].faillock_action == 0) {
            ev.n_preauth++;
            rc = locked ? RC_AUTH_ERR : RC_SUCCESS;
        } else if (ents[i].faillock_action == 1) {
            ev.n_authfail++;
            rc = RC_IGNORE;
        } else if (ents[i].faillock_action == 2) {
            ev.n_authsucc++;
            rc = RC_SUCCESS;
        } else if (strcmp(m, "pam_unix.so") == 0)
            rc = pw_ok ? RC_SUCCESS : RC_AUTH_ERR;
        else if (strcmp(m, "pam_deny.so") == 0) {
            ev.n_deny++;
            rc = RC_PERM_DENIED;
        } else if (strcmp(m, "pam_permit.so") == 0 ||
                   strcmp(m, "pam_env.so") == 0)
            rc = RC_SUCCESS;
        else continue;
        long jump = 0;
        int act = pam_action_of(ents[i].control, rc, &jump);
        switch (act) {
        case ACT_IGNORE: break;
        case ACT_BAD: fail_rec = 1; break;
        case ACT_DIE: ev.ok = 0; free(ents); return ev;
        case ACT_OK: ok_rec = 1; break;
        case ACT_DONE:
            if (!fail_rec) { ev.ok = 1; free(ents); return ev; }
            ok_rec = 1;
            break;
        case ACT_RESET: fail_rec = 0; ok_rec = 0; break;
        case ACT_JUMP: i += (int)jump; break;
        }
    }
    ev.ok = (!fail_rec && ok_rec) ? 1 : 0;
    free(ents);
    return ev;
}
/* 三场景语义全对：正确成功（authsucc 恰一次）、错误失败
 * （authfail 恰一次、authsucc 不执行）、锁定+正确失败。 */
static int pam_semantics_ok(const char *content, int want_authsucc)
{
    if (!content) return 0;
    struct pam_eval a = pam_eval_stack(content, 1, 0);
    struct pam_eval b = pam_eval_stack(content, 0, 0);
    struct pam_eval c = pam_eval_stack(content, 1, 1);
    if (!a.ok || b.ok || c.ok) return 0;
    if (b.n_authfail != 1 || b.n_authsucc != 0) return 0;
    if (want_authsucc && a.n_authsucc != 1) return 0;
    if (a.n_preauth < 1 || c.n_preauth < 1) return 0;
    return 1;
}

static const char *EV_FAILLOCK_CFG =
    "[profile.effective]\n"
    "checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
    "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
    "checks.pam_lockout.expected_values.faillock_authsucc = auth sufficient pam_faillock.so authsucc\n";

static void pam_fixture(const char *common_auth)
{
    vwfile("/etc/pam.d/common-auth", common_auth);
    vwfile("/etc/pam.d/common-account", "account required pam_faillock.so\n");
}

/* E-P0-1：注释/空行/非 auth 行夹在模块之间不计跳行数。 */
static void test_pam_p0(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_FAILLOCK_CFG);
    const char *ak_comment =
        "auth requisite pam_faillock.so preauth\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "# here's the fallback if no module succeeds\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    pam_fixture(ak_comment);
    CHECK(pam_semantics_ok(ak_comment, 1));
    CHECK(!scan_has_fail(it)); /* 旧实现假 FAIL 并诱导 fix 改 success=2 */
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, ak_comment) == 0); /* 正确布局逐字节不动 */
    CHECK(c && pam_semantics_ok(c, 1));
    free(c);

    /* 空行 + account/session 行 + 注释多重夹杂 */
    const char *mixed =
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "\n"
        "# fallback\n"
        "account required pam_unix.so\n"
        "session optional pam_systemd.so\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "# reset on success\n"
        "\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    pam_fixture(mixed);
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, mixed) == 0);
    CHECK(c && pam_semantics_ok(c, 1));
    free(c);

    /* -auth 行是真模块，计入跳行 */
    const char *dash =
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "-auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    pam_fixture(dash);
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, dash) == 0);
    free(c);

    /* CRLF + 注释：scan 不假 FAIL，fix 不动文件 */
    const char *crlf =
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\r\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\r\n"
        "# fallback\r\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\r\n"
        "auth sufficient pam_faillock.so authsucc\r\n"
        "auth requisite pam_deny.so\r\n"
        "auth required pam_permit.so\r\n";
    pam_fixture(crlf);
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, crlf) == 0);
    free(c);

    /* 已被旧 fix 改坏的 success=2 + 注释：scan FAIL，fix 修回 1 */
    pam_fixture(
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "# fallback\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && !pam_eval_stack(c, 1, 0).ok); /* 锁死布局语义实证 */
    free(c);
    CHECK(scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strstr(c, "[success=1 default=ignore] pam_unix.so"));
    CHECK(c && pam_semantics_ok(c, 1));
    free(c);
    CHECK(!scan_has_fail(it));

    /* 真模块夹在 unix 与 authfail 间：success=2 跳过 sss+authfail
     * 落 authsucc 是正确布局，不得误判/误改 */
    const char *sss =
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth sufficient pam_sss.so\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    pam_fixture(sss);
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, sss) == 0);
    free(c);
}

/* E-P1-1/E-P1-2/E-P2-5：控制字段、顺序、重复行 scan FAIL 且 fix 收敛。 */
static void pam_bad_layout_case(const struct check_item *it, const char *layout,
                                const char *fail_needle)
{
    pam_fixture(layout);
    CHECK(scan_has_fail(it));
    if (fail_needle) CHECK(scan_has_status(it, F_FAIL, fail_needle));
    CHECK(real_fix(it) == 0);
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && pam_semantics_ok(c, 1));
    CHECK(!scan_has_fail(it));
    /* 幂等：第二次 fix 逐字节不动 */
    CHECK(real_fix(it) == 0);
    char *c2 = vread("/etc/pam.d/common-auth");
    CHECK(c && c2 && strcmp(c, c2) == 0);
    free(c);
    free(c2);
}
static void test_pam_controls_order(void)
{
    const struct check_item *it = find_item("pam_lockout");
    CHECK(it != NULL);
    if (!it) return;
    reset_env();
    set_cfg(EV_FAILLOCK_CFG);

    /* required authsucc 在 deny 前：正确密码落 deny（libpam rc=7） */
    const char *req_succ =
        "auth requisite pam_faillock.so preauth\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth required pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    CHECK(!pam_eval_stack(req_succ, 1, 0).ok);
    pam_bad_layout_case(it, req_succ, "authsucc");
    char *c = vread("/etc/pam.d/common-auth");
    CHECK(c && strstr(c, "auth sufficient pam_faillock.so authsucc"));
    free(c);

    /* sufficient preauth：锁定可绕过（libpam rc=0） */
    const char *suff_pre =
        "auth sufficient pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    CHECK(pam_eval_stack(suff_pre, 1, 1).ok); /* 绕过实证 */
    pam_bad_layout_case(it, suff_pre, "preauth");

    /* sufficient / required authfail：错误密码不 die，authsucc 被执行重置 */
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth sufficient pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "authfail");
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth required pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "authfail");

    /* preauth 在 unix 后：fix 须重排，不能只改 success 跳过 preauth */
    pam_bad_layout_case(it,
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "顺序");
    c = vread("/etc/pam.d/common-auth");
    { const char *a=strstr(c?c:"","preauth"),*b=strstr(c?c:"","pam_unix.so"); CHECK(a&&b&&a<b); }
    free(c);

    /* authsucc 在 authfail 前 */
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "顺序");

    /* 重复行：FAIL + fix 去重（authfail 双写使锁定次数减半） */
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "重复");
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && count_substr(c, "pam_faillock.so preauth") == 1);
    CHECK(c && count_substr(c, "pam_faillock.so authfail") == 1);
    CHECK(c && count_substr(c, "pam_faillock.so authsucc") == 1);
    free(c);

    /* unix 控制字段坏形态：required / sufficient+authsucc /
     * success=0 / default=die（错误密码在 unix 处 die，authfail 不计数） */
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth required pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", NULL);
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth sufficient pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "authsucc");
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=0 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", NULL);
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=die] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "authfail");

    /* @include 夹在 unix 与 authfail 间：跳行数不可判定，fix 收敛到相邻 */
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "@include common-auth-extra\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", NULL);

    /* deny=0 等于禁用锁定 */
    pam_bad_layout_case(it,
        "auth required pam_faillock.so preauth silent deny=0 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=0 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "deny=0");
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && !strstr(c, "deny=0"));
    free(c);

    /* preauth [success=done]：密码校验前就终止成功 */
    pam_bad_layout_case(it,
        "auth [success=done default=die] pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n", "preauth");

    /* 语义成立的变体不得误判/误改：
     * preauth [success=ok default=die]、authsucc required 在 deny 后、
     * faillock 无动作参数（默认 preauth） */
    const char *variants[] = {
        "auth [success=ok default=die] pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n",
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_faillock.so authsucc\n"
        "auth required pam_permit.so\n",
        "auth required pam_faillock.so silent deny=5 unlock_time=900\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth sufficient pam_faillock.so authsucc\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n",
        NULL
    };
    for (int i = 0; variants[i]; i++) {
        pam_fixture(variants[i]);
        CHECK(pam_semantics_ok(variants[i], 1));
        CHECK(!scan_has_fail(it));
        CHECK(real_fix(it) == 0);
        c = vread("/etc/pam.d/common-auth");
        CHECK(c && strcmp(c, variants[i]) == 0);
        free(c);
    }

    /* stock 无 faillock：fix 插入三行，注释保留，语义成立 */
    pam_fixture(
        "auth required pam_env.so\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "# here's the fallback if no module succeeds\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account", "account required pam_unix.so\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && pam_semantics_ok(c, 1));
    CHECK(c && strstr(c, "# here's the fallback"));
    free(c);
    c = vread("/etc/pam.d/common-account");
    CHECK(c && strstr(c, "account required pam_faillock.so"));
    free(c);
    CHECK(!scan_has_fail(it));

    /* 非 EV：无 authsucc 的既有布局认；缺失时 fix 补全三行 */
    reset_env();
    const char *no_succ =
        "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n";
    pam_fixture(no_succ);
    CHECK(pam_semantics_ok(no_succ, 0));
    CHECK(!scan_has_fail(it));
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && strcmp(c, no_succ) == 0);
    free(c);
    pam_fixture(
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && pam_semantics_ok(c, 1));
    free(c);
    CHECK(!scan_has_fail(it));

    /* EV 只声明 preauth+authfail：不擅自加 authsucc，success 跳到 permit */
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.pam_lockout.expected_values.faillock_preauth = auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
            "checks.pam_lockout.expected_values.faillock_authfail = auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n");
    pam_fixture(
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "# fallback\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    CHECK(real_fix(it) == 0);
    c = vread("/etc/pam.d/common-auth");
    CHECK(c && !strstr(c, "authsucc"));
    CHECK(c && strstr(c, "[success=2 default=ignore] pam_unix.so"));
    CHECK(c && pam_semantics_ok(c, 0));
    free(c);
    CHECK(!scan_has_fail(it));
}

/* ---------- PATH 桩：ufw / systemctl ---------- */
static void install_stubs(void)
{
    char *bindir = spath("bin");
    mkdir_p(bindir, 0755);
    char *script = spath("bin/ufw");
    /* 状态文件路径直接写进桩脚本：子进程环境白名单不透传
     * CCS_FAKE_UFW_STATE（仅 systemctl/sc 两个桩变量在自检模式透传）。 */
    char *ufw_script = str_fmt(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"status\" ]; then\n"
        "  if [ -f \"%s/ufwstate.txt\" ]; then cat \"%s/ufwstate.txt\"; exit 0; fi\n"
        "  echo \"Status: inactive\"; exit 0\n"
        "fi\n"
        "exit 0\n", g_sandbox, g_sandbox);
    wfile(script, ufw_script);
    free(ufw_script);
    chmod(script, 0755);
    spath_release(script);
    script = spath("bin/systemctl");
    /* list-unit-files 状态路径写死进桩（子进程 env 白名单不透传
     * CCS_FAKE_SYSTEMCTL_ENABLED；STATE 变量在自检模式透传，保留）。 */
    {
        char *head = str_fmt(
            "#!/bin/sh\n"
            "verb=\"$1\"; unit=\"$3\"\n"
            "if [ \"$verb\" = \"list-unit-files\" ]; then\n"
            "  if [ -f \"%s/sysenabled.txt\" ]; then cat \"%s/sysenabled.txt\"; fi\n"
            "  exit 0\n"
            "fi\n", g_sandbox, g_sandbox);
        const char *rest =
            "if [ -f \"$CCS_FAKE_SYSTEMCTL_STATE\" ]; then\n"
            "  line=$(grep \"^$unit \" \"$CCS_FAKE_SYSTEMCTL_STATE\" 2>/dev/null | head -n 1)\n"
            "  if [ -n \"$line\" ]; then\n"
            "    en=$(echo \"$line\" | awk '{print $2}')\n"
            "    ac=$(echo \"$line\" | awk '{print $3}')\n"
            "    if [ \"$verb\" = \"is-enabled\" ]; then\n"
            "      echo \"$en\"\n"
            "      if [ \"$en\" = \"enabled\" ]; then exit 0; else exit 1; fi\n"
            "    fi\n"
            "    if [ \"$verb\" = \"is-active\" ]; then\n"
            "      echo \"$ac\"\n"
            "      if [ \"$ac\" = \"active\" ]; then exit 0; else exit 3; fi\n"
            "    fi\n"
            "  fi\n"
            "fi\n"
            "exit 4\n";
        char *full = str_fmt("%s%s", head, rest);
        wfile(script, full);
        free(full);
        free(head);
    }
    chmod(script, 0755);
    spath_release(script);
    const char *old = getenv("PATH");
    snprintf(g_old_path, sizeof(g_old_path), "%s", old ? old : "/usr/bin:/bin");
    char *np = str_fmt("%s:%s", bindir, g_old_path);
    setenv("PATH", np, 1);
    free(np);
    spath_release(bindir);
    eng_probe_inject_svc(SVC_SYSTEMD);
    eng_probe_refresh();
}
static void remove_stubs(void)
{
    setenv("PATH", g_old_path, 1);
    unsetenv("CCS_FAKE_UFW_STATE");
    unsetenv("CCS_FAKE_SYSTEMCTL_STATE");
    unsetenv("CCS_FAKE_SYSTEMCTL_ENABLED");
    eng_probe_inject_clear();
    eng_probe_refresh();
}
static void set_state_env(const char *envname, const char *fname, const char *text)
{
    char *p = spath(fname);
    wfile(p, text);
    setenv(envname, p, 1);
    spath_release(p);
}

/* E-P1-3/4/5、E-P2-1/2：firewall 端口收集、方向/来源、vsftpd。 */
static void test_firewall(void)
{
    const struct check_item *fw = find_item("firewall");
    const struct check_item *rules = find_item("firewall_rules");
    CHECK(fw != NULL && rules != NULL);
    if (!fw || !rules) return;

    /* 多 Port 累积 + Port= 形态 + ListenAddress 端口 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh\n");
    vwfile("/etc/os-release", "ID=debian\n");
    vwfile("/etc/ssh/sshd_config",
           "Port 2222\nPort=22\nListenAddress 0.0.0.0:2200\n"
           "ListenAddress [::]:2201\nPermitRootLogin no\n");
    char *log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && strstr(log, "ufw allow 2222/tcp"));
    CHECK(log && strstr(log, "ufw allow 22/tcp"));
    CHECK(log && strstr(log, "ufw allow 2200/tcp"));
    CHECK(log && strstr(log, "ufw allow 2201/tcp"));
    free(log);

    /* 无 Include 时 dropin 不读；有 Include 时按展开收集 */
    vwfile("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin no\n");
    vwfile("/etc/ssh/sshd_config.d/50-cloud.conf", "Port 2222\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && strstr(log, "ufw allow 22/tcp"));
    CHECK(log && !strstr(log, "ufw allow 2222/tcp"));
    free(log);
    vwfile("/etc/ssh/sshd_config",
           "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPermitRootLogin no\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && strstr(log, "ufw allow 2222/tcp"));
    CHECK(log && strstr(log, "ufw allow 22/tcp"));
    free(log);
    /* 非标准 Include 路径 + Match 内 Port 不计 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh\n");
    vwfile("/etc/os-release", "ID=debian\n");
    vwfile("/etc/ssh/sshd_config",
           "Include /etc/ssh/extra.conf\nPermitRootLogin no\n"
           "Match User alice\nPort 9999\n");
    vwfile("/etc/ssh/extra.conf", "Port 2022\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && strstr(log, "ufw allow 2022/tcp"));
    CHECK(log && !strstr(log, "9999"));
    free(log);

    /* vsftpd listen_port + 被动段钉配置（Mint） */
    reset_env();
    set_cfg("[scenario]\nrequired_services = vsftpd ssh\n");
    vwfile("/etc/os-release", "ID=linuxmint\n");
    vwfile("/etc/linuxmint/info", "RELEASE=21.2\n");
    vwfile("/etc/vsftpd.conf", "listen=YES\nlisten_port=2121\nanonymous_enable=NO\n");
    vwfile("/etc/ssh/sshd_config", "Port 2222\nPermitRootLogin no\n");
    vwfile("/etc/default/ufw", "IPV6=no\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && strstr(log, "ufw allow 2121/tcp"));
    CHECK(log && !strstr(log, "ufw allow 21/tcp"));
    CHECK(log && strstr(log, "ufw allow 40000:50000/tcp"));
    CHECK(log && strstr(log, "pasv_min_port=40000"));
    CHECK(log && strstr(log, "pasv_max_port=50000"));
    /* E-P1-8：IPV6=yes 须在 enable 之前写（或 enable 后 reload） */
    if (log) {
        char *v6 = strstr(log, "IPV6=yes");
        char *en = strstr(log, "--force enable");
        char *rl = strstr(log, "ufw reload");
        CHECK(v6 && en && (v6 < en || (rl && rl > en)));
    }
    free(log);
    /* 真 fix 后 vsftpd.conf 被钉被动段，复扫口径一致 */
    CHECK(real_fix(rules) == 0);
    char *c = vread("/etc/vsftpd.conf");
    CHECK(c && strstr(c, "pasv_min_port=40000"));
    CHECK(c && strstr(c, "pasv_max_port=50000"));
    CHECK(c && strstr(c, "listen_port=2121"));
    free(c);

    /* 只配 pasv_min：补 max 并放行整段，不放行单端口 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = vsftpd ssh\n");
    vwfile("/etc/os-release", "ID=linuxmint\n");
    vwfile("/etc/linuxmint/info", "RELEASE=21.2\n");
    vwfile("/etc/vsftpd.conf", "listen=YES\npasv_min_port=30000\n");
    vwfile("/etc/ssh/sshd_config", "Port 22\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && strstr(log, "ufw allow 30000:50000/tcp"));
    CHECK(log && strstr(log, "pasv_max_port=50000"));
    free(log);

    /* E-P2-2：Debian 残留 vsftpd.conf 不开 10001 端口 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh\n");
    vwfile("/etc/os-release", "ID=debian\n");
    vwfile("/etc/vsftpd.conf", "listen=YES\n");
    vwfile("/etc/ssh/sshd_config", "Port 22\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && !strstr(log, "40000:50000"));
    CHECK(log && !strstr(log, "ufw allow 21/tcp"));
    free(log);

    /* deep23：scenario 覆盖 EV，EV 服务端口不再放行 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services = apache2 vsftpd\n");
    vwfile("/etc/os-release", "ID=debian\n");
    vwfile("/etc/vsftpd.conf", "listen=YES\nlisten_port=2121\n");
    vwfile("/etc/ssh/sshd_config", "Port 22\n");
    log = NULL;
    CHECK(dry_fix_log(fw, &log) == 0);
    CHECK(log && !strstr(log, "ufw allow 80/tcp"));   /* EV apache2 已覆盖 */
    CHECK(log && !strstr(log, "ufw allow 2121/tcp")); /* EV vsftpd 已覆盖 */
    free(log);
    log = NULL;
    CHECK(dry_fix_log(rules, &log) == 0);
    CHECK(log && !strstr(log, "80/tcp"));
    free(log);

    /* E-P1-5：ALLOW OUT 不算已放行；来源受限 WARN 且 fix 补 Anywhere */
    reset_env();
    set_cfg("[scenario]\nrequired_services = vsftpd ssh\n");
    vwfile("/etc/os-release", "ID=linuxmint\n");
    vwfile("/etc/linuxmint/info", "RELEASE=21.2\n");
    vwfile("/etc/vsftpd.conf", "listen=YES\npasv_min_port=40000\npasv_max_port=50000\n");
    vwfile("/etc/ssh/sshd_config", "Port 2222\n");
    set_state_env("CCS_FAKE_UFW_STATE", "ufwstate.txt",
                  "Status: active\n"
                  "Default: deny (incoming), allow (outgoing), deny (routed)\n"
                  "2222/tcp                   ALLOW OUT   Anywhere\n"
                  "21/tcp                     ALLOW OUT   Anywhere\n"
                  "40000:50000/tcp            ALLOW OUT   Anywhere\n");
    CHECK(scan_has_fail(rules));
    CHECK(scan_has_status(rules, F_FAIL, "2222/tcp"));
    log = NULL;
    CHECK(dry_fix_log(rules, &log) == 0);
    CHECK(log && strstr(log, "2222/tcp"));
    free(log);
    set_state_env("CCS_FAKE_UFW_STATE", "ufwstate.txt",
                  "Status: active\n"
                  "2222/tcp                   ALLOW IN    192.168.1.0/24\n"
                  "21/tcp                     ALLOW IN    Anywhere\n"
                  "40000:50000/tcp            ALLOW IN    Anywhere\n");
    CHECK(scan_has_status(rules, F_WARN, "2222/tcp"));
    CHECK(!scan_has_status(rules, F_PASS, "关键服务端口已放行：allow 2222/tcp"));
    set_state_env("CCS_FAKE_UFW_STATE", "ufwstate.txt",
                  "Status: active\n"
                  "2222/tcp                   ALLOW IN    Anywhere\n"
                  "2222/tcp (v6)              ALLOW IN    Anywhere (v6)\n"
                  "21/tcp                     ALLOW IN    Anywhere\n"
                  "21/tcp (v6)                ALLOW IN    Anywhere (v6)\n"
                  "40000:50000/tcp            ALLOW IN    Anywhere\n"
                  "40000:50000/tcp (v6)       ALLOW IN    Anywhere (v6)\n");
    CHECK(!scan_has_fail(rules));
    unsetenv("CCS_FAKE_UFW_STATE");
}

/* E-P1-6 + 建议16 + E-P2-1：required masked unmask、文案、并集。 */
static void test_required(void)
{
    const struct check_item *it = find_item("required_services");
    const struct check_item *deny = find_item("services_deny");
    const struct check_item *strict = find_item("services_strict");
    CHECK(it != NULL && deny != NULL && strict != NULL);
    if (!it || !deny || !strict) return;
    reset_env();
    set_cfg("[scenario]\nrequired_services = vsftpd ssh\n");
    vwfile("/lib/systemd/system/vsftpd.service", "[Unit]\nDescription=FTP\n");
    vwfile("/lib/systemd/system/ssh.service", "[Unit]\nDescription=SSH\n");
    set_state_env("CCS_FAKE_SYSTEMCTL_STATE", "sysstate.txt",
                  "vsftpd.service masked inactive\n"
                  "ssh.service enabled active\n");
    CHECK(scan_has_status(it, F_FAIL, "masked"));
    CHECK(!scan_has_status(it, F_FAIL, "已启用但未运行"));
    char *log = NULL;
    CHECK(dry_fix_log(it, &log) == 0);
    CHECK(log && strstr(log, "unmask"));
    if (log) {
        char *un = strstr(log, "unmask");
        char *en = strstr(log, "启用服务 vsftpd");
        CHECK(un && en && un < en);
    }
    free(log);

    /* disabled 文案不矛盾 */
    set_state_env("CCS_FAKE_SYSTEMCTL_STATE", "sysstate.txt",
                  "vsftpd.service disabled inactive\n"
                  "ssh.service enabled active\n");
    CHECK(scan_has_status(it, F_FAIL, "未启用"));
    CHECK(!scan_has_status(it, F_FAIL, "已启用但未运行"));

    /* deep23 真机 P0：scenario 覆盖 EV，不取并集——EV 的
     * vsftpd 不再被正向验证（旧并集把 baked 预声明叠进
     * 当轮基线，TR2 装 gdm3 锁死）。 */
    reset_env();
    set_cfg("[scenario]\nrequired_services = ssh\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services = vsftpd\n");
    vwfile("/lib/systemd/system/vsftpd.service", "[Unit]\nDescription=FTP\n");
    vwfile("/lib/systemd/system/ssh.service", "[Unit]\nDescription=SSH\n");
    set_state_env("CCS_FAKE_SYSTEMCTL_STATE", "sysstate.txt",
                  "vsftpd.service disabled inactive\n"
                  "ssh.service enabled active\n");
    CHECK(!scan_has_status(it, F_FAIL, "vsftpd"));
    CHECK(scan_has_status(it, F_PASS, "ssh"));

    /* deep23：scenario 已声明时 EV 服务不再受 required 保护，
     * services_deny 可停用 EV 的 deep23svc；scenario 的 ssh
     * 仍受保护。strict 同口径。 */
    reset_env();
    set_cfg("[core]\nservice_allowlist_mode = true\n"
            "[scenario]\nrequired_services = ssh\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services = deep23svc\n"
            "[linux.services]\ndeny_services = deep23svc telnet\n");
    vwfile("/etc/os-release", "ID=debian\n");
    set_state_env("CCS_FAKE_SYSTEMCTL_STATE", "sysstate.txt",
                  "deep23svc.service enabled active\n"
                  "telnet.service disabled inactive\n"
                  "telnet.socket disabled inactive\n"
                  "telnet.timer disabled inactive\n"
                  "telnet.path disabled inactive\n");
    set_state_env("CCS_FAKE_SYSTEMCTL_ENABLED", "sysenabled.txt",
                  "deep23svc.service enabled\nssh.service enabled\n");
    /* deny 状态查询走 systemctl 桩形态限制，只断言 strict
     * （enabled 清单）与 required 保护面同口径 */
    (void)deny;
    CHECK(scan_has_status(strict, F_FAIL, "deep23svc"));
    log = NULL;
    dry_fix_log(strict, &log);
    CHECK(log && strstr(log, "deep23svc"));
    free(log);
    unsetenv("CCS_FAKE_SYSTEMCTL_STATE");
    unsetenv("CCS_FAKE_SYSTEMCTL_ENABLED");
}

/* E-P1-7 + E-P2-4 + 建议17：sshd cp scope 与生效源收敛。 */
static void test_sshd(void)
{
    const struct check_item *sshd = find_item("sshd");
    CHECK(sshd != NULL);
    if (!sshd) return;

    /* cp-mint warn-only：AKF/弱算法只 WARN，fix 不注释、不 reload 队列 */
    reset_env();
    set_cfg("[profile.effective]\nchecks.sshd.expected_values.scope = warn-only\n");
    vwfile("/etc/ssh/sshd_config",
           "PermitRootLogin yes\n"
           "AuthorizedKeysFile /etc/ssh/keys/%u\n"
           "Ciphers aes128-ctr,3des-cbc\n");
    CHECK(!scan_has_fail(sshd));
    CHECK(scan_has_status(sshd, F_WARN, "AuthorizedKeysFile"));
    CHECK(scan_has_status(sshd, F_WARN, "弱算法"));
    /* 建议17：warn-only 不得同屏 PASS「符合 cp 基线」与 WARN 矛盾 */
    CHECK(!scan_has_status(sshd, F_PASS, "符合 cp 基线"));
    char *log = NULL;
    int rc = dry_fix_log(sshd, &log);
    CHECK(rc == 2);
    CHECK(log && !strstr(log, "AuthorizedKeysFile"));
    CHECK(log && !strstr(log, "Ciphers"));
    free(log);
    CHECK(real_fix(sshd) == 2);
    char *c = vread("/etc/ssh/sshd_config");
    CHECK(c && strstr(c, "AuthorizedKeysFile /etc/ssh/keys/%u"));
    CHECK(c && strstr(c, "3des-cbc"));
    free(c);

    /* cp-debian permitrootlogin-only：AKF/弱算法同样降 WARN 不写；
     * AKC 任意发钥保留 FAIL 并明示（fix 注释） */
    reset_env();
    set_cfg("[profile.effective]\nchecks.sshd.expected_values.scope = permitrootlogin-only\n");
    vwfile("/etc/ssh/sshd_config",
           "PermitRootLogin no\n"
           "AuthorizedKeysFile /etc/ssh/keys/%u\n"
           "Ciphers aes128-ctr,3des-cbc\n");
    CHECK(!scan_has_fail(sshd));
    CHECK(scan_has_status(sshd, F_WARN, "AuthorizedKeysFile"));
    vwfile("/etc/ssh/sshd_config",
           "PermitRootLogin no\n"
           "AuthorizedKeysCommand /tmp/akc.sh\n");
    CHECK(scan_has_status(sshd, F_FAIL, "AuthorizedKeysCommand"));

    /* 非 cp：AKF/弱算法仍 FAIL 且 fix 注释（只注释弱算法行，
     * 同行强算法保留则改写去弱 token） */
    reset_env();
    vwfile("/etc/ssh/sshd_config",
           "PermitRootLogin no\nPasswordAuthentication no\n"
           "KbdInteractiveAuthentication no\nPermitEmptyPasswords no\n"
           "X11Forwarding no\nMaxAuthTries 4\nClientAliveInterval 300\n"
           "ClientAliveCountMax 2\nAllowTcpForwarding no\n"
           "HostbasedAuthentication no\nIgnoreRhosts yes\nLoginGraceTime 60\n"
           "PermitUserEnvironment no\nAllowAgentForwarding no\nUsePAM yes\n"
           "UseDNS no\nPermitTunnel no\nGatewayPorts no\nPrintMotd no\n"
           "StrictModes yes\nGSSAPIAuthentication no\nKerberosAuthentication no\n"
           "LogLevel INFO\nMaxStartups 10:30:60\nTCPKeepAlive no\n"
           "MaxSessions 10\nBanner /etc/issue.net\n"
           "AuthorizedKeysFile /etc/ssh/keys/%u\n"
           "Ciphers aes128-ctr,3des-cbc\n");
    vwfile("/etc/issue.net", "Authorized access only.\n");
    CHECK(scan_has_status(sshd, F_FAIL, "AuthorizedKeysFile"));
    CHECK(scan_has_status(sshd, F_FAIL, "弱算法"));
    CHECK(real_fix(sshd) == 0);
    c = vread("/etc/ssh/sshd_config");
    CHECK(c && strstr(c, "#AuthorizedKeysFile"));
    CHECK(c && !strstr(c, "3des-cbc"));
    /* deep14 F：Ciphers 收敛到 CIS 强算法清单（aes128-ctr 不在清单内） */
    CHECK(c && strstr(c, "chacha20-poly1305@openssh.com"));
    CHECK(c && strstr(c, "DisableForwarding yes"));
    free(c);

    /* E-P2-4：00-aaa.conf 抢先 + Include 在文件尾，sshd fix 单独收敛 */
    reset_env();
    set_cfg("[profile.effective]\nchecks.sshd.expected_values.scope = permitrootlogin-only\n");
    vwfile("/etc/ssh/sshd_config",
           "PermitRootLogin yes\nInclude /etc/ssh/sshd_config.d/*.conf\n");
    vwfile("/etc/ssh/sshd_config.d/00-aaa.conf", "PermitRootLogin yes\n");
    CHECK(scan_has_status(sshd, F_FAIL, "PermitRootLogin"));
    CHECK(real_fix(sshd) == 0);
    CHECK(!scan_has_fail(sshd));
    c = vread("/etc/ssh/sshd_config");
    CHECK(c && strstr(c, "PermitRootLogin no"));
    free(c);

    reset_env();
    set_cfg("[profile.effective]\nchecks.sshd.expected_values.scope = permitrootlogin-only\n");
    vwfile("/etc/ssh/sshd_config",
           "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n");
    vwfile("/etc/ssh/sshd_config.d/00-aaa.conf", "PermitRootLogin=yes\n");
    CHECK(scan_has_status(sshd, F_FAIL, "PermitRootLogin"));
    CHECK(real_fix(sshd) == 0);
    CHECK(!scan_has_fail(sshd));
    c = vread("/etc/ssh/sshd_config.d/00-aaa.conf");
    CHECK(c && strstr(c, "PermitRootLogin no"));
    free(c);

    /* 无 Include 时 dropin 的 PermitRootLogin 不生效，scan 不误报 */
    reset_env();
    set_cfg("[profile.effective]\nchecks.sshd.expected_values.scope = permitrootlogin-only\n");
    vwfile("/etc/ssh/sshd_config", "PermitRootLogin no\n");
    vwfile("/etc/ssh/sshd_config.d/00-aaa.conf", "PermitRootLogin yes\n");
    CHECK(!scan_has_fail(sshd));
}

/* E-P2-3：minlen 跨模块 max 语义 + fix 锚点回落。 */
static void test_minlen(void)
{
    const struct check_item *pp = find_item("passwd_policy");
    const struct check_item *pq = find_item("pwquality_config");
    CHECK(pp != NULL && pq != NULL);
    if (!pp || !pq) return;
    reset_env();
    set_cfg("[profile.effective]\n"
            "checks.passwd_policy.expected_values.minlen = 12\n"
            "checks.pwquality_config.expected_values.minlen = 12\n"
            "checks.pwquality_config.expected_values.credit_severity = warn\n");
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/shadow", "root:*:19000:0:99999:7:::\n");
    vwfile("/etc/os-release", "ID=debian\n");
    /* pwquality=12 + unix=8：生效 max=12，不得假 FAIL */
    vwfile("/etc/security/pwquality.conf", "minlen = 12\n");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=12\n"
           "password [success=1 default=ignore] pam_unix.so obscure minlen=8\n");
    CHECK(scan_has_status(pp, F_PASS, "minlen=12"));
    CHECK(!scan_has_status(pp, F_FAIL, "minlen=8"));
    /* conf=12 但 pwquality token=8 覆盖 conf，unix 无 token：生效 8 */
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3 minlen=8\n"
           "password [success=1 default=ignore] pam_unix.so obscure\n");
    CHECK(scan_has_status(pp, F_FAIL, "minlen=8"));
    /* 无 pwquality 行、unix=8、conf=12：conf 无模块消费，生效 8；
     * fix 锚点须回落 unix 行并收敛 */
    vwfile("/etc/pam.d/common-password",
           "password [success=1 default=ignore] pam_unix.so obscure minlen=8\n");
    CHECK(scan_has_status(pp, F_FAIL, "minlen=8"));
    CHECK(real_fix(pp) == 0);
    char *c = vread("/etc/pam.d/common-password");
    CHECK(c && strstr(c, "minlen=12"));
    free(c);
    CHECK(scan_has_status(pp, F_PASS, "minlen=12"));
}

/* E-P1-9/E-P2-6/E-P2-7 + 建议15：Windows 保守处理（纯判定）。 */
static void test_windows(void)
{
    /* 其他管理员密码过期/锁定/未知、当前用户即 RID500：不自动禁 */
    CHECK(win_admin_disable_safe(
        "Administrator|True|S-1-5-21-1-500|ok\n"
        "alice|True|S-1-5-21-1-1001|ok\n", "Administrator") == 1);
    CHECK(win_admin_disable_safe(
        "Administrator|True|S-1-5-21-1-500|ok\n"
        "alice|True|S-1-5-21-1-1001|expired\n", "Administrator") == 0);
    CHECK(win_admin_disable_safe(
        "Administrator|True|S-1-5-21-1-500|ok\n"
        "alice|True|S-1-5-21-1-1001|locked\n", "Administrator") == 0);
    CHECK(win_admin_disable_safe(
        "Administrator|True|S-1-5-21-1-500|ok\n"
        "alice|True|S-1-5-21-1-1001|unknown\n", "Administrator") == 0);
    CHECK(win_admin_disable_safe(
        "@current|S-1-5-21-1-500\n"
        "Administrator|True|S-1-5-21-1-500|ok\n"
        "alice|True|S-1-5-21-1-1001|ok\n", "Administrator") == 0);
    CHECK(win_admin_disable_safe(
        "@current|S-1-5-21-1-1001\n"
        "Administrator|True|S-1-5-21-1-500|ok\n"
        "alice|True|S-1-5-21-1-1001|ok\n", "Administrator") == 1);
    /* 旧三字段格式兼容（无 pwstate 视为 ok） */
    CHECK(win_admin_disable_safe(
        "Administrator|True|S-1-5-21-1-500\n"
        "alice|True|S-1-5-21-1-1001\n", "Administrator") == 1);

    /* secedit fix 脚本：非预建 cfg、退出码检查、导入后复核 */
    const char *fix = win_password_complexity_fix_script();
    CHECK(fix && strstr(fix, "PasswordComplexity = 1"));
    CHECK(fix && !strstr(fix, "GetTempFileName"));
    CHECK(fix && strstr(fix, "LASTEXITCODE"));
    CHECK(fix && strstr(fix, "/export")); /* 导入后复核导出 */

    /* feature Pending 判定：需重启明示，不反向操作 */
    CHECK(win_a_feature_state("EnablePending") == 2);
    CHECK(win_a_feature_state("DisablePending") == 3);
    CHECK(win_a_feature_pending_verdict(2, 1) == 2); /* 禁用表+EnablePending: FAIL需重启 */
    CHECK(win_a_feature_pending_verdict(3, 1) == 1); /* 禁用表+DisablePending: WARN需重启 */
    CHECK(win_a_feature_pending_verdict(2, 0) == 1); /* 必需+EnablePending: WARN需重启 */
    CHECK(win_a_feature_pending_verdict(3, 0) == 2); /* 必需+DisablePending: FAIL需重启 */
    CHECK(win_a_feature_pending_verdict(1, 1) == 0); /* 非 Pending 不走此判定 */
    CHECK(win_a_feature_pending_verdict(0, 0) == 0);
}

void run_fix20261212o_e_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212o-e-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212o_e mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    install_stubs();
    test_pam_p0();
    test_pam_controls_order();
    test_firewall();
    test_required();
    test_sshd();
    test_minlen();
    test_windows();
    remove_stubs();
    unsetenv("CCS_AUDIT_ROOT");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
}
#else
void run_fix20261212o_e_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212o_e (Linux-only)\n");
}
#endif
