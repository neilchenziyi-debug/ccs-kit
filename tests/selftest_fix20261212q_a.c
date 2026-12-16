/* selftest_fix20261212q_a.c — deep13 分片 A（账户/scenario 驱动）回归组。
 * 背景：Debian 真机 fix 后 47/100、Mint 61/100，账户项全漏——
 * [scenario] authorized_users/admins 只被 scenario_baseline 汇总，
 * users/admins/group_members 只读 [linux.accounts] expected_*，
 * 且删除门 remove_unexpected_*+destructive 在 baked 形态
 * （destructive 钉死 false）永远打不开。本组断言：
 *  - scenario 声明（--scenario 文件 / [scenario] 段）驱动
 *    users 删未授权、admins 摘非管理员、group_members 建组加成员；
 *  - 无声明绝不盲删（scan WARN、fix 无动作）；
 *  - 模板层来源声明不触发删除（敌对变体）；
 *  - 操作用户不在清单/声明管理员无一存在时防锁死拒绝；
 *  - weak_password_users 手动清单、root 空密码锁定指引；
 *  - cfg_load_scenario_file 段限制与回滚、--scenario 选项处置表。
 * 夹具全在 mkdtemp fake-root 内，fix 一律 dry-run 断言排队。 */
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
#include "../src/core/schema.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"

extern int ccs_cli_validate_options(const char *cmd, unsigned seen);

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
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261212q_a_selftest_failures(void) { return g_fail; }
int fix20261212q_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_q_a: cannot write %s\n", path); exit(1); }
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
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_q_a: cfg_load failed\n"); exit(1); }
    spath_release(p);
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
static int count_occ(const char *hay, const char *needle)
{
    int c = 0;
    if (!hay) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) c++;
    return c;
}
/* dry-run fix，返回日志文本（调用方 free）与 fix 返回码。 */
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

static void reset_case(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    cfg_reset();
    char *outdir = spath("out");
    mkdir_p(outdir, 0755);
    char *cfg = str_fmt(
        "[core]\ndestructive = false\nquarantine_enabled = true\noutput_dir = %s\n"
        "[linux.accounts]\nexpected_users =\nexpected_admins =\n"
        "required_group_members =\nrequired_groups =\nknown_passwords =\n"
        "remove_unexpected_users = false\nremove_unexpected_admins = false\n"
        "force_password_reset_users =\nrequire_root_locked = true\n"
        "[linux.password]\nweak_password_mode =\n", outdir);
    set_cfg(cfg);
    free(cfg);
    spath_release(outdir);
    vwfile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 7\n");
    vwfile("/etc/security/pwquality.conf", "minlen = 14\n");
}

static void debian_fixture(void)
{
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "dtargaryen:x:1000:1000:D:/home/dtargaryen:/bin/bash\n"
           "bselmy:x:1001:1001:B:/home/bselmy:/bin/bash\n"
           "jlannister:x:1002:1002:J:/home/jlannister:/bin/bash\n"
           "rbaratheon:x:1003:1003:R:/home/rbaratheon:/bin/bash\n"
           "athorne:x:1004:1004:A:/home/athorne:/bin/bash\n"
           "pbaelish:x:1005:1005:P:/home/pbaelish:/bin/bash\n"
           "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:dtargaryen,rbaratheon,jlannister\n"
           "queensguard:x:2000:\ndtargaryen:x:1000:\nbselmy:x:1001:\n"
           "jlannister:x:1002:\nrbaratheon:x:1003:\nathorne:x:1004:\npbaelish:x:1005:\n");
    vwfile("/etc/shadow",
           "root:*:19000:0:99999:7:::\n"
           "dtargaryen:$6$aa$hash:19000:0:99999:7:::\n"
           "bselmy:$6$bb$hash:19000:0:99999:7:::\n"
           "jlannister:$6$cc$hash:19000:0:99999:7:::\n"
           "rbaratheon:$6$dd$hash:19000:0:99999:7:::\n"
           "athorne:$6$ee$hash:19000:0:99999:7:::\n"
           "pbaelish:$6$ff$hash:19000:0:99999:7:::\n");
}

static void test_debian_scenario_driven(void)
{
    reset_case();
    debian_fixture();
    /* baked 形态：destructive=false、remove_*=false，只有 scenario 声明 */
    set_cfg("[scenario]\n"
            "authorized_users = dtargaryen bselmy jlannister rbaratheon\n"
            "admins = dtargaryen rbaratheon\n"
            "required_group_members = bselmy:queensguard\n"
            "weak_password_users = rbaratheon\n");
    const struct check_item *users = find_item("users");
    const struct check_item *admins = find_item("admins");
    const struct check_item *gm = find_item("group_members");
    const struct check_item *pp = find_item("passwd_policy");
    const struct check_item *sb = find_item("scenario_baseline");
    CHECK(users && admins && gm && pp && sb);
    CHECK(scan_has_status(users, F_FAIL, "基线外普通用户：athorne"));
    CHECK(scan_has_status(users, F_FAIL, "基线外普通用户：pbaelish"));
    CHECK(!scan_has_status(users, F_FAIL, "基线外普通用户：jlannister"));
    CHECK(!scan_has_status(users, F_FAIL, "基线外普通用户：rbaratheon"));
    int rc = -1;
    char *log = dry_fix_log(users, &rc);
    CHECK(rc == 0);
    CHECK(strstr(log, "userdel") && strstr(log, "athorne"));
    CHECK(strstr(log, "pbaelish"));
    CHECK(!strstr(log, "jlannister"));
    CHECK(!strstr(log, "dtargaryen"));
    free(log);
    CHECK(scan_has_status(admins, F_FAIL, "jlannister"));
    log = dry_fix_log(admins, &rc);
    CHECK(rc == 0);
    CHECK(strstr(log, "gpasswd") && strstr(log, "jlannister"));
    CHECK(count_occ(log, "gpasswd") == 1);
    free(log);
    CHECK(scan_has_status(gm, F_FAIL, "bselmy 应属于 queensguard"));
    log = dry_fix_log(gm, &rc);
    CHECK(rc == 0);
    CHECK(strstr(log, "usermod") && strstr(log, "queensguard") && strstr(log, "bselmy"));
    CHECK(!strstr(log, "groupadd")); /* 组已存在不重建 */
    free(log);
    CHECK(scan_has_status(pp, F_MANUAL, "人工处理：弱密码用户 rbaratheon"));
    CHECK(!scan_has_status(pp, F_FAIL, "弱密码")); /* deep28 A-P1-3 */
    log = dry_fix_log(pp, &rc);
    CHECK(!strstr(log, "chpasswd")); /* 默认不自动写口令 */
    free(log);
    CHECK(scan_has_status(sb, F_MANUAL, "MANUAL 清单：弱密码用户 rbaratheon"));
    CHECK(scan_has_status(sb, F_PASS, "已声明：required_group_members（1 项）"));
}

static void test_mint_scenario_driven(void)
{
    reset_case();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "beckett:x:1000:1000:B:/home/beckett:/bin/bash\n"
           "wells:x:1001:1001:W:/home/wells:/bin/bash\n"
           "briar:x:1002:1002:B:/home/briar:/bin/bash\n"
           "tessa:x:1003:1003:T:/home/tessa:/bin/bash\n"
           "gideon:x:1004:1004:G:/home/gideon:/bin/bash\n"
           "elsie:x:1005:1005:E:/home/elsie:/bin/bash\n"
           "delaney:x:1006:1006:D:/home/delaney:/bin/bash\n"
           "jonas:x:1007:1007:J:/home/jonas:/bin/bash\n"
           "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:beckett,wells\nbeckett:x:1000:\nwells:x:1001:\n"
           "briar:x:1002:\ntessa:x:1003:\ngideon:x:1004:\nelsie:x:1005:\n"
           "delaney:x:1006:\njonas:x:1007:\n");
    vwfile("/etc/shadow",
           "root::19000:0:99999:7:::\n"
           "beckett:$6$aa$hash:19000:0:99999:7:::\n"
           "wells:$6$bb$hash:19000:0:99999:7:::\n"
           "briar:$6$cc$hash:19000:0:99999:7:::\n");
    set_cfg("[scenario]\n"
            "authorized_users = beckett wells briar tessa gideon elsie delaney\n"
            "admins = beckett\n"
            "required_groups = marketing\n"
            "required_group_members = tessa:marketing gideon:marketing elsie:marketing delaney:marketing\n");
    const struct check_item *users = find_item("users");
    const struct check_item *admins = find_item("admins");
    const struct check_item *gm = find_item("group_members");
    const struct check_item *rl = find_item("root_lock");
    const struct check_item *ep = find_item("empty_password_fields");
    CHECK(users && admins && gm && rl && ep);
    CHECK(scan_has_status(users, F_FAIL, "基线外普通用户：jonas"));
    int rc = -1;
    char *log = dry_fix_log(users, &rc);
    CHECK(rc == 0 && strstr(log, "userdel") && strstr(log, "jonas"));
    CHECK(!strstr(log, "wells"));
    free(log);
    CHECK(scan_has_status(admins, F_FAIL, "wells"));
    log = dry_fix_log(admins, &rc);
    CHECK(rc == 0 && strstr(log, "gpasswd") && strstr(log, "wells"));
    free(log);
    CHECK(scan_has_status(gm, F_FAIL, "关键组 marketing 不存在"));
    log = dry_fix_log(gm, &rc);
    CHECK(rc == 0);
    CHECK(count_occ(log, "groupadd") == 1); /* 四成员只建一次组 */
    CHECK(strstr(log, "tessa") && strstr(log, "gideon") &&
          strstr(log, "elsie") && strstr(log, "delaney"));
    free(log);
    CHECK(scan_has_status(rl, F_FAIL, "root 密码为空"));
    CHECK(scan_has_status(rl, F_FAIL, "sudo passwd -l root"));
    log = dry_fix_log(rl, &rc);
    CHECK(rc == 0 && strstr(log, "passwd") && strstr(log, "-l"));
    free(log);
    CHECK(scan_has_status(ep, F_FAIL, "空口令账户：root"));
    CHECK(scan_has_status(ep, F_FAIL, "sudo passwd -l root"));
}

static void test_no_declaration_no_blind_delete(void)
{
    reset_case();
    debian_fixture();
    const struct check_item *users = find_item("users");
    const struct check_item *admins = find_item("admins");
    const struct check_item *gm = find_item("group_members");
    CHECK(scan_has_status(users, F_WARN, "未授权用户无法判定"));
    CHECK(!scan_has_status(users, F_FAIL, "基线外普通用户"));
    int rc = -1;
    char *log = dry_fix_log(users, &rc);
    CHECK(rc == 2);
    CHECK(!strstr(log, "userdel"));
    free(log);
    CHECK(scan_has_status(admins, F_WARN, "非管理员无法判定"));
    log = dry_fix_log(admins, &rc);
    CHECK(!strstr(log, "gpasswd"));
    free(log);
    CHECK(scan_has_status(gm, F_WARN, "组任务无法判定"));
}

static void test_template_source_not_trusted(void)
{
    reset_case();
    debian_fixture();
    /* 敌对变体：模板层夹带 scenario 声明——scan 可见基线，但删除门不开 */
    cfg_set_sourced("scenario", "authorized_users",
                    "dtargaryen bselmy jlannister rbaratheon",
                    CFG_SRC_BUILTIN_TEMPLATE);
    cfg_set_sourced("scenario", "admins", "dtargaryen rbaratheon",
                    CFG_SRC_CWD_TEMPLATE);
    CHECK(!ccs_scenario_declared_trusted("authorized_users"));
    CHECK(!ccs_scenario_declared_trusted("admins"));
    const struct check_item *users = find_item("users");
    const struct check_item *admins = find_item("admins");
    int rc = -1;
    char *log = dry_fix_log(users, &rc);
    CHECK(!strstr(log, "userdel"));
    free(log);
    log = dry_fix_log(admins, &rc);
    CHECK(!strstr(log, "gpasswd"));
    free(log);
}

static void test_operator_protection(void)
{
    reset_case();
    debian_fixture();
    set_cfg("[scenario]\n"
            "authorized_users = dtargaryen bselmy jlannister rbaratheon\n"
            "admins = dtargaryen rbaratheon\n");
    const struct check_item *users = find_item("users");
    const struct check_item *admins = find_item("admins");
    /* 操作用户不在清单：整批拒绝删除 */
    setenv("SUDO_USER", "athorne", 1);
    CHECK(scan_has_status(users, F_WARN, "当前操作用户 athorne 不在授权清单"));
    int rc = -1;
    char *log = dry_fix_log(users, &rc);
    CHECK(rc == 2);
    CHECK(!strstr(log, "userdel"));
    CHECK(ccs_fix_skip_reason() &&
          strstr(ccs_fix_skip_reason(), "拒绝删除任何用户"));
    free(log);
    /* 操作用户是基线外管理员：摘别人、不摘本人 */
    set_cfg("[scenario]\nadmins = rbaratheon\n");
    setenv("SUDO_USER", "dtargaryen", 1);
    log = dry_fix_log(admins, &rc);
    CHECK(strstr(log, "jlannister"));
    CHECK(count_occ(log, "gpasswd") == 1);
    free(log);
    unsetenv("SUDO_USER");
    /* 声明管理员无一存在：拒绝摘除（防 sudo 为空） */
    set_cfg("[scenario]\nadmins = ghostadmin\n");
    log = dry_fix_log(admins, &rc);
    CHECK(!strstr(log, "gpasswd"));
    CHECK(ccs_fix_skip_reason() &&
          strstr(ccs_fix_skip_reason(), "拒绝摘除现有管理员"));
    free(log);
}

static void test_union_and_weak_edges(void)
{
    reset_case();
    debian_fixture();
    /* deep23 覆盖：scenario 声明覆盖 config expected_users，
     * config 里的 athorne 不再受保护（旧并集把上一轮名单
     * 叠进本轮）。 */
    set_cfg("[linux.accounts]\nexpected_users = athorne\n"
            "[scenario]\nauthorized_users = dtargaryen bselmy jlannister\n"
            "admins = rbaratheon\n");
    const struct check_item *users = find_item("users");
    CHECK(scan_has_status(users, F_FAIL, "基线外普通用户：athorne"));
    CHECK(scan_has_status(users, F_FAIL, "基线外普通用户：pbaelish"));
    /* 弱密码：锁定/root 永不进自动重置；正常声明用户 generate-unique 才重置 */
    reset_case();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "weakling:x:1000:1000:W:/home/weakling:/bin/bash\n"
           "lockeduser:x:1001:1001:L:/home/lockeduser:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:weakling\n");
    vwfile("/etc/shadow",
           "root:$6$aa$hash:19000:0:99999:7:::\n"
           "weakling:$6$bb$hash:19000:0:99999:7:::\n"
           "lockeduser:!$6$cc$hash:19000:0:99999:7:::\n");
    set_cfg("[scenario]\nweak_password_users = weakling lockeduser root ghostuser\n"
            "[linux.password]\nweak_password_mode = generate-unique\n");
    const struct check_item *pp = find_item("passwd_policy");
    CHECK(scan_has_status(pp, F_MANUAL, "人工处理：弱密码用户 weakling"));
    CHECK(scan_has_status(pp, F_WARN, "弱密码声明用户 lockeduser 口令已锁定"));
    CHECK(scan_has_status(pp, F_WARN, "弱密码声明用户 ghostuser 不存在"));
    int rc = -1;
    char *log = dry_fix_log(pp, &rc);
    CHECK(count_occ(log, "chpasswd") == 1); /* 只有 weakling */
    free(log);
}

static void test_scenario_file_and_cli(void)
{
    reset_case();
    char *good = spath("scenario.txt");
    wfile(good, "[scenario]\nauthorized_users = alice bob\nadmins = alice\n"
                "required_group_members = bob:devs\nrequired_groups = devs\n"
                "weak_password_users = bob\n");
    CHECK(cfg_load_scenario_file(good) == 0);
    CHECK(cfg_source_of("scenario", "authorized_users") == CFG_SRC_EXPLICIT);
    CHECK(ccs_scenario_declared_trusted("authorized_users"));
    spath_release(good);
    /* 夹带 [core] 拒绝且回滚（destructive 不被改） */
    char *bad = spath("scenario-bad.txt");
    wfile(bad, "[scenario]\nauthorized_users = alice\n[core]\ndestructive = true\n");
    CHECK(cfg_load_scenario_file(bad) != 0);
    CHECK(cfg_get_bool("core", "destructive", 0) == 0);
    spath_release(bad);
    /* 空文件拒绝 */
    char *empty = spath("scenario-empty.txt");
    wfile(empty, "# nothing\n");
    CHECK(cfg_load_scenario_file(empty) != 0);
    spath_release(empty);
    /* 新键 schema 不报未知/错误 */
    int nerr = -1, nent = 0;
    CHECK(schema_validate_runtime("q_a", &nerr, &nent) == 0 && nerr == 0);
    /* --scenario 处置表：OB_SCENARIO 为枚举第 26 位（main.c opt_bit） */
    unsigned seen = 1u << 26;
    CHECK(ccs_cli_validate_options("scan", seen) == 0);
    CHECK(ccs_cli_validate_options("fix", seen) == 0);
    CHECK(ccs_cli_validate_options("auto", seen) == 0);
    CHECK(ccs_cli_validate_options("show-config", seen) == 0);
    CHECK(ccs_cli_validate_options("__triage__", seen) == 0);
    CHECK(ccs_cli_validate_options("pack", seen) == 2);
    CHECK(ccs_cli_validate_options("list-checks", seen) == 2);
    CHECK(ccs_cli_validate_options("undo", seen) == 2);
}

void run_fix20261212q_a_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest-q-a-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_debian_scenario_driven();
    test_mint_scenario_driven();
    test_no_declaration_no_blind_delete();
    test_template_source_not_trusted();
    test_operator_protection();
    test_union_and_weak_edges();
    test_scenario_file_and_cli();
    printf("selftest_fix20261212q_a: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    rm_rf(g_sandbox);
}
#else
void run_fix20261212q_a_selftests(void) { g_skip = 1; }
#endif
