/* selftest_fix20251205b_term.c — 复审新发现 1（终端转义注入）回归自检
 * （审查报告 docs/review-v3-verify-2026-12-05.md §二 新发现 1）。
 *
 * 背景：sanitize_terminal() 原先只在 src/ui.c:51（ui_print_findings）
 * 一处调用；forensics timeline/find-media/startup、guesser、ops
 * ff/recent/who/user、report 文本报告全部裸打印攻击者可控数据
 * （文件名、utmp user/host、gecos/shell、命令输出）。复审动态实证：
 * 文件名含 ANSI 转义的文件经 forensics timeline 原样到达终端。
 *
 * 修复：src/util.c 新增统一出口 fprintf_term / vfprintf_term /
 * fputs_term（先格式化，再过 sanitize_terminal，最后写出），
 * forensics.c / guesser.c / ops.c / report.c 的全部 stdout（及报告
 * 文件）打印点改走该出口；ui.c 不动（mask_secrets → sanitize_terminal
 * 顺序与自有 ANSI 颜色码保持原样）。JSON 机读输出本就经
 * json_escape / fr_json_escape / gr_json_escape 转义（控制字符
 * <0x20 → \u00XX），本文件亦断言其不含原始 ESC 字节。
 *
 * 覆盖：
 *  - A 组：统一出口本身（CSI/OSC/DCS/裸 ESC/DEL/其他控制字符剥离，
 *    合法文本与 \n \t 保留，NULL 安全）。
 *  - B 组：forensics timeline / find-media / startup，夹具文件名与
 *    crontab 命令含 ANSI 转义；断言输出不含原始 ESC（0x1B）与任何
 *    其他控制字符，且可读片段仍在（不过度清洗）。
 *  - C 组：guesser recent_modified_file 候选（含转义的文件名）经
 *    文本打印路径输出，断言同 B 组。
 *  - D 组：ops ff / recent（stdout 经 dup2 捕获）与 ops user
 *    （Linux + root 时直接向 /etc/passwd 追加一行含转义 gecos 的
 *    临时用户，测后按原文写回还原；否则 SKIP）、ops who（无注入
 *    夹具，只能做无 ESC 烟雾断言，见注释）。useradd/usermod 写
 *    含 ESC 的 gecos 时会被 shadow-utils 拒绝（"failure while
 *    writing changes to /etc/passwd"，实测），故不用它们建夹具。
 *  - E 组：report 文本报告（脱敏后净化：password=*** 且无 ESC）与
 *    JSON（ESC 以 \u001b 形式转义，无原始字节）。
 *
 * 负向对照（手动，不在自检内）：把 src/ops.c ff_walk 的
 * fprintf_term(stdout, "%s\n", child) 临时改回 printf("%s\n", child)
 * 后重跑，D 组 ff 断言应变红；恢复后变绿。见汇报。
 *
 * 模式与 tests/selftest_m2_forensics.c、tests/selftest_m4_guesser.c
 * 一致：mkdtemp 沙箱 + CCS_AUDIT_ROOT 假根（进出保存/恢复环境变量），
 * 自有计数器；ops stdout 用 dup2 到 tmpfile 捕获。
 */
#include <pwd.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/forensics.h"
#include "../src/core/guesser.h"
#include "../src/ops.h"
#include "../src/report.h"
#include "../src/core/registry.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int fix20251205b_term_selftest_failures(void) { return g_fail; }
int fix20251205b_term_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20251205b_term: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void set_mtime(const char *path, int year, int mon, int day, int hour)
{
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = year - 1900;
    tmv.tm_mon = mon - 1;
    tmv.tm_mday = day;
    tmv.tm_hour = hour;
    tmv.tm_isdst = -1;
    time_t t = mktime(&tmv);
    struct utimbuf ub;
    ub.actime = t;
    ub.modtime = t;
    utime(path, &ub);
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 缓冲内是否含原始 ESC（0x1B）字节。 */
static int has_esc(const char *buf, size_t len)
{
    return buf && len > 0 && memchr(buf, 0x1b, len) != NULL;
}

/* 缓冲内是否含终端注入可用的控制字符（sanitize_terminal 应剥离的
 * 全部字符：除 '\n' '\t' 外的 <0x20 与 DEL；0x1B 包含在内）。 */
static int has_ctrl(const char *buf, size_t len)
{
    if (!buf) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7f) return 1;
    }
    return 0;
}

/* 把 FILE*（tmpfile）全文读成 NUL 结尾串；*len_out 置字节数。 */
static char *tmp_read(FILE *f, size_t *len_out)
{
    rewind(f);
    struct sbuf sb;
    sb_init(&sb);
    char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0) sb_addn(&sb, buf, r);
    if (len_out) *len_out = sb.len;
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}

static char *read_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *out = tmp_read(f, len_out);
    fclose(f);
    return out;
}

/* ---- forensics/guesser：out 为 tmpfile 的捕获 ---- */

typedef int (*fr_fn)(const struct forensics_opts *, FILE *);

static char *capture_fr(fr_fn fn, struct forensics_opts *o, int *rc_out, size_t *len_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20251205b_term: tmpfile failed\n"); exit(1); }
    int rc = fn(o, tmp);
    if (rc_out) *rc_out = rc;
    char *out = tmp_read(tmp, len_out);
    fclose(tmp);
    return out;
}

static char *capture_guesser(int argc, char **argv, int *rc_out, size_t *len_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20251205b_term: tmpfile failed\n"); exit(1); }
    int rc = guesser_cmd(argc, argv, tmp);
    if (rc_out) *rc_out = rc;
    char *out = tmp_read(tmp, len_out);
    fclose(tmp);
    return out;
}

/* ---- ops：printf 直打 stdout，用 dup2 捕获 ---- */

static FILE *cap_stdout_begin(int *saved_out)
{
    fflush(stdout);
    FILE *tf = tmpfile();
    if (!tf) { fprintf(stderr, "selftest_fix20251205b_term: tmpfile failed\n"); exit(1); }
    int saved = dup(STDOUT_FILENO);
    if (saved < 0) { fprintf(stderr, "selftest_fix20251205b_term: dup failed\n"); exit(1); }
    if (dup2(fileno(tf), STDOUT_FILENO) < 0) {
        fprintf(stderr, "selftest_fix20251205b_term: dup2 failed\n"); exit(1);
    }
    *saved_out = saved;
    return tf;
}

static char *cap_stdout_end(FILE *tf, int saved, size_t *len_out)
{
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    char *out = tmp_read(tf, len_out);
    fclose(tf);
    return out;
}

/* ---- 夹具 ---- */

static void build_fixture(void)
{
    char *p;
    /* B 组：timeline / find-media 作用域 evil/（文件名含 CSI / OSC / 光标序列）。 */
    p = spath("evil/evil\x1b[31mINJECTED\x1b[0m.txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/osc\x1b]0;pwned\x07" "file.txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/curs\x1b[2K\x1b[1Ahidden.txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/plain.txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/evil\x1b[31mSONG\x1b[0m.mp3"); wfile(p, "not real mp3\n"); spath_release(p);
    p = spath("evil/.hid\x1b[31mDEN\x1b[0m.txt"); wfile(p, "note\n"); spath_release(p);
    /* B 组 startup：crontab 命令含 CSI。 */
    p = spath("etc/crontab");
    wfile(p, "0 3 * * * root /usr/bin/do\x1b[31mEVIL\x1b[0m.sh\n");
    spath_release(p);
    /* guesser/users 用的最小假根账户库。 */
    p = spath("etc/passwd");
    wfile(p, "root:x:0:0:root:/root:/bin/bash\n"
             "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
    spath_release(p);
    p = spath("etc/group");
    wfile(p, "root:x:0:\nsudo:x:27:alice\n");
    spath_release(p);
    /* C 组 guesser：home/alice 下最新文件为含转义的文件名。 */
    p = spath("home/alice/job\x1b[31mRED\x1b[0m.sh");
    wfile(p, "#!/bin/sh\necho hi\n");
    set_mtime(p, 2026, 11, 29, 10);
    spath_release(p);
    p = spath("home/alice/plain.txt");
    wfile(p, "plain\n");
    set_mtime(p, 2026, 1, 1, 0);
    spath_release(p);
    /* D 组 ops：真实路径目录（不走假根）。 */
    p = spath("opsdir/a\x1b[31mFF\x1b[0m.txt"); wfile(p, "x\n"); spath_release(p);
    /* OSC 载荷文本（pwned）会被整段剥离；标记 osc 放在序列之外才保留。 */
    p = spath("opsdir/b\x1b]0;pwned\x07" "osc.txt"); wfile(p, "x\n"); spath_release(p);
    p = spath("opsdir/c\x1b[2Kcur.txt"); wfile(p, "x\n"); spath_release(p);
    p = spath("opsdir/plain.txt"); wfile(p, "x\n"); spath_release(p);
}

/* ---- A 组：统一出口本身 ---- */

static void test_term_exit_units(void)
{
    FILE *f;
    char *out;
    size_t len = 0;
    int rc;

    /* CSI 整段剥离，可读文本保留。 */
    f = tmpfile();
    rc = fprintf_term(f, "a\x1b[31mRED\x1b[0m b\n");
    out = tmp_read(f, &len);
    CHECK(rc == 7);
    CHECK(len == 7 && strcmp(out, "aRED b\n") == 0);
    CHECK(!has_esc(out, len) && !has_ctrl(out, len));
    free(out); fclose(f);

    /* OSC（BEL 结尾）整段剥离。 */
    f = tmpfile();
    fprintf_term(f, "x\x1b]0;title\x07y\n");
    out = tmp_read(f, &len);
    CHECK(len == 3 && strcmp(out, "xy\n") == 0);
    free(out); fclose(f);

    /* OSC（ST 结尾）整段剥离。 */
    f = tmpfile();
    fprintf_term(f, "x\x1b]0;title\x1b\\y\n");
    out = tmp_read(f, &len);
    CHECK(len == 3 && strcmp(out, "xy\n") == 0);
    free(out); fclose(f);

    /* DCS 整段剥离；行尾裸 ESC 丢弃。 */
    f = tmpfile();
    fprintf_term(f, "m\x1bPz\x1b\\" "\n");
    out = tmp_read(f, &len);
    CHECK(len == 2 && strcmp(out, "m\n") == 0);
    free(out); fclose(f);
    f = tmpfile();
    fprintf_term(f, "p\x1b");
    out = tmp_read(f, &len);
    CHECK(len == 1 && strcmp(out, "p") == 0);
    free(out); fclose(f);

    /* DEL 与其他控制字符剥离；\t \n 保留。注意 \x7f 后须断开字面量，
     * 否则 'b' 会被当成十六进制位吞进转义（\x7fb 越界）。 */
    f = tmpfile();
    fprintf_term(f, "a\x7f" "b\x01" "c\rd\te\nf");
    out = tmp_read(f, &len);
    CHECK(len == 8 && strcmp(out, "abcd\te\nf") == 0);
    CHECK(!has_ctrl(out, len));
    free(out); fclose(f);

    /* 合法内容（中文/空格/标点）原样通过，不过度清洗。 */
    f = tmpfile();
    fprintf_term(f, "plain 正常中文 text-1_2.3\n");
    out = tmp_read(f, &len);
    CHECK(contains(out, "plain 正常中文 text-1_2.3"));
    free(out); fclose(f);

    /* fputs_term：命令输出直通场景。 */
    f = tmpfile();
    rc = fputs_term(f, "q\x1b[2Kw\n");
    out = tmp_read(f, &len);
    CHECK(rc >= 0);
    CHECK(len == 3 && strcmp(out, "qw\n") == 0);
    free(out); fclose(f);

    /* NULL 安全。 */
    CHECK(fprintf_term(NULL, "x") < 0);
    CHECK(fputs_term(NULL, "x") == EOF);
    f = tmpfile();
    CHECK(fputs_term(f, NULL) == 0);
    fclose(f);
}

/* ---- B 组：forensics ---- */

static void test_forensics_timeline(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/evil";
    int rc = 0;
    size_t len = 0;
    char *out = capture_fr(forensics_run_timeline, &o, &rc, &len);
    CHECK(rc >= 5);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    /* 转义序列被剥离，可读片段保留（不过度清洗）。 */
    CHECK(contains(out, "INJECTED"));
    CHECK(contains(out, "evil"));
    CHECK(contains(out, "osc") && contains(out, "file.txt"));
    CHECK(contains(out, "curs") && contains(out, "hidden.txt"));
    CHECK(contains(out, "plain.txt"));
    CHECK(contains(out, "SONG") && contains(out, ".mp3"));
    CHECK(contains(out, "DEN"));
    free(out);
}

static void test_forensics_find_media(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/evil";
    int rc = 0;
    size_t len = 0;
    char *out = capture_fr(forensics_run_find_media, &o, &rc, &len);
    CHECK(rc >= 2);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    CHECK(contains(out, "SONG") && contains(out, ".mp3"));
    CHECK(contains(out, "DEN"));
    free(out);
}

static void test_forensics_startup(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    int rc = 0;
    size_t len = 0;
    char *out = capture_fr(forensics_run_startup, &o, &rc, &len);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    /* crontab 命令行转义被剥离后应拼回 doEVIL.sh。 */
    CHECK(contains(out, "doEVIL.sh"));
    free(out);
}

/* ---- C 组：guesser ---- */

static void test_guesser(void)
{
    /* 与 m4 同款最小配置：expected_users=alice。 */
    cfg_reset();
    char *cfgp = spath("gcfg-term.conf");
    wfile(cfgp, "[profile.effective]\n"
                "checks.scenario_baseline.expected_values.expected_users = alice\n");
    if (cfg_load(cfgp) != 0) {
        fprintf(stderr, "selftest_fix20251205b_term: cfg_load failed\n");
        exit(1);
    }
    spath_release(cfgp);

    char *argv[] = { "--path", "/home/alice",
                     "--pattern", "recent_modified_file", NULL };
    int rc = 0;
    size_t len = 0;
    char *out = capture_guesser(4, argv, &rc, &len);
    CHECK(rc == 0);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    CHECK(contains(out, "recent_modified_file"));
    CHECK(contains(out, "candidate: "));
    /* 候选即含转义的文件名：转义剥离，可读片段保留。 */
    CHECK(contains(out, "RED") && contains(out, "job") && contains(out, ".sh"));
    free(out);
    cfg_reset();
}

/* ---- D 组：ops ---- */

static void test_ops_ff_recent(void)
{
    char *dir = spath("opsdir");
    int saved = -1;
    FILE *tf;
    char *out;
    size_t len = 0;
    int rc;

    tf = cap_stdout_begin(&saved);
    rc = ops_ff("txt", dir);
    out = cap_stdout_end(tf, saved, &len);
    CHECK(rc == 0);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    CHECK(contains(out, "FF") && contains(out, "osc") && contains(out, "cur"));
    CHECK(contains(out, "plain.txt"));
    CHECK(contains(out, "共 4 个匹配"));
    free(out);

    tf = cap_stdout_begin(&saved);
    rc = ops_recent("876000", dir);
    out = cap_stdout_end(tf, saved, &len);
    CHECK(rc == 0);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    CHECK(contains(out, "FF") && contains(out, "osc") && contains(out, "cur"));
    CHECK(contains(out, "共 4 个文件"));
    free(out);
    spath_release(dir);
}

#if defined(__linux__)
/* 向 /etc/passwd 追加一行（调用方保证该用户名不存在）；成功返回 0，
 * orig_out 与 orig_len_out 置追加前的全文（调用方 free，测后原样写回）。
 * 已存在返回 -2。 */
static int passwd_append_line(const char *line, char **orig_out, size_t *orig_len_out)
{
    FILE *f = fopen("/etc/passwd", "rb");
    if (!f) return -1;
    struct sbuf sb;
    sb_init(&sb);
    char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0) sb_addn(&sb, buf, r);
    fclose(f);
    if (!sb.buf) { sb_free(&sb); return -1; }
    if (strstr(sb.buf, "ccs-term-test:") != NULL) { sb_free(&sb); return -2; }
    FILE *w = fopen("/etc/passwd", "ab");
    if (!w) { sb_free(&sb); return -1; }
    fputs(line, w);
    if (fclose(w) != 0) { sb_free(&sb); return -1; }
    *orig_out = sb.buf;
    *orig_len_out = sb.len;
    return 0;
}

/* 把 /etc/passwd 按原文写回（原地截断写，不换 inode、不改权限）。 */
static int passwd_restore(const char *orig, size_t len)
{
    FILE *w = fopen("/etc/passwd", "wb");
    if (!w) return -1;
    size_t n = orig ? fwrite(orig, 1, len, w) : 0;
    int rc = fclose(w);
    return (n == len && rc == 0) ? 0 : -1;
}

static void test_ops_user(void)
{
    const char *user = "ccs-term-test";
    if (geteuid() != 0) { SKIP("ops_user 夹具需 root 写 /etc/passwd"); return; }
    if (getpwnam(user) != NULL) { SKIP("ccs-term-test 已存在，不动既有用户"); return; }
    /* 找一个空闲 uid（主组 id 不存在时 ops_user 只打印“(未知)”，不影响断言）。 */
    int uid = -1;
    for (int cand = 1001; cand < 1100; cand++) {
        if (getpwuid((uid_t)cand) == NULL) { uid = cand; break; }
    }
    if (uid < 0) { SKIP("无空闲 uid 可建夹具用户"); return; }
    /* gecos 含 CSI 转义：净化后应拼回 EvilGECOS User。 */
    char *gecos = "Evil\x1b[31mGECOS\x1b[0m User";
    char *line = str_fmt("%s:x:%d:%d:%s:/home/%s:/usr/sbin/nologin\n",
                         user, uid, uid, gecos, user);
    char *orig = NULL;
    size_t orig_len = 0;
    int prc = passwd_append_line(line, &orig, &orig_len);
    free(line);
    if (prc == -2) { SKIP("ccs-term-test 已存在，不动既有用户"); return; }
    if (prc != 0) { SKIP("无法写入 /etc/passwd 夹具"); return; }
    struct passwd *pw = getpwnam(user);
    CHECK(pw != NULL && pw->pw_gecos != NULL &&
          strstr(pw->pw_gecos, "GECOS") != NULL);
    int saved = -1;
    FILE *tf = cap_stdout_begin(&saved);
    int rc = ops_user(user);
    size_t len = 0;
    char *out = cap_stdout_end(tf, saved, &len);
    CHECK(rc == 0);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    CHECK(contains(out, "ccs-term-test"));
    CHECK(contains(out, "EvilGECOS User"));
    free(out);
    /* CHECK 不中止流程，还原必定执行。 */
    CHECK(passwd_restore(orig, orig_len) == 0);
    CHECK(getpwnam(user) == NULL);
    free(orig);
}
#else
static void test_ops_user(void)
{
    SKIP("ops_user 夹具仅 Linux（直接写 /etc/passwd）");
}
#endif

static void test_ops_who(void)
{
    /* utmp 无法在进程内注入夹具（写 /var/run/utmp 须动系统登录
     * 记录），本组只做烟雾断言：真实 utmp/回退 who 输出不得含 ESC；
     * who 的打印点与 ff/recent/user 共用同一 fprintf_term 出口，
     * 注入语义由 A 组与 test_ops_user 覆盖。 */
    int saved = -1;
    FILE *tf = cap_stdout_begin(&saved);
    (void)ops_who();
    size_t len = 0;
    char *out = cap_stdout_end(tf, saved, &len);
    CHECK(!has_esc(out, len));
    CHECK(!has_ctrl(out, len));
    free(out);
}

/* ---- E 组：report ---- */

static void test_report(void)
{
    const struct check_item *it = registry_find("users");
    CHECK(it != NULL);
    if (!it) return;
    struct report *r = report_new();
    struct findings f;
    memset(&f, 0, sizeof(f));
    /* detail 同时含 ANSI 转义与口令：report_add 先脱敏（mask_secrets），
     * 写盘/JSON 时再净化/转义——顺序与 ui.c 一致。 */
    findings_add(&f, F_FAIL, "%s", "evil\x1b[31mFAIL\x1b[0m password=hunter2");
    report_add(r, it, &f);
    findings_free(&f);

    /* 文本报告：无 ESC，口令已脱敏，可读片段保留。 */
    char *tpath = spath("report-term.txt");
    CHECK(report_write_text(r, tpath) == 0);
    size_t len = 0;
    char *txt = read_file(tpath, &len);
    CHECK(txt != NULL);
    if (txt) {
        CHECK(!has_esc(txt, len));
        CHECK(!has_ctrl(txt, len));
        CHECK(contains(txt, "evilFAIL"));
        CHECK(contains(txt, "password=***"));
        CHECK(contains(txt, "hunter2") == 0);
        free(txt);
    }
    spath_release(tpath);

    /* JSON：ESC 以 \u001b 转义，无原始字节。 */
    FILE *jf = tmpfile();
    report_print_json(r, jf);
    size_t jlen = 0;
    char *js = tmp_read(jf, &jlen);
    fclose(jf);
    CHECK(!has_esc(js, jlen));
    CHECK(contains(js, "\\u001b"));
    CHECK(contains(js, "evil") && contains(js, "password=***"));
    free(js);
    report_free(r);
}

void run_fix20251205b_term_selftests(void)
{
    char tmpl[] = "/tmp/fix20251205b-term-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205b_term: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    const char *old = getenv("CCS_AUDIT_ROOT");
    char old_root[PATH_MAX];
    int had_old_root = 0;
    if (old) {
        snprintf(old_root, sizeof(old_root), "%s", old);
        had_old_root = 1;
    }
    setenv("CCS_AUDIT_ROOT", g_sandbox, 1);

    build_fixture();
    test_term_exit_units();
    test_forensics_timeline();
    test_forensics_find_media();
    test_forensics_startup();
    test_guesser();
    test_ops_ff_recent();
    test_ops_user();
    test_ops_who();
    test_report();
    cfg_reset();

    if (had_old_root) setenv("CCS_AUDIT_ROOT", old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("selftest_fix20251205b_term: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
}
