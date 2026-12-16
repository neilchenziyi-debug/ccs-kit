/* selftest_fix20261208g_n4.c — deep6 N4（JSON 报告非法 UTF-8 透传）回归自检
 *（审查报告 ~/workspace/user/files/res.md §三 N4，分片 N4）。
 *
 * 背景：三处 JSON 转义（src/report.c json_escape、src/core/forensics.c
 * fr_json_escape、src/core/guesser.c gr_json_escape）只转义引号/反斜杠/
 * 控制字符，≥0x20 的字节原样透传；文件名等攻击者可控文本含非法 UTF-8
 * 序列时，输出的"JSON"不是合法 UTF-8 JSON，严格解析器（Python json
 * 默认严格）会拒绝整个报告。
 *
 * 修复：src/util.c 新增共享校验 utf8_valid_seq_len()，三处转义共用——
 * 合法 UTF-8 多字节序列原样保留，非法序列逐字节替换为 U+FFFD
 * （\ufffd，每字节至多一个）。非法判定：孤立 continuation byte、
 * 截断序列、overlong 编码、代理区 U+D800–U+DFFF、超出 U+10FFFF。
 *
 * 覆盖：
 *  - U 组：utf8_valid_seq_len 单元用例（合法 1/2/3/4 字节、边界码点、
 *    各类非法形态、截断、avail/NULL 边界）。
 *  - R 组：report_print_json 端到端——finding detail 同时含非法字节
 *    （\xFF \xFE、截断 \xE4\xB8、孤立 \x80、overlong \xC0\xAF）、
 *    合法中文、引号/反斜杠/控制字符；断言整段输出为合法 UTF-8、
 *    恰好 7 个 \ufffd、不含原始非法字节、中文原样保留、旧转义不变。
 *  - F 组：forensics timeline 走真实收集路径——沙箱内含非法 UTF-8
 *    文件名的文件进 forensics_collect_json()；断言同 R 组（计数不
 *    钉死，只断言 ≥1 个 \ufffd，因 detail 字段可能重复出现同一路径）。
 *  - G 组：guesser --json 走真实 CLI 路径——最新文件的文件名含非法
 *    UTF-8 字节与中文；断言 JSON 输出为合法 UTF-8、含 \ufffd、
 *    中文原样保留。
 *
 * 约定与 tests/selftest_fix20251205b_term.c 一致：mkdtemp 沙箱 +
 * CCS_AUDIT_ROOT 假根（进出保存/恢复环境变量），自有计数器。
 * Python 严格解析对照不在本文件内（C 自检无 Python 运行时依赖）：
 * 由分片验证步骤对真实二进制跑 forensics report --json-output 与
 * guesser --json 并以 python3 -c json.load 严格解析，见分片报告。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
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

int fix20261208g_n4_selftest_failures(void) { return g_fail; }
int fix20261208g_n4_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261208g_n4: cannot write %s\n", path); exit(1); }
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

/* 缓冲是否全为合法 UTF-8（用被测函数本身作校验器：逐字节走
 * utf8_valid_seq_len，任一非法即判无效）。 */
static int buf_is_valid_utf8(const char *buf, size_t len)
{
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x80) { i++; continue; }
        size_t n = utf8_valid_seq_len((const unsigned char *)buf + i, len - i);
        if (n == 0) return 0;
        i += n;
    }
    return 1;
}

/* 子串不重叠出现次数。 */
static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    const char *p = hay;
    if (!hay || nl == 0) return 0;
    while ((p = strstr(p, needle)) != NULL) { n++; p += nl; }
    return n;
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

/* ---- U 组：utf8_valid_seq_len 单元 ---- */

static void test_utf8_validator(void)
{
    /* 合法：1/2/3/4 字节与边界码点。 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"A", 1) == 1);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC3\xA9", 2) == 2); /* é U+00E9 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC2\x80", 2) == 2); /* U+0080 最小 2 字节 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xDF\xBF", 2) == 2); /* U+07FF 最大 2 字节 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE4\xB8\xAD", 3) == 3); /* 中 U+4E2D */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE0\xA0\x80", 3) == 3); /* U+0800 最小 3 字节 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xEF\xBF\xBF", 3) == 3); /* U+FFFF */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xED\x9F\xBF", 3) == 3); /* U+D7FF（代理区之下） */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xEE\x80\x80", 3) == 3); /* U+E000（代理区之上） */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0\x9F\x98\x80", 4) == 4); /* U+1F600 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0\x90\x80\x80", 4) == 4); /* U+10000 最小 4 字节 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF4\x8F\xBF\xBF", 4) == 4); /* U+10FFFF 最大码点 */

    /* 非法：孤立 continuation、overlong 首字节。 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\x80", 1) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xBF", 1) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC0\xAF", 2) == 0); /* overlong '/' */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC1\xBF", 2) == 0); /* overlong */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xFF", 1) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF5\x80\x80\x80", 4) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xFE", 1) == 0);

    /* 非法：overlong/代理区/超界的次字节。 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE0\x80\x80", 3) == 0); /* overlong 3 字节 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE0\x9F\xBF", 3) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xED\xA0\x80", 3) == 0); /* 代理 U+D800 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xED\xBF\xBF", 3) == 0); /* 代理 U+DFFF */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0\x80\x80\x80", 4) == 0); /* overlong 4 字节 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0\x8F\xBF\xBF", 4) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF4\x90\x80\x80", 4) == 0); /* U+110000 超界 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF4\x8F\xBF\xBF", 4) == 4); /* 对照：合法上限 */

    /* 非法：后续字节非 continuation。 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE4\x28\x80", 3) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE4\xB8\x28", 3) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0\x9F\x98\x28", 4) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC3\x28", 2) == 0);

    /* 非法：截断序列（avail 不足；不读 p[avail] 之外）。 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE4\xB8", 2) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE4", 1) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0\x9F\x98", 3) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xF0", 1) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC3", 1) == 0);
    /* 同一缓冲、avail 给足时合法（对照：截断是 avail 造成的，不是字节本身）。 */
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xE4\xB8\xAD", 3) == 3);

    /* 边界：NULL / avail==0；多余 avail 不影响（只看序列本身）。 */
    CHECK(utf8_valid_seq_len(NULL, 2) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"A", 0) == 0);
    CHECK(utf8_valid_seq_len((const unsigned char *)"\xC3\xA9xyz", 5) == 2);
}

/* ---- R 组：report_print_json 端到端 ---- */

static void test_report_json(void)
{
    const struct check_item *it = registry_find("users");
    CHECK(it != NULL);
    if (!it) return;
    struct report *r = report_new();
    struct findings f;
    memset(&f, 0, sizeof(f));
    /* detail 含非法字节 7 个（逐字节各产一个 U+FFFD）：
     * \xFF \xFE（2）+ 截断 \xE4\xB8（2）+ 孤立 \x80（1）+
     * overlong \xC0\xAF（2）；另含合法中文、引号/反斜杠/控制字符对照。 */
    findings_add(&f, F_FAIL, "%s",
                 "bad\xFF\xFE" " name "
                 "trunc\xE4\xB8" " lone\x80" " over\xC0\xAF"
                 " \"q\" \\b \x01" "ctrl 中文测试");
    report_add(r, it, &f);
    findings_free(&f);

    FILE *jf = tmpfile();
    report_print_json(r, jf);
    size_t jlen = 0;
    char *js = tmp_read(jf, &jlen);
    fclose(jf);

    CHECK(js != NULL && jlen > 0);
    if (js) {
        /* 输出恒为合法 UTF-8（严格解析器的前提）。 */
        CHECK(buf_is_valid_utf8(js, jlen));
        /* 7 个非法字节 → 7 个 \ufffd（字面 6 字符序列）。 */
        CHECK(count_substr(js, "\\ufffd") == 7);
        /* 原始非法字节一个不留。 */
        CHECK(memchr(js, 0xFF, jlen) == NULL);
        CHECK(memchr(js, 0xFE, jlen) == NULL);
        CHECK(memchr(js, 0x80, jlen) == NULL);
        CHECK(memchr(js, 0xC0, jlen) == NULL);
        /* 合法中文原样保留（未被转义成 \uXXXX）。 */
        CHECK(contains(js, "中文测试"));
        CHECK(contains(js, "\\u4e2d") == 0);
        /* 旧转义行为不变：引号/反斜杠/控制字符。 */
        CHECK(contains(js, "\\\"q\\\""));
        CHECK(contains(js, "\\\\b"));
        CHECK(contains(js, "\\u0001"));
        /* JSON 结构仍为 [{id,sev,msg}]。 */
        CHECK(contains(js, "\"id\": "));
        CHECK(contains(js, "\"msg\": "));
        free(js);
    }
    report_free(r);
}

/* ---- F 组：forensics_collect_json 端到端 ---- */

static void test_forensics_json(void)
{
    char *p;
    /* 非法 UTF-8 文件名 + 合法中文文件名（timeline 均收进收集表）。 */
    p = spath("evil/bad\xFF\xFE" ".txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/trunc\xE4\xB8" ".txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/good中文.txt"); wfile(p, "note\n"); spath_release(p);
    p = spath("evil/plain.txt"); wfile(p, "note\n"); spath_release(p);

    forensics_collect_enable(1);
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/evil";
    FILE *tmp = tmpfile();
    int rc = forensics_run_timeline(&o, tmp);
    fclose(tmp);
    CHECK(rc >= 4);
    char *js = forensics_collect_json();
    forensics_collect_reset();
    forensics_collect_enable(0);

    CHECK(js != NULL);
    if (js) {
        size_t jlen = strlen(js);
        CHECK(buf_is_valid_utf8(js, jlen));
        CHECK(count_substr(js, "\\ufffd") >= 1);
        CHECK(contains(js, "good中文.txt"));
        CHECK(memchr(js, 0xFF, jlen) == NULL);
        CHECK(memchr(js, 0xFE, jlen) == NULL);
        free(js);
    }
}

/* ---- G 组：guesser --json 端到端 ---- */

static void test_guesser_json(void)
{
    cfg_reset();
    char *cfgp = spath("gcfg-n4.conf");
    wfile(cfgp, "[profile.effective]\n"
                "checks.scenario_baseline.expected_values.expected_users = alice\n");
    if (cfg_load(cfgp) != 0) {
        fprintf(stderr, "selftest_fix20261208g_n4: cfg_load failed\n");
        exit(1);
    }
    spath_release(cfgp);
    char *p = spath("etc/passwd");
    wfile(p, "root:x:0:0:root:/root:/bin/bash\n"
             "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
    spath_release(p);
    p = spath("etc/group");
    wfile(p, "root:x:0:\nsudo:x:27:alice\n");
    spath_release(p);
    /* 最新文件的文件名同时含非法字节与中文（单候选覆盖两类断言）。 */
    p = spath("home/alice/job中文\xFF\xFE" ".sh");
    wfile(p, "#!/bin/sh\necho hi\n");
    set_mtime(p, 2026, 11, 29, 10);
    spath_release(p);
    p = spath("home/alice/plain.txt");
    wfile(p, "plain\n");
    set_mtime(p, 2026, 1, 1, 0);
    spath_release(p);

    char *argv[] = { "--path", "/home/alice",
                     "--pattern", "recent_modified_file",
                     "--json", NULL };
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20261208g_n4: tmpfile failed\n"); exit(1); }
    int rc = guesser_cmd(5, argv, tmp);
    size_t len = 0;
    char *out = tmp_read(tmp, &len);
    fclose(tmp);
    CHECK(rc == 0);
    CHECK(out != NULL && len > 0);
    if (out) {
        CHECK(buf_is_valid_utf8(out, len));
        CHECK(contains(out, "\\ufffd"));
        CHECK(contains(out, "job中文"));
        CHECK(contains(out, "recent_modified_file"));
        CHECK(memchr(out, 0xFF, len) == NULL);
        free(out);
    }
    cfg_reset();
}

void run_fix20261208g_n4_selftests(void)
{
    char tmpl[] = "/tmp/fix20261208g-n4-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261208g_n4: mkdtemp failed\n");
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

    test_utf8_validator();
    test_report_json();
    test_forensics_json();
    test_guesser_json();
    cfg_reset();

    if (had_old_root) setenv("CCS_AUDIT_ROOT", old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("selftest_fix20261208g_n4: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
}
