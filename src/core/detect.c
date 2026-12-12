/* detect.c — 声明式环境探测求值器（v3 M1，设计文档 §3.1.2 / §4.1）。
 * 三类原语全部经本通用求值器；不写 profile 专用分支。
 * 正则口径与 custom.c ere_matches 一致：POSIX ERE，
 * regcomp(REG_EXTENDED | REG_NEWLINE)。
 */
#include "detect.h"

#include "../util.h"
#include "../engine/engine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#if defined(__has_include) && __has_include(<regex.h>)
#include <regex.h>
#else
#include "../compat.h" /* 平台缺 regex.h（如 MinGW）：用 compat 实现 */
#define regcomp ccs_regcomp
#define regexec ccs_regexec
#define regfree ccs_regfree
#define regex_t ccs_regex_t
#define regmatch_t ccs_regmatch_t
#endif

/* ---- 小工具 ---- */

static void set_detail(char **out, const char *text)
{
    if (out) *out = xstrdup(text ? text : "");
}

/* ERE 匹配：返回 1=命中、0=未命中；编译失败时 *bad=1 并返回 0。
 * 与 custom.c ere_matches 同口径（REG_EXTENDED | REG_NEWLINE）。 */
static int ere_match(const char *text, const char *pattern, int *bad)
{
    regex_t re;
    if (bad) *bad = 0;
    if (regcomp(&re, pattern, REG_EXTENDED | REG_NEWLINE) != 0) {
        if (bad) *bad = 1;
        return 0;
    }
    int m = regexec(&re, text, 0, NULL, 0) == 0;
    regfree(&re);
    return m;
}

/* 去尾部换行：只剥尾部 '\n' 与 '\r'（expect 精确比较用）。 */
static void strip_trailing_newlines(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
}

/* 根前缀：与 custom.c rooted() 同语义（ccs_audit_root 闸门）；
 * 相对路径不加前缀。 */
static char *detect_rooted(const char *path)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(path);
    if (path[0] != '/') return xstrdup(path);
    return str_fmt("%s%s", root, path);
}

/* 事实键格式：非空、仅 [A-Za-z0-9_.]、至少含一个 '.'、无空段
 *（首尾 '.' 与 '..' 均非法）。非法键是谓词错误（-1），不是未命中。 */
static int valid_fact_key(const char *key)
{
    if (!key || !*key) return 0;
    if (!strchr(key, '.')) return 0;
    if (key[0] == '.' || key[strlen(key) - 1] == '.') return 0;
    for (const char *p = key; *p; p++) {
        if (*p == '.' && p[1] == '.') return 0;
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '.'))
            return 0;
    }
    return 1;
}

/* ---- on_command ---- */

#define DETECT_MAX_ARGV 32

/* 只读探测白名单（固定 argv、超时走引擎默认 cmd_timeout）：
 * uname / lsb_release：任意参数均可（只打印信息，无写操作），仍经
 * execve 直接执行、不经 shell；
 * hostname：只放行只读调用——无参（打印主机名）、-f/--fqdn（打印 FQDN）、
 * -s/--short、-d/--domain、--help。hostname <新名> / -F <文件> 会真实
 * 修改主机名，绝不放行（审查 P1：探测是只读的，root 下误改主机名
 * 不可接受）；cmd 仅当 argv 恰为 ["cmd", "/c", "ver"]。 */
static int cmd_whitelisted(char **argv, int argc)
{
    if (argc == 3 && strcmp(argv[0], "cmd") == 0 &&
        strcmp(argv[1], "/c") == 0 && strcmp(argv[2], "ver") == 0)
        return 1;
    if (strcmp(argv[0], "uname") == 0 || strcmp(argv[0], "lsb_release") == 0)
        return 1;
    if (strcmp(argv[0], "hostname") == 0) {
        if (argc == 1) return 1;
        if (argc == 2 &&
            (strcmp(argv[1], "-f") == 0 || strcmp(argv[1], "--fqdn") == 0 ||
             strcmp(argv[1], "-s") == 0 || strcmp(argv[1], "--short") == 0 ||
             strcmp(argv[1], "-d") == 0 || strcmp(argv[1], "--domain") == 0 ||
             strcmp(argv[1], "--help") == 0))
            return 1;
        return 0;
    }
    return 0;
}

static int eval_on_command(const struct detect_pred *p, char **detail_out)
{
    if (!p->target || !*p->target) {
        set_detail(detail_out, "on_command: empty target");
        return -1;
    }
    /* 多个匹配键同时出现时全部必须满足；一个匹配键都没有是谓词错误 */
    if (!p->expect && !p->expect_contains && !p->expect_regex &&
        !p->has_expect_exit) {
        set_detail(detail_out, "on_command: no match condition");
        return -1;
    }
    char *copy = xstrdup(p->target);
    char **argv = xmalloc(sizeof(char *) * (DETECT_MAX_ARGV + 1));
    int argc = 0;
    int too_many = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        if (argc >= DETECT_MAX_ARGV) { too_many = 1; break; }
        argv[argc++] = tok;
    }
    if (argc == 0 || too_many) {
        free(copy);
        free(argv);
        set_detail(detail_out, "on_command: cannot split target into argv");
        return -1;
    }
    argv[argc] = NULL;
    if (!cmd_whitelisted(argv, argc)) {
        char *d = str_fmt("on_command '%s': command not in detect whitelist",
                          argv[0]);
        set_detail(detail_out, d);
        free(d);
        free(copy);
        free(argv);
        return -1;
    }
    EngResult r = eng_shell_argv((const char **)argv);
    if (r.rc < 0) {
        char *d = str_fmt("on_command '%s': execution failed (%s)",
                          p->target, r.err ? r.err : "unknown error");
        set_detail(detail_out, d);
        free(d);
        eng_result_free(&r);
        free(copy);
        free(argv);
        return -1;
    }
    const char *out = r.out ? r.out : "";
    int ok = 1;
    char *reason = NULL;
    if (p->expect) {
        char *stripped = xstrdup(out);
        strip_trailing_newlines(stripped);
        if (strcmp(stripped, p->expect) != 0) {
            ok = 0;
            reason = str_fmt("expect '%s' but got '%s'", p->expect, stripped);
        }
        free(stripped);
    }
    if (ok && p->expect_contains && !strstr(out, p->expect_contains)) {
        ok = 0;
        reason = str_fmt("stdout does not contain '%s'", p->expect_contains);
    }
    if (ok && p->expect_regex) {
        int bad = 0;
        if (!ere_match(out, p->expect_regex, &bad)) {
            if (bad) {
                free(reason);
                eng_result_free(&r);
                free(copy);
                free(argv);
                set_detail(detail_out, "on_command: regex compile failed");
                return -1;
            }
            ok = 0;
            reason = str_fmt("stdout does not match regex '%s'",
                             p->expect_regex);
        }
    }
    if (ok && p->has_expect_exit && r.rc != p->expect_exit) {
        ok = 0;
        reason = str_fmt("expect exit %d but got %d", p->expect_exit, r.rc);
    }
    if (detail_out) {
        if (ok) {
            char *d = str_fmt("on_command '%s' matched", p->target);
            set_detail(detail_out, d);
            free(d);
        } else {
            char *d = str_fmt("on_command '%s' did not match: %s", p->target,
                              reason ? reason : "?");
            set_detail(detail_out, d);
            free(d);
        }
    }
    free(reason);
    eng_result_free(&r);
    free(copy);
    free(argv);
    return ok ? 1 : 0;
}

/* ---- on_file ---- */

static int eval_on_file(const struct detect_pred *p, char **detail_out)
{
    if (!p->target || !*p->target) {
        set_detail(detail_out, "on_file: empty target");
        return -1;
    }
    if (!p->has_exists && !p->expect_regex) {
        set_detail(detail_out, "on_file: no match condition");
        return -1;
    }
    char *rp = detect_rooted(p->target);
    int ok = 1;
    char *reason = NULL;
    if (p->has_exists) {
        int ex = eng_exists(rp);
        if ((ex != 0) != (p->exists != 0)) {
            ok = 0;
            reason = str_fmt("exists=%s but file %s",
                             p->exists ? "true" : "false",
                             ex ? "exists" : "does not exist");
        }
    }
    if (ok && p->expect_regex) {
        char *buf = NULL;
        if (eng_read(rp, &buf, NULL) != 0) {
            free(reason);
            free(rp);
            set_detail(detail_out, "on_file: cannot read file");
            return -1;
        }
        int bad = 0;
        if (!ere_match(buf, p->expect_regex, &bad)) {
            if (bad) {
                free(buf);
                free(reason);
                free(rp);
                set_detail(detail_out, "on_file: regex compile failed");
                return -1;
            }
            ok = 0;
            reason = str_fmt("content does not match regex '%s'",
                             p->expect_regex);
        }
        free(buf);
    }
    if (detail_out) {
        if (ok) {
            char *d = str_fmt("on_file '%s' matched", p->target);
            set_detail(detail_out, d);
            free(d);
        } else {
            char *d = str_fmt("on_file '%s' did not match: %s", p->target,
                              reason ? reason : "?");
            set_detail(detail_out, d);
            free(d);
        }
    }
    free(reason);
    free(rp);
    return ok ? 1 : 0;
}

/* ---- fact ---- */

static int eval_fact(const struct detect_pred *p, const struct fact_set *facts,
                     char **detail_out)
{
    if (!p->target || !*p->target) {
        set_detail(detail_out, "fact: empty key");
        return -1;
    }
    if (!valid_fact_key(p->target)) {
        char *d = str_fmt("fact: invalid fact key '%s'", p->target);
        set_detail(detail_out, d);
        free(d);
        return -1;
    }
    if (!p->expect && !p->expect_regex) {
        set_detail(detail_out, "fact: no match condition");
        return -1;
    }
    if (!facts) {
        set_detail(detail_out, "fact: no fact set");
        return -1;
    }
    const char *v = fact_get(facts, p->target);
    if (!v) {
        char *d = str_fmt("fact '%s' not present", p->target);
        set_detail(detail_out, d);
        free(d);
        return 0;
    }
    int ok = 1;
    char *reason = NULL;
    if (p->expect && strcmp(v, p->expect) != 0) {
        ok = 0;
        reason = str_fmt("expect '%s' but got '%s'", p->expect, v);
    }
    if (ok && p->expect_regex) {
        int bad = 0;
        if (!ere_match(v, p->expect_regex, &bad)) {
            if (bad) {
                free(reason);
                set_detail(detail_out, "fact: regex compile failed");
                return -1;
            }
            ok = 0;
            reason = str_fmt("value '%s' does not match regex '%s'", v,
                             p->expect_regex);
        }
    }
    if (detail_out) {
        if (ok) {
            char *d = str_fmt("fact '%s' matched", p->target);
            set_detail(detail_out, d);
            free(d);
        } else {
            char *d = str_fmt("fact '%s' did not match: %s", p->target,
                              reason ? reason : "?");
            set_detail(detail_out, d);
            free(d);
        }
    }
    free(reason);
    return ok ? 1 : 0;
}

/* ---- 分派 ---- */

int detect_eval_pred(const struct detect_pred *p, const struct fact_set *facts,
                     char **detail_out)
{
    if (!p) {
        set_detail(detail_out, "detect: null predicate");
        return -1;
    }
    switch (p->kind) {
    case 0: return eval_on_command(p, detail_out);
    case 1: return eval_on_file(p, detail_out);
    case 2: return eval_fact(p, facts, detail_out);
    default: {
        char *d = str_fmt("detect: unknown kind %d", p->kind);
        set_detail(detail_out, d);
        free(d);
        return -1;
    }
    }
}

/* ---- 选择语义 ---- */

int detect_select(const struct profile **cands, int n_cands,
                  const struct fact_set *facts,
                  struct detect_select_result *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (n_cands < 0) return -1;
    if (n_cands == 0) return 0;
    if (!cands) return -1;

    out->cands = xmalloc(sizeof(*out->cands) * (size_t)n_cands);
    memset(out->cands, 0, sizeof(*out->cands) * (size_t)n_cands);
    out->n_cands = n_cands;

    for (int i = 0; i < n_cands; i++) {
        const struct profile *pr = cands[i];
        struct detect_candidate_result *cr = &out->cands[i];
        cr->profile = pr;
        if (!pr) {
            cr->matched = 0;
            cr->chain_len = 0;
            cr->cond_hit = NULL;
            cr->n_cond = 0;
            continue;
        }
        int n_top = pr->n_detect > 0 ? pr->n_detect : 0;
        int n_any = pr->n_detect_any > 0 ? pr->n_detect_any : 0;
        /* deep7 F5：n_top + n_any 的 int 溢出守卫。溢出时 n_cond 回绕
         * 成小值/负值，cond_hit 按回绕长度分配、后续按真实下标写即
         * 堆越界（clang 报告的 NULL-store-then-deref 即此路径的
         * 静态投影）。单份配置其实到不了溢出（parse_detect_key 拦
         * idx > 4096），但 detect_select 接受任意 struct profile——
         * 继承合并/程序化构造不受该上限约束，故在此处 fail-closed
         * 做纵深防御：不分配、不求值，整轮选择返回 -1（调用方按
         * 参数非法处理）。 */
        if (n_top > INT_MAX - n_any) {
            detect_select_result_free(out);
            memset(out, 0, sizeof(*out));
            return -1;
        }
        cr->n_cond = n_top + n_any;
        cr->cond_hit = cr->n_cond > 0
                           ? xmalloc(sizeof(int) * (size_t)cr->n_cond)
                           : NULL;
        int all_top = 1;
        for (int j = 0; j < n_top; j++) {
            int r = detect_eval_pred(&pr->detect[j], facts, NULL);
            cr->cond_hit[j] = r;
            if (r != 1) all_top = 0;
        }
        /* detect_any 组：至少一个命中即组命中；组内求值错误（-1）只记
         * 不命中，不直接否决整组（组内其他谓词仍可命中）。 */
        int any_ok = 1;
        if (n_any > 0) {
            any_ok = 0;
            for (int j = 0; j < n_any; j++) {
                int r = detect_eval_pred(&pr->detect_any[j], facts, NULL);
                cr->cond_hit[n_top + j] = r;
                if (r == 1) any_ok = 1;
            }
        }
        cr->matched = (all_top && any_ok) ? 1 : 0;
        cr->chain_len = profile_chain_len(pr);
    }

    int best = -1;
    int best_count = 0;
    const struct profile *best_pr = NULL;
    for (int i = 0; i < n_cands; i++) {
        if (!out->cands[i].matched) continue;
        if (out->cands[i].chain_len > best) {
            best = out->cands[i].chain_len;
            best_count = 1;
            best_pr = out->cands[i].profile;
        } else if (out->cands[i].chain_len == best) {
            best_count++;
        }
    }
    if (best_count == 1) {
        out->selected = best_pr;
        out->ambiguous = 0;
    } else if (best_count > 1) {
        out->selected = NULL;
        out->ambiguous = 1;
    } else {
        out->selected = NULL;
        out->ambiguous = 0;
    }
    return 0;
}

void detect_select_result_free(struct detect_select_result *r)
{
    if (!r) return;
    if (r->cands) {
        for (int i = 0; i < r->n_cands; i++) free(r->cands[i].cond_hit);
        free(r->cands);
    }
    r->cands = NULL;
    r->n_cands = 0;
    r->selected = NULL;
    r->ambiguous = 0;
}
