/* selftest_compat.c — compat 层差分自检（高-6）。
 *
 * 语料的全部期望值（编译成败 / 匹配与否 / 整体区间）以 glibc
 * regcomp/regexec/fnmatch 的实测结果为准写死（2026-11-21 差分探针，
 * 含小玄审查指出的 4 类分歧、仓库内全部现成模式与常规形态），
 * 被测对象只有 compat 的 Thompson NFA 引擎与 ccs_fnmatch。
 *
 * 运行方式：MinGW 构建中 compat 是产品实际引擎，本组直接跑；
 * Linux 等构建中 Makefile 以 -DCCS_COMPAT_REGEX -DCCS_COMPAT_FNMATCH
 * 单独编译本文件与 tests/compat_engine.o（src/compat.c 的强制启用
 * 副本）链接进自检——普通构建的 compat.c 仍是空 TU，产品行为不变。
 * 其余直接编译 SRC 的构建（cosmo / bsd-native）本组打印 SKIP。 */
#include "selftest_compat.h"
#include "selftest.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(CCS_COMPAT_REGEX) && defined(CCS_COMPAT_FNMATCH)

#include "../src/compat.h"

static int g_pass = 0, g_fail = 0;

#define EX REG_EXTENDED
#define EI (REG_EXTENDED | REG_ICASE)
#define EN (REG_EXTENDED | REG_NEWLINE)

/* comp_err=1：期望编译失败（text 可为 NULL）。
 * comp_err=0 且 text=NULL：只验编译成功，不执行。
 * match=1 时同时核对整体区间 [so, eo)。 */
struct rcase { const char *pat; const char *text; int flags; int comp_err; int match; long so, eo; };

static void run_rcase(const struct rcase *tc)
{
    ccs_regex_t re;
    int cr = ccs_regcomp(&re, tc->pat, tc->flags);
    if (tc->comp_err) {
        if (cr != 0) g_pass++;
        else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-regex comp-want-err pat=%s\n", tc->pat); ccs_regfree(&re); }
        return;
    }
    if (cr != 0) {
        g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat");
        printf("FAIL compat-regex comp pat=%s rc=%d\n", tc->pat, cr);
        return;
    }
    if (!tc->text) { g_pass++; ccs_regfree(&re); return; }
    ccs_regmatch_t m;
    int mr = ccs_regexec(&re, tc->text, 1, &m, 0);
    int ok = tc->match ? (mr == 0 && m.rm_so == tc->so && m.rm_eo == tc->eo)
                       : (mr != 0);
    if (ok) g_pass++;
    else {
        g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat");
        printf("FAIL compat-regex pat=%s text=%s want=%s [%ld,%ld) got=%s [%ld,%ld)\n",
               tc->pat, tc->text, tc->match ? "match" : "nomatch", tc->so, tc->eo,
               mr ? "nomatch" : "match", mr ? -1L : (long)m.rm_so, mr ? -1L : (long)m.rm_eo);
    }
    ccs_regfree(&re);
}

static const struct rcase k_regex_cases[] = {
    /* === 高-6 类 1：^ $ 在任何位置恒为锚点 === */
    { "a^b", "a^b", EX, 0, 0, 0, 0 },
    { "a^b", "ab", EX, 0, 0, 0, 0 },
    { "a^b", "a\nb", EN, 0, 0, 0, 0 },
    { "a^", "a^", EX, 0, 0, 0, 0 },
    { "a^", "a", EX, 0, 0, 0, 0 },
    { "a$b", "a$b", EX, 0, 0, 0, 0 },
    { "a$b", "ab", EX, 0, 0, 0, 0 },
    { "$a", "a", EX, 0, 0, 0, 0 },
    { "$a", "\na", EN, 0, 0, 0, 0 },
    { "(^a|b)c", "bc", EX, 0, 1, 0, 2 },
    { "a$|b", "b", EX, 0, 1, 0, 1 },
    { "^a", "a", EX, 0, 1, 0, 1 },
    { "a$", "a", EX, 0, 1, 0, 1 },
    /* === 高-6 类 2：未配平的 ')' 当字面 === */
    { "a)", "a)", EX, 0, 1, 0, 2 },
    { "a)b", "a)b", EX, 0, 1, 0, 3 },
    { "(a))", "a)", EX, 0, 1, 0, 2 },
    { ")", ")", EX, 0, 1, 0, 1 },
    { "a)", "a", EX, 0, 0, 0, 0 },
    { "a)(b", "a)(b", EX, 1, 0, 0, 0 },   /* 未闭合 '(' 仍是错误 */
    { "(a", "(a", EX, 1, 0, 0, 0 },
    /* === 高-6 类 3：{m,n} 上限 = RE_DUP_MAX 32767 === */
    { "a{10001}", "aaaa", EX, 0, 0, 0, 0 },
    { "(ab){5000}", "abab", EX, 0, 0, 0, 0 },
    { "a{32767}", "aaa", EX, 0, 0, 0, 0 },
    { "a{32768}", NULL, EX, 1, 0, 0, 0 },
    { "a{100000}", NULL, EX, 1, 0, 0, 0 },
    { "a{999999999}", NULL, EX, 1, 0, 0, 0 },
    { "a{2,32767}", NULL, EX, 0, 0, 0, 0 },   /* 只验编译：glibc 编译期即资源耗尽（regcomp 被 OOM 杀、从不返回），compat 在熔断内可编 */
    { "a{0,32767}", NULL, EX, 0, 0, 0, 0 },
    { "a{32767,32767}", "aaa", EX, 0, 0, 0, 0 },
    /* === 畸形 {：与 glibc 一致地报错；{,} 例外 === */
    { "a{", "a{", EX, 1, 0, 0, 0 },
    { "a{}", "a{}", EX, 1, 0, 0, 0 },
    { "a{,}", "aaaa", EX, 0, 1, 0, 4 },
    { "a{,}", "", EX, 0, 1, 0, 0 },
    { "a{,}", "a{,}", EX, 0, 1, 0, 1 },
    { "a{,0}", "a", EX, 0, 1, 0, 0 },
    { "a{,5}", "aaaaa", EX, 0, 1, 0, 5 },
    { "a{,5}", "aaaaaa", EX, 0, 1, 0, 5 },
    { "a{x}", "a{x}", EX, 1, 0, 0, 0 },
    { "a{1", "a{1", EX, 1, 0, 0, 0 },
    { "a{1,", "a{1,", EX, 1, 0, 0, 0 },
    { "a{2,1}", "aa", EX, 1, 0, 0, 0 },
    { "a{1,2", "a{1,2", EX, 1, 0, 0, 0 },
    { "{1}a", "a", EX, 1, 0, 0, 0 },
    { "{abc}", "{abc}", EX, 1, 0, 0, 0 },
    { "a{1}{2}", "aa", EX, 0, 1, 0, 2 },
    { "a\\{", "a{", EX, 0, 1, 0, 2 },
    { "a{0}", "", EX, 0, 1, 0, 0 },
    { "a{0}", "a", EX, 0, 1, 0, 0 },
    { "a{0,1}", "a", EX, 0, 1, 0, 1 },
    { "a{2,3}", "aaaa", EX, 0, 1, 0, 3 },
    { "a{2,}", "aaaaa", EX, 0, 1, 0, 5 },
    /* === 无前置原子的量词：编译错误（语料对齐） === */
    { "*a", "*a", EX, 1, 0, 0, 0 },
    { "+a", "+a", EX, 1, 0, 0, 0 },
    { "?a", "?a", EX, 1, 0, 0, 0 },
    { "a**", "aaa", EX, 0, 1, 0, 3 },
    { "a+?", "a", EX, 0, 1, 0, 1 },
    /* === 常规形态：锚点/字符类/分支/量词/断言/标志 === */
    { "^abc$", "abc", EX, 0, 1, 0, 3 },
    { "^abc$", "xabc", EX, 0, 0, 0, 0 },
    { "a|bc", "bc", EX, 0, 1, 0, 2 },
    { "a|bc", "xa", EX, 0, 1, 1, 2 },
    { "[a-z]+", "hello", EX, 0, 1, 0, 5 },
    { "[^a-z]+", "123abc", EX, 0, 1, 0, 3 },
    { "[[:digit:]]+", "abc123", EX, 0, 1, 3, 6 },
    { "a.c", "abc", EX, 0, 1, 0, 3 },
    { "a.c", "a\nc", EN, 0, 0, 0, 0 },
    { "a.c", "a\nc", EX, 0, 1, 0, 3 },
    { "\\bcat\\b", "a cat here", EX, 0, 1, 2, 5 },
    { "\\bcat\\b", "concatenate", EX, 0, 0, 0, 0 },
    { "\\<cat\\>", "a cat.", EX, 0, 1, 2, 5 },
    { "\\w+", "  hi_1 ", EX, 0, 1, 2, 6 },
    { "\\s", "a b", EX, 0, 1, 1, 2 },
    { "abc", "ABC", EI, 0, 1, 0, 3 },
    { "[a]", "A", EI, 0, 1, 0, 1 },
    { "^b", "a\nb", EN, 0, 1, 2, 3 },
    { "^b", "a\nb", EX, 0, 0, 0, 0 },
    { "a$", "a\na", EN, 0, 1, 0, 1 },
    { "(ab)+", "ababab", EX, 0, 1, 0, 6 },
    { "", "", EX, 0, 1, 0, 0 },
    { "", "abc", EX, 0, 1, 0, 0 },
    { "a|", "a", EX, 0, 1, 0, 1 },
    { "a|", "b", EX, 0, 1, 0, 0 },
    { "colou?r", "color", EX, 0, 1, 0, 5 },
    { "colou?r", "colour", EX, 0, 1, 0, 6 },
    { ".*", "abc", EX, 0, 1, 0, 3 },
    { "[a-]", "-", EX, 0, 1, 0, 1 },
    { "[-a]", "-", EX, 0, 1, 0, 1 },
    { "[]a]", "]", EX, 0, 1, 0, 1 },
    { "[^]a]", "b", EX, 0, 1, 0, 1 },
    { "[^]a]", "a", EX, 0, 0, 0, 0 },
    { "\\d", "d", EX, 0, 1, 0, 1 },
    { "\\y", "y", EX, 0, 1, 0, 1 },
    { "\\(", "(", EX, 0, 1, 0, 1 },
    { "a\\.c", "a.c", EX, 0, 1, 0, 3 },
    { "a\\.c", "abc", EX, 0, 0, 0, 0 },
    { "[z-a]", "z", EX, 1, 0, 0, 0 },
    { "[[:foo:]]", "f", EX, 1, 0, 0, 0 },
    { "[a", "x", EX, 1, 0, 0, 0 },
    /* === 仓库现成模式（与 src/vendor/linux/checks_v1.c 字面一致） === */
    { "(bin|sbin|lib)/", "usr/bin/", EX, 0, 1, 4, 8 },
    { "(bin|sbin|lib)/", "binary", EX, 0, 0, 0, 0 },
    { "(debian|ubuntu|mint|linux [0-9]|bookworm|bullseye|trixie)", "linux 12", EX, 0, 1, 0, 7 },
    { "(debian|ubuntu|mint|linux [0-9]|bookworm|bullseye|trixie)", "fedora", EX, 0, 0, 0, 0 },
    { "(eval|assert)[[:space:]]*\\([[:space:]]*(base64_decode|\\$_(GET|POST|REQUEST))", "eval ( base64_decode", EX, 0, 1, 0, 20 },
    { "(eval|assert)[[:space:]]*\\([[:space:]]*(base64_decode|\\$_(GET|POST|REQUEST))", "eval(x)", EX, 0, 0, 0, 0 },
    { "(hacked|pwned|owned by|0wn3d|defaced|0x?dead)", "PWNED", EI, 0, 1, 0, 5 },
    { "(hacked|pwned|owned by|0wn3d|defaced|0x?dead)", "clean page", EI, 0, 0, 0, 0 },
    { "(nologin|false|sync|shutdown|halt)$", "/usr/sbin/nologin", EX, 0, 1, 10, 17 },
    { "(nologin|false|sync|shutdown|halt)$", "nologin2", EX, 0, 0, 0, 0 },
    { "APT::.*(Pre|Post)-Invoke", "APT::Update::Pre-Invoke \"x\"", EX, 0, 1, 0, 23 },
    { "APT::.*(Pre|Post)-Invoke", "APT::Get", EX, 0, 0, 0, 0 },
    { "AllowInsecureRepositories[[:space:]]+\"?true", "AllowInsecureRepositories \"true\"", EI, 0, 1, 0, 31 },
    { "AllowInsecureRepositories[[:space:]]+\"?true", "AllowInsecureRepositories false", EI, 0, 0, 0, 0 },
    { "AllowUnauthenticated[[:space:]]+\"?true", "AllowUnauthenticated true", EI, 0, 1, 0, 25 },
    { "AllowUnauthenticated[[:space:]]+\"?true", "AllowUnauthenticated false", EI, 0, 0, 0, 0 },
    { "ForwardAgent[[:space:]]+yes", "ForwardAgent yes", EI, 0, 1, 0, 16 },
    { "ForwardAgent[[:space:]]+yes", "ForwardAgent no", EI, 0, 0, 0, 0 },
    { "StrictHostKeyChecking[[:space:]]+no", "StrictHostKeyChecking no", EI, 0, 1, 0, 24 },
    { "StrictHostKeyChecking[[:space:]]+no", "StrictHostKeyChecking ask", EI, 0, 0, 0, 0 },
    { "UserKnownHostsFile[[:space:]]+/dev/null", "UserKnownHostsFile /dev/null", EI, 0, 1, 0, 28 },
    { "UserKnownHostsFile[[:space:]]+/dev/null", "UserKnownHostsFile ~/.ssh/kh", EI, 0, 0, 0, 0 },
    { "Verify-(Peer|Host)[[:space:]]+\"?false", "Verify-Peer false", EI, 0, 1, 0, 17 },
    { "Verify-(Peer|Host)[[:space:]]+\"?false", "Verify-Host true", EI, 0, 0, 0, 0 },
    { "^/(usr/)?(s?bin|lib|lib64|libexec)/", "/usr/bin/", EX, 0, 1, 0, 9 },
    { "^/(usr/)?(s?bin|lib|lib64|libexec)/", "usr/bin/", EX, 0, 0, 0, 0 },
    { "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", "1.2.3.4", EX, 0, 1, 0, 7 },
    { "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", "1.2.3", EX, 0, 0, 0, 0 },
    { "^[[:space:]]*(ALL|sshd)[[:space:]]*:[[:space:]]*ALL", " sshd : ALL", EX, 0, 1, 0, 11 },
    { "^[[:space:]]*(ALL|sshd)[[:space:]]*:[[:space:]]*ALL", "root: ALL", EX, 0, 0, 0, 0 },
    { "^[[:space:]]*auth[[:space:]]+(sufficient|\\[success=done[^]]*\\])[[:space:]]+pam_permit\\.so", "auth sufficient pam_permit.so", EX, 0, 1, 0, 29 },
    { "^[[:space:]]*auth[[:space:]]+(sufficient|\\[success=done[^]]*\\])[[:space:]]+pam_permit\\.so", "auth required pam_permit.so", EX, 0, 0, 0, 0 },
    { "^[[:space:]]*root:.*@", "  root: a@b", EI, 0, 1, 0, 10 },
    { "^[[:space:]]*root:.*@", "root: noat", EI, 0, 0, 0, 0 },
    { "^[^#]*@@?[0-9A-Za-z.]+:[0-9]+", "user@host:22", EX, 0, 1, 0, 12 },
    { "^[^#]*@@?[0-9A-Za-z.]+:[0-9]+", "#c@h:22", EX, 0, 0, 0, 0 },
    { "create[[:space:]]+0?6[67][67]", "create 0666", EX, 0, 1, 0, 11 },
    { "create[[:space:]]+0?6[67][67]", "create 0644", EX, 0, 0, 0, 0 },
    { "failed password|invalid user", "failed password", EX, 0, 1, 0, 15 },
    { "failed password|invalid user", "Invalid User", EX, 0, 0, 0, 0 },
    { "helper[[:space:]]*=[[:space:]]*store", "helper = store", EX, 0, 1, 0, 14 },
    { "helper[[:space:]]*=[[:space:]]*store", "helper=cache", EX, 0, 0, 0, 0 },
    { "security", "Security", EI, 0, 1, 0, 8 },
    { "security", "plain text", EI, 0, 0, 0, 0 },
    { "sslVerify[[:space:]]*=[[:space:]]*false", "sslVerify = false", EI, 0, 1, 0, 17 },
    { "sslVerify[[:space:]]*=[[:space:]]*false", "sslVerify = true", EI, 0, 0, 0, 0 },
    { "(cbc|arcfour|blowfish|hmac-md5|hmac-sha1-96|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|3des|ssh-rsa|ssh-dss)", "hmac-md5", EI, 0, 1, 0, 8 },
    { "(cbc|arcfour|blowfish|hmac-md5|hmac-sha1-96|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|3des|ssh-rsa|ssh-dss)", "hmac-sha2-256", EI, 0, 0, 0, 0 },
};

/* 大区间全量匹配：文本在运行时生成（期望区间即全长）。 */
static void run_big_case(const char *pat, const char *unit, long reps)
{
    size_t ul = strlen(unit);
    char *buf = malloc(ul * (size_t)reps + 1);
    if (!buf) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-regex big oom pat=%s\n", pat); return; }
    for (long i = 0; i < reps; i++) memcpy(buf + (size_t)i * ul, unit, ul);
    buf[ul * (size_t)reps] = '\0';
    struct rcase tc = { pat, buf, EX, 0, 1, 0, (long)(ul * (size_t)reps) };
    run_rcase(&tc);
    free(buf);
}

struct fcase { const char *pat; const char *str; int match; };

static const struct fcase k_fn_cases[] = {
    { "*.txt", "a.txt", 1 }, { "*.txt", "a.c", 0 },
    { "a?c", "abc", 1 }, { "a?c", "ac", 0 },
    { "[a-c]x", "bx", 1 }, { "[!a-c]x", "bx", 0 }, { "[!a-c]x", "dx", 1 },
    { "[[:digit:]]*", "5x", 1 },
    { "\\*", "*", 1 },
    { "*", "", 1 },
    { "a*", "ba", 0 },
    { "[]a]", "]", 1 },
    { "[a-]", "-", 1 }, { "[a-]", "a", 1 }, { "[a-]", "b", 0 },
    { "foo.[ch]", "foo.c", 1 }, { "foo.[ch]", "foo.o", 0 },
    { "[![:alpha:]]", "5", 1 }, { "[![:alpha:]]", "a", 0 },
    { "x\\yz", "xyz", 1 },
    /* 未闭合类：字面回退；唯悬空范围符为死模式（glibc 实测） */
    { "[a-", "[a-", 0 }, { "[ab-", "[ab-", 0 },
    { "[a", "[a", 1 }, { "[a-b", "[a-b", 1 },
    { "[-", "[-", 1 }, { "[a-c-", "[a-c-", 1 },
    { "[z-a]", "z", 0 },
    { "[--a]", "-", 1 }, { "[--a]", "b", 0 },
};

#ifdef CCS_COMPAT_TEST_HOOK
/* 低-13：frag outs 扩容的 OOM 路径故障注入。预算置 0 后第一次扩容
 * 即模拟 realloc 失败——regcomp 必须以编译错误收场；旧实现此处把
 * outs 置 NULL 后立即解引用（进程崩溃），且无任何兜底路径。恢复
 * 预算（-1）后同一模式须编译成功，证明失败只来自注入。 */
static void run_frag_oom_cases(void)
{
    ccs_regex_t re;
    ccs_compat_frag_budget = 0;
    int cr = ccs_regcomp(&re, "(a|b)c", REG_EXTENDED);
    ccs_compat_frag_budget = -1;
    if (cr != 0) g_pass++;
    else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-frag-oom: want comp err, got ok\n"); ccs_regfree(&re); }
    cr = ccs_regcomp(&re, "(a|b)c", REG_EXTENDED);
    if (cr == 0) { g_pass++; ccs_regfree(&re); }
    else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-frag-oom: recovery comp rc=%d\n", cr); }
}
#endif

/* deep6 N1：括号嵌套深度上限回归（CCS_REG_MAX_DEPTH=256，见 src/compat.c）。
 * 修复前：本机 -O2、8MB 默认栈下约 5.9 万层嵌套括号即在解析期栈溢出
 * 崩溃（独立复现程序 n1-repro，见分片报告）；修复后深嵌套干净地编
 * 译失败（REG_BADPAT）。边界：256 层可编且可匹配，257 层起拒绝；
 * 未闭合深嵌套与深嵌套分支同样干净失败，不崩溃。 */
static char *make_nested(size_t n, const char *inner, int balanced)
{
    size_t il = strlen(inner);
    size_t len = balanced ? (2 * n + il) : n;
    char *pat = malloc(len + 1);
    if (!pat) return NULL;
    memset(pat, '(', n);
    if (balanced) {
        memcpy(pat + n, inner, il);
        memset(pat + n + il, ')', n);
    }
    pat[len] = '\0';
    return pat;
}

static void run_depth_case(size_t n, const char *inner, int balanced, int want_err)
{
    char *pat = make_nested(n, inner, balanced);
    if (!pat) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-depth oom n=%llu\n", (unsigned long long)n); return; }
    ccs_regex_t re;
    int cr = ccs_regcomp(&re, pat, REG_EXTENDED);
    if (want_err) {
        if (cr != 0) g_pass++;
        else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-depth want-err n=%llu inner=%s balanced=%d\n", (unsigned long long)n, inner, balanced); ccs_regfree(&re); }
    } else {
        if (cr != 0) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-depth comp n=%llu rc=%d\n", (unsigned long long)n, cr); }
        else {
            ccs_regmatch_t m;
            int mr = ccs_regexec(&re, "a", 1, &m, 0);
            if (mr == 0 && m.rm_so == 0 && m.rm_eo == 1) g_pass++;
            else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-depth match n=%llu mr=%d\n", (unsigned long long)n, mr); }
            ccs_regfree(&re);
        }
    }
    free(pat);
}

static void run_depth_cap_cases(void)
{
    static const size_t ok_depths[] = { 1, 2, 100, 255, 256 };
    static const size_t err_depths[] = { 257, 258, 1000, 100000 };
    for (size_t i = 0; i < sizeof(ok_depths) / sizeof(ok_depths[0]); i++)
        run_depth_case(ok_depths[i], "a", 1, 0);
    for (size_t i = 0; i < sizeof(err_depths) / sizeof(err_depths[0]); i++)
        run_depth_case(err_depths[i], "a", 1, 1);
    run_depth_case(100000, "a", 0, 1);   /* 未闭合深嵌套：干净失败，不崩溃 */
    run_depth_case(300, "a|b", 1, 1);    /* 深嵌套分支：同样超限 */
}

/* 2026-12-09h：左深 AST 迭代化回归（emit_node / ast_free）。修复前：
 * 平坦长字面量（5000 字符）在 ASan 下编译期即栈溢出（fuzz 种子
 * 023-long-literal，独立复现 rc=1）；修复后编译与匹配均正常。覆盖：
 * 5000/100000 字符平坦字面量（匹配与失配）、5000 分支、5000 重量
 * 词、长字面量重复 {2}（REP 多次重发同一深子树）、长字面量后接
 * 未闭合括号（错误路径释放整棵树）。 */
static char *make_repeat_char(char c, size_t n)
{
    char *s = malloc(n + 1);
    if (!s) return NULL;
    memset(s, c, n);
    s[n] = '\0';
    return s;
}

static void run_flat_literal_case(size_t n, int want_match)
{
    char *pat = make_repeat_char('x', n);
    char *sub = make_repeat_char('x', n);
    if (!pat || !sub) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-flat oom n=%llu\n", (unsigned long long)n); free(pat); free(sub); return; }
    if (!want_match) sub[n - 1] = 'y';   /* 仅 4999 连 x，5000 字面量无处匹配 */
    struct rcase tc = { pat, sub, EX, 0, want_match, 0, (long)n };
    run_rcase(&tc);
    free(pat);
    free(sub);
}

static void run_flat_alt_case(size_t n)
{
    size_t len = 2 * n - 1;   /* "x|x|x|..."：n 个分支 */
    char *pat = malloc(len + 1);
    if (!pat) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-flat-alt oom n=%llu\n", (unsigned long long)n); return; }
    for (size_t i = 0; i < n; i++) { pat[2 * i] = 'x'; if (i + 1 < n) pat[2 * i + 1] = '|'; }
    pat[len] = '\0';
    struct rcase tc = { pat, "x", EX, 0, 1, 0, 1 };
    run_rcase(&tc);
    free(pat);
}

static void run_flat_star_case(size_t n)
{
    char *pat = malloc(n + 2);
    if (!pat) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-flat-star oom n=%llu\n", (unsigned long long)n); return; }
    pat[0] = 'a';
    memset(pat + 1, '*', n);
    pat[n + 1] = '\0';
    struct rcase tc = { pat, "aaa", EX, 0, 1, 0, 3 };
    run_rcase(&tc);
    free(pat);
}

static void run_flat_error_case(size_t n)
{
    char *pat = malloc(n + 2);
    if (!pat) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-flat-err oom n=%llu\n", (unsigned long long)n); return; }
    memset(pat, 'x', n);
    pat[n] = '(';
    pat[n + 1] = '\0';
    struct rcase tc = { pat, NULL, EX, 1, 0, 0, 0 };
    run_rcase(&tc);
    free(pat);
}

static void run_rep_long_case(size_t n)
{
    char *pat = malloc(n + 6);
    char *sub = make_repeat_char('x', 2 * n);
    if (!pat || !sub) { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-rep-long oom n=%llu\n", (unsigned long long)n); free(pat); free(sub); return; }
    pat[0] = '(';
    memset(pat + 1, 'x', n);
    memcpy(pat + 1 + n, "){2}", 5);
    struct rcase tc = { pat, sub, EX, 0, 1, 0, (long)(2 * n) };
    run_rcase(&tc);
    free(pat);
    free(sub);
}

static void run_flat_deep_cases(void)
{
    run_flat_literal_case(5000, 1);
    run_flat_literal_case(100000, 1);
    run_flat_literal_case(5000, 0);
    run_flat_alt_case(5000);
    run_flat_star_case(5000);
    run_flat_error_case(5000);
    run_rep_long_case(5000);
}

int run_compat_selftests(void)
{
    for (size_t i = 0; i < sizeof(k_regex_cases) / sizeof(k_regex_cases[0]); i++)
        run_rcase(&k_regex_cases[i]);
    run_depth_cap_cases();
    run_flat_deep_cases();
#ifdef CCS_COMPAT_TEST_HOOK
    run_frag_oom_cases();
#endif
    run_big_case("a{10001}", "a", 10001);
    run_big_case("(ab){5000}", "ab", 5000);
    run_big_case("a{32767}", "a", 32767);
    for (size_t i = 0; i < sizeof(k_fn_cases) / sizeof(k_fn_cases[0]); i++) {
        int r = ccs_fnmatch(k_fn_cases[i].pat, k_fn_cases[i].str, 0);
        if ((r == 0) == (k_fn_cases[i].match != 0)) g_pass++;
        else {
            g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat");
            printf("FAIL compat-fnmatch pat=%s str=%s want=%s got=%s\n",
                   k_fn_cases[i].pat, k_fn_cases[i].str,
                   k_fn_cases[i].match ? "match" : "nomatch", r ? "nomatch" : "match");
        }
    }
#if defined(_WIN32) || defined(CCS_COMPAT_STRCASESTR)
    /* ccs_strcasestr（CI run #12：MinGW 无 GNU strcasestr 声明）：
     * 大小写不敏感、空 needle、未命中、needle 长于 haystack、NULL。 */
    {
        static const struct { const char *h, *n; long off; } k_sc[] = {
            { "CN=Domain Admins", "cn=domain", 0 },
            { "xxCN=ENTERPRISEyy", "cn=enterprise", 2 },
            { "Administrators", "admins", -1 },
            { "Domain Admins", "ADMINS", 7 },
            { "abc", "", 0 },
            { "", "", 0 },
            { "", "a", -1 },
            { "ab", "abc", -1 },
            { "aAbB", "Ab", 1 },
            { "signed-by=/x Signed-By=/y", "signed-by", 0 },
        };
        for (size_t i = 0; i < sizeof(k_sc) / sizeof(k_sc[0]); i++) {
            char *r = ccs_strcasestr(k_sc[i].h, k_sc[i].n);
            long off = r ? (long)(r - k_sc[i].h) : -1;
            if (off == k_sc[i].off) g_pass++;
            else {
                g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat");
                printf("FAIL compat-strcasestr h=%s n=%s want=%ld got=%ld\n",
                       k_sc[i].h, k_sc[i].n, k_sc[i].off, off);
            }
        }
        if (ccs_strcasestr(NULL, "a") == NULL && ccs_strcasestr("a", NULL) == NULL)
            g_pass++;
        else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-strcasestr NULL\n"); }
    }
#endif
    /* LLP64（CI run #13：guesser.c seed 常量 ul 在 Windows
     * unsigned long 32 位溢出）：64 位哈希常量/移位/格式必须走
     * uint64_t + ULL + PRIu64，不依赖 long 宽度。 */
    {
        uint64_t h = 1469598103934665603ull;
        h = (h ^ 0x61ull) * 1099511628211ull;
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdull;
        h ^= h >> 33;
        if (sizeof(uint64_t) == 8 &&
            0x9e3779b97f4a7c15ull > 0xffffffffull &&
            (0x9e3779b97f4a7c15ull >> 32) == 0x9e3779b9ull &&
            h == 0x6cd53dd3a3028c95ull)
            g_pass++;
        else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-llp64 hash\n"); }
        char buf[32];
        int nw = snprintf(buf, sizeof(buf), "%" PRIu64,
                          (uint64_t)0x9e3779b97f4a7c15ull);
        if (nw == 20 && strcmp(buf, "11400714819323198485") == 0)
            g_pass++;
        else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-llp64 PRIu64 %s\n", buf); }
        if (((uint64_t)0xdeadbeefull << 32) == 0xdeadbeef00000000ull)
            g_pass++;
        else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-llp64 shift\n"); }
        /* CI run #17：MinGW format(printf) 按 ms_printf 查格式，
         * %zu 不受支持（txn.c:18294 sb_addf 三元实参被拦）；
         * size_t 打印一律 %llu + (unsigned long long) 强转，
         * 三元 strlen?:0 亦然。 */
        {
            const char *txt = "abcd";
            char b2[32];
            snprintf(b2, sizeof(b2), "%llu/%llu",
                     (unsigned long long)(txt ? strlen(txt) : 0),
                     (unsigned long long)((const char *)NULL
                                          ? strlen(txt) : 0));
            if (strcmp(b2, "4/0") == 0) g_pass++;
            else { g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat"); printf("FAIL compat-llp64 fmt-size %s\n", b2); }
        }
    }
    /* CI run #26：MSYS2 TEMP=/tmp POSIX 形态使 selftest mkdtemp 同秒
     * 失败。盘符/UNC 绝对判定：/tmp、\tmp、相对、C:相对 判否。 */
    {
        static const struct { const char *p; int ok; } k_tp[] = {
            { "/tmp", 0 }, { "\\tmp", 0 }, { "tmp", 0 }, { "C:tmp", 0 },
            { "", 0 }, { NULL, 0 }, { "C:\\Users\\x\\AppData\\Local\\Temp", 1 },
            { "c:/temp", 1 }, { "\\\\srv\\share\\temp", 1 }, { "1:\\temp", 0 },
        };
        for (size_t i = 0; i < sizeof(k_tp) / sizeof(k_tp[0]); i++) {
            if (ccs_win_drive_abs_path(k_tp[i].p) == k_tp[i].ok) g_pass++;
            else {
                g_fail++; ccs_selftest_record_failf(__FILE__, __func__, __LINE__, "compat");
                printf("FAIL compat-win-temp-path p=%s want=%d\n",
                       k_tp[i].p ? k_tp[i].p : "(null)", k_tp[i].ok);
            }
        }
    }
    printf("compat selftest: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    return g_fail;
}

/* M4：本构建 compat 全量跑，无 SKIP 位点，恒 0。 */
int run_compat_selftest_skips(void) { return 0; }

#else /* compat 引擎未在本构建启用（cosmo / bsd-native 直接编译路径） */

int run_compat_selftests(void)
{
    printf("compat selftest: SKIP（本构建未强制启用 compat 引擎）\n");
    return 0;
}

/* M4：整组 SKIP 计 1（与 high1/minor12 的 _WIN32 桩里 SKIP-GROUP 计 1 同口径）。 */
int run_compat_selftest_skips(void) { return 1; }

#endif
