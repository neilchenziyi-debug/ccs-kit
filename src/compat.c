/* compat.c — compat.h 的实现。仅在目标平台缺失对应系统件时才有实体
 * 代码（当前为 MinGW 原生构建）；在 Linux/BSD/cosmopolitan 上本文件
 * 编译为只有一条锚 typedef 的空 TU，不改变任何既有行为。 */
#include "compat.h"

#include <stdlib.h>
#include <string.h>
#include <ctype.h>

typedef int ccs_compat_tu_anchor;

/* ================= strcasestr ================= */
#if defined(_WIN32) || defined(CCS_COMPAT_STRCASESTR)
/* GNU strcasestr 等价：ASCII 大小写不敏感（全文件 C locale 锁定，
 * tolower 只折 A-Z，与 glibc 在 C locale 下一致）。空 needle 返回
 * haystack（glibc 口径）；任一 NULL 返回 NULL（glibc 会崩溃，
 * 调用点均传非空，此处防御性返回不改变既有判定）。 */
char *ccs_strcasestr(const char *haystack, const char *needle)
{
    if (!haystack || !needle) return NULL;
    if (!*needle) return (char *)haystack;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nlen) return (char *)p;
    }
    return NULL;
}
#endif

/* ================= fnmatch ================= */
#ifdef CCS_COMPAT_FNMATCH

/* POSIX 字符类成员判定（fnmatch 的 [[:name:]] 用）：未知类名返回 -1 */
static int posix_class_has(const char *name, size_t len, unsigned char c)
{
    if (len == 5 && memcmp(name, "alpha", 5) == 0) return isalpha(c) != 0;
    if (len == 5 && memcmp(name, "digit", 5) == 0) return isdigit(c) != 0;
    if (len == 5 && memcmp(name, "alnum", 5) == 0) return isalnum(c) != 0;
    if (len == 5 && memcmp(name, "upper", 5) == 0) return isupper(c) != 0;
    if (len == 5 && memcmp(name, "lower", 5) == 0) return islower(c) != 0;
    if (len == 5 && memcmp(name, "space", 5) == 0) return isspace(c) != 0;
    if (len == 5 && memcmp(name, "blank", 5) == 0) return c == ' ' || c == '\t';
    if (len == 5 && memcmp(name, "cntrl", 5) == 0) return iscntrl(c) != 0;
    if (len == 5 && memcmp(name, "print", 5) == 0) return isprint(c) != 0;
    if (len == 5 && memcmp(name, "graph", 5) == 0) return isgraph(c) != 0;
    if (len == 5 && memcmp(name, "punct", 5) == 0) return ispunct(c) != 0;
    if (len == 6 && memcmp(name, "xdigit", 6) == 0) return isxdigit(c) != 0;
    return -1;
}

/* 解析 [...] 类：*pp 指向 '[' 之后。成功时 *pp 推进到 ']' 之后、*matched
 * 置判定结果并返回 1；类未闭合返回 0（调用方把 '[' 按字面处理，与
 * glibc 一致）；唯独模式以「元素 + 悬空 '-'」结尾（如 "[ab-"）时
 * glibc 判整个模式不可匹配，返回 -1（调用方直接判不匹配）。 */
static int fn_class(const char **pp, unsigned char c, int *matched)
{
    const char *p = *pp;
    int neg = 0, any = 0;
    if (*p == '!' || *p == '^') { neg = 1; p++; }
    if (*p == ']') { if (c == ']') any = 1; p++; }
    while (*p && *p != ']') {
        if (p[0] == '[' && p[1] == ':') {
            const char *end = strstr(p + 2, ":]");
            if (end) {
                int r = posix_class_has(p + 2, (size_t)(end - (p + 2)), c);
                if (r >= 0) {
                    if (r) any = 1;
                    p = end + 2;
                    continue;
                }
            }
            /* 未知类名或未闭合：'[' 按普通字符处理（与 glibc 一致） */
        }
        unsigned char lo;
        if (*p == '\\' && p[1]) p++;
        lo = (unsigned char)*p++;
        if (*p == '-' && p[1] == '\0') return -1; /* 悬空范围符：死模式（glibc 口径） */
        if (*p == '-' && p[1] && p[1] != ']') {
            unsigned char hi;
            p++;
            if (*p == '\\' && p[1]) p++;
            hi = (unsigned char)*p++;
            if (lo <= c && c <= hi) any = 1;
        } else if (lo == c) {
            any = 1;
        }
    }
    if (*p != ']') return 0;
    *pp = p + 1;
    *matched = neg ? !any : any;
    return 1;
}

int ccs_fnmatch(const char *pattern, const char *string, int flags)
{
    const char *p = pattern, *s = string;
    const char *star_p = NULL, *star_s = NULL;
    (void)flags; /* 现有调用点恒传 0；FNM_PATHNAME 等未实现也不假装支持 */
    while (*s) {
        if (*p == '*') {
            while (*p == '*') p++;
            star_p = p;
            star_s = s;
            if (!*p) return 0;
            continue;
        }
        int ok = 0;
        if (*p == '?') {
            ok = 1;
            p++;
        } else if (*p == '[') {
            const char *q = p + 1;
            int m = 0;
            int fc = fn_class(&q, (unsigned char)*s, &m);
            if (fc > 0) { ok = m; p = q; }
            else if (fc < 0) return 1; /* 悬空范围符：整模式不匹配 */
            else { ok = (*s == '['); p++; }
        } else if (*p == '\\' && p[1]) {
            ok = (*s == p[1]);
            p += 2;
        } else if (*p) {
            ok = (*s == *p);
            p++;
        }
        if (ok) { s++; continue; }
        if (star_p) { p = star_p; s = ++star_s; continue; }
        return 1;
    }
    while (*p == '*') p++;
    return *p ? 1 : 0;
}
#endif /* CCS_COMPAT_FNMATCH */

/* ================= POSIX ERE（Thompson NFA） ================= */
#ifdef CCS_COMPAT_REGEX

enum {
    RI_CHAR, RI_ANY, RI_CLASS, RI_SPLIT, RI_JMP,
    RI_BOL, RI_EOL, RI_WB, RI_MATCH
};

struct rinstr {
    int op;
    int c;              /* CHAR 的字符；WB 的模式（0=\b 1=\B 2=\< 3=\>） */
    int x, y;           /* 后继（SPLIT 用 x/y，其余只用 x） */
    int neg;            /* CLASS 是否否定类 */
    unsigned char cls[32];
};

struct ccs_regprog {
    struct rinstr *ins;
    int n, cap;
    int start;
    int cflags;
};

/* ---------- AST ---------- */
/* deep6 N1：括号嵌套深度上限。解析器是递归下降（parse_alt→
 * parse_concat→parse_repeat→parse_atom，每层括号 4 帧），无上限时
 * 恶意模式 "(((…" 数万层即耗尽 8MB 默认栈、扫描器进程在解析期
 * 崩溃（本机 -O2 实测阈值约 5.9 万层）。CCS_REG_MAX_INS 熔断
 * （1M 指令）管不到这里——括号本身不产生指令。256 层上限留足
 * 合理模式余量（仓库现成模式最深不过 2 层），超限干净地报编译
 * 错误（REG_BADPAT），不崩溃。注意：本 cap 只覆盖括号嵌套；平坦长
 * 字面量（parse_concat 左折叠出的左深 A_CAT 链）与连续量词的深
 * 度不在此列——2026-12-09h 已把 ast_free 与 emit_node 一并改为
 * 迭代（见各自注释），该类形态不再依赖本 cap。 */
#define CCS_REG_MAX_DEPTH 256

enum { A_EMPTY, A_CHAR, A_ANY, A_CLASS, A_BOL, A_EOL, A_WB,
       A_CAT, A_ALT, A_STAR, A_PLUS, A_QUEST, A_REP };

struct anode {
    int type;
    int c;
    int neg;
    unsigned char cls[32];
    struct anode *l, *r;
    int m, n;           /* A_REP：n=-1 为无上界 */
};

struct parser {
    const char *p;
    int err;
    int cflags;
    size_t nsub;
    int depth;          /* 括号嵌套深度：深度 0 处的 ')' 按字面处理（glibc 口径） */
};

static struct anode *new_node(int type)
{
    struct anode *n = calloc(1, sizeof(*n));
    if (!n) return NULL;
    n->type = type;
    n->n = -1;
    return n;
}

/* ast_free 的显式栈压入：满则翻倍扩容，失败返回 -1（调用方按
 * OOM 泄漏处理，不递归）。 */
static int ast_stack_push(struct anode ***stp, size_t *topp, size_t *capp, struct anode *n)
{
    if (*topp == *capp) {
        size_t ncap = *capp * 2;
        struct anode **ns = realloc(*stp, ncap * sizeof(*ns));
        if (!ns) return -1;
        *stp = ns;
        *capp = ncap;
    }
    (*stp)[(*topp)++] = n;
    return 0;
}

static void ast_free(struct anode *n)
{
    /* 迭代释放：左深 A_CAT/A_ALT 链可达数十万节点（平坦长字面量经
     * parse_concat 左折叠、长分支链经 parse_alt 左折叠），递归释放
     * 在 ASan 下约 3–4k 节点即栈溢出（2026-12-09h，与 emit_node 同
     * 根；N1 的括号深度上限兜不住它，parse_concat/parse_alt 本身
     * 是循环、无嵌套）。显式栈在堆上扩容，不消耗调用栈；扩容 OOM
     * 时宁可泄漏余树也不递归崩溃。 */
    if (!n) return;
    size_t cap = 64, top = 0;
    struct anode **st = malloc(cap * sizeof(*st));
    if (!st) return;
    st[top++] = n;
    while (top > 0) {
        struct anode *c = st[--top];
        if (c->l && ast_stack_push(&st, &top, &cap, c->l) != 0) { free(st); return; }
        if (c->r && ast_stack_push(&st, &top, &cap, c->r) != 0) { free(st); return; }
        free(c);
    }
    free(st);
}

static void cls_set(struct anode *n, int c) { n->cls[(c >> 3) & 31] |= (unsigned char)(1u << (c & 7)); }
static void cls_range(struct anode *n, int a, int b) { for (int c = a; c <= b; c++) cls_set(n, c); }

static void cls_fold_icase(struct anode *n)
{
    for (int c = 'a'; c <= 'z'; c++)
        if (n->cls[(c >> 3) & 31] & (1u << (c & 7))) cls_set(n, c - 'a' + 'A');
    for (int c = 'A'; c <= 'Z'; c++)
        if (n->cls[(c >> 3) & 31] & (1u << (c & 7))) cls_set(n, c - 'A' + 'a');
}

static int cls_apply_posix_class(struct anode *n, const char *name, size_t len)
{
    char buf[16];
    if (len >= sizeof(buf)) return -1;
    memcpy(buf, name, len);
    buf[len] = '\0';
    if (strcmp(buf, "alpha") == 0) { cls_range(n, 'a', 'z'); cls_range(n, 'A', 'Z'); }
    else if (strcmp(buf, "digit") == 0) cls_range(n, '0', '9');
    else if (strcmp(buf, "alnum") == 0) { cls_range(n, '0', '9'); cls_range(n, 'a', 'z'); cls_range(n, 'A', 'Z'); }
    else if (strcmp(buf, "upper") == 0) cls_range(n, 'A', 'Z');
    else if (strcmp(buf, "lower") == 0) cls_range(n, 'a', 'z');
    else if (strcmp(buf, "xdigit") == 0) { cls_range(n, '0', '9'); cls_range(n, 'a', 'f'); cls_range(n, 'A', 'F'); }
    else if (strcmp(buf, "space") == 0) { const char *s = " \t\n\v\f\r"; while (*s) cls_set(n, (unsigned char)*s++); }
    else if (strcmp(buf, "blank") == 0) { cls_set(n, ' '); cls_set(n, '\t'); }
    else if (strcmp(buf, "cntrl") == 0) { cls_range(n, 0, 31); cls_set(n, 127); }
    else if (strcmp(buf, "print") == 0) cls_range(n, 32, 126);
    else if (strcmp(buf, "graph") == 0) cls_range(n, 33, 126);
    else if (strcmp(buf, "punct") == 0) {
        for (int c = 33; c <= 126; c++)
            if (!isalnum((unsigned char)c) && c != ' ') cls_set(n, c);
    } else return -1;
    return 0;
}

static struct anode *make_class_from(int kind, int neg)
{
    struct anode *n = new_node(A_CLASS);
    if (!n) return NULL;
    n->neg = neg;
    if (kind == 'w') { cls_range(n, 'a', 'z'); cls_range(n, 'A', 'Z'); cls_range(n, '0', '9'); cls_set(n, '_'); }
    if (kind == 's') { const char *s = " \t\n\v\f\r"; while (*s) cls_set(n, (unsigned char)*s++); }
    return n;
}

static struct anode *parse_alt(struct parser *ps);

static struct anode *parse_class(struct parser *ps)
{
    /* ps->p 指向 '[' */
    struct anode *n = new_node(A_CLASS);
    if (!n) { ps->err = 1; return NULL; }
    ps->p++;
    if (*ps->p == '^') { n->neg = 1; ps->p++; }
    int first = 1;
    if (*ps->p == ']') { cls_set(n, ']'); ps->p++; first = 0; }
    while (*ps->p && (*ps->p != ']' || first)) {
        first = 0;
        if (ps->p[0] == '[' && ps->p[1] == ':') {
            const char *end = strstr(ps->p + 2, ":]");
            if (!end) { ps->err = 1; return n; }
            if (cls_apply_posix_class(n, ps->p + 2, (size_t)(end - (ps->p + 2))) != 0) {
                ps->err = 1;
                return n;
            }
            ps->p = end + 2;
            continue;
        }
        /* 括号表达式内反斜杠是普通字符（POSIX），不做转义处理 */
        unsigned char lo = (unsigned char)*ps->p++;
        if (ps->p[0] == '-' && ps->p[1] && ps->p[1] != ']') {
            ps->p++;
            unsigned char hi = (unsigned char)*ps->p++;
            if (hi < lo) { ps->err = 1; return n; }
            cls_range(n, lo, hi);
        } else {
            cls_set(n, lo);
        }
    }
    if (*ps->p != ']') { ps->err = 1; return n; }
    ps->p++;
    if (ps->cflags & REG_ICASE) cls_fold_icase(n);
    return n;
}

static struct anode *parse_atom(struct parser *ps)
{
    char c = *ps->p;
    if (c == '(') {
        /* deep6 N1：嵌套深度达上限即编译错误，不再递归（见文件头
         * CCS_REG_MAX_DEPTH 注释）。ps->depth 在此分支外仍是 glibc
         * 口径的语义位（深度 0 的 ')' 当字面），上限判定不改变它。 */
        if (ps->depth >= CCS_REG_MAX_DEPTH) { ps->err = 1; return new_node(A_EMPTY); }
        ps->p++;
        ps->nsub++;
        ps->depth++;
        struct anode *inner = parse_alt(ps);
        ps->depth--;
        if (ps->err) return inner;
        if (*ps->p != ')') { ps->err = 1; return inner; }
        ps->p++;
        return inner;
    }
    if (c == '[') return parse_class(ps);
    if (c == '{') { ps->err = 1; return new_node(A_EMPTY); } /* 无前置原子的区间：编译错误（glibc 口径） */
    if (c == '.') { ps->p++; return new_node(A_ANY); }
    /* ^ / $ 在 glibc ERE 中恒为行首/行尾锚点，与出现位置无关
     * （高-6 对齐）：中段的 ^ $ 不是字面字符，如 a^b 永不匹配。 */
    if (c == '^') { ps->p++; return new_node(A_BOL); }
    if (c == '$') { ps->p++; return new_node(A_EOL); }
    /* 未配平的 ')'（仅深度 0 可达，组内 ')' 由 parse_concat 截停）：
     * glibc 当字面字符（高-6 对齐）。 */
    if (c == ')') {
        ps->p++;
        struct anode *n = new_node(A_CHAR);
        if (n) n->c = ')';
        return n;
    }
    /* 无前置原子的量词 * + ?：glibc 报编译错误（差分语料对齐）。 */
    if (c == '*' || c == '+' || c == '?') {
        ps->err = 1;
        return new_node(A_EMPTY);
    }
    if (c == '\\') {
        char e = ps->p[1];
        if (!e) { ps->err = 1; return new_node(A_EMPTY); }
        ps->p += 2;
        struct anode *n;
        switch (e) {
        case 'b': n = new_node(A_WB); if (n) n->c = 0; return n;
        case 'B': n = new_node(A_WB); if (n) n->c = 1; return n;
        case '<': n = new_node(A_WB); if (n) n->c = 2; return n;
        case '>': n = new_node(A_WB); if (n) n->c = 3; return n;
        case 'w': return make_class_from('w', 0);
        case 'W': return make_class_from('w', 1);
        case 's': return make_class_from('s', 0);
        case 'S': return make_class_from('s', 1);
        default:
            n = new_node(A_CHAR);
            if (n) n->c = (unsigned char)e;
            return n;
        }
    }
    /* 其余字符（含无前置原子的 * + ?）一律按字面 */
    ps->p++;
    struct anode *n = new_node(A_CHAR);
    if (n) n->c = (unsigned char)c;
    return n;
}

/* 在 ps->p 处（指向 '{'）解析 {m} / {m,} / {,n} / {m,n} / {,}。
 * 与 glibc ERE 口径对齐：量词位置的 '{' 必须构成完整合法区间，
 * 任何畸形（未闭合、空、m>n、超过 RE_DUP_MAX=32767）都是编译错误
 * ——不存在「字面 {」的回退（转义 \{ 才是字面）；唯一的空缺省是
 * {,}，等价于 {0,}。成功返回 1，畸形返回 0（调用方置 err）。 */
static int parse_interval(struct parser *ps, int *m_out, int *n_out)
{
    const char *p = ps->p + 1;
    long m = 0, n = 0;
    int have_m = 0, have_n = 0;
    while (isdigit((unsigned char)*p)) {
        m = m * 10 + (*p - '0');
        if (m > 100000) return 0;
        p++;
        have_m = 1;
    }
    if (*p == ',') {
        p++;
        while (isdigit((unsigned char)*p)) {
            n = n * 10 + (*p - '0');
            if (n > 100000) return 0;
            p++;
            have_n = 1;
        }
        if (!have_m && !have_n) { m = 0; n = -1; } /* {,} == {0,}（glibc 口径） */
        if (!have_n) n = -1;
        if (!have_m) m = 0;
    } else {
        if (!have_m) return 0;
        n = m;
    }
    if (*p != '}') return 0;
    p++;
    if (n >= 0 && n < m) return 0;
    if (m > 32767 || n > 32767) return 0; /* glibc RE_DUP_MAX（高-6 对齐） */
    ps->p = p;
    *m_out = (int)m;
    *n_out = (int)n;
    return 1;
}

static struct anode *parse_repeat(struct parser *ps)
{
    struct anode *atom = parse_atom(ps);
    if (ps->err || !atom) return atom;
    for (;;) {
        char c = *ps->p;
        if (c == '*' || c == '+' || c == '?') {
            ps->p++;
            struct anode *n = new_node(c == '*' ? A_STAR : c == '+' ? A_PLUS : A_QUEST);
            if (!n) { ps->err = 1; return atom; }
            n->l = atom;
            atom = n;
        } else if (c == '{') {
            int m, nn;
            if (parse_interval(ps, &m, &nn)) {
                struct anode *n = new_node(A_REP);
                if (!n) { ps->err = 1; return atom; }
                n->l = atom;
                n->m = m;
                n->n = nn;
                atom = n;
            } else {
                ps->err = 1; /* 畸形区间：glibc 口径为编译错误 */
                return atom;
            }
        } else {
            break;
        }
    }
    return atom;
}

static struct anode *parse_concat(struct parser *ps)
{
    struct anode *acc = NULL;
    while (*ps->p && *ps->p != '|' && !(*ps->p == ')' && ps->depth > 0) && !ps->err) {
        struct anode *a = parse_repeat(ps);
        if (ps->err) { ast_free(a); return acc; }
        if (!acc) {
            acc = a;
        } else {
            struct anode *n = new_node(A_CAT);
            if (!n) { ps->err = 1; ast_free(a); return acc; }
            n->l = acc;
            n->r = a;
            acc = n;
        }
    }
    if (!acc) acc = new_node(A_EMPTY);
    return acc;
}

static struct anode *parse_alt(struct parser *ps)
{
    struct anode *left = parse_concat(ps);
    while (*ps->p == '|' && !ps->err) {
        ps->p++;
        struct anode *right = parse_concat(ps);
        struct anode *n = new_node(A_ALT);
        if (!n) { ps->err = 1; ast_free(right); return left; }
        n->l = left;
        n->r = right;
        left = n;
    }
    return left;
}

/* ---------- 编译（AST → NFA 指令） ---------- */
struct patch { int idx, field; };
struct frag { int start; struct patch *outs; int nouts, capouts; };
struct emitter { struct ccs_regprog *prog; int err; };

#ifdef CCS_COMPAT_TEST_HOOK
/* 自检故障注入（低-13）：frag outs 扩容的 realloc 成功预算。>=0 时
 * 每次成功扩容扣 1，扣完后扩容模拟失败（不调 realloc、返回 NULL）；
 * 默认 -1 不干预。仅自检构建经 Makefile 定义此宏，产品路径从不
 * 写它（恒为 -1）。 */
int ccs_compat_frag_budget = -1;
#endif

static void frag_push_out(struct emitter *e, struct frag *f, int idx, int field)
{
    if (e->err) return; /* 编译已失败：见错即停，不再写入 */
    if (f->nouts == f->capouts) {
        int ncap = f->capouts ? f->capouts * 2 : 4;
        struct patch *np;
#ifdef CCS_COMPAT_TEST_HOOK
        if (ccs_compat_frag_budget == 0) np = NULL; /* 注入：模拟 OOM */
        else {
            if (ccs_compat_frag_budget > 0) ccs_compat_frag_budget--;
            np = realloc(f->outs, (size_t)ncap * sizeof(struct patch));
        }
#else
        np = realloc(f->outs, (size_t)ncap * sizeof(struct patch));
#endif
        if (!np) { e->err = 1; return; } /* OOM：临时指针承接，保留原 outs/计数，编译按失败收场（低-13） */
        f->outs = np;
        f->capouts = ncap;
    }
    f->outs[f->nouts].idx = idx;
    f->outs[f->nouts].field = field;
    f->nouts++;
}

/* 指令数安全上限（高-6 对齐后保留）：指令数组按需动态扩容，不再有
 * 8192 的功能性上限；此常量只是防病态模式（如多层 {32767} 嵌套展开）
 * 把内存吃爆的熔断——单条指令约 56 字节，1M 条约 56MB。glibc 对同类
 * 病态模式同样以资源耗尽失败（实测其 a{2,32767} 在编译期即
 * 内存耗尽、进程被 OOM 杀）。 */
#define CCS_REG_MAX_INS (1 << 20)

static int emit_inst(struct emitter *e, int op)
{
    struct ccs_regprog *pr = e->prog;
    if (pr->n >= CCS_REG_MAX_INS) { e->err = 1; return 0; }
    if (pr->n == pr->cap) {
        int ncap = pr->cap ? pr->cap * 2 : 32;
        if (ncap > CCS_REG_MAX_INS) ncap = CCS_REG_MAX_INS;
        struct rinstr *ni = realloc(pr->ins, (size_t)ncap * sizeof(struct rinstr));
        if (!ni) { e->err = 1; return 0; } /* pr->ins 保持原指针（低-13） */
        pr->ins = ni;
        pr->cap = ncap;
    }
    int i = pr->n++;
    memset(&pr->ins[i], 0, sizeof(struct rinstr));
    pr->ins[i].op = op;
    pr->ins[i].x = -1;
    pr->ins[i].y = -1;
    return i;
}

static void patch_outs(struct emitter *e, struct frag *f, int target)
{
    for (int i = 0; i < f->nouts; i++) {
        if (f->outs[i].field == 0) e->prog->ins[f->outs[i].idx].x = target;
        else e->prog->ins[f->outs[i].idx].y = target;
    }
    free(f->outs);
    f->outs = NULL;
    f->nouts = f->capouts = 0;
}

static struct frag emit_node(struct emitter *e, struct anode *n);

static struct frag emit_simple(struct emitter *e, int op)
{
    int i = emit_inst(e, op);
    struct frag f = { i, NULL, 0, 0 };
    frag_push_out(e, &f, i, 0);
    return f;
}

static struct frag emit_cat(struct emitter *e, struct frag a, struct frag b)
{
    patch_outs(e, &a, b.start);
    struct frag f = { a.start, b.outs, b.nouts, b.capouts };
    return f;
}

/* 显式栈帧：emit 状态机的单步状态。type 为入栈时定好的有效类型
 * （REP 展开的 star/quest 包装以类型覆盖传入，不复制整个 anode；
 * 指向的 anode 归属 AST，帧存活期内稳定）。parent 为父帧下标
 * （-1 为根），slot 0/1 表示子结果写入父帧的 a/b。 */
struct emit_frame {
    struct anode *n;
    int type;
    int stage;
    int parent;
    int slot;
    struct frag a, b, acc;
    int i;
};

/* 入栈子帧：node 以 type 发射（type < 0 时取 node 自身类型），结果
 * 递给 parent 帧的 slot。失败置 e->err 并返回 -1。调用方须在 push
 * 后立即结束本步（扩容可能搬移 fr 数组，此后不再碰旧 f 指针）。 */
static int emit_push(struct emitter *e, struct emit_frame **frp, size_t *capp, size_t *nfrp,
                     struct anode *node, int type, int parent, int slot)
{
    struct emit_frame *fr = *frp;
    size_t cap = *capp, nfr = *nfrp;
    if (nfr == cap) {
        size_t ncap = cap * 2;
        struct emit_frame *nf = realloc(fr, ncap * sizeof(*nf));
        if (!nf) { e->err = 1; return -1; }
        fr = nf;
        cap = ncap;
    }
    struct emit_frame *c = &fr[nfr];
    c->n = node;
    c->type = type < 0 ? node->type : type;
    c->stage = 0;
    c->parent = parent;
    c->slot = slot;
    c->a.start = c->b.start = c->acc.start = 0;
    c->a.outs = c->b.outs = c->acc.outs = NULL;
    c->a.nouts = c->b.nouts = c->acc.nouts = 0;
    c->a.capouts = c->b.capouts = c->acc.capouts = 0;
    c->i = 0;
    *frp = fr;
    *capp = cap;
    *nfrp = nfr + 1;
    return 0;
}

/* 完成栈顶帧：弹出并把结果递给父帧的 a/b（slot 0/1），根帧则收为
 * 最终结果。 */
static void emit_deliver(struct emit_frame *fr, size_t *nfrp, struct frag *resultp,
                         int parent, int slot, struct frag r)
{
    (*nfrp)--;
    if (parent < 0) *resultp = r;
    else if (slot == 0) fr[parent].a = r;
    else fr[parent].b = r;
}

static struct frag emit_node(struct emitter *e, struct anode *n)
{
    /* 迭代编译：左深 AST（平坦长字面量经 parse_concat 左折叠、长分
     * 支链经 parse_alt 左折叠、连续量词层层包装）可达数十万节点，
     * 递归 emit 在 ASan 下约 3–4k 节点即栈溢出（2026-12-09h，种子
     * 023-long-literal；N1 的括号深度上限兜不住它，parse_concat 本
     * 身是循环、无嵌套）。显式栈帧状态机与递归版逐指令同序发射，
     * 语义不变；栈数组在堆上扩容，不消耗调用栈。e->err 置位即停，
     * 调用方 ccs_regcomp 按编译失败收场（与递归版 unwind 后同一
     * 结局）。 */
    size_t cap = 64, nfr = 0;
    struct emit_frame *fr = malloc(cap * sizeof(*fr));
    if (!fr) { e->err = 1; return emit_simple(e, RI_JMP); }
    fr[0].n = n;
    fr[0].type = n->type;
    fr[0].stage = 0;
    fr[0].parent = -1;
    fr[0].slot = -1;
    fr[0].a.start = fr[0].b.start = fr[0].acc.start = 0;
    fr[0].a.outs = fr[0].b.outs = fr[0].acc.outs = NULL;
    fr[0].a.nouts = fr[0].b.nouts = fr[0].acc.nouts = 0;
    fr[0].a.capouts = fr[0].b.capouts = fr[0].acc.capouts = 0;
    fr[0].i = 0;
    nfr = 1;
    struct frag result = { 0, NULL, 0, 0 };
    while (nfr > 0 && !e->err) {
        struct emit_frame *f = &fr[nfr - 1];
        switch (f->type) {
        case A_EMPTY:
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_simple(e, RI_JMP));
            break;
        case A_CHAR: {
            int i = emit_inst(e, RI_CHAR);
            e->prog->ins[i].c = f->n->c;
            struct frag r = { i, NULL, 0, 0 };
            frag_push_out(e, &r, i, 0);
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            break;
        }
        case A_ANY:
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_simple(e, RI_ANY));
            break;
        case A_CLASS: {
            int i = emit_inst(e, RI_CLASS);
            memcpy(e->prog->ins[i].cls, f->n->cls, 32);
            e->prog->ins[i].neg = f->n->neg;
            struct frag r = { i, NULL, 0, 0 };
            frag_push_out(e, &r, i, 0);
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            break;
        }
        case A_BOL:
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_simple(e, RI_BOL));
            break;
        case A_EOL:
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_simple(e, RI_EOL));
            break;
        case A_WB: {
            int i = emit_inst(e, RI_WB);
            e->prog->ins[i].c = f->n->c;
            struct frag r = { i, NULL, 0, 0 };
            frag_push_out(e, &r, i, 0);
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            break;
        }
        case A_CAT:
            if (f->stage == 0) {
                f->stage = 1;
                if (emit_push(e, &fr, &cap, &nfr, f->n->l, -1, (int)(nfr - 1), 0) != 0) break;
            } else if (f->stage == 1) {
                f->stage = 2;
                if (emit_push(e, &fr, &cap, &nfr, f->n->r, -1, (int)(nfr - 1), 1) != 0) break;
            } else {
                emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_cat(e, f->a, f->b));
            }
            break;
        case A_ALT:
            if (f->stage == 0) {
                f->stage = 1;
                if (emit_push(e, &fr, &cap, &nfr, f->n->l, -1, (int)(nfr - 1), 0) != 0) break;
            } else if (f->stage == 1) {
                f->stage = 2;
                if (emit_push(e, &fr, &cap, &nfr, f->n->r, -1, (int)(nfr - 1), 1) != 0) break;
            } else {
                int s = emit_inst(e, RI_SPLIT);
                e->prog->ins[s].x = f->a.start;
                e->prog->ins[s].y = f->b.start;
                struct frag r = { s, f->a.outs, f->a.nouts, f->a.capouts };
                for (int i = 0; i < f->b.nouts; i++)
                    frag_push_out(e, &r, f->b.outs[i].idx, f->b.outs[i].field);
                free(f->b.outs);
                emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            }
            break;
        case A_STAR:
            if (f->stage == 0) {
                f->stage = 1;
                if (emit_push(e, &fr, &cap, &nfr, f->n->l, -1, (int)(nfr - 1), 0) != 0) break;
            } else {
                int s = emit_inst(e, RI_SPLIT);
                e->prog->ins[s].x = f->a.start;
                patch_outs(e, &f->a, s);
                struct frag r = { s, NULL, 0, 0 };
                frag_push_out(e, &r, s, 1);
                emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            }
            break;
        case A_PLUS:
            if (f->stage == 0) {
                f->stage = 1;
                if (emit_push(e, &fr, &cap, &nfr, f->n->l, -1, (int)(nfr - 1), 0) != 0) break;
            } else {
                int s = emit_inst(e, RI_SPLIT);
                e->prog->ins[s].x = f->a.start;
                patch_outs(e, &f->a, s);
                struct frag r = { f->a.start, NULL, 0, 0 };
                frag_push_out(e, &r, s, 1);
                emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            }
            break;
        case A_QUEST:
            if (f->stage == 0) {
                f->stage = 1;
                if (emit_push(e, &fr, &cap, &nfr, f->n->l, -1, (int)(nfr - 1), 0) != 0) break;
            } else {
                int s = emit_inst(e, RI_SPLIT);
                e->prog->ins[s].x = f->a.start;
                struct frag r = { s, f->a.outs, f->a.nouts, f->a.capouts };
                frag_push_out(e, &r, s, 1);
                emit_deliver(fr, &nfr, &result, f->parent, f->slot, r);
            }
            break;
        case A_REP:
            if (f->stage == 0) {
                f->acc = emit_simple(e, RI_JMP); /* 空前缀 */
                f->i = 0;
                f->stage = 1;
            } else if (f->stage == 1) {
                if (f->i < f->n->m) {
                    f->stage = 2;
                    if (emit_push(e, &fr, &cap, &nfr, f->n->l, -1, (int)(nfr - 1), 1) != 0) break;
                } else {
                    f->stage = 3;
                }
            } else if (f->stage == 2) {
                f->acc = emit_cat(e, f->acc, f->b);
                f->i++;
                f->stage = 1;
            } else if (f->stage == 3) {
                if (f->n->n < 0) {
                    /* {m,}：再发一次 star 包装（递归版 {0,} 与 {m>0,}
                     * 两分支相同，合一）。包装不复制 anode，子帧以
                     * 类型覆盖 A_STAR 指向同一 REP 节点。 */
                    f->stage = 4;
                    if (emit_push(e, &fr, &cap, &nfr, f->n, A_STAR, (int)(nfr - 1), 1) != 0) break;
                } else {
                    f->i = f->n->m;
                    f->stage = 5;
                }
            } else if (f->stage == 4) {
                emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_cat(e, f->acc, f->b));
            } else if (f->stage == 5) {
                if (f->i < f->n->n) {
                    f->stage = 6;
                    if (emit_push(e, &fr, &cap, &nfr, f->n, A_QUEST, (int)(nfr - 1), 1) != 0) break;
                } else {
                    emit_deliver(fr, &nfr, &result, f->parent, f->slot, f->acc);
                }
            } else { /* stage 6：quest 包装已回 */
                f->acc = emit_cat(e, f->acc, f->b);
                f->i++;
                f->stage = 5;
            }
            break;
        default:
            e->err = 1;
            emit_deliver(fr, &nfr, &result, f->parent, f->slot, emit_simple(e, RI_JMP));
            break;
        }
    }
    free(fr);
    if (e->err) return emit_simple(e, RI_JMP);
    return result;
}

/* ---------- 执行（Pike VM，带每线程起始偏移以回填整体区间） ---------- */
struct vset {
    int *list;      /* 当前集合中的「消费/匹配」指令 */
    int n;
    int *vis;       /* 每条指令的访问代（闭包去重） */
    int *tstart;    /* 每条指令当前线程的匹配起始偏移 */
    int *listed;    /* 是否已进入 list 的代标记 */
    int gen;
};

static int is_word_ch(unsigned char c) { return isalnum(c) || c == '_'; }

static int assert_ok(struct ccs_regprog *pr, struct rinstr *in,
                     const char *s, long pos, long len, int eflags)
{
    switch (in->op) {
    case RI_BOL:
        if (pos == 0) return !(eflags & REG_NOTBOL);
        return (pr->cflags & REG_NEWLINE) && s[pos - 1] == '\n';
    case RI_EOL:
        if (pos == len) return !(eflags & REG_NOTEOL);
        return (pr->cflags & REG_NEWLINE) && s[pos] == '\n';
    case RI_WB: {
        int prev = pos > 0 && is_word_ch((unsigned char)s[pos - 1]);
        int next = pos < len && is_word_ch((unsigned char)s[pos]);
        switch (in->c) {
        case 0: return prev != next;    /* \b */
        case 1: return prev == next;    /* \B */
        case 2: return !prev && next;   /* \< */
        default: return prev && !next;  /* \> */
        }
    }
    default:
        return 0;
    }
}

static void add_state(struct ccs_regprog *pr, struct vset *vs, int pc, int start,
                      const char *s, long pos, long len, int eflags)
{
    if (pc < 0) return;
    if (vs->vis[pc] == vs->gen) {
        if (start >= vs->tstart[pc]) return;
        /* 更小的起始偏移胜出：更新并重新展开（后继的起始随之变小） */
        vs->tstart[pc] = start;
    } else {
        vs->vis[pc] = vs->gen;
        vs->tstart[pc] = start;
    }
    struct rinstr *in = &pr->ins[pc];
    switch (in->op) {
    case RI_JMP:
        add_state(pr, vs, in->x, start, s, pos, len, eflags);
        return;
    case RI_SPLIT:
        add_state(pr, vs, in->x, start, s, pos, len, eflags);
        add_state(pr, vs, in->y, start, s, pos, len, eflags);
        return;
    case RI_BOL:
    case RI_EOL:
    case RI_WB:
        if (assert_ok(pr, in, s, pos, len, eflags))
            add_state(pr, vs, in->x, start, s, pos, len, eflags);
        return;
    default:
        if (vs->listed[pc] != vs->gen) {
            vs->listed[pc] = vs->gen;
            vs->list[vs->n++] = pc;
        }
        return;
    }
}

static int inst_matches(struct ccs_regprog *pr, struct rinstr *in, unsigned char c)
{
    switch (in->op) {
    case RI_CHAR:
        if (c == (unsigned char)in->c) return 1;
        if (pr->cflags & REG_ICASE)
            return tolower(c) == tolower((unsigned char)in->c);
        return 0;
    case RI_ANY:
        return !((pr->cflags & REG_NEWLINE) && c == '\n');
    case RI_CLASS: {
        int bit = (in->cls[(c >> 3) & 31] >> (c & 7)) & 1;
        if (in->neg) {
            if ((pr->cflags & REG_NEWLINE) && c == '\n') return 0;
            return !bit;
        }
        return bit;
    }
    default:
        return 0;
    }
}

int ccs_regcomp(ccs_regex_t *preg, const char *pattern, int cflags)
{
    if (!preg || !pattern) return REG_BADPAT;
    preg->prog = NULL;
    preg->re_nsub = 0;
    struct parser ps;
    ps.p = pattern;
    ps.err = 0;
    ps.cflags = cflags;
    ps.nsub = 0;
    ps.depth = 0;
    struct anode *ast = parse_alt(&ps);
    if (!ps.err && *ps.p) ps.err = 1; /* 残留兜底（正常路径不应发生） */
    if (ps.err || !ast) {
        ast_free(ast);
        return REG_BADPAT;
    }
    struct ccs_regprog *prog = calloc(1, sizeof(*prog));
    if (!prog) { ast_free(ast); return REG_BADPAT; }
    prog->cflags = cflags;
    /* 预分配指令数组：保证 emit 失败（OOM）后调用方写 ins[i] 时指针
     * 永不为 NULL（低-13 的 emit_inst 路径）。 */
    prog->ins = malloc(32 * sizeof(struct rinstr));
    if (!prog->ins) { free(prog); ast_free(ast); return REG_BADPAT; }
    prog->cap = 32;
    prog->start = 0;
    struct emitter e;
    e.prog = prog;
    e.err = 0;
    struct frag f = emit_node(&e, ast);
    if (!e.err) {
        int mi = emit_inst(&e, RI_MATCH);
        patch_outs(&e, &f, mi);
        prog->start = f.start;
    }
    ast_free(ast);
    if (e.err) {
        free(prog->ins);
        free(prog);
        return REG_BADPAT;
    }
    preg->prog = prog;
    preg->re_nsub = ps.nsub;
    return 0;
}

int ccs_regexec(const ccs_regex_t *preg, const char *string,
                size_t nmatch, ccs_regmatch_t *pmatch, int eflags)
{
    if (!preg || !preg->prog || !string) return REG_NOMATCH;
    struct ccs_regprog *pr = (struct ccs_regprog *)preg->prog;
    long len = (long)strlen(string);
    struct vset cur, nxt;
    memset(&cur, 0, sizeof(cur));
    memset(&nxt, 0, sizeof(nxt));
    cur.list = malloc((size_t)pr->n * sizeof(int));
    nxt.list = malloc((size_t)pr->n * sizeof(int));
    cur.vis = calloc((size_t)pr->n, sizeof(int));
    nxt.vis = calloc((size_t)pr->n, sizeof(int));
    cur.tstart = malloc((size_t)pr->n * sizeof(int));
    nxt.tstart = malloc((size_t)pr->n * sizeof(int));
    cur.listed = calloc((size_t)pr->n, sizeof(int));
    nxt.listed = calloc((size_t)pr->n, sizeof(int));
    if (!cur.list || !nxt.list || !cur.vis || !nxt.vis ||
        !cur.tstart || !nxt.tstart || !cur.listed || !nxt.listed) {
        free(cur.list); free(nxt.list); free(cur.vis); free(nxt.vis);
        free(cur.tstart); free(nxt.tstart); free(cur.listed); free(nxt.listed);
        return REG_NOMATCH;
    }
    long best_start = -1, best_end = -1;
    cur.gen = 1;
    nxt.gen = 1;
    for (long pos = 0;; pos++) {
        /* 注入新起点（已有更优候选后，更大起点不可能胜出，跳过注入） */
        if (best_start < 0 || pos <= best_start)
            add_state(pr, &cur, pr->start, (int)pos, string, pos, len, eflags);
        for (int i = 0; i < cur.n; i++) {
            int pc = cur.list[i];
            if (pr->ins[pc].op == RI_MATCH) {
                long st = cur.tstart[pc];
                if (best_start < 0 || st < best_start ||
                    (st == best_start && pos > best_end)) {
                    best_start = st;
                    best_end = pos;
                }
            }
        }
        if (pos == len) break;
        if (cur.n == 0 && best_start >= 0) break;
        nxt.n = 0;
        nxt.gen++;
        unsigned char c = (unsigned char)string[pos];
        for (int i = 0; i < cur.n; i++) {
            int pc = cur.list[i];
            struct rinstr *in = &pr->ins[pc];
            if (in->op == RI_MATCH) continue;
            if (inst_matches(pr, in, c))
                add_state(pr, &nxt, in->x, cur.tstart[pc], string, pos + 1, len, eflags);
        }
        struct vset tmp = cur;
        cur = nxt;
        nxt = tmp;
    }
    free(cur.list); free(nxt.list); free(cur.vis); free(nxt.vis);
    free(cur.tstart); free(nxt.tstart); free(cur.listed); free(nxt.listed);
    if (best_start < 0) return REG_NOMATCH;
    if (pmatch && nmatch > 0) {
        pmatch[0].rm_so = best_start;
        pmatch[0].rm_eo = best_end;
        for (size_t i = 1; i < nmatch; i++) {
            pmatch[i].rm_so = -1;
            pmatch[i].rm_eo = -1;
        }
    }
    return 0;
}

void ccs_regfree(ccs_regex_t *preg)
{
    if (!preg || !preg->prog) return;
    struct ccs_regprog *pr = (struct ccs_regprog *)preg->prog;
    free(pr->ins);
    free(pr);
    preg->prog = NULL;
}
#endif /* CCS_COMPAT_REGEX */

/* ================= Windows 小函数 ================= */
#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <errno.h>
#include <wincrypt.h> /* CryptGenRandom（D4-P1-7 ccs_win_random_bytes） */
#include <stdint.h> /* SIZE_MAX：ccs_getline 扩容守卫（D4-P2-09） */

static int win_temp_candidate(char *buf, size_t cap, const char *cand)
{
    /* MSYS2 形态 /c/Users/... 译成 C:/Users/... 再验（原生进程
     * 读到的 USERPROFILE/TEMP 可能已被 MSYS2 转成 POSIX 形）。 */
    char xlated[MAX_PATH];
    if (cand && cand[0] == '/' &&
        ((cand[1] >= 'a' && cand[1] <= 'z') ||
         (cand[1] >= 'A' && cand[1] <= 'Z')) &&
        (cand[2] == '/' || cand[2] == '\0') &&
        strlen(cand) + 2 < sizeof(xlated)) {
        xlated[0] = cand[1];
        xlated[1] = ':';
        strcpy(xlated + 2, cand + 2);
        if (!xlated[2]) strcpy(xlated + 2, "/");
        cand = xlated;
    }
    if (!ccs_win_drive_abs_path(cand)) return -1;
    DWORD a = GetFileAttributesA(cand);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY))
        return -1;
    size_t len = strlen(cand);
    while (len > 3 && (cand[len - 1] == '\\' || cand[len - 1] == '/')) len--;
    if (len + 1 > cap) return -1;
    memcpy(buf, cand, len);
    buf[len] = '\0';
    return 0;
}

int ccs_win_temp_dir(char *buf, size_t cap)
{
    if (!buf || cap < 2) return -1;
    char cand[MAX_PATH];
    const char *env_names[] = { "TMP", "TEMP" };
    for (size_t i = 0; i < sizeof(env_names) / sizeof(env_names[0]); i++) {
        const char *v = getenv(env_names[i]);
        if (v && *v && win_temp_candidate(buf, cap, v) == 0) return 0;
    }
    if (GetTempPathA(sizeof(cand), cand) &&
        win_temp_candidate(buf, cap, cand) == 0) return 0;
    const char *up = getenv("USERPROFILE");
    if (up && *up &&
        snprintf(cand, sizeof(cand), "%s\\AppData\\Local\\Temp", up) <
            (int)sizeof(cand) &&
        win_temp_candidate(buf, cap, cand) == 0) return 0;
    if (GetWindowsDirectoryA(cand, sizeof(cand))) {
        size_t len = strlen(cand);
        if (len + 6 < sizeof(cand)) {
            memcpy(cand + len, "\\Temp", 6);
            if (win_temp_candidate(buf, cap, cand) == 0) return 0;
        }
    }
    /* 不回落 "."：相对路径会让 selftest 沙箱/快照登记整体被
     * txn_path_safe 拒绝且症状远离根因（CI run #27 候选根因）。
     * 无可用临时目录即诚实失败，调用方各自 fail-hard/降级。 */
    return -1;
}

long ccs_getline(char **lineptr, size_t *n, FILE *stream)
{
    if (!lineptr || !n || !stream) return -1;
    if (!*lineptr || *n == 0) {
        *n = 128;
        *lineptr = malloc(*n);
        if (!*lineptr) return -1;
    }
    size_t len = 0;
    int c;
    while ((c = fgetc(stream)) != EOF) {
        if (len + 1 >= *n) {
            /* D4-P2-09：倍增扩容溢出守卫（照 sb_reserve 口径）：*n 翻倍
             * 会溢出时拒绝继续增长（返回 -1，调用方按行读失败处理）。 */
            if (*n > SIZE_MAX / 2) return -1;
            size_t nn = *n * 2;
            char *nb = realloc(*lineptr, nn);
            if (!nb) return -1;
            *lineptr = nb;
            *n = nn;
        }
        (*lineptr)[len++] = (char)c;
        if (c == '\n') break;
    }
    if (len == 0) return -1;
    (*lineptr)[len] = '\0';
    return (long)len;
}

int ccs_setenv(const char *name, const char *value, int overwrite)
{
    if (!name || !*name) return -1;
    if (!overwrite && getenv(name)) return 0;
    return _putenv_s(name, value ? value : "") == 0 ? 0 : -1;
}

int ccs_unsetenv(const char *name)
{
    if (!name || !*name) return -1;
    return _putenv_s(name, "") == 0 ? 0 : -1; /* MSVC CRT：空值即删除 */
}

char *ccs_mkdtemp(char *tpl)
{
    size_t len = strlen(tpl);
    if (len < 6 || strcmp(tpl + len - 6, "XXXXXX") != 0) return NULL;
    static const char cs[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    static unsigned long ctr = 0;
    unsigned long long v = (unsigned long long)GetTickCount64() ^
                           ((unsigned long long)GetCurrentProcessId() << 32) ^
                           (++ctr * 0x9E3779B97F4A7C15ull);
    for (int tries = 0; tries < 100; tries++) {
        char *x = tpl + len - 6;
        for (int i = 0; i < 6; i++) {
            v = v * 6364136223846793005ull + 1442695040888963407ull;
            x[i] = cs[(v >> 33) % 62];
        }
        if (_mkdir(tpl) == 0) return tpl;
        if (errno != EEXIST) return NULL;
    }
    return NULL;
}

static int win_user_rid(void)
{
    HANDLE tok = NULL;
    int rid = 1;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        DWORD need = 0;
        GetTokenInformation(tok, TokenUser, NULL, 0, &need);
        if (need) {
            TOKEN_USER *tu = malloc(need);
            if (tu && GetTokenInformation(tok, TokenUser, tu, need, &need)) {
                SID *sid = (SID *)tu->User.Sid;
                UCHAR cnt = *GetSidSubAuthorityCount(sid);
                if (cnt) rid = (int)*GetSidSubAuthority(sid, cnt - 1);
            }
            free(tu);
        }
        CloseHandle(tok);
    }
    return rid;
}

static int win_elevated(void)
{
    HANDLE tok = NULL;
    int el = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_ELEVATION ev;
        DWORD sz = 0;
        if (GetTokenInformation(tok, TokenElevation, &ev, sizeof(ev), &sz))
            el = ev.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    return el;
}

int ccs_getuid(void) { return win_user_rid(); }
int ccs_geteuid(void) { return win_elevated() ? 0 : win_user_rid(); }

/* D4-P1-7：CryptGenRandom 密码学随机字节（PROV_RSA_FULL +
 * CRYPT_VERIFYCONTEXT，不建密钥容器）。n 超 DWORD 上限直接拒绝。
 * 未在真机验证（无 MinGW、未编译）。 */
int ccs_win_random_bytes(unsigned char *buf, size_t n)
{
    HCRYPTPROV h = 0;
    BOOL ok;
    if (!buf) return -1;
    if (n == 0) return 0;
    if (n > 0xFFFFFFFFu) return -1;
    if (!CryptAcquireContextA(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return -1;
    ok = CryptGenRandom(h, (DWORD)n, buf);
    CryptReleaseContext(h, 0);
    return ok ? 0 : -1;
}

/* D4-P2-30：末级是否为重解析点。GetFileAttributes 不跟随末级链接，
 * 返回属性含 FILE_ATTRIBUTE_REPARSE_POINT 即为重解析点（含符号链接、
 * 联接 junction、挂载点）。失败（不存在等）返回 -1，调用方 fail-closed。
 * 未在真机验证（无 MinGW、未编译）。 */
int ccs_win_is_reparse_point(const char *path)
{
    DWORD a;
    if (!path || !*path) return -1;
    a = GetFileAttributesA(path);
    if (a == INVALID_FILE_ATTRIBUTES) return -1;
    return (a & FILE_ATTRIBUTE_REPARSE_POINT) ? 1 : 0;
}
/* Windows 无 gid 概念：返回与 uid 相同的 RID 数值。仅供 Linux 测试
 * 夹具在 Windows 构建下编译/链接（linux2/linux3 组在 Windows 上不
 * 执行，见 tests/selftest.c 的 SKIP-GROUP 记账）。 */
int ccs_getgid(void) { return win_user_rid(); }
int ccs_getegid(void) { return win_user_rid(); }

/* ---- open_memstream 等价实现（临时文件背板） ---- */
struct ccs_ms_entry {
    FILE *f;
    char **bufp;
    size_t *sizep;
    char path[MAX_PATH];
    struct ccs_ms_entry *next;
};
static struct ccs_ms_entry *g_ms_list;

FILE *ccs_open_memstream(char **bufp, size_t *sizep)
{
    if (!bufp || !sizep) return NULL;
    *bufp = NULL;
    *sizep = 0;
    char dir[MAX_PATH];
    if (ccs_win_temp_dir(dir, sizeof(dir)) != 0) return NULL;
    char path[MAX_PATH];
    if (!GetTempFileNameA(dir, "ccs", 0, path)) return NULL;
    FILE *f = fopen(path, "w+b");
    if (!f) { DeleteFileA(path); return NULL; }
    struct ccs_ms_entry *e = (struct ccs_ms_entry *)malloc(sizeof(*e));
    if (!e) { fclose(f); DeleteFileA(path); return NULL; }
    e->f = f;
    e->bufp = bufp;
    e->sizep = sizep;
    snprintf(e->path, sizeof(e->path), "%s", path);
    e->next = g_ms_list;
    g_ms_list = e;
    return f;
}

int ccs_fclose(FILE *f)
{
    struct ccs_ms_entry **pp = &g_ms_list;
    while (*pp && (*pp)->f != f) pp = &(*pp)->next;
    if (!*pp) return fclose(f);
    struct ccs_ms_entry *e = *pp;
    *pp = e->next;
    fflush(f);
    long sz = ftell(f);
    if (sz < 0) sz = 0;
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (buf) {
        size_t rd = fread(buf, 1, (size_t)sz, f);
        buf[rd] = '\0';
        *e->bufp = buf;
        *e->sizep = rd;
    }
    int rc = fclose(f);
    DeleteFileA(e->path);
    free(e);
    return rc;
}

int ccs_chown(const char *path, int uid, int gid)
{
    (void)path; (void)uid; (void)gid;
    return -1; /* Windows 无 uid/gid 属主语义：诚实失败（见 compat.h 说明） */
}

int ccs_symlink(const char *target, const char *linkpath)
{
    (void)target; (void)linkpath;
    return -1; /* 同上 */
}

long ccs_readlink(const char *path, char *buf, size_t bufsz)
{
    (void)path; (void)buf; (void)bufsz;
    return -1; /* 同上 */
}
#endif /* _WIN32 */
