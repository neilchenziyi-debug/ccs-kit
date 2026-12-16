/* diff.c — 小型 JSON 扫描解析（只针对 report.c 的 --json schema）。
 * 策略：扫描 {id,sev,msg} 数组，按 id 聚合最严重的 sev。字符串解析
 * 完整处理转义（\" \\ \/ \n \r \t \b \f \uXXXX 基础平面）。 */
#include "diff.h"
#include "util.h"
#include "core/registry.h"
#include "engine/engine.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 建议 5（deep11）：同 id 不只聚合最重 sev——同时保留条数与全部
 * msg（多重集），msg 全变或条数增减（最重不变）也算差异。 */
/* D-P2-8（deep12）：msg 与 sev 成对保存——只比 msg 多重集时，
 * 同 id 内 FAIL/PASS 与 msg 配对交换会被判“未变”。
 * D-P2-9：id 哈希索引（开放寻址，存 idx+1），push/find 不再线性。 */
struct id_status { char *id; char *status; char **msgs; char **sevs;
                   int nmsgs, capmsgs; };
struct id_list { struct id_status *v; int n, cap; int *index; int index_cap; };

/* sev 契约（P2-3/疑似 4，deep9）：只接受 status_name() 产出的五个
 * 大写字面量，大小写敏感——小写 "fail" 不是合法 sev，与未知 sev
 * 一样使整份报告无效，绝不按 PASS 计（假通过方向）。rank 仅用于
 * 同 id 多条目聚合取最严重者，次序与 findings_status 一致：
 * FAIL > UNSUPPORTED > MANUAL > WARN > DISABLED > PASS。未知返回 -1。 */
static int sev_rank(const char *s)
{
    if (strcmp(s, "FAIL") == 0) return 5;
    if (strcmp(s, "UNSUPPORTED") == 0) return 4;
    if (strcmp(s, "MANUAL") == 0) return 3; /* deep16 B-P1-2 */
    if (strcmp(s, "WARN") == 0) return 2;
    if (strcmp(s, "DISABLED") == 0) return 1;
    if (strcmp(s, "PASS") == 0) return 0;
    return -1;
}
static uint64_t idl_hash(const char *s)
{
    uint64_t h = 1469598103934665603ull;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++) {
        h ^= *q;
        h *= 1099511628211ull;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}
static int idl_index_find(const struct id_list *l, const char *id)
{
    if (!l->index_cap) return -1;
    size_t j = idl_hash(id) & (size_t)(l->index_cap - 1);
    while (l->index[j]) {
        int idx = l->index[j] - 1;
        if (strcmp(l->v[idx].id, id) == 0) return idx;
        j = (j + 1) & (size_t)(l->index_cap - 1);
    }
    return -1;
}
static void idl_index_add(struct id_list *l, int idx)
{
    if (!l->index_cap || (l->n + 1) * 10 >= l->index_cap * 7) {
        int ncap = l->index_cap ? l->index_cap * 2 : 64;
        int *ni = xmalloc((size_t)ncap * sizeof(int));
        memset(ni, 0, (size_t)ncap * sizeof(int));
        for (int i = 0; i < l->n; i++) {
            size_t j = idl_hash(l->v[i].id) & (size_t)(ncap - 1);
            while (ni[j]) j = (j + 1) & (size_t)(ncap - 1);
            ni[j] = i + 1;
        }
        free(l->index);
        l->index = ni;
        l->index_cap = ncap;
        if (idx < l->n) return;
    }
    size_t j = idl_hash(l->v[idx].id) & (size_t)(l->index_cap - 1);
    while (l->index[j]) j = (j + 1) & (size_t)(l->index_cap - 1);
    l->index[j] = idx + 1;
}
static void idl_push(struct id_list *l, char *id, char *status, char *msg)
{
    int found = idl_index_find(l, id);
    if (found >= 0) {
        struct id_status *e = &l->v[found];
        if (sev_rank(status) > sev_rank(e->status)) {
            free(e->status); e->status = xstrdup(status);
        }
        if (e->nmsgs == e->capmsgs) {
            e->capmsgs = e->capmsgs ? e->capmsgs * 2 : 4;
            e->msgs = xrealloc(e->msgs, (size_t)e->capmsgs * sizeof(char *));
            e->sevs = xrealloc(e->sevs, (size_t)e->capmsgs * sizeof(char *));
        }
        e->sevs[e->nmsgs] = status; /* 配对 sev 所有权入表 */
        e->msgs[e->nmsgs++] = msg;
        free(id);
        return;
    }
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 16;
        l->v = xrealloc(l->v, (size_t)l->cap * sizeof(struct id_status));
    }
    struct id_status *e = &l->v[l->n++];
    memset(e, 0, sizeof(*e));
    e->id = id;
    e->status = xstrdup(status);
    e->msgs = xmalloc(4 * sizeof(char *));
    e->sevs = xmalloc(4 * sizeof(char *));
    e->capmsgs = 4;
    e->sevs[e->nmsgs] = status;
    e->msgs[e->nmsgs++] = msg;
    idl_index_add(l, l->n - 1);
}
static void idl_free(struct id_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].id); free(l->v[i].status);
        for (int j = 0; j < l->v[i].nmsgs; j++) {
            free(l->v[i].msgs[j]);
            free(l->v[i].sevs[j]);
        }
        free(l->v[i].msgs);
        free(l->v[i].sevs);
    }
    free(l->v);
    free(l->index);
    memset(l, 0, sizeof(*l));
}
static const struct id_status *idl_find(const struct id_list *l, const char *id)
{
    int idx = idl_index_find(l, id);
    return idx >= 0 ? &l->v[idx] : NULL;
}
struct sev_msg_pair { const char *sev; const char *msg; };
static int cmp_pair(const void *a, const void *b)
{
    const struct sev_msg_pair *x = a, *y = b;
    int d = sev_rank(x->sev) - sev_rank(y->sev);
    if (d) return d;
    return strcmp(x->msg, y->msg);
}
/* (sev,msg) 配对多重集是否相同（排序后逐条比；原顺序不重要）。 */
static int msgs_equal(const struct id_status *a, const struct id_status *b)
{
    if (a->nmsgs != b->nmsgs) return 0;
    if (a->nmsgs == 0) return 1;
    struct sev_msg_pair *ca = xmalloc((size_t)a->nmsgs * sizeof(*ca));
    struct sev_msg_pair *cb = xmalloc((size_t)b->nmsgs * sizeof(*cb));
    for (int i = 0; i < a->nmsgs; i++) {
        ca[i].sev = a->sevs[i]; ca[i].msg = a->msgs[i];
        cb[i].sev = b->sevs[i]; cb[i].msg = b->msgs[i];
    }
    qsort(ca, (size_t)a->nmsgs, sizeof(*ca), cmp_pair);
    qsort(cb, (size_t)b->nmsgs, sizeof(*cb), cmp_pair);
    int eq = 1;
    for (int i = 0; i < a->nmsgs; i++)
        if (strcmp(ca[i].sev, cb[i].sev) != 0 ||
            strcmp(ca[i].msg, cb[i].msg) != 0) eq = 0;
    free(ca); free(cb);
    return eq;
}

/* U5（用户审查 2026-12-11）：原始字节须为合法 UTF-8。旧解析器把
 * 0xff、过长编码（0xc0 0xaf）等非法序列原样照收进 id/msg，身份
 * 比对随之失真。校验一串 UTF-8 序列：返回序列长度（1-4），非法
 * 返回 0。拒绝：孤立续字节、过长编码、UTF-8 编码的代理项
 * （U+D800-DFFF）、超过 U+10FFFF 的码点、截断序列。 */
static int utf8_seq_len(const unsigned char *p)
{
    unsigned cp;
    int n;
    if (p[0] < 0x80) return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF) { n = 2; cp = p[0] & 0x1F; }
    else if (p[0] >= 0xE0 && p[0] <= 0xEF) { n = 3; cp = p[0] & 0x0F; }
    else if (p[0] >= 0xF0 && p[0] <= 0xF4) { n = 4; cp = p[0] & 0x07; }
    else return 0; /* 0x80-0xC1（续字节/过长首字节）、0xF5-0xFF */
    for (int i = 1; i < n; i++) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (unsigned)(p[i] & 0x3F);
    }
    if (n == 3 && cp < 0x800) return 0;                 /* 过长 */
    if (n == 4 && (cp < 0x10000 || cp > 0x10FFFF)) return 0;
    if (cp >= 0xD800 && cp <= 0xDFFF) return 0;         /* 代理项 */
    return n;
}

/* 解析 p 指向的 JSON 字符串字面量（p 在开引号处），返回 malloc'd 解码串，
 * 并把 *endp 设到闭引号之后；失败返回 NULL。 */
static char *parse_json_string(const char *p, const char **endp)
{
    if (*p != '"') return NULL;
    p++;
    struct sbuf sb;
    sb_init(&sb);
    while (*p && *p != '"') {
        /* A9（deep8）：字符串内原始控制字符（<0x20，如制表符/0x01）
         * 不是合法 JSON，必须拒绝（旧代码原样照收）。 */
        if ((unsigned char)*p < 0x20) { sb_free(&sb); return NULL; }
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n': sb_addn(&sb, "\n", 1); break;
            case 'r': sb_addn(&sb, "\r", 1); break;
            case 't': sb_addn(&sb, "\t", 1); break;
            case 'b': sb_addn(&sb, "\b", 1); break;
            case 'f': sb_addn(&sb, "\f", 1); break;
            case '"': sb_addn(&sb, "\"", 1); break;
            case '\\': sb_addn(&sb, "\\", 1); break;
            case '/': sb_addn(&sb, "/", 1); break;
            case 'u': {
                unsigned cp = 0;
                int ok = 1;
                for (int i = 1; i <= 4; i++) {
                    char c = p[i];
                    cp <<= 4;
                    if (c >= '0' && c <= '9') cp |= (unsigned)(c - '0');
                    else if (c >= 'a' && c <= 'f') cp |= (unsigned)(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') cp |= (unsigned)(c - 'A' + 10);
                    else { ok = 0; break; }
                }
                if (ok) {
                    p += 4;
                    /* UTF-16 代理对：\uD83D\uDE00 → 单个 4 字节 UTF-8；孤立代理 → U+FFFD */
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        unsigned lo = 0; int lok = 0;
                        if (p[1] == '\\' && p[2] == 'u') {
                            lok = 1;
                            for (int i = 3; i <= 6; i++) {
                                char c = p[i]; lo <<= 4;
                                if (c >= '0' && c <= '9') lo |= (unsigned)(c - '0');
                                else if (c >= 'a' && c <= 'f') lo |= (unsigned)(c - 'a' + 10);
                                else if (c >= 'A' && c <= 'F') lo |= (unsigned)(c - 'A' + 10);
                                else { lok = 0; break; }
                            }
                        }
                        if (lok && lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            p += 6;
                        } else { sb_free(&sb); return NULL; }
                        /* P2-39（deep9）：孤立高代理项拒绝，不再解码为
                         * U+FFFD 蒙混身份（两个不同孤立代理会撞成同一
                         * id）；与非法 \u 一样整份报告无效。 */
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        sb_free(&sb); return NULL; /* 孤立低代理项 */
                    } else if (cp == 0) {
                        /* U5：\u0000 写进 C 字符串会截断身份——
                         * "a\u0000x" 与 "a" 曾被判同一 id、误报未变。
                         * 本解析器用 C 字符串承载值，故拒绝 NUL。 */
                        sb_free(&sb); return NULL;
                    }
                    char u8[4];
                    int un = 0;
                    if (cp >= 0x10000) {
                        u8[un++] = (char)(0xF0 | (cp >> 18));
                        u8[un++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                        u8[un++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        u8[un++] = (char)(0x80 | (cp & 0x3F));
                    } else if (cp < 0x80) { u8[un++] = (char)cp; }
                    else if (cp < 0x800) {
                        u8[un++] = (char)(0xC0 | (cp >> 6));
                        u8[un++] = (char)(0x80 | (cp & 0x3F));
                    } else {
                        u8[un++] = (char)(0xE0 | (cp >> 12));
                        u8[un++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        u8[un++] = (char)(0x80 | (cp & 0x3F));
                    }
                    sb_addn(&sb, u8, (size_t)un);
                } else { sb_free(&sb); return NULL; } /* A9（deep8）：
                     非法 \uXXXX（非十六进制）不再悄悄写成 "?"，直接拒绝。 */
                break;
            }
            /* A9（deep8）：JSON 只允许 " \ / b f n r t u 七种转义；
             * \x 等非法转义旧代码原样照收（把 x 写进值里），现拒绝。 */
            default: sb_free(&sb); return NULL;
            }
            p++;
        } else {
            int un = utf8_seq_len((const unsigned char *)p);
            if (un == 0) { sb_free(&sb); return NULL; } /* U5：非法 UTF-8 */
            sb_addn(&sb, p, (size_t)un);
            p += un;
        }
    }
    if (*p != '"') { sb_free(&sb); return NULL; }
    if (endp) *endp = p + 1;
    return sb.buf ? sb.buf : xstrdup("");
}

static const char *skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* M5：严格解析契约格式 [{"id":"..","sev":"..","msg":".."},...]。
 * 只接受"字符串值对象数组"，逐对象按成员解析（不再用 strstr 全文搜 "id"，
 * 避免匹配到某个字符串值内部）；每个对象必须同时有 id 与 sev；数组后不得有多余内容。
 * 任何偏差都视为无效输入（返回 -1），不静默提前停止。
 * P2-3/U5（deep9 + 用户审查 2026-12-11）契约收紧：
 *  - sev 只接受 PASS/FAIL/WARN/UNSUPPORTED/DISABLED（大小写敏感，
 *    未知/小写整份无效，不按 PASS 计）；
 *  - 同一对象内任何键重复（id/sev/msg/未知键）整份无效——旧代码
 *    首个胜出、第二个静默丢弃，身份与状态都可能被前值掩盖；
 *  - id 不得为空串；
 *  - 空数组 [] 是合法的 0 项报告（scan 0 条目时 report_print_json
 *    正是输出 []，自家产出自家须认）：与 [] 比对未变、退出 0，
 *    与非空比对按新增/消失计。 */
static int parse_report_json(const char *text, struct id_list *out)
{
    const char *p = skip_ws(text);
    if (*p != '[') return -1;
    p = skip_ws(p + 1);
    if (*p == ']') {
        p = skip_ws(p + 1);
        return *p == '\0' ? 0 : -1;           /* 空报告：0 项，合法 */
    }
    for (;;) {
        if (*p != '{') return -1;
        p = skip_ws(p + 1);
        char *id = NULL, *sev = NULL, *msg = NULL;
        char **seen = NULL;                   /* 本对象已见键（重复键拒绝） */
        int nseen = 0, capseen = 0;
        int ok = 1;
        while (*p != '}') {
            const char *e = NULL;
            char *key = parse_json_string(p, &e);
            if (!key) { ok = 0; break; }
            for (int i = 0; i < nseen; i++)
                if (strcmp(seen[i], key) == 0) ok = 0;
            if (!ok) { free(key); break; }
            if (nseen == capseen) {
                capseen = capseen ? capseen * 2 : 8;
                seen = xrealloc(seen, (size_t)capseen * sizeof(char *));
            }
            seen[nseen++] = key;              /* key 所有权转入 seen */
            p = skip_ws(e);
            if (*p != ':') { ok = 0; break; }
            p = skip_ws(p + 1);
            char *val = parse_json_string(p, &e);
            if (!val) { ok = 0; break; }
            p = skip_ws(e);
            if (strcmp(key, "id") == 0) id = val;
            else if (strcmp(key, "sev") == 0) sev = val;
            else if (strcmp(key, "msg") == 0) msg = val;
            else free(val);
            /* A9（deep8）：逗号后必须有下一个成员。旧代码消费逗号后
             * 回到循环头，见 '}' 即正常结束，于是 {"id":..,"sev":..",}
             * 这种尾逗号对象被当成合法报告接受。 */
            if (*p == ',') {
                p = skip_ws(p + 1);
                if (*p != '"') { ok = 0; break; }
            }
            else if (*p != '}') { ok = 0; break; }
        }
        for (int i = 0; i < nseen; i++) free(seen[i]);
        free(seen);
        /* deep12 建议：msg 必填（report 产出恒有 msg；缺 msg 的条目
         * 明细面不可比，整份无效）。未知键仍接受（前向兼容，
         * deep9 自测锁定），重复键已在上面拒绝。 */
        if (!ok || !id || !*id || !sev || sev_rank(sev) < 0 || !msg) {
            free(id); free(sev); free(msg); return -1;
        }
        idl_push(out, id, sev, msg);
        p = skip_ws(p + 1);                   /* 跳过 '}' */
        if (*p == ',') { p = skip_ws(p + 1); continue; }
        if (*p == ']') { p = skip_ws(p + 1); break; }
        return -1;
    }
    return *p == '\0' ? 0 : -1;
}

static int diff_lists(const struct id_list *oldl, const struct id_list *newl, FILE *out)
{
    int added = 0, removed = 0, changed = 0, same = 0;
    for (int i = 0; i < newl->n; i++) {
        const struct id_status *oe = idl_find(oldl, newl->v[i].id);
        /* B-P2-5（deep11）：id 来自不可信 JSON，单行净化后打印，
         * ESC/BEL/换行不得伪造行。 */
        if (!oe) {
            fprintf_term_line(out, "新增：%s（%s）\n", newl->v[i].id, newl->v[i].status);
            added++;
        } else if (strcmp(oe->status, newl->v[i].status) != 0) {
            fprintf_term_line(out, "状态变化：%s: %s→%s\n", newl->v[i].id,
                              oe->status, newl->v[i].status);
            changed++;
        } else if (!msgs_equal(oe, &newl->v[i])) {
            /* 建议 5：状态未变但 msg/条数变了——不再报“未变”。 */
            fprintf_term_line(out, "明细变化：%s（状态 %s 未变，条数 %d→%d，msg 已变）\n",
                              newl->v[i].id, newl->v[i].status,
                              oe->nmsgs, newl->v[i].nmsgs);
            changed++;
        } else same++;
    }
    for (int i = 0; i < oldl->n; i++) {
        if (!idl_find(newl, oldl->v[i].id)) {
            fprintf_term_line(out, "消失：%s（原 %s）\n", oldl->v[i].id, oldl->v[i].status);
            removed++;
        }
    }
    fprintf_term(out, "汇总：新增 %d，消失 %d，状态/明细变化 %d，未变 %d（旧 %d 项 / 新 %d 项；"
                      "比较状态、条数与 msg，UNSUPPORTED 按 JSON 契约计 FAIL）\n",
            added, removed, changed, same, oldl->n, newl->n);
    return (added || removed || changed) ? 1 : 0;
}

int diff_scan_files(const char *old_path, const char *new_path, FILE *out)
{
    if (!out) out = stdout;
    char *ot = NULL, *nt = NULL;
    size_t olen = 0, nlen = 0;
    const size_t MAX_REPORT = 16u << 20; /* 输入按不可信处理：16MiB 上限 */
    if (eng_read(old_path, &ot, &olen) != 0 || olen > MAX_REPORT) {
        fprintf_term_line(stderr, "diff-scan：无法读取 %s（或超过 16MiB 上限）\n", old_path);
        free(ot);
        return 2;
    }
    if (eng_read(new_path, &nt, &nlen) != 0 || nlen > MAX_REPORT) {
        fprintf_term_line(stderr, "diff-scan：无法读取 %s（或超过 16MiB 上限）\n", new_path);
        free(ot); free(nt);
        return 2;
    }
    /* U5 同类：文件内嵌原始 NUL 会让 C 字符串解析在 NUL 处提前
     * 结束，NUL 之后的尾随内容被静默忽略（如 "[]\0garbage"）。
     * 长度与 strlen 不一致即整份无效。 */
    if (strlen(ot) != olen || strlen(nt) != nlen) {
        fprintf_term_line(stderr, "diff-scan：报告文件含原始 NUL 字节，不是有效的 ccs-audit JSON 报告\n");
        free(ot); free(nt);
        return 2;
    }
    struct id_list ol = {0}, nl = {0};
    int bad = 0;
    if (parse_report_json(ot, &ol) != 0) {
        fprintf_term_line(stderr, "diff-scan：%s 不是有效的 ccs-audit JSON 报告（无 id/sev 条目）\n", old_path);
        bad = 1;
    }
    if (parse_report_json(nt, &nl) != 0) {
        fprintf_term_line(stderr, "diff-scan：%s 不是有效的 ccs-audit JSON 报告（无 id/sev 条目）\n", new_path);
        bad = 1;
    }
    free(ot); free(nt);
    if (bad) { idl_free(&ol); idl_free(&nl); return 2; }
    int rc = diff_lists(&ol, &nl, out);
    idl_free(&ol); idl_free(&nl);
    return rc;
}

/* 建议 5（deep11）：内存 diff 与 diff-scan 同口径——按 finding 展开
 *（与 report_print_json 一致），UNSUPPORTED 映射 FAIL（JSON 契约），
 * msg 用 detail。旧实现按 entry 聚合 status_name 原样，同一结果在
 * auto diff 显示 UNSUPPORTED、diff-scan 显示 FAIL，且 msg 不比。 */
static void idl_push_report(struct id_list *l, struct report *r)
{
    int n = report_count(r);
    for (int i = 0; i < n; i++) {
        int nf = report_entry_finding_count(r, i);
        if (nf == 0) {
            idl_push(l, xstrdup(report_entry_id(r, i)),
                     xstrdup(status_name(report_entry_status(r, i))),
                     xstrdup("无明细"));
            continue;
        }
        for (int j = 0; j < nf; j++) {
            int st = report_entry_finding_status(r, i, j);
            const char *sev = st == F_UNSUPPORTED ? "FAIL" : status_name(st);
            idl_push(l, xstrdup(report_entry_id(r, i)), xstrdup(sev),
                     xstrdup(report_entry_finding_detail(r, i, j)));
        }
    }
}

int diff_reports(struct report *oldr, struct report *newr, FILE *out)
{
    if (!out) out = stdout;
    struct id_list ol = {0}, nl = {0};
    idl_push_report(&ol, oldr);
    idl_push_report(&nl, newr);
    int rc = diff_lists(&ol, &nl, out);
    idl_free(&ol); idl_free(&nl);
    return rc;
}
