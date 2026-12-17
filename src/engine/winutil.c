/* winutil.c — winutil.h 的纯 C11 实现（无平台依赖，见头文件说明）。 */
#include "winutil.h"
#include "engine.h" /* eng_systemd_* 纯解析声明 */

#include <stdint.h> /* SIZE_MAX：wb_reserve 溢出守卫（D4-P2-09） */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---- 内部动态缓冲（不用 util.h 的 x* 分配：本文件须可独立链接做 selftest，
 *      且 OOM 时以 NULL 失败而非 exit，与 engine 层错误协议一致） ---- */
struct wbuf { char *buf; size_t len, cap; };

static int wb_reserve(struct wbuf *b, size_t extra)
{
    /* D4-P2-09：溢出守卫（照 sb_reserve 口径）：len+extra+1 溢出、翻倍
     * 溢出时收敛到 need；need 仍不可表示时返回 -1（调用方按 OOM 处理）。 */
    if (extra > SIZE_MAX - 1) return -1;
    if (b->len > SIZE_MAX - 1 - extra) return -1;
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return 0;
    size_t nc = b->cap ? b->cap : 32;
    while (nc < need) {
        if (nc > SIZE_MAX / 2) { nc = need; break; }
        nc *= 2;
    }
    char *nb = realloc(b->buf, nc);
    if (!nb) return -1;
    b->buf = nb;
    b->cap = nc;
    return 0;
}

static int wb_putc(struct wbuf *b, char c)
{
    if (wb_reserve(b, 1) != 0) return -1;
    b->buf[b->len++] = c;
    b->buf[b->len] = '\0';
    return 0;
}

static int wb_putn(struct wbuf *b, char c, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (wb_putc(b, c) != 0) return -1;
    return 0;
}

static int wb_puts(struct wbuf *b, const char *s)
{
    size_t n = strlen(s);
    if (wb_reserve(b, n) != 0) return -1;
    memcpy(b->buf + b->len, s, n);
    b->len += n;
    b->buf[b->len] = '\0';
    return 0;
}

static char *wb_finish(struct wbuf *b)
{
    if (!b->buf) {
        b->buf = malloc(1);
        if (b->buf) b->buf[0] = '\0';
    }
    return b->buf;
}

/* ---- 引号转义 ---- */
static int arg_needs_quotes(const char *arg)
{
    if (!arg[0]) return 1; /* 空串必须写成 ""，否则该元素在命令行里消失 */
    for (const char *p = arg; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\v' ||
            *p == '\f' || *p == '"')
            return 1;
    }
    return 0;
}

char *win_quote_arg(const char *arg)
{
    if (!arg) arg = "";
    if (!arg_needs_quotes(arg)) {
        char *r = malloc(strlen(arg) + 1);
        if (r) strcpy(r, arg);
        return r;
    }
    struct wbuf b = {NULL, 0, 0};
    if (wb_putc(&b, '"') != 0) goto oom;
    size_t backslashes = 0;
    for (const char *p = arg; ; p++) {
        if (*p == '\\') { backslashes++; continue; }
        if (*p == '"' || *p == '\0') {
            /* 引号前（含结尾的闭合引号前）：反斜杠加倍；
             * 真引号本身再多一个反斜杠转义，即 2n+1。 */
            size_t emit = backslashes * 2 + (*p == '"' ? 1u : 0u);
            if (wb_putn(&b, '\\', emit) != 0) goto oom;
            backslashes = 0;
            if (*p == '\0') break;
            if (wb_putc(&b, '"') != 0) goto oom;
            continue;
        }
        if (backslashes > 0) {
            if (wb_putn(&b, '\\', backslashes) != 0) goto oom;
            backslashes = 0;
        }
        if (wb_putc(&b, *p) != 0) goto oom;
    }
    if (wb_putc(&b, '"') != 0) goto oom;
    return wb_finish(&b);
oom:
    free(b.buf);
    return NULL;
}

char *win_build_cmdline(const char *const argv[])
{
    struct wbuf b = {NULL, 0, 0};
    if (!argv) return wb_finish(&b);
    for (size_t i = 0; argv[i]; i++) {
        if (i > 0 && wb_putc(&b, ' ') != 0) goto oom;
        char *q = win_quote_arg(argv[i]);
        if (!q) goto oom;
        int bad = wb_puts(&b, q) != 0;
        free(q);
        if (bad) goto oom;
    }
    return wb_finish(&b);
oom:
    free(b.buf);
    return NULL;
}

/* ---- UTF-8 解码 → UTF-16LE 字节流 ---- */
/* 解出一个码点并推进指针；非法字节/截断序列产出 U+FFFD 并只消费 1 字节。 */
static unsigned long utf8_next(const unsigned char **pp)
{
    const unsigned char *p = *pp;
    unsigned char c = p[0];
    if (c < 0x80) { *pp = p + 1; return c; }
    int extra;
    unsigned long cp, min_cp;
    if ((c & 0xE0) == 0xC0)      { extra = 1; cp = c & 0x1F; min_cp = 0x80; }
    else if ((c & 0xF0) == 0xE0) { extra = 2; cp = c & 0x0F; min_cp = 0x800; }
    else if ((c & 0xF8) == 0xF0) { extra = 3; cp = c & 0x07; min_cp = 0x10000; }
    else { *pp = p + 1; return 0xFFFD; }
    for (int i = 1; i <= extra; i++) {
        if ((p[i] & 0xC0) != 0x80) { *pp = p + 1; return 0xFFFD; }
        cp = (cp << 6) | (unsigned long)(p[i] & 0x3F);
    }
    if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        *pp = p + 1;
        return 0xFFFD;
    }
    *pp = p + extra + 1;
    return cp;
}

char *win_ps_encoded_command(const char *script_utf8)
{
    static const char B64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!script_utf8) script_utf8 = "";

    /* 第一遍：UTF-8 → UTF-16LE 字节缓冲 */
    struct wbuf bytes = {NULL, 0, 0};
    const unsigned char *p = (const unsigned char *)script_utf8;
    while (*p) {
        unsigned long cp = utf8_next(&p);
        unsigned short units[2];
        int nu;
        if (cp < 0x10000) {
            units[0] = (unsigned short)cp;
            nu = 1;
        } else {
            cp -= 0x10000;
            units[0] = (unsigned short)(0xD800 + (cp >> 10));
            units[1] = (unsigned short)(0xDC00 + (cp & 0x3FF));
            nu = 2;
        }
        for (int i = 0; i < nu; i++) {
            if (wb_putc(&bytes, (char)(units[i] & 0xFF)) != 0 ||
                wb_putc(&bytes, (char)((units[i] >> 8) & 0xFF)) != 0) {
                free(bytes.buf);
                return NULL;
            }
        }
    }

    /* 第二遍：标准 base64（3 字节 → 4 字符，尾部 '=' 填充） */
    struct wbuf out = {NULL, 0, 0};
    size_t n = bytes.len;
    const unsigned char *raw = (const unsigned char *)(bytes.buf ? bytes.buf : "");
    for (size_t i = 0; i < n; i += 3) {
        size_t rem = n - i;
        unsigned v = (unsigned)raw[i] << 16;
        if (rem > 1) v |= (unsigned)raw[i + 1] << 8;
        if (rem > 2) v |= (unsigned)raw[i + 2];
        char quad[4];
        quad[0] = B64[(v >> 18) & 63];
        quad[1] = B64[(v >> 12) & 63];
        quad[2] = rem > 1 ? B64[(v >> 6) & 63] : '=';
        quad[3] = rem > 2 ? B64[v & 63] : '=';
        for (int k = 0; k < 4; k++) {
            if (wb_putc(&out, quad[k]) != 0) {
                free(bytes.buf);
                free(out.buf);
                return NULL;
            }
        }
    }
    free(bytes.buf);
    return wb_finish(&out);
}

/* ---- wevtutil /f:xml 输出解析（win_eventlog_cleared 用） ----
 * XML 形态（每事件一块，语言无关）：
 *   <Event ...><System><EventID>1102</EventID>
 *   <TimeCreated SystemTime="2026-01-02T03:04:05.000000000Z"/>...
 * EventID 也可能带属性：<EventID Qualifiers="16384">1102</EventID>。
 * deep10 D-21：无匹配事件时 wevtutil 输出为空（rc 通常 0）——
 * 空/纯空白返回 0（无事件，干净机器可 PASS）；非空但无 <EventID>
 * 仍返回 -1（格式不对，调用方 F_UNSUPPORTED，不 false PASS）。 */
int win_wevtutil_count_events(const char *text, long event_id,
                              char *first_date, size_t dsz)
{
    if (!text) return -1;
    if (first_date && dsz > 0) first_date[0] = '\0';
    const char *ws = text;
    while (*ws == ' ' || *ws == '\t' || *ws == '\r' || *ws == '\n') ws++;
    if (!*ws) return 0; /* 空输出 = 无匹配事件 */
    int count = 0;
    int saw_any_id = 0;
    const char *p = text;
    while (*p) {
        const char *idtag = strstr(p, "<EventID");
        if (!idtag) break;
        const char *after = idtag + strlen("<EventID");
        if (*after != '>' && *after != ' ' && *after != '\t') {
            p = after; /* <EventIDxxx> 不是 EventID 元素 */
            continue;
        }
        const char *gt = strchr(after, '>');
        if (!gt) break;
        const char *v = gt + 1;
        char *e = NULL;
        long id = strtol(v, &e, 10);
        if (e != v) {
            saw_any_id = 1;
            if (id == event_id) {
                count++;
                if (count == 1 && first_date && dsz > 0) {
                    const char *t = strstr(e, "SystemTime=\"");
                    const char *next_id = strstr(e, "<EventID");
                    if (t && (!next_id || t < next_id)) {
                        const char *tv = t + strlen("SystemTime=\"");
                        const char *q = strchr(tv, '"');
                        size_t len = q ? (size_t)(q - tv) : 0;
                        if (len >= dsz) len = dsz - 1;
                        memcpy(first_date, tv, len);
                        first_date[len] = '\0';
                    }
                }
            }
            p = e;
        } else {
            p = v; /* 无数字：跳过本标记，防死循环 */
        }
    }
    if (!saw_any_id) return -1;
    return count;
}

/* ---- deep10 D 分片纯解析器 ---- */
static int wu_is_ws(char c) { return c == ' ' || c == '\t'; }
static char wu_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}
static int wu_starts_ci(const char *s, const char *pfx)
{
    while (*pfx) {
        if (wu_lower(*s) != wu_lower(*pfx)) return 0;
        s++; pfx++;
    }
    return 1;
}
static int wu_eq_ci_n(const char *a, size_t alen, const char *b)
{
    size_t blen = strlen(b);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++)
        if (wu_lower(a[i]) != wu_lower(b[i])) return 0;
    return 1;
}
/* 取下一行 [ls,le)（不含 \r\n），推进 *pp；无更多行返回 0 */
static int wu_next_line(const char **pp, const char **ls, const char **le)
{
    const char *p = *pp;
    if (!*p) return 0;
    const char *nl = strchr(p, '\n');
    *ls = p;
    *le = nl ? nl : p + strlen(p);
    while (*le > *ls && (*le)[-1] == '\r') (*le)--;
    *pp = nl ? nl + 1 : *le;
    return 1;
}
static void wu_trim_span(const char **ls, const char **le)
{
    while (*ls < *le && wu_is_ws(**ls)) (*ls)++;
    while (*le > *ls && wu_is_ws((*le)[-1])) (*le)--;
}

/* auditpol 子类别 Setting 枚举：-1 未找到，0 No Auditing，
 * 1 Success，2 Failure，3 Success and Failure。逐行精确匹配。 */
static int auditpol_subcat_enum(const char *text, const char *subcat)
{
    if (!text || !subcat || !*subcat) return -1;
    size_t slen = strlen(subcat);
    const char *p = text, *ls, *le;
    while (wu_next_line(&p, &ls, &le)) {
        const char *s = ls, *e = le;
        wu_trim_span(&s, &e);
        if ((size_t)(e - s) <= slen) continue;
        if (!wu_eq_ci_n(s, slen, subcat)) continue;
        if (!wu_is_ws(s[slen])) continue; /* "Logon/Logoff" 类别行不命中 */
        const char *v = s + slen;
        while (v < e && wu_is_ws(*v)) v++;
        size_t vlen = (size_t)(e - v);
        if (wu_eq_ci_n(v, vlen, "Success and Failure")) return 3;
        if (wu_eq_ci_n(v, vlen, "Success")) return 1;
        if (wu_eq_ci_n(v, vlen, "Failure")) return 2;
        if (wu_eq_ci_n(v, vlen, "No Auditing")) return 0;
        /* 名命中但 Setting 不是已知取值：不猜，继续找（防同名类别行） */
    }
    return -1;
}

int win_auditpol_subcat_setting(const char *text, const char *subcat)
{
    int v = auditpol_subcat_enum(text, subcat);
    if (v < 0) return -1;
    return (v == 1 || v == 3) ? 1 : 0;
}

int win_auditpol_subcat_both(const char *text, const char *subcat)
{
    int v = auditpol_subcat_enum(text, subcat);
    if (v < 0) return -1;
    return v == 3 ? 1 : 0;
}
/* deep14 G：子类别 Setting 原始枚举（0 无/1 Success/2 Failure/
 * 3 双开，-1 未找到），CIS 17.x 逐项 mask 判定用。 */
int win_auditpol_subcat_mask(const char *text, const char *subcat)
{
    return auditpol_subcat_enum(text, subcat);
}

/* deep14 G：netsh advfirewall show <profile> 输出解析——
 * "Firewall Policy <Inbound>,<Outbound>" 与
 * "InboundUserNotification Enable|Disable" 两行（行首锚定，
 * 本地化输出找不到返回 -1 保守）。inbound_block: 1=BlockInbound，
 * 0=AllowInbound；notif_disabled: 1=Disable，0=Enable；
 * 任一未找到对应出参 -1。返回 0=至少找到一行，-1=全无。 */
int win_netsh_fw_policy(const char *text, int *inbound_block,
                        int *notif_disabled)
{
    if (inbound_block) *inbound_block = -1;
    if (notif_disabled) *notif_disabled = -1;
    if (!text) return -1;
    int found = 0;
    const char *p = text, *ls, *le;
    while (wu_next_line(&p, &ls, &le)) {
        const char *s = ls, *e = le;
        wu_trim_span(&s, &e);
        size_t len = (size_t)(e - s);
        if (len > 15 && wu_eq_ci_n(s, 15, "Firewall Policy")) {
            /* 值区含 BlockInbound/AllowInbound 整 token */
            char buf[256];
            size_t bl = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
            memcpy(buf, s, bl);
            buf[bl] = '\0';
            if (strstr(buf, "BlockInbound")) {
                if (inbound_block) *inbound_block = 1;
                found = 1;
            } else if (strstr(buf, "AllowInbound")) {
                if (inbound_block) *inbound_block = 0;
                found = 1;
            }
        } else if (len > 23 &&
                   wu_eq_ci_n(s, 23, "InboundUserNotification")) {
            char buf[256];
            size_t bl = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
            memcpy(buf, s, bl);
            buf[bl] = '\0';
            if (strstr(buf, "Disable")) {
                if (notif_disabled) *notif_disabled = 1;
                found = 1;
            } else if (strstr(buf, "Enable")) {
                if (notif_disabled) *notif_disabled = 0;
                found = 1;
            }
        }
    }
    return found ? 0 : -1;
}

int win_reg_output_key_is_child(const char *line, const char *parent)
{
    if (!line || !parent) return 0;
    /* parent 简写归一为 reg.exe 输出全称 */
    char full[512];
    const char *rest = parent;
    const char *hive = NULL;
    static const struct { const char *abbr, *full; } HIVES[] = {
        { "HKLM\\", "HKEY_LOCAL_MACHINE\\" },
        { "HKCU\\", "HKEY_CURRENT_USER\\" },
        { "HKCR\\", "HKEY_CLASSES_ROOT\\" },
        { "HKU\\",  "HKEY_USERS\\" },
        { "HKCC\\", "HKEY_CURRENT_CONFIG\\" },
        { NULL, NULL }
    };
    for (int i = 0; HIVES[i].abbr; i++) {
        if (wu_starts_ci(parent, HIVES[i].abbr)) {
            hive = HIVES[i].full;
            rest = parent + strlen(HIVES[i].abbr);
            break;
        }
    }
    if (hive) {
        size_t hl = strlen(hive), rl = strlen(rest);
        if (hl + rl + 1 > sizeof(full)) return 0;
        memcpy(full, hive, hl);
        memcpy(full + hl, rest, rl + 1);
    } else {
        size_t pl = strlen(parent);
        if (pl + 1 > sizeof(full)) return 0;
        memcpy(full, parent, pl + 1);
    }
    size_t flen = strlen(full);
    while (flen > 0 && full[flen - 1] == '\\') full[--flen] = '\0';
    const char *s = line, *e = line + strlen(line);
    wu_trim_span(&s, &e);
    if ((size_t)(e - s) <= flen) return 0; /* 父键本身或更短：不是子键 */
    if (!wu_eq_ci_n(s, flen, full)) return 0;
    return s[flen] == '\\' && s[flen + 1] != '\0';
}

int win_parse_dword_data(const char *data, long *out)
{
    if (!data || !out) return -1;
    while (*data == ' ' || *data == '\t') data++;
    if (!*data) return -1;
    char *end = NULL;
    /* reg 输出 0x 十六进制；负号不是合法 DWORD 形态 */
    if (data[0] == '-' || data[0] == '+') return -1;
    unsigned long long v = strtoull(data, &end, 0);
    if (end == data) return -1;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
        end++;
    if (*end != '\0') return -1; /* 尾随垃圾 */
    if (v > 0xFFFFFFFFull) return -1; /* 超 DWORD 范围 */
    *out = (long)v;
    return 0;
}
int win_parse_reg_value_line(const char *line,
                             char *name, size_t nsz,
                             char *type, size_t tsz,
                             char *data, size_t dsz)
{
    if (!line) return -1;
    const char *s = line, *e = line + strlen(line);
    while (s < e && wu_is_ws(*s)) s++;
    /* 找列分隔：2+ 空白 + 已知 REG_ 类型名 + 空白（或行尾）。
     * 值名可含空格乃至连续双空格/"  REG_" 子串（deep33
     * B-P2-3）：类型须为已知类型，值名内的伪 REG_ 子串
     * （非已知类型）不切；数据含已知类型子串时首命中
     * 仍为真分隔。 */
    for (const char *p = s; p < e; p++) {
        if (!wu_is_ws(*p)) continue;
        const char *q = p;
        while (q < e && wu_is_ws(*q)) q++;
        if (q - p < 2) continue; /* 单空格是值名内部空格 */
        if (!wu_starts_ci(q, "REG_")) continue;
        const char *t = q;
        while (t < e && !wu_is_ws(*t)) t++;
        /* 类型名形态：REG_ + 大写字母/下划线/数字，至少 REG_X */
        if (t - q < 5) continue;
        int tok_ok = 1;
        for (const char *c = q + 4; c < t; c++) {
            char ch = *c;
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                  (ch >= '0' && ch <= '9') || ch == '_')) tok_ok = 0;
        }
        if (!tok_ok) continue;
        {
            static const char *const known_types[] = {
                "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD",
                "REG_DWORD_LITTLE_ENDIAN", "REG_DWORD_BIG_ENDIAN",
                "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST",
                "REG_FULL_RESOURCE_DESCRIPTOR",
                "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD",
                "REG_QWORD_LITTLE_ENDIAN", "REG_NONE", NULL
            };
            int known = 0;
            for (int k = 0; known_types[k]; k++)
                if (wu_eq_ci_n(q, (size_t)(t - q), known_types[k]) &&
                    strlen(known_types[k]) == (size_t)(t - q))
                    known = 1;
            if (!known) continue;
        }
        const char *d = t;
        while (d < e && wu_is_ws(*d)) d++;
        /* deep29 B-P2-6：任一字段超缓冲返回 -2 截断（不静默
         * 截断参与判定），调用方降 WARN/UNSUPPORTED */
        int trunc = 0;
        if (name && nsz) {
            size_t len = (size_t)(p - s);
            if (len >= nsz) { len = nsz - 1; trunc = 1; }
            memcpy(name, s, len); name[len] = '\0';
        }
        if (type && tsz) {
            size_t len = (size_t)(t - q);
            if (len >= tsz) { len = tsz - 1; trunc = 1; }
            memcpy(type, q, len); type[len] = '\0';
        }
        if (data && dsz) {
            const char *de = e;
            while (de > d && (de[-1] == '\r' || de[-1] == '\n')) de--;
            size_t len = (size_t)(de - d);
            if (len >= dsz) { len = dsz - 1; trunc = 1; }
            memcpy(data, d, len); data[len] = '\0';
        }
        if (p <= s) return -1; /* 值名不能为空 */
        return trunc ? -2 : 0;
    }
    return -1;
}

/* sc qc/query 行首锚定字段取冒号后数字（"START_TYPE : 3 ..."） */
static int wu_sc_field_num(const char *text, const char *field)
{
    if (!text) return -1;
    size_t flen = strlen(field);
    const char *p = text, *ls, *le;
    while (wu_next_line(&p, &ls, &le)) {
        const char *s = ls, *e = le;
        wu_trim_span(&s, &e);
        if ((size_t)(e - s) <= flen) continue;
        if (!wu_eq_ci_n(s, flen, field)) continue;
        const char *q = s + flen;
        while (q < e && wu_is_ws(*q)) q++;
        if (q >= e || *q != ':') continue;
        q++;
        while (q < e && wu_is_ws(*q)) q++;
        if (q >= e || *q < '0' || *q > '9') return -1;
        long v = 0;
        while (q < e && *q >= '0' && *q <= '9') {
            if (v > 100000000L) return -1; /* LLP64：防累加溢出 UB */
            v = v * 10 + (*q++ - '0');
        }
        return (int)v;
    }
    return -1;
}

int win_sc_start_type(const char *text) { return wu_sc_field_num(text, "START_TYPE"); }
int win_sc_state(const char *text) { return wu_sc_field_num(text, "STATE"); }

int win_sc_error_is(const char *text, int code)
{
    if (!text || code < 0) return 0;
    char needle[32];
    snprintf(needle, sizeof(needle), "FAILED %d", code);
    size_t nlen = strlen(needle);
    const char *p = text;
    while ((p = strstr(p, needle)) != NULL) {
        char after = p[nlen];
        if (after < '0' || after > '9') return 1; /* 词界：1060 不命中 10601 */
        p += nlen;
    }
    return 0;
}

/* deep14 G：secedit INF 通用数值解析（PasswordComplexity/
 * ClearTextPassword 等 System Access 项同形态）。 */
int win_secedit_value(const char *text, const char *key)
{
    if (!text || !key || !*key) return -1;
    size_t klen = strlen(key);
    const char *p = text, *ls, *le;
    while (wu_next_line(&p, &ls, &le)) {
        const char *s = ls, *e = le;
        wu_trim_span(&s, &e);
        if ((size_t)(e - s) <= klen) continue;
        if (!wu_eq_ci_n(s, klen, key)) continue;
        const char *q = s + klen;
        while (q < e && wu_is_ws(*q)) q++;
        if (q >= e || *q != '=') continue;
        q++;
        while (q < e && wu_is_ws(*q)) q++;
        if (q >= e || *q < '0' || *q > '9') return -1;
        long v = 0;
        while (q < e && *q >= '0' && *q <= '9') {
            if (v > 100000000L) return -1; /* LLP64：防累加溢出 UB */
            v = v * 10 + (*q++ - '0');
        }
        return (int)v;
    }
    return -1;
}

int win_secedit_password_complexity(const char *text)
{
    return win_secedit_value(text, "PasswordComplexity");
}

int win_sid_is_builtin_account(const char *sid)
{
    if (!sid) return 0;
    const char *dash = strrchr(sid, '-');
    if (!dash || !dash[1]) return 0;
    long rid = 0;
    for (const char *p = dash + 1; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        rid = rid * 10 + (*p - '0');
        if (rid > 100000) return 0;
    }
    return rid == 500 || rid == 501 || rid == 503 || rid == 504;
}

int win_netsh_state_on(const char *text)
{
    if (!text) return -1;
    const char *p = text, *ls, *le;
    while (wu_next_line(&p, &ls, &le)) {
        const char *s = ls, *e = le;
        wu_trim_span(&s, &e);
        if ((size_t)(e - s) <= 5) continue;
        if (!wu_eq_ci_n(s, 5, "State")) continue;
        if (!wu_is_ws(s[5])) continue;
        const char *v = s + 5;
        while (v < e && wu_is_ws(*v)) v++;
        size_t vlen = (size_t)(e - v);
        if (wu_eq_ci_n(v, vlen, "ON")) return 1;
        if (wu_eq_ci_n(v, vlen, "OFF")) return 0;
        return -1; /* State 行在但值非 ON/OFF（本地化）：保守未知 */
    }
    return -1;
}

/* ---- deep9 P1-3 / 疑似1：裸命令名白名单与参数校验 ---- */
static int wu_eq_ci(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}

static const char *wu_find_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return NULL;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i]) {
            char ca = p[i], cb = needle[i];
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
            if (ca != cb) break;
            i++;
        }
        if (i == nl) return p;
    }
    return NULL;
}

const char *win_system_exe_relpath(const char *name)
{
    static const struct { const char *name; const char *rel; } T[] = {
        { "sc.exe", "System32\\sc.exe" },
        { "reg.exe", "System32\\reg.exe" },
        { "netsh.exe", "System32\\netsh.exe" },
        { "wevtutil.exe", "System32\\wevtutil.exe" },
        { "icacls.exe", "System32\\icacls.exe" },
        { "secedit.exe", "System32\\secedit.exe" },
        { "net.exe", "System32\\net.exe" },
        { "where.exe", "System32\\where.exe" },
        { "whoami.exe", "System32\\whoami.exe" }, /* deep31 B-P1-1 */
        { "UsoClient.exe", "System32\\UsoClient.exe" },
        { "auditpol.exe", "System32\\auditpol.exe" },
        { "schtasks.exe", "System32\\schtasks.exe" },
        { "dism.exe", "System32\\dism.exe" },
        { "cmd.exe", "System32\\cmd.exe" },
        { "msiexec.exe", "System32\\msiexec.exe" },
        { "powershell.exe",
          "System32\\WindowsPowerShell\\v1.0\\powershell.exe" },
        /* winrm 本体是 System32\winrm.cmd 批处理：CreateProcess 不能
         * 直接启动 .cmd，windows.c 见 .cmd 后缀时经 cmd.exe /c 包装；
         * 裸 "winrm" 与 "winrm.cmd" 都映射到该固定路径。 */
        { "winrm", "System32\\winrm.cmd" },
        { "winrm.cmd", "System32\\winrm.cmd" },
        { NULL, NULL }
    };
    if (!name || !*name) return NULL;
    if (strchr(name, '\\') || strchr(name, '/') || strchr(name, ':'))
        return NULL;
    for (int i = 0; T[i].name; i++)
        if (wu_eq_ci(name, T[i].name)) return T[i].rel;
    return NULL;
}

int win_winget_path_is_trusted(const char *path)
{
    if (!path) return 0;
    size_t len = strlen(path);
    if (len < 4 || len > 1024) return 0;
    if (!((path[0] >= 'A' && path[0] <= 'Z') ||
          (path[0] >= 'a' && path[0] <= 'z')) ||
        path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)path[i];
        if (ch < 0x20 || ch == '"' || ch == '<' || ch == '>' ||
            ch == '|' || ch == '?' || ch == '*')
            return 0;
        /* .. 路径分量（\..\ 或结尾 \..）拒绝，防目录穿越伪装 */
        if (ch == '.' && path[i + 1] == '.' &&
            (i == 0 || path[i - 1] == '\\' || path[i - 1] == '/') &&
            (path[i + 2] == '\\' || path[i + 2] == '/' ||
             path[i + 2] == '\0'))
            return 0;
    }
    const char *base = path;
    for (const char *p = path; *p; p++)
        if (*p == '\\' || *p == '/') base = p + 1;
    if (!wu_eq_ci(base, "winget.exe")) return 0;
    /* deep29 B-P1-3：锚定可信根，不再任意位置含段名即过
     * （C:\\evil\\WindowsApps\\winget.exe 旧口径可过）：
     *  - <盘>:\\Program Files\\WindowsApps\\...\\winget.exe
     *  - <盘>:\\Users\\<user>\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe
     *  - <盘>:\\Windows\\System32\\winget.exe */
    {
        char norm[1025];
        snprintf(norm, sizeof(norm), "%s", path);
        for (char *q = norm; *q; q++) if (*q == '/') *q = '\\';
        /* deep30 B-P1-7：锚定系统盘与当前用户 profile。
         * SystemRoot/SystemDrive 环境可得时盘符必须一致
         * （D:\\Program Files\\WindowsApps 在 C 盘系统上
         * 不再过）；USERPROFILE 可得时 Users 形态必须恰为
         * 当前 profile 下的别名 stub，任意用户/Public 可写
         * 目录不算信任锚。环境不可得（自检/Linux）只做形态
         * 判定，执行层另有 win_verified_system_root 交叉。 */
        const char *sysroot = getenv("SystemRoot");
        const char *sysdrive = getenv("SystemDrive");
        char want_drive = 0;
        if (sysroot && sysroot[1] == ':') want_drive = sysroot[0];
        else if (sysdrive && sysdrive[1] == ':') want_drive = sysdrive[0];
        if (want_drive) {
            char a = norm[0], b = want_drive;
            if (a >= 'a' && a <= 'z') a = (char)(a - 'a' + 'A');
            if (b >= 'a' && b <= 'z') b = (char)(b - 'a' + 'A');
            if (a != b) return 0;
        }
        const char *rest = norm + 2; /* \... */
        if (wu_starts_ci(rest, "\\Program Files\\WindowsApps\\")) {
            /* 恰一层 Microsoft.DesktopAppInstaller_* 包目录，
             * 任意深度子路径（junction 指向）不放行 */
            const char *pkg = rest + 27;
            const char *slash = strchr(pkg, '\\');
            if (slash && wu_starts_ci(pkg, "Microsoft.DesktopAppInstaller") &&
                wu_eq_ci(slash + 1, "winget.exe"))
                return 1;
            return 0;
        }
        if (wu_starts_ci(rest, "\\Windows\\System32\\winget.exe") &&
            rest[28] == '\0')
            return 1;
        if (wu_starts_ci(rest, "\\Users\\")) {
            const char *profile = getenv("USERPROFILE");
            if (profile && *profile) {
                char want[1025];
                snprintf(want, sizeof(want),
                         "%s\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe",
                         profile);
                for (char *q = want; *q; q++) if (*q == '/') *q = '\\';
                return wu_eq_ci(norm, want);
            }
            const char *u = rest + 7;
            const char *slash = strchr(u, '\\');
            if (slash && slash > u &&
                !wu_eq_ci_n(u, (size_t)(slash - u), "Public") &&
                !wu_eq_ci_n(u, (size_t)(slash - u), "Default") &&
                !wu_eq_ci_n(u, (size_t)(slash - u), "Default User") &&
                !wu_eq_ci_n(u, (size_t)(slash - u), "All Users") &&
                wu_starts_ci(slash,
                    "\\AppData\\Local\\Microsoft\\WindowsApps\\winget.exe") &&
                slash[47] == '\0')
                return 1;
        }
    }
    (void)wu_find_ci;
    return 0;
}

int win_winget_id_is_valid(const char *id)
{
    if (!id) return 0;
    size_t len = strlen(id);
    if (len == 0 || len > 128) return 0;
    if (id[0] == '-' || id[0] == '.' || id[0] == '+') return 0;
    if (strstr(id, "..")) return 0;
    for (size_t i = 0; i < len; i++) {
        char ch = id[i];
        int ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                 (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                 ch == '+' || ch == '-';
        if (!ok) return 0;
    }
    return 1;
}

int win_winrm_address_is_valid(const char *addr)
{
    if (!addr) return 0;
    size_t len = strlen(addr);
    if (len == 0 || len > 255) return 0;
    if (addr[0] == '-') return 0;
    for (size_t i = 0; i < len; i++) {
        char ch = addr[i];
        int ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                 (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                 ch == ':' || ch == '*' || ch == '-';
        if (!ok) return 0;
    }
    return 1;
}

void win_pipe_unescape(char *s)
{
    if (!s) return;
    char *r = s, *w = s;
    while (*r) {
        if (r[0] == '%' && r[1] && r[2]) {
            char a = r[1], b = r[2];
            char dec = 0;
            if (a == '2' && b == '5') dec = '%';
            else if (a == '7' && (b == 'C' || b == 'c')) dec = '|';
            else if (a == '0' && (b == 'D' || b == 'd')) dec = '\r';
            else if (a == '0' && (b == 'A' || b == 'a')) dec = '\n';
            if (dec) { *w++ = dec; r += 3; continue; }
        }
        *w++ = *r++;
    }
    *w = '\0';
}

int win_pipe_field_value(const char *seg, const char *key,
                         char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!seg || !key || !*key) return -1;
    size_t klen = strlen(key);
    const char *found = NULL;
    size_t found_len = 0;
    const char *p = seg;
    while (*p) {
        if (strncasecmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1;
            const char *bar = strchr(v, '|');
            size_t len = bar ? (size_t)(bar - v) : strlen(v);
            while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;
            found = v;
            found_len = len;
            /* 不 break：继续找末次命中（真实字段在尾部，伪造的
             * 前置字段被覆盖，deep12 B-P2-2） */
        }
        const char *bar = strchr(p, '|');
        if (!bar) break;
        p = bar + 1;
    }
    if (!found) return -1;
    /* deep29 B-P2-7：字段超缓冲返回 -2，不以截断值参与判定 */
    if (out && sz && found_len >= sz) {
        memcpy(out, found, sz - 1);
        out[sz - 1] = '\0';
        return -2;
    }
    if (out && sz) {
        memcpy(out, found, found_len);
        out[found_len] = '\0';
        win_pipe_unescape(out);
    }
    return 0;
}

/* ---- systemd 状态词纯解析（原 posix.c，移此全平台编译） ---- */
/* v2 §3.2：systemctl is-enabled 按 stdout 状态词白名单判定。
 * 启用词元：enabled/enabled-runtime/alias/generated/transient；
 * 禁用/非启用词元：disabled/static/indirect/not-found 与 masked* 前缀族。
 * 返回 0=启用，1=非启用/不存在，-1=白名单外（调用方按错误/不可判定处理）。 */
int eng_systemd_unitfile_state(const char *word)
{
    if (!word) return -1;
    while (*word == ' ' || *word == '\t' || *word == '\r' ||
           *word == '\n') word++;
    size_t n = strlen(word);
    while (n > 0 && (word[n - 1] == ' ' || word[n - 1] == '\t' ||
                     word[n - 1] == '\r' || word[n - 1] == '\n'))
        n--;
    if (n == 0 || n >= 64) return -1;
    char tok[64];
    memcpy(tok, word, n); tok[n] = '\0';
    /* deep40 B-P1-2: runtime-only enablement/masking is
     * NOT persistent convergence (vanishes at reboot);
     * masked-runtime is not persistent masking */
    static const char *const en1[] = {
        "enabled", "alias", "generated", "linked", NULL};
    static const char *const en2[] = {"static", "indirect", NULL};
    static const char *const en0[] = {
        "disabled", "transient", NULL};
    /* deep50 A-P1-2: enabled-runtime/linked-runtime
     * distinct state 5 - runtime-only enablement is
     * neither persistent enabled (1) nor disabled (0);
     * deny-side must fail it, required-side must not
     * pass it as persistent */
    if (strcasecmp(tok, "enabled-runtime") == 0 ||
        strcasecmp(tok, "linked-runtime") == 0) return 5;
    /* deep48 B-P2: masked-runtime distinct state 4 -
     * keepalive must unmask --runtime or MANUAL, and
     * deny-side must not treat it as persistent mask */
    if (strcasecmp(tok, "masked-runtime") == 0) return 4;
    for (int i = 0; en1[i]; i++)
        if (strcasecmp(tok, en1[i]) == 0) return 1;
    for (int i = 0; en2[i]; i++)
        if (strcasecmp(tok, en2[i]) == 0) return 2;
    if (strcasecmp(tok, "masked") == 0) return 3;
    for (int i = 0; en0[i]; i++)
        if (strcasecmp(tok, en0[i]) == 0) return 0;
    return -1;
}
int eng_systemd_active_state(const char *word)
{
    if (!word) return -1;
    while (*word == ' ' || *word == '\t' || *word == '\r' ||
           *word == '\n') word++;
    size_t n = strlen(word);
    while (n > 0 && (word[n - 1] == ' ' || word[n - 1] == '\t' ||
                     word[n - 1] == '\r' || word[n - 1] == '\n'))
        n--;
    if (n == 0 || n >= 64) return -1;
    char tok[64];
    memcpy(tok, word, n); tok[n] = '\0';
    if (strcasecmp(tok, "active") == 0) return 1;
    static const char *const no[] = {
        "inactive", "failed", "activating", "deactivating",
        "reloading", NULL};
    for (int i = 0; no[i]; i++)
        if (strcasecmp(tok, no[i]) == 0) return 0;
    return -1;
}
