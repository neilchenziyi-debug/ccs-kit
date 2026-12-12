/* winutil.c — winutil.h 的纯 C11 实现（无平台依赖，见头文件说明）。 */
#include "winutil.h"

#include <stdint.h> /* SIZE_MAX：wb_reserve 溢出守卫（D4-P2-09） */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* ---- wevtutil /f:xml 输出解析（win_eventlog_cleared 用，D4-P2-33） ----
 * XML 形态（每事件一块，语言无关；块内顺序为 EventID → … →
 * TimeCreated → …，与 wevtutil 真实输出一致）：
 *   <Event ...><System><EventID>1102</EventID>
 *   <TimeCreated SystemTime="2026-01-02T03:04:05.000000000Z"/>...
 * 按数字解析 EventID（不依赖英文标签）；首个命中的 SystemTime 回填
 * 给调用方（在本事件块内、下一 <EventID> 之前找 TimeCreated）。
 * 输出中完全没有 <EventID>（空输出/格式不对）时返回 -1（调用方按
 * F_UNSUPPORTED 处理），不再把“解析不到”报成 count=0——旧实现在
 * Date: 行缺失时 count=0，会把“日志被清空（1102/104）”误报为
 * “无事件”（false PASS 方向）。旧 /f:text 解析已删除：文本标签
 * 本地化，且 Date 缺失时无法区分“无事件”与“解析失败”。 */
int win_wevtutil_count_events(const char *text, long event_id,
                              char *first_date, size_t dsz)
{
    if (!text) return -1;
    if (first_date && dsz > 0) first_date[0] = '\0';
    int count = 0;
    int saw_any_id = 0;
    const char *p = text;
    while (*p) {
        const char *idtag = strstr(p, "<EventID>");
        const char *v, *end;
        long id;
        char *e = NULL;
        if (!idtag) break;
        v = idtag + strlen("<EventID>");
        id = strtol(v, &e, 10);
        end = e;
        if (end != v) {
            saw_any_id = 1;
            if (id == event_id) {
                count++;
                if (count == 1 && first_date && dsz > 0) {
                    /* 本事件的 TimeCreated 在 EventID 之后、下一
                     * <EventID> 之前；找不到则日期留空（不谎报时间） */
                    const char *t = strstr(end, "SystemTime=\"");
                    const char *next_id = strstr(end, "<EventID>");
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
            p = end;
        } else {
            p = v; /* "<EventID>" 后无数字：跳过本标记，防死循环 */
        }
    }
    if (!saw_any_id) return -1;
    return count;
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
    /* 只认 App Installer 的 WindowsApps（别名目录/包目录）与
     * System32；where.exe 若先命中 CWD/用户目录的同名文件，
     * 其路径不含这两段，直接拒绝而非退而求其次执行它。 */
    if (wu_find_ci(path, "\\WindowsApps\\")) return 1;
    if (wu_find_ci(path, "\\System32\\")) return 1;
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
