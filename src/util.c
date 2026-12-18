#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h> /* SIZE_MAX：sb_reserve 溢出守卫 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/file.h>
#include <unistd.h>
#else
#include <direct.h>
#include <io.h>
#include <windows.h>
#endif
#include <sys/stat.h>

/* B-P2-1（deep11）：fix/auto --dry-run 全局标记。dry-run 的初扫仍会
 * 跑 users 检查，其影子指纹写回（.shadowfp）是 scan 的已知例外写；
 * 预览不得刷新指纹（否则下次真扫不再报“影子变更”），故 main 在
 * dry-run 入口置位，users_shadow_fingerprint 据此只比对不写回。 */
static int g_ccs_dry_run = 0;
void ccs_dry_run_set(int on) { g_ccs_dry_run = on ? 1 : 0; }
int ccs_dry_run_active(void) { return g_ccs_dry_run; }

void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "ccs-audit: out of memory\n"); exit(1); }
    return p;
}

void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q) { fprintf(stderr, "ccs-audit: out of memory\n"); exit(1); }
    return q;
}

char *xstrdup(const char *s)
{
    if (!s) return NULL;
    char *d = strdup(s);
    if (!d) { fprintf(stderr, "ccs-audit: out of memory\n"); exit(1); }
    return d;
}

char *xstrndup(const char *s, size_t n)
{
    char *d = xmalloc(n + 1);
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

char *str_fmt(const char *fmt, ...)
{
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return xstrdup(""); }
    char *buf = xmalloc((size_t)need + 1);
    vsnprintf(buf, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    return buf;
}

/* ---- sbuf ---- */
void sb_init(struct sbuf *sb) { sb->buf = NULL; sb->len = 0; sb->cap = 0; }

/* 容量上限与乘法溢出守卫（Medium-2）：need = len + extra + 1 的两步
 * 加法都做溢出检查；need 超 CCS_SBUF_MAX_CAP 时失败；倍增时保留
 * SIZE_MAX/2 守卫（need ≤ 256 MiB 时 64 位 doubling 本不可能 wrap，
 * 上限若将来调大此处依然安全）。失败返回 -1，不 wrap、不分配、
 * 不写缓冲；成功返回 0。 */
static int sb_reserve(struct sbuf *sb, size_t extra)
{
    if (extra > SIZE_MAX - 1) return -1;
    if (sb->len > SIZE_MAX - 1 - extra) return -1;
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return 0;
    if (need > CCS_SBUF_MAX_CAP) return -1;
    size_t nc = sb->cap ? sb->cap : 64;
    while (nc < need) {
        if (nc > SIZE_MAX / 2) { nc = need; break; }
        nc *= 2;
    }
    if (nc > CCS_SBUF_MAX_CAP) nc = need; /* doubling 越过上限时收敛到 need */
    sb->buf = xrealloc(sb->buf, nc);
    sb->cap = nc;
    return 0;
}

int sb_addn(struct sbuf *sb, const char *s, size_t n)
{
    if (sb_reserve(sb, n) != 0) return -1;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
    return 0;
}

int sb_add(struct sbuf *sb, const char *s) { return s ? sb_addn(sb, s, strlen(s)) : 0; }

int sb_addf(struct sbuf *sb, const char *fmt, ...)
{
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return -1; }
    if (sb_reserve(sb, (size_t)need) != 0) { va_end(ap2); return -1; }
    vsnprintf(sb->buf + sb->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)need;
    return 0;
}

void sb_free(struct sbuf *sb) { free(sb->buf); sb_init(sb); }

/* ---- strvec ---- */
/* D4-P2-09：倍增扩容溢出守卫（照 sb_reserve 口径）：cap 翻倍溢出时收敛
 * 到实际需求 n+1；字节数仍溢出时按 OOM 同款 fail-hard（xmalloc 口径）。 */
void sv_push(struct strvec *sv, char *s)
{
    if (sv->n == sv->cap) {
        size_t nc = sv->cap ? sv->cap * 2 : 8;
        if (nc < sv->cap) nc = sv->n + 1; /* 翻倍溢出时收敛到实际需求 */
        if (nc > SIZE_MAX / sizeof(char *)) {
            fprintf(stderr, "ccs-audit: out of memory\n");
            exit(1);
        }
        sv->cap = nc;
        sv->v = xrealloc(sv->v, sv->cap * sizeof(char *));
    }
    sv->v[sv->n++] = s;
}

void sv_push_dup(struct strvec *sv, const char *s) { sv_push(sv, xstrdup(s)); }

void sv_free(struct strvec *sv)
{
    for (size_t i = 0; i < sv->n; i++) free(sv->v[i]);
    free(sv->v);
    sv->v = NULL; sv->n = sv->cap = 0;
}

/* ---- strings / paths ---- */
char *trim(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
    return s;
}

int starts_with(const char *s, const char *pfx)
{
    return s && pfx && strncmp(s, pfx, strlen(pfx)) == 0;
}

int ends_with(const char *s, const char *sfx)
{
    if (!s || !sfx) return 0;
    size_t a = strlen(s), b = strlen(sfx);
    return a >= b && strcmp(s + a - b, sfx) == 0;
}

/* ASCII 大小写不敏感全等（不依赖 locale；len 为 s 的有效长度）。 */
static int ascii_eq_ci_n(const char *s, size_t len, const char *word)
{
    if (strlen(word) != len) return 0;
    for (size_t i = 0; i < len; i++) {
        int a = (unsigned char)s[i], b = (unsigned char)word[i];
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b) return 0;
    }
    return 1;
}

int ccs_parse_bool(const char *v, int *out)
{
    static const char *const truthy[] = {
        "true", "yes", "on", "1", "with", "enable", NULL };
    static const char *const falsy[] = {
        "false", "no", "off", "0", "without", "disable", NULL };
    if (!v || !out) return 0;
    while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n') v++;
    size_t len = strlen(v);
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t' ||
                       v[len - 1] == '\r' || v[len - 1] == '\n'))
        len--;
    if (len == 0) return 0;
    for (int i = 0; truthy[i]; i++)
        if (ascii_eq_ci_n(v, len, truthy[i])) { *out = 1; return 1; }
    for (int i = 0; falsy[i]; i++)
        if (ascii_eq_ci_n(v, len, falsy[i])) { *out = 0; return 1; }
    return 0;
}

int ccs_host_lookalike_domain(const char *host, const char *domain)
{
    if (!host || !domain || !*host || !*domain) return 0;
    size_t hl = strlen(host), dl = strlen(domain);
    if (hl > 0 && host[hl - 1] == '.') hl--; /* FQDN 尾点 */
    if (dl > 0 && domain[dl - 1] == '.') dl--;
    if (hl <= dl) return 0; /* 相等=真官方；更短不可能嵌完整序列 */
    /* 真官方（子）域名：host 以 .domain 结尾（域名边界）。 */
    if (host[hl - dl - 1] == '.' && ascii_eq_ci_n(host + hl - dl, dl, domain))
        return 0;
    /* 在每个标签起点找完整标签序列 domain，且序列后还有标签
     * （即不在后缀位置）：起点须为串首或 '.' 之后，序列后须为 '.'。 */
    for (size_t i = 0; i + dl < hl; i++) {
        if (i > 0 && host[i - 1] != '.') continue;
        if (host[i + dl] != '.') continue;
        if (ascii_eq_ci_n(host + i, dl, domain)) return 1;
    }
    return 0;
}

/* 单级建目录：POSIX mkdir(path, mode)；Windows _mkdir 无 mode 参数
 * （目录权限走 ACL 继承；mode 在调用点只表达「尽量私有」的意图，
 * Windows 侧由 %TEMP%/用户配置目录的默认 ACL 承担，口径记录在此）。 */
#ifdef _WIN32
#define ccs_mkdir_one(p, m) ((void)(m), _mkdir(p))
static int is_path_sep(char c) { return c == '/' || c == '\\'; }
#else
#define ccs_mkdir_one(p, m) mkdir(p, m)
static int is_path_sep(char c) { return c == '/'; }
#endif

int mkdir_p(const char *path, mode_t mode)
{
    if (!path || !*path) return -1;
    char *tmp = xstrdup(path);
    size_t len = strlen(tmp);
    while (len > 1 && is_path_sep(tmp[len - 1])) tmp[--len] = '\0';
    /* Windows 驱动器前缀（C:）不是目录段：逐级走查从其后开始，
     * 否则 stat("C:") 失败会让整条链误判（POSIX 无此前缀） */
    char *scan = tmp;
#ifdef _WIN32
    if (scan[0] && scan[1] == ':') scan += 2;
#endif
    for (char *p = scan + 1; *p; p++) {
        if (is_path_sep(*p)) {
            char saved = *p;
            *p = '\0';
            if (ccs_mkdir_one(tmp, mode) != 0) {
                struct stat st;
                if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) { free(tmp); return -1; }
            }
            *p = saved;
        }
    }
    int rc = 0;
    if (ccs_mkdir_one(tmp, mode) != 0) {
        struct stat st;
        if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) rc = -1;
    }
    free(tmp);
    return rc;
}

#ifndef _WIN32
/* 单实例锁（H4 加固）：
 *  - 不再用可预测的 /tmp/ccs-audit-<uid>.lock：root 用 /run/ccs-audit（回退
 *    /var/lib/ccs-audit），非 root 用 $XDG_RUNTIME_DIR 或 /tmp/ccs-audit-<uid>/ 目录；
 *  - 目录必须是真目录（lstat，非符号链接）、属主=当前 euid、非组/他人可写，否则返回
 *    -2（不可信，不是"已有实例"），本地用户预置同名目录/链接无法劫持或 DoS 以外的操作；
 *  - 锁文件 O_NOFOLLOW|O_CLOEXEC 打开，fstat 校验普通文件、属主、nlink==1。
 * 返回 fd（>=0）/ -1=已有实例持有 / -2=锁位置不可信或无法创建。 */
static int lock_dir_trusted(const char *dir, int create)
{
    struct stat st;
    if (create) mkdir(dir, 0700);
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    if (st.st_uid != geteuid() || (st.st_mode & 022)) return 0;
    return 1;
}

int ccs_instance_lock(void)
{
    char dir[256];
    const char *cand[3];
    int nc = 0;
    char userdir[256];
    if (geteuid() == 0) {
        cand[nc++] = "/run/ccs-audit";
        cand[nc++] = "/var/lib/ccs-audit";
    } else {
        const char *xr = getenv("XDG_RUNTIME_DIR");
        if (xr && xr[0] == '/') {
            snprintf(userdir, sizeof(userdir), "%s/ccs-audit", xr);
            cand[nc++] = userdir;
        }
        snprintf(dir, sizeof(dir), "/tmp/ccs-audit-%d", (int)geteuid());
        cand[nc++] = dir;
    }
    const char *use = NULL;
    for (int i = 0; i < nc && !use; i++)
        if (lock_dir_trusted(cand[i], 1)) use = cand[i];
    if (!use) return -2;
    char path[320];
    snprintf(path, sizeof(path), "%s/instance.lock", use);
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -2;
    struct stat fs;
    if (fstat(fd, &fs) != 0 || !S_ISREG(fs.st_mode) || fs.st_uid != geteuid() ||
        (fs.st_mode & 022) || fs.st_nlink != 1) {
        close(fd);
        return -2;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd; /* 进程持有至退出；不 unlink（避免与后来者竞态） */
}
#else
/* Windows 单实例锁：锁文件放在 %TEMP%（按用户名区分，与 POSIX 的
 * /tmp/ccs-audit-<uid>.lock 对应）。CreateFile 取得句柄后 LockFileEx
 * 独占非阻塞加锁（同进程的第二个句柄同样冲突，与 flock 语义一致），
 * 再 _open_osfhandle 转成 CRT fd 返回——调用方持有的仍是 fd，
 * close(fd) 即释放锁，与 POSIX 侧完全同构。 */
int ccs_instance_lock(void)
{
    char dir[MAX_PATH], path[MAX_PATH], user[128];
    DWORD ulen = sizeof(user);
    if (ccs_win_temp_dir(dir, sizeof(dir)) != 0) return -1;
    if (!GetUserNameA(user, &ulen)) snprintf(user, sizeof(user), "user");
    for (char *p = user; *p; p++)
        if (*p == '\\' || *p == '/') *p = '_';
    if (snprintf(path, sizeof(path), "%s\\ccs-audit-%s.lock", dir, user) >= (int)sizeof(path))
        return -1;
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0, MAXDWORD, MAXDWORD, &ov)) {
        CloseHandle(h);
        return -1;
    }
    int fd = _open_osfhandle((intptr_t)h, _O_RDWR);
    if (fd < 0) {
        CloseHandle(h);
        return -1;
    }
    return fd;
}
#endif


/* ---- selftest 根前缀闸门（审查修复） ---- */
static int g_test_root_hooks_enabled = 0;
void ccs_enable_test_root_hooks(void)
{
#ifndef CCS_NO_SELFTEST
    g_test_root_hooks_enabled = 1;
#endif
}
void ccs_set_test_root_hooks(int on)
{
#ifndef CCS_NO_SELFTEST
    g_test_root_hooks_enabled = on ? 1 : 0;
#else
    (void)on;
#endif
}
int ccs_test_root_hooks_enabled(void) { return g_test_root_hooks_enabled; }
const char *ccs_audit_root(void)
{
#ifdef CCS_NO_SELFTEST
    return NULL;
#else
    if (!g_test_root_hooks_enabled) return NULL;
    const char *root = getenv("CCS_AUDIT_ROOT");
    return (root && *root) ? root : NULL;
#endif
}
int ccs_audit_root_active(void) { return ccs_audit_root() != NULL; }

/* ---- 口令脱敏 ----
 * 规则（大小写不敏感的键名匹配）：
 *  1. key=value / key: value / key value 形态，key 含 password/passwd/pwd/
 *     secret/token/known_passwords 时，值（到空白/引号/逗号/分号为止）→ ***。
 *  2. chpasswd 载荷形态 "user:secret"（行首标识符 + ':' + 非空）→ user:***。
 *  3. PEM 私钥块（D4-P2-19）：-----BEGIN <LABEL> PRIVATE KEY----- 至
 *     -----END <LABEL>----- 整体遮盖（首尾行标签保留，体部 → ***）。
 * 实现为单遍扫描，避免正则依赖；只替换值部分，键名与分隔符原样保留。 */
static int ci_starts(const char *s, const char *pfx)
{
    while (*pfx) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*pfx)) return 0;
        s++; pfx++;
    }
    return 1;
}
static int is_secret_key_at(const char *s, size_t *klen)
{
    static const char *const keys[] = {
        "known_passwords", "default_new_password", "password", "passwd",
        "pwd", "secret", "token", "api_key", "apikey", "access_token",
        "client_secret", "secret_key", "private_key", "access_key",
        "authorization", "bearer", NULL
    };
    for (int i = 0; keys[i]; i++) {
        size_t l = strlen(keys[i]);
        if (ci_starts(s, keys[i])) {
            char c = s[l];
            if (c == '=' || c == ':' || c == ' ' || c == '\t' || c == '"' || c == '\'') {
                *klen = l; return 1;
            }
        }
    }
    return 0;
}
char *mask_secrets(const char *text)
{
    if (!text) return NULL;
    struct sbuf sb; sb_init(&sb);
    const char *p = text;
    while (*p) {
        /* D4-P2-19：PEM 私钥块整体遮盖。-----BEGIN <LABEL> PRIVATE KEY-----
         * 至 -----END <LABEL>----- 之间（含首尾行标签、除去体部）整体脱敏：
         * 首尾行原样保留（标签不是秘密），体部以 "***" 代替；无 END 行时
         * 遮到输入末尾（fail-closed，宁可多遮）。非私钥块（如证书、
         * 公钥）不在此列。 */
        if (strncmp(p, "-----BEGIN ", 11) == 0) {
            const char *eol = strchr(p, '\n');
            size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
            int is_priv = 0;
            /* 行内须含 "PRIVATE KEY"（标签形如 RSA/EC/OPENSSH PRIVATE KEY）。 */
            for (size_t i = 0; i + 11 <= linelen; i++)
                if (strncmp(p + i, "PRIVATE KEY", 11) == 0) { is_priv = 1; break; }
            if (is_priv) {
                const char *end = NULL;
                if (eol) {
                    const char *q = eol + 1;
                    while (*q) {
                        if (strncmp(q, "-----END ", 9) == 0) { end = q; break; }
                        const char *nl = strchr(q, '\n');
                        if (!nl) break;
                        q = nl + 1;
                    }
                }
                sb_addn(&sb, p, linelen);
                if (end) {
                    const char *eol2 = strchr(end, '\n');
                    size_t elen = eol2 ? (size_t)(eol2 - end) : strlen(end);
                    sb_add(&sb, "\n***\n");
                    sb_addn(&sb, end, elen);
                    p = eol2 ? eol2 + 1 : end + elen;
                } else {
                    sb_add(&sb, "\n***");
                    p += strlen(p);
                }
                continue;
            }
        }
        size_t klen = 0;
        /* 词边界处才尝试键匹配（行首或空白/引号/逗号/分号/括号之后，
         * 以及 URL 查询串里的 ? & = / 与 snake_case 里的 _ 之后——
         * ?token=、&token=、https://…?api_key=、client_secret= 等形态）。 */
        int boundary = (p == text) || p[-1] == '\n' || p[-1] == ' ' || p[-1] == '\t' ||
                       p[-1] == '"' || p[-1] == '\'' || p[-1] == ',' || p[-1] == ';' ||
                       p[-1] == '(' || p[-1] == '[' || p[-1] == '?' || p[-1] == '&' ||
                       p[-1] == '=' || p[-1] == '/' || p[-1] == '_';
        if (boundary && is_secret_key_at(p, &klen)) {
            /* 无 = / : 分隔的纯空格形态只对 known_passwords 生效，
             * 避免误伤 "password requisite pam_..." 这类 PAM 行文本 */
            const char *probe = p + klen;
            while (*probe == ' ' || *probe == '\t') probe++;
            int is_kp = (klen == 15 && ci_starts(p, "known_passwords"));
            if (*probe != '=' && *probe != ':' && !is_kp) {
                sb_addn(&sb, p, 1);
                p++;
                continue;
            }
            sb_addn(&sb, p, klen);
            p += klen;
            /* 分隔符（可含空白与一个 = 或 :）原样保留 */
            while (*p == ' ' || *p == '\t') { sb_addn(&sb, p, 1); p++; }
            if (*p == '=' || *p == ':') { sb_addn(&sb, p, 1); p++; }
            while (*p == ' ' || *p == '\t') { sb_addn(&sb, p, 1); p++; }
            char quote = 0;
            if (*p == '"' || *p == '\'') { quote = *p; sb_addn(&sb, p, 1); p++; }
            /* 值 → ***（known_passwords 为清单：整行余下部分一并脱敏）。
             * 带引号：到配对的闭引号（口令可含空格）；
             * 无引号：到行尾——口令可含空格，只遮到第一个空白会泄漏后半段，宁可多遮。 */
            int had = 0;
            if (is_kp) {
                while (*p && *p != '\n') { p++; had = 1; }
            } else if (quote) {
                while (*p && *p != '\n' && *p != quote) { p++; had = 1; }
            } else {
                while (*p && *p != '\n') { p++; had = 1; }
            }
            if (had) sb_add(&sb, "***");
            continue;
        }
        /* chpasswd 载荷：行首 "name:secret"（name 为 [A-Za-z0-9_.-]+，
         * 且该行不是 key=value 配置行——上面键规则已先处理 password 类）；
         * 单字母驱动器号路径（C:\...）不是载荷，须排除，否则取证条目
         * 中的 Windows 反斜杠路径会被误脱敏为 "C:***"（终审：procs
         * 条目因此丢节，痕迹链 sections 由 4 降为 3）。 */
        if (p == text || p[-1] == '\n') {
            const char *q = p;
            while (*q && (isalnum((unsigned char)*q) || *q == '_' || *q == '.' || *q == '-')) q++;
            int drive_path = (q - p == 1 && q[1] == '\\');
            /* P2-14：q[1]==':' 是 APT::Periodic::... 类命名空间键，不是
             * chpasswd 载荷，不得抹成 APT:***。 */
            if (q > p && *q == ':' && q[1] && q[1] != '\n' && q[1] != '/' && q[1] != ':' &&
                !drive_path &&
                !ci_starts(p, "http") ) {
                /* 排除 "PASS ..." 等含空格行与路径行：要求冒号后无空格且整段像载荷 */
                const char *v = q + 1;
                if (*v != ' ' && *v != '\t') {
                    sb_addn(&sb, p, (size_t)(q - p) + 1);
                    p = v;
                    while (*p && *p != '\n') p++;
                    sb_add(&sb, "***");
                    continue;
                }
            }
        }
        sb_addn(&sb, p, 1);
        p++;
    }
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}
void mask_secrets_buf(char *buf, size_t bufsz)
{
    if (!buf || bufsz == 0) return;
    char *m = mask_secrets(buf);
    if (!m) return;
    snprintf(buf, bufsz, "%s", m);
    free(m);
}

/* URL 查询串整体脱敏（D4-P2-29）：文本中每个 http(s):// URL，把 '?'
 * 之后至 URL 词尾（空白/引号/<>为止）的查询串整体替换为 "***"。
 * mask_secrets 只认已知键名（如 ?token=），未知参数名会漏网；本函数
 * 不认键名，查询串一律整体遮盖。无查询串的 URL 原样保留。 */
char *mask_url_query(const char *text)
{
    if (!text) return NULL;
    struct sbuf sb;
    sb_init(&sb);
    const char *p = text;
    while (*p) {
        const char *h1 = strstr(p, "http://");
        const char *h2 = strstr(p, "https://");
        const char *http = NULL;
        if (h1 && h2) http = h1 < h2 ? h1 : h2;
        else http = h1 ? h1 : h2;
        if (!http) { sb_add(&sb, p); break; }
        sb_addn(&sb, p, (size_t)(http - p));
        const char *end = http;
        while (*end && !isspace((unsigned char)*end) && *end != '"' &&
               *end != '\'' && *end != '<' && *end != '>')
            end++;
        const char *q = NULL;
        for (const char *c = http; c < end; c++)
            if (*c == '?') { q = c; break; }
        if (q) {
            sb_addn(&sb, http, (size_t)(q - http) + 1); /* 含 '?' */
            sb_add(&sb, "***");
        } else {
            sb_addn(&sb, http, (size_t)(end - http));
        }
        p = end;
    }
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}

static int rm_rf_depth(const char *path, int depth)
{
    if (depth > 64) return -1; /* 外部审查 P2: 防深目录栈耗尽 */
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (!d) return -1;
        struct strvec names = {0};
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            sv_push_dup(&names, de->d_name);
        }
        closedir(d);
        int rc = 0;
        for (size_t i = 0; i < names.n; i++) {
            char *child = str_fmt("%s/%s", path, names.v[i]);
            if (rm_rf_depth(child, depth + 1) != 0) rc = -1;
            free(child);
        }
        sv_free(&names);
        if (rmdir(path) != 0) rc = -1;
        return rc;
    }
    return unlink(path);
}
int rm_rf(const char *path) { return rm_rf_depth(path, 0); }

/* ================= MD5（RFC 1321 参考算法，公有领域风格实现） ================= */
struct md5_ctx {
    unsigned int h[4];
    unsigned long long total;
    unsigned char block[64];
    size_t blen;
};

static const unsigned char md5_s[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};
static const unsigned int md5_k[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

static void md5_block(struct md5_ctx *c, const unsigned char *p)
{
    unsigned int w[16];
    for (int i = 0; i < 16; i++)
        w[i] = (unsigned int)p[i * 4] | ((unsigned int)p[i * 4 + 1] << 8) |
               ((unsigned int)p[i * 4 + 2] << 16) | ((unsigned int)p[i * 4 + 3] << 24);
    unsigned int a = c->h[0], b = c->h[1], d = c->h[3], e = c->h[2];
    for (int i = 0; i < 64; i++) {
        unsigned int f;
        int g;
        if (i < 16)      { f = (b & e) | (~b & d);       g = i; }
        else if (i < 32) { f = (d & b) | (~d & e);       g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ e ^ d;                g = (3 * i + 5) % 16; }
        else             { f = e ^ (b | ~d);             g = (7 * i) % 16; }
        unsigned int tmp = d;
        d = e;
        e = b;
        unsigned int x = a + f + md5_k[i] + w[g];
        b = b + ((x << md5_s[i]) | (x >> (32 - md5_s[i])));
        a = tmp;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += e; c->h[3] += d;
}

static void md5_update(struct md5_ctx *c, const unsigned char *p, size_t len)
{
    c->total += len;
    while (len > 0) {
        size_t take = 64 - c->blen;
        if (take > len) take = len;
        memcpy(c->block + c->blen, p, take);
        c->blen += take;
        p += take;
        len -= take;
        if (c->blen == 64) { md5_block(c, c->block); c->blen = 0; }
    }
}

void ccs_md5_hex(const void *data, size_t len, char out[33])
{
    struct md5_ctx c;
    c.h[0] = 0x67452301; c.h[1] = 0xefcdab89; c.h[2] = 0x98badcfe; c.h[3] = 0x10325476;
    c.total = 0; c.blen = 0;
    md5_update(&c, (const unsigned char *)data, len);
    unsigned long long bits = c.total * 8;
    unsigned char pad = 0x80;
    md5_update(&c, &pad, 1);
    unsigned char zero = 0;
    while (c.blen != 56) md5_update(&c, &zero, 1);
    unsigned char lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (8 * i));
    /* 长度块直接过 block 处理（不再计入 total） */
    memcpy(c.block + c.blen, lb, 8);
    md5_block(&c, c.block);
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) {
            unsigned char byte = (unsigned char)(c.h[i] >> (8 * j));
            out[(i * 4 + j) * 2] = hexd[byte >> 4];
            out[(i * 4 + j) * 2 + 1] = hexd[byte & 15];
        }
    out[32] = '\0';
}

/* ---- 冒号切分（保留空字段） ---- */
int ccs_random_hex(char *out, size_t hexchars)
{
    static const char hexd[] = "0123456789abcdef";
    unsigned char buf[64];
    size_t nbytes, i;
    if (!out || hexchars == 0 || (hexchars % 2) != 0 || hexchars > sizeof(buf) * 2)
        return -1;
    nbytes = hexchars / 2;
#ifdef _WIN32
    /* CryptGenRandom（compat.c 的 ccs_win_random_bytes）；失败即 -1，
     * 调用方不得回落可预测名。未在真机验证（本分支未编译）。 */
    if (ccs_win_random_bytes(buf, nbytes) != 0) return -1;
#else
    {
        FILE *f = fopen("/dev/urandom", "rb");
        size_t got;
        if (!f) return -1;
        got = fread(buf, 1, nbytes, f);
        fclose(f);
        if (got != nbytes) return -1;
    }
#endif
    for (i = 0; i < nbytes; i++) {
        out[2 * i] = hexd[(buf[i] >> 4) & 0xF];
        out[2 * i + 1] = hexd[buf[i] & 0xF];
    }
    out[hexchars] = '\0';
    return 0;
}

int ccs_path_is_reparse_point(const char *path)
{
    if (!path || !*path) return -1;
#ifdef _WIN32
    /* GetFileAttributes 不跟随末级重解析点（compat.c）。未在真机验证。 */
    return ccs_win_is_reparse_point(path);
#else
    {
        struct stat st;
        if (lstat(path, &st) != 0) return -1;
        return S_ISLNK(st.st_mode) ? 1 : 0;
    }
#endif
}

int ccs_split_colon(char *line, char **fields, int maxf)
{
    int nf = 0;
    char *p = line;
    while (nf < maxf) {
        fields[nf++] = p;
        if (nf == maxf) break;
        char *c = strchr(p, ':');
        if (!c) break;
        *c = '\0';
        p = c + 1;
    }
    return nf;
}

/* ---- 终端输出净化 ---- */

/* deep6 N4：UTF-8 序列校验（见 util.h 注释）。 */
size_t utf8_valid_seq_len(const unsigned char *p, size_t avail)
{
    if (!p || avail == 0) return 0;
    unsigned char c = p[0];
    if (c < 0x80) return 1;
    if (c < 0xC2) return 0; /* 0x80–0xC1：孤立 continuation 或 overlong 首字节 */
    if (c < 0xE0) {
        if (avail < 2) return 0;
        if ((p[1] & 0xC0) != 0x80) return 0;
        return 2;
    }
    if (c < 0xF0) {
        if (avail < 3) return 0;
        unsigned char c1 = p[1];
        if (c == 0xE0) { if (c1 < 0xA0 || c1 > 0xBF) return 0; }
        else if (c == 0xED) { if (c1 < 0x80 || c1 > 0x9F) return 0; }
        else if ((c1 & 0xC0) != 0x80) return 0;
        if ((p[2] & 0xC0) != 0x80) return 0;
        return 3;
    }
    if (c <= 0xF4) {
        if (avail < 4) return 0;
        unsigned char c1 = p[1];
        if (c == 0xF0) { if (c1 < 0x90 || c1 > 0xBF) return 0; }
        else if (c == 0xF4) { if (c1 < 0x80 || c1 > 0x8F) return 0; }
        else if ((c1 & 0xC0) != 0x80) return 0;
        if ((p[2] & 0xC0) != 0x80) return 0;
        if ((p[3] & 0xC0) != 0x80) return 0;
        return 4;
    }
    return 0; /* 0xF5–0xFF：无合法首字节 */
}

char *sanitize_terminal(const char *text)
{
    if (!text) return NULL;
    struct sbuf sb;
    sb_init(&sb);
    const unsigned char *p = (const unsigned char *)text;
    while (*p) {
        if (*p == 0x1b) {
            /* ANSI 转义：整段丢弃。CSI（ESC [ ... 终结字节 @-~）；
             * OSC（ESC ] ... BEL 或 ST）；DCS/SOS/PM/APC（到 ST 为止）；
             * 其余两字节转义丢弃。 */
            if (p[1] == '[') {
                p += 2;
                while (*p && !(*p >= 0x40 && *p <= 0x7e)) p++;
                if (!*p) break;
                p++; /* 越过终结字节 */
                continue;
            }
            if (p[1] == ']') {
                p += 2;
                while (*p && *p != 0x07 && !(*p == 0x1b && p[1] == '\\')) p++;
                if (!*p) break;
                if (*p == 0x07) { p++; continue; }
                p += 2; /* 越过 ST（ESC \） */
                continue;
            }
            if (p[1] == 'P' || p[1] == 'X' || p[1] == '^' || p[1] == '_') {
                p += 2;
                while (*p && !(*p == 0x1b && p[1] == '\\')) p++;
                if (!*p) break;
                p += 2; /* 越过 ST（ESC \） */
                continue;
            }
            if (p[1]) { p += 2; continue; }
            break; /* 行尾裸 ESC */
        }
        if ((*p < 0x20 && *p != '\n' && *p != '\t') || *p == 0x7f) {
            p++; /* 其他控制字符与 DEL 丢弃 */
            continue;
        }
        if (*p >= 0x80) {
            /* B-P2-6（deep11）：多字节面净化。非法 UTF-8 逐字节替换
             * U+FFFD（与 JSON 转义同策，不再原样透传 0xFF/0xFE 等）；
             * 合法序列解码后剥离可视觉伪造的码点：C1 控制
             * U+0080–009F、软连字符 U+00AD、零宽/方向标记
             * U+200B–200F、行/段分隔 U+2028/2029、bidi 嵌入/覆写
             * U+202A–202E、bidi 隔离 U+2066–2069、词连接符 U+2060、
             * BOM U+FEFF。 */
            size_t avail = strlen((const char *)p);
            size_t len = utf8_valid_seq_len(p, avail);
            if (len == 0) {
                sb_add(&sb, "\xef\xbf\xbd"); /* U+FFFD */
                p++;
                continue;
            }
            unsigned cp = 0;
            if (len == 2) cp = ((unsigned)(p[0] & 0x1f) << 6) | (p[1] & 0x3f);
            else if (len == 3)
                cp = ((unsigned)(p[0] & 0x0f) << 12) |
                     ((unsigned)(p[1] & 0x3f) << 6) | (p[2] & 0x3f);
            else if (len == 4)
                cp = ((unsigned)(p[0] & 0x07) << 18) |
                     ((unsigned)(p[1] & 0x3f) << 12) |
                     ((unsigned)(p[2] & 0x3f) << 6) | (p[3] & 0x3f);
            int strip = (cp >= 0x80 && cp <= 0x9f) || cp == 0xad ||
                        (cp >= 0x200b && cp <= 0x200f) ||
                        cp == 0x2028 || cp == 0x2029 ||
                        (cp >= 0x202a && cp <= 0x202e) ||
                        cp == 0x2060 ||
                        (cp >= 0x2066 && cp <= 0x2069) ||
                        cp == 0xfeff || cp == 0x061c;
            if (!strip) sb_addn(&sb, (const char *)p, len);
            p += len;
            continue;
        }
        sb_addn(&sb, (const char *)p, 1);
        p++;
    }
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}

/* ---- 终端安全打印统一出口（复审新发现 1） ---- */
/* D11-P1-2/P2-8：格式感知净化。旧实现整串格式化后 sanitize，
 * sanitize 保留 '\n'（工具自身多行格式需要），于是 %s 里的攻击者
 * 可控文本（文件名/标题/命令）可断行伪造独立行（CLUSTER-WINDOW、
 * LOG-CLEAR-TRIPLE、candidate/confidence 等机器可解析行）。
 * 现按转换逐段渲染：格式字面段保留真实换行，%s/%c 参数段内的
 * '\n'/'\r' 转义为字面 \\n/\\r，其余段照常 sanitize。
 * 不认识的转换（%n/%ls 等，本出口调用点不用）回落整串旧路径。 */
static int fr_term_piece(struct sbuf *sb, const char *piece, int escape_nl)
{
    char *safe = sanitize_terminal(piece);
    if (!safe) return -1;
    if (!escape_nl) {
        sb_add(sb, safe);
        free(safe);
        return 0;
    }
    for (const char *q = safe; *q; q++) {
        if (*q == '\n') sb_add(sb, "\\n");
        else if (*q == '\r') sb_add(sb, "\\r");
        else sb_addn(sb, q, 1);
    }
    free(safe);
    return 0;
}

int vfprintf_term(FILE *out, const char *fmt, va_list ap)
{
    if (!out || !fmt) return -1;
    struct sbuf sb;
    sb_init(&sb);
    const char *p = fmt;
    va_list aq;
    va_copy(aq, ap);
    int fallback = 0;
    while (*p && !fallback) {
        const char *pct = strchr(p, '%');
        if (!pct) {
            char *lit = xstrdup(p);
            fr_term_piece(&sb, lit, 0);
            free(lit);
            break;
        }
        if (pct > p) {
            char *lit = xstrndup(p, (size_t)(pct - p));
            fr_term_piece(&sb, lit, 0);
            free(lit);
        }
        const char *q = pct + 1;
        if (*q == '%') {
            sb_add(&sb, "%");
            p = q + 1;
            continue;
        }
        while (*q && strchr("-+ #0'", *q)) q++;
        int stars = 0;
        if (*q == '*') { stars++; q++; }
        else while (*q >= '0' && *q <= '9') q++;
        if (*q == '.') {
            q++;
            if (*q == '*') { stars++; q++; }
            else while (*q >= '0' && *q <= '9') q++;
        }
        enum { LEN_NONE, LEN_HH, LEN_H, LEN_L, LEN_LL, LEN_Z, LEN_T, LEN_J, LEN_CAPL } len = LEN_NONE;
        if (q[0] == 'h' && q[1] == 'h') { len = LEN_HH; q += 2; }
        else if (*q == 'h') { len = LEN_H; q++; }
        else if (q[0] == 'l' && q[1] == 'l') { len = LEN_LL; q += 2; }
        else if (*q == 'l') { len = LEN_L; q++; }
        else if (*q == 'z') { len = LEN_Z; q++; }
        else if (*q == 't') { len = LEN_T; q++; }
        else if (*q == 'j') { len = LEN_J; q++; }
        else if (*q == 'L') { len = LEN_CAPL; q++; }
        char conv = *q;
        if (!conv || !strchr("diouxXeEfFgGaAcsp", conv) ||
            ((conv == 's' || conv == 'c') && len == LEN_L)) {
            fallback = 1;
            break;
        }
        q++;
        char *sub = xstrndup(pct, (size_t)(q - pct));
        int w1 = 0, w2 = 0;
        if (stars >= 1) w1 = va_arg(aq, int);
        if (stars >= 2) w2 = va_arg(aq, int);
        char *piece = NULL;
        /* 按转换类型取参并渲染单段；宏只展开一次取参。 */
#define RENDER(val) do { \
            int need; \
            if (stars == 0) need = snprintf(NULL, 0, sub, (val)); \
            else if (stars == 1) need = snprintf(NULL, 0, sub, w1, (val)); \
            else need = snprintf(NULL, 0, sub, w1, w2, (val)); \
            if (need < 0) need = 0; \
            piece = xmalloc((size_t)need + 1); \
            if (stars == 0) snprintf(piece, (size_t)need + 1, sub, (val)); \
            else if (stars == 1) snprintf(piece, (size_t)need + 1, sub, w1, (val)); \
            else snprintf(piece, (size_t)need + 1, sub, w1, w2, (val)); \
        } while (0)
        if (conv == 's') { const char *v = va_arg(aq, const char *); RENDER(v ? v : "(null)"); }
        else if (conv == 'c') { int v = va_arg(aq, int); RENDER(v); }
        else if (conv == 'p') { void *v = va_arg(aq, void *); RENDER(v); }
        else if (strchr("di", conv)) {
            /* LLP64：%z/%t 实参是 64 位 size_t/ptrdiff_t 家族，
             * 不能按 32 位 long 取参（CI LLP64 全扫 B-P1）。 */
            if (len == LEN_LL || len == LEN_J) { long long v = va_arg(aq, long long); RENDER(v); }
            else if (len == LEN_L) { long v = va_arg(aq, long); RENDER(v); }
            else if (len == LEN_Z) { ssize_t v = va_arg(aq, ssize_t); RENDER(v); }
            else if (len == LEN_T) { ptrdiff_t v = va_arg(aq, ptrdiff_t); RENDER(v); }
            else { int v = va_arg(aq, int); RENDER(v); }
        } else if (strchr("ouxX", conv)) {
            if (len == LEN_LL || len == LEN_J) { unsigned long long v = va_arg(aq, unsigned long long); RENDER(v); }
            else if (len == LEN_L) { unsigned long v = va_arg(aq, unsigned long); RENDER(v); }
            else if (len == LEN_Z || len == LEN_T) { size_t v = va_arg(aq, size_t); RENDER(v); }
            else { unsigned int v = va_arg(aq, unsigned int); RENDER(v); }
        } else { /* 浮点 */
            if (len == LEN_CAPL) { long double v = va_arg(aq, long double); RENDER(v); }
            else { double v = va_arg(aq, double); RENDER(v); }
        }
#undef RENDER
        free(sub);
        fr_term_piece(&sb, piece ? piece : "", conv == 's' || conv == 'c');
        free(piece);
        p = q;
    }
    va_end(aq);
    if (fallback) {
        sb_free(&sb);
        va_list ap2;
        va_copy(ap2, ap);
        int need = vsnprintf(NULL, 0, fmt, ap);
        if (need < 0) { va_end(ap2); return -1; }
        char *buf = xmalloc((size_t)need + 1);
        vsnprintf(buf, (size_t)need + 1, fmt, ap2);
        va_end(ap2);
        char *safe = sanitize_terminal(buf);
        free(buf);
        if (!safe) return -1;
        size_t slen = strlen(safe);
        size_t w = fwrite(safe, 1, slen, out);
        free(safe);
        return w == slen ? (int)slen : -1;
    }
    size_t len = sb.len;
    size_t w = len ? fwrite(sb.buf, 1, len, out) : 0;
    sb_free(&sb);
    return w == len ? (int)len : -1;
}

int fprintf_term(FILE *out, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf_term(out, fmt, ap);
    va_end(ap);
    return rc;
}

int fputs_term(FILE *out, const char *s)
{
    if (!out) return EOF;
    if (!s) return 0;
    char *safe = sanitize_terminal(s);
    if (!safe) return EOF;
    int rc = fputs(safe, out);
    free(safe);
    return rc;
}

/* ---- 单行语义终端打印（D4-P1-3） ---- */

/* sanitize_terminal + 行内 '\n' 转义为字面 "\\n"（两字符）。
 * 规则：仅保留字符串末尾至多一个真实 '\n'（行终止符），其余行内
 * '\n' 一律转义——一次调用即一行，攻击者可控文本（文件名等）再也
 * 无法断行伪造后续行。 */
char *sanitize_terminal_line(const char *text)
{
    if (!text) return NULL;
    char *safe = sanitize_terminal(text);
    if (!safe) return NULL;
    size_t n = strlen(safe);
    if (!strchr(safe, '\n')) return safe;
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < n; i++) {
        if (safe[i] == '\n' && !(i == n - 1)) sb_add(&sb, "\\n");
        else sb_addn(&sb, safe + i, 1);
    }
    free(safe);
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}

int vfprintf_term_line(FILE *out, const char *fmt, va_list ap)
{
    if (!out || !fmt) return -1;
    va_list ap2;
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    if (need < 0) { va_end(ap2); return -1; }
    char *buf = xmalloc((size_t)need + 1);
    vsnprintf(buf, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    char *safe = sanitize_terminal_line(buf);
    free(buf);
    if (!safe) return -1;
    size_t len = strlen(safe);
    size_t w = fwrite(safe, 1, len, out);
    free(safe);
    return w == len ? (int)len : -1;
}

int fprintf_term_line(FILE *out, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf_term_line(out, fmt, ap);
    va_end(ap);
    return rc;
}

int fputs_term_line(FILE *out, const char *s)
{
    if (!out) return EOF;
    if (!s) return 0;
    char *safe = sanitize_terminal_line(s);
    if (!safe) return EOF;
    int rc = fputs(safe, out);
    free(safe);
    return rc;
}

/* D4-P2-16：只写文件打开（nofollow；report_write_text 与 fix 日志共用）。
 * POSIX：O_WRONLY|O_CREAT|O_NOFOLLOW|O_CLOEXEC；excl=1 时加 O_EXCL
 *（已存在即失败，errno=EEXIST）；excl=0 时覆盖已存在常规文件——先
 * lstat 验（符号链接/硬链接/非常规文件一律拒绝），再 unlink 后 O_EXCL
 * 重建，绝不 O_TRUNC 原地截断（原地截断会在 nlink 检查前销毁硬链接
 * 另一端，见 forensics fr_open_output_nofollow 同款教训）。新文件
 * 0600；打开后 fstat 纵深复验（常规文件且 nlink==1），不符则关闭并删
 * 掉刚建文件。返回 FILE* 或 NULL（errno 置位：EEXIST=已存在，
 * ELOOP=符号链接）。
 * Windows：重解析点预检 + excl=1 时 O_EXCL 独占创建；excl=0 时 remove
 * 后 O_EXCL 重建（remove 只删该名字，硬链接另一端不受影响）。 */
FILE *ccs_fopen_nofollow(const char *path, int excl)
{
    if (!path || !*path) { errno = EINVAL; return NULL; }
#ifndef _WIN32
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) { errno = ELOOP; return NULL; }
        if (excl) { errno = EEXIST; return NULL; }
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1) { errno = EEXIST; return NULL; }
        if (unlink(path) != 0) return NULL;
    } else if (errno != ENOENT) {
        return NULL;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return NULL;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_nlink != 1) {
        close(fd);
        unlink(path);
        errno = EEXIST;
        return NULL;
    }
    FILE *f = fdopen(fd, "wb");
    /* deep6 N5：fdopen 失败时删掉刚创建的文件（旧实现只 close(fd)，
     * 遗留一个 0600 空文件）。保留 fdopen 的 errno。 */
    if (!f) { int e = errno; close(fd); unlink(path); errno = e; }
    return f;
#else
    DWORD attr = GetFileAttributesA(path);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            errno = ELOOP;
            return NULL;
        }
        if (excl) { errno = EEXIST; return NULL; }
        if (remove(path) != 0) return NULL;
    }
    /* 独占创建走 open(O_EXCL)+fdopen("wb")，不用 fopen "wbx"：
     * CI 的 MINGW64 链 msvcrt.dll，其 fopen 不认 C11 的 'x' 模式
     * 字符、恒 EINVAL（gnulib fopen 可移植性表：mingw with MSVCRT
     * 不支持 'x'；Wine 的 msvcrt 支持，故 Wine 自检测不出）。
     * manifest 摘要文件经此打开，run #28/#30 的 34 FAIL 即此因：
     * 摘要写失败→manifest 追加整体失败→快照回滚。_O_BINARY：
     * 文本模式会把 LF 转 CRLF，摘要/镜像字节与哈希口径漂移。 */
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | _O_BINARY, 0600);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, "wb");
    if (!f) { int e = errno; _close(fd); remove(path); errno = e; }
    return f;
#endif
}

/* 原子替换 rename（见 util.h）：Windows 走 MoveFileExA
 * REPLACE_EXISTING，目标只读/被扫描占用时清只读 + 退避重试。 */
int ccs_rename_replace_ex(const char *src, const char *dst,
                          unsigned long *win_err_out)
{
    if (win_err_out) *win_err_out = 0;
    if (!src || !dst || !*src || !*dst) { errno = EINVAL; return -1; }
#ifndef _WIN32
    return rename(src, dst);
#else
    DWORD err = 0;
    for (int attempt = 0; attempt < 50; attempt++) {
        if (MoveFileExA(src, dst,
                        MOVEFILE_REPLACE_EXISTING |
                        MOVEFILE_WRITE_THROUGH))
            return 0;
        err = GetLastError();
        if (err != ERROR_ACCESS_DENIED &&
            err != ERROR_SHARING_VIOLATION &&
            err != ERROR_LOCK_VIOLATION)
            break;
        /* 目标只读属性会让 REPLACE_EXISTING 直接 ACCESS_DENIED；
         * 修复动作本就意图改写该文件，清只读后重试（替换失败时
         * 原文件内容仍在，仅只读位被清，属可接受残余）。 */
        DWORD attr = GetFileAttributesA(dst);
        if (attr != INVALID_FILE_ATTRIBUTES &&
            (attr & FILE_ATTRIBUTE_READONLY))
            SetFileAttributesA(dst, attr & ~FILE_ATTRIBUTE_READONLY);
        Sleep(100); /* Defender 实时扫描占用通常为短暂窗口 */
    }
    if (win_err_out) *win_err_out = (unsigned long)err;
    errno = err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND
                ? ENOENT
            : err == ERROR_ACCESS_DENIED ||
                      err == ERROR_SHARING_VIOLATION ||
                      err == ERROR_LOCK_VIOLATION
                ? EACCES
                : EIO;
    return -1;
#endif
}

int ccs_rename_replace(const char *src, const char *dst)
{
    return ccs_rename_replace_ex(src, dst, NULL);
}

/* ---- SSH authorized_keys 解析与白名单判定 ---- */
static int b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* 标准 base64 解码（带 '=' 填充校验）：成功返回 0，out 由调用方 free。
 * 拒绝含非法字符、长度非 4 倍数、填充位置错误、非规范编码的输入。 */
static int b64_decode(const char *s, unsigned char **out, size_t *outlen)
{
    size_t n = strlen(s);
    if (n == 0 || n % 4 != 0) return -1;
    size_t cap = n / 4 * 3;
    unsigned char *buf = xmalloc(cap ? cap : 1);
    size_t len = 0;
    for (size_t i = 0; i < n; i += 4) {
        int v[4];
        int pad = 0;
        for (int j = 0; j < 4; j++) {
            char c = s[i + j];
            if (c == '=') {
                if (i + j < n - 2) { free(buf); return -1; } /* '=' 只允许在末尾两字符 */
                v[j] = 0;
                pad++;
            } else {
                if (pad) { free(buf); return -1; } /* 填充后不许再有数据 */
                v[j] = b64_val((unsigned char)c);
                if (v[j] < 0) { free(buf); return -1; }
            }
        }
        if (pad > 2) { free(buf); return -1; }
        unsigned triple = (unsigned)((v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3]);
        buf[len++] = (unsigned char)(triple >> 16);
        if (pad < 2) buf[len++] = (unsigned char)(triple >> 8);
        if (pad < 1) buf[len++] = (unsigned char)triple;
    }
    *out = buf;
    *outlen = len;
    return 0;
}

static int is_key_type(const char *tok)
{
    return starts_with(tok, "ssh-") || starts_with(tok, "ecdsa-sha2-") ||
           starts_with(tok, "sk-");
}

/* 从 authorized_keys 行提取 key blob：跳过 options 段（逗号分隔，可含
 * 带空格的双引号值），找到 keytype 后取其后一 token 为 blob；blob 须为
 * 合法 base64 且解码后非空，否则视为无效 key 行（返回 NULL，调用方按
 * 未授权处理，fail-closed）。注释永不作为 blob。 */
int ccs_ssh_key_blob(const char *line, char **blob_out)
{
    if (!line || !blob_out) return -1;
    *blob_out = NULL;
    /* 按空白切分 token，尊重双引号（options 段的值可含空格）。 */
    const char *p = line;
    char *toks[64];
    int ntok = 0;
    while (*p && ntok < 64) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *start = p;
        size_t len = 0;
        int quoted = 0;
        while (*p && (quoted || (*p != ' ' && *p != '\t'))) {
            if (*p == '"') quoted = !quoted;
            p++;
            len++;
        }
        toks[ntok++] = xstrndup(start, len);
    }
    char *blob = NULL;
    for (int i = 0; i + 1 < ntok; i++) {
        if (!is_key_type(toks[i])) continue;
        /* keytype 后一 token 须是合法 base64 */
        unsigned char *dec = NULL;
        size_t dlen = 0;
        if (b64_decode(toks[i + 1], &dec, &dlen) == 0 && dlen > 0) {
            blob = xstrdup(toks[i + 1]);
            free(dec);
        }
        break; /* 只看首个 keytype：其后的 token 不是 key */
    }
    for (int i = 0; i < ntok; i++) free(toks[i]);
    if (!blob) return -1;
    *blob_out = blob;
    return 0;
}

int ccs_ssh_key_md5_fp(const char *blob, char out[48])
{
    if (!blob || !out) return -1;
    unsigned char *dec = NULL;
    size_t dlen = 0;
    if (b64_decode(blob, &dec, &dlen) != 0 || dlen == 0) return -1;
    char hex[33];
    ccs_md5_hex(dec, dlen, hex);
    free(dec);
    /* ssh-keygen -l MD5 风格：小写十六进制字节对以 ':' 分隔 */
    int pos = 0;
    for (int i = 0; i < 16; i++) {
        if (i) out[pos++] = ':';
        out[pos++] = hex[i * 2];
        out[pos++] = hex[i * 2 + 1];
    }
    out[pos] = '\0';
    return 0;
}

int ccs_ssh_key_authorized(const char *line, char **wl, int nwl)
{
    if (!line || !wl || nwl <= 0) return 0;
    char *blob = NULL;
    if (ccs_ssh_key_blob(line, &blob) != 0) return 0;
    int ok = 0;
    char fp[48];
    int have_fp = (ccs_ssh_key_md5_fp(blob, fp) == 0);
    for (int i = 0; i < nwl && !ok; i++) {
        if (!wl[i] || !wl[i][0]) continue;
        if (strcmp(wl[i], blob) == 0) { ok = 1; break; }
        if (have_fp) {
            const char *e = wl[i];
            if (starts_with(e, "MD5:")) e += 4;
            if (strcmp(e, fp) == 0) ok = 1;
        }
    }
    free(blob);
    return ok;
}

/* P2-17：fix 跳过/partial 原因通道（见 util.h）。
 * deep17 P2-9：多原因累积（旧单槽覆盖只剩最后一个 partial 原因，
 * 汇总误导）；完全相同的原因去重；缓冲 4096，溢出明示截断。 */
static char g_fix_skip_buf[8192]; /* deep40 B-P2 hold list cross-step */
static const char *g_fix_skip_reason = NULL;
void ccs_fix_skip_reason_clear(void)
{
    g_fix_skip_buf[0] = '\0';
    g_fix_skip_reason = NULL;
}
void ccs_fix_skip_reason_set(const char *reason)
{
    if (!reason || !*reason) return;
    if (g_fix_skip_reason && strstr(g_fix_skip_buf, reason)) return;
    size_t cur = strlen(g_fix_skip_buf);
    const char *sep = cur ? "；" : "";
    size_t need = cur + strlen(sep) + strlen(reason) + 1;
    if (need > sizeof(g_fix_skip_buf)) {
        static const char mark[] = "；…（更多 partial 原因已截断，见 scan 明细）";
        if (!strstr(g_fix_skip_buf, mark) &&
            cur + strlen(mark) + 1 <= sizeof(g_fix_skip_buf))
            strcat(g_fix_skip_buf, mark);
        g_fix_skip_reason = g_fix_skip_buf;
        return;
    }
    strcat(g_fix_skip_buf, sep);
    strcat(g_fix_skip_buf, reason);
    g_fix_skip_reason = g_fix_skip_buf;
}
const char *ccs_fix_skip_reason(void) { return g_fix_skip_reason; }
