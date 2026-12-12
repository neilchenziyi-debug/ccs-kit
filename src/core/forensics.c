/* forensics.c — 取证辅助子命令族实现（v3 M2 Linux 面 + M4 Windows 适配
 * 与 ctime/mtime 聚类，设计文档 §3.12/§3.13）。
 * 只读保证：除 decode（纯内存变换）与 report（只写显式 --output /
 * --json-output / --ndjson-output）外，本模块不写任何文件、不更新
 * locate 数据库、不终止进程、不清理证据。所有文件读取走 eng_read 或
 * fopen("r")；所有外部命令走 eng_shell_argv 固定 argv；无一处 shell 拼接。
 * 时间/用户/路径三要素：每条候选尽量三要素齐全，缺失写 unknown。
 * Windows 适配（M4-B1）：与 Linux 共用同一子命令面；Windows 分支只在
 * 真实 Windows 宿主或假根 Windows 夹具（假根内存在 C/ 目录）下启用，
 * Linux 宿主无假根时诚实降级（F_UNSUPPORTED 口径说明行），不假成功。
 * Windows 持久化复用既有检查的探测通道（与 src/vendor/windows/checks.c
 * 同源：schtasks /query /fo LIST /v、reg query Run 键、Startup 文件夹、
 * sc/Get-Service 服务枚举），只做只读列举，不复用其 fix。
 * 聚类（M4-B2）：timeline --cluster，全盘 ctime/mtime 直方图找偏离
 * 安装时间的峰值窗；误报面（安装峰、系统更新/批量安装峰）与包管理/
 * 更新日志交叉排除；fix_tier audit-only。
 * Guesser（M4-B3）见 src/core/guesser.c；本模块为其提供机读条目快照、
 * 聚类纯函数与安装时间读取。
 */
/* strptime 需 _XOPEN_SOURCE（Makefile 只定义 _POSIX_C_SOURCE/_DEFAULT_SOURCE）。 */
#define _XOPEN_SOURCE 700
#include "forensics.h"
#include "txn.h" /* txn_undo_target_needs_yes：--output 敏感目标 denylist（D4-P1-1） */

#include "../util.h"
#include "../config.h"
#include "../engine/engine.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#ifndef _WIN32
#include <pwd.h> /* MinGW 不提供 pwd.h（main.c/ops.c 同模式守卫）。 */
#endif
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/wait.h>
#else
#include <windows.h>
#endif

#ifdef _WIN32
/* F1 deep7：MinGW 缺失件的本文件内最小补齐（Linux 行为一点不变；
 * 模式照 custom.c/ops.c 的 getline 与 txn.c 的 uid_t）。
 *  - getline：compat 的 ccs_getline 等价实现（声明经 util.h→compat.h）。
 *  - strptime：MinGW 无此函数，下方 ccs_strptime 最小实现。
 *  - uid_t：MinGW 的 sys/types.h 不提供（F1 硬错误）；桩头检查定义
 *    _WIN32 却仍走 glibc 头（win32-syntax-check.sh 头注释），glibc
 *    已有 uid_t，为避免桩头下重定义冲突，只在非 glibc 环境补
 *    typedef——真实 MinGW 下生效，桩头下不新增噪音。 */
#define getline ccs_getline /* MinGW 无 getline：compat 等价实现 */
#define strptime ccs_strptime /* MinGW 无 strptime：本文件最小实现 */
#ifndef __GLIBC__
typedef int uid_t; /* Windows 无 POSIX 属主概念：仅占位（txn.c 同模式） */
#endif

/* ccs_strptime：最小 strptime 等价实现，仅覆盖本文件实际用的两种格式
 * "%Y-%m-%d %H:%M:%S" 与 "%Y-%m-%d"（调用点 fr_parse_time）。
 * 成功返回首个未解析字符指针（调用点要求 *end=='\0'），失败返回 NULL；
 * 字段范围校验与 glibc 一致（月 1-12、日 1-31、时 0-23、分/秒 0-59）；
 * tm_isdst 不碰（调用方已置 -1）；月日组合（如 2 月 30 日）不额外校验，
 * 与 glibc strptime 同样接受、由 mktime 归一化。 */
static char *ccs_strptime(const char *s, const char *fmt, struct tm *tmv)
{
    int year, mon, mday, hour = 0, min = 0, sec = 0, n = 0;
    if (!s || !fmt || !tmv) return NULL;
    if (strcmp(fmt, "%Y-%m-%d %H:%M:%S") == 0) {
        if (sscanf(s, "%4d-%2d-%2d %2d:%2d:%2d%n",
                   &year, &mon, &mday, &hour, &min, &sec, &n) != 6)
            return NULL;
    } else if (strcmp(fmt, "%Y-%m-%d") == 0) {
        if (sscanf(s, "%4d-%2d-%2d%n", &year, &mon, &mday, &n) != 3)
            return NULL;
    } else {
        return NULL;
    }
    if (year < 1900 || mon < 1 || mon > 12 || mday < 1 || mday > 31 ||
        hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59)
        return NULL;
    tmv->tm_year = year - 1900;
    tmv->tm_mon = mon - 1;
    tmv->tm_mday = mday;
    tmv->tm_hour = hour;
    tmv->tm_min = min;
    tmv->tm_sec = sec;
    return (char *)s + n;
}
#endif /* _WIN32 */

/* 期望值读取统一入口（M2-D 提供）。弱符号：链接期缺失时退化为 NULL，
 * 本模块只在 users 的授权用户比对里调用，调用前判空。 */
extern const char *profile_expected_value(const char *check_id, const char *key)
    __attribute__((weak));

#ifndef _WIN32
/* main.c 的逐段 nofollow 路径检查（D4-P2-12/13）：任一分量为符号链接、
 * 不存在或不是目录即返回 0。fr_open_output_nofollow（D5-P1-5）用它
 * 校验输出父路径的全部中间分量。 */
extern int path_components_nofollow_ok(const char *path);
#endif

/* ---- 通用小工具 ---- */

#define FR_MAX_DEPTH 12
#define FR_MAX_FILES 20000
#define FR_MAX_ENTRIES 5000
#define FR_MAX_MATCHES_DEFAULT 100
#define FR_MAX_FILE_SCAN_BYTES (4u * 1024u * 1024u)
#define FR_DECODE_MAX_INPUT 4096
#define FR_DECODE_MAX_DEPTH 3

/* ---- Windows 分支判定与路径映射（M4-B1） ----
 * fr_windows_available()：真实 Windows 宿主（eng_probe），或假根内
 * 存在 C/ 目录（Windows 夹具）。其余情况一律走 Linux 分支。
 * fr_win_path("C:/Users/...")：假根下映射为 <root>/C/Users/...，
 * 真实 Windows 下原样返回 "C:/Users/..."（正斜杠可被 Win32 接受）。
 * fr_relpath()：去掉路径前的假根前缀（假根夹具里的绝对路径在分类/
 * 打印时应按靶机内路径理解，如 <root>/C/Users/x → C/Users/x）。 */
/* 跳过 Windows 盘符前缀："C:"、"C:/"、"C/"（假根剥离后常余 "C/..."，
 * 只有 "C:" 一种写法会漏判）。 */
static const char *fr_win_skip_drive(const char *p)
{
    if ((p[0] == 'C' || p[0] == 'c') && p[1] == ':') p += 2;
    if (p[0] == '/') p++;
    if ((p[0] == 'C' || p[0] == 'c') && p[1] == '/') p += 2;
    return p;
}

int forensics_windows_available(void)
{
    if (eng_probe()->os == OS_WINDOWS) return 1;
    if (!ccs_audit_root_active()) return 0;
    const char *root = ccs_audit_root();
    char *p = str_fmt("%s/C", root);
    struct stat st;
    int ok = (stat(p, &st) == 0 && S_ISDIR(st.st_mode));
    free(p);
    return ok;
}

static char *fr_win_path(const char *winpath)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(winpath);
    /* 去掉 "C:" 前缀拼到假根下：C:/Users/x → <root>/C/Users/x；
     * 已带 C/ 前缀的相对路径同样处理。 */
    const char *p = fr_win_skip_drive(winpath);
    return str_fmt("%s/C/%s", root, p);
}

static const char *fr_relpath(const char *path)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return path;
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) == 0 && path[rl] == '/') return path + rl + 1;
    return path;
}

/* Windows 路径取用户：C/Users/<name>/... 或 C:/Users/<name>/...；
 * 非用户路径返回 NULL（调用方写 unknown）。 */
static const char *fr_win_user_from_relpath(const char *rel, char *buf, size_t n)
{
    /* rel 形如 "C/Users/athorne/..."（假根已剥离）或 "C:/Users/..."。 */
    const char *p = fr_win_skip_drive(rel);
    if (strncmp(p, "Users/", 6) != 0) return NULL;
    p += 6;
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : strlen(p);
    if (len == 0 || len >= n) return NULL;
    memcpy(buf, p, len);
    buf[len] = '\0';
    return buf;
}

/* Windows 可疑命令标记（与 src/vendor/windows/checks.c 的
 * content_suspicious_win 同源的只读判定，不复用其 fix）： */
static int fr_win_suspicious_cmd(const char *s)
{
    if (!s) return 0;
    char *low = xstrdup(s);
    for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
    int hit = strstr(low, "nc ") != NULL || strstr(low, "ncat") != NULL ||
              strstr(low, "netcat") != NULL || strstr(low, "curl") != NULL ||
              strstr(low, "wget") != NULL || strstr(low, "powershell") != NULL ||
              strstr(low, "-enc") != NULL || strstr(low, "base64") != NULL ||
              strstr(low, "bitsadmin") != NULL || strstr(low, "certutil") != NULL ||
              strstr(low, "reg add") != NULL || strstr(low, "schtasks") != NULL ||
              strstr(low, "\\temp\\") != NULL || strstr(low, "\\tmp\\") != NULL ||
              strstr(low, "appdata") != NULL;
    free(low);
    return hit;
}

static char *fr_rooted(const char *path)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(path);
    if (path[0] != '/') return xstrdup(path);
    return str_fmt("%s%s", root, path);
}

/* time_t → "YYYY-MM-DD HH:MM:SS"（本地时区）；失败/0 写 unknown。 */
static void fr_fmt_time(time_t t, char *buf, size_t n)
{
    if (t <= 0) { snprintf(buf, n, "unknown"); return; }
    struct tm tmv;
    if (!localtime_r(&t, &tmv)) { snprintf(buf, n, "unknown"); return; }
    if (strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tmv) == 0)
        snprintf(buf, n, "unknown");
}

/* uid → 用户名；查不到写数字 uid；uid 为 (uid_t)-1 写 unknown。
 * Windows：无 getpwuid/pwd.h（MinGW 不提供），直接写数字 uid。 */
static void fr_owner(uid_t uid, char *buf, size_t n)
{
    if (uid == (uid_t)-1) { snprintf(buf, n, "unknown"); return; }
#ifndef _WIN32
    struct passwd *pw = getpwuid(uid);
    if (pw && pw->pw_name) snprintf(buf, n, "%s", pw->pw_name);
    else snprintf(buf, n, "%u", (unsigned)uid);
#else
    snprintf(buf, n, "%u", (unsigned)uid);
#endif
}

/* "YYYY-MM-DD[ HH:MM:SS]" → time_t；失败返回 (time_t)-1。 */
static time_t fr_parse_time(const char *s)
{
    if (!s || !*s) return (time_t)-1;
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_isdst = -1;
    char *end = strptime(s, "%Y-%m-%d %H:%M:%S", &tmv);
    if (!end || *end != '\0') {
        memset(&tmv, 0, sizeof(tmv));
        tmv.tm_isdst = -1;
        end = strptime(s, "%Y-%m-%d", &tmv);
        if (!end || *end != '\0') return (time_t)-1;
    }
    return mktime(&tmv);
}

time_t forensics_parse_time(const char *s)
{
    return fr_parse_time(s);
}

/* 系统安装时间（只读代理值；缺失返回 (time_t)-1，不猜测）。
 * Linux：/etc/machine-id 的 mtime（安装时创建）；缺失时取
 * /var/log/installer 目录 mtime。Windows：假根下读
 * C/Windows/install-date.txt（epoch 秒）；真实 Windows 下
 * reg query CurrentVersion /v InstallDate（REG_DWORD 十六进制）。 */
time_t forensics_install_time(void)
{
    if (forensics_windows_available()) {
        char *p = fr_win_path("C:/Windows/install-date.txt");
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0 && buf) {
            char *t = trim(buf);
            char *end = NULL;
            long v = strtol(t, &end, 10);
            /* end 指向 buf 内部：须在 free(buf) 之前判定，否则悬空
             *（glibc free 会覆写该处字节，*end 读到堆元数据而误判）。 */
            int ok = (end && *end == '\0' && v > 0);
            free(buf);
            free(p);
            if (ok) return (time_t)v;
            return (time_t)-1;
        }
        free(buf);
        free(p);
        if (eng_probe()->os == OS_WINDOWS) {
            const char *av[] = { "reg.exe", "query",
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                "/v", "InstallDate", NULL };
            EngResult r = eng_shell_argv(av);
            time_t out = (time_t)-1;
            if (r.rc == 0 && r.out) {
                const char *hx = strstr(r.out, "0x");
                if (hx) {
                    char *end = NULL;
                    long v = strtol(hx + 2, &end, 16);
                    if (v > 0) out = (time_t)v;
                }
            }
            eng_result_free(&r);
            return out;
        }
        return (time_t)-1;
    }
    struct stat st;
    char *p = fr_rooted("/etc/machine-id");
    if (stat(p, &st) == 0 && st.st_mtime > 0) { free(p); return st.st_mtime; }
    free(p);
    p = fr_rooted("/var/log/installer");
    if (stat(p, &st) == 0 && st.st_mtime > 0) { free(p); return st.st_mtime; }
    free(p);
    return (time_t)-1;
}

/* JSON 字符串转义后追加进 sbuf（不含外层引号）。
 * deep6 N4：与 report.c json_escape 同策——合法 UTF-8 多字节序列原样
 * 保留，非法序列逐字节替换为 U+FFFD（\ufffd），输出恒为合法 UTF-8。 */
static void fr_json_escape(struct sbuf *sb, const char *s)
{
    if (!s) s = "";
    size_t n = strlen(s);
    const unsigned char *p = (const unsigned char *)s;
    for (size_t i = 0; i < n;) {
        unsigned char c = p[i];
        switch (c) {
        case '"': sb_add(sb, "\\\""); i++; break;
        case '\\': sb_add(sb, "\\\\"); i++; break;
        case '\n': sb_add(sb, "\\n"); i++; break;
        case '\r': sb_add(sb, "\\r"); i++; break;
        case '\t': sb_add(sb, "\\t"); i++; break;
        default:
            if (c < 0x20) { sb_addf(sb, "\\u%04x", c); i++; }
            else if (c < 0x80) { sb_addn(sb, (const char *)p + i, 1); i++; }
            else {
                size_t len = utf8_valid_seq_len(p + i, n - i);
                if (len > 0) { sb_addn(sb, (const char *)p + i, len); i += len; }
                else { sb_add(sb, "\\ufffd"); i++; }
            }
            break;
        }
    }
}

/* ---- 机读条目表（report 模式） ---- */

struct fr_entry {
    char *section;
    char *time_s;
    char *user;
    char *path;
    char *detail;
    double confidence; /* -1=不适用 */
};

static struct fr_entry *g_entries = NULL;
static int g_n_entries = 0, g_cap_entries = 0;
static int g_collect = 0;

void forensics_collect_enable(int on)
{
    g_collect = on ? 1 : 0;
}

/* 报告条目统一脱敏（审查 P1）：detail/path 可能含口令、token、URL 参数
 *（如 search 的未脱敏 snippet、startup 的自启行、browser 的带参 URL、
 * decode 的解码内容）。旧实现只在 search 的终端打印处脱敏，fr_add 存
 * 的原始值原样进了 JSON/NDJSON 报告文件。在此单点脱敏，后续调用方
 * 默认安全；终端打印处各自已脱敏的不重复处理。 */
static void fr_add(const char *section, const char *time_s, const char *user,
                   const char *path, const char *detail, double confidence)
{
    if (!g_collect) return;
    if (g_n_entries >= FR_MAX_ENTRIES) return;
    if (g_n_entries == g_cap_entries) {
        int ncap = g_cap_entries ? g_cap_entries * 2 : 64;
        g_entries = xrealloc(g_entries, (size_t)ncap * sizeof(*g_entries));
        g_cap_entries = ncap;
    }
    struct fr_entry *e = &g_entries[g_n_entries++];
    e->section = xstrdup(section ? section : "unknown");
    e->time_s = xstrdup(time_s ? time_s : "unknown");
    e->user = xstrdup(user ? user : "unknown");
    /* D4-P2-29：URL 查询串整体脱敏（mask_secrets 只认已知键名，未知
     * 参数名会漏网）；再走 mask_secrets 补已知键形态。 */
    char *uq_path = mask_url_query(path ? path : "unknown");
    char *uq_detail = mask_url_query(detail ? detail : "");
    e->path = mask_secrets(uq_path ? uq_path : "unknown");
    e->detail = mask_secrets(uq_detail ? uq_detail : "");
    free(uq_path);
    free(uq_detail);
    e->confidence = confidence;
}

/* D4-P2-29：浏览器/日志打印点统一脱敏——先整体遮 URL 查询串，再走
 * mask_secrets（已知键名/口令形态）。返回 malloc'd 串，调用方 free；
 * NULL 输入返回 NULL。 */
static char *fr_mask_print(const char *s)
{
    if (!s) return NULL;
    char *uq = mask_url_query(s);
    char *m = mask_secrets(uq ? uq : s);
    free(uq);
    return m;
}

static void fr_entry_json(struct sbuf *sb, const struct fr_entry *e)
{
    sb_add(sb, "{\"section\":\"");
    fr_json_escape(sb, e->section);
    sb_add(sb, "\",\"time\":\"");
    fr_json_escape(sb, e->time_s);
    sb_add(sb, "\",\"user\":\"");
    fr_json_escape(sb, e->user);
    sb_add(sb, "\",\"path\":\"");
    fr_json_escape(sb, e->path);
    sb_add(sb, "\",\"detail\":\"");
    fr_json_escape(sb, e->detail);
    sb_add(sb, "\",\"confidence\":");
    if (e->confidence < 0) sb_add(sb, "null");
    else sb_addf(sb, "%.3f", e->confidence);
    sb_add(sb, "}");
}

int forensics_collect_count(void) { return g_n_entries; }

char *forensics_collect_json(void)
{
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, "[");
    for (int i = 0; i < g_n_entries; i++) {
        if (i) sb_add(&sb, ",");
        fr_entry_json(&sb, &g_entries[i]);
    }
    sb_add(&sb, "]");
    return sb.buf;
}

char *forensics_collect_ndjson(void)
{
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < g_n_entries; i++) {
        fr_entry_json(&sb, &g_entries[i]);
        sb_add(&sb, "\n");
    }
    return sb.buf;
}

static void fr_entries_clear(void)
{
    for (int i = 0; i < g_n_entries; i++) {
        free(g_entries[i].section);
        free(g_entries[i].time_s);
        free(g_entries[i].user);
        free(g_entries[i].path);
        free(g_entries[i].detail);
    }
    free(g_entries);
    g_entries = NULL;
    g_n_entries = 0;
    g_cap_entries = 0;
}

void forensics_collect_reset(void)
{
    fr_entries_clear();
}

int forensics_collect_snapshot(struct forensic_entry **out)
{
    if (!out) return 0;
    *out = NULL;
    if (g_n_entries == 0) return 0;
    struct forensic_entry *v =
        xmalloc((size_t)g_n_entries * sizeof(*v));
    for (int i = 0; i < g_n_entries; i++) {
        v[i].section = xstrdup(g_entries[i].section);
        v[i].time_s = xstrdup(g_entries[i].time_s);
        v[i].user = xstrdup(g_entries[i].user);
        v[i].path = xstrdup(g_entries[i].path);
        v[i].detail = xstrdup(g_entries[i].detail);
        v[i].confidence = g_entries[i].confidence;
    }
    *out = v;
    return g_n_entries;
}

void forensics_collect_snapshot_free(struct forensic_entry *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].section);
        free(v[i].time_s);
        free(v[i].user);
        free(v[i].path);
        free(v[i].detail);
    }
    free(v);
}

/* ---- 全局时间预算（P2-5；语义见 forensics.h） ---- */

#define FR_BUDGET_CHECK_EVERY 64
/* deadline 相对“现在”的最大偏移：100 年（钳住极大预算值防溢出）。 */
#define FR_BUDGET_MAX_OFFSET_MS (100LL * 365 * 86400 * 1000)

static long long fr_budget_deadline_ms = 0; /* 单调毫秒 deadline */
static long fr_budget_ms = 0;               /* 本次生效预算毫秒；<=0 不限 */
static int fr_budget_active = 0;
static int fr_budget_exceeded = 0;

/* 单调毫秒（Linux CLOCK_MONOTONIC / Windows GetTickCount64；
 * 与 src/engine/posix.c、src/engine/windows.c 的超时口径一致）。 */
static long long fr_monotonic_ms(void)
{
#ifndef _WIN32
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#else
    return (long long)GetTickCount64();
#endif
}

/* env 秒数 → 毫秒：返回 1=解析成功（*ms_out<0 表示不限），0=无效（走默认）。 */
static int fr_parse_budget_env(const char *s, long *ms_out)
{
    if (!s || !*s) return 0;
    char *end = NULL;
    double sec = strtod(s, &end);
    if (end == s) return 0;
    while (*end == ' ' || *end == '\t' || *end == '\n') end++;
    if (*end != '\0') return 0;
    if (sec != sec) return 0; /* NaN：无效，走默认 */
    if (sec <= 0.0) { *ms_out = -1; return 1; } /* 0 或负数 = 不限 */
    /* +inf 与极大值钳到 long 安全范围；deadline 另钳到 +100 年。 */
    double ms = sec * 1000.0;
    if (ms >= (double)(LONG_MAX / 2)) *ms_out = LONG_MAX / 2;
    else *ms_out = (long)(ms + 0.5);
    return 1;
}

long forensics_effective_budget_ms(const struct forensics_opts *o)
{
    if (o && o->time_budget_ms > 0) return o->time_budget_ms;
    if (o && o->time_budget_ms < 0) return -1;
    long env_ms = 0;
    if (fr_parse_budget_env(getenv(FORENSICS_TIME_BUDGET_ENV), &env_ms))
        return env_ms;
    return FORENSICS_TIME_BUDGET_DEFAULT_MS;
}

void forensics_budget_start(const struct forensics_opts *o)
{
    if (fr_budget_active) return; /* 已在本次调用内启用：保持原 deadline */
    long ms = forensics_effective_budget_ms(o);
    fr_budget_ms = ms;
    fr_budget_exceeded = 0;
    if (ms <= 0) { fr_budget_active = 0; return; }
    long long off = (long long)ms;
    if (off > FR_BUDGET_MAX_OFFSET_MS) off = FR_BUDGET_MAX_OFFSET_MS;
    fr_budget_deadline_ms = fr_monotonic_ms() + off;
    fr_budget_active = 1;
}

void forensics_budget_finish(void)
{
    fr_budget_active = 0;
    fr_budget_exceeded = 0;
    fr_budget_ms = 0;
    fr_budget_deadline_ms = 0;
}

int forensics_budget_expired(void)
{
    if (!fr_budget_active || fr_budget_exceeded) return fr_budget_exceeded;
    if (fr_monotonic_ms() >= fr_budget_deadline_ms) {
        fr_budget_exceeded = 1;
        return 1;
    }
    return 0;
}

int forensics_budget_exceeded_flag(void) { return fr_budget_exceeded; }

double forensics_budget_seconds(void)
{
    if (!fr_budget_active || fr_budget_ms <= 0) return -1.0;
    return (double)fr_budget_ms / 1000.0;
}

/* 预算触发时向 out 打印一行明确提示（非错误口径：已产出部分结果）。
 * 未触发时什么都不打印。 */
static void fr_budget_note(FILE *out)
{
    if (!forensics_budget_exceeded_flag()) return;
    double sec = forensics_budget_seconds();
    if (sec < 0)
        fprintf_term(out, "forensics：时间预算耗尽，已停止遍历，已产出部分结果\n");
    else
        fprintf_term(out,
            "forensics：时间预算耗尽，已停止遍历，已产出部分结果"
            "（预算 %.3g 秒；本次输出不完整，需人工复核，或用 --time-budget 调大预算后重跑）\n",
            sec);
}

/* ---- 通用目录 walk（不跟随符号链接目录；跳过伪文件系统） ---- */

typedef int (*fr_walk_cb)(const char *path, const struct stat *st, void *ctx);

static int fr_skip_dirname(const char *name)
{
    return strcmp(name, "proc") == 0 || strcmp(name, "sys") == 0 ||
           strcmp(name, "dev") == 0 || strcmp(name, "run") == 0;
}

/* A8（deep8）+ P1-4（deep9）：walk 完整性计数。opendir 失败 / 深度
 * 上限 / 文件数上限全部记数；每个 walk 子命令（timeline / timeline
 * --cluster / find-media / search）入口复位、汇总处经
 * fr_walk_partial_note 报告，report/antiforensics/chains/guesser 经
 * 这些子命令同样受益。旧代码只有 search 复位+报告，其余子命令静默
 * 吞掉不可读子树/深度截断且跨小节污染计数。 */
static long fr_walk_unreadable_dirs; /* opendir 失败的子目录数 */
static long fr_walk_depth_limited;   /* 因深度上限未下钻的子目录数 */
static long fr_walk_file_limited;    /* 是否命中文件数上限（0/1） */

static void fr_walk_stats_reset(void)
{
    fr_walk_unreadable_dirs = 0;
    fr_walk_depth_limited = 0;
    fr_walk_file_limited = 0;
}

/* P1-4：walk 完整性汇总（共用）。有截断/不可读时打印一行
 * “<label>：部分结果（未完整遍历）：…，结果不完整”并返回 1；
 * 完整遍历返回 0 不打印。label 如 "timeline"/"find-media"/"search"。 */
static int fr_walk_partial_note(FILE *out, const char *label)
{
    if (fr_walk_unreadable_dirs <= 0 && fr_walk_depth_limited <= 0 &&
        !fr_walk_file_limited)
        return 0;
    fprintf_term(out, "%s：部分结果（未完整遍历）：", label);
    int first = 1;
    if (fr_walk_unreadable_dirs > 0) {
        fprintf_term(out, "%s不可读目录 %ld 个", first ? "" : "；",
                     fr_walk_unreadable_dirs);
        first = 0;
    }
    if (fr_walk_depth_limited > 0) {
        fprintf_term(out, "%s因深度上限跳过 %ld 个子目录", first ? "" : "；",
                     fr_walk_depth_limited);
        first = 0;
    }
    if (fr_walk_file_limited) {
        fprintf_term(out, "%s已达文件数上限 %d 个", first ? "" : "；",
                     FR_MAX_FILES);
        first = 0;
    }
    fprintf_term(out, "，结果不完整\n");
    return 1;
}

/* 回调返回 0 = 请求停止整个 walk（匹配/显示上限已达）。旧实现只 break
 * 当前目录的 readdir 循环、父目录继续遍历：同一目录内剩余条目被截断，
 * 其他目录却继续被扫描（白白读文件、files_scanned 虚增），上下不一致
 *（审查 P1）。现把停止信号逐层向上传播，整棵 walk 一次停干净。 */
static int fr_walk_rec(const char *dir, int depth, fr_walk_cb cb, void *ctx,
                       int *count)
{
    if (depth > FR_MAX_DEPTH) { fr_walk_depth_limited++; return 0; }
    if (*count >= FR_MAX_FILES) { fr_walk_file_limited = 1; return 0; }
    if (forensics_budget_expired()) return 1;
    DIR *d = opendir(dir);
    if (!d) { fr_walk_unreadable_dirs++; return 0; }
    struct dirent *de;
    int stopped = 0;
    while ((de = readdir(d)) != NULL) {
        if (*count >= FR_MAX_FILES) { fr_walk_file_limited = 1; break; }
        /* P2-5：每 64 个目录项检查一次全局时间预算，超时即干净停止
         *（返回 1，停止信号逐层上传，与回调请求停止同一口径）。 */
        if ((*count & (FR_BUDGET_CHECK_EVERY - 1)) == 0 &&
            forensics_budget_expired()) { stopped = 1; break; }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        /* dir 已以 '/' 结尾时（如根 "/"）不再补斜杠，避免 "//home" 式路径。 */
        size_t dlen = strlen(dir);
        char *child = (dlen > 0 && dir[dlen - 1] == '/')
                          ? str_fmt("%s%s", dir, de->d_name)
                          : str_fmt("%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(child, &st) != 0) { free(child); continue; }
        (*count)++;
        int go_on = cb(child, &st, ctx);
        if (!go_on) { free(child); stopped = 1; break; }
        if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
            /* 根下第一层跳过伪文件系统（只对绝对根路径的直接子目录生效，
             * 假根沙箱里同名目录同样跳过——沙箱不应含 proc/sys 夹具）。 */
            if (!(depth == 0 && fr_skip_dirname(de->d_name))) {
                if (fr_walk_rec(child, depth + 1, cb, ctx, count)) {
                    free(child);
                    stopped = 1;
                    break;
                }
            }
        }
        free(child);
    }
    closedir(d);
    return stopped;
}

/* walk 一个或多个根；roots 为 NULL/空时走 rooted("/")。 */
static void fr_walk_abs_roots(char **roots, int nroots, fr_walk_cb cb, void *ctx)
{
    int count = 0;
    for (int i = 0; i < nroots; i++) {
        struct stat st;
        int stopped = 0;
        if (lstat(roots[i], &st) == 0 && S_ISDIR(st.st_mode))
            stopped = fr_walk_rec(roots[i], 0, cb, ctx, &count);
        else if (lstat(roots[i], &st) == 0)
            stopped = !cb(roots[i], &st, ctx);
        /* 审查 P1-12：停止信号跨根上传，任一根要求停止即不再扫下一根
         *（单文件根亦然）。fr_walk_roots 经此函数同样跨根停止。 */
        if (stopped || count >= FR_MAX_FILES) break;
    }
}

static void fr_walk_roots(char **roots, int nroots, fr_walk_cb cb, void *ctx)
{
    int count = 0;
    if (!roots || nroots == 0) {
        char *r = fr_rooted("/");
        fr_walk_rec(r, 0, cb, ctx, &count);
        free(r);
        return;
    }
    /* fr_rooted 返回 malloc'd 串：先映射再走绝对路径 walk。 */
    char **mapped = xmalloc((size_t)nroots * sizeof(char *));
    for (int i = 0; i < nroots; i++) mapped[i] = fr_rooted(roots[i]);
    fr_walk_abs_roots(mapped, nroots, cb, ctx);
    for (int i = 0; i < nroots; i++) free(mapped[i]);
    free(mapped);
}

/* 路径是否含隐藏成分（"." 开头的路径段，不含 "." / ".." 本身）。 */
static int fr_is_hidden_path(const char *path)
{
    const char *p = path;
    while (*p) {
        if (*p == '/' && p[1] == '.' && p[2] != '\0' && p[2] != '/')
            return 1;
        p++;
    }
    return 0;
}

/* ---- decode 纯函数 ---- */

static int fr_b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

char *forensics_b64_decode(const char *s, size_t *out_len)
{
    if (!s) return NULL;
    /* 去空白后长度补齐到 4 的倍数 */
    size_t n = 0;
    for (const char *p = s; *p; p++)
        if (!isspace((unsigned char)*p)) n++;
    if (n == 0) return NULL;
    size_t padded = (n + 3u) & ~3u;
    char *clean = xmalloc(padded + 1);
    size_t j = 0;
    for (const char *p = s; *p; p++)
        if (!isspace((unsigned char)*p)) clean[j++] = *p;
    while (j < padded) clean[j++] = '=';
    clean[padded] = '\0';
    /* 校验字符集与 '=' 只出现在尾部（最多 2 个） */
    size_t body = padded;
    while (body > 0 && clean[body - 1] == '=') body--;
    if (padded - body > 2) { free(clean); return NULL; }
    for (size_t i = 0; i < body; i++)
        if (fr_b64_val((unsigned char)clean[i]) < 0) { free(clean); return NULL; }
    size_t cap = padded / 4 * 3 + 1;
    unsigned char *out = xmalloc(cap);
    size_t o = 0;
    for (size_t i = 0; i < padded; i += 4) {
        int v[4];
        for (int k = 0; k < 4; k++)
            v[k] = clean[i + k] == '=' ? 0 : fr_b64_val((unsigned char)clean[i + k]);
        out[o++] = (unsigned char)((v[0] << 2) | (v[1] >> 4));
        if (clean[i + 2] != '=') out[o++] = (unsigned char)(((v[1] & 0xf) << 4) | (v[2] >> 2));
        if (clean[i + 3] != '=') out[o++] = (unsigned char)(((v[2] & 0x3) << 6) | v[3]);
    }
    out[o] = '\0';
    free(clean);
    if (out_len) *out_len = o;
    return (char *)out;
}

char *forensics_rot13(const char *s)
{
    if (!s) return NULL;
    char *out = xstrdup(s);
    for (char *p = out; *p; p++) {
        if (*p >= 'a' && *p <= 'z') *p = (char)((*p - 'a' + 13) % 26 + 'a');
        else if (*p >= 'A' && *p <= 'Z') *p = (char)((*p - 'A' + 13) % 26 + 'A');
    }
    return out;
}

char *forensics_hex_decode(const char *s, size_t *out_len)
{
    if (!s) return NULL;
    size_t n = 0;
    for (const char *p = s; *p; p++) {
        if (isspace((unsigned char)*p)) continue;
        if (!isxdigit((unsigned char)*p)) return NULL;
        n++;
    }
    if (n == 0 || (n % 2) != 0) return NULL;
    unsigned char *out = xmalloc(n / 2 + 1);
    size_t o = 0;
    int hi = -1;
    for (const char *p = s; *p; p++) {
        if (isspace((unsigned char)*p)) continue;
        int v;
        if (*p >= '0' && *p <= '9') v = *p - '0';
        else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
        else v = *p - 'A' + 10;
        if (hi < 0) hi = v;
        else { out[o++] = (unsigned char)((hi << 4) | v); hi = -1; }
    }
    out[o] = '\0';
    if (out_len) *out_len = o;
    return (char *)out;
}

static int fr_hex_val(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

char *forensics_url_decode(const char *s)
{
    if (!s) return NULL;
    char *out = xstrdup(s);
    size_t o = 0;
    for (size_t i = 0; out[i]; ) {
        if (out[i] == '+') { out[o++] = ' '; i++; }
        else if (out[i] == '%' && fr_hex_val((unsigned char)out[i + 1]) >= 0 &&
                 fr_hex_val((unsigned char)out[i + 2]) >= 0) {
            out[o++] = (char)((fr_hex_val((unsigned char)out[i + 1]) << 4) |
                              fr_hex_val((unsigned char)out[i + 2]));
            i += 3;
        } else {
            out[o++] = out[i++];
        }
    }
    out[o] = '\0';
    return out;
}

char *forensics_html_decode(const char *s)
{
    if (!s) return NULL;
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; s[i]; ) {
        if (s[i] == '&') {
            const char *semi = strchr(s + i, ';');
            if (semi && (size_t)(semi - (s + i)) <= 10) {
                size_t elen = (size_t)(semi - (s + i)) - 1;
                char ent[12];
                if (elen < sizeof(ent)) {
                    memcpy(ent, s + i + 1, elen);
                    ent[elen] = '\0';
                    const char *rep = NULL;
                    char numbuf[8] = "";
                    if (strcmp(ent, "amp") == 0) rep = "&";
                    else if (strcmp(ent, "lt") == 0) rep = "<";
                    else if (strcmp(ent, "gt") == 0) rep = ">";
                    else if (strcmp(ent, "quot") == 0) rep = "\"";
                    else if (strcmp(ent, "apos") == 0) rep = "'";
                    else if (ent[0] == '#') {
                        long v = -1;
                        if (ent[1] == 'x' || ent[1] == 'X')
                            v = strtol(ent + 2, NULL, 16);
                        else
                            v = strtol(ent + 1, NULL, 10);
                        if (v >= 0 && v < 128 && v != 0) {
                            numbuf[0] = (char)v;
                            numbuf[1] = '\0';
                            rep = numbuf;
                        }
                    }
                    if (rep) {
                        sb_add(&sb, rep);
                        i = (size_t)(semi - s) + 1;
                        continue;
                    }
                }
            }
            sb_addn(&sb, "&", 1);
            i++;
        } else {
            sb_addn(&sb, s + i, 1);
            i++;
        }
    }
    return sb.buf;
}

/* ---- 解码链搜索（BFS） ---- */

/* 可读性评分（P1-9 修订）：可打印比例 + 常用词命中 + 英文字母频率。
 * 旧版只有 21 词字典且须命中 1 词才过 0.6（0.5 可打印 + 0.1/词），
 * CP19 真实答案 "Dracarys at Dawn" / "You are on your way" 命中为 0
 * 被拒。现口径：0.35*可打印 + 0.35*词典（命中 2 个常用词即满分，
 * 按词元精确匹配、不用子串，避免 "at" 在 dracarys 里误命中）+
 * 0.30*字母频率似然（英文频率对数似然归一化）。纯可打印乱码
 * （无常用词、频率偏离英文）约 0.35+0+0.06=0.41 < 0.6，不成候选；
 * 含 1 个常用词的真实短语约 0.35+0.175+0.18≈0.71，过线。 */
static double fr_readability(const char *s, size_t len)
{
    if (len == 0) return 0.0;
    size_t printable = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c >= 0x20 && c < 0x7f) || c == '\n' || c == '\t') printable++;
    }
    double p = (double)printable / (double)len;
    if (p < 0.9) return p * 0.5; /* 含大量不可打印字节：直接低分 */
    static const char *words[] = {
        "the","of","and","a","an","to","in","is","you","that","it","he","was",
        "for","on","are","as","with","his","they","i","at","be","this","have",
        "from","or","one","had","by","word","but","not","what","all","were",
        "we","when","your","can","said","there","use","each","which","she",
        "do","how","their","if","will","up","other","about","out","many",
        "then","them","these","so","some","her","would","make","like","him",
        "into","time","has","look","two","more","write","go","see","number",
        "no","way","could","people","my","than","first","water","been","call",
        "who","oil","its","now","find","long","down","day","did","get","come",
        "made","may","part","over","new","sound","take","only","little","work",
        "know","place","year","live","me","back","give","most","very","after",
        "thing","our","just","name","good","sentence","man","think","say",
        "great","where","help","through","much","before","line","right","too",
        "mean","old","any","same","tell","boy","follow","came","want","show",
        "also","around","form","three","small","set","put","end","does",
        "another","well","large","must","big","even","such","because","turn",
        "here","why","ask","went","men","read","need","land","different",
        "home","us","move","try","kind","hand","picture","again","change",
        "off","play","spell","air","away","animal","house","point","page",
        "letter","mother","answer","found","study","still","learn","should",
        "world","high","every","near","add","food","between","own","below",
        "country","plant","last","school","father","keep","tree","never",
        "start","city","earth","eye","light","thought","head","under","story",
        "saw","left","few","while","along","might","close","something","seem",
        "next","hard","open","example","begin","life","always","those","both",
        "paper","together","got","group","often","run","hello","password",
        "flag","cyberpatriot","secret","admin","root","user","forensic",
        "question","linux","windows","system","file","hidden","cyber",
        "patriot","ctf","dawn","congratulations","correct","welcome","please",
        "enter","key","code","access","granted","denied","server","network",
        "security","computer","data","information","message","hidden","found",
        NULL
    };
    /* 词元化（字母序列，小写）+ 字母频率统计 */
    /* 英文字母频率的自然对数（预计算，避免引入 -lm 依赖） */
    static const double logfreq[26] = {-2.5047,-4.2064,-3.5827,-3.1583,-2.0636,-3.8032,-3.9021,-2.7985,-2.6636,-6.5023,-4.8665,-3.2114,-3.7255,-2.6956,-2.5889,-3.9477,-6.9078,-2.8151,-2.7599,-2.4013,-3.5899,-4.6254,-3.7465,-6.5023,-3.9271,-7.2644};
    int hits = 0, letters = 0, spaces = 0;
    double loglik = 0.0;
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (!isalpha(c)) { if (c == ' ') spaces++; i++; continue; }
        char tok[32];
        size_t tl = 0;
        while (i < len && isalpha((unsigned char)s[i])) {
            unsigned char lc = (unsigned char)tolower((unsigned char)s[i]);
            letters++;
            loglik += logfreq[lc - 'a'];
            if (tl < sizeof(tok) - 1) tok[tl++] = (char)lc;
            i++;
        }
        tok[tl] = '\0';
        for (int w = 0; words[w]; w++)
            if (strcmp(tok, words[w]) == 0) { hits++; break; }
    }
    double d = hits >= 2 ? 1.0 : (double)hits / 2.0;
    double f = 0.0;
    if (letters > 0) {
        /* 英文平均对数似然约 -2.85/字母，均匀乱码约 -3.3 以下；
         * 线性映射 [-3.4,-2.7] -> [0,1] 并钳制。 */
        double avg = loglik / (double)letters;
        f = (avg + 3.4) / 0.7;
        if (f < 0.0) f = 0.0;
        if (f > 1.0) f = 1.0;
    }
    /* 标点占比过高（如 !!!not-encoded!!! 反转出的 !!!dedocne-ton!!!）
     * 不是英文短语形态：按字母+空格占比折减，防单个词元命中误报。 */
    double alpha_ratio = len ? (double)(letters + spaces) / (double)len : 0.0;
    return (0.35 * p + 0.35 * d + 0.30 * f) * alpha_ratio;
}

struct fr_state {
    char *text;
    char *chain; /* 如 "base64->rot13"；输入本身为 "(input)" */
    double conf;
};

static int fr_state_seen(struct fr_state *states, int n, const char *text)
{
    for (int i = 0; i < n; i++)
        if (strcmp(states[i].text, text) == 0) return 1;
    return 0;
}

static int fr_cmp_state(const void *a, const void *b)
{
    const struct fr_state *sa = a, *sb = b;
    if (sb->conf != sa->conf) return sb->conf > sa->conf ? 1 : -1;
    return (int)strlen(sa->chain) - (int)strlen(sb->chain);
}

/* 对 s 应用一种变换；name 为变换名。不可用返回 NULL。 */
static char *fr_apply(const char *name, const char *s)
{
    if (strcmp(name, "rot13") == 0) return forensics_rot13(s);
    if (strcmp(name, "base64") == 0) return forensics_b64_decode(s, NULL);
    if (strcmp(name, "hex") == 0) return forensics_hex_decode(s, NULL);
    if (strcmp(name, "url") == 0) {
        if (!strchr(s, '%') && !strchr(s, '+')) return NULL;
        return forensics_url_decode(s);
    }
    if (strcmp(name, "html") == 0) {
        if (!strchr(s, '&')) return NULL;
        return forensics_html_decode(s);
    }
    if (strcmp(name, "reverse") == 0) {
        /* P1-9：CP19 Win11 Q3 需 ROT13 后再 reverse。字节级反转
         * （答案为 ASCII 短语）；回文/单字不产生新状态，返回 NULL。 */
        size_t n = strlen(s);
        if (n < 2) return NULL;
        char *r = xmalloc(n + 1);
        for (size_t i = 0; i < n; i++) r[i] = s[n - 1 - i];
        r[n] = '\0';
        if (strcmp(r, s) == 0) { free(r); return NULL; }
        return r;
    }
    return NULL;
}

int forensics_decode_best(const char *input, char **plain_out, char **chain_out,
                          double *conf_out)
{
    if (plain_out) *plain_out = NULL;
    if (chain_out) *chain_out = NULL;
    if (conf_out) *conf_out = 0.0;
    if (!input) return -1;
    if (strlen(input) > FR_DECODE_MAX_INPUT) return -1;

    static const char *kinds[] = { "base64", "rot13", "hex", "url", "html", "reverse", NULL };
    struct fr_state *states = NULL;
    int n = 0, cap = 0;
    int *depths = NULL;
    struct fr_state *cands = NULL;
    int ncand = 0, capcand = 0;

    /* 种子：输入本身 */
    states = xmalloc(sizeof(*states));
    depths = xmalloc(sizeof(int));
    cap = 1;
    states[0].text = xstrdup(input);
    states[0].chain = xstrdup("(input)");
    states[0].conf = fr_readability(input, strlen(input));
    depths[0] = 0;
    n = 1;
    if (states[0].conf >= 0.6) {
        cands = xmalloc(sizeof(*cands));
        capcand = 1;
        cands[0].text = xstrdup(input);
        cands[0].chain = xstrdup("(input)");
        cands[0].conf = states[0].conf;
        ncand = 1;
    }

    for (int qi = 0; qi < n; qi++) {
        if (depths[qi] >= FR_DECODE_MAX_DEPTH) continue;
        for (int k = 0; kinds[k]; k++) {
            char *next = fr_apply(kinds[k], states[qi].text);
            if (!next) continue;
            if (strlen(next) == 0 || strlen(next) > FR_DECODE_MAX_INPUT) {
                free(next);
                continue;
            }
            if (fr_state_seen(states, n, next)) { free(next); continue; }
            if (n == cap) {
                cap *= 2;
                states = xrealloc(states, (size_t)cap * sizeof(*states));
                depths = xrealloc(depths, (size_t)cap * sizeof(int));
            }
            states[n].text = next;
            states[n].chain = str_fmt("%s%s%s",
                strcmp(states[qi].chain, "(input)") == 0 ? "" : states[qi].chain,
                strcmp(states[qi].chain, "(input)") == 0 ? "" : "->",
                kinds[k]);
            states[n].conf = fr_readability(next, strlen(next));
            depths[n] = depths[qi] + 1;
            if (states[n].conf >= 0.6) {
                if (ncand == capcand) {
                    capcand = capcand ? capcand * 2 : 8;
                    cands = xrealloc(cands, (size_t)capcand * sizeof(*cands));
                }
                cands[ncand].text = xstrdup(next);
                cands[ncand].chain = xstrdup(states[n].chain);
                cands[ncand].conf = states[n].conf;
                ncand++;
            }
            n++;
            if (n >= 2000) break;
        }
        if (n >= 2000) break;
    }

    int found = 0;
    if (ncand > 0) {
        qsort(cands, (size_t)ncand, sizeof(*cands), fr_cmp_state);
        if (plain_out) *plain_out = xstrdup(cands[0].text);
        if (chain_out) *chain_out = xstrdup(cands[0].chain);
        if (conf_out) *conf_out = cands[0].conf;
        found = 1;
    }
    for (int i = 0; i < n; i++) { free(states[i].text); free(states[i].chain); }
    free(states);
    free(depths);
    for (int i = 0; i < ncand; i++) { free(cands[i].text); free(cands[i].chain); }
    free(cands);
    return found;
}

/* ---- ctime/mtime 聚类找埋点（M4-B2，纯函数，可单测） ---- */

struct fr_bucket {
    long idx;
    int n_mtime;
    double score;
};

static int fr_cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
}

static int fr_cmp_window_score(const void *a, const void *b)
{
    const struct forensics_cluster_window *x = a, *y = b;
    if (y->score != x->score) return y->score > x->score ? 1 : -1;
    if (x->start != y->start) return x->start < y->start ? -1 : 1;
    return 0;
}

int forensics_cluster_find(const struct forensics_time_point *pts, int n,
                           long window_sec, int min_files,
                           struct forensics_cluster_window *out, int cap)
{
    if (!pts || n <= 0 || !out || cap <= 0) return 0;
    if (window_sec <= 0) window_sec = FORENSICS_CLUSTER_WINDOW_SEC;
    if (min_files <= 0) min_files = FORENSICS_CLUSTER_MIN_FILES;

    /* 以 mtime 分桶（mtime 是可设时间戳的判别信号，夹具与生产均可用）；
     * ctime 只在与 mtime 落在同一窗时加权佐证（ctime 难伪造，权重高于
     * mtime；ctime 退化为同一时刻时不单独成峰、不抬高中位数）。 */
    struct fr_bucket *buckets = NULL;
    int nb = 0, bcap = 0;
    for (int i = 0; i < n; i++) {
        if (pts[i].mtime <= 0) continue;
        long idx = (long)(pts[i].mtime / window_sec);
        int found = -1;
        for (int b = 0; b < nb; b++)
            if (buckets[b].idx == idx) { found = b; break; }
        if (found < 0) {
            if (nb == bcap) {
                bcap = bcap ? bcap * 2 : 16;
                buckets = xrealloc(buckets, (size_t)bcap * sizeof(*buckets));
            }
            found = nb++;
            buckets[found].idx = idx;
            buckets[found].n_mtime = 0;
            buckets[found].score = 0.0;
        }
        buckets[found].score += FORENSICS_CLUSTER_MTIME_WEIGHT;
        buckets[found].n_mtime++;
        if (pts[i].ctime >= idx * window_sec &&
            pts[i].ctime < (idx + 1) * window_sec)
            buckets[found].score += FORENSICS_CLUSTER_CTIME_WEIGHT;
    }
    if (nb == 0) { free(buckets); return 0; }

    struct forensics_cluster_window *cands =
        xmalloc((size_t)nb * sizeof(*cands));
    int nc = 0;
    for (int b = 0; b < nb; b++) {
        if (buckets[b].n_mtime < min_files) continue;
        /* 其余 mtime 桶加权分的下中位数（无其余桶时为 0）。下中位数使
         * “两个相当的峰 + 少量背景桶”仍能各自成峰（见自测锁定）。 */
        double *others = NULL;
        int no = 0;
        if (nb > 1) {
            others = xmalloc((size_t)(nb - 1) * sizeof(double));
            for (int k = 0; k < nb; k++)
                if (k != b) others[no++] = buckets[k].score;
            qsort(others, (size_t)no, sizeof(double), fr_cmp_double);
        }
        double median = no > 0 ? others[(no - 1) / 2] : 0.0;
        free(others);
        if (buckets[b].score < 2.0 * median) continue;
        /* 窗内去重文件数：ctime 或 mtime 落窗即计 1 次。 */
        time_t ws = (time_t)(buckets[b].idx * window_sec);
        time_t we = ws + (time_t)window_sec;
        int nf = 0;
        for (int i = 0; i < n; i++)
            if ((pts[i].ctime >= ws && pts[i].ctime < we) ||
                (pts[i].mtime >= ws && pts[i].mtime < we))
                nf++;
        cands[nc].start = ws;
        cands[nc].end = we;
        cands[nc].n_files = nf;
        cands[nc].n_mtime = buckets[b].n_mtime;
        cands[nc].score = buckets[b].score;
        cands[nc].excluded = 0;
        cands[nc].reason[0] = '\0';
        nc++;
    }
    free(buckets);
    if (nc > 0) qsort(cands, (size_t)nc, sizeof(*cands), fr_cmp_window_score);
    int ret = nc < cap ? nc : cap;
    for (int i = 0; i < ret; i++) out[i] = cands[i];
    free(cands);
    return ret;
}

/* ---- M5 deep 纯函数（D1/D2/D3；定义见 forensics.h） ---- */

/* 小写拷贝（调用方释放）；NULL → 空串。 */
static char *fr_lower_dup(const char *s)
{
    char *low = xstrdup(s ? s : "");
    for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
    return low;
}

int forensics_name_distance(const char *a, const char *b)
{
    if (!a) a = "";
    if (!b) b = "";
    size_t la = strlen(a), lb = strlen(b);
    if (la == 0) return (int)lb;
    if (lb == 0) return (int)la;
    int *prev = xmalloc((lb + 1) * sizeof(int));
    int *cur = xmalloc((lb + 1) * sizeof(int));
    for (size_t j = 0; j <= lb; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= la; i++) {
        cur[0] = (int)i;
        int ca = tolower((unsigned char)a[i - 1]);
        for (size_t j = 1; j <= lb; j++) {
            int cb = tolower((unsigned char)b[j - 1]);
            int cost = (ca == cb) ? 0 : 1;
            int del = prev[j] + 1, ins = cur[j - 1] + 1, sub = prev[j - 1] + cost;
            int m = del < ins ? del : ins;
            cur[j] = m < sub ? m : sub;
        }
        int *tmp = prev;
        prev = cur;
        cur = tmp;
    }
    int d = prev[lb];
    free(prev);
    free(cur);
    return d;
}

int forensics_wmi_triple_complete(const char *filter, const char *consumer,
                                  const char *binding)
{
    return filter && *filter && consumer && *consumer && binding && *binding;
}

/* fileless 判定：解释器 token + 载荷 token 必须同时出现。
 * 解释器 token 用子串匹配（powershell/pwsh/mshta/wscript/cscript/
 * rundll32/bitsadmin/certutil/regsvr32/bash/python/perl/ruby/独立 sh）；
 * "sh" 单独作子串会到处命中，故只认 " sh "、行首 "sh "、"/sh "、
 * "sh -c" 等边界形态。 */
static int fr_is_interpreter(const char *low)
{
    if (strstr(low, "powershell") || strstr(low, "pwsh")) return 1;
    if (strstr(low, "mshta")) return 2;
    if (strstr(low, "wscript") || strstr(low, "cscript")) return 3;
    if (strstr(low, "rundll32")) return 4;
    if (strstr(low, "bitsadmin")) return 5;
    if (strstr(low, "certutil")) return 6;
    if (strstr(low, "regsvr32")) return 7;
    if (strstr(low, "bash") || strstr(low, "python") || strstr(low, "perl") ||
        strstr(low, "ruby"))
        return 8;
    /* 独立 sh：行首 "sh "、" sh "、"/sh "、"sh -c"，以及管道/行尾的 sh
     *（"curl ... | sh" 是最常见的 cron 后门形态，行尾 sh 后无空格）。 */
    if (strncmp(low, "sh ", 3) == 0 || strncmp(low, "sh -", 4) == 0 ||
        strstr(low, " sh ") || strstr(low, "/sh ") || strstr(low, " sh -") ||
        strstr(low, "| sh") || strstr(low, "; sh") ||
        (strlen(low) >= 3 && strcmp(low + strlen(low) - 3, " sh") == 0))
        return 8;
    return 0;
}

int forensics_fileless_classify(const char *cmd, char *kind_out, size_t kind_n)
{
    if (kind_out && kind_n > 0) kind_out[0] = '\0';
    if (!cmd || !*cmd) return 0;
    char *low = fr_lower_dup(cmd);
    int interp = fr_is_interpreter(low);
    int hit = 0;
    const char *kind = "";
    if (interp == 1) {
        if (strstr(low, "-enc") || strstr(low, "frombase64string")) {
            hit = 1; kind = "powershell-encoded";
        } else if (strstr(low, "downloadstring") || strstr(low, "downloadfile") ||
                   strstr(low, "webclient") || strstr(low, "net.webclient")) {
            hit = 1; kind = "powershell-download";
        } else if (strstr(low, "iex") || strstr(low, "invoke-expression")) {
            hit = 1; kind = "powershell-remote";
        }
    } else if (interp == 2) {
        if (strstr(low, "http://") || strstr(low, "https://") ||
            strstr(low, "javascript:")) {
            hit = 1; kind = "mshta-remote";
        }
    } else if (interp == 3) {
        if (strstr(low, "http://") || strstr(low, "https://") ||
            strstr(low, "\\\\")) {
            hit = 1; kind = "wscript-remote";
        }
    } else if (interp == 4) {
        if (strstr(low, "javascript:") || strstr(low, "http://") ||
            strstr(low, "https://")) {
            hit = 1; kind = "rundll32-script";
        }
    } else if (interp == 5) {
        if (strstr(low, "/transfer") &&
            (strstr(low, "http://") || strstr(low, "https://"))) {
            hit = 1; kind = "bitsadmin-download";
        }
    } else if (interp == 6) {
        if ((strstr(low, "-urlcache") || strstr(low, "-f")) &&
            (strstr(low, "http://") || strstr(low, "https://"))) {
            hit = 1; kind = "certutil-download";
        }
    } else if (interp == 7) {
        if (strstr(low, "/i:http") || strstr(low, "scrobj.dll")) {
            hit = 1; kind = "regsvr32-script";
        }
    } else if (interp == 8) {
        if (strstr(low, "/dev/tcp/")) {
            hit = 1; kind = "shell-dev-tcp";
        } else if ((strstr(low, "curl") || strstr(low, "wget")) &&
                   strstr(low, "|")) {
            hit = 1; kind = "shell-pipe-download";
        } else if (strstr(low, "base64") && strstr(low, "|")) {
            hit = 1; kind = "shell-base64-pipe";
        }
    }
    free(low);
    if (hit && kind_out && kind_n > 0) snprintf(kind_out, kind_n, "%s", kind);
    return hit;
}

int forensics_record_gaps(const long *recs, int n,
                          struct forensics_record_gap *out, int cap)
{
    if (!recs || n <= 0 || !out || cap <= 0) return 0;
    int ng = 0;
    long prev = -1;
    for (int i = 0; i < n; i++) {
        long rec = recs[i];
        if (rec < 0) continue;
        if (prev >= 0 && rec > prev + 1) {
            if (ng < cap) {
                out[ng].start_record = prev + 1;
                out[ng].end_record = rec - 1;
                out[ng].missing = rec - prev - 1;
            }
            ng++;
        }
        if (rec > prev) prev = rec;
    }
    return ng;
}

int forensics_logclear_triple(int has_clear, int has_gap, int has_residual)
{
    return has_clear && has_gap && has_residual;
}

static int fr_cmp_batch(const void *a, const void *b)
{
    const struct forensics_batch_group *x = a, *y = b;
    if (y->n_files != x->n_files) return y->n_files - x->n_files;
    if (x->mtime != y->mtime) return x->mtime < y->mtime ? -1 : 1;
    return 0;
}

/* 按 mtime、再按 ctime 排序（批量时间戳分组用）。 */
static int fr_cmp_pts(const void *a, const void *b)
{
    const struct forensics_time_point *x = a, *y = b;
    if (x->mtime != y->mtime) return x->mtime < y->mtime ? -1 : 1;
    if (x->ctime != y->ctime) return x->ctime < y->ctime ? -1 : 1;
    return 0;
}

int forensics_batch_groups(const struct forensics_time_point *pts, int n,
                           struct forensics_batch_group *out, int cap)
{
    if (!pts || n <= 0 || !out || cap <= 0) return 0;
    /* 按 mtime 排序后按相同 mtime 分组；组内 ctime 去重计数。 */
    struct forensics_time_point *sorted =
        xmalloc((size_t)n * sizeof(*sorted));
    for (int i = 0; i < n; i++) sorted[i] = pts[i];
    qsort(sorted, (size_t)n, sizeof(*sorted), fr_cmp_pts);
    int ng = 0;
    int i = 0;
    while (i < n) {
        int j = i;
        while (j < n && sorted[j].mtime == sorted[i].mtime) j++;
        int cnt = j - i;
        if (cnt >= FORENSICS_BATCH_MIN_FILES) {
            /* 组内不同 ctime 数（ctime<=0 的忽略）。 */
            time_t cts[64];
            int nct = 0;
            time_t cmin = 0, cmax = 0;
            for (int k = i; k < j; k++) {
                time_t ct = sorted[k].ctime;
                if (ct <= 0) continue;
                if (cmin == 0 || ct < cmin) cmin = ct;
                if (ct > cmax) cmax = ct;
                int seen = 0;
                for (int m = 0; m < nct; m++)
                    if (cts[m] == ct) seen = 1;
                if (!seen && nct < 64) cts[nct++] = ct;
            }
            if (nct >= 2) {
                if (ng < cap) {
                    out[ng].mtime = sorted[i].mtime;
                    out[ng].n_files = cnt;
                    out[ng].n_ctime_distinct = nct;
                    out[ng].ctime_min = cmin;
                    out[ng].ctime_max = cmax;
                }
                ng++;
            }
        }
        i = j;
    }
    free(sorted);
    int ret = ng < cap ? ng : cap;
    if (ret > 1) qsort(out, (size_t)ret, sizeof(*out), fr_cmp_batch);
    return ret;
}

int forensics_timestomp_cross(time_t mtime, time_t ctime, time_t log_time,
                              time_t journal_time)
{
    if (mtime <= 0 || ctime <= 0) return 0;
    if (ctime - mtime <= 30L * 86400) return 0;
    /* 第三方来源佐证 ctime（落在 ctime 前后 7 天内）才报警。 */
    const long win = 7L * 86400;
    if (log_time > 0 && log_time >= ctime - win && log_time <= ctime + win)
        return 1;
    if (journal_time > 0 && journal_time >= ctime - win &&
        journal_time <= ctime + win)
        return 1;
    return 0;
}

/* ---- 痕迹链关联（D3，纯函数） ---- */

/* 取路径 basename（去尾部标点）；unknown/空返回空串。 */
static void fr_chain_basename(const char *path, char *buf, size_t n)
{
    buf[0] = '\0';
    if (!path || !*path || strcmp(path, "unknown") == 0) return;
    const char *base = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    size_t len = strlen(base);
    while (len > 0 && (base[len - 1] == '"' || base[len - 1] == '\'' ||
                       base[len - 1] == ',' || base[len - 1] == ';' ||
                       base[len - 1] == ')' || base[len - 1] == ']'))
        len--;
    if (len >= n) len = n - 1;
    memcpy(buf, base, len);
    buf[len] = '\0';
}

/* detail 中最长路径型 token 的 basename（须含 '.'，避免把 "curl"、
 * "sh" 这类普通词当成对象）；无则空串。 */
static void fr_chain_detail_obj(const char *detail, char *buf, size_t n)
{
    buf[0] = '\0';
    if (!detail || !*detail) return;
    char best[256] = "";
    const char *p = detail;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == '"' || *p == '\'' ||
                      *p == '<' || *p == '>' || *p == '|'))
            p++;
        if (!*p) break;
        const char *start = p;
        while (*p && !isspace((unsigned char)*p) && *p != '"' && *p != '\'' &&
               *p != '<' && *p != '>' && *p != '|')
            p++;
        size_t tl = (size_t)(p - start);
        if (tl >= 4 && tl < 512) {
            char tok[512];
            memcpy(tok, start, tl);
            tok[tl] = '\0';
            if (strchr(tok, '/') || strchr(tok, '\\')) {
                char base[256];
                fr_chain_basename(tok, base, sizeof(base));
                if (strlen(base) > strlen(best) && strchr(base, '.'))
                    snprintf(best, sizeof(best), "%s", base);
            }
        }
    }
    snprintf(buf, n, "%s", best);
}

struct fr_chain_group {
    char *key;      /* "P:<小写 basename>" 或 "U:<小写用户名>" */
    int is_user;    /* 1=user 键，0=path 键 */
    char *object;   /* 显示用对象名 */
    int *members;   /* ents 下标 */
    int n_members, cap_members;
    int n_sections;
    char *sections; /* "timeline+startup+procs" */
    time_t tmin, tmax;
    int n_known;
    char *user;     /* path 组共同用户；不一致/未知时为 "unknown" */
    const char *rule; /* R1/R2/R3（定性后填） */
};

static void fr_chain_group_free(struct fr_chain_group *g)
{
    free(g->key);
    free(g->object);
    free(g->members);
    free(g->sections);
    free(g->user);
}

static int fr_chain_group_cmp(const void *a, const void *b)
{
    const struct fr_chain_group *x = a, *y = b;
    if (y->n_members != x->n_members) return y->n_members - x->n_members;
    return strcmp(x->key, y->key);
}

int forensics_trace_chains(const struct forensic_entry *ents, int n, FILE *out)
{
    if (!ents || n <= 0) {
        fprintf_term(out, "trace-chains：无链（无证据条目）\n");
        return 0;
    }
    struct fr_chain_group *groups = NULL;
    int ng = 0, gcap = 0;
    for (int i = 0; i < n; i++) {
        /* 每条目最多贡献两个键：对象键（path basename 或 detail 对象）
         * 与用户键。对象键优先 path，path 无 basename 时用 detail。 */
        char pbase[256] = "", dobj[256] = "";
        fr_chain_basename(ents[i].path, pbase, sizeof(pbase));
        fr_chain_detail_obj(ents[i].detail, dobj, sizeof(dobj));
        const char *obj = pbase[0] ? pbase : dobj;
        char *keys[2] = { NULL, NULL };
        int nkeys = 0;
        if (obj && *obj) {
            char *low = fr_lower_dup(obj);
            keys[nkeys++] = str_fmt("P:%s", low);
            free(low);
        }
        if (ents[i].user && *ents[i].user && strcmp(ents[i].user, "unknown") != 0) {
            char *low = fr_lower_dup(ents[i].user);
            keys[nkeys++] = str_fmt("U:%s", low);
            free(low);
        }
        for (int k = 0; k < nkeys; k++) {
            int found = -1;
            for (int g = 0; g < ng; g++)
                if (strcmp(groups[g].key, keys[k]) == 0) { found = g; break; }
            if (found < 0) {
                if (ng == gcap) {
                    gcap = gcap ? gcap * 2 : 16;
                    groups = xrealloc(groups, (size_t)gcap * sizeof(*groups));
                }
                found = ng++;
                memset(&groups[found], 0, sizeof(groups[found]));
                groups[found].key = keys[k];
                keys[k] = NULL;
                groups[found].is_user = (groups[found].key[0] == 'U');
                groups[found].object = xstrdup(
                    groups[found].is_user ? ents[i].user : obj);
                groups[found].tmin = (time_t)-1;
                groups[found].tmax = (time_t)-1;
            }
            struct fr_chain_group *g = &groups[found];
            if (g->n_members == g->cap_members) {
                g->cap_members = g->cap_members ? g->cap_members * 2 : 8;
                g->members = xrealloc(g->members,
                                      (size_t)g->cap_members * sizeof(int));
            }
            g->members[g->n_members++] = i;
        }
        for (int k = 0; k < nkeys; k++) free(keys[k]);
    }
    /* 定性：section 去重计数、时间窗、共同用户、规则。 */
    for (int g = 0; g < ng; g++) {
        struct fr_chain_group *gr = &groups[g];
        char *seen_sections[16];
        int nsec = 0;
        struct sbuf sb;
        sb_init(&sb);
        const char *common_user = NULL;
        int user_mixed = 0;
        for (int m = 0; m < gr->n_members; m++) {
            const struct forensic_entry *e = &ents[gr->members[m]];
            int dup = 0;
            for (int s = 0; s < nsec; s++)
                if (strcmp(seen_sections[s], e->section) == 0) dup = 1;
            if (!dup && nsec < 16) {
                seen_sections[nsec++] = (char *)e->section;
                if (sb.len > 0) sb_add(&sb, "+");
                sb_add(&sb, e->section);
            }
            time_t t = forensics_parse_time(e->time_s);
            if (t != (time_t)-1) {
                gr->n_known++;
                if (gr->tmin == (time_t)-1 || t < gr->tmin) gr->tmin = t;
                if (gr->tmax == (time_t)-1 || t > gr->tmax) gr->tmax = t;
            }
            if (e->user && *e->user && strcmp(e->user, "unknown") != 0) {
                if (!common_user) common_user = e->user;
                else if (strcmp(common_user, e->user) != 0) user_mixed = 1;
            }
        }
        gr->n_sections = nsec;
        gr->sections = xstrdup(sb.buf ? sb.buf : "");
        sb_free(&sb);
        gr->user = xstrdup((common_user && !user_mixed) ? common_user : "unknown");
        if (!gr->is_user) {
            if (gr->n_sections >= 2) {
                if (common_user && !user_mixed && gr->n_known >= 2 &&
                    gr->tmax - gr->tmin <= 24L * 3600)
                    gr->rule = "R1";
                else
                    gr->rule = "R3";
            }
        } else {
            if (gr->n_sections >= 3 &&
                (gr->n_known < 2 || gr->tmax - gr->tmin <= 24L * 3600))
                gr->rule = "R2";
        }
    }
    if (ng > 1)
        qsort(groups, (size_t)ng, sizeof(*groups), fr_chain_group_cmp);
    /* 贪心分配：同一条目只进一条链（规模大的组优先）。 */
    char *used = xmalloc((size_t)n);
    memset(used, 0, (size_t)n);
    int nchains = 0;
    fprintf_term(out, "trace-chains：痕迹链关联（audit-only；规则：R1 同对象+同用户+"
                 "24h 内；R2 同用户+>=3 类证据+24h 内；R3 同路径，时间要素"
                 "缺失或超窗；缺失要素写 unknown）\n");
    for (int g = 0; g < ng; g++) {
        struct fr_chain_group *gr = &groups[g];
        if (!gr->rule) continue;
        /* 组内未被占用的成员；少于 2 条则不成链。 */
        int avail = 0;
        for (int m = 0; m < gr->n_members; m++)
            if (!used[gr->members[m]]) avail++;
        if (avail < 2) continue;
        nchains++;
        char ws[32], we[32], window[80];
        if (gr->n_known == 0) {
            snprintf(window, sizeof(window), "unknown");
        } else if (gr->n_known == 1) {
            fr_fmt_time(gr->tmin, ws, sizeof(ws));
            snprintf(window, sizeof(window), "%s（仅 1 条已知时间）", ws);
        } else {
            fr_fmt_time(gr->tmin, ws, sizeof(ws));
            fr_fmt_time(gr->tmax, we, sizeof(we));
            snprintf(window, sizeof(window), "%s..%s", ws, we);
        }
        fprintf_term(out, "CHAIN: id=%d rule=%s object=%s user=%s window=%s "
                     "sections=%d (%s) evidence=%d\n",
                nchains, gr->rule, gr->object, gr->user, window,
                gr->n_sections, gr->sections, avail);
        for (int m = 0; m < gr->n_members; m++) {
            int idx = gr->members[m];
            if (used[idx]) continue;
            used[idx] = 1;
            const struct forensic_entry *e = &ents[idx];
            fprintf_term(out, "  - [%s] time=%s user=%s path=%s detail=%s\n",
                    e->section ? e->section : "unknown",
                    e->time_s ? e->time_s : "unknown",
                    e->user ? e->user : "unknown",
                    e->path ? e->path : "unknown",
                    e->detail ? e->detail : "unknown");
        }
    }
    if (nchains == 0)
        fprintf_term(out, "trace-chains：无链（证据不足：同对象/同用户证据不足 2 类）\n");
    free(used);
    for (int g = 0; g < ng; g++) fr_chain_group_free(&groups[g]);
    free(groups);
    return nchains;
}

/* ---- timeline ---- */

struct tl_entry {
    time_t mtime, ctime, atime;
    uid_t uid;
    char *path;
};

struct tl_ctx {
    struct tl_entry *v;
    int n, cap;
    const char *user_filter; /* owner 名或 uid 串；NULL=不过滤 */
    time_t since, until;     /* (time_t)-1=无界 */
    int win;                 /* Windows 分支：owner 取自 C:/Users/<名> 路径段 */
};

static int tl_collect(const char *path, const struct stat *st, void *ctx)
{
    struct tl_ctx *c = ctx;
    if (!S_ISREG(st->st_mode)) return 1;
    if (c->since != (time_t)-1 && st->st_mtime < c->since) return 1;
    if (c->until != (time_t)-1 && st->st_mtime > c->until) return 1;
    if (c->user_filter) {
        char owner[64];
        if (c->win) {
            const char *rel = fr_relpath(path);
            if (!fr_win_user_from_relpath(rel, owner, sizeof(owner)))
                snprintf(owner, sizeof(owner), "unknown");
        } else {
            fr_owner(st->st_uid, owner, sizeof(owner));
        }
        char uidbuf[32];
        snprintf(uidbuf, sizeof(uidbuf), "%u", (unsigned)st->st_uid);
        if (strcmp(owner, c->user_filter) != 0 &&
            strcmp(uidbuf, c->user_filter) != 0)
            return 1;
    }
    if (c->n == c->cap) {
        int ncap = c->cap ? c->cap * 2 : 256;
        c->v = xrealloc(c->v, (size_t)ncap * sizeof(*c->v));
        c->cap = ncap;
    }
    c->v[c->n].mtime = st->st_mtime;
    c->v[c->n].ctime = st->st_ctime;
    c->v[c->n].atime = st->st_atime;
    c->v[c->n].uid = st->st_uid;
    c->v[c->n].path = xstrdup(path);
    c->n++;
    return 1;
}

static int tl_cmp_mtime_desc(const void *a, const void *b)
{
    const struct tl_entry *x = a, *y = b;
    if (y->mtime != x->mtime) return y->mtime > x->mtime ? 1 : -1;
    return strcmp(x->path, y->path);
}

/* M5 deep runner helper 前向声明（定义在 fr_is_system_path 之后，
 * 供 forensics_run_timeline 调用）。 */
static int fr_batch_timestamp_report(FILE *out, struct tl_ctx *ctx, int win);
static time_t fr_log_time_for_user(const char *user, int win, time_t near_ts);

int forensics_run_timeline(const struct forensics_opts *o, FILE *out)
{
    if (o->cluster) return forensics_run_timeline_cluster(o, out);
    int win = forensics_windows_available();
    struct tl_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.user_filter = o->user;
    ctx.win = win;
    ctx.since = o->since ? fr_parse_time(o->since) : (time_t)-1;
    ctx.until = o->until ? fr_parse_time(o->until) : (time_t)-1;
    if (o->since && ctx.since == (time_t)-1) {
        fprintf_term(out, "timeline：--since 时间格式无效：%s（用 YYYY-MM-DD[ HH:MM:SS]）\n", o->since);
        return -1;
    }
    if (o->until && ctx.until == (time_t)-1) {
        fprintf_term(out, "timeline：--until 时间格式无效：%s（用 YYYY-MM-DD[ HH:MM:SS]）\n", o->until);
        return -1;
    }
    long limit = o->limit > 0 ? o->limit : 200;
    if (limit > 5000) limit = 5000;
    fr_walk_stats_reset(); /* P1-4 */

    if (win) {
        /* Windows 默认根：用户目录与公共数据（全盘 C: 太吵且慢；
         * 用 --path 可扩大到任意范围）。--path 接受 C:/... 或 /C/...。 */
        if (o->path) {
            char *r = fr_win_path(o->path);
            char *roots[1];
            roots[0] = r;
            fr_walk_abs_roots(roots, 1, tl_collect, &ctx);
            free(r);
        } else {
            static const char *defroots[] = { "C:/Users", "C:/ProgramData", NULL };
            for (int i = 0; defroots[i]; i++) {
                char *r = fr_win_path(defroots[i]);
                char *roots[1];
                roots[0] = r;
                fr_walk_abs_roots(roots, 1, tl_collect, &ctx);
                free(r);
                if (ctx.n >= FR_MAX_FILES) break;
            }
        }
    } else {
        char *roots[1];
        int nroots = 0;
        if (o->path) { roots[0] = (char *)o->path; nroots = 1; }
        fr_walk_roots(nroots ? roots : NULL, nroots, tl_collect, &ctx);
    }
    /* P2-5：预算触发时先注明“部分结果”，再打印已收集的部分时间线。 */
    fr_budget_note(out);
    fr_walk_partial_note(out, "timeline"); /* P1-4 */
    /* 0 文件时 ctx.v 为 NULL：qsort(NULL, 0) 触发 UBSan nonnull 告警
     *（M2 合入 ASan+UBSan 实测：不存在用户过滤出 0 条即 abort）。 */
    if (ctx.n > 0)
        qsort(ctx.v, (size_t)ctx.n, sizeof(*ctx.v), tl_cmp_mtime_desc);

    fprintf_term(out, "timeline：共 %d 个文件（按 mtime 倒序，显示前 %ld 条；"
                 "埋点聚类用 timeline --cluster）\n",
            ctx.n, limit < ctx.n ? limit : ctx.n);
    fprintf_term(out, "%-19s %-19s %-19s %-16s %s\n",
            "mtime", "ctime", "atime", "owner", "path");
    int shown = 0;
    for (int i = 0; i < ctx.n && shown < limit; i++, shown++) {
        char mt[32], ct[32], at[32], owner[64];
        fr_fmt_time(ctx.v[i].mtime, mt, sizeof(mt));
        fr_fmt_time(ctx.v[i].ctime, ct, sizeof(ct));
        fr_fmt_time(ctx.v[i].atime, at, sizeof(at));
        if (win) {
            const char *rel = fr_relpath(ctx.v[i].path);
            if (!fr_win_user_from_relpath(rel, owner, sizeof(owner)))
                snprintf(owner, sizeof(owner), "unknown");
        } else {
            fr_owner(ctx.v[i].uid, owner, sizeof(owner));
        }
        fprintf_term(out, "%-19s %-19s %-19s %-16s %s\n",
                mt, ct, at, owner, ctx.v[i].path);
        if (ctx.v[i].ctime > 0 && ctx.v[i].mtime > 0 &&
            ctx.v[i].ctime - ctx.v[i].mtime > 30L * 86400) {
            fprintf_term(out, "    ^-- TIMESTOMP? mtime 比 ctime 早 30 天以上（%s）\n", ctx.v[i].path);
            /* M5 deep：三方比对——日志时间佐证 ctime 时才报 TIMESTOMP-CROSS。
             * 查日志的用户取路径属主：Linux /home/<名>/ 下取 <名>，否则取
             * 文件 owner；Windows 取 C:/Users/<名>。 */
            char loguser[64];
            int have_loguser = 0;
            if (win) {
                const char *rel = fr_relpath(ctx.v[i].path);
                if (fr_win_user_from_relpath(rel, loguser, sizeof(loguser)))
                    have_loguser = 1;
            } else {
                const char *rel = fr_relpath(ctx.v[i].path);
                const char *p = rel;
                if (p[0] == '/') p++;
                if (strncmp(p, "home/", 5) == 0) {
                    const char *s = p + 5;
                    const char *slash = strchr(s, '/');
                    size_t ll = slash ? (size_t)(slash - s) : strlen(s);
                    if (ll > 0 && ll < sizeof(loguser)) {
                        memcpy(loguser, s, ll);
                        loguser[ll] = '\0';
                        have_loguser = 1;
                    }
                }
            }
            if (!have_loguser) {
                snprintf(loguser, sizeof(loguser), "%s", owner);
                have_loguser = strcmp(owner, "unknown") != 0;
            }
            if (have_loguser) {
                time_t lt = fr_log_time_for_user(loguser, win, ctx.v[i].ctime);
                if (forensics_timestomp_cross(ctx.v[i].mtime, ctx.v[i].ctime,
                                              lt, (time_t)-1)) {
                    char ltbuf[32];
                    fr_fmt_time(lt, ltbuf, sizeof(ltbuf));
                    fprintf_term(out, "    ^-- TIMESTOMP-CROSS: path=%s mtime=%s "
                                 "ctime=%s log_time=%s（文件时间 vs 日志时间 vs "
                                 "ctime 三方比对：日志时间佐证 ctime，mtime 为异常值）\n",
                            ctx.v[i].path, mt, ct, ltbuf);
                }
            }
        }
        char det[96]; /* "mtime=" + 31 + " ctime=" + 31 = 75 上限 */
        snprintf(det, sizeof(det), "mtime=%s ctime=%s", mt, ct);
        fr_add("timeline", mt, owner, ctx.v[i].path, det, -1);
    }
    /* M5 deep：独立批量时间戳检测（与 --cluster 的 CLUSTER-NOTE 各自
     * 输出：本检测不依赖聚类峰值，包管理日志交叉排除后才报警）。 */
    (void)fr_batch_timestamp_report(out, &ctx, win);
    for (int i = 0; i < ctx.n; i++) free(ctx.v[i].path);
    free(ctx.v);
    return ctx.n;
}

/* ---- timeline --cluster：按时间聚类找埋点（M4-B2） ---- */

/* 读包管理/更新日志中落在 [start, end) 内的行数（Linux：dpkg.log 与
 * apt history.log；Windows：C/Windows/update-history.txt，每行一个
 * ISO 时间戳）。返回行数（文件缺失返回 0）。 */
static int fr_pkglog_hits_in_window(time_t start, time_t end, int win)
{
    int hits = 0;
    if (win) {
        char *p = fr_win_path("C:/Windows/update-history.txt");
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0) {
            char *save = NULL;
            for (char *line = strtok_r(buf, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                char *t = trim(line);
                if (!*t) continue;
                time_t lt = fr_parse_time(t);
                if (lt != (time_t)-1 && lt >= start && lt < end) hits++;
            }
            free(buf);
        }
        free(p);
        return hits;
    }
    static const char *logs[] = { "/var/log/dpkg.log", "/var/log/apt/history.log", NULL };
    for (int i = 0; logs[i]; i++) {
        char *p = fr_rooted(logs[i]);
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) != 0) { free(p); continue; }
        char *save = NULL;
        for (char *line = strtok_r(buf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            /* dpkg.log："YYYY-MM-DD HH:MM:SS ..."；history.log：
             * "Start-Date: YYYY-MM-DD  HH:MM:SS"。 */
            const char *ts = line;
            if (starts_with(line, "Start-Date:")) ts = trim(line + 11);
            char stamp[20];
            if (strlen(ts) < 19) continue;
            memcpy(stamp, ts, 19);
            stamp[19] = '\0';
            time_t lt = fr_parse_time(stamp);
            if (lt != (time_t)-1 && lt >= start && lt < end) hits++;
        }
        free(buf);
        free(p);
    }
    return hits;
}

/* 路径是否在系统目录下（用于“批量安装峰”排除的多数判定）：
 * Linux：/usr /lib /bin /sbin /etc；Windows：C/Windows、C/Program Files。 */
static int fr_is_system_path(const char *rel, int win)
{
    if (win) {
        const char *p = fr_win_skip_drive(rel);
        return starts_with(p, "Windows/") || starts_with(p, "Program Files/") ||
               starts_with(p, "Program Files (x86)/");
    }
    /* rel 可能是假根剥离后的 "usr/lib/..."，也可能是真实根的 "/usr/lib/..."。 */
    const char *p = rel;
    if (p[0] == '/') p++;
    return starts_with(p, "usr/") || starts_with(p, "lib/") ||
           starts_with(p, "bin/") || starts_with(p, "sbin/") ||
           starts_with(p, "etc/");
}

/* M5 deep：独立批量时间戳检测（定义见 forensics.h）。
 * 排除规则（与正常批量安装的区分）：包管理/更新日志在 [mtime,
 * mtime+3600) 内 >=3 行，且组内多数文件在系统目录 → 正常批量安装，
 * 输出 BATCH-TIMESTAMP-EXCLUDED；否则输出 BATCH-TIMESTAMP 候选。
 * 返回候选组数。 */
static int fr_batch_timestamp_report(FILE *out, struct tl_ctx *ctx, int win)
{
    if (!ctx || ctx->n <= 0) return 0;
    struct forensics_time_point *pts =
        xmalloc((size_t)ctx->n * sizeof(*pts));
    for (int i = 0; i < ctx->n; i++) {
        pts[i].mtime = ctx->v[i].mtime;
        pts[i].ctime = ctx->v[i].ctime;
    }
    struct forensics_batch_group groups[16];
    int ng = forensics_batch_groups(pts, ctx->n, groups, 16);
    free(pts);
    int ncand = 0;
    for (int g = 0; g < ng; g++) {
        int hits = fr_pkglog_hits_in_window(groups[g].mtime,
                                            groups[g].mtime + 3600, win);
        int nsys = 0, nmem = 0;
        for (int i = 0; i < ctx->n; i++) {
            if (ctx->v[i].mtime != groups[g].mtime) continue;
            nmem++;
            if (fr_is_system_path(fr_relpath(ctx->v[i].path), win)) nsys++;
        }
        char mt[32];
        fr_fmt_time(groups[g].mtime, mt, sizeof(mt));
        if (hits >= 3 && nmem > 0 && nsys * 2 >= nmem) {
            fprintf_term(out, "BATCH-TIMESTAMP-EXCLUDED: mtime=%s files=%d "
                         "ctime_distinct=%d（正常批量安装：包管理/更新日志窗内 "
                         "%d 行，组内 %d/%d 个文件在系统目录）\n",
                    mt, groups[g].n_files, groups[g].n_ctime_distinct,
                    hits, nsys, nmem);
        } else {
            fprintf_term(out, "BATCH-TIMESTAMP: mtime=%s files=%d "
                         "ctime_distinct=%d ctime_span=%lds（疑似批量改时间戳；"
                         "与正常批量安装的区分：包管理/更新日志窗内 %d 行，"
                         "组内 %d/%d 个文件在系统目录）\n",
                    mt, groups[g].n_files, groups[g].n_ctime_distinct,
                    (long)(groups[g].ctime_max - groups[g].ctime_min),
                    hits, nsys, nmem);
            ncand++;
        }
    }
    return ncand;
}

/* syslog 行首 "Mon DD HH:MM:SS" → time_t（年份取当前本地年；syslog
 * 本身无年份，这是标准日志解析惯例）。失败返回 (time_t)-1。 */
static time_t fr_parse_syslog_time(const char *line)
{
    static const char *mons[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", NULL };
    if (!line || strlen(line) < 15) return (time_t)-1;
    int mi = -1;
    for (int i = 0; mons[i]; i++)
        if (strncmp(line, mons[i], 3) == 0) { mi = i; break; }
    if (mi < 0) return (time_t)-1;
    int day = 0, hh = 0, mm = 0, ss = 0;
    if (sscanf(line + 4, "%d %d:%d:%d", &day, &hh, &mm, &ss) != 4) return (time_t)-1;
    time_t now = time(NULL);
    struct tm tmv;
    if (!localtime_r(&now, &tmv)) return (time_t)-1;
    tmv.tm_mon = mi;
    tmv.tm_mday = day;
    tmv.tm_hour = hh;
    tmv.tm_min = mm;
    tmv.tm_sec = ss;
    tmv.tm_isdst = -1;
    return mktime(&tmv);
}

/* M5 deep：日志中与某用户相关的事件时间（离 near_ts 最近的一条；无则 -1）。
 * Linux：/var/log/auth.log（+ auth.log.1）按 syslog 时间解析；
 * Windows：Security.txt/System.txt 按行首 ISO 时间解析。
 * 匹配：行内出现 "user=<名>" 或独立词 <名>（避免 athorne 命中
 * athorne2：要求名字前后为非字母数字字符）。 */
static int fr_line_has_user(const char *line, const char *user)
{
    size_t ul = strlen(user);
    if (ul == 0) return 0;
    const char *p = line;
    while ((p = strstr(p, user)) != NULL) {
        /* sudo 行的 "USER=<名>" 是提权目标，不是行为主体：找 "root" 时
         * 会误把 athorne 的 sudo 行算成 root 的事件（导致 root 属主的
         * 旧文件被误判 TIMESTOMP-CROSS）。跳过该形态。Windows 事件行
         * 用小写 "user="，不受此跳过影响。 */
        if (p - line >= 5 && strncmp(p - 5, "USER=", 5) == 0) {
            p += ul;
            continue;
        }
        int before_ok = (p == line) ||
                        (!isalnum((unsigned char)p[-1]) && p[-1] != '_' &&
                         p[-1] != '-' && p[-1] != '.');
        char after = p[ul];
        int after_ok = after == '\0' || (!isalnum((unsigned char)after) &&
                                         after != '_' && after != '-');
        if (before_ok && after_ok) return 1;
        p += ul;
    }
    return 0;
}

static time_t fr_log_time_for_user(const char *user, int win, time_t near_ts)
{
    if (!user || !*user || near_ts <= 0) return (time_t)-1;
    time_t best = (time_t)-1;
    long best_diff = -1;
    if (win) {
        static const char *files[] = {
            "C:/Windows/System32/winevt/Logs/Security.txt",
            "C:/Windows/System32/winevt/Logs/System.txt", NULL
        };
        for (int i = 0; files[i]; i++) {
            char *p = fr_win_path(files[i]);
            char *buf = NULL;
            if (eng_read(p, &buf, NULL) != 0) { free(p); continue; }
            char *save = NULL;
            for (char *line = strtok_r(buf, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                if (strlen(line) < 19) continue;
                if (!fr_line_has_user(line, user)) continue;
                char stamp[20];
                memcpy(stamp, line, 19);
                stamp[19] = '\0';
                time_t lt = fr_parse_time(stamp);
                if (lt == (time_t)-1) continue;
                long diff = lt >= near_ts ? (long)(lt - near_ts) : (long)(near_ts - lt);
                if (best < 0 || diff < best_diff) {
                    best = lt;
                    best_diff = diff;
                }
            }
            free(buf);
            free(p);
        }
        return best;
    }
    static const char *logs[] = { "/var/log/auth.log", "/var/log/auth.log.1", NULL };
    for (int i = 0; logs[i]; i++) {
        char *p = fr_rooted(logs[i]);
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) != 0) { free(p); continue; }
        char *save = NULL;
        for (char *line = strtok_r(buf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            if (!fr_line_has_user(line, user)) continue;
            time_t lt = fr_parse_syslog_time(line);
            if (lt == (time_t)-1) continue;
            long diff = lt >= near_ts ? (long)(lt - near_ts) : (long)(near_ts - lt);
            if (best < 0 || diff < best_diff) {
                best = lt;
                best_diff = diff;
            }
        }
        free(buf);
        free(p);
    }
    return best;
}

int forensics_run_timeline_cluster(const struct forensics_opts *o, FILE *out)
{
    int win = forensics_windows_available();
    struct tl_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.user_filter = o->user;
    ctx.win = win;
    ctx.since = o->since ? fr_parse_time(o->since) : (time_t)-1;
    ctx.until = o->until ? fr_parse_time(o->until) : (time_t)-1;
    if (o->since && ctx.since == (time_t)-1) {
        fprintf_term(out, "timeline --cluster：--since 时间格式无效：%s\n", o->since);
        return -1;
    }
    if (o->until && ctx.until == (time_t)-1) {
        fprintf_term(out, "timeline --cluster：--until 时间格式无效：%s\n", o->until);
        return -1;
    }
    long window_sec = o->cluster_window > 0 ? o->cluster_window
                                            : FORENSICS_CLUSTER_WINDOW_SEC;
    int min_files = o->cluster_min > 0 ? o->cluster_min
                                       : FORENSICS_CLUSTER_MIN_FILES;
    fr_walk_stats_reset(); /* P1-4 */

    if (win) {
        if (o->path) {
            char *r = fr_win_path(o->path);
            char *roots[1];
            roots[0] = r;
            fr_walk_abs_roots(roots, 1, tl_collect, &ctx);
            free(r);
        } else {
            static const char *defroots[] = { "C:/Users", "C:/ProgramData", NULL };
            for (int i = 0; defroots[i]; i++) {
                char *r = fr_win_path(defroots[i]);
                char *roots[1];
                roots[0] = r;
                fr_walk_abs_roots(roots, 1, tl_collect, &ctx);
                free(r);
                if (ctx.n >= FR_MAX_FILES) break;
            }
        }
    } else {
        char *roots[1];
        int nroots = 0;
        if (o->path) { roots[0] = (char *)o->path; nroots = 1; }
        fr_walk_roots(nroots ? roots : NULL, nroots, tl_collect, &ctx);
    }

    /* P2-5：预算触发时先注明“部分结果”，再做聚类（聚类只用已收集点）。 */
    fr_budget_note(out);
    fr_walk_partial_note(out, "timeline --cluster"); /* P1-4 */
    struct forensics_time_point *pts = NULL;
    if (ctx.n > 0) {
        pts = xmalloc((size_t)ctx.n * sizeof(*pts));
        for (int i = 0; i < ctx.n; i++) {
            pts[i].mtime = ctx.v[i].mtime;
            pts[i].ctime = ctx.v[i].ctime;
        }
    }
    struct forensics_cluster_window wins[FORENSICS_CLUSTER_MAX_WINDOWS];
    int nw = forensics_cluster_find(pts, ctx.n, window_sec, min_files,
                                    wins, FORENSICS_CLUSTER_MAX_WINDOWS);
    free(pts);

    time_t install = forensics_install_time();
    char install_s[32];
    fr_fmt_time(install, install_s, sizeof(install_s));
    fprintf_term(out, "timeline --cluster：共 %d 个文件，窗宽 %ld 秒，最少文件数 %d，"
                 "ctime 权重 %.1f / mtime 权重 %.1f\n",
            ctx.n, window_sec, min_files,
            FORENSICS_CLUSTER_CTIME_WEIGHT, FORENSICS_CLUSTER_MTIME_WEIGHT);
    fprintf_term(out, "timeline --cluster：系统安装时间=%s（%s；缺失时写 unknown，不猜测）\n",
            install_s, win ? "Windows InstallDate" : "/etc/machine-id mtime 代理值");
    if (nw == 0) {
        fprintf_term(out, "timeline --cluster：无峰值窗（未发现偏离安装时间的埋点候选）\n");
        for (int i = 0; i < ctx.n; i++) free(ctx.v[i].path);
        free(ctx.v);
        return 0;
    }

    int total_cand_files = 0;
    for (int w = 0; w < nw; w++) {
        /* 误报排除：(a) 安装峰——窗起点在安装时间前后 24 小时内；
         * (b) 系统更新/批量安装峰——包管理/更新日志在窗内 >=3 行，
         * 且窗内多数文件在系统目录下。排除后仍命中的才列为候选。 */
        if (install > 0 && wins[w].start >= install - 3600 &&
            wins[w].start <= install + 24 * 3600) {
            wins[w].excluded = 1;
            snprintf(wins[w].reason, sizeof(wins[w].reason),
                     "安装峰：窗起点在系统安装时间前后 24 小时内");
        } else {
            int hits = fr_pkglog_hits_in_window(wins[w].start, wins[w].end, win);
            int nsys = 0, nwin = 0;
            for (int i = 0; i < ctx.n; i++) {
                if ((ctx.v[i].ctime >= wins[w].start && ctx.v[i].ctime < wins[w].end) ||
                    (ctx.v[i].mtime >= wins[w].start && ctx.v[i].mtime < wins[w].end)) {
                    nwin++;
                    if (fr_is_system_path(fr_relpath(ctx.v[i].path), win)) nsys++;
                }
            }
            if (hits >= 3 && nwin > 0 && nsys * 2 >= nwin) {
                wins[w].excluded = 1;
                snprintf(wins[w].reason, sizeof(wins[w].reason),
                         "系统更新/批量安装峰：包管理/更新日志窗内 %d 行，"
                         "窗内 %d/%d 个文件在系统目录下", hits, nsys, nwin);
            }
        }
        char ws[32], we[32];
        fr_fmt_time(wins[w].start, ws, sizeof(ws));
        fr_fmt_time(wins[w].end, we, sizeof(we));
        fprintf_term(out, "CLUSTER-WINDOW: start=%s end=%s files=%d score=%.1f status=%s%s%s\n",
                ws, we, wins[w].n_files, wins[w].score,
                wins[w].excluded ? "excluded" : "candidate",
                wins[w].excluded ? " reason=" : "",
                wins[w].excluded ? wins[w].reason : "");
        if (wins[w].excluded) continue;
        /* 窗内文件（时间/用户/路径三要素）+ 反取证注记。 */
        int shown = 0;
        for (int i = 0; i < ctx.n; i++) {
            if (!((ctx.v[i].ctime >= wins[w].start && ctx.v[i].ctime < wins[w].end) ||
                  (ctx.v[i].mtime >= wins[w].start && ctx.v[i].mtime < wins[w].end)))
                continue;
            char mt[32], ct[32], owner[64];
            fr_fmt_time(ctx.v[i].mtime, mt, sizeof(mt));
            fr_fmt_time(ctx.v[i].ctime, ct, sizeof(ct));
            if (win) {
                const char *rel = fr_relpath(ctx.v[i].path);
                if (!fr_win_user_from_relpath(rel, owner, sizeof(owner)))
                    snprintf(owner, sizeof(owner), "unknown");
            } else {
                fr_owner(ctx.v[i].uid, owner, sizeof(owner));
            }
            const char *anti = "";
            if (ctx.v[i].ctime > 0 && ctx.v[i].mtime > 0 &&
                ctx.v[i].ctime - ctx.v[i].mtime > 30L * 86400)
                anti = "  <-- ANTI-FORENSICS?: timestomp 疑似（mtime 比 ctime 早 30 天以上）";
            fprintf_term(out, "CLUSTER-FILE: time=%s ctime=%s user=%s path=%s%s\n",
                    mt, ct, owner, ctx.v[i].path, anti);
            char det[128];
            snprintf(det, sizeof(det), "window=%s..%s ctime=%s%s",
                     ws, we, ct, anti[0] ? " TIMESTOMP?" : "");
            fr_add("timeline-cluster", mt, owner, ctx.v[i].path, det, -1);
            shown++;
            total_cand_files++;
        }
        /* 异常批量时间戳：窗内 >=3 个文件共享同一 mtime 秒且 ctime 不同。 */
        for (int i = 0; i < ctx.n && shown > 0; i++) {
            if (!(ctx.v[i].mtime >= wins[w].start && ctx.v[i].mtime < wins[w].end))
                continue;
            int same = 0, diff_ctime = 0;
            for (int j = 0; j < ctx.n; j++) {
                if (ctx.v[j].mtime != ctx.v[i].mtime) continue;
                if (!((ctx.v[j].ctime >= wins[w].start && ctx.v[j].ctime < wins[w].end) ||
                      (ctx.v[j].mtime >= wins[w].start && ctx.v[j].mtime < wins[w].end)))
                    continue;
                same++;
                if (ctx.v[j].ctime != ctx.v[i].ctime) diff_ctime = 1;
            }
            if (same >= 3 && diff_ctime) {
                char mt[32];
                fr_fmt_time(ctx.v[i].mtime, mt, sizeof(mt));
                fprintf_term(out, "CLUSTER-NOTE: 异常批量时间戳：%d 个文件共享 mtime=%s 但 ctime 不同"
                             "（疑似批量 timestomp）\n", same, mt);
                break;
            }
        }
        (void)shown;
    }
    int ncand = 0;
    for (int w = 0; w < nw; w++)
        if (!wins[w].excluded) ncand++;
    fprintf_term(out, "timeline --cluster：峰值窗 %d 个，其中候选 %d 个（已排除 %d 个），"
                 "候选文件 %d 个（fix_tier audit-only：只输出候选清单，不修、不删）\n",
            nw, ncand, nw - ncand, total_cand_files);
    for (int i = 0; i < ctx.n; i++) free(ctx.v[i].path);
    free(ctx.v);
    return total_cand_files;
}

/* ---- users ---- */

/* 解析 /var/log/auth.log 类文本：分类计数 + 样例。 */
struct log_summary {
    int failed_login, accepted_login, sudo_ev, su_ev;
    int user_change, session_ev, service_ev, other;
    int log_cleared;   /* 反取证：日志清理/截断标记行数（M4） */
    int time_gaps;     /* 反取证：时间跳变缺口数（M4；按文件内单调时间计） */
    long prev_minutes; /* 上一行的时间（自 1 月 1 日起分钟数），-1=无 */
    char first_ts[32], last_ts[32];
    char *samples_failed[3];
    char *samples_sudo[3];
    int n_s_failed, n_s_sudo;
    /* M5 deep：audit 序列号缺口与三联输入（audit.log 行
     * "msg=audit(<epoch>:<seq>)"；auth.log 无序列号时保持 -1）。 */
    long first_seq;    /* 首条序列号，-1=无序列号来源 */
    long prev_seq;     /* 上一条序列号，-1=无 */
    int seq_gaps;      /* 序列缺口数 */
    long seq_missing;  /* 序列缺失条数估计合计 */
    struct forensics_record_gap seq_gap_list[4];
    int n_seq_gap_list;
    long gap_end_seq;  /* 最近一次缺口的末条缺失记录号（-1=无缺口） */
    long clear_seq;    /* 首条清除标记行的序列号（-1=清除行无序列号） */
    long clear_minutes; /* 首条清除标记行的 syslog 分钟数（-1=无） */
    long time_gap_minutes; /* 最近一次时间跳变行的 syslog 分钟数（-1=无） */
    int rotated_lines; /* 轮转文件（auth.log.1）读到的行数 */
};

/* log_summary 初始化：memset 0 后把“无”语义的字段置 -1
 *（first_seq/prev_seq/clear_seq/clear_minutes/time_gap_minutes/
 * gap_end_seq；0 是合法序列号/分钟数，不能当“无”）。 */
static void log_summary_init(struct log_summary *s)
{
    memset(s, 0, sizeof(*s));
    s->prev_minutes = -1;
    s->first_seq = -1;
    s->prev_seq = -1;
    s->gap_end_seq = -1;
    s->clear_seq = -1;
    s->clear_minutes = -1;
    s->time_gap_minutes = -1;
}

/* "Mon DD HH:MM:SS" → 自 1 月 1 日起分钟数；失败返回 -1。 */
static long fr_syslog_minutes(const char *line)
{
    static const char *mons[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", NULL };
    if (strlen(line) < 15) return -1;
    int mi = -1;
    for (int i = 0; mons[i]; i++)
        if (strncmp(line, mons[i], 3) == 0) { mi = i; break; }
    if (mi < 0) return -1;
    int day = 0, hh = 0, mm = 0;
    if (sscanf(line + 4, "%d %d:%d", &day, &hh, &mm) != 3) return -1;
    if (day < 1 || day > 31 || hh < 0 || hh > 23 || mm < 0 || mm > 59) return -1;
    return (long)((mi * 31 + (day - 1)) * 24 * 60 + hh * 60 + mm);
}

static void log_summary_line(struct log_summary *s, const char *line)
{
    /* 时间窗：行首 "Mon DD HH:MM:SS" 粗取；audit.log 行（"type=..."）
     * 无 syslog 时间戳，不进时间窗（否则末行时间会被写成 "type=SYSCALL"）。 */
    if (!starts_with(line, "type=")) {
        if (!s->first_ts[0] && strlen(line) >= 15) {
            snprintf(s->first_ts, sizeof(s->first_ts), "%.15s", line);
        }
        if (strlen(line) >= 15) snprintf(s->last_ts, sizeof(s->last_ts), "%.15s", line);
    }
    /* 反取证：同一文件内时间跳变——前跳 >30 天或后退 >1 天，计一次缺口。
     * 跨文件（auth.log 与 auth.log.1）由 log_summary_file 在文件开头
     * 重置 prev_minutes，避免轮转造成的误报。 */
    long mins = fr_syslog_minutes(line);
    if (mins >= 0) {
        if (s->prev_minutes >= 0) {
            long d = mins - s->prev_minutes;
            if (d > 30L * 24 * 60 || d < -1L * 24 * 60) {
                s->time_gaps++;
                s->time_gap_minutes = mins;
            }
        }
        s->prev_minutes = mins;
    }
    /* M5 deep：audit 序列号（"msg=audit(<epoch>:<seq>)" 或 "seq=<n>"）。
     * 仅前进跳变计缺口（倒序/重复不计）；首条序列号 >1 即残留索引。 */
    long seq = -1;
    const char *ap = strstr(line, "audit(");
    if (ap) {
        const char *colon = strchr(ap, ':');
        if (colon) {
            char *end = NULL;
            long v = strtol(colon + 1, &end, 10);
            if (end && end != colon + 1 && v > 0) seq = v;
        }
    }
    if (seq < 0) {
        const char *sp = strstr(line, "seq=");
        if (sp) {
            char *end = NULL;
            long v = strtol(sp + 4, &end, 10);
            if (end && end != sp + 4 && v > 0) seq = v;
        }
    }
    if (seq > 0) {
        if (s->first_seq < 0) s->first_seq = seq;
        if (s->prev_seq >= 0 && seq > s->prev_seq + 1) {
            s->seq_gaps++;
            s->seq_missing += seq - s->prev_seq - 1;
            s->gap_end_seq = seq - 1;
            if (s->n_seq_gap_list < 4) {
                s->seq_gap_list[s->n_seq_gap_list].start_record = s->prev_seq + 1;
                s->seq_gap_list[s->n_seq_gap_list].end_record = seq - 1;
                s->seq_gap_list[s->n_seq_gap_list].missing = seq - s->prev_seq - 1;
                s->n_seq_gap_list++;
            }
        }
        if (seq > s->prev_seq) s->prev_seq = seq;
    }
    char *low = xstrdup(line);
    for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
    if (strstr(low, "log file cleared") || strstr(low, "audit log cleared") ||
        strstr(low, "log truncated") || strstr(low, "audit log truncated") ||
        strstr(low, "history truncated") ||
        (strstr(low, "truncat") && strstr(low, "log"))) {
        s->log_cleared++;
        if (s->clear_seq < 0) s->clear_seq = seq;
        if (s->clear_minutes < 0) s->clear_minutes = mins;
    }
    if (strstr(low, "failed password") || strstr(low, "authentication failure") ||
        strstr(low, "failed login")) {
        s->failed_login++;
        if (s->n_s_failed < 3) s->samples_failed[s->n_s_failed++] = xstrdup(line);
    } else if (strstr(low, "accepted password") || strstr(low, "accepted publickey")) {
        s->accepted_login++;
    } else if (strstr(low, "sudo:")) {
        s->sudo_ev++;
        if (s->n_s_sudo < 3) s->samples_sudo[s->n_s_sudo++] = xstrdup(line);
    } else if (strstr(low, " su:") || strstr(low, "su[") || strstr(low, " pam_unix(su:")) {
        s->su_ev++;
    } else if (strstr(low, "useradd") || strstr(low, "userdel") || strstr(low, "usermod") ||
               strstr(low, "groupadd") || strstr(low, "groupdel") || strstr(low, "new user")) {
        s->user_change++;
    } else if (strstr(low, "session opened") || strstr(low, "session closed")) {
        s->session_ev++;
    } else if (strstr(low, "started ") || strstr(low, "stopped ") || strstr(low, "starting ")) {
        s->service_ev++;
    } else {
        s->other++;
    }
    free(low);
}

static void log_summary_free(struct log_summary *s)
{
    for (int i = 0; i < s->n_s_failed; i++) free(s->samples_failed[i]);
    for (int i = 0; i < s->n_s_sudo; i++) free(s->samples_sudo[i]);
}

/* 读一个日志文件进摘要；不存在返回 0（调用方自行说明 unknown）。
 * 每个文件开头重置 prev_minutes/prev_seq（轮转文件时间倒序/序列号
 * 倒序不是缺口）。rotated=1 时把行数计入 s->rotated_lines（残留索引）。 */
static int log_summary_file(const char *rooted_path, struct log_summary *s,
                            int rotated)
{
    char *buf = NULL;
    if (eng_read(rooted_path, &buf, NULL) != 0) return 0;
    s->prev_minutes = -1;
    s->prev_seq = -1;
    char *save = NULL;
    int nline = 0;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        /* D4-P2-28：非 walk 收集器同样受预算约束——每 64 行检查一次，
         * 超时即停止读入本文件余下行（已摘要部分照常输出）。 */
        if ((nline++ & 63) == 0 && forensics_budget_expired()) break;
        if (rotated) s->rotated_lines++;
        log_summary_line(s, line);
    }
    free(buf);
    return 1;
}

/* M5 deep：Linux 三联输入——清除事件须与缺口相邻：
 * 序列号口径：清除行序列号在缺口末条后 10 条内；syslog 时间口径：
 * 清除行与时间跳变行相距 <=60 分钟。任一口径成立即算相邻。 */
static int fr_linux_gap_adjacent(const struct log_summary *s)
{
    if (s->seq_gaps > 0 && s->clear_seq > 0 && s->gap_end_seq > 0 &&
        s->clear_seq >= s->gap_end_seq && s->clear_seq - s->gap_end_seq <= 10)
        return 1;
    if (s->time_gaps > 0 && s->clear_minutes >= 0 && s->time_gap_minutes >= 0) {
        long d = s->clear_minutes - s->time_gap_minutes;
        if (d < 0) d = -d;
        if (d <= 60) return 1;
    }
    return 0;
}

/* 反取证小结行（logs 与 users 的 auth 摘要共用；零命中时不打印）。
 * M4 行（日志清理/时间跳变）保留；M5 deep 追加序列缺口与三联 verdict。
 * 三联定义见 forensics.h：清除 + 相邻缺口 + 残留索引（首序列号 >1
 * 或轮转文件有行）三者齐备才报警；任一单信号只记注记，不报警
 * （正常日志轮转/清理也可能产生单信号）。 */
static void fr_print_antiforensics(FILE *out, const struct log_summary *s)
{
    if (s->log_cleared > 0)
        fprintf_term(out, "  ANTI-FORENSICS：检测到 %d 条日志清理/截断标记（log clear 疑似，"
                     "需人工核对是否为轮转或清理证据）\n", s->log_cleared);
    if (s->time_gaps > 0)
        fprintf_term(out, "  ANTI-FORENSICS：检测到 %d 处日志时间跳变缺口（事件缺口疑似，"
                     "前跳 >30 天或后退 >1 天）\n", s->time_gaps);
    if (s->seq_gaps > 0) {
        fprintf_term(out, "  ANTI-FORENSICS：检测到 %d 处审计序列缺口（seq 不连续，"
                     "共缺失约 %ld 条；首条 seq=%ld）\n",
                s->seq_gaps, s->seq_missing,
                s->first_seq > 0 ? s->first_seq : -1L);
        for (int i = 0; i < s->n_seq_gap_list; i++)
            fprintf_term(out, "  SEQ-GAP: start=%ld end=%ld missing=%ld\n",
                    s->seq_gap_list[i].start_record,
                    s->seq_gap_list[i].end_record,
                    s->seq_gap_list[i].missing);
    }
    int has_clear = s->log_cleared > 0;
    int has_gap = fr_linux_gap_adjacent(s);
    int has_residual = (s->first_seq > 1) || (s->rotated_lines > 0);
    if (has_clear || s->seq_gaps > 0 || has_residual) {
        if (forensics_logclear_triple(has_clear, has_gap, has_residual))
            fprintf_term(out, "  ANTI-FORENSICS-DEEP: LOG-CLEAR-TRIPLE（清除事件 + "
                         "相邻缺口 + 残留索引三联成立，疑似反取证；需人工核对"
                         "是否为轮转/清理）\n");
        else
            fprintf_term(out, "  ANTI-FORENSICS-DEEP: 单信号（清除=%d 相邻缺口=%d "
                         "残留索引=%d）：三联未成立，不报警（正常日志轮转/清理"
                         "也可能产生单信号）\n",
                    has_clear ? 1 : 0, has_gap ? 1 : 0, has_residual ? 1 : 0);
    }
}

/* logs 节的 Windows 事件摘要（后定义）：读 Security/System 事件文本并
 * 打印分类统计与反取证注记；无来源返回 0。 */
static int fr_win_evt_summarize(FILE *out, int *total_out);

static int fr_win_is_builtin_user_dir(const char *name)
{
    return strcmp(name, "Public") == 0 || strcmp(name, "Default") == 0 ||
           strcmp(name, "Default User") == 0 || strcmp(name, "All Users") == 0;
}

/* Windows 本地账户与登录侦查（只读）：
 * 账户：假根下列 C:/Users 子目录（NTUSER.DAT mtime 为 profile 时间
 * 代理值）；真实 Windows 下 `net user`。特权组：假根读
 * C/Windows/admins.txt（每行一名）；真实 Windows 下
 * `net localgroup administrators`。登录摘要复用事件日志解析。 */
static int forensics_run_users_win(const struct forensics_opts *o, FILE *out)
{
    (void)o;
    int shown = 0;
    fprintf_term(out, "users：Windows 账户与登录侦查（只读）\n");
    const char *expected = NULL;
    if (profile_expected_value)
        expected = profile_expected_value("scenario_baseline", "expected_users");

    fprintf_term(out, "-- 本地账户（C:/Users） --\n");
    int have_accounts = 0;
    char *users_dir = fr_win_path("C:/Users");
    char **names = NULL;
    size_t n = 0;
    if (eng_listdir(users_dir, &names, &n) == 0) {
        for (size_t i = 0; i < n; i++) {
            if (fr_win_is_builtin_user_dir(names[i])) continue;
            char *udir = str_fmt("%s/%s", users_dir, names[i]);
            struct stat st;
            char mt[32] = "unknown";
            char *ntuser = str_fmt("%s/NTUSER.DAT", udir);
            if (stat(ntuser, &st) == 0) fr_fmt_time(st.st_mtime, mt, sizeof(mt));
            else if (stat(udir, &st) == 0) fr_fmt_time(st.st_mtime, mt, sizeof(mt));
            free(ntuser);
            const char *flag = "";
            char flagbuf[192] = "";
            if (expected && *expected) {
                char *exp = xstrdup(expected);
                int in = 0;
                char *sv = NULL;
                for (char *t = strtok_r(exp, " ,", &sv); t; t = strtok_r(NULL, " ,", &sv))
                    if (strcmp(t, names[i]) == 0) in = 1;
                free(exp);
                if (!in) {
                    snprintf(flagbuf, sizeof(flagbuf),
                             " <-- CANDIDATE: 不在 scenario 授权用户单内（待人工核对）");
                    flag = flagbuf;
                }
            }
            fprintf_term(out, "  %-16s profile_time=%s home=C:/Users/%s%s\n",
                    names[i], mt, names[i], flag);
            if (flag[0]) {
                struct sbuf dsb;
                sb_init(&dsb);
                sb_addf(&dsb, "profile_time=%s%s", mt, flag);
                fr_add("users", mt, names[i], udir, dsb.buf, -1);
                sb_free(&dsb);
            }
            free(udir);
            have_accounts = 1;
            shown++;
        }
        eng_listdir_free(names, n);
    }
    free(users_dir);
    if (!have_accounts && eng_probe()->os == OS_WINDOWS) {
        const char *av[] = { "net.exe", "user", NULL };
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out) {
            char *save = NULL;
            int in_list = 0;
            for (char *line = strtok_r(r.out, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                if (strstr(line, "----")) { in_list = 1; continue; }
                if (strstr(line, "The command completed")) break;
                if (!in_list) continue;
                char *sv = NULL;
                for (char *t = strtok_r(line, " \t", &sv); t;
                     t = strtok_r(NULL, " \t", &sv)) {
                    fprintf_term(out, "  %-16s profile_time=unknown home=C:/Users/%s\n", t, t);
                    have_accounts = 1;
                    shown++;
                }
            }
        }
        eng_result_free(&r);
    }
    if (!have_accounts)
        fprintf_term(out, "  （本地账户：unknown——无 C:/Users 夹具且 net user 不可用）\n");
    if (!expected)
        fprintf_term(out, "  （授权用户比对：unknown——未配置 scenario expected_users，"
                     "未做授权集比对）\n");

    fprintf_term(out, "-- Administrators 组成员 --\n");
    int have_admins = 0;
    char *ap = fr_win_path("C:/Windows/admins.txt");
    char *abuf = NULL;
    if (eng_read(ap, &abuf, NULL) == 0) {
        char *save = NULL;
        for (char *line = strtok_r(abuf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char *t = trim(line);
            if (!*t) continue;
            fprintf_term(out, "  %s\n", t);
            have_admins = 1;
        }
        free(abuf);
    }
    free(ap);
    if (!have_admins && eng_probe()->os == OS_WINDOWS) {
        const char *av[] = { "net.exe", "localgroup", "administrators", NULL };
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out) {
            char *save = NULL;
            int in_list = 0;
            for (char *line = strtok_r(r.out, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                if (strstr(line, "----")) { in_list = 1; continue; }
                if (strstr(line, "The command completed")) break;
                if (!in_list) continue;
                char *t = trim(line);
                if (!*t) continue;
                fprintf_term(out, "  %s\n", t);
                have_admins = 1;
            }
        }
        eng_result_free(&r);
    }
    if (!have_admins)
        fprintf_term(out, "  （Administrators 组成员：unknown——无 admins.txt 夹具且 net localgroup 不可用）\n");

    fprintf_term(out, "-- 安全日志事件摘要（失败登录/用户增删改/日志清理） --\n");
    int total = 0;
    if (!fr_win_evt_summarize(out, &total))
        fprintf_term(out, "  （无 Security/System 事件文本可读：unknown）\n");
    return shown;
}

int forensics_run_users(const struct forensics_opts *o, FILE *out)
{
    if (forensics_windows_available()) return forensics_run_users_win(o, out);
    (void)o;
    int shown = 0;
    fprintf_term(out, "users：账户与登录侦查（只读）\n");

    /* /etc/passwd：ccs_split_colon 保留空字段（空 GECOS 不错位）。 */
    char *pwpath = fr_rooted("/etc/passwd");
    char *pwbuf = NULL;
    const char *expected = NULL;
    if (profile_expected_value)
        expected = profile_expected_value("scenario_baseline", "expected_users");
    if (eng_read(pwpath, &pwbuf, NULL) == 0) {
        fprintf_term(out, "-- 账户列表（/etc/passwd） --\n");
        char *save = NULL;
        int nline = 0;
        for (char *line = strtok_r(pwbuf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            /* D4-P2-28：每 64 行检查一次预算，超时即停止列举本表余下行。 */
            if ((nline++ & 63) == 0 && forensics_budget_expired()) break;
            if (!*line || *line == '#') continue;
            char *fields[8];
            int nf = ccs_split_colon(line, fields, 8);
            if (nf < 7) {
                fprintf_term(out, "  [malformed] %s（字段不足，unknown 用户）\n", line);
                continue;
            }
            const char *name = fields[0];
            long uid = strtol(fields[2], NULL, 10);
            long gid = strtol(fields[3], NULL, 10);
            const char *shell = fields[6];
            const char *home = fields[5];
            const char *flag = "";
            char flagbuf[128] = "";
            if (uid == 0 && strcmp(name, "root") != 0) {
                snprintf(flagbuf, sizeof(flagbuf), " <-- ANOMALY: UID 0 非 root 账户");
                flag = flagbuf;
            } else if (uid < 1000 && uid != 0 && shell &&
                       strcmp(shell, "/usr/sbin/nologin") != 0 &&
                       strcmp(shell, "/bin/false") != 0 &&
                       strcmp(shell, "/sbin/nologin") != 0) {
                snprintf(flagbuf, sizeof(flagbuf), " <-- NOTE: 系统 UID 配登录 shell");
                flag = flagbuf;
            }
            if (expected && *expected) {
                /* 期望值为空格/逗号分隔的授权用户名单；不在单内标 unknown 候选 */
                char *exp = xstrdup(expected);
                int in = 0;
                char *sv = NULL;
                for (char *t = strtok_r(exp, " ,", &sv); t; t = strtok_r(NULL, " ,", &sv))
                    if (strcmp(t, name) == 0) in = 1;
                free(exp);
                if (!in && uid >= 1000) {
                    snprintf(flagbuf, sizeof(flagbuf),
                             " <-- CANDIDATE: 不在 scenario 授权用户单内（待人工核对）");
                    flag = flagbuf;
                }
            }
            fprintf_term(out, "  %-16s uid=%-6ld gid=%-6ld home=%-24s shell=%s%s\n",
                    name, uid, gid, home && *home ? home : "unknown",
                    shell && *shell ? shell : "unknown", flag);
            if (flag[0]) {
                struct sbuf dsb;
                sb_init(&dsb);
                sb_addf(&dsb, "uid=%ld shell=%s%s", uid,
                        shell ? shell : "unknown", flag);
                fr_add("users", "unknown", name, home && *home ? home : "unknown", dsb.buf, -1);
                sb_free(&dsb);
            }
            shown++;
        }
        free(pwbuf);
    } else {
        fprintf_term(out, "-- 账户列表：unknown（无法读取 /etc/passwd） --\n");
    }
    free(pwpath);
    if (!expected)
        fprintf_term(out, "  （授权用户比对：unknown——未配置 scenario expected_users，"
                     "未做授权集比对）\n");

    /* /etc/group：sudo/wheel/admin 组成员 */
    char *grpath = fr_rooted("/etc/group");
    char *grbuf = NULL;
    if (eng_read(grpath, &grbuf, NULL) == 0) {
        fprintf_term(out, "-- 特权组成员（sudo/wheel/admin/root） --\n");
        int any = 0;
        char *save = NULL;
        int nline = 0;
        for (char *line = strtok_r(grbuf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            /* D4-P2-28：每 64 行检查一次预算。 */
            if ((nline++ & 63) == 0 && forensics_budget_expired()) break;
            char *fields[5];
            int nf = ccs_split_colon(line, fields, 5);
            if (nf < 4) continue;
            if (strcmp(fields[0], "sudo") != 0 && strcmp(fields[0], "wheel") != 0 &&
                strcmp(fields[0], "admin") != 0 && strcmp(fields[0], "root") != 0)
                continue;
            fprintf_term(out, "  %s: %s\n", fields[0],
                    fields[3] && *fields[3] ? fields[3] : "(无成员)");
            any = 1;
        }
        if (!any) fprintf_term(out, "  （未找到 sudo/wheel/admin/root 组记录）\n");
        free(grbuf);
    } else {
        fprintf_term(out, "-- 特权组成员：unknown（无法读取 /etc/group） --\n");
    }
    free(grpath);

    /* lastlog：假根下读 /var/log/lastlog 优先（真实 lastlog 二进制结构：
     * time(8) + line(32) + host(256)）；无假根时走 lastlog argv。 */
    fprintf_term(out, "-- lastlog（最近登录） --\n");
    char *llpath = fr_rooted("/var/log/lastlog");
    FILE *llf = fopen(llpath, "rb");
    if (llf) {
        int any = 0;
        unsigned char rec[296];
        long idx = 0;
        int nrec = 0;
        while (fread(rec, 1, sizeof(rec), llf) == sizeof(rec)) {
            /* D4-P2-28：每 64 条记录检查一次预算。 */
            if ((nrec++ & 63) == 0 && forensics_budget_expired()) break;
            time_t t = 0;
            memcpy(&t, rec, sizeof(t));
            if (t > 0) {
                char tb[32], line[33] = "", host[257] = "";
                fr_fmt_time(t, tb, sizeof(tb));
                memcpy(line, rec + 8, 32);
                memcpy(host, rec + 40, 256);
                fprintf_term(out, "  uid序号=%ld time=%s line=%s host=%s user=unknown（lastlog 无用户名）\n",
                        idx, tb, line[0] ? line : "unknown", host[0] ? host : "unknown");
                any = 1;
            }
            idx++;
        }
        if (!any) fprintf_term(out, "  （lastlog 中无登录时间记录）\n");
        fclose(llf);
    } else if (!ccs_audit_root_active()) {
        /* D4-P2-28：子进程调用前查预算；D4-P2-29：子进程输出过脱敏再打印。 */
        if (forensics_budget_expired()) {
            fprintf_term(out, "  （lastlog 未运行：时间预算耗尽）\n");
        } else {
            const char *av[] = { "lastlog", NULL };
            EngResult r = eng_shell_argv(av);
            if (r.rc == 0 && r.out && *r.out) {
                char *m = fr_mask_print(r.out);
                fputs_term(out, m ? m : r.out);
                free(m);
            } else fprintf_term(out, "  （lastlog 不可用：unknown）\n");
            eng_result_free(&r);
        }
    } else {
        fprintf_term(out, "  （假根下无 /var/log/lastlog：unknown）\n");
    }
    free(llpath);

    /* last/w：只在真实根下走 argv（假根无 utmp/wtmp 可信源）。 */
    fprintf_term(out, "-- last / w（登录历史/当前会话） --\n");
    if (!ccs_audit_root_active()) {
        /* D4-P2-28：子进程调用前查预算；D4-P2-29：输出过脱敏再打印。 */
        if (!forensics_budget_expired()) {
            const char *av1[] = { "last", "-n", "20", NULL };
            EngResult r1 = eng_shell_argv(av1);
            if (r1.rc == 0 && r1.out && *r1.out) {
                char *m = fr_mask_print(r1.out);
                fputs_term(out, m ? m : r1.out);
                free(m);
            } else fprintf_term(out, "  （last 不可用：unknown）\n");
            eng_result_free(&r1);
        } else {
            fprintf_term(out, "  （last 未运行：时间预算耗尽）\n");
        }
        if (!forensics_budget_expired()) {
            const char *av2[] = { "w", NULL };
            EngResult r2 = eng_shell_argv(av2);
            if (r2.rc == 0 && r2.out && *r2.out) {
                char *m = fr_mask_print(r2.out);
                fputs_term(out, m ? m : r2.out);
                free(m);
            } else fprintf_term(out, "  （w 不可用：unknown）\n");
            eng_result_free(&r2);
        } else {
            fprintf_term(out, "  （w 未运行：时间预算耗尽）\n");
        }
    } else {
        fprintf_term(out, "  （假根沙箱：last/w 无可信源，unknown）\n");
    }

    /* auth.log / journal 中的 su/sudo/ssh 摘要 */
    fprintf_term(out, "-- auth.log / journal 事件摘要（su/sudo/ssh） --\n");
    struct log_summary s;
    log_summary_init(&s);
    char *ap = fr_rooted("/var/log/auth.log");
    int have = log_summary_file(ap, &s, 0);
    free(ap);
    char *ap1 = fr_rooted("/var/log/auth.log.1");
    if (log_summary_file(ap1, &s, 1)) have = 1;
    free(ap1);
    /* M5 deep：audit.log 的序列号缺口进同一摘要（与 auth.log 的清除
     * 标记、轮转残留共同构成三联输入；无 audit.log 时不影响旧行为）。 */
    char *au = fr_rooted("/var/log/audit/audit.log");
    if (log_summary_file(au, &s, 0)) have = 1;
    free(au);
    if (!have && !ccs_audit_root_active() && !forensics_budget_expired()) {
        /* D4-P2-28：子进程调用前查预算。 */
        const char *av[] = { "journalctl", "--no-pager", "-n", "200",
                             "-o", "short-iso", NULL };
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out) {
            char *save = NULL;
            int nline = 0;
            for (char *line = strtok_r(r.out, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                /* D4-P2-28：每 64 行检查一次预算。 */
                if ((nline++ & 63) == 0 && forensics_budget_expired()) break;
                log_summary_line(&s, line);
            }
            have = 1;
        }
        eng_result_free(&r);
    }
    if (have) {
        fprintf_term(out, "  失败登录=%d 成功登录=%d sudo=%d su=%d 用户增删改=%d 会话=%d 服务启停=%d 其他=%d\n",
                s.failed_login, s.accepted_login, s.sudo_ev, s.su_ev,
                s.user_change, s.session_ev, s.service_ev, s.other);
        fprintf_term(out, "  时间窗：%s ~ %s（auth.log 行首时间，未解析年份）\n",
                s.first_ts[0] ? s.first_ts : "unknown",
                s.last_ts[0] ? s.last_ts : "unknown");
        /* D4-P2-29：样例行是原始日志行，打印前统一脱敏（单行语义，行内
         * '\n' 同样转义，见 fprintf_term_line）。 */
        for (int i = 0; i < s.n_s_failed; i++) {
            char *m = fr_mask_print(s.samples_failed[i]);
            fprintf_term_line(out, "  样例[失败登录]：%s\n", m ? m : s.samples_failed[i]);
            free(m);
        }
        for (int i = 0; i < s.n_s_sudo; i++) {
            char *m = fr_mask_print(s.samples_sudo[i]);
            fprintf_term_line(out, "  样例[sudo]：%s\n", m ? m : s.samples_sudo[i]);
            free(m);
        }
        fr_print_antiforensics(out, &s);
        char det[128];
        snprintf(det, sizeof(det),
                 "failed=%d accepted=%d sudo=%d su=%d user_change=%d",
                 s.failed_login, s.accepted_login, s.sudo_ev, s.su_ev, s.user_change);
        fr_add("users", s.last_ts[0] ? s.last_ts : "unknown", "unknown",
               "/var/log/auth.log", det, -1);
    } else {
        fprintf_term(out, "  （无 auth.log/journal 可读：unknown）\n");
    }
    log_summary_free(&s);
    fr_budget_note(out);
    return shown;
}

/* ---- find-media ---- */

static const char *k_media_exts[] = {
    "mp3", "mp4", "avi", "mkv", "mov", "wav", "flac", "ogg", "wmv",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "torrent", "iso",
    "exe", "dll", "sh", "py", "pl", "ps1", "bat", "zip", "rar",
    "7z", "tar", "gz", NULL
};

static int fr_is_media_ext(const char *name)
{
    const char *dot = strrchr(name, '.');
    if (!dot || !dot[1]) return 0;
    for (int i = 0; k_media_exts[i]; i++)
        if (strcasecmp(dot + 1, k_media_exts[i]) == 0) return 1;
    return 0;
}

/* 首字节 magic → 类型名；unknown 表示未识别。 */
static void fr_magic_type(const unsigned char *b, size_t n, char *out, size_t outn)
{
    if (n >= 8 && memcmp(b, "\x89PNG\r\n\x1a\n", 8) == 0) { snprintf(out, outn, "png"); return; }
    if (n >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff) { snprintf(out, outn, "jpeg"); return; }
    if (n >= 6 && (memcmp(b, "GIF87a", 6) == 0 || memcmp(b, "GIF89a", 6) == 0)) { snprintf(out, outn, "gif"); return; }
    if (n >= 12 && memcmp(b, "RIFF", 4) == 0 && memcmp(b + 8, "WAVE", 4) == 0) { snprintf(out, outn, "wav"); return; }
    if (n >= 3 && memcmp(b, "ID3", 3) == 0) { snprintf(out, outn, "mp3"); return; }
    if (n >= 2 && b[0] == 0xff && (b[1] & 0xe0) == 0xe0) { snprintf(out, outn, "mp3"); return; }
    if (n >= 12 && memcmp(b + 4, "ftyp", 4) == 0) { snprintf(out, outn, "mp4"); return; }
    if (n >= 4 && memcmp(b, "%PDF", 4) == 0) { snprintf(out, outn, "pdf"); return; }
    if (n >= 4 && memcmp(b, "PK\x03\x04", 4) == 0) { snprintf(out, outn, "zip"); return; }
    if (n >= 4 && memcmp(b, "\x7f" "ELF", 4) == 0) { snprintf(out, outn, "elf"); return; }
    if (n >= 2 && b[0] == 0x1f && b[1] == 0x8b) { snprintf(out, outn, "gzip"); return; }
    if (n >= 4 && memcmp(b, "Rar!", 4) == 0) { snprintf(out, outn, "rar"); return; }
    snprintf(out, outn, "unknown");
}

/* 扩展名类别（粗分）：audio/video/image/archive/exec/other */
static const char *fr_ext_kind(const char *name)
{
    const char *dot = strrchr(name, '.');
    if (!dot) return "other";
    static const char *audio[] = { "mp3", "wav", "flac", "ogg", NULL };
    static const char *video[] = { "mp4", "avi", "mkv", "mov", "wmv", NULL };
    static const char *image[] = { "jpg", "jpeg", "png", "gif", "bmp", "webp", NULL };
    static const char *arch[] = { "zip", "rar", "7z", "tar", "gz", "iso", "torrent", NULL };
    static const char *execs[] = { "exe", "dll", "sh", "py", "pl", "ps1", "bat", NULL };
    const char **lists[5] = { audio, video, image, arch, execs };
    const char *names[5] = { "audio", "video", "image", "archive", "exec" };
    for (int i = 0; i < 5; i++)
        for (int j = 0; lists[i][j]; j++)
            if (strcasecmp(dot + 1, lists[i][j]) == 0) return names[i];
    return "other";
}

static const char *fr_magic_kind(const char *magic)
{
    if (strcmp(magic, "mp3") == 0 || strcmp(magic, "wav") == 0) return "audio";
    if (strcmp(magic, "mp4") == 0) return "video";
    if (strcmp(magic, "png") == 0 || strcmp(magic, "jpeg") == 0 || strcmp(magic, "gif") == 0) return "image";
    if (strcmp(magic, "zip") == 0 || strcmp(magic, "gzip") == 0 || strcmp(magic, "rar") == 0) return "archive";
    if (strcmp(magic, "elf") == 0) return "exec";
    return "unknown";
}

/* 扩展名期望的 magic（只列检测器可识别的精确类型；mov 与 mp4 共用
 * ftyp，故 mov 期望 "mp4"；脚本类期望无 magic——含已知 magic 即伪装；
 * 未列出的扩展名（bmp/webp/flac/ogg/avi/mkv/wmv/7z/tar/iso/torrent、
 * exe/dll）无可识别 magic，回退粗类比较）。 */
static const char *fr_ext_expected_magic(const char *name)
{
    const char *dot = strrchr(name, '.');
    if (!dot) return NULL;
    static const struct { const char *ext; const char *magic; } tab[] = {
        { "jpg", "jpeg" }, { "jpeg", "jpeg" }, { "png", "png" },
        { "gif", "gif" }, { "mp3", "mp3" }, { "wav", "wav" },
        { "mp4", "mp4" }, { "mov", "mp4" },
        { "zip", "zip" }, { "rar", "rar" }, { "gz", "gzip" },
        { "sh", "" }, { "py", "" }, { "pl", "" }, { "ps1", "" }, { "bat", "" },
        { NULL, NULL }
    };
    for (int i = 0; tab[i].ext; i++)
        if (strcasecmp(dot + 1, tab[i].ext) == 0) return tab[i].magic;
    return NULL;
}

struct fm_ctx {
    FILE *out;
    int shown;
    long limit;
    int n_suspect;
    int win;
    int truncated; /* P2-22：上限外仍有候选（已截断，非恰好达上限） */
};

static int fm_collect(const char *path, const struct stat *st, void *ctx)
{
    struct fm_ctx *c = ctx;
    if (!S_ISREG(st->st_mode)) return 1;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    int hidden = fr_is_hidden_path(path);
    int media = fr_is_media_ext(base);
    if (!media && !hidden) return 1;
    if (c->shown >= c->limit) { c->truncated = 1; return 0; } /* P2-22 */
    unsigned char head[12];
    size_t hn = 0;
    FILE *f = fopen(path, "rb");
    if (f) { hn = fread(head, 1, sizeof(head), f); fclose(f); }
    char magic[16];
    fr_magic_type(head, hn, magic, sizeof(magic));
    const char *ek = fr_ext_kind(base);
    const char *mk = fr_magic_kind(magic);
    /* 伪装判定须比精确类型，不是粗类（审查 P1）：旧实现只比 audio/
     * video/image/archive/exec 五类，同类互换（jpg 内装 PNG、mp3 内装
     * WAV、zip 内装 RAR、sh 内装 ELF）全漏掉。期望 magic 已列出的按
     * 精确类型比；脚本类遇任何已知 magic 即伪装；未列出的回退粗类。 */
    const char *exp = fr_ext_expected_magic(base);
    int mismatch = 0;
    if (media && strcmp(magic, "unknown") != 0 && strcmp(mk, "unknown") != 0) {
        if (exp) mismatch = strcmp(magic, exp) != 0;
        else mismatch = strcmp(ek, mk) != 0;
    }
    int oversize = st->st_size > (off_t)500 * 1024 * 1024;
    char mt[32], owner[64];
    fr_fmt_time(st->st_mtime, mt, sizeof(mt));
    if (c->win) {
        const char *rel = fr_relpath(path);
        if (!fr_win_user_from_relpath(rel, owner, sizeof(owner)))
            snprintf(owner, sizeof(owner), "unknown");
    } else {
        fr_owner(st->st_uid, owner, sizeof(owner));
    }
    fprintf_term(c->out, "%-19s %-10s %12lld %-7s %-7s %-8s %s%s%s%s\n",
            mt, owner, (long long)st->st_size, ek, magic,
            hidden ? "hidden" : "-",
            path,
            mismatch ? "  <-- SUSPECT: magic 与扩展名不符" : "",
            oversize ? "  <-- NOTE: 异常大文件" : "",
            (!media && hidden) ? "  <-- NOTE: 隐藏文件" : "");
    if (mismatch || oversize) c->n_suspect++;
    char det[128];
    snprintf(det, sizeof(det), "ext_kind=%s magic=%s size=%lld%s%s",
             ek, magic, (long long)st->st_size,
             mismatch ? " MISMATCH" : "", hidden ? " hidden" : "");
    fr_add("find-media", mt, owner, path, det, -1);
    c->shown++;
    return 1;
}

int forensics_run_find_media(const struct forensics_opts *o, FILE *out)
{
    struct fm_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.out = out;
    ctx.limit = o->limit > 0 ? o->limit : 200;
    if (ctx.limit > 5000) ctx.limit = 5000;
    ctx.win = forensics_windows_available();
    fr_walk_stats_reset(); /* P1-4 */
    fprintf_term(out, "find-media：媒体/隐藏文件搜索（只读；magic 只读前 12 字节）\n");
    fprintf_term(out, "%-19s %-10s %12s %-7s %-7s %-8s %s\n",
            "mtime", "owner", "size", "ext", "magic", "hidden", "path");
    if (ctx.win) {
        /* Windows 默认根：用户目录与公共数据；--path 接受 C:/...。 */
        if (o->path) {
            char *r = fr_win_path(o->path);
            char *roots[1];
            roots[0] = r;
            fr_walk_abs_roots(roots, 1, fm_collect, &ctx);
            free(r);
        } else {
            static const char *defroots[] = { "C:/Users", "C:/ProgramData", NULL };
            for (int i = 0; defroots[i]; i++) {
                char *r = fr_win_path(defroots[i]);
                char *roots[1];
                roots[0] = r;
                fr_walk_abs_roots(roots, 1, fm_collect, &ctx);
                free(r);
                if (ctx.shown >= ctx.limit) break;
            }
        }
    } else {
        char *roots[1];
        int nroots = 0;
        if (o->path) { roots[0] = (char *)o->path; nroots = 1; }
        fr_walk_roots(nroots ? roots : NULL, nroots, fm_collect, &ctx);
    }
    /* P2-5：预算触发时注明“部分结果”。 */
    fr_budget_note(out);
    fr_walk_partial_note(out, "find-media"); /* P1-4 */
    if (ctx.truncated) /* P2-22：显示上限截断须明示 */
        fprintf_term(out, "find-media：已截断（达到显示上限 %ld 条，上限外仍有候选，结果不完整）\n",
                     ctx.limit);
    fprintf_term(out, "find-media：共 %d 条（上限 %ld），其中疑似伪装/异常 %d 条\n",
            ctx.shown, ctx.limit, ctx.n_suspect);
    return ctx.shown;
}

/* ---- search ---- */

struct search_ctx {
    FILE *out;
    char *keyword_low;
    int shown;
    long limit;
    long files_scanned;
    long files_skipped_big;
    long files_skipped_bin;
    int win;
};

/* P2-21：UTF-16 解码（LE/BE）为 UTF-8 文本。返回 malloc'd 串或 NULL
 *（非 UTF-16 文本）。判定：BOM 直接认；无 BOM 时要求解码后可打印
 * 比例 >=85%（含 \n\r\t 与多字节 UTF-8），否则按二进制。孤代理/0
 * 码元替换为 U+FFFD，不中断。 */
static void utf8_encode(struct sbuf *sb, unsigned cp)
{
    char b[4];
    if (cp < 0x80) { b[0] = (char)cp; sb_addn(sb, b, 1); }
    else if (cp < 0x800) {
        b[0] = (char)(0xC0 | (cp >> 6)); b[1] = (char)(0x80 | (cp & 0x3F));
        sb_addn(sb, b, 2);
    } else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12)); b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F)); sb_addn(sb, b, 3);
    } else {
        b[0] = (char)(0xF0 | (cp >> 18)); b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[3] = (char)(0x80 | (cp & 0x3F));
        sb_addn(sb, b, 4);
    }
}

static char *utf16_decode(const unsigned char *data, size_t len, int be,
                          int *printable_ratio_ok)
{
    struct sbuf sb;
    sb_init(&sb);
    size_t i = 0;
    long total = 0, printable = 0;
    /* 跳过 BOM */
    if (len >= 2 && ((be && data[0] == 0xFE && data[1] == 0xFF) ||
                     (!be && data[0] == 0xFF && data[1] == 0xFE)))
        i = 2;
    for (; i + 1 < len; i += 2) {
        unsigned u = be ? ((unsigned)data[i] << 8) | data[i + 1]
                        : ((unsigned)data[i + 1] << 8) | data[i];
        unsigned cp = u;
        if (u >= 0xD800 && u <= 0xDBFF && i + 3 < len) {
            unsigned u2 = be ? ((unsigned)data[i + 2] << 8) | data[i + 3]
                             : ((unsigned)data[i + 3] << 8) | data[i + 2];
            if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                cp = 0x10000 + ((u - 0xD800) << 10) + (u2 - 0xDC00);
                i += 2;
            } else cp = 0xFFFD;
        } else if (u >= 0xD800 && u <= 0xDFFF) cp = 0xFFFD;
        total++;
        /* 可打印判定收紧：随机二进制的 16 位单元多落在冷僻区，
         * 只认 ASCII/拉丁/常用标点（<0x2500）、CJK、全角与星平面，
         * 否则真二进制会被误判 UTF-16 文本。 */
        if (cp == '\n' || cp == '\r' || cp == '\t' ||
            (cp >= 0x20 && cp != 0x7F &&
             (cp < 0x2500 || (cp >= 0x4E00 && cp <= 0x9FFF) ||
              (cp >= 0xFF00 && cp <= 0xFFEF) || cp >= 0x10000)))
            printable++;
        if (cp == 0) cp = 0xFFFD;
        utf8_encode(&sb, cp);
    }
    if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
    *printable_ratio_ok = total > 0 && printable * 100 >= total * 85;
    return sb.buf;
}

static int search_file(const char *path, const struct stat *st, struct search_ctx *c)
{
    if (st->st_size > (off_t)FR_MAX_FILE_SCAN_BYTES) {
        c->files_skipped_big++;
        return 1; /* F8：超大文件只跳过本文件，不得停 walk。 */
    }
    /* 疑似3（deep9）：lstat→fopen TOCTOU。POSIX 改 open(O_NOFOLLOW)
     * + fstat 复验常规文件/大小，打开对象与判定对象同一；竞态换成
     * 符号链接时 ELOOP 跳过本文件。Windows 无 O_NOFOLLOW：重解析点
     * 预检后 fopen（代码级，未真机验证）。 */
    FILE *f = NULL;
    long fsize = -1;
#ifndef _WIN32
    {
        int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return 1;
        struct stat fst;
        if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
            fst.st_size > (off_t)FR_MAX_FILE_SCAN_BYTES) {
            close(fd);
            if (fst.st_size > (off_t)FR_MAX_FILE_SCAN_BYTES)
                c->files_skipped_big++;
            return 1;
        }
        fsize = (long)fst.st_size;
        f = fdopen(fd, "rb");
        if (!f) { close(fd); return 1; }
    }
#else
    if (ccs_win_is_reparse_point(path) == 1) return 1;
    f = fopen(path, "rb");
    if (!f) return 1;
    fsize = (long)st->st_size;
#endif
    c->files_scanned++;
    /* 整文件读入（上限 4 MiB 已验）：UTF-16 判定需要全量字节。 */
    unsigned char *data = xmalloc((size_t)(fsize > 0 ? fsize : 1));
    size_t dn = fsize > 0 ? fread(data, 1, (size_t)fsize, f) : 0;
    fclose(f);
    int has_nul = 0;
    for (size_t i = 0; i < dn; i++)
        if (data[i] == 0) { has_nul = 1; break; }
    char *text = NULL;
    const char *enc_tag = "";
    if (!has_nul) {
        text = xmalloc(dn + 1);
        memcpy(text, data, dn);
        text[dn] = '\0';
    } else {
        /* P2-21：含 NUL 先试 UTF-16（BOM 定端序；无 BOM 双试取
         * 可打印比例合格者，LE 优先——Windows 文本以 LE 为主）。 */
        int bom_le = dn >= 2 && data[0] == 0xFF && data[1] == 0xFE;
        int bom_be = dn >= 2 && data[0] == 0xFE && data[1] == 0xFF;
        int ok = 0;
        if (bom_be) {
            text = utf16_decode(data, dn, 1, &ok);
            enc_tag = " [utf16be]";
        } else if (bom_le) {
            text = utf16_decode(data, dn, 0, &ok);
            enc_tag = " [utf16le]";
        } else {
            text = utf16_decode(data, dn, 0, &ok);
            enc_tag = " [utf16le]";
            if (!ok) {
                free(text);
                text = utf16_decode(data, dn, 1, &ok);
                enc_tag = " [utf16be]";
            }
        }
        if (!ok && !bom_le && !bom_be) {
            free(text);
            free(data);
            c->files_skipped_bin++;
            return 1; /* 真二进制只跳过本文件（F8）。 */
        }
    }
    free(data);
    char mt[32], owner[64];
    fr_fmt_time(st->st_mtime, mt, sizeof(mt));
    if (c->win) {
        const char *rel = fr_relpath(path);
        if (!fr_win_user_from_relpath(rel, owner, sizeof(owner)))
            snprintf(owner, sizeof(owner), "unknown");
    } else {
        fr_owner(st->st_uid, owner, sizeof(owner));
    }
    long lineno = 0;
    char *cursor = text;
    while (cursor && *cursor) {
        char *eol = strchr(cursor, '\n');
        size_t llen = eol ? (size_t)(eol - cursor) : strlen(cursor);
        while (llen > 0 && cursor[llen - 1] == '\r') llen--;
        lineno++;
        if (c->shown >= c->limit) break;
        char *line = xstrndup(cursor, llen);
        char *low = xstrdup(line);
        for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
        int hit = strstr(low, c->keyword_low) != NULL;
        free(low);
        if (hit) {
            char snippet[256];
            size_t sl = strlen(line);
            if (sl > 200) { memcpy(snippet, line, 200); snippet[200] = '\0'; }
            else snprintf(snippet, sizeof(snippet), "%s", line);
            char *masked = mask_secrets(snippet);
            fprintf_term(c->out, "%s:%ld: %s  [mtime=%s owner=%s]%s\n",
                    path, lineno, masked, mt, owner, enc_tag);
            free(masked);
            char det[512];
            snprintf(det, sizeof(det), "line=%ld snippet=%s", lineno, snippet);
            fr_add("search", mt, owner, path, det, -1);
            c->shown++;
        }
        free(line);
        cursor = eol ? eol + 1 : NULL;
    }
    free(text);
    return c->shown < c->limit;
}

static int search_collect(const char *path, const struct stat *st, void *ctx)
{
    if (!S_ISREG(st->st_mode)) return 1;
    return search_file(path, st, ctx);
}

int forensics_run_search(const struct forensics_opts *o, FILE *out)
{
    if (!o->keyword || !*o->keyword) {
        fprintf_term(out, "search：需要关键字参数（用法：forensics search <keyword> [--path DIR] [--limit N]）\n");
        return -1;
    }
    struct search_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.out = out;
    ctx.limit = o->limit > 0 ? o->limit : FR_MAX_MATCHES_DEFAULT;
    if (ctx.limit > 5000) ctx.limit = 5000;
    ctx.keyword_low = xstrdup(o->keyword);
    for (char *p = ctx.keyword_low; *p; p++) *p = (char)tolower((unsigned char)*p);
    ctx.win = forensics_windows_available();
    fr_walk_stats_reset();
    if (o->path) {
        /* A8（deep8）：显式起点不可访问是调用方错误，不是“零匹配”。
         * 旧代码静默走空 walk，输出“共 0 处匹配；已扫文件 0”退出 0。
         * 此处按与 walk 同一口径映射路径（假根 fr_rooted / Windows
         * fr_win_path）后预检：不存在、或为目录但打不开，一律失败
         * 返回 -1（forensics_cmd 映为退出 1）。单文件根是合法起点，
         * 只校验存在性，不要求是目录。 */
        char *probe = ctx.win ? fr_win_path(o->path) : fr_rooted(o->path);
        struct stat pst;
        if (lstat(probe, &pst) != 0) {
            fprintf_term(out, "search：起点不可访问：%s（%s）\n",
                         o->path, strerror(errno));
            free(probe);
            free(ctx.keyword_low);
            return -1;
        }
        if (S_ISDIR(pst.st_mode)) {
            DIR *pd = opendir(probe);
            if (!pd) {
                fprintf_term(out, "search：起点不可读：%s（%s）\n",
                             o->path, strerror(errno));
                free(probe);
                free(ctx.keyword_low);
                return -1;
            }
            closedir(pd);
        }
        free(probe);
    }
    fprintf_term(out, "search：关键字 \"%s\"（大小写不敏感；单文件上限 %u 字节，"
                 "匹配上限 %ld）\n",
            o->keyword, FR_MAX_FILE_SCAN_BYTES, ctx.limit);
    if (o->path) {
        if (ctx.win) {
            char *r = fr_win_path(o->path);
            char *roots[1];
            roots[0] = r;
            fr_walk_abs_roots(roots, 1, search_collect, &ctx);
            free(r);
        } else {
            char *roots[1];
            roots[0] = (char *)o->path;
            fr_walk_roots(roots, 1, search_collect, &ctx);
        }
    } else if (ctx.win) {
        /* Windows 默认范围：用户目录与公共数据（全盘太吵且慢）。 */
        static const char *defroots[] = { "C:/Users", "C:/ProgramData", NULL };
        for (int i = 0; defroots[i]; i++) {
            char *r = fr_win_path(defroots[i]);
            char *roots[1];
            roots[0] = r;
            fr_walk_abs_roots(roots, 1, search_collect, &ctx);
            free(r);
            if (ctx.shown >= ctx.limit) break;
        }
    } else {
        /* 默认范围：home、etc、tmp、root 家目录、var/www（全盘太吵且慢，
         * 用 --path 可扩大到任意范围）。 */
        static const char *defroots[] = { "/home", "/etc", "/tmp", "/root", "/var/www", NULL };
        for (int i = 0; defroots[i]; i++) {
            char *roots[1];
            roots[0] = (char *)defroots[i];
            fr_walk_roots(roots, 1, search_collect, &ctx);
            if (ctx.shown >= ctx.limit) break;
        }
    }
    /* P2-5：预算触发时注明“部分结果”。 */
    fr_budget_note(out);
    fprintf_term(out, "search：共 %d 处匹配；已扫文件 %ld，跳过超大 %ld、二进制 %ld\n",
            ctx.shown, ctx.files_scanned, ctx.files_skipped_big, ctx.files_skipped_bin);
    /* A8（deep8）+ P1-4：子树不可读或命中遍历上限时标为部分结果
     *（共用 fr_walk_partial_note）。部分结果仍返回匹配数（退出 0）：
     * 不可读子树是环境事实而非本次调用失败，失败口径只留给显式
     * 起点不可访问。 */
    fr_walk_partial_note(out, "search");
    free(ctx.keyword_low);
    return ctx.shown;
}

/* ---- startup ---- */

static void startup_print_file(FILE *out, const char *label, const char *rooted,
                               const char *user, int show_suspicious_lines)
{
    char *buf = NULL;
    if (eng_read(rooted, &buf, NULL) != 0) return;
    char mt[32] = "unknown";
    struct stat st;
    if (stat(rooted, &st) == 0) fr_fmt_time(st.st_mtime, mt, sizeof(mt));
    char *save = NULL;
    int lines = 0;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t || *t == '#') continue;
        lines++;
        int susp = show_suspicious_lines &&
                   (strstr(t, "curl") || strstr(t, "wget") || strstr(t, "nc ") ||
                    strstr(t, "ncat") || strstr(t, "netcat") || strstr(t, "python") ||
                    strstr(t, "perl") || strstr(t, "/tmp/") || strstr(t, "/dev/shm") ||
                    strstr(t, "/dev/tcp") || strstr(t, "base64"));
        /* M5 deep：fileless 命令链（解释器 + 远程/编码载荷）只报告、
         * 不判定为确定后门；fileless 行即使不在可疑子串表里也列出。 */
        char fl_kind[48] = "";
        int fileless = forensics_fileless_classify(t, fl_kind, sizeof(fl_kind));
        if (fileless) susp = 1;
        if (show_suspicious_lines && !susp) continue;
        fprintf_term(out, "  [%s] user=%s mtime=%s %s%s%s%s\n", label, user, mt, t,
                susp ? "  <-- SUSPECT" : "",
                fileless ? "  <-- FILELESS-CANDIDATE: " : "",
                fileless ? fl_kind : "");
        if (fileless)
            fprintf_term(out, "      （fileless 模式标记：只报告，不判定为确定后门；"
                         "合法管理脚本可能相同形态）\n");
        char det[320];
        snprintf(det, sizeof(det), "%s: %s%s%s", label, t,
                 fileless ? " fileless=" : "", fileless ? fl_kind : "");
        fr_add("startup", mt, user, rooted, det, -1);
    }
    if (lines == 0)
        fprintf_term(out, "  [%s] user=%s mtime=%s %s（空文件/仅注释）\n", label, user, mt, rooted);
    free(buf);
}

/* 列目录内文件并读内容：此前只列文件名、不读内容，cron.d 的后门行
 * 既不显示、也不进条目表，Guesser 的 backdoor pattern 只能看到标签
 * "cron.d"（置信度 0.30、无命令文本）。show_suspicious_lines 语义同
 * startup_print_file：crontab 格式目录传 0（全行），脚本目录传 1
 *（只印可疑行，避免整段转储脚本）。 */
static void startup_list_dir(FILE *out, const char *label, const char *rooted_dir,
                             const char *user, int show_suspicious_lines)
{
    char **names = NULL;
    size_t n = 0;
    if (eng_listdir(rooted_dir, &names, &n) != 0) return;
    for (size_t i = 0; i < n; i++) {
        char *child = str_fmt("%s/%s", rooted_dir, names[i]);
        struct stat st;
        char mt[32] = "unknown", owner[64] = "unknown";
        if (lstat(child, &st) == 0) {
            fr_fmt_time(st.st_mtime, mt, sizeof(mt));
            fr_owner(st.st_uid, owner, sizeof(owner));
        }
        fprintf_term(out, "  [%s] user=%s mtime=%s owner=%s %s\n",
                label, user, mt, owner, child);
        fr_add("startup", mt, owner, child, label, -1);
        startup_print_file(out, label, child, user, show_suspicious_lines);
        free(child);
    }
    eng_listdir_free(names, n);
}

/* M5 deep：systemd timer 链与 path 触发关联。
 * 单元表内先收集 .service/.timer/.path，再输出 timer→service、
 * path→service 的关联行：
 *   timer-chain：timer 有 OnCalendar/OnBootSec/OnUnitActiveSec 等触发
 *     行，Unit=<svc>（缺省为同名 .service）指向本目录内已列出的
 *     service 时输出链；Unit 指向目录外/不存在时写 unknown，不猜测。
 *   path-trigger：.path 的 PathExists/PathChanged/PathModified 指向
 *     的被监视路径与 Unit=<svc> 关联输出。
 * 链本身是中性事实（合法定时任务也有链），只输出关联、不标 SUSPECT；
 * 可疑性由 service 的 ExecStart 命令（fileless/可疑标记）决定。 */
struct fr_sysd_unit {
    char name[128];
    int kind; /* 0=service, 1=timer, 2=path */
    char execs[512];
    char unit[128];    /* Unit= 目标（timer/path）；空=缺省同名 service */
    char triggers[256]; /* timer 触发行摘要 */
    char watches[256];  /* path 监视路径摘要 */
};

static void startup_systemd_dir(FILE *out, const char *rooted_dir)
{
    char **names = NULL;
    size_t n = 0;
    if (eng_listdir(rooted_dir, &names, &n) != 0) return;
    struct fr_sysd_unit *units = NULL;
    int nu = 0, ucap = 0;
    for (size_t i = 0; i < n; i++) {
        const char *nm = names[i];
        size_t l = strlen(nm);
        int kind = -1;
        if (l > 8 && strcmp(nm + l - 8, ".service") == 0) kind = 0;
        else if (l > 6 && strcmp(nm + l - 6, ".timer") == 0) kind = 1;
        else if (l > 5 && strcmp(nm + l - 5, ".path") == 0) kind = 2;
        if (kind < 0) continue;
        char *child = str_fmt("%s/%s", rooted_dir, nm);
        char *buf = NULL;
        char execs[512] = "";
        char unit[128] = "";
        char triggers[256] = "";
        char watches[256] = "";
        if (eng_read(child, &buf, NULL) == 0) {
            char *save = NULL;
            for (char *line = strtok_r(buf, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                char *t = trim(line);
                if (starts_with(t, "ExecStart=") || starts_with(t, "ExecStartPre=") ||
                    starts_with(t, "OnCalendar=") || starts_with(t, "OnBootSec=") ||
                    starts_with(t, "OnUnitActiveSec=") ||
                    starts_with(t, "OnActiveSec=")) {
                    strncat(execs, t, sizeof(execs) - strlen(execs) - 2);
                    strncat(execs, "; ", sizeof(execs) - strlen(execs) - 2);
                    if (starts_with(t, "OnCalendar=") || starts_with(t, "OnBootSec=") ||
                        starts_with(t, "OnUnitActiveSec=") ||
                        starts_with(t, "OnActiveSec=")) {
                        strncat(triggers, t, sizeof(triggers) - strlen(triggers) - 2);
                        strncat(triggers, "; ", sizeof(triggers) - strlen(triggers) - 2);
                    }
                } else if (starts_with(t, "Unit=")) {
                    snprintf(unit, sizeof(unit), "%s", trim(t + 5));
                } else if (starts_with(t, "PathExists=") ||
                           starts_with(t, "PathChanged=") ||
                           starts_with(t, "PathModified=")) {
                    strncat(watches, t, sizeof(watches) - strlen(watches) - 2);
                    strncat(watches, "; ", sizeof(watches) - strlen(watches) - 2);
                }
            }
            free(buf);
        }
        struct stat st;
        char mt[32] = "unknown";
        if (lstat(child, &st) == 0) fr_fmt_time(st.st_mtime, mt, sizeof(mt));
        fprintf_term(out, "  [systemd] mtime=%s %s %s\n", mt, child,
                execs[0] ? execs : "(无 ExecStart/触发器行)");
        fr_add("startup", mt, "unknown", child, execs[0] ? execs : "systemd unit", -1);
        if (nu == ucap) {
            ucap = ucap ? ucap * 2 : 16;
            units = xrealloc(units, (size_t)ucap * sizeof(*units));
        }
        struct fr_sysd_unit *u = &units[nu++];
        memset(u, 0, sizeof(*u));
        snprintf(u->name, sizeof(u->name), "%s", nm);
        u->kind = kind;
        snprintf(u->execs, sizeof(u->execs), "%s", execs);
        snprintf(u->unit, sizeof(u->unit), "%s", unit);
        snprintf(u->triggers, sizeof(u->triggers), "%s", triggers);
        snprintf(u->watches, sizeof(u->watches), "%s", watches);
        free(child);
    }
    eng_listdir_free(names, n);
    /* 关联行：timer 链与 path 触发。 */
    for (int i = 0; i < nu; i++) {
        struct fr_sysd_unit *u = &units[i];
        if (u->kind == 1) {
            /* timer 的 Unit 缺省为同名 .service。 */
            char target[128];
            if (u->unit[0]) {
                snprintf(target, sizeof(target), "%s", u->unit);
            } else {
                size_t nl = strlen(u->name);
                if (nl > 6) {
                    memcpy(target, u->name, nl - 6);
                    target[nl - 6] = '\0';
                    strncat(target, ".service", sizeof(target) - strlen(target) - 1);
                } else {
                    snprintf(target, sizeof(target), "unknown");
                }
            }
            const struct fr_sysd_unit *svc = NULL;
            for (int j = 0; j < nu; j++)
                if (units[j].kind == 0 && strcmp(units[j].name, target) == 0)
                    svc = &units[j];
            if (svc) {
                fprintf_term(out, "  [timer-chain] timer=%s -> service=%s exec=%s "
                             "trigger=%s（systemd timer 链）\n",
                        u->name, target, svc->execs[0] ? svc->execs : "unknown",
                        u->triggers[0] ? u->triggers : "unknown");
                char det[640];
                snprintf(det, sizeof(det), "timer-chain %s -> %s exec=%s",
                         u->name, target, svc->execs[0] ? svc->execs : "unknown");
                fr_add("startup", "unknown", "unknown", u->name, det, -1);
            } else {
                fprintf_term(out, "  [timer-chain?] timer=%s unit=%s（service 未在本目录，"
                             "unknown） trigger=%s\n",
                        u->name, target,
                        u->triggers[0] ? u->triggers : "unknown");
            }
        } else if (u->kind == 2) {
            char target[128];
            if (u->unit[0]) {
                snprintf(target, sizeof(target), "%s", u->unit);
            } else {
                size_t nl = strlen(u->name);
                if (nl > 5) {
                    memcpy(target, u->name, nl - 5);
                    target[nl - 5] = '\0';
                    strncat(target, ".service", sizeof(target) - strlen(target) - 1);
                } else {
                    snprintf(target, sizeof(target), "unknown");
                }
            }
            const struct fr_sysd_unit *svc = NULL;
            for (int j = 0; j < nu; j++)
                if (units[j].kind == 0 && strcmp(units[j].name, target) == 0)
                    svc = &units[j];
            fprintf_term(out, "  [path-trigger] path-unit=%s watches=%s -> service=%s "
                         "exec=%s（systemd 路径触发）\n",
                    u->name, u->watches[0] ? u->watches : "unknown", target,
                    svc && svc->execs[0] ? svc->execs : "unknown");
            char det[640];
            snprintf(det, sizeof(det), "path-trigger %s watches=%s -> %s",
                     u->name, u->watches[0] ? u->watches : "unknown", target);
            fr_add("startup", "unknown", "unknown", u->name, det, -1);
        }
    }
    free(units);
}

/* Windows 持久化（只读，M4-B1）：Run 键、Startup 文件夹、计划任务、服务。
 * 探测通道与 src/vendor/windows/checks.c 同源（reg query Run 键、
 * schtasks /query /fo LIST /v、Startup 文件夹枚举、服务枚举），只做
 * 只读列举，不复用其 fix。假根夹具文件：
 *   C/Windows/runkeys.txt —— reg query 输出格式行（"名 REG_SZ 数据"）
 *   C/Windows/schtasks.txt —— schtasks /query /fo LIST /v 块格式
 *   C/Windows/services.txt —— 每行 "名|状态|启动类型|二进制路径" */

/* M5 deep：伪装名服务/任务耦合（取证线索面，只输出候选，不修）。
 * 已知系统名表（Windows 系统服务/进程名，不含 .exe 后缀）。
 * 判定：名称（去 .exe 后缀）与某系统名编辑距离为 1..2（距离 0 是
 * 同名，属“二进制替换”另一信号，本函数不报），且路径证据不一致
 * （路径非空，且位于用户可写目录，或不在系统目录）时才标候选。
 * 误报面：企业代理/定制服务可能与系统名相近——候选须人工核对路径
 * 与签名，不得仅凭名字判定。 */
static const char *k_fr_system_names[] = {
    "svchost", "spoolsv", "spooler", "lsass", "csrss", "smss", "winlogon",
    "wininit", "services", "dllhost", "taskhostw", "taskhost", "explorer",
    "searchindexer", "audiodg", "dwm", "fontdrvhost", "sihost", "ctfmon",
    "lsm", "sppsvc", "trustedinstaller", NULL
};

/* 路径证据是否不一致：空路径返回 0（unknown，不判定）；用户可写目录
 * 或非系统目录返回 1；System32/SysWOW64/Program Files 下返回 0。 */
static int fr_win_path_inconsistent(const char *path)
{
    if (!path || !*path || strcmp(path, "unknown") == 0) return 0;
    char *low = fr_lower_dup(path);
    int bad = strstr(low, "\\users\\") != NULL || strstr(low, "\\temp\\") != NULL ||
              strstr(low, "\\tmp\\") != NULL || strstr(low, "appdata") != NULL ||
              strstr(low, "\\programdata\\") != NULL || strstr(low, "\\public\\") != NULL ||
              strstr(low, "\\downloads\\") != NULL;
    int system_dir = strstr(low, "\\windows\\system32") != NULL ||
                     strstr(low, "\\windows\\syswow64") != NULL ||
                     strstr(low, "\\program files") != NULL;
    free(low);
    if (bad) return 1;
    return !system_dir;
}

/* 伪装名判定：返回最接近的系统名（out_sys）与距离；无候选返回 0。
 * name 为服务/任务名（任务名取最后一段），path 为二进制/命令行路径。 */
static int fr_win_masquerade(const char *name, const char *path,
                             char *out_sys, size_t out_n, int *dist_out)
{
    if (!name || !*name) return 0;
    /* 任务名取最后一段；去 .exe 后缀。 */
    const char *base = name;
    for (const char *p = name; *p; p++)
        if (*p == '\\' || *p == '/') base = p + 1;
    char clean[128];
    snprintf(clean, sizeof(clean), "%s", base);
    size_t cl = strlen(clean);
    if (cl > 4 && strcasecmp(clean + cl - 4, ".exe") == 0) clean[cl - 4] = '\0';
    if (!*clean) return 0;
    int best = 1 << 20;
    const char *best_name = NULL;
    for (int i = 0; k_fr_system_names[i]; i++) {
        int d = forensics_name_distance(clean, k_fr_system_names[i]);
        if (d < best) {
            best = d;
            best_name = k_fr_system_names[i];
        }
    }
    if (!best_name || best < 1 || best > 2) return 0;
    if (!fr_win_path_inconsistent(path)) return 0;
    if (out_sys && out_n > 0) snprintf(out_sys, out_n, "%s", best_name);
    if (dist_out) *dist_out = best;
    return 1;
}

/* fileless 注记后缀（供 runkeys/tasks/services/WMI 共用；非 fileless
 * 时返回空串，调用方按需打印）。 */
static void fr_fileless_suffix(const char *cmd, char *buf, size_t n)
{
    buf[0] = '\0';
    char kind[48] = "";
    if (forensics_fileless_classify(cmd, kind, sizeof(kind)))
        snprintf(buf, n, "  <-- FILELESS-CANDIDATE: %s（只报告，不判定为确定"
                         "后门；合法管理脚本可能相同形态）",
                 kind);
}

static int fr_win_runkeys_text(FILE *out, const char *text, const char *source)
{
    int n = 0;
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || strstr(p, "REG_") == NULL) continue;
        char name[256], type[64];
        const char *q = p;
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(name) - 1) name[tl++] = *q++;
        name[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(type) - 1) type[tl++] = *q++;
        type[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (strcmp(name, "(Default)") == 0) continue;
        int susp = fr_win_suspicious_cmd(q);
        char fl[256] = "";
        fr_fileless_suffix(q, fl, sizeof(fl));
        fprintf_term(out, "  [run-key] source=%s name=%s data=%s%s%s\n", source, name, q,
                susp ? "  <-- SUSPECT" : "", fl);
        char det[640];
        snprintf(det, sizeof(det), "run-key %s = %s%s%s", name, q,
                 fl[0] ? " " : "", fl[0] ? fl : "");
        fr_add("startup", "unknown", "unknown", source, det, -1);
        n++;
    }
    free(copy);
    return n;
}

static int fr_win_tasks_text(FILE *out, const char *text)
{
    int n = 0;
    char *copy = xstrdup(text);
    char *save = NULL;
    char *cur_name = NULL, *cur_run = NULL;
    for (char *line = strtok_r(copy, "\n", &save); ; line = strtok_r(NULL, "\n", &save)) {
        int flush = 0;
        if (!line) flush = 1;
        else if (strstr(line, "TaskName:") == line) flush = 1;
        if (flush && cur_name) {
            int susp = fr_win_suspicious_cmd(cur_run ? cur_run : "");
            char fl[256] = "";
            fr_fileless_suffix(cur_run ? cur_run : "", fl, sizeof(fl));
            char sysname[64] = "";
            int mdist = 0;
            int masq = fr_win_masquerade(cur_name, cur_run ? cur_run : "",
                                         sysname, sizeof(sysname), &mdist);
            fprintf_term(out, "  [sched-task] name=%s run=%s%s%s%s\n",
                    cur_name, cur_run ? cur_run : "",
                    susp ? "  <-- SUSPECT" : "", fl,
                    masq ? "  <-- MASQUERADE-CANDIDATE" : "");
            if (masq)
                fprintf_term(out, "      （伪装名候选：任务名 ~ 系统名 %s，距离 %d，"
                             "路径证据不一致；只输出候选，不判定；企业代理/"
                             "定制服务可能同名）\n", sysname, mdist);
            char det[640];
            snprintf(det, sizeof(det), "sched-task %s run=%s%s%s",
                     cur_name, cur_run ? cur_run : "",
                     fl[0] ? " " : "", fl[0] ? fl : "");
            fr_add("startup", "unknown", "unknown", cur_name, det, -1);
            free(cur_name);
            free(cur_run);
            cur_name = NULL;
            cur_run = NULL;
            n++;
        }
        if (!line) break;
        if (strstr(line, "TaskName:") == line) {
            const char *v = line + strlen("TaskName:");
            while (*v == ' ' || *v == '\t') v++;
            free(cur_name);
            cur_name = xstrdup(trim((char *)v));
        } else if (strstr(line, "Task To Run:") == line) {
            const char *v = line + strlen("Task To Run:");
            while (*v == ' ' || *v == '\t') v++;
            free(cur_run);
            cur_run = xstrdup(trim((char *)v));
        }
    }
    free(cur_name);
    free(cur_run);
    free(copy);
    return n;
}

static int fr_win_services_text(FILE *out, const char *text)
{
    int n = 0;
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t) continue;
        /* "名|状态|启动类型|二进制路径"（真实 PowerShell 枚举无路径时末段为空）。 */
        char *f[4] = { NULL, NULL, NULL, NULL };
        char *sv = NULL;
        int nf = 0;
        for (char *tok = strtok_r(t, "|", &sv); tok && nf < 4;
             tok = strtok_r(NULL, "|", &sv))
            f[nf++] = tok;
        if (nf < 1) continue;
        const char *path = nf >= 4 ? f[3] : "";
        int susp = 0;
        char why[128] = "";
        if (path && *path) {
            char *low = xstrdup(path);
            for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
            if (strstr(low, "\\users\\") || strstr(low, "\\temp\\") ||
                strstr(low, "appdata") || strstr(low, "\\tmp\\")) {
                susp = 1;
                snprintf(why, sizeof(why), "二进制在用户可写目录");
            }
            free(low);
        }
        char fl[256] = "";
        fr_fileless_suffix(path, fl, sizeof(fl));
        char sysname[64] = "";
        int mdist = 0;
        int masq = fr_win_masquerade(f[0], path, sysname, sizeof(sysname), &mdist);
        fprintf_term(out, "  [service] name=%s status=%s start=%s path=%s%s%s%s%s\n",
                f[0], nf >= 2 ? f[1] : "unknown", nf >= 3 ? f[2] : "unknown",
                (path && *path) ? path : "unknown",
                susp ? "  <-- SUSPECT: " : "", susp ? why : "", fl,
                masq ? "  <-- MASQUERADE-CANDIDATE" : "");
        if (masq)
            fprintf_term(out, "      （伪装名候选：服务名 ~ 系统名 %s，距离 %d，"
                         "路径证据不一致；只输出候选，不判定；企业代理/"
                         "定制服务可能同名，需与 win_service_baseline 交叉核对）\n",
                    sysname, mdist);
        char det[640];
        snprintf(det, sizeof(det), "service %s status=%s path=%s%s%s",
                 f[0], nf >= 2 ? f[1] : "unknown", (path && *path) ? path : "unknown",
                 fl[0] ? " " : "", fl[0] ? fl : "");
        fr_add("startup", "unknown", "unknown", (path && *path) ? path : f[0], det, -1);
        n++;
    }
    free(copy);
    return n;
}

/* ---- M5 deep：WMI event subscription / Run 键变体 ---- */

/* WMI 三元组解析（只读）。两种输入格式：
 * (a) 夹具 C:/Windows/wmi.txt：
 *     Filter: Name=<名> Query=<WQL>
 *     Consumer: Name=<名> CommandLine=<命令行>
 *     Binding: Filter=<名> Consumer=<名>
 * (b) 真实 Windows：powershell Get-CimInstance root/subscription
 *     __EventFilter/__EventConsumer/__FilterToConsumerBinding
 *     | Format-List 的 "Name : ..."/"Query : ..."/"CommandLineTemplate : ..."/
 *     "Filter : ..."/"Consumer : ..." 行（Binding 的 Filter/Consumer 值为
 *     __EventFilter.Name="<名>" 形式的对象引用）。
 * 语义：filter+consumer+binding 三者齐备才算完整订阅（WMI-TRIPLE，
 * status=complete）；缺任一者为孤儿（WMI-ORPHAN，只报告、不当作订阅）。
 * 命令行经 fileless 分类；完整三元组进 startup 条目表（供 Guesser
 * backdoor pattern 消费），孤儿只打印。返回完整三元组数。 */
struct fr_wmi_filter { char name[128]; char query[512]; int bound; };
struct fr_wmi_consumer { char name[128]; char cmd[512]; int bound; };
struct fr_wmi_binding { char filter[128]; char consumer[128]; };

static void fr_wmi_extract_name(const char *v, char *out, size_t n)
{
    out[0] = '\0';
    if (!v) return;
    const char *q = strstr(v, "Name=\"");
    if (q) {
        q += 6;
        const char *e = strchr(q, '"');
        size_t len = e ? (size_t)(e - q) : strlen(q);
        if (len >= n) len = n - 1;
        memcpy(out, q, len);
        out[len] = '\0';
        return;
    }
    q = strstr(v, "Name=");
    if (q) {
        q += 5;
        const char *e = q;
        while (*e && *e != ',' && *e != ' ' && *e != '"') e++;
        size_t len = (size_t)(e - q);
        if (len >= n) len = n - 1;
        memcpy(out, q, len);
        out[len] = '\0';
        return;
    }
    /* 纯名：取 trim 后的值（去掉末尾的 \r 空格）。 */
    char *t = trim((char *)v);
    snprintf(out, n, "%s", t);
}

static int fr_wmi_add_filter(struct fr_wmi_filter *v, int *n, const char *name,
                             const char *query)
{
    if (*n >= 16 || !name || !*name) return 0;
    for (int i = 0; i < *n; i++)
        if (strcmp(v[i].name, name) == 0) return 0;
    snprintf(v[*n].name, sizeof(v[*n].name), "%s", name);
    snprintf(v[*n].query, sizeof(v[*n].query), "%s", query ? query : "");
    v[*n].bound = 0;
    (*n)++;
    return 1;
}

static int fr_wmi_add_consumer(struct fr_wmi_consumer *v, int *n,
                               const char *name, const char *cmd)
{
    if (*n >= 16 || !name || !*name) return 0;
    for (int i = 0; i < *n; i++)
        if (strcmp(v[i].name, name) == 0) return 0;
    snprintf(v[*n].name, sizeof(v[*n].name), "%s", name);
    snprintf(v[*n].cmd, sizeof(v[*n].cmd), "%s", cmd ? cmd : "");
    v[*n].bound = 0;
    (*n)++;
    return 1;
}

static int fr_win_wmi_text(FILE *out, const char *text)
{
    struct fr_wmi_filter filters[16];
    struct fr_wmi_consumer consumers[16];
    struct fr_wmi_binding bindings[16];
    int nf = 0, nc = 0, nb = 0;
    char *copy = xstrdup(text);
    char pending_name[128] = "";
    char pending_bfilter[128] = "";
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t) continue;
        if (starts_with(t, "Filter:")) {
            /* 夹具式：Filter: Name=X Query=... */
            char *nv = strstr(t, "Name=");
            char *qv = strstr(t, "Query=");
            if (nv) {
                char nm[128] = "";
                nv += 5;
                char *e = nv;
                while (*e && *e != ' ' && *e != '\t') e++;
                size_t ll = (size_t)(e - nv);
                if (ll >= sizeof(nm)) ll = sizeof(nm) - 1;
                memcpy(nm, nv, ll);
                nm[ll] = '\0';
                fr_wmi_add_filter(filters, &nf, nm, qv ? qv + 6 : "");
            }
        } else if (starts_with(t, "Consumer:")) {
            char *nv = strstr(t, "Name=");
            char *cv = strstr(t, "CommandLine=");
            if (!cv) cv = strstr(t, "CommandLineTemplate=");
            if (nv) {
                char nm[128] = "";
                nv += 5;
                char *e = nv;
                while (*e && *e != ' ' && *e != '\t') e++;
                size_t ll = (size_t)(e - nv);
                if (ll >= sizeof(nm)) ll = sizeof(nm) - 1;
                memcpy(nm, nv, ll);
                nm[ll] = '\0';
                const char *cmd = "";
                if (cv) {
                    cmd = strstr(cv, "=") + 1;
                    while (*cmd == ' ') cmd++;
                }
                fr_wmi_add_consumer(consumers, &nc, nm, cmd);
            }
        } else if (starts_with(t, "Binding:")) {
            char *fv = strstr(t, "Filter=");
            char *cv = strstr(t, "Consumer=");
            if (fv && cv && nb < 16) {
                char fn[128] = "", cn[128] = "";
                fr_wmi_extract_name(fv + 7, fn, sizeof(fn));
                fr_wmi_extract_name(cv + 9, cn, sizeof(cn));
                /* 夹具式 Filter= 后可能跟 "EvilFilter Consumer=..."：截断。 */
                char *sp = strchr(fn, ' ');
                if (sp) *sp = '\0';
                sp = strchr(cn, ' ');
                if (sp) *sp = '\0';
                snprintf(bindings[nb].filter, sizeof(bindings[nb].filter), "%s", fn);
                snprintf(bindings[nb].consumer, sizeof(bindings[nb].consumer), "%s", cn);
                nb++;
            }
        } else if (starts_with(t, "Name :")) {
            snprintf(pending_name, sizeof(pending_name), "%s", trim(t + 6));
        } else if (starts_with(t, "Query :")) {
            fr_wmi_add_filter(filters, &nf, pending_name, trim(t + 7));
        } else if (starts_with(t, "CommandLineTemplate :")) {
            fr_wmi_add_consumer(consumers, &nc, pending_name, trim(t + 21));
        } else if (starts_with(t, "Filter :")) {
            fr_wmi_extract_name(trim(t + 8), pending_bfilter,
                                sizeof(pending_bfilter));
        } else if (starts_with(t, "Consumer :")) {
            if (pending_bfilter[0] && nb < 16) {
                char cn[128] = "";
                fr_wmi_extract_name(trim(t + 10), cn, sizeof(cn));
                snprintf(bindings[nb].filter, sizeof(bindings[nb].filter), "%s",
                         pending_bfilter);
                snprintf(bindings[nb].consumer, sizeof(bindings[nb].consumer), "%s", cn);
                nb++;
                pending_bfilter[0] = '\0';
            }
        }
    }
    free(copy);
    int ncomplete = 0;
    for (int i = 0; i < nb; i++) {
        struct fr_wmi_filter *f = NULL;
        struct fr_wmi_consumer *c = NULL;
        for (int k = 0; k < nf; k++)
            if (strcmp(filters[k].name, bindings[i].filter) == 0) f = &filters[k];
        for (int k = 0; k < nc; k++)
            if (strcmp(consumers[k].name, bindings[i].consumer) == 0) c = &consumers[k];
        if (f && c) {
            f->bound = 1;
            c->bound = 1;
            ncomplete++;
            int susp = fr_win_suspicious_cmd(c->cmd);
            char fl[256] = "";
            fr_fileless_suffix(c->cmd, fl, sizeof(fl));
            fprintf_term(out, "  [wmi-triple] filter=%s consumer=%s command=%s "
                         "status=complete%s%s\n",
                    f->name, c->name, c->cmd,
                    susp ? "  <-- SUSPECT" : "", fl);
            if (fl[0])
                fprintf_term(out, "      （fileless 模式标记：只报告，不判定为确定后门；"
                             "合法管理脚本/企业监控代理可能相同形态）\n");
            char det[1024];
            snprintf(det, sizeof(det), "wmi-triple filter=%s consumer=%s cmd=%s%s%s",
                     f->name, c->name, c->cmd, fl[0] ? " " : "",
                     fl[0] ? fl : "");
            fr_add("startup", "unknown", "unknown", "WMI", det, -1);
        } else {
            fprintf_term(out, "  [wmi-triple] filter=%s consumer=%s status=incomplete"
                         "(missing %s%s)（Binding 引用了不存在的 %s，不构成订阅）\n",
                    bindings[i].filter, bindings[i].consumer,
                    f ? "" : "filter", (!f && !c) ? "+" : "",
                    f ? "consumer" : "filter");
        }
    }
    for (int k = 0; k < nf; k++) {
        if (filters[k].bound) continue;
        fprintf_term(out, "  [wmi-orphan] filter=%s query=%s（无 Binding，未构成订阅）\n",
                filters[k].name, filters[k].query);
    }
    for (int k = 0; k < nc; k++) {
        if (consumers[k].bound) continue;
        fprintf_term(out, "  [wmi-orphan] consumer=%s command=%s（无 Binding，未构成订阅）\n",
                consumers[k].name, consumers[k].cmd);
    }
    if (nf == 0 && nc == 0 && nb == 0)
        fprintf_term(out, "  （WMI 订阅：未发现 filter/consumer/binding 记录）\n");
    return ncomplete;
}

/* IFEO 调试器劫持解析（只读）。两种行式：
 * (a) reg query 子键输出：HKEY_...\\Image File Execution Options\\<映像>
 *     头行 + 缩进 "Debugger    REG_SZ    <命令>" 行；
 * (b) 紧凑单行："ImageFileExecutionOptions\\<映像>\\Debugger    REG_SZ    <命令>"。
 * 判定：调试器在 System32/SysWOW64 内 → 不标 SUSPECT（合法调试器配置
 * 也可能出现，注记人工核对）；在系统目录外 → SUSPECT。返回条目数。 */
static int fr_win_ifeo_text(FILE *out, const char *text)
{
    int n = 0;
    char *copy = xstrdup(text);
    char cur_image[128] = "";
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t) continue;
        /* 两种字面量："Image File Execution Options"（reg query 输出）
         * 与 "ImageFileExecutionOptions"（紧凑单行式）。 */
        const char *ifeo = NULL;
        size_t ifeo_len = 0;
        const char *s1 = strstr(t, "Image File Execution Options");
        const char *s2 = strstr(t, "ImageFileExecutionOptions");
        if (s1) {
            ifeo = s1;
            ifeo_len = strlen("Image File Execution Options");
        } else if (s2) {
            ifeo = s2;
            ifeo_len = strlen("ImageFileExecutionOptions");
        }
        if (ifeo && strstr(t, "Debugger") == NULL) {
            const char *img = ifeo + ifeo_len;
            if (*img == '\\') img++;
            snprintf(cur_image, sizeof(cur_image), "%s", img);
            continue;
        }
        if (strstr(t, "Debugger") == NULL || strstr(t, "REG_") == NULL) continue;
        const char *reg = strstr(t, "REG_SZ");
        if (!reg) continue;
        const char *val = trim((char *)reg + 6);
        char image[128] = "";
        if (cur_image[0]) {
            snprintf(image, sizeof(image), "%s", cur_image);
        } else if (ifeo) {
            const char *img = ifeo + ifeo_len;
            if (*img == '\\') img++;
            const char *e = strstr(img, "\\Debugger");
            size_t ll = e ? (size_t)(e - img) : strlen(img);
            if (ll >= sizeof(image)) ll = sizeof(image) - 1;
            memcpy(image, img, ll);
            image[ll] = '\0';
        }
        if (!image[0]) snprintf(image, sizeof(image), "unknown");
        char *low = fr_lower_dup(val);
        int in_system = strstr(low, "\\windows\\system32") != NULL ||
                        strstr(low, "\\windows\\syswow64") != NULL;
        free(low);
        char fl[256] = "";
        fr_fileless_suffix(val, fl, sizeof(fl));
        fprintf_term(out, "  [ifeo] image=%s debugger=%s%s%s\n", image, val,
                in_system ? "（系统目录调试器，需人工核对是否为合法调试配置）"
                          : "  <-- SUSPECT: 调试器在系统目录外（IFEO 劫持疑似）",
                fl);
        char det[640];
        snprintf(det, sizeof(det), "ifeo %s debugger=%s%s%s", image, val,
                 fl[0] ? " " : "", fl[0] ? fl : "");
        fr_add("startup", "unknown", "unknown", "IFEO", det, -1);
        n++;
    }
    free(copy);
    return n;
}

/* AppInit_DLLs 解析（只读）：行式 "AppInit_DLLs    REG_SZ    <dll 列表>"
 * 与 "LoadAppInit_DLLs    REG_DWORD    0x1"。Load=1 且 DLL 列表非空才
 * 构成候选（所有进程注入 DLL）；Load=0 时明确写未启用，不报警。 */
static int fr_win_appinit_text(FILE *out, const char *text)
{
    char dlls[512] = "";
    int load = -1; /* -1=未读到 */
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (strstr(t, "AppInit_DLLs") && strstr(t, "REG_SZ")) {
            const char *reg = strstr(t, "REG_SZ");
            snprintf(dlls, sizeof(dlls), "%s", trim((char *)reg + 6));
        } else if (strstr(t, "LoadAppInit_DLLs") && strstr(t, "REG_DWORD")) {
            const char *reg = strstr(t, "REG_DWORD");
            const char *v = trim((char *)reg + 9);
            load = (strcmp(v, "0x1") == 0 || strcmp(v, "1") == 0) ? 1 : 0;
        }
    }
    free(copy);
    if (!dlls[0]) {
        fprintf_term(out, "  （AppInit_DLLs：未配置）\n");
        return 0;
    }
    if (load == 1) {
        fprintf_term(out, "  [appinit] dlls=%s load=1  <-- SUSPECT: AppInit_DLLs 已启用"
                     "（注入所有加载 user32.dll 的进程；合法安全软件也可能使用，"
                     "需人工核对）\n", dlls);
        char det[640];
        snprintf(det, sizeof(det), "appinit dlls=%s load=1", dlls);
        fr_add("startup", "unknown", "unknown", "AppInit_DLLs", det, -1);
        return 1;
    }
    fprintf_term(out, "  [appinit] dlls=%s load=%s（未启用，不报警）\n", dlls,
            load == 0 ? "0" : "unknown");
    return 0;
}

/* Winlogon Shell/Userinit 解析（只读）：行式 "Shell    REG_SZ    <值>"、
 * "Userinit    REG_SZ    <值>"。Shell 非 explorer.exe 标 SUSPECT；
 * Userinit 首项须为 userinit.exe，额外逗号项标 SUSPECT。返回可疑数。 */
static int fr_win_winlogon_text(FILE *out, const char *text)
{
    char shell[256] = "", userinit[512] = "";
    int have_shell = 0, have_userinit = 0;
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (starts_with(t, "Shell") && strstr(t, "REG_SZ")) {
            const char *reg = strstr(t, "REG_SZ");
            snprintf(shell, sizeof(shell), "%s", trim((char *)reg + 6));
            have_shell = 1;
        } else if (starts_with(t, "Userinit") && strstr(t, "REG_SZ")) {
            const char *reg = strstr(t, "REG_SZ");
            snprintf(userinit, sizeof(userinit), "%s", trim((char *)reg + 6));
            have_userinit = 1;
        }
    }
    free(copy);
    int susp = 0;
    if (have_shell) {
        if (strcasecmp(shell, "explorer.exe") == 0) {
            fprintf_term(out, "  [winlogon] Shell=%s（正常）\n", shell);
        } else {
            fprintf_term(out, "  [winlogon] Shell=%s  <-- SUSPECT: Shell 不是 explorer.exe\n",
                    shell);
            char det[320];
            snprintf(det, sizeof(det), "winlogon Shell=%s", shell);
            fr_add("startup", "unknown", "unknown", "Winlogon", det, -1);
            susp++;
        }
    } else {
        fprintf_term(out, "  [winlogon] Shell=unknown（未读到）\n");
    }
    if (have_userinit) {
        /* 首项去引号/空格后须以 userinit.exe 结尾；其余逗号项为额外条目。 */
        char *ui = xstrdup(userinit);
        char *sv = NULL;
        char *first = strtok_r(ui, ",", &sv);
        int extra = 0;
        char extras[256] = "";
        for (char *tok = strtok_r(NULL, ",", &sv); tok;
             tok = strtok_r(NULL, ",", &sv)) {
            char *tt = trim(tok);
            if (!*tt) continue;
            extra++;
            if (extras[0]) strncat(extras, ",", sizeof(extras) - strlen(extras) - 1);
            strncat(extras, tt, sizeof(extras) - strlen(extras) - 1);
        }
        int first_ok = 0;
        if (first) {
            char *ft = trim(first);
            size_t fl = strlen(ft);
            if (fl >= 1 && ft[0] == '"') { ft++; fl = strlen(ft); }
            if (fl >= 1 && ft[fl - 1] == '"') ft[fl - 1] = '\0';
            size_t l2 = strlen(ft);
            if (l2 >= 12 &&
                strcasecmp(ft + l2 - 12, "userinit.exe") == 0)
                first_ok = 1;
        }
        if (!first_ok) {
            fprintf_term(out, "  [winlogon] Userinit=%s  <-- SUSPECT: 首项不是 userinit.exe\n",
                    userinit);
            char det[640];
            snprintf(det, sizeof(det), "winlogon Userinit=%s", userinit);
            fr_add("startup", "unknown", "unknown", "Winlogon", det, -1);
            susp++;
        } else if (extra > 0) {
            fprintf_term(out, "  [winlogon] Userinit=%s  <-- SUSPECT: 含额外条目：%s\n",
                    userinit, extras);
            char det[640];
            snprintf(det, sizeof(det), "winlogon Userinit=%s extra=%s", userinit, extras);
            fr_add("startup", "unknown", "unknown", "Winlogon", det, -1);
            susp++;
        } else {
            fprintf_term(out, "  [winlogon] Userinit=%s（正常）\n", userinit);
        }
        free(ui);
    } else {
        fprintf_term(out, "  [winlogon] Userinit=unknown（未读到）\n");
    }
    return susp;
}

static int forensics_run_startup_win(const struct forensics_opts *o, FILE *out)
{
    (void)o;
    int shown = 0;
    int real_win = eng_probe()->os == OS_WINDOWS;
    fprintf_term(out, "startup：Windows 持久化汇总（只读）\n");

    fprintf_term(out, "-- Run 键 --\n");
    {
        char *p = fr_win_path("C:/Windows/runkeys.txt");
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0) {
            shown += fr_win_runkeys_text(out, buf, "C:/Windows/runkeys.txt");
            free(buf);
        } else if (real_win) {
            static const char *keys[] = {
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                NULL
            };
            for (int k = 0; keys[k]; k++) {
                const char *av[] = { "reg.exe", "query", keys[k], NULL };
                EngResult r = eng_shell_argv(av);
                if (r.rc == 0 && r.out)
                    shown += fr_win_runkeys_text(out, r.out, keys[k]);
                eng_result_free(&r);
            }
        } else {
            fprintf_term(out, "  （Run 键：unknown——无 runkeys.txt 夹具且非 Windows 宿主）\n");
        }
        free(p);
    }

    /* ---- M5 deep：Run 键变体 ---- */
    fprintf_term(out, "-- Run 键变体（deep） --\n");
    {
        /* RunOnce 与 Policies Run：与 Run 键同格式，复用解析。 */
        static const struct { const char *file; const char *label; } extra_keys[] = {
            { "C:/Windows/runonce.txt", "RunOnce" },
            { "C:/Windows/policies-run.txt", "Policies-Run" },
            { NULL, NULL }
        };
        for (int i = 0; extra_keys[i].file; i++) {
            char *p = fr_win_path(extra_keys[i].file);
            char *buf = NULL;
            if (eng_read(p, &buf, NULL) == 0) {
                shown += fr_win_runkeys_text(out, buf, extra_keys[i].label);
                free(buf);
            } else if (real_win) {
                if (strcmp(extra_keys[i].label, "RunOnce") == 0) {
                    static const char *keys[] = {
                        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                        "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                        NULL
                    };
                    for (int k = 0; keys[k]; k++) {
                        const char *av[] = { "reg.exe", "query", keys[k], NULL };
                        EngResult r = eng_shell_argv(av);
                        if (r.rc == 0 && r.out)
                            shown += fr_win_runkeys_text(out, r.out, keys[k]);
                        eng_result_free(&r);
                    }
                } else {
                    static const char *pkeys[] = {
                        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                        "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                        NULL
                    };
                    for (int k = 0; pkeys[k]; k++) {
                        const char *av[] = { "reg.exe", "query", pkeys[k], NULL };
                        EngResult r = eng_shell_argv(av);
                        if (r.rc == 0 && r.out)
                            shown += fr_win_runkeys_text(out, r.out, pkeys[k]);
                        eng_result_free(&r);
                    }
                }
            } else {
                fprintf_term(out, "  （%s：unknown——无 %s 夹具且非 Windows 宿主）\n",
                        extra_keys[i].label, extra_keys[i].file);
            }
            free(p);
        }
        /* IFEO 调试器劫持。 */
        {
            char *p = fr_win_path("C:/Windows/ifeo.txt");
            char *buf = NULL;
            if (eng_read(p, &buf, NULL) == 0) {
                shown += fr_win_ifeo_text(out, buf);
                free(buf);
            } else if (real_win) {
                const char *base =
                    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
                const char *av0[] = { "reg.exe", "query", base, NULL };
                EngResult r0 = eng_shell_argv(av0);
                struct sbuf sb;
                sb_init(&sb);
                if (r0.rc == 0 && r0.out) {
                    /* 逐子键查 Debugger（上限 32 个子键）。 */
                    int nsub = 0;
                    char *save = NULL;
                    char *copy = xstrdup(r0.out);
                    for (char *line = strtok_r(copy, "\n", &save); line && nsub < 32;
                         line = strtok_r(NULL, "\n", &save)) {
                        char *t = trim(line);
                        if (strncmp(t, "HKEY_", 5) != 0) continue;
                        if (!strstr(t, "Image File Execution Options")) continue;
                        sb_add(&sb, t);
                        sb_add(&sb, "\n");
                        const char *av[] = { "reg.exe", "query", t, "/v", "Debugger", NULL };
                        EngResult r = eng_shell_argv(av);
                        if (r.rc == 0 && r.out) sb_add(&sb, r.out);
                        eng_result_free(&r);
                        nsub++;
                    }
                    free(copy);
                }
                eng_result_free(&r0);
                if (sb.buf && *sb.buf) shown += fr_win_ifeo_text(out, sb.buf);
                else fprintf_term(out, "  （IFEO：unknown——reg query 无输出）\n");
                sb_free(&sb);
            } else {
                fprintf_term(out, "  （IFEO：unknown——无 ifeo.txt 夹具且非 Windows 宿主）\n");
            }
            free(p);
        }
        /* AppInit_DLLs。 */
        {
            char *p = fr_win_path("C:/Windows/appinit.txt");
            char *buf = NULL;
            if (eng_read(p, &buf, NULL) == 0) {
                shown += fr_win_appinit_text(out, buf);
                free(buf);
            } else if (real_win) {
                const char *base =
                    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
                struct sbuf sb;
                sb_init(&sb);
                const char *av1[] = { "reg.exe", "query", base, "/v", "AppInit_DLLs", NULL };
                EngResult r1 = eng_shell_argv(av1);
                if (r1.rc == 0 && r1.out) sb_add(&sb, r1.out);
                eng_result_free(&r1);
                const char *av2[] = { "reg.exe", "query", base, "/v", "LoadAppInit_DLLs", NULL };
                EngResult r2 = eng_shell_argv(av2);
                if (r2.rc == 0 && r2.out) sb_add(&sb, r2.out);
                eng_result_free(&r2);
                if (sb.buf && *sb.buf) shown += fr_win_appinit_text(out, sb.buf);
                else fprintf_term(out, "  （AppInit_DLLs：unknown——reg query 无输出）\n");
                sb_free(&sb);
            } else {
                fprintf_term(out, "  （AppInit_DLLs：unknown——无 appinit.txt 夹具且非 Windows 宿主）\n");
            }
            free(p);
        }
        /* Winlogon Shell/Userinit。 */
        {
            char *p = fr_win_path("C:/Windows/winlogon.txt");
            char *buf = NULL;
            if (eng_read(p, &buf, NULL) == 0) {
                shown += fr_win_winlogon_text(out, buf);
                free(buf);
            } else if (real_win) {
                const char *base =
                    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
                struct sbuf sb;
                sb_init(&sb);
                const char *av1[] = { "reg.exe", "query", base, "/v", "Shell", NULL };
                EngResult r1 = eng_shell_argv(av1);
                if (r1.rc == 0 && r1.out) sb_add(&sb, r1.out);
                eng_result_free(&r1);
                const char *av2[] = { "reg.exe", "query", base, "/v", "Userinit", NULL };
                EngResult r2 = eng_shell_argv(av2);
                if (r2.rc == 0 && r2.out) sb_add(&sb, r2.out);
                eng_result_free(&r2);
                if (sb.buf && *sb.buf) shown += fr_win_winlogon_text(out, sb.buf);
                else fprintf_term(out, "  （Winlogon：unknown——reg query 无输出）\n");
                sb_free(&sb);
            } else {
                fprintf_term(out, "  （Winlogon：unknown——无 winlogon.txt 夹具且非 Windows 宿主）\n");
            }
            free(p);
        }
    }

    /* ---- M5 deep：WMI event subscription ---- */
    fprintf_term(out, "-- WMI event subscription --\n");
    {
        char *p = fr_win_path("C:/Windows/wmi.txt");
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0) {
            shown += fr_win_wmi_text(out, buf);
            free(buf);
        } else if (real_win) {
            struct sbuf sb;
            sb_init(&sb);
            static const char *classes[] = { "__EventFilter", "__EventConsumer",
                                             "__FilterToConsumerBinding", NULL };
            static const char *props[] = { "Name,Query", "Name,CommandLineTemplate",
                                           "Filter,Consumer", NULL };
            for (int i = 0; classes[i]; i++) {
                char *cmd = str_fmt("Get-CimInstance -Namespace root/subscription "
                                    "-Class %s | Format-List %s",
                                    classes[i], props[i]);
                const char *av[] = { "powershell.exe", "-NoProfile", "-Command", cmd, NULL };
                EngResult r = eng_shell_argv(av);
                if (r.rc == 0 && r.out) {
                    sb_add(&sb, r.out);
                    sb_add(&sb, "\n");
                }
                free(cmd);
                eng_result_free(&r);
            }
            if (sb.buf && *sb.buf) shown += fr_win_wmi_text(out, sb.buf);
            else fprintf_term(out, "  （WMI 订阅：unknown——PowerShell 查询无输出）\n");
            sb_free(&sb);
        } else {
            fprintf_term(out, "  （WMI 订阅：unknown——无 wmi.txt 夹具且非 Windows 宿主）\n");
        }
        free(p);
    }

    fprintf_term(out, "-- Startup 文件夹 --\n");
    {
        int any = 0;
        char *users_dir = fr_win_path("C:/Users");
        char **names = NULL;
        size_t n = 0;
        if (eng_listdir(users_dir, &names, &n) == 0) {
            for (size_t i = 0; i < n; i++) {
                if (fr_win_is_builtin_user_dir(names[i])) continue;
                char *sd = str_fmt("%s/%s/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
                                   users_dir, names[i]);
                char **ents = NULL;
                size_t ne = 0;
                if (eng_listdir(sd, &ents, &ne) == 0) {
                    for (size_t j = 0; j < ne; j++) {
                        char *child = str_fmt("%s/%s", sd, ents[j]);
                        struct stat st;
                        char mt[32] = "unknown";
                        if (lstat(child, &st) == 0) fr_fmt_time(st.st_mtime, mt, sizeof(mt));
                        fprintf_term(out, "  [startup-folder] user=%s mtime=%s %s\n",
                                names[i], mt, child);
                        fr_add("startup", mt, names[i], child, "startup-folder", -1);
                        free(child);
                        any = 1;
                        shown++;
                    }
                    eng_listdir_free(ents, ne);
                }
                free(sd);
            }
            eng_listdir_free(names, n);
        }
        char *pub = fr_win_path("C:/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp");
        char **ents = NULL;
        size_t ne = 0;
        if (eng_listdir(pub, &ents, &ne) == 0) {
            for (size_t j = 0; j < ne; j++) {
                char *child = str_fmt("%s/%s", pub, ents[j]);
                struct stat st;
                char mt[32] = "unknown";
                if (lstat(child, &st) == 0) fr_fmt_time(st.st_mtime, mt, sizeof(mt));
                fprintf_term(out, "  [startup-folder] user=Public mtime=%s %s\n", mt, child);
                fr_add("startup", mt, "Public", child, "startup-folder", -1);
                free(child);
                any = 1;
                shown++;
            }
            eng_listdir_free(ents, ne);
        }
        free(pub);
        free(users_dir);
        if (!any)
            fprintf_term(out, "  （Startup 文件夹：未发现条目）\n");
    }

    fprintf_term(out, "-- 计划任务 --\n");
    {
        char *p = fr_win_path("C:/Windows/schtasks.txt");
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0) {
            shown += fr_win_tasks_text(out, buf);
            free(buf);
        } else if (real_win) {
            const char *av[] = { "schtasks.exe", "/query", "/fo", "LIST", "/v", NULL };
            EngResult r = eng_shell_argv(av);
            if (r.rc == 0 && r.out)
                shown += fr_win_tasks_text(out, r.out);
            else
                fprintf_term(out, "  （schtasks /query 执行失败：unknown）\n");
            eng_result_free(&r);
        } else {
            fprintf_term(out, "  （计划任务：unknown——无 schtasks.txt 夹具且非 Windows 宿主）\n");
        }
        free(p);
    }

    fprintf_term(out, "-- 服务 --\n");
    {
        char *p = fr_win_path("C:/Windows/services.txt");
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0) {
            shown += fr_win_services_text(out, buf);
            free(buf);
        } else if (real_win) {
            const char *av[] = { "powershell.exe", "-NoProfile", "-Command",
                "Get-Service | ForEach-Object { $_.Name + '|' + $_.Status + '|' + $_.StartType + '|' }",
                NULL };
            EngResult r = eng_shell_argv(av);
            if (r.rc == 0 && r.out)
                shown += fr_win_services_text(out, r.out);
            else
                fprintf_term(out, "  （服务枚举失败：unknown）\n");
            eng_result_free(&r);
        } else {
            fprintf_term(out, "  （服务：unknown——无 services.txt 夹具且非 Windows 宿主）\n");
        }
        free(p);
    }
    fprintf_term(out, "startup：Windows 持久化共 %d 条\n", shown);
    return shown;
}

int forensics_run_startup(const struct forensics_opts *o, FILE *out)
{
    if (forensics_windows_available()) return forensics_run_startup_win(o, out);
    (void)o;
    int shown = 0;
    fprintf_term(out, "startup：持久化汇总（只读）\n");

    fprintf_term(out, "-- cron --\n");
    {
        char *p = fr_rooted("/etc/crontab");
        startup_print_file(out, "crontab", p, "root", 0);
        free(p);
        char *d = fr_rooted("/etc/cron.d");
        startup_list_dir(out, "cron.d", d, "root", 0);
        free(d);
        static const char *spools[] = { "/var/spool/cron/crontabs", "/var/spool/cron", NULL };
        for (int i = 0; spools[i]; i++) {
            char *sd = fr_rooted(spools[i]);
            char **names = NULL;
            size_t n = 0;
            if (eng_listdir(sd, &names, &n) == 0) {
                for (size_t j = 0; j < n; j++) {
                    char *child = str_fmt("%s/%s", sd, names[j]);
                    startup_print_file(out, "user-cron", child, names[j], 0);
                    free(child);
                }
                eng_listdir_free(names, n);
            }
            free(sd);
        }
        static const char *periodic[] = { "/etc/cron.hourly", "/etc/cron.daily",
                                          "/etc/cron.weekly", "/etc/cron.monthly", NULL };
        for (int i = 0; periodic[i]; i++) {
            char *pd = fr_rooted(periodic[i]);
            startup_list_dir(out, "cron-periodic", pd, "root", 1);
            free(pd);
        }
    }
    shown++;

    fprintf_term(out, "-- systemd --\n");
    {
        char *s1 = fr_rooted("/etc/systemd/system");
        startup_systemd_dir(out, s1);
        free(s1);
        /* 用户级单元：/home 下各用户 .config/systemd/user */
        char *home = fr_rooted("/home");
        char **names = NULL;
        size_t n = 0;
        if (eng_listdir(home, &names, &n) == 0) {
            for (size_t i = 0; i < n; i++) {
                char *ud = str_fmt("%s/%s/.config/systemd/user", home, names[i]);
                startup_systemd_dir(out, ud);
                free(ud);
            }
            eng_listdir_free(names, n);
        }
        free(home);
        char *rt = fr_rooted("/root/.config/systemd/user");
        startup_systemd_dir(out, rt);
        free(rt);
    }

    fprintf_term(out, "-- init.d / rc.local --\n");
    {
        char *id = fr_rooted("/etc/init.d");
        startup_list_dir(out, "init.d", id, "root", 1);
        free(id);
        char *rc = fr_rooted("/etc/rc.local");
        startup_print_file(out, "rc.local", rc, "root", 0);
        free(rc);
    }

    fprintf_term(out, "-- shell 启动文件（可疑行才列出） --\n");
    {
        static const char *shell_files[] = {
            "/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc", NULL
        };
        for (int i = 0; shell_files[i]; i++) {
            char *p = fr_rooted(shell_files[i]);
            startup_print_file(out, "shell-global", p, "root", 1);
            free(p);
        }
        static const char *user_rc[] = {
            ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", NULL
        };
        char *home = fr_rooted("/home");
        char **names = NULL;
        size_t n = 0;
        if (eng_listdir(home, &names, &n) == 0) {
            for (size_t i = 0; i < n; i++) {
                for (int j = 0; user_rc[j]; j++) {
                    char *p = str_fmt("%s/%s/%s", home, names[i], user_rc[j]);
                    startup_print_file(out, "shell-user", p, names[i], 1);
                    free(p);
                }
            }
            eng_listdir_free(names, n);
        }
        free(home);
        for (int j = 0; user_rc[j]; j++) {
            char *p = fr_rooted("/root");
            char *full = str_fmt("%s/%s", p, user_rc[j]);
            startup_print_file(out, "shell-user", full, "root", 1);
            free(full);
            free(p);
        }
    }
    return shown;
}

/* ---- procs ---- */

/* /proc/net/tcp 行解析出 LISTEN 端口（与 ops.c 同格式，不复用其打印）。 */
static void procs_listeners(FILE *out)
{
    static const char *files[4] = { "/proc/net/tcp", "/proc/net/tcp6",
                                    "/proc/net/udp", "/proc/net/udp6" };
    static const char *protos[4] = { "tcp", "tcp6", "udp", "udp6" };
    fprintf_term(out, "-- 监听端口（/proc/net/*） --\n");
    int any = 0;
    for (int fi = 0; fi < 4; fi++) {
        int is_udp = fi >= 2;
        FILE *f = fopen(files[fi], "r");
        if (!f) continue;
        char *line = NULL;
        size_t cap = 0;
        ssize_t len;
        int first = 1;
        while ((len = getline(&line, &cap, f)) >= 0) {
            (void)len;
            if (first) { first = 0; continue; }
            char sl[16], local[64], rem[64], st[8];
            if (sscanf(line, "%15s %63s %63s %7s", sl, local, rem, st) != 4) continue;
            int show = is_udp ? (strcmp(st, "07") == 0) : (strcmp(st, "0A") == 0);
            if (!show) continue;
            char *colon = strrchr(local, ':');
            if (!colon) continue;
            unsigned port = 0;
            sscanf(colon + 1, "%x", &port);
            *colon = '\0';
            unsigned a = 0;
            char addrbuf[128];
            if (strlen(local) == 8 && sscanf(local, "%x", &a) == 1)
                snprintf(addrbuf, sizeof(addrbuf), "%u.%u.%u.%u",
                         a & 0xff, (a >> 8) & 0xff, (a >> 16) & 0xff, (a >> 24) & 0xff);
            else
                snprintf(addrbuf, sizeof(addrbuf), "%s", local);
            fprintf_term(out, "  %-6s %-42s %u\n", protos[fi], addrbuf, port);
            char det[160];
            snprintf(det, sizeof(det), "%s %s:%u", protos[fi], addrbuf, port);
            fr_add("procs", "unknown", "unknown", files[fi], det, -1);
            any = 1;
        }
        free(line);
        fclose(f);
    }
    if (!any) fprintf_term(out, "  （无监听端口或 /proc/net 不可读：unknown）\n");
}

static void procs_read_file(const char *path, char *buf, size_t n)
{
    buf[0] = '\0';
    FILE *f = fopen(path, "rb");
    if (!f) return;
    size_t r = fread(buf, 1, n - 1, f);
    buf[r] = '\0';
    fclose(f);
}

/* Windows 进程与网络侦查（只读，M4-B1）：tasklist /FO CSV /V +
 * netstat -ano。假根夹具：C/Windows/tasklist.csv（同格式；可选第 10 列
 * ExecutablePath 为夹具扩展，真实 tasklist 无此列时路径写 unknown）与
 * C/Windows/netstat.txt（netstat -ano 格式）。 */
struct fr_win_proc {
    char *name;
    char *pid;
    char *user;
    char *path; /* unknown 时为空串 */
};

struct fr_win_listener {
    char *proto;
    unsigned port;
    char *pid;
};

/* CSV 行切分（双引号字段，逗号在引号内不切分）；返回字段数。 */
static int fr_csv_split(char *line, char **fields, int cap)
{
    int n = 0;
    char *p = line;
    while (*p && n < cap) {
        while (*p == ' ' || *p == '\t') p++;
        char *dst = p;
        if (*p == '"') {
            p++;
            dst = p;
            while (*p && *p != '"') p++;
            if (*p == '"') { *p = '\0'; p++; }
            fields[n++] = dst;
            if (*p == ',') p++;
        } else {
            while (*p && *p != ',') p++;
            if (*p == ',') { *p = '\0'; p++; }
            fields[n++] = dst;
        }
    }
    return n;
}

static void fr_win_procs_free(struct fr_win_proc *v, int n)
{
    for (int i = 0; i < n; i++) {
        free(v[i].name);
        free(v[i].pid);
        free(v[i].user);
        free(v[i].path);
    }
    free(v);
}

static void fr_win_listeners_free(struct fr_win_listener *v, int n)
{
    for (int i = 0; i < n; i++) { free(v[i].proto); free(v[i].pid); }
    free(v);
}

static int fr_win_parse_tasklist(const char *text, struct fr_win_proc **out)
{
    struct fr_win_proc *v = NULL;
    int n = 0, cap = 0;
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t) continue;
        char *fields[12];
        int nf = fr_csv_split(t, fields, 12);
        if (nf < 2) continue;
        if (strcmp(fields[0], "Image Name") == 0) continue;
        char *end = NULL;
        long pid = strtol(fields[1], &end, 10);
        if (!end || *end != '\0' || pid <= 0) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            v = xrealloc(v, (size_t)cap * sizeof(*v));
        }
        v[n].name = xstrdup(fields[0]);
        v[n].pid = xstrdup(fields[1]);
        v[n].user = xstrdup(nf >= 7 && fields[6] && *fields[6] ? fields[6] : "unknown");
        v[n].path = xstrdup(nf >= 10 && fields[9] && *fields[9] ? fields[9] : "");
        n++;
    }
    free(copy);
    *out = v;
    return n;
}

static int fr_win_parse_netstat(const char *text, struct fr_win_listener **out)
{
    struct fr_win_listener *v = NULL;
    int n = 0, cap = 0;
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (strncmp(t, "TCP", 3) != 0 && strncmp(t, "UDP", 3) != 0) continue;
        /* "TCP  0.0.0.0:4444  0.0.0.0:0  LISTENING  1234" */
        char proto[8], local[128], foreign[128], state[32], pid[32];
        if (sscanf(t, "%7s %127s %127s %31s %31s",
                   proto, local, foreign, state, pid) != 5)
            continue;
        if (strcmp(state, "LISTENING") != 0) continue;
        char *colon = strrchr(local, ':');
        if (!colon) continue;
        unsigned port = 0;
        if (sscanf(colon + 1, "%u", &port) != 1) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            v = xrealloc(v, (size_t)cap * sizeof(*v));
        }
        v[n].proto = xstrdup(proto);
        v[n].port = port;
        v[n].pid = xstrdup(pid);
        n++;
    }
    free(copy);
    *out = v;
    return n;
}

static int forensics_run_procs_win(const struct forensics_opts *o, FILE *out)
{
    (void)o;
    fprintf_term(out, "procs：Windows 进程与网络侦查（只读）\n");
    struct fr_win_proc *procs = NULL;
    int nprocs = 0;
    struct fr_win_listener *listeners = NULL;
    int nlisteners = 0;
    int have = 0;
    char *tp = fr_win_path("C:/Windows/tasklist.csv");
    char *tbuf = NULL;
    if (eng_read(tp, &tbuf, NULL) == 0) {
        nprocs = fr_win_parse_tasklist(tbuf, &procs);
        free(tbuf);
        have = 1;
    } else if (eng_probe()->os == OS_WINDOWS) {
        const char *av[] = { "tasklist.exe", "/FO", "CSV", "/V", "/NH", NULL };
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out) {
            nprocs = fr_win_parse_tasklist(r.out, &procs);
            have = 1;
        }
        eng_result_free(&r);
    }
    free(tp);
    char *np = fr_win_path("C:/Windows/netstat.txt");
    char *nbuf = NULL;
    if (eng_read(np, &nbuf, NULL) == 0) {
        nlisteners = fr_win_parse_netstat(nbuf, &listeners);
        free(nbuf);
        have = 1;
    } else if (eng_probe()->os == OS_WINDOWS) {
        const char *av[] = { "netstat.exe", "-ano", NULL };
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out) {
            nlisteners = fr_win_parse_netstat(r.out, &listeners);
            have = 1;
        }
        eng_result_free(&r);
    }
    free(np);
    if (!have) {
        fprintf_term(out, "  （Windows 进程/监听信息不可用：F_UNSUPPORTED——非 Windows 宿主且无假根夹具，"
                     "或 tasklist/netstat 不可用）\n");
        return 0;
    }
    fprintf_term(out, "-- 进程（tasklist） --\n");
    int shown = 0;
    for (int i = 0; i < nprocs; i++) {
        int susp = 0;
        char why[256] = "";
        char *low = xstrdup(procs[i].name);
        for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
        if (strcmp(low, "nc.exe") == 0 || strcmp(low, "ncat.exe") == 0 ||
            strcmp(low, "netcat.exe") == 0) {
            susp = 1;
            strncat(why, "netcat-family ", sizeof(why) - strlen(why) - 1);
        }
        free(low);
        if (procs[i].path[0]) {
            char *plow = xstrdup(procs[i].path);
            for (char *p = plow; *p; p++) *p = (char)tolower((unsigned char)*p);
            if (strstr(plow, "\\users\\") || strstr(plow, "\\temp\\") ||
                strstr(plow, "appdata")) {
                susp = 1;
                strncat(why, "exe-in-user-writable ", sizeof(why) - strlen(why) - 1);
            }
            free(plow);
        }
        struct sbuf lb;
        sb_init(&lb);
        for (int j = 0; j < nlisteners; j++) {
            if (strcmp(listeners[j].pid, procs[i].pid) != 0) continue;
            sb_addf(&lb, "%s:%u ", listeners[j].proto, listeners[j].port);
            /* 常见后门监听端口启发式（仅作疑似标记，需人工核对）。 */
            if (listeners[j].port == 4444 || listeners[j].port == 4443 ||
                listeners[j].port == 1337 || listeners[j].port == 31337) {
                susp = 1;
                strncat(why, "backdoor-port ", sizeof(why) - strlen(why) - 1);
            }
        }
        fprintf_term(out, "  pid=%-8s user=%-16s name=%-20s exe=%s listen=[%s]%s%s\n",
                procs[i].pid, procs[i].user, procs[i].name,
                procs[i].path[0] ? procs[i].path : "unknown",
                lb.buf && lb.buf[0] ? lb.buf : "",
                susp ? "  <-- SUSPECT: " : "", susp ? why : "");
        if (susp) {
            struct sbuf dsb;
            sb_init(&dsb);
            sb_addf(&dsb, "name=%s exe=%s listen=[%s] %s", procs[i].name,
                    procs[i].path[0] ? procs[i].path : "unknown",
                    lb.buf ? lb.buf : "", why);
            fr_add("procs", "unknown", procs[i].user,
                   procs[i].path[0] ? procs[i].path : procs[i].name, dsb.buf, -1);
            sb_free(&dsb);
        }
        sb_free(&lb);
        shown++;
    }
    fprintf_term(out, "procs：Windows 进程共 %d 个，监听端口 %d 个\n", shown, nlisteners);
    fr_win_procs_free(procs, nprocs);
    fr_win_listeners_free(listeners, nlisteners);
    return shown;
}

int forensics_run_procs(const struct forensics_opts *o, FILE *out)
{
    if (forensics_windows_available()) return forensics_run_procs_win(o, out);
    (void)o;
    fprintf_term(out, "procs：进程与网络侦查（只读）\n");
    if (ccs_audit_root_active()) {
        fprintf_term(out, "  （假根沙箱：/proc 不可用，进程/监听信息 unknown——"
                     "本子命令在真实靶机上读 /proc）\n");
        return 0;
    }
#ifndef _WIN32
    /* LD_PRELOAD：/etc/ld.so.preload（全局） */
    {
        char preload[1024] = "";
        procs_read_file("/etc/ld.so.preload", preload, sizeof(preload));
        if (preload[0])
            fprintf_term(out, "-- LD_PRELOAD（/etc/ld.so.preload） --\n  %s  <-- CHECK: 全局 preload 存在\n", preload);
        else
            fprintf_term(out, "-- LD_PRELOAD：/etc/ld.so.preload 为空/不存在 --\n");
    }
    fprintf_term(out, "-- 进程（/proc） --\n");
    DIR *d = opendir("/proc");
    if (!d) {
        fprintf_term(out, "  （/proc 不可读：unknown）\n");
        if (!forensics_budget_expired()) procs_listeners(out);
        fr_budget_note(out);
        return 0;
    }
    int shown = 0;
    struct dirent *de;
    int nscanned = 0;
    while ((de = readdir(d)) != NULL) {
        /* D4-P2-28：每 64 个目录项检查一次预算，超时即停止列举进程。 */
        if ((nscanned++ & 63) == 0 && forensics_budget_expired()) break;
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char *pid = de->d_name;
        char sp[PATH_MAX];
        snprintf(sp, sizeof(sp), "/proc/%s/status", pid);
        char status[4096];
        procs_read_file(sp, status, sizeof(status));
        if (!status[0]) continue;
        char name[128] = "unknown", uid_s[32] = "unknown", ppid[32] = "unknown";
        char *save = NULL;
        char *copy = xstrdup(status);
        for (char *line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            if (starts_with(line, "Name:")) snprintf(name, sizeof(name), "%s", trim(line + 5));
            else if (starts_with(line, "PPid:")) snprintf(ppid, sizeof(ppid), "%s", trim(line + 5));
            else if (starts_with(line, "Uid:")) {
                char *t = trim(line + 4);
                char *sp2 = strchr(t, '\t');
                if (sp2) *sp2 = '\0';
                snprintf(uid_s, sizeof(uid_s), "%s", t);
            }
        }
        free(copy);
        char cmdline[1024] = "";
        snprintf(sp, sizeof(sp), "/proc/%s/cmdline", pid);
        {
            FILE *f = fopen(sp, "rb");
            if (f) {
                size_t r = fread(cmdline, 1, sizeof(cmdline) - 1, f);
                for (size_t i = 0; i < r; i++)
                    if (cmdline[i] == '\0') cmdline[i] = ' ';
                cmdline[r] = '\0';
                fclose(f);
            }
        }
        char exe[PATH_MAX] = "unknown";
        snprintf(sp, sizeof(sp), "/proc/%s/exe", pid);
        ssize_t el = readlink(sp, exe, sizeof(exe) - 1);
        if (el > 0) exe[el] = '\0';
        else snprintf(exe, sizeof(exe), "unknown");
        char env_pre[256] = "";
        snprintf(sp, sizeof(sp), "/proc/%s/environ", pid);
        {
            FILE *f = fopen(sp, "rb");
            if (f) {
                char env[4096];
                size_t r = fread(env, 1, sizeof(env) - 1, f);
                env[r] = '\0';
                for (size_t i = 0; i < r; i++)
                    if (env[i] == '\0') env[i] = '\n';
                char *p = strstr(env, "LD_PRELOAD=");
                if (p) {
                    char *eol = strchr(p, '\n');
                    size_t ll = eol ? (size_t)(eol - p) : strlen(p);
                    if (ll >= sizeof(env_pre)) ll = sizeof(env_pre) - 1;
                    memcpy(env_pre, p, ll);
                    env_pre[ll] = '\0';
                }
                fclose(f);
            }
        }
        char owner[64] = "unknown";
        {
            long uv = strtol(uid_s, NULL, 10);
            if (uv >= 0) fr_owner((uid_t)uv, owner, sizeof(owner));
        }
        int suspect = 0;
        char why[256] = "";
        if (strstr(exe, " (deleted)")) { suspect = 1; strncat(why, "exe-deleted ", sizeof(why) - strlen(why) - 1); }
        if (starts_with(exe, "/tmp/") || starts_with(exe, "/dev/shm/")) { suspect = 1; strncat(why, "exe-in-tmp ", sizeof(why) - strlen(why) - 1); }
        if (env_pre[0]) { suspect = 1; strncat(why, "LD_PRELOAD ", sizeof(why) - strlen(why) - 1); }
        if (strstr(cmdline, "nc -l") || strstr(cmdline, "ncat -l") ||
            strstr(cmdline, "netcat")) { suspect = 1; strncat(why, "netcat-listen ", sizeof(why) - strlen(why) - 1); }
        fprintf_term(out, "  pid=%-8s ppid=%-8s user=%-12s name=%-20s exe=%s cmd=%s%s%s\n",
                pid, ppid, owner, name, exe,
                cmdline[0] ? cmdline : "(unknown)",
                suspect ? "  <-- SUSPECT: " : "",
                suspect ? why : "");
        if (env_pre[0]) fprintf_term(out, "      %s\n", env_pre);
        if (suspect) {
            struct sbuf dsb;
            sb_init(&dsb);
            sb_addf(&dsb, "name=%s exe=%s cmd=%s %s", name, exe,
                    cmdline[0] ? cmdline : "", why);
            fr_add("procs", "unknown", owner, exe, dsb.buf, -1);
            sb_free(&dsb);
        }
        shown++;
        if (shown >= 500) break; /* 噪声上限 */
    }
    closedir(d);
    fprintf_term(out, "procs：共列出 %d 个进程（上限 500）\n", shown);
    /* D4-P2-28：监听端口收集走子进程（ss/netstat），调用前查预算。 */
    if (!forensics_budget_expired()) procs_listeners(out);
    fr_budget_note(out);
    return shown;
#else
    fprintf_term(out, "  （Windows 平台：本子命令 Linux 面暂不支持）\n");
    return 0;
#endif
}

/* ---- browser ---- */

/* 从 sqlite 文件原始字节里抽可打印串找 URL（sqlite3 CLI 不可用时的回退）。 */
static void browser_strings_scan(FILE *out, const char *path, const char *browser,
                                 const char *profile, const char *user,
                                 int *count)
{
    char *buf = NULL;
    size_t len = 0;
    if (eng_read(path, &buf, &len) != 0) return;
    size_t i = 0;
    size_t next_check = 0;
    while (i < len) {
        /* D4-P2-28：每 64 KiB 检查一次预算（大文件 strings 扫描须可停）。 */
        if (i >= next_check) {
            next_check = i + 65536;
            if (forensics_budget_expired()) break;
        }
        if (isprint((unsigned char)buf[i]) || buf[i] == '\t') {
            size_t start = i;
            while (i < len && (isprint((unsigned char)buf[i]) || buf[i] == '\t')) i++;
            size_t run = i - start;
            if (run >= 12 && run < 2048) {
                char *s = xstrndup(buf + start, run);
                if (strstr(s, "http://") || strstr(s, "https://")) {
                    /* 只取 URL 子串 */
                    char *u = strstr(s, "http");
                    char *end = u;
                    while (*end && !isspace((unsigned char)*end) && *end != '"' &&
                           *end != '\'' && *end != '<' && *end != '>')
                        end++;
                    char *url = xstrndup(u, (size_t)(end - u));
                    /* D4-P2-29：URL 打印前统一脱敏（查询串整体遮盖）。 */
                    char *murl = fr_mask_print(url);
                    fprintf_term_line(out, "  [%s] user=%s profile=%s time=unknown url=%s （strings 回退提取）\n",
                            browser, user, profile, murl ? murl : url);
                    free(murl);
                    fr_add("browser", "unknown", user, path, url, -1);
                    (*count)++;
                    free(url);
                }
                free(s);
            }
        } else i++;
        if (*count >= 200) break;
    }
    free(buf);
}

/* sqlite3 CLI 直传查询（只读 URI）。成功返回 1 并打印行。 */
static int browser_sqlite_query(FILE *out, const char *dbpath, const char *sql,
                                const char *browser, const char *profile,
                                const char *user, int *count)
{
    /* D4-P2-28：子进程调用前查预算。 */
    if (forensics_budget_expired()) return 0;
    char *uri = str_fmt("file:%s?mode=ro", dbpath);
    const char *av[] = { "sqlite3", "-readonly", "-separator", "\t", uri, sql, NULL };
    EngResult r = eng_shell_argv(av);
    free(uri);
    if (r.rc != 0 || !r.out || !*r.out) { eng_result_free(&r); return 0; }
    char *save = NULL;
    int nline = 0;
    for (char *line = strtok_r(r.out, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        /* D4-P2-28：每 64 行检查一次预算。 */
        if ((nline++ & 63) == 0 && forensics_budget_expired()) break;
        if (!*line) continue;
        /* D4-P2-29：行内含 URL 与标题，打印前统一脱敏（URL 查询串整体
         * 遮盖；单行语义，行内 '\n' 同样转义）。证据快照由 fr_add 另行脱敏。 */
        char *m = fr_mask_print(line);
        fprintf_term_line(out, "  [%s] user=%s profile=%s %s\n", browser, user, profile,
                          m ? m : line);
        free(m);
        fr_add("browser", "unknown", user, dbpath, line, -1);
        (*count)++;
        if (*count >= 200) break;
    }
    eng_result_free(&r);
    return 1;
}

static void browser_chrome_profile(FILE *out, const char *hist_path,
                                   const char *browser, const char *profile,
                                   const char *user, int *count)
{
    /* Chrome 时间：自 1601-01-01 的微秒；SQL 内换算为 ISO（UTC）。 */
    const char *sql =
        "SELECT datetime(last_visit_time/1000000-11644473600,'unixepoch'),url,title "
        "FROM urls ORDER BY last_visit_time DESC LIMIT 50;";
    if (!browser_sqlite_query(out, hist_path, sql, browser, profile, user, count))
        browser_strings_scan(out, hist_path, browser, profile, user, count);
    /* 下载表 */
    char *dir = xstrdup(hist_path);
    char *slash = strrchr(dir, '/');
    if (slash) *slash = '\0';
    char *dl = str_fmt("%s/History", dir); /* 下载与历史同库 */
    const char *dsql =
        "SELECT datetime(start_time/1000000-11644473600,'unixepoch'),target_path,tab_url "
        "FROM downloads ORDER BY start_time DESC LIMIT 50;";
    browser_sqlite_query(out, dl, dsql, browser, profile, user, count);
    free(dl);
    /* 扩展目录 */
    char *ext = str_fmt("%s/Extensions", dir);
    char **names = NULL;
    size_t n = 0;
    if (eng_listdir(ext, &names, &n) == 0) {
        for (size_t i = 0; i < n; i++) {
            fprintf_term(out, "  [%s] user=%s profile=%s extension-dir=%s\n",
                    browser, user, profile, names[i]);
            fr_add("browser", "unknown", user, ext, names[i], -1);
        }
        eng_listdir_free(names, n);
    }
    free(ext);
    free(dir);
}

static void browser_firefox_profile(FILE *out, const char *places_path,
                                    const char *profile, const char *user, int *count)
{
    /* Firefox 时间：自 epoch 的微秒。 */
    const char *sql =
        "SELECT datetime(last_visit_date/1000000,'unixepoch'),url,title "
        "FROM moz_places WHERE last_visit_date IS NOT NULL "
        "ORDER BY last_visit_date DESC LIMIT 50;";
    if (!browser_sqlite_query(out, places_path, sql, "firefox", profile, user, count))
        browser_strings_scan(out, places_path, "firefox", profile, user, count);
}

/* Windows 浏览器 profile（M4-B1）：Chrome/Edge/Chromium 在
 * C:/Users/<u>/AppData/Local/<厂商>/.../User Data/<profile>/History；
 * Firefox 在 C:/Users/<u>/AppData/Roaming/Mozilla/Firefox/Profiles/
 * <profile>/places.sqlite。复用 Linux 面的 sqlite 只读查询与 strings 回退。 */
static int forensics_run_browser_win(const struct forensics_opts *o, FILE *out)
{
    (void)o;
    int count = 0;
    fprintf_term(out, "browser：Windows 浏览器历史/下载记录提取（只读；sqlite3 只读 URI，缺失时 strings 回退）\n");
    char *users_dir = fr_win_path("C:/Users");
    char **users = NULL;
    size_t nusers = 0;
    int found_profile = 0;
    if (eng_listdir(users_dir, &users, &nusers) == 0) {
        for (size_t i = 0; i < nusers; i++) {
            const char *u = users[i];
            if (fr_win_is_builtin_user_dir(u)) continue;
            static const struct { const char *sub; const char *browser; } chrome_like[] = {
                { "AppData/Local/Google/Chrome/User Data", "chrome" },
                { "AppData/Local/Chromium/User Data", "chromium" },
                { "AppData/Local/Microsoft/Edge/User Data", "edge" },
                { NULL, NULL }
            };
            for (int k = 0; chrome_like[k].sub; k++) {
                char *base = str_fmt("%s/%s/%s", users_dir, u, chrome_like[k].sub);
                char **profs = NULL;
                size_t np = 0;
                if (eng_listdir(base, &profs, &np) == 0) {
                    for (size_t j = 0; j < np; j++) {
                        char *hist = str_fmt("%s/%s/History", base, profs[j]);
                        if (eng_is_regular_file(hist)) {
                            found_profile = 1;
                            browser_chrome_profile(out, hist, chrome_like[k].browser, profs[j], u, &count);
                        }
                        free(hist);
                    }
                    eng_listdir_free(profs, np);
                }
                free(base);
            }
            char *ffbase = str_fmt("%s/%s/AppData/Roaming/Mozilla/Firefox/Profiles",
                                   users_dir, u);
            char **profs = NULL;
            size_t np = 0;
            if (eng_listdir(ffbase, &profs, &np) == 0) {
                for (size_t j = 0; j < np; j++) {
                    char *places = str_fmt("%s/%s/places.sqlite", ffbase, profs[j]);
                    if (eng_is_regular_file(places)) {
                        found_profile = 1;
                        browser_firefox_profile(out, places, profs[j], u, &count);
                    }
                    free(places);
                }
                eng_listdir_free(profs, np);
            }
            free(ffbase);
        }
        eng_listdir_free(users, nusers);
    }
    free(users_dir);
    if (!found_profile)
        fprintf_term(out, "  （未找到可用浏览器 profile：unknown——Chrome/Chromium/Edge/Firefox 均无 History/places.sqlite）\n");
    fprintf_term(out, "browser：共 %d 条历史/下载/扩展线索\n", count);
    fr_budget_note(out);
    return count;
}

int forensics_run_browser(const struct forensics_opts *o, FILE *out)
{
    if (forensics_windows_available()) return forensics_run_browser_win(o, out);
    (void)o;
    int count = 0;
    fprintf_term(out, "browser：浏览器历史/下载记录提取（只读；sqlite3 只读 URI，缺失时 strings 回退）\n");
    char *home = fr_rooted("/home");
    char **users = NULL;
    size_t nusers = 0;
    int found_profile = 0;
    if (eng_listdir(home, &users, &nusers) == 0) {
        for (size_t i = 0; i < nusers; i++) {
            /* D4-P2-28：每用户检查一次预算（每用户触发若干 sqlite 子进程）。 */
            if (forensics_budget_expired()) break;
            const char *u = users[i];
            static const struct { const char *sub; const char *browser; } chrome_like[] = {
                { ".config/google-chrome", "chrome" },
                { ".config/chromium", "chromium" },
                { ".config/microsoft-edge", "edge" },
                { NULL, NULL }
            };
            for (int k = 0; chrome_like[k].sub; k++) {
                char *base = str_fmt("%s/%s/%s", home, u, chrome_like[k].sub);
                char **profs = NULL;
                size_t np = 0;
                if (eng_listdir(base, &profs, &np) == 0) {
                    for (size_t j = 0; j < np; j++) {
                        char *hist = str_fmt("%s/%s/History", base, profs[j]);
                        if (eng_is_regular_file(hist)) {
                            found_profile = 1;
                            browser_chrome_profile(out, hist, chrome_like[k].browser, profs[j], u, &count);
                        }
                        free(hist);
                    }
                    eng_listdir_free(profs, np);
                }
                free(base);
            }
            /* Firefox */
            char *ffbase = str_fmt("%s/%s/.mozilla/firefox", home, u);
            char **profs = NULL;
            size_t np = 0;
            if (eng_listdir(ffbase, &profs, &np) == 0) {
                for (size_t j = 0; j < np; j++) {
                    char *places = str_fmt("%s/%s/places.sqlite", ffbase, profs[j]);
                    if (eng_is_regular_file(places)) {
                        found_profile = 1;
                        browser_firefox_profile(out, places, profs[j], u, &count);
                    }
                    free(places);
                }
                eng_listdir_free(profs, np);
            }
            free(ffbase);
        }
        eng_listdir_free(users, nusers);
    }
    free(home);
    /* root 用户的浏览器 profile */
    {
        char *rh = fr_rooted("/root/.config/google-chrome/Default/History");
        if (eng_is_regular_file(rh)) {
            found_profile = 1;
            browser_chrome_profile(out, rh, "chrome", "Default", "root", &count);
        }
        free(rh);
        char *rf = fr_rooted("/root/.mozilla/firefox");
        char **profs = NULL;
        size_t np = 0;
        if (eng_listdir(rf, &profs, &np) == 0) {
            for (size_t j = 0; j < np; j++) {
                char *places = str_fmt("%s/%s/places.sqlite", rf, profs[j]);
                if (eng_is_regular_file(places)) {
                    found_profile = 1;
                    browser_firefox_profile(out, places, profs[j], "root", &count);
                }
                free(places);
            }
            eng_listdir_free(profs, np);
        }
        free(rf);
    }
    if (!found_profile)
        fprintf_term(out, "  （未找到可用浏览器 profile：unknown——Chrome/Chromium/Edge/Firefox 均无 History/places.sqlite）\n");
    fprintf_term(out, "browser：共 %d 条历史/下载/扩展线索\n", count);
    fr_budget_note(out);
    return count;
}

/* ---- logs ---- */

/* Windows 事件日志文本解析（M4-B1）：输入为 wevtutil /f:text 风格或
 * 夹具文本，每行含 EventID=<n> 或 "Event ID: <n>" 与可选 RecordID。
 * 4625 失败登录、4624 成功登录、4720/4726 用户创建/删除、
 * 4732/4733 组成员增减、7045 服务安装、7036 服务启停、
 * 1102/104 日志清理（反取证）、6005/6006 事件服务启停。
 * RecordID 非连续递增计一次事件缺口（反取证）。 */
struct win_evt_summary {
    int failed_login, accepted_login, user_create, user_delete;
    int group_change, svc_install, svc_state, log_cleared, other;
    long prev_record; /* -1=无 */
    int record_gaps;
    char *samples_failed[3];
    char *samples_clear[2];
    int n_s_failed, n_s_clear;
    /* M5 deep：缺口量化与三联输入。 */
    long first_record; /* 首条 RecordID，-1=无 */
    struct forensics_record_gap gap_list[FORENSICS_RECORD_GAPS_MAX];
    int n_gap_list;
    long clear_record; /* 首条清除事件的 RecordID，-1=无 */
    time_t clear_time; /* 首条清除事件的时间，-1=无 */
    long gap_end_record; /* 最近一次缺口的末条缺失记录号，-1=无缺口 */
    time_t gap_end_time; /* 缺口后首条记录的时间，-1=无 */
    int rotated_exists; /* 轮转/归档事件日志文件存在（残留索引） */
};

static void win_evt_free(struct win_evt_summary *s)
{
    for (int i = 0; i < s->n_s_failed; i++) free(s->samples_failed[i]);
    for (int i = 0; i < s->n_s_clear; i++) free(s->samples_clear[i]);
}

static int win_evt_id(const char *line)
{
    const char *p = strstr(line, "EventID=");
    if (p) return (int)strtol(p + 8, NULL, 10);
    p = strstr(line, "Event ID:");
    if (p) return (int)strtol(p + 9, NULL, 10);
    return -1;
}

static long win_evt_record(const char *line)
{
    const char *p = strstr(line, "RecordID=");
    if (p) return strtol(p + 9, NULL, 10);
    p = strstr(line, "Record ID:");
    if (p) return strtol(p + 10, NULL, 10);
    return -1;
}

static void win_evt_line(struct win_evt_summary *s, const char *line)
{
    /* 行首 ISO 时间（"YYYY-MM-DD HH:MM:SS"，19 字节）；无则 -1。 */
    time_t et = (time_t)-1;
    if (strlen(line) >= 19) {
        char stamp[20];
        memcpy(stamp, line, 19);
        stamp[19] = '\0';
        et = fr_parse_time(stamp);
    }
    long rec = win_evt_record(line);
    if (rec >= 0) {
        if (s->first_record < 0) s->first_record = rec;
        if (s->prev_record >= 0 && rec > s->prev_record + 1) {
            s->record_gaps++;
            if (s->n_gap_list < FORENSICS_RECORD_GAPS_MAX) {
                s->gap_list[s->n_gap_list].start_record = s->prev_record + 1;
                s->gap_list[s->n_gap_list].end_record = rec - 1;
                s->gap_list[s->n_gap_list].missing = rec - s->prev_record - 1;
                s->n_gap_list++;
            }
            s->gap_end_record = rec - 1;
            s->gap_end_time = et;
        }
        if (rec > s->prev_record) s->prev_record = rec;
    }
    int id = win_evt_id(line);
    if (id < 0) { s->other++; return; }
    switch (id) {
    case 4625:
        s->failed_login++;
        if (s->n_s_failed < 3) s->samples_failed[s->n_s_failed++] = xstrdup(line);
        break;
    case 4624: s->accepted_login++; break;
    case 4720: s->user_create++; break;
    case 4726: s->user_delete++; break;
    case 4732: case 4733: s->group_change++; break;
    case 7045: s->svc_install++; break;
    case 7036: s->svc_state++; break;
    case 1102: case 104:
        s->log_cleared++;
        if (s->clear_record < 0) s->clear_record = rec;
        if (s->clear_time == (time_t)-1) s->clear_time = et;
        if (s->n_s_clear < 2) s->samples_clear[s->n_s_clear++] = xstrdup(line);
        break;
    case 6005: case 6006: s->svc_state++; break;
    default: s->other++; break;
    }
}

static int win_evt_file(struct win_evt_summary *s, const char *path)
{
    char *buf = NULL;
    if (eng_read(path, &buf, NULL) != 0) return 0;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save))
        win_evt_line(s, line);
    free(buf);
    return 1;
}

static void win_evt_print(FILE *out, const struct win_evt_summary *s,
                          const char *source)
{
    int total = s->failed_login + s->accepted_login + s->user_create +
                s->user_delete + s->group_change + s->svc_install +
                s->svc_state + s->log_cleared + s->other;
    fprintf_term(out, "  [%s] 事件总数=%d：失败登录=%d 成功登录=%d 用户创建=%d 用户删除=%d "
                 "组成员变更=%d 服务安装=%d 服务启停=%d 日志清理=%d 其他=%d\n",
            source, total, s->failed_login, s->accepted_login, s->user_create,
            s->user_delete, s->group_change, s->svc_install, s->svc_state,
            s->log_cleared, s->other);
    for (int i = 0; i < s->n_s_failed; i++)
        fprintf_term(out, "  样例[失败登录]：%s\n", s->samples_failed[i]);
    if (s->log_cleared > 0) {
        fprintf_term(out, "  ANTI-FORENSICS：检测到 %d 条日志清理事件（EventID 1102/104，"
                     "疑似清理证据，需人工核对）\n", s->log_cleared);
        for (int i = 0; i < s->n_s_clear; i++)
            fprintf_term(out, "  样例[日志清理]：%s\n", s->samples_clear[i]);
    }
    if (s->record_gaps > 0) {
        fprintf_term(out, "  ANTI-FORENSICS：检测到 %d 处事件记录号缺口（RecordID 不连续，"
                     "事件缺口疑似）\n", s->record_gaps);
        for (int i = 0; i < s->n_gap_list; i++)
            fprintf_term(out, "  RECORD-GAP: start=%ld end=%ld missing=%ld\n",
                    s->gap_list[i].start_record, s->gap_list[i].end_record,
                    s->gap_list[i].missing);
    }
    /* M5 deep 三联：清除 + 相邻缺口 + 残留索引（首 RecordID >1 或轮转/
     * 归档日志存在）。相邻：缺口后首条记录时间与清除事件相距 <=3600 秒，
     * 或记录顺序上清除事件在缺口后 10 条记录内。 */
    {
        int has_clear = s->log_cleared > 0;
        int has_gap = 0;
        if (s->record_gaps > 0) {
            if (s->gap_end_time != (time_t)-1 && s->clear_time != (time_t)-1 &&
                s->clear_time >= s->gap_end_time &&
                s->clear_time - s->gap_end_time <= 3600)
                has_gap = 1;
            else if (s->gap_end_record > 0 && s->clear_record > 0 &&
                     s->clear_record >= s->gap_end_record &&
                     s->clear_record - s->gap_end_record <= 10)
                has_gap = 1;
        }
        int has_residual = (s->first_record > 1) || s->rotated_exists;
        if (has_clear || s->record_gaps > 0 || has_residual) {
            if (forensics_logclear_triple(has_clear, has_gap, has_residual))
                fprintf_term(out, "  ANTI-FORENSICS-DEEP: LOG-CLEAR-TRIPLE（清除事件 + "
                             "相邻缺口 + 残留索引三联成立，疑似反取证；需人工核对"
                             "是否为轮转/清理）\n");
            else
                fprintf_term(out, "  ANTI-FORENSICS-DEEP: 单信号（清除=%d 相邻缺口=%d "
                             "残留索引=%d）：三联未成立，不报警（正常日志轮转/清理"
                             "也可能产生单信号）\n",
                        has_clear ? 1 : 0, has_gap ? 1 : 0,
                        has_residual ? 1 : 0);
        }
    }
}

/* 读 Security.txt + System.txt（夹具）或 wevtutil（真实 Windows），
 * 打印分类统计与反取证注记；无来源返回 0。total_out 接收事件总数。 */
static int fr_win_evt_summarize(FILE *out, int *total_out)
{
    struct win_evt_summary s;
    memset(&s, 0, sizeof(s));
    s.prev_record = -1;
    s.first_record = -1;
    s.clear_record = -1;
    s.clear_time = (time_t)-1;
    s.gap_end_record = -1;
    s.gap_end_time = (time_t)-1;
    int have = 0;
    static const char *files[] = {
        "C:/Windows/System32/winevt/Logs/Security.txt",
        "C:/Windows/System32/winevt/Logs/System.txt", NULL
    };
    for (int i = 0; files[i]; i++) {
        char *p = fr_win_path(files[i]);
        if (win_evt_file(&s, p)) have = 1;
        free(p);
    }
    /* 残留索引：轮转/归档事件日志文件存在（Security.txt.1 / System.txt.1）。 */
    static const char *rotated[] = {
        "C:/Windows/System32/winevt/Logs/Security.txt.1",
        "C:/Windows/System32/winevt/Logs/System.txt.1", NULL
    };
    for (int i = 0; rotated[i]; i++) {
        char *p = fr_win_path(rotated[i]);
        char *buf = NULL;
        if (eng_read(p, &buf, NULL) == 0) {
            s.rotated_exists = 1;
            free(buf);
        }
        free(p);
    }
    if (!have && eng_probe()->os == OS_WINDOWS) {
        /* 真实 Windows：wevtutil 只读导出最近事件（文本格式）。 */
        static const char *logs2[] = { "Security", "System", NULL };
        for (int i = 0; logs2[i]; i++) {
            const char *av[] = { "wevtutil.exe", "qe", logs2[i], "/c:200",
                                 "/f:text", NULL };
            EngResult r = eng_shell_argv(av);
            if (r.rc == 0 && r.out) {
                char *save = NULL;
                for (char *line = strtok_r(r.out, "\n", &save); line;
                     line = strtok_r(NULL, "\n", &save))
                    win_evt_line(&s, line);
                have = 1;
            }
            eng_result_free(&r);
        }
    }
    if (!have) return 0;
    win_evt_print(out, &s, "Security+System");
    if (total_out) {
        *total_out = s.failed_login + s.accepted_login + s.user_create +
                     s.user_delete + s.group_change + s.svc_install +
                     s.svc_state + s.log_cleared + s.other;
    }
    char det[256];
    snprintf(det, sizeof(det),
             "failed=%d accepted=%d user_create=%d user_delete=%d "
             "log_cleared=%d record_gaps=%d first_record=%ld triple=%d",
             s.failed_login, s.accepted_login, s.user_create, s.user_delete,
             s.log_cleared, s.record_gaps, s.first_record,
             forensics_logclear_triple(
                 s.log_cleared > 0,
                 s.record_gaps > 0 &&
                     ((s.gap_end_time != (time_t)-1 &&
                       s.clear_time != (time_t)-1 &&
                       s.clear_time >= s.gap_end_time &&
                       s.clear_time - s.gap_end_time <= 3600) ||
                      (s.gap_end_record > 0 && s.clear_record > 0 &&
                       s.clear_record >= s.gap_end_record &&
                       s.clear_record - s.gap_end_record <= 10)),
                 (s.first_record > 1) || s.rotated_exists));
    fr_add("logs", "unknown", "unknown",
           "C:/Windows/System32/winevt/Logs/Security.txt", det, -1);
    win_evt_free(&s);
    return 1;
}

static int forensics_run_logs_win(const struct forensics_opts *o, FILE *out)
{
    (void)o;
    fprintf_term(out, "logs：Windows 事件日志快速摘要（只读）\n");
    int total = 0;
    if (!fr_win_evt_summarize(out, &total)) {
        fprintf_term(out, "  （Windows 事件日志不可用：F_UNSUPPORTED——非 Windows 宿主且无假根夹具，"
                     "或 wevtutil 不可用）\n");
        return 0;
    }
    return total;
}

int forensics_run_logs(const struct forensics_opts *o, FILE *out)
{
    if (forensics_windows_available()) return forensics_run_logs_win(o, out);
    (void)o;
    fprintf_term(out, "logs：日志快速摘要（只读）\n");
    struct log_summary s;
    log_summary_init(&s);
    int have = 0;
    static const char *files[] = { "/var/log/auth.log", "/var/log/auth.log.1",
                                   "/var/log/secure",
                                   "/var/log/audit/audit.log", NULL };
    for (int i = 0; files[i]; i++) {
        char *p = fr_rooted(files[i]);
        if (log_summary_file(p, &s, strstr(files[i], ".1") != NULL)) have = 1;
        free(p);
    }
    if (!have && !ccs_audit_root_active() && !forensics_budget_expired()) {
        /* D4-P2-28：子进程调用前查预算。 */
        const char *av[] = { "journalctl", "--no-pager", "-n", "500",
                             "-o", "short-iso", NULL };
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out) {
            char *save = NULL;
            int nline = 0;
            for (char *line = strtok_r(r.out, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                /* D4-P2-28：每 64 行检查一次预算。 */
                if ((nline++ & 63) == 0 && forensics_budget_expired()) break;
                log_summary_line(&s, line);
            }
            have = 1;
        }
        eng_result_free(&r);
    }
    if (!have) {
        fprintf_term(out, "  （无 auth.log/secure/journal 可读：unknown）\n");
        return 0;
    }
    int total = s.failed_login + s.accepted_login + s.sudo_ev + s.su_ev +
                s.user_change + s.session_ev + s.service_ev + s.other;
    fprintf_term(out, "  事件总数=%d：失败登录=%d 成功登录=%d sudo=%d su=%d 用户增删改=%d 会话=%d 服务启停=%d 其他=%d\n",
            total, s.failed_login, s.accepted_login, s.sudo_ev, s.su_ev,
            s.user_change, s.session_ev, s.service_ev, s.other);
    fprintf_term(out, "  时间窗：%s ~ %s（行首时间，未解析年份）\n",
            s.first_ts[0] ? s.first_ts : "unknown",
            s.last_ts[0] ? s.last_ts : "unknown");
    /* D4-P2-29：样例行是原始日志行，打印前统一脱敏（单行语义）。 */
    for (int i = 0; i < s.n_s_failed; i++) {
        char *m = fr_mask_print(s.samples_failed[i]);
        fprintf_term_line(out, "  样例[失败登录]：%s\n", m ? m : s.samples_failed[i]);
        free(m);
    }
    for (int i = 0; i < s.n_s_sudo; i++) {
        char *m = fr_mask_print(s.samples_sudo[i]);
        fprintf_term_line(out, "  样例[sudo]：%s\n", m ? m : s.samples_sudo[i]);
        free(m);
    }
    if (s.user_change > 0)
        fprintf_term(out, "  注意：检测到 %d 条用户增删改事件，请人工核对是否为授权变更。\n", s.user_change);
    fr_print_antiforensics(out, &s);
    char det[128];
    snprintf(det, sizeof(det),
             "failed=%d accepted=%d sudo=%d su=%d user_change=%d sessions=%d services=%d",
             s.failed_login, s.accepted_login, s.sudo_ev, s.su_ev,
             s.user_change, s.session_ev, s.service_ev);
    fr_add("logs", s.last_ts[0] ? s.last_ts : "unknown", "unknown",
           "/var/log/auth.log", det, -1);
    log_summary_free(&s);
    fr_budget_note(out);
    return total;
}

/* ---- decode runner ---- */

int forensics_run_decode(const struct forensics_opts *o, FILE *out)
{
    char *input = NULL;
    const char *loc = "argv";
    if (o->decode_is_file && o->decode_input) {
        loc = o->decode_input;
        char *p = fr_rooted(o->decode_input);
        if (eng_read(p, &input, NULL) != 0) {
            fprintf_term(out, "decode：无法读取输入文件：%s\n", o->decode_input);
            free(p);
            return -1;
        }
        free(p);
        /* 去首尾空白 */
        char *t = trim(input);
        memmove(input, t, strlen(t) + 1);
    } else if (o->decode_input) {
        input = xstrdup(o->decode_input);
    } else {
        fprintf_term(out, "decode：需要输入（用法：forensics decode <编码串> 或 forensics decode --file <路径>）\n");
        return -1;
    }
    fprintf_term(out, "decode：输入位置=%s 输入长度=%zu（纯内存变换，不写文件）\n",
            loc, strlen(input));
    char *plain = NULL, *chain = NULL;
    double conf = 0;
    int rc = forensics_decode_best(input, &plain, &chain, &conf);
    if (rc < 0) {
        fprintf_term(out, "decode：输入过长（上限 %d 字节），拒绝处理\n", FR_DECODE_MAX_INPUT);
        free(input);
        return -1;
    }
    if (rc == 0) {
        fprintf_term(out, "decode：无可读候选（尝试 base64/ROT13/hex/URL/HTML/reverse 组合链，深度上限 %d）\n",
                FR_DECODE_MAX_DEPTH);
        fprintf_term(out, "decode：候选明文=unknown 置信度=0.000\n");
        free(input);
        return 0;
    }
    fprintf_term(out, "decode：解码链=%s 置信度=%.3f（仅用于排序，不是正确答案概率）\n",
            chain, conf);
    fprintf_term(out, "decode：候选明文=%s\n", plain);
    char det[512];
    snprintf(det, sizeof(det), "chain=%s conf=%.3f plain=%s", chain, conf, plain);
    fr_add("decode", "unknown", "unknown", loc, det, conf);
    free(plain);
    free(chain);
    free(input);
    return 1;
}

/* ---- report ---- */

static int fr_copy_tmp(FILE *tmp, FILE *dst)
{
    rewind(tmp);
    char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), tmp)) > 0)
        if (fwrite(buf, 1, r, dst) != r) return -1;
    return 0;
}

/* 把一个收集器的输出收进 tmpfile 再拼进报告；失败记一行 unknown。 */
static int fr_report_section(FILE *report, const char *title,
                             int (*fn)(const struct forensics_opts *, FILE *),
                             const struct forensics_opts *o)
{
    FILE *tmp = tmpfile();
    if (!tmp) {
        fprintf_term(report, "## %s\n（本节收集失败：无法创建临时缓冲）\n\n", title);
        return -1;
    }
    int rc = fn(o, tmp);
    fprintf_term(report, "## %s\n", title);
    if (rc < 0)
        fprintf_term(report, "（本节执行失败，见上文说明；未决问题见文末）\n");
    if (fr_copy_tmp(tmp, report) != 0) {
        fclose(tmp);
        return -1;
    }
    fclose(tmp);
    fprintf_term(report, "\n");
    return rc;
}

/* 只写输出打开（D4-P1-1 加固，旧实现只防符号链接一半）：
 *  1. 敏感目标 denylist（复用 txn undo 口径）：/etc/passwd 等一律拒绝；
 *  2. 父目录信任检查（与 scan ensure_out_dir 同口径）：父目录须真实存在、
 *     为目录、非符号链接、属主为当前用户、非组/他人可写；打开时以
 *     openat 锚定在已验父目录 fd 上，防父目录被换；D5-P1-5：先对整条父路径
 *     跑 path_components_nofollow_ok（中间分量链接一律拒绝，O_NOFOLLOW
 *     只验末分量），再对 realpath 解析后的目标重跑 denylist；
 *  3. 硬链接：先查后验，绝不先截断——已存在文件须 st_nlink == 1 否则
 *     拒绝（--force 也不豁免）；覆盖时 unlink 后 O_EXCL 重建：受害链
 *     仍指向旧 inode、内容不受影响；unlink 不跟随符号链接；
 *  4. 已存在文件默认拒绝覆盖，须显式 --force 才覆盖（--force 仍受
 *     1–3 约束：链接/硬链接/敏感目标一律拒绝）。
 * 新文件以 0600 创建（报告可含口令等敏感内容）；--force 重建后同样 0600。
 * 返回 FILE* 或 NULL（已向 out 说明原因）。force 由调用方自
 * forensics_opts->force 传入。 */
static FILE *fr_open_output_nofollow(const char *path, FILE *out, int force)
{
#ifndef _WIN32
    if (!path || !*path) {
        fprintf_term(out, "report：拒绝写入输出路径（路径为空）\n");
        return NULL;
    }
    /* 1. 敏感目标 denylist：原串与绝对化后双检（相对路径 "../etc/passwd"
     * 类须按绝对化结果命中；父目录链接情形由第 2 步主防线拦截）。 */
    if (txn_undo_target_needs_yes(path)) {
        fprintf_term(out, "report：拒绝写入敏感目标：%s\n", path);
        return NULL;
    }
    if (path[0] != '/') {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd))) {
            char *abs = str_fmt("%s/%s", cwd, path);
            int deny = txn_undo_target_needs_yes(abs);
            free(abs);
            if (deny) {
                fprintf_term(out, "report：拒绝写入敏感目标：%s\n", path);
                return NULL;
            }
        }
    }
    /* 拆父目录/末分量。 */
    const char *slash = strrchr(path, '/');
    char parent[PATH_MAX];
    const char *base;
    if (!slash) {
        snprintf(parent, sizeof(parent), ".");
        base = path;
    } else if (slash == path) {
        snprintf(parent, sizeof(parent), "/");
        base = slash + 1;
    } else {
        size_t plen = (size_t)(slash - path);
        if (plen >= sizeof(parent)) {
            fprintf_term(out, "report：拒绝写入输出路径（路径过长）：%s\n", path);
            return NULL;
        }
        memcpy(parent, path, plen);
        parent[plen] = '\0';
        base = slash + 1;
    }
    if (!*base) {
        fprintf_term(out, "report：拒绝写入输出路径（末分量为空）：%s\n", path);
        return NULL;
    }
    /* 2a. D5-P1-5：父路径中间分量逐段 nofollow 校验（与
     * pack_check_out_parent_trusted / ensure_out_dir 同口径）。
     * open(parent, O_NOFOLLOW) 只验末分量，中间分量（如
     * linkdir/sub 中的 linkdir）照常跟随，--force 下可覆盖任意
     * 可写位置的文件。只验父路径：末分量是待建文件，由下文
     * fstatat/openat O_NOFOLLOW 另行把关。D5-P2-17（atomic_write
     * 同族）与 D5-P2-41 是 P2，本轮不动。 */
    if (!path_components_nofollow_ok(parent)) {
        fprintf_term(out, "report：拒绝写入输出路径（路径中间分量存在符号链接、"
                        "不存在或不是目录）：%s\n", path);
        return NULL;
    }
    /* 2b. D5-P1-5：realpath 解析后的目标再跑一次 denylist。词法路径
     * （如 linkdir/etc/passwd，其中 linkdir -> /）躲得过字面与词法
     * 绝对化 denylist，解析后 /etc/passwd 即命中。目标尚不存在时
     * realpath 失败，改解父目录 + 末分量拼接后再查（父目录已由 2a
     * 验为无链接，故拼接结果即解析结果）。 */
    {
        char rp[PATH_MAX];
        if (realpath(path, rp) != NULL) {
            if (txn_undo_target_needs_yes(rp)) {
                fprintf_term(out, "report：拒绝写入敏感目标：%s\n", path);
                return NULL;
            }
        } else {
            char prp[PATH_MAX];
            if (realpath(parent, prp) != NULL) {
                char *joined = str_fmt("%s/%s", prp, base);
                int deny = txn_undo_target_needs_yes(joined);
                free(joined);
                if (deny) {
                    fprintf_term(out, "report：拒绝写入敏感目标：%s\n", path);
                    return NULL;
                }
            }
        }
    }
    /* 2. 父目录：O_NOFOLLOW 打开 + fstat 信任检查。 */
    int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) {
        if (errno == ELOOP)
            fprintf_term(out, "report：拒绝写入输出路径（父目录是符号链接）：%s\n", path);
        else
            fprintf_term(out, "report：无法写入输出路径（父目录不存在或不可访问）：%s\n", path);
        return NULL;
    }
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || !S_ISDIR(pst.st_mode) ||
        pst.st_uid != geteuid() || (pst.st_mode & 022)) {
        close(pfd);
        fprintf_term(out, "report：拒绝写入输出路径：父目录 %s 须为属主是当前用户、"
                        "非符号链接、非组/他人可写的目录\n", parent);
        return NULL;
    }
    /* 3/4. 已存在文件：符号链接拒绝；无 --force 拒绝覆盖；--force 下
     * 硬链接/非常规文件拒绝；通过检查后 unlink 再 O_EXCL 重建（绝不
     * O_TRUNC 原地截断——原地截断会在 nlink 检查前销毁硬链接另一端）。 */
    struct stat est;
    if (fstatat(pfd, base, &est, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(est.st_mode)) {
            close(pfd);
            fprintf_term(out, "report：拒绝写入输出路径（符号链接）：%s\n", path);
            return NULL;
        }
        if (!force) {
            close(pfd);
            fprintf_term(out, "report：拒绝写入输出路径（文件已存在，覆盖须显式加 --force）：%s\n",
                         path);
            return NULL;
        }
        if (!S_ISREG(est.st_mode) || est.st_nlink != 1) {
            close(pfd);
            fprintf_term(out, "report：拒绝写入输出路径（不是常规文件，或存在硬链接）：%s\n", path);
            return NULL;
        }
        if (unlinkat(pfd, base, 0) != 0) {
            close(pfd);
            fprintf_term(out, "report：无法写入输出路径（不能移除已存在文件）：%s\n", path);
            return NULL;
        }
    }
    /* O_EXCL 重建：若检查后有人重建了该路径（链接或文件），EEXIST 拒绝。 */
    int fd = openat(pfd, base, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        close(pfd);
        if (errno == EEXIST)
            fprintf_term(out, "report：拒绝写入输出路径（路径已被重建，疑似竞态）：%s\n", path);
        else
            fprintf_term(out, "report：无法写入输出路径：%s\n", path);
        return NULL;
    }
    /* 纵深检查：新创建文件必为常规文件且 nlink==1；万一不符则关闭并
     * 删掉刚建文件（未做任何截断，原文件不受影响）。 */
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(fd);
        unlinkat(pfd, base, 0);
        close(pfd);
        fprintf_term(out, "report：拒绝写入输出路径（不是常规文件，或存在硬链接）：%s\n", path);
        return NULL;
    }
    close(pfd);
    FILE *f = fdopen(fd, "w");
    if (!f) close(fd);
    return f;
#else
    /* Windows：禁止重解析点（符号链接/junction）；已存在文件默认拒绝
     * 覆盖；--force 时先 remove 再 "wx" 独占创建——remove 只删该名字，
     * 硬链接另一端内容不受影响（fopen("w") 原地截断会销毁硬链接目标，
     * 故不用）。敏感目标 denylist 为 POSIX 口径，此处不适用。 */
    if (!path || !*path) {
        fprintf_term(out, "report：拒绝写入输出路径（路径为空）\n");
        return NULL;
    }
    DWORD attr = GetFileAttributesA(path);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fprintf_term(out, "report：拒绝写入输出路径（符号链接）：%s\n", path);
        return NULL;
    }
    if (attr != INVALID_FILE_ATTRIBUTES && !force) {
        fprintf_term(out, "report：拒绝写入输出路径（文件已存在，覆盖须显式加 --force）：%s\n",
                     path);
        return NULL;
    }
    if (attr != INVALID_FILE_ATTRIBUTES && remove(path) != 0) {
        fprintf_term(out, "report：无法写入输出路径（不能移除已存在文件）：%s\n", path);
        return NULL;
    }
    FILE *f = fopen(path, "wx");
    if (!f) fprintf_term(out, "report：无法写入输出路径：%s\n", path);
    return f;
#endif
}

int forensics_run_report(const struct forensics_opts *o, FILE *out)
{
    /* 文本报告只写显式 --output；机读只写显式 --json-output / --ndjson-output。
     * 三者都未给时文本打到 stdout，机读不落盘（并注明）。 */
    FILE *rep = out;
    int close_rep = 0;
    if (o->output) {
        rep = fr_open_output_nofollow(o->output, out, o->force);
        if (!rep) return -1;
        close_rep = 1;
    }
    /* P2-5：本次报告内全部 10 节共享一个 deadline（经 forensics_cmd
     * 进入时已启用则保持原 deadline，不延长预算）。 */
    forensics_budget_start(o);
    forensics_collect_enable(1);
    fr_entries_clear();

    time_t now = time(NULL);
    char ts[32];
    fr_fmt_time(now, ts, sizeof(ts));
    const char *root = ccs_audit_root();
    fprintf_term(rep, "CCS-AUDIT FORENSICS REPORT（取证底稿草稿，不是官方答案）\n");
    fprintf_term(rep, "生成时间：%s\n", ts);
    fprintf_term(rep, "扫描根：%s\n", (root && *root) ? root : "/");
    fprintf_term(rep, "说明：本报告只提供候选答案底稿；不写入 Forensics Questions 答案文件，"
                 "不与 scoring client 交互；置信度只用于排序。\n");
    int nauto = 0;
    char **autorun = forensics_autorun_list(&nauto);
    if (autorun && nauto > 0) {
        fprintf_term(rep, "config forensics_autorun：");
        for (int i = 0; i < nauto; i++)
            fprintf_term(rep, "%s%s", i ? ", " : "", autorun[i]);
        fprintf_term(rep, "\n");
        cfg_free_list(autorun, nauto);
    } else {
        fprintf_term(rep, "config forensics_autorun：（未配置）\n");
    }
    fprintf_term(rep, "\n分节索引：\n");
    fprintf_term(rep, "  1. timeline   文件时间线（基础排序与过滤；埋点聚类用 timeline --cluster）\n");
    fprintf_term(rep, "  2. users      用户与登录侦查\n");
    fprintf_term(rep, "  3. find-media 媒体/隐藏文件搜索\n");
    fprintf_term(rep, "  4. search     内容搜索（password / flag，各限 20 条）\n");
    fprintf_term(rep, "  5. startup    持久化汇总\n");
    fprintf_term(rep, "  6. procs      进程与网络侦查\n");
    fprintf_term(rep, "  7. browser    浏览器历史/下载记录\n");
    fprintf_term(rep, "  8. logs       日志快速摘要\n");
    fprintf_term(rep, "  9. decode     编码链解码（无输入时跳过）\n");
    fprintf_term(rep, "  10. chains    跨证据痕迹链（M5 deep，audit-only；R1/R2/R3 关联规则）\n");
    fprintf_term(rep, "  11. 未决问题  需人工核对的事项\n\n");

    struct forensics_opts so = *o;
    if (so.limit <= 0) so.limit = 200;

    fr_report_section(rep, "1. timeline", forensics_run_timeline, &so);
    fr_report_section(rep, "2. users", forensics_run_users, &so);
    fr_report_section(rep, "3. find-media", forensics_run_find_media, &so);
    fprintf_term(rep, "## 4. search\n");
    {
        struct forensics_opts kw = so;
        kw.limit = 20;
        kw.keyword = "password";
        FILE *tmp = tmpfile();
        if (tmp) {
            int rc = forensics_run_search(&kw, tmp);
            if (rc < 0) fprintf_term(rep, "（password 搜索执行失败）\n");
            else fr_copy_tmp(tmp, rep);
            fclose(tmp);
        }
        kw.keyword = "flag";
        tmp = tmpfile();
        if (tmp) {
            int rc = forensics_run_search(&kw, tmp);
            if (rc < 0) fprintf_term(rep, "（flag 搜索执行失败）\n");
            else fr_copy_tmp(tmp, rep);
            fclose(tmp);
        }
    }
    fprintf_term(rep, "\n");
    fr_report_section(rep, "5. startup", forensics_run_startup, &so);
    fr_report_section(rep, "6. procs", forensics_run_procs, &so);
    fr_report_section(rep, "7. browser", forensics_run_browser, &so);
    fr_report_section(rep, "8. logs", forensics_run_logs, &so);
    fprintf_term(rep, "## 9. decode\n");
    if (o->decode_input) {
        FILE *tmp = tmpfile();
        if (tmp) {
            forensics_run_decode(o, tmp);
            fr_copy_tmp(tmp, rep);
            fclose(tmp);
        }
    } else {
        fprintf_term(rep, "（未提供解码输入：跳过；用 forensics decode <编码串> 单独执行）\n");
    }
    fprintf_term(rep, "\n");
    /* M5 deep：chains 用收集表快照打印，不重置/不改动收集表，机读
     * JSON/NDJSON 输出不受影响。 */
    fprintf_term(rep, "## 10. chains（跨证据痕迹链，audit-only）\n");
    {
        struct forensic_entry *snap = NULL;
        int n = forensics_collect_snapshot(&snap);
        FILE *tmp = tmpfile();
        if (tmp) {
            forensics_trace_chains(snap, n, tmp);
            fr_copy_tmp(tmp, rep);
            fclose(tmp);
        } else {
            fprintf_term(rep, "（本节收集失败：无法创建临时缓冲）\n");
        }
        forensics_collect_snapshot_free(snap, n);
    }
    fprintf_term(rep, "\n");
    fprintf_term(rep, "## 11. 未决问题（需人工核对）\n");
    fprintf_term(rep, "  - 标 unknown 的三要素（时间/用户/路径）需人工补证据，不得编造。\n");
    fprintf_term(rep, "  - 埋点时间聚类：用 forensics timeline --cluster（峰值窗内被改文件即候选清单，audit-only）。\n");
    fprintf_term(rep, "  - users 中“不在授权用户单内”只是候选，需对照场景 README 核对。\n");
    fprintf_term(rep, "  - find-media 的 magic 不符只是疑似伪装，需人工确认文件真实用途。\n");
    fprintf_term(rep, "  - decode 置信度只用于排序，不是正确答案概率。\n");
    fprintf_term(rep, "  - 本报告是底稿，不是官方答案；填写 Forensics Questions 前请人工复核。\n");
    /* P2-5：预算触发时在报告末尾汇总注明（各节的提示已随节内容写入报告）。 */
    if (forensics_budget_exceeded_flag()) {
        double bsec = forensics_budget_seconds();
        fprintf_term(rep, "注意：本次报告因 forensics 时间预算耗尽而提前停止遍历，"
                     "部分章节为部分结果（预算 %.3g 秒）；需完整结果时用 "
                     "--time-budget 调大预算后重跑。\n", bsec);
    }
    fprintf_term(rep, "\n机读条目数：%d\n", forensics_collect_count());

    /* 机读输出：只写显式路径（nofollow，见 fr_open_output_nofollow）。 */
    char *json = forensics_collect_json();
    char *ndjson = forensics_collect_ndjson();
    if (o->json_output) {
        FILE *jf = fr_open_output_nofollow(o->json_output, out, o->force);
        if (jf) {
            struct sbuf sb;
            sb_init(&sb);
            sb_addf(&sb, "{\"generated\":\"%s\",\"root\":\"", ts);
            fr_json_escape(&sb, (root && *root) ? root : "/");
            sb_add(&sb, "\",\"draft\":true,\"entries\":");
            sb_add(&sb, json);
            sb_add(&sb, "}\n");
            fputs(sb.buf, jf);
            sb_free(&sb);
            fclose(jf);
        }
    }
    if (o->ndjson_output) {
        FILE *nf = fr_open_output_nofollow(o->ndjson_output, out, o->force);
        if (nf) {
            fputs(ndjson, nf);
            fclose(nf);
        }
    }
    if (!o->json_output || !o->ndjson_output) {
        fprintf_term(rep, "（机读输出：JSON/NDJSON 只写显式 --json-output / --ndjson-output 路径；"
                     "未指定的不落盘）\n");
    }
    free(json);
    free(ndjson);
    forensics_collect_enable(0);
    fr_entries_clear();

    if (close_rep) {
        fclose(rep);
        fprintf_term(out, "report：取证底稿已写入 %s\n", o->output);
        if (o->json_output) fprintf_term(out, "report：机读 JSON 已写入 %s\n", o->json_output);
        if (o->ndjson_output) fprintf_term(out, "report：机读 NDJSON 已写入 %s\n", o->ndjson_output);
        /* P2-5：写文件时预算提示在报告文件内，stdout 上只留一行醒目提醒。 */
        if (forensics_budget_exceeded_flag())
            fprintf_term(out, "report：注意：本次报告因时间预算耗尽而提前停止遍历，部分章节为部分结果（见报告末尾）。\n");
    }
    forensics_budget_finish();
    return 0;
}

/* ---- config 接入 ---- */

static int g_cfg_loaded = 0;
static int g_cfg_broken = 0; /* P2-6：配置解析失败（fail-closed） */

/* P2-6（deep9）：配置加载 fail-closed。旧实现丢弃
 * cfg_load_default_search 返回值，语法错误前已解析的条目（含
 * [forensics.custom] 任意 argv 步骤、autorun 列表）照常生效。
 * 现：解析失败（rc<0）即 cfg_reset 清空部分条目并置 broken，
 * custom/autorun 拒绝执行；无配置文件（rc==1）与加载成功（rc==0）
 * 正常。返回 0=可用，-1=broken。 */
static int fr_ensure_config(void)
{
    if (!g_cfg_loaded) {
        g_cfg_loaded = 1;
        int rc = cfg_load_default_search(NULL);
        if (rc < 0) {
            cfg_reset();
            g_cfg_broken = 1;
            fprintf(stderr, "forensics：配置文件解析失败，已清空部分条目，"
                            "custom/autorun 拒绝执行（fail-closed）\n");
        }
    }
    return g_cfg_broken ? -1 : 0;
}

int forensics_config_broken(void)
{
    return fr_ensure_config() != 0;
}

char **forensics_autorun_list(int *n_out)
{
    if (fr_ensure_config() != 0) {
        if (n_out) *n_out = 0;
        return NULL;
    }
    return cfg_get_list("forensics", "autorun", n_out);
}

/* argv 切分：空白分隔，支持 '单引号' 与 "双引号" 分组；反斜杠只在引号内
 * 转义引号本身与反斜杠。失败（引号未闭合）返回 NULL。 */
static char **fr_split_argv(const char *s, int *n_out)
{
    *n_out = 0;
    if (!s || !*s) return NULL;
    struct strvec sv = { 0 };
    struct sbuf cur;
    sb_init(&cur);
    int in_s = 0, in_d = 0, has = 0;
    for (size_t i = 0; s[i]; i++) {
        char c = s[i];
        if (in_s) {
            if (c == '\'') in_s = 0;
            else if (c == '\\' && (s[i + 1] == '\'' || s[i + 1] == '\\')) sb_addn(&cur, s + ++i, 1);
            else sb_addn(&cur, &c, 1);
        } else if (in_d) {
            if (c == '"') in_d = 0;
            else if (c == '\\' && (s[i + 1] == '"' || s[i + 1] == '\\')) sb_addn(&cur, s + ++i, 1);
            else sb_addn(&cur, &c, 1);
        } else if (c == '\'') { in_s = 1; has = 1; }
        else if (c == '"') { in_d = 1; has = 1; }
        else if (isspace((unsigned char)c)) {
            if (has || cur.len > 0) { sv_push(&sv, cur.buf); sb_init(&cur); has = 0; }
        } else { sb_addn(&cur, &c, 1); has = 1; }
    }
    if (in_s || in_d) { sb_free(&cur); sv_free(&sv); return NULL; }
    if (has || cur.len > 0) sv_push(&sv, cur.buf);
    else sb_free(&cur);
    sv_push(&sv, NULL);
    *n_out = (int)sv.n - 1;
    return sv.v;
}

int forensics_run_custom_step(const char *name, FILE *out)
{
    if (!name || !*name) return 1;
    for (const char *p = name; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_') {
            fprintf_term(out, "custom：步骤名非法（只允许字母数字/横线/下划线）：%s\n", name);
            return 1;
        }
    }
    if (fr_ensure_config() != 0) {
        fprintf_term(out, "custom：配置文件解析失败，拒绝执行步骤 %s（fail-closed）\n", name);
        return -1;
    }
    const char *decl = cfg_get("forensics.custom", name);
    if (!decl || !*decl) {
        fprintf_term(out, "custom：未声明步骤 [forensics.custom] %s\n", name);
        return 1;
    }
    int nargs = 0;
    char **av = fr_split_argv(decl, &nargs);
    if (!av || nargs == 0) {
        fprintf_term(out, "custom：步骤声明无法解析为 argv：%s\n", name);
        free(av);
        return -1;
    }
    fprintf_term(out, "custom：执行队伍自定义步骤 %s（argv 直传，无 shell）：", name);
    for (int i = 0; i < nargs; i++) fprintf_term(out, " [%s]", av[i]);
    fprintf_term(out, "\n");
    EngResult r = eng_shell_argv((const char **)av);
    if (r.out && *r.out) fputs_term(out, r.out);
    if (r.err && *r.err) fputs_term(out, r.err);
    int rc = r.rc;
    eng_result_free(&r);
    for (int i = 0; i < nargs; i++) free(av[i]);
    free(av);
    return rc == 0 ? 0 : -1;
}

/* ---- 分发 ---- */

static void forensics_usage(FILE *out)
{
    fprintf_term(out,
        "用法：ccs-audit forensics <子命令> [选项]\n"
        "取证辅助（设计文档 §3.12/§3.13）：只读候选答案底稿，不是自动答题机。\n"
        "除 decode（纯内存变换）与 report（只写显式输出路径）外，各子命令默认只读；\n"
        "不写文件、不更新 locate 数据库、不终止进程、不清理证据。\n"
        "子命令：\n"
        "  timeline [--path DIR] [--user U] [--since T] [--until T] [--limit N]\n"
        "      文件时间线（按 mtime 倒序；埋点聚类用 timeline --cluster）\n"        "  timeline --cluster [--path DIR] [--cluster-window 秒] [--cluster-min N]\n"        "      ctime/mtime 聚类找埋点：偏离系统安装时间的峰值窗内被改文件即候选清单；\n"
        "      缺省窗宽 3600 秒、最少文件数 5、ctime 权重 1.0 / mtime 权重 0.5；\n"
        "      安装峰与系统更新/批量安装峰与包管理/更新日志交叉排除；只输出清单（audit-only）\n"
        "  users\n"
        "      用户与登录侦查（账户/异常 UID/特权组/lastlog/last/w/auth.log 摘要）\n"
        "  find-media [--path DIR] [--limit N]\n"
        "      媒体/隐藏文件搜索（后缀、file magic 与扩展名不符、隐藏目录）\n"
        "  search <keyword> [--path DIR] [--limit N]\n"
        "      内容搜索（.bash_history/配置目录在默认范围内；大小/噪声上限）\n"
        "  startup\n"
        "      持久化汇总（Linux：cron/systemd/init.d/rc.local/shell 启动文件；Windows：Run 键/Startup 文件夹/计划任务/服务）\n"
        "      M5 deep：WMI 订阅三元组、Run 键变体（RunOnce/Policies/IFEO/AppInit_DLLs/Winlogon）、fileless 模式标记、伪装名候选\n"
        "  procs\n"
        "      进程与网络侦查（可疑进程、父子关系、监听端口、LD_PRELOAD）\n"
        "  browser\n"
        "      浏览器历史/下载记录（Chrome/Chromium/Edge/Firefox profile）\n"
        "  logs\n"
        "      日志快速摘要（auth.log/journal 分类统计、失败登录、sudo/su、用户增删改）\n"
        "      M5 deep：audit 序列缺口（SEQ-GAP）、log clear 三联判定（LOG-CLEAR-TRIPLE）\n"
        "  antiforensics\n"
        "      反取证检测汇总（M5 deep，audit-only）：logs + timeline + timeline --cluster 的信号组合；\n"
        "      LOG-CLEAR-TRIPLE / RECORD-GAP / SEQ-GAP / BATCH-TIMESTAMP / TIMESTOMP-CROSS；\n"
        "      单信号只注记、不报警；正常轮转/清理、备份恢复/归档解压不得报警\n"
        "  chains\n"
        "      跨证据痕迹链（M5 deep，audit-only）：时间线/用户/媒体/持久化/进程/浏览器/日志按\n"
        "      时间/用户/路径关联成链（R1 同对象+同用户+24h 内；R2 同用户+≥3 节+24h 内；R3 同对象不限时间）；\n"
        "      无法取得的要素写 unknown；每条证据最多加入一条链\n"
        "  decode <编码串> | decode --file <路径>\n"
        "      编码链解码（base64/ROT13/hex/URL/HTML/reverse，深度上限 3；CP19 TR2 Q1 为 base64→ROT13）\n"
        "  report --output <路径> [--json-output <路径>] [--ndjson-output <路径>] [--force]\n"
        "      一键汇总为取证底稿（分节索引、候选答案、证据引用、未决问题；\n"
        "      文本 + 机读 JSON/NDJSON；只写显式指定的路径；已存在文件默认\n"
        "      拒绝覆盖，须 --force 才截断，符号链接/硬链接/敏感目标一律拒绝）\n"
        "  autorun\n"
        "      执行 config [forensics] autorun 列出的子命令\n"
        "  custom <步骤名>\n"
        "      执行 config [forensics.custom] 声明的 argv 步骤（无 shell 拼接）\n"
        "通用说明：无法取得的时间/用户/路径写 unknown，不编造；\n"
        "  --path 为绝对路径时走 ccs_audit_root() 假根前缀（selftest 口径）。\n"
        "时间预算（P2-5）：一次调用内各子命令共享一个全局 deadline（单调时钟），\n"
        "  默认 120 秒；--time-budget <秒>（可带小数，0=不限）或环境变量\n"
        "  CCS_AUDIT_FORENSICS_TIME_BUDGET（秒）可覆盖，CLI 优先于环境变量；\n"
        "  超时即干净停止遍历，已产出部分结果照常输出并注明“时间预算耗尽”，不是错误。\n");
}

/* 解析各子命令通用选项；positionals 收集进 pos（调用方释放指针数组，
 * 字符串仍归 argv）。未知选项返回 -1 并打印；--help 返回 -2。 */
static int fr_parse_opts(int argc, char **argv, struct forensics_opts *o,
                         char ***pos, int *npos)
{
    memset(o, 0, sizeof(*o));
    *pos = NULL;
    *npos = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--path") == 0 && i + 1 < argc) o->path = argv[++i];
        else if (strcmp(a, "--user") == 0 && i + 1 < argc) o->user = argv[++i];
        else if (strcmp(a, "--since") == 0 && i + 1 < argc) o->since = argv[++i];
        else if (strcmp(a, "--until") == 0 && i + 1 < argc) o->until = argv[++i];
        else if (strcmp(a, "--limit") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (end && *end == '\0' && v >= 0) o->limit = v;
            else { fprintf_term(stderr, "forensics：--limit 须为非负整数\n"); return -1; }
        }
        else if (strcmp(a, "--output") == 0 && i + 1 < argc) o->output = argv[++i];
        else if (strcmp(a, "--json-output") == 0 && i + 1 < argc) o->json_output = argv[++i];
        else if (strcmp(a, "--ndjson-output") == 0 && i + 1 < argc) o->ndjson_output = argv[++i];
        else if (strcmp(a, "--force") == 0) o->force = 1;
        else if (strcmp(a, "--file") == 0 && i + 1 < argc) {
            o->decode_input = argv[++i];
            o->decode_is_file = 1;
        }
        else if (strcmp(a, "--json") == 0) o->json = 1;
        else if (strcmp(a, "--cluster") == 0) o->cluster = 1;
        else if (strcmp(a, "--cluster-window") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (end && *end == '\0' && v > 0) o->cluster_window = v;
            else { fprintf_term(stderr, "forensics：--cluster-window 须为正整数秒\n"); return -1; }
        }
        else if (strcmp(a, "--cluster-min") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (end && *end == '\0' && v > 0) o->cluster_min = (int)v;
            else { fprintf_term(stderr, "forensics：--cluster-min 须为正整数\n"); return -1; }
        }
        else if (strcmp(a, "--time-budget") == 0 && i + 1 < argc) {
            /* P2-5：全局时间预算（秒，可带小数；0=不限；负数/非数字拒绝）。 */
            char *end = NULL;
            const char *varg = argv[++i];
            double sec = strtod(varg, &end);
            if (end == varg || *end != '\0' || sec != sec || sec < 0.0) {
                fprintf_term(stderr, "forensics：--time-budget 须为非负数秒（0=不限）\n");
                return -1;
            }
            if (sec == 0.0) o->time_budget_ms = -1;
            else if (sec * 1000.0 >= (double)(LONG_MAX / 2)) o->time_budget_ms = LONG_MAX / 2;
            else o->time_budget_ms = (long)(sec * 1000.0 + 0.5);
        }
        else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) return -2;
        else if (a[0] == '-' && a[1] != '\0') {
            fprintf_term(stderr, "forensics：未知选项：%s\n", a);
            return -1;
        } else {
            *pos = xrealloc(*pos, (size_t)(*npos + 1) * sizeof(char *));
            (*pos)[(*npos)++] = argv[i];
        }
    }
    return 0;
}

/* ---- M5 deep：反取证检测汇总（D2）与跨证据痕迹链（D3） ---- */

/* 逐行复制 tmpfile 到 out，同时计数反取证标记。返回复制的行数。 */
static void fr_copy_tmp_count(FILE *tmp, FILE *out, int *triples, int *gaps,
                              int *batches, int *stomps)
{
    if (!tmp) return;
    rewind(tmp);
    char line[8192];
    while (fgets(line, sizeof(line), tmp)) {
        if (triples && strstr(line, "LOG-CLEAR-TRIPLE")) (*triples)++;
        if (gaps && (strstr(line, "RECORD-GAP:") || strstr(line, "SEQ-GAP:")))
            (*gaps)++;
        if (batches && strstr(line, "BATCH-TIMESTAMP:") &&
            !strstr(line, "BATCH-TIMESTAMP-EXCLUDED:"))
            (*batches)++;
        if (stomps && strstr(line, "TIMESTOMP-CROSS:")) (*stomps)++;
        fputs_term(out, line);
    }
}

int forensics_run_antiforensics(const struct forensics_opts *o, FILE *out)
{
    /* P2-5：本次内含 logs + timeline + timeline --cluster 三次遍历，共享一个 deadline。 */
    forensics_budget_start(o);
    fprintf_term(out, "反取证检测汇总（audit-only；只报告信号组合，不判定为确定后门）\n");
    fprintf_term(out, "定义：\n");
    fprintf_term(out, "  LOG-CLEAR-TRIPLE = 清除事件 + 相邻缺口 + 残留索引 三者齐备；"
                 "任一单信号只注记，不报警。\n");
    fprintf_term(out, "  BATCH-TIMESTAMP = ≥3 文件共享同一 mtime 秒且 ctime ≥2 个不同值；"
                 "包管理日志交叉（≥3 行在 [mtime, mtime+1h) 且多数为系统路径）时排除。\n");
    fprintf_term(out, "  TIMESTOMP-CROSS = ctime−mtime > 30 天且日志/USN 时间在 ctime 7 天内"
                 "（mtime 为离群值）。\n");
    fprintf_term(out, "  RECORD-GAP/SEQ-GAP = 事件 RecordID / audit 序列缺口，量化起止与缺失条数。\n");
    fprintf_term(out, "  正常日志轮转/清理、备份恢复/归档解压只产生单信号，不报警。\n\n");

    int triples = 0, gaps = 0, batches = 0, stomps = 0;
    struct forensics_opts lo = *o;
    if (lo.limit <= 0) lo.limit = 200;

    fprintf_term(out, "-- logs --\n");
    {
        FILE *tmp = tmpfile();
        if (tmp) {
            forensics_run_logs(&lo, tmp);
            fr_copy_tmp_count(tmp, out, &triples, &gaps, &batches, &stomps);
            fclose(tmp);
        }
    }
    fprintf_term(out, "\n-- timeline --\n");
    {
        FILE *tmp = tmpfile();
        if (tmp) {
            forensics_run_timeline(&lo, tmp);
            fr_copy_tmp_count(tmp, out, &triples, &gaps, &batches, &stomps);
            fclose(tmp);
        }
    }
    fprintf_term(out, "\n-- timeline --cluster --\n");
    {
        struct forensics_opts co = lo;
        co.cluster = 1;
        FILE *tmp = tmpfile();
        if (tmp) {
            forensics_run_timeline(&co, tmp);
            fr_copy_tmp_count(tmp, out, &triples, &gaps, &batches, &stomps);
            fclose(tmp);
        }
    }
    int signals = triples + gaps + batches + stomps;
    fprintf_term(out, "\n汇总：LOG-CLEAR-TRIPLE=%d RECORD-GAP/SEQ-GAP=%d "
                 "BATCH-TIMESTAMP=%d TIMESTOMP-CROSS=%d\n",
            triples, gaps, batches, stomps);
    if (signals > 0) {
        fprintf_term(out, "结论：存在 %d 个反取证信号，需人工复核每条信号的原始证据；"
                     "单信号（仅缺口、仅清除、仅批量时间戳）不构成报警。\n", signals);
    } else {
        fprintf_term(out, "结论：未发现反取证信号组合。\n");
    }
    /* P2-5：本次内含 logs + timeline + timeline --cluster 三次遍历，共享一个 deadline。 */
    fr_budget_note(out);
    forensics_budget_finish();
    return signals;
}

int forensics_run_chains(const struct forensics_opts *o, FILE *out)
{
    /* P2-5：本次 chains 内 7 个收集器共享一个 deadline（经 forensics_cmd
     * 进入时已启用则保持原 deadline，不延长预算）。 */
    forensics_budget_start(o);
    fprintf_term(out, "跨证据痕迹链（audit-only；链是关联假设，需人工核对每条证据）\n");
    fprintf_term(out, "规则：\n");
    fprintf_term(out, "  R1 同对象 + 同用户 + 24h 内（对象=路径 basename 或 detail 中的路径型 token；"
                 "一方 user=unknown 可容忍）\n");
    fprintf_term(out, "  R2 同用户 + ≥3 节 + 24h 内（已知时间 <2 个时 window=unknown，仍可成链）\n");
    fprintf_term(out, "  R3 同对象（不限时间；window=unknown 或实际跨度，人判）\n");
    fprintf_term(out, "  每条证据最多加入一条链（贪心，最大分组优先）；无法取得某一要素时写 unknown。\n\n");
    forensics_collect_enable(1);
    fr_entries_clear();
    struct forensics_opts so = *o;
    if (so.limit <= 0) so.limit = 200;
    FILE *tmp = tmpfile();
    if (tmp) {
        forensics_run_timeline(&so, tmp);
        forensics_run_users(&so, tmp);
        forensics_run_find_media(&so, tmp);
        forensics_run_startup(&so, tmp);
        forensics_run_procs(&so, tmp);
        forensics_run_browser(&so, tmp);
        forensics_run_logs(&so, tmp);
        fclose(tmp);
    }
    /* 收集表保持原样（供 JSON/NDJSON 输出），trace 直接读 g_entries。 */
    struct forensic_entry *snap = NULL;
    int n = forensics_collect_snapshot(&snap);
    int nchains = forensics_trace_chains(snap, n, out);
    forensics_collect_snapshot_free(snap, n);
    /* P2-5：7 个收集器的输出进了丢弃的 tmpfile，预算提示只在这里打一行。 */
    fr_budget_note(out);
    forensics_budget_finish();
    return nchains;
}

static int fr_run_named(const char *sub, const struct forensics_opts *o, FILE *out)
{
    if (strcmp(sub, "timeline") == 0) return forensics_run_timeline(o, out);
    if (strcmp(sub, "users") == 0) return forensics_run_users(o, out);
    if (strcmp(sub, "find-media") == 0) return forensics_run_find_media(o, out);
    if (strcmp(sub, "search") == 0) return forensics_run_search(o, out);
    if (strcmp(sub, "startup") == 0) return forensics_run_startup(o, out);
    if (strcmp(sub, "procs") == 0) return forensics_run_procs(o, out);
    if (strcmp(sub, "browser") == 0) return forensics_run_browser(o, out);
    if (strcmp(sub, "logs") == 0) return forensics_run_logs(o, out);
    if (strcmp(sub, "decode") == 0) return forensics_run_decode(o, out);
    if (strcmp(sub, "report") == 0) return forensics_run_report(o, out);
    if (strcmp(sub, "antiforensics") == 0) return forensics_run_antiforensics(o, out);
    if (strcmp(sub, "chains") == 0) return forensics_run_chains(o, out);
    return -2; /* 未知 */
}

int forensics_cmd(int argc, char **argv, FILE *out)
{
    if (argc < 1 || !argv[0]) {
        forensics_usage(out);
        return 2;
    }
    const char *sub = argv[0];
    if (strcmp(sub, "--help") == 0 || strcmp(sub, "-h") == 0 || strcmp(sub, "help") == 0) {
        forensics_usage(out);
        return 0;
    }
    if (strcmp(sub, "autorun") == 0) {
        int n = 0;
        char **list = forensics_autorun_list(&n);
        if (!list || n == 0) {
            if (forensics_config_broken()) {
                fprintf_term(out, "autorun：配置文件解析失败，拒绝执行（fail-closed）\n");
                if (list) cfg_free_list(list, n);
                return 1;
            }
            fprintf_term(out, "autorun：未配置 [forensics] autorun（无事可做）\n");
            if (list) cfg_free_list(list, n);
            return 0;
        }
        int failed = 0;
        /* P2-5：autorun 内各子命令共享一个 deadline（默认/env 口径）。 */
        forensics_budget_start(NULL);
        for (int i = 0; i < n; i++) {
            struct forensics_opts o;
            memset(&o, 0, sizeof(o));
            fprintf_term(out, "== autorun：%s ==\n", list[i]);
            int rc = fr_run_named(list[i], &o, out);
            if (rc == -2) {
                fprintf_term(out, "autorun：未知子命令 %s（跳过）\n", list[i]);
                failed = 1;
            } else if (rc < 0) {
                failed = 1;
            }
        }
        cfg_free_list(list, n);
        forensics_budget_finish();
        return failed ? 1 : 0;
    }
    if (strcmp(sub, "custom") == 0) {
        if (argc < 2) {
            fprintf_term(stderr, "forensics custom：需要步骤名（用法：forensics custom <步骤名>）\n");
            return 2;
        }
        int rc = forensics_run_custom_step(argv[1], out);
        return rc == 0 ? 0 : 1;
    }

    /* 其余子命令：先校验名字（白名单），再解析选项 */
    static const char *known[] = {
        "timeline", "users", "find-media", "search", "startup", "procs",
        "browser", "logs", "decode", "report", "antiforensics", "chains", NULL
    };
    int is_known = 0;
    for (int i = 0; known[i]; i++)
        if (strcmp(sub, known[i]) == 0) is_known = 1;
    if (!is_known) {
        fprintf_term(stderr, "forensics：未知子命令：%s\n", sub);
        forensics_usage(stderr);
        return 2;
    }

    struct forensics_opts o;
    char **pos = NULL;
    int npos = 0;
    int pr = fr_parse_opts(argc - 1, argv + 1, &o, &pos, &npos);
    if (pr == -2) {
        forensics_usage(out);
        free(pos);
        return 0;
    }
    if (pr != 0) {
        free(pos);
        return 2;
    }
    if (strcmp(sub, "search") == 0) {
        if (npos < 1) {
            fprintf_term(stderr, "forensics search：需要关键字参数\n");
            free(pos);
            return 2;
        }
        o.keyword = pos[0];
    }
    if (strcmp(sub, "decode") == 0 && !o.decode_is_file) {
        if (npos < 1) {
            fprintf_term(stderr, "forensics decode：需要输入串或 --file <路径>\n");
            free(pos);
            return 2;
        }
        /* 多个位置参数用空格连接成一个输入串 */
        struct sbuf sb;
        sb_init(&sb);
        for (int i = 0; i < npos; i++) {
            if (i) sb_add(&sb, " ");
            sb_add(&sb, pos[i]);
        }
        o.decode_input = sb.buf; /* 下方释放 */
        int rc = forensics_run_decode(&o, out);
        free(sb.buf);
        free(pos);
        return rc < 0 ? 1 : 0;
    }
    if (strcmp(sub, "report") == 0 && !o.output && !o.json_output && !o.ndjson_output) {
        fprintf_term(out, "report：未给 --output，文本打到 stdout（机读 JSON/NDJSON 不落盘）。\n");
    }
    /* P2-5：本次调用内各子命令共享一个 deadline；report/chains/
     * antiforensics 入口另有自己的 start，直接调它们时同样生效，
     * 经此分发进入时保持本 deadline（不延长预算）。 */
    forensics_budget_start(&o);
    int rc = fr_run_named(sub, &o, out);
    forensics_budget_finish();
    free(pos);
    if (rc == -2) return 2;
    return rc < 0 ? 1 : 0;
}
