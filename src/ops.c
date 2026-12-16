/* ops.c — 运维小工具实现（只读）。 */
#include "ops.h"
#include "util.h"
#include "engine/engine.h"

#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#ifndef _WIN32
#include <grp.h>
#include <pwd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#ifdef _WIN32
#define getline ccs_getline /* MinGW 无 getline：compat 等价实现（声明经 util.h→compat.h） */
#endif
#ifndef _WIN32
#include <utmp.h>
#endif

#define FF_MAX_DEPTH 8
#define RECENT_MAX_DEPTH 6

/* P2-7（deep9）：显式根目录打不开是调用方错误，不是“共 0 个”。
 * 旧实现 ff_walk/recent_walk 对 opendir 失败一律静默 return，
 * `ff foo /不存在` 与 `recent 24 /不存在` 都报 0、退出 0（A8 同类）。
 * 新口径：根目录 opendir 失败 → stderr 报错 + 返回 1；子树打不开/
 * lstat 失败/深度上限截断 → 计数并在汇总中明示“部分结果”，
 * 不把不完整遍历呈现为完整结果。 */
struct ops_walk_stats { int unreadable; int depth_limited;
                        int link_dirs;   /* 符号链接目录未下钻 */
                        int future;      /* recent：未来 mtime */
                        int special;     /* recent：链接/FIFO/设备等非普通文件 */
                        int links; };   /* recent：符号链接 */

static void ff_walk(const char *dir, const char *pattern, int depth,
                    int *count, struct ops_walk_stats *st)
{
    if (depth > FF_MAX_DEPTH) { st->depth_limited++; return; }
    DIR *d = opendir(dir);
    if (!d) { st->unreadable++; return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *child = str_fmt("%s/%s", dir, de->d_name);
        if (strstr(de->d_name, pattern)) {
            fprintf_term(stdout, "%s\n", child);
            (*count)++;
        }
        struct stat cst;
        if (lstat(child, &cst) == 0) {
            if (S_ISDIR(cst.st_mode))
                ff_walk(child, pattern, depth + 1, count, st);
            else if (S_ISLNK(cst.st_mode)) {
                /* D-P2-6：链接目录不下钻（防环/越界）但必须计数明示，
                 * 否则链接后文件假阴性无提示。 */
                struct stat tst;
                if (stat(child, &tst) == 0 && S_ISDIR(tst.st_mode))
                    st->link_dirs++;
            }
        } else st->unreadable++;
        free(child);
    }
    closedir(d);
}

int ops_ff(const char *pattern, const char *dir)
{
    if (!pattern || !*pattern) {
        fprintf_term(stderr, "ff：需要文件名模式参数（子串匹配，非 glob）\n");
        return 2;
    }
    const char *root = dir ? dir : ".";
    DIR *probe = opendir(root);
    if (!probe) {
        fprintf_term(stderr, "ff：目录不可访问：%s（%s）\n", root, strerror(errno));
        return 1;
    }
    closedir(probe);
    int count = 0;
    struct ops_walk_stats st = {0};
    ff_walk(root, pattern, 0, &count, &st);
    fprintf_term(stdout, "共 %d 个匹配（深度上限 %d）\n", count, FF_MAX_DEPTH);
    if (st.unreadable || st.depth_limited || st.link_dirs)
        fprintf_term(stdout, "注意：部分结果——%d 处不可读/无法 stat，%d 处超过深度上限未遍历，"
                     "%d 个符号链接目录未下钻（链接后文件不在结果内）\n",
                     st.unreadable, st.depth_limited, st.link_dirs);
    return 0;
}

static void recent_walk(const char *dir, time_t cutoff, time_t now, int depth,
                        int *count, struct ops_walk_stats *st)
{
    if (depth > RECENT_MAX_DEPTH) { st->depth_limited++; return; }
    DIR *d = opendir(dir);
    if (!d) { st->unreadable++; return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *child = str_fmt("%s/%s", dir, de->d_name);
        struct stat cst;
        if (lstat(child, &cst) == 0) {
            if (S_ISDIR(cst.st_mode)) {
                recent_walk(child, cutoff, now, depth + 1, count, st);
            } else if (S_ISLNK(cst.st_mode)) {
                /* D-P2-6：链接本身不计“文件”；链接目录未下钻计数。 */
                struct stat tst;
                if (stat(child, &tst) == 0 && S_ISDIR(tst.st_mode))
                    st->link_dirs++;
                else if (cst.st_mtime >= cutoff)
                    st->links++;
            } else if (!S_ISREG(cst.st_mode)) {
                if (cst.st_mtime >= cutoff) st->special++;
            } else if (cst.st_mtime > now + 3600) {
                /* 未来戳诱饵：单独标注，不计入“最近修改”数。 */
                char tb[32];
                struct tm tmv;
                localtime_r(&cst.st_mtime, &tmv);
                strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M:%S", &tmv);
                fprintf_term(stdout, "%s  %s  [FUTURE-TIMESTAMP? mtime 在未来，未计入]\n",
                             tb, child);
                st->future++;
            } else if (cst.st_mtime >= cutoff) {
                char tb[32];
                struct tm tmv;
                localtime_r(&cst.st_mtime, &tmv);
                strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M:%S", &tmv);
                fprintf_term(stdout, "%s  %s\n", tb, child);
                (*count)++;
            }
        } else st->unreadable++;
        free(child);
    }
    closedir(d);
}

int ops_recent(const char *hours_arg, const char *dir)
{
    long hours = 24;
    if (hours_arg) {
        /* 建议 6（deep11）：以数字（或 +/-数字）开头的参数按小时数
         * 严格解析——"24abc" 是用法错误，不再当目录报“不可访问”；
         * 纯数字目录用 ./24 表达。非数字开头才作目录（且此时不
         * 得再有第二个目录参数）。0 小时窗口无意义（旧行为只列
         * 未来 mtime），拒绝；溢出（errno）同样拒绝。 */
        int numericish = isdigit((unsigned char)hours_arg[0]) ||
            ((hours_arg[0] == '+' || hours_arg[0] == '-') &&
             isdigit((unsigned char)hours_arg[1]));
        if (!numericish) {
            if (!dir) dir = hours_arg;
            else {
                fprintf_term_line(stderr, "recent：用法 recent [小时] [目录]（第一个参数既非小时数又已有目录：%s）\n",
                                  hours_arg);
                return 2;
            }
        } else {
            char *end = NULL;
            errno = 0;
            long h = strtol(hours_arg, &end, 10);
            if (errno == ERANGE || end == hours_arg || *end != '\0' ||
                h < 1 || h > 876000) {
                fprintf_term_line(stderr, "recent：小时数无效：%s（须为 1..876000 的整数；纯数字目录请写 ./%s）\n",
                                  hours_arg, hours_arg);
                return 2;
            }
            hours = h;
        }
    }
    const char *root = dir ? dir : ".";
    DIR *probe = opendir(root);
    if (!probe) {
        fprintf_term(stderr, "recent：目录不可访问：%s（%s）\n", root, strerror(errno));
        return 1;
    }
    closedir(probe);
    time_t now = time(NULL);
    time_t cutoff = now - (time_t)hours * 3600;
    int count = 0;
    struct ops_walk_stats st = {0};
    recent_walk(root, cutoff, now, 0, &count, &st);
    fprintf_term(stdout, "共 %d 个文件在最近 %ld 小时内修改（%s）\n", count, hours, root);
    if (st.unreadable || st.depth_limited || st.link_dirs ||
        st.future || st.special || st.links)
        fprintf_term(stdout, "注意：部分结果——%d 处不可读/无法 stat，%d 处超过深度上限未遍历，"
                     "%d 个符号链接目录未下钻；另有未来 mtime 文件 %d 个（已标注、未计入）、"
                     "窗内符号链接 %d 个、特殊文件（FIFO/设备等）%d 个（均未计入文件数）\n",
                     st.unreadable, st.depth_limited, st.link_dirs,
                     st.future, st.links, st.special);
    return 0;
}

/* /proc/net/tcp 行：sl local_address rem_address st ...；st 0A = LISTEN。
 * udp 无 LISTEN 概念：st 07（无连接）视为监听项输出。
 * 返回 1=文件可读，0=不可读（B-P2-9：全不可读不得只打表头 rc=0）。 */
static int parse_proc_net(const char *path, const char *proto, int is_udp)
{
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int first = 1;
    while ((len = getline(&line, &cap, f)) >= 0) {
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
        /* 地址为十六进制（小端，每 4 字节一组）；IPv4 转点分十进制 */
        unsigned a = 0;
        char addrbuf[128];
        if (strlen(local) == 8 && sscanf(local, "%x", &a) == 1) {
            snprintf(addrbuf, sizeof(addrbuf), "%u.%u.%u.%u",
                     a & 0xff, (a >> 8) & 0xff, (a >> 16) & 0xff, (a >> 24) & 0xff);
        } else if (strlen(local) == 32) {
            /* D-P2-16：IPv6 解码。/proc/net/tcp6 地址为 4 组小端
             * 32 位字（每组内字节序反转）。 */
            unsigned char bytes[16];
            int ok6 = 1;
            for (int g = 0; g < 4 && ok6; g++) {
                unsigned w = 0;
                char grp[9];
                memcpy(grp, local + g * 8, 8);
                grp[8] = '\0';
                char *endp = NULL;
                w = (unsigned)strtoul(grp, &endp, 16);
                if (!endp || *endp) { ok6 = 0; break; }
                bytes[g * 4 + 0] = (unsigned char)(w & 0xff);
                bytes[g * 4 + 1] = (unsigned char)((w >> 8) & 0xff);
                bytes[g * 4 + 2] = (unsigned char)((w >> 16) & 0xff);
                bytes[g * 4 + 3] = (unsigned char)((w >> 24) & 0xff);
            }
#ifndef _WIN32
            if (!ok6 || !inet_ntop(AF_INET6, bytes, addrbuf, sizeof(addrbuf)))
                snprintf(addrbuf, sizeof(addrbuf), "%s", local);
#else
            (void)bytes;
            snprintf(addrbuf, sizeof(addrbuf), "%s", local);
#endif
        } else {
            snprintf(addrbuf, sizeof(addrbuf), "%s", local);
        }
        fprintf_term(stdout, "%-6s %-42s %u\n", proto, addrbuf, port);
    }
    free(line);
    fclose(f);
    return 1;
}

int ops_listen(void)
{
    fprintf_term(stdout, "%-6s %-42s %s\n", "PROTO", "ADDR", "PORT");
    static const char *const files[4] = { "/proc/net/tcp", "/proc/net/tcp6",
                                          "/proc/net/udp", "/proc/net/udp6" };
    static const char *const protos[4] = { "tcp", "tcp6", "udp", "udp6" };
    int readable = 0;
    char missing[128] = "";
    for (int i = 0; i < 4; i++) {
        if (parse_proc_net(files[i], protos[i], i >= 2)) readable++;
        else {
            if (missing[0]) strncat(missing, "、", sizeof(missing) - strlen(missing) - 1);
            strncat(missing, protos[i], sizeof(missing) - strlen(missing) - 1);
        }
    }
    if (readable > 0 && readable < 4)
        fprintf_term(stdout, "注意：部分结果——%s 不可读，该协议监听未列出\n", missing);
    if (readable == 0) {
        fprintf_term(stderr, "listen：/proc/net/{tcp,tcp6,udp,udp6} 均不可读，无法列出监听端口\n");
        return 1;
    }
    return 0;
}

int ops_who(void)
{
#ifdef _WIN32
    fprintf_term(stderr, "who：Windows 平台无 utmp 登录记录，本子命令不支持\n");
    return 1;
#else
    FILE *f = fopen("/var/run/utmp", "rb");
    if (!f) f = fopen("/run/utmp", "rb");
    int shown = 0;
    int truncated_rec = 0;
    if (f) {
        struct utmp ut;
        size_t got;
        while ((got = fread(&ut, 1, sizeof(ut), f)) == sizeof(ut)) {
            if (ut.ut_type != USER_PROCESS) continue;
            char user[sizeof(ut.ut_user) + 1] = "";
            char line[sizeof(ut.ut_line) + 1] = "";
            char host[sizeof(ut.ut_host) + 1] = "";
            memcpy(user, ut.ut_user, sizeof(ut.ut_user));
            memcpy(line, ut.ut_line, sizeof(ut.ut_line));
            memcpy(host, ut.ut_host, sizeof(ut.ut_host));
            char tb[32] = "";
            time_t tt = (time_t)ut.ut_tv.tv_sec;
            struct tm tmv;
            localtime_r(&tt, &tmv);
            strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M", &tmv);
            fprintf_term(stdout, "%-16s %-10s %-20s %s\n", user, line, tb, host);
            shown++;
        }
        if (got > 0) truncated_rec = 1; /* 尾部半条记录 */
        fclose(f);
    }
    if (truncated_rec)
        fprintf_term(stdout, "注意：utmp 尾部有截断记录，结果可能不完整\n");
    if (shown == 0) {
        /* 回退：who argv 直传 */
        const char *av[] = {"who", NULL};
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out && *r.out) fputs_term(stdout, r.out);
        if (r.truncated) fprintf_term(stdout, "注意：who 输出已截断，结果可能不完整\n");
        else fprintf_term(stdout, "（无登录会话记录）\n");
        int rc = r.rc < 0 ? 1 : 0;
        eng_result_free(&r);
        return rc;
    }
    return 0;
#endif /* _WIN32 */
}

int ops_user(const char *name)
{
#ifdef _WIN32
    (void)name;
    fprintf_term(stderr, "user：Windows 平台无 passwd/group 账户数据库，本子命令不支持\n");
    return 1;
#else
    if (!name || !*name) {
        fprintf_term(stderr, "user：需要用户名参数\n");
        return 2;
    }
    struct passwd *pw = getpwnam(name);
    if (!pw) {
        fprintf_term(stderr, "user：用户不存在：%s\n", name);
        return 1;
    }
    fprintf_term(stdout, "用户：%s\nuid：%ld\ngid：%ld\ngecos：%s\n家目录：%s\nshell：%s\n",
           pw->pw_name, (long)pw->pw_uid, (long)pw->pw_gid,
           pw->pw_gecos ? pw->pw_gecos : "", pw->pw_dir, pw->pw_shell);
    struct group *gr = getgrgid(pw->pw_gid);
    fprintf_term(stdout, "主组：%s\n", gr ? gr->gr_name : "(未知)");
    fprintf_term(stdout, "附加组：");
    int first = 1;
    setgrent();
    struct group *g;
    while ((g = getgrent()) != NULL) {
        if (!g->gr_mem) continue;
        for (int i = 0; g->gr_mem[i]; i++) {
            if (strcmp(g->gr_mem[i], name) == 0) {
                fprintf_term(stdout, "%s%s", first ? "" : ", ", g->gr_name);
                first = 0;
            }
        }
    }
    endgrent();
    fprintf_term(stdout, "%s\n", first ? "(无)" : "");
    return 0;
#endif /* _WIN32 */
}

int ops_pkgs(const char *pattern)
{
    /* D-P2-7：pattern 一律作子串匹配（本进程过滤），不再拼进
     * dpkg-query 的 glob（*?[] 注入）或 rpm/pacman 的精确名语义；
     * 三后端口径统一。空模式是用法错误（旧版列全量 rc=0）。 */
    if (pattern && !*pattern) {
        fprintf_term(stderr, "pkgs：模式不得为空（用法：pkgs [子串模式]；无参数列全部）\n");
        return 2;
    }
    if (pattern && pattern[0] == '-') {
        fprintf_term_line(stderr, "pkgs：模式不得以 '-' 开头：%s\n", pattern);
        return 2;
    }
    if (pattern) {
        for (const unsigned char *p = (const unsigned char *)pattern; *p; p++)
            if (*p < 0x20 || *p == 0x7f) {
                fprintf_term(stderr, "pkgs：模式含控制字符，拒绝\n");
                return 2;
            }
    }
    const struct eng_platform *p = eng_probe();
    const char *av[4];
    int n = 0;
    switch (p->pkg) {
    case PKG_APT: av[n++] = "dpkg-query"; av[n++] = "-W"; break;
    case PKG_DNF: av[n++] = "rpm"; av[n++] = "-qa"; break;
    case PKG_PACMAN: av[n++] = "pacman"; av[n++] = "-Q"; break;
    default:
        fprintf_term(stderr, "pkgs：当前平台无已知包管理器（pkg=%d）\n", (int)p->pkg);
        return 1;
    }
    av[n] = NULL;
    EngResult r = eng_shell_argv(av);
    if (r.rc != 0) {
        if (r.err && *r.err) fputs_term(stderr, r.err);
        else fprintf_term(stderr, "pkgs：包管理器执行失败（rc=%d）\n", r.rc);
        eng_result_free(&r);
        return 1;
    }
    if (r.truncated)
        fprintf_term(stderr, "pkgs：警告：包列表输出被截断，结果不完整\n");
    if (!pattern) {
        if (r.out) fputs_term(stdout, r.out);
        int tr = r.truncated;
        eng_result_free(&r);
        return tr ? 1 : 0;
    }
    long matched = 0;
    if (r.out) {
        char *copy = xstrdup(r.out);
        char *save = NULL;
        for (char *line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            if (strstr(line, pattern)) {
                fprintf_term_line(stdout, "%s\n", line);
                matched++;
            }
        }
        free(copy);
    }
    int tr = r.truncated;
    eng_result_free(&r);
    if (tr) return 1; /* deep16 B-P1-8：截断时“无匹配”不可信 */
    if (matched == 0) {
        fprintf_term_line(stderr, "pkgs：无包名含子串 %s\n", pattern);
        return 1;
    }
    return 0;
}
