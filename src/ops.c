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
struct ops_walk_stats { int unreadable; int depth_limited; };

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
        } else st->unreadable++;
        free(child);
    }
    closedir(d);
}

int ops_ff(const char *pattern, const char *dir)
{
    if (!pattern || !*pattern) {
        fprintf_term(stderr, "ff：需要文件名模式参数\n");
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
    struct ops_walk_stats st = {0, 0};
    ff_walk(root, pattern, 0, &count, &st);
    fprintf_term(stdout, "共 %d 个匹配（深度上限 %d）\n", count, FF_MAX_DEPTH);
    if (st.unreadable || st.depth_limited)
        fprintf_term(stdout, "注意：部分结果——%d 处不可读/无法 stat，%d 处超过深度上限未遍历\n",
                     st.unreadable, st.depth_limited);
    return 0;
}

static void recent_walk(const char *dir, time_t cutoff, int depth,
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
                recent_walk(child, cutoff, depth + 1, count, st);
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
        char *end = NULL;
        long h = strtol(hours_arg, &end, 10);
        /* 严格解析：必须整串消费（"24abc" 之类尾部垃圾不再部分接受），
         * 且小时数须在合理范围（0..876000，约 100 年），否则乘法
         * hours*3600 可能溢出 time_t。无效时按旧语义走“目录”分支。 */
        if (end == hours_arg || *end != '\0' || h < 0 || h > 876000) {
            /* 第一个参数也可能是目录 */
            if (!dir) { dir = hours_arg; }
            else { fprintf_term(stderr, "recent：小时数无效：%s\n", hours_arg); return 2; }
        } else hours = h;
    }
    const char *root = dir ? dir : ".";
    DIR *probe = opendir(root);
    if (!probe) {
        fprintf_term(stderr, "recent：目录不可访问：%s（%s）\n", root, strerror(errno));
        return 1;
    }
    closedir(probe);
    time_t cutoff = time(NULL) - (time_t)hours * 3600;
    int count = 0;
    struct ops_walk_stats st = {0, 0};
    recent_walk(root, cutoff, 0, &count, &st);
    fprintf_term(stdout, "共 %d 个文件在最近 %ld 小时内修改（%s）\n", count, hours, root);
    if (st.unreadable || st.depth_limited)
        fprintf_term(stdout, "注意：部分结果——%d 处不可读/无法 stat，%d 处超过深度上限未遍历\n",
                     st.unreadable, st.depth_limited);
    return 0;
}

/* /proc/net/tcp 行：sl local_address rem_address st ...；st 0A = LISTEN。
 * udp 无 LISTEN 概念：st 07（无连接）视为监听项输出。 */
static void parse_proc_net(const char *path, const char *proto, int is_udp)
{
    FILE *f = fopen(path, "r");
    if (!f) return;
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
        } else {
            snprintf(addrbuf, sizeof(addrbuf), "%s", local);
        }
        fprintf_term(stdout, "%-6s %-42s %u\n", proto, addrbuf, port);
    }
    free(line);
    fclose(f);
}

int ops_listen(void)
{
    fprintf_term(stdout, "%-6s %-42s %s\n", "PROTO", "ADDR(hex 原样/IPv4 点分)", "PORT");
    parse_proc_net("/proc/net/tcp", "tcp", 0);
    parse_proc_net("/proc/net/tcp6", "tcp6", 0);
    parse_proc_net("/proc/net/udp", "udp", 1);
    parse_proc_net("/proc/net/udp6", "udp6", 1);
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
    if (f) {
        struct utmp ut;
        while (fread(&ut, sizeof(ut), 1, f) == 1) {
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
        fclose(f);
    }
    if (shown == 0) {
        /* 回退：who argv 直传 */
        const char *av[] = {"who", NULL};
        EngResult r = eng_shell_argv(av);
        if (r.rc == 0 && r.out && *r.out) fputs_term(stdout, r.out);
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
    const struct eng_platform *p = eng_probe();
    const char *av[6];
    int n = 0;
    switch (p->pkg) {
    case PKG_APT:
        av[n++] = "dpkg-query"; av[n++] = "-W";
        if (pattern) { char *g = str_fmt("*%s*", pattern); av[n++] = g; av[n] = NULL;
            EngResult r = eng_shell_argv(av); free(g);
            if (r.out) fputs_term(stdout, r.out);
            int rc = r.rc == 0 ? 0 : 1; eng_result_free(&r); return rc; }
        av[n] = NULL;
        break;
    case PKG_DNF:
        av[n++] = "rpm"; av[n++] = "-qa";
        if (pattern) av[n++] = pattern;
        av[n] = NULL;
        break;
    case PKG_PACMAN:
        av[n++] = "pacman"; av[n++] = "-Q";
        if (pattern) av[n++] = pattern;
        av[n] = NULL;
        break;
    default:
        fprintf_term(stderr, "pkgs：当前平台无已知包管理器（pkg=%d）\n", (int)p->pkg);
        return 1;
    }
    EngResult r = eng_shell_argv(av);
    if (r.out) fputs_term(stdout, r.out);
    if (r.rc != 0 && r.err) fputs_term(stderr, r.err);
    int rc = r.rc == 0 ? 0 : 1;
    eng_result_free(&r);
    return rc;
}
