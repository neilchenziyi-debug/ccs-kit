/* pathutil.c — 小型路径工具（deep6 N3：从 main.c 移出）。
 *
 * path_components_nofollow_ok 原是 main.c 里的 file-local 共享函数，
 * 但 src/core/forensics.c（D5-P1-5）与自检（tests/selftest_fix20261207e_trust.c）
 * 都经 extern 引用它；fuzz 驱动链接除 main.c 外的全部对象时因此缺符号。
 * 纯代码搬移，行为与注释一字未改；main.c 改为包含 pathutil.h。
 */
#include "pathutil.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef _WIN32
#include <direct.h> /* _getcwd（B1，deep8）：MinGW 的 _getcwd 只在
                     * <direct.h> 声明；此前缺 include，在 MinGW GCC 16
                     * 下是隐式声明硬错误（GCC 14+ 默认即错误）。 */
#include <windows.h>
#endif

/* D4-P2-12/P2-13：逐段 openat 解析路径（O_NOFOLLOW|O_DIRECTORY）：
 * 任一分量为符号链接（ELOOP）、不存在或不是目录即返回 0。相对路径先
 * 以 getcwd 绝对化，再按词法折叠 "." 与 ".."（不触文件系统），然后逐
 * 段打开。只校验“是真实目录、非链接”，不校验属主/模式（系统前缀 /、
 * /usr 等属 root；属主/模式由末级严格检查另行负责）。残余：校验与使用
 * 之间仍有竞态窗口（检查后被换链），调用方须在写前复验或接受该窗口；
 * 本函数防的是预置链接（审查项原意），非实时竞态。非 static：供自检
 * 直测（tests/selftest_fix20261207e_trust.c）。 */
int path_components_nofollow_ok(const char *path)
{
    if (!path || !*path) return 0;
#ifndef _WIN32
    /* 绝对化 + 词法规范化。 */
    char abs[4096]; /* 建议2（deep10）：长路径 4096 口径 */
    if (path[0] != '/') {
        char cwd[4096];
        if (!getcwd(cwd, sizeof(cwd))) return 0;
        if (snprintf(abs, sizeof(abs), "%s/%s", cwd, path) >= (int)sizeof(abs)) return 0;
        path = abs;
    }
    /* 词法折叠：跳过空分量与 "."，".." 弹出上一分量（栈空时钳在根）。 */
    char norm[4096];
    size_t nlen = 0;
    norm[0] = '\0';
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 1 && p[0] == '.') {
            /* 跳过 */
        } else if (len == 2 && p[0] == '.' && p[1] == '.') {
            if (nlen > 0) {
                char *last = strrchr(norm, '/');
                if (last) *last = '\0';
                nlen = strlen(norm);
            }
        } else {
            if (len >= 256) return 0;
            if (nlen + 1 + len >= sizeof(norm)) return 0;
            norm[nlen++] = '/';
            memcpy(norm + nlen, p, len);
            nlen += len;
            norm[nlen] = '\0';
        }
        p = slash ? slash + 1 : p + len;
    }
    /* 逐段 openat：从 "/" 起，每分量 O_NOFOLLOW|O_DIRECTORY。 */
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    p = norm;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        char comp[256];
        if (len >= sizeof(comp)) { close(fd); return 0; }
        memcpy(comp, p, len);
        comp[len] = '\0';
        int nfd = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd);
        if (nfd < 0) return 0;
        fd = nfd;
        p = slash ? slash + 1 : p + len;
    }
    close(fd);
    return 1;
#else
    /* Windows：逐前缀查 GetFileAttributes，任一前缀为重解析点、不存在
     * 或不是目录即拒绝。相对路径先以 _getcwd 绝对化。 */
    char abs[4096];
    if (path[1] != ':' && path[0] != '\\' && path[0] != '/') {
        char cwd[4096];
        if (!_getcwd(cwd, sizeof(cwd))) return 0;
        if (snprintf(abs, sizeof(abs), "%s\\%s", cwd, path) >= (int)sizeof(abs)) return 0;
        path = abs;
    }
    for (const char *e = path + 1; ; e++) {
        if (*e == '\\' || *e == '/' || *e == '\0') {
            char prefix[4096];
            size_t plen = (size_t)(e - path);
            if (plen == 0 || plen >= sizeof(prefix)) return 0;
            memcpy(prefix, path, plen);
            prefix[plen] = '\0';
            DWORD attr = GetFileAttributesA(prefix);
            if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY) ||
                (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
            if (*e == '\0') break;
        }
    }
    return 1;
#endif
}
