/* direct.h — 最小 Win32 桩头（仅供本机语法检查，非 Windows 构建使用）。
 *
 * 用途：Linux 本机无 direct.h 时，以
 *   gcc -fsyntax-only -D_WIN32 -DCCS_WIN32STUB -Itests/win32stub ...
 * 对 _WIN32 形态的源文件做语法/类型检查。只声明本仓库 _WIN32 代码
 * 实际用到的入口子集（_mkdir：compat.c/txn.c；_getcwd：pathutil.c），
 * 签名按 Microsoft Learn 文档原型简化，不做链接。真 Windows 构建
 * （MSVC/mingw）使用系统自带 direct.h，本目录绝不进生产构建的
 * include 路径。 */
#ifndef CCS_WIN32STUB_DIRECT_H
#define CCS_WIN32STUB_DIRECT_H

int _mkdir(const char *path);
char *_getcwd(char *buffer, int maxlen);
int _rmdir(const char *path);
int _chdir(const char *path);

/* MinGW 的 direct.h 在 #ifndef NO_OLDNAMES 下另声明 POSIX 旧名
 *（getcwd/chdir/mkdir/rmdir；NO_OLDNAMES 默认未定义）。桩头下
 * glibc 已以 POSIX 签名声明 getcwd/chdir/mkdir（两参 mkdir、
 * size_t 长度），与 MinGW 旧名单参/整型签名冲突，故此处只补
 * util.c 的 rm_rf 实际用到的 rmdir（与 glibc 签名一致，无冲突）；
 * getcwd/chdir/mkdir 在 _WIN32 代码里一律走 _getcwd/_chdir/_mkdir，
 * 不需要旧名声明。 */
#ifndef NO_OLDNAMES
int rmdir(const char *path);
#endif

#endif /* CCS_WIN32STUB_DIRECT_H */
