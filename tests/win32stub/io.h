/* io.h — 最小 Win32 桩头（仅供本机语法检查，非 Windows 构建使用）。
 *
 * 用途：Linux 本机无 io.h 时，以
 *   gcc -fsyntax-only -D_WIN32 -DCCS_WIN32STUB -Itests/win32stub ...
 * 对 _WIN32 形态的源文件做语法/类型检查。只声明本仓库 _WIN32 代码
 * 实际用到的入口子集（_chmod/_commit：txn.c 的 fsync/_chmod 等价物；
 * _open_osfhandle/_fdopen/_close：config.c 的句柄转 FILE*），签名按
 * Microsoft Learn 文档原型简化，不做链接。真 Windows 构建
 * （MSVC/mingw）使用系统自带 io.h，本目录绝不进生产构建的
 * include 路径。
 * 注意：_O_RDWR 已由 tests/win32stub/windows.h 定义，此处以 #ifndef
 * 守卫，避免重复定义。 */
#ifndef CCS_WIN32STUB_IO_H
#define CCS_WIN32STUB_IO_H

#include <stdint.h>
#include <stdio.h>

#define _S_IREAD 0000400
#define _S_IWRITE 0000200

#ifndef _O_RDONLY
#define _O_RDONLY 0x0000
#endif
#ifndef _O_WRONLY
#define _O_WRONLY 0x0001
#endif
#ifndef _O_RDWR
#define _O_RDWR 0x0002
#endif
#ifndef _O_BINARY
#define _O_BINARY 0x8000
#endif

int _chmod(const char *path, int mode);
int _commit(int fd);
int _open_osfhandle(intptr_t osfhandle, int flags);
FILE *_fdopen(int fd, const char *mode);
int _close(int fd);
int unlink(const char *path); /* MinGW 的 io.h 亦声明 unlink（util.c 的 rm_rf 用） */

#endif /* CCS_WIN32STUB_IO_H */
