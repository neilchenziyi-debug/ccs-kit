/* wincrypt.h — 最小 Win32 桩头（仅供本机语法检查，非 Windows 构建使用）。
 *
 * 用途：Linux 本机无 wincrypt.h 时，以
 *   gcc -fsyntax-only -D_WIN32 -DCCS_WIN32STUB -Itests/win32stub ...
 * 对 _WIN32 形态的源文件做语法/类型检查。只声明本仓库 _WIN32 代码
 * 实际用到的入口子集（CryptAcquireContextA / CryptGenRandom /
 * CryptReleaseContext：compat.c 的 ccs_win_random_bytes），签名按
 * Microsoft Learn 文档原型简化，不做链接。真 Windows 构建
 * （MSVC/mingw）使用系统自带 wincrypt.h，本目录绝不进生产构建的
 * include 路径。 */
#ifndef CCS_WIN32STUB_WINCRYPT_H
#define CCS_WIN32STUB_WINCRYPT_H

#include <windows.h>

typedef unsigned long HCRYPTPROV;

#define PROV_RSA_FULL 1UL
#define CRYPT_VERIFYCONTEXT 0xF0000000UL
#define CRYPT_SILENT 0x00000040UL

BOOL CryptAcquireContextA(HCRYPTPROV *phProv, LPCSTR pszContainer,
                          LPCSTR pszProvider, DWORD dwProvType, DWORD dwFlags);
BOOL CryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pbBuffer);
BOOL CryptReleaseContext(HCRYPTPROV hProv, DWORD dwFlags);

#endif /* CCS_WIN32STUB_WINCRYPT_H */
