# fix-report 2026-12-16bh — CI windows job _ftelli64 重声明修复

## 背景
CI run #19 windows job（MSYS2/MinGW64，`-Werror`）在
`src/core/forensics.c:60` 停住：手工声明
`long long _ftelli64(FILE *stream);` 与 MinGW `<stdio.h>` 已有的
dllimport 声明冲突，`-Werror=attributes` 拦下。bf 轮为大日志
64 位 seek 加的手工声明假设「严格模式下头文件可能不声明」，
run #19 实证头文件声明了、且带 dllimport。

## 同类全扫
src+tests 全树搜手工重声明的 CRT/Win32 函数
（_fseeki64/_ftelli64/_stat64/_stati64/_lseeki64/_open/_close/
_read/_write/_access/_mkdir/_getcwd/_stricmp/_fileno/_commit/
_popen/_gmtime64 等 40 余名，词边界）与 dllimport/__declspec：
- 生产代码仅 forensics.c 两处（_fseeki64/_ftelli64）。
- 其余 _commit/_mkdir/_getcwd/_chmod/_close 均经 <io.h>/
  <direct.h> 头文件声明后调用，无手工重声明。
- tests/win32stub/ 的 direct.h/io.h 是桩头本体，合法。
- posix.c getprogname、main.c/posix.c GetProgramExecutableName
  为 OpenBSD/cosmo libc，非 CRT/Win32，不在本类。

## 修复
- forensics.c：手工声明收进 `#ifdef CCS_WIN32STUB`（桩头检查
  用 glibc 头、无此二函数，仍需补声明）；真实 MinGW 构建靠
  <stdio.h> 的 dllimport 声明。
- 回归：tests/win32-syntax-check.sh 新增门禁——src 内上述 CRT
  函数声明行只允许出现在 CCS_WIN32STUB 块内，块外出现即
  FAIL。负测（块外 _ftelli64 声明）确认拦下、块内放行。

## 门禁
- gcc CI 同款 CFLAGS（-Werror -Wpedantic）全树 rc=0 0 警告。
- 串行 selftest rc=0，总计 FAIL 0、SKIP 20、SKIP-GROUP 0 组。
- win32-syntax-check：CRT 重声明门禁 PASS，gated 177/177，
  object-compile 44/44。
- 真实 MinGW 以推送后 CI windows job 为准；Windows 真机自动
  修复仍未验证，不算完成。
