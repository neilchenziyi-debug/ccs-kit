/* selftest_compat.h — compat 层差分自检入口（高-6）。
 * 期望值以 glibc regcomp/regexec/fnmatch 实测为准写死，与宿主 libc
 * 无关；被测对象是 compat 的 NFA 引擎与 fnmatch。 */
#ifndef CCS_SELFTEST_COMPAT_H
#define CCS_SELFTEST_COMPAT_H

int run_compat_selftests(void); /* 0=全部通过，非 0=失败个数 */

#endif /* CCS_SELFTEST_COMPAT_H */
