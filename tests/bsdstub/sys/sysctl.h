/* sysctl.h — 最小桩头，仅供 Linux 主机上对 posix.c 的 FreeBSD #ifdef 区块
 * 做 gcc -fsyntax-only 检查（-D__FreeBSD__ -Itests/bsdstub）。
 * 只声明 posix.c 实际用到的 sysctlbyname；不是可用的 FreeBSD 头文件，
 * 真机构建使用系统自带 <sys/sysctl.h>。 */
#ifndef CCS_BSDSTUB_SYS_SYSCTL_H
#define CCS_BSDSTUB_SYS_SYSCTL_H

#include <stddef.h>

int sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                 const void *newp, size_t newlen);

#endif /* CCS_BSDSTUB_SYS_SYSCTL_H */
