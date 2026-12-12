/* _types.h — 最小桩头：gcc 自带 stddef.h 在 __FreeBSD__ 定义时会
 * #include <sys/_types.h> 并使用其中的 __size_t/__ptrdiff_t/__wchar_t。
 * 仅供 Linux 主机上对 posix.c 做 -D__FreeBSD__ 语法检查，不是可用头文件。 */
#ifndef CCS_BSDSTUB_SYS__TYPES_H
#define CCS_BSDSTUB_SYS__TYPES_H

typedef __SIZE_TYPE__ __size_t;
typedef __PTRDIFF_TYPE__ __ptrdiff_t;
typedef __WCHAR_TYPE__ __wchar_t;
typedef int __ct_rune_t;
typedef __ct_rune_t __rune_t;
typedef __ct_rune_t __wint_t;

#endif /* CCS_BSDSTUB_SYS__TYPES_H */
