/* pathutil.h — 小型路径工具（deep6 N3：从 main.c 移出，见 pathutil.c）。 */
#ifndef CCS_PATHUTIL_H
#define CCS_PATHUTIL_H

/* 逐段 openat 解析路径（O_NOFOLLOW|O_DIRECTORY）：任一分量为符号链接
 * （ELOOP）、不存在或不是目录即返回 0。相对路径先以 getcwd 绝对化，
 * 再按词法折叠 "." 与 ".."（不触文件系统），然后逐段打开。只校验
 * “是真实目录、非链接”，不校验属主/模式。 */
int path_components_nofollow_ok(const char *path);

#endif /* CCS_PATHUTIL_H */
