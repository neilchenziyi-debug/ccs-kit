/* checks.h — Linux vendor 检查项表（设计文档 §4 首版 16 项） */
#ifndef CCS_LINUX_CHECKS_H
#define CCS_LINUX_CHECKS_H

#include "../../core/registry.h"

extern const struct check_item linux_checks[];
extern const int linux_checks_count;

/* v1 移植表（bash 59 项中 checks.c 未覆盖的 39 项，见 checks_v1.c）。
 * 对外顺序由 core/registry.c 按 bash 注册表顺序与 linux_checks 合并。 */
extern const struct check_item linux_v1_checks[];
extern const int linux_v1_checks_count;

/* v2 补充项（docs/2026-11-16-v2-supplement-design.md §4.1 增量，见 checks_v2s.c）。 */
extern const struct check_item linux_v2s_checks[];
extern const int linux_v2s_checks_count;

/* M2 Linux 共享新增项（设计 §3.3，见 checks_m2.c）。 */
extern const struct check_item linux_m2_checks[];
extern const int linux_m2_checks_count;

/* M2 Mint 差异项（设计 §3.4，见 checks_mint.c）。 */
extern const struct check_item linux_mint_checks[];
extern const int linux_mint_checks_count;

/* M3 Debian 差异项（设计 §3.5，见 checks_debian.c）。 */
extern const struct check_item linux_debian_checks[];
extern const int linux_debian_checks_count;

/* 自检钩子：转发 checks_v1.c 的 static run_cap（高-1 回归用，
 * 断言子进程退出码不被 eng_result_free 清零）；生产路径不调用。 */
int ccs_test_run_cap(const char *const *argv, char **out);

/* 自检钩子：sysctl 基线条目比对（">=N" 与 "?" 可选前缀语义）。 */
int ccs_test_sysctl_entry_ok(const char *entry, const char *cur, int *optional_out);

#endif /* CCS_LINUX_CHECKS_H */
