/* checks.h — BSD vendor 检查项表（设计文档 §4：首版 6 项 + M5 补齐 4 项）。
 * FreeBSD 为主、OpenBSD 兼顾：平台分叉的服务操作经 engine 语义层
 * （eng_service / SVC 动词）收敛，vendor 内不按 FreeBSD/OpenBSD 分叉拼命令。 */
#ifndef CCS_BSD_CHECKS_H
#define CCS_BSD_CHECKS_H

#include "../../core/registry.h"

extern const struct check_item bsd_checks[];
extern const int bsd_checks_count;

#endif /* CCS_BSD_CHECKS_H */
