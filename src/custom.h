/* custom.h — 用户自定义检查项（M4）：数据文件驱动的轻量检查。
 * 格式见 docs/custom-checks.md。加载后经 registry 拼入（group=custom）。 */
#ifndef CCS_CUSTOM_H
#define CCS_CUSTOM_H

#include "core/registry.h"

/* 加载自定义检查文件；0=成功（可为 0 项），-1=失败（stderr 带行号）。
 * 重复调用会替换先前加载结果。 */
int custom_load_file(const char *path);
void custom_set_cmd_empty_allowed(int enabled);
/* P1-5（2026-12-05 Devin 审查）：cmd_empty 的二次确认。配置 bool
 * custom_allow_cmd_empty=true 只是第一道门；scan 实际执行 shell 前还须
 * 本次运行显式确认（CLI --allow-cmd-empty-shell，由 main.c 在分派前置
 * 位；自检直接调本函数）。未确认时 scan 拒绝执行、不碰 shell，见
 * custom.c 的 CT_CMD_EMPTY 分支。默认未确认。 */
void custom_set_cmd_empty_confirmed(int enabled);
int custom_cmd_empty_confirmed(void);
/* 当前已加载的检查项表（供 registry 拼接）；无则 *n=0 返回 NULL */
const struct check_item *custom_checks_items(int *n);
/* 已加载项数 */
int custom_checks_count(void);

#endif /* CCS_CUSTOM_H */
