/* ui.h — 交互层（设计文档 §2/§6）：展示、选号确认、高危二次确认、颜色。
 * 高危二次确认在 main/ui 层于提交前执行，不在 vendor fix 内。 */
#ifndef CCS_UI_H
#define CCS_UI_H

#include "core/registry.h"

void ui_init(int quiet, int no_color);
int ui_is_quiet(void);

/* 展示一项的全部发现（状态着色：PASS 绿 / WARN 黄 / FAIL 红 / UNSUPPORTED 红） */
void ui_print_findings(const struct check_item *it, const struct findings *f);

/* 两层提示引擎（照搬 bash 版）：扫描前 Tips / 修复前 gate 提示 */
void ui_tip_scan(void);
void ui_tip_fix_gate(void);

/* 从 stdin 读一行选号（如 "1,3,5"、"all"、空=取消）。整串校验：
 * token 须为完整序号，重复号去重。idx_out 写入被选中的候选下标
 *（0-based），返回个数；-1=取消/读不到；-2=输入无效（调用方重问）。 */
int ui_prompt_selection(const char *prompt, int ncand, int *idx_out, int max_out);
int ui_parse_selection(const char *line, int ncand, int *idx_out, int max_out);
int ui_answer_is_yes(const char *line);

/* y/N 确认（只认整串 y/yes）；非 TTY 恒返回 0 */
int ui_confirm(const char *question);

#endif /* CCS_UI_H */
