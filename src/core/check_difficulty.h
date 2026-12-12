/* check_difficulty.h — 检查项难度元数据（设计 §3.1.1：base|mid|deep，缺省 base）。
 *
 * M1 只做了 config 侧 schema（checks.<id>.difficulty），未进 struct check_item：
 * 给 struct 加字段会使全部旧表项（6 字段初始化）在 -Wextra 下报
 * -Wmissing-field-initializers（实测 130 条警告）。故沿用 M1 的
 * cp_categories.c 模式：静态 id→难度映射表，未列出即 base；报告按
 * 「类别 × 难度」聚合时调 check_difficulty(id) 读取。
 */
#ifndef CCS_CHECK_DIFFICULTY_H
#define CCS_CHECK_DIFFICULTY_H

enum check_difficulty { DIFF_BASE = 0, DIFF_MID = 1, DIFF_DEEP = 2 };

/* 返回指定 check id 的难度；NULL/未知 id 一律 DIFF_BASE。 */
int check_difficulty(const char *id);

#endif /* CCS_CHECK_DIFFICULTY_H */
