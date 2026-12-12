/* cp_categories.h — CP 公开类别映射（v3 设计文档 §2.2/§3.2/§3.6，M1 冻结契约）。
 * 映射是展示层/元数据层，不改变 check id 的稳定命名（设计 §4.4）。
 * 未知 id 一律归入 "Miscellaneous"。 */
#ifndef CCS_CP_CATEGORIES_H
#define CCS_CP_CATEGORIES_H

/* 官方公开类别数（设计 §2.2，顺序冻结，见 cp_categories() 返回的数组）。 */
#define CP_CATEGORIES_N 13

/* 检查项 id → 公开类别名；未知 id（含 NULL/空串）返回 "Miscellaneous"。
 * 返回值指向静态存储，调用方不得修改/释放。 */
const char *cp_category_of(const char *check_id);

/* 返回 13 个官方公开类别数组（设计 §2.2 顺序）；*n 置为 CP_CATEGORIES_N。
 * 返回值指向静态存储，调用方不得修改/释放；n 为 NULL 时只返回数组。 */
const char **cp_categories(int *n);

#endif /* CCS_CP_CATEGORIES_H */
