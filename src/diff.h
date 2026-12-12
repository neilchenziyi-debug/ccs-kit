/* diff.h — diff-scan：比对两次 scan --json 结果（report schema 1）。 */
#ifndef CCS_DIFF_H
#define CCS_DIFF_H

#include <stdio.h>
#include "report.h"

/* 文件版：输出新增/消失/状态变化 + 汇总。返回 0=完全一致，1=有差异，2=用法/解析错误。 */
int diff_scan_files(const char *old_path, const char *new_path, FILE *out);
/* 内存版（auto 复用）：比对两个 report 对象，输出同格式。返回 1=有差异，0=一致。 */
int diff_reports(struct report *oldr, struct report *newr, FILE *out);

#endif /* CCS_DIFF_H */
