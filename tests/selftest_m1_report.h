/* selftest_m1_report.h — M1 CP checklist 视图 + Override/Disable 报告模型自检入口。
 * 协调员在 tests/selftest.c 中 include 本头并在 run_selftests() 内调用
 * run_m1_report_selftests()；失败数经 m1_report_selftest_failures() 取回汇总。 */
#ifndef CCS_SELFTEST_M1_REPORT_H
#define CCS_SELFTEST_M1_REPORT_H

void run_m1_report_selftests(void); /* 失败用例数经 m1_report_selftest_failures() 取回 */
int m1_report_selftest_failures(void); /* run_m1_report_selftests() 后的失败数 */

#endif /* CCS_SELFTEST_M1_REPORT_H */
