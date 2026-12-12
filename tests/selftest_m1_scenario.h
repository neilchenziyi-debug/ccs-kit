/* selftest_m1_scenario.h — M1 scenario_baseline 检查项自检入口。
 * 全部用例在 mkdtemp 沙箱内运行（CCS_AUDIT_ROOT 指向 vx_scenario 假根），
 * 经 registry_find 按 id 找项做 scan 断言；本项只读，fix 返回 2。 */
#ifndef CCS_SELFTEST_M1_SCENARIO_H
#define CCS_SELFTEST_M1_SCENARIO_H

void run_m1_scenario_selftests(void);
int m1_scenario_selftest_failures(void);

#endif /* CCS_SELFTEST_M1_SCENARIO_H */
