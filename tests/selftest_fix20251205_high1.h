/* selftest_fix20251205_high1.h — High-1 回归自检入口（审查报告 §二 High-1）。
 * 注册由协调员在 tests/selftest.c 统一做（本分片不改 selftest.c）：
 * 在 selftest.c 内声明本函数并在 run_selftests 的 POSIX 序列中调用。 */
#ifndef CCS_SELFTEST_FIX20251205_HIGH1_H
#define CCS_SELFTEST_FIX20251205_HIGH1_H

void run_fix20251205_high1_selftests(void);
int fix20251205_high1_selftest_failures(void);

#endif /* CCS_SELFTEST_FIX20251205_HIGH1_H */
