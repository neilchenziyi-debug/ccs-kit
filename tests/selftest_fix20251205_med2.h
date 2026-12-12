/* selftest_fix20251205_med2.h — Medium-2 自检入口（审查报告 §二 Medium-2、
 * §五第 7 项）。实现见 tests/selftest_fix20251205_med2.c。
 * 注册方式与 tests/selftest_m6_bake.c 同例：在 tests/selftest.c 内
 * 前置声明并在 run_selftests() 的 POSIX 分支调用
 * run_fix20251205_med2_selftests()，再累加
 * fix20251205_med2_selftest_failures()。 */
#ifndef CCS_SELFTEST_FIX20251205_MED2_H
#define CCS_SELFTEST_FIX20251205_MED2_H

void run_fix20251205_med2_selftests(void);
int fix20251205_med2_selftest_failures(void);

#endif /* CCS_SELFTEST_FIX20251205_MED2_H */
