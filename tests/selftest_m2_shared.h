/* selftest_m2_shared.h — M2 Linux 共享新增项（checks_m2.c）自检入口。
 * 接线用头文件：selftest.c 调 run_m2_shared_selftests() 并累加
 * m2_shared_selftest_failures()。 */
#ifndef CCS_SELFTEST_M2_SHARED_H
#define CCS_SELFTEST_M2_SHARED_H

void run_m2_shared_selftests(void);
int m2_shared_selftest_failures(void);

#endif /* CCS_SELFTEST_M2_SHARED_H */
