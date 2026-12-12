/* selftest_winengine.h — Windows 引擎执行 + Windows 检查端到端自检入口
 * （中-10 剩余半条）。与 selftest_win.h 的分工：win 组只测 winutil 纯
 * 函数；本组在 Windows 构建上真实执行 engine/windows.c 的进程/服务
 * 查询路径与注册表中 20 项 Windows 检查的 scan。非 Windows 构建为
 * 空操作（返回 0、不打印），POSIX 自检序列与计数不受影响。 */
#ifndef CCS_SELFTEST_WINENGINE_H
#define CCS_SELFTEST_WINENGINE_H

int run_winengine_selftests(void); /* 0=全部通过，非 0=失败个数 */

#endif /* CCS_SELFTEST_WINENGINE_H */
