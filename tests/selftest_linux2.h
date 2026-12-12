/* selftest_linux2.h — Linux v2 扩围检查项自检入口。
 * 全部用例在 mkdtemp 沙箱内运行（CCS_AUDIT_ROOT 指向沙箱根），
 * 经 linux_checks[] 按 id 找项做 scan→fix→复扫三段验证；
 * usermod/PKG/systemctl 类不感知沙箱根的 fix 只做 dry-run 排队验证。 */
#ifndef CCS_SELFTEST_LINUX2_H
#define CCS_SELFTEST_LINUX2_H

int run_linux2_selftests(void); /* 返回失败数，0=全部通过 */

#endif /* CCS_SELFTEST_LINUX2_H */
