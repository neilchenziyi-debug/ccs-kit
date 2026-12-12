/* selftest_linux3.h — Linux v1 移植检查项（39 项）自检入口。
 * 全部用例在 mkdtemp 沙箱内运行（CCS_AUDIT_ROOT 指向沙箱根），
 * 经 registry 合并表按 id 找项做 scan→fix→复扫三段验证；
 * usermod/PKG/systemctl 类不感知沙箱根的 fix 只做 dry-run 排队验证。 */
#ifndef CCS_SELFTEST_LINUX3_H
#define CCS_SELFTEST_LINUX3_H

int run_linux3_selftests(void); /* 返回失败数，0=全部通过 */

#endif /* CCS_SELFTEST_LINUX3_H */
