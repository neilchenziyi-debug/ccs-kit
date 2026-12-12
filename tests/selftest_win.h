/* selftest_win.h — Windows 纯函数自检入口（设计文档 §5/§9）。
 * 只测 winutil 的引号转义与 -EncodedCommand 编码（跨平台纯函数，
 * Linux 上即可运行）；Windows 真机行为（CreateProcess/PowerShell 编码实测）
 * 是设计验证项 5，留待 M2 Windows VM 验收，不在本自检范围。
 * 注：tests/selftest.c 不改动，本入口由后续 main 集成时挂接。 */
#ifndef CCS_SELFTEST_WIN_H
#define CCS_SELFTEST_WIN_H

int run_win_selftests(void); /* 0=全部通过，非 0=失败个数 */

#endif /* CCS_SELFTEST_WIN_H */
