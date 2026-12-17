# fix-report-2026-12-16bj — CI run #21 windows 本地真 MinGW 复现修复

基线 8811422（run #20 near 宏修复）。run #21 windows job 仍红 step 6，
本轮不再等截图：本机 apt 装 gcc-mingw-w64-x86-64（13-win32），
x86_64-w64-mingw32-gcc 按 CI 同款 CFLAGS 对全部 TU `make -k` 一次
收齐全部报错，修完本地 MinGW 全绿才推。

## 本地复现报错（两层）

编译层 2 处：
- checks.c:4217 `S_ISUID` 未声明（MinGW sys/stat.h 无 setuid/setgid/
  sticky 位）。
- selftest.c:3062 `getegid` 隐式声明（util.h 只映射了
  getuid/geteuid/getgid，漏 getegid；txn.c 同名调用在 _WIN32 分支
  外未暴露）。

链接层 9 符号（编译修完才露，CI 从未跑到链接步）：
- ccs_walk_cache_begin/end/active、ccs_walk_epoch_gen、
  ccs_walk_count_inc、ccs_pkg_installed：checks_v1.c 弱定义在
  PE/MinGW 生成 .weak 别名，跨 TU 引用链接不上。
- eng_systemd_unitfile_state/eng_systemd_active_state：纯状态词
  解析定义在 posix.c，而 posix.c 在 _WIN32 整体不编译；txn.c 与
  checks_m2.c 在 Windows 构建下也引用。
- getxattr：checks.c ccs_getxattr 非 Linux/cosmo 分支直调
  getxattr，MinGW 无此符号。

## 修复

- util.h：_WIN32 补 S_ISUID 04000 / S_ISGID 02000 / S_ISVTX 01000
  （#ifndef 守卫；Windows st_mode 永不带这些位，判定恒假）；
  getegid→ccs_getegid 映射（compat 新增实现，返回 RID，同 getgid
  口径）。
- CCS_WEAK（util.h）：真实 Windows 强符号、其余 weak；
  checks_v1.c 14 处 + forensics.c 1 处裸 weak 全改 CCS_WEAK。
  全树每符号仅一处定义，强符号无重名风险。forensics 弱声明
  判空改 fr_profile_expected 包装（CCS_HAVE_WEAK 条件判空，
  强符号下不触发 -Werror=address）。
- eng_systemd_unitfile_state/eng_systemd_active_state 原样移至
  winutil.c（纯 C11、全平台编译），posix.c 留移位说明；
  selftest source-lock 两条改指 winutil.c。
- ccs_getxattr 加 _WIN32 分支：errno=ENOSYS 返回 -1，调用方按无
  ACL/capability 处理（Linux 检查在 Windows 宿主不执行）。
- 回归门禁：win32-syntax-check 新增裸 weak 属性门禁（src 内只许
  util.h 定义处）。

## 门禁

- 本地真 MinGW（gcc-mingw-w64 13-win32）：CI 同款 CFLAGS
  `make -k gcc` 编译+链接 rc=0，ccs-audit.exe 生成；
  `make production LDFLAGS=-static` rc=0、0 警告，
  ccs-audit-prod.exe 为 PE32+ x86-64。
- Linux gcc CI 同款 CFLAGS -Werror 全树 0 警告。
- 串行 selftest 全输出 FAIL 0（数值见 CURRENT_STATUS 本轮条目）。
- win32 桩头 gated 178/178、object-compile 45/45。

## 残余

- 本地 MinGW 为 Ubuntu gcc 13-win32，CI 为 MSYS2 MinGW（版本/
  CRT 可能不同）；MSYS2 差异以推送后 CI 为准。
- CI 后续步（selftest/cli-smoke/list-checks 在 Windows runner
  真跑、PowerShell 冒烟、artifact 上传）从未跑到，仍为风险面。
- Windows 真机自动修复未验证，不算完成。
