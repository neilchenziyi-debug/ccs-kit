# CI windows CLI 冒烟 2 FAIL 修复（run #32，2026-12-18bp）

## 现象
b355c79 推送后 run #32 windows job：构建/selftest 绿，CLI 冒烟
48 项恰 2 FAIL（::error 注解名单）：
- `--help 写 /dev/full rc=0`（期望非零）；
- `输出目录符号链接未被拒绝 (rc=2)`。
其余 46 项在真 Windows 全过，含 run #31 修的 root_lock 两项。

## 根因（两项均为 MSYS2 语义与 POSIX 不同，产品代码无误）
1. /dev/full：MSYS2 无 ENOSPC 设备语义，重定向写成功，--help
   正常退出 rc=0。产品 stdout 写失败检查（main.c fflush/ferror）
   本身跨平台同一路径，Linux 实测 rc=1。
2. ln -s：MSYS2 默认 winsymlinks 为复制语义，`ln -s /tmp
   ccs-audit-out` 建出真目录副本而非链接，ensure_out_dir 无从
   拒绝，scan 正常跑完（sysctl 不适用合成 FAIL，rc=2）。产品
   Windows 重解析点检查（pathutil.c 逐前缀 +
   FILE_ATTRIBUTE_REPARSE_POINT）本身有效：Wine 下 Unix 符号
   链接被映射为重解析点，scan 实测拒绝 rc=1。

## 修复（tests/cli-smoke.sh，平台感知，同类全扫）
脚本内 POSIX 语义点全扫：/dev/full 与 ln -s 各仅一处；
/dev/null、mktemp、/nonexistent 路径在 run #32 真 Windows
已实测无碍，不动。
- /dev/full 用例：Windows 明确跳过并明示原因（无等价满盘
  设备；关闭 stdout 在 msvcrt 下可能被 CRT 以 NUL 顶替，不
  作断言依据），Linux job 继续覆盖同一 fflush 检查路径。
- 符号链接用例：Windows 改 `cmd.exe /c mklink /J` 建真
  junction（免特权，MSYS2_ARG_CONV_EXCL 防参数路径转换，
  cygpath -w 转目标路径），产品重解析点检查应拒绝 rc=1；
  mklink 不可用时退回 ln -s（Wine 复现环境），真 Windows 上
  若只建出副本 rc 断言仍 FAIL，不掩盖。
- windows-sanitizers job 跑同一脚本，同修覆盖。

## 门禁
- MinGW13 全量构建（CI CFLAGS -Werror）rc=0。
- Wine 9 + CCS_SMOKE_WINDOWS=1 冒烟 rc=0，48 项全 ok
  （/dev/full 跳过明示、链接拒绝 rc=1）。
- Linux 冒烟 rc=0，48 项全 ok（/dev/full rc=1、链接拒绝
  rc=1 均真测）。
- 脚本改动不触产品代码；selftest 探针注解保留。

## 残余
真 Windows mklink /J 路径待 CI 验证（本地无真 Windows，
Wine 无 cmd.exe/cygpath 走 ln -s 退回分支）；list-checks/
production/exe 冒烟/artifact 步仍未跑到过，再红读 ::error
注解名单。
