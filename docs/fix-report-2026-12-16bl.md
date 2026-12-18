# CI windows selftest 启动失败修复（run #26，2026-12-16bl）

## 现象
run #26 windows 编译步已过，selftest 步同秒失败、无输出。

## 本地复现（MinGW 13 + Wine 9，TEMP=/tmp 模拟 MSYS2）
1. 沙箱：旧代码直接用 getenv("TEMP")，MSYS2 的 TEMP 是 POSIX 形态
   `/tmp`，原生进程 `_mkdir("/tmp/ccs-selftest-XXXXXX")` 落到当前盘
   `\tmp\...` 不存在而失败 exit 1；且 stdout 全缓冲吞输出。
2. 修沙箱后 Wine 继续跑暴露真崩：custom 文件属主为运行用户，提权
   （CI runner/Wine root）时 ACL 信任闸门拒绝加载，test_custom_v1
   未判空直接 `it->scan` 空指针崩溃（addr2line: selftest.c cust_no_fwd）。
   CI 同秒失败与此链一致（缓冲吞掉前段 PASS）。

## 修复（同类全扫）
- compat 新增 `ccs_win_temp_dir`：依次验 TMP/TEMP、GetTempPathA、
  %USERPROFILE%\AppData\Local\Temp、%SystemRoot%\Temp，候选须
  盘符/UNC 绝对（`ccs_win_drive_abs_path` 纯函数）且目录存在；
  全败回落 "."。GetTempPathA 只回读 env 不验存在，不能单独用。
- 全部临时目录调用点改走中央入口：selftest 沙箱、pack_mkdtemp、
  单实例锁、open_memstream、winengine pin 配置、d4 helpers。
- selftest 入口 stdout 无缓冲，崩溃不再吞日志。
- Windows ACL 信任闸门：test hooks（仅 selftest 命令开启，
  production 无此命令）豁免属主/ACL，重解析点/目录硬拒绝不豁免。
  产品提权拒绝语义不变。
- test_custom_v1 加载失败判空返回，不再空指针崩。
- Windows 无 POSIX mode 模型：cust_perm_missing 段、d4 symlink
  重解析段按 SKIP 记账（POSIX 全量执行）。

## 回归与门禁
- selftest_compat 新增盘符/UNC 判定 10 条，compat 222/222。
- Linux gcc -Werror 0 警告；串行 selftest FAIL 0。
- win32 桩头 gated 178/178、object 45/45（桩头补
  GetWindowsDirectoryA）。
- 本地 MinGW 全量构建 rc=0；Wine TEMP=/tmp 跑 selftest 跑完不崩，
  余 FAIL 16 全为 Wine 桩伪影（winengine 15：powershell/sc 桩，
  文件头已声明；cmd_empty echo 1：powershell 桩无输出），
  真实 Windows 待 CI 验证。

## 残余
CI windows 后续步（cli-smoke/list-checks/production/冒烟/artifact）
仍未跑到；真机自动修复未验证。
