# CI windows selftest 45 FAIL 修复（run #27，2026-12-17bm）

## 现象
run #27 windows 编译步过、selftest 完整跑完 exit 45：主 FAIL 34 +
winengine 11（126/137），compat 222/222，SKIP 16，SKIP-GROUP 9。
production/冒烟/artifact 步被跳过，无 exe。job 页只给 annotations，
无日志正文；以下按计数反推 + 代码构造 + Wine 对照定位。

## 主组 34：changed 的 FS 动作全挂（同一根因类）
Wine 主组 134/135（仅 cmd_noisy 的 PowerShell 桩 1 条，真机应过）。
按「变换有实际改动（changed=1）的 FS 动作提交失败、文件不变；
无改动动作（幂等/锚点未命中/缺失文件）通过」模型逐条枚举，
FAIL 恰好 34（txn_fs 27 + bump_guard 3 + custom 2 + custom_v1 2），
与 CI 精确吻合。失败点夹在 exec_fs 的 post-transform 路径：
ensure_snapshots（快照+manifest）或 atomic_write（mkstemp+替换）。
该路径上真 Windows 与 Wine 语义不同的点全扫修复，不赌单点：

- 原子替换：新增 ccs_rename_replace（util.c）——MoveFileExA
  REPLACE_EXISTING，目标只读/被 Defender 扫描占用
  （ACCESS_DENIED/SHARING/LOCK_VIOLATION）时清只读属性 +
  100ms 退避重试至 5s，失败带原始 GetLastError 诊断（旧代码
  不记 Win32 错误、errno 为旧值）。atomic_write 与 pack 输出
  rename 同走此 helper（CRT rename 目标已存在即失败）。
- atomic_write 的 _chmod 改到 close(fd) 之后（文件打开时
  SetFileAttributes 语义不稳）。
- 快照入口路径规范化：相对路径 GetFullPathNameA 绝对化、8.3
  短名分量 GetLongPathNameA 还原长名后再过 txn_path_safe
  （沙箱含相对/短名分量时 changed 动作会被整批拒绝）。
- ccs_win_temp_dir 不再回落 "."（相对路径毒化快照登记），
  全败返回 -1；MSYS2 /c/... 形候选先译盘符再验。
- 二进制模式同扫：快照镜像 open 加 _O_BINARY（文本模式 CRLF
  使镜像字节与 e.sha256 不一致，Windows 回滚/undo SHA 校验
  恒失败）、manifest "ab"/"rb"（CRLF 与增量摘要 LF 口径漂移）、
  ccs_fopen_nofollow "wbx"、forensics/main 的 "wx"/"w" 改
  "wbx"/"wb"。
- Windows atomic_write_nofollow 不再降级 follow=1，走 impl
  follow=0 的重解析点预检+复核（D4-P2-30 原意）。
- ensure_parent_dir（Windows）双分隔符；selftest 打印沙箱
  实际路径留痕；新增 rename_replace 覆盖只读目标回归断言。

## winengine 11：构造确定 8 + 掩码/引号 3
- exec 5 条真 bug：findstr/ping 不在引擎裸名白名单、不存在 exe
  裸名被白名单拒（err 无 CreateProcess）。改 System32 绝对
  路径（GetSystemDirectoryA 派生），不扩生产白名单；三者亦不
  在 central-guard 已知安全表内（未知命令 fail-closed 是产品
  语义），自检固定 argv 成对 bypass，guard 本身另有覆盖。
- cmd 重定向改 argv 拆 token，不依赖 cmd /c 引号剥除细则。
- want_n 与 scan 演进脱节：uac 构造恒 9（旧 want 3）、
  firewall en-US 恒 7（旧 want 3；Wine netsh 桩 5 条为伪影）、
  autologin 3-4 条改下限断言（check_one 负数=下限）。
- runkeys/autologin 状态掩码补 F_WARN（scan 合法分支）。
- service 4 条（sc 1060/Dnscache）与 eng_shell 输出在真
  Windows 应过，Wine 为 sc/powershell 桩伪影，未改语义。

## 门禁
- Linux gcc -Werror 0 警告；串行 selftest PASS 行 59275 / FAIL 0 /
  SKIP 20。
- 本地 MinGW 13 全量构建 rc=0、0 警告；production -static
  rc=0 出 PE32+ ccs-audit-prod.exe。
- gcc 16.2 + MSYS2 headers/crt 14 sysroot 全量构建 rc=0、
  0 警告（其间抓到 sys32_path format-truncation，已修）。
- win32 桩头 gated 178/178、object 45/45（桩头补
  SetFileAttributesA/GetLongPathNameA/GetSystemDirectoryA/
  ERROR_* / _O_BINARY）。
- Wine TEMP=/tmp 跑 selftest：主 136/137、win 55/55、
  winengine 131/137、compat 222/222，总 FAIL 7 全为 Wine 桩
  伪影并逐项有据：cmd_noisy 与 eng_shell 输出（powershell
  无输出桩；真机 echo/Write-Output 有输出）、service 4
  （sc 桩无 1060 约定/服务库；真机 sc 输出 FAILED 1060、
  Dnscache 默认自动启动）、firewall 条数（netsh 桩无策略行
  5 条；en-US 真机 netsh 两策略行可解析恒 7 条）。

## 残余
CI windows 后续步（cli-smoke/list-checks/production/冒烟/
artifact）仍未跑到；真机自动修复未验证。主组根因系计数反推
+ 全路径加固，未拿到 CI 日志原文逐条核对；若下轮仍红，
selftest 首行 sandbox= 与 DIAG/txn-diag 行可直接定位。
