# deep35 修复报告（2026-12-14）

背景：双全新只读审查 A（Win/ps1，P1×3 + P2×8）+
B（Linux/collector，P1×5 + P2×10）无 P0，全部发现
处置，同类全扫并加回归（tests/selftest_fix20261214am_a.c）。
铁律不变：fix 绝不重启/关机/切显示管理器；scenario
声明覆盖 baked/profile 预声明、绝不并集；grub/
bootloader 只查不改；分层按配置修复。Win11 代 Server
只验 ps1 只读诊断 + 逐项手动命令，无可运行 Windows
产物；ps1 本机无 PowerShell，只能 source-lock +
静态审查，未真机运行。

## A：Windows 中央防线与 collector ps1

- A-P1-1 ps1 partial 退出码：中断/异常走 finally
  打 partial 包成功设退出码 6、打包失败设 7 并明示，
  外层 catch 设 6，不再假报 0；文件头与 summary
  退出码表补 partial=6/打包失败=7。
- A-P1-2 ps1 00-baseline-diff 含 DISM/Appx 全量，
  Capture 超时档由默认 120s 改 300s。
- A-P1-3 中央防线 Win 承载：payload 结构判定补
  `Set-Service -Status Stopped/Paused/Disabled`
  （状态词大小写不敏感）停关键服务、`spsv` 别名、
  `Stop-Process`/`spps`/`kill` 杀关键进程名单
  （lsass/csrss/wininit/winlogon/smss/services/dwm/
  spoolsv/svchost 等）；直接 argv 补
  Stop/Set/Restart/Suspend-Service、spsv、
  Stop-Process/spps 判定（旧实现无判定直通）。
  Start-Service/Get-Service 查询/保活放行。
- A-P2-1 ps1 脱敏：`-p` 粘连负向排除已知参数名前缀
  （-Path/-profile 等不再误伤），补 URL userinfo
  `://user:pass@` 与 `Authorization: Basic` 脱敏，
  summary 敏感面点名补这两类。
- A-P2-2 ps1 01-os 改白名单直采（EditionID/
  ProductName/DisplayVersion/CurrentBuild/UBR 等），
  不再全量转储 CurrentVersion；Reg-Values/Reg-Tree
  敏感值名补 digitalproductid/productkey/productid。
- A-P2-3 ps1 报告目录 ACL：采集后 icacls 收紧为
  当前用户 TokenSid + BUILTIN\Administrators +
  NT AUTHORITY\SYSTEM，失败计 ErrorCount 并在
  summary 点名打印。
- A-P2-4 ps1 诊断补采：secedit areas 补 SERVICES/
  REGKEYS（Registry Values 段随 SECURITYPOLICY
  导出，`REGISTRYVALUES` 非合法 area 名不写）；
  auditpol 补四 option；35-network 补
  Get-NetConnectionProfile；新增 43-extra-diagnostics-2
  （whoami /all、PATH 三层环境、WDAC CI Policy +
  CiPolicies\Active 清单、bcdedit /enum 只读、
  HKLM\SOFTWARE\Microsoft\Ole）。
- A-P2-5 ps1 scenario expected_* 九键增对照段：
  remote_desktop/backup/power/account_operators/
  server_operators/print_operators/
  network_configuration_operators/
  hyperv_administrators/remote_management_users
  按本地组 SID 列实际成员，标基线外/已声明/声明缺失。
- A-P2-6 ps1 AD 枚举 5000 截断明示（DC 基线组/用户、
  06-ad-users、07 全组、38 域信任、41b OU/gMSA
  达 5000 明示可能截断）；DC Domain Admins 补
  -Recursive 叶子对照 admins 并标注基线外。
- A-P2-7 ps1 工作组跳过：Domain-State 明确非域
  （非 Unknown）时 AD/GPO/域信任/OU/gMSA 各项
  跳过明示，不再逐项试错；Unknown 维持试错。
- A-P2-8 中央名单补 DcomLaunch/RpcEptMapper 及
  同类基础承载（BrokerInfrastructure/
  SystemEventsBroker/Umpnpmgr/Nsi/NetBT/AFD/TCPIP/
  KSecDD/CNG/Fvevol/Volmgr/Partmgr）；DisplayName
  整串比对表（"Windows Event Log"、"Remote
  Procedure Call (RPC)" 等，只含关键服务显示名，
  spooler/themes/WinRM/RemoteRegistry/telnet 等
  合法停用服务不入表，避免误伤 Linux deny 单元）；
  sc/net 补 pause/control 动词；账户破坏/DC 降级/
  日志清空类入 payload 词表与直接 argv 名单
  （Remove-LocalUser/ADUser/ADComputer/ADGroup、
  Uninstall-ADDSDomainController/ADDSForest/ADDSDomain、
  Clear-EventLog、dcpromo、ntdsutil、diskpart、
  bootcfg；cipher/format 词故意不加防 TLS/Format-Table
  误伤）；wevtutil cl/clear-log、vssadmin/wbadmin
  delete 动词敏感拦截，只读查询放行。

## B：Linux 中央防线/PAM/sudoers 与 collector sh

- B-P1-1 apt deadline：新增 txn_round_deadline_is_set
  区分未设与已过期；exec_chain 已设且剩余 <=0 或
  <30s 拒启 apt 步、变更步 <300s 拒启（旧 bug：
  已过期负剩余落空全额启动）；exec_pkg_install 入口、
  checks_m2 apt guard/install 回调入口查剩余，
  install 内 update 超时同口径。
- B-P1-2 autologin 查对 PAM service：lightdm→
  lightdm-autologin、gdm→gdm-autologin、sddm 建模
  （[Autologin] User= 段感知解析，conf.d 字典序后
  主文件覆盖，dm_enabled 补 sddm wants）；只评该
  service 文件（include 自行展开、不合取 common），
  service 缺失回落 pam.d/other，两者皆缺不可达，
  不再恒可达。
- B-P1-3 sudoers 同行多 Host_Spec：顶层冒号分段
  逐段求值（冒号后到首个 `=` 须形如 hostlist，
  排除 TAG 冒号与 runas 括号内冒号），首段
  subjects+host、后续段只换 host，末匹配胜；
  命令面取段内首个 `=` 右侧。
- B-P1-4 faillock deny=0：正数优先（行正数最小 >
  conf 正数 > 任一 zero > 默认 3），deny=0 不跨
  来源清零其他栈的正数 deny。
- B-P1-5 中央拦截 shell 载荷写受保护路径：payload
  结构判定全 token 查 protected_path_forbidden
  （只查含 `/`、`.`、`:` 的 token，裸词提及不误伤）；
  FS 高风险清单补 etc/apt/apt.conf.d、
  sources.list.d、etc/pam.d、etc/sudoers.d、
  etc/sudoers、udev rules.d、NetworkManager
  dispatcher.d、ld.so.preload、ld.so.conf.d、
  modules-load.d、modprobe.d、sysctl.d、
  lightdm.conf.d/conf、gdm3/gdm、sddm.conf.d/conf、
  etc/security、sshd_config.d、dpkg.cfg.d、
  ca-certificates、usr/local/lib/systemd/system 等；
  token_append 补查 key_prefix，exec_fs 对最终行复查。
- B-P2-1 PAM bracket 具体返回码优先于 default
  （access/listfile/wheel/securetty/localuser→
  perm_denied，time→acct_expired，其余 auth_err）；
  未知模块先查 module_unknown 再 default；
  service 文件缺失回落 pam.d/other
  （common-*/system-auth/password-auth/other 本身不套）。
- B-P2-2 pam_time `file=` 解析（相对路径按
  /etc/security/）；faillock `admin_group=` 建模
  （行参数+conf 收集，须同时属于全部 admin_group
  才豁免锁定）；faillock/pam_time 扫描面补
  autologin 三文件 + other。
- B-P2-3 sudoers 相对 @include/@includedir 按包含
  文件所在目录解析（不再按 CWD）；Defaults 作用域
  逗号后空格续接（`Defaults:alice, bob rootpw`）。
- B-P2-4 回滚豁免补全：independent/is_finally/
  keepalive/no_inverse 动作跳过逆操作与 unreversed
  计数；txn_mark_last_finally 与
  txn_queue_quarantine_independent 置 no_inverse。
- B-P2-5 collector sh TOCTOU：确认屏记录 artifact/
  scenario/manifest 完整 sha256，确认后 fix 前复核，
  不一致拒绝 fix 并写 22-fix-refused.txt。
- B-P2-6 collector 确认屏段感知 + 终端净化：
  sanitize_term 剥 C0/ESC 控制字符（保留 tab/换行），
  scenario 展示只打印 [scenario] 段内已知键行；
  操作员 awk、dry-run、scan 摘要行同净化。
- B-P2-7 collector manifest 双 sha 字段
  （artifact_sha256 与 sha256）并存拒绝，artifact
  必须恰为叶名（含路径分隔符或 ./.. 拒绝），
  sh/ps1 口径统一；shell 侧精确相等比较。
- B-P2-8 .dockerignore：锚定 /tools/cosmocc/* 排除
  工具链、否定豁免 VERSION 与
  installed-manifest.sha256，*.o 与 **/*.o 双写，
  不误伤 ccs-kit/tools/。
- B-P2-9 updates 安装预算：模拟失败/截断时
  install/upgrade 超时取上限 3600（upgrade 下限
  2700），不按 update 前旧 Inst 缩放；
  apt_budget_secs 非正明示用默认三步预算，
  不静默回落；消息注明 Inst 为 update 前估算。
- B-P2-10 engine 本体中央判定：eng_service/
  eng_shell_argv/eng_shell 漏斗入口经 guard hook
  同查（txn constructor 注册
  txn_step_forbidden_stdin；唯一 bypass 为 dpkg
  --configure -a 恢复步，已做 DM/引导包预检）；
  txn_queue_pkg_install 在线路径（非沙箱根）补
  apt-get -s install 闭包模拟，Inst/Conf/Remv/Purg
  含 DM/引导包、删除集命中或模拟失败/截断整批
  拒绝（fail-closed；沙箱根下跳过模拟保 selftest
  假 apt 兼容）。

## 门禁

- gcc 0 警告；串行 selftest 全输出 0 FAIL
  （PASS 数见交付汇报）；ASan/UBSan、fuzz、
  win32 语法检查结果见交付汇报。
- 四 artifact（debian/mint/win11/server）manifest
  与本轮提交 clean 哈希匹配，见交付汇报。
- collector 版本串 deep35，sh `bash -n` 过，
  ps1 保持 UTF-8 BOM。

## 残余

- Windows/Server 无可运行产物、无真机验证；
  Win11 只验 ps1 只读诊断与人工命令。
- ps1 无 PowerShell 实测（source-lock + 静态审查）。
- payload 混淆静态判定不完备，中央防线为纵深防御。
- faillock tally 按记录大小+mtime 估算，
  不逐条解析时间戳。
- collector 直接关窗/杀进程 partial 包不保证生成。
- Mint/Debian 修复后未再真机复测。
