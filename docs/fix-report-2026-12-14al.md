# deep34 修复报告（2026-12-14）

背景：双全新只读审查 A（Win11/Server，P1×6 + P2×15）
+ B（Linux/collector，P1×4 + P2×14）全部发现处置，
同类全扫并加回归。铁律不变：fix 绝不重启/关机/切
显示管理器；scenario 声明覆盖 baked/profile 预声明、
绝不并集；grub/bootloader 只查不改；分层按配置修复。
Win11 代 Server 只验 ps1 只读诊断 + 逐项手动命令，
无可运行 Windows 产物；Windows 真实 fix 仍有
`--experimental-windows-fix` 门，域面三项代码层
audit-only。

## A：Windows/Server 与 collector ps1

- A-P1-1 平台门：`fix`/`auto` 入口（含 dry-run）平台
  不支持直接 fail-closed 报错非零退出，APE 在 Windows
  宿主不再假成功；`triage` 平台不支持不再提示交互修复。
- A-P1-2 中央防线 Windows 承载：关键服务共用名单
  （NTDS/Netlogon/KDC/DFSR/DNS/DHCP/TermService/
  Lanman/GPSVC/EventLog/RPCSS/SAMSS/BFE/MpsSvc/
  WinDefend/W32Time/Schedule/TrustedInstaller 等），
  SVC 排队与 `eng_service` 直调同锁停/禁/屏蔽/杀/
  重载，启动/启用/解除屏蔽保活放行；payload 与直接
  argv 同口径拦 logoff/tsdiscon/rwinsta/sysprep/
  wpeutil/psshutdown、taskkill 关键进程、sc/net 与
  Stop-Service/Set-Service 关键服务变更（查询/启动
  放行，auditpol Logoff 子类别不误伤）、D-Bus login1
  电源方法、machinectl shell/login、ssh 本机电源命令。
- A-P1-3 受保护路径：SYSVOL/SYSVOL_DFSR/NTDS、SAM/
  SECURITY/SYSTEM hive 目录、bootmgr/bootsect、
  Recovery/WinRE、sysrq-trigger 加入 quarantine 与
  删除两入口 denylist。
- A-P1-4 collector DomainRole：域面触发只认
  PartOfDomain 或 DomainRole∈{1,3,4,5}；DomainRole=2
  独立服务器按工作组跳过明示，CIM 失败保留
  COLLECT-ERROR，模块缺失才报全盲；RSAT 工作组照常采。
- A-P1-5 DC 基线 diff：DomainRole∈{4,5} 时 admins
  对照 RID 512 直接成员、authorized_users 对照启用
  AD 用户，本地 SAM API 失败明示 DC 本地面不适用。
- A-P1-6 manifest 叶名：只取 artifact 叶名同目录
  核对，拒绝含 `..` 路径，与 sh 口径对齐。
- A-P2：脱敏扩 JSON/cmdkey/net use/schtasks/-p 粘连/
  token/secret/api_key/Bearer，注册表敏感值名统一
  脱敏，summary 写明未覆盖形态；zip 名复用唯一后缀；
  SecureBoot 非 UEFI 记 INFO；17 采 SecurityFilter
  并升长档、29 含 ProgramData/Windows、25 SYSVOL
  Scripts 截断明示、07 DnsAdmins 直接成员、01-os
  版本键直采；scenario 无逗号单 token；summary
  ErrorCount 与点名同口径；临时 XML 只清本轮 run-id；
  prohibited_items 子串口径注明；画像陈旧注释同步；
  fix_tier defaults 域面四项全档 0；allowed_hosts/
  exclusion_allowlist 空声明清空 EV 豁免；内置账户
  在期望名单时降 MANUAL；组员期望在场须用户类+
  启用+pwstate ok；注册表 findings 带键\值名与
  现值/目标（LimitBlankPasswordUse/ScreenSaveActive/
  RestrictAnonymous 抽样对齐）。

## B：Linux 与 collector sh

- B-P1-1 PAM：include/substack/@include 递归展开
  （深度上限+环路保护，缺失保守否决），auth/account
  分栈模拟后合取，bracket 跳行只在同栈；未知/未建模
  模块 required/requisite/bracket 否决、sufficient/
  optional 不终止；pam_nologin/pam_securetty 按真实
  语义；登录可达按 tty/DM origin 分别判定。
- B-P1-2 pam_access：只经实际 PAM 栈判定（未入栈
  不套用 access.conf），解析 `file=`，origin 匹配
  ALL/LOCAL/tty*/display 与 EXCEPT 语义保留。
- B-P1-3 apt deadline：变更步（install/purge/remove/
  upgrade 等及未知 verb fail-closed）要求剩余预算
  ≥300 秒才启动，有效超时不压到 900 秒以下；
  update/download-only 等非变更步可短预算；剩余
  不足明示 partial/MANUAL，保活照常。排队侧带值
  选项表与 verb 识别共用，未知 verb 拒绝排队，
  reinstall 纳入守卫。
- B-P1-4 FS 内容检查：cron/systemd unit/profile/
  autostart/initramfs hooks 等高风险路径的 FS 写
  内容过 payload 中央检查（排队期三变体+insert+
  token_append，执行期复查含跟随写解析目标）；
  aide unit、TMOUT 等正常内容不误伤；回滚还原不拦。
- B-P2：postfix 外部声明只认 trusted scenario；
  sudoers ALL 主体、Runas/Host 别名、多定义同行、
  Defaults 作用域与 `!authenticate`、带值 TAG 剥离；
  faillock 实际路径+include 递归、全部 dir/conf
  严格合并、even_deny_root 带值判定；重复账户只认
  首条 passwd/shadow；services 排队返回值全查、
  strict 后缀保留、`.target` MANUAL；SVC 回调
  danger unit 拒绝；updates 预算上界明示；存储型
  RP 改本地缓冲。
- collector sh：fix 确认与交互必须走终端（stdio
  非 tty 改接 /dev/tty，无 tty 拒绝 fix，管道不得
  预置确认词），确认屏展示全部已知 scenario 声明；
  manifest 严格 JSON 解析拒绝重复关键字段（无
  python3 fail-closed）；报告目录不可预测后缀+
  排他创建+0700，打包前删符号链接不跟随，包 0600。

## 回归与门禁

- 新增 `tests/selftest_fix20261214al_a.c`：中央防线
  Windows 承载/受保护路径/SVC 判定、FS 内容检查、
  PAM include/substack/@include/未知模块/分栈/
  pam_access file=/origin、sudoers 别名多定义、
  重复账户首条、collector source-lock（正确相对
  路径）。旧组同步：collector 版本号、pam_access
  入栈夹具、services helper source-lock。
- 门禁结果见提交说明与交付回复（gcc 0 警告、串行
  selftest、ASan/UBSan、fuzz、win32 语法检查）。

## 残余

- Windows/Server 无可运行产物、无真机验证；ps1 本机
  无 PowerShell，只能 source-lock + 静态审查，语法/
  真机行为待 Win11 实测。
- payload 混淆（变量拼接、编码构造）静态判定不
  完备，中央防线为纵深防御不宣称完备。
- faillock tally 仍按记录大小 + mtime 年龄估算，
  不逐条解析记录时间戳（无公开稳定布局保证）；
  fail_interval 只作配置面收集，判定保守。
- collector 直接关窗/杀进程时 partial 包不保证
  生成，已采文件留在报告目录；job 孤儿进程靠超时
  杀进程树，极端竞态残余明示。
- 注册表 findings 键路径为抽样对齐，未逐项全量
  改写 win_a/win_b/win_d 全部单项文案。
