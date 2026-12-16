# deep37 修复报告（2026-12-15）

背景：双审查 A（Win/ps1/collector，P1×8 + P2）+ B
（Linux/collector，P1×5 + P2）全部发现处置，同类
全扫并加回归组 ao（tests/selftest_fix20261215ao_a.c，
309 pass / 0 fail，已注册 Makefile + tests/selftest.c
声明/组名表/ST_RUN 四处）。铁律不变：fix 绝不重启/
关机/切显示管理器；scenario 声明覆盖 baked/profile
预声明、绝不并集、空声明不回落；grub/bootloader
只查不改；分层按配置修复；防锁死优先。collector
版本升 deep37-2026-12-15 全处同步（sh/ps1/README/
tools/cp-manifest-json.py/tests/cp-manifest-gate.sh/
旧 selftest 版本锁 af/ag/ah/ai/am/an），collector/
三文件同步到 ~/workspace/proactivity/vm-test-collector/
并逐字节 cmp 一致。未 commit、未打包（协调员做）。

## A-P1 collector README / ps1 参数 / secedit / 脱敏

- README Win11 scenario 示例补 operator_user，diff
  范围与 ps1 一致（四键 + expected_* 九键），补
  required_software / expected_default_browser /
  weak_password_users 指引。
- ps1 未知参数拒绝 exit 2（--fix 明确拒绝不再静默
  忽略，-h/--help 打印用法 exit 0）；顶部建报告目录
  前启动打印版本，CLM 非 FullLanguage 明示 exit 6
  结束。头部/summary 退出码文案同步 2=参数错/非
  管理员取消。
- secedit INF 先导出到 %TEMP% 报告外临时文件，
  Redact-SeceditInfText 脱敏 + 残留校验成功才
  Move-Item 入报告；敏感名整行 RHS 全脱敏（含逗号
  后引号串），策略参数行保留；catch 删临时与目标
  计 COLLECT-ERROR，LASTEXITCODE 复位。
- 脱敏敏感名统一口径：HelpersText 内 SensitiveCore /
  SensitiveNamePat / Test-SensitiveName 三处共用，
  允许前后缀包裹敏感词（MY_PASSWORD/DB_PASS/
  GITHUB_TOKEN/strPassword/client_secret 等），补
  passphrase/credential/accesskey/connectionstring 等
  无分隔形态，passport 不吞；策略名（Minimum/
  MaximumPasswordAge 等）、ClearTextPassword、
  *PasswordPolicy/Settings、*CredentialGuard/Provider
  排除不脱敏。Redact-CredentialText（通用名/--参数/
  单横线参数/JSON 引号键）、Redact-SensitiveXmlText
  （Name-Data 双向、元素、属性双/单引号、CDATA、
  嵌套子标签整段，残留校验扩全部敏感词）、
  Reg-Values/Reg-Tree、scenario 入包（weak_password_
  users 例外）同口径。manifest 入包逐行脱敏后写出，
  不再 Copy-Item 原文；manifest 缺 collector_version
  计 COLLECT-ERROR。

## A-P1 中央防线（src/core/txn.c）

- DisplayName 全表：payload_forbidden_raw 从
  eng_win_critical_service_pairs() 生成多词 disp
  子串 + 词边界扫描（disp 中 '+' 剥除比对），别名
  windows firewall / microsoft dtc；与直接 argv 同
  口径。单字 disp（server/workstation/power/netbt/
  cng/ksecdd/netlogon）不做无条件子串（误伤合法
  提及），靠结构 mutate 上下文 + 顺序无关扫描覆盖
  ——此口径明示。词表补 setsuspendstate/
  lockworkstation。
- 变量承载顺序无关扫描：win_mutate（stop/restart/
  suspend-service、spsv、set-service 变更参数、sc/net
  stop/pause/delete/config/failure/sdset/control/privs）
  或 reg_mutate（reg add/delete/import/restore/load、
  set/new/remove-itemproperty、remove-item、set-item）
  在场时，全 payload 任一关键服务名 token（整 token
  或 =/: 赋值后缀）或关键注册表路径即拒，不论顺序；
  systemctl mutate + danger unit、包管理器 mutate +
  DM/boot 包（含 =gdm3 后缀，非 simulate）同扫。
  口径偏严：reg_mutate + 提及关键名可能自拦生产
  Remove-Item 临时文件类载荷，纵深防御取舍明示。
- Win 原生承载：netsh 结构判定（advfirewall off/
  delete rule、legacy firewall disable/off、interface
  admin=disable、winsock reset、interface ip/ipv4/ipv6
  reset 拦，show/winhttp 放行，payload 窗口 + 直接
  argv 同口径）；schtasks /create|/change 的 /tr 值
  （含 /tr: 形态，token 化拆开的引号值 join 后查）
  过 payload_forbidden；rundll32 查 ExitWindowsEx/
  SetSuspendState/LockWorkStation；wscript/cscript/
  mshta 首个位置参已存在常规文件内容同查（绝对路径
  脚本不是选项，照查）+ javascript:/vbscript: 内联
  查；runas 跳选项后剩余 join 递归查、forfiles /c
  值查（/c: exact 匹配，tok_is 截冒号误判已修）；
  递归深度守卫 cap 4 fail-closed。
- 摘组/SID：Remove-LocalGroupMember/Remove-ADGroup
  Member/net localgroup 目标 Administrators/Domain
  Admins（组名/相邻 domain admins/domain-admins/组
  SID RID 512/544）且成员内置名或 RID 500/501/502
  （含 S-1-5-18）拒绝，普通成员摘组放行；Disable-
  LocalUser/Disable-ADAccount/Remove-LocalGroup 补
  -SID RID 与赋值后缀名判定，禁用 Guest/普通账户
  放行。Invoke-CimMethod 直接 argv 与 payload 补
  Reboot/Shutdown/Win32Shutdown。
- 误伤面保持：wuauserv/BITS 停服、netsh show/
  winhttp、secedit USER_RIGHTS、schtasks /tr
  notepad、runas notepad、普通摘组均放行，ao 组
  逐条断言。

## A-P2 collector

README 首跑清单（子进程命令勿交互直跑、AllSigned
查 Get-ExecutionPolicy -List 勿改策略、短路径
C:\ccs-collect 避 OneDrive/CFA、扩展名显示、提权用
场景账户、ps1 原样传输勿改编码、版本核对）；时长
改约 160 分钟以进度行为准；脚本启动打印版本；缺
scenario 列同目录近似文件名。Capture job 外 CIM
枚举 -OperationTimeoutSec 5，失败跳过 PID 追踪并
明示一次；Start-Job 回落直跑前缀 COLLECT-ERROR
计 ERROR（无单项超时明示）。截断/模块缺失统一
COLLECT-ERROR（HKCU CLSID、SYSVOL Scripts、取证、
HKU CLSID、GPP、AppxProvisioned、BITS、AppLocker
非家庭版、ProcessMitigation、MpPreference 子集与
全量、SMB Client、凭据提供程序）；预期缺席 INFO
区分（w32tm 工作组、Get-Tpm、BitLocker 无 BDESVC、
AppLocker 家庭版、无 WinDefend 的 MpPreference），
正常 Win11 不再 exit 6 噪声。summary 与包一致：
.partial 清理前移到 summary 生成前，zip ACL 失败
ErrorCount++ 并追加修正行重打包一次；Compress-
ReportBundle 失败重试一次排除被占 .partial，磁盘
预检 Free 为 null 未知放行明示。手动面 current
补采：RasMan\Parameters（DisableSavePassword 直采）、
防火墙 PolicyStoreSourceType/Platform/Owner、Appx
Version/PackageUserInformation、Win32_Service
DelayedAutoStart、WinRM listener 枚举（未配置 INFO、
winrm.exe 缺失 COLLECT-ERROR）。

## B-P1 Linux

- NOPASSWD 只绕 PAM auth 不绕 account：
  pam_file_denied_type 按 type 单栈求值（缺失回落
  other 同 type，common-*/system-auth/password-auth
  不套 other），pam_sudo_denied_type 拆 auth/account，
  主路径与 autologin 均为 (grant_np || !auth_denied)
  && !account_denied。
- sudoers 在场也查 sudo 二进制：真实根（沙箱跳过）
  查 /usr/bin/sudo、/bin/sudo、/usr/local/bin/sudo，
  须常规文件 + uid0 + setuid + 可执行任一通过，
  否则 grant=0；UID0 直登不查。
- shadow expire=0 判过期（expire>=0 && <=today，
  autologin 同改）；口令字段须已知哈希形态
  （$1$/$5$/$6$/$7$/$y$/$gy$/$2a$/$2b$/$2x$/$2y$ +
  非空体，或 DES 恰 13 字符），明文/x/NP/未知 $id$
  不计可用；夹具 $6$x/$6$salt$hash 仍通过。
- collector dry-run rc 白名单 {0,2,3} 外一律拒绝
  fix 且升 6。
- apt 模拟 deadline：apt_simulate_argv 超时
  min(300, 剩余)，剩余 <30 不模拟；install 逐包/
  组合/trial 模拟循环内剩余 <300 停模拟、剩余包转
  dropped，deadline_dropped 时 skip_reason 明示
  partial/MANUAL；txn 在线闭包模拟 min(300,剩余)、
  离线 min(900,剩余)，下限 30。

## B-P2

- guard deadline 门槛 60→300 与 txn 步级对齐；
  newly_held 提升函数作用域，步拒时 unhold 本轮新
  钉（既有 hold 不动），文案属实，其余更新未执行
  明示；各路径 sv_free 不泄漏。
- updates/reqsvc 保活 masked+static：unmask 后重查
  en_state，static 只 START 不 enable（checks_v1.c
  keepalive + checks_m2.c 三处），reason 用新状态。
- PAM common 只在 service 栈实际 include 时合取：
  删除 pam_common_denied 无条件合取，login/DM/sudo
  只经栈内 include/substack/@include 展开。旧夹具
  靠 common 拒绝但 login/sudo 未 include 的用例已
  改真 include（u/v/ae/aj/al/an 组 reset 或用例内
  显式声明 login/sudo auth+account include 栈），
  语义意图不变。
- sudoers 四不对称：!Cmnd_Alias 含 ALL 且 runas_root
  否决（别名内 !SUBALIAS 同）；!ALL 仅 runas_root
  时否决；drop-in/include 坏只跳文件（sudoers_snap
  快照/回滚 grant/grant_nopasswd/rootpw/noauth +
  四组 alias vec，非主文件权限坏只跳不毒化、语法坏
  回滚清 syntax_bad，主文件坏仍全局 syntax_bad）；
  host 否定通配/网段保守否决（被否定 Host_Alias
  成员含通配/CIDR 同否决），正面 *.suffix 后缀确证
  命中，正面 CIDR 不猜 IP 不计授权。
- PAM 边角：未知模块 bracket 无 module_unknown/
  default 动作 = ignore，补 ok/bad/reset/end 失败
  impression；相对子路径 security/pam_unix.so 依次
  试 /<module>、各 security 目录/<module>、父级/
  <module>，任一 security 目录存在且全不中才判
  缺失，无目录夹具不判；无 pam_faillock 行时 tally
  alone 不锁（deny=0）。
- collector 确认屏补 usermod/passwd -l|--lock/
  groupdel/iptables -F|-D/--flush/--delete/nft flush/
  crontab -r/FS_WRITE 敏感文件，PKG_INSTALL 全量
  单列、其余包级动作不截断；工具选号屏取消识别
  升 4（优先级 6>4>5）；manifest 缺 collector_
  version 同样不可解析加 -hash（sh/ps1 同口径）。
- 打包排除锚定：.gitignore 根级产物加 / 锚定、补
  /verify-logs/ 与 scenario/vm-test-report/*.tar.gz；
  .dockerignore 根产物锚定、补 scenario*/
  vm-test-report-*/*.tar.gz 及 **/ 变体。
- Makefile：mint 日志改名不覆 win（.ape-rt-mint-
  empty、.ape-selftest-runtime-mint.log、ccs-smoke-
  mint，编号统一 /5）；cp-artifact-server 补
  selftest-runtime 门仿 win 段并重编号 [5/5]；clean
  补 ccs-audit.com.dbg/ccs-audit.aarch64.elf/
  ccs-audit-prod/tests/fuzz/work；COSMOCC_HOME 相对
  树根探测（../tools/cosmocc 存在用其 abspath，其次
  树内 tools/cosmocc，最后旧 home 路径，?= 保留
  环境覆盖）。
- 版本同步比对扩三文件：cp-manifest-gate 新增
  collector 三文件 + tools 版本 grep 断言。
- selftest 宿主耦合：ccs_test_sandbox_mkdtemp 尊重
  TMPDIR 为沙箱根（绝对路径、lstat 目录非 symlink、
  可写、属主 euid 或 root、非 0022，sticky 例外，
  root 也尊重），创建后显式 chmod 0755；
  run_selftests_mode 入口 POSIX umask(022)；ao 夹具
  wfile 显式 chmod 0644。

## 门禁（实测）

- make gcc：0 警告。
- 串行 selftest 全输出（umask 022，./ccs-audit
  selftest）：rc=0，PASS 行 31858、FAIL 0、SKIP 19、
  SKIP-GROUP 0 组（an 组 4830 pass，ao 组 309 pass）。
  首跑 17 FAIL 已全修：旧夹具 PAM common 真 include
  5 组、an client_secret 字面量、ao 嵌套别名语义，
  及 ao 抓出的两个生产缺陷（schtasks /tr: 引号值
  join、wscript 绝对路径脚本内容同查）。
- cp-manifest-gate：PASS 18 FAIL 0。
- bash -n collector/vm-test-collect.sh 通过；ps1
  BOM EF BB BF 保留；collector 三文件与外部副本
  逐字节 cmp 一致。

## 残余

- ps1 本机无 PowerShell，只能 source-lock + 静态
  审查，未真机运行；Win11/Server 无真机验证、无
  可运行 Windows 产物（.com 为 POSIX-only APE）。
- payload 混淆静态判定不完备，中央防线为纵深
  防御；单字 DisplayName 不做无条件子串、reg_mutate
  顺序无关扫描偏严的口径见上。
- Mint/Debian 修复后未真机复测；faillock tally 按
  大小 + mtime 估算（既有残余）。
- XML 敏感元素整段脱敏对 GPO 策略块的影响已排除
  PasswordPolicy/CredentialGuard 等名，secedit 整行
  RHS 脱敏保留策略行，均待 Win11 真机收集验证。
