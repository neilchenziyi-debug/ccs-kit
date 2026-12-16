# deep46 修复报告（2026-12-16 ax）

基线提交 693b2db（deep45）。双全新审查：A（Windows/ps1/
collector/中央拦截）无 P0，P1×8、P2×7；B（Linux/
collector sh/打包）无 P0，P1×6、P2×9。全部修复、
同类全扫，新增回归组 ax
（tests/selftest_fix20261216ax_a.c）。

铁律保持：fix 绝不重启/关机/切 DM；scenario 声明
覆盖 baked、不取并集、空声明不回落；grub 只查不改；
分层按配置；打包排除锚定。合法面放行保持：生产
恢复标准值（Userinit/BootExecute/LsaCfgFlags=2）、
net accounts 硬化值、Limit-EventLog 扩容、Enable-
BitLocker、Debugger 删除清理、schtasks 普通 once、
普通共享删除、命名防火墙规则禁用（生产 fix 形态，
有意口径）、scenario required 服务启用豁免。

collector 版本 deep46-2026-12-16（sh/ps1/README 与
外部副本同步，manifest collector_version 单一来源）。

## A P1

- A-P1-1 scenario 联动不对称：删/禁/改名/摘组/改密
  命中 authorized_users/admins/operator_user 声明名
  （裸名/域\名/UPN/CN= 归一）即拦；入特权组在
  admins 已声明且成员未列名时拦、未声明维持放行
  （已知残余）；dsmod/net user/net group 同族；
  Add-ADPrincipalGroupMembership 以 -Identity 为成员。
- A-P1-2 服务/持久化创建族：sc create、sc config
  obj=/binpath=/password=、注册表 Services\<名>\
  ImagePath|ServiceDll|ObjectName 与新建 Services
  子键、Set-WmiInstance/New-CimInstance/
  Register-WmiEvent 全拦、Invoke-Cim/WmiMethod 对
  Win32_Service/Win32_Process/订阅类 Create 拦；
  生产改 Start 值与查询放行。
- A-P1-3 注册表持久化/弱化字符串值：IFEO Debugger、
  Winlogon Shell/Userinit（标准值放行）、AppInit_
  DLLs/LoadAppInit_DLLs、BootExecute（autocheck
  标准形态放行）、LSA Authentication/Security/
  Notification Packages 与 SecurityProviders（标准
  值放行）、Credential Providers 新建子键、注册表
  ExecutionPolicy Unrestricted/Bypass/Undefined
  （AllSigned/Restricted/RemoteSigned 放行，进程
  参数 -ExecutionPolicy 不误伤）、EnableScriptBlock
  Logging/EnableTranscripting/EnableModuleLogging=0、
  EnableScripts=1、HVCI Enabled=0（键上下文）、
  LsaCfgFlags=0（DC 口径为 MANUAL，不自动排队，
  中央拦截不影响手动面）、FeatureSettingsOverride
  非零/Mask=3、ProtectionMode=0、AutoShareServer/
  Wks=1、AllowDomainPINLogon=1、DisableRestricted
  Admin=0 等入数值弱化表。
- A-P1-4 schtasks 周期触发：/sc minute|hourly|
  daily|weekly|monthly、once+/ri|/du 拦，/change
  同查；普通 once 无 /ri 放行。
- A-P1-5 中央弱化/破坏族：net accounts 值阈值
  （硬化值放行）；wevtutil sl 禁用/缩容、
  Set-EventLog 缩容（扩容放行）；Disable-BitLocker、
  manage-bde -off/-protectors、Disable-Computer
  Restore、Set-ProcessMitigation -Disable；网络
  绑定/适配器 Down/DHCP 禁用/转发/weak-host/
  route delete/ipconfig /release；危险服务启用
  （Start/Set-Service Automatic/sc config start=auto/
  net start，scenario required 豁免）；AD 危险写
  （Set-ADAccountControl 危险旗、dsacls 写、ldifde/
  csvde 导入、ktpass、setspn 写、Install-ADDS*、
  Remove/Move-ADObject、Set-GPInheritance 阻断、
  New-GPLink、dsmod -disabled yes/-pwdneverexpires
  yes）。
- A-P1-6 ps1 脱敏漏网：中文全角分隔（：＝）与
  「为/是」赋值、ps1 同步 32hex 与 $1$/$5$/$6$/
  $y$/$2[aby]$ 哈希、keytool storepass/keypass/
  truststorepass/keystorepass 族（sh 同步）、Oracle
  sqlplus/impdp/expdp/rman user/pass@db、DPAPI 长
  hex 与 Clixml Name 属性元素文本；残留校验同步。
  真机 zip 回传后须按 deep46 表复扫。
- A-P1-7 ps1 ACL 毒化：OperatorSids try 前初始化
  @()、授权循环跳过空 SID、说明列全部操作员 SID。
- A-P1-8 破坏/ACL 根路径：盘根与顶层系统目录
  （Users/Program Files/ProgramData/Public，含
  相邻 token 拼接）对递归/任意删除与 broad 授权
  拦；Set-Acl 根/顶层拦；Clear-ItemProperty 与
  Remove-ItemProperty 同表。

## A P2

- A-P2-1 共享名 $ 绕过：payload 原始串扫描
  （tokenizer 吞 $）+ 保护表扩 ^[a-z]\$$，普通
  共享放行。
- A-P2-2 关键服务表补 WlanSvc/dot3svc/EapHost/
  VSS/wbengine/SDRSVC/NgcSvc/NgcCtnrSvc/SCardSvr/
  WbioSrvc/AppIDSvc（真实 DisplayName），删死条目
  netprofsvc，加 disp 唯一断言。
- A-P2-3 Windows 引擎子进程劫持：显式 PSModulePath
  （System32 模块 + Program Files RSAT 模块）、
  CreateProcess CWD=已校验 sysroot\System32。
  未真机验证，CURRENT_STATUS 明示。
- A-P2-4 ps1 诊断盲区：sshd_config 非注释指令行
  入包（不读私钥/authorized_keys）；prohibited_
  items 头文案与实际覆盖一致。
- A-P2-5 AD 特权组 RID 锚定 ^S-1-5-21-。
- A-P2-6 防火墙命名规则口径：命名禁用/删除维持
  放行（生产 fix 形态，有意口径，CURRENT_STATUS
  明示）；出站 Allow Any 单独拦。
- A-P2-7 summary 敏感面提醒句补 deep46 脱敏表
  复扫说明（原文句子完整，审查所见残缺为脱敏
  显示截断）。

## B P1

- B-P1-1 manifest 追加失败后 snapset 已登记：
  append 成功后才登记，失败回滚向量条目，同轮
  重试重新快照+追加；故障注入 env 回归。
- B-P1-2 链接快照属主混写：manifest L 行扩至
  12 字段分记链接/目标属主，目标 chown 用目标
  属主、lchown 用链接属主；旧格式 undo 目标属主
  未知跳过 chown（安全方向）。
- B-P1-3 引擎超时孙进程存活：leader 回收后探活
  进程组，仍有成员 SIGKILL 整组有界等待。
- B-P1-4 中央 danger/critical 表漏系统 target/
  slice：系统 target（basic/sysinit/local-fs/
  sockets/timers/paths/network/slices/swap 等，
  须带 .target）入 danger，system/user/machine/
  -.slice 与 init.scope 入 critical；queue/direct/
  payload 三路回归。
- B-P1-5 collector sh 私有副本绕过陈旧确认门：
  复制前保存原路径与陈旧状态，确认词 -stale 按
  原 mtime；副本执行前 --version 探活，noexec
  明确回落原路径。
- B-P1-6 .gitignore 否定式复活敏感文件：否定式
  后锚定重申完整敏感表（corpus/fixtures 两路）。

## B P2

- B-P2-1 exec 状态管道阻塞读无超时：O_NONBLOCK+
  poll 同一截止/中断，过期杀组回收。
- B-P2-2 faillock 定长表静默截断：表溢出/超长值
  fail-closed（deny>0 且溢出按锁定处理、admin
  豁免失效），dir=/conf= 超长拒绝非截断。
- B-P2-3 shell_login_ok 不解析链接目标：链接链
  解析（沙箱假根），目标为 nologin/false 等拒绝。
- B-P2-4 apt 指纹溢出依赖 readdir 顺序：收集排序
  后哈希，溢出名排序哈希+顺序无关累加，精确计数。
- B-P2-5 混放扫描时序：fallback scenario 目录
  复用同一 glob 集（dotfile+一层子目录）。
- B-P2-6 bundle_partial 不防重入：打包期忽略
  INT/TERM，临时名 tar 成功后 rename，失败删临时。
- B-P2-7 脱敏 40hex 抹 manifest source_commit：
  溯源字段（source_commit/source_tree/full_build_
  input/sha256）hex 占位保留，sh+ps1 同修。
- B-P2-8 .dockerignore 敏感表补 jks/keystore/p8/
  ovpn/sqlite/.aws/.gnupg，与 .gitignore 同步。
- B-P2-9 manifest 未知条目分类漏裸敏感名/扩展名：
  裸名 shadow/passwd/token/secret/api_token/
  scenario/readme/.envrc 等与 .db/.sqlite3/.gpg/
  .asc/.ppk/.keytab/.cer/.p7b/.dump 拒绝。

## 残余

- Win11 zip 待回传，回传后按 deep46 脱敏表复扫；
  ps1 未真机；Windows 无可运行产物；Mint/Debian
  修复后未真机复测；Server 无练习镜像。
- PSModulePath/CWD 显式设置未真机验证。
- 防火墙命名规则禁用/删除放行为有意口径（生产
  fix 形态）；账户创建/入组未声明放行为已知残余；
  WinRM/sshd/BITS/wuauserv/Spooler 靠 scenario
  required 声明保护。
- LsaCfgFlags=0 中央拦截，DC CIS 目标为 MANUAL
  手动面，不受影响。

## 门禁

（数字见 CURRENT_STATUS deep46 段与交付汇报；
包数值不入正文防 manifest 循环。）
