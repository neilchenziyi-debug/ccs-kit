# deep36 修复报告（2026-12-15）

背景：双审查 A（Win/ps1，P0×1 + P1 + P2）+ B
（Linux/collector，P1×3 + P2）全部发现处置，同类
全扫并加回归（tests/selftest_fix20261215an_a.c，
4830 pass / 0 fail）。铁律不变：fix 绝不重启/关机/
切显示管理器；scenario 声明覆盖 baked/profile 预
声明、绝不并集、空声明不回落；grub/bootloader
只查不改；分层按配置修复；防锁死优先。Win11 代
Server 只验 ps1 只读诊断 + 逐项手动命令，无可运行
Windows 产物；ps1 本机无 PowerShell，只能
source-lock + 静态审查，未真机运行。

## A-P0 ps1 try/catch/finally 顺序

外层 try/finally/catch（语法错误）重排为
try/catch/finally，catch 文案改「将由 finally
打包」；source-lock 断言 catch 位置 < finally
位置。内层 Compress-Archive catch 的 exit 7 触发
finally 且 Completed=true 不打 partial，保持。

## A-P1 collector 入仓与 manifest 核版

- collector 三文件（README.md、vm-test-collect.ps1、
  vm-test-collect.sh）入仓 collector/，与
  ~/workspace/proactivity/vm-test-collector/ 同步
  同一内容；source-lock 读入仓副本、缺文件 FAIL，
  外部副本存在时逐字节比对。
- manifest 生成器 artifact 改叶名、新增
  collector_version=deep36-2026-12-15；ps1/sh 核版
  接受恰 dist/<leaf> 旧形态、其余路径拒绝，
  collector_version 须一致、source_commit 须
  7–40 位十六进制。cp-manifest-gate 同步断言
  （PASS 14 FAIL 0）。

## A-P1 中央防线同类全扫（src/core/txn.c）

payload 结构判定扩展：管道预扫（Get-Service X |
Stop-Service、无目标管道、Get-Process lsass |
Stop-Process）；通配服务名（*/? 大小写不敏感，
可能命中任一关键 name/DisplayName 即判关键）；
方法调用（.Stop/.Pause/.Restart/.StopService/
.DeleteService/.Terminate/.Kill + 关键/Get-Service/
CIM/wmic 上下文，显式非关键 Get-Service 目标
放行）；CIM/wmic（Invoke-CimMethod/Invoke-WmiMethod/
Get-CimInstance/Get-WmiObject + Win32_Service/
Win32_Process + StopService/DeleteService/Terminate，
wmic service/process call/delete/terminate，只读
查询放行）；Stop-Process/kill/taskkill PID 形态
（1/0/-1、Windows System 4；kill -1 单独为信号
形态不判、kill -9 -1 判）；reg/Set/New-ItemProperty/
Remove-Item 触 Services\<crit> 直接键（query 与
Parameters/Performance/Security 子键放行，SMB 签名
等合法面不误拦）；Set-Service 变更参数
（-StartupType Manual/Disabled、-Status Stopped/
Paused、-Credential/-Description/-DisplayName/
-ComputerName 前缀拦，Automatic/Running 放行）；
secedit /configure 无 /areas 或含 SERVICES/REGKEYS/
GROUP_MGMT/FILE_STORE 拦，USER_RIGHTS/SECURITYPOLICY
放行，INF [Service General Setting] 含关键服务拦；
Disable-NetAdapter、Remove/Uninstall-WindowsFeature
全拦（Disable-NetAdapterBinding 不拦）；net user
/delete 只拦内置账户+krbtgt+guest，Disable-LocalUser/
Disable-ADAccount 只拦内置（禁用 Guest、删基线外
账户放行）；Set-NetFirewallProfile 拦 -Enabled
False/0 与 DefaultInbound/Outbound Allow，放行
True/Block。直接 argv step_forbidden 同口径补齐。
apt payload muts 补 satisfy/build-dep。

## A-P1 关键服务 names/DisplayName 同集

src/engine/engine.h 改 name/DisplayName 配对表
（67 对，单一数据源）：eng_win_critical_service_pairs、
eng_win_wild_match、eng_win_service_canonical
（显示名→Name 归一）。补 disp-only 真关键 name
（appinfo/sense/vaultsvc/swprv/wcmsvc/dps/
eventsystem/comsysapp/msdtc/lmhosts/netman/rasman/
sstpsvc/wscsvc/keyiso，CNG Key Isolation 实为
keyiso，旧表误配 cng 已正）；name 无 disp 者补齐；
删重复 profsvc/winmgmt disp；别名 disp 保留
windows firewall、microsoft dtc。合法可管理服务
不入表避免自拦生产动作（wuauserv/Windows Update、
BITS、Windows Installer、Routing and Remote Access、
ICS、IP Helper）。an 组断言同集/唯一/通配/归一/
required 显示名。required_services 声明与目标都经
canonical 归一比对（checks_server.c、checks_win_a.c
查询与排队用 canon 名）。

## A-P1 ps1 脱敏/ACL/退出码/expected

- 脱敏：单横线长参数 -password value / -Password:value
  （全词匹配不误伤 -Path/-Profile）；client_secret 等
  值名表扩充并与 Reg-Values/Reg-Tree 值名表统一；
  userinfo 无冒号整段脱敏；跨行状态机
  $script:RedactPending（敏感键无值下一行整行作值
  脱敏，新键行不误吞）；XML 通用 password/passwd/pwd/
  client_secret/api_key/access_token/refresh_token/
  private_key/secret/token 元素与属性（残留校验只认
  cpassword/DefaultPassword/client_secret/private_key
  防泛词误杀）；scenario/ReadMe 脱敏后入包
  （weak_password_users 保留，失败不拷原文）；
  secedit INF 入包前逐行脱敏校验，残留凭据形态删
  文件计 COLLECT-ERROR。
- zip ACL：正式 zip 与 partial zip icacls 收紧
  （TokenSid+Administrators+SYSTEM），失败明示；
  打包前磁盘预检（报告目录大小 2 倍余量，不足抛错
  走 exit 7）。
- 退出码 6 扩面：截断明示改 COLLECT-ERROR（AD 组/
  用户 5000、防火墙 2000、媒体/可疑 5000、注册表树
  6000、OU 5000/200、域信任 5000、gMSA 5000）；
  scenario 警告改 COLLECT-ERROR（txt+ini 并存、陈旧
  >1 天、段头前键、非 scenario 段、未知键、空值、
  占位 token、重复键、无段头、只声明 authorized/
  admins 之一、非 UTF-8）；模块缺失且服务表明应有
  升 COLLECT-ERROR（SMB、Defender/WinDefend、
  NetConnectionProfile、BitLocker/BDESVC、Get-Tpm、
  Get-AppxPackage、Get-WindowsOptionalFeature）；
  ConstrainedLanguageMode 计 ErrorCount、summary
  明示 LanguageMode。
- expected_* 全名比对：域声明只授权域成员、裸名/
  同机只授权本地、同名待核提示；组不存在区分
  （Get-LocalGroup -SID，组不存在+声明空=一致、
  +声明非空=警告不升 ERROR、组存在读取失败=
  COLLECT-ERROR）；required_services Get-Service
  -Name 找不到试 -DisplayName 并明示。
- baseline 去重复慢采：禁止项段移除 Appx -AllUsers/
  Get-WindowsFeature/Get-WindowsOptionalFeature/
  Get-ScheduledTask，只保留服务+卸载键，文案明示
  Appx/功能/任务对照 20a/20b/27 人工核对（覆盖面
  变化）；最坏剩余按剩余项超时和跟踪，进度行含
  当前项；summary 写 CaptureIndex/CaptureTotal、
  最坏文案动态化、LanguageMode、未采清单点名
  （证书私钥、BitLocker 恢复密码）。
- 诊断补采新增 44-diagnostics-3（300s 档）：
  Win32_SystemDriver、AppLocker 有效策略、SRP、
  DeviceGuard/HVCI、LSA RunAsPPL/Credential Guard、
  LDAP 签名/NTLM、Kerberos 加密类型、DoH、
  WinHTTP/IE 代理、路由/ARP、机器证书库清单
  （主题/颁发者/过期/Thumbprint/HasPrivateKey，
  不含私钥）、VSS 影副本、崩溃转储/
  Get-ProcessMitigation -System、Defender 受控
  文件夹/网络保护/PUA。Capture 共 53 项、300s
  长项 18 项。

## A-P1 Win 本地化不盲写 / Server 域面口径

- fix_win_password_policy / fix_win_account_lockout
  逐字段 parsed 标记，未解析（本地化标签/执行失败）
  跳过 net accounts 写、set skip reason 降 MANUAL，
  reg/secedit 子项照做；无排队返回 2、有排队 0。
  fix_win_audit_policy 子类别未找到不盲写英文名计
  manual。
- Server：cis_fix_rows scope 未知（ap<0）计
  audit_bad；cis audit scan dc_only 且 dc<0→WARN，
  fix dc_only+dc<0 计 manual_bad、verdict -1 计
  manual 不写；cis_rights fix scope 未知计
  manual_bad。audit 返回码统一：全达标 0；有
  MANUAL 剩余且无排队 2；有排队 0+partial skip
  reason。

## A-P2

win11 detect build>=22000（win11.conf detect.2
expect_regex；profile.c 显式画像矛盾补 cp-win11/
win11 在 Client 且 build<22000→mismatch）；
Svc-Probe/Service-Exists 先判 FullyQualifiedErrorId
（NoServiceFound/ServiceNotFound）再消息正则（补
日/韩/西/法/德本地化片段）；repadmin 工作组/独立
服务器跳过；Format-Table 全局 -Wrap；Domain-State
job 内缓存 + Get-ADGroupCached；.com 混放 Windows
文件夹计 ManifestErrorCount 升退出码 6；summary
文案与打包退出码/磁盘预检见上。

## B-P1 Linux

- sudoers spaced hostlist：lhs 按空白 token 化，
  边界=首个「前一 token 不以逗号结尾」的 token
  （单独逗号 token 合并判定），修 alice ALL,
  otherhost 把 ALL 吞进 subject 误判全员授权。
- PAM bracket done/ok/jump impression：
  pam_stack_denied_rec2 + pam_stack_result
  （denied/bad/terminated/success_imp/modules/
  skip_remaining），旧签名 wrapper 保留。ok/done/
  jump 记 impression（成功记成功、失败记 bad，
  done 终止、jump 跳行）；reset 清 bad+impression；
  required/requisite/sufficient/optional 记
  impression；未知模块 bracket done/jump 记 bad；
  有模块无成功 impression（optional-only/全
  ignore）判 bad，空栈不判；include/@include 内联
  传播 bad/denied/impression/terminated/剩余 skip；
  substack 只合并 bad 与成功 impression、terminated
  不传播；pam_module_exists 查 .so（绝对路径查
  RP，相对名查各 security 目录；无任一 security
  目录存在返回未知不否决保夹具，目录存在模块缺失
  按 module_unknown）。
- faillock admin_group 跨栈：行级 admin_group 不再
  全局豁免（只记录）；只有 conf 级（faillock.conf
  及 conf= 自定义文件）可豁免，且每个被引用 conf
  都须声明，未声明置 admin_exempt_broken；无 conf=
  的行存在时默认 conf 须声明。deep35 conf
  admin_group=sudo 豁免保持。

## B-P2

sudoers 段上限 16→256，超限 syntax_bad fail-closed；
IPv6 ::1/0:0:0:0:0:0:0:1/[::1] 认本机，其余 IPv6
字面量 fail-closed 不计授权，段界候选 hostlist 含
:: 时冒号作地址字符（TAG 冒号后空格、:: 第二冒号
不作段界，防 NOPASSWD: ALL : ::1 误切）；
desktop_autologin allow/guest 经
ccs_scenario_key_present_trusted 读 scenario 覆盖
cfg/EV，空声明不回落，SDDM fix 同 scan allow 清单
并受 close_autologin_ok 约束；services_deny 伴随
socket/timer/path 未知状态→WARN 不报 PASS；FS
高风险 seqs 补主文件清单（etc/passwd、shadow、
group、gshadow、hosts、resolv.conf、nsswitch.conf、
login.defs、securetty、shells、fstab、crypttab、
inittab、ssh/sshd_config、apt/sources.list、
pam.conf、ld.so.conf、environment、hostname、
machine-id、cron/at allow/deny、systemd system/
journald/resolved、network interfaces、netplan、
NetworkManager、wpa_supplicant、locale、vconsole、
windows/system32/config/{sam,security,system,
software}），payload token 化字符集加 */?；apt
satisfy/build-dep 入 guarded 级联守卫、参数滤空
fail-closed 拒绝排队、apt_guard_cb 与 apt_install_cb
装包前复查 deadline（剩余<60s 拦截/整批 dropped）；
kill PID 见中央防线；collector sh 确认屏动态内容
全过 sanitize_term、dry-run 真错误（1/124/126/137）
返回 6 优先于 fix 拒绝 4、他平台 .com 混放
MIXED_COM 升 6、打包前 df 磁盘预检、正式/partial
打包先删报告目录符号链接、bash -n 通过。collector
版本 deep36-2026-12-15，README 追加收集口径补充。

## 门禁

见 CURRENT_STATUS（gcc 0 警告、串行 selftest 全
输出 0 FAIL、ASan/UBSan、fuzz、win32-syntax）。

## 残余

Windows/Server 无可运行产物、无真机验证；ps1 无
PowerShell 实测（source-lock+静态审查）；payload
混淆静态判定不完备，中央防线为纵深防御；faillock
tally 按大小+mtime 估算；collector 直接关窗/杀
进程 partial 包不保证；Mint/Debian 修复后未真机
复测；baseline 禁止项 Appx/功能/任务改人工对照
20a/20b/27（覆盖面变化已明示）。
