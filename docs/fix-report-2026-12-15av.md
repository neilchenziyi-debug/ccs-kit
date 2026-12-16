# deep44 修复报告（2026-12-15）

基线 8ddca10（deep43）。双全新审查无 P0，A P1×7+P2×9、
B P1×5+P2×15 全部处置，同类全扫，新增回归组 av
（tests/selftest_fix20261215av_a.c）。
铁律不变：fix 绝不重启/关机、绝不切换 display manager；
scenario 声明覆盖 baked/profile 预声明、不取并集，空声明
不回落 baked；grub/bootloader 只查不改；分层、按配置
修复；打包排除锚定（保留 ccs-kit/tools）。
collector 版本升 deep44-2026-12-15（ps1/sh/README 同步；
manifest collector_version 由 cp-manifest-json.py 从
collector 脚本头解析，单一来源）。示例口令一律 `<pwd>`。

## A P1

1. 中央拦截下载/LOLBin/脚本承载：certutil -urlcache 带
   URL/输出文件与 -decode/-decodehex 拦，-hashfile/
   -verify/-store 查询放行；Start-BitsTransfer/
   Invoke-WebRequest/Invoke-RestMethod（iwr/irm）远程源
   或落盘目标（-OutFile/-Destination/-OutVariable）拦、
   变量源 fail-closed；bitsadmin transfer/addfile/
   setnotifycmdline/URL 拦、/list 查询放行；regsvr32
   /i: 远程/.sct/scrobj 拦、/u 卸载放行、裸注册拦；
   rundll32 FileProtocolHandler/url.dll/URL 拦；pcalua/
   cmstp/odbcconf/mofcomp 载荷参数拦、/? 放行；
   Add-Type/Import-Module 文件可读则内容扫、不可读/
   远程 fail-closed，Import-Module 裸模块名放行，
   Add-Type -TypeDefinition/-MemberDefinition 拦；
   payload 命令位 .ps1/.psm1 直接调用同口径。三承载
   （直接 argv/payload 窗口/变量 splatting 全局扫描）
   共用命令表。
2. ps1 脱敏名表收敛：SensitiveNamePat 与
   Test-SensitiveName 同受控表，camel tail 补
   Key/Pin/Otp/Auth/Verification/Psk，head 补
   Mfa/Totp/Snmp/Ntlm/Recovery/Backup/Reset/Hash，
   core 补 community/snmp/ntlmHash/recoveryCode/
   backupCode/resetCode/mnemonic/laps/seed；
   mfaCode/basicAuth/myPin/devicePin/smsOtp/
   tpmOwnerAuth/myPsk/snmpCommunity 等全脱敏，
   monkey/hockey/sessionName 不误伤；residual 同表。
   sh 内嵌 Python 同步。
3. SmbShare 广泛主体：扫数组全部主体 token（逗号拆分+
   后续 bare token），Domain Users/BUILTIN\Users/
   INTERACTIVE 与 well-known SID（S-1-1-0、S-1-5-11、
   S-1-5-32-545/546、S-1-5-7）同判；EncryptData 非
   true、FolderEnumerationMode Unrestricted 拦；
   命名授权放行，New 无命名主体 fail-closed。
4. auditpol /set success:disable/failure:disable/
   value:disable 拦、enable 放行；Set-NetFirewallProfile
   Enabled 值不明 fail-closed，LogBlocked/LogAllowed/
   NotifyOnListen 关闭或不明拦（payload+direct 两处）。
5. 持久化/账户/服务/任务：dsadd 全拦；New-Service 全拦；
   schtasks /xml 文件内容扫、不可读 fail-closed；
   Register-ScheduledTask Xml/Action/Trigger/Principal
   载荷拦、无建模载荷 fail-closed，Set-ScheduledTask
   仅描述放行；Disable-ScheduledTask 通配/系统路径/
   无选择器拦，单任务命名与 Get-ScheduledTask 管道
   命名选择器放行。
6. 弱化写入口与磁盘破坏：Set-Acl 系统路径拦；
   Set-PSSessionConfiguration SDDL/AccessMode 拦；
   Clear/Initialize-Disk、Remove-Partition 全拦；
   format 盘符或 /fs、/q 拦；cipher /w、/e、/d 拦、
   查询放行；reg/Set-Item/Set-ItemProperty/
   New-ItemProperty 写方向命中 AutoAdminLogon/
   DefaultPassword/AllowUnencrypted/WSMan localhost/
   Winlogon autologon 拦，remove-item 清理放行。
7. Windows 静态 PS 枚举：7 份 run_ps_static 前导统一
   `$ErrorActionPreference='Stop';`，非终止错误不再
   变空集假 PASS。

## A P2

防火墙 Direction/LocalAddress/IPv6：显式 Outbound 不按
入站 Any 拦，LocalAddress 不污染 remote 判定，IPv6
前缀区间并集（::/2+4000::/2+8000::/2+c000::/2 判 Any）。
合法收紧与 AD 阈值：ExecutionPolicy Bypass/Unrestricted
全拦、RemoteSigned 仅 -Scope Process 放行；AD 密码
策略 TimeSpan 完整解析（00:30:00 合法），
MinPasswordLength<8、History<1、LockoutThreshold 0
或 >10、MaxPasswordAge 0 或 >365 天、MinPasswordAge
<1 天、LockoutObservationWindow/Duration <900s 拦；
Limit-EventLog 按 KB/MB 单位判（512KB 放行）；
Set-DnsClientServerAddress 仅全部地址 ∈ scenario
allowed_dns_servers 时放行。dnscmd 变更动词补齐
（ZoneResetType 等）；winrm delete 仅精确
transport=http listener 清理放行。
scenario/ps1 一致性：operator_user UPN 本地部判定+
多值拒绝；Read-ScenarioText 补 UTF-32 BOM 与无 BOM
UTF-16 NUL 启发式；引号切分三处统一文法（双引号首闭
+ junk 丢弃、单引号撇号 O'Brien 保留、单个引号项一
token），scenario_ident_valid 放行非 ASCII/撇号/括号；
已安装角色/功能清单保留逗号/空白分隔（role_tokens，
角色名无空格），与 scenario 名单文法分开。
ps1 脱敏残余：注册表全路径祖先段敏感整键脱敏；
28-startup 环境变量敏感名/高熵/token 形态只记存在性
+长度；多行脱敏状态每文件重置；未引号多词赋值值脱
到行尾（; , 止）。
ps1 完整性：Reg-Tree 多取一探针键，恰好 6000 不误报
截断；gpresult 空 XML 计 COLLECT-ERROR；
Get-WindowsOptionalFeature/Get-HotFix 查询失败或模块
缺失 deep44 起计 COLLECT-ERROR（空结果仍 INFO），
README 标注收紧版本、deep42 真机 zip 回传后复核；
报告目录/zip ACL 改 SID 形式（*S-1-5-32-544、
*S-1-5-18），zip ACL 在 TokenSid 空时计错。
防火墙规则：内置判定改 group+owner/policystore
（GroupPolicy 或 owner 为空旧捕获兼容或
S-1-5-18/19/20），Group 伪造不再跳过；filter map
失败升 UNSUPPORTED；allowed/prohibited 同时命中明示
FAIL、fix prohibited 优先；匹配改精确/受控前缀。
共享 ACL：Domain Users/INTERACTIVE/SID 形 Full/Change
判 broad，允许共享 ACL 未知 WARN 不 PASS，受保护
共享判 broad ACL FAIL（不删）/未知 WARN。
Windows 引擎：非 ASCII argv 显式拒绝；净化环境目录
先读注册表（ProfilesDirectory/ProgramData/
ProgramFiles/CommonFiles，展开 %SystemDrive%/
%SystemRoot%，形态/ASCII 校验）失败回落派生，新增
ProfilesDirectory 环境变量；管道排空总期限（子进程
退出后 30s 仍有管道打开则关 job 杀孙进程）；退出码
259 按真实码；Job 分配失败注记降级。win32 桩头补
注册表 API 声明。

## B P1

1. collector run_timed 去 setsid：bash job control
   `set -m` 同 session/tty 后台启动（sudo 时间戳有效，
   独立 PGID），超时 TERM/KILL 整组+残留检查，PGID
   写 .timed-pgid-current 供中断 trap 杀组。
2. faillock：root_unlock_time 存在即隐含
   even_deny_root；admin_group 豁免仅非 even 时生效，
   even 时成员按 root 判定（root_unlock 时长）；
   unlock/root_unlock 取 max（0=无穷大优先），行/conf
   合并取 max；scan/fix even 判定改语义函数不用
   strstr（注释含词不抑制）。
3. apt hook：DPkg::/APT:: Invoke/Pre-Install-Pkgs/
   Pre-Configure（含嵌套块形）全扫；去掉 docker
   文件名跳过；发行版 allowlist 按文件名+命令双条件
   （99needrestart、20packagekit、50appstream、
   70debconf、99update-notifier、15update-stamp、
   docker-clean、50command-not-found、20dbus），
   引号命令须全部命中允许子串；未知 hook scan FAIL+
   fix 注释+ccs_apt_conf_danger_present 拦截装包。
4. autologin 扫描面：getty/serial-getty drop-in
   --autologin/agetty -a、/etc/inittab、lxdm、slim、
   nodm、greetd [initial_session] 全查，allow 清单内
   PASS 否则 FAIL；fix 剥 agetty autologin 参数保留
   ExecStart、lxdm/slim 注释、nodm 关闭、greetd
   MANUAL、inittab 同剥离，均受 close_autologin_ok
   与 allow 清单约束，不动 getty 本体启用状态。
5. LightDM fix 走 ccs_lightdm_conf_files 全清单
   （usr/share+xdg+etc conf.d），主文件单一写入方
   防双写，scan/fix 覆盖面对齐。

## B P2

collector 中断先 TERM/等 2s/KILL 当前捕获组再打包；
HOST 净化为 [A-Za-z0-9._-]，打包前符号链接先 rm 不
跟随；脱敏补附着式 -p 口令（mysql/mariadb/
mysqldump/sshpass/docker login）与 shadow 哈希形态；
redact 64MB 上限+截断注记，manifest 解析 16MB 上限。
sudo PAM session 栈判定（pam_sudo_denied_type 折入
session，除非 sudoers 显式 !pam_session；只读
/etc/sudoers 本体，未扫 sudoers.d 为残余）；过期
口令 password 栈合取不早退。home noexec/nosuid 不再
否决 home_usable。pam_time service 字段按路径匹配
（login/DM/sudo 各自服务名，ALL 通配、否定保留）。
SDDM scan 改段感知 v2_ini_kv，fix 只注释 [Autologin]
段内 User= 行（容忍前导空白）整文件写回。
Makefile：-MMD -MP 头文件依赖 + -include .d；
.ccs-build-id stamp（内容比对，commit/dirty 变化才
重编 main/profile）；clean 不删 dist（拆 distclean），
sanitizer 目标不碰 dist，clean 补 ccs-audit-prod.com
与 .d/stamp。build-input-hash 排除锚定仓库根相对
路径/限定目录，.gitignore 产物扩展名锚定+fixture
否定豁免（保留 ccs-kit/tools）。cp-manifest-json
collector_version 单一来源解析，production/
selftest_included 由 artifact selftest 探针 rc 派生
（2=prod），不信 CP_MF_PRODUCTION 环境变量，
cp-manifest-gate 假产物改可执行 polyglot。
txn 快照守卫补 cp/mv/install/ln -t 落点、dd of=、
perl -i/awk -i inplace 文件操作数登记。loginctl
lock-session/lock-sessions 两处 power_verbs 补拦，
unlock 放行。
旧测试跟随新语义：au sudo session 拒绝改判不可用、
noexec home 改判可用；ao/at manifest 版本锁改
collector_version()；au setsid 锁改 job control；
o_a manifest 子进程补探针 env；t 组 Makefile 锁改
探针变量；版本锁全处升 deep44。

## 门禁

gcc 全量 -B 0 警告；串行 selftest rc=0、PASS 行
33785、FAIL 0、SKIP 20（av 组 130 pass）；
ASan+UBSan（selftest-sanitizers）rc=0、FAIL 0、
SKIP 21；fuzz 四入口各 500 轮 0 crash；
win32 语法 gated 169/169 PASS（object-compile
44/44，桩头口径）；cp-manifest-gate PASS 66 FAIL 0；
bash -n 通过、ps1 BOM 保留、collector 三文件与
~/workspace/proactivity/vm-test-collector/ 逐字节
一致；make clean 后 dist 八文件保留（B-P2-11 实测）。
四 artifact manifest 与新提交 clean 哈希匹配见
交付汇报。

## 残余

- Win11/Server 未真机验证；ps1 deep42 版已在真机启动
  收集、zip 未回传，A-13 INFO 收紧口径待 zip 复核；
  Windows .com 非可运行产物，原生面（ErrorAction
  Preference、Group 伪造、ANSI argv、管道继承、ACL
  SID 形式）静态+桩头口径，真机首跑逐项复核。
- Debian/Mint deep32/33 防锁死与 deep44 collector
  job control 未真机复测；B-P1-1 须非 root+sudo 密码
  场景验证 scan/show-config/forensics 捕获。
- sudo !pam_session 只读 /etc/sudoers 本体，未扫
  sudoers.d；中央拦截探针为单步判定，队列级回归靠
  av 组与既有 txn 组覆盖。
