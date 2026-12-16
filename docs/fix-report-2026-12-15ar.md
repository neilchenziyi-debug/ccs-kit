# deep40 修复报告（2026-12-15）

基线 c5d5035（deep39）。双审查无 P0；A（Windows/ps1）
P1×7+P2、B（Linux/collector）P1×7+P2 全部处置，同类
全扫，新增回归组 ar（tests/selftest_fix20261215ar_a.c）。
铁律不变：fix 绝不重启/关机、绝不切换 display manager；
scenario 声明覆盖 baked/profile 预声明、不取并集；
grub/bootloader 只查不改；分层、按配置修复。

## A P1

1. ps1 脱敏残留异常只报行号与类别，不带原文；调用方
   异常入 summary/控制台前经 Safe-ErrMsg 再脱敏截断。
2. expected_default_browser 双向归一同表
   （ChromeHTML<->chrome、MSEdgeHTM<->edge、
   FirefoxURL<->firefox 及 Brave/Opera/IE/Chromium/
   Safari/Vivaldi/Arc），scan 用 win_b_browser_match。
3. 中央拦截补账户/组 cmdlet 全表（Remove/Disable/
   Enable/Set/New/Rename Local/AD User/Account、
   Set-ADAccountPassword、Add/Remove GroupMember、
   Remove/New Group、Unlock/Clear-ADAccountExpiration），
   payload 与直接 argv 两承载同判定：内置账户删除/
   禁用/改密拦、Guest 启用拦禁用放行、Guest 进管理
   员组拦、内置成员摘管理员组拦、内置组删除拦；
   普通账户清理与加固放行。旧 raw 词表 blanket 拦截
   与旧窄分支（误拦 Guest 禁用、绕过新表）移除。
4. required_services DisplayName 多词：别名组扩
   WinRM/W3SVC/DHCP/DNS/EventLog/Schedule/
   TrustedInstaller/CryptSvc/NTDS/KDC/ADWS/DFSR/
   W32Time/ProfSvc/GPSvc/IISAdmin/SMTP/RasMan 等；
   payload 多词 token 拼接逐前缀判定；声明侧
   DisplayName 被列表解析拆词后窗口重组比对，
   cfg_get_list 支持引号项。
5. dism 与 Disable-WindowsOptionalFeature 多
   feature 逐个判定，任一不在加固 allowlist 即拦，
   变更动词无命名目标也拦。
6. collector 自产 vm-test-report-*.zip 不算未知
   混放，重跑不升 exit 6（ps1/sh 同口径）。
7. 脱敏补 Cookie/Set-Cookie 整值、Authorization
   任意 scheme（含无 scheme）、XML 注释正文；
   residual 检查同表（ps1/sh 同步）。

## A P2

WinRM 状态未知/不存在不拉起不跑原生 winrm；
scenario 超 1 天降警告不计收集错误；打包成功后
再清敏感临时文件；SecureBoot False 明示已禁用；
媒体扫描未扫根点名；CIM 降级文案明示只 Stop-Job
不杀进程树；Defender 弱化参数扩 Controlled Folder
Access/Network Protection/PUA AuditMode、
MAPSReporting、SubmitSamplesConsent、
CloudBlockLevel、ASR Disabled/AuditMode；28-startup
环境变量采集点名预载形态与 System32/SysWOW64
指向变量；DC 内置 RID 补 517/522/525/526/527/553
（名称、勿删/勿禁用、基线外判定跳过，中央拦截
管理员组 RID 补 518/519/526/527）。

## B P1

1. 在线装包模拟前先 apt update（eng_apt_update_once
   共用：lists 1 小时新鲜跳过、sources 比 lists 新
   视为脏）；txn 闭包模拟与 m2 apt guard 同口径，
   purge/remove 不 update。
2. systemd enabled-runtime/linked-runtime/transient
   不算持久 enabled，masked-runtime 不算持久
   masked；keepalive/deny 补持久档，不再假收敛。
3. pam_time 否定字段（service/tty/user 均支持 !，
   只有否定项=除被否定外匹配，!ALL 永不匹配，
   user 支持 !@group）；并修复 time.conf 分号字段
   此前误按冒号切分导致规则从不生效。
4. pam_listfile 列表项 fnmatch 匹配，文件缺失认
   onerr=fail 与旧式 err=fail。
5. rootpw 路径查 root faillock tally（含
   even_deny_root），root 被锁则该路径不可用。
6. env --split-string 分离值/=值/-S/簇形态查
   payload；watch 参数拼串逐 token 查；script
   -c/--command 查命令串；预载/启动变量赋值
   （LD_PRELOAD/LD_AUDIT/LD_LIBRARY_PATH/DYLD_*、
   BASH_ENV/ENV/ZDOTDIR/PYTHONSTARTUP/PYTHONPATH、
   PERL5OPT/LIB、RUBYOPT/LIB、NODE_OPTIONS、
   GCONV_PATH/LOCPATH/GLIBC_TUNABLES，含
   systemd-run --setenv=）直接拦。
7. collector sh dry-run 前记录产物/scenario
   sha256 并绑定确认屏，dry-run 前后或确认后
   变化拒绝 fix；产物/scenario/manifest 为符号
   链接拒绝 fix。

## B P2

pam_succeed_if 冒号 OR 条件集、use_uid 等选项
忽略、shell/home 建模（shell 链接目标 basename
比对）；DM 证据合并（有权威 DM 只查该 DM，
masked 权威全否）；sudoers 指纹纳入
@include/#include/@includedir 目标；apt lists
新鲜口径统一（见 B P1-1）；fix skip-reason 缓冲
扩至 8192 保留 hold 跨步上报；collector 混放
未知 zip/tgz/env/exe/msi 升 6、manifest
source_commit 无 git 时明示以 sha 核对为准、
redact_copy 拒符号链接源/目标；打包 ignore
锚定 /tools/cosmocc/* 并补 *.partial/*.bak/
*.orig/*~/vm-test-report-*.zip//ccs-audit-out/，
pack purge suspicious 同步，build-input-hash
walk 锚定仓库根 fail-closed。

## 门禁

make gcc -B 0 警告；串行 selftest rc=0、PASS 行
32353、FAIL 0、SKIP 20（ar 组 89 pass）；
ASan+UBSan selftest-sanitizers rc=0；fuzz 四入口
各 500 轮 0 crash；win32 语法 165/165 gated PASS；
cp-manifest-gate PASS 36 FAIL 0；bash -n 通过、
ps1 BOM 保留。

## 残余

Mint/Debian 修复后未真机复测；Win11/Server 未
真机验证，ps1 未真机运行，Windows .com 不是
可运行 Windows 产物。deep40 结论为静态/自检
验证，不推断真机满分。
