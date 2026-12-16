# deep41 修复报告（2026-12-15）

基线 a67570d（deep40）。双全新审查无 P0；A（Windows/ps1）
P1×5+P2×7、B（Linux/collector/打包）P1×5+P2×12 全部
处置，同类全扫，新增回归组 as
（tests/selftest_fix20261215as_a.c）。
铁律不变：fix 绝不重启/关机、绝不切换 display manager；
scenario 声明覆盖 baked/profile 预声明、不取并集，空声明
不回落 baked；grub/bootloader 只查不改；分层、按配置
修复；打包排除锚定。

## A P1

1. 管道全量目标：无过滤/宽过滤 Get-*（Local/AD User、
   Group、GroupMember、NetFirewallRule、Service、
   ScheduledTask、Appx、Process、Feature、ADComputer/
   ADObject）与变更 cmdlet 共现即 fail-closed，不只认
   管道符（`$u=Get-LocalUser; Remove-LocalUser $u` 同拦，
   变量身份不算显式过滤）。显式非内置身份（位置/
   -Name/-Identity/-DisplayName/-TaskName/-Group/
   -Member/-PackageName、Where-Object -eq）放行；
   排除式 Where（-ne/-notlike 等）、-Filter *、
   -All/-AllUsers 算宽过滤；内置/关键/required 身份
   仍拦（required Restart 放行、停/禁拦）；Guest
   禁用管道放行。旧 blanket stop-service/process
   管道拦截移除，`Get-Service Spooler|Stop-Service`
   放行。
2. 变量/splatting：账户/组、Defender、防火墙、SMB、
   Install-WindowsFeature 变更 cmdlet 在场时全 payload
   顺序无关重扫 win_native 同表（赋值在前、splatting
   键值拆散、赋值后缀 `Name=Administrator` 均覆盖；
   Guest 禁用放行不变）。feature 变量单独候选判定：
   赋值后缀与 -FeatureName 非变量值（含列表后续裸
   token）为候选，disable 任一非 allowlist 拦、enable
   任一危险拦、无候选 fail-closed。
3. 反向弱化表：Set/New-NetFirewallRule 入表（-All/
   通配选择器 + Enabled False 拦、Action Allow +
   RemoteAddress Any/通配/Internet 拦；定向单规则
   禁用与收窄放行）；Set-SmbServer/ClientConfiguration、
   Set-SmbShare（EnableSMB1Protocol true、SMB2/签名/
   加密关、InsecureGuestLogons 开拦，值不明
   fail-closed，加固方向放行）；Enable-Windows
   OptionalFeature 与 dism /enable-feature、/add-
   package/capability/driver 启用危险表（SMB1、
   Telnet、TFTP、SNMP、PowerShell v2 等）拦、无命名
   fail-closed；Install/Add-WindowsFeature 危险角色
   拦、DNS/DHCP 等场景角色放行。
4. ps1/sh 脱敏同表：Authorization/Proxy-Authorization
   整值脱敏（Digest response= 不残留）；plink/pscp/
   psftp `-pw` 与通用 `-pw[:=]/空格`；斜杠敏感名补
   `[:=]`（wmic /password:secret）；auth/pin/otp/mfa/
   totp 短名赋值与双/单引号 JSON；residual 同表对齐
   （脱敏标记占位防下一词误触发 residual）。
5. PS 参数前缀缩写：关键参数最小无歧义前缀表
   （-En、-Excl、-Feat、Defender/账户/防火墙/SMB/
   feature 全表），splatting 裸键 `Name=`/`Name:` 同判，
   `-Name:value`/`-Name=value` 取值同判；Password
   前缀不误判 PasswordNeverExpires。

## A P2

直接 argv 与 payload 统一走 win_native（Guest SID 501
禁用两承载均放行、Administrator SID 500 拦，
remove-groupmember 早退合并）。ps1 脱敏后拼接点统一
过 Safe-ErrMsg（Capture job 内部异常经逐行脱敏落盘；
helpers 注入前两处早期目录/ACL 异常为残余）。
DC RID 按 500/501/502/517/522/525/526/527/553 映射
命名，不再全标 krbtgt。checks_server CIS_MULTI/SZ
wrong-type 明示实际/期望类型、无控制字符进 detail，
present=2 不达标。角色必需服务 FAIL detail 补现
StartType/Status + 目标命令；F_FAIL 脚本筛补过宽
授权、防火墙 profile、场景禁止软件、SNMP 社区串
现值/目标。collector README 按 registry 实数：
Win11 60 项、Server 76 项（含 Server 专属 19）、
ps1 Capture 53 项（18 项 300s 长项名单核对一致）。
Get-HotFix 空/失败、Get-WindowsOptionalFeature 空/
失败/模块缺失降 INFO 并明示静态口径、真机待确认
（整项超时仍计错），不声称已真机验证。

## B P1

1. systemd 状态精确词表共用映射（eng_systemd_
   unitfile_state/active_state）：enabled-runtime/
   masked-runtime/linked-runtime/transient 不算持久
   启用/屏蔽，checks_m2 prefetch 与 posix classify
   共用，全扫 UnitFileState/is-enabled/ActiveState。
2. autologin 查 default.target：/etc、/run、/lib、
   /usr/lib 首个存在者为准，graphical.target（链接
   或 Wants/Requires graphical/display-manager）才
   计 DM 证据；multi-user/rescue/自定义/缺失/不可
   解析 fail-closed。旧 autologin 夹具补 graphical
   default.target。
3. collector sh 全部 snap_capture/run_capture 产物
   与 collect_ccs_out 的 *.txt/*.log 入包前 redact
   同表（apt 源/crontab/ps auxww 不再明文入包），
   失败替换为错误说明、计错升 6、不拷原文；
   listing、fix typescript、run.log/00-summary、
   partial 包同样脱敏。
4. 符号链接产物不执行任何产物命令（version/
   show-config/scan/forensics/dry-run/fix 全拒，
   只收快照，exit 6，fix 拒绝明示）；scenario 符号
   链接不传给产物；manifest 符号链接含回落目录
   拒绝读取/入包；chmod +x 不作用于链接目标。
5. eng_apt_update_once 失败记账本轮一次 + reason
   （含 deadline 不足），checks_m2 自带 update 三路
   统一走 once，失败以现有 lists 模拟并明示
   partial；apt-get update 调用点全扫（txn 在线
   模拟前 once、离线临时源定向保留、updates 项
   本体保留）。eng_pkg_install 超时强杀/dpkg 中断
   不逐包重试，摘要明示先 dpkg --configure -a。

## B P2

apt lists 新鲜合并为 eng_apt_lists_fresh：按源 host
要求对应 lists 1 小时内新鲜，sources/preferences/
apt.conf 及三 .d 目录任一新于 lists 即 dirty，未来
mtime 不算新鲜。pam_succeed_if shell/home 字符串
精确比较（删 symlink basename 等价），三元组 token
步进 3。LightDM 文件清单与 checks_mint 共用
（ccs_lightdm_conf_files 全清单），GDM daemon/
custom 逐键合并、custom 无键不吞 daemon。
apt_conf_bool_bad 逐语句全扫描，补 AllowWeak
Repositories/Check-Valid-Until/AllowReleaseInfo
Change；collect_dir_files truncated 全调用方
fail-closed（kernel scan/fix、logrotate、apt 配置
拦截、mint sources/preferences）。collector 混放
大小写不敏感、扩展名扩表、含产物/scenario 回落
目录；collect_ccs_out 目录符号链接拒绝；确认屏
全列 [dry-run] 计划行与 RUN/RUN_REQ 行。
.dockerignore //tools 改锚定 /tools/cosmocc/*，
gate 断言两 ignore 文件。manifest/pack suspicious
同表：任意层级 .conf、任意 profiles 组件、扩展名
扩表（yaml/toml/ini/ps1/sh/bat/cmd/dll/so/deb/rpm/
7z/rar/iso/img/key/pem/partial/bak/orig/tilde），
zip 条目控制字符 fail-closed，EMBEDDED_RE 白名单
不放宽；gate 负例扩。build-input-hash 排除
tools/cosmocc 本体（仅 explicit VERSION/manifest）、
补 .yaml/.toml、hash 含文件 mode。visudo 指纹改
递归内容哈希（@include/@includedir 嵌套展开逐
文件、环路保护、ino/mtime/ctime 纳秒/size/mode/
内容）。checks_m2 旧 scenario∪EV 注释改与实现
一致（scenario 覆盖不并集）。

## 门禁

（数字见交付汇报与 CURRENT_STATUS；包数值不进本报告。）

## 残余

Mint/Debian 修复后未真机复测；Win11/Server/ps1 未
真机验证，Windows .com 不是可运行 Windows 产物；
Get-HotFix/Get-WindowsOptionalFeature INFO 降级为
静态口径待真机确认；ps1 helpers 注入前两处早期
异常未过 Safe-ErrMsg；pack zipinfo 行式输出对换行
条目名有局限（tab/其他控制字符已拒，manifest 侧
全控制字符拒）。不承诺真机满分。
