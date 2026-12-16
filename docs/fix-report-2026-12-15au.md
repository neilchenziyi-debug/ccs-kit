# deep43 修复报告（2026-12-15）

基线 2055cc2（deep42）。双审查无 P0，A P1×4+P2×14、
B P1×4+P2×8 全部处置，同类全扫，新增回归组 au
（tests/selftest_fix20261215au_a.c）。
铁律不变：fix 绝不重启/关机、绝不切换 display manager；
scenario 声明覆盖 baked/profile 预声明、不取并集，空声明
不回落 baked；grub/bootloader 只查不改；分层、按配置
修复；打包排除锚定（保留 ccs-kit/tools）。
collector 版本升 deep43-2026-12-15（ps1/sh/README/
manifest 生成器四处同步，旧回归锁同步升版）。

## A P1

1. ps1/sh 脱敏 camel 复合名：受控 camel 头/后缀表
   （Session/Cookie/Key/Jwt/Signature/Bearer/
   Authorization/Refresh/Pin/Otp/Auth/Verification/Psk
   × Value/Code/Header/Material/Cookie/Key/Token/
   Secret/Id/String/Data/Text/Hash/Digest），
   sessionCookie/cookieValue/keyValue/keyMaterial/
   signatureValue/jwtValue/refreshValue/bearerValue/
   authorizationHeader/pinCode/otpCode/authCode/
   verificationCode/psk 全脱敏；snake_case 复合与
   camel 尾（mySession）同表；[a-z]Key/[a-z]Pass
   大小写敏感作用域，monkey/hockey/compass/keyboard/
   sessionName 不误伤。Test-SensitiveName/文本/XML/
   residual/secedit/URL query/sh 内嵌 Python 同步。
2. scenario 空声明三态：win_a_scenario_list 返回
   NULL=未声明、""=显式空（零基线）、非空=声明；
   特权组/ASR expected_block_rules/expected_holders/
   admins/authorized_users/required_roles 显式空
   不再回落默认；authorized fix 显式空降 MANUAL，
   绝不批量删全部本地账户（防锁死）。
3. 防火墙 New/Set 弱化：New 按默认 Action=Allow、
   RemoteAddress=Any 建模（裸 New 拦截，Block 或
   具体 Remote 放行）；Set 单边 Allow/Any/Profile
   Any fail-closed，双边显式收窄放行；CIDR 区间
   合并判全覆盖（成对 /1、任意并集、范围、::/0、
   ::/1+8000::/1 均判 Any）；值不明与 Allow/New
   组合 fail-closed；定向单规则禁用放行口径保留。
4. 中央表外命令组：单一命令名表三承载共用（直接
   argv/payload 窗口/变量 splatting 全局扫描），
   缩写/splatting 同判。dnscmd 变更动词、Dns/Dhcp
   Server 变更、SmbShare 广泛主体、Remove/Rename/
   Add-Computer、AD 密码策略弱化值/Set-ADGroup/
   FSMO、GPO 删除/链接禁用/注册表值 fail-closed、
   Enable-PSRemoting/WSMan/ExecutionPolicy 放开、
   certutil delstore/urlcache、Limit-EventLog
   弱化、msbuild/installutil/regasm/msiexec /i
   （/x 放行）弱化拦、收窄/查询放行。

## A P2

长行 Capture 改 Out-String -Width 262144 不再先折行
劈开凭据；PEM 私钥块与 YAML 块标量多行状态机
（ps1+sh 同步）。ProxyServer 无 scheme userinfo
脱敏；注册表二进制值只记长度+sha256 前缀；Policies
代理键优先采集。ReadMe 大小写/内容去重。
operator_user 按 UPN/DOMAIN\user 本地部分判定、
多值整单拒绝。RSAT 域成员非 DC 跳过 repadmin
明示；DnsAdmins 不存在与查询错误分开计。混放点名
扩 ps1/psm1/psd1/reg 等，manifest artifact 限
ccs-audit-*.com。Capture 杀树 CIM 5 秒超时、
partial 全后代树杀。硬编码 C 盘路径改环境/注册表
（ProfilesDirectory/SystemRoot/PUBLIC），补
authorized_keys2 与 ProgramData ssh 管理员键
存在性，Entra SID（S-1-12-1）hive，任务 COM
ClassId/Data 与 Principal LogonType/GroupId。
只读文案收窄，VSS/BITS 未运行跳过不拉起。关键
服务补 KDSSVC/ClusSvc/vmms/vmcompute（中央表+
角色表+AD 核心口径统一）。不存在组 not-found/
error 两态，MANUAL 引用本地化组名。DC/身份未知
secedit configure（SECURITYPOLICY/USER_RIGHTS/
user_rights 三处）降 MANUAL GPO。baseline 标记
well-known/服务 SID 勿摘（ps1 diff 标记+C fix
永不自动摘），DC diff 范围明示。reg/PS 写 Run
自启键拦截（delete/query 清理放行）。scenario
UTF-16BE 解码、引号逗号单 token（C csv_tokens
六处+schema+ps1 同口径）。HasError 只认收集器
自身行首 COLLECT-ERROR，引用内容不误升 exit 6。
ACL 文案按实际授权面（运行账户/操作员 SID）。
README 历史节标注过时版本行，新增 deep43 节。

## B P1

1. svc_verb_destructive 补 reload-or-try-restart/
   force-stop/full-restart 与差集 preset/preset-all/
   clean/set-property/edit/link/revert/bind/
   mount-image/reenable（critical unit 拒），
   ccs_svc_verbs 同步，三承载回归。
2. invoke-rc.d/service 选项形态：共用
   svc_unit_index 跳过前导 flag 再取 unit/action，
   payload/direct/rollback 三承载共用。
3. collector run_timed PGID：setsid 使子进程为真
   组长并记录 PGID，超时 TERM/KILL 整组、残留
   检查同组；无 setsid 只杀记录 PID 不误杀
   collector 组。忽略 TERM 的孙进程实测无残留。
4. collector TOCTOU：启动基线记录 artifact/
   scenario sha，每次执行产物前复核（run_capture
   两入口+fix 确认后），不一致拒绝执行 exit 6。

## B P2

PAM session/password 栈求值：登录路径（tty/DM/
autologin，含 gdm 别名）auth+account+session
合取，过期口令须 password 栈可改密才计可用，
sudo 不查 session 但过期口令查 password 栈。
home_usable 祖先目录有效 x、noexec/nosuid mount
（/proc/mounts 最长前缀）、补充组 group 位。
apt hosts 64 上限溢出 fail-closed（新鲜度不证
明），deb822 URIs 续行收集，指纹 128 上限外
条目计数+名字入哈希、mode/size/mtime 入指纹。
apt 守卫 -t/-o/-c/-a 及长形选项值透传跳过
（值不作 verb/包名/simulate），两承载同口径。
collector 递归脱敏改进程替换，计数不丢。
ignore/manifest/build-input 三表统一：
id_ecdsa/id_dsa/p12/pfx/kdbx/.netrc/credentials*
进 .gitignore+.dockerignore，_looks_embedded 补
密钥/报告/log，create_system 非 3 时 mode 位
symlink 同样校验，build-input 全收+显式锚定
排除（tools/cosmocc 本体、*.o 等，勿误删
ccs-kit/tools）。critical 补 udevd 两 socket+
NetworkManager/systemd-networkd/wpa_supplicant/
systemd-resolved（中央表+kill 表+allowlist+
unit_is_critical）。manifest 单 fd 算 sha+读
条目。Makefile smoke/log 带 label
（.show-config-cp-artifact.*、
.selftest-final-<label>.log、runtime log）。

## 门禁

（数字见交付汇报与 CURRENT_STATUS；包数值不进本报告。）

## 残余

Mint/Debian 修复后未真机复测；Win11/Server/ps1 未
真机验证，Windows .com 不是可运行 Windows 产物；
ps1 全部改动为静态核对（无 pwsh 环境）；PAM
session/password 口径对 unknown required 模块
保守否决，合法未知模块场景可能 MANUAL 增加；
home noexec/nosuid 口径对合法只读 home 保守计
不可用（防锁死优先）。不承诺真机满分。
