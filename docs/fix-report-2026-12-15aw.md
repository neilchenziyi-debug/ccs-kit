# deep45 修复报告（2026-12-15）

基线 406d3e3（deep44）。双全新审查 A（无 P0，P1×10+P2×8，
Windows/ps1/中央防线）与 B（P0×3+P1×9+P2×16，Linux
防锁死/apt/事务/collector sh/打包）全部逐条处置，同类
全扫，新增回归组 aw（tests/selftest_fix20261215aw_a.c）。
铁律不变：fix 绝不重启/关机、绝不切换 display manager；
scenario 声明覆盖 baked/profile 预声明、不取并集，空声明
不回落 baked；grub/bootloader 只查不改；分层、按配置
修复；打包排除锚定（保留 ccs-kit/tools）。
collector 版本升 deep45-2026-12-15（ps1/sh/README 同步，
树内 collector/ 与外部副本逐字节一致）。示例口令 `<pwd>`。

## P0（B）

1. shell 变量拼接/动态执行绕过：常量传播（a=reb;b=oot;
   $a$b、${a}boot 展开重扫，深度守卫）、eval、管道入
   shell/解释器、进程替换、base64/xxd/uudecode/openssl
   解码载体、printf \x、$() 内解码、exec $变量、变量
   命令位、mutate 动词位变量、chr()/fromCharCode/[char]
   拼字解码后扫描、相邻片段拼接（-join/system/exec/
   eval/-f 上下文门控）全部 fail-closed。任意混淆静态
   判定不完备为既有口径：能 fail-closed 已 fail-closed，
   残余见文末。
2. dpkg-reconfigure/update-rc.d/chkconfig/rc-update/
   invoke-rc.d + DM/boot 包中央拦截（直接 argv 与
   payload 两面）；tzdata 等普通包放行。
3. apt hook 守卫重写：键大小写不敏感、allowlist 首
   token basename 锚定、逐 shell 段全段命中允许集、
   含管道/命令替换/重定向即拒、单引号命令串提取。
   apt.conf 危险面扩 Dir::Bin/Dir::Etc 重定向、
   DPkg::Options force、APT::Sandbox::User 非标准、
   带凭据代理；dpkg.cfg(.d) force/root 重定向纳入；
   update/clean/download 类 apt 步与装包入口
   （exec_pkg_install）同挂 danger 门。

## A P1（Windows 中央 + ps1 脱敏）

- A-1/A-2 ps1/sh 脱敏名表统一同表：裸 pass/
  verification/ticket/salt/assertion/private、
  accessCode/loginCode/inviteCode/pairingCode/
  deviceCode/userCode/krbTicket/connString/connStr/
  dbConnection/twoFactorCode、中文密码/口令/密钥/
  令牌；DBPASS 与 Pat 对齐；monkey/hockey/
  sessionName/keyboard/passport 不误伤。形态补
  net user /add 前置与 /add 后置、dsadd/dsmod -pwd、
  ConvertTo-SecureString -String: 粘连、未引号值
  逗号/分号尾段脱到行尾、裸 JWT/40hex/sk-/ghp_/
  github_pat_/xox/AKIA/AGE-SECRET-KEY、argon2/
  scrypt 哈希。真机 zip 回传后须按新表复扫（残余）。
- A-3 broad 主体入特权组（net group/Add-LocalGroup
  Member/Add-ADGroupMember/Add-ADPrincipalGroup
  Membership/dsmod -addmbr/Set-ADGroup/ADSI），
  特权组表含 operator/远程访问组与 SID RID。
- A-4 netsh advfirewall allow 入站无 remoteip/全覆盖
  拦、危险组 enable 拦、wlan/portproxy/interface/
  ras/routing/nap/branchcache/http/winhttp 写面拦；
  show/winhttp reset proxy/logging 合法面放行。
  Enable-NetFirewallRule 危险组、数组末值循环界修复。
- A-5 curl/wget 下载、WebClient Download*/Upload*、
  IO.File 写系统路径、Content/Item 家族系统路径与
  Run 键、别名归一（sp/si/ni/ri 等）与别名种植拦。
- A-6 wmic useraccount/group/share、Win32_* CIM、
  ADSI、赋值后缀命令候选、片段拼接扫描。
- A-7 注册表弱化表（LSA/WDigest/UAC/Defender/SMB/
  RDP/Winlogon/LLMNR/NTLM/VBS/TrustedHosts 等约 60
  条，值局部性关联防交叉误配，值不明 fail-closed，
  删保护值拦）；Set/New/Remove-ItemProperty、Set-Item
  同表。
- A-8 Remove-SmbShare 系统共享/通配/无选择器拦，
  net share 同口径，命名普通共享放行。
- A-9 五份 q_ps 前导 ErrorActionPreference='Stop'
  （与 checks_server 同口径；eng_shell 为 scan/custom
  路径脚本多自带 SilentlyContinue，维持既有口径）。
- A-10 账户创建 scenario 联动（声明 authorized_users
  后未列名 fail-closed，未声明放行既有口径）、任意
  内置账户启用拦、PasswordNeverExpires 内置拦、
  schtasks 持久化触发/SYSTEM/不可建模载荷拦（普通
  once 任务放行既有回归口径）。

## A P2

- B-1 关键服务入表 SENS/WdNisSvc/IKEEXT/PolicyAgent/
  NetProfSvc，aw 组配对唯一性自检。WinRM/sshd/BITS/
  wuauserv/Spooler 靠 scenario required 声明保护，
  未声明不保护（CURRENT_STATUS 明示）。
- B-2 ps1 Read-ScenarioText UTF-32LE BOM 先于
  UTF-16LE 判定。
- B-3 operator UPN 域核对；explorer 多所有者全授权。
- B-4 WinRM/BITS/VSS/SNMP 未知≠不存在计
  COLLECT-ERROR 升退出码 6。
- B-5 summary 错误计数口径、平铺重打包修正行入包、
  Add-Content 失败计错、LanguageMode 死代码移除、
  partial 合并 Contains 替代通配。
- B-6 Capture 回落直跑入口/出口 Reset-RedactState。
- B-7 DC 守卫未知 fail-closed、is_dc 不缓存未知、
  RID 512 锚定 S-1-5-21、MANUAL 返回码统一 2。
- B-8 positive_keys 补 expected_* 九键与
  required_groups/required_group_members/
  operator_user/allow_guest。

## B P1（Linux）

- P1-1 sudoers Defaults runas_default 非 root 撤销
  隐式 runas 授权（显式 (root) 不受影响，Defaults
  在授权行后同样生效）。
- P1-2/P1-3 apt danger 扩表与下沉（见 P0-3）。
- P1-4 承载表扩 schedtool/runcon/aa-exec/firejail/
  bwrap/proot/entr/ts/start-stop-daemon 等，解释器
  扩 csh/ash/tclsh/expect/guile/racket/sbcl/octave/
  Rscript/julia/groovy/qjs/bun/deno/luajit，node
  -pe 簇、php --run，script/sed/vim/emacs/make/
  cmake/ansible/socat/nc/ssh 载荷扫描。
- P1-5 回滚 keepalive：unit 全后缀+模板实例+别名
  归一，inverse 动词表对齐，stop/remove/restart-
  service 与 kill 按名查 keepalive，mask symlink/
  drop-in 识别。回滚顺序与 inverse deadline 残余明示。
- P1-6 快照操作数不静默截断（缓冲 512，超限
  fail-closed），perl/ruby inplace 簇，yq/xmlstarlet/
  crudini/patch/ed 文件登记，tar/rsync/unzip/7z/git
  标不可回滚。
- P1-7 PAM 行字段截断标记，栈求值按未知模块
  fail-closed；faillock dir/admin_group 截断破豁免；
  sudoers Defaults 作用域截断标可疑。
- P1-8 pam_succeed_if token 上限 512 超限 -2、user
  in/notin 冒号列表、gid 判定。
- P1-9 apt 删除集硬保护表补内核族/initramfs-tools/
  dracut/wpasupplicant/systemd-resolved/libpam0g/
  base-files/base-passwd/e2fsprogs/mount/netplan.io/
  ifupdown/tzdata/locales/console-setup/grub/shim；
  中央 is_boot_pkg 同步内核族。

## B P2

- P2-1 NOPASSWD/noauth 不被 rootpw 否决（无口令
  提示即无 rootpw 面）。
- P2-2 Defaults verifypw=never、exempt_group 免密
  建模；passwd_tries/requiretty 非免密不建模。
- P2-3 pam_session token 化（注释/值内子串不计、
  pam_session=false 计、:user 作用域核对）。
- P2-4 pam_listfile apply= 未建模 fail-closed、
  pam_wheel root_only、pam_time tty * 通配、
  pam_limits hard maxlogins=0；pam_access netgroup/
  主机通配/IP origin 残余明示。
- P2-5 faillock auth_files 补 sshd/sudo-i/su-l/
  runuser/polkit-1/gdm-password，conf 行尾注释容忍。
- P2-6 usable_admin 未建模面（SSH 密钥+锁定口令、
  polkit、ACL、nsswitch drop-in、未知哈希 id）多为
  低估方向，残余明示不硬改。
- P2-7 apt deadline 累积越界为有意取舍（软下限保
  装包完成），文档明示。
- P2-8 required 服务回调 finally 复核（apt 装包后
  再验，DM validate-only）；svc_keepalive socket
  模型计数。
- P2-9 kill 关键进程名、认证文件破坏面中央拦截；
  systemctl restart/stop ssh 靠 scenario/keepalive
  口径，protected_path 分工维持。
- P2-10/P2-11/P2-12 collector：脱敏表补齐（见
  A-1/A-2）、混放扫描 dotfile+子目录、确认屏剥
  bidi/零宽、dry-run grep 无匹配提示、产物/scenario
  私有副本执行、manifest 未核 scan 非 root、打包前
  全文本脱敏+白名单外删除。
- P2-13 build-input-hash full 根补 collector/docs/
  README，空目录入哈希，__pycache__ 全层级排除。
- P2-14 manifest embedded 未知条目扩
  json/txt/md/crt/der/htpasswd/authorized_keys/
  secrets，zip setuid/setgid/sticky 拒绝；
  collector_version 单一来源与 production 探针派生
  维持，manifest 无签名信任边界明示。
- P2-15 checks.h required 并集注释与铁律口径对齐
  （保护面并集 vs 基线覆盖）。
- P2-16 .gitignore 全层级 tar.gz/zip 与
  jks/keystore/p8/ovpn/sqlite/.aws/.gnupg，语料
  否定式只豁免语料扩展名。

## 误报/有意偏差

- schtasks /create 普通 once 任务放行（既有回归
  守护）；Register-ScheduledTask 仍全拦 action。
- 账户创建未声明 scenario 时放行（既有回归守护），
  声明后 fail-closed。
- taskset 无命令操作数放行正确。
- 32hex/40hex 裸哈希脱敏可能误脱 md5/git sha，
  安全方向接受。

## 残余

- 动态执行/混淆静态判定不完备：任意编码/拼接/
  间接调用仍可能绕过，能 fail-closed 已 fail-closed。
- 真机 zip 回传后须按 deep45 新脱敏表复扫旧包；
  ps1 本机无 pwsh，形态以正则原文核对，未真机运行。
- Win11/Server 未真机验证；Mint/Debian 修复后未
  再真机复测；Windows 无可运行产物（路线待用户决定）。
- 回滚顺序 inverse→快照→服务状态一致性与 inverse
  deadline 封顶未做；pam_access netgroup/IP origin、
  usable_admin 未建模面（P2-6）明示。
- apt hook 跨行拆键未建模（apt.conf 键跨行非法）；
  注释内引号串保守误报方向。
- manifest 无签名，信任边界为同批 dist 文件一致性。

## 门禁

gcc -B 0 警告；串行 selftest（umask 022）rc=0、PASS 行
40181、FAIL 0、SKIP 19，aw 组 5797 pass（续跑补 P0-3
小写键/子串放行两条回归后由 ASan 与 artifact 复跑覆盖）；
ASan+UBSan rc=0 FAIL 0 SKIP 21；fuzz 四入口各 500 轮
0 crash；win32 语法 gated 170/170；cp-manifest-gate
PASS 66 FAIL 0；P0 探针（变量拼接/eval/解码管道/
dpkg-reconfigure/update-rc.d）全拦、合法面放行；
bash -n 通过、ps1 BOM 保留、collector 三文件与外部副本
逐字节一致；四 artifact 重建 manifest 一致 clean。
包数值见交付汇报，不入正文防 manifest 循环。续跑注：
.gitignore 语料否定式不再重纳凭据/scenario/tar/zip。
