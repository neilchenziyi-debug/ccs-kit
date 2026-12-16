# deep39 修复报告（2026-12-15 aq）

基线 cfc2045（deep38）。双全新审查无 P0，A（Win/ps1）
P1×8 + P2、B（Linux）P1×8 + P2 全部处置 + 同类全扫。
铁律不变：fix 绝不重启/关机/切 DM，scenario 声明覆盖
baked/profile 预声明不取并集、空声明不回落，grub 只查
不改，分层按配置修复。collector 版本升
deep39-2026-12-15（ps1/sh/README/manifest 同步）。

## A-P1-1 PowerShell host 建模

- powershell 裸位置参按 -Command、pwsh 裸文件按 -File
  建模；已知带值 host 参数（ExecutionPolicy/WindowStyle/
  WorkingDirectory/Version 等，含唯一前缀缩写）跳过值，
  不误作命令/文件；同类多匹配取同类、混合歧义按 flag
  处理不吞命令。
- `-Command -` / `-File -` / 裸 `-` 无 stdin 来源
  fail-closed（生产 q_ps 走 EncodedCommand，stdin 形态
  不可排队，明示）。

## A-P1-2 net1/winrs/账户/组/dsrm/dsmod/psexec

- net1 与 net 同判定（stop/user/localgroup/group）。
- winrs 承载递归查 payload，无命令拦。
- net user：内置账户（Administrator/krbtgt/
  DefaultAccount/WDAGUtilityAccount/SYSTEM，含域前缀/
  UPN/SID RID 500/502）/delete、/add、口令重置、
  /active:no 拦；Guest /active:no 放行、/active:yes
  拦；普通账户清理放行。
- net group 与 net localgroup 同判定：删管理员组内置
  成员、删内置组本身、Guest 加管理员组拦；普通成员
  摘组放行。
- dsrm 全拦（AD 对象删除）；dsmod 内置目标禁用/改密/
  摘管理员组成员、启用 Guest 拦，普通账户放行。
- psexec/paexec/remcom/winexe 口径：跳主机与已知选项
  递归查承载程序+参数，无承载程序或裸 shell 拦，
  合法承载命令放行。conhost/wt 同承载递归（wt
  new-tab/split-pane），无承载命令拦。

## A-P1-3/A-P1-4/A-P1-5 脱敏（ps1 + sh 同表）

- XML 补：敏感元素 value 属性、name/key 属性敏感的
  元素文本、name/value 兄弟元素（双序）、add key/value
  对（双序）；残留校验同扩，任一未识别形态 fail-closed
  抛错拒绝入包。
- 纯文本补：curl -u 粘连、password is:、net use 选项
  交错后口令、schtasks /rp:、gpresult /p（含 /p:）、
  session_id/passcode/*_key/signingKey、
  ConvertTo-SecureString 位置参/-String、Authorization
  Token、URL session=/code= 等查询串、裸敏感名空格值
  （诊断词作值不误脱）。sh redact_copy 同表核对补齐。
- scenario/ReadMe/manifest 副本脱敏后残留校验
  （ps1 Test-RedactResidual / sh residual_bad），残留
  拒绝入包计错，不落原文/半脱敏副本。
- gpresult residual 剥 SubcategoryName/CategoryName
  元素/属性与审计短语（Credential Validation 等），
  不因审计策略名整份拒绝。
- 脱敏正则 MatchTimeout 2 秒（Rx-Replace，超时抛错
  fail-closed）；超长敏感行整行脱敏不入包。

## A-P1-6 DC 本地面 / A-P1-7 ProgramData

- IsDC 跳过本地账户/Administrators/expected_* 本地组
  基线段与 02/03/04 本地枚举，明示域口径见 DC 对照与
  05/06/07；内置 krbtgt RID 502 明示勿删/勿禁用、
  不作基线外（本地与 AD 两面）。
- ProgramData 系统子目录（Microsoft/Package Cache/
  USOPrivate/USOShared/Windows Defender/Windows/
  System/Intel/Dell/HP/Lenovo）访问拒绝记 INFO 不升
  exit 6；Users 他人 profile 与未知 ProgramData 应用
  目录拒绝维持 ERROR。白名单为已知系统目录，未知目录
  不放行（防场景目录被吞）。

## A-P1-8 Defender

- Set/Add-MpPreference -Disable* 弱化参数拦（显式
  $false/false/0 放行）；Add/Set 排除项
  （-Exclusion*）拦，Remove-MpPreference 删排除项
  放行（强化方向）；受控文件夹/网络保护/PUA 置
  Disabled 拦。
- MpCmdRun -RemoveDefinitions/-DisableService 拦；
  合法扫描/签名更新放行。

## A-P2 Win/collector

- netsh exec/-f 查引用文件内容，不可读 fail-closed；
  wscript/cscript/mshta 脚本不可读/不存在/URL
  fail-closed，javascript:/vbscript: payload 查。
- 破坏性原生命令逐项口径：auditpol clear/remove/
  restore 拦（get/set/backup 放行）；reg save/export
  SAM/SECURITY 拦；esentutl SAM/SECURITY/ntds.dit
  拦；Remove-NetIPAddress/Route/Adapter 拦；
  Disable/Remove-NetFirewallRule -All/* 拦（定向规则
  清理放行）；dism disable-feature/remove-package/
  capability/driver 与 Disable-WindowsOptionalFeature
  拦（SMB1/Telnet/TFTP/Fax/XPS/PowerShell v2 等加固
  feature allowlist 放行）；pnputil 删驱动/设备、
  devcon remove/disable/restart 拦；takeown/icacls
  系统路径拦（icacls 查询放行）；rd/rmdir/del/erase
  /s 系统路径拦（非系统放行）。
- 关键服务保护口径：WinRM/sshd 等按 scenario
  required_services 可信声明保护（stop/disable/mask/
  kill 拦，restart/reload/start/enable 放行）；未声明
  合法禁用放行，baked 预声明不驱动保护，空声明不
  回落。别名组 WinRM/sshd/OpenSSH/ssh 等归一。
- shutdown /a、/?、/h 放行（同段含 /s/r/l/p/g/o 仍
  拦）；shutdown -h（Linux halt）仍拦。
- manifest 未知条目扩 zip/tgz/inf/xml/env/exe/msi，
  大小写不敏感 + 反斜杠归一（purge/manifest/collector
  同目录三面）；ps1 manifest 重复关键键预扫先解 JSON
  unicode 转义（artif\u0061ct 不藏键）；副本同名改名
  不覆盖；artifact dist\<leaf> 反斜杠/大小写归一。
- Capture 快 job 已完成/失败/停止不再追 jobPid、不记
  miss；RSAT 在场但工作组且无 DNS/DHCP 服务跳过
  服务器查询，DHCP 域授权面工作组跳过；本地化
  not-found 补未找到/不存在，优先 FullyQualifiedErrorId
  （Test-NotFoundError）。
- 浏览器 ProgId 归一：ChromeHTML->chrome、
  MSEdgeHTM->edge、FirefoxURL->firefox、Opera->opera、
  BraveHTML->brave；ps1 30-browser-default 输出归一
  结果，README 明示 expected_default_browser 写归一名。
- WinRM 服务已停止时收集器不拉起，跳过 winrm 原生
  查询（策略键仍采集），INFO 明示。

## B-P1-1/B-P1-2 masked DM / PAM / autologin

- masked DM（display-manager.service -> /dev/null）
  不得当名为 null 的 DM；pam_dm_name 只认已知 DM 名
  或实际存在的 PAM service 文件；gdm/gdm3 别名缺失
  不借 other（只评实际存在的别名栈，两别名皆缺才走
  other 回落）。
- autologin：masked display-manager/DM unit/graphical
  wants 否决其它证据；ExecStart 只认 [Service] 段
  ExecStart=、末值胜、空值重置、剥命令前缀；
  wants/default-display-manager 证据查 masked 与
  二进制存在（真实根；沙箱夹具宽容明示）。
- 多 DM 口径：display-manager 链接权威，否则
  default-display-manager 权威；陈旧其它 DM 的
  wants/ddm 证据不计。

## B-P1-3 sudoers

- include 行尾注释截断、单/双引号路径去引号；空路径/
  未闭引号/多余 token/通配符/@include 目标缺失或
  不可读解析失败 fail-closed（syntax_bad）；includedir
  缺失目录维持宽容（sudo 本身忽略，明示）。
- Defaults/授权/别名行注释 token 不求值（注释内
  rootpw/ALL/!ALL 不生效）；#uid/%#gid/转义 \#/
  引号内 # 不误截。
- visudo 缓存指纹失效：sudoers/drop-in inode/mtime/
  size 或审计根变化即重查，不再进程内永久缓存。

## B-P1-4/B-P1-5/B-P1-6 payload/wrapper/预载

- 包管理器短形式按管理器区分：dpkg -i/-r/-P（含粘连
  操作数）、pacman -S/-R/-U/-D 簇、apt -f（dpkg -f
  字段查询不误判）、zypper in/rm/up/dup/patch、apk
  add/del、dnf/yum verb 对齐、emerge -C；argv 粘连与
  --configure=<pkg> 等长选项 = 值形态；--print 同段
  simulate 抑制、跨段不抑制。
- svc_verbs 抽共用表（payload 结构 + 直接 systemctl
  同表），补 add-wants/add-requires/reenable。
- wrapper 长选项无值 flag 不得吞命令：lv_* 逐表核对
  （sudo/su/xargs/parallel/systemd-nspawn/setpriv/
  systemd-run/strace/ltrace/valgrind/numactl/unshare/
  nsenter/chpst 等），可选值选项移除、带值选项补齐，
  短选项同理。
- 解释器预载查文件/payload：node --require/--import/
  --loader/-r、ruby -r、bash --rcfile/--init-file、
  perl -M/-m、lua -l、php auto_prepend/append_file 与
  -c 配置、awk -v/--assign 值、python -m 模块。
  不存在预载文件放行（执行必失败；wscript 类显式
  fail-closed 除外）；python -m 只解 cwd 相对候选，
  完整 sys.path 解析为残余。

## B-P1-7/B-P1-8 deadline / keepalive

- eng_pkg_install 在线 update/install 超时按整轮
  deadline 剩余封顶（update 30 秒下限、install 900 秒
  软下限），入口与逐包重试复查剩余 <300 秒停并计
  失败；wrapper apt 形态（sudo apt-get）先 skip
  wrappers 再判 deadline；dpkg 查询形态不误判变更。
- deadline 拒启 ONFAIL_CONTINUE 步计 partial
  （txn partial_fail，commit 返回 5）。
- keepalive/reqsvc/svc-keepalive：UNMASK/ENABLE 后
  失效服务状态缓存复查 enabled state，active 但仍
  masked/disabled/未知计 partial（static/enabled
  达标，socket 模型本体须 enabled+active）；DM 只
  validate 不启用/不切换不变。
- 回滚不撤销 keepalive 成果：逆操作步与快照还原跳过
  已执行 keepalive/finally/independent SVC 单元及
  scenario-required 服务的停/禁/mask 与 wants/requires
  链接。

## B-P2 打包/manifest

- ignore 补 zip/tgz/env 全层级，dist 保持根锚定
  /dist/（不误伤 ccs-kit/tools，tools 全量入包核对）。
- purge/manifest 未知条目大小写不敏感 + 反斜杠归一
  白名单判定（SCENARIO.TXT、sub\scenario.txt、
  bundle.ZIP、x.INF、x.XML、PROFILES/X.CONF 均拒/
  清）；zip -d 反斜杠条目名转义匹配。
- full_build_input/source_tree 改 Python 哈希助手
  （tools/build-input-hash.py）：符号链接/非规文件/
  不可读 fail-closed，管道失败不吞，纳入 tool/*.sh，
  路径+内容确定性哈希。
- manifest 字段校验：source_dirty 枚举、source_tree
  哈希、source_commit 格式/nogit、built_at 格式、
  ci_run_id、cosmocc/schema 版本、production/
  selftest_included 0/1；gate 夹具溯源字段改合法值，
  host/compiler/summary 仍测 JSON 转义。

## 回归与门禁

- 新增 aq 组 tests/selftest_fix20261215aq_a.c：
  246 pass / 0 fail（host 建模、账户/组、Defender/
  破坏性命令、承载、required 服务、包短形式、wrapper、
  预载、masked DM/autologin、sudoers、deadline、
  purge、collector/打包 source-lock）。
- make gcc -B 0 警告；串行 selftest 全输出 rc=0、
  PASS 行 32214、FAIL 0、SKIP 20、SKIP-GROUP 0。
- ASan+UBSan（selftest-sanitizers）rc=0、FAIL 0。
- fuzz 四入口各 500 轮 0 crash；win32 语法
  164/164 gated PASS（桩头语法，非 MinGW/真机）。
- cp-manifest-gate PASS 36 FAIL 0；bash -n 通过；
  ps1 BOM 保留；collector 三文件与外部副本逐字节
  一致；sh redact_copy 夹具（curl 粘连/password is:/
  net use 交错/schtasks/gpresult/session_id/*_key/
  ConvertTo-SecureString/Authorization Token/URL/
  裸名/XML 四形态）脱敏且残留不误报，策略诊断保留。
  本机无 PowerShell，ps1 正则以 Python 等价夹具 +
  source-lock 核对，未真机运行。

## 残余

- ps1 未真机运行；Win11/Server 无真机验证，无可运行
  Windows 产物（.com 为 POSIX-only APE）。
- Mint/Debian deep32 后修复未真机复测，自动一次性
  满分未证；keepalive enabled 复查、masked DM 等
  真实 systemd 行为待真机。
- payload 混淆检测为纵深防御非完备；python -m 完整
  sys.path、wrapper 长选项缩写未全建模。
- CI 未跑通不作质量证据；生产二进制仍含 selftest，
  artifact 为 experimental。
