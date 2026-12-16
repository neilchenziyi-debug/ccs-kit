# deep47 修复报告（2026-12-16 ay）

基线提交 601751d（deep46）。双全新审查：A（Windows/
ps1/collector/中央拦截）无 P0，P1×8、P2×8；B
（Linux/collector sh/打包）无 P0，P1×10、P2×9。
全部修复、同类全扫，新增回归组 ay
（tests/selftest_fix20261216ay_a.c）。

铁律保持：fix 绝不重启/关机/切 DM；scenario 声明
覆盖 baked、不取并集、空声明不回落；grub 只查不改；
分层按配置；打包排除锚定。合法面放行保持：关键服务
Start=0/1/2 与 sc config start=auto/demand 恢复、
netsh firewallpolicy blockinbound 与
localfirewallrules disable、Get-Partition/mountvol
查询、Remove-MpPreference 移除排除、声明账户
net user /add 创建、裸名声明授权域账户、Enable-
PnpDevice 与摄像头类禁用、事件日志扩容（≥8MB）、
fsutil disable8dot3、危险服务 Start=4 禁用、required
服务 Start=2 恢复。

collector 版本 deep47-2026-12-16（sh/ps1/README 与
外部副本同步，manifest collector_version 单一来源）。

## A P1

- A-P1-1 netsh advfirewall profile policy：
  allowinbound、logging droppedconnections/
  inboundusernotification disable、firewallpolicy
  非 blockinbound/notconfigured 值全拦（三承载）；
  blockinbound,allowoutbound 与 localfirewallrules
  disable（加固）放行。
- A-P1-2 磁盘变更 cmdlet 家族 fail-closed：
  Format-Volume/New-/Resize-/Set-Partition/
  Remove-/Add-PartitionAccessPath/Set-Disk/Set-/
  New-Volume 入 known 表与 dispatcher；mountvol
  /d//p//r//n 与指派挂载点拦、查询放行；Get-* 放行。
- A-P1-3 关键服务表补驱动/系统面（fltmgr/ntfs/disk/
  storport/mountmgr/volsnap/http/seclogon/
  usermanager/staterepository/appxsvc/clipsvc/
  usosvc/waasmedicsvc）与 per-user 模板实例
  （CDPUserSvc_<后缀> 等 12 模板）；注册表
  Start=0/1/2 恢复写放行（值感知、多写全查），
  Start=4/未知值/删拦。wuauserv/BITS/msiserver/
  DiagTrack/Spooler/WSearch/SysMain 仍不入表
  （合法可管理面）。
- A-P1-4 注册表 Services Start 载体与 sc/Set-Service
  同判：危险服务（含新补 mrxsmb10）Start=0–3 拦、
  Start=4 放行；required/critical Start=4/删/未知
  拦、恢复放行；reg/Set-/New-/Remove-ItemProperty
  与直接 argv 同口径，reg query 放行。
- A-P1-5 Defender 后缀排除载体：
  -AttackSurfaceReductionOnlyExclusions、
  -ControlledFolderAccessAllowedApplications
  （Set/Add 均拦，Remove 放行）；同类补
  SignatureDisableUpdateOnStartupWithoutEngine、
  ScanParameters=1、CheckForSignaturesBeforeRunning
  Scan=false、SignatureUpdateInterval=0、
  RemediationScheduleDay=0 弱化值。
- A-P1-6 ps1/sh 脱敏位置参数/缩写开关载体（命令
  定向）：rasdial 位置口令、ldifde/csvde -b、
  netdom /pd:/po:、signtool/pvk2pfx/makecert /p、
  redis-cli -a（空格与粘连）；残留校验同表；通用
  /p 不泛化（forfiles/findstr 路径不误伤）。
- A-P1-7 net user 声明账户创建误伤修复：已声明
  账户 net user <名> <口令> /add 放行（创建面），
  无 /add 改密仍拦，未声明创建仍拦。
- A-P1-8 shutdown /h（休眠）改拦截（payload 与
  直接 argv）；/a、/? 放行；旧 aq 断言同步新口径。

## A P2

- A-P2-1 sc config 按方向分判：仅 start=auto/
  demand/delayed-auto（含分隔形态）放行，
  start=disabled 与 obj=/binpath=/type= 等改写拦；
  failure/sdset/control/privs/delete/stop/pause
  对关键/required 保持拦；payload 与直接 argv 同判。
- A-P2-2 域声明授权收紧：admins=CORP\alice 不再
  授权本地裸 alice 入组；CORP\alice 与
  alice@corp.example 放行；裸名声明授权域候选
  保留既定简写；删/禁保护方向不收紧。
- A-P2-3 关键服务 Security 子键取消豁免（服务
  DACL 写/删拦）；Parameters/Performance 放行保持。
- A-P2-4 设备禁用面：Disable-PnpDevice 网络类/
  网卡 InstanceId/无类别证明 fail-closed 拦，
  明确摄像头/媒体/蓝牙类放行，Enable 放行；
  pnputil /disable-device、/restart-device 拦。
- A-P2-5 日志/卷影/备份弱化：事件日志下限升
  8MB（wevtutil /ms、Limit-/Set-EventLog
  MaximumSize；1MB/512KB 缩容拦、扩容放行，
  旧 av/ax 断言同步）；vssadmin resize、
  wbadmin disable 拦；fsutil disableencryption=1/
  encryptpagingfile=0/usn deletejournal 拦，
  disable8dot3 放行。
- A-P2-6 ps1 脱敏合法面：Thumbprint=<40hex> 公开
  标识保留、Registry key: 路径标签不整行脱、
  java/ssh 类 -p 数字端口保留（sh 同表同步
  Thumbprint）。
- A-P2-7 ps1 baseline 联动：Windows 无消费键
  （required_cron_users 等 4 键）与 Linux 面键
  （remote_access 等 10 键）逐键警告声明不生效；
  已采集面（角色/共享/软件/服务/监听/浏览器/
  IIS/功能）存在性对照行指明对照文件，共享与
  禁止服务做实际存在性核对；baseline 头与 summary
  范围文案同步。
- A-P2-8 裸令牌补 gho_/glpat-/ya29./AIza（ps1/sh
  与残留校验）；at.exe Windows 形态（时刻后命令/
  /every//next//interactive/远程主机）与
  netdom remove 退域拦。winget/choco install、
  forfiles /c、普通 rundll32、wmiclass Create 维持
  既定「payload 危险才拦」口径，不误伤。

## B P1

- B-P1-1 sudoers Defaults 作用域动态扩容：长用户
  列表不再截断候选/参数；解析截断置独立
  parser_truncated fail-closed，visudo 语法确认
  不豁免未建模解析。
- B-P1-2 Defaults 独立开关末值：rootpw/targetpw/
  runaspw 分记合成（!targetpw 不清 rootpw）；
  authenticate/verifypw/exempt_group 分记合成
  noauth（exempt_group 末值不命中清零）。
- B-P1-3 pam_succeed_if in/notin 冒号列表全字段
  （user/uid/gid/shell/home）同判；未知字段/未知
  运算符/不可解析值置 unmodeled fail-closed。
- B-P1-4 sudo pam_session 复用主解析：ctx 记
  pam_session_off，include 展开/drop-in/全作用域
  种类/逗号空格续接同口径；删除子集自写解析。
- B-P1-5 pam_limits 全面：limits.conf 后
  limits.d/*.conf 字典序拼接语义、每 item 末值
  判定；conf=<path> 覆盖默认且不读 limits.d
  （pam_limits(8) 实测 man）；%group 域同 @group。
- B-P1-6 apt purge/remove 同过危险配置门（DPkg
  钩子/重定向配置面），文案同步。
- B-P1-7 apt 钩子白名单 argv 模板：rm 路径限
  apt/packagekit 缓存、touch 路径限、test 路径
  限、dbus-send dest/方法限 org.freedesktop.DBus、
  dpkg-preconfigure 只许 --apt、appstreamcli/pkcon
  动词限、needrestart 等禁裸路径参数；发行版
  合法夹具（99needrestart/20packagekit/70debconf
  形态）保持放行。
- B-P1-8 apt 危险配置逐键/逐值解析：Dir::Etc/
  State/Cache/Bin 整族重定向（非默认位置拦）、
  DPkg::Options 全段查 force（无 256 窗口）、
  APT::Sandbox::User 跨文件末值（仅 _apt 安全，
  root 危险，注释不掩盖）、proxy 逐值凭据判定；
  注释行不误报。
- B-P1-9 事务快照元数据类：chmod/chown/chgrp 目录
  操作数登记目录元数据、--reference 全操作数
  为目标、install -d 已存在目录登记、mkdir（含
  -p 祖先）/setcap/setfacl/chattr 登记操作数、
  特殊文件拒绝；setcap/setfacl/chattr 标不可逆
  明示。旧 --reference 测试改真实 GNU 形态。
- B-P1-10 collector sh 符号链接/哈希不一致产物
  信任判定前不执行（私有副本与 --version 探针
  门控），日志明示；scan 非 root 既定设计不变。

## B P2

- B-P2-1 shell 可执行判定认补充组与 POSIX ACL
  （USER/GROUP 条目与 MASK 相与，命名用户条目
  优先）；shell 文件与祖先目录搜索位同判。
- B-P2-2 apt lists 新鲜度按 (host, suite, 源文件
  mtime)：legacy 与 deb822（URIs/Suites 多值交叉、
  续行、Enabled:no）条目表、_dists_<suite>_ 边界、
  flat repo、file:/cdrom: 不判 fresh、host/行过长
  fail-closed、非源配置 mtime 对每条目。
- B-P2-3 apt 配置指纹全文件内容+stat（含 nsec、
  内容上限 1MiB）、qsort、超收集上限逐文件哈希
  累加；update 成功记账 3600 秒过期且 lists 不
  fresh 时重跑（记账时间防 file-repo 死循环）。
- B-P2-4 svc keepalive socket 成功与 required
  路径同口径：masked/未知 socket 模型不计成功，
  reload 需求未满足计 partial。
- B-P2-5 事务 xattr/ACL 还原保真：copy/sync 返回
  状态、源列表读取失败 fail-closed 不删目标项、
  capability/ACL/trusted 关键 xattr 失败计失败
  （security.* 其余 best-effort 分级明示）；目录
  快照记录并还原 xattr/ACL（内存 blob，manifest
  跨进程 undo 目录 xattr 为残余）；非悬空链接
  还原链接自身 mtime。
- B-P2-6 collector 正常包 tmp+mv、打包期忽略
  INT/TERM、partial 清理未完成 tmp。
- B-P2-7 混放扫描覆盖全部回落目录的他平台 .com
  与 manifest（去重）；release.sh 认 CP_MANIFEST=/
  CP_ARTIFACT= 参数打印实际文件。
- B-P2-8 manifest 溯源冻结：cosmo 编译前写
  dist/.build-provenance.env，cp-artifact* 发布
  要求冻结与现算逐项一致（构建后改源码拒绝
  发布）；独立 cp-manifest 替身口径不变。
  build-input-hash 根符号链接 fail-closed、根
  *.mk/*.make 入 source、根普通文件入 full
  （锚定排除副产物/tarball）。
- B-P2-9 cosmocc 安装锚定：check-cosmocc 比对
  已安装树清单与 installed-manifest（清单外
  文件即失败）；bootstrap 已安装跳过须过
  check-cosmocc、--force 临时目录解压换入不留
  残留（路径安全校验）；Containerfile 基础镜像
  digest 钉版（2026-12-16 向 Docker Hub registry
  实查），apt 包版本不钉为明示残余（bookworm
  归档下架旧版，钉版会断重建）。

## 门禁与残余

门禁数字以 docs/CURRENT_STATUS.md 与交付汇报为准
（包数值不入正文防 manifest 循环）。残余：Win11
zip 待回传并按 deep47 脱敏表复扫；ps1 未真机；
Windows 无可运行产物；Mint/Debian 修复后未真机
复测；Server 无练习镜像；PSModulePath/CWD 未真机
验证；防火墙命名规则禁用/删除放行为有意口径；
manifest 跨进程 undo 目录 xattr 未落盘；Container
apt 包未钉版。
