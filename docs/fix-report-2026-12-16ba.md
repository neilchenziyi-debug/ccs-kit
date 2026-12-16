# deep49 修复报告（2026-12-16）

基线 52f8a8c（deep48）。双全新审查 review-a（P1×8、P2×9）
与 review-b（P1×5、P2×7）全部处置 + 同类全扫，新增回归组
ba（tests/selftest_fix20261216ba_a.c，176 pass）。未定级观察
按 fail-closed 保守口径处置（见下）。collector 版本
deep49-2026-12-16（sh/ps1/README/外部副本同步）。

## A P1

- A-P1-1 变量承载 parity：win_native_cmd_known 补齐全部
  verdict 分支命令；新增 deep49_win_native 中央表，direct
  argv / payload / 变量-splatting 三承载共用判定。payload-only
  分支（Disable-NetAdapter、Remove/Uninstall-WindowsFeature、
  Set-NetFirewallProfile、secedit、netsh 含 exec/-f 文件检查与
  -r 远程、schtasks 含 /s 远程、Stop/Suspend/Restart-Service、
  sc/net/net1 含 sc \\server 远程）全部移植中央表。
  Set-NetFirewallProfile Enabled/Log*/NotifyOnListen 非 true 拦，
  Default*Action 只放行字面 Block/NotConfigured；
  secedit /configure 无 /areas 或含 Services/REGKEYS/
  GROUP_MGMT/FILE_STORE 拦；关键服务停/挂全拦、required
  stop/suspend 拦、restart required 放行但危险服务启用拦。
- A-P1-2 CIM/WSMan/PSSessionConfiguration 变更族整族
  fail-closed（Set/Remove-CimInstance、Remove-WmiObject、
  Set/New/Remove-WSManInstance、Register/Enable/Disable/
  Unregister-PSSessionConfiguration）；Get-* 只读面放行。
- A-P1-3 下载/安装载体 fail-closed：Install/Save/Update-
  Module、Install/Save-Script、Install-Package/Provider、
  PSRepository 注册族、Add-AppxPackage/Provisioned/Volume、
  Add-WindowsCapability 全拦；Remove-WindowsCapability 按
  dism hardening allowlist（剥 ~~~~ 后缀）。
  winget/choco/scoop 口径：install/upgrade/update/add/pin 拦，
  source/bucket add/remove/reset/update 拦，list/show/search
  查询放行，uninstall 放行（生产 checks_win_b.c 合法形态
  winget uninstall --id <validated> --silent，属清理面）。
- A-P1-4 Defender Set/Add-MpPreference：威胁默认动作
  Allow/6 拦，只放行 Clean/Quarantine/Remove/Block/
  UserDefined 与 1/2/3/8/9，未知 fail-closed；
  ThreatIDDefaultAction_Actions 含 Allow/6 或无值拦；
  EnableFileHashComputation 非 true、SignatureUpdateInterval
  0/未知/>24、CloudExtendedTimeout<=0/未知、
  ScanScheduleDay=0、RemediationAction Allow/6 拦。
  ps_param_any 覆盖缩写与 splatting 裸键。
- A-P1-5 broad principal：中央表补 INTERACTIVE S-1-5-4
  （边界检查防 S-1-5-40* 误命中）与 Domain Users
  S-1-5-21-…-513 后缀；vendor win_share_acl_broad 剥
  DOMAIN\/NT AUTHORITY\/BUILTIN\ 限定前缀后比裸名，补
  Guests/Anonymous Logon/Domain Computers 与 SID
  S-1-5-4、S-1-5-32-546、S-1-5-7、-513 后缀。Deny 放行不变。
- A-P1-6 TEMP 备份路径：C 侧备份目录改由校验过的绝对
  USERPROFILE 派生 %USERPROFILE%\AppData\Local\Temp，不读父
  TEMP、不回落 C:\Windows\Temp，形态不合格 fail-closed
  （required throw 步骤 / MANUAL / 收集失败）；备份名改
  96 位随机（ccs_random_hex 24），目录/文件存在即 throw，
  $bak/$cfg/$db 同等查存在与重解析点，reg backup 目录建后
  查 reparse。DC policy/auditpol PS 改 GUID 名 + Test-Path
  throw。子进程环境 TEMP 本已 USERPROFILE 派生，engine
  注释与实现对齐。pack_mkdtemp 只接受绝对盘符 TEMP，
  否则回落当前目录（staging 面，非备份面）。
- A-P1-7 网络/防火墙/SMB：route add 默认路由
  （0.0.0.0/::/0/default）拦；New/Set-NetRoute 无
  DestinationPrefix、默认路由、非 host 前缀拦，只有显式
  host route 放行；Enable-NetAdapterBinding 仅 ms_tcpip6
  单独放行；Enable-NetFirewallRule 未知命名规则 fail-closed，
  Set-NetFirewallRule -Enabled True 未知规则拦（同命令
  Action Block 除外），定向 disable/remove 放行不变；
  Set-SmbShare FolderEnumerationMode 只放行 AccessBased、
  CachingMode 只 None/Manual、ContinuouslyAvailable 非
  false 拦；New/Set-NetIPAddress、Set/Register-DnsClient
  变更 fail-closed；Set-NetConnectionProfile 只放行 Public；
  netsh 入站 Allow + 宽 CIDR（IPv4<=/8、IPv6<=/16）拦，
  advfirewall set rule enable=yes 未知规则拦（action=block
  除外）。
- A-P1-8 wsl 变更动词整族（含等号形态 --install/--import/
  --export/--mount/--set-version/--set-default/
  --set-default-version/--update/--terminate=/--unregister=/
  --shutdown=）拦，查询面与载荷递归保留；powercfg 补
  hibernate/-h/change/setacvalueindex/setdcvalueindex/
  requestsoverride/setsecuritydescriptor；regini -m\\host
  远程拦。

## A P2

- A-P2-1 Set-ExecutionPolicy 值须字面 Restricted/AllSigned/
  Undefined，RemoteSigned 仅 Process scope，变量/未知/无值
  fail-closed；位置参数形态同判。
- A-P2-2 安全形态不先行放行：msiexec 扫全部 token（/x 不
  掩盖 /i//a//j//p//update//package）；regedit /e 只跳导出
  目标与 hive 键路径，其余文件参数内容检查；regasm/
  installutil/regsvcs/msbuild /u 只在非 msbuild 且目标<=1
  放行。附带修复 known 表路由绕过：reg import/restore/load
  文件内容 fail-closed，reg 写 SAM/SECURITY/BCD hive 或
  服务 Security 子键拦。
- A-P2-3 certutil CA 面（-setreg/-revoke/-deny/-approve/
  -resubmit/-deleterow/-setattributes/-setextension/-crl）与
  fsutil 破坏形态（dismount/setvaliddata/setzerodata/
  setshortname/setcase/setencryption/setcompression/
  setsparse/setobjectid/deleteobjectid/deleterepair/
  setsecurity/setintegrity、hardlink/reparsepoint/quota
  create/delete/set/modify/enforce/track、dirty set、
  repair set）拦，查询保留。
- A-P2-4 ps1 OU GPO 链接：显式 -Properties gPLink,gPOptions,
  LinkedGroupPolicyObjects；补域根与站点容器/逐站点
  gPLink/gPOptions，guarded try 失败记 COLLECT-ERROR 不假空。
  未真机验证，需 DC 复核非空。
- A-P2-5 ps1 媒体扫描错误：$script:MediaScanErr + scriptblock
  内局部 $errs 回收，不再被子作用域吞掉。
- A-P2-6 ps1 AD：用户补 PasswordNotRequired/
  DoesNotRequirePreAuth/TrustedForDelegation/
  TrustedToAuthForDelegation/SIDHistory/ServicePrincipalName/
  AccountNotDelegated/AllowReversiblePasswordEncryption；
  特权组 RID 补 526/527/525/517/522/553/578/580，匹配同认
  S-1-5-21-…-RID 与 BUILTIN S-1-5-32-RID；补采 AD 计算机
  危险属性、AdminSDHolder ACL、域根 ACL、DCSync 复制权限
  ACE（1131f6aa/1131f6ad/89e95b76 GUID）。
- A-P2-7 ps1 DNS/DHCP：补 Get-DnsServerForwarder、缓存、
  全局查询阻止列表、响应速率限制、高级设置、逐区域记录
  （上限 200 明示截断）；DHCP 逐作用域 v4 选项、v4 过滤器、
  v6 全局/逐作用域选项。DNSSEC 密钥/套接字池/cache
  locking 细节与 DHCP 策略/故障转移细节未采，summary
  未采面清单已点名。
- A-P2-8 ps1 事件日志：补 Security 4728/4722/4724/4726/
  4740/5136/4662/4769、PowerShell Operational 4104、
  Sysmon 通道在场才采（1/3/7/11/12/13）；每 ID 输出覆盖
  时间窗（旧->新），防最近 50 条误读。
- A-P2-9 脱敏裸令牌（ps1/sh 脱敏+残留四处同表）：补 AWS
  ASIA[0-9A-Z]{16}、Slack xapp-、Telegram bot
  \d{8,10}:[A-Za-z0-9_-]{35}、.pgpass 行末字段、
  #access_token=/#id_token=/#refresh_token=/;jsessionid=。
  Discord token 形态与通用 base64 段重叠、误报风险高，
  评估后不入表（明示残余）。旧包回传后按 deep49 新表复扫。

## B P1

- B-P1-1 faillock overflow：先判 table_overflow 再判
  deny<=0，overflow 计锁定/不可用、root even_deny_root
  未知按未证；无 pam_faillock 行清零 deny 加
  !table_overflow；@include 路径 >=512 置 overflow 不截断。
- B-P1-2 masked-runtime 状态 4：抽 ccs_svc_unmask_all
  （while en 3/4 最多 3 次，4 用 unmask --runtime、3 用
  普通 unmask，每次失效 cache 重查），reqsvc/keepalive/
  v1/socket 本体共用，解决双重 mask 不收敛；socket 放行
  同排 3/4；required scan en==4 单独 FAIL 文案；clamav
  排队门加 en==4；DM validate en==4 与 masked 同 MANUAL。
  deny 侧 en==4 走 stop+mask persistent 收敛为 3，未改。
- B-P1-3 collector sh Ctrl-C：fix 子进程先给最长 120 秒
  回滚/保活宽限（轮询 kill -0 并提示勿再 Ctrl-C），超时
  TERM 树等 10 秒，仍存活 KILL；capture 进程组 TERM 后
  轮询 5 秒、KILL 再验、孤儿写 _orphan_note 入
  00-PARTIAL.txt 并 stderr 明示，不假装清理。
- B-P1-4 apt lists 新鲜度第二实现：apt_lists_age_days 只数
  _Packages；fix_updates age<=7 早退同时要求
  eng_apt_lists_fresh() 逐源为真。
- B-P1-5 atomic_write 与 ACL：copy/verify xattrs 加
  skip_acl；force_mode 不复制 system.posix_acl_*，rename 前
  终检 st_mode&07777==mode 不符 fail-closed；非 force_mode
  不加最终 mode 硬门（既有 ACL mask 与 group bits 可合法
  不一致，取舍明示）；镜像 sync 后 chmod 0600 并 stat 验；
  move_file_preserving copy 后 verify、mode 漂移 fchmod
  重拷重验、最终不一致不 rename 不删原件。

## B P2

- B-P2-1 apt 源条目解析：entry 加 comp/arch 维度与去重键，
  lists 按 _dists_<suite>_<comp>_binary-<arch>_Packages
  逐项查；legacy deb-src 不登记、[arch=] 与 components
  逐个登记；deb822 字段名大小写不敏感、Types/Components/
  Architectures 收集、仅 deb-src 不登记、Enabled 值
  大小写不敏感；URI host 保留端口、方括号 IPv6 不截断。
- B-P2-2 sudoers：tokenizer 与 strip comment 只认双引号，
  单引号普通字符（it's.log 不吞逗号切分）；超长 Defaults
  token 动态复制判定不跳过（长 env_keep 尾藏 LD_PRELOAD
  可报/删）。
- B-P2-3 autologin 精确解析：逐行跳注释收集全部用户，
  agetty --autologin/--autologin=/ -a 每行多命中全收集，
  greetd 只 [initial_session] 行锚定 user=；allowed 改
  至少一个且全部允许；注释-only 不触发；strip 逐行保留
  注释行。
- B-P2-4 xattr 与回滚未知 prev：xattr_critical 补
  security.selinux/ima/evm；sync/restore 先 copy/set 成功
  再删多余项；svc_prev_unknown_relevant 按 op 逆向实际
  依赖判定未知 prev 是否计 unreversed，测试缝
  txn_test_svc_prev_unknown_relevant。
- B-P2-5 collector sh：summary 文件清单递归（相对路径+
  大小，含 ccs-audit-out 子目录）；正常/partial 包 tar 前
  rm -f tmp 防预置符号链接。
- B-P2-6 pack/manifest/collector/ignore parity：载体扩展名
  补 .elf.ko.o.a.dylib.wasm.py.apk.class.pyc.sys.drv.bin
  .tar.gz.bundle；NTFS ADS（x.txt:stream）判 suspicious；
  尾随点/空格别名剥尾查表、中间组件尾随判 suspicious；
  profiles 目录条目任意层级非 embedded 判 suspicious 与
  manifest 对齐；collector 混放未知表补齐 pack 项（期望
  组装成员 scenario/readme/精确 manifest/collector 自身/
  期望 artifact 豁免；.txt/.json/.md/.com 入表可能标操作员
  备注文件，为逐项 parity 取舍）；fallback 目录仅含组装
  成员时扫描；manifest 混放只认精确名及大小写变体；
  .gitignore/.dockerignore 补 carrier parity。
- B-P2-7 构建新鲜度：build-input-hash __pycache__ 任意
  层级与 .pyc 任意位置排除（对 deep48 锚定口径的
  deliberate relaxation：字节码为生成物，跑工具不应使
  hash 漂移，注释明示）；source 模式同做顶层未分类目录
  检查；release.sh make 前后快照 manifest/artifact
  mtime+sha256，完全相同且已有产物拒绝 stale 发布。

## 未定级观察（fail-closed 保守口径）

- 远程执行：psexec/psexec64/paexec/remcom/winexe 带
  \\host 或 //host 目标即拦（载荷无害不放行），本地形态
  载荷递归；winrs -r 拦；Enter-PSSession 全拦；
  New-PSSession 整族拦（保守口径，本地会话创建亦拦）；
  Invoke-Command 带 ComputerName/ConnectionUri/FilePath/
  Session/VMName/ContainerId 拦，本地 ScriptBlock 全局
  扫描；schtasks /s、sc \\server、netsh -r 远程拦。
- 无声明账户变更：完全无 admins/authorized 声明时，
  新建/删除/改名/改密/禁用非 Guest/启用普通账户/入特权组/
  摘管理员组成员/net user 与 net localgroup/dsmod weaken
  形态 fail-closed；Guest 禁用放行；空声明算已声明（无人
  获授权，清理未列名可放行）；已声明时声明名受保护、
  未声明清理放行、未列名入特权组拦。旧 selftest 中编码
  无声明放行的期望已按新口径更新并注释。
- winget/choco/scoop 安装载体：见 A-P1-3。

## 门禁

- gcc 全树重建 0 警告。
- 串行 selftest rc=0、PASS 行 58722、FAIL 0、SKIP 20
  （ba 组 176 pass），全输出保留。
- ASan+UBSan rc=0、FAIL 0、SKIP 21。
- fuzz 四入口各 500 轮 0 crash（result PASS×4）。
- win32 语法 gated 174/174、object-compile 44/44。
- cp-manifest-gate PASS 66 FAIL 0。
- bash -n collector sh 通过；ps1 BOM 保留；collector
  三文件与外部副本逐字节一致。
- 四 artifact 重建 manifest 一致（collector_version
  deep49-2026-12-16），见 CURRENT_STATUS。

## 残余与未真机验证面

- Windows/Server 未真机验证；ps1 与 Windows vendor 结论
  为静态与文档语义推断。OU/域根/站点 gPLink、AD 危险
  属性/AdminSDHolder/DCSync、DNS/DHCP 补采、事件补采
  需 DC/Server 真机复核非空与权限面。
- Mint/Debian 修复后未再真机复测（faillock overflow、
  masked-runtime 双层 unmask、apt 组件维度、sudoers
  撇号、autologin 第二用户）。
- ps1 deep42 版真机收集 zip 未回传，回传后须按 deep49
  新脱敏表复扫。
- Discord token 不入脱敏表（误报评估，见 A-P2-9）。
- atomic_write 非 force_mode 不加最终 mode 硬门
  （ACL mask 合法不一致取舍，见 B-P1-5）。
- New-PSSession 整族拦为保守口径，可能误拦本地会话
  创建的合法诊断形态。
- Windows 可运行产物路线仍待用户决定（.com 为 POSIX
  APE + baked 配置，非 MinGW 原生构建）。
