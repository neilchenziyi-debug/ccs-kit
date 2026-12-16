# deep31 修复报告（2026-12-14）

背景：双审查 A（Mint/collector/防锁死，P0×0 P1×5 P2×13）+
B（Windows/Server/引擎，P0×0 P1×5 P2×9 组），起始提交
c04e46c（deep30）。全部修复、同类全扫、新增回归组
`tests/selftest_fix20261214ai_a.c`。铁律不变：fix 绝不
重启/关机/切显示管理器；scenario 声明覆盖 baked/profile、
绝不取并集、空声明不回落 baked；grub/bootloader 只查
不改；分层按配置修复；防锁死；关键服务绝不误停。
scenario 已知键 55→57（新增 `allow_autologin_user`、
`allow_guest`），工具 schema、collector sh、collector ps1
三处同步。

## A 面（Mint/Linux + collector sh）

- P1-1 screen_lock：dconf 数值解析跳过
  `uint32/int32/uint64/int64/uint16/int16` 前缀，
  `uint32 0` 不再解析成 32 假 PASS；scan 补查 lock-delay
  实际值（非法/负/>60 判坏）与 automount/automount-open
  实际值 true 判坏；WARN 带全部生效值。
- P1-2 默认浏览器：expected 可信声明优先并剥 `.desktop`
  后缀，空值=显式空基线不回落；required_software 含
  ≥2 个不同 bin 的浏览器且无 expected 时歧义 WARN/MANUAL，
  fix 跳过明示，不再取首 token 抢默认（chromium+
  chromium-browser 同 bin 不算歧义，firefox+firefox-esr
  算）。collector 同步提醒显式写 expected 消歧。
- P1-3 collector dry-run rc ∈ {1,124,126,137} 直接拒绝
  fix（截断/超时/被杀不再放行）；P2-1 底稿完整性门：
  scan rc 非 0/2/3 拒绝 fix，forensics 五项全灭拒绝、
  部分失败确认词加 `-forensics` 并红字警告。
- P1-4 collector 确认屏补 scenario 关键声明行与全量不
  截断危险行段（删账户/摘组/隔离/chage/pkill/PAM/
  sudoers/防火墙删除/kill）。
- P1-5 UFW 双族：v6-only 不算放行；status 存在任何
  `(v6)` 时须 v4+v6 双 ALLOW Anywhere；LIMIT 不计 deny
  也不算 allow；deny 同族判定；app profile 映射
  （Apache/Apache Secure/Apache Full/OpenSSH/WWW/CUPS/
  Samba/Postfix/Dovecot/Bind9/NFS 等）；裸端口匹配
  `/tcp`/`/udp`；interface-specific 与子网来源算
  restricted；`0.0.0.0/0`/`::/0` 认 Anywhere。
- P2-2 mintupdate 逐键合并：legacy 先、dconf 后逐分量
  覆盖，缺失分量用 schema 默认算总间隔；dconf lock
  判定收窄为 profile 已列 db。user override 子串误报
  未收窄（保守多 WARN，残余）。
- P2-3 desktop mimeapps：系统侧补 cinnamon/mate/xfce/
  gnome-mimeapps.list 与 /usr/share/applications/
  mimeapps.list（只改已存在），scan 用户侧补
  desktop-specific 与 legacy 路径。fix 用户侧 extra
  文件未做（残余，现场以 xdg-settings 核对）。
- P2-4 listening_ports：Mint 上 apache2 未被 scenario
  prohibited 破豁免时不判 FAIL（落 WARN 提示声明）；
  移除错位的 updates 保活跳过，分类恒执行。
- P2-5 required_services：回调 ok=(enabled 或 static)+
  active，或 ssh/cups socket 模型且未 masked；排队门
  缺失且不可装也排回调计 MANUAL；服务名 canonical
  归一已知小写名、模板实例保留 `@instance`；fallback
  dedup 对含 `@` 实例 exact 比较。
- P2-6 firewall 幂等：routed deny/disabled 均 PASS
  （两 scan 同口径）；fix 解析现状态，合规不排动作，
  allow 在 default/enable 之前，routed 只在 allow 时改
  DROP，enable 只在未 active、reload 只在已 active 且
  有变更。critical ports 过开/漏开细目（apache/nginx
  80+443、postfix/dovecot 端口集、smbd UDP、nfs、
  sshd_config 存在但 ssh 未声明）标残余，现场以
  ReadMe 为准。
- P2-7 Mint sources 镜像：非官方 host 按
  suite+component+URI 路径判存在性（防 PPA 误计），
  镜像记 WARN；upstream fix 只改代号正确 binary 行、
  缺失组件插入行内注释前；preferences 空 pkgname
  清零防 snapd 豁免泄漏。
- P2-8 LMDE 双信号：info description 或（无
  UBUNTU_CODENAME 且代号不在 Ubuntu 映射且 ID_LIKE
  含 debian 不含 ubuntu / LMDE 代号类）判 LMDE；
  identity FAIL 判定移到 info 缺失 return 之前；
  collector 同步第二信号强拒绝 fix。Mint 22 未真机，
  仅 WARN+`-version` 后缀（残余）。
- P2-9 LightDM scenario 通道：`allow_autologin_user`/
  `allow_guest` 可信声明覆盖画像 EV，空声明不回落；
  guest 豁免扩到 allow-guest/greeter-allow-guest/
  autologin-guest 三面；greeter-session 存在性检查
  （缺失 WARN + fix MANUAL 明示不自动切换）。
- P2-10 login_screen present 与 lightdm_slick 同口径
  （主配置/drop-in/unit/可执行体任一证据），残留空
  目录只 WARN 不写 drop-in。
- P2-11 collector 无 `[scenario]` 段头拒绝 fix、scan
  照常并明示。
- P2-12 svc_config/mta 预检：`sshd -t`/
  `apachectl configtest`/`postfix check`/`exim4 -bV`
  当前已失败跳过该面 MANUAL、另一面照常；沙箱/工具
  缺失跳过预检。
- P2-13 updates/apt 组合：删除集-only 改 FAIL；fix
  早退条件补 removed/protected；apt_install 逐包模拟
  后组合模拟，组合 bad 时贪心找 culprit（有界 40
  次），keep>16 或单个移除修不好时 fail-closed 整批
  MANUAL；离线路径不动。protected hard 清单保守拦截
  整批升级属既有设计（权衡记录）。

A 残余/现场注意：PAM/faillock/pwquality/sudoers 本轮
抽查无新锁死面；flatpak/snap 可疑应用只 FAIL 不自动
卸载、无沙箱豁免通道；现场 scenario 带 `[scenario]`
段头、required_services 写全、Chromium 默认显式写
expected_default_browser；确认屏外手动核对删账户/
摘组/隔离行；dry-run 超时不要输普通 fix；fix 后人工
核锁屏 idle、默认浏览器、UFW IPv4 连通。

## B 面（Windows/Server/引擎 + collector ps1）

- P1-1 whoami 入系统 exe 白名单；全仓裸名核对
  （reg/net/sc/powershell/netsh/icacls/secedit/
  auditpol/schtasks/wevtutil/where/msiexec/cmd/dism/
  UsoClient/winrm 原已在表），回归断言全表。
- P1-2 Win11 CIS fix：采集失败（qrc=-2）与截断
  （qrc=1）同计 manual 跳过，不再 present=0 盲写且
  逆操作 delete，与 Server 同口径。同类全扫 checks.c/
  win_a/win_b 的 -2 处理均已区分。
- P1-3 ps1 GPP cpassword 脱敏 fail-closed：GPO/
  gpresult XML 先导出到报告目录外临时文件，单/双引号
  属性形态都脱敏，成功才移入报告目录；失败删文件计
  COLLECT-ERROR 不入包。
- P1-4 中央防线 wrapper 表驱动通用剥离：timeout/
  nice/nohup/setsid/pkexec/doas/run0/stdbuf/ionice/
  taskset/xargs/command（-v/-V 查询不剥）/exec/time/
  watch/flock/chroot/unshare/nsenter/systemd-run，
  带值选项与位置参数（duration/mask/root）按表跳过；
  盘符相对 `C:shutdown.exe` 先剥盘符前缀；payload 与
  base_norm 去 cmd caret（`shut^down`）。
- P1-5 ps1 域成员缺 AD 模块计错：DomainRole>=1 且
  AD 模块不在场统一 COLLECT-ERROR（05–08、41b OU/
  gMSA，DC 缺模块也计），summary 点名含 ERROR/未采
  面项。
- P2-1 fix_tier 双门：注册表加 create_expected_users
  第二条 GATE_PARTIAL_CP，同 id 多门标注逐个显示
  （ann 缓冲 64→512）；创建门关只 MANUAL 创建面、
  删除面照常；创建改 PowerShell 内生成随机密码
  New-LocalUser（密码不进 argv/文件/日志）消除空
  密码窗口，保留首次登录改密；期望名校验拒绝
  `/`/`-` 开头、非法字符、尾随点/空格、长度 >20。
- P2-2 CIS 诊断文案：cmp 语义写明目标区间/集合，
  现值区分缺失与类型不符，采集失败 finding 带键
  路径\值名（Win11 与 Server 同步）。
- P2-3 中央防线其余：reg import/restore/load 内容
  双路扫（去 NUL 路读 UTF-16LE/BE，跨块重叠）；
  stdin 载荷在解释器/shell/powershell/cmd 或含 `-`
  标记时过防线（chpasswd 不误拦）；powershell -File
  脚本内容同查、不可读 fail-closed，疑似
  -CommandWithArgs 先于 command 判定（真机存在性
  残余）；payload 词表补 sysrq-trigger/
  shexitwindowsex/exitwindowsex/init 6/init 0/
  telinit 6/telinit 0；reboot/file_mut 命令改
  base_is（.exe 后缀同判）；硬链接别名：atomic
  rename 换目录项本身安全，原地改命令与 cp 目标
  经别名触受保护 inode 时拒（nlink>1 且与已知
  protected 路径同 dev+ino）。
- P2-4 ps1 Capture：partial 更长不再丢 COLLECT-ERROR
  行；jobPid 差集启动后重试枚举、取不到只 Stop-Job
  保守；超时杀树后复查一轮新子进程；finally partial
  列进行中未完成项名、打包前停 job 子进程。
- P2-5 ps1 持久化盲区：新增 42-persistence-extra
  （其他用户已加载 hive Run/RunOnce/CLSID/屏保、
  未加载 profile 清单、根 CA 非 Microsoft 标出、
  服务 ServiceDll/FailureActions、LSA packages、
  BITS、凭据提供程序、Winsock LSP）；媒体扫描盘根
  一级目录递归限量；baseline 补 Guest RID 501 启用
  报告。工具侧 runkeys 扩 HKU 等未做（残余，以 ps1
  覆盖为主）。
- P2-6 BootExecute 判定倒置修复：无 autocheck 纯
  后门升 FAIL，含 autocheck+强可疑 FAIL，标准值不
  报；fix 计入 deletable，门开时恢复标准多字符串。
- P2-7 cp-win11-baked 去 generic：
  `allowed_profiles = cp-win11 win11`。
- P2-8 媒体脚本真停：Select-Object -First 截断
  pipeline、外层 roots 满额 break、排除 reparse
  point；真机计时残余。
- P2-9 ps1 41 拆 41a/41b，25-persistence 超时升
  300s；ps1 版本升 deep31、已知键 57 同步，README
  同步，旧 source-lock 断言同步更新。

B 残余 MANUAL 清单：Mint/Win11 未真机（下午 Mint
冻结版、之后 Win11 代 Server）；.ps1 未真机；
Win11/Server 无可运行产物、Windows fix experimental
门；pwsh -CommandWithArgs 真机存在性；媒体脚本真机
计时；工具侧持久化面（HKU runkeys/根 CA/ServiceDll
等）以 ps1 覆盖、工具 scan 未扩；critical ports
过开/漏开现场核对；fix 用户侧 desktop mimeapps
extra 文件；mintupdate user override 子串误报保守
多 WARN。

## 门禁

make gcc 0 警告；串行 make selftest 0 FAIL（全输出
核对，唯一配置加载失败为负向测试）；ASan/UBSan；
fuzz；win32-syntax-check。四 artifact
（debian/mint/win11/server2022 .com+manifest）与打包
数值见交付回报，不写进本报告避免 commit→manifest
循环。
