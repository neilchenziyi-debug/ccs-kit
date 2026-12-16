# deep29 修复报告（2026-12-14）

背景：双审查 A（Mint/Linux 收敛性 + collector，P1×5 P2×20）+
B（Windows/engine/configs/ps1，P1×9 P2×22），起始提交 cfe6eb8
（deep28）。全部修复、同类全扫、新增回归组
`tests/selftest_fix20261214ag_a.c`。铁律不变：绝不重启/关机/
切 DM、scenario 覆盖 baked 不取并集、grub/bootloader 只查不改、
分层按配置修复、域面 audit-only 不动 SYSVOL/NETLOGON。

## A 面（Mint/Linux + collector sh）

- P1-1 LightDM autologin：主文件有键时仍无条件写
  `[Seat:*]`+`[Seat:seat0]` 双节 drop-in（旧 else-if 使 seat0
  坏值永不收敛）。
- P1-2 collector sudo 时间戳过期盲等：scan/dry-run/复扫等捕获
  命令前统一前台 `refresh_sudo`（密码提示终端可见），失败明示。
- P1-3 scenario 禁止 ssh/openssh-server 且未声明必需时 UFW
  不再为 sshd 开洞；Apache Listen 只在 apache 分支收集（P2-6）。
- P1-4 mintupdate 用户级 dconf 覆盖：通用 user-override/locks
  检测（cinnamon 同口径提升），scan WARN 点名，fix 写 defaults
  + locks 文件；dconf update 失败整项回滚明示（P2-2 同口径，
  screen_lock idle 判 1..900、locks 扩 idle/automount）。
- P1-5 users/admins 批量步改逐个执行（单步失败不回滚整批），
  pam faillock tally reset 同口径；common-auth 未 include 降
  MANUAL 给手动文案（P2-13）。
- P2-1 dconf 多 db 按 `/etc/dconf/profile/user` system-db 顺序
  低→高遍历，高于 local 的 db 坏键注释、scan WARN 明示。
- P2-3 mint_sources：官方源补齐后 disabled_official 不再永续
  WARN；Mint 源缺 upstream 可补 `.list` 行（与坏行注释同文件
  合并、append 顺序防覆盖），`.sources` 段/代号非常规字符
  明示 MANUAL。
- P2-4 vsftpd anon_root 属主非 root 纳入判定并 chown；
  declared 但 conf 缺失明示依赖装包。P2-5 remote-login 写
  drop-in 关闭、user-session 无桌面文件 MANUAL。
- P2-7 default_browser：expected_default_browser 优先于
  required_software 推断，alternative/mimeapps 精确匹配，
  新建用户配置 chown 回用户。
- P2-8 desktop_autologin 合并 lightdm EV 豁免
  （allow_autologin_user/allow_guest）。
- P2-9 Apache VirtualHost 内 ServerTokens 注释、好值落
  security.conf；Options 整写同文件合并 vhost 注释不覆盖。
- P2-10 scenario_baseline TIP 分级：已有声明时未声明
  required_software/prohibited_items/remote_access/
  weak_password_users 与 baked 豁免降 MANUAL，退出码可区分。
- P2-11 updates hold：DM/boot 类 hold 降 MANUAL 并明示
  `apt-mark unhold`，其余 hold 仍 WARN。P2-14 shadow warn
  只收紧不改松，文案注明 min_days 与 sudo passwd 关系。
- P2-12 补轮 KEEPALIVE 名单补 firewall/services_deny/
  required_software/default_browser/lightdm 等；交互补轮与
  collector 确认/结束屏明示「出现补轮提示 = 需再跑一遍 fix」。
- P2-15 collector 版本行取 `ccs-audit` 行；P2-16 平台
  manifest 缺失判 hash 不一致；P2-17 DRY_RUN_RC 进 summary、
  rc=1 确认词加 `-dryrun`、purge/remove 单独成段不截断、
  确认屏补 required_software/expected_default_browser；
  P2-18 操作员名单 SUDO_USER 优先、剥注释 token 精确比对；
  P2-19 24-listening 带 sudo 对称、09-ufw snap_capture 计数、
  scenario/ReadMe cp 失败计 CAPTURE_WRITE_FAIL、确认屏明示
  fix 中途不要 Ctrl-C。
- P2-20 profile 软矛盾（cp-mint 宿主 id≠linuxmint 等）scan
  警告、fix 模式升 mismatch 须显式放行。

## B 面（Windows/engine/configs/ps1）

- P1-1 中央 payload 防线解码 `-EncodedCommand`（base64→
  UTF-16LE，失败 fail-closed），PowerShell 缩写/冒号形态、
  shell 簇与粘连、cmd `/c|/k` 全 token 同判。
- P1-2 protected 路径词法规范化后组件判定，补 grub.cfg 本体/
  EFI/BCD 面；cp/mv/ln 只判目标，tar/unzip 判解包目录，
  reg 写 BCD hive 同锁，mkdir/rmdir/shred/rename 入表。
- P1-3 winget 路径锚定可信根（Program Files\WindowsApps、
  用户 AppData Local Microsoft WindowsApps、Windows\System32），
  任意位置含段名不再过。
- P1-4 HKCU operator mismatch 全扫：代理、Run/CLSID 持久化、
  浏览器 UserChoice、HKCU 卸载键 scan 点名 hive 归属，
  mismatch 降 WARN、fix 跳过 HKCU 面并写 partial。
- P1-5 reg 分类探针：rc<0 不走探针直接采集失败；父键枚举
  子键清单确认缺失才判缺失；只缓存缺失、查 truncated。
- P1-6 ps1 ErrorVariable 全部输出计数，内层逐项累计，
  33-installed-programs/SYSVOL/authorized_keys/OpenSSH 同口径；
  残余 SilentlyContinue 为单探针/清理并注释点名。
- P1-7 ps1 job 子进程与 helpers 设 UTF-8 编码。
- P1-8 fix_tier 标注显示双开门状态与缺失键名，门控清单取
  代码级 gate 注册表；P2-8 fe=-1 不当启用、fix_tier 未设置
  标 audit-only 语义。
- P1-9 ps1 37e 补 HKCU Policies/CIS 19.x、Desktop、
  Internet Settings 代理、WinHTTP proxy、NetBT 接口键；
  37c 补 Wintrust/Internet Settings/WOW6432Node。
- P2-1 净化环境透传经校验 USERNAME/USERDOMAIN；
  P2-2 diag truncated 传递与 sc 截断判定；P2-3 ResumeThread
  查返回值；P2-4 CreatePipe 失败释放全部资源；
  P2-5 batch 参数 cmd 元字符拒绝。
- P2-6/7 reg 值行/pipe 字段截断返回特殊码，调用方经中央
  reg 采集失败记录降 UNSUPPORTED/partial 点名；
  P2-12 reg_dword 类 helper 复用 classify 三分类
  （缺失/采集失败/类型不符），scan 中央包装统一追加。
- P2-9 排队被中央防线拒绝累计记录（首个 argv[0]+原因），
  fix partial 合并明示，不再假报全修。
- P2-10 user_rights 注释与实际档位对齐；
  P2-11 Windows 危险项 defaults base 默认关、cp-core 起
  开放，模板 override 只做第二锁。
- P2-13 screen_lock 整串解析、类型不符单独报、SCRNSAVE.EXE
  存在性、Policies 全覆盖时不报 HKCU mismatch。
- P2-14~21 txn Windows 面：快照镜像验 SHA/大小、mirror
  路径含盘符、ADS/尾随点空格/保留名/8.3 短名拒绝、备份
  目录信任检查、FS_SET/APPEND 建父目录、dpkg audit 失败
  明示、rollback diag 释放、reg delete 逆操作值不存在视为
  已还原。
- P2-22 ps1 其余：.partial 清理与 partial 说明、Stop-Job
  杀原生子进程、baseline diff（域前缀/wildcard 转义/UTF-8/
  `[scenario] ; comment`/Get-Service 通配）、summary 索引含
  secedit/gpo/gpresult/scenario 副本、Reg-Tree 单次枚举
  分段计数、Test-Path ACL 假阴性区分、29-media 排除映射
  网络驱动器、scenario/ReadMe 大小写同名碰撞改名。

## 残余 MANUAL

- Mint/Win11/Server 真机未验（下午 Mint 测试、Win11 代
  Server）；ps1 未真机，本地化 reg 文案/ACL 探针待复核。
- mint_sources bad_enabled/lookalike/Signed-By/负 Pin 仍
  WARN 人工核对（不自动改信任面）。
- 域面 audit-only、SYSVOL/NETLOGON 只读不变；弱密码、
  user-session 桌面缺失等 MANUAL 项见 scan 明细。
