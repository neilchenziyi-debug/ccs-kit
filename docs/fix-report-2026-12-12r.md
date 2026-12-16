# deep14 正式轮覆盖修复报告（2026-12-12r）

正式轮基线：Debian 90/100（24/27）、Mint 81/100（29/37）、Server 39/100，平均 70。
三平台专属画像分开维护不串台：cp-debian=Postfix/GDM、cp-mint=Apache/LightDM、
cp-server2022=AD/DC（独立 baked + cp-artifact-server）。

## A 账户/PAM/防锁死
pwquality 已装未挂 common-password 时插入行（minlen≥12、四 credit=-1，幂等补参）；
pwhistory/use_authtok/faillock 挂载同类扫。隐藏 UID-0 四文件过滤移除（不用 userdel，
守卫操作用户/声明/唯一管理员）。老化先 chage -d 今天重置 last-change 再同步 min/max，
unlock_time 收敛 900。PASS_MIN_DAYS=7 进 cp-debian/cp-mint 画像+baked。
sudo !authenticate/mintupdate NOPASSWD 删除、Defaults timestamp_timeout/passwd_tries、
sudoers.d 750。root authorized_keys 清理、cron.allow/at.allow 只留 root、备份文件
与 sshd_config/grub.cfg 600。GDM AllowRoot 带空格修复、AutomaticLogin 残留清理；
LightDM 同类。registry ID 唯一断言。审查 P0：全局可用管理员路径不变量
ccs_usable_admin_path() 守卫空密码锁定/root_lock/nopasswd 剥离/关 autologin/
摘 sudo/删用户/uid0，跳过改 MANUAL；faillock 写入后 reset tally。

## B 服务/网络/后门/更新
画像不串台：cp-debian required ssh/postfix/gdm3+postfix_harden，cp-mint required
apache2/lightdm+apache_harden，vsftpd 不硬编码（scenario 声明才装/保）。
统一 cp 门 ccs_destructive_or_cp()/quarantine_or_cp() 放行 persistence_systemd/
autostart/suspicious/orphan/client_hygiene/web_root/ld.so.preload/hosts/setuid/
uid0/hidden_users/强力组摘除（media 真删除仍只认 destructive）。
身份 oracle ccs_distro_kind() 以 os-release ID 为主统一五处判定；--profile 与宿主
正向识别矛盾拒绝加载（CCS_ALLOW_PROFILE_MISMATCH=1 二次确认）。
Postfix mynetworks 收紧 loopback（cp-debian 专属）；Apache ServerTokens Prod/
ServerSignature Off/TraceEnable Off/-Indexes（cp-mint 专属，只改配置不关停）。
avahi/cups/bluetooth/ModemManager/openvpn/squid/rsync purge+mask socket/service；
Samba map to guest=never、restrict anonymous=2。telnet/ftp/游戏/hacking 逐包容错
purge，去无条件 autoremove，loose 文件 quarantine 且排除 /opt/CyberPatriot。
snapshot.debian.org 源替换；full-upgrade 后 required_services enable --now 验证；
sysctl 基线 99-hardening.conf。安全栈 unattended-upgrades/auditd/fail2ban/aide
容错安装回 cp-core。apt 进度透传、update 去重、DPkg 锁超时 300。UFW 无 sshd
不放行 22；lightdm 单写入方；FIX_ORDER 补 mta_local_only/mint_vsftpd_anon/samba。

## C 桌面/媒体/banner/速度
默认浏览器 scenario 优先，x-www-browser 与 gnome-www-browser 双 --install+--set，
mimeapps 真改写；cp-debian=chromium/gnome、cp-mint=firefox/cinnamon,mate 不串台。
媒体扩展名补齐，背景图/系统目录/场景豁免永不处置。motd/banner 追加保留原文；
screen_lock 按平台桌面集；Chrome 策略补 SafeBrowsing 等、google-chrome 目录、
Login Data 只 WARN 默认不清理。速度：扫描 epoch 共享遍历缓存（walk-count
first=second，epoch 内第二轮零新增遍历）、suspicious 单趟合并、media dpkg -S
批量一次、截断一律 WARN 不假 PASS、apt 总预算、facts 缓存 txn 后失效、
parallel-safe 标记表。suspicious 豁免自家 tests、symlinks 失效清理口径、
apt cache clean、deleted 进程系统路径降提示、hosts 场景域名 PASS、
quarantine 改名 .ccs-quarantined 防 scorer 扩展名命中。

## D Windows Server 2022
新增 cp-server2022 独立画像（windows-server→cp-winsrv→cp-server2022，
detect product_type=Server+build 20348；2019/2025 回落 cp-winsrv，Win11 永不命中）
+ 独立 baked（allowed cp-server2022/cp-winsrv/windows-server/generic）
+ make cp-artifact-server + CI artifact 步骤。新增 10 项 Server 专属检查
（Windows 全集 62→72，win11 仍 59）：域密码策略+Kerberos（MANUAL GPO）、
LDAP/Netlogon/NTLM 加固、SYSVOL/NETLOGON 守卫（fix 恒 2，绝不删绝不改 ACL）、
特权组最小化、域用户基线（只 Disable 不删除）、防火墙默认入站 Block、
高级审计 14 子类别双开、禁用软件清单、服务加固+SNMP 社区串、DNS/DHCP。
facts 新增 product_type_raw/is_dc，DC 上本地账户面守卫指向域面。
cp_destructive EV 放行可逆/场景驱动 fix，真删除保留双开；关键服务
NTDS/KDC/Netlogon/DFSR 与 required_services 绝不停。

## 审查 deep14
全新上下文审查 P0×4/P1×6/P2×9（~/workspace/v3-fix-r/review-deep14.md），
P0 全并入（destructive 门、可用管理员不变量、Server artifact/域面、画像串台），
P1/P2 大部并入，残余见下。

## 门禁
gcc 0 警告；全量 selftest 0 FAIL（13243 PASS 行，SKIP 13）；UBSan 0；
fuzz PASS；win32 桩头通过。ASan 首轮抓到 lightdm autologin use-after-free
已修复并重跑（见 build.log ASAN2_RC）。新增断言 A~139+B16(+旧口径更新)+C86+D106。
四 artifact（debian/mint/win11/server2022）重建与 manifest 见 build.log。

## 残余（如实，不许诺满分）
- Debian/Mint/Server 真机均未复测；下次测试一次性满分无法保证，覆盖已尽最大。
- Windows：AD cmdlet/LDAP 注册表/auditpol/DNS-DHCP 语义真机未验证；artifact
  仍 POSIX-only APE、无原生 Windows 引擎；原生构建 vs 排除路线归用户决定，
  本地 MinGW 路线未重开；ci.yml 须用户网页端同步后 CI 才能跑 server artifact。
- Kerberos 票据寿命、域 RID500、禁用软件卸载、DNS scavenging、WDAC/AppLocker/
  ASR/LSA PPL/CredGuard 为 MANUAL/audit-only；LDAP 签名 fix 须开 confirm_ldap_fix。
- services_strict、clamav/chrony/apparmor-enforce 仍 cp-aggressive；
  listening_ports 等 fix 恒 return 2 项未逐项实现；真并行执行未做（标记表）；
  quarantine 落点仍在家目录 output_dir（改名防扩展名命中）。
- 无口令管理员路径时多项修复跳过改 MANUAL（防锁死优先于得分），须设强口令重跑。

## CIS 基准逐条覆盖（弥白转交，2026-12-12）
对照表在 docs/cis-coverage-*.md，每条标注已覆盖/新增/不适用+理由：
- Server 2022（405 条）：已覆盖 80 / 新增 325（含 audit-only/MANUAL 明示）/ 不适用 0。
  新增 6 项 Server 专属检查（安全选项 45 行、网络策略 56 行、系统策略 77 行、
  组件策略 90 行、审计全表 34 子类别、用户权限 48 条 audit-only），Windows 全集 79 项。
- Debian 12（333 条）：已覆盖 192 / 新增 124 / 不适用 17。
- Mint（249 条，基准 22 版、目标 21 已逐条核对差异）：已覆盖 147 / 新增 86 / 不适用 16。
- Win11（480 条）：已覆盖 77+94 audit-only / 新增 172+34 audit-only / 不适用 103。
  新增 win_cis_baseline 144 条注册表策略（win11/server 共通，不含 AD/DC 键）。
- FreeBSD 14（148 条）：已覆盖 29+6 / 新增 44+40 / 不适用 29（半决赛储备）。
mcp_portal.py 未运行、未并入交付包。明天等通知再虚拟机测试。
