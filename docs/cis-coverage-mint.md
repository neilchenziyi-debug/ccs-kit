# CIS Linux Mint 22 Benchmark v1.0.0 覆盖对照（比赛目标 Mint 21）

> deep15 状态语义（五态）：**自动修**=已覆盖/新增且备注无 audit-only/MANUAL（幂等、备份/门控/防锁死守卫下自动修复）；**条件自动修**=备注含 cp/scenario/required/确认门条件，条件满足才修；**audit-only**=只审计报告不写（备注须给具体理由：无真机验证、伤 AD/DC/关键服务、固件/架构依赖等，恢复前置=真机验证或 scenario 声明）；**MANUAL**=授权用户/关键服务/取证等场景决定，工具只报告；**不适用**=平台/CP 冲突且备注给理由。头部计数已按表内状态列复核一致。

索引：cis-benchmarks-20261212/index/CIS_Linux_Mint_22_Benchmark_v1.0.0.recommendations.txt（249 条）。画像 cp-mint=Apache/LightDM，vsftpd 场景声明才保。

Mint 22→21 适用性差异要点（逐条已在表中标注，检查以存在性/可选参数兜底）：
- 基座：Mint 22=Ubuntu 24.04，Mint 21=Ubuntu 22.04；systemd 255 vs 249、OpenSSH 9.6 vs 8.9，本表条文在 21 上均有对应面，PQ kex 两者均不支持 mlkem768（Debian 表 5.1.23 同理）。
- apt 源格式：22 以 deb822 .sources 为主、21 以 .list 为主，apt_sources/mint_sources_policy 双格式解析。
- AppArmor unprivileged 限制参数（Ubuntu 24.04 内核面）21 无此 sysctl，sysctl 基线以 '?' 可选跳过。
- LightDM/Cinnamon、ufw、chrony(_chrony)、auditd、journald 条文 21/22 一致；ForwardToSyslog=no 为 Mint 口径（与 Debian yes 分叉，journald_persistent 按发行版判定）。
- Mint 22 基准无 sshd 章节（2.1.11 仅要求 openssh 不在用），CP 必需 SSH 故标不适用，sshd 加固按 Debian 章节同口径执行（cp scope 只判 PermitRootLogin）。

计数：共 249 条；已覆盖 147；新增 86；不适用 16。

状态口径：已覆盖=基线 35cc18b 已有检查/修复（含 audit-only/MANUAL 审计，备注注明）；新增=deep14 分片 F 本片补齐（检查扩展或新检查 cis_file_access）；不适用=CP 冲突/分区类无法事后改/伤关键服务/版本不支持，备注给理由。
通用守卫：fix 幂等、只收紧不放宽、required/scenario 声明豁免关键服务、防锁死可用管理员不变量优先、需重启项只写配置不重启（fstab/journald/rsyslog）；grub/bootloader 只查不改（audit-only/MANUAL）。

| 编号 | 摘要 | 状态 | check id / 理由 |
|---|---|---|---|
| 1.1.1.1 | Ensure cramfs kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules |
| 1.1.1.2 | Ensure freevxfs kernel module is not available | 已覆盖 | unused_fs_modules_disabled/kernel_modules |
| 1.1.1.3 | Ensure hfs kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules |
| 1.1.1.4 | Ensure hfsplus kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules |
| 1.1.1.5 | Ensure jffs2 kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules |
| 1.1.1.6 | Ensure overlay kernel module is not available (Automated) | 不适用 | overlay 容器依赖，同 Debian 理由 |
| 1.1.1.7 | Ensure squashfs kernel module is not available | 已覆盖 | kernel_modules/usb_storage_disabled（cp 仅 WARN） |
| 1.1.1.8 | Ensure udf kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules |
| 1.1.1.9 | Ensure usb-storage kernel module is not available | 已覆盖 | kernel_modules/usb_storage_disabled（cp 仅 WARN） |
| 1.1.1.10 | Ensure unused filesystems kernel modules are not | 已覆盖 | unused_fs_modules_disabled |
| 1.1.2.1.1 | Ensure /tmp is tmpfs or a separate partition (Automated) | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.1.2 | Ensure nodev option set on /tmp partition (Automated) | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.1.3 | Ensure nosuid option set on /tmp partition (Automated) | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.1.4 | Ensure noexec option set on /tmp partition (Automated) | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.2.1 | Ensure /dev/shm is tmpfs or a separate partition | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.2.2 | Ensure nodev option set on /dev/shm partition | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.2.3 | Ensure nosuid option set on /dev/shm partition | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.2.4 | Ensure noexec option set on /dev/shm partition | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.3.1 | Ensure separate partition exists for /home (Automated) | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.3.2 | Ensure nodev option set on /home partition (Automated) | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.3.3 | Ensure nosuid option set on /home partition (Automated) | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.4.1 | Ensure separate partition exists for /var (Automated) | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.4.2 | Ensure nodev option set on /var partition (Automated) | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.4.3 | Ensure nosuid option set on /var partition (Automated) | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.5.1 | Ensure separate partition exists for /var/tmp | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.5.2 | Ensure nodev option set on /var/tmp partition | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.5.3 | Ensure nosuid option set on /var/tmp partition | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.5.4 | Ensure noexec option set on /var/tmp partition | 已覆盖 | mount_options/mounts（fstab 选项，fix 只改 fstab 不重挂） |
| 1.1.2.6.1 | Ensure separate partition exists for /var/log (Automated) | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.6.2 | Ensure nodev option set on /var/log partition | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.6.3 | Ensure nosuid option set on /var/log partition | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.6.4 | Ensure noexec option set on /var/log partition | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.7.1 | Ensure separate partition exists for /var/log/audit | 已覆盖 | separate_partitions audit-only WARN（分区装机时决定，运行期不可事后改） |
| 1.1.2.7.2 | Ensure nodev option set on /var/log/audit partition | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.7.3 | Ensure nosuid option set on /var/log/audit partition | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.1.2.7.4 | Ensure noexec option set on /var/log/audit partition | 新增 | mount_options 扩 /home、/var、/var/log、/var/log/audit（有 fstab 条目才查/修） |
| 1.2.1.1 | Ensure GPG keys are configured (Manual) | 已覆盖 | mint_sources_policy/apt_sources（Mint 21 .list 与 Mint 22 .sources 均解析） |
| 1.2.1.2 | Ensure package manager repositories are configured | 已覆盖 | mint_sources_policy/apt_sources（Mint 21 .list 与 Mint 22 .sources 均解析） |
| 1.2.2.1 | Ensure updates, patches, and additional security software | 已覆盖 | updates/mintupdate_policy/unattended_upgrades |
| 1.2.2.2 | Ensure Automatic updates are configured (Automated) | 已覆盖 | updates/mintupdate_policy/unattended_upgrades |
| 1.3.1.1 | Ensure the apparmor packages are installed (Automated) | 已覆盖 | apparmor_status/security_tools |
| 1.3.1.2 | Ensure AppArmor is enabled in the bootloader | 已覆盖 | apparmor_status/grub 审计（apparmor=0 危险参数告警；Mint 21/22 默认启用） |
| 1.3.1.3 | Ensure all AppArmor Profiles are not disabled | 已覆盖 | apparmor_status（enforce/complain 计数） |
| 1.3.1.4 | Ensure all AppArmor Profiles are enforcing (Automated) | 已覆盖 | apparmor_status（enforce/complain 计数） |
| 1.4.1 | Ensure bootloader password is set (Automated) | 已覆盖 | bootloader_password audit-only |
| 1.4.2 | Ensure access to bootloader config is configured | 已覆盖 | permissions 报告 grub.cfg 0600 基线，fix audit-only/MANUAL，不自动 chmod/chown |
| 1.5.1 | Ensure randomize_va_space is configured (Automated) | 已覆盖 | sysctl 基线（ASLR/ptrace_scope/suid_dumpable） |
| 1.5.2 | Ensure ptrace_scope is configured (Automated) | 已覆盖 | sysctl 基线（ASLR/ptrace_scope/suid_dumpable） |
| 1.5.3 | Ensure suid_dumpable is configured (Automated) | 已覆盖 | sysctl 基线（ASLR/ptrace_scope/suid_dumpable） |
| 1.5.4 | Ensure core file size is configured (Automated) | 已覆盖 | coredump_disabled |
| 1.5.5 | Ensure prelink is not installed (Automated) | 已覆盖 | legacy_components |
| 1.5.6 | Ensure Automatic Error Reporting is configured (Automated) | 已覆盖 | legacy_components |
| 1.6.1 | Ensure /etc/motd is configured (Automated) | 已覆盖 | login_banners |
| 1.6.2 | Ensure /etc/issue is configured (Automated) | 已覆盖 | login_banners |
| 1.6.3 | Ensure /etc/issue.net is configured (Automated) | 已覆盖 | login_banners |
| 1.6.4 | Ensure access to /etc/motd is configured (Automated) | 新增 | permissions 基线补 motd/issue/issue.net 0644 |
| 1.6.5 | Ensure access to /etc/issue is configured (Automated) | 新增 | permissions 基线补 motd/issue/issue.net 0644 |
| 1.6.6 | Ensure access to /etc/issue.net is configured (Automated) | 新增 | permissions 基线补 motd/issue/issue.net 0644 |
| 1.7.1 | Ensure user list is not displayed (Automated) | 已覆盖 | lightdm_slick_security/login_screen_hardening（greeter-hide-users） |
| 1.7.2 | Ensure desktop screen locks when the user is idle | 已覆盖 | cinnamon_security/screen_lock（锁屏/idle） |
| 1.7.3 | Ensure desktop autorun-never is enabled (Automated) | 已覆盖 | screen_lock（autorun-never dconf） |
| 2.1.1 | Ensure autofs services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.2 | Ensure avahi daemon services are not in use (Automated) | 已覆盖 | services_deny cp purge（avahi/cups） |
| 2.1.3 | Ensure dhcp server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.4 | Ensure dns server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.5 | Ensure dnsmasq services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.6 | Ensure ftp server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.7 | Ensure ldap server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.8 | Ensure message access server services are not in use | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.9 | Ensure network file system services are not in use | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.10 | Ensure nis server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.11 | Ensure openssh server services are not in use | 不适用 | CP Mint SSH 为必需服务（required_services），停 openssh 伤关键服务；sshd 基线加固 |
| 2.1.12 | Ensure print server services are not in use (Automated) | 已覆盖 | services_deny cp purge（avahi/cups） |
| 2.1.13 | Ensure rpcbind services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.14 | Ensure rsync services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.15 | Ensure samba file server services are not in use | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.16 | Ensure snmp services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.17 | Ensure tftp server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.18 | Ensure web proxy server services are not in use | 新增 | services_deny 扩 squid（Mint deny 已有，共享清单补齐） |
| 2.1.19 | Ensure web server services are not in use (Automated) | 不适用 | CP Mint Apache 为必需服务绝不关停（svc_config 加固）；nginx 已在 Mint deny |
| 2.1.20 | Ensure xinetd services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required 声明豁免） |
| 2.1.21 | Ensure X window server services are not in use | 不适用 | CP Mint LightDM/桌面必需，停 X 伤关键服务 |
| 2.1.22 | Ensure mail transfer agents are configured for local-only | 已覆盖 | mta_local_only |
| 2.1.23 | Ensure only approved services are listening on a network | 已覆盖 | listening_ports/services_strict |
| 2.2.1 | Ensure nis client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 |
| 2.2.2 | Ensure rsh client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 |
| 2.2.3 | Ensure talk client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 |
| 2.2.4 | Ensure telnet client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 |
| 2.2.5 | Ensure ldap client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 |
| 2.2.6 | Ensure ftp client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 |
| 2.3.1.1 | Ensure a single time synchronization daemon is in use | 新增 | time_synchronization audit-only WARN（双守护进程） |
| 2.3.2.1 | Ensure systemd-timesyncd configured with authorized | 已覆盖 | time_synchronization |
| 2.3.2.2 | Ensure systemd-timesyncd is enabled and running | 已覆盖 | time_synchronization |
| 2.4.1.1 | Ensure cron daemon is enabled and active (Automated) | 新增 | cron_at_permissions 补 cron enable |
| 2.4.1.2 | Ensure access to /etc/crontab is configured (Automated) | 已覆盖 | cron_at_permissions |
| 2.4.1.3 | Ensure access to /etc/cron.hourly is configured | 已覆盖 | cron_at_permissions |
| 2.4.1.4 | Ensure access to /etc/cron.daily is configured (Automated) | 已覆盖 | cron_at_permissions |
| 2.4.1.5 | Ensure access to /etc/cron.weekly is configured | 已覆盖 | cron_at_permissions |
| 2.4.1.6 | Ensure access to /etc/cron.monthly is configured | 已覆盖 | cron_at_permissions |
| 2.4.1.7 | Ensure access to /etc/cron.yearly is configured | 新增 | cron_at_permissions 补 cron.yearly |
| 2.4.1.8 | Ensure access to /etc/cron.d is configured (Automated) | 已覆盖 | cron_at_permissions |
| 2.4.1.9 | Ensure access to crontab is configured (Automated) | 已覆盖 | cron_at_permissions |
| 2.4.2.1 | Ensure access to at is configured (Automated) | 已覆盖 | cron_at_permissions |
| 3.1.1 | Ensure IPv6 status is identified (Manual) | 不适用 | IPv6 场景决定（Manual），同 Debian 理由 |
| 3.1.2 | Ensure bluetooth services are not in use (Automated) | 已覆盖 | bluetooth_service/services_deny cp purge |
| 3.2.1 | Ensure dccp kernel module is not available (Automated) | 已覆盖 | kernel_modules（dccp/tipc/rds/sctp） |
| 3.2.2 | Ensure tipc kernel module is not available (Automated) | 已覆盖 | kernel_modules（dccp/tipc/rds/sctp） |
| 3.2.3 | Ensure rds kernel module is not available (Automated) | 已覆盖 | kernel_modules（dccp/tipc/rds/sctp） |
| 3.2.4 | Ensure sctp kernel module is not available (Automated) | 已覆盖 | kernel_modules（dccp/tipc/rds/sctp） |
| 3.3.1 | Ensure ip forwarding is disabled (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.2 | Ensure packet redirect sending is disabled (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.3 | Ensure bogus icmp responses are ignored (Automated) | 新增 | sysctl 基线补 icmp_ignore_bogus_error_responses=1 |
| 3.3.4 | Ensure broadcast icmp requests are ignored (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.5 | Ensure icmp redirects are not accepted (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.6 | Ensure secure icmp redirects are not accepted (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.7 | Ensure reverse path filtering is enabled (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.8 | Ensure source routed packets are not accepted | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.9 | Ensure suspicious packets are logged (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.10 | Ensure tcp syn cookies is enabled (Automated) | 已覆盖 | sysctl 基线（all 组；default 组本片补齐） |
| 3.3.11 | Ensure ipv6 router advertisements are not accepted | 新增 | sysctl 基线补 IPv6 accept_ra=0（all/default） |
| 4.1.1 | Ensure gufw package is installed (Automated) | 不适用 | gufw 为 GUI 前端非必需，ufw CLI 已覆盖（firewall/firewall_rules）；装 GUI 包无安全增益 |
| 4.1.2 | Ensure ufw service is enabled (Automated) | 已覆盖 | firewall/firewall_rules（ufw 启用） |
| 4.1.3 | Ensure ufw default incoming is configured (Automated) | 新增 | firewall_rules 补 ufw 默认策略 |
| 4.1.4 | Ensure ufw default routed is configured (Automated) | 新增 | firewall_rules 补 ufw 默认策略 |
| 5.1.1 | Ensure sudo is installed (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo |
| 5.1.2 | Ensure sudo commands use pty (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo |
| 5.1.3 | Ensure sudo log file exists (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo |
| 5.1.4 | Ensure users must provide password for privilege escalation | 已覆盖 | sudoers_hardening/nopasswd_sudo |
| 5.1.5 | Ensure re-authentication for privilege escalation is not | 已覆盖 | sudoers_hardening/nopasswd_sudo |
| 5.1.6 | Ensure sudo authentication timeout is configured | 已覆盖 | sudoers_hardening/nopasswd_sudo |
| 5.1.7 | Ensure access to the su command is restricted (Automated) | 已覆盖 | su_wheel_restriction（cp 禁用） |
| 5.2.1.1 | Ensure latest version of pam is installed (Automated) | 已覆盖 | updates/pwquality_config |
| 5.2.1.2 | Ensure latest version of libpam-modules is installed | 已覆盖 | updates/pwquality_config |
| 5.2.1.3 | Ensure latest version of libpam-pwquality is installed | 已覆盖 | updates/pwquality_config |
| 5.2.2.1 | Ensure pam_unix module is enabled (Automated) | 已覆盖 | pam 模块挂载语义（同 Debian） |
| 5.2.2.2 | Ensure pam_faillock module is enabled (Automated) | 已覆盖 | pam 模块挂载语义（同 Debian） |
| 5.2.2.3 | Ensure pam_pwquality module is enabled (Automated) | 已覆盖 | pam 模块挂载语义（同 Debian） |
| 5.2.2.4 | Ensure pam_pwhistory module is enabled (Automated) | 已覆盖 | pam 模块挂载语义（同 Debian） |
| 5.2.3.1.1 | Ensure password failed attempts lockout is configured | 已覆盖 | pam_lockout |
| 5.2.3.1.2 | Ensure password unlock time is configured (Automated) | 已覆盖 | pam_lockout |
| 5.2.3.1.3 | Ensure password failed attempts lockout includes root | 新增 | pam_lockout audit-only WARN even_deny_root |
| 5.2.3.2.1 | Ensure password number of changed characters is | 新增 | pwquality_config 补 difok |
| 5.2.3.2.2 | Ensure minimum password length is configured | 已覆盖 | pwquality_config |
| 5.2.3.2.3 | Ensure password complexity is configured (Manual) | 已覆盖 | pwquality_config |
| 5.2.3.2.4 | Ensure password same consecutive characters is | 已覆盖 | pwquality_config |
| 5.2.3.2.5 | Ensure password maximum sequential characters is | 新增 | pwquality_config 补 maxsequence |
| 5.2.3.2.6 | Ensure password dictionary check is enabled | 新增 | pwquality_config 补 dictcheck |
| 5.2.3.2.7 | Ensure password quality checking is enforced | 已覆盖 | pwquality_config |
| 5.2.3.2.8 | Ensure password quality is enforced for the root user | 新增 | pwquality_config 补 enforce_for_root |
| 5.2.3.3.1 | Ensure password history remember is configured | 已覆盖 | pam_pwhistory |
| 5.2.3.3.2 | Ensure password history is enforced for the root user | 不适用 | root 锁定口径，同 Debian 理由 |
| 5.2.3.3.3 | Ensure pam_pwhistory includes use_authtok | 已覆盖 | pam_pwhistory |
| 5.2.3.4.1 | Ensure pam_unix does not include nullok (Automated) | 已覆盖 | pam_unix_hardening |
| 5.2.3.4.2 | Ensure pam_unix does not include remember | 已覆盖 | pam_unix_hardening |
| 5.2.3.4.3 | Ensure pam_unix includes a strong password hashing | 已覆盖 | pam_unix_hardening |
| 5.2.3.4.4 | Ensure pam_unix includes use_authtok (Automated) | 已覆盖 | pam_unix_hardening |
| 5.3.1.1 | Ensure password expiration is configured (Automated) | 已覆盖 | passwd_policy/user_password_age |
| 5.3.1.2 | Ensure minimum password days is configured (Manual) | 已覆盖 | passwd_policy/user_password_age |
| 5.3.1.3 | Ensure password expiration warning days is configured | 已覆盖 | passwd_policy/user_password_age |
| 5.3.1.4 | Ensure strong password hashing algorithm is configured | 已覆盖 | password_hashing_algorithm |
| 5.3.1.5 | Ensure inactive password lock is configured (Automated) | 已覆盖 | account_inactivity_lock |
| 5.3.1.6 | Ensure all users last password change date is in the past | 新增 | accounts_hygiene audit WARN 未来改密日 |
| 5.3.2.1 | Ensure root is the only UID 0 account (Automated) | 已覆盖 | uid0/accounts_hygiene |
| 5.3.2.2 | Ensure root is the only GID 0 account (Automated) | 已覆盖 | uid0/accounts_hygiene |
| 5.3.2.3 | Ensure group root is the only GID 0 group (Automated) | 已覆盖 | uid0/accounts_hygiene |
| 5.3.2.4 | Ensure root account access is controlled (Automated) | 已覆盖 | root_lock |
| 5.3.2.5 | Ensure root path integrity (Automated) | 不适用 | root PATH MANUAL，同 Debian 理由 |
| 5.3.2.6 | Ensure root user umask is configured (Automated) | 已覆盖 | umask/default_umask |
| 5.3.2.7 | Ensure system accounts do not have a valid login shell | 已覆盖 | accounts_hygiene/hidden_users |
| 5.3.2.8 | Ensure accounts without a valid login shell are locked | 已覆盖 | accounts_hygiene/hidden_users |
| 5.3.3.1 | Ensure nologin is not listed in /etc/shells (Automated) | 新增 | accounts_hygiene 补 shells nologin 移除 |
| 5.3.3.2 | Ensure default user shell timeout is configured | 已覆盖 | shell_timeout_tmout |
| 5.3.3.3 | Ensure default user umask is configured (Automated) | 已覆盖 | umask/default_umask |
| 6.1.1.1 | Ensure journald service is enabled and active (Automated) | 已覆盖 | journald_persistent/log_health |
| 6.1.1.2 | Ensure journald log file access is configured (Manual) | 已覆盖 | log_file_permissions/logrotate_config |
| 6.1.1.3 | Ensure journald log file rotation is configured (Manual) | 已覆盖 | log_file_permissions/logrotate_config |
| 6.1.2.1.1 | Ensure systemd-journal-remote is installed (Automated) | 不适用 | journal-remote/upload 需远程日志主机与证书，CP 无此设施 |
| 6.1.2.1.2 | Ensure systemd-journal-upload authentication is | 不适用 | journal-remote/upload 需远程日志主机与证书，CP 无此设施 |
| 6.1.2.1.3 | Ensure systemd-journal-upload is enabled and active | 不适用 | journal-remote/upload 需远程日志主机与证书，CP 无此设施 |
| 6.1.2.1.4 | Ensure systemd-journal-remote service is not in use | 新增 | services_deny 扩 systemd-journal-remote/upload |
| 6.1.2.2 | Ensure journald ForwardToSyslog is disabled (Automated) | 新增 | journald_persistent 平台分叉 ForwardToSyslog=no（Mint 口径，与 Debian yes 不串台） |
| 6.1.2.3 | Ensure journald Compress is configured (Automated) | 已覆盖 | journald_persistent Compress/Storage |
| 6.1.2.4 | Ensure journald Storage is configured (Automated) | 已覆盖 | journald_persistent Compress/Storage |
| 6.1.3.1 | Ensure access to all logfiles has been configured | 已覆盖 | log_file_permissions |
| 6.2.1.1 | Ensure auditd packages are installed (Automated) | 已覆盖 | auditd_config/security_tools |
| 6.2.1.2 | Ensure auditd service is enabled and active (Automated) | 已覆盖 | auditd_config/security_tools |
| 6.2.1.3 | Ensure auditing for processes that start prior to auditd is | 已覆盖 | grub audit=1 审计，缺失 MANUAL，不自动改启动参数 |
| 6.2.1.4 | Ensure audit_backlog_limit is configured (Automated) | 新增 | grub 审计 audit_backlog_limit=8192，缺失 MANUAL，不自动追加/update-grub |
| 6.2.2.1 | Ensure audit log storage size is configured (Automated) | 新增 | auditd_config 数值下限 |
| 6.2.2.2 | Ensure audit logs are not automatically deleted | 已覆盖 | auditd_config keep_logs |
| 6.2.2.3 | Ensure system is disabled when audit logs are full | 不适用 | halt 停机与 CP 冲突，同 Debian 理由 |
| 6.2.2.4 | Ensure system warns when audit logs are low on space | 已覆盖 | auditd_config space_left 动作 |
| 6.2.3.1 | Ensure changes to system administration scope (sudoers) | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.2 | Ensure actions as another user are always logged | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.3 | Ensure events that modify the sudo log file are collected | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.4 | Ensure events that modify date and time information are | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.5 | Ensure events that modify the system's network | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.6 | Ensure use of privileged commands are collected | 不适用 | 特权命令逐机枚举，MANUAL（setuid 审计） |
| 6.2.3.7 | Ensure unsuccessful file access attempts are collected | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.8 | Ensure events that modify user/group information are | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.9 | Ensure discretionary access control permission | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.10 | Ensure successful file system mounts are collected | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.11 | Ensure session initiation information is collected | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.12 | Ensure login and logout events are collected | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.13 | Ensure file deletion events by users are collected | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.14 | Ensure events that modify the system's Mandatory | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.15 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.16 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.17 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.18 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.19 | Ensure kernel module loading unloading and | 新增 | auditd_rules 扩 CIS 规则组 |
| 6.2.3.20 | Ensure the audit configuration is immutable (Automated) | 不适用 | -e 2 不可变与 CP 迭代冲突 |
| 6.2.3.21 | Ensure the running and on disk configuration is the same | 不适用 | 运行/磁盘一致性重启后 MANUAL 核 |
| 6.2.4.1 | Ensure audit log files mode is configured (Automated) | 新增 | cis_file_access |
| 6.2.4.2 | Ensure audit log files owner is configured (Automated) | 新增 | cis_file_access |
| 6.2.4.3 | Ensure audit log files group owner is configured | 新增 | cis_file_access |
| 6.2.4.4 | Ensure the audit log file directory mode is configured | 新增 | cis_file_access |
| 6.2.4.5 | Ensure audit configuration files mode is configured | 新增 | cis_file_access |
| 6.2.4.6 | Ensure audit configuration files owner is configured | 新增 | cis_file_access |
| 6.2.4.7 | Ensure audit configuration files group owner is configured | 新增 | cis_file_access |
| 6.2.4.8 | Ensure audit tools mode is configured (Automated) | 新增 | cis_file_access |
| 6.2.4.9 | Ensure audit tools owner is configured (Automated) | 新增 | cis_file_access |
| 6.2.4.10 | Ensure audit tools group owner is configured | 新增 | cis_file_access |
| 6.3.1 | Ensure AIDE is installed (Automated) | 已覆盖 | aide_integrity |
| 6.3.2 | Ensure filesystem integrity is regularly checked (Automated) | 新增 | aide_integrity 自动写 aidecheck systemd timer 并启用（deep16） |
| 6.3.3 | Ensure cryptographic mechanisms are used to protect the | 不适用 | 审计工具加密保护 MANUAL |
| 7.1.1 | Ensure access to /etc/passwd is configured (Automated) | 已覆盖 | permissions |
| 7.1.2 | Ensure access to /etc/passwd- is configured (Automated) | 已覆盖 | permissions |
| 7.1.3 | Ensure access to /etc/group is configured (Automated) | 已覆盖 | permissions |
| 7.1.4 | Ensure access to /etc/group- is configured (Automated) | 已覆盖 | permissions |
| 7.1.5 | Ensure access to /etc/shadow is configured (Automated) | 已覆盖 | permissions |
| 7.1.6 | Ensure access to /etc/shadow- is configured (Automated) | 已覆盖 | permissions |
| 7.1.7 | Ensure access to /etc/gshadow is configured (Automated) | 已覆盖 | permissions |
| 7.1.8 | Ensure access to /etc/gshadow- is configured (Automated) | 已覆盖 | permissions |
| 7.1.9 | Ensure access to /etc/shells is configured (Automated) | 新增 | permissions 补 shells/opasswd |
| 7.1.10 | Ensure access to /etc/security/opasswd is configured | 新增 | permissions 补 shells/opasswd |
| 7.1.11 | Ensure world writable files and directories are secured | 已覆盖 | world_writable_files/world_writable_dirs_sticky |
| 7.1.12 | Ensure no files or directories without an owner and a group | 已覆盖 | unowned_files |
| 7.1.13 | Ensure SUID and SGID files are reviewed (Manual) | 已覆盖 | setuid audit |
| 7.2.1 | Ensure accounts in /etc/passwd use shadowed passwords | 已覆盖 | accounts_hygiene/empty_password_fields |
| 7.2.2 | Ensure /etc/shadow password fields are not empty | 已覆盖 | accounts_hygiene/empty_password_fields |
| 7.2.3 | Ensure all groups in /etc/passwd exist in /etc/group | 新增 | accounts_hygiene audit 主组存在 |
| 7.2.4 | Ensure shadow group is empty (Automated) | 新增 | accounts_hygiene shadow 组清空 |
| 7.2.5 | Ensure no duplicate UIDs exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.6 | Ensure no duplicate GIDs exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.7 | Ensure no duplicate user names exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.8 | Ensure no duplicate group names exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.9 | Ensure local interactive user home directories are | 已覆盖 | home_directory_perms |
| 7.2.10 | Ensure local interactive user dot files access is configured | 已覆盖 | home_dotfiles_perms |
