# CIS Debian Linux 12 Benchmark v2.0.0 覆盖对照（ccs-kit v3 deep14 分片 F）

> deep15 状态语义（五态）：**自动修**=已覆盖/新增且备注无 audit-only/MANUAL（幂等、备份/门控/防锁死守卫下自动修复）；**条件自动修**=备注含 cp/scenario/required/确认门条件，条件满足才修；**audit-only**=只审计报告不写（备注须给具体理由：无真机验证、伤 AD/DC/关键服务、固件/架构依赖等，恢复前置=真机验证或 scenario 声明）；**MANUAL**=授权用户/关键服务/取证等场景决定，工具只报告；**不适用**=平台/CP 冲突且备注给理由。头部计数已按表内状态列复核一致。

索引：cis-benchmarks-20261212/index/CIS_Debian_Linux_12_Benchmark_v2.0.0.recommendations.txt（333 条，摘要为索引截断标题）。画像 cp-debian=Postfix/GDM，required_services 预声明 ssh/postfix/gdm3。

计数：共 333 条；已覆盖 192；新增 124；不适用 17。

状态口径：已覆盖=基线 35cc18b 已有检查/修复（含 audit-only/MANUAL 审计，备注注明）；新增=deep14 分片 F 本片补齐（检查扩展或新检查 cis_file_access）；不适用=CP 冲突/分区类无法事后改/伤关键服务/版本不支持，备注给理由。
通用守卫：fix 幂等、只收紧不放宽、required/scenario 声明豁免关键服务、防锁死可用管理员不变量优先、需重启项只写配置不重启（fstab/journald/rsyslog）；grub/bootloader 只查不改（audit-only/MANUAL）。

| 编号 | 摘要 | 状态 | check id / 理由 |
|---|---|---|---|
| 1.1.1.1 | Ensure cramfs kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules（install /bin/true） |
| 1.1.1.2 | Ensure freevxfs kernel module is not available | 已覆盖 | unused_fs_modules_disabled/kernel_modules（install /bin/true） |
| 1.1.1.3 | Ensure hfs kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules（install /bin/true） |
| 1.1.1.4 | Ensure hfsplus kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules（install /bin/true） |
| 1.1.1.5 | Ensure jffs2 kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules（install /bin/true） |
| 1.1.1.6 | Ensure overlay kernel module is not available (Automated) | 不适用 | overlay 为容器运行时依赖，默认拉黑弄坏 Docker/Podman；kernel_modules 显式排除，配置可显式加入 |
| 1.1.1.7 | Ensure squashfs kernel module is not available | 已覆盖 | kernel_modules/usb_storage_disabled（cp 画像仅 WARN：snap/U 盘取证依赖，不自动禁用） |
| 1.1.1.8 | Ensure udf kernel module is not available (Automated) | 已覆盖 | unused_fs_modules_disabled/kernel_modules（install /bin/true） |
| 1.1.1.9 | Ensure firewire-core kernel module is not available | 已覆盖 | kernel_modules（firewire-core）/unused_fs_modules_disabled |
| 1.1.1.10 | Ensure usb-storage kernel module is not available | 已覆盖 | kernel_modules/usb_storage_disabled（cp 画像仅 WARN：snap/U 盘取证依赖，不自动禁用） |
| 1.1.1.11 | Ensure unused filesystems kernel modules are not | 已覆盖 | kernel_modules（firewire-core）/unused_fs_modules_disabled |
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
| 1.2.1.1 | Ensure the source.list and .source files use the Signed-By | 已覆盖 | debian_security_sources/apt_sources（Signed-By/安全源形态） |
| 1.2.1.2 | Ensure weak dependencies are configured (Automated) | 新增 | apt_sources audit-only WARN（关 Recommends 影响 CP 必需软件安装，不自动修） |
| 1.2.1.3 | Ensure access to gpg key files are configured | 新增 | cis_file_access（目录内文件权限只收紧） |
| 1.2.1.4 | Ensure access to /etc/apt/trusted.gpg.d directory is | 新增 | permissions 基线补 apt 目录（trusted.gpg.d/auth.conf.d/keyrings/sources.list.d） |
| 1.2.1.5 | Ensure access to /etc/apt/auth.conf.d directory is | 新增 | permissions 基线补 apt 目录（trusted.gpg.d/auth.conf.d/keyrings/sources.list.d） |
| 1.2.1.6 | Ensure access to files in the /etc/apt/auth.conf.d/ directory | 新增 | cis_file_access（目录内文件权限只收紧） |
| 1.2.1.7 | Ensure access to /usr/share/keyrings directory is | 新增 | permissions 基线补 apt 目录（trusted.gpg.d/auth.conf.d/keyrings/sources.list.d） |
| 1.2.1.8 | Ensure access to /etc/apt/sources.list.d directory is | 新增 | permissions 基线补 apt 目录（trusted.gpg.d/auth.conf.d/keyrings/sources.list.d） |
| 1.2.1.9 | Ensure access to files in /etc/apt/sources.list.d are | 新增 | cis_file_access（目录内文件权限只收紧） |
| 1.2.2.1 | Ensure updates, patches, and additional security software | 已覆盖 | updates/unattended_upgrades |
| 1.3.1.1 | Ensure apparmor packages are installed (Automated) | 已覆盖 | apparmor_status/security_tools（装包+enable） |
| 1.3.1.2 | Ensure AppArmor is enabled (Automated) | 已覆盖 | apparmor_status/security_tools（装包+enable） |
| 1.3.1.3 | Ensure all AppArmor Profiles are enforcing (Automated) | 已覆盖 | debian_apparmor_enforce/apparmor_status（cp-aggressive 档 enforce） |
| 1.3.1.4 | Ensure apparmor_restrict_unprivileged_unconfined is | 已覆盖 | sysctl 基线 ?kernel.apparmor_restrict_unprivileged_unconfined=1（可选参数） |
| 1.4.1 | Ensure bootloader password is set (Automated) | 已覆盖 | bootloader_password audit-only（PBKDF2 口令须人工交互设置，不自动排队） |
| 1.4.2 | Ensure access to bootloader config is configured | 已覆盖 | permissions 报告 grub.cfg 0600 基线，fix audit-only/MANUAL，不自动 chmod/chown |
| 1.5.1 | Ensure fs.protected_hardlinks is configured (Automated) | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.2 | Ensure fs.protected_symlinks is configured (Automated) | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.3 | Ensure kernel.yama.ptrace_scope is configured | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.4 | Ensure fs.suid_dumpable is configured (Automated) | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.5 | Ensure kernel.dmesg_restrict is configured (Automated) | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.6 | Ensure prelink is not installed (Automated) | 已覆盖 | legacy_components（prelink/apport/whoopsie） |
| 1.5.7 | Ensure Automatic Error Reporting is configured (Automated) | 已覆盖 | legacy_components（prelink/apport/whoopsie） |
| 1.5.8 | Ensure kernel.kptr_restrict is configured (Automated) | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.9 | Ensure kernel.randomize_va_space is configured | 已覆盖 | sysctl 基线（protected_*/ptrace_scope/suid_dumpable/dmesg/kptr/ASLR） |
| 1.5.10 | Ensure core file size is configured (Automated) | 已覆盖 | coredump_disabled（limits+coredump.conf Storage/ProcessSizeMax） |
| 1.5.11 | Ensure systemd-coredump ProcessSizeMax is configured | 已覆盖 | coredump_disabled（limits+coredump.conf Storage/ProcessSizeMax） |
| 1.5.12 | Ensure systemd-coredump Storage is configured | 已覆盖 | coredump_disabled（limits+coredump.conf Storage/ProcessSizeMax） |
| 1.6.1 | Ensure /etc/motd is configured (Automated) | 已覆盖 | login_banners |
| 1.6.2 | Ensure /etc/issue is configured (Automated) | 已覆盖 | login_banners |
| 1.6.3 | Ensure /etc/issue.net is configured (Automated) | 已覆盖 | login_banners |
| 1.6.4 | Ensure pam_motd is configured (Automated) | 新增 | login_banners 自动追加 session optional pam_motd.so（deep16，备份/回滚） |
| 1.6.5 | Ensure sshd warning Banner is configured (Automated) | 已覆盖 | sshd Banner=/etc/issue.net（cp scope 只 WARN） |
| 1.6.6 | Ensure access to /etc/motd is configured (Automated) | 新增 | permissions 基线补 motd/issue/issue.net 0644（banner 文件同口径） |
| 1.6.7 | Ensure access to /etc/issue is configured (Automated) | 新增 | permissions 基线补 motd/issue/issue.net 0644（banner 文件同口径） |
| 1.6.8 | Ensure access to /etc/issue.net is configured (Automated) | 新增 | permissions 基线补 motd/issue/issue.net 0644（banner 文件同口径） |
| 1.6.9 | Ensure access to pam_motd file is configured (Automated) | 新增 | login_banners 自动追加 session optional pam_motd.so（deep16，备份/回滚） |
| 1.6.10 | Ensure access to sshd warning banner is configured | 新增 | permissions 基线补 motd/issue/issue.net 0644（banner 文件同口径） |
| 1.7.1 | Ensure GDM login banner is configured (Automated) | 已覆盖 | gdm3_security/login_screen_hardening（banner/user-list/XDMCP/Xwayland） |
| 1.7.2 | Ensure GDM disable-user-list is configured (Automated) | 已覆盖 | gdm3_security/login_screen_hardening（banner/user-list/XDMCP/Xwayland） |
| 1.7.3 | Ensure GDM screen lock is configured (Automated) | 已覆盖 | screen_lock/debian_desktop_session_policy（锁屏/automount/autorun-never） |
| 1.7.4 | Ensure GDM automount is configured (Automated) | 已覆盖 | screen_lock/debian_desktop_session_policy（锁屏/automount/autorun-never） |
| 1.7.5 | Ensure GDM autorun-never is configured (Automated) | 已覆盖 | screen_lock/debian_desktop_session_policy（锁屏/automount/autorun-never） |
| 1.7.6 | Ensure XDMCP is not enabled (Automated) | 已覆盖 | gdm3_security/login_screen_hardening（banner/user-list/XDMCP/Xwayland） |
| 1.7.7 | Ensure Xwayland is configured (Automated) | 已覆盖 | gdm3_security/login_screen_hardening（banner/user-list/XDMCP/Xwayland） |
| 2.1.1 | Ensure autofs services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.2 | Ensure mail transfer agents are configured for local-only | 已覆盖 | mta_local_only（Postfix 仅本地，cp-debian 画像） |
| 2.1.3 | Ensure avahi daemon services are not in use (Automated) | 已覆盖 | services_deny cp purge+mask（avahi/cups/rsync） |
| 2.1.4 | Ensure only approved services are listening on a network | 已覆盖 | listening_ports/services_strict |
| 2.1.5 | Ensure dhcp server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.6 | Ensure web server services are not in use (Automated) | 已覆盖 | services_deny Debian 附加 apache2/vsftpd（AK 口径） |
| 2.1.7 | Ensure dns server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.8 | Ensure ftp server services are not in use (Automated) | 已覆盖 | services_deny Debian 附加 apache2/vsftpd（AK 口径） |
| 2.1.9 | Ensure dnsmasq services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.10 | Ensure ldap server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.11 | Ensure message access server services are not in use | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.12 | Ensure network file system services are not in use | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.13 | Ensure nis server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.14 | Ensure print server services are not in use (Automated) | 已覆盖 | services_deny cp purge+mask（avahi/cups/rsync） |
| 2.1.15 | Ensure rpcbind services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.16 | Ensure rsync services are not in use (Automated) | 已覆盖 | services_deny cp purge+mask（avahi/cups/rsync） |
| 2.1.17 | Ensure samba file server services are not in use | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.18 | Ensure snmp services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.19 | Ensure telnet server services are not in use (Automated) | 已覆盖 | services_deny telnet/rsh 族 |
| 2.1.20 | Ensure tftp server services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.21 | Ensure web proxy server services are not in use | 新增 | services_deny 扩 squid（cp purge 已有，共享清单补齐） |
| 2.1.22 | Ensure xinetd services are not in use (Automated) | 新增 | services_deny 扩 CIS 服务面（required/business 声明豁免，关键服务绝不停） |
| 2.1.23 | Ensure X window server services are not in use | 不适用 | CP Debian 桌面/GDM 为必需服务（required_services 声明），停 X 伤关键服务 |
| 2.2.1 | Ensure nis client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 purge（required 声明豁免） |
| 2.2.2 | Ensure rsh client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 purge（required 声明豁免） |
| 2.2.3 | Ensure talk client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 purge（required 声明豁免） |
| 2.2.4 | Ensure telnet client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 purge（required 声明豁免） |
| 2.2.5 | Ensure ldap client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 purge（required 声明豁免） |
| 2.2.6 | Ensure ftp client is not installed (Automated) | 新增 | legacy_components 扩不安全客户端包 purge（required 声明豁免） |
| 2.3.1.1 | Ensure a single time synchronization daemon is in use | 新增 | time_synchronization audit-only WARN（双守护进程不自动停，防跳时钟） |
| 2.3.2.1 | Ensure systemd-timesyncd configured with authorized | 已覆盖 | time_synchronization（chrony/timesyncd 源+启用；cp-aggressive 装 chrony） |
| 2.3.2.2 | Ensure systemd-timesyncd is enabled and running | 已覆盖 | time_synchronization（chrony/timesyncd 源+启用；cp-aggressive 装 chrony） |
| 2.3.3.1 | Ensure chrony is configured (Automated) | 已覆盖 | time_synchronization（chrony/timesyncd 源+启用；cp-aggressive 装 chrony） |
| 2.3.3.2 | Ensure chrony is running as user _chrony (Automated) | 新增 | time_synchronization audit-only WARN（chrony user=_chrony，改用户须重启+属主迁移） |
| 2.3.3.3 | Ensure chrony is enabled and running (Automated) | 已覆盖 | time_synchronization（chrony/timesyncd 源+启用；cp-aggressive 装 chrony） |
| 2.4.1.1 | Ensure cron daemon is enabled and active (Automated) | 新增 | cron_at_permissions 补 cron 服务 enable |
| 2.4.1.2 | Ensure access to /etc/crontab is configured (Automated) | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.1.3 | Ensure access to /etc/cron.hourly is configured | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.1.4 | Ensure access to /etc/cron.daily is configured (Automated) | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.1.5 | Ensure access to /etc/cron.weekly is configured | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.1.6 | Ensure access to /etc/cron.monthly is configured | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.1.7 | Ensure access to /etc/cron.yearly is configured | 新增 | cron_at_permissions 补 /etc/cron.yearly 0700 |
| 2.4.1.8 | Ensure access to /etc/cron.d is configured (Automated) | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.1.9 | Ensure access to crontab is configured (Automated) | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 2.4.2.1 | Ensure access to at is configured (Automated) | 已覆盖 | cron_at_permissions（0700/0600+cron.allow/at.allow 仅 root） |
| 3.1.1 | Ensure IPv6 status is identified (Manual) | 不适用 | IPv6 启用与否属场景决定（Manual）；sysctl 已对 IPv6 参数加固，listening_ports 审计监听面 |
| 3.1.2 | Ensure wireless interfaces are not available (Automated) | 不适用 | 无线接口属硬件/场景面（CP 虚拟机无无线或可能需无线），人工确认；bluetooth 已覆盖 |
| 3.1.3 | Ensure bluetooth services are not in use (Automated) | 已覆盖 | bluetooth_service/services_deny cp purge |
| 3.2.1 | Ensure atm kernel module is not available (Automated) | 已覆盖 | kernel_modules（atm/can/dccp/rds/sctp/tipc） |
| 3.2.2 | Ensure can kernel module is not available (Automated) | 已覆盖 | kernel_modules（atm/can/dccp/rds/sctp/tipc） |
| 3.2.3 | Ensure dccp kernel module is not available (Automated) | 已覆盖 | kernel_modules（atm/can/dccp/rds/sctp/tipc） |
| 3.2.4 | Ensure rds kernel module is not available (Automated) | 已覆盖 | kernel_modules（atm/can/dccp/rds/sctp/tipc） |
| 3.2.5 | Ensure sctp kernel module is not available (Automated) | 已覆盖 | kernel_modules（atm/can/dccp/rds/sctp/tipc） |
| 3.2.6 | Ensure tipc kernel module is not available (Automated) | 已覆盖 | kernel_modules（atm/can/dccp/rds/sctp/tipc） |
| 3.3.1.1 | Ensure net.ipv4.ip_forward is configured (Automated) | 已覆盖 | sysctl 基线 |
| 3.3.1.2 | Ensure net.ipv4.conf.all.forwarding is configured | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.3 | Ensure net.ipv4.conf.default.forwarding is configured | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.4 | Ensure net.ipv4.conf.all.send_redirects is configured | 已覆盖 | sysctl 基线 |
| 3.3.1.5 | Ensure net.ipv4.conf.default.send_redirects is configured | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.6 | Ensure net.ipv4.icmp_ignore_bogus_error_responses is | 新增 | sysctl 基线补 icmp_ignore_bogus_error_responses=1 |
| 3.3.1.7 | Ensure net.ipv4.icmp_echo_ignore_broadcasts is | 已覆盖 | sysctl 基线 |
| 3.3.1.8 | Ensure net.ipv4.conf.all.accept_redirects is configured | 已覆盖 | sysctl 基线 |
| 3.3.1.9 | Ensure net.ipv4.conf.default.accept_redirects is | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.10 | Ensure net.ipv4.conf.all.secure_redirects is configured | 已覆盖 | sysctl 基线 |
| 3.3.1.11 | Ensure net.ipv4.conf.default.secure_redirects is | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.12 | Ensure net.ipv4.conf.all.rp_filter is configured | 已覆盖 | sysctl 基线 |
| 3.3.1.13 | Ensure net.ipv4.conf.default.rp_filter is configured | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.14 | Ensure net.ipv4.conf.all.accept_source_route is | 已覆盖 | sysctl 基线 |
| 3.3.1.15 | Ensure net.ipv4.conf.default.accept_source_route is | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.16 | Ensure net.ipv4.conf.all.log_martians is configured | 已覆盖 | sysctl 基线 |
| 3.3.1.17 | Ensure net.ipv4.conf.default.log_martians is configured | 新增 | sysctl 基线补 forwarding/default 组（可选参数） |
| 3.3.1.18 | Ensure net.ipv4.tcp_syncookies is configured | 已覆盖 | sysctl 基线 |
| 3.3.2.1 | Ensure net.ipv6.conf.all.forwarding is configured | 新增 | sysctl 基线补 IPv6 forwarding/default/accept_ra（可选参数） |
| 3.3.2.2 | Ensure net.ipv6.conf.default.forwarding is configured | 新增 | sysctl 基线补 IPv6 forwarding/default/accept_ra（可选参数） |
| 3.3.2.3 | Ensure net.ipv6.conf.all.accept_redirects is configured | 已覆盖 | sysctl 基线 IPv6 accept_redirects/accept_source_route |
| 3.3.2.4 | Ensure net.ipv6.conf.default.accept_redirects is | 新增 | sysctl 基线补 IPv6 forwarding/default/accept_ra（可选参数） |
| 3.3.2.5 | Ensure net.ipv6.conf.all.accept_source_route is | 已覆盖 | sysctl 基线 IPv6 accept_redirects/accept_source_route |
| 3.3.2.6 | Ensure net.ipv6.conf.default.accept_source_route is | 新增 | sysctl 基线补 IPv6 forwarding/default/accept_ra（可选参数） |
| 3.3.2.7 | Ensure net.ipv6.conf.all.accept_ra is configured | 新增 | sysctl 基线补 IPv6 forwarding/default/accept_ra（可选参数） |
| 3.3.2.8 | Ensure net.ipv6.conf.default.accept_ra is configured | 新增 | sysctl 基线补 IPv6 forwarding/default/accept_ra（可选参数） |
| 4.1.1 | Ensure ufw is installed (Automated) | 已覆盖 | firewall/firewall_rules（ufw 启用，关键端口先放行） |
| 4.1.2 | Ensure ufw service is configured (Automated) | 已覆盖 | firewall/firewall_rules（ufw 启用，关键端口先放行） |
| 4.1.3 | Ensure ufw incoming default is configured (Automated) | 新增 | firewall_rules 补 ufw 默认策略 deny incoming/allow outgoing/deny routed |
| 4.1.4 | Ensure ufw outgoing default is configured (Automated) | 新增 | firewall_rules 补 ufw 默认策略 deny incoming/allow outgoing/deny routed |
| 4.1.5 | Ensure ufw routed default is configured (Automated) | 新增 | firewall_rules 补 ufw 默认策略 deny incoming/allow outgoing/deny routed |
| 5.1.1 | Ensure access to /etc/ssh/sshd_config is configured | 新增 | permissions（sshd_config 0600）+cis_file_access（sshd_config.d 内文件 0600） |
| 5.1.2 | Ensure access to SSH private host key files is configured | 已覆盖 | ssh_host_key_perms |
| 5.1.3 | Ensure access to SSH public host key files is configured | 已覆盖 | ssh_host_key_perms |
| 5.1.4 | Ensure sshd access is configured (Automated) | 已覆盖 | sshd AllowUsers/AllowGroups/DenyUsers/DenyGroups 审计（名单属场景声明，不自动写） |
| 5.1.5 | Ensure sshd Banner is configured (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.6 | Ensure sshd Ciphers are configured (Automated) | 新增 | sshd 参数基线补 Ciphers/KexAlgorithms/MACs 强算法清单（sshd -t 校验；cp scope 只 WARN） |
| 5.1.7 | Ensure sshd ClientAliveInterval and ClientAliveCountMax | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.8 | Ensure sshd DisableForwarding is enabled (Automated) | 新增 | sshd 参数基线补 DisableForwarding=yes（cp scope 只 WARN） |
| 5.1.9 | Ensure sshd GSSAPIAuthentication is disabled (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.10 | Ensure sshd HostbasedAuthentication is disabled | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.11 | Ensure sshd IgnoreRhosts is enabled (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.12 | Ensure sshd KexAlgorithms is configured (Automated) | 新增 | sshd 参数基线补 Ciphers/KexAlgorithms/MACs 强算法清单（sshd -t 校验；cp scope 只 WARN） |
| 5.1.13 | Ensure sshd LoginGraceTime is configured (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.14 | Ensure sshd LogLevel is configured (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.15 | Ensure sshd MACs are configured (Automated) | 新增 | sshd 参数基线补 Ciphers/KexAlgorithms/MACs 强算法清单（sshd -t 校验；cp scope 只 WARN） |
| 5.1.16 | Ensure sshd MaxAuthTries is configured (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.17 | Ensure sshd MaxStartups is configured (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.18 | Ensure sshd MaxSessions is configured (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.19 | Ensure sshd PermitEmptyPasswords is disabled | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.20 | Ensure sshd PermitRootLogin is disabled (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.21 | Ensure sshd PermitUserEnvironment is disabled | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.22 | Ensure sshd UsePAM is enabled (Automated) | 已覆盖 | sshd 参数基线（cp scope=permitrootlogin-only 时其余只 WARN 不写，防锁死） |
| 5.1.23 | Ensure sshd post-quantum cryptography key exchange | 不适用 | PQ kex（mlkem768）需 OpenSSH 9.9+，Debian 12 为 9.2 不支持，写入会使 sshd 配置失效 |
| 5.1.24 | Ensure sshd ListenAddress is configured (Automated) | 不适用 | ListenAddress 属场景决定（CP SSH 需按场景接口可达）；listening_ports/sshd 审计监听面，不自动收窄防锁死 |
| 5.2.1 | Ensure sudo is installed (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo（use_pty/logfile/authenticate/timestamp_timeout） |
| 5.2.2 | Ensure sudo commands use pty (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo（use_pty/logfile/authenticate/timestamp_timeout） |
| 5.2.3 | Ensure sudo log file exists (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo（use_pty/logfile/authenticate/timestamp_timeout） |
| 5.2.4 | Ensure users must provide password for escalation | 已覆盖 | sudoers_hardening/nopasswd_sudo（use_pty/logfile/authenticate/timestamp_timeout） |
| 5.2.5 | Ensure re-authentication for privilege escalation is not | 已覆盖 | sudoers_hardening/nopasswd_sudo（use_pty/logfile/authenticate/timestamp_timeout） |
| 5.2.6 | Ensure sudo timestamp_timeout is configured (Automated) | 已覆盖 | sudoers_hardening/nopasswd_sudo（use_pty/logfile/authenticate/timestamp_timeout） |
| 5.2.7 | Ensure access to the su command is restricted (Automated) | 已覆盖 | su_wheel_restriction（cp 画像禁用：非 AK 项且有锁死 su 风险） |
| 5.3.1.1 | Ensure latest version of pam is installed (Automated) | 已覆盖 | updates/security_tools/pwquality_config（libpam-pwquality 缺失排队安装） |
| 5.3.1.2 | Ensure latest version of libpam-modules is installed | 已覆盖 | updates/security_tools/pwquality_config（libpam-pwquality 缺失排队安装） |
| 5.3.1.3 | Ensure latest version of libpam-pwquality is installed | 已覆盖 | updates/security_tools/pwquality_config（libpam-pwquality 缺失排队安装） |
| 5.3.1.4 | Ensure latest version of cracklib-runtime is installed | 已覆盖 | updates/security_tools/pwquality_config（libpam-pwquality 缺失排队安装） |
| 5.3.2.1 | Ensure pam_unix module is enabled (Automated) | 已覆盖 | pam_unix_hardening/pam_lockout/pwquality_config/pam_pwhistory（模块挂载语义判定） |
| 5.3.2.2 | Ensure pam_faillock module is enabled (Automated) | 已覆盖 | pam_unix_hardening/pam_lockout/pwquality_config/pam_pwhistory（模块挂载语义判定） |
| 5.3.2.3 | Ensure pam_pwquality module is enabled (Automated) | 已覆盖 | pam_unix_hardening/pam_lockout/pwquality_config/pam_pwhistory（模块挂载语义判定） |
| 5.3.2.4 | Ensure pam_pwhistory module is enabled (Automated) | 已覆盖 | pam_unix_hardening/pam_lockout/pwquality_config/pam_pwhistory（模块挂载语义判定） |
| 5.3.3.1.1 | Ensure password failed attempts lockout is configured | 已覆盖 | pam_lockout（faillock deny/unlock_time 语义+profile 同步） |
| 5.3.3.1.2 | Ensure password unlock time is configured (Automated) | 已覆盖 | pam_lockout（faillock deny/unlock_time 语义+profile 同步） |
| 5.3.3.1.3 | Ensure password failed attempts lockout includes root | 新增 | pam_lockout audit-only WARN（even_deny_root 防组合锁死不自动修） |
| 5.3.3.2.1 | Ensure password number of changed characters is | 新增 | pwquality_config 补 difok>=2（cp 画像 WARN） |
| 5.3.3.2.2 | Ensure password length is configured (Automated) | 已覆盖 | pwquality_config（minlen/credit/maxrepeat/enforcing） |
| 5.3.3.2.3 | Ensure password complexity is configured (Manual) | 已覆盖 | pwquality_config（minlen/credit/maxrepeat/enforcing） |
| 5.3.3.2.4 | Ensure password same consecutive characters is | 已覆盖 | pwquality_config（minlen/credit/maxrepeat/enforcing） |
| 5.3.3.2.5 | Ensure password maximum sequential characters is | 新增 | pwquality_config 补 maxsequence 1..4（cp 画像 WARN） |
| 5.3.3.2.6 | Ensure password dictionary check is enabled | 新增 | pwquality_config 补 dictcheck=1 显式判定（cp 画像 WARN） |
| 5.3.3.2.7 | Ensure password quality checking is enforced | 已覆盖 | pwquality_config（minlen/credit/maxrepeat/enforcing） |
| 5.3.3.2.8 | Ensure password quality is enforced for the root user | 新增 | pwquality_config 补 enforce_for_root（cp 画像 WARN） |
| 5.3.3.3.1 | Ensure password history remember is configured | 已覆盖 | pam_pwhistory（remember/use_authtok/顺序语义） |
| 5.3.3.3.2 | Ensure password history is enforced for the root user | 不适用 | root 口令锁定口径下历史强制无对象；root 解锁场景人工加 pam_pwhistory enforce_for_root |
| 5.3.3.3.3 | Ensure pam_pwhistory includes use_authtok | 已覆盖 | pam_pwhistory（remember/use_authtok/顺序语义） |
| 5.3.3.4.1 | Ensure pam_unix does not include nullok (Automated) | 已覆盖 | pam_unix_hardening（nullok/remember/强哈希/use_authtok） |
| 5.3.3.4.2 | Ensure pam_unix does not include remember | 已覆盖 | pam_unix_hardening（nullok/remember/强哈希/use_authtok） |
| 5.3.3.4.3 | Ensure pam_unix includes a strong password hashing | 已覆盖 | pam_unix_hardening（nullok/remember/强哈希/use_authtok） |
| 5.3.3.4.4 | Ensure pam_unix includes use_authtok (Automated) | 已覆盖 | pam_unix_hardening（nullok/remember/强哈希/use_authtok） |
| 5.4.1.1 | Ensure password expiration is configured (Automated) | 已覆盖 | passwd_policy/user_password_age（PASS_MAX/MIN/WARN，cp 精确值优先） |
| 5.4.1.2 | Ensure minimum password days is configured (Manual) | 已覆盖 | passwd_policy/user_password_age（PASS_MAX/MIN/WARN，cp 精确值优先） |
| 5.4.1.3 | Ensure password expiration warning days is configured | 已覆盖 | passwd_policy/user_password_age（PASS_MAX/MIN/WARN，cp 精确值优先） |
| 5.4.1.4 | Ensure strong password hashing algorithm is configured | 已覆盖 | password_hashing_algorithm（ENCRYPT_METHOD YESCRYPT/SHA512） |
| 5.4.1.5 | Ensure inactive password lock is configured (Automated) | 已覆盖 | account_inactivity_lock（INACTIVE<=30） |
| 5.4.1.6 | Ensure all users last password change date is in the past | 新增 | accounts_hygiene audit-only WARN（最后改密日在未来） |
| 5.4.2.1 | Ensure root is the only UID 0 account (Automated) | 已覆盖 | uid0/accounts_hygiene（UID0/GID0 唯一） |
| 5.4.2.2 | Ensure root is the only GID 0 account (Automated) | 已覆盖 | uid0/accounts_hygiene（UID0/GID0 唯一） |
| 5.4.2.3 | Ensure group root is the only GID 0 group (Automated) | 已覆盖 | uid0/accounts_hygiene（UID0/GID0 唯一） |
| 5.4.2.4 | Ensure root account access is controlled (Automated) | 已覆盖 | root_lock（可用管理员不变量守卫） |
| 5.4.2.5 | Ensure root path integrity (Automated) | 不适用 | root PATH 完整性属登录环境面，进程 PATH 不可靠；MANUAL 核 /root/.profile 与 sudo secure_path |
| 5.4.2.6 | Ensure root user umask is configured (Automated) | 已覆盖 | umask/default_umask（027） |
| 5.4.2.7 | Ensure system accounts do not have a valid login shell | 已覆盖 | accounts_hygiene/hidden_users/empty_password_fields（系统账户 shell/锁定） |
| 5.4.2.8 | Ensure accounts without a valid login shell are locked | 已覆盖 | accounts_hygiene/hidden_users/empty_password_fields（系统账户 shell/锁定） |
| 5.4.3.1 | Ensure nologin is not listed in /etc/shells (Automated) | 新增 | accounts_hygiene 补 /etc/shells nologin 移除 |
| 5.4.3.2 | Ensure default user shell timeout is configured | 已覆盖 | shell_timeout_tmout（TMOUT<=900 readonly） |
| 5.4.3.3 | Ensure default user umask is configured (Automated) | 已覆盖 | umask/default_umask（027） |
| 6.1.1.1.1 | Ensure journald service is active (Automated) | 已覆盖 | journald_persistent/log_health |
| 6.1.1.1.2 | Ensure systemd-journal-remote service is not in use | 新增 | services_deny 扩 systemd-journal-remote/upload |
| 6.1.1.1.3 | Ensure journald is configured to send logs to rsyslog | 已覆盖 | journald_persistent ForwardToSyslog=yes（Debian 口径） |
| 6.1.1.1.4 | Ensure journald log file access is configured (Manual) | 已覆盖 | log_file_permissions/logrotate_config（Manual 项以权限/轮转面覆盖） |
| 6.1.1.1.5 | Ensure journald log file rotation is configured (Manual) | 已覆盖 | log_file_permissions/logrotate_config（Manual 项以权限/轮转面覆盖） |
| 6.1.1.1.6 | Ensure journald Storage is configured (Automated) | 已覆盖 | journald_persistent Storage=persistent/Compress=yes |
| 6.1.1.1.7 | Ensure journald Compress is configured (Automated) | 已覆盖 | journald_persistent Storage=persistent/Compress=yes |
| 6.1.2.1 | Ensure rsyslog is installed (Automated) | 已覆盖 | rsyslog_enabled/security_tools（FileCreateMode 0640） |
| 6.1.2.2 | Ensure rsyslog service is enabled and active (Automated) | 已覆盖 | rsyslog_enabled/security_tools（FileCreateMode 0640） |
| 6.1.2.3 | Ensure rsyslog log file creation mode is configured | 已覆盖 | rsyslog_enabled/security_tools（FileCreateMode 0640） |
| 6.1.2.4 | Ensure rsyslog logging is configured (Manual) | 已覆盖 | rsyslog_enabled/logrotate_config |
| 6.1.2.5 | Ensure rsyslog is configured to send logs to a remote log | 不适用 | 远程日志转发/gtls/CA 需远程日志主机与证书，CP 无此设施；本地 journald+rsyslog 已覆盖 |
| 6.1.2.6 | Ensure rsyslog is not configured to receive logs from a | 新增 | rsyslog_enabled 补 imtcp/imudp 远程接收注释 |
| 6.1.2.7 | Ensure logrotate is configured (Manual) | 已覆盖 | rsyslog_enabled/logrotate_config |
| 6.1.2.8 | Ensure rsyslog-gnutls is installed (Automated) | 不适用 | 远程日志转发/gtls/CA 需远程日志主机与证书，CP 无此设施；本地 journald+rsyslog 已覆盖 |
| 6.1.2.9 | Ensure rsyslog forwarding uses gtls (Automated) | 不适用 | 远程日志转发/gtls/CA 需远程日志主机与证书，CP 无此设施；本地 journald+rsyslog 已覆盖 |
| 6.1.2.10 | Ensure rsyslog CA certificates are configured (Manual) | 不适用 | 远程日志转发/gtls/CA 需远程日志主机与证书，CP 无此设施；本地 journald+rsyslog 已覆盖 |
| 6.1.3.1 | Ensure access to all logfiles has been configured | 已覆盖 | log_file_permissions（/var/log <=0640 只收紧） |
| 6.2.1.1 | Ensure auditd packages are installed (Automated) | 已覆盖 | auditd_config/security_tools（装包容错+enable） |
| 6.2.1.2 | Ensure auditd service is enabled and active (Automated) | 已覆盖 | auditd_config/security_tools（装包容错+enable） |
| 6.2.1.3 | Ensure auditing for processes that start prior to auditd is | 已覆盖 | grub audit=1 审计，缺失 MANUAL，不自动改启动参数 |
| 6.2.1.4 | Ensure audit_backlog_limit is configured (Automated) | 新增 | grub 审计 audit_backlog_limit=8192，缺失 MANUAL，不自动追加/update-grub |
| 6.2.2.1 | Ensure audit log storage size is configured (Automated) | 新增 | auditd_config 补 max_log_file/num_logs/space_left 数值下限 |
| 6.2.2.2 | Ensure audit logs are not automatically deleted | 已覆盖 | auditd_config max_log_file_action=keep_logs |
| 6.2.2.3 | Ensure system is disabled when audit logs are full | 不适用 | admin_space_left_action=halt 满盘停机与 CP 冲突，维持 syslog 安全值 |
| 6.2.2.4 | Ensure system warns when audit logs are low on space | 已覆盖 | auditd_config space_left_action/admin_space_left_action |
| 6.2.3.1 | Ensure changes to system administration scope (sudoers) | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.2 | Ensure actions as another user are always logged | 新增 | auditd_rules 补 execve auid!=uid actions 规则 |
| 6.2.3.3 | Ensure events that modify the sudo log file are collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.4 | Ensure events that modify date and time information are | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.5 | Ensure events that modify sethostname and | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.6 | Ensure events that modify /etc/issue and /etc/issue.net are | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.7 | Ensure events that modify /etc/hosts and /etc/hostname | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.8 | Ensure events that modify /etc/network and /etc/networks | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.9 | Ensure events that modify /etc/netplan are collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.10 | Ensure use of privileged commands are collected | 不适用 | 特权命令规则须逐机枚举 setuid 清单生成；setuid 检查审计清单，MANUAL 生成规则 |
| 6.2.3.11 | Ensure events that modify /etc/group information are | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.12 | Ensure events that modify /etc/passwd information are | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.13 | Ensure events that modify /etc/shadow and /etc/gshadow | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.14 | Ensure events that modify /etc/security/opasswd are | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.15 | Ensure events that modify /etc/nsswitch.conf file are | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.16 | Ensure events that modify /etc/pam.conf and /etc/pam.d/ | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.17 | Ensure unsuccessful file access attempts are collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.18 | Ensure discretionary access control permission | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.19 | Ensure successful file system mounts are collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.20 | Ensure session initiation information is collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.21 | Ensure login and logout events are collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.22 | Ensure file deletion events by users are collected | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.23 | Ensure events that modify the system's Mandatory | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.24 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.25 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.26 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.27 | Ensure successful and unsuccessful attempts to use the | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.28 | Ensure kernel module loading unloading and | 新增 | auditd_rules 扩 CIS 规则组（条件 watch 路径存在才写+syscall 组，augenrules 容错） |
| 6.2.3.29 | Ensure the audit configuration is immutable (Automated) | 不适用 | -e 2 不可变需重启才能改规则，与 CP 轮次内迭代修复冲突 |
| 6.2.3.30 | Ensure the running and on disk configuration is the same | 不适用 | 运行/磁盘规则一致性须重启后 auditctl -l 核对，MANUAL |
| 6.2.4.1 | Ensure the audit log file directory mode is configured | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.2 | Ensure audit log files mode is configured (Automated) | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.3 | Ensure audit log files owner is configured (Automated) | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.4 | Ensure audit log files group owner is configured | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.5 | Ensure audit configuration files mode is configured | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.6 | Ensure audit configuration files owner is configured | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.7 | Ensure audit configuration files group owner is configured | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.8 | Ensure audit tools mode is configured (Automated) | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.9 | Ensure audit tools owner is configured (Automated) | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.2.4.10 | Ensure audit tools group owner is configured | 新增 | cis_file_access（audit 目录/日志/配置/工具权限只收紧，属主 audit WARN） |
| 6.3.1 | Ensure AIDE is installed (Automated) | 已覆盖 | aide_integrity（cp-core 装包+初始化） |
| 6.3.2 | Ensure filesystem integrity is regularly checked (Automated) | 新增 | aide_integrity 自动写 aidecheck systemd timer 并启用（deep16） |
| 6.3.3 | Ensure cryptographic mechanisms are used to protect the | 不适用 | 审计工具加密保护（aide.conf 校验和锁定）属 MANUAL 站点策略 |
| 7.1.1 | Ensure access to /etc/passwd is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.2 | Ensure access to /etc/passwd- is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.3 | Ensure access to /etc/group is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.4 | Ensure access to /etc/group- is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.5 | Ensure access to /etc/shadow is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.6 | Ensure access to /etc/shadow- is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.7 | Ensure access to /etc/gshadow is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.8 | Ensure access to /etc/gshadow- is configured (Automated) | 已覆盖 | permissions（passwd/group/shadow/gshadow 及备份） |
| 7.1.9 | Ensure access to /etc/shells is configured (Automated) | 新增 | permissions 基线补 /etc/shells 0644、opasswd 0600 |
| 7.1.10 | Ensure access to /etc/security/opasswd is configured | 新增 | permissions 基线补 /etc/shells 0644、opasswd 0600 |
| 7.1.11 | Ensure world writable files and directories are secured | 已覆盖 | world_writable_files/world_writable_dirs_sticky |
| 7.1.12 | Ensure no files or directories without an owner and a group | 已覆盖 | unowned_files/orphan_files |
| 7.1.13 | Ensure SUID and SGID files are reviewed (Manual) | 已覆盖 | setuid audit（SUID/SGID 基线清单，Manual 复核） |
| 7.2.1 | Ensure accounts in /etc/passwd use shadowed passwords | 已覆盖 | accounts_hygiene/empty_password_fields/legacy_plus_entries |
| 7.2.2 | Ensure /etc/shadow password fields are not empty | 已覆盖 | accounts_hygiene/empty_password_fields/legacy_plus_entries |
| 7.2.3 | Ensure all groups in /etc/passwd exist in /etc/group | 新增 | accounts_hygiene audit-only FAIL（主组不存在于 group，建组归属人工决策） |
| 7.2.4 | Ensure shadow group is empty (Automated) | 新增 | accounts_hygiene 补 shadow 组清空 |
| 7.2.5 | Ensure no duplicate UIDs exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.6 | Ensure no duplicate GIDs exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.7 | Ensure no duplicate user names exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.8 | Ensure no duplicate group names exist (Automated) | 已覆盖 | duplicate_ids/accounts_hygiene |
| 7.2.9 | Ensure local interactive user home directories are | 已覆盖 | home_directory_perms（存在/目录/<=0750） |
| 7.2.10 | Ensure local interactive user dot files access is configured | 已覆盖 | home_dotfiles_perms |
