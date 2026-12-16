# CIS FreeBSD 14 Benchmark v1.0.1 覆盖对照表

> deep15 状态语义（五态）：**自动修**=已覆盖/新增且备注无 audit-only/MANUAL（幂等、备份/门控/防锁死守卫下自动修复）；**条件自动修**=备注含 cp/scenario/required/确认门条件，条件满足才修；**audit-only**=只审计报告不写（备注须给具体理由：无真机验证、伤 AD/DC/关键服务、固件/架构依赖等，恢复前置=真机验证或 scenario 声明）；**MANUAL**=授权用户/关键服务/取证等场景决定，工具只报告；**不适用**=平台/CP 冲突且备注给理由。头部计数已按表内状态列复核一致。

deep14 分片 G（2026-12-12）。索引标题经截断。不新增 BSD check id，全部扩展既有 10 项
（bsd_login_conf/bsd_sshd_baseline/bsd_rc_services/bsd_sysctl/bsd_pkg_audit/bsd_core_perms/
bsd_accounts_baseline/bsd_authorized_keys/bsd_cron_persistence/bsd_rc_local），修复幂等、防锁死：
sshd 算法清单、sudoers、audit 规则、分区等只报告不自动改。

## 计数汇总

| 状态 | 条数 |
|---|---|
| 已覆盖 | 29 |
| 已覆盖(audit-only) | 6 |
| 新增 | 44 |
| 新增(audit-only) | 40 |
| 不适用 | 29 |
| 合计 | 148 |

## 逐条对照

| CIS | 标题（索引截断） | 状态 | 对应检查/理由 |
|---|---|---|---|
| 1.1.1.1 | Ensure ext2fs kernel module is not available (Manual) | 不适用 | 内核模块可用性属安装面决定（Manual），不自动禁用模块（防断文件系统） |
| 1.1.1.2 | Ensure msdosfs kernel module is not available (Manual) | 不适用 | 内核模块可用性属安装面决定（Manual），不自动禁用模块（防断文件系统） |
| 1.1.1.3 | Ensure zfs kernel module is not available (Manual) | 不适用 | 内核模块可用性属安装面决定（Manual），不自动禁用模块（防断文件系统） |
| 1.1.2.1.1 | Ensure /tmp is a separate partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.1.2 | Ensure nosuid option set on /tmp partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.1.3 | Ensure noexec option set on /tmp partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.2.1 | Ensure separate partition exists for /home (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.2.2 | Ensure nosuid option set on /home partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.3.1 | Ensure separate partition exists for /var (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.3.2 | Ensure nosuid option set on /var partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.4.1 | Ensure separate partition exists for /var/tmp (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.4.2 | Ensure nosuid option set on /var/tmp partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.4.3 | Ensure noexec option set on /var/tmp partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.5.1 | Ensure separate partition exists for /var/log (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.5.2 | Ensure nosuid option set on /var/log partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.5.3 | Ensure noexec option set on /var/log partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.6.1 | Ensure separate partition exists for /var/audit (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.6.2 | Ensure nosuid option set on /var/audit partition (Manual) | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.1.2.6.3 | Ensure noexec option set on /var/audit partition | 新增(audit-only) | bsd_core_perms 本轮补 fstab 分区审计（独立挂载+nosuid/noexec，只报告不改分区） |
| 1.2.1 | Ensure update server certificate key fingerprints are | 新增(audit-only) | bsd_pkg_audit 本轮补仓库签名/URL 审计（只报告） |
| 1.2.2 | Ensure package manager repositories are configured | 新增(audit-only) | bsd_pkg_audit 本轮补仓库签名/URL 审计（只报告） |
| 1.2.3 | Ensure updates, patches, and additional security software | 已覆盖(audit-only) | bsd_pkg_audit（pkg audit 漏洞面，只报告不自动升级） |
| 1.3.1 | Ensure bootloader password is set (Automated) | 不适用 | bootloader 密码设置有锁死风险，手动（MANUAL） |
| 1.3.2 | Ensure permissions on bootloader config are configured | 新增 | bsd_core_perms 本轮补 /boot/loader.conf 0600 |
| 1.4.1 | Ensure address space layout randomization (ASLR) is | 新增(audit-only) | bsd_sysctl 本轮补 ASLR 审计（loader tunable，只报告不写 loader.conf） |
| 1.4.2 | Ensure core dump backtraces are disabled (Manual) | 新增 | bsd_sysctl kern.coredump=0 本轮补（backtrace 细项手动） |
| 1.4.3 | Ensure core dump storage is disabled (Manual) | 新增 | bsd_sysctl kern.coredump=0 本轮补（backtrace 细项手动） |
| 1.6.1 | Ensure message of the day is configured properly (Manual) | 新增(audit-only) | bsd_core_perms motd/issue 权限面；横幅内容手动 |
| 1.6.2 | Ensure local login warning banner is configured properly | 新增(audit-only) | bsd_core_perms motd/issue 权限面；横幅内容手动 |
| 1.6.3 | Ensure remote login warning banner is configured properly | 新增 | bsd_sshd_baseline 本轮补 Banner（缺失 WARN，fix 建通用横幅并指向） |
| 1.6.4 | Ensure access to /etc/motd is configured (Manual) | 新增 | bsd_core_perms 本轮补 motd/issue 0644 |
| 1.6.5 | Ensure access to /etc/issue is configured (Manual) | 新增 | bsd_core_perms 本轮补 motd/issue 0644 |
| 2.1.1 | Ensure time synchronization is in use (Manual) | 新增 | bsd_rc_services 本轮补时间同步（ntpd 等任一启用，fix 启用 ntpd） |
| 2.2.1 | Ensure autofs services are not in use (Manual) | 新增 | bsd_rc_services deny 表本轮补 autofs |
| 2.2.2 | Ensure ftp server services are not in use (Manual) | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.3 | Ensure message access server services are not in use | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.4 | Ensure network file system services are not in use (Manual) | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.5 | Ensure nis server services are not in use (Manual) | 新增 | bsd_rc_services deny 表本轮补 ypserv/ypbind |
| 2.2.6 | Ensure rpcbind services are not in use (Manual) | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.7 | Ensure snmp services are not in use (Manual) | 新增 | bsd_rc_services deny 表本轮补 snmpd |
| 2.2.8 | Ensure telnet server services are not in use (Manual) | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.9 | Ensure tftp server services are not in use (Manual) | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.10 | Ensure web proxy server services are not in use (Manual) | 已覆盖 | bsd_rc_services deny 表 |
| 2.2.11 | Ensure mail transfer agents are configured for local-only | 新增 | bsd_rc_services 本轮补 sendmail 本地化（YES→LOCALHOST） |
| 2.2.12 | Ensure only approved services are listening on a network | 新增(audit-only) | bsd_rc_services 本轮补 sockstat 非回环监听审计（只报告） |
| 3.1.1 | Ensure IPv6 status is identified (Manual) | 不适用 | IPv6 状态识别属场景网络决定，手动（不禁用 IPv6） |
| 3.2.1 | Ensure sctp kernel module is not available (Manual) | 不适用 | sctp 内核模块属安装面，手动 |
| 3.3.1 | Ensure ip forwarding is disabled (Manual) | 新增 | bsd_sysctl 本轮补 forwarding/bmcastecho/syncookies/accept_rtadv |
| 3.3.2 | Ensure packet redirect sending is disabled (Manual) | 已覆盖 | bsd_sysctl redirect/source-route 基线 |
| 3.3.3 | Ensure broadcast & multicast icmp requests are ignored | 新增 | bsd_sysctl 本轮补 forwarding/bmcastecho/syncookies/accept_rtadv |
| 3.3.4 | Ensure icmp redirects are not accepted (Manual) | 已覆盖 | bsd_sysctl redirect/source-route 基线 |
| 3.3.5 | Ensure source routed packets are not accepted (Manual) | 已覆盖 | bsd_sysctl redirect/source-route 基线 |
| 3.3.6 | Ensure tcp syn cookies is enabled (Manual) | 新增 | bsd_sysctl 本轮补 forwarding/bmcastecho/syncookies/accept_rtadv |
| 3.3.7 | Ensure ipv6 router advertisements are not accepted | 新增 | bsd_sysctl 本轮补 forwarding/bmcastecho/syncookies/accept_rtadv |
| 3.4.1.1 | Ensure ipfw is enabled and configured (Manual) | 已覆盖 | bsd_rc_services ipfw/pf 启用面 |
| 3.4.1.2 | Ensure a single firewall utility is in use (Manual) | 新增(audit-only) | bsd_rc_services 本轮补 ipfw+pf 同开 WARN |
| 4.1.1.1 | Ensure permissions on /etc/crontab are configured | 已覆盖 | bsd_core_perms crontab 权限 |
| 4.1.1.2 | Ensure permissions on /etc/cron.d are configured | 新增 | bsd_core_perms 本轮补 /etc/cron.d 0700 |
| 4.1.1.3 | Ensure crontab is restricted to authorized users (Manual) | 新增(audit-only) | bsd_cron_persistence 本轮补 cron/at allow 名单缺失 WARN（只报告） |
| 4.1.2.1 | Ensure at is restricted to authorized users (Manual) | 新增(audit-only) | bsd_cron_persistence 本轮补 cron/at allow 名单缺失 WARN（只报告） |
| 4.2.1 | Ensure permissions on /etc/ssh/sshd_config are configured | 已覆盖 | bsd_core_perms sshd_config 权限 |
| 4.2.2 | Ensure permissions on SSH private host key files are | 新增 | bsd_core_perms 本轮补 host key 私 0600/公 0644 |
| 4.2.3 | Ensure permissions on SSH public host key files are | 新增 | bsd_core_perms 本轮补 host key 私 0600/公 0644 |
| 4.2.4 | Ensure sshd access is configured (Manual) | 已覆盖(audit-only) | bsd_sshd_baseline AllowUsers/Groups 面（场景名单，只报告） |
| 4.2.5 | Ensure sshd Banner is configured (Manual) | 新增 | bsd_sshd_baseline Banner 本轮补 |
| 4.2.6 | Ensure sshd Ciphers are configured (Manual) | 新增(audit-only) | bsd_sshd_baseline 本轮补 Ciphers/Kex/MACs 弱算法审计（不自动写清单防断连） |
| 4.2.7 | Ensure sshd ClientAliveInterval and ClientAliveCountMax | 新增 | bsd_sshd_baseline 本轮补数值/LogLevel 基线 |
| 4.2.8 | Ensure sshd DisableForwarding is enabled (Manual) | 新增(audit-only) | bsd_sshd_baseline DisableForwarding 只 WARN（断跳板/隧道场景面） |
| 4.2.9 | Ensure sshd HostbasedAuthentication is disabled (Manual) | 新增 | bsd_sshd_baseline 本轮补 Hostbased/IgnoreRhosts/PermitUserEnvironment/UsePAM |
| 4.2.10 | Ensure sshd IgnoreRhosts is enabled (Manual) | 新增 | bsd_sshd_baseline 本轮补 Hostbased/IgnoreRhosts/PermitUserEnvironment/UsePAM |
| 4.2.11 | Ensure sshd KexAlgorithms is configured (Manual) | 新增(audit-only) | bsd_sshd_baseline 本轮补 Ciphers/Kex/MACs 弱算法审计（不自动写清单防断连） |
| 4.2.12 | Ensure sshd LoginGraceTime is configured (Manual) | 新增 | bsd_sshd_baseline 本轮补数值/LogLevel 基线 |
| 4.2.13 | Ensure sshd LogLevel is configured (Manual) | 新增 | bsd_sshd_baseline 本轮补数值/LogLevel 基线 |
| 4.2.14 | Ensure sshd MACs are configured (Manual) | 新增(audit-only) | bsd_sshd_baseline 本轮补 Ciphers/Kex/MACs 弱算法审计（不自动写清单防断连） |
| 4.2.15 | Ensure sshd MaxAuthTries is configured (Manual) | 已覆盖 | bsd_sshd_baseline MaxAuthTries/PermitEmptyPasswords/PermitRootLogin |
| 4.2.16 | Ensure sshd MaxSessions is configured (Manual) | 新增 | bsd_sshd_baseline 本轮补数值/LogLevel 基线 |
| 4.2.17 | Ensure sshd MaxStartups is configured (Manual) | 新增 | bsd_sshd_baseline 本轮补数值/LogLevel 基线 |
| 4.2.18 | Ensure sshd PermitEmptyPasswords is disabled (Manual) | 已覆盖 | bsd_sshd_baseline MaxAuthTries/PermitEmptyPasswords/PermitRootLogin |
| 4.2.19 | Ensure sshd PermitRootLogin is disabled (Manual) | 已覆盖 | bsd_sshd_baseline MaxAuthTries/PermitEmptyPasswords/PermitRootLogin |
| 4.2.20 | Ensure sshd PermitUserEnvironment is disabled | 新增 | bsd_sshd_baseline 本轮补 Hostbased/IgnoreRhosts/PermitUserEnvironment/UsePAM |
| 4.2.21 | Ensure sshd UsePAM is enabled (Automated) | 新增 | bsd_sshd_baseline 本轮补 Hostbased/IgnoreRhosts/PermitUserEnvironment/UsePAM |
| 4.3.1 | Ensure sudo is installed (Manual) | 新增(audit-only) | bsd_accounts_baseline 本轮补 sudo 审计（NOPASSWD/超时 FAIL 报告，use_pty/logfile WARN；不自动改 sudoers 防锁死） |
| 4.3.2 | Ensure sudo commands use pty (Automated) | 新增(audit-only) | bsd_accounts_baseline 本轮补 sudo 审计（NOPASSWD/超时 FAIL 报告，use_pty/logfile WARN；不自动改 sudoers 防锁死） |
| 4.3.3 | Ensure sudo log file exists (Manual) | 新增(audit-only) | bsd_accounts_baseline 本轮补 sudo 审计（NOPASSWD/超时 FAIL 报告，use_pty/logfile WARN；不自动改 sudoers 防锁死） |
| 4.3.4 | Ensure users must provide password for escalation | 新增(audit-only) | bsd_accounts_baseline 本轮补 sudo 审计（NOPASSWD/超时 FAIL 报告，use_pty/logfile WARN；不自动改 sudoers 防锁死） |
| 4.3.5 | Ensure re-authentication for privilege escalation is not | 新增(audit-only) | bsd_accounts_baseline 本轮补 sudo 审计（NOPASSWD/超时 FAIL 报告，use_pty/logfile WARN；不自动改 sudoers 防锁死） |
| 4.3.6 | Ensure sudo authentication timeout is configured correctly | 新增(audit-only) | bsd_accounts_baseline 本轮补 sudo 审计（NOPASSWD/超时 FAIL 报告，use_pty/logfile WARN；不自动改 sudoers 防锁死） |
| 4.3.7 | Ensure access to the su command is restricted (Manual) | 已覆盖(audit-only) | bsd_accounts_baseline wheel/su 面审计 |
| 4.4.1.1.1 | Ensure password length is configured (Manual) | 已覆盖 | bsd_login_conf 口令长度/质量面 |
| 4.4.1.1.2 | Ensure password quality is enforced for the root user | 已覆盖 | bsd_login_conf 口令长度/质量面 |
| 4.4.1.2.1 | Ensure pam_unix does not include nullok (Manual) | 新增 | bsd_login_conf 本轮补 PAM nullok 扫描与剥离 |
| 4.5.1.1 | Ensure strong password hashing algorithm is configured | 已覆盖 | bsd_login_conf 哈希/过期面 |
| 4.5.1.2 | Ensure password expiration is 365 days or less | 已覆盖 | bsd_login_conf 哈希/过期面 |
| 4.5.1.3 | Ensure password expiration warning days is 7 or more | 新增 | bsd_login_conf warnpasswordtime 本轮补 |
| 4.5.2.1 | Ensure default group for the root account is GID 0 | 新增 | bsd_accounts_baseline 本轮补 root 主组 GID 0 判定 |
| 4.5.2.2 | Ensure root user umask is configured (Manual) | 新增 | bsd_login_conf umask 027 本轮补 |
| 4.5.2.3 | Ensure system accounts are secured (Manual) | 新增(audit-only) | bsd_accounts_baseline 本轮补系统账户可登录 shell WARN |
| 4.5.3.1 | Ensure nologin is not listed in /etc/shells (Manual) | 新增 | bsd_accounts_baseline 本轮补 /etc/shells nologin 剥离 |
| 4.5.3.2 | Ensure default user umask is configured (Manual) | 新增 | bsd_login_conf umask 027 本轮补 |
| 5.1.1.1 | Ensure syslog is installed (Manual) | 已覆盖(audit-only) | bsd_rc_services syslog 面 |
| 5.1.1.2 | Ensure syslogd service is enabled (Manual) | 新增 | bsd_rc_services 本轮补 syslogd 启用与 -ss 标志 |
| 5.1.1.3 | Ensure syslogd default file permissions are configured | 新增 | bsd_rc_services 本轮补 syslogd 启用与 -ss 标志 |
| 5.1.1.4 | Ensure logging is configured (Manual) | 已覆盖(audit-only) | bsd_rc_services syslog 面 |
| 5.1.1.5 | Ensure syslog is configured to send logs to a remote log | 不适用 | 远程日志服务器属场景基础设施，手动 |
| 5.1.1.6 | Ensure rsyslog is not configured to receive logs from a | 已覆盖 | bsd_rc_services syslogd -s 不接收远程日志 |
| 5.1.2 | Ensure newsyslog is configured (Manual) | 新增 | bsd_core_perms newsyslog.conf 权限本轮补（轮转细项手动） |
| 5.1.3 | Ensure all logfiles have appropriate access configured | 已覆盖(audit-only) | bsd_core_perms 日志文件权限面审计 |
| 5.2.1.1 | Ensure auditd service is enabled (Manual) | 新增(audit-only) | bsd_rc_services auditd 未启用 WARN（只报告，启用属场景决定） |
| 5.2.2.1 | Ensure audit log storage size is configured (Manual) | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.2.2 | Ensure audit logs are not automatically deleted (Manual) | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.1 | Ensure actions as another user are always logged | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.2 | Ensure events that modify the sudo log file are collected | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.3 | Ensure use of privileged commands are collected | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.4 | Ensure discretionary access control permission | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.5 | Ensure successful file system mounts are collected | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.6 | Ensure login and logout events are collected (Manual) | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.7 | Ensure file deletion events by users are collected | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.3.8 | Ensure successful and unsuccessful attempts to use the | 不适用 | audit 规则/存储细项属场景审计策略，手动（auditd 启用面见 5.2.1.1） |
| 5.2.4.1 | Ensure the audit log directory is 0750 or more restrictive | 新增 | bsd_core_perms 本轮补 /var/audit 0750、audit_control/audit_user 0640 |
| 5.2.4.2 | Ensure audit log files are mode 0640 or less permissive | 新增 | bsd_core_perms 本轮补 /var/audit 0750、audit_control/audit_user 0640 |
| 5.2.4.3 | Ensure only authorized users own audit log files (Manual) | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.2.4.4 | Ensure only authorized groups are assigned ownership of | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.2.4.5 | Ensure audit configuration files are restrictive (Manual) | 新增 | bsd_core_perms 本轮补 /var/audit 0750、audit_control/audit_user 0640 |
| 5.2.4.6 | Ensure audit configuration files are owned by root | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.2.4.7 | Ensure audit configuration files belong to group wheel | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.2.4.8 | Ensure audit tools are 555 or more restrictive (Manual) | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.2.4.9 | Ensure audit tools are owned by root (Manual) | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.2.4.10 | Ensure audit tools belong to group wheel (Manual) | 不适用 | audit 文件属主/工具权限细项手动（权限面见 5.2.4.1/2/5） |
| 5.3.1 | Ensure AIDE is installed (Manual) | 不适用 | AIDE 安装与定期完整性检查属场景工具决定，手动 |
| 5.3.2 | Ensure filesystem integrity is regularly checked (Manual) | 不适用 | AIDE 安装与定期完整性检查属场景工具决定，手动 |
| 6.1.1 | Ensure permissions on /etc/passwd are configured (Manual) | 已覆盖 | bsd_core_perms passwd/group/master.passwd 权限 |
| 6.1.2 | Ensure permissions on /etc/group are configured (Manual) | 已覆盖 | bsd_core_perms passwd/group/master.passwd 权限 |
| 6.1.3 | Ensure permissions on /etc/master.passwd are configured | 已覆盖 | bsd_core_perms passwd/group/master.passwd 权限 |
| 6.1.4 | Ensure permissions on /etc/shells are configured (Manual) | 新增 | bsd_core_perms 本轮补 /etc/shells 0644 |
| 6.1.5 | Ensure world writable files and directories are secured | 不适用 | 全盘世界可写/无主/SUID 扫描 BSD 表未覆盖（Linux 侧有对应检查），手动 find 审查 |
| 6.1.6 | Ensure no unowned or ungrouped files or directories exist | 不适用 | 全盘世界可写/无主/SUID 扫描 BSD 表未覆盖（Linux 侧有对应检查），手动 find 审查 |
| 6.1.7 | Ensure SUID and SGID files are reviewed (Manual) | 不适用 | 全盘世界可写/无主/SUID 扫描 BSD 表未覆盖（Linux 侧有对应检查），手动 find 审查 |
| 6.2.1 | Ensure accounts in /etc/master.passwd use shadowed | 已覆盖 | bsd_accounts_baseline shadow/空密码面 |
| 6.2.2 | Ensure /etc/master.passwd password fields are not empty | 已覆盖 | bsd_accounts_baseline shadow/空密码面 |
| 6.2.3 | Ensure all groups in /etc/passwd exist in /etc/group (Manual) | 新增 | bsd_accounts_baseline 本轮补组表完整性（主组存在/重复 GID/组名） |
| 6.2.4 | Ensure no duplicate UIDs exist (Manual) | 已覆盖 | bsd_accounts_baseline 重复 UID/用户名/唯一 UID0 |
| 6.2.5 | Ensure no duplicate GIDs exist (Manual) | 新增 | bsd_accounts_baseline 本轮补组表完整性（主组存在/重复 GID/组名） |
| 6.2.6 | Ensure no duplicate user names exist (Manual) | 已覆盖 | bsd_accounts_baseline 重复 UID/用户名/唯一 UID0 |
| 6.2.7 | Ensure no duplicate group names exist (Manual) | 新增 | bsd_accounts_baseline 本轮补组表完整性（主组存在/重复 GID/组名） |
| 6.2.8 | Ensure root path integrity (Manual) | 新增(audit-only) | bsd_accounts_baseline 本轮补 root PATH 完整性 WARN |
| 6.2.9 | Ensure root is the only UID 0 account (Manual) | 已覆盖 | bsd_accounts_baseline 重复 UID/用户名/唯一 UID0 |
| 6.2.10 | Ensure local interactive user home directories are | 新增(audit-only) | bsd_accounts_baseline 本轮补家目录/dotfile 权限 WARN（只报告） |
| 6.2.11 | Ensure local interactive user dot files access is configured | 新增(audit-only) | bsd_accounts_baseline 本轮补家目录/dotfile 权限 WARN（只报告） |
