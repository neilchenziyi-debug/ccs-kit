# CIS Microsoft Windows 11 Stand-alone Benchmark v5.0.0 覆盖对照表

> deep15 状态语义（五态）：**自动修**=已覆盖/新增且备注无 audit-only/MANUAL（幂等、备份/门控/防锁死守卫下自动修复）；**条件自动修**=备注含 cp/scenario/required/确认门条件，条件满足才修；**audit-only**=只审计报告不写（备注须给具体理由：无真机验证、伤 AD/DC/关键服务、固件/架构依赖等，恢复前置=真机验证或 scenario 声明）；**MANUAL**=授权用户/关键服务/取证等场景决定，工具只报告；**不适用**=平台/CP 冲突且备注给理由。头部计数已按表内状态列复核一致。

deep14 分片 G（2026-12-12）。索引标题经截断（编号+前半标题），目标值按通行 CIS 基线口径。
状态：已覆盖 / 已覆盖(audit-only) / 新增 / 新增(audit-only) / 不适用（手动或场景决定，附理由）。
新增注册表策略面为表驱动检查 `win_cis_baseline`（deep15 起仅 win11 启用，windows-server 已移除防绕过 Server audit-only 裁决，不含 AD/DC 专属项；
Server 专属面见 E 片 checks_server.c，win11 启用集不含任何 win_server_*）。
注：§17 两子类别（Security System Extension、Sensitive Privilege Use）标题截断无法确认原值，
按 Success+Failure 超集口径判定，超集不扣分。1.2.2 锁定阈值口径冲突见该行。
deep17（2026-12-13）：跨表 allowlist 15 条经 CIS 原文裁决全为错键/错号，已逐条改到原文键
（另同类全扫修正 SMB 审计键互换、Store/SearchCompanion 编号、Appx/MicrosoftAccount/
Windows Feeds/Dsh/WindowsAI 等值名与目标）；回归删 allowlist，同编号同值名键/接受集/
写目标不一致一律 FAIL（唯一写目标分歧 18.10.16.1 AllowTelemetry 注明理由）。

## 计数汇总

| 状态 | 条数 |
|---|---|
| 已覆盖 | 77 |
| 已覆盖(audit-only) | 94 |
| 新增 | 175 |
| 新增(audit-only) | 32 |
| 不适用 | 102 |
| 合计 | 480 |

## 逐条对照

| CIS | 标题（索引截断） | 状态 | 对应检查/理由 |
|---|---|---|---|
| 1.1.1 | Ensure 'Enforce password history' is set to '24 or more | 已覆盖 | win_password_policy |
| 1.1.2 | Ensure 'Maximum password age' is set to '365 or fewer | 已覆盖 | win_password_policy |
| 1.1.3 | Ensure 'Minimum password age' is set to '1 or more day(s)' | 新增 | win_password_policy 本轮补 |
| 1.1.4 | Ensure 'Minimum password length' is set to '14 or more | 已覆盖 | win_password_policy |
| 1.1.5 | Ensure 'Password must meet complexity requirements' is | 已覆盖 | win_password_policy |
| 1.1.6 | Ensure 'Relax minimum password length limits' is set to | 新增 | win_password_policy 本轮补 |
| 1.1.7 | Ensure 'Store passwords using reversible encryption' is set | 新增 | win_password_policy 本轮补 |
| 1.2.1 | Ensure 'Account lockout duration' is set to '15 or more | 已覆盖 | win_account_lockout |
| 1.2.2 | Ensure 'Account lockout threshold' is set to '5 or fewer | 已覆盖 | win_account_lockout；注：CP AK 口径 5–10 PASS、<5 扣分，CIS ≤5，fix 设 5 双满足 |
| 1.2.3 | Ensure 'Allow Administrator account lockout' is set to | 新增 | win_account_lockout 本轮补 AllowAdministratorLockout |
| 1.2.4 | Ensure 'Reset account lockout counter after' is set to '15 or | 已覆盖 | win_account_lockout |
| 2.2.1 | Ensure 'Access Credential Manager as a trusted caller' is | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.2 | Ensure 'Access this computer from the network' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.3 | Ensure 'Act as part of the operating system' is set to 'No | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.4 | Ensure 'Adjust memory quotas for a process' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.5 | Ensure 'Allow log on locally' is set to 'Administrators, Users' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.6 | Ensure 'Allow log on through Remote Desktop Services' is | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.7 | Ensure 'Back up files and directories' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.8 | Ensure 'Change the system time' is set to 'Administrators, | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.9 | Ensure 'Create a pagefile' is set to 'Administrators' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.10 | Ensure 'Create a token object' is set to 'No One' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.11 | Ensure 'Create global objects' is set to 'Administrators, | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.12 | Ensure 'Create permanent shared objects' is set to 'No | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.13 | Ensure 'Create symbolic links' is set to 'Administrators' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.14 | Ensure 'Debug programs' is set to 'Administrators' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.15 | Ensure 'Deny access to this computer from the network' to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.16 | Ensure 'Deny log on as a batch job' to include 'Guests' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.17 | Ensure 'Deny log on as a service' to include 'Guests' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.18 | Ensure 'Deny log on locally' to include 'Guests' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.19 | Ensure 'Deny log on through Remote Desktop Services' to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.20 | Ensure 'Enable computer and user accounts to be trusted | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.21 | Ensure 'Force shutdown from a remote system' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.22 | Ensure 'Generate security audits' is set to 'LOCAL | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.24 | Ensure 'Increase scheduling priority' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.25 | Ensure 'Load and unload device drivers' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.26 | Ensure 'Lock pages in memory' is set to 'No One' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.27 | Ensure 'Log on as a batch job' is set to 'Administrators' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.28 | Ensure 'Log on as a service' is set to 'No One' (Automated) | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.29 | Ensure 'Manage auditing and security log' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.30 | Ensure 'Modify an object label' is set to 'No One' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.31 | Ensure 'Modify firmware environment values' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.32 | Ensure 'Perform volume maintenance tasks' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.33 | Ensure 'Profile single process' is set to 'Administrators' | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.34 | Ensure 'Profile system performance' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.35 | Ensure 'Replace a process level token' is set to 'LOCAL | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.36 | Ensure 'Restore files and directories' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.37 | Ensure 'Shut down the system' is set to 'Administrators, | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.2.38 | Ensure 'Take ownership of files or other objects' is set to | 已覆盖 | user_rights Deny Guests 追加自动（备份后 append，不移除）；其余权限 MANUAL |
| 2.3.1.1 | Ensure 'Accounts: Guest account status' is set to | 已覆盖 | 账户基线 Guest 禁用 |
| 2.3.1.2 | Ensure 'Accounts: Limit local account use of blank | 已覆盖 | win_account_password_state LimitBlankPasswordUse |
| 2.3.1.3 | Configure 'Accounts: Rename administrator account' | 不适用 | 账户改名属场景命名决定，工具不改账户名（MANUAL） |
| 2.3.1.4 | Configure 'Accounts: Rename guest account' (Automated) | 不适用 | 账户改名属场景命名决定，工具不改账户名（MANUAL） |
| 2.3.2.1 | Ensure 'Audit: Force audit policy subcategory settings | 新增 | win_cis_baseline SCENoApplyLegacyAuditPolicy |
| 2.3.2.2 | Ensure 'Audit: Shut down system immediately if unable to | 新增 | win_cis_baseline CrashOnAuditFail |
| 2.3.4.1 | Ensure 'Devices: Prevent users from installing printer | 已覆盖 | print_hardening |
| 2.3.7.1 | Ensure 'Interactive logon: Do not require CTRL+ALT+DEL' | 已覆盖 | interactive_logon |
| 2.3.7.2 | Ensure 'Interactive logon: Don't display last signed-in' is | 已覆盖 | interactive_logon |
| 2.3.7.3 | Ensure 'Interactive logon: Machine inactivity limit' is set to | 已覆盖 | win_screen_lock InactivityTimeoutSecs |
| 2.3.7.4 | Configure 'Interactive logon: Message text for users | 已覆盖 | interactive_logon |
| 2.3.7.5 | Configure 'Interactive logon: Message title for users | 已覆盖 | interactive_logon |
| 2.3.7.6 | Ensure 'Interactive logon: Prompt user to change | 新增 | win_cis_baseline PasswordExpiryWarning |
| 2.3.7.7 | Ensure 'Interactive logon: Smart card removal behavior' is | 新增 | win_cis_baseline ScRemoveOption |
| 2.3.8.1 | Ensure 'Microsoft network client: Digitally sign | 已覆盖 | smb_signing |
| 2.3.8.2 | Ensure 'Microsoft network client: Send unencrypted | 新增 | win_cis_baseline EnablePlainTextPassword |
| 2.3.9.1 | Ensure 'Microsoft network server: Amount of idle time | 新增 | win_cis_baseline AutoDisconnect |
| 2.3.9.2 | Ensure 'Microsoft network server: Digitally sign | 已覆盖 | smb_signing |
| 2.3.9.3 | Ensure 'Microsoft network server: Disconnect clients when | 新增 | win_cis_baseline EnableForcedLogoff |
| 2.3.9.4 | Ensure 'Microsoft network server: Server SPN target | 新增(audit-only) | win_cis_baseline SMBServerNameHardeningLevel（audit-only，场景面只报告） |
| 2.3.10.1 | Ensure 'Network access: Allow anonymous SID/Name | 新增 | win_cis_baseline LSAAnonymousNameLookup |
| 2.3.10.2 | Ensure 'Network access: Do not allow anonymous | 已覆盖 | anon_access RestrictAnonymous(SAM) |
| 2.3.10.3 | Ensure 'Network access: Do not allow anonymous | 已覆盖 | anon_access RestrictAnonymous(SAM) |
| 2.3.10.4 | Ensure 'Network access: Do not allow storage of | 新增 | win_cis_baseline DisableDomainCreds |
| 2.3.10.5 | Ensure 'Network access: Let Everyone permissions | 新增 | win_cis_baseline EveryoneIncludesAnonymous |
| 2.3.10.6 | Ensure 'Network access: Named Pipes that can be | 不适用 | 命名管道/共享/远程注册表路径白名单属场景清单，手动维护（MANUAL） |
| 2.3.10.7 | Ensure 'Network access: Remotely accessible registry | 不适用 | 命名管道/共享/远程注册表路径白名单属场景清单，手动维护（MANUAL） |
| 2.3.10.8 | Ensure 'Network access: Remotely accessible registry | 不适用 | 命名管道/共享/远程注册表路径白名单属场景清单，手动维护（MANUAL） |
| 2.3.10.9 | Ensure 'Network access: Restrict anonymous access to | 新增 | win_cis_baseline RestrictNullSessAccess |
| 2.3.10.10 | Ensure 'Network access: Restrict clients allowed to | 新增 | win_cis_baseline RestrictRemoteSAM |
| 2.3.10.11 | Ensure 'Network access: Shares that can be accessed | 不适用 | 命名管道/共享/远程注册表路径白名单属场景清单，手动维护（MANUAL） |
| 2.3.10.12 | Ensure 'Network access: Sharing and security model | 新增 | win_cis_baseline ForceGuest |
| 2.3.11.1 | Ensure 'Network security: Allow Local System to use | 不适用 | LocalSystem 身份/LDAP 加密键口径把握不足且影响面大，手动（MANUAL） |
| 2.3.11.2 | Ensure 'Network security: Allow LocalSystem NULL | 不适用 | LocalSystem 身份/LDAP 加密键口径把握不足且影响面大，手动（MANUAL） |
| 2.3.11.3 | Ensure 'Network Security: Allow PKU2U authentication | 新增 | win_cis_baseline AllowOnlineID |
| 2.3.11.4 | Ensure 'Network security: Configure encryption types | 新增(audit-only) | win_cis_baseline SupportedEncryptionTypes（audit-only，场景面只报告） |
| 2.3.11.5 | Ensure 'Network security: Force logoff when logon hours | 不适用 | 域登录时段概念，standalone 工作站不适用 |
| 2.3.11.6 | Ensure 'Network security: LAN Manager authentication | 已覆盖 | win_smbv1_lanman LmCompatibilityLevel≥5 |
| 2.3.11.7 | Ensure 'Network security: LDAP client encryption | 不适用 | LocalSystem 身份/LDAP 加密键口径把握不足且影响面大，手动（MANUAL） |
| 2.3.11.8 | Ensure 'Network security: LDAP client signing | 新增 | win_cis_baseline LDAPClientIntegrity |
| 2.3.11.11 | Ensure 'Network security: Restrict NTLM: Audit | 新增 | win_cis_baseline AuditReceivingNTLMTraffic=2 自动（deep16） |
| 2.3.11.12 | Ensure 'Network security: Restrict NTLM: Outgoing | 新增(audit-only) | win_cis_baseline RestrictSendingNTLMTraffic（audit-only，场景面只报告） |
| 2.3.14.1 | Ensure 'System cryptography: Force strong key | 新增(audit-only) | win_cis_baseline ForceKeyProtection（audit-only，场景面只报告） |
| 2.3.15.1 | Ensure 'System objects: Require case insensitivity for | 新增 | win_cis_baseline ObCaseInsensitive |
| 2.3.15.2 | Ensure 'System objects: Strengthen default permissions | 新增 | win_cis_baseline ProtectionMode |
| 2.3.17.1 | Ensure 'User Account Control: Admin Approval Mode for | 新增 | win_uac 本轮补 |
| 2.3.17.2 | Ensure 'User Account Control: Behavior of the elevation | 已覆盖 | win_uac |
| 2.3.17.3 | Ensure 'User Account Control: Behavior of the elevation | 新增 | win_uac 本轮补 |
| 2.3.17.4 | Ensure 'User Account Control: Detect application | 新增 | win_uac 本轮补 |
| 2.3.17.5 | Ensure 'User Account Control: Only elevate UIAccess | 新增 | win_uac 本轮补 |
| 2.3.17.6 | Ensure 'User Account Control: Run all administrators in | 已覆盖 | win_uac |
| 2.3.17.7 | Ensure 'User Account Control: Switch to the secure | 已覆盖 | win_uac |
| 2.3.17.8 | Ensure 'User Account Control: Virtualize file and registry | 新增 | win_uac 本轮补 |
| 5.1 | Ensure 'Bluetooth Audio Gateway Service (BTAGService)' is | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.2 | Ensure 'Bluetooth Support Service (bthserv)' is set to | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.3 | Ensure 'Computer Browser (Browser)' is set to 'Disabled' or | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.4 | Ensure 'Downloaded Maps Manager (MapsBroker)' is set to | 已覆盖 | win_dangerous_services deny 表 |
| 5.5 | Ensure 'GameInput Service (GameInputSvc)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.6 | Ensure 'Geolocation Service (lfsvc)' is set to 'Disabled' | 已覆盖 | win_dangerous_services deny 表 |
| 5.7 | Ensure 'IIS Admin Service (IISADMIN)' is set to 'Disabled' or | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.8 | Ensure 'Infrared monitor service (irmon)' is set to 'Disabled' or | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.9 | Ensure 'Link-Layer Topology Discovery Mapper (lltdsvc)' is set | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.10 | Ensure 'Microsoft FTP Service (FTPSVC)' is set to 'Disabled' | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.11 | Ensure 'Microsoft iSCSI Initiator Service (MSiSCSI)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.12 | Ensure 'OpenSSH SSH Server (sshd)' is set to 'Disabled' or | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.13 | Ensure 'Peer Name Resolution Protocol (PNRPsvc)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.14 | Ensure 'Peer Networking Grouping (p2psvc)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.15 | Ensure 'Peer Networking Identity Manager (p2pimsvc)' is set | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.16 | Ensure 'PNRP Machine Name Publication Service | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.17 | Ensure 'Print Spooler (Spooler)' is set to 'Disabled' | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.18 | Ensure 'Problem Reports and Solutions Control Panel | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.19 | Ensure 'Remote Access Auto Connection Manager | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.20 | Ensure 'Remote Desktop Configuration (SessionEnv)' is set | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.21 | Ensure 'Remote Desktop Services (TermService)' is set to | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.22 | Ensure 'Remote Desktop Services UserMode Port | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.23 | Ensure 'Remote Procedure Call (RPC) Locator (RpcLocator)' | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.24 | Ensure 'Remote Registry (RemoteRegistry)' is set to | 已覆盖 | win_dangerous_services deny 表 |
| 5.25 | Ensure 'Routing and Remote Access (RemoteAccess)' is set | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.26 | Ensure 'Server (LanmanServer)' is set to 'Disabled' | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.27 | Ensure 'Simple TCP/IP Services (simptcp)' is set to | 已覆盖 | win_dangerous_services deny 表 |
| 5.28 | Ensure 'SNMP Service (SNMP)' is set to 'Disabled' or 'Not | 已覆盖 | win_dangerous_services deny 表 |
| 5.29 | Ensure 'Special Administration Console Helper (sacsvr)' is | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.30 | Ensure 'SSDP Discovery (SSDPSRV)' is set to 'Disabled' | 已覆盖 | win_dangerous_services deny 表 |
| 5.31 | Ensure 'UPnP Device Host (upnphost)' is set to 'Disabled' | 已覆盖 | win_dangerous_services deny 表 |
| 5.32 | Ensure 'Web Management Service (WMSvc)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.33 | Ensure 'Windows Error Reporting Service (WerSvc)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.34 | Ensure 'Windows Event Collector (Wecsvc)' is set to | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.35 | Ensure 'Windows Media Player Network Sharing Service | 已覆盖 | win_dangerous_services deny 表 |
| 5.36 | Ensure 'Windows Mobile Hotspot Service (icssvc)' is set to | 已覆盖 | win_dangerous_services deny 表 |
| 5.37 | Ensure 'Windows Push Notifications System Service | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.38 | Ensure 'Windows PushToInstall Service (PushToInstall)' is | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.39 | Ensure 'Windows Remote Management (WS-Management) | 新增(audit-only) | win_dangerous_services audit-only 表本轮补（停用断打印/共享/RDP/WinRM/蓝牙/VPN/通知场景面，只 WARN） |
| 5.40 | Ensure 'World Wide Web Publishing Service (W3SVC)' is set | 新增 | win_dangerous_services deny 表本轮补（未安装 PASS，场景必需可豁免） |
| 5.41 | Ensure 'Xbox Accessory Management Service | 已覆盖 | win_dangerous_services deny 表 |
| 5.42 | Ensure 'Xbox Live Auth Manager (XblAuthManager)' is set to | 已覆盖 | win_dangerous_services deny 表 |
| 5.43 | Ensure 'Xbox Live Game Save (XblGameSave)' is set to | 已覆盖 | win_dangerous_services deny 表 |
| 5.44 | Ensure 'Xbox Live Networking Service (XboxNetApiSvc)' is | 已覆盖 | win_dangerous_services deny 表 |
| 9.2.1 | Ensure 'Windows Firewall: Private: Firewall state' is set to | 已覆盖 | win_firewall_profiles |
| 9.2.2 | Ensure 'Windows Firewall: Private: Inbound connections' is | 新增 | win_firewall_profiles 本轮补入站默认 Block+通知关 |
| 9.2.3 | Ensure 'Windows Firewall: Private: Settings: Display a | 新增 | win_firewall_profiles 本轮补入站默认 Block+通知关 |
| 9.2.4 | Ensure 'Windows Firewall: Private: Logging: Name' is | 已覆盖 | firewall_logging |
| 9.2.5 | Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' | 已覆盖 | firewall_logging |
| 9.2.6 | Ensure 'Windows Firewall: Private: Logging: Log dropped | 已覆盖 | firewall_logging |
| 9.2.7 | Ensure 'Windows Firewall: Private: Logging: Log successful | 新增 | firewall_logging 本轮补成功连接日志判定+修复 |
| 9.3.1 | Ensure 'Windows Firewall: Public: Firewall state' is set to | 已覆盖 | win_firewall_profiles |
| 9.3.2 | Ensure 'Windows Firewall: Public: Inbound connections' is | 新增 | win_firewall_profiles 本轮补入站默认 Block+通知关 |
| 9.3.3 | Ensure 'Windows Firewall: Public: Settings: Display a | 新增 | win_firewall_profiles 本轮补入站默认 Block+通知关 |
| 9.3.4 | Ensure 'Windows Firewall: Public: Logging: Name' is | 已覆盖 | firewall_logging |
| 9.3.5 | Ensure 'Windows Firewall: Public: Logging: Size limit (KB)' | 已覆盖 | firewall_logging |
| 9.3.6 | Ensure 'Windows Firewall: Public: Logging: Log dropped | 已覆盖 | firewall_logging |
| 9.3.7 | Ensure 'Windows Firewall: Public: Logging: Log successful | 新增 | firewall_logging 本轮补成功连接日志判定+修复 |
| 17.1.1 | Ensure 'Audit Credential Validation' is set to 'Success and | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.2.1 | Ensure 'Audit Application Group Management' is set to | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.2.2 | Ensure 'Audit Security Group Management' is set to | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.2.3 | Ensure 'Audit User Account Management' is set to | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.3.1 | Ensure 'Audit PNP Activity' is set to include 'Success' | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.3.2 | Ensure 'Audit Process Creation' is set to include 'Success' | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.5.1 | Ensure 'Audit Account Lockout' is set to include 'Failure' | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.5.2 | Ensure 'Audit Group Membership' is set to include | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.5.3 | Ensure 'Audit Logoff' is set to include 'Success' | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.5.4 | Ensure 'Audit Logon' is set to 'Success and Failure' | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.5.5 | Ensure 'Audit Other Logon/Logoff Events' is set to | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.5.6 | Ensure 'Audit Special Logon' is set to include 'Success' | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.6.1 | Ensure 'Audit Detailed File Share' is set to include 'Failure' | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.6.2 | Ensure 'Audit File Share' is set to 'Success and Failure' | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.6.3 | Ensure 'Audit Other Object Access Events' is set to | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.6.4 | Ensure 'Audit Removable Storage' is set to 'Success and | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.7.1 | Ensure 'Audit Audit Policy Change' is set to include | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.7.2 | Ensure 'Audit Authentication Policy Change' is set to | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.7.3 | Ensure 'Audit Authorization Policy Change' is set to include | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.7.4 | Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.7.5 | Ensure 'Audit Other Policy Change Events' is set to include | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.8.1 | Ensure 'Audit Sensitive Privilege Use' is set to 'Success' | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.9.1 | Ensure 'Audit IPsec Driver' is set to 'Success and Failure' | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.9.2 | Ensure 'Audit Other System Events' is set to 'Success and | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.9.3 | Ensure 'Audit Security State Change' is set to include | 已覆盖 | win_audit_policy（本轮加严 Failure 面） |
| 17.9.4 | Ensure 'Audit Security System Extension' is set to include | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 17.9.5 | Ensure 'Audit System Integrity' is set to 'Success and | 新增 | win_audit_policy 本轮扩至 CIS §17 全 27 子类别 |
| 18.1.1.1 | Ensure 'Prevent enabling lock screen camera' is set to | 新增 | win_cis_baseline NoLockScreenCamera |
| 18.1.1.2 | Ensure 'Prevent enabling lock screen slide show' is set to | 新增 | win_cis_baseline NoLockScreenSlideshow |
| 18.1.2.2 | Ensure 'Allow users to enable online speech recognition | 新增 | win_cis_baseline AllowInputPersonalization |
| 18.1.3 | Ensure 'Allow Online Tips' is set to 'Disabled' (Automated) | 新增 | win_cis_baseline AllowOnlineTips |
| 18.4.1 | Ensure 'Configure SMB v1 client driver' is set to 'Enabled: | 已覆盖 | win_smbv1_lanman |
| 18.4.2 | Ensure 'Configure SMB v1 server' is set to 'Disabled' | 已覆盖 | win_smbv1_lanman |
| 18.4.3 | Ensure 'Enable Certificate Padding' is set to 'Enabled' | 新增 | win_cis_baseline EnableCertPaddingCheck |
| 18.4.4 | Ensure 'Enable Structured Exception Handling Overwrite | 新增 | win_cis_baseline DisableExceptionChainValidation |
| 18.4.5 | Ensure 'NetBT NodeType configuration' is set to 'Enabled: | 已覆盖 | win_llmnr_netbios NodeType 证据面 |
| 18.4.6 | Ensure 'WDigest Authentication' is set to 'Disabled' | 已覆盖 | wdigest |
| 18.5.1 | Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' | 已覆盖 | win_autologon |
| 18.5.2 | Ensure 'MSS: (DisableIPSourceRouting IPv6) IP source | 新增 | win_cis_baseline DisableIPSourceRouting |
| 18.5.3 | Ensure 'MSS: (DisableIPSourceRouting) IP source routing | 新增 | win_cis_baseline DisableIPSourceRouting |
| 18.5.4 | Ensure 'MSS: (DisableSavePassword) Prevent the dial-up | 新增 | win_cis_baseline DisableSavePassword |
| 18.5.5 | Ensure 'MSS: (EnableICMPRedirect) Allow ICMP redirects | 新增 | win_cis_baseline EnableICMPRedirect |
| 18.5.6 | Ensure 'MSS: (KeepAliveTime) How often keep-alive | 不适用 | MSS 网络调优值（KeepAlive/重传/警告阈值）场景相关，手动（MANUAL） |
| 18.5.7 | Ensure 'MSS: (NoNameReleaseOnDemand) Allow the | 新增 | win_cis_baseline NoNameReleaseOnDemand |
| 18.5.8 | Ensure 'MSS: (PerformRouterDiscovery) Allow IRDP to | 新增 | win_cis_baseline PerformRouterDiscovery |
| 18.5.9 | Ensure 'MSS: (SafeDllSearchMode) Enable Safe DLL | 新增 | win_cis_baseline SafeDllSearchMode |
| 18.5.10 | Ensure 'MSS: (TcpMaxDataRetransmissions IPv6) How | 不适用 | MSS 网络调优值（KeepAlive/重传/警告阈值）场景相关，手动（MANUAL） |
| 18.5.11 | Ensure 'MSS: (TcpMaxDataRetransmissions) How many | 不适用 | MSS 网络调优值（KeepAlive/重传/警告阈值）场景相关，手动（MANUAL） |
| 18.5.12 | Ensure 'MSS: (WarningLevel) Percentage threshold for | 不适用 | MSS 网络调优值（KeepAlive/重传/警告阈值）场景相关，手动（MANUAL） |
| 18.6.4.1 | Ensure 'Configure multicast DNS (mDNS) protocol' is set | 新增 | win_cis_baseline EnableMDNS |
| 18.6.4.2 | Ensure 'Turn off default IPv6 DNS Servers' is set to | 不适用 | 默认 IPv6 DNS 服务器属网络场景配置，手动 |
| 18.6.5.1 | Ensure 'Enable Font Providers' is set to 'Disabled' | 新增 | win_cis_baseline EnableFontProviders |
| 18.6.7.1 | Ensure 'Audit client does not support encryption' is set to | 新增 | win_cis_baseline AuditClientDoesNotSupportEncryption |
| 18.6.7.2 | Ensure 'Audit client does not support signing' is set to | 新增 | win_cis_baseline AuditClientDoesNotSupportSigning |
| 18.6.7.3 | Ensure 'Audit insecure guest logon' is set to 'Enabled' | 新增 | win_cis_baseline AuditInsecureGuestLogon |
| 18.6.7.4 | Ensure 'Enable authentication rate limiter' is set to | 新增 | win_cis_baseline EnableAuthRateLimiter |
| 18.6.7.5 | Ensure 'Enable remote mailslots' is set to 'Disabled' | 新增 | win_cis_baseline EnableRemoteMailslots |
| 18.6.7.6 | Ensure 'Mandate the minimum version of SMB' is set to | 不适用 | SMB 最低方言强制键口径未真机核实，手动（防断旧 NAS/共享） |
| 18.6.7.7 | Ensure 'Set authentication rate limiter delay | 不适用 | SMB 认证速率延迟值场景相关，手动 |
| 18.6.8.1 | Ensure 'Audit insecure guest logon' is set to 'Enabled' | 新增 | win_cis_baseline AuditInsecureGuestLogon |
| 18.6.8.2 | Ensure 'Audit server does not support encryption' is set | 新增 | win_cis_baseline AuditServerDoesNotSupportEncryption |
| 18.6.8.3 | Ensure 'Audit server does not support signing' is set to | 新增 | win_cis_baseline AuditServerDoesNotSupportSigning |
| 18.6.8.4 | Ensure 'Enable insecure guest logons' is set to 'Disabled' | 新增 | win_cis_baseline AllowInsecureGuestAuth |
| 18.6.8.5 | Ensure 'Enable remote mailslots' is set to 'Disabled' | 新增 | win_cis_baseline EnableRemoteMailslots |
| 18.6.8.6 | Ensure 'Mandate the minimum version of SMB' is set to | 不适用 | SMB 最低方言强制键口径未真机核实，手动（防断旧 NAS/共享） |
| 18.6.8.7 | Ensure 'Require Encryption' is set to 'Enabled' | 新增 | win_cis_baseline RequireEncryption（LanmanWorkstation 键；scenario 声明 smb 依赖时 MANUAL） |
| 18.6.9.1 | Ensure 'Turn on Mapper I/O (LLTDIO) driver' is set to | 已覆盖(audit-only) | lltdsvc 已入 win_dangerous_services deny 表；LLTD 驱动策略手动 |
| 18.6.9.2 | Ensure 'Turn on Responder (RSPNDR) driver' is set to | 已覆盖(audit-only) | lltdsvc 已入 win_dangerous_services deny 表；LLTD 驱动策略手动 |
| 18.6.10.2 | Ensure 'Turn off Microsoft Peer-to-Peer Networking | 新增 | win_cis_baseline Disabled |
| 18.6.11.2 | Ensure 'Prohibit installation and configuration of | 不适用 | 网络桥/ICS 属场景网络功能，手动（icssvc 服务已禁用） |
| 18.6.11.3 | Ensure 'Prohibit use of Internet Connection Sharing on | 不适用 | 网络桥/ICS 属场景网络功能，手动（icssvc 服务已禁用） |
| 18.6.19.2.1 | Disable IPv6 (Ensure TCPIP6 Parameter | 不适用 | 禁用 IPv6 为破坏性 L2 项，可能断场景网络，不自动执行 |
| 18.6.20.1 | Ensure 'Configuration of wireless settings using | 不适用 | 无线/Wi-Fi 策略属场景网络配置，手动 |
| 18.6.20.2 | Ensure 'Prohibit access of the Windows Connect Now | 不适用 | 无线/Wi-Fi 策略属场景网络配置，手动 |
| 18.6.21.1 | Ensure 'Minimize the number of simultaneous | 不适用 | 无线/Wi-Fi 策略属场景网络配置，手动 |
| 18.6.23.2.1 | Ensure 'Allow Windows to automatically connect to | 不适用 | 无线/Wi-Fi 策略属场景网络配置，手动 |
| 18.7.1 | Ensure 'Allow Print Spooler to accept client connections' is | 新增 | win_cis_baseline RegisterSpoolerRemoteRpcEndPoint |
| 18.7.2 | Ensure 'Configure Redirection Guard' is set to 'Enabled: | 新增 | win_cis_baseline RedirectionGuardPolicy |
| 18.7.3 | Ensure 'Configure RPC connection settings: Protocol to | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.4 | Ensure 'Configure RPC connection settings: Use | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.5 | Ensure 'Configure RPC listener settings: Protocols to allow | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.6 | Ensure 'Configure RPC listener settings: Authentication | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.7 | Ensure 'Configure RPC over TCP port' is set to 'Enabled: | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.8 | Ensure 'Configure RPC packet level privacy setting for | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.9 | Ensure 'Configure Windows protected print' is set to | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.10 | Ensure 'Limits print driver installation to Administrators' is | 已覆盖 | print_hardening |
| 18.7.11 | Ensure 'Manage processing of Queue-specific files' is set | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.12 | Ensure 'Point and Print Restrictions: When installing | 已覆盖 | print_hardening |
| 18.7.13 | Ensure 'Point and Print Restrictions: When updating | 已覆盖 | print_hardening |
| 18.7.14 | Ensure 'Require IPPS for IPP printers' is set to 'Enabled' | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.15 | Ensure 'Set TLS/SSL security policy for IPP printers: | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.16 | Ensure 'Set TLS/SSL security policy for IPP printers: | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.17 | Ensure 'Set TLS/SSL security policy for IPP printers: | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.7.18 | Ensure 'Set TLS/SSL security policy for IPP printers: | 不适用 | 打印 RPC/IPP/TLS 策略细项属打印场景配置，手动（核心面见 print_hardening） |
| 18.8.1.1 | Ensure 'Turn off notifications network usage' is set to | 新增 | win_cis_baseline NoCloudApplicationNotification（deep17 键/值名修正） |
| 18.8.2 | Ensure 'Remove Personalized Website Recommendations | 不适用 | 个性化网站推荐属消费者体验面，手动 |
| 18.9.3.1 | Ensure 'Include command line in process creation | 新增 | win_cis_baseline ProcessCreationIncludeCmdLine_Enabled |
| 18.9.4.1 | Ensure 'Encryption Oracle Remediation' is set to | 新增 | win_cis_baseline AllowEncryptionOracle（CredSSP Parameters 正确键；scenario 声明 RDP/CredSSP 依赖时 MANUAL 门控） |
| 18.9.4.2 | Ensure 'Remote host allows delegation of non-exportable | 新增 | win_cis_baseline AllowProtectedCreds |
| 18.9.5.1 | Ensure 'Turn On Virtualization Based Security' is set to | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.5.2 | Ensure 'Turn On Virtualization Based Security: Select | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.5.3 | Ensure 'Turn On Virtualization Based Security: | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.5.4 | Ensure 'Turn On Virtualization Based Security: Require | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.5.5 | Ensure 'Turn On Virtualization Based Security: | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.5.6 | Ensure 'Turn On Virtualization Based Security: Secure | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.5.7 | Ensure 'Turn On Virtualization Based Security: Kernel- | 已覆盖(audit-only) | vbs_credguard audit-only（VBS/Credential Guard 状态面，策略细项手动） |
| 18.9.7.1.1 | Ensure 'Prevent installation of devices using drivers | 不适用 | 设备安装限制属硬件场景决定，手动 |
| 18.9.7.2 | Ensure 'Prevent automatic download of applications | 不适用 | 设备安装限制属硬件场景决定，手动 |
| 18.9.13.1 | Ensure 'Boot-Start Driver Initialization Policy' is set to | 不适用 | Boot-Start 驱动策略影响启动兼容，手动 |
| 18.9.17.1 | Ensure 'Enable / disable CLFS logfile authentication' is | 不适用 | CLFS 日志认证属兼容性项，手动 |
| 18.9.19.2 | Ensure 'Continue experiences on this device' is set to | 新增 | win_cis_baseline EnableCdp |
| 18.9.20.1.1 | Ensure 'Turn off access to the Store' is set to | 新增(audit-only) | win_cis_baseline NoUseStoreOpenWith（audit-only，场景面只报告；RemoveWindowsStore 属 18.10.66.4） |
| 18.9.20.1.2 | Ensure 'Turn off downloading of print drivers over | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.3 | Ensure 'Turn off handwriting personalization data | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.4 | Ensure 'Turn off handwriting recognition error | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.5 | Ensure 'Turn off Internet Connection Wizard if URL | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.6 | Ensure 'Turn off Internet download for Web publishing | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.7 | Ensure 'Turn off printing over HTTP' is set to | 新增 | win_cis_baseline DisableHTTPPrinting |
| 18.9.20.1.8 | Ensure 'Turn off Registration if URL connection is | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.9 | Ensure 'Turn off Search Companion content file | 新增 | win_cis_baseline DisableContentFileUpdates（deep17 编号/实现修正） |
| 18.9.20.1.10 | Ensure 'Turn off the "Order Prints" picture task' is set | 新增 | win_cis_baseline NoOnlinePrintsWizard（deep17 编号/键修正） |
| 18.9.20.1.11 | Ensure 'Turn off the "Publish to Web" task for files | 新增 | win_cis_baseline NoPublishingWizard |
| 18.9.20.1.12 | Ensure 'Turn off the Windows Messenger Customer | 不适用 | 旧版 Internet 通信子项（手写/向导/Messenger 等）现代系统多已移除，手动确认 |
| 18.9.20.1.13 | Ensure 'Turn off Windows Customer Experience | 新增 | win_cis_baseline CEIPEnable |
| 18.9.20.1.14 | Ensure 'Turn off Windows Error Reporting' is set to | 新增 | win_cis_baseline Disabled |
| 18.9.23.1 | Ensure 'Support device authentication using certificate' | 不适用 | 设备证书认证属场景 PKI 决定，手动 |
| 18.9.24.1 | Ensure 'Enumeration policy for external devices | 新增(audit-only) | win_cis_baseline DeviceEnumerationPolicy（audit-only，场景面只报告） |
| 18.9.27.1 | Ensure 'Allow Custom SSPs and APs to be loaded into | 新增 | win_cis_baseline AllowCustomSSPsAPs |
| 18.9.27.2 | Ensure 'Configures LSASS to run as a protected | 已覆盖(audit-only) | lsass_ppl audit-only（RunAsPPL 状态面） |
| 18.9.28.1 | Ensure 'Disallow copying of user input methods to the | 新增 | win_cis_baseline BlockUserInputMethodsForSignIn |
| 18.9.29.1 | Ensure 'Block user from showing account details on | 新增 | win_cis_baseline BlockUserFromShowingAccountDetailsOnSignin |
| 18.9.29.2 | Ensure 'Do not display network selection UI' is set to | 新增 | win_cis_baseline DontDisplayNetworkSelectionUI |
| 18.9.29.3 | Ensure 'Turn off app notifications on the lock screen' is | 新增 | win_cis_baseline DisableLockScreenAppNotifications |
| 18.9.29.4 | Ensure 'Turn on convenience PIN sign-in' is set to | 新增(audit-only) | win_cis_baseline AllowDomainPINLogon（audit-only，场景面只报告） |
| 18.9.33.1 | Ensure 'Allow Clipboard synchronization across | 新增 | win_cis_baseline AllowCrossDeviceClipboard |
| 18.9.33.2 | Ensure 'Allow upload of User Activities' is set to | 新增 | win_cis_baseline UploadUserActivities |
| 18.9.35.6.1 | Ensure 'Allow network connectivity during connected- | 不适用 | 电源/睡眠策略属场景决定，手动（唤醒密码与 win_screen_lock 互补） |
| 18.9.35.6.2 | Ensure 'Allow network connectivity during connected- | 不适用 | 电源/睡眠策略属场景决定，手动（唤醒密码与 win_screen_lock 互补） |
| 18.9.35.6.3 | Ensure 'Allow standby states (S1-S3) when sleeping | 不适用 | 电源/睡眠策略属场景决定，手动（唤醒密码与 win_screen_lock 互补） |
| 18.9.35.6.4 | Ensure 'Allow standby states (S1-S3) when sleeping | 不适用 | 电源/睡眠策略属场景决定，手动（唤醒密码与 win_screen_lock 互补） |
| 18.9.35.6.5 | Ensure 'Require a password when a computer wakes | 不适用 | 电源/睡眠策略属场景决定，手动（唤醒密码与 win_screen_lock 互补） |
| 18.9.35.6.6 | Ensure 'Require a password when a computer wakes | 不适用 | 电源/睡眠策略属场景决定，手动（唤醒密码与 win_screen_lock 互补） |
| 18.9.37.1 | Ensure 'Configure Offer Remote Assistance' is set to | 已覆盖 | remote_assist |
| 18.9.37.2 | Ensure 'Configure Solicited Remote Assistance' is set | 已覆盖 | remote_assist |
| 18.9.38.1 | Ensure 'Enable RPC Endpoint Mapper Client | 新增 | win_cis_baseline EnableAuthEpResolution |
| 18.9.38.2 | Ensure 'Restrict Unauthenticated RPC clients' is set to | 新增 | win_cis_baseline RestrictRemoteClients（Windows NT\Rpc 键；scenario 声明 rpc 依赖时 MANUAL） |
| 18.9.49.5.1 | Ensure 'Microsoft Support Diagnostic Tool: Turn on | 不适用 | MSDT/PerfTrack 诊断面手动 |
| 18.9.49.11.1 | Ensure 'Enable/Disable PerfTrack' is set to | 不适用 | MSDT/PerfTrack 诊断面手动 |
| 18.9.51.1 | Ensure 'Turn off the advertising ID' is set to 'Enabled' | 新增 | win_cis_baseline DisabledByGroupPolicy |
| 18.9.53.1.1 | Ensure 'Enable Windows NTP Client' is set to | 新增 | win_cis_baseline Enabled |
| 18.9.54 | (L1) Ensure 'Configure the behavior of the sudo | 新增 | win_cis_baseline Enabled |
| 18.10.3.1 | Ensure 'Turn off API Sampling' is set to 'Enabled' | 不适用 | 应用兼容性遥测子项手动 |
| 18.10.3.2 | Ensure 'Turn off Application Footprint' is set to 'Enabled' | 不适用 | 应用兼容性遥测子项手动 |
| 18.10.3.3 | Ensure 'Turn off Install Tracing' is set to 'Enabled' | 不适用 | 应用兼容性遥测子项手动 |
| 18.10.4.1 | Ensure 'Allow a Windows app to share application data | 不适用 | 应用数据共享属场景决定，手动 |
| 18.10.4.2 | Ensure 'Not allow per-user unsigned packages to install | 新增 | win_cis_baseline DisablePerUserUnsignedPackagesByDefault=1（deep17 值名/目标修正） |
| 18.10.4.3 | Ensure 'Prevent non-admin users from installing | 新增 | win_cis_baseline BlockNonAdminUserInstall=1（deep17 值名/目标修正） |
| 18.10.5.1 | Ensure 'Let Windows apps activate with voice while the | 新增 | win_cis_baseline LetAppsActivateWithVoiceAboveLock |
| 18.10.6.1 | Ensure 'Allow Microsoft accounts to be optional' is set | 新增 | win_cis_baseline MSAOptional |
| 18.10.6.2 | Ensure 'Block launching Universal Windows apps with | 不适用 | 托管内容 WinRT 访问属场景决定，手动 |
| 18.10.8.1 | Ensure 'Disallow Autoplay for non-volume devices' is | 新增 | win_cis_baseline NoAutoplayfornonVolume |
| 18.10.8.2 | Ensure 'Set the default behavior for AutoRun' is set to | 新增 | win_cis_baseline NoAutorun |
| 18.10.8.3 | Ensure 'Turn off Autoplay' is set to 'Enabled: All drives' | 已覆盖 | autoplay NoDriveTypeAutoRun=255 |
| 18.10.9.1.1 | Ensure 'Configure enhanced anti-spoofing' is set to | 新增 | win_cis_baseline EnhancedAntiSpoofing |
| 18.10.10.1.1 | Ensure 'Allow access to BitLocker-protected fixed | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.2 | Ensure 'Choose how BitLocker-protected fixed | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.3 | Ensure 'Choose how BitLocker-protected fixed | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.4 | Ensure 'Choose how BitLocker-protected fixed | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.5 | Ensure 'Choose how BitLocker-protected fixed | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.6 | Ensure 'Choose how BitLocker-protected fixed | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.7 | Ensure 'Configure use of hardware-based encryption | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.8 | Ensure 'Configure use of passwords for fixed data | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.9 | Ensure 'Configure use of smart cards on fixed data | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.1.10 | Ensure 'Configure use of smart cards on fixed data | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.1 | Ensure 'Allow enhanced PINs for startup' is set to | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.2 | Ensure 'Allow Secure Boot for integrity validation' is | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.3 | Ensure 'Choose how BitLocker-protected operating | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.4 | Ensure 'Choose how BitLocker-protected operating | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.5 | Ensure 'Choose how BitLocker-protected operating | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.6 | Ensure 'Choose how BitLocker-protected operating | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.7 | Ensure 'Choose how BitLocker-protected operating | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.2.8 | Ensure 'Configure use of hardware-based encryption | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.1 | Ensure 'Allow access to BitLocker-protected | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.2 | Ensure 'Choose how BitLocker-protected removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.3 | Ensure 'Choose how BitLocker-protected removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.4 | Ensure 'Choose how BitLocker-protected removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.5 | Ensure 'Choose how BitLocker-protected removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.6 | Ensure 'Choose how BitLocker-protected removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.7 | Ensure 'Configure use of hardware-based encryption | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.8 | Ensure 'Configure use of passwords for removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.9 | Ensure 'Configure use of smart cards on removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.10 | Ensure 'Configure use of smart cards on removable | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.10.3.11 | Ensure 'Deny write access to removable drives not | 已覆盖(audit-only) | bitlocker_status audit-only（加密状态面；BitLocker 策略细项属场景决定，手动） |
| 18.10.11.1 | Ensure 'Allow Use of Camera' is set to 'Disabled' | 新增(audit-only) | win_cis_baseline AllowCamera（audit-only，场景面只报告） |
| 18.10.13.1 | Ensure 'Turn off cloud consumer account state | 新增 | win_cis_baseline DisableConsumerAccountStateContent |
| 18.10.13.2 | Ensure 'Turn off cloud optimized content' is set to | 新增 | win_cis_baseline DisableCloudOptimizedContent |
| 18.10.13.3 | Ensure 'Turn off Microsoft consumer experiences' is | 新增 | win_cis_baseline DisableWindowsConsumerFeatures |
| 18.10.14.1 | Ensure 'Require pin for pairing' is set to 'Enabled: First | 新增 | win_cis_baseline RequirePinForPairing |
| 18.10.15.1 | Ensure 'Do not display the password reveal button' is | 新增 | win_cis_baseline DisablePasswordReveal |
| 18.10.15.2 | Ensure 'Enumerate administrator accounts on | 新增 | win_cis_baseline EnumerateAdministrators |
| 18.10.15.3 | Ensure 'Prevent the use of security questions for local | 新增 | win_cis_baseline NoLocalPasswordResetQuestions |
| 18.10.16.1 | Ensure 'Allow Diagnostic Data' is set to 'Enabled: | 新增 | win_cis_baseline AllowTelemetry（接受 {0,1}，写 1；Server 写 0，合法分歧注明） |
| 18.10.16.2 | Ensure 'Configure Authenticated Proxy usage for the | 不适用 | 诊断数据代理/审计/日志收集细项手动 |
| 18.10.16.3 | Ensure 'Do not show feedback notifications' is set to | 新增 | win_cis_baseline DoNotShowFeedbackNotifications |
| 18.10.16.4 | Ensure 'Enable OneSettings Auditing' is set to | 不适用 | 诊断数据代理/审计/日志收集细项手动 |
| 18.10.16.5 | Ensure 'Limit Diagnostic Log Collection' is set to | 不适用 | 诊断数据代理/审计/日志收集细项手动 |
| 18.10.16.6 | Ensure 'Limit Dump Collection' is set to 'Enabled' | 不适用 | 诊断数据代理/审计/日志收集细项手动 |
| 18.10.17.1 | Ensure 'Download Mode' is NOT set to 'Enabled: | 新增(audit-only) | win_cis_baseline DODownloadMode（audit-only，场景面只报告） |
| 18.10.18.1 | Ensure 'Enable App Installer' is set to 'Disabled' | 新增(audit-only) | win_cis_baseline EnableAppInstaller（audit-only，场景面只报告） |
| 18.10.18.2 | Ensure 'Enable App Installer Experimental Features' is | 不适用 | App Installer/winget 细项属场景软件分发决定，手动 |
| 18.10.18.3 | Ensure 'Enable App Installer Hash Override' is set to | 不适用 | App Installer/winget 细项属场景软件分发决定，手动 |
| 18.10.18.4 | Ensure 'Enable App Installer Local Archive Malware | 不适用 | App Installer/winget 细项属场景软件分发决定，手动 |
| 18.10.18.5 | Ensure 'Enable App Installer Microsoft Store Source | 不适用 | App Installer/winget 细项属场景软件分发决定，手动 |
| 18.10.18.6 | Ensure 'Enable App Installer ms-appinstaller protocol' | 新增 | win_cis_baseline EnableMSAppInstallerProtocol |
| 18.10.18.7 | Ensure 'Enable Windows Package Manager command | 不适用 | App Installer/winget 细项属场景软件分发决定，手动 |
| 18.10.26.1.1 | Ensure 'Application: Control Event Log behavior | 已覆盖 | eventlog_retention |
| 18.10.26.1.2 | Ensure 'Application: Specify the maximum log file | 已覆盖 | eventlog_retention |
| 18.10.26.2.1 | Ensure 'Security: Control Event Log behavior when | 已覆盖 | eventlog_retention |
| 18.10.26.2.2 | Ensure 'Security: Specify the maximum log file size | 已覆盖 | eventlog_retention |
| 18.10.26.3.1 | Ensure 'Setup: Control Event Log behavior when the | 已覆盖 | eventlog_retention |
| 18.10.26.3.2 | Ensure 'Setup: Specify the maximum log file size | 已覆盖 | eventlog_retention |
| 18.10.26.4.1 | Ensure 'System: Control Event Log behavior when | 已覆盖 | eventlog_retention |
| 18.10.26.4.2 | Ensure 'System: Specify the maximum log file size | 已覆盖 | eventlog_retention |
| 18.10.29.2 | Ensure 'Turn off account-based insights, recent, | 不适用 | Explorer 洞察/Mark-of-the-Web 属场景决定，手动 |
| 18.10.29.3 | Ensure 'Turn off Data Execution Prevention for | 新增 | win_cis_baseline NoDataExecutionPrevention |
| 18.10.29.4 | Ensure 'Do not apply the Mark of the Web tag to files | 不适用 | Explorer 洞察/Mark-of-the-Web 属场景决定，手动 |
| 18.10.29.5 | Ensure 'Turn off heap termination on corruption' is set | 新增 | win_cis_baseline NoHeapTerminationOnCorruption |
| 18.10.29.6 | Ensure 'Turn off shell protocol protected mode' is set | 新增 | win_cis_baseline PreXPSP2ShellProtocolBehavior |
| 18.10.36.1 | Ensure 'Turn off location' is set to 'Enabled' | 新增 | win_cis_baseline DisableLocation |
| 18.10.40.1 | Ensure 'Allow Message Service Cloud Sync' is set to | 新增 | win_cis_baseline AllowMessageSync |
| 18.10.41.1 | Ensure 'Block all consumer Microsoft account user | 新增(audit-only) | win_cis_baseline DisableUserAuth（audit-only，场景面只报告；deep17 值名修正） |
| 18.10.43.1 | Ensure 'Allow auditing events in Microsoft Defender | 不适用 | Defender Application Guard 属可选功能/场景决定，手动 |
| 18.10.43.2 | Ensure 'Allow camera and microphone access in | 不适用 | Defender Application Guard 属可选功能/场景决定，手动 |
| 18.10.43.3 | Ensure 'Allow data persistence for Microsoft Defender | 不适用 | Defender Application Guard 属可选功能/场景决定，手动 |
| 18.10.43.4 | Ensure 'Allow files to download and save to the host | 不适用 | Defender Application Guard 属可选功能/场景决定，手动 |
| 18.10.43.6 | Ensure 'Turn on Microsoft Defender Application Guard | 不适用 | Defender Application Guard 属可选功能/场景决定，手动 |
| 18.10.49.1 | Ensure 'Enable news and interests on the taskbar' is | 新增 | win_cis_baseline EnableFeeds（Windows Feeds 键；deep17 修正） |
| 18.10.50.1 | Ensure 'Prevent the usage of OneDrive for file storage' | 新增(audit-only) | win_cis_baseline DisableFileSyncNGSC（audit-only，场景面只报告） |
| 18.10.56.1 | Ensure 'Turn off Push To Install service' is set to | 新增 | win_cis_baseline DisablePushToInstall |
| 18.10.57.2.2 | Ensure 'Disable Cloud Clipboard integration for | 不适用 | RDP 客户端云剪贴板细项手动 |
| 18.10.57.2.3 | Ensure 'Do not allow passwords to be saved' is set | 新增 | win_cis_baseline DisablePasswordSaving（deep17 值名修正） |
| 18.10.57.3.2.1 | Ensure 'Allow users to connect remotely by using | 已覆盖 | win_rdp_nla（RDP 连接开关场景门+NLA） |
| 18.10.57.3.3.1 | Ensure 'Allow UI Automation redirection' is set to | 不适用 | RDP 重定向细项（UIA/位置/WebAuthn/剪贴板方向）键口径未真机核实，手动 |
| 18.10.57.3.3.2 | Ensure 'Do not allow COM port redirection' is set | 新增(audit-only) | win_cis_baseline fDisableCcm（audit-only，场景面只报告） |
| 18.10.57.3.3.3 | Ensure 'Do not allow drive redirection' is set to | 新增(audit-only) | win_cis_baseline fDisableCdm（audit-only，场景面只报告） |
| 18.10.57.3.3.4 | Ensure 'Do not allow location redirection' is set to | 不适用 | RDP 重定向细项（UIA/位置/WebAuthn/剪贴板方向）键口径未真机核实，手动 |
| 18.10.57.3.3.5 | Ensure 'Do not allow LPT port redirection' is set to | 新增(audit-only) | win_cis_baseline fDisableLPT（audit-only，场景面只报告） |
| 18.10.57.3.3.6 | Ensure 'Do not allow supported Plug and Play | 新增(audit-only) | win_cis_baseline fDisablePNPRedir（audit-only，场景面只报告） |
| 18.10.57.3.3.7 | Ensure 'Do not allow WebAuthn redirection' is set | 不适用 | RDP 重定向细项（UIA/位置/WebAuthn/剪贴板方向）键口径未真机核实，手动 |
| 18.10.57.3.3.8 | Ensure 'Restrict clipboard transfer from server to | 不适用 | RDP 重定向细项（UIA/位置/WebAuthn/剪贴板方向）键口径未真机核实，手动 |
| 18.10.57.3.9.1 | Ensure 'Always prompt for password upon | 新增 | win_cis_baseline fPromptForPassword |
| 18.10.57.3.9.2 | Ensure 'Require secure RPC communication' is | 新增 | win_cis_baseline fEncryptRPCTraffic |
| 18.10.57.3.9.3 | Ensure 'Require use of specific security layer for | 新增 | win_cis_baseline SecurityLayer |
| 18.10.57.3.9.4 | Ensure 'Require user authentication for remote | 新增 | win_cis_baseline UserAuthentication |
| 18.10.57.3.9.5 | Ensure 'Set client connection encryption level' is | 新增 | win_cis_baseline MinEncryptionLevel |
| 18.10.57.3.10.1 | Ensure 'Set time limit for active but idle Remote | 不适用 | RDP 空闲时限属场景决定，手动 |
| 18.10.57.3.11.1 | Ensure 'Do not delete temp folders upon exit' is | 新增 | win_cis_baseline DeleteTempDirsOnExit |
| 18.10.58.1 | Ensure 'Prevent downloading of enclosures' is set to | 新增 | win_cis_baseline DisableEnclosureDownload |
| 18.10.59.2 | Ensure 'Allow Cloud Search' is set to 'Enabled: | 新增 | win_cis_baseline AllowCloudSearch |
| 18.10.59.3 | Ensure 'Allow Cortana' is set to 'Disabled' (Automated) | 新增 | win_cis_baseline AllowCortana |
| 18.10.59.4 | Ensure 'Allow Cortana above lock screen' is set to | 新增 | win_cis_baseline AllowCortanaAboveLock |
| 18.10.59.5 | Ensure 'Allow indexing of encrypted files' is set to | 新增 | win_cis_baseline AllowIndexingEncryptedStoresOrItems |
| 18.10.59.6 | Ensure 'Allow search and Cortana to use location' is | 新增 | win_cis_baseline AllowSearchToUseLocation |
| 18.10.59.7 | Ensure 'Allow search highlights' is set to 'Disabled' | 新增 | win_cis_baseline EnableDynamicContentInWSB |
| 18.10.63.1 | Ensure 'Turn off KMS Client Online AVS Validation' is | 不适用 | KMS 在线验证属激活场景，手动 |
| 18.10.66.1 | Ensure 'Disable all apps from Microsoft Store' is set to | 新增(audit-only) | win_cis_baseline DisableStoreApps（audit-only，场景面只报告） |
| 18.10.66.2 | Ensure 'Turn off Automatic Download and Install of | 新增 | win_cis_baseline AutoDownload |
| 18.10.66.3 | Ensure 'Turn off the offer to update to the latest | 新增 | win_cis_baseline DisableOSUpgrade |
| 18.10.66.4 | Ensure 'Turn off the Store application' is set to | 新增(audit-only) | win_cis_baseline RemoveWindowsStore（audit-only，场景面只报告） |
| 18.10.72.1 | Ensure 'Allow widgets' is set to 'Disabled' (Automated) | 新增 | win_cis_baseline AllowNewsAndInterests（Dsh 键；deep17 值名修正） |
| 18.10.73.1 | Ensure 'Allow Recall to be enabled' is set to 'Disabled' | 新增 | win_cis_baseline AllowRecallEnablement=0（deep17 值名/目标修正） |
| 18.10.77.1.1 | Ensure 'Automatic Data Collection' is set to 'Enabled' | 已覆盖(audit-only) | defender_hardening audit-only（Defender 状态面） |
| 18.10.77.1.2 | Ensure 'Notify Malicious' is set to 'Enabled' | 已覆盖(audit-only) | defender_hardening audit-only（Defender 状态面） |
| 18.10.77.1.3 | Ensure 'Notify Password Reuse' is set to 'Enabled' | 已覆盖(audit-only) | defender_hardening audit-only（Defender 状态面） |
| 18.10.77.1.4 | Ensure 'Notify Unsafe App' is set to 'Enabled' | 已覆盖(audit-only) | defender_hardening audit-only（Defender 状态面） |
| 18.10.77.1.5 | Ensure 'Service Enabled' is set to 'Enabled' | 已覆盖(audit-only) | defender_hardening audit-only（Defender 状态面） |
| 18.10.77.2.1 | Ensure 'Configure Windows Defender SmartScreen' | 已覆盖 | smartscreen |
| 18.10.79.1 | Ensure 'Enables or disables Windows Game | 新增 | win_cis_baseline AllowGameDVR |
| 18.10.80.1 | Ensure 'Enable ESS with Supported Peripherals' is set | 不适用 | ESS 外设生物识别属硬件场景，手动 |
| 18.10.81.1 | Ensure 'Allow suggested apps in Windows Ink | 新增 | win_cis_baseline AllowSuggestedAppsInWindowsInkWorkspace |
| 18.10.81.2 | Ensure 'Allow Windows Ink Workspace' is set to | 新增(audit-only) | win_cis_baseline AllowWindowsInkWorkspace（audit-only；接受 {0,1}，deep17 键/目标修正） |
| 18.10.82.1 | Ensure 'Allow user control over installs' is set to | 新增 | win_cis_baseline EnableUserControl |
| 18.10.82.2 | Ensure 'Always install with elevated privileges' is set to | 新增 | win_cis_baseline AlwaysInstallElevated |
| 18.10.82.3 | Ensure 'Prevent Internet Explorer security prompt for | 不适用 | IE 安装提示属遗留面，手动 |
| 18.10.83.1 | Ensure 'Configure the transmission of the user's | 不适用 | 登录信息传输细项手动 |
| 18.10.83.2 | Ensure 'Sign-in and lock last interactive user | 新增 | win_cis_baseline DisableAutomaticRestartSignOn |
| 18.10.88.1 | Ensure 'Turn on PowerShell Script Block Logging' is | 已覆盖 | ps_logging 脚本块日志 |
| 18.10.88.2 | Ensure 'Turn on PowerShell Transcription' is set to | 新增 | win_cis_baseline EnableTranscripting |
| 18.10.90.1.1 | Ensure 'Allow Basic authentication' is set to | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.90.1.2 | Ensure 'Allow unencrypted traffic' is set to 'Disabled' | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.90.1.3 | Ensure 'Disallow Digest authentication' is set to | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.90.2.1 | Ensure 'Allow Basic authentication' is set to | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.90.2.2 | Ensure 'Allow remote server management through | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.90.2.3 | Ensure 'Allow unencrypted traffic' is set to 'Disabled' | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.90.2.4 | Ensure 'Disallow WinRM from storing RunAs | 已覆盖(audit-only) | winrm_hardening audit-only |
| 18.10.91.1 | Ensure 'Allow Remote Shell Access' is set to | 新增 | win_cis_baseline AllowRemoteShellAccess |
| 18.10.92.1 | Ensure 'Allow clipboard sharing with Windows | 新增(audit-only) | win_cis_baseline AllowClipboardRedirection（audit-only，场景面只报告） |
| 18.10.92.2 | Ensure 'Allow mapping folders into Windows Sandbox' | 新增(audit-only) | win_cis_baseline AllowWriteToMappedFolders（audit-only，场景面只报告；deep17 值名修正） |
| 18.10.92.3 | Ensure 'Allow networking in Windows Sandbox' is set | 新增(audit-only) | win_cis_baseline AllowNetworking（audit-only，场景面只报告） |
| 18.10.93.2.1 | Ensure 'Prevent users from modifying settings' is set | 不适用 | Defender 安全中心设置锁定属场景决定，手动 |
| 18.10.94.1.1 | Ensure 'No auto-restart with logged on users for | 已覆盖(audit-only) | win_windows_update_scan / 更新状态面 audit-only；更新策略细项场景决定 |
| 18.10.94.2.1 | Ensure 'Configure Automatic Updates' is set to | 已覆盖(audit-only) | win_windows_update_scan / 更新状态面 audit-only；更新策略细项场景决定 |
| 18.10.94.2.2 | Ensure 'Configure Automatic Updates: Scheduled | 已覆盖(audit-only) | win_windows_update_scan / 更新状态面 audit-only；更新策略细项场景决定 |
| 18.10.94.2.3 | Ensure 'Enable features introduced via servicing that | 已覆盖(audit-only) | win_windows_update_scan / 更新状态面 audit-only；更新策略细项场景决定 |
| 18.10.94.2.4 | Ensure 'Remove access to “Pause updates” feature' | 新增 | win_cis_baseline SetDisablePauseUXAccess |
| 18.10.94.4.1 | Ensure 'Manage preview builds' is set to 'Disabled' | 新增 | win_cis_baseline ManagePreviewBuildsPolicyValue=1（deep17 值名/目标修正） |
| 18.10.94.4.2 | Ensure 'Select when Quality Updates are received' | 已覆盖(audit-only) | win_windows_update_scan / 更新状态面 audit-only；更新策略细项场景决定 |
| 18.10.94.4.3 | Ensure 'Enable optional updates' is set to 'Disabled' | 已覆盖(audit-only) | win_windows_update_scan / 更新状态面 audit-only；更新策略细项场景决定 |
| 18.11.1 | Ensure 'Disable HTTP proxy features: Disable WPAD' is | 已覆盖 | win_proxy_hosts_policy（WPAD/代理面） |
| 18.11.2 | Ensure 'Disable HTTP proxy features: Disable proxy | 已覆盖 | win_proxy_hosts_policy（WPAD/代理面） |
| 19.5.1.1 | Ensure 'Turn off toast notifications on the lock screen' is | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.6.6.1.1 | Ensure 'Turn off Help Experience Improvement | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.5.1 | Ensure 'Do not preserve zone information in file | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.5.2 | Ensure 'Notify antivirus programs when opening | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.8.1 | Ensure 'Configure Windows spotlight on lock screen' is | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.8.2 | Ensure 'Do not suggest third-party content in Windows | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.8.3 | Ensure 'Do not use diagnostic data for tailored | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.8.4 | Ensure 'Turn off all Windows spotlight features' is set to | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.8.5 | Ensure 'Turn off Spotlight collection on Desktop' is set to | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.26.1 | Ensure 'Prevent users from sharing files within their | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
| 19.7.46.2.1 | Ensure 'Prevent Codec Download' is set to 'Enabled' | 不适用 | per-user HKCU 策略，管理员运行写错 hive，手动/按用户配置 |
