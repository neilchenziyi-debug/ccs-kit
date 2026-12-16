# CIS Microsoft Windows Server 2022 Benchmark v5.1.0 覆盖对照表（deep14 E）

> deep15 状态语义（五态）：**自动修**=已覆盖/新增且备注无 audit-only/MANUAL（幂等、备份/门控/防锁死守卫下自动修复）；**条件自动修**=备注含 cp/scenario/required/确认门条件，条件满足才修；**audit-only**=只审计报告不写（备注须给具体理由：无真机验证、伤 AD/DC/关键服务、固件/架构依赖等，恢复前置=真机验证或 scenario 声明）；**MANUAL**=授权用户/关键服务/取证等场景决定，工具只报告；**不适用**=平台/CP 冲突且备注给理由。头部计数已按表内状态列复核一致；「修复方式」列为 deep19 新增真五态标注（自动修/条件自动修/audit-only/MANUAL/不适用），可直接筛手动清单。

基线 35cc18b（含 deep14 A–D）。逐条对照 405 条 CIS 建议与 ccs-kit 现有检查（src/vendor/windows/、configs/profiles/cp-server2022.conf、cp-winsrv、registry），缺项由 deep14 E 新增 6 项 Server 专属检查补齐：`win_server_cis_security_options`（2.3 安全选项+1.x 特殊面）、`win_server_cis_network_policy`（9.x 防火墙策略键+18.4/18.5/18.6/18.11）、`win_server_cis_system_policy`（18.1/18.3/18.7/18.8/18.9）、`win_server_cis_components_policy`（18.10+19.x）、`win_server_cis_audit_full`（17.x 全表）、`win_server_cis_user_rights`（2.2 全表，audit-only）。

## 状态计数

- 已覆盖：80 条
- 新增：325 条（含 audit-only/MANUAL 明示行）
- 不适用：0 条（不能自动修的一律以 audit-only/MANUAL 新增明示，不标不适用掩盖）
- 合计：405 条

## 口径与安全边界

- deep15：域策略/特权组/域用户（win_server_dc_policy/win_server_priv_groups/win_server_domain_users）确认门出厂全关且 fix 恒 audit-only（无 Server 真机、伤 AD/DC 风险；恢复前置=真机验证+逐项确认门）；windows-server 画像不再启用工作站 win_cis_baseline/win_audit_policy/user_rights，避免绕过 Server 裁决与三表重叠。注册表行要求显式值：值缺失判 FAIL（系统默认不等于显式加固）；fix 先 `reg export` 备份涉及键到 %TEMP%，只写不达标行（幂等，不弱化已更严现值）。
- deep17（2026-12-13）：跨表 allowlist 15 条全为错键/错号已改到 CIS 原文键（Server 侧 RPC 两条，另同类全扫修正 DNSClient/WindowsFirewall/PowerSettings 多余 `Windows\` 前缀、防火墙日志双反斜杠、Group Policy GUID、DevicePKInit 键、LLTD 多值、EnableNetbios 等）；多字符串行（NullSessionPipes/Shares、AllowedExactPaths/AllowedPaths 的 Machine 值）改为 REG_MULTI_SZ 集合判定，fix 维持 MANUAL 且硬锁绝不删除 NullSessionPipes；CIS_ABSENT 只剩 VulnerableChannelAllowList（MANUAL）与 DisableBkGndGroupPolicy。
- scenario 门控自动修（deep17）：WinRM AllowAutoConfig/AllowRemoteShellAccess、RPC RestrictRemoteClients、SMB MinSmb2Dialect/RequireEncryption、Public 防火墙本地规则合并、成员机 NTP Server、LAPS 18.9.26.2-26.8——scenario 声明对应依赖（winrm/rpc/smb/firewall/ntp/laps）时 MANUAL，未声明自动写（备份+逆操作）；RestrictRemoteSAM 成员机自动、DC MANUAL。winrm_hardening 写 AllowUnencryptedTraffic/AllowBasic，不与 AllowAutoConfig/AllowRemoteShellAccess 双写。
- audit-only/MANUAL 行绝不自动写（剩余 17 行）：VulnerableChannelAllowList 删除、多字符串 5 行、Kerberos 加密类型、IPv6 禁用（AD 依赖）、VBS 五条（固件/驱动/重启）、DevicePKInit 两行（AD CS 依赖）、LAPS BackupDirectory（需 AD 架构/Entra）、RestrictRemoteSAM DC 行、改名/AllowAdministratorLockout 等域面。scan 逐行明示 MANUAL 及理由。
- 关键服务 NTDS/KDC/Netlogon/DFSR/DNS/DHCP 与 SYSVOL/NETLOGON：本批只写策略注册表/auditpol/`net accounts /minpwage`，绝不停服务、绝不删改 SYSVOL/NETLOGON。DC/MS scope 行按 ProductType 守卫，不适用 PASS-INFO、无法判定 WARN 不猜。
- 域 GPO 下发的值本地写入会被 GPO 覆盖：DC 上 1.x/2.2/2.3 域面以 Default Domain Policy 为准（`win_server_dc_policy`/`win_server_cis_user_rights` scan 已明示）；19.x 用户策略本地只覆盖当前用户 HKCU，域环境应以用户配置 GPO 下发。
- 口径差异：1.2.2 锁定阈值工具 scan 5..10 PASS（AK penalty：<5 扣分）、fix 写 5，同时满足 CIS ≤5；域阈值同口径。9.x 防火墙日志现有 `firewall_logging` 缺省 4096KB 且成功连接只展示，CIS 16384KB/成功连接由新增策略键行补齐。18.9.5.5（MS Only，成员机 CredGuard 启用）与 18.9.5.6（DC Only，DC 禁用——DC 上 CG 不受支持可致崩溃）互斥，分别由 `vbs_credguard`（角色门控：DC 目标禁用、成员机目标启用）与新增 audit-only 行（DC scope）承接（deep19 按 CIS 原文裁决，旧版口径写反已修正）。
- 真机未验证：本机无 Windows/MinGW，注册表/auditpol/secedit 语义为代码级实现，待 CI windows job 与真机验收。

## 逐条对照

| 编号 | 建议摘要 | 状态 | 修复方式 | 对应 check id / 理由 |
|---|---|---|---|---|
| 1.1.1 | Ensure 'Enforce password history' is set to '24 or more password(s)' | 已覆盖 | 自动修（既有检查） | win_password_policy / win_server_dc_policy（历史≥24） |
| 1.1.2 | Ensure 'Maximum password age' is set to '365 or fewer days, but not 0' | 已覆盖 | 自动修（既有检查） | win_password_policy / win_server_dc_policy（最长≤365 且非 0/Unlimited 判 FAIL） |
| 1.1.3 | Ensure 'Minimum password age' is set to '1 or more day(s)' | 新增 | 自动修 | win_server_cis_security_options（net accounts Minimum password age≥1，fix /minpwage:1） |
| 1.1.4 | Ensure 'Minimum password length' is set to '14 or more character(s)' | 已覆盖 | 自动修（既有检查） | win_password_policy / win_server_dc_policy（长度≥14） |
| 1.1.5 | Ensure 'Password must meet complexity requirements' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_password_policy / win_server_dc_policy（复杂度） |
| 1.1.6 | Ensure 'Relax minimum password length limits' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 1.1.7 | Ensure 'Store passwords using reversible encryption' is set to 'Disabled' | 新增 | audit-only/MANUAL | win_server_cis_security_options（secedit ClearTextPassword=0 自动（备份后写，deep16）；域面 win_server_dc_policy 只审计（audit-only，MANUAL 经 Default Domain Policy）） |
| 1.2.1 | Ensure 'Account lockout duration' is set to '15 or more minute(s)' | 已覆盖 | 自动修（既有检查） | win_account_lockout（时长≥15） |
| 1.2.2 | Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0' | 已覆盖 | 自动修（既有检查） | win_account_lockout（fix 写 5；scan 5..10 PASS，口径差异见注） |
| 1.2.3 | Ensure 'Allow Administrator account lockout' is set to 'Enabled' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_security_options（secedit AllowAdministratorLockout audit-only MANUAL，MS only） |
| 1.2.4 | Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)' | 已覆盖 | 自动修（既有检查） | win_account_lockout（观察窗口≥15） |
| 2.2.1 | Ensure 'Access Credential Manager as a trusted caller' is set to 'No One' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.2 | Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.3 | Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.4 | Ensure 'Act as part of the operating system' is set to 'No One' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.5 | Ensure 'Add workstations to domain' is set to 'Administrators' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.6 | Ensure 'Adjust memory quotas for a process' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.7 | Ensure 'Allow log on locally' is set to 'Administrators, ENTERPRISE DOMAIN CONTROLLERS' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.8 | Ensure 'Allow log on locally' is set to 'Administrators' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.9 | Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.10 | Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators, Remote Desktop Users' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.11 | Ensure 'Back up files and directories' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.12 | Ensure 'Change the system time' is set to 'Administrators, LOCAL SERVICE' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.13 | Ensure 'Create a pagefile' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.14 | Ensure 'Create a token object' is set to 'No One' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.15 | Ensure 'Create global objects' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.16 | Ensure 'Create permanent shared objects' is set to 'No One' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.17 | Ensure 'Create symbolic links' is set to 'Administrators' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.18 | Ensure 'Create symbolic links' is set to 'Administrators, NT VIRTUAL MACHINE\Virtual Machines' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.19 | Ensure 'Debug programs' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.20 | Ensure 'Deny access to this computer from the network' to include 'Guests' (DC only) | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.21 | Ensure 'Deny access to this computer from the network' to include 'Guests, Local account and member of Administrators group' (MS only) | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.22 | Ensure 'Deny log on as a batch job' to include 'Guests' | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.23 | Ensure 'Deny log on as a service' to include 'Guests' | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.24 | Ensure 'Deny log on locally' to include 'Guests' | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.25 | Ensure 'Deny log on through Remote Desktop Services' to include 'Guests' (DC only) | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.26 | Ensure 'Deny log on through Remote Desktop Services' is set to 'Guests, Local account' (MS only) | 新增 | 条件自动修 | win_server_cis_user_rights Deny Guests 追加自动（备份后 append）；其余权利 MANUAL |
| 2.2.27 | Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'Administrators' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.28 | Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'No One' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.29 | Ensure 'Force shutdown from a remote system' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.30 | Ensure 'Generate security audits' is set to 'LOCAL SERVICE, NETWORK SERVICE' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.31 | Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.32 | Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.33 | Ensure 'Increase scheduling priority' is set to 'Administrators, Window Manager\Window Manager Group' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.34 | Ensure 'Load and unload device drivers' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.35 | Ensure 'Lock pages in memory' is set to 'No One' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.36 | Ensure 'Log on as a batch job' is set to 'Administrators' (DC Only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.37 | Ensure 'Manage auditing and security log' is set to 'Administrators' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.38 | Ensure 'Manage auditing and security log' is set to 'Administrators' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.39 | Ensure 'Modify an object label' is set to 'No One' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.40 | Ensure 'Modify firmware environment values' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.41 | Ensure 'Perform volume maintenance tasks' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.42 | Ensure 'Profile single process' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.43 | Ensure 'Profile system performance' is set to 'Administrators, NT SERVICE\WdiServiceHost' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.44 | Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.45 | Ensure 'Restore files and directories' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.46 | Ensure 'Shut down the system' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.47 | Ensure 'Synchronize directory service data' is set to 'No One' (DC only) | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.2.48 | Ensure 'Take ownership of files or other objects' is set to 'Administrators' | 新增 | audit-only/MANUAL | win_server_cis_user_rights |
| 2.3.1.1 | Ensure 'Accounts: Guest account status' is set to 'Disabled' (MS only) | 已覆盖 | 自动修（既有检查） | win_guest_admin_accounts（Guest 禁用，DC 上域 Guest 见 win_server_domain_users） |
| 2.3.1.2 | Ensure 'Accounts: Limit local account use of blank passwords to console logon only' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_account_password_state（LimitBlankPasswordUse=1） |
| 2.3.1.3 | Configure 'Accounts: Rename administrator account' | 新增 | audit-only/MANUAL | win_server_cis_security_options（内置 Administrator 重命名 audit-only MANUAL：改名影响场景/脚本） |
| 2.3.1.4 | Configure 'Accounts: Rename guest account' | 新增 | audit-only/MANUAL | win_server_cis_security_options（Guest 重命名 audit-only MANUAL） |
| 2.3.2.1 | Ensure 'Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.2.2 | Ensure 'Audit: Shut down system immediately if unable to log security audits' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.4.1 | Ensure 'Devices: Prevent users from installing printer drivers' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.5.1 | Ensure 'Domain controller: Allow server operators to schedule tasks' is set to 'Disabled' (DC only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.5.2 | Ensure 'Domain controller: Allow vulnerable Netlogon secure channel connections' is set to 'Not Configured' (DC Only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.5.3 | Ensure 'Domain controller: LDAP server channel binding token requirements' is set to 'Always' (DC Only) | 已覆盖 | 自动修（既有检查） | win_server_ldap_hardening（LdapEnforceChannelBinding=2，fix 确认门） |
| 2.3.5.4 | Ensure 'Domain controller: LDAP server signing requirements' is set to 'Require signing' (DC only) | 已覆盖 | 自动修（既有检查） | win_server_ldap_hardening（LDAPServerIntegrity=2，fix 确认门） |
| 2.3.5.5 | Ensure 'Domain controller: Refuse machine account password changes' is set to 'Disabled' (DC only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.6.1 | Ensure 'Domain member: Digitally encrypt or sign secure channel data (always)' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_server_ldap_hardening（RequireSignOrSeal=1） |
| 2.3.6.2 | Ensure 'Domain member: Digitally encrypt secure channel data (when possible)' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_server_ldap_hardening（SealSecureChannel=1） |
| 2.3.6.3 | Ensure 'Domain member: Digitally sign secure channel data (when possible)' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_server_ldap_hardening（SignSecureChannel=1） |
| 2.3.6.4 | Ensure 'Domain member: Disable machine account password changes' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.6.5 | Ensure 'Domain member: Maximum machine account password age' is set to '30 or fewer days, but not 0' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.6.6 | Ensure 'Domain member: Require strong (Windows 2000 or later) session key' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_server_ldap_hardening（RequireStrongKey=1） |
| 2.3.7.1 | Ensure 'Interactive logon: Do not require CTRL+ALT+DEL' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | interactive_logon（DisableCAD=0） |
| 2.3.7.2 | Ensure 'Interactive logon: Don't display last signed-in' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | interactive_logon（DontDisplayLastUserName=1） |
| 2.3.7.3 | Ensure 'Interactive logon: Machine inactivity limit' is set to '900 or fewer second(s), but not 0' | 已覆盖 | 自动修（既有检查） | win_screen_lock（InactivityTimeoutSecs，EV 上限缺省 900 内） |
| 2.3.7.4 | Configure 'Interactive logon: Message text for users attempting to log on' | 已覆盖 | 自动修（既有检查） | interactive_logon（法律声明文本，EV 声明时判定/写入） |
| 2.3.7.5 | Configure 'Interactive logon: Message title for users attempting to log on' | 已覆盖 | 自动修（既有检查） | interactive_logon（法律声明标题，EV 声明时判定/写入） |
| 2.3.7.6 | Ensure 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)' is set to '4 or fewer logon(s)' (MS only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.7.7 | Ensure 'Interactive logon: Prompt user to change password before expiration' is set to 'between 5 and 14 days' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.7.8 | Ensure 'Interactive logon: Require Domain Controller Authentication to unlock workstation' is set to 'Enabled' (MS only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.7.9 | Ensure 'Interactive logon: Smart card removal behavior' is set to 'Lock Workstation' or higher | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.8.1 | Ensure 'Microsoft network client: Digitally sign communications (always)' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | smb_signing（LanmanWorkstation RequireSecuritySignature=1） |
| 2.3.8.2 | Ensure 'Microsoft network client: Send unencrypted password to third-party SMB servers' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.9.1 | Ensure 'Microsoft network server: Amount of idle time required before suspending session' is set to '15 or fewer minute(s)' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.9.2 | Ensure 'Microsoft network server: Digitally sign communications (always)' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | smb_signing（LanmanServer RequireSecuritySignature=1） |
| 2.3.9.3 | Ensure 'Microsoft network server: Disconnect clients when logon hours expire' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.9.4 | Ensure 'Microsoft network server: Server SPN target name validation level' is set to 'Accept if provided by client' or higher (MS only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.10.1 | Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options（secedit LSAAnonymousNameLookup=0 自动（备份后写，deep16）） |
| 2.3.10.2 | Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts' is set to 'Enabled' (MS only) | 已覆盖 | 自动修（既有检查） | anon_access（RestrictAnonymousSAM≥1） |
| 2.3.10.3 | Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts and shares' is set to 'Enabled' (MS only) | 已覆盖 | 自动修（既有检查） | anon_access（RestrictAnonymous≥1） |
| 2.3.10.4 | Ensure 'Network access: Do not allow storage of passwords and credentials for network authentication' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.10.5 | Ensure 'Network access: Let Everyone permissions apply to anonymous users' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.10.6 | Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (DC only) | 新增 | audit-only/MANUAL | win_server_cis_security_options（deep17：多字符串集合判定 LSARPC/NETLOGON/SAMR，fix MANUAL 绝不删除） |
| 2.3.10.7 | Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (MS only) | 新增 | audit-only/MANUAL | win_server_cis_security_options（deep17：多字符串判定空或仅 BROWSER，fix MANUAL） |
| 2.3.10.8 | Ensure 'Network access: Remotely accessible registry paths' is configured | 新增 | audit-only/MANUAL | win_server_cis_security_options（deep17：AllowedExactPaths\Machine 多字符串=系统默认清单，fix MANUAL） |
| 2.3.10.9 | Ensure 'Network access: Remotely accessible registry paths and sub-paths' is configured | 新增 | audit-only/MANUAL | win_server_cis_security_options（deep17：AllowedPaths\Machine 多字符串=系统默认清单，fix MANUAL） |
| 2.3.10.10 | Ensure 'Network access: Restrict anonymous access to Named Pipes and Shares' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.10.11 | Ensure 'Network access: Restrict clients allowed to make remote calls to SAM' is set to 'Administrators: Remote Access: Allow' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_security_options（deep17：成员机自动写 SDDL，DC MANUAL） |
| 2.3.10.12 | Ensure 'Network access: Shares that can be accessed anonymously' is set to 'None' | 新增 | audit-only/MANUAL | win_server_cis_security_options（deep17：多字符串判定为空，fix MANUAL） |
| 2.3.10.13 | Ensure 'Network access: Sharing and security model for local accounts' is set to 'Classic - local users authenticate as themselves' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.1 | Ensure 'Network security: Allow Local System to use computer identity for NTLM' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.2 | Ensure 'Network security: Allow LocalSystem NULL session fallback' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.3 | Ensure 'Network Security: Allow PKU2U authentication requests to this computer to use online identities' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.4 | Ensure 'Network security: Configure encryption types allowed for Kerberos' is set to 'AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.5 | Ensure 'Network security: Do not store LAN Manager hash value on next password change' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.6 | Ensure 'Network security: Force logoff when logon hours expire' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options（secedit ForceLogoffWhenHourExpire=1 自动（备份后写，deep16）） |
| 2.3.11.7 | Ensure 'Network security: LAN Manager authentication level' is set to 'Send NTLMv2 response only. Refuse LM & NTLM' | 已覆盖 | 自动修（既有检查） | win_smbv1_lanman（LmCompatibilityLevel≥5） |
| 2.3.11.8 | Ensure 'Network security: LDAP client signing requirements' is set to 'Negotiate signing' or higher | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.11 | Ensure 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic' is set to 'Enable auditing for all accounts' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.12 | Ensure 'Network security: Restrict NTLM: Audit NTLM authentication in this domain' is set to 'Enable all' (DC only) | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.11.13 | Ensure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' is set to 'Audit all' or higher | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.13.1 | Ensure 'Shutdown: Allow system to be shut down without having to log on' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.15.1 | Ensure 'System objects: Require case insensitivity for non-Windows subsystems' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.15.2 | Ensure 'System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.17.1 | Ensure 'User Account Control: Admin Approval Mode for the Built-in Administrator account' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.17.2 | Ensure 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode' is set to 'Prompt for consent on the secure desktop' or higher | 已覆盖 | 自动修（既有检查） | win_uac（ConsentPromptBehaviorAdmin=1 或 2） |
| 2.3.17.3 | Ensure 'User Account Control: Behavior of the elevation prompt for standard users' is set to 'Automatically deny elevation requests' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.17.4 | Ensure 'User Account Control: Detect application installations and prompt for elevation' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.17.5 | Ensure 'User Account Control: Only elevate UIAccess applications that are installed in secure locations' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 2.3.17.6 | Ensure 'User Account Control: Run all administrators in Admin Approval Mode' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_uac（EnableLUA=1） |
| 2.3.17.7 | Ensure 'User Account Control: Switch to the secure desktop when prompting for elevation' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_uac（PromptOnSecureDesktop=1） |
| 2.3.17.8 | Ensure 'User Account Control: Virtualize file and registry write failures to per-user locations' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_security_options |
| 5.1 | Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (DC only) | 已覆盖 | 条件自动修 | win_server_service_hardening（Spooler 禁用，打印角色/scenario 豁免） |
| 5.2 | Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (MS only) | 已覆盖 | 条件自动修 | win_server_service_hardening（Spooler 禁用，打印角色/scenario 豁免） |
| 9.1.1 | Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)' | 已覆盖 | 自动修（既有检查） | win_firewall_profiles（Domain profile 启用） |
| 9.1.2 | Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)' | 已覆盖 | 自动修（既有检查） | win_server_fw_default_inbound（Domain 默认入站 Block） |
| 9.1.3 | Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.1.4 | Ensure 'Windows Firewall: Domain: Logging: Name' is configured | 已覆盖 | 自动修（既有检查） | firewall_logging（Domain 日志路径非空） |
| 9.1.5 | Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.1.6 | Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes' | 已覆盖 | 自动修（既有检查） | firewall_logging（Domain LogDroppedPackets=Yes；策略键面另见新增行） |
| 9.1.7 | Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.2.1 | Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)' | 已覆盖 | 自动修（既有检查） | win_firewall_profiles（Private profile 启用） |
| 9.2.2 | Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)' | 已覆盖 | 自动修（既有检查） | win_server_fw_default_inbound（Private 默认入站 Block） |
| 9.2.3 | Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.2.4 | Ensure 'Windows Firewall: Private: Logging: Name' is configured | 已覆盖 | 自动修（既有检查） | firewall_logging（Private 日志路径非空） |
| 9.2.5 | Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.2.6 | Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes' | 已覆盖 | 自动修（既有检查） | firewall_logging（Private LogDroppedPackets=Yes；策略键面另见新增行） |
| 9.2.7 | Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.3.1 | Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)' | 已覆盖 | 自动修（既有检查） | win_firewall_profiles（Public profile 启用） |
| 9.3.2 | Ensure 'Windows Firewall: Public: Inbound connections' is set to 'Block (default)' | 已覆盖 | 自动修（既有检查） | win_server_fw_default_inbound（Public 默认入站 Block） |
| 9.3.3 | Ensure 'Windows Firewall: Public: Settings: Display a notification' is set to 'No' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.3.4 | Ensure 'Windows Firewall: Public: Settings: Apply local firewall rules' is set to 'No' | 新增 | 条件自动修 | win_server_cis_network_policy（deep17：scenario 声明 firewall 依赖时 MANUAL） |
| 9.3.5 | Ensure 'Windows Firewall: Public: Settings: Apply local connection security rules' is set to 'No' | 新增 | 条件自动修 | win_server_cis_network_policy（deep17：scenario 声明 firewall/ipsec 依赖时 MANUAL） |
| 9.3.6 | Ensure 'Windows Firewall: Public: Logging: Name' is configured | 已覆盖 | 自动修（既有检查） | firewall_logging（Public 日志路径非空） |
| 9.3.7 | Ensure 'Windows Firewall: Public: Logging: Size limit (KB)' is set to '16,384 KB or greater' | 新增 | 自动修 | win_server_cis_network_policy |
| 9.3.8 | Ensure 'Windows Firewall: Public: Logging: Log dropped packets' is set to 'Yes' | 已覆盖 | 自动修（既有检查） | firewall_logging（Public LogDroppedPackets=Yes；策略键面另见新增行） |
| 9.3.9 | Ensure 'Windows Firewall: Public: Logging: Log successful connections' is set to 'Yes' | 新增 | 自动修 | win_server_cis_network_policy |
| 17.1.1 | Ensure 'Audit Credential Validation' is set to 'Success and Failure' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.1.2 | Ensure 'Audit Kerberos Authentication Service' is set to 'Success and Failure' (DC Only) | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.1.3 | Ensure 'Audit Kerberos Service Ticket Operations' is set to 'Success and Failure' (DC Only) | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.2.1 | Ensure 'Audit Application Group Management' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.2.2 | Ensure 'Audit Computer Account Management' is set to include 'Success' (DC only) | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.2.3 | Ensure 'Audit Distribution Group Management' is set to include 'Success' (DC only) | 新增 | 自动修 | win_server_cis_audit_full |
| 17.2.4 | Ensure 'Audit Other Account Management Events' is set to include 'Success' (DC only) | 新增 | 自动修 | win_server_cis_audit_full |
| 17.2.5 | Ensure 'Audit Security Group Management' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.2.6 | Ensure 'Audit User Account Management' is set to 'Success and Failure' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.3.1 | Ensure 'Audit PNP Activity' is set to include 'Success' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.3.2 | Ensure 'Audit Process Creation' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.4.1 | Ensure 'Audit Directory Service Access' is set to include 'Failure' (DC only) | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.4.2 | Ensure 'Audit Directory Service Changes' is set to include 'Success' (DC only) | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.5.1 | Ensure 'Audit Account Lockout' is set to include 'Failure' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.5.2 | Ensure 'Audit Group Membership' is set to include 'Success' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.5.3 | Ensure 'Audit Logoff' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.5.4 | Ensure 'Audit Logon' is set to 'Success and Failure' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.5.5 | Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.5.6 | Ensure 'Audit Special Logon' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.6.1 | Ensure 'Audit Detailed File Share' is set to include 'Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.6.2 | Ensure 'Audit File Share' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.6.3 | Ensure 'Audit Other Object Access Events' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.6.4 | Ensure 'Audit Removable Storage' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.7.1 | Ensure 'Audit Audit Policy Change' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.7.2 | Ensure 'Audit Authentication Policy Change' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.7.3 | Ensure 'Audit Authorization Policy Change' is set to include 'Success' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.7.4 | Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.7.5 | Ensure 'Audit Other Policy Change Events' is set to include 'Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.8.1 | Ensure 'Audit Sensitive Privilege Use' is set to 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.9.1 | Ensure 'Audit IPsec Driver' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.9.2 | Ensure 'Audit Other System Events' is set to 'Success and Failure' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.9.3 | Ensure 'Audit Security State Change' is set to include 'Success' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 17.9.4 | Ensure 'Audit Security System Extension' is set to include 'Success' | 新增 | 自动修 | win_server_cis_audit_full |
| 17.9.5 | Ensure 'Audit System Integrity' is set to 'Success and Failure' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced / win_audit_policy（成功+失败双开，满足 CIS 要求） |
| 18.1.1.1 | Ensure 'Prevent enabling lock screen camera' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.1.1.2 | Ensure 'Prevent enabling lock screen slide show' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.1.2.2 | Ensure 'Allow users to enable online speech recognition services' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.1.3 | Ensure 'Allow Online Tips' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.4.1 | Ensure 'Apply UAC restrictions to local accounts on network logons' is set to 'Enabled' (MS only) | 新增 | 自动修 | win_server_cis_security_options |
| 18.4.2 | Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)' | 已覆盖 | 自动修（既有检查） | win_smbv1_lanman（mrxsmb10 驱动禁用） |
| 18.4.3 | Ensure 'Configure SMB v1 server' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | win_smbv1_lanman（LanmanServer SMB1=0） |
| 18.4.4 | Ensure 'Enable Certificate Padding' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.4.5 | Ensure 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.4.6 | Ensure 'NetBT NodeType configuration' is set to 'Enabled: P-node (recommended)' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.1 | Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | win_autologin（AutoAdminLogon 关闭） |
| 18.5.2 | Ensure 'MSS: (DisableIPSourceRouting IPv6) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.3 | Ensure 'MSS: (DisableIPSourceRouting) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.4 | Ensure 'MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.5 | Ensure 'MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds' is set to 'Enabled: 300,000 or 5 minutes' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.6 | Ensure 'MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.7 | Ensure 'MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.8 | Ensure 'MSS: (SafeDllSearchMode) Enable Safe DLL search mode' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.9 | Ensure 'MSS: (TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.10 | Ensure 'MSS: (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.5.11 | Ensure 'MSS: (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning' is set to 'Enabled: 90% or less' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.4.1 | Ensure 'Configure multicast DNS (mDNS) protocol' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.4.2 | Ensure 'Configure NetBIOS settings' is set to 'Enabled: Disable NetBIOS name resolution on public networks' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.4.3 | Ensure 'Turn off default IPv6 DNS Servers' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.4.4 | Ensure 'Turn off multicast name resolution' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.5.1 | Ensure 'Enable Font Providers' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.7.1 | Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1' | 新增 | 条件自动修 | win_server_cis_network_policy（deep17：scenario 声明 smb 依赖时 MANUAL） |
| 18.6.8.1 | Ensure 'Enable insecure guest logons' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.8.2 | Ensure 'Require Encryption' is set to 'Enabled' | 新增 | 条件自动修 | win_server_cis_network_policy（deep17：scenario 声明 smb 依赖时 MANUAL） |
| 18.6.9.1 | Ensure 'Turn on Mapper I/O (LLTDIO) driver' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.9.2 | Ensure 'Turn on Responder (RSPNDR) driver' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.10.2 | Ensure 'Turn off Microsoft Peer-to-Peer Networking Services' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.11.2 | Ensure 'Prohibit installation and configuration of Network Bridge on your DNS domain network' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.11.3 | Ensure 'Prohibit use of Internet Connection Sharing on your DNS domain network' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.11.4 | Ensure 'Require domain users to elevate when setting a network's location' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.19.2.1 | Disable IPv6 (Ensure TCPIP6 Parameter 'DisabledComponents' is set to '0xff (255)') | 新增 | audit-only/MANUAL | win_server_cis_network_policy |
| 18.6.20.1 | Ensure 'Configuration of wireless settings using Windows Connect Now' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.20.2 | Ensure 'Prohibit access of the Windows Connect Now wizards' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.21.1 | Ensure 'Minimize the number of simultaneous connections to the Internet or a Windows Domain' is set to 'Enabled: 3 = Prevent Wi-Fi when on Ethernet' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.6.21.2 | Ensure 'Prohibit connection to non-domain networks when connected to domain authenticated network' is set to 'Enabled' (MS only) | 新增 | 自动修 | win_server_cis_network_policy |
| 18.7.1 | Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.2 | Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.3 | Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.4 | Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.5 | Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.6 | Ensure 'Configure RPC listener settings: Authentication protocol to use for incoming RPC connections:' is set to 'Enabled: Negotiate' or higher | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.7 | Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.8 | Ensure 'Configure RPC packet level privacy setting for incoming connections' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.9 | Ensure 'Limits print driver installation to Administrators' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | print_hardening（RestrictDriverInstallationToAdministrators=1） |
| 18.7.10 | Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.7.11 | Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt' | 已覆盖 | 自动修（既有检查） | print_hardening（NoWarningNoElevationOnInstall=0） |
| 18.7.12 | Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.8.1.1 | Ensure 'Turn off notifications network usage' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.3.1 | Ensure 'Include command line in process creation events' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.4.1 | Ensure 'Encryption Oracle Remediation' is set to 'Enabled: Force Updated Clients' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.4.2 | Ensure 'Remote host allows delegation of non-exportable credentials' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.5.1 | Ensure 'Turn On Virtualization Based Security' is set to 'Enabled' | 已覆盖 | audit-only/MANUAL | vbs_credguard（EnableVirtualizationBasedSecurity，audit-only 默认） |
| 18.9.5.2 | Ensure 'Turn On Virtualization Based Security: Select Platform Security Level' is set to 'Secure Boot' or higher | 新增 | audit-only/MANUAL | win_server_cis_system_policy |
| 18.9.5.3 | Ensure 'Turn On Virtualization Based Security: Virtualization Based Protection of Code Integrity' is set to 'Enabled with UEFI lock' | 新增 | audit-only/MANUAL | win_server_cis_system_policy |
| 18.9.5.4 | Ensure 'Turn On Virtualization Based Security: Require UEFI Memory Attributes Table' is set to 'True (checked)' | 新增 | audit-only/MANUAL | win_server_cis_system_policy |
| 18.9.5.5 | Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Enabled with UEFI lock' (MS Only) | 已覆盖 | audit-only/MANUAL | vbs_credguard（LsaCfgFlags 1/2，audit-only 默认；MS 口径，DC 上目标翻转为禁用） |
| 18.9.5.6 | Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Disabled' (DC Only) | 新增 | audit-only/MANUAL | win_server_cis_system_policy |
| 18.9.5.7 | Ensure 'Turn On Virtualization Based Security: Secure Launch Configuration' is set to 'Enabled' | 新增 | audit-only/MANUAL | win_server_cis_system_policy |
| 18.9.7.2 | Ensure 'Prevent automatic download of applications associated with device metadata' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.13.1 | Ensure 'Boot-Start Driver Initialization Policy' is set to 'Enabled: Good, unknown and bad but critical' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.17.1 | Ensure 'Enable / disable CLFS logfile authentication' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.19.2 | Ensure 'Configure security policy processing: Do not apply during periodic background processing' is set to 'Enabled: FALSE' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.19.3 | Ensure 'Configure security policy processing: Process even if the Group Policy objects have not changed' is set to 'Enabled: TRUE' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.19.4 | Ensure 'Continue experiences on this device' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.19.5 | Ensure 'Turn off background refresh of Group Policy' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.1 | Ensure 'Turn off downloading of print drivers over HTTP' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.2 | Ensure 'Turn off handwriting personalization data sharing' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.3 | Ensure 'Turn off handwriting recognition error reporting' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.4 | Ensure 'Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.5 | Ensure 'Turn off Internet download for Web publishing and online ordering wizards' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.6 | Ensure 'Turn off printing over HTTP' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.7 | Ensure 'Turn off Registration if URL connection is referring to Microsoft.com' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.8 | Ensure 'Turn off Search Companion content file updates' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.9 | Ensure 'Turn off the "Order Prints" picture task' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.10 | Ensure 'Turn off the "Publish to Web" task for files and folders' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.11 | Ensure 'Turn off the Windows Messenger Customer Experience Improvement Program' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.12 | Ensure 'Turn off Windows Customer Experience Improvement Program' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.20.1.13 | Ensure 'Turn off Windows Error Reporting' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.23.1 | Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.24.1 | Ensure 'Enumeration policy for external devices incompatible with Kernel DMA Protection' is set to 'Enabled: Block All' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.26.1 | Ensure 'Configure password backup directory' is set to 'Enabled: Active Directory' or 'Enabled: Azure Active Directory' (MS only) | 新增 | audit-only/MANUAL | win_server_cis_system_policy（MANUAL：需 AD 架构/Entra） |
| 18.9.26.2 | Ensure 'Do not allow password expiration time longer than required by policy' is set to 'Enabled' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.26.3 | Ensure 'Enable password encryption' is set to 'Enabled' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.26.4 | Ensure 'Password Settings: Password Complexity' is set to 'Enabled: Large letters + small letters + numbers + specials' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.26.5 | Ensure 'Password Settings: Password Length' is set to 'Enabled: 15 or more' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.26.6 | Ensure 'Password Settings: Password Age (Days)' is set to 'Enabled: 30 or fewer' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.26.7 | Ensure 'Post-authentication actions: Grace period (hours)' is set to 'Enabled: 8 or fewer hours, but not 0' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.26.8 | Ensure 'Post-authentication actions: Actions' is set to 'Enabled: Reset the password and logoff the managed account' or higher (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：MS only，scenario 声明 laps 依赖时 MANUAL） |
| 18.9.27.1 | Ensure 'Allow Custom SSPs and APs to be loaded into LSASS' is set to 'Disabled' (DC only) | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.27.2 | Ensure 'Configures LSASS to run as a protected process' is set to 'Enabled: Enabled with UEFI Lock' | 已覆盖 | audit-only/MANUAL | lsass_ppl（RunAsPPL，audit-only 默认） |
| 18.9.28.1 | Ensure 'Disallow copying of user input methods to the system account for sign-in' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.29.1 | Ensure 'Block user from showing account details on sign-in' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.29.2 | Ensure 'Do not display network selection UI' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.29.3 | Ensure 'Do not enumerate connected users on domain- joined computers' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.29.4 | Ensure 'Enumerate local users on domain-joined computers' is set to 'Disabled' (MS only) | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.29.5 | Ensure 'Turn off app notifications on the lock screen' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.29.6 | Ensure 'Turn on convenience PIN sign-in' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.33.1 | Ensure 'Allow Clipboard synchronization across devices' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.33.2 | Ensure 'Allow upload of User Activities' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.35.6.1 | Ensure 'Allow network connectivity during connected- standby (on battery)' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.35.6.2 | Ensure 'Allow network connectivity during connected- standby (plugged in)' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.35.6.3 | Ensure 'Require a password when a computer wakes (on battery)' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.35.6.4 | Ensure 'Require a password when a computer wakes (plugged in)' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.37.1 | Ensure 'Configure Offer Remote Assistance' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | remote_assist（fAllowUnsolicited=0） |
| 18.9.37.2 | Ensure 'Configure Solicited Remote Assistance' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | remote_assist（fAllowToGetHelp=0） |
| 18.9.38.1 | Ensure 'Enable RPC Endpoint Mapper Client Authentication' is set to 'Enabled' (MS only) | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.38.2 | Ensure 'Restrict Unauthenticated RPC clients' is set to 'Enabled: Authenticated' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：Windows NT\Rpc 键；scenario 声明 rpc 依赖时 MANUAL） |
| 18.9.41.1 | Ensure 'Configure validation of ROCA-vulnerable WHfB keys during authentication' is set to 'Enabled: Block' (DC only) | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.49.5.1 | Ensure 'Microsoft Support Diagnostic Tool: Turn on MSDT interactive communication with support provider' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.49.11.1 | Ensure 'Enable/Disable PerfTrack' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.51.1 | Ensure 'Turn off the advertising ID' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.53.1.1 | Ensure 'Enable Windows NTP Client' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_system_policy |
| 18.9.53.1.2 | Ensure 'Enable Windows NTP Server' is set to 'Disabled' (MS only) | 新增 | 条件自动修 | win_server_cis_system_policy（deep17：scenario 声明 ntp 依赖时 MANUAL，DC 不适用） |
| 18.10.4.1 | Ensure 'Allow a Windows app to share application data between users' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.6.1 | Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.8.1 | Ensure 'Disallow Autoplay for non-volume devices' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.8.2 | Ensure 'Set the default behavior for AutoRun' is set to 'Enabled: Do not execute any autorun commands' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.8.3 | Ensure 'Turn off Autoplay' is set to 'Enabled: All drives' | 已覆盖 | 自动修（既有检查） | autoplay（NoDriveTypeAutoRun=255） |
| 18.10.9.1.1 | Ensure 'Configure enhanced anti-spoofing' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.11.1 | Ensure 'Allow Use of Camera' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.13.1 | Ensure 'Turn off cloud consumer account state content' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.13.2 | Ensure 'Turn off cloud optimized content' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.14.1 | Ensure 'Require pin for pairing' is set to 'Enabled: First Time' OR 'Enabled: Always' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.15.1 | Ensure 'Do not display the password reveal button' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.15.2 | Ensure 'Enumerate administrator accounts on elevation' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | win_uac（EnumerateAdministrators=0） |
| 18.10.16.1 | Ensure 'Allow Diagnostic Data' is set to 'Enabled: Diagnostic data off (not recommended)' or 'Enabled: Send required diagnostic data' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.16.2 | Ensure 'Configure Authenticated Proxy usage for the Connected User Experience and Telemetry service' is set to 'Enabled: Disable Authenticated Proxy usage' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.16.3 | Ensure 'Do not show feedback notifications' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.16.4 | Ensure 'Enable OneSettings Auditing' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.16.5 | Ensure 'Limit Diagnostic Log Collection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.16.6 | Ensure 'Limit Dump Collection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.1 | Ensure 'Enable App Installer' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.2 | Ensure 'Enable App Installer Experimental Features' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.3 | Ensure 'Enable App Installer Hash Override' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.4 | Ensure 'Enable App Installer Local Archive Malware Scan Override' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.5 | Ensure 'Enable App Installer Microsoft Store Source Certificate Validation Bypass' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.6 | Ensure 'Enable App Installer ms-appinstaller protocol' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.18.7 | Ensure 'Enable Windows Package Manager command line interfaces' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.1.1 | Ensure 'Application: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.1.2 | Ensure 'Application: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.2.1 | Ensure 'Security: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.2.2 | Ensure 'Security: Specify the maximum log file size (KB)' is set to 'Enabled: 196,608 or greater' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.3.1 | Ensure 'Setup: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.3.2 | Ensure 'Setup: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.4.1 | Ensure 'System: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.26.4.2 | Ensure 'System: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.29.2 | Ensure 'Do not apply the Mark of the Web tag to files copied from insecure sources' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.29.3 | Ensure 'Turn off Data Execution Prevention for Explorer' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.29.4 | Ensure 'Turn off heap termination on corruption' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.29.5 | Ensure 'Turn off shell protocol protected mode' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.36.1 | Ensure 'Turn off location' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.40.1 | Ensure 'Allow Message Service Cloud Sync' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.41.1 | Ensure 'Block all consumer Microsoft account user authentication' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.56.1 | Ensure 'Turn off Push To Install service' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.2.2 | Ensure 'Do not allow passwords to be saved' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.2.1 | Ensure 'Restrict Remote Desktop Services users to a single Remote Desktop Services session' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.1 | Ensure 'Allow UI Automation redirection' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.2 | Ensure 'Do not allow COM port redirection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.3 | Ensure 'Do not allow drive redirection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.4 | Ensure 'Do not allow location redirection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.5 | Ensure 'Do not allow LPT port redirection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.6 | Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.3.7 | Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.9.1 | Ensure 'Always prompt for password upon connection' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.9.2 | Ensure 'Require secure RPC communication' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.9.3 | Ensure 'Require use of specific security layer for remote (RDP) connections' is set to 'Enabled: SSL' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.9.4 | Ensure 'Require user authentication for remote connections by using Network Level Authentication' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.9.5 | Ensure 'Set client connection encryption level' is set to 'Enabled: High Level' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.10.1 | Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.11.1 | Ensure 'Do not delete temp folders upon exit' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.57.3.11.2 | Ensure 'Do not use temporary folders per session' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.58.1 | Ensure 'Prevent downloading of enclosures' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.58.2 | Ensure 'Turn on Basic feed authentication over HTTP' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.59.2 | Ensure 'Allow Cloud Search' is set to 'Enabled: Disable Cloud Search' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.59.3 | Ensure 'Allow indexing of encrypted files' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.59.4 | Ensure 'Allow search highlights' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.63.1 | Ensure 'Turn off KMS Client Online AVS Validation' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.77.2.1 | Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' | 已覆盖 | 自动修（既有检查） | smartscreen（EnableSmartScreen + ShellSmartScreenLevel=Block） |
| 18.10.81.1 | Ensure 'Allow suggested apps in Windows Ink Workspace' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.81.2 | Ensure 'Allow Windows Ink Workspace' is set to 'Enabled: On, but disallow access above lock' OR 'Enabled: Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.82.1 | Ensure 'Allow user control over installs' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.82.2 | Ensure 'Always install with elevated privileges' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.82.3 | Ensure 'Prevent Internet Explorer security prompt for Windows Installer scripts' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.83.1 | Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.83.2 | Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.88.1 | Ensure 'Turn on PowerShell Script Block Logging' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | ps_logging（EnableScriptBlockLogging=1） |
| 18.10.88.2 | Ensure 'Turn on PowerShell Transcription' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_server_audit_advanced（EnableTranscripting=1） |
| 18.10.90.1.1 | Ensure 'Allow Basic authentication' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | winrm_hardening（WinRM Client AllowBasic=0） |
| 18.10.90.1.2 | Ensure 'Allow unencrypted traffic' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | winrm_hardening（WinRM Client AllowUnencryptedTraffic=0） |
| 18.10.90.1.3 | Ensure 'Disallow Digest authentication' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.90.2.1 | Ensure 'Allow Basic authentication' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | winrm_hardening（WinRM Service AllowBasic=0） |
| 18.10.90.2.2 | Ensure 'Allow remote server management through WinRM' is set to 'Disabled' | 新增 | 条件自动修 | win_server_cis_components_policy（deep17：scenario 声明 winrm 依赖时 MANUAL） |
| 18.10.90.2.3 | Ensure 'Allow unencrypted traffic' is set to 'Disabled' | 已覆盖 | 自动修（既有检查） | winrm_hardening（WinRM Service AllowUnencryptedTraffic=0） |
| 18.10.90.2.4 | Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.91.1 | Ensure 'Allow Remote Shell Access' is set to 'Disabled' | 新增 | 条件自动修 | win_server_cis_components_policy（deep17：scenario 声明 winrm 依赖时 MANUAL） |
| 18.10.93.2.1 | Ensure 'Prevent users from modifying settings' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.94.1.1 | Ensure 'No auto-restart with logged on users for scheduled automatic updates installations' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.94.2.1 | Ensure 'Configure Automatic Updates' is set to 'Enabled' | 已覆盖 | 自动修（既有检查） | win_auto_update（NoAutoUpdate=0 + AUOptions） |
| 18.10.94.2.2 | Ensure 'Configure Automatic Updates: Scheduled install day' is set to '0 - Every day' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.94.4.1 | Ensure 'Manage preview builds' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.10.94.4.2 | Ensure 'Select when Quality Updates are received' is set to 'Enabled: 0 days' | 新增 | 自动修 | win_server_cis_components_policy |
| 18.11.1 | Ensure 'Disable HTTP proxy features: Disable WPAD' is set to 'Enabled: Checked' | 新增 | 自动修 | win_server_cis_network_policy |
| 18.11.2 | Ensure 'Disable HTTP proxy features: Disable proxy authentication' is set to 'Enabled: Disable authentication over loopback interfaces' or higher | 新增 | 自动修 | win_server_cis_network_policy |
| 19.5.1.1 | Ensure 'Turn off toast notifications on the lock screen' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.6.6.1.1 | Ensure 'Turn off Help Experience Improvement Program' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.5.1 | Ensure 'Do not preserve zone information in file attachments' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.5.2 | Ensure 'Notify antivirus programs when opening attachments' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.8.1 | Ensure 'Configure Windows spotlight on lock screen' is set to 'Disabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.8.2 | Ensure 'Do not suggest third-party content in Windows spotlight' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.8.3 | Ensure 'Do not use diagnostic data for tailored experiences' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.8.4 | Ensure 'Turn off all Windows spotlight features' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.8.5 | Ensure 'Turn off Spotlight collection on Desktop' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.26.1 | Ensure 'Prevent users from sharing files within their profile.' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
| 19.7.46.2.1 | Ensure 'Prevent Codec Download' is set to 'Enabled' | 新增 | 自动修 | win_server_cis_components_policy |
