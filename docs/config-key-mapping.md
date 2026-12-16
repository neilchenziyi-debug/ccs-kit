# 配置键映射（旧 mint-audit.conf → 新 INI）与 M1 键子集

设计文档 §7：新配置**不兼容**旧键值语法；语义继承，语法重写。
迁移工具推迟到 M5（可选）；bash 版用户按本表手工改配置。

## 查找顺序

`--config` 显式指定 → `/zip/ccs-audit.conf`（仅 cosmopolitan/pack 构建）→
exe 所在目录 `ccs-audit.conf` → `/etc/ccs-audit.conf`。不用 cwd。

**信任要求（2026-11-20，高-4）**：经搜索路径加载的 exe 目录配置与
`/etc/ccs-audit.conf` 是信任边界——配置可携带明文初始密码、离线 .deb
目录、经 shell 执行的自定义检查命令。以 root 运行时只接受**属主为
root 且非组/其他可写**的文件，不满足则拒绝加载并报错；请一律
`chown root` + `chmod 600` 保管配置文件。非 root 运行时不满足条件
只警告、仍加载。`--config` 显式指定与 `/zip` 内嵌配置不查此项。
实际加载的来源路径会打印一行到 stderr。

## M1 实现的键子集（Linux 16 项实际消费）

| 段 | 键 | 类型 | 默认 | 消费项 | 旧 conf 对应语义 |
|---|---|---|---|---|---|
| core | destructive | bool | false | persistence_*、users（动作级 gate） | 旧版破坏性动作开关 |
| core | quarantine_enabled | bool | true | nopasswd_sudo、persistence_* | 旧版隔离开关 |
| core | service_allowlist_mode | bool | false | services_strict | service_allowlist_mode |
| core | local_deb_dir | string | （空） | unattended_upgrades（PKG_INSTALL 离线展开） | local_deb_dir |
| core | disabled_checks | list | （空） | registry 过滤 | 旧版禁用清单 |
| core | cmd_timeout_secs | int | 60 | engine 子进程执行（全部检查命令的超时上限；<=0 无效、回落 60） | 新增（2026-11-20，高-2） |
| linux.accounts | expected_users | list | （空） | users | expected_users |
| linux.accounts | std_sys_users | list | 见模板 | users | std_sys_users |
| linux.accounts | desktop_autologin_users | list | （空） | （M1 暂无桌面项消费，键位保留） | desktop_autologin_users |
| linux.accounts | remove_unexpected_users | bool | false | users | 同名语义 |
| linux.accounts | known_passwords | list | （空） | passwd_policy（2026-11-18 补齐消费：比对 shadow 哈希） | known_passwords |
| linux.password | pass_max_days | int | 90 | passwd_policy | 同名语义 |
| linux.password | pass_min_days | int | 1 | passwd_policy | 同名语义 |
| linux.password | pass_warn_age | int | 7 | passwd_policy | 同名语义 |
| linux.password | pass_min_len | int | 14 | passwd_policy | 同名语义 |
| linux.password | lockout_attempts | int | 5 | pam_lockout | 同名语义 |
| linux.password | lockout_unlock_time | int | 900 | pam_lockout | 同名语义 |
| linux.password | default_new_password | string | （空） | passwd_policy（chpasswd stdin 通道） | 同名语义 |
| linux.services | deny_services | list | 见模板 | services_deny | 同名语义 |
| linux.services | business_allowlist | list | （空） | services_deny / services_strict | 业务白名单 |
| linux.services | allowlist_services | list | 见模板 | services_strict | 同名语义 |
| linux.ssh | authorized_keys_whitelist | list | （空） | authorized_keys（条目=完整 key blob 或 MD5 指纹，可带 MD5: 前缀；注释不参与判定；无法解析的行视为未授权） | 同名语义 |
| linux.ssh | max_auth_tries | int | 4 | svc_config | 同名语义 |
| linux.firewall | rules | list | （空） | firewall_rules（ufw 原生串） | 同名语义 |
| linux.sysctl | params | list（key=value） | （空=内置基线） | sysctl | 同名语义 |
| linux.permissions | file_modes | list（path:octal） | （空=内置基线） | permissions | 同名语义 |
| linux.setuid | allowed_suid | list | （空） | setuid | 同名语义 |

## v1 移植新增键（2026-11-19，bash 43 项移植补齐）

模板见 `src/config.c` 的 DEFAULT_CONFIG3 / DEFAULT_CONFIG4（`init-config` 输出含注释）。
多数键在模板中注释给出、代码内有默认值；下表只列段/键/消费项，默认值以模板注释与代码为准。

| 段 | 键 | 消费项 |
|---|---|---|
| linux.accounts | expected_admins / admin_groups / powerful_groups / powerful_groups_members / remove_unexpected_admins | admins |
| linux.accounts | required_group_members / required_groups | group_members（scenario 同名键声明时覆盖本键，未声明才回落；deep23） |
| scenario | authorized_users / admins | users / admins（scenario 声明覆盖 linux.accounts expected_users/expected_admins，不取并集，deep23 真机 P0；可信声明即删除/摘组授权，高危确认不变；--scenario 文件只允许本段） |
| scenario | required_group_members / required_groups | group_members（user:group 条目 / 只建组） |
| scenario | weak_password_users | passwd_policy 手动清单（scenario 声明覆盖 force_password_reset_users；root/锁定账户不自动重置） |
| linux.accounts | hidden_users_whitelist | hidden_users |
| linux.accounts | warn_weak_hashes | empty_password_fields（empty_passwd 差集） |
| linux.accounts | require_root_locked / force_password_reset_users | root_lock（force_password_reset_users 亦为 users 共用） |
| linux.system | dangerous_modules | kernel_modules |
| linux.system | kernel_cmdline / kernel_cmdline_danger / enable_fix_grub / enable_grub_add_params（后两键兼容解析，deep23 起 grub audit-only 只查不改，不授权自动修改/update-grub） | grub |
| linux.system | enable_fix_fstab / mount_hard_points / mount_nodev_points | mounts |
| linux.system | statoverride_whitelist_re | system_hardening |
| linux.system | enable_dpkg_verify | pkg_tamper |
| linux.system | default_umask | umask |
| linux.shell | tmout_seconds | umask（TMOUT 部署；空字符串 = 不部署） |
| linux.services | prohibited_hacking_re / prohibited_games_re / prohibited_p2p_re / prohibited_remote_re / prohibited_loose_names / expected_server_packages | prohibited_software |
| linux.services | autostart_baseline / autostart_whitelist / autostart_scan_user_homes | autostart |
| linux.network | expected_listen_ports / listener_suspicious_procs | listening_ports |
| linux.network | hosts_expected_lines（分号分隔整行） / hosts_watch_domains / hosts_allow_extra_names | hosts |
| linux.network | expected_dns | resolv |
| linux.firewall | backend / default_incoming / default_outgoing / allow_ports | firewall |
| linux.ssh | sshd_<Param>（31 个参数逐个覆盖，如 sshd_PermitRootLogin；空 = 不判定） / sshd_use_t | sshd |
| linux.ssh | ssh_max_failed / issue_must_not_contain | ssh_brute |
| linux.security | required_security_tools | security_tools（apparmor_status 的 gating 亦参考） |
| linux.security | enable_audit_rules | auditd_rules |
| linux.security | fail2ban_bantime / fail2ban_findtime / fail2ban_maxretry / fail2ban_ignoreip | fail2ban |
| linux.persistence | persistence_re / persistence_re_exclude | persistence_shell |
| linux.updates | update_check / update_mode | updates |
| linux.updates | apt_flag_trusted / apt_flag_cdrom / apt_flag_debsrc / apt_require_security | apt_sources |
| linux.files | media_ext / media_image_ext / media_scan_dirs / media_exclude_dirs / media_exclude_paths / media_action | media_files |
| linux.files | suspicious_extensions / suspicious_names / suspicious_max_kb / suspicious_scan_dirs / suspicious_exclude_dirs | suspicious_files |
| linux.files | orphan_scan_dirs | orphan_files |
| linux.files | symlink_scan_dirs | symlinks |
| linux.files | answer_files（分号分隔 path\|answer） | answer_files |
| linux.apps | chrome_policy_json / firefox_policy_json | chrome_policies / firefox_policies |
| linux.apps | apps_baseline_user / apps_compare_homes | user_apps |
| linux.apps | default_browser_required | default_browser |
| linux.apps | watch_runtimes / node_min_major / python_min_minor | runtimes |
| linux.desktop | enable_fix_desktop_lock | screen_lock |

注：隔离区总闸沿用 `[core] destructive` + `[core] quarantine_enabled`（bash 的
allow_quarantine 默认 0、C 版 quarantine_enabled 模板默认 true，口径差异见
`docs/v1-port-report.md`）。

## 正则 `\b` 改写清单（§3）

bash 版动词参数中的 GNU `\b` 在 C 版逐条改写为字符类边界形态
`(^|[^[:alnum:]_])…([^[:alnum:]_]|$)`。M1 中实际用到的动词正则均为
POSIX ERE 子集（`pam_unix\.so`、`pam_pwquality\.so`、cron 可疑模式交替组等），
不含 `\b`；后续批次迁移具体检查项时，新增改写逐条登记于此表。
v1 移植（2026-11-19）补充：checks_v1.c 对**配置提供的**正则（如
listener_suspicious_procs、persistence_re）在匹配前机械剥离 `\b`
（cosmopolitan 的 regex 不保证支持该 GNU 扩展）；内置常量正则均已按
POSIX ERE 子集书写，不含 `\b`。
