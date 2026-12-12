# Linux 检查扩围 v2（M1 16 项 → 53 项，新增 37 项）

所有新增项内容只来自公开来源（CIS Debian/Ubuntu Benchmark、Arch Wiki、
Lynis/OpenSCAP 对照、行业最佳实践），每项在 `src/vendor/linux/checks.c`
的函数头注释标注来源。通则与 M1 一致：scan 只读；fix 只向 txn 排队
（FS_*/SVC 语义/RUN_REQ argv/PKG_INSTALL/QUARANTINE），不拼 shell 串，
动态值走 argv；能力缺失输出 F_UNSUPPORTED 并注明原因。

自检在 `tests/selftest_linux2.c`（入口 `run_linux2_selftests()`，由协调者
接线到 selftest 主入口；本批未改 `tests/selftest.c`）。覆盖分三类：

- **A 全周期**：沙箱内 scan FAIL → fix+commit → 复扫 PASS（FS 类与
  RP 路径 chmod 类 fix 可真执行于沙箱）。
- **B dry 周期**：fix 含 PKG_INSTALL / systemctl / usermod 等不感知
  `CCS_AUDIT_ROOT` 的动作，禁止对真实系统执行，故 scan FAIL →
  dry-run fix（断言排队数 >0 且 dry commit 成功）→ 布置合格夹具 → scan PASS。
- **C 扫描契约**：fix 按设计返回 2（需人工处理）：不合格夹具 scan FAIL +
  断言 fix==2 + 合格夹具 scan PASS。

## 新增项清单（37 项）

| id | 名称 | group | 风险 | 来源 | selftest |
|---|---|---|---|---|---|
| auditd_config | 审计守护进程 | logging | MED | CIS Ubuntu 22.04 4.1.1-4.1.3 | B |
| cron_at_permissions | cron/at 权限 | files | MED | CIS Ubuntu 22.04 5.1.1-5.1.9 | A |
| coredump_disabled | 核心转储禁用 | system | MED | CIS 1.5.2 / systemd coredump.conf / limits 最佳实践 | A |
| aslr_enabled | 地址空间随机化 | system | MED | CIS Ubuntu 22.04 1.5.1 | A |
| usb_storage_disabled | USB 存储禁用 | system | LOW | CIS Ubuntu 22.04 1.1.10 / Arch Wiki 模块黑名单 | A |
| unused_fs_modules_disabled | 未用文件系统禁用 | system | LOW | CIS Ubuntu 22.04 1.1.1.1-1.1.1.7 | A |
| mount_options | 挂载选项 | files | MED | CIS Ubuntu 22.04 1.1.2-1.1.4（nodev/nosuid/noexec） | A |
| pam_pwhistory | 密码历史 | accounts | MED | CIS Ubuntu 22.04 5.3.2 / Arch Wiki PAM | A |
| pwquality_config | 密码复杂度 | accounts | MED | CIS Ubuntu 22.04 5.3.1 / pwquality.conf(5) | A |
| default_umask | 默认 umask | system | LOW | CIS Ubuntu 22.04 5.4.2.5 / Arch Wiki Umask | A |
| world_writable_files | 全局可写文件 | files | MED | CIS Ubuntu 22.04 6.1.11 | A |
| world_writable_dirs_sticky | 可写目录粘滞位 | files | MED | CIS Ubuntu 22.04 1.1.21 / 6.1.10 | A |
| unowned_files | 无属主文件 | files | MED | CIS Ubuntu 22.04 6.1.12；fix 返回 2（人工判定归属） | C |
| empty_password_fields | 空口令字段 | accounts | HIGH | CIS Ubuntu 22.04 6.2.1 | B（fix 为 usermod -L） |
| legacy_plus_entries | 旧式 '+' 条目 | accounts | MED | CIS Ubuntu 22.04 6.2.2-6.2.4 | A |
| home_directory_perms | 家目录权限 | accounts | MED | CIS Ubuntu 22.04 6.2.8-6.2.9 | A |
| home_dotfiles_perms | 家目录点文件权限 | accounts | LOW | CIS Ubuntu 22.04 6.2.11-6.2.13 | A |
| rhosts_absent | rhosts 文件缺失 | accounts | HIGH | CIS Ubuntu 22.04 6.2.14-6.2.16 | A（fix 走 QUARANTINE） |
| ssh_host_key_perms | SSH 主机密钥权限 | ssh | MED | CIS Ubuntu 22.04 5.2.3-5.2.4 | A |
| login_banners | 登录横幅 | system | LOW | CIS Ubuntu 22.04 1.7.1-1.7.3 | A |
| desktop_autologin | 桌面自动登录 | accounts | MED | 最佳实践 / Lynis AUTH 对照；消费既有键 desktop_autologin_users | A |
| malware_scanner_present | 恶意软件扫描器 | system | LOW | Lynis MALW-3280 对照 | B（fix 为 PKG_INSTALL clamav） |
| bootloader_password | 引导器口令 | system | HIGH | CIS Ubuntu 22.04 1.4.1；fix 返回 2（需交互 grub-mkpasswd-pbkdf2） | C |
| single_user_auth | 单用户模式认证 | system | HIGH | CIS Ubuntu 22.04 1.4.2 / RHEL 1.5.1；fix 返回 2（需按发行版定制 rescue override） | C |
| ctrl_alt_del_disabled | 禁用 Ctrl-Alt-Del | system | LOW | CIS Ubuntu 22.04 1.6.2 / systemd 最佳实践 | A |
| journald_persistent | journald 持久化 | logging | LOW | CIS Ubuntu 22.04 4.2.1.x | A |
| logrotate_config | 日志轮转配置 | logging | LOW | CIS Ubuntu 22.04 4.2.3 对照 / logrotate 最佳实践 | A |
| rsyslog_enabled | rsyslog 启用 | logging | MED | CIS Ubuntu 22.04 4.2.1.1-4.2.1.3 | B（含 systemctl enable） |
| log_file_permissions | 日志文件权限 | logging | LOW | CIS Ubuntu 22.04 4.2.3 | A |
| time_synchronization | 时间同步 | system | MED | CIS Ubuntu 22.04 2.2.1 | B（fix 为 PKG_INSTALL chrony + enable） |
| aide_integrity | AIDE 完整性工具 | system | LOW | CIS Ubuntu 22.04 1.3.1-1.3.2 / Lynis 对照 | B（fix 为 PKG_INSTALL aide） |
| account_inactivity_lock | 账户不活动锁定 | accounts | MED | CIS Ubuntu 22.04 5.4.1.4 | A |
| shell_timeout_tmout | Shell 超时 TMOUT | accounts | LOW | CIS Ubuntu 22.04 5.4.2.4 / Arch Wiki | A |
| su_wheel_restriction | su 限 wheel 组 | accounts | MED | CIS Ubuntu 22.04 5.4.3 / Arch Wiki | A |
| sudoers_hardening | sudoers 加固 | accounts | MED | CIS Ubuntu 22.04 5.3.4-5.3.6（use_pty/logfile） | A |
| apparmor_status | AppArmor 状态 | system | MED | CIS Ubuntu 22.04 1.6.1-1.6.3 | B（fix 为 PKG_INSTALL + enable） |
| password_hashing_algorithm | 口令加密算法 | accounts | MED | CIS Ubuntu 22.04 5.4.1.3 / login.defs ENCRYPT_METHOD | A |

覆盖统计：A 类 27 项 + B 类 7 项 = 34/37 项有完整三段用例（≥2/3 要求）；
C 类 3 项（unowned_files、bootloader_password、single_user_auth）fix 按
任务与安全设计返回 2，只做扫描双向 + fix 契约断言，原因见上表备注。

注记：

- `mount_options`：fstab 无独立条目的挂载点只报 WARN（可能由 systemd
  tmpfs 管理），fix 只改写已有条目，无条目可改时返回 2。
- `aslr_enabled` 与 M1 `sysctl` 项互补：sysctl 查运行时基线全集，本项
  专查 ASLR 运行时值 + sysctl 持久化落盘。
- `empty_password_fields`/`legacy_plus_entries` 与 M1 `accounts_hygiene`
  部分重叠，为 CIS 编号粒度的独立项（6.2.1 / 6.2.2-6.2.4），判定更窄。
- 服务启用判定在沙箱根下改查 `multi-user.target.wants` 链接（离线验证），
  真实环境走 `eng_service` IS_ENABLED。

## 新配置键登记（供后续并入 init-config 模板与 config-key-mapping.md）

新键只经 `cfg_get_*` 读取并带内置默认，本批未改 `config.c`。

| 段 | 键 | 类型 | 默认 | 消费项 |
|---|---|---|---|---|
| linux.modules | disabled_filesystems | list | cramfs freevxfs jffs2 hfs hfsplus udf | unused_fs_modules_disabled |
| linux.files | world_writable_scan_dirs | list | /tmp /var/tmp /home /srv | world_writable_files / world_writable_dirs_sticky / unowned_files |
| linux.password | pwhistory_remember | int | 5 | pam_pwhistory |
| linux.password | inactive_days | int | 30 | account_inactivity_lock |
| linux.password | encrypt_method | string | YESCRYPT（仅接受 YESCRYPT/SHA512/BCRYPT，其余回退 YESCRYPT） | password_hashing_algorithm |
| linux.system | umask | string | 027 | default_umask |
| linux.shell | tmout_seconds | int | 900 | shell_timeout_tmout |

复用既有键：`linux.password pass_min_len`（pwquality_config）、
`linux.accounts desktop_autologin_users`（desktop_autologin，本批起正式消费）、
`core quarantine_enabled`（rhosts_absent）、`core local_deb_dir`
（malware_scanner_present / time_synchronization / aide_integrity / apparmor_status 的离线 PKG_INSTALL）。
