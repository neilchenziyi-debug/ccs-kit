# bash 版检查项名单（2026-11-19 经用户授权，只读 mint-audit.sh 的 reg_check 注册表提取；未运行该脚本）

来源：mint-audit.sh 注册表共 59 个命名检查项（另有 custom 动态注册 cust_* 不计）。设计文档所称 61 项与此口径差 2，应为把 custom 等计入的概数——以本表 59 为准。
状态更新（2026-11-19 v1 移植完成）：原已迁移 16 项；原待迁移 43 项中 **39 项按 bash id 独立移植**（实现于 `src/vendor/linux/checks_v1.c`，注册顺序按 bash 注册表序合并），**4 项判定由 v2 项覆盖**（empty_passwd / world_writable / apparmor / desktop，差集已补齐，差异见备注列与 `docs/v1-port-report.md`）。至此 bash 59 项语义在 vendor/linux 全部有着落；Linux 检查项总数 53 → 92（53 = 16 迁移 + 37 v2 新增；92 = 53 + 39 新移植，4 个覆盖项不新增 id）。

| # | id | 组 | 说明 | 风险 | 修复说明 | 状态 |
|---|---|---|---|---|---|---|
| 1 | users | accounts | 实际用户与期望列表比对 | high | 创建缺失用户;锁定基线外用户(需开 destructive) | 已迁移 |
| 2 | admins | accounts | 管理组成员与危险组监督 | high | 补齐缺失管理员;移出基线外管理员(需开 destructive) | 已迁移（v1 移植） |
| 3 | group_members | accounts | 关键组成员基线(required_group_members) | low | usermod -aG 补齐成员 | 已迁移（v1 移植） |
| 4 | uid0 | accounts | 隐藏 root 账户(UID=0) | high | 删除隐藏 root 账户(需开 destructive) | 已迁移（v1 移植） |
| 5 | hidden_users | accounts | 系统 UID 段的可登录账户 | high | 改为 /usr/sbin/nologin(需开 destructive) | 已迁移（v1 移植） |
| 6 | empty_passwd | accounts | 空密码与弱哈希账户 | med | 锁定空密码账户(passwd -l) | 由 empty_password_fields 覆盖（差集已补：空字段判定原已覆盖；弱哈希 WARN 于 2026-11-19 补入该项 scan，受 [linux.accounts] warn_weak_hashes 控制） |
| 7 | passwd_policy | accounts | login.defs/pwquality 口令策略 | low | 按配置改写 login.defs 与 pwquality.conf,安装 libpam-pwquality | 已迁移 |
| 8 | pam_lockout | accounts | 登录失败锁定(pam_faillock) | high | 写入 faillock 配置与 PAM 行(需开 enable_fix_lockout) | 已迁移 |
| 9 | nopasswd_sudo | accounts | 免密 sudo(NOPASSWD) | med | 注释 NOPASSWD 行并以 visudo -c 验证 | 已迁移 |
| 10 | root_lock | accounts | root 密码应锁定(Mint 惯例) | high | passwd -l root | 已迁移（v1 移植） |
| 11 | sysctl | system | 内核网络参数(sysctl) | med | 写入 /etc/sysctl.d/99-zz-mint-audit.conf 并加载 | 已迁移 |
| 12 | kernel_modules | system | 危险内核模块黑名单 | low | 写入 modprobe 黑名单并尝试卸载 | 已迁移（v1 移植） |
| 13 | umask | system | 默认 umask/PATH/TMOUT/shell 文件 | med | 改写 login.defs,注释 shell 文件过宽 umask,写 TMOUT | 已迁移（v1 移植） |
| 14 | permissions | system | 关键文件权限与属主 | low | 按基线 chmod/chown | 已迁移 |
| 15 | setuid | system | SUID/SGID 与文件能力 | high | 剥离危险 SUID(需开 destructive) | 已迁移 |
| 16 | world_writable | system | 全局可写文件/目录 | med | chmod o-w / 加 sticky 位 | 由 world_writable_files + world_writable_dirs_sticky 覆盖（bash 单项的文件/目录两路判定与修复在 v2 拆为两项，语义无差集） |
| 17 | mounts | system | 挂载点与挂载选项(/tmp /dev/shm 等) | high | fstab 补齐选项/新增 /dev/shm 条目(重启生效);修目录权限 | 已迁移（v1 移植） |
| 18 | grub | system | GRUB 内核启动参数加固 | med | 清理危险参数并追加加固参数,update-grub | 已迁移（v1 移植） |
| 19 | media_files | files | 媒体文件清查(音频/视频/图片/种子) | high | 按 media_action 隔离或删除(需开 destructive) | 已迁移（v1 移植） |
| 20 | answer_files | files | 取证答案文件已作答(answer_files) | low | 替换 <Type Answer Here> 占位为配置答案 | 已迁移（v1 移植） |
| 21 | pkg_tamper | system | 系统二进制完整性(dpkg --verify) | - |  | 已迁移（v1 移植，scan-only，fix 返回跳过） |
| 22 | accounts_hygiene | accounts | 账户文件卫生(NIS/shells/GID0/残留/凭据权限) | med | 清理残留,修权限,改 DIR_MODE | 已迁移 |
| 23 | system_hardening | system | 系统加固面(diversion/证书/钩子/coredump/securetty/Apache status) | med | 删 diversion/证书,清钩子,补 timer | 已迁移（v1 移植） |
| 24 | client_hygiene | apps | 客户端卫生(ssh_config/git 凭据/浏览器登录数据) | med | 删凭据文件,修客户端配置 | 已迁移（v1 移植） |
| 25 | log_health | system | 日志健康(journald/rsyslog 外传/超大文件) | med | 改 journald Storage,删转发与别名 | 已迁移（v1 移植） |
| 26 | web_root | services | Web 根高危文件(webshell/.git/.env/htpasswd/私钥) | high | 删除高危文件(需开 destructive) | 已迁移（v1 移植） |
| 27 | orphan_files | system | 无主文件(删户残留/植入痕迹) | high | 移入隔离区(需开 allow_quarantine+destructive) | 已迁移（v1 移植） |
| 28 | services_deny | services | 危险服务(telnet/rsh/xinetd 等) | med | systemctl disable --now | 已迁移 |
| 29 | services_strict | services | 启用服务白名单比对(严格模式) | - |  | 已迁移 |
| 30 | listening_ports | services | 监听端口与可疑监听进程 | - |  | 已迁移（v1 移植，scan-only，fix 返回跳过） |
| 31 | prohibited_software | services | 渗透/远控/游戏类禁用软件 | high | 卸载包并删除散落程序文件(需开 destructive) | 已迁移（v1 移植） |
| 32 | svc_config | services | 网站/数据库/FTP 服务配置(apache/nginx/php/vsftpd) | med | 改写安全配置并以 configtest 验证后重载 | 已迁移 |
| 33 | persistence_cron | persistence | cron/at/rc.local 持久化 | high | 注释可疑行;删除可疑文件(需开 destructive) | 已迁移 |
| 34 | persistence_systemd | persistence | 非包 systemd 单元与用户自启服务 | high | 禁用并删除可疑单元(需开 destructive) | 已迁移 |
| 35 | persistence_shell | persistence | shell 启动文件/ld.so.preload/PAM 后门 | high | 注释可疑行;停用 ld.so.preload(需开 destructive) | 已迁移（v1 移植） |
| 36 | authorized_keys | persistence | SSH 免密公钥(authorized_keys) | high | 删除未授权公钥(需开 destructive) | 已迁移 |
| 37 | updates | updates | 待安装更新与 hold 锁定 | high | unhold 锁定包;apt 完整升级 | 已迁移（v1 移植） |
| 38 | unattended_upgrades | updates | 自动安全更新 | low | 安装 unattended-upgrades 并启用 | 已迁移 |
| 39 | apt_sources | updates | 软件源(trusted=yes/cdrom/security) | med | 注释异常源行 | 已迁移（v1 移植） |
| 40 | firewall | network | ufw 启用状态与默认策略 | med | 安装并启用 ufw,设置默认策略/放行端口/日志 | 已迁移（v1 移植） |
| 41 | firewall_rules | network | 防火墙放行规则 | med | ufw delete 收紧全网开放/基线外预埋端口 | 已迁移 |
| 42 | hosts | network | hosts 劫持与期望条目 | med | 补齐期望条目;注释劫持行(后者需开 destructive) | 已迁移（v1 移植） |
| 43 | resolv | network | DNS 配置比对 | med | 重写 /etc/resolv.conf 为基线 DNS | 已迁移（v1 移植） |
| 44 | sshd | ssh | sshd 配置基线(root登录/密码认证等) | med | 写加固 drop-in 并 sshd -t 验证后重载 | 已迁移（v1 移植） |
| 45 | apparmor | security | AppArmor 启用状态 | med | 安装/启用 AppArmor,清理 grub 禁用参数 | 由 apparmor_status 覆盖（差集已补：grub 启动参数 apparmor=0/security= 的 WARN 于 2026-11-19 补入该项 scan；grub 参数的实际清理走 grub 项 fix） |
| 46 | security_tools | security | 必需安全组件(auditd 等) | med | 安装并启用缺失组件 | 已迁移（v1 移植） |
| 47 | auditd_rules | security | auditd 监控规则 | med | 写入身份/sudo/登录监控规则并加载 | 已迁移（v1 移植） |
| 48 | fail2ban | security | fail2ban 与 SSH 防爆破(bookworm 需 systemd backend) | med | 安装并写 jail 配置,fail2ban-client -t 验证后重启 | 已迁移（v1 移植） |
| 49 | ssh_brute | ssh | SSH 暴力破解痕迹与登录来源审计 | - |  | 已迁移（v1 移植，scan-only，fix 返回跳过） |
| 50 | chrome_policies | apps | Chrome/Chromium 企业管控策略 | low | 写入 managed 策略 JSON(弹窗/通知/SafeBrowsing) | 已迁移（v1 移植） |
| 51 | firefox_policies | apps | Firefox 管控策略 | low | 写入 policies.json(不存在时) | 已迁移（v1 移植） |
| 52 | user_apps | apps | 各用户默认程序/自装应用对比 | - |  | 已迁移（v1 移植，scan-only，fix 返回跳过） |
| 53 | default_browser | apps | 默认浏览器基线(x-www-browser/mimeapps) | low | 将 x-www-browser 指向要求的浏览器 | 已迁移（v1 移植） |
| 54 | runtimes | apps | 运行时版本清点(node/python 等) | - |  | 已迁移（v1 移植，scan-only，fix 返回跳过） |
| 55 | desktop | desktop | 自动登录/来宾登录/Ctrl+Alt+Del | med | 关闭自动登录与来宾,mask ctrl-alt-del | 由 desktop_autologin + ctrl_alt_del_disabled 覆盖（差集已补：desktop_autologin 于 2026-11-19 扩至 GDM daemon.conf、lightdm.conf.d/*.conf、来宾登录键、sddm.conf.d/*.conf，scan+fix 同步扩展） |
| 56 | screen_lock | desktop | 系统级强制锁屏与禁自动挂载(dconf) | low | 写入 dconf 键值与锁定并 update | 已迁移（v1 移植） |
| 57 | autostart | services | 桌面自启项(autostart) | high | 移入隔离区(需开 destructive) | 已迁移（v1 移植） |
| 58 | suspicious_files | files | 可疑小文件/敏感文件(按后缀与名称) | high | 移入隔离区(需开 allow_quarantine+destructive) | 已迁移（v1 移植） |
| 59 | symlinks | files | 失效/可疑符号链接 | med | 删除指向临时/用户目录的劫持软链(需开 destructive) | 已迁移（v1 移植） |

v1 移植 39 项 id 清单：admins, group_members, uid0, hidden_users, root_lock, kernel_modules, umask, mounts, grub, media_files, answer_files, pkg_tamper, system_hardening, client_hygiene, log_health, web_root, orphan_files, listening_ports, prohibited_software, persistence_shell, updates, apt_sources, firewall, hosts, resolv, sshd, security_tools, auditd_rules, fail2ban, ssh_brute, chrome_policies, firefox_policies, user_apps, default_browser, runtimes, screen_lock, autostart, suspicious_files, symlinks
由 v2 覆盖 4 项：empty_passwd→empty_password_fields、world_writable→world_writable_files+world_writable_dirs_sticky、apparmor→apparmor_status、desktop→desktop_autologin+ctrl_alt_del_disabled
