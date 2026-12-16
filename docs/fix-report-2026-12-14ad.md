# deep26 修复报告（2026-12-14）

背景：双审查 A（持久化/防锁死面 P0×6 P1×8 P2×6）+ B（apt/服务保活/
Mint/Win11 就绪面 P1×9 P2×11），起始提交 7590cd3（deep25）。全部修复、
同类全扫、新增回归组 `tests/selftest_fix20261214ad_a.c`。铁律不变：
绝不重启/关机/切 DM、scenario 覆盖 baked、grub 只查不改、分层按配置
修复、确认屏高风险逐项。

## A 面

- P0-5 可用管理员假阳性：`ccs_shadow_pw_usable_days()` 纯函数（未来
  lastchg、expire 到期、inactive 超限、lastchg=0、锁定均不计可用）；
  nsswitch 含 sss/winbind/ldap/nis 等非 files 来源时可用管理员不可
  证明、批量动作改 MANUAL；家目录形态/存在/属主判定；pam_listfile/
  pam_succeed_if/pam_time 静态拒绝建模接入 usable_admin。
  **决策偏差**：单独口令过期（lastchg+maxage≤today、inactive 未超）
  仍计可用——pam_unix account 返回 NEW_AUTHTOK_REQD，tty/ssh/sudo/DM
  均可登录强制改密，真锁定面是 inactive 超限（已排除）。审查原文
  允许「至少在 exclude_autologin 路径不计」；本轮取技术口径并在此
  明示，若真机 DM 过期改密走不通再收紧。
- P0-6/P0-4/P2-2 sudoers：`collect_sudo_files` 跟随 @include/
  @includedir（相对路径、去重、深度≤8），includedir 跳过含 `.`/
  以 `~` 结尾的 sudo 忽略文件；`ccs_sudo_defaults_dangerous()` 查
  verifypw/listpw 关闭、env_reset 关闭、exempt_group、runas_default、
  env_keep 危险变量、secure_path 可写段，scan FAIL、strip 同趟删
  危险 token；sudoers_hardening 先过可用管理员防锁死门，无口令管理
  员不追加 `Defaults authenticate`，修复改源行删除、删不到才追加。
  **决策偏差**：保留 /etc/sudoers.d 合法名文件判定（评分面常直接查
  drop-in、且 includedir 后加即生效），无 includedir 时 drop-in 仍
  判定，与审查「完全统一口径」有意偏离。
- P0-1 systemd 基线面：枚举 system/user 全部单元目录与后缀
  （service/timer/socket/path/mount/automount/target/slice/scope）、
  `*.d/*.conf` drop-in、generator 目录（可执行即强命中 FAIL）；
  Exec/EnvironmentFile 目标分级（/tmp 类强、/usr/local|/opt|/home|
  /root 弱 WARN 清单，required 声明豁免）；critical 只豁免停用不
  豁免报告，fix 只隔离 drop-in 或有包内本体时隔离覆盖层，否则
  MANUAL，绝不停关键服务；masked 不判；services_strict 枚举含
  timer/socket/path。
- P0-2 cron 基线面：环境行危险判定（PATH 可写/相对/空段、SHELL 非
  标准、LD_PRELOAD/BASH_ENV/ENV/ZDOTDIR、HOME 指向 /tmp 类）、
  命令 token 分级（可疑 FAIL、非系统路径 WARN 清单）、新增
  anacrontab/incron.d/at 队列面、cron.d 含 `.` 文件名只 WARN。
- P0-3 PAM 结构审计：permit 放行（含路径形态与 bracket success）、
  pam_exec 非系统脚本、包外 @include/substack、模块路径在标准
  security 目录外、succeed_if sufficient 放行判强证据；合法 session
  pam_exec 系统脚本只清单；自定义模块/listfile/rootok/time、服务
  文件未 include common-auth 且无 pam_unix 进 WARN；access.conf
  `+: ALL: ALL`、ld.so.conf 本体可写目录判 FAIL；fix 逐行只注释
  强证据行。触发面：NetworkManager dispatcher、if-up.d、ppp、
  polkit rules、dbus system-services、audit plugins、fail2ban
  action、kernel postinst、dpkg.cfg.d、apt.conf.d、rsyslog omprog、
  logrotate postrotate 载荷——强证据 FAIL 并在 destructive+
  quarantine 门下隔离，其余管理员文件 WARN 清单。
- P1-1 udev RUN/PROGRAM 非系统执行、modules-load.d 危险模块、
  modprobe.d install 劫持判 FAIL，alias/softdep、extra/*.ko、
  initramfs hooks 清单；模块名 `-`/`_` 归一全面。**残余**：lsmod
  未知模块与包归属比对未做（沙箱噪声/遍历成本）；modprobe install
  劫持只有 scan FAIL、fix 未隔离。
- P1-2 sshd：AuthorizedKeysFile 路径白名单精确比对（多 token 任一
  坏即坏、Match 块内同判同修）；TrustedUserCAKeys/
  AuthorizedPrincipalsFile/Command scan FAIL、fix 注释。
- P1-3 authorized_keys：authorized_keys2 全用户同查；无白名单时
  普通用户密钥清单 WARN + options 判定；command=/environment=
  options scan FAIL、fix 剥 options 保留密钥行。
- P1-4 文件能力：security.capability xattr 解析 permitted 集，
  危险能力位判 FAIL，fix 同 destructive 门排 `setcap -r`。
- P1-5 shell 面：BASH_ENV/ENV/ZDOTDIR 赋值、启动行执行 /tmp 类
  载荷、inputrc bind 载荷；rc 文件面扩充 zsh/fish/skel/pam_env/
  .ssh/rc 等，profile.d 全文件。
- P1-6 cron/at：scenario 键 `required_cron_users`/
  `required_at_users`，声明时 allow 文件保留 root+声明用户。
- P1-7 aging：uid<1000 可登录未锁隐藏管理员纳入；inactive/expire
  组合锁定未获 reset 同意整用户跳过并 MANUAL；warn 字段同步
  （默认 7，`chage -W`）。
- P1-8 faillock：未 include common-auth 且无 pam_faillock 的服务
  文件 WARN；tally 有记录且无可用管理员时 MANUAL 不写入；reset
  名单扩 operator ∪ scenario admins。
- P2-1 autostart Exec 分级（可写/家目录 FAIL、非系统 WARN、用户
  自启系统路径只清单）；P2-4 pwquality 首 token 精确匹配。

## B 面

- P1-1 dpkg 恢复：去掉进程内 once，每次 apt 步前 dpkg --audit、
  broken 才 --configure -a（DM/boot 待配置拒绝不变）；超时注记
  同步。
- P1-2 hard 表补 Mint 面（slick-greeter、mintupdate、timeshift、
  nemo、muffin、cinnamon-screensaver、lightdm-settings、
  openssh-client、apache2-bin 等）；upgrade 删除集全列元包清单。
- install 删除集 strict：`ccs_apt_install_removals_bad()`，
  guard/逐包模拟/离线闭包（txn 注入 checker）三处同口径，元包
  连带删除不再放行。
- P1-3 Mint base：缺 Ubuntu base suite（ucod 本体）scan FAIL、
  fix 追加官方 base 行（LMDE 跳过）。
- P1-4 lists 脏判定：sources 文件 mtime 新于 lists 即判脏、
  装包前 update。
- P1-6 hold：showhold 剥 `:arch` 比对；部分失败也回滚本轮新钉；
  回滚失败 MANUAL 只列本轮新钉。
- P1-7 Win 危险服务停服拓扑序（upnphost→SSDPSRV、W3SVC/FTPSVC/
  WMSvc→IISADMIN、p2pimsvc→p2psvc→PNRPsvc 纯函数 rank）；
  fix 返回 queued?0:2；win_dangerous_services 入二轮保活名单。
- P1-8/P2-9 保活执行期重判：updates finally 与 required_services
  改执行期回调现查 en/ac/socket 再 unmask/enable/start/validate；
  DM 只读 validate（is-active display-manager/本体），inactive
  计 partial 明示，绝不 enable/start DM。
- P2-1 services_deny 排队计数按动作增量；P2-10 purge 跳过原因
  带包名。P2-2 apt_sources has_security 只计未命中坏行/坏段的
  security suite。P2-3 Mint Signed-By 非标准 keyring、preferences
  负/超高优先级 WARN 只查不改（nosnap 豁免）。P2-4 unattended
  99zzz 之后文件重开危险键逐文件删行。P2-5 updates MANUAL 明示
  新内核/grub.cfg hooks/systemd/dbus 升级未重启。P2-8 Win 必需
  服务 StartType=Manual WARN、fix 设 Automatic。P2-11
  CURRENT_STATUS 同步 deep26。
- P1-9 Win11 无可运行产物为已知残余（路线归用户决定），不试图
  本地 MinGW。

## collector

- .sh：18 快照扩 ssh/postfix；fix 后补 24b-apt-after（showhold/
  dpkg --audit/sources 摘要）。
- .ps1：必需服务报 Status+StartType+DependsOn/DependentServices。
- 重打包 vm-test-collector.tar.gz（数值见交付汇报）。

## 门禁

见交付汇报（gcc 0 警告、全量 selftest 全输出、ASan/UBSan、fuzz
四入口、win32 桩头、四 artifact manifest=最终提交）。包数值不写
正文防提交循环。

## 残余 MANUAL / 下午 Mint 测试人工兜底

- Win11/Server 无可运行产物、未真机验证；collector .ps1 未真机跑。
- lsmod 未知模块包归属比对未做；modprobe install 劫持 fix 未隔离。
- Mint 测试前：scenario 关键服务（ssh/lightdm/apache2 按 ReadMe）
  声明齐全、authorized_users/admins 成对写全；先 scan 发回核对、
  打快照、再 --fix；确认屏高风险逐项看（摘 SUID 不批、重启/装
  gdm3 出现不批截图）；fix 后看 24b-apt-after 的 showhold/dpkg
  --audit 与复扫，DM 存活人工确认。
