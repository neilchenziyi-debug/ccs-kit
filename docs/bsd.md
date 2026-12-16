# BSD 路径与语义定死（M3 + M5 + deep11 C 分片）

日期：2026-11-15（deep11 修订 2026-12-12）
范围：`src/vendor/bsd/checks.c`（10 项）、`src/engine/posix.c` 的 BSD 分派、
`make bsd-native` 构建。FreeBSD / OpenBSD / NetBSD 按**运行时 OS**
（`eng_probe()->os`）分派服务名、rc 形态、sysctl 基线与 cron 路径；
APE 构建无 BSD 编译宏也走同一运行时分派。NetBSD 为部分支持：
服务回退 rc.conf 解析、pkg 审计明确 UNSUPPORTED。**BSD 无真机验证**：
全部语义以假根夹具（tests/selftest_fix20261212o_c.c）为准，疑似项
fail-closed 并在下文标注。

## 1. 检查项与配置键（[bsd.*] 分段）

| id | 名称 | 配置键（段.键，缺省） |
|---|---|---|
| bsd_login_conf | login.conf 账户策略 | `bsd.login.min_password_len`（14）、`bsd.login.max_password_days`（90） |
| bsd_sshd_baseline | sshd 基线 | `bsd.ssh.max_auth_tries`（4） |
| bsd_rc_services | rc 服务基线 | `bsd.services.deny_services`（inetd ftpd nfsd rpcbind mountd）、`bsd.services.business_allowlist`（空） |
| bsd_sysctl | 内核参数 | `bsd.sysctl.params`（空=按 OS 内置基线） |
| bsd_pkg_audit | 软件包漏洞审计 | —（检测项，fix 恒返回 2 跳过） |
| bsd_core_perms | 核心文件权限 | `bsd.permissions.file_modes`（空=内置基线） |
| bsd_accounts_baseline | 账户基线 | `bsd.accounts.expected_users`（空=不比对）、`bsd.accounts.wheel_members`（空=仅报告现状）、`bsd.accounts.remove_unexpected_users`（false，还需 `[core] destructive=true`）、`bsd.accounts.remove_wheel_members`（false，还需 destructive） |
| bsd_authorized_keys | SSH 授权密钥 | `bsd.ssh.authorized_keys_whitelist`（空=不判定，fix 跳过；条目=完整 key blob 或 MD5 指纹，可带 MD5: 前缀；注释不参与判定；无法解析的行视为未授权） |
| bsd_cron_persistence | cron 持久化 | `[core] destructive` / `quarantine_enabled`（隔离须双门） |
| bsd_rc_local | rc.local 持久化 | `[core] destructive` / `quarantine_enabled`（隔离须双门） |

判定口径（deep11 C 修订）：

- **login.conf** 按 getcap 记录语义解析：注释/他类强值不冒充 default，
  `tc=` 继承链首现生效，他类显式弱覆盖单独 FAIL；值严格解析
  （`14abc`、大写 DES、`passwordtime=0` 均 FAIL，0 按永不过期
  fail-closed，语义疑似待真机）。fix 只写 default 记录（含弱哈希
  改 sha512/bcrypt），无 default 返回 2。注：新 FreeBSD 的
  `minpasswordlen` 可能已被 pam_passwdqc 取代（疑似），本项仍以
  login.conf 为基线面。
- **sshd** 跟随 `Include`（glob、相对路径按 /etc/ssh），全局段首现
  生效，Match 段弱值单独 WARN；`MaxAuthTries` 须 1..目标；
  PasswordAuthentication/KbdInteractive/AllowUsers 面只 WARN 不自动关。
  fix 把不达标键写主文件最前（先于 Include/Match），validate
  （sshd 存在时）+ reload（失败不回滚）。
- **账户** 解析 `/etc/master.passwd`：空口令/弱哈希（DES/md5）FAIL，
  change/expire 明示，读不到 UNSUPPORTED；toor 锁定为 WARN（stock），
  未锁定 FAIL。wheel 主组成员、唯一管理员、当前用户有护栏：
  摘 wheel 须 destructive + `remove_wheel_members` 双门，主组关系
  需人工处理（fix 返回 2 明示）。
- **core_perms** 缺失=FAIL，更严 mode 不放宽（只收紧到 cur∩基线），
  符号链接拒绝判定/chmod，属主须 root，坏 `file_modes` 明示。
- **cron/rc** 只看数据行（注释不计），scan/fix 同一特征口径；
  基础系统 periodic/rc.d 脚本 WARN audit-only，本地脚本隔离须
  destructive + quarantine_enabled 双门；覆盖 daily/weekly/monthly
  （.local）、at 作业、二进制/NUL 明示。
- **authorized_keys** `.ssh`/密钥符号链接 FAIL 且 fix 明示跳过；
  key options WARN；sshd 自定义 AuthorizedKeysFile/证书/命令取钥
  WARN 明示未覆盖。
- **fix_tier**：BSD RISK_HIGH 四项（accounts/authorized_keys/cron/
  rc_local）在 base 档 audit-only，cp-aggressive 起重开。

路径根钩子：全部文件路径经 `CCS_AUDIT_ROOT` 环境变量加前缀（与 Linux
checks 同名同语义），仅自检闸门开启时生效。

BSD 特有路径约定：

- 口令数据库 `/etc/master.passwd`（0600），`/etc/passwd` 是其公开投影
  （口令字段应为 `*`）；wheel 组语义等价 root 组。
- cron spool `/var/cron/tabs`（兼容 `/var/spool/cron/crontabs`）；
  周期脚本 FreeBSD `/etc/periodic/{daily,weekly,monthly,security}`，
  OpenBSD/NetBSD `/etc/{daily,weekly,monthly}(.local)`；at 作业
  `/var/at/jobs`。
- sysctl 持久化 `/etc/sysctl.conf`；scan 同时核运行时与落盘末值。
- login.conf 变更后 `cap_mkdb /etc/login.conf` 重建（fix 已排队）。

## 2. 配置查找（沿用设计 §7，不另设 BSD 路径）

查找顺序不变：`--config` 显式指定 → `/zip/ccs-audit.conf` 内嵌（仅
cosmopolitan 构建）→ **exe 所在目录**的 `ccs-audit.conf` →
`/etc/ccs-audit.conf`。不用 cwd。BSD 系统级配置为
`/etc/ccs-audit.conf`，exe 目录级由 `eng_self_dir`（§4）支撑。

## 3. 备份与输出路径（沿用设计 §6）

- 备份目录：`/var/backups/ccs-audit/<时间戳>/`（chmod 700）；非 root
  回退 `./ccs-audit-out/`，与 Linux 同一协议。
- 报告 `./ccs-audit-out/report-<时间戳>.txt`、修复日志
  `./ccs-audit-out/fix-<时间戳>.log`；undo 协议不变。

## 4. eng_self_dir 各系统实现（posix.c 定死）

| 系统 | 实现 |
|---|---|
| Linux | `readlink("/proc/self/exe")` 后取目录 |
| FreeBSD / NetBSD | `sysctlbyname("kern.proc_pathname", ...)` 取全路径后取目录（NetBSD 真机未验证） |
| OpenBSD | argv[0] + PATH 搜索回退（argv[0] 由 main 经 `eng_set_argv0` 保存） |
| APE | `GetProgramExecutableName()`，失败回退 argv[0]+PATH |
| 其他 | 返回 -1 |

## 5. 服务语义：eng_service 的 BSD 分派（运行时 OS）

vendor 做名称映射：`telnetd`→`inetd`（BSD 经 inetd 提供），
OpenBSD `rpcbind`→`portmap`。engine 按运行时 OS 分派（argv 直传）：

| op | FreeBSD | OpenBSD | NetBSD |
|---|---|---|---|
| DISABLE | `service <unit> rcvar` 求真变量（nfsd→nfs_server_enable），逐个 `sysrc <var>=NO` + `service stop` | `rcctl disable` | engine 不支持；vendor 落盘 rc.conf `<svc>=NO` + `service stop` |
| STOP | `service stop`，失败试 `onestop` | `rcctl stop` | 同上 vendor 路径 |
| IS_ENABLED | rcvar 变量 `sysrc -n` 任一为 YES；服务不存在（rcvar 失败且无 rc.d 脚本）返回负值 | `rcctl ls all` 存在性 + `rcctl get status`；不存在返回负值 | 负值，vendor 回退解析 |
| IS_ACTIVE | `service status`；不存在返回负值 | 存在性 + `rcctl check`；不存在返回负值 | 负值，vendor 回退解析 |
| MASK | 降级 DISABLE + diag 注明 | 降级 disable+stop + diag 注明 | 负值 |
| KILL | 不支持（负值注明） | 同左 | 负值 |

查询回退（engine 返回负值时）：按 shell 赋值语义解析 rc 配置链
（FreeBSD/NetBSD：`/etc/defaults/rc.conf` → `/etc/rc.conf` →
`/etc/rc.conf.local`，后者覆盖、末赋值生效、引号/行尾注释剥离；
OpenBSD：`/etc/rc.conf` → `/etc/rc.conf.local` 的 `<svc>_flags`/
`pkg_scripts`；NetBSD：`<svc>=YES`）。运行状态未知降 WARN；
服务不存在或无据 UNSUPPORTED，绝不冒充已禁用。

## 6. 防火墙语义：eng_fw_rule 的 pf 降级

运行时 OS 为 FreeBSD/OpenBSD 时走 pf 分派（APE 同路）：

| op | 实现 |
|---|---|
| STATUS | `pfctl -s info` 输出含 `Status: Enabled` 返回 0，否则 1；exec 失败负值。`bsd_rc_services` scan 消费此状态（pf 未启用 FAIL） |
| ENABLE | `pfctl -e`；含 "already enabled" 视为成功 |
| ADD / DEL | 返回负值（pf 规则载荷抽象未定案，不盲目透传） |

NetBSD 防火墙为 npf，pf 分派不适用，返回负值。

## 7. pkg audit 语义

- FreeBSD：`pkg audit` 汇总行行首锚定解析 `N problem(s)`，漏洞行
  计数兜底；rc 非零且不可解析 UNSUPPORTED，绝不 PASS。vulnxml
  不可用 UNSUPPORTED；vulnxml 超 30 天未更新或找不到文件 WARN。
  `pkg version -l '<'` 本地目录查待更新包（WARN）。
- OpenBSD / NetBSD：无等价接入，恒 UNSUPPORTED 并注明。
- fix 恒返回 2：升级涉及版本与停机窗口决策，不自动排队。
- sysctl 基线按 OS：FreeBSD `security.bsd.*` 等 10 键；OpenBSD/
  NetBSD 转发类键；`kern.securelevel<1` WARN。键不存在 WARN 且
  汇总不冒充全部符合；落盘反值 FAIL（重启回退）。

## 8. bsd-native 构建

registry 已按运行时 OS 选 BSD 表、Makefile 已接入 bsd vendor 与
自检组（deep11 前的集成待办已完成）。原生构建：

```sh
make bsd-native   # BSD 主机上 clang 静态编译
```

APE 在 FreeBSD/OpenBSD 的加载与 BSD 工具实际输出仍未真机验证；
运行时分派已保证 APE 与原生走同一服务/防火墙路径。

## 9. 验证状态（如实标注）

- 已做：假根 + PATH 假桩回归组 `fix20261212o_c`（131 断言）覆盖
  10 项 scan/fix 闭环、FreeBSD/OpenBSD/NetBSD 映射、运行时分派；
  Linux 宿主 `make gcc` 零警告。
- 未做（无 BSD 环境）：FreeBSD/OpenBSD/NetBSD 真机 scan/fix 闭环、
  sysrc/rcctl/pfctl/cap_mkdb/pw 实际行为、passwordtime=0 与
  MaxAuthTries=0 语义、pam_passwdqc 下 minpasswordlen 实效、
  APE 在 BSD 加载、bsd-native 在 BSD 编译。这些结论不得在 VM
  验收前宣称已通过。

## 10. deep14 G CIS FreeBSD 14 覆盖扩展（2026-12-12）

逐条对照见 `docs/cis-coverage-freebsd14.md`（148 条）。不新增
check id，扩展既有 10 项：sshd 补 HostbasedAuthentication/
IgnoreRhosts/PermitUserEnvironment/UsePAM、数值基线
（LoginGraceTime/MaxSessions/ClientAlive/MaxStartups）、
LogLevel VERBOSE、Banner、算法弱项审计（audit-only）；
sysctl 补转发/bmcastecho/syncookies/accept_rtadv/coredump，
ASLR 只审计；rc 补 autofs/yp/snmpd deny、时间同步、sendmail
本地化、syslogd 启用与 -ss、auditd/双防火墙/监听审计；
login.conf 补 umask 027、warnpasswordtime、PAM nullok 剥离；
core_perms 补可选文件权限表与 fstab 分区审计；accounts 补
root 主组/系统账户 shell/组表完整性/shells nologin/家目录与
sudo 审计；pkg 补仓库签名审计；cron 补 allow 名单审计。
