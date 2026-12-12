# v2 进度（对照 docs/2026-11-16-v2-supplement-design.md）

基线：v1 完整移植（bash 59 项）+ 既有扩围项之上增量；v2 新增项放在
`src/vendor/linux/checks_v2s.c`（表 `linux_v2s_checks`），对既有项的增量在原文件内完成。
排序按文档 §6 第 1 步：Linux 增量项（§4.1）+ 发行版适配（§3）。

## §4.1 Linux 增量候选 24 条（R1 全收）

| # | 候选 | 状态 | 位置 / 说明 |
|---|---|---|---|
| 1 | sshd 参数基线扩展 | 部分 | `sshd`（v1）已含 Ciphers/MACs/Kex/ClientAlive/LoginGraceTime/MaxAuthTries/MaxStartups/PermitEmptyPasswords/PermitUserEnvironment/LogLevel/UsePAM；**缺 DisableForwarding** |
| 2 | sudo 加固与 su 限制 | 部分 | `sudoers_hardening`（含 use_pty）、`su_wheel_restriction` 已有；**缺 timestamp_timeout** |
| 3 | GRUB 口令与权限 | 已有 | `bootloader_password` / `grub` |
| 4 | 内核运行时加固 sysctl | **本轮完成** | `sysctl` 基线加 protected_hardlinks/symlinks、yama.ptrace_scope（≥1）、dmesg_restrict、kptr_restrict（≥2）、AppArmor restrict_unprivileged_unconfined（可选键）；新增 `>=N` 与 `?` 写法 |
| 5 | PAM pwhistory 与 pam_unix 强化 | **本轮完成** | `pam_pwhistory` 已有；新增 `pam_unix_hardening`（去 nullok、common-password 要求 use_authtok；存在空密码账户时不去 nullok，避免锁死） |
| 6 | AppArmor profile 强制状态 | 待核对 | `apparmor_status` 已有，profiles enforcing/complain 清点是否足够未逐项核对 |
| 7 | APT 密钥与源目录权限 | 部分 | `apt_sources` 已有 trusted.gpg.d；**缺 Signed-By 检测** |
| 8 | cron/at 访问控制 | 已有 | `cron_at_permissions` |
| 9 | MTA 仅本地投递 | **本轮完成** | `mta_local_only`（postfix inet_interfaces / exim4 dc_local_interfaces；`[linux.mta] allow_network` 豁免） |
| 10 | 账户时效与失活锁定 | 已有 | `account_inactivity_lock` 等 |
| 11 | 系统账户登录壳收敛 | 部分 | `hidden_users` 等涉及 nologin，是否完整覆盖未逐项核对 |
| 12 | 家目录与 dot 文件权限 | 已有 | `home_directory_perms` / `home_dotfiles_perms` |
| 13 | 日志文件权限与 journald | 已有 | `log_file_permissions` / `journald_persistent` |
| 14 | auditd 配置与审计文件权限 | 部分 | `auditd_config` 已有 max_log_file_action/space_left；**缺 backlog_limit** |
| 15 | coredump 全面限制 | 已有 | `coredump_disabled` |
| 16 | 登录告警横幅 | 已有 | `login_banners` |
| 17 | 登录界面加固 | **本轮完成** | `login_screen_hardening`（lightdm + gdm3 双路径：隐藏用户列表、禁 XDMCP） |
| 18 | 服务器套件最小化（P） | **缺** | 现仅有 `services_deny` 配置清单，无 avahi/autofs/rpcbind/nfs/samba/snmp 套件级清点 |
| 19 | 时间同步单一守护 | 已有 | `time_synchronization` |
| 20 | AIDE 完整性 | 已有 | `aide_integrity` |
| 21 | 遗留组件清理（P） | **本轮完成** | `legacy_components`（prelink 先 `prelink -ua` 再卸载、apport 关闭、whoopsie 卸载） |
| 22 | 蓝牙服务状态（P） | **本轮完成** | `bluetooth_service`（默认只报告；`[linux.bluetooth] disable=true` 才收敛） |
| 23 | UID/GID/名称重复（D） | **本轮完成** | UID 重复在 `accounts_hygiene`；新增 `duplicate_ids` 报告重复 GID/用户名/组名（仅报告） |
| 24 | 独立分区存在性（D） | **本轮完成** | `separate_partitions`（读 /proc/mounts，仅报告） |

另：`kernel_modules` 默认清单补 firewire-core / atm / can。**overlay 未进默认清单**——容器运行时依赖
overlayfs，默认拉黑会弄坏 Docker/Podman 宿主；需要时经 `[linux.system] dangerous_modules` 显式加入
（与文档 §4.1"缺口仅 overlay…"的字面有出入，属有意取舍，请确认）。

## §3 发行版适配

| 项 | 状态 |
|---|---|
| 3.2 systemd 状态字符串白名单 | 已核对合规：`eng_service(IS_ENABLED)` 按 enabled/enabled-runtime/alias/generated/transient=启用、masked*/disabled/static/indirect/not-found=非启用，空输出且 rc=4=不存在，其余=错误（带诊断） |
| 3.2 读单元文件 /lib 与 /usr/lib 两处 | 未核对 |
| 3.3 防火墙分支：ufw 主路径 + nft 原生检测补充 | **缺**：`eng_probe` 能识别 FW_NFT，但没有 `nft list ruleset` 解析（base chain policy、无过滤告警、ufw-* 链去重） |
| 3.4 dropbear 策略 | **缺**：代码里没有 dropbear 相关实现 |
| 3.5 snap 等杂项 | 备案项，未做 |

## 与文档的偏差 / 需要你确认

1. 文档 §5 写 `command_timeout_sec` 默认 0=不限；现实现为 `cmd_timeout_secs`，<=0 回落 60 秒、不允许无上限（外部审查 H1 要求）。
2. overlay 不进默认黑名单（见上）。
3. pam_unix 去 nullok 在存在空密码账户时被保护性跳过（文档未涉及）。

## 下一批建议（按缺口大小）

1. 服务套件最小化（#18）、APT Signed-By（#7）、sshd DisableForwarding（#1）、sudo timestamp_timeout（#2）、auditd backlog_limit（#14）——都是现有项上的小增量。
2. §3.3 nft 原生检测补充；§3.4 dropbear 策略——较大，需要先定检测面再动手。
3. 之后进入 §6 第 2 步（Windows 增量），那一步依赖 Windows 真机验证环境。

---

# 对照用户 Round-3 审查（docs 外部审查：CCS-Audit V2 Round-3）

该审查针对的是另一份发布包（含 linux-fix-v2.py / windows-fix-v2.ps1 / FreeBSD 修复器 / SHA256SUMS）。
本树（纯 C 的 ccs-kit）没有那些文件，只核对并落实适用的条目：

| 审查编号 | 本树结论 | 处理 |
|---|---|---|
| 3 PATH 劫持 | 成立（`execvp` 按继承的 PATH 查找） | 子进程 fork 后 exec 前固定 PATH，并设 `LC_ALL=C`、清 `LD_PRELOAD/LD_LIBRARY_PATH/LD_AUDIT/BASH_ENV/ENV/IFS/CDPATH`；selftest 模式保留 PATH（需 PATH 注入桩）。回归用例临时关闭 selftest 模式验证生产行为 |
| 5 sudoers 扫描三处缺陷 | 成立，且更差：`Defaults !use_pty` 被 `strstr` 当成"已设置"（假 PASS） | 重写：只认全局 Defaults、`!` 否定、后者覆盖前者、作用域 Defaults（`:`/`@`/`!`/`>`）不计入并 WARN；只读主文件实际 include 到的文件（`@includedir`/`#includedir`/`@include`/`#include`，includedir 内按名排序、跳过含 `.` 或以 `~` 结尾的文件）；无 include 指令时 sudoers.d 不生效并 WARN；已生效时 fix 不重复追加 |
| 12 rename 后无目录 fsync | 成立 | `atomic_write` rename 后 fsync 父目录（EINVAL/ENOTSUP 忽略，其他错误按失败） |
| 13 atomic_write 不保 xattr/属主 | 成立 | rename 前复制 xattr（含 POSIX ACL）、fchown，最后 fchmod，保证最终 mode 精确等于原 mode（含 setgid）。原实现是 rename 后再 chown，会清 setuid/setgid 且失败时已替换 |
| 13 回滚失败后删光备份 | 本树已修（上一轮 M7） | — |
| 6 并发互斥 | 本树已修（上一轮 H4） | — |
| 4 Windows ACL 过严 | 不适用：本树只校验配置文件自身 DACL，没有向上走目录链；`GetEffectiveRightsFromAcl` 已按有效权限算 | 反向缺口：不校验父目录是否被宽组可写——未做 |
| 16 JSON 换行转义 | 不适用：`json_escape` 已转义 `\n` `\r` `\t` 与控制字符 | — |
| 17 chrony 矛盾 | 不适用：本树没有"服务套件"清单检查 | 做 §4.1 #18 时需避免此矛盾 |
| 1/2/7/8/9/10/11/14/15/18/19 | 对应 Python/PowerShell/FreeBSD 脚本与发布流程，本树无对应代码 | 未处理 |

## 自查与修复（本轮写 v2 新项时发现的真问题）

- **lightdm 配置优先级写反**：官方顺序是 conf.d 目录先、`/etc/lightdm/lightdm.conf` 最后且优先级最高。原先只写 drop-in，主文件已有 `greeter-hide-users=false` 时修复无效，扫描顺序也错。现按真实顺序读取；主文件自己写了违规值时原地改主文件，否则才写 drop-in。drop-in 与 dconf 目录均按名字排序。
- **假 PASS**：`bluetooth_service` 在无 systemd 时、`legacy_components` 在无 dpkg-query 时都会报 PASS；现改为 UNSUPPORTED。
- **FS_WRITE 缺父目录**：目标目录不存在（lightdm.conf.d、dconf gdm.d）时失败；现就地创建。
- **ssh_host_key_perms 假失败**：无 /etc/ssh（未装 sshd）时 scan 报 UNSUPPORTED、fix 却返回失败(1)，导致 `fix --all` 退出码非零；改为"不适用"(2)。
- `dpkg-query` 格式参数写法规范化（`--showformat=`）。

## 验证

selftest 0 FAIL；ASan+UBSan 构建的 selftest 与一次真实 `fix --dry-run --all --yes` 均无错误。
容器内真实 `scan --json` 输出 170 条合法 JSON，`fix --dry-run --all` 汇总：成功 42、跳过 19、失败 0。

## 再次自查（二进制级）

- **真实 fix→undo 往返**：在容器里对 `login_banners/passwd_policy/sysctl` 真实执行 `fix --yes`，再 `undo <备份目录>`，
  相关文件 sha256 与修复前逐字节一致，修复时新建的文件（/etc/motd、/etc/security/pwquality.conf、
  /etc/sysctl.d/99-ccs-audit.conf）被删除。
- **非 root**：`scan` 可运行并输出合法 JSON；`fix` 明确拒绝并提示 `--dry-run`。
- **CLI 边界**：发现并修复——`--only`/`--skip` 里拼错的检查项 id 此前静默空跑并以 0 退出（无人值守时等于假"全部通过"），
  现报错退出 1。新增 `tests/cli-smoke.sh`（退出码、`--json` 纯净性、输出目录符号链接劫持），并接入 CI。
- **CI 计数断言过期**：linux 92 → 99（本轮新增 7 项后断言会红），已更新。
- **解析器 fuzz**（ASan+UBSan，750 个变异样本：配置文件 250、custom 文件 250、diff-scan JSON 250）：无崩溃、无未定义行为、无超时。
- **严格编译告警**（-Wshadow -Wformat=2 -Wnull-dereference 等）：`atomic_write` 路径过长时临时文件模板可能被截断，
  现显式检查并失败（原先依赖 mkstemp 因缺 XXXXXX 报错的巧合）。
