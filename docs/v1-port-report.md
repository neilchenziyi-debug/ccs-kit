# v1 移植报告：bash 版全部功能 → vendor/linux（2026-11-19）

用户指令（2026-11-19）：「结合bash版本，v1先完整移植bash所有功能到vendor/linux」。
注意口径：**v1 是产品/设计版本**（= 与 bash 版功能对齐），不是里程碑 M1。
语义来源为只读 `~/workspace/user/files/mint-audit.sh`（仅阅读，从未运行/source）。

## 结论与计数账

- bash 注册表 59 个命名检查项：原已迁移 16 项；本轮处理待迁移 43 项 =
  **39 项按 bash id 独立移植 + 4 项判定由 v2 项覆盖（差集已补齐）**。59 项语义全部有着落。
- Linux 检查项总数：**53 → 92**。构成：53（16 迁移 + 37 v2 新增）+ 39 新移植 = 92；
  4 个覆盖项（empty_passwd / world_writable / apparmor / desktop）不新增 id。
- 新代码：`src/vendor/linux/checks_v1.c`（39 项 scan+fix + 自有辅助层）、
  `tests/selftest_linux3.c`（341 条断言）；`src/core/registry.c` 增加 bash 注册序合并表
  （list-checks / scan 输出顺序与 bash 注册表一致，v2 项按原序附后）；
  `src/config.c` 增加 DEFAULT_CONFIG3/4（v1 键，见 `docs/config-key-mapping.md` 新增节）；
  `src/vendor/linux/checks.c` 三处差集补齐（见下）。

## 39 项移植清单（实现于 checks_v1.c，注册序按 bash 表）

accounts：admins、group_members、uid0、hidden_users、root_lock
system：kernel_modules、umask、mounts、grub、pkg_tamper（scan-only）、system_hardening、log_health、orphan_files
files：media_files、answer_files、suspicious_files、symlinks
services/apps：client_hygiene、web_root、listening_ports（scan-only）、prohibited_software、
chrome_policies、firefox_policies、user_apps（scan-only）、default_browser、runtimes（scan-only）、autostart
persistence：persistence_shell
updates：updates、apt_sources
network：firewall、hosts、resolv
ssh/security：sshd、security_tools、auditd_rules、fail2ban、ssh_brute（scan-only）
desktop：screen_lock

scan-only 的 5 项与 bash 一致（注册表风险为 "-"、无 fix），fix 返回跳过（2）。
其余 34 项均实现 scan + fix；破坏性动作沿用 `[core] destructive` 闸门、
隔离动作再叠加 `[core] quarantine_enabled` 闸门。bash 落盘文件名全部保留
（mint-audit-blacklist.conf、zz-mint-audit-timeout.sh、50-mint-audit.rules、
sshd 00-mint-audit.conf、fail2ban mint-audit.local、dconf 00-mint-audit-screenlock、
chrome managed mint-audit.json），文件内注释头用 ccs-audit 品牌。

## 与 v2 项的重叠判定（逐组读两边代码后判定）

| bash 项 | v2 项 | 判定 | 差集处理 |
|---|---|---|---|
| empty_passwd | empty_password_fields | 覆盖 + 补差集 | 空字段/锁定判定原已等价；bash 的弱哈希 WARN（$1$ MD5、短哈希）补入该项 scan，受 `[linux.accounts] warn_weak_hashes`（默认 true）控制 |
| world_writable | world_writable_files + world_writable_dirs_sticky | 完全覆盖 | bash 单项的文件（o-w）/目录（sticky）两路在 v2 拆为两项，判定与修复一一对应，无差集，不新增 id |
| apparmor | apparmor_status | 覆盖 + 补差集 | 状态/启用判定等价；bash 的 grub 启动参数检查（apparmor=0 / security=）WARN 补入该项 scan；参数实际清理走 grub 项 fix（bash 亦在 apparmor fix 中改 grub，此处职责拆分，已注明） |
| desktop | desktop_autologin + ctrl_alt_del_disabled | 覆盖 + 补差集 | Ctrl+Alt+Del 由 ctrl_alt_del_disabled 等价覆盖；desktop_autologin 原仅覆盖 GDM custom.conf，本轮扩展 scan+fix 至 lightdm.conf、lightdm.conf.d/*.conf、来宾登录键（allow-guest 等）、sddm.conf.d/*.conf、GDM daemon.conf，与 bash 覆盖面一致 |
| umask | default_umask | **不覆盖，独立移植** | v2 项只判 login.defs 的 UMASK 值；bash umask 还含 shell 启动文件的过宽 umask、PATH 含 `.`/相对段、TMOUT 部署——语义面不同，按 bash id 独立实现，两项共存 |
| mounts | mount_options | **不覆盖，独立移植** | v2 项是通用 fstab 选项基线；bash mounts 针对 /tmp、/var/tmp、/dev/shm 硬点（含缺失时新增 /dev/shm 条目）与目录权限——按 bash id 独立实现，两项共存，个别 fstab 发现可能重复报告（与 bash+v2 并存口径一致，接受） |

## 检查项之外的 bash 顶层功能审计

| bash 功能 | C 版状态 |
|---|---|
| 报告（文本报告 + 汇总） | 已有：scan 输出 report-*.txt；`--json` 输出结构化结果（tool/version/schema/time/host/platform/summary/results） |
| 隔离区 quarantine + undo | 已有：txn QUARANTINE 动词 + `undo` 子命令（快照/隔离物均可还原） |
| 自定义检查 cust_*（动态注册） | **已补齐（2026-11-19 收尾）**：bash 四类型全部有对应——file_contains（判定改 POSIX ERE，与 bash grep -Eq 对齐，此前为子串匹配）、file_not_contains（新，fix=FS_COMMENT 注释命中行）、file_perm（新，按 bash perm_le 八进制逐段 ≤ 比较；与 file_mode_max 的位掩码语义差异见 docs/custom-checks.md）、cmd_empty（新，scan-only，fix 返回跳过）。C 版自有三类（file_absent、file_mode_max、service_disabled、sysctl_equals）保留。格式仍为 C 版四字段格式（非 bash 六字段），类型/动作对定死 |
| users 的影子指纹对比（$OUT_DIR/.shadowfp，跨次运行比对变化） | **已移植（2026-11-19 收尾）**：口径按用户认可落地——指纹只落报告输出目录（CCS_AUDIT_OUT_DIR 环境钩子 > [core] output_dir > ./ccs-audit-out；main 在 scan/fix/auto 扫描前预建目录），scan 不写系统目录。实现与 bash 逐项对齐：shadow 第 3 字段（lastchg）≥1000 的条目取 "name:哈希前16字符" 排序拼接、md5 取前 16 位、info 明细同文案（映射 F_PASS 明细）。**更正本表旧述**：旧述"uid≥1000 账户"系转述错误，bash 原码过滤字段是 shadow 的 lastchg 而非 passwd 的 UID。MD5 为 util.c 新增 RFC 1321 公有领域风格实现，已知答案向量 + 与系统 md5sum 对照验证。已知微差：排序用字节序（bash sort 受 locale 影响）；lastchg 非数字串的 awk strnum 边角按数值 0 处理 |
| 交互式选择菜单 / 配置 tips 提示 | 无对应：C 版以 --only/--skip/init-config/auto 子命令覆盖同等用途，判定为形态差异而非功能缺口 |
| findings 的 INFO 级别 | C 版 findings 无 INFO 级：bash 的 info 行映射为 F_PASS/F_WARN 明细行，信息不丢失、级别口径不同 |

## 已知实现差异（判定等价或有意偏离，逐条登记）

1. `listener_suspicious_procs` 的 bash 默认值把片段包成 `^(frag frag …)$`，对裸进程名永不命中（bash 潜在 bug）；C 版按意图实现为交替匹配。
2. chrome_policies 的 Preferences 判定：bash 用 python3 解析 JSON，C 版无 JSON 解析器，用结构键/子串匹配判定；fix 仍按 bash 机制排队 python3 -c 步骤（脚本为全静态字符串）改写 Preferences。
3. sshd 在 CCS_AUDIT_ROOT 沙箱/离线时跳过 `sshd -T`，走静态解析（真实环境默认仍优先 -T，受 `sshd_use_t` 控制）。
4. answer_files 的 fix：bash 是手工备份 + 原地循环改写；C 版在内存算出新内容后 FS_WRITE（由 txn 快照兜底回滚），结果等价。
5. chrome Preferences 的 fix 无 bash 的手工预备份：txn 无法快照 RUN 步骤对文件的改动，此为已知回滚盲区（managed 策略文件的 FS_WRITE 部分可回滚）。
6. firewall 的 fix 不联动调用 firewall_rules 的清理（bash 在 fix_firewall 内顺带处理）；两项在 C 版各自独立运行，auto 模式下都会执行，最终状态等价。
7. mounts 的 fix 重写 fstab 变更行时空白被规范化（bash 用 sed 原地改），语义等价、字节不完全一致。
8. log_health 的两路 >100M 大文件检查（/var/log、/var/tmp、/home 与 /var、/home、/root、/tmp）在 C 版合并为后者（根集合为超集），判定等价。
9. sshd 主配置路径的 FS_SET 参数匹配首 token 大小写敏感（bash 构造了大小写不敏感锚点）；drop-in 路径（默认）不受影响。
10. 隔离闸门默认值：bash allow_quarantine 默认 0，C 版 `[core] quarantine_enabled` 模板默认 true（沿用既有 C 版口径，未改）；依赖隔离的 fix 在两版默认配置下行为不同，配置时注意。
11. 移植中发现并修复的自有 bug：checks_v1.c 的 passwd/group 解析原用 strtok_r 会吞空字段导致空 gecos 行整行跳过，已改保留空字段的切分；txn 的 FS_WRITE 不建父目录，写新文件的 fix 统一按 checks.c 先例先排队 `mkdir -p` 步骤（screen_lock 的 /etc/dconf/profile 等即为此问题）。

## 验证（全部实跑，2026-11-19）

- `make clean && make`（gcc + cosmocc APE）：**零警告**，ccs-audit 与 ccs-audit.com 均构建成功。
- `make bsd-native`：构建成功，BSD list-checks = 10 项（无回归；仍为本机 Linux 上构建运行，非 FreeBSD 真机验证）。
- selftest（gcc 原生）：**901/901 PASS，FAIL 0**＝ 主 290/290 + linux2 232/232 + **linux3 341/341（本轮新增）** + win 38/38。移植前基线 560 → +341。
- selftest（APE .com）：FAIL 0（linux3 341/341；SKIP 2 为既有 APE 跳过项，与基线一致）。
- `list-checks --platform linux`：**92 项**，首项起顺序为 bash 注册序（users, admins, group_members, uid0, hidden_users, empty_password_fields, …）。
- `scan --json` 冒烟（沙箱 sshd/hosts/screen_lock）：JSON 正常解析，schema 键齐全，三项状态正确（FAIL/PASS/WARN）。
- dry-run fix 冒烟（CLI，沙箱）：sshd（横幅 FS_WRITE + mkdir + 00-mint-audit.conf 610 B）、kernel_modules（mkdir + 黑名单 562 B）、fail2ban（PKG_INSTALL + jail.d/mint-audit.local 194 B + validate + enable/restart）均正确排队。
- selftest_linux3 覆盖形态：每项至少 scan 判定 + fix dry-run 断言；可沙箱化的项做完整 scan→真实 fix+commit→复扫三段（如 admins、mounts、grub、sshd、screen_lock 等）；依赖宿主机状态（lsmod/dpkg/ss/lastb）的项用明细子串断言而非整体状态，代码注释已逐处写明降级原因。

## 未尽事项（如实清单）

1. ~~**users 影子指纹对比未移植**~~ **已完成（2026-11-19 收尾批次）**：实现见顶层审计表同名行；selftest 新增三场景断言（首次落盘不报、再扫不报、改哈希报 info 且指纹更新）+ 输出目录不存在静默跳过断言。
2. ~~**custom 检查 file_not_contains / cmd_empty 两类型未补**~~ **已完成（2026-11-19 收尾批次）**：file_not_contains、cmd_empty、file_perm 三类型补齐（file_perm 差集确认存在：bash 为八进制逐段 ≤ 比较且文件不存在只记 info，C 的 file_mode_max 是位掩码 + 不存在判 FAIL，两者语义不同，故独立成型而非复用）；file_contains 判定同步由子串改为 ERE 对齐 bash。selftest 新增 27 条断言（三段/两向/逐段语义区分用例）。收尾批次验证：`make clean && make` 零警告；selftest 原生 **938 PASS / 0 FAIL**（主 327 + linux2 232 + linux3 341 + win 38；收尾前基线 901，+37）；APE 936 PASS / 0 FAIL（SKIP 2 既有）；`make bsd-native` 构建成功；list-checks 三平台计数不变（linux 92 / windows 20 / bsd 10，本批次不新增检查项）。
3. 本轮全部验证均在本机沙箱/VM 内完成；**真实 Debian/Mint 机器上的 scan/fix 实机验证、与 bash 版同机报告逐项比对**未做——与既有待办一致，等 CyberPatriot 练习环境可用时一并执行。
4. `.github/workflows/ci.yml` 仍未在 GitHub 实际运行过（既有状态，本轮未变）。
