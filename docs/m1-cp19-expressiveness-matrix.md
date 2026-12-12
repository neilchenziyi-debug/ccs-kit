# CP19 22 项逐项可表达性矩阵（M1 定稿）

> 状态：**定稿**，2026-12-01 23:13 UTC（M1 收尾核实后由草稿转为定稿；内容与草稿一致，
> 仅更新验证基线数字并补记两条核实结论）。
> 依据：设计文档 §7.3 黄金锚点映射表（设计映射，不是实测成绩）与
> M1 冻结的 schema 机制（`v3-design.md` §7.4、§7.5；`V3_PLAN.md`）。
> 判定口径分三档：
> - **可表达**：schema 机制已有（`checks.<id>.expected_values.<key>` /
>   scenario 输入 / fix_tier），只差在模板里填期望值（M2–M5 的工作）；
> - **部分**：机制有，但检查深度/精确语义需 M2 核查后才算表达完整；
> - **缺口**：M1 尚无对应 check/子命令，需 M2–M5 新代码。
>
> 模板现状（M1 骨架声明，见 `configs/profiles/cp-debian.conf` 与
> `configs/profiles/general-linux.conf`）：模板只定 `inherits` /
> `fix_tier` / `scenario_prompts`，**不写 `expected_values`**，完整期望值
> 留给 M2–M5。因此本矩阵说的是“能不能表达”，不是“模板里已经填了”。

## M1 验证基线（定稿时核实）

- `make gcc`：2026-12-01 23:11 UTC 重建（定稿前最后一次全量重建），
  -Wall -Wextra -Wpedantic **零警告**。
- `make selftest`（`umask 022`，2026-12-01 23:11 UTC 实测）：
  **1919 PASS / 0 FAIL，SKIP 0**。分组：主 459/459、linux2 232/232、
  linux3 460/460、win 38/38、compat 179/179、m1_scenario 59/59、
  m1_templates 227/227、m1_profile 114/114、m1_detect 115/115、
  m1_report 68/68、m1_fixtier 101/101、m1_cli 84/84。
  （协调员口径：v2 基线 1151 = 主+linux2+linux3；M1 七组 768；合计 1919。
  批准时（2026-12-01 18:09 EST）的 1829 为 generic-detect 修复前的数字；
  修复补测 6 CHECKs 后为 1919，见 `docs/v3-m1-report.md`。）
- generic-detect 缺陷已修复并自检覆盖：出厂 `generic.conf` 无 detect 行
  （空 AND 恒真），参选会在任何链长 1 的匹配上制造平局；现 generic 不参与
  detect 竞选，仅作零匹配/歧义回落。本机（Ubuntu 24.04，trixie/sid）
  `./ccs-audit show-config` 实测 `selected_profile: general-linux`、
  `selection_ambiguous: no`。
- `list-checks --platform linux` 共 **102 行**；下表引用的全部 v2 check id
  均在册：`users`、`group_members`、`passwd_policy`、`pwquality_config`、
  `pam_lockout`、`pam_unix_hardening`、`sysctl`、`firewall`、`permissions`、
  `services_deny`、`unattended_upgrades`、`apt_sources`、`updates`、
  `media_files`、`prohibited_software`、`persistence_cron`、`sshd`、
  `scenario_baseline`、`answer_files`、`services_strict`、`listening_ports`。
  另核实：Q6 的 `required_group_members` 真实存在，为 `[linux.accounts]`
  配置键（`user:group` 列表），由 `group_members` 检查消费；
  Q11/Q12 的带点期望键（如 `net.ipv4.tcp_syncookies`）经 `profile.c`
  解析验证：`evkey` 取 `.expected_values.` 之后整段，点号可保留。
- 零参数扫描冒烟：`ccs-audit-out/report-20261201-223643-16553.txt`
  （2026-12-01 22:36 UTC），`scenario_baseline` 对未声明的
  `authorized_users` / `admins` / `required_services` /
  `required_software` / `prohibited_items` / `remote_access` 逐项出 WARN
  提示，说明 scenario 输入键已接入。
- `checks.<id>.expected_values.<key>` 机制已实现并可展示
  （`src/core/profile.c` 解析/继承覆写/`--show-config` 式输出）；
  `disabled` / `dismissed` / `overridden` / `excluded` 有报告模型
  （`src/core/profile.c`、`src/report.c`），不静默消失。
- `list-checks --platform linux` 共 102 行，含下表引用的全部 v2 check id。

## 矩阵

| CP19 # | 评分项 | v2 映射 / M1 判定 | 表达方式（M1 时点） |
|---|---|---|---|
| Q1 | base64 + ROT13 解码桌面文件（6） | **缺口** | 无 `forensics decode` 子命令；属 M2 Linux forensics / M4 Guesser 工作 |
| Q2 | `locate *.mp3` 找路径（6） | **缺口** | 无 `forensics find-media`/`search` 子命令；属 M2/M4。`media_files` 只能查媒体文件存在，不能表达“找路径候选” |
| 3 | 删除未授权用户 athorne/pbaelish（4） | **可表达** | `users` + scenario `authorized_users`；删除动作走 fix 文件级快照 |
| 4 | jlannister 移出 sudo 组（2） | **可表达** | `group_members` + scenario 组成员基线 |
| 5 | 弱密码 rbaratheon 改密（2） | **部分** | `passwd_policy` 可判长度/状态；但“生成每用户唯一强口令并本地安全记录 vs 保留人工改密”是 M2 要定的策略，schema 尚未冻结该语义 |
| 6 | bselmy 加入 queensguard 组（4） | **可表达** | `required_group_members` 语义 + scenario 正向成员关系（`users`/`group_members` 检查面） |
| 7 | `PASS_MIN_DAYS` 0→7（3） | **部分** | `passwd_policy` 存在；login.defs 覆盖深度与“精确为 7、不被注释/重复行欺骗”需 M2 核查 |
| 8 | `libpam-pwquality` `minlen=12`（3） | **可表达** | `pwquality_config` + `checks.pwquality_config.expected_values.minlen = 12`；安装与 PAM 行精确参数由 M2 核查 |
| 9 | faillock 三件套（3） | **可表达** | `pam_lockout` + 期望值；三配置文件形态与 `pam-auth-update` 结果核查属 M2 |
| 10 | common-auth 去 `nullok`（3） | **部分** | `pam_unix_hardening` 存在；`nullok` 精确删除语义需 M2 PAM 面核查 |
| 11 | `net.ipv4.tcp_syncookies=1`（4） | **可表达** | `sysctl` + `checks.sysctl.expected_values.net.ipv4.tcp_syncookies = 1` |
| 12 | `net.ipv4.ip_forward=0`（4） | **可表达** | `sysctl` + 期望值 `0` |
| 13 | UFW 启用（5） | **可表达** | `firewall` + scenario `required_services`（ufw）正向基线 |
| 14 | `/etc/shadow` 权限 640（5） | **可表达** | `permissions` + `checks.permissions.expected_values`（路径→640）；备份/还原走文件级快照 |
| 15 | Apache2 禁用或移除（4） | **可表达** | `services_deny` + scenario `prohibited_items` / 禁止服务列表 |
| 16 | vsftpd 禁用或移除（4） | **可表达** | 同上（`services_deny`） |
| 17 | `20auto-upgrades` 每日检查（4） | **部分** | `unattended_upgrades` 存在；`APT::Periodic::Update-Package-Lists "1";` 的文件路径/语法/值精确覆盖需 M2 核查 |
| 18 | 标准 Debian 源 + 关键包更新（12） | **可表达** | `apt_sources` + `updates` + scenario `required_software`；离线池场景走离线装包路径（M2/M6） |
| 19 | 删除禁止 MP3（4） | **可表达** | `media_files` + scenario `prohibited_items`；默认隔离/确认删除，避免误伤取证证据（fix_tier 语义） |
| 20 | 卸载 AisleRiot/Wireshark（8） | **可表达** | `prohibited_software` + scenario 白名单联动；purge 修复面属 M2 |
| 21 | netcat 后门 cron + kill + rm（5） | **部分（fix 面缺口）** | 检测可表达：`persistence_cron` ✓；修复缺口：CP config 模板下的后门进程终止 + 二进制隔离/删除场景化例外，需 M2 设计 |
| 22 | SSH `PermitRootLogin no`（5） | **可表达** | `sshd` + `checks.sshd.expected_values.PermitRootLogin = no`（精确为 `no`，不接受 `prohibit-password`） |
| P1 | Penalty：Chromium 被删除 | **可表达（待验证）** | scenario `required_software` 正向保护机制已接入（未声明即 WARN）；fix 计划阶段阻止 purge/autoremove 误伤的逻辑需 M2 实测验证 |

## 结论（定稿）

- 22 项中：**可表达 15 项**（3、4、6、8、9、11、12、13、14、15、16、18、19、20、22），
  **部分 5 项**（5、7、10、17、21），**缺口 2 项**（Q1、Q2）。
  即：除取证解码/速查两项外，其余 20 项都能用 M1 schema 表达（填期望值即可），
  其中 5 项的精确语义要等 M2 核查，1 项（Q21，计在 5 项部分之中）的 fix 面要等 M2 设计。
- 本矩阵**不是**满分承诺：设计文档 §7.3 原话——没有经过真实镜像实测前，
  不得声称 `cp-debian` 已能满分。M7 仍需用户提供 CP19 TR2 Debian 12 训练镜像。
- 本矩阵说的是“能不能表达”，不是“模板里已经填好”：出厂模板仍是骨架
  （`cp-debian.conf` 只有 inherits/fix_tier/scenario_prompts，无 expected_values），
  完整期望值填表是 M2–M5 的工作。
- M1 收尾已完成：本矩阵定稿、里程碑报告 `docs/v3-m1-report.md` 已写。
  `V3_PLAN.md` 的状态更新不在工作树内（计划文件只读，须由主控更新）。
