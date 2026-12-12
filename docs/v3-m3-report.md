# v3-M3 里程碑报告（2026-12-02）

基线：M2 收尾状态（`docs/v3-m2-report.md`；`make gcc` 零警告，selftest
2803 PASS / 0 FAIL，umask 022）。M3 只做 Debian 差异 + fix_tier 作用域议定
与默认表对齐；不做 M3S 及以后的 Windows Server profile、Windows 宽度批、
bake-in、真实镜像实测。设计文档依据：§3.5、§7.3、§7.5、§3.14、§5.5、
§6 的 M3 行。北星不变：写完 config → pack → 发送到靶机 → 运行 → 一键
满分（取证题不算）；满分是目标不是承诺，唯一可信证明是真实公开练习镜像
实测 + answer key/writeup 对照 + penalty 0（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| Debian 差异 6 项（M3-A） | `src/vendor/linux/checks_debian.c`（新建，约 1250 行，`linux_debian_checks[]`）：debian_release_identity（Miscellaneous，base，audit-only，只读）、debian_security_sources（Updates，mid，cp-core）、gdm3_security（Login Policy，base，cp-core）、debian_desktop_session_policy（Login Policy，base，cp-core）、debian_apparmor_enforce（Access control，mid，audit-only，只读）、debian_network_stack（Miscellaneous，base，audit-only，只读）。无 deep 项；非 Debian 画像返回 F_UNSUPPORTED |
| 逐 profile fix_tier_override（M3-C） | `src/core/profile.{c,h}`：`[profiles.<name>]` 内接受 `checks.<id>.fix_tier_override`（须为整段后缀）；建候选时校验 id 在册、值为 base\|cp-core\|cp-aggressive\|full\|audit-only；继承同 check 子覆写父、不同 check 累加；生效时写入 `[checks.<id>] fix_tier_override`；显式 config/CLI 的顶层 override 仍可覆盖 profile 内值；`--show-config` 新增 `fix_tier_overrides:` 块并标注 `(source: <profile 名>)`。未动 `fix_tier.c`/`config.c`/`registry.c` |
| 模板迁移（M3-C） | cp-debian/cp-mint 顶层 `[checks.persistence_cron] fix_tier_override = audit-only` 已移入各自 `[profiles.*]` 段内（核实：顶层行已不存在，只有 profile 段内行） |
| 默认表对齐（M3-C） | `configs/fix_tier_defaults.conf`：`apparmor`→`apparmor_status`、`aide`→`aide_integrity`（档位归属不变，均为 `full`）；仅剩 3 个 Windows 前向 id（`lsass_ppl`、`vbs_credguard`、`asr_rules`）留待 M3S–M5，`fix_tier_evaluate` 对其只警告跳过 |
| 注册表与接线（M3-A） | `src/core/registry.c`：合并顺序 linux_checks → linux_v1_checks → linux_v2s_checks → linux_m2_checks → linux_mint_checks → linux_debian_checks；`g_linux_merged[160]` 已容纳 118 项，无需改容量；`registry_builtin_id_exists` / `registry_check_unique_ids` 覆盖新表；FIX_ORDER 按 M2 裁决表风格落位。`src/core/check_difficulty.c`：debian_security_sources、debian_apparmor_enforce 登记 MID，其余 BASE。`src/core/cp_categories.c`：6 项登记 CP 公开类别 |
| 模板期望值（M3-A） | `configs/profiles/debian12.conf`：启用集追加 6 个 Debian id（112 项 = 106 共享 + 6 Debian）。`configs/profiles/cp-debian.conf`：只加 1 个 EV：`checks.debian_security_sources.expected_values.security_suite = bookworm-security`；M2 的 13 个 CP19 精确期望值一行未动 |
| CP19 TR2 Debian 12 fixture 化（M3-B） | `tests/selftest_m3_debian.c`（新建，1260 行，319 CHECKs）：每用例 `reset_env()` 重建 fake-root，可写 Debian 12/13/11/未来版 15/Ubuntu 22.04/Mint 21.2/空根七种 OS 身份；CP19 端到端根 `write_cp19_debian12_root()`（账户基线 + login.defs + pwquality + sshd + faillock + 20auto-upgrades + 安全源 + GDM3 合规 + GNOME + AppArmor 3 enforce + NM/ifupdown/resolv/nft） |
| 自检接线（M3-B） | `Makefile`（M1_TEST_SRC 增 `tests/selftest_m3_debian.c`）、`tests/selftest.c`（`run_m2_depth` 之后接线 `run_m3_debian_selftests()`） |
| 协调员补修（M3） | `debian_network_stack`：networkd 单元为唯一后端痕迹时，WARN 文案由“均无痕迹”改为带上单元-only 事实（见裁决表）；同步更新 M3-B 测试中锁定旧行为的断言 |
| 抖动调查（M3-F） | 结论：无代码抖动，历史 2 次 FAIL 是模板/断言联动改动窗口期的确定性失配（见验证节）；工作树零改动，仅协调员顺手修正一处注释（见下） |

## 6 项语义与 fix 姿态（M3-A）

| id | 类别 / 难度 / 组 | 语义 | fix 姿态 |
|---|---|---|---|
| `debian_release_identity` | Miscellaneous / BASE / system | os-release `id==debian`（或 `debian_version` + `id_like` 含 debian）判定；识别 12/13 与 EOL（11 及更早 WARN，12/13 在支持期内，14 未发布按未知处理）；非预期版本只 WARN，不套用 Debian 12 源规则 | 只读，fix 返回 2 |
| `debian_security_sources` | Updates / MID / updates | 校验 `<代号>-security` 安全源（security.debian.org 或等效镜像）与主源代号；兼容 deb822 `.sources` 与 legacy；有效套件限 `<代号>`/`-security`/`-updates`/`-backports`/`-proposed-updates`；cdrom、错代号、Ubuntu/Mint 源判 FAIL；被注释禁用的官方安全源只 WARN；用户自定义镜像只 INFO 记录，绝不动 | 只修明确错误：FS_COMMENT 注释 cdrom/错代号/错误发行版源行；缺失源不自动补 |
| `gdm3_security` | Login Policy / BASE / desktop | 补 desktop_autologin 与 login_screen_hardening 未覆盖面：TimedLogin 定时自动登录、WaylandEnable=false、DefaultSession `*-xorg`、DisallowTCP=false；未装 GDM3 时 F_UNSUPPORTED | 只修独占键（TimedLoginEnable→false、DisallowTCP→true，整文件 ini_set + FS_WRITE）；Wayland/DefaultSession 只报告不修 |
| `debian_desktop_session_policy` | Login Policy / BASE / desktop | 适用性判断：Xfce 系统级 xfce4-screensaver（lock-enabled/空闲分钟/lock-delay 秒）与 thunar-volman 自动挂载、KDE kscreenlockerrc（Autolock/Timeout/LockOnResume）；GNOME/MATE/Cinnamon/LightDM 只作适用性说明（分别由 screen_lock / desktop_autologin 覆盖，不重复 FAIL）；无桌面 F_UNSUPPORTED | 保守修复：只改明确违规的显式值（Xfce XML、KDE INI 整文件变换 + FS_WRITE），缺省/用户级配置不碰；无可修返回 2 |
| `debian_apparmor_enforce` | Access control / MID / security | 解析 `/sys/kernel/security/apparmor/profiles`（走 RP，不调 aa-status CLI）；enforce/complain 比例（缺省期望 ≥80%，EV `min_enforce_ratio_pct` 可覆写）；关键服务（sshd/apache2/cupsd/dhclient/named/smbd/nmbd/dovecot/chronyd/dnsmasq）二进制存在但 profile 缺失/complain 时 WARN；profile 名归一化（去前导 `/`、`/` 转 `.`） | 只读审计，fix 恒返回 2（仿 linux_update_reboot） |
| `debian_network_stack` | Miscellaneous / BASE / network | 识别 NetworkManager/ifupdown/systemd-networkd（多后端并存只作事实说明）；netplan 配置出现时 WARN（勿套 Ubuntu netplan 规则）；resolv.conf（127.0.0.53 存根与否）与防火墙后端（nft/iptables/ufw/firewalld）只提供事实 | 只读，fix 返回 2 |

FIX_ORDER 落位（M2 裁决表风格）：`debian_security_sources` 在 updates 组
`mint_sources_policy` 之后；`debian_release_identity` 在系统组
`mint_release_identity` 之后；`debian_apparmor_enforce` 在 `apparmor_status`
之后；`debian_network_stack` 在网络组 `resolv` 之后；`gdm3_security`、
`debian_desktop_session_policy` 在桌面组 `lightdm_slick_security` 之后。

## CP19 TR2 Debian 12 fixture 断言（M3-B，319 CHECKs）

| 检查 | 正 | 反 | 不适用/边界 |
|---|---|---|---|
| debian_release_identity | 12.7 PASS、13 设 EV=13 后纯 PASS | 11 EOL WARN + 非预期版本 WARN（不 FAIL） | Ubuntu/Mint/空根 F_UNSUPPORTED；未来版 15“支持状态无法判定”PASS 不误判；无 debian_version 文件仍按 VERSION_ID 识别；代号与主号不一致 WARN |
| debian_security_sources | legacy 主源+安全源 PASS；deb822 两 stanza PASS；安全源走自定义镜像 PASS | 缺安全源/缺主源 FAIL（fix 返回 2，不自动补源）；cdrom+Ubuntu 源+错代号 bullseye 三 FAIL；deb822 坏 stanza 三 FAIL；cdrom .sources FAIL | dry-run 只排队 FS_COMMENT（日志含 extra.list、不含镜像 URI）；真提交恰好注释错误行、镜像行与好行原样保留，复扫 PASS；无源文件 WARN；官方安全源被注释禁用 WARN 且不自动恢复 |
| gdm3_security | 合规 PASS | TimedLogin=alice FAIL + DisallowTCP FAIL；Wayland/DefaultSession 只 WARN | 未装 F_UNSUPPORTED；fix 只改独占键（TimedLoginEnable/DisallowTCP），Wayland/DefaultSession 原样保留；daemon.conf 单独违规只改该文件；只配 TimedLogin 用户未启用 PASS；AutomaticLoginEnable 不重复 FAIL；非 Debian 不参评 |
| debian_desktop_session_policy | Xfce/KDE 合规 PASS | Xfce 锁关/空闲 30/延迟 120 三 FAIL + 自动挂载 WARN；KDE Autolock 关/超时 30 FAIL + 恢复不锁定 WARN；fix 只改显式违规值，thunar-volman/LockOnResume 不动 | 无桌面 F_UNSUPPORTED；Xfce 无系统级配置 PASS 不误报；EV max_idle_minutes=5 覆写生效；GNOME/MATE/Cinnamon/LightDM 只作适用性说明、不重复 FAIL |
| debian_apparmor_enforce | 全 enforce PASS；比例恰好 80% PASS | 60% FAIL；0 enforce FAIL | 关键服务缺失/complain WARN；空 profiles WARN；无 profiles + 无 apparmor.d F_UNSUPPORTED；有 apparmor.d 但 profiles 不可读 F_UNSUPPORTED；EV min_enforce_ratio_pct=90 时 80% FAIL；fix 恒返回 2 且 0 动作 |
| debian_network_stack | NM+ifupdown+networkd 三后端并存 PASS（只作事实、不 FAIL） | netplan 配置出现 WARN | netplan 仅工具无配置 PASS；networkd 仅单元 PASS（另一后端在场时文案进入后端列表；单元为唯一痕迹时 WARN 文案亦带上单元-only 事实，见裁决表）；无后端/无 resolv/无防火墙后端三 WARN 不 FAIL；fix 恒返回 2 |
| 横切 | — | — | 6 项 × Ubuntu/Mint/空根 = 18 组全部 F_UNSUPPORTED 且 fix 返回 2 |
| CP19 e2e | 模板加载成功（cp-debian，显式，chain_len=3，启用集 112 项，6 项全在册）；6 项在夹具上全部参评且 PASS；13 个 CP19 精确期望值全在（逐值断言，含 faillock 三行原文）；抽查扫描 svc_config/passwd_policy/pwquality/pam_lockout/permissions（shadow 640）均 PASS；4 项 Mint 检查在 Debian 根上 F_UNSUPPORTED；换 Ubuntu 源 → debian_security_sources FAIL 且不误判为通过，恢复后 PASS | | |

## 协调员裁决（M3 期间）

| 裁决 | 内容 |
|---|---|
| general-linux 同样钉死 persistence_cron | M3-C 按原指令实现逐 profile 作用域（cp-debian/cp-mint 内 audit-only，其他 profile 不受影响），并写自测锁定 general-linux 下该 fix 缺省开放。协调员复核后改判：M2 时该 override 全局生效，迁移为逐 profile 作用域后，若底座缺省开放，后门 fix（pkill + 隔离二进制）会在 fallback 画像 general-linux 下默认进入修复候选，与 §5.5 保守默认相悖；故在 `general-linux` 内同样钉死（cp-debian/cp-mint 经继承得到，自身段内亦有同值行）。改动：`configs/profiles/general-linux.conf` 加 override 行与注释；`tests/selftest_m1_profile.c` 末尾断言由（enabled==1、tier==0）改为（==0、FIX_TIER_AUDIT_ONLY）并同步注释。复核：`make gcc` 零警告，`make selftest` 0 FAIL；`show-config --profile general-linux` 现为 `persistence_cron: fix_tier=audit-only fix_enabled=0 (source: general-linux)` |
| networkd 仅单元事实补报 | M3-B 发现：networkd 单元为唯一后端痕迹时，`debian_network_stack` 走 `managers==0` 的 WARN 分支，文案称“均无痕迹”，与事实不符（单元本身即是一条痕迹）。协调员补修：该分支下若 `networkd_unit` 置位，WARN 文案追加“但存在 systemd-networkd 单元（仅单元，无 .network 配置），可能未生效”；同步更新 M3-B 测试中锁定旧行为的“实现观察”断言。复核：`make gcc` 零警告，`make selftest` 0 FAIL，m3_debian 仍 319 PASS |
| M3-A 称 cp-debian.conf 顶层 override“仍按 M2 原样保留” | 协调员直接 grep 核实为误报：顶层 `[checks.persistence_cron]` 行已不存在，只有 profile 段内第 20 行；M3-C 迁移完整无损，无需改动 |
| test_custom 段错误不修 | M3-B 发现：`test_custom`（`tests/selftest.c:1787`）在 umask 0007 下段错误（夹具 0660 被信任校验拒绝加载后 `registry_find` 返回 NULL 未判空）。这是 v2 修复时已记录的前置缺陷（`docs/fix-report-2026-12-01.md`），规范要求验证一律用 umask 022；本批不碰，记入已知限制 |
| M3-F 抖动调查结论采纳 | 见验证节：无代码抖动，历史 2 次 FAIL 是模板/断言联动改动窗口期的确定性失配；协调员的断言修正本身就是修复。仅顺手修正 `test_profile_override_effective` 函数头注释第 664 行（“general-linux 不受影响”→与裁决一致的表述） |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，2026-12-02 01:41 UTC 后终验）：
  -Wall -Wextra -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，终验）：**3198 PASS / 0 FAIL，
  SKIP 0**。分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 261/261 |
| m1_profile | 152/152 |
| m1_detect | 115/115 |
| m1_report | 68/68 |
| m1_fixtier | 122/122 |
| m1_cli | 84/84 |
| m2_forensics | 75/75 |
| m2_shared | 148/148 |
| m2_mint | 148/148 |
| m2_cp19 | 188/188 |
| m2_depth | 91/91 |
| m3_debian | 319/319 |

  口径：M2 基线 2803；M3 增量 +395（m3_debian +319、m1_templates +17、
  m1_profile +38、m1_fixtier +21）。v2 基线与 M1/M2 行为未回归；
  generic 回落行为不回归。
- ASan+UBSan：M3-A 一次性构建（`-fsanitize=address,undefined
  -fno-sanitize-recover=all`，`detect_leaks=0`）自检 0 FAIL、0 sanitizer
  报错；M3-F 同口径复核 rc=0，0 sanitizer 报错，m1_profile 152/152
  （其 1 处 FAIL 是构建时刻旧树快照的 M3-B 测试，live 树随后全绿）。
- 抖动调查（M3-F）：`make selftest`（umask 022）连续 25 次，
  m1_profile 152/152 × 25 次，`test_profile_override_effective` 0 FAIL；
  进程内循环（只跑 m1_profile 组）2×200 次，400 次 0 FAIL；3 个独立
  进程探针：cp-debian / cp-mint / general-linux 均为 `enabled=0、
  tier=-2（FIX_TIER_AUDIT_ONLY）`，确定性一致。根因：历史 2 次 FAIL
  是模板/断言联动改动窗口期的确定性失配——`general-linux.conf` 在
  00:32:32 被加入 override 行，而测试断言直到 00:33:17 才同步修改；
  窗口期内任何一次运行，general-linux 两断言都确定性失败；行号吻合
  （注释 6 行换 1 行致 +5，旧 725–726 = 现 730–731，恰好 2 个相邻
  FAIL）。静态核查确认无状态泄漏：`profile_load_all` 每次开头即
  `cfg_reset()` + `profile_free_all()`，`fix_tier_evaluate` 是 cfg
  store 的纯函数，未发现未初始化内存路径。证据在 `~/workspace/m3f/`
 （repro.log、m1prof_loop.out、old_assert_probe.c、asan_build.log、
  asan_selftest.log、gcc_check.log、final_selftest.log、md5_baseline.txt）。
- 二进制冒烟（终验）：`list-checks --platform linux` 120 行，6 个
  Debian id 在册；`show-config --profile cp-debian` 正常选中 cp-debian
  （explicit yes）；`show-config --profile general-linux` 的
  `persistence_cron: fix_tier=audit-only fix_enabled=0`。

## 已知限制 / M3S 交接事项

- M2 遗留未决：§7.3 Q9 trio 写为“(authfail/authsucc/notify)”——“notify”
  含义未解；本轮用的三件套是 preauth/authfail/authsucc；如 CP19 真实键
  不同，只需改模板值，不动代码。
- `configs/fix_tier_defaults.conf` 目前未被生产加载路径读入
  （`profile_load_all` 只加载模板目录 + ambient/baked/explicit，`main.c`
  无引用）；改名已由自测锁定，但档位表实际生效依赖后续 bake-in/加载接线
  ——M6 事项。
- 设计文档 §3.14 键表只列顶层 `checks.<id>.fix_tier_override`，未写
  profile 内键形；本报告注明，设计文档修订由主控定夺。
- `cfg_add_sourced` 是纯后写获胜、无层优先级（与 profile.c 注释“store
  已按层去重”不符），当前因排序加载且无重复键而确定，属于潜在隐患，
  建议后续单独立项，不要顺手改——M6 事项。
- 全部 Debian 语义只用 fake root 桩验证，无真实 Debian 12 镜像：
  代号/EOL 日期表（bullseye LTS 止于 2026-08-31、bookworm LTS 至
  2028-06-30）、GDM3 缺省行为、xfce4-screensaver 属性单位、kscreenlockerrc
  语义、AppArmor profile 名归一化（`usr.sbin.*`）、netplan 在 Debian 下的
  实际表现，均需 M7 真实镜像复核。`debian_apparmor_enforce` 的 80% 缺省
  阈值是判断值，需按真实镜像的默认 profile 构成校准。
- `debian_release_identity` 的支持期判定基准日为 2026-12-01（实现内
  写死），过期后需更新。
- 离线扫描看不到用户级 dconf/xfconf 覆盖（与 screen_lock/cinnamon 同款
  限制）；Debian 上的 Cinnamon 锁屏只由 screen_lock 的 dconf 默认键覆盖，
  本批未单独立项。
- Kali 类衍生版（有 `/etc/debian_version` 且 `id_like` 含 debian）会被认
  作 Debian，是有意为之的宽松判定。
- `test_custom` 在 umask 0007 下段错误（前置缺陷，见裁决表）；验证一律
  用 umask 022。
- M3S 入口：Windows Server profile（windows-server 底座 + cp-winsrv
  overlay、Server 2019/2022 差异、roles/features 适用性、Server
  critical-role 正向保护）；模板状态：cp-win11/cp-winsrv 尚无
  expected_values，留给 M3S–M5；fix_tier 默认表 3 个 Windows 前向 id
  （lsass_ppl、vbs_credguard、asr_rules）待 M3S–M5 对齐。
- M7 真实练习镜像实测需要用户提供 CP19 TR2 Debian 12 训练镜像，尚未提供。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
