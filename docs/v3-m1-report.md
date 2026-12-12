# v3-M1 里程碑报告（2026-12-01）

基线：2026-12-01 已修复的 v2（`docs/fix-report-2026-12-01.md`；
`make gcc` 零警告，selftest 1151 PASS / 0 FAIL，umask 022）。
M1 只做 config-defined profile + declarative detect + schema 骨架；
不做 M2 及以后的任何新检查项、forensics 子命令族、Guesser、bake-in 打包、
Windows 新检查。北星不变：写完 config → pack → 发送到靶机 → 运行 →
一键满分（取证题不算）；满分是目标不是承诺，唯一可信证明是真实公开
练习镜像实测 + answer key/writeup 对照 + penalty 0（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| config-defined profile | `src/config.c` / `src/config.h`：`cfg_entry` 增加 `source` 字段；`cfg_load_layered`、`cfg_set_sourced`、`cfg_source_of`、`cfg_reset`、`cfg_list_sections`/`cfg_list_keys`；`enum cfg_source`（builtin-template/config/baked/explicit/CLI/override）；`cfg_load` 记源 `CFG_SRC_CONFIG`，既有行为不变 |
| config-defined profile | `src/core/profile.c` / `profile.h`：`profiles.<name>` 解析与 inherits 合并（子覆写父、禁环、禁未知父 profile、禁未知 check id、detect 索引连续校验）；`detect`/`detect.any` 求值入口；`--show-config` 输出（selected_profile、候选、逐条件命中、来源标注、秘密值脱敏 `***`）；生效值物化于 `[profile.effective]` |
| 声明式 detect 求值器 | `src/core/facts.c` / `facts.h`：通用事实集（os-release 全字段经 `ccs_audit_root()`、os.name/version、default_shell、pkg_manager、service_manager、firewall_backend）；`src/core/detect.c` / `detect.h`：仅 `on_command`/`on_file`/`fact` 三类原语；命令白名单（uname/hostname/lsb_release/cmd /c ver）、无 shell、固定 argv、超时；求值错误返回 -1，不作命中也不静默漏判；唯一匹配生效、多匹配取最长继承链、平局/零匹配回落 generic |
| config overlay 优先级链 | 链的求值与来源标注已实现（出厂模板 < ambient < baked < 显式 `--config` < CLI；来源枚举见上）；bake-in 实际嵌入留给 M6，但来源模型与 `--show-config` 已能显示 baked 层 |
| 适用性数据 | `checks.<id>.applicability[]` 声明式谓词，复用 detect 三类原语与同一求值器；无 profile mask/distro mask、无 `applies(facts)` 回调 |
| 难度元数据 | `checks.<id>.difficulty: base\|mid\|deep`，缺省 base；只做元数据与 schema，不改变既有键语义；报告按「类别 × 难度」聚合时可读 |
| fix_tier 预求值 | `src/core/fix_tier.c` / `fix_tier.h`：四档严格包含（base ⊂ cp-core ⊂ cp-aggressive ⊂ full）；`fix_tier_defaults.<tier>.includes` + `checks.<id>.fix_tier_override`（可为 audit-only）；加载时先解析 inherits/profile 合并，再按 includes 求包含闭包，把逐项 `fix_enabled` 填入生效 config；schema validation 拒绝破坏严格包含的默认表覆写；未声明项默认归属 base、fix_enabled=1、来源 builtin-template；引擎只读求值后的 `checks.<id>.fix_enabled`，无 `if tier == ...` 运行时分支 |
| 零参数安全分诊 | `src/main.c`：零参数 = 扫描 + 简洁 checklist + forensics/README 风险提示 + 交互式修复入口；非交互默认只扫描，不自动修复；不沿用 `pack --auto` 高危默认语义；单实例锁同进程可重入（分诊扫描后修复在同一进程内） |
| CP checklist 视图 | `src/report.c` / `report.h`（仅加法）、`src/core/cp_categories.c` / `cp_categories.h`：官方 13 个公开通用类别聚合；行格式 `[x] Firewall — 2/2 项通过` / `[!] User Policy — 3 项需处理` / `[?] Forensics — 2 项需人工`；建立在现有 Findings/report.c 数据上，不另起判断逻辑；不是官方分数 |
| scenario_baseline 检查项 | `src/vendor/linux/checks.c`（`scan_scenario_baseline`/`fix_scenario_baseline`，注册于 `apparmor_status` 之后）、`src/core/registry.c`（FIX_ORDER 追加）：汇总场景输入是否齐备（授权用户、管理员、必需服务、必需软件、禁止项、远程访问要求）；缺失时 INFO/TIP（F_WARN），永不 F_FAIL；fix 返回 2（只读模式） |
| Override/Disable 报告模型 | 六态 auto-pass / auto-fail / overridden / dismissed / excluded / disabled；`--override`、`--exclude`、`--disable`（= `--skip`）、`--undismiss`（仅本次运行，持久解除须编辑 `[overrides] dismissed`）；CLI `--skip` ∪ 配置禁用；`--only` 优先于 enabled_checks 的既有语义不变；disabled 仍列入 checklist 计数与明细 |
| CLI 接线 | `src/main.c`：`--profile`、`--show-config`（子命令；`scan --show-config` 先打印后扫描；`--json` 时走 stderr）、`--override`/`--exclude`/`--disable`/`--undismiss`；`[profile.effective] enabled_checks` 在无显式 `--only` 时作 only 集；`[profile.effective] disabled_checks` 并入禁用集；disabled 项在 scan 中得合成 `已禁用，未扫描` 条目；fix/auto 跳过 overridden/excluded/dismissed 与 `fix_enabled=0` 项 |
| 出厂模板 | `configs/profiles/` ×10 + `configs/fix_tier_defaults.conf`（见下表） |
| 自检接线 | `Makefile`（M1_TEST_SRC，POSIX-only）、`tests/selftest.c`（6 组按 scenario → templates → profile → detect → report → fixtier → cli 顺序接线）、`tests/selftest_linux3.c`（`test_registry` 期望 99 → 100） |
| CP19 可表达性矩阵 | `docs/m1-cp19-expressiveness-matrix.md`：草稿由另一方编写，M1 收尾时由协调员逐项核实后定稿（2026-12-01 23:13 UTC）；15 项可表达 / 5 项部分 / 2 项缺口（见下） |

## schema 键表（M1 冻结）

| 键 | 语义 |
|---|---|
| `profiles.<name>.inherits` | 单继承父 profile 名或 `none`；禁环、禁未知父 profile |
| `profiles.<name>.fix_tier` | `base\|cp-core\|cp-aggressive\|full` |
| `profiles.<name>.enabled_checks` / `disabled_checks` | 启用/禁用检查 id 列表；子 profile 在启停冲突时决定最终状态 |
| `profiles.<name>.checks.<id>.expected_values.<key>` | 逐项期望值；键可含点号（如 `net.ipv4.tcp_syncookies`，取 `.expected_values.` 之后整段）；同名键子覆写父 |
| `profiles.<name>.scenario_prompts.<prompt-id>` | 场景提示；冲突时子项优先 |
| `profiles.<name>.detect.<n>.on_command\|on_file\|fact` + `expect`/`expect_regex`/`expect_contains`/`expect_exit`/`exists` | 声明式探测谓词；索引自 0 连续；`detect[]` 按 AND，`detect.any[]` 按 OR |
| `profiles.<name>.detect.any.<n>.*` | OR 组谓词 |
| `[checks.<id>] difficulty` | `base\|mid\|deep`，缺省 base |
| `[checks.<id>] fix_tier_override` | `base\|cp-core\|cp-aggressive\|full\|audit-only` |
| `[checks.<id>] applicability.<n>.*` | 适用性谓词（复用 detect 原语） |
| `[fix_tier_defaults.<tier>] includes` | 单数 `<lower-tier>\|none` |
| `[fix_tier_defaults.<tier>] checks.<id>.fix_enabled` | `0\|1`；该档及以上开放修复 |
| `[core] fix_tier` | 当前生效档位（由所选 profile 发布） |
| `[scenario] authorized_users/admins/required_services/required_software/prohibited_items/remote_access` | 场景输入（六键） |
| `[overrides] dismissed/excluded/overridden` | 人工裁决集合 |
| `[profile.effective] *` | 求值后的生效值（fix_tier、enabled/disabled、expected_values、scenario_prompts），非手写状态 |

事实键（通用 facts/schema，无 profile 专用分支）：`os_release.id`、
`os_release.version_id`、`os_release.id_like`、`os_release.version_codename`、
`os_release.pretty_name`、`os_release.name`、`os.name`、`os.version`、
`default_shell`、`pkg_manager`、`service_manager`、`firewall_backend`。

## 出厂模板清单

| 模板 | 继承链 | fix_tier | 启用集 |
|---|---|---|---|
| `generic` | none | base | 空 = v2 默认全集；零匹配回落底座，不参与 detect 竞选 |
| `general-linux` | none | base | Linux 全集 100 项（去重后实数） |
| `debian12` | general-linux | base | Linux 全集 100 项 |
| `mint21` | debian12 | base | Linux 全集 100 项 |
| `win11` | none | base | Windows 全集 20 项（实数） |
| `windows-server` | none | base | Windows 全集 20 项 |
| `cp-mint` | mint21 | cp-core | Linux 全集 100 项 |
| `cp-debian` | debian12 | cp-core | Linux 全集 100 项 |
| `cp-win11` | win11 | cp-core | Windows 全集 20 项 |
| `cp-winsrv` | windows-server | cp-core | Windows 全集 20 项 |
| `configs/fix_tier_defaults.conf` | — | — | base 缺省禁用 8 项；cp-aggressive 开 services_strict、system_hardening；full 开 6 项危险加固 |

注意：设计文档称 Linux 69 项 / Windows 41 项是**旧数字**；实测注册表为
Linux 合并 100 项（linux 54 + linux_v1 39 + linux_v2s 7，去重，含
scenario_baseline）、Windows 20 项（全部 `win_` 前缀）。模板按真实注册表编写，
不是按文档数字手填。**模板只是骨架**：`cp-debian.conf` 只有
inherits/fix_tier/scenario_prompts，尚无 `expected_values`；完整期望值与
检查项增量留给 M2–M5。矩阵说的是“能否表达”，不是“已经填好”，更不是满分承诺。

## 协调员裁决（M1 期间）

| 裁决 | 内容 |
|---|---|
| fix_tier 默认表未知 id 警告+跳过 | `fix_tier_evaluate()` 对默认表中的未知 id 只警告并跳过（为 M2–M5 的新 check id 留前向兼容；出厂表本身含 5 个此类 id）；`[checks.<id>] fix_tier_override` 未知 id 仍硬失败 |
| dismissed 项 fix 跳过 | fix/auto 跳过 `CP_DISMISSED`（人工裁决，修复会推翻它），先于 fix_enabled 门检查；`--undismiss` 可暴露底层门 |
| `[profile.effective] disabled_checks` 接线 | 并入禁用集（与 `[core] disabled_checks`、CLI `--skip` 取并集），显示侧与合成条目侧均覆盖；CLI 代理原先未接线，协调员补上 |
| generic 不参与 detect 竞选 | 出厂 `generic.conf` 无 detect 行（空 AND 恒真），参选会在任何链长 1 的匹配上制造平局，detect 永远选不出底座；现选择步骤的候选数组排除 `generic`，仅作零匹配/歧义回落；`--show-config` 将其标注为 `matched=n/a (fallback: not a detect candidate)`；显式 `--profile generic` 仍可用；`detect_select` 本身语义不动；补测 6 CHECKs |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，2026-12-01 23:11 UTC）：
  -Wall -Wextra -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，2026-12-01 23:11 UTC）：**1919 PASS / 0 FAIL，
  SKIP 0**（逐行数过：1919 条 `PASS`、0 条 `FAIL`）。分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 227 PASS / 0 FAIL |
| m1_profile | 114/114 |
| m1_detect | 115 PASS / 0 FAIL / 0 SKIP |
| m1_report | 68 PASS / 0 FAIL |
| m1_fixtier | 101/101 |
| m1_cli | 84/84 |

  口径：v2 基线 1151 = 主+linux2+linux3；M1 七组 768；合计 1919。
  用户批准时（2026-12-01 18:09 EST）的 1829 是 generic-detect 修复前的数字；
  修复补测 6 CHECKs 后为 1919。v2 基线未回归；generic 回落行为不回归
  （零匹配/歧义仍回落 generic，显式 `--profile` 仍跳过探测）。
- ASan+UBSan（umask 022，修复后重建的 `/tmp/ccs-audit-asan`）：
  `detect_leaks=0` 自检 0 sanitizer 错误、0 FAIL；`detect_leaks=1`
 （`fast_unwind_on_malloc=0` 全栈）：泄漏 **3842 字节 / 137 处**，全部为
  进程期全局量（config store、registry、测试夹具，从不主动释放，与 v2 同类）；
  泄漏栈中**无 M1 生产代码帧**（profile/detect/facts/fix_tier/cp_categories/
  report/registry 均未出现）；唯一的 M1 相关帧是新补测自身的 guard 泄漏
  （`read_os_release_id` 返回的 7 字节 id 未 free），已修复并复核归零
  （3849 → 3842 字节，138 → 137 处）。v2 基线泄漏 2373 字节 / 75 处。
- 出厂默认表端到端 harness（一次性 `/tmp/m1-ft-check.c`，非交付物）：
  `fix_tier_evaluate()` rc=0，5 个未知 id 各警告一次并跳过；cp-core 档
  services_strict/system_hardening fix_enabled=0（cp-aggressive 开）、
  auditd_rules fix_enabled=0（full 开）。
- 二进制冒烟（均顺序执行，单实例锁拒绝并行）：
  `./ccs-audit show-config`（本机 Ubuntu 24.04 trixie/sid）：
  `selected_profile: general-linux`、`selection_ambiguous: no`；
  generic 标注 fallback；debian12 因 `/etc/debian_version` 正则 `^12\.`
  不命中 trixie/sid——符合预期。
  `scan --show-config --only scenario_baseline`：show-config 先打印、随后扫描，
  rc=0；scenario_baseline 对 6 个未声明键逐项出 WARN TIP（不 FAIL）；
  checklist `[x] Miscellaneous — 1/1 项通过`。
  `scan --profile p-test --only firewall`（沙箱 profile 禁用 firewall）：
  checklist 显示 `已禁用 1 项`，firewall 未扫描。
  零参数管道运行：完整扫描 + checklist + 风险提示，exit 2（扫描发现项），
  无修复提示。零参数 TTY（`script` 伪终端，答 `n`）：扫描 + checklist +
  风险提示 + `是否进入交互式修复？[y/N]`，答 n 后不进入修复，以扫描码退出。
- CP19 矩阵定稿核实：`list-checks --platform linux` 共 102 行；矩阵引用的
  全部 v2 check id 均在册；Q6 的 `required_group_members` 真实存在
  （`[linux.accounts]` 配置键，`user:group` 列表，由 `group_members` 检查消费）；
  Q11/Q12 的带点期望键经 `profile.c` 解析验证。

## 已知限制 / M2 交接事项

- CP19 矩阵结论（定稿，`docs/m1-cp19-expressiveness-matrix.md`）：22 项中
  **可表达 15 项**（3、4、6、8、9、11、12、13、14、15、16、18、19、20、22）、
  **部分 5 项**（5、7、10、17、21）、**缺口 2 项**（Q1、Q2）。
  部分项的精确语义待 M2 核查：Q5（每用户唯一强口令 vs 人工改密策略）、
  Q7（login.defs 覆盖深度与精确为 7）、Q10（common-auth 去 `nullok` 精确删除）、
  Q17（20auto-upgrades 精确行）、Q21（fix 面缺口：CP 模板下的后门进程终止 +
  二进制隔离/删除场景化例外）。缺口项待 M2/M4：Q1（forensics decode）、
  Q2（forensics find-media/search）。P1（Chromium 被删除 penalty）机制已接入
  （required_software 正向保护），fix 计划阶段防误删逻辑待 M2 实测验证。
- fix_tier 默认表是 M1 骨架：5 个前向 id（apparmor、aide、lsass_ppl、
  vbs_credguard、asr_rules）不在 v2 注册表中（apparmor→apparmor_status、
  aide→aide_integrity 在册；3 个 Windows 项尚无对应检查），由 M2–M5 对齐；
  逐项档位归属待 M2–M5 精修。
- 模板骨架：完整 expected_values 与检查项增量留给 M2–M5；cp-* 模板的
  fix_tier=cp-core 已定，generic=base。
- bake-in 嵌入是 M6 的事；M1 只做了来源模型与 `--show-config` 的 baked 层显示。
- dismissed 状态持久化是 config 文件式的（编辑 `[overrides] dismissed`）；
  `--undismiss` 仅对本次运行生效。
- M1 自检组是 POSIX-only（`/tmp` mkdtemp 沙箱）；Windows 构建跳过这些组
  并打印 SKIP-GROUP 提示；Windows 行为未经真机验证。
- `--all` + disabled：disabled 项仍在 checklist 中列出（不静默消失）。
- 用户补充的“按时间聚类找埋点”取证技巧（全盘 ctime/mtime 聚类找偏离系统
  安装时间的峰值）已写入设计文档 §3.2.1/§3.12/§3.13 与 V3_PLAN.md，
  落地在 M4/M5 forensics 工作，fix_tier 为 audit-only；不是 M1 内容。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
- M7 真实练习镜像实测需要用户提供 CP19 TR2 Debian 12 训练镜像，尚未提供。
