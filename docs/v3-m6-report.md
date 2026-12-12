# v3-M6 里程碑报告（2026-12-02）

基线：M5 收尾状态（`docs/v3-m5-report.md`；`make gcc` 零警告，selftest
分组口径 5154 PASS / 0 FAIL，umask 022）。M6 只做 config bake-in 与单
文件分发加固；不做 M7 的真实镜像实测。设计文档依据：§4.3 全节、§3.1
“单文件靶机直跑”、§3.14 fix_tier 默认表、§5.5、§6 的 M6 行。北星不
变：写完 config → pack → 发送到靶机 → 运行 → 一键满分（取证题不算）；
满分是目标不是承诺，唯一可信证明是真实公开练习镜像实测 + answer
key/writeup 对照 + penalty 0（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| cosmocc 锁定 + cp-artifact（M6-A） | Cosmopolitan v4.0.2 锁定（`~/workspace/ccs-kit-v3/tools/cosmocc/`，`tools/cosmocc/VERSION` 记录版本/URL/sha256/路径/安装日期；Makefile `COSMOCC_VERSION := 4.0.2` + `check-cosmocc` 门禁）。`cp-artifact` 目标：selftest 门禁 → APE build → schema validate → pack/bake → 回读/`--show-config` smoke → sha256/manifest（`dist/`，manifest 含 artifact sha256、cosmocc 版本、baked config sha256、schema 版本、构建时间、自检结果）。`tool/release.sh` 新建（走新流程，cosmocc 缺失时诚实失败，无原生回落） |
| schema validation 前置（M6-A） | 新建 `src/core/schema.{c,h}`（约 900 行，schema 版本 `v3-m1`）：未知段/键、类型错误（严格 bool/int/octal）、值域越界（int 范围表、enum）、跨字段冲突（enabled∩disabled、fix_tier_defaults includes 严格逐级、inherits 未知/成环、detect 索引不连续）、未知 check id、placeholder 残留、危险组合（自动删除 + destructive=true + quarantine=false）、求值输出键不得手写。`cmd_pack` 在拷贝自身之前先校验，失败直接返回 1、不产出 artifact；新增 `pack --validate-only`（原生构建也可跑）。11 个出厂模板全部校验通过 |
| 安全零参数标记（M6-B） | `pack --bake-marker` 把标记文件 `ccs-audit.cp` 以 zip 条目写入产物（旧条目先删、幂等；标记内容 4 行：版本/schema/零参数语义/永不自动修复声明）。零参数 = scan + checklist + forensics-first 提示 + 交互终端问一次是否进入修复菜单；非交互默认只扫描。`auto` 在 baked artifact 上设门：须 `[core] auto_fix_authorized=true` 且来源为 baked 或 explicit 才放行（ambient 不得授权；`--dry-run` 不受影响；原生/未 bake 构建不受此门约束）。修复后场景验证段：定向复扫 17 个关键项（必需账户/组、必需服务、sshd/防火墙/共享/RDP 等），复用既有终扫/差异汇总机制 |
| baked-vs-ambient 优先级（M6-B） | `src/config.c` 的 `cfg_load_layered`：baked 层成功加载后，若 baked 自身未写 `[core] allow_ambient_config=true`（只认 baked 层写的该键，ambient 自写不算），清除全部 ambient（`CFG_SRC_CONFIG`，exe 目录 + `/etc`）条目并计数；无 baked 时 ambient 照常生效；显式 `--config` 在 baked 之后加载，不受清除影响。审计状态供 show-config 标注（`cfg_baked_loaded / cfg_ambient_allowed_by_baked / cfg_ambient_suppressed_count`） |
| --show-config 来源标注（M6-B） | 原输出已覆盖设计大部，未重构；只在 `cmd_show_config` 末尾补 6 行 bake-in 层标注（bake_marker、baked_config、allow_ambient_config 值+来源、ambient_allowed_by_baked、ambient_suppressed_keys、auto_fix_authorized 值+来源） |
| carried 项收尾（M6-B） | fix_tier 默认表接入生产路径（`profile_load_all` (a) 步最底层读入 `configs/fix_tier_defaults.conf`，缺失静默跳过、解析失败 fail-hard；schema 衔接默认表取值的严格包含校验）；`cfg_add_sourced` 复核结论**不改**（last-write-wins 本就是层优先级的实现方式，无反例）；facts-cache release 调用点补在 `cmd_scan`/`cmd_fix`/`cmd_auto`/分诊验证段末尾 |
| 产物自包含修复（M6-B2） | pack 嵌入继承链 + 默认表（见下节）；加载器 /zip 回落（见下节）；manifest 增加 `embedded_entries`；smoke 改为隔离空目录跑两遍（普通 `show-config` 与 `show-config --profile cp-debian`） |
| profiles-only 强制校验（M6-C） | `src/core/schema.c` 新增 `schema_validate_profiles_only()`，`src/main.c` 的 `pack_resolve_embed_set` 内强制调用：链上每个文件只允许含 `profiles.<名>` 段与注释/空行，出现任何非 profiles 段即拒绝 bake、不产出 artifact |
| 自检接线 | `Makefile`（M1_TEST_SRC 增 `tests/selftest_m6_bake.c`；`SRC` 增 `src/core/schema.c`；`COSMOCC` 锁定与 `check-cosmocc`、`cp-artifact`、`selftest` 目标强制 umask 022；`clean` 清 dist）、`tests/selftest.c` 接入。`src/main.c` 接入 `pack --validate-only`/`--bake-marker`、零参数分诊、auto 门禁、show-config 标注 |
| 协调员修复（M6-A blocker） | `tests/selftest_m2_cp19.c`、`tests/selftest_m2_depth.c`、`tests/selftest_m3_debian.c` 各加与 `tests/selftest.c` 同款 `__COSMOPOLITAN__` 垫片（`open_memstream` → fmemopen 固定缓冲），`make cosmo` 与 `make cp-artifact` 由此打通。见“协调员裁决” |

## cosmocc 锁定与 cp-artifact（M6-A）

- 锁定版本 **Cosmopolitan v4.0.2**（GitHub API 确认当时最新稳定版，
  发布于 2025-01-06）。下载
  `https://github.com/jart/cosmopolitan/releases/download/4.0.2/cosmocc-4.0.2.zip`，
  441,763,966 字节，与 release asset 大小逐字节一致；`unzip -t` 通过。
  实测 sha256
  `85b8c37a406d862e656ad4ec14be9f6ce474c1b436b9615e91a55208aced3f44`——
  诚实说明：**上游未发布官方校验和**（release notes 无 .sha256 资产；
  cosmo.zip 镜像在本机不可达），记录值是 TLS 下载后实测值。
- `cosmocc --version` **只报告内嵌 GCC 版本（14.1.0），不报告
  Cosmopolitan 发布版本**，头文件里也没有版本宏——无法用版本号比对。
  因此“版本一致”判定为“同一份锁定安装”（`readlink -f` 比对）；PATH
  上的 cosmocc 不是同一文件时报错退出，绝不静默用错版。
- `cp-artifact` 默认 `CP_CONFIG=configs/profiles/cp-debian.conf`，
  `CP_ARTIFACT=dist/ccs-audit-cp-debian.com`，
  `CP_MANIFEST=dist/manifest.json`（均可覆写）；幂等（开头 `rm -f`
  产物与 manifest）、任一步失败即停、不产出半成品 manifest。终态实测
  产物 `dist/ccs-audit-cp-debian.com`（约 5.17 MB）+
  `dist/manifest.json`（artifact sha256
  `d51551093a475547…`，baked config sha256 `084c8941…`，cosmocc 4.0.2，
  schema v3-m1，自检行 0 FAIL，embedded_entries 4 条）。
- 附带加固：`selftest` 目标与 manifest 捕获步强制 umask 022（本机默认
  umask 0007 下自检在信任校验路径段错误，v2 修复报告已注明的前置缺陷）。

## schema validation 前置（M6-A）

- 校验项：未知段/未知键；类型错误；值域越界；跨字段冲突；未知 check
  id（三表并集口径，与 profile.c 一致）；placeholder 残留（`TODO`/
  `CHANGEME`/`FIXME`/`<...>`/独立 token `xxx`）；危险组合；求值输出键
  不得手写。例外（有据可查）：`fix_tier_defaults.conf` 内书面注明的前
  瞻声明 `lsass_ppl`/`vbs_credguard`/`asr_rules` 仅在 defaults 表内放行。
- 拦截演示（10 个故意写坏的 config 全部拦截，各 1 个错误，rc=1；另附
  APE 内实测）：未知键、未知 check id、整数非法、整数越界（200，允许
  4..64）、placeholder、危险组合、enabled∩disabled 交集、继承成环
  （`a -> b -> a`，已去重只报一次）、detect 索引缺 0、手写 `fix_enabled`
  被拒。未产出 artifact 的证据：诊断 APE 上 `pack bad.conf -o
  /tmp/m6a-diag/nope.com` → rc=1，`ls: cannot access
  '/tmp/m6a-diag/nope.com'`，并打印 `pack：schema 校验失败，未嵌入配置
  （未产出 artifact）`。
- 附注：`cmd_pack` 现树内**没有 placeholder scrub 代码**，schema 校验
  是 placeholder 残留的唯一门禁；值域/enum 取值是 M6-A 的判断（已写进
  `schema.c` 文件头注释），其中 `encrypt_method` 拒绝 DES/MD5 作目标值。

## 安全零参数标记（M6-B）

- 落点：`pack --bake-marker`（与 `ccs-audit.conf` 同款流程：旧条目先
  `zip -d`、再 `zip -j` 加入、校验恰好一条；任一步失败删输出；重复
  pack 幂等）。不沿用 `pack --auto`——**本树根本不存在 `pack --auto`/
  `ccs-audit.auto` 处理**（M6-A grep 确认），无可删、无可扩。
- `dist/` 的 `make cp-artifact` 流程未改，故 **dist 产物默认无标记**
  （`bake_marker: absent`）；标记是显式 opt-in，如需进默认产物请主控
  决定是否给 `cp-artifact` 加 `--bake-marker`。
- 实测摘录（产物 `/tmp/m6b/triage.com`，靶机布局 `/tmp/m6b/target/`）：
  非交互（`< /dev/null`）：rc=2（扫描有 FAIL 的既有退出码），输出含
  checklist + `安全分诊标记 ccs-audit.cp 已确认：零参数只做扫描 +
  checklist，绝不自动修复；…` + forensics 三行提示，无交互提问，只写
  `report-*.txt`，无 fix 日志/备份。交互 pty（`script`）：喂 `n` →
  提问后直接返回，无修复；喂 `y` + 空选号 → 列出可修复项后 `已取消。`，
  无写操作。`auto` 门禁（以 `nobody` 身份测，零真实修复风险）：未授权
  产物 `auto --yes` → rc=1，`auto：baked artifact 未显式授权一键修复…`；
  授权产物 → `auto：一键修复已由 baked config 显式授权（来源：baked）…`，
  随后因非 root 拒绝。`auto --dry-run` 放行：初扫 106 项/FAIL 40 → 汇
  总成功 32/跳过 8/失败 0 → 终扫差异 `新增 0，消失 0，状态变化 0，未变
  106`，宿主零改动。
- 修复后场景验证段（分诊 fix 提交后触发，复用既有 scan/findings 机制，
  定向复扫 17 个关键项；`--only` 只限制“修谁”不限制“验谁”，仅已禁用项
  排除）：沙箱内实测 `通过 6 项，未通过 4 项（未参评/已禁用 7 项）`，4 项
  为沙箱宿主既有 WARN/UNSUPPORTED 状态，如实报告并提示处理。

## baked-vs-ambient 优先级（M6-B）

- 权威链：出厂模板值 < ambient 外部配置（若 baked config 显式允许）
  < bake-in < 显式 `--config` < CLI。ambient（/etc 与 exe 旁配置）不得
  在 baked artifact 中静默覆盖 baked 值；显式 `--config` 和 CLI 仍可
  最高优先级生效，并必须在输出中标注。
- 实测证据（均为打包产物实测）：ambient 覆盖企图（exe 旁
  `ccs-audit.conf`：`[core] disabled_checks=users` +
  `[profiles.ambient-probe] fix_tier=full`）：stderr `config: baked
  配置未显式允许 ambient，已清除 4 条 ambient 配置…`；show-config 无
  `ambient-probe` 候选、`disabled_checks (core)` 为空、
  `ambient_suppressed_keys: 4`。`/etc/ccs-audit.conf`
  （`disabled_checks=sshd`）：同样清除，`ambient_suppressed_keys: 1`；
  测试文件已删除。baked 显式允许（baked 配
  `allow_ambient_config=true`，schema 校验通过）：`ambient-probe` 候选
  出现（`source=config matched=no`）、`disabled_checks (core): users
  (source: config)`、`ambient_allowed_by_baked: yes`、`suppressed 0`。
  显式胜出：`show-config --profile cp-debian --config explicit.conf`
  （explicit 写 `fix_tier=full` + `disabled_checks=users`）→ `fix_tier:
  full (source: explicit)`、`disabled_checks (core): users (source:
  explicit)`；同 run 中 ambient 仍被清除（4 条）。
- CLI 层说明：`CFG_SRC_CLI` 目前无任何代码写入配置值（grep 证实），CLI
  的最高优先级体现为 `--profile` 选择与 `--only/--skip/--override` 等
  过滤/裁决（仍高于配置值），如需 CLI 直接写配置值是后续项。

## carried 项收尾（M6-B）

1. **`fix_tier_defaults.conf` 接入生产加载路径**：`profile_load_all`
   (a) 步最底层以 `builtin-template` 来源读入
   `configs/fix_tier_defaults.conf`（先试
   `<profiles_dir>/../fix_tier_defaults.conf`，再试
   `./configs/fix_tier_defaults.conf`；缺失静默跳过，存在但解析失败
   fail-hard）。语义与设计 §3.14 一致：默认表在 profile 合并之前作为
   最底层，baked/explicit/CLI/override 随后覆盖；
   `fix_tier_evaluate()` 的闭包求值与严格包含校验不变。实测：
   `show-config` 下 `services_strict/system_hardening` 归属
   `cp-aggressive`、`fix_enabled=0`（base/cp-core 下），
   `apparmor_status/auditd_rules/aide_integrity` 归属 `full`、
   `fix_enabled=0`；`persistence_cron` 仍为 `audit-only`。schema 衔接：
   `schema.c` 的 `cross_field_checks` 新增默认表**取值**的严格包含校验
   （只查待 bake 单文件内“低档 1、高档 0”的声明；跨层合并冲突仍由运行
   时 `fix_tier_evaluate()` 把关）——实测：坏覆写（base `sysctl=1` +
   full `sysctl=0`）`pack --validate-only` 拒绝（`破坏四档严格包含…
   拒绝 bake`）；好覆写与出厂默认表均通过。`fix_tier.c` 无需改动。
2. **`cfg_add_sourced` 复核结论：不改**。所谓矛盾不成立：
   `last-write-wins` 本就是层优先级的实现方式——优先级由 (a) 步的加载
   顺序（builtin → ambient → baked → explicit）保证，store 内每键只有
   最终值+来源；(d) 步快照存的是已去重的每键最终值，重放时每键只写一
   次，顺序不影响结果；`write_effective_profile`/`fix_tier_evaluate`
   的写入也在重放之后、单次写入。无反例，故只改最小处 = 不改。
3. **facts-cache release 调用点**：`main.c` 的 `cmd_scan`、`cmd_fix`
   （含无可修项/取消/中途失败返回）、`cmd_auto`（含终扫后与中途失败返
   回）、分诊验证段末尾补上 `facts_cached_release()`；`facts_free(NULL)`
   安全，重复释放无害。`facts.c` 本身无需改动。

## 产物自包含修复（M6-B2）

- **问题**：`pack` 只嵌入单个 baked conf；baked profile 继承的底座模
  板与 `fix_tier_defaults.conf` 仍在产物外的 `configs/profiles/` 里。
  把 `dist/ccs-audit-cp-debian.com` 单独拷到空目录跑 `show-config`，
  直接失败：`profile: cp-debian 的父 profile 未知：debian12 / 配置加载
  失败`。违反“拷贝到靶机后，无需源码、无需构建、无需额外配置文件即可运
  行”。连带危险：靶机上无 `fix_tier_defaults.conf` 时，档位表缺省语义由
  `fix_tier_evaluate` 的“未声明→缺省启用”兜底，危险项在 cp-core 下会
  被放开修复。
- **修复**：`pack` 嵌入继承链 + 默认表。条目形态：baked conf 仍为
  `/zip/ccs-audit.conf`；链上父模板为 `/zip/profiles/<basename>.conf`；
  默认表为 `/zip/fix_tier_defaults.conf`。cp-debian 产物实测 4 条
  （`unzip -l` 与 manifest 一致，sha256 均与源文件逐字节相符）；
  cp-mint 同样验证通过（3 个父模板：mint21/debian12/general-linux）。
  `pack` 解析逻辑（`pack_resolve_embed_set`，三段式）：① 发现——纯解析
  （`cfg_load`）沿 `inherits` 走完链，父模板文件缺失或成环即拒绝；②
  逐文件 schema 校验；③ 合并复核——仅当逐文件校验失败时，把默认表→
  链上文件→baked conf 按运行时层序一次读入同一 store，用既有
  `schema_validate_loaded` 复核（消除“链上父模板继承非出厂名自定义父
  模板时单文件校验误判父未知”的误拒；真错误如未知 check id 在合并校验
  中仍拒绝）。校验在拷贝自身之前完成，任一失败不产出 artifact。重复
  pack 幂等：旧同名条目先 `zip -d` 再加，实测两次 pack 到同一输出后各
  条目计数均为 1。
- **加载器 /zip 回落**：默认表：`<profiles_dir>/../fix_tier_defaults.conf`
  → `./configs/fix_tier_defaults.conf` →
  `/zip/fix_tier_defaults.conf`；仅当磁盘两处都无时回落，来源仍记
  `builtin-template`（与磁盘默认表同层）。父模板（新增
  `profile_load_zip_fallbacks`，在显式 `--config` 层之后、候选目录构建
  之前）：沿已加载各层的 `inherits` 找未定义的父名；磁盘模板/ambient/
  baked/显式任一层已定义该名就不回落，否则试
  `/zip/profiles/<name>.conf`，存在即以 `builtin-template` 来源补加载；
  循环直至无新的未定义父名（父的父亦然），`/zip` 无对应条目时留待既有
  逻辑报“父 profile 未知”。按名回落，不依赖 `/zip` 列目录。完整链不变：
  出厂模板（含内嵌）< ambient（baked 未显式允许时仍清除，M6-B 语义未
  动）< baked < 显式 `--config` < CLI；`/zip` 回落绝不覆盖显式
  `--config` 与 CLI。无 baked 时 `eng_exists("/zip/...")` 为假，行为不
  变（原生回归已验证）。
- **manifest**：增加 `embedded_entries`（每条为 zip 路径 + 该条目内容
  的 sha256，由 `unzip -p` 从产物内实际提取，非源文件路径拼凑）。
- **隔离空目录 smoke**：`make cp-artifact` 的 [3/4] 步改为产物拷进
  `mktemp` 空目录并 `cd` 进去跑（`CCS_AUDIT_PROFILES_DIR` 已 unset，
  `./configs/profiles` 与 exe 旁模板均不可见），跑两遍——普通
  `show-config` 与 `show-config --profile cp-debian`。关键行：普通跑
  `selected_profile: general-linux`（本机 Ubuntu 24.04，
  `/etc/debian_version` 为 `trixie/sid`，debian12 的 `^12\.` 探测正确
  miss，detect 选 general-linux 是正确行为——smoke 不再断言普通跑选中
  cp-debian）；`--profile cp-debian` 跑：`selected_profile: cp-debian`，
  `inherits_chain: cp-debian <- debian12 <- general-linux`，`fix_tier:
  cp-core (source: baked)`，`services_strict: fix_tier=cp-aggressive
  fix_enabled=0`、`apparmor_status: fix_tier=full fix_enabled=0`（内嵌
  默认表在 cp-core 档位下生效，危险项未被放开——连带危险已堵住）。
- **磁盘-vs-内嵌优先级实测**：对照组（空目录）与实验组（磁盘放改过的
  `debian12.conf`——删掉 `debian_release_identity`，与改过的
  `fix_tier_defaults.conf`——`[fix_tier_defaults.cp-core]
  checks.services_strict.fix_enabled = 1`），均跑 `show-config
  --profile cp-debian`，rc=0：`effective_enabled_checks` 含
  `debian_release_identity`：空目录有、磁盘组无 → **磁盘 debian12
  胜**；`services_strict`：空目录 `fix_tier=cp-aggressive
  fix_enabled=0`、磁盘组 `fix_tier=cp-core fix_enabled=1` → **磁盘默认
  表胜**。另附带结论：实验组中磁盘只提供了 `debian12.conf`，
  `general-linux` 仍从 `/zip` 回落补齐——磁盘与内嵌可按文件混合解析，
  符合“磁盘找不到对应文件时才回落”。

## profiles-only 强制校验（M6-C）

- 背景（M6-B2 已知限制第 1 条）：`/zip` 回落加载发生在 baked 层之后；
  出厂 `profiles/*.conf` 本就只含 profiles 段，无影响。但若某队伍底座
  模板在 `profiles/*.conf` 内写了非 profiles 段（如 `[core]`），它会后
  于 baked 层加载并覆盖 baked 同名键（last-write-wins），静默破坏优先
  级链。
- 落点：检查函数放 `src/core/schema.c` 末尾
  （`schema_validate_profiles_only(const char *path)`），强制调用放
  `src/main.c` 的 `pack_resolve_embed_set` 内——链发现 + 默认表查找之
  后、第二阶段 schema 校验之前。`extern` 声明直接写在 `src/main.c`
  （未动 `schema.h`）。行为：链上每个文件只允许含 `profiles.<名>` 段
  （名非空、无点）与注释/空行；出现任何非 profiles 段（`[core]`、裸
  `[profiles]`、`[profiles.a.b]`、`[profilesx]`）即拒绝 bake、不产出
  artifact，stderr 打印 `pack：链上父模板含非 profiles 段：<path>，拒绝
  bake`。空/纯注释文件按空定义通过。出厂 10 个 profiles 模板本就只含
  profiles 段，无影响。手动验证：坏父模板（`[core]`）→ rc=1 带新报错；
  好链 → rc=0。

## M6 自检（M6-C）

新建 `tests/selftest_m6_bake.c`（约 50KB），分组 A–J，共 **350 断言**
（原生与 APE 一致）：A schema 拒绝（约 70 例：未知键/段/check id、
bool/int/enum/octal 类型与值域、placeholder 残留 6 例、危险组合、
enabled∩disabled、未知/成环/自继承、detect 缺索引、双 target、任意组
缺口、手写求值键、默认表严格包含破坏、跳级 include、guesser 未知
pattern/权重越界、坏 overrides/difficulty；另有接受例）；B
profiles-only 直接调用（10 个出厂模板全部通过，
`fix_tier_defaults.conf` 被拒绝）；C 11 个出厂模板全部通过
`schema_validate_file`；D pack `--validate-only` 子进程（好 3 级链、坏
父、未知父、成环、父含未知 check id、无产物断言、单文件、缺失 conf）；
E baked-vs-ambient（原生以 `CFG_SRC_BAKED` 分层加载等价模拟：未允许时
清除且计数正确、显式允许时保留、显式 `--config` 胜出且来源 explicit、
ambient 自写 allow 不算数）；F auto 门禁谓词（baked 未授权拒绝、授权放
行、ambient 授权被清除、显式授权/覆盖、无 baked 层）；G fix_tier 生产
路径（真实 `profile_load_all(NULL, "cp-debian")`：fix_tier cp-core、
services_strict cp-aggressive 且禁用、apparmor/auditd/aide 归属 full、
persistence_cron 仍 audit-only、5 个已知危险项 4 档 sweep 精确匹配、
cp-mint/cp-win11 可加载、未知 profile 拒绝）；H facts release（缓存指
针同一性、重复释放无害、释放后重采集、注入假集、NULL 注入无操作、缺失
键 NULL）；I cosmocc 锁定（VERSION 文件含 `version: 4.0.2`、sha256、
download_url、install_path；Makefile `COSMOCC_VERSION:= 4.0.2`；各恰好
出现一次且相等）；J APE 探针（仅 `.com` 新鲜时运行，否则整组 SKIP 并注
明：真实 pack + `--bake-marker`、zip 唯一性、`unzip -p` sha256 与源文
件比对、重复 pack 幂等、坏链拒绝且无产物、无 marker 变体、隔离空目录
smoke、auto 门禁接线探针、零参数非交互探针）。
- 口径：基线 `^PASS` 4937 → 现在原生 5287（+350 恰为本组），APE
  5275。`.com` stale 时本组为 293 PASS + 1 SKIP（J 组跳过）——`make
  clean` 后须先 `make cosmo` 再跑自检才能拿到完整 350，终验已按此顺序
  执行。
- 终验中发现并修复的两个 APE 测试 bug（M6-C）：APE 内
  `/proc/self/exe` 指向 loader（`~/.ape-1.10`），复用它作子进程路径会
  令 loader 去找名为 pack 的程序（`ape error: pack: not found`）——改用
  `GetProgramExecutableName()`（恒为 `.com` 绝对路径），并复用 J 组新鲜
  度门；APE 内 `system("rm -rf ...")` 命中非 GNU `rm`（`rm: illegal
  option -- r`）——沙箱清理改用进程内 `rm_rf()`（`src/util.h`）。修复后
  APE 自检 350/0/0。
- 过程说明：终验进行中运行时重启，`/tmp` 被清空（变异日志、驱动脚本、
  终验脚本、首轮终验日志全部丢失；`~/workspace` 未受影响，工作树完整）。
  M6-C 按原样重建驱动与终验脚本，重跑全部 4 个变异与任务四终验全绿，
  结果与首轮一致。现存日志：`/tmp/m6-mutations/`、`/tmp/m6-final/`。

## 协调员裁决（M6 期间）

| 裁决 | 内容 |
|---|---|
| open_memstream blocker 由协调员亲手修复 | M6-A 报告 `make cosmo` 在 `tests/selftest_m2_cp19.c:175` 的 `open_memstream` 上失败（另两处同病：m2_depth.c:146、m3_debian.c:193），修复须改 `tests/*`、超出 M6-A 允许范围。协调员按 `tests/selftest.c:94-108` 既有模式，把同款 `__COSMOPOLITAN__` 垫片（fmemopen 固定缓冲）复制进三文件。验证：`make gcc` 零警告；`make cosmo` rc=0，`ccs-audit.com` 4,868,395 字节；`make cp-artifact` 全程 rc=0。M6-B 的直跑验收与 M6-C 的 APE 探针均建立在该修复之上 |
| “APE 自检段错误”不是 APE bug | M6-A 汇报的诊断 APE 自检段错误已查明：默认 umask 0007 下临时 custom-checks 文件 mode 660 被信任校验拒绝，随后 NULL 解引用——与已知的原生 umask 0007 信任校验敏感同一根因。umask 022 下 APE 自检 rc=0、0 FAIL、SKIP 2（test_engine 两条 non-Linux 跳过；compat 组整组 SKIP）。无需修代码；纪律仍是“自检一律 umask 022”（Makefile 自检目标已由 M6-A 强制 umask 022）。M6-C 的终验程序已把 APE 自检（umask 022）记入 |
| MinGW 前提纠正 | 任务书称“Windows 原生 `_WIN32` 执行体目前是 stub”。M6-B 核实：`src/engine/windows.c` 是 643 行完整 `_WIN32` 引擎实现（`eng_shell` 走 PowerShell/CreateProcess、`eng_service`、`eng_probe` 等齐全，文件内无 TODO/stub 标记）；Makefile 已有 MINGW 判定与 crypt 降级。协调员复核确认（0 处 TODO/stub）。真正的缺口是该引擎头文件自述的“未做真机验证”，即工作量在真实 Windows 验证而非补引擎真身；PE fallback 只有在真机跑通后才能宣称，留待 M7 |
| profiles-only 强制校验交 M6-C 做 | M6-B2 已知限制第 1 条（内嵌模板须仅含 profiles 段）由 M6-C 任务一落地，而非留待后续。落点与行为见上节 |
| dist 默认产物无标记 | `cp-artifact` 默认不加 `--bake-marker`（M6-B 的 opt-in 决定维持）。是否进默认产物请主控决定 |
| 计数口径 | M6-C 汇报的 `^PASS` 5287（原生）/ 5275（APE）与分组口径 5504 的关系：分组求和 = 5504 PASS（M5 5154 + m6_bake 350）；`^PASS` 行差 217 = win/compat 汇总行（38+179）。APE 的 5275 = 原生 5287 − 12（主组 459→447 + 2 SKIP） |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，终验）：-Wall -Wextra
  -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，终验，`.com` 新鲜）：**5504 PASS / 0
  FAIL，SKIP 0**。分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 298/298 |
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
| m3s_server | 202/202 |
| m3s_roles | 307/307 |
| m4_forensics | 118/118 |
| m4_guesser | 64/64 |
| m4_win_a | 500/500 |
| m5_deep_forensics | 201/201 |
| m5_guesser_deep | 27/27 |
| m5_win_b | 500/500 |
| m6_bake | 350/350 |

  口径：M5 基线 5154；M6 增量 +350（全为 m6_bake）。`^PASS` 行 5287
  条，差 217 = win/compat 汇总行。v2 基线与 M1–M5 行为未回归；generic
  回落行为不回归。
- `make cosmo`（终验）：-Wall -Wextra **零警告**，rc=0。
- APE 自检（umask 022，终验，`./ccs-audit.com selftest`）：rc=0，
  **0 FAIL，SKIP 2**；`^PASS` 5275；`selftest_m6_bake: PASS 350 FAIL
  0 SKIP 0`；主组 447/447 + 2 SKIP（test_engine non-Linux 预存），
  compat 组整组 SKIP（本构建未强制启用 compat 引擎），其余各组与原生
  逐项一致。
- `make cp-artifact`（终验）：全程 **rc=0**（selftest 门禁 → cosmo
  4.0.2 → validate → pack → 隔离 smoke → manifest）；产物
  `dist/ccs-audit-cp-debian.com` + `dist/manifest.json`（artifact
  sha256 `d51551093a475547…`，baked config sha256 `084c8941…`，
  cosmocc 4.0.2，schema v3-m1，自检行 0 FAIL，embedded_entries 4 条）。
- 隔离空目录 smoke（终验，协调员独立复跑）：产物单独拷到空目录，
  `show-config --profile cp-debian` 选中 cp-debian、
  `inherits_chain: cp-debian <- debian12 <- general-linux`、
  `fix_tier: cp-core (source: baked)`、
  `baked_config: present (/zip/ccs-audit.conf)`，无“父 profile 未知”。
- manifest `embedded_entries` 与 `unzip -p` 提取 sha256 逐项比对
  （终验，协调员独立复跑）：4/4 一致（`084c8941…`、`0ab782a4…`、
  `a265f785…`、`3cc2af64…`）。
- §5.5 变异自证（M6-C，驱动 `/tmp/m6-mutations/run.sh`；协调员独立核
  对 4 份自测日志的 `^FAIL` 行数与报告一致）：m1 schema 去 placeholder
  检查 → **6 FAIL**；m2 ambient 清除改成允许 → **13 FAIL**（12 目标行
  + 1 flake 行，flake 为 `unzip -l` 逐字节比对含日期列、重 pack 跨分钟
  误报，已改为比对 `zipinfo -1` 仅名清单）；m3 auto 门禁删除 → **2
  FAIL**；m4 pack 跳过一个父模板 → **35 FAIL**（产品自带 zip 校验捕获
  缺失项，pack 直接失败闭合、无产物——防御纵深的正面证据）。全部还原
  干净（每变异 diff OK，终态 `grep -c MUTATION` 三文件均为 0）。变异过
  程还抓出并修好了两个测试本身的弱点（m1 的 4 个 placeholder 例被 enum
  校验掩盖、m2 的首次改点未被用例执行）。
- 二进制冒烟（终验）：`list-checks --platform windows` 38 项；
  `show-config --profile cp-win11` 35 项启用；`ccs-audit guesser
  --limit 1` 正常输出（M5 行为未回归，由 M6-C 终验复核）。

## 已知限制 / M7 交接事项

- **全部 Windows 语义只用 fake 文本/解析器/假根验证**：Linux 宿主无法跑
  真实 `reg.exe`/`sc.exe`/`net.exe`/`Get-CimInstance`/
  `Get-NetFirewallRule`/`UsoClient`/COM 搜索/`icacls`/`winget`。需 M7
  真实 Windows 11/Server 镜像复核：PS 5.1 输出格式与字段名、非英文系
  统编码与执行策略、组 SID 枚举、DISM 功能名、`net localgroup` 本地化
  组名、注册表值类型、WinNT ADSI 强制改密、事件日志/tasklist/schtasks
  的真机分支、WMI `Format-List` 真实输出、IFEO/AppInit/Winlogon 的
  reg-query 真实格式与值类型、RecordID 缺口与 1102/104 的真实事件文本、
  Update COM 搜索耗时（待安装更新多时可能数分钟且无超时控制；若 M7 实
  测过慢，建议改为 `[windows.update] deep_scan` 门控）、防火墙逐规则
  三次 Filter 调用的耗时、服务验签逐个调用的耗时、ACL 备份
  `%TEMP%\ccs-acl-<n>.txt` 的多轮/多用户同名覆盖风险、Firefox
  `Extensions\Install` 的注册表布局未核实可能漏报、
  `windows.roles/features` 与服务名的子串启发式匹配边界、
  `win_b_service_is_masquerade` 只做精确名比对（近似名 `svch0st` 不触
  发，M7 复核是否需编辑距离判定）、UDP 端点失败时静默跳过、`/zip` 读
  取在 Windows 上的行为（Cosmopolitan zipos 在 APE 内与平台无关，但本
  机只能测 Linux，Windows 实测留待 M7）。
- 测试环境 ctime 退化（utime 改不了 ctime，夹具 ctime 恒为“现在”）；聚
  类与 timestomp 的生产信号“ctime 与 mtime 双双落窗”只在纯函数单测里
  覆盖，未在端到端夹具里复现；真实 ctime 语义需真机复核。
- Linux 安装时间是 `/etc/machine-id` mtime 代理值，非真实安装事实。
- Guesser 每次运行重走全盘收集，比单条子命令慢；`--path` 可缩小范围。
- `win_forensics_files` 只扫顶层目录，深层嵌套不覆盖；`win_screen_lock`
  与 `win_browser_policies` 的 HKCU 反映运行扫描的账户，CP 计分账户可
  能不同，需真机复核。
- 链 user=unknown 的已知限制：tasklist 的 `DOMAIN\user` 形式与路径派生
  裸用户名不匹配，`test_chains_win` 的 evil.exe 链 user 写 `unknown`
  （测试注释已标明）；真机上用户归一化规则待定。
- 全量 leak 检测的 4074 字节既有泄漏未修（不在本批范围）。
- **设计口径偏差（M3S 已发现，M5 收尾重申）**：Windows 注册表实测 20
  项共享（非设计 §1.2/§3.6 称的 41 项）；cp-win11 为 35 项，距设计
  "58±5" 仍差约 23 项。§3.7 末尾 4 项“升级而非新增”（win_hosts、
  win_autologon、win_defender_exclusions、win_name_resolution）未做，
  列为后续项。
- **M1–M3 独立审查快照（外部并行工作，非本批）**：快照
  `~/workspace/ccs-kit-v3-review/`（报告
  `docs/review-m1-m3-report.md`）共发现并修复 31 个 bug（P0×3、P1×17、
  P2×11），修复按报告 §6 文件清单逐 hunk 合入正式树的时间在 M7 协调员
  完工之后，正式树不可整树覆盖——本批未合入。其中 P0“fix_tier 默认表
  从未被加载”已由 M6-B 按设计语义接入生产路径（与审查快照的修复是否
  逐 hunk 一致，合入时由主控复核）。
- cosmocc 上游无官方 sha256（记录值是 TLS 下载后实测值）；
  `cosmocc --version` 不报告 Cosmopolitan 发布版本（锁定判定为同一份锁
  定安装）。schema 的值域/enum 取值是 M6-A 的判断（已写进 `schema.c`
  文件头注释）。placeholder scrub 不存在独立实现，schema 校验是唯一门
  禁。`pack --auto` 本树不存在。打包机上找不到
  `fix_tier_defaults.conf` 时 pack 只警告不拒绝（`cp-artifact` 流程中
  该文件恒存在）。zero-match 回落底座 `generic` 未嵌入（链根
  general-linux 在任何 Linux 上都命中，不影响本次验收）。
- `CFG_SRC_CLI` 目前无任何代码写入配置值；CLI 的最高优先级体现为
  `--profile` 选择与 `--only/--skip/--override` 过滤/裁决。
- 生产运行会输出 3 条既有的 fix_tier 前瞻 id 警告（`lsass_ppl`/
  `vbs_credguard`/`asr_rules` 未知检查项，已跳过），属 M1 协调员裁定的
  warn+skip 行为。`show-config` 的 `fix_tier_source` 取 `fix_enabled`
  的来源优先于 `fix_tier` 的来源（既有行为，未动）。
- 自检纪律：原生与 APE 自检一律 umask 022（默认 umask 0007 下死于信任
  校验）；J/D 组只在 `./ccs-audit.com` 新鲜时运行，否则 SKIP（`make
  clean` 后须先 `make cosmo` 再跑自检才能拿到完整 350）。
- M7 入口：实测 harness、干净镜像快照/恢复流程、answer key/writeup 逐
  项对照表、按轮次/难度分层的验收报告模板、重复运行程序；检查官方公开
  训练材料页是否有可合法直接获取的公开训练镜像；**首选 CP19 TR2
  Debian 12 训练镜像尚未提供，实测阻塞于此**。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。

## Addendum：`--bake-marker` 进默认 cp-artifact 产物（G 片，2026-12-02）

用户决定（三件待定夺事之一）：“`--bake-marker` 进默认 cp-artifact
产物”。此前 M6-B 的 opt-in 决定（“dist 产物默认无标记，如需进默认产
物请主控决定是否给 `cp-artifact` 加 `--bake-marker`”，见上文“安全零
参数标记”一节）自此废止；本 addendum 之前“默认无标记”的表述以此为
准更新。

### 改动

- `Makefile`：`cp-artifact` 目标 [2/4] pack 调用改为
  `./ccs-audit.com pack "$(CP_CONFIG)" -o "$(CP_ARTIFACT)" --bake-marker`
  （与 `src/main.c:1945` 的参数解析一致，`--bake-marker` 置 `opt->pack_bake_marker=1`）。
  `tool/release.sh` 无自己的 pack 调用（只调 `make cp-artifact`），
  无需改动。
- `Makefile`：[3/4] smoke 新增两条断言（隔离空目录环境可执行）：
  ① `grep -q "bake_marker: present" dist/.show-config.smoke`（以
  `show-config` 输出为准，与 `main.c:662` 的
  `bake_marker: present (/zip/ccs-audit.cp)` 输出一致）；
  ② `unzip -l "$(CP_ARTIFACT)" | grep -q "ccs-audit.cp"`（产物 zip
  内含标记条目）。任一失败即 `cp-artifact` 失败。

### 行为变更：默认带 marker 的含义

- 默认产物内含 `/zip/ccs-audit.cp`（标记内容 4 行：版本/schema/零参数
  语义/永不自动修复声明，见 M6-B）。零参数运行即**安全分诊**：
  scan + checklist + forensics-first 提示 + 交互式 fix 入口；非交互
  （stdin 非终端）默认只扫描，绝不自动修复。
- **绝不复用 `pack --auto` 的危险默认**：本树根本不存在 `pack --auto`/
  `ccs-audit.auto` 处理（M6-A grep 确认）；一键修复（`auto`）仍须由
  baked config 显式授权（`[core] auto_fix_authorized=true`，来源须为
  baked 或 explicit，ambient 不得授权），marker 本身不授予任何修复权
  限。`show-config` 以 `bake_marker: present` 标注存在性。

### 适用范围

- 默认产物是 cp-debian（`CP_CONFIG=configs/profiles/cp-debian.conf`，
  `CP_ARTIFACT=dist/ccs-audit-cp-debian.com`）。marker 随 baked config
  走，与 profile 无关：用 `CP_CONFIG=configs/profiles/cp-win11.conf`
  烘焙的 Windows 产物（或 `make cp-artifact
  CP_CONFIG=configs/profiles/cp-win11.conf
  CP_ARTIFACT=dist/ccs-audit-cp-win11.com
  CP_MANIFEST=dist/manifest-win11.json`）同样默认带 marker；靶机上
  `--profile cp-win11` 选中该 profile 时 marker 语义不变（零参数仍是
  安全分诊，Windows 上的 `auto` 门禁与分诊行为与 Debian 产物一致，
  但 Windows 真实语义仍待 M7 真机复核）。

### opt-out：如何产出无 marker 产物

- 本树**没有** `--no-bake-marker` 反向开关（`pack` 默认即不带 marker，
  `--bake-marker` 是纯 opt-in 标志）。需要无 marker 产物时，自行
  `pack` 且不加该标志：
  `./ccs-audit.com pack configs/profiles/cp-debian.conf -o dist/ccs-audit-cp-debian.com`
  （Windows 产物同理，把配置路径换成
  `configs/profiles/cp-win11.conf`）。注意：手动 pack 仍会做 pack 内
  置的 schema 校验（失败不产出 artifact），但不经过 `cp-artifact` 的
  selftest 门禁、隔离空目录 smoke 与 manifest 生成；且若覆盖已有
  `dist/` 产物，`dist/manifest.json` 里的 `artifact_sha256` 与
  `embedded_entries` 将与新产物不一致（manifest 不会自动更新）。
  如需带完整 manifest 的无 marker 产物，须由主控决定是否给
  `cp-artifact` 加 `CP_BAKE_MARKER=0` 之类的显式开关——本次未加。

### 与 M7 的关系

- marker **不改变 M7 实测阻塞**：M7 仍阻塞于 CP19 TR2 Debian 12 训
  练镜像 + 官方 Answer Key 尚未提供（本机无虚拟化，须在他机/云主机
  执行）。marker 只改变默认产物的零参数行为，不改变任何检查项语义、
  fix_tier、baked-vs-ambient 优先级或 auto 门禁；M7 实测时带 marker
  的产物与不带 marker 的产物在计分项上应无差异（零参数分诊路径本身
  不计分），M7 验收仍以 answer key/writeup 逐项对照 + penalty 0 为
  准。

### 验证（G 片，2026-12-02，树内既有二进制只读机制验证，未跑全量构建）

- `make -n cp-artifact` 干跑：[2/4] 命令为
  `./ccs-audit.com pack "configs/profiles/cp-debian.conf" -o "dist/ccs-audit-cp-debian.com" --bake-marker`。
- `./ccs-audit.com pack configs/profiles/cp-debian.conf -o
  /tmp/g-marker-test.com --bake-marker`：rc=0；`unzip -l` 见
  `ccs-audit.cp`（218 字节）与原 4 条内嵌条目；隔离空目录跑产物
  `show-config` 输出 `bake_marker: present (/zip/ccs-audit.cp)`、
  `baked_config: present (/zip/ccs-audit.conf)`。
- 对照 `./ccs-audit.com pack configs/profiles/cp-debian.conf -o
  /tmp/g-nomarker-test.com`（不带 marker）：rc=0；`unzip -l` 中
  `ccs-audit.cp` 计数 0；隔离空目录 `show-config` 输出
  `bake_marker: absent`；新 smoke 断言 `grep -q "bake_marker:
  present"` 在此产物上正确失败（rc=1），证明断言能区分有无 marker。
- 剩余限制：未跑 `make cp-artifact` 全量（其他片并行，构建产物共
  享）；`dist/` 产物由中央验证重建后复核，届时须确认新 smoke 断言在
  完整流程中通过且 manifest 的 `embedded_entries` 含 `ccs-audit.cp`
  （该步的 `zipinfo -1` 正则已含 `ccs-audit\.cp`，无需改动）。

