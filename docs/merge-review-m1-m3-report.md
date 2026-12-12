# ccs-audit v3 M1–M3 审计修复合入与全树终审报告

- 合入对象：独立审计快照 `~/workspace/ccs-kit-v3-review/`（审计报告 `docs/review-m1-m3-report.md`，2026-12-02 04:23 UTC，31 个 bug：P0×3、P1×17、P2×11）→ 正式树 `~/workspace/ccs-kit-v3/ccs-kit/`。
- 合入时间：2026-12-02（协调员 + 8 个分片代理并行，同一文件绝不同时两人改；正式树全程无 `make` 碰撞，只做单文件 `gcc -fsyntax-only`）。
- 审计报告原文已一字不改拷入正式树 `docs/review-m1-m3-report.md`（39583 字节，md5 `6fe180ebd3f572abc96684782b754e30`，与快照内一致）。
- 终审验证：2026-12-02 08:17–08:35 UTC（第二轮全量验证，见 §4）。

## 0. 结论（先说结果）

- **合入完成**：审计 §6 清单 32 个文件全部逐 hunk 合入；无一整树覆盖、无一快照文件直接拷贝。31 项修复在正式树上全部生效（核对见 §6.1）。
- **终审验证全部通过**：`make clean && make gcc` 零警告；`make selftest`（umask 022，`.com` 新鲜）**5719 PASS / 0 FAIL**；ASan+UBSan detect_leaks=0 全程通过（exit 0，0 FAIL），detect_leaks=1 0 内存错误；`gcc -fanalyzer` 19 告警（17 条审计已知 + 2 条 M3S 测试代码同类，逐条定性见 §5）；`make cp-artifact` rc=0，`dist/ccs-audit-cp-debian.com`（5,277,318 字节）+ `manifest.json` 完好。
- **终审发现并修复 2 个新问题**（§3）：其一为合入交互 bug——审计 P1-13 的取证脱敏与 M5 Windows 反斜杠路径冲突，致 `test_chains_win` 丢节（产品代码修 1 处 + 回归 3 断言）；其二为测试期望过期——M6-B 默认表接入后 `persistence_cron` 缺省不再开放（测试修 1 处）。另补强 P1-12 回归用例 1 个（兄弟目录场景，+2 断言）。
- **待用户定夺四事**（§7）：CP19 TR2 镜像 + Answer Key；cp-win11 35 vs 58±5 是否补做（§8 复核结论：58 在设计清单口径下不可达，上限 56；补 21 项也证明不了多拿分）；`--bake-marker` 是否进默认产物；其余待确认项见 §7。
- **未改动**：设计文档与计划（只读）；不做 M8 新功能；不确定的项一律记待确认，不擅自改行为。

## 1. 合入清单（逐文件）

方法：逐文件三方比对（快照修复版 vs 正式树现状 vs 审计报告 §6），逐 hunk 合入；正式树在快照复制后又推进了 M3S–M7，大量区域已变，冲突处按设计语义裁决、行为以正式树为准。以下“0-diff”指合入后与快照该文件逐字节一致；“保留 M3S–M7 增量”指审计 hunk 已合入，剩余差异全部是正式树 M3S–M7 的新增内容（逐 hunk 复核过）。

### 1.1 §6 清单 32 文件

| 文件 | 分片 | 状态 | 说明 |
|---|---|---|---|
| `src/core/profile.c` | A | 保留 M3S–M7 增量（残差 94 行） | 审计 hunk 已合入；残差为 M6-B 接线（`cfg_load_fix_tier_defaults` 调用、baked/ambient、`/zip` 回落继承链）。P0-1 代码层见 §2.1，未重复接入审计版 |
| `src/core/registry.h` | A | 0-diff | 已合入 |
| `src/core/registry.c` | A | 保留 M3S–M7 增量（残差 89 行） | 审计 hunk 已合入；残差为 Windows 合并表 `windows_merged`、批 A/B id 列表、去重检查（逐 hunk 复核） |
| `src/core/forensics.c` | B | 保留 M3S–M7 增量（残差 3626 行） | 仅移植 4 处审计修复（P0-3、P1-12/13/14），M4/M5 扩展原样保留；M5 chains §10 未动 |
| `src/core/detect.c` | A | 0-diff | 已合入 |
| `src/core/detect.h` | A | 0-diff | 已合入 |
| `src/core/report.c` | A | 0-diff | 已合入（含 P1-1 `F_DISABLED`，唯一调用点 `report.c:96`） |
| `src/config.c` | A | 保留 M3S–M7 增量（残差 87 行） | 审计 hunk 已合入；残差为 M6-B baked/ambient + `cfg_load_fix_tier_defaults`（见 §2.1）。A片待确认：保留正式树 `cfg_load_layered` 的 M6-B 包装，未用快照的 plain `return cfg_parse_file(path, source);` |
| `src/util.c` | C | 0-diff + 终审改动（§3.2，残差 7 行） | 审计 hunk 已合入（C片后 0-diff）；终审加驱动器号豁免 1 处 |
| `src/main.c` | A | 保留 M3S–M7 增量（残差 735 行） | 审计 hunk 已合入（含 P1-1 CP_DISABLED 门禁、P1-3 skip 原因文案）；残差为 M6 pack/guesser/triage/auto |
| `src/core/txn.c` | C | 残差 3 行（纯格式） | 审计 hunk 已合入；仅剩 `action_desc` 两处 case 同行 vs 分行格式差，无行为差 |
| `src/core/txn.h` | C | 0-diff | 已合入 |
| `src/vendor/linux/checks.c` | D + G | 0-diff | D片 32 hunk（26 合入，6 归属他片）；G片补 P1-9 调用点 3 hunk + P1-10 `desktop_autologin` 代码；终态与快照 0-diff。无 M3S–M7 混入改动 |
| `src/vendor/linux/checks_v1.c` | E | 0-diff | 已合入（P1-10 GDM 3 hunk 在此） |
| `src/vendor/linux/checks_v2s.c` | E | 0-diff | 已合入 |
| `src/vendor/linux/checks_m2.c` | E | 0-diff | 已合入 |
| `src/vendor/linux/checks_debian.c` | E | 0-diff | 已合入（537 行差全为审计项，无 M3S–M7 混入） |
| `configs/fix_tier_defaults.conf` | A | 0-diff | 已合入；A片补了审计版所缺的 `checks.persistence_cron.fix_enabled = 0`（base 档，9 项）+ 回归测试 |
| `configs/profiles/mint21.conf` | A | 0-diff | 已合入 |
| `configs/profiles/general-linux.conf` | A | 0-diff | 已合入 |
| `tests/selftest.c` | C | 保留 M3S–M7 增量（残差 48 行） | 审计 hunk 已合入；残差为 M3S–M7 decl+runner（36 行）+ 终审 mask_secrets 回归 3 断言（§3.2）。C片注：快照注释“审查 P2”与报告 P1-16 编号不一致，照抄未改编号（见 §7） |
| `tests/selftest_linux2.c` | E + H | 0-diff | E片合入；H片补 P1-16 `test_aslr` 假根夹具 |
| `tests/selftest_linux3.c` | E + G + H | 0-diff | E片合入 XDMCP + shadow hunk；G片把 `vrm` 移到顶部（快照位置）、删旧定义；H片补 P1-16 `test_sysctl_fake_root` + 注册 |
| `tests/selftest_m1_profile.c` | A | 0-diff + 终审改动（§3.1，残差 9 行） | 审计 hunk 已合入（含 `test_production_fix_tier_defaults_loaded`）；终审修正 p-b 期望值 1 处 |
| `tests/selftest_m1_detect.c` | A | 0-diff | 已合入 |
| `tests/selftest_m1_report.c` | A | 0-diff | 已合入 |
| `tests/selftest_m1_cli.c` | A | 残差 2 行 | 审计 hunk 已合入；A片待确认：保留正式树 `/* ---- 9. 未知 id 校验（六表） ---- */` 标题（审计补丁删掉了它） |
| `tests/selftest_m2_forensics.c` | B | 保留 M4/M5 增量 + 终审补强（残差 24 行） | 审计 hunk 已合入；残差为 1 处注释块移位（无内容变）+ 终审 P1-12 兄弟目录回归用例（§3.3） |
| `tests/selftest_m2_shared.c` | E | 0-diff | 已合入 |
| `tests/selftest_m2_cp19.c` | D | 保留 cosmopolitan 垫片（残差 18 行） | 审计 7 hunk 已合入；残差为 M6 协调员加的 `open_memstream` 垫片 |
| `tests/selftest_m2_depth.c` | D + G | 保留 cosmopolitan 垫片（残差 18 行） | D片 2 hunk（Q21 流程）+ G片 P1-6 depth 测试侧；残差为垫片 |
| `tests/selftest_m3_debian.c` | E | 保留 cosmopolitan 垫片（残差 18 行） | 审计 hunk 已合入；残差为垫片（28–51 行） |

### 1.2 比对中涉及的非 §6 文件（正式树 M3S–M7 新增或改动，审计未覆盖）

| 文件 | 状态 |
|---|---|
| `src/core/forensics.h` | 保留 M4/M5 增量（残差 201 行）；`fr_open_output_nofollow` 为 `static`，头文件无需改动 |
| `src/config.h` | 保留 M6-B 增量（残差 17 行） |
| `src/core/check_difficulty.c` | 保留 M3S–M7 增量（残差 23 行） |
| `src/core/cp_categories.c` | 保留 M3S–M7 增量（残差 24 行） |
| `src/core/facts.c`、`src/core/facts.h` | 仅正式树有（M3S–M7 新增），未动 |
| `src/vendor/windows/checks.c`、`configs/profiles/cp-win11.conf`、`cp-winsrv.conf`、`win11.conf`、`windows-server.conf` | 仅正式树 M3S–M7 内容，未动 |
| `src/core/guesser.c/.h`、`src/core/schema.c/.h`、`src/vendor/windows/checks_server.c/.h`、`checks_win_a.c/.h`、`checks_win_b.c/.h`、`tests/selftest_m3s_*.c`、`selftest_m4_*.c`、`selftest_m5_*.c`、`selftest_m6_bake.c`、`tests/m7/`、`tool/`、`tools/cosmocc`、`docs/v3-m3s/m4/m5/m6/m7-report.md` | 仅正式树有（M3S–M7 新增），未动 |
| `src/ui.c` | 与快照 0-diff（审计的 `sanitize_terminal` 接入已在正式树；未单独列入 §6） |
| `src/report.h` | 与快照 0-diff（未单独列入 §6） |
| `tests/selftest_m1_templates.c` | 保留 M3S/M5 增量（残差 71 行：win11 35 / server 23 / product_type） |

### 1.3 快照独有文件（不合入正式树）

`docs/review-m1-m3-report.md`（已一字不改拷入正式树 `docs/`，见文首）、`review-verify-baseline.log`、`review-verify-baseline.sh`（审计验证日志与脚本，留快照内，不拷入）。

### 1.4 分片与交叉补丁

- A片 `e03f6f67`：core profile/config/report/detect + main + configs（P0-1、P1-1、P1-2、P2-1–P2-7），2026-12-02 08:03 UTC 完成；12 个 `.c` 文件语法检查 0 警告。
- B片 `8a445250`：forensics 核心（P0-3、P1-12/13/14），08:02 UTC 完成；2 文件语法检查 0 警告。
- C片 `94105514`：txn/util + `tests/selftest.c`（P1-9、P2-3、P2-2 测试、P1-16 测试侧），08:00 UTC 完成；`txn.h`、`util.c` 合入后与快照逐字节一致。
- D片 `7274be32`：`checks.c` + cp19/depth 测试（P1-3/4/5/7/8/16），08:00 UTC 完成；`checks.c` 无 M3S–M7 混入改动。
- E片 `fe67107d`：vendor linux 其余 + Debian/Mint 测试（P0-2、P1-6/10/11/15/17、P2-8/9/10/11），08:00 UTC 完成；4 个产品文件合入后与快照 0-diff。
- G片 `b00e8595`：交叉补丁（P1-6 depth 测试侧、P2-11 夹具、P1-10 `checks.c` 的 `desktop_autologin` 代码+测试、P1-9 `checks.c` 调用点 + Q5 断言），08:02 UTC 完成；`checks.c` 至此 0-diff。
- H片 `020acdb5`：P1-16 最后 2 处测试残差（`test_sysctl_fake_root`、`test_aslr` 假根夹具），08:02 UTC 完成；两文件至此 0-diff。
- F片 `c9e1809f`：cp-win11 覆盖率复核（只读，不改代码），08:04 UTC 完成；结论见 §8，全文在 `~/workspace/ccs-kit-v3-review/cp-win11-coverage-review.md`。
- 协调员终审改动：P1-12 兄弟目录回归用例、终审-1（§3.1）、终审-2（§3.2）。

## 2. 冲突裁决与跳过项（按设计语义，以正式树为准）

### 2.1 P0-1：fix_tier 默认表加载——审计版未接入，M6-B 版为准

审计 P0-1 称“`fix_tier_defaults.conf` 从未被加载”，修复是在 `profile_load_all` 内把同目录默认表作为 builtin-template 层读入。正式树 M6-B 已按设计语义接入了**更广**的实现：`profile_load_all`（a）步最底层调用 `cfg_load_fix_tier_defaults(tdir)`（`src/config.c:294-312`），依次试 `<profiles_dir>/../fix_tier_defaults.conf`、`./configs/fix_tier_defaults.conf`、`/zip/fix_tier_defaults.conf`，缺失静默跳过、解析失败返回 -1（fail-hard）。两者目标一致，M6-B 覆盖面更大（支持自定义 profiles 目录与 baked artifact 回落），故**审计的代码未重复接入**，只补了审计版也缺的一行：`configs/fix_tier_defaults.conf` 的 `[fix_tier_defaults.base]` 段缺 `checks.persistence_cron.fix_enabled = 0`（8→9 项），并移植了 P0-1 回归测试 `test_production_fix_tier_defaults_loaded`。复核结论：M6-B 实现与审计修复语义一致（默认表作为最低 builtin-template 层、缺省语义兜底），无行为冲突。此差异导致终审-1（§3.1），属预期内的语义分叉，已处理。

### 2.2 P2-5：registry 侧“修复”不存在，无物可合

审计报告称 `registry_set_filters` 有一处 registry 侧修复；实测快照与正式树的 `registry_set_filters` 逐字节一致，审计报告所称的修复在快照代码中不存在。`main.c` 侧的相关改动已合入。记为跳过（无物可合），非遗漏。

### 2.3 B片：快照未用变量不移植

快照 `forensics.c` 的 `json_written`/`ndjson_written` 变量在审计版中未被使用，移植会触发 `-Wunused-but-set-variable`（构建零警告门禁），故不移植。

### 2.4 A片两处待确认（已按正式树裁决）

- `tests/selftest_m1_cli.c`：保留正式树 `/* ---- 9. 未知 id 校验（六表） ---- */` 标题（审计补丁删掉了它），残差 2 行。
- `src/config.c` 的 `cfg_load_layered`：保留正式树 M6-B 的 baked/ambient 包装，未用快照的 plain `return cfg_parse_file(path, source);`。

### 2.5 其余保留项（均为正式树 M3S–M7 行为，未改）

- `tests/selftest_m3_debian.c`、`selftest_m2_cp19.c`、`selftest_m2_depth.c` 保留 M6 协调员加的 cosmopolitan `open_memstream` 垫片（`make cosmo` / `make cp-artifact` 的前提）。
- `src/core/txn.c` 残差 3 行为纯格式（`action_desc` 两处 case 同行 vs 分行），无行为差。
- `tests/selftest_m2_forensics.c` 残差含 1 处注释块移位，无内容变（另有终审补强，见 §3.3）。
- `tests/selftest.c` 的 C片注：快照注释“审查 P2”与报告 P1-16 编号不一致，照抄未改编号（见 §7）。

## 3. 终审发现与修复（合入验证第一轮暴露 2 FAIL，全部定位到根因并修复）

合入后第一轮全量验证（§4）跑出 2 FAIL。两处均非合入分片的手误，而是**审计修复与正式树 M3S–M7 代码的交互问题**——快照内无 M3S–M7 代码，故审计验证时无法暴露；这正是全树终审的价值。

### 3.1 终审-1：`test_profile_override_effective:702`——测试期望过期（测试改动）

- 现象：`CHECK(fix_tier_check_enabled("persistence_cron") == 1)` 失败（选 p-b、无 override 时）。
- 根因：测试写于 M1（默认表从未被加载的时代），“缺省开放（归属 base）”是表缺失时的缺省语义。M6-B 接入后，自检在仓库根目录运行，`cfg_load_fix_tier_defaults` 经 `./configs/fix_tier_defaults.conf` 回落必然读入出厂默认表；表中 `persistence_cron` 在 base/cp-core/cp-aggressive/full 各档均为 `fix_enabled = 0`（Q21 默认 audit-only，只审计不修复；表头注释亦明言“generic 等无 override 的画像也藉此表默认禁修”），故 p-b 下正确值是 0，不是 1。快照内该测试通过，只因审计版加载器只看 profiles 目录同级文件、沙箱目录无表可读。
- 修复（测试 only，不改产品行为）：`tests/selftest_m1_profile.c` 该行期望 `==1` → `==0`，并更新注释说明 M6-B 回落加载与出厂默认。p-a 的 override 未泄漏的证据仍在：档位断言（下行 `fix_tier_check_tier(...) == 0`，即 base）不变——若泄漏，档位会是 `FIX_TIER_AUDIT_ONLY`。显式顶层 override 覆盖用例（`==1`，行 710）验证通过，不受影响。
- 定性：M6-B 加载器行为正确（自定义 profiles 目录下仍应适用出厂默认表，否则危险项 Q21 后门 fix 会缺省进入修复候选，与 §5.5 保守默认相悖）；过期的是测试期望。

### 3.2 终审-2：`test_chains_win:1072`——审计 P1-13 脱敏误伤 Windows 反斜杠路径（产品代码修 1 处 + 回归 3 断言）

- 现象：`CHECK(contains(out, "sections=4 (timeline+find-media+startup+procs)"))` 失败；`rule=R3` 与 `object=evil.exe` 两行均通过，说明链存在、只丢了一节。
- 根因：审计 P1-13 让 `fr_add` 对 `path` 与 `detail` 做 `mask_secrets` 脱敏。`mask_secrets` 的 chpasswd 载荷规则（v2 修复引入）在行首匹配 `name:value` 形态时把值遮为 `***`，排除条件只写了值首字符 `/`（`q[1] != '/'`，为 `C:/...` 留的口子），未排除 `\`。M5 取证 procs（Windows）条目的 `path` 是 tasklist CSV 里的反斜杠路径 `C:\Users\athorne\evil.exe`，行首单字母 `C` + `:` + `\` 命中该规则，被改写为 `C:***`；`fr_chain_basename` 取到对象 `C:***`，该条目不再归入 `P:evil.exe` 组，链丢 procs 一节，sections 由 4 降为 3。timeline/find-media 的路径是假根映射的正斜杠绝对路径，不受影响，故只丢一节。
- 修复（产品代码，`src/util.c` 的 `mask_secrets`）：chpasswd 分支加单字母驱动器号豁免——`q - p == 1 && q[1] == '\\'` 时不脱敏（`C:\...`）；多字母名（如 `alice:\secret1`）仍脱敏，`C:/...` 仍由原有 `q[1] != '/'` 排除，UNC 路径（行首 `\`，非字母开头）本来就不命中。改动为分支条件 1 行 + 注释 3 行，不新增分配、不改脱敏意图（`fr_add` 的 P1-13 脱敏仍在；`ui.c` 的 findings 打印同受益）。
- 回归（`tests/selftest.c` 的 `test_mask`，+3 断言）：`C:\Users\athorne\evil.exe` 原样保留、`C:/Users/athorne/evil.exe` 原样保留、`alice:\secret1` 仍脱敏为 `alice:***`。`test_chains_win` 本身即集成回归（修前 FAIL、修后 PASS）。

### 3.3 P1-12 回归用例补强（测试，+2 断言）

B片指出审计的 P1-12 测试区分力弱：5 个文件同处 `/home/searchtest` 一个目录时，旧实现也有 break，limit=1 同样停在 1，测不出新旧差异。终审在 `tests/selftest_m2_forensics.c` 的 `test_search` 内补兄弟目录场景：5 个文件分置 5 个兄弟子目录（`/home/searchtest2/d0..d4/f.txt`），limit=1，断言“共 1 处匹配；已扫文件 1”——旧实现停掉当前目录后仍会继续扫兄弟目录（已扫文件 > 1），新实现停止信号逐层上传、首个匹配后即停。测试 only。

## 4. 验证数字对照表（全部实测，umask 022）

### 4.1 总表

| 项目 | 合入前基线（正式树，2026-12-02 02:56 EST） | 合入验证 run1（终审修复前） | 合入验证 run2（终审修复后，终态） | 审计快照终态（对照） |
|---|---|---|---|---|
| `make clean && make gcc`（-Wall -Wextra -Wpedantic） | exit 0，0 警告 | exit 0，0 警告 | exit 0，0 警告 | exit 0，0 警告 |
| `make selftest` | **5504 PASS / 0 FAIL**（分组口径，`.com` 新鲜；协调员基线实测时 `.com` stale，m6_bake 293、`^PASS` 5230） | 5657 PASS / **2 FAIL**（m6_bake 293，`.com` stale） | **5719 PASS / 0 FAIL**（`.com` 新鲜，m6_bake 350） | 3391 PASS / 0 FAIL（基线 3198，+193） |
| ASan+UBSan detect_leaks=0 | 未单独跑（M6/M7 报告只记 leaks=1） | exit 2（即 2 FAIL），0 sanitizer 错误 | **exit 0，0 FAIL，`^PASS` 5502** | exit 0，0 FAIL |
| ASan+UBSan detect_leaks=1 | 4074 字节 / 142 分配（M6/M7 报告），0 内存错误 | **3767 字节 / 112 分配**（APE 探针跳过），0 内存错误 | **5376 字节 / 153 分配**（APE 探针运行），0 内存错误 | 2753 字节 / 84 分配，0 内存错误 |
| `gcc -fanalyzer` 全量构建 | 正式树合入前未单独测 | 19 告警 | 19 告警 | 17 告警 |
| `make cp-artifact` | rc=0（M7） | exit 2（selftest 门禁未过） | **rc=0**，`dist/ccs-audit-cp-debian.com` 5,277,318 字节 + `manifest.json`（manifest 内自检行 0 FAIL） | —（快照无此目标验证） |
| `make cosmo` | rc=0（M6） | 未跑 | rc=0 | — |

注：run1/run2 的 ASan leaks=1 stdout 尾部丢失为 ASan/LSan 已知表现（检出泄漏后 `_exit` 不冲刷 stdio，约 2300 字节缓冲丢失；审计报告 §1.1 同款说明），以 detect_leaks=0 全程 exit 0、0 FAIL 为准。run1 的 `make selftest` 是 `make clean` 后 `.com` stale 的状态（m6_bake 293）；run2 先 `make cosmo` 再自检（m6_bake 350），与 5504 基线的口径一致。

### 4.2 run2 分组数字（5719 PASS / 0 FAIL）

| 组 | 结果 | 组 | 结果 |
|---|---|---|---|
| 主 selftest | 477/477 | m2_mint | 148/148 |
| selftest_linux2 | 232/232 | selftest_m2_cp19 | 235/235 |
| selftest_linux3 | 495/495 | selftest_m2_depth | 97/97 |
| win | 38/38 | selftest_m3_debian | 349/349 |
| compat | 179/179 | m3s_server | 202/202 |
| selftest_m1_scenario | 59/59 | m3s_roles | 307/307 |
| m1-templates | 299/299 | selftest_m4_forensics | 118/118 |
| m1_profile | 166/166 | selftest_m4_guesser | 64/64 |
| m1_detect | 119/119 | selftest_m4_win_a | 500/500 |
| m1_report | 82/82 | selftest_m5_deep_forensics | 201/201 |
| selftest_m1_fixtier | 122/122 | selftest_m5_guesser_deep | 27/27 |
| selftest_m1_cli | 95/95 | selftest_m5_win_b | 500/500 |
| selftest_m2_forensics | 99/99 | selftest_m6_bake | 350/350 |
| selftest_m2_shared | 159/159 | **总计** | **5719 / 0，SKIP 0** |

### 4.3 计数口径说明（+215 的分解）

5504 → 5719，+215，分解如下（0 FAIL 为硬标准，浮动已解释）：

- **审计 +193**：快照 3198 → 3391 的全部新增断言。逐组核对：审计终态分组（主 474、linux3 495、m1_profile 166、m1_detect 119、m1_report 82、m1_cli 95、m2_forensics 97、m2_shared 159、m2_cp19 235、m2_depth 97、m3_debian 349）与正式树 run2 对应分组逐项一致（除下述终审补强涉及的两组外）；快照 245 个测试函数全部在正式树中，一个未丢（函数名集合比对）。
- **终审补强 +5**：P1-12 兄弟目录回归 +2（m2_forensics 97→99）、mask_secrets 驱动器号回归 +3（主组 474→477）。
- **其余 +17**：合入适配与循环断言放大。证据：§6 测试文件语句数与快照差仅 +5（终审补强；`selftest.c` CHECK 483→486、`selftest_m2_forensics.c` 97→99，其余 10 文件 CHECK 数不变）+ M3S–M7 在共享测试文件内新增的断言语句（如 `selftest_m1_templates.c` 的 `M1_CHECK` 77→84）与循环断言随模板/注册表规模执行次数增加（templates 测试对模板名数组做循环断言，M3S 新增 win11/winsrv 模板使同一语句执行更多次）。无审计断言丢失。

## 5. Sanitizer 与 fanalyzer 逐条复核

### 5.1 ASan+UBSan：0 内存错误；泄漏归因

- 三轮 leaks=1 运行均无任何 sanitizer 错误报告（无 heap-buffer-overflow / use-after-free / SEGV / UBSan runtime error）；detect_leaks=0 全程 exit 0、0 FAIL。
- 泄漏数对照：合入前 4074 字节 / 142 分配 → run1（APE 探针跳过）3767 / 112（**−307 / −30，合入本身减少泄漏**，与审计在快照上的 −32% 方向一致）→ run2（APE 探针运行）5376 / 153。
- run2 比 run1 高 +1609 / +41，全部来自 m6_bake APE 探针组（run2 先 `make cosmo`，`.com` 新鲜，探针运行；run1 `.com` stale，探针跳过）。全展开栈（`fast_unwind_on_malloc=0`）定性：`spath tests/selftest_m6_bake.c:58` 出现在 66 个泄漏栈、`run_m6_bake_selftests` 帧 68 次——M6-era 测试脚手架（`spath` 经 `str_fmt` 分配后不释放）与 pack/schema 路径的小字符串泄漏，非合入引入。
- 审计报告 §1.1 的通过标准“泄漏数不高于 2753 字节 / 84 分配”在正式树上**不可直接达到**：2753 是 M3-only 快照的终态；正式树含 M3S–M7 代码（guesser、schema、Windows 检查、bake 测试），其自身泄漏约 1014 字节 / 28 分配（run1 口径：3767−2753），审计从未覆盖。合入未新增泄漏点（终审 3 处改动均不新增分配：`util.c` 为分支条件；测试改动 free 其 `mask_secrets` 结果；P1-12 用例 free 其临时串）。剩余泄漏为既有（v2 + M3S–M7），超出本次范围，未修；与 M6/M7 报告“4074 字节既有泄漏未修”的口径一致（合入后该数已降至 3767，APE 口径）。

### 5.2 fanalyzer：19 告警，逐条定性

| 位置 | 条数 | 内容 | 结论 |
|---|---|---|---|
| `src/core/detect.c:402`（`detect_select`） | 1 | `cr->cond_hit[j]` 可能 NULL 解引用 | **误报**（审计已知，M1 误报）：循环仅在 `n_top > 0` 时执行，此时 `n_cond > 0`，`cond_hit` 必已分配 |
| `src/engine/posix.c:278`（`run_argv`） | 7 | `inp/outp/errp/xpipe` 文件描述符泄漏 | v2 既有（子进程路径的 fd 管理，M1–M7 未改）；不修 |
| `src/util.c:671/697`（审计终态位置；合入后因终审-2 加 5 行，移至 676/702） | 2 | `dec` 泄漏 | v2 既有；审计已复核为误报（`b64_decode` 失败路径全 free，`*out` 不写，调用方 `dec` 恒 NULL）；LSan 亦无对应泄漏；不修 |
| `tests/selftest.c`（586/600/1543/1573/1617/1687/1690） | 7 | 测试代码 NULL `ms` 的 `fclose`、possibly-NULL `tf`、`dup2` | v2 既有测试代码；不修（审计报告所称“6 条”实为 7 个行号，计数笔误，此处按实测 7 条） |
| `tests/selftest_m3s_roles.c:866-867` | 2 | `profile_ev(...)[0]` 可能 NULL 解引用 | **M3S-era 测试代码新增**（审计快照无此文件）：同类误报——前两行已 `CHECK(... != NULL)`，且该 EV 出厂值留空时返回 `""` 而非 NULL；自检通过；不修 |

总计 19 = 审计 17（同类同位置，无新增）+ M3S 测试代码 2 条。无产品代码新增告警；终审-2 的 `util.c` 改动未产生新告警（仅既有 2 条位置平移 5 行）。

## 6. 终审结论

### 6.1 审计 31 项修复在正式树生效核对

- **P0×3**：P0-1 默认表加载——M6-B 等价实现在生产路径生效（§2.1）+ 表补行 + 回归测试通过；P0-2 deb822 stanza 保留修复——`checks_debian.c` 与快照 0-diff，`debsrc_bad_stanza` 整段注释机制在位；P0-3 取证报告输出 nofollow——`fr_open_output_nofollow`（0600）在位。
- **P1×17**：标志物抽查全部在位：`F_DISABLED`（report/ui/main/registry）、`txn_queue_fs_write_nofollow` / `_mode`（0600 记录文件调用点 `checks.c:727`）、`ccs_split_colon`（pw_load 与两处 group 解析）、`ccs_ssh_key_authorized`（scan/fix 两侧）、Q21 netcat 旧函数 `cron_content_has_nc_backdoor` 已删（无残留引用）、GDM `gdm_is_debian` 每文件恰 1 个定义（`checks.c:4454`、`checks_v2s.c:417`）、`sysctl_current` 经 `RP()` 读假根、20auto-upgrades/minlen/faillock/sshd Include/listening_ports/AppArmor/find-media/EV codename 等 hunk 均随文件 0-diff 或保留增量合入；测试侧 P1-6/P1-12/P1-16 残差由 G/H 片补齐，终态相关文件 0-diff。
- **P2×11**：`check_difficulty` 接入 checklist footer、`mask_secrets` 覆盖补齐、show-config、注释与算术修正（实测 cp-mint 118 / cp-debian 112 / general-linux 106）、`empty_password_accounts` fail-closed、空 `debian_version`、NFS 括号空格、PASS_MIN_DAYS over-limit 夹具等，随文件合入；CWD 回落硬门禁仍为警告（见 §7）。
- **计数链**：M1 1919 → M2 2803 → M3 3198 → M3S 3670 → M4 4355 → M5 5154 → M6/M7 5504 → 合入终态 5719，单调自洽；CP19 夹具 `m2_cp19` 235/235（22/22 项）相符。

### 6.2 M3S–M7 新代码抽查（同类问题）

- **nofollow 写路径**：M3S–M7 新增文件（`guesser.c`、`schema.c`、`checks_win_a.c`、`checks_win_b.c`、`checks_server.c`）中无任何 `fopen("w"/"wb")` / `atomic_write` / `txn_queue_fs_write` 调用——只读检查 + 内存内 schema/guesser，无写路径可跟随符号链接。pack/bake 写路径在 M6 既有代码中，合入未动。
- **fail-closed 错误处理**：抽查 `schema.c`（`schema_validate_loaded` / `cross_field_checks` / `check_inherits_cycle`，见 §5.1 泄漏栈）与 Windows 批 A/B 的 EV 缺省处理，未见 fail-open 模式新增；`test_custom` umask 0007 段错误仍为 v2 前置缺陷（见 §7），与 M3S–M7 无关。
- **测试 always-green**：终态自检 5719 PASS / 0 FAIL，SKIP 0；ASan leaks=0 全程 0 FAIL；`make cp-artifact` 门禁通过。合入验证第一轮的 2 FAIL 已定位根因并修复（§3），非偶发 flaky——run2 与 ASan leaks=0 两次全程均 0 FAIL。

### 6.3 终审结论

合入与终审**通过**。正式树处于可交付状态：构建零警告、自检 0 FAIL、sanitizer 0 内存错误、fanalyzer 无产品代码新增告警、`cp-artifact` 跑通。剩余项全部记入 §7 待确认，无行为不确定项被擅自改动。

## 7. 待确认清单（未改行为，需主控/用户定夺）

### 7.1 需用户定夺（已列入晨间汇报）

1. **M7 实测**：CP19 TR2 Debian 12 训练镜像 + 官方 Answer Key（2026-12-01 18:12 已问过一次，未催）；即使镜像送到，本机无虚拟化，须在他机或云主机执行。harness、对照表、验收模板已就绪（`tests/m7/`）。
2. **cp-win11 35 vs 58±5**：是否补检查（见 §8；复核结论：58 在设计清单口径下不可达，上限 56；补 21 项也证明不了多拿分）。
3. **`--bake-marker` 是否进默认 `cp-artifact` 产物**（现为 opt-in）。

### 7.2 审计遗留（沿用审计报告 §4，不改行为）

4. **CWD 回落硬门禁**：`profile.c:167` 注释仍写“M6 pack 布局就绪后应删掉本回退或改走与配置同款的信任校验（审查 P2，待确认）”；实测 M6 已完成但回退仍在、root 下仅警告。是否删回退或加信任校验，待定。
5. **Q9 trio 的 "notify" 含义未解**（M2 已知限制，M3–M7 未解）。
6. **Q22 `Match` 块未实现**；find-media 残差（bmp/webp/exe 等回退粗分类）；独立 `Bearer <token>` 不脱敏（by design）；`checks.<id>.difficulty` 键只写不读。
7. **审计 P2-9 原文无法恢复**（审计报告已记待确认）。
8. **`test_custom` umask 0007 段错误**：v2 前置缺陷（夹具 0660 被信任校验拒绝后 `registry_find` 返回 NULL 未判空），验证一律用 umask 022；本次未修。
9. **自检 `selftest.c` 注释编号**：快照注释“审查 P2”与报告 P1-16 编号不一致，合入时照抄未改（文字问题）。
10. **fanalyzer 19 条与泄漏**：17 条审计已知 + 2 条 M3S 测试代码（§5.2）；泄漏 run1 口径 3767/112、APE 口径 5376/153（§5.1），均为既有，未修。
11. **Windows 语义均为 fake-root 验证**，无真机验证（M7 实测亦只覆盖 Debian）；`cosmocc` 上游无官方 sha256（记录值为下载后实测值）。

## 8. cp-win11 覆盖率复核（F片，只读分析，未改代码）

全文：`~/workspace/ccs-kit-v3-review/cp-win11-coverage-review.md`（快照树外、正式树外）。

### 8.1 现状（三重验证：win11.conf 计数 + 注册表注释 + 二进制实测）

- **cp-win11 启用 35 项** = 共享基线 20 项（v2，`checks.c`）+ 批 A 8 项（M4，全 BASE）+ 批 B 7 项（M5，3 DEEP + 4 MID）。`show-config --profile cp-win11` 实测 `effective_enabled_checks` 恰为这 35 个 id；另有 22 条 EV + 4 条 `fix_tier_override`（audit-only）。
- 注册表 Windows 表 **38 项**（`list-checks --platform windows` 实测“共 38 项”）。38−35=3 项未启用，全是 Server 角色项（`win_server_role_baseline/services/hardening`），仅 cp-winsrv 启用（23 项）；设计 §3.7 明文禁止拿它们凑进 cp-win11。

### 8.2 58 目标构成与 23 项缺口分类（核心发现）

- **58 = 41（§1.2 的 v2 基线）+ 17（§3.7 新表，恰好 17 行）**，区间 53–63；**4 项升级不计入 58**（设计原文“另有…升级”，“升级而非新增”）。
- **23 = 2 + 19 + 2**：
  - **(a) 全新检查 21 项**：§3.7 新项未做的 2 项（`win_scenario_baseline` 只读汇总、`win_proxy_hosts_policy` 约一半与 `win_hosts_hijack` 重叠）；v2 基线 41 项中从未实现的 **19 项**（`smb_signing`、`wdigest`、`lsass_ppl`、`anon_access`、`remote_registry`（部分：deny-list 内有）、`autoplay`、`smartscreen`、`remote_assist`、`ps_logging`、`eventlog_retention`、`defender_hardening`、`print_hardening`、`winrm_hardening`、`vbs_credguard`、`asr_rules`、`bitlocker_status`、`user_rights`、`interactive_logon`、`firewall_logging`）。缺口集中在 Access control（15 项设计 id 仅 1 项完整实现）与 AV hardening；按 §5.3 它们多属 `cp-aggressive`/`full`、默认 audit-only 面。
  - **(b) 4 项升级，计数贡献 0**——且实测发现 **M3S/M5/M6/M7 报告“4 项未做”的说法与代码不符**：`win_hosts`（只删 watchlist 命中行、FS_WRITE 带备份）、`win_autologin`（`AutoAdminLogon=0` + 删 `DefaultPassword`）、`win_defender_exclusions`（`Remove-MpPreference` + allowlist）的修复机制在 v2 `checks.c` 中已存在，`win_name_resolution` 与 `netbt_nodetype` 也已合并为 `win_llmnr_netbios`。真正未做的只是残差（凭据删除前提示、场景豁免 EV、`NodeType` 值、真机验证）。建议主控把“4 项未做”修正为“残差未闭合”，否则工作量会高估。
  - **(c) 口径争议 2 项**：41 这个基数已被实测证伪（注册表实为 20 项），且 §3.6 表自算只有 38 个 v2 id（漏 `audit_policy`/`eventlog_retention`/`rdp_nla`）；合并/拆分净效应 −2（3 对合并 −3，`password_policy` 拆分为 2 项 +1），**即使 21 项新检查全做也只能到 56，离 58 还差 2 项设计未点名的检查**。按 53 下限算缺口是 18，不是 23。

### 8.3 工作量估计（类比 M4/M5 实际产出）

- 批 A：8 项 ≈ 实现 1787 行 + 测试 1010 行 + 464 断言，自检总增量 +685；批 B：7 项 ≈ 实现 2285 行 + 测试 1567 行 + 500 断言，总增量 +799。单位成本约 223–326 行实现/项、126–224 行测试/项、58–71 断言/项。
- **21 项新检查**：实现约 4,700–6,800 行 + 测试约 2,600–4,700 行 + 断言约 1,200–1,500 条，自检 5719 → 约 6,900–7,200（+22–27%），约当 2 个 M4/M5 量级的批；deep 项须 §5.5 终审 + 变异自证。4 项升级残差每项 <100 行。2 项未点名缺口无法估算，须先立项。
- **连带影响**：至少 5 处测试文件把 35/38 写死为常量须同步更新；`list-checks` 38→59、`show-config` cp-win11 35→56；`cp-artifact` 默认产物（cp-debian）不受影响；**cp-debian 的 CP19 对照零影响**；M7 实测方面新增项同样只能 fake-root 验证，且 Win11 没有任何 CP19 式对照表，无法换算成分数。

### 8.4 结论要点（不决策，只摆事实，供用户定夺）

- 补齐收益是公开类别覆盖更全 + 数字进入 53–63 区间，但新增项多为 audit-only，cp-core 一键修复能力几乎不增加；且 §7.5 精确期望值表全是 Linux/Debian 例、CP19 黄金锚点只有 Debian，**补 23 项无法证明多拿一分**——北星是真实镜像对照分数，不是数字本身。
- 不补的合理性：§3.7 高价值 15/17 项已做完；58 本身在设计清单口径下不可达（上限 56）；取 53 下限则缺口只有 18。
- 选项（F片列出，供定夺）：A 只做升级残差 / B 只做 2 项新项到 37 / C 全补 21 项到 56 / D 再立 2 项未点名到 58 / E 冻结 35。提请用户定夺四事：目标数取 58、53 还是 56；做 (a) 的 21 项中的几项；4 项升级残差是否做及报告表述是否修正；56→58 的 2 项是否立项。
- 附：审计报告 §3“cp-win11/cp-winsrv 尚无 expected_values”已部分过时（M4/M5 已填 22 条 EV、M3S-B 已填 cp-winsrv 的 4 条）。复核未重新编译、无 git 历史可断代 fix 函数写入时间、全部 Windows 语义无真机验证（见复核附录 B）。

## 9. 文件位置

- 本报告：正式树 `docs/merge-review-m1-m3-report.md`。
- 审计报告原文：正式树 `docs/review-m1-m3-report.md`（md5 与快照一致）。
- cp-win11 覆盖率复核全文：`~/workspace/ccs-kit-v3-review/cp-win11-coverage-review.md`。
- 验证日志（/tmp，易失）：`/tmp/merge-verify/merge-verify.log`（run1）、`/tmp/merge-verify/merge-verify2.log`（run2）、各阶段子日志 `/tmp/merge-verify/*.log`（gcc/selftest/asan/fanalyzer/cpartifact）。
- 审计快照（只读参考）：`~/workspace/ccs-kit-v3-review/`（含 `docs/review-m1-m3-report.md`）。
