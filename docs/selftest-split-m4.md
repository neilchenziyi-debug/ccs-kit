# selftest 拆分：selftest-runtime / selftest-source（M4）

审查：`docs/review-v3-deep3-2026-12-06.md` §三 M4。分片 C 实现；完整分桶表见
`tests/selftest.c` 顶部“M4 runtime/source 分桶表”与 `tests/selftest.h`。

## 子命令

| 子命令 | 跑什么 | 适用场景 |
|---|---|---|
| `selftest`（不变） | 全量，CI 兼容 | 仓库内原生构建 |
| `selftest-runtime` | 仅 runtime 组 | artifact 内、隔离目录、靶机 |
| `selftest-source` | 仅 source 组 | 仓库内（须完整源码树） |

source 组运行条件：**原生构建**、CWD 下 `configs/cp-debian-baked.conf`、
`configs/fix_tier_defaults.conf`、`configs/profiles/`、
`configs/profiles/generic.conf` 四标记齐全，**且**非 baked artifact
（`/zip/ccs-audit.conf` 不存在，与 `src/core/profile.c` 同一判定）。
任一条件不满足，source 组逐组打印 `SKIP-GROUP <名> (baked artifact:
…)`、`SKIP-GROUP <名> (no source tree: …)` 或 `SKIP-GROUP <名> (APE
build: …)`，不执行、不计 FAIL。APE 构建（`__COSMOPOLITAN__`）下
source 组一律跳过：APE 移除了 `./configs/profiles` CWD 回退
（Critical-1 信任边界），即使树在场也无法按 source 组预期加载出厂
模板——仓库内 `.com` 全量实测在 `m4_win_a`/`m5_win_b`（22+26 FAIL，
`test_fix_tier`）、`m6_bake`（27 FAIL，`test_fixtier_production`）、
`m1_cli`（6 FAIL，8b generic 回落）、`b_profile`（`strcmp(NULL)`
崩溃）失败；改回退属信任边界决策、改用例属测试逻辑，均不在 M4
范围内，故 APE 构建下整组跳过，原生 `make selftest` 保留全覆盖。
`selftest-runtime` 下 source 组一律跳过（原因行注明是模式分流），
`selftest-source` 下 runtime 组一律跳过。主组（`selftest.c` 内）属
runtime，`selftest-source` 下整组打印 `SKIP-GROUP main` 跳过。

## 分桶（依据摘要）

source 组（15 组）满足任一即划入：(a) 直读 CWD 相对源码树文件且无
自带 SKIP 保护；(b) 以沙箱 `CCS_AUDIT_PROFILES_DIR` + `profile_load_all`
跑用例，在 baked artifact 内被 fail-closed 拒绝。
`m1_templates`、`m1_profile`、`m1_fixtier`、`m1_cli`、`m3_debian`、
`m3s_server`、`m3s_roles`、`m4_win_a`、`m5_win_b`、`m6_bake`、
`fix20251205_crit1`、`fix20251205b_profile`、`fix20251205b_header`、
`fix20251205c_schema`、`win11_e`。其余全部为 runtime 组（含主组；`win11_c/d/f` 的源码锁
子测自带 SKIP 保护，`shardd` 的 dist 探针自带新鲜度 SKIP，`compat`
未强制引擎时整组 SKIP）。

平台分桶（Linux-only / POSIX-generic / host-independent / Windows-only，
P1-4）与本分桶正交，同时生效。

## SKIP 汇总口径

总行 `SKIP` = 主组 `g_skip` + 全部子组 `*_selftest_skips()` 之和。
每组在既有 `*_selftest_failures()` 旁新增一行 `*_selftest_skips()`
取数器（返回本组文件内 static `g_skip`）；无 skip 计数器的组恒为 0
（`m1_profile`、`m1_templates`、`m1_cli`、`m1_scenario`、`m1_report`、
`m2_shared`、`m2_mint`、`m2_cp19`、`m2_depth`、`m3_debian`、
`linux2`、`linux3`、`win`、`winengine`）；`compat` 整组 SKIP 时计 1
（与 `high1`/`minor12` 的 `_WIN32` 桩里 `SKIP-GROUP` 计 1 同口径）。
整组 `SKIP-GROUP` 行本身不计入总数——它不是某组输出的 SKIP 数。
核对口径：总行 SKIP 数 = 各组汇总行 SKIP 之和 + 整组 SKIP 打印数
（标准构建下只有 `compat` 的 `#else` 分支这一种）。

设计决定：没有用“数输出行”汇总（脆弱）；也没有改各组 SKIP 宏的
记账方式（各组仍用自有 static 计数器 + 宏，只在旁加一行取数器，
不改任何检查/断言逻辑）。

## D4-P1-10 附录（2026-12-07，worker E）

上文“整组 SKIP-GROUP 行本身不计入总数”是 D4-P1-10 的根因：
隔离 `selftest-source` 以 0 断言、exit 0 结束，操作者极易误读为
“通过”。现改：

- 总行增加 `SKIP-GROUP <n> 组` 计数（`g_skip_group`，本次实际打印
  的 `^SKIP-GROUP` 行数；平台 notice 与 source 门禁只在输出到
  stdout 时计数，回归自检用 tmpfile 取文本时不计；各子组 `_WIN32`
  桩内打印经 `ccs_selftest_note_skip_group()` 记账）。核对口径：
  总行组数 = `./ccs-audit selftest | grep -c '^SKIP-GROUP'`。
  树内原生全量跑应为 0 组，CI 对此断言（`.github/workflows/ci.yml`
  的 linux/sanitizers job）。
- 任一模式下无一组执行（`g_groups_run==0`）时返回非零并打印醒目
  警告“未执行任何断言……本次运行不是‘通过’”。`OS_OTHER` 早停
  分支除外：它已明确打印“不适用”并返回 0，那是“不适用”不是
  “通过”。
- APE 下 source 组跳过的原因行注明“底层错位仍未修”（APE 移除
  CWD 回退后 source 组无法按预期加载出厂模板，见上文 source 组
  运行条件；改回退属信任边界决策，不在本轮范围）。

实测（2026-12-07，Linux 原生，umask 022）：树内 `selftest` 总行
`SKIP-GROUP 0 组`、FAIL 0；`selftest-source` 35 组、FAIL 0；
`selftest-runtime` 15 组、FAIL 0；隔离空目录 `selftest-source`
50 组、警告、退出 1；隔离 `selftest` 15 组、退出 0。以上组数与
`grep -c '^SKIP-GROUP'` 逐一核对一致。

## 非支持平台

`run_selftests_mode` 启动时若平台检测为不支持（P1-4 mode 2，
`OS_OTHER`，如 macOS/Darwin），开头直接打印

```text
selftest: 平台不支持，selftest 不适用（host: Other）
```

并返回 **0**，不建沙箱、不跑任何组。返回 0 的理由：selftest 的返回
约定是“失败个数”，此处 0 个断言失败；“不适用”不是“失败”，返回
非零会让 `make selftest`/CI 在无错的宿主上失败，并把“不适用”与
“损坏”混为一谈；调用方凭输出文本即可区分“通过”与“不适用”。

## 验证记录（分片 C，2026-12-06，Linux，root，umask 022）

基线（改动前，`make selftest`，仓库内原生）：0 FAIL，总 SKIP 0。

隔离复现（改动前，三件产物各拷入空目录跑 `selftest`）：

- baked `dist/ccs-audit-cp-debian.com`：646 FAIL（主 0 + 扩围 646），
  总 SKIP 2；最大头 `m1_templates` 284 FAIL。
- 原生 `./ccs-audit`：在 `b_profile` 崩溃（退出 139）。
- 普通 APE `./ccs-audit.com`：同上，在 `b_profile` 崩溃（退出 139）。

崩溃根因（既有，未修，见 `tests/selftest.c` 顶部 M4 备注）：
`b_profile` 的 `test_shipped_templates_auto_select` 在
`profile_selected_name()==NULL` 时仍 `strcmp(NULL)`；分桶跳过后
不再触发。

改动后（最终产物：`make gcc` / `make cosmo` 均 EXIT 0、零警告；
`make cp-artifact` EXIT 0，新 baked 件
`dist/ccs-audit-cp-debian.com` 5,370,944B，sha256
`d94efdce…31773483`）：

- 仓库内 `make selftest`（原生，`.com`/dist 件均新鲜）：EXIT 0，
  0 FAIL，总 SKIP 0（`m6_bake` APE 探针与 `shardd` dist 探针均跑
  通，无 SKIP）。件 stale 时 SKIP 为 3–4（探针自带 SKIP），总行与
  各组汇总行一致。
- 仓库内 `selftest-runtime`（原生）：EXIT 0，0 FAIL，总 SKIP 3
  （首跑曾见 `test_instance_lock` 2 FAIL 偶发抖动，系全局锁
  `/run/ccs-audit/instance.lock` 的既有竞态，与改动无关，重跑通
  过；`make cp-artifact` 门禁亦曾因此失败一次，重跑通过）。
- 仓库内 `selftest-source`（原生）：EXIT 0，0 FAIL，31 行
  `SKIP-GROUP`（主组 + 30 个 runtime 组）；source 组全跑通
  （`m1_fixtier` 122、`m1_cli` 95、`m3_debian` 349、`m4_win_a`
  579、`m5_win_b` 500、`m6_bake` 350、`crit1` 55，均 0 FAIL）。
- 仓库内 `./ccs-audit.com selftest`（APE，树在场）：EXIT 0，0 FAIL，
  总 SKIP 15，15 行 `SKIP-GROUP … (APE build: …)`。未加 APE 门
  之前同一命令为 82 FAIL + `b_profile` 崩溃（退出 139），见上。
- 隔离空目录（各拷入一件产物，`selftest` 与 `selftest-runtime`
  各一遍，共 6 跑；日志 `verify-logs/iso-after/*.log`）：**全部
  EXIT 0、0 FAIL**。15 行 `SKIP-GROUP`，原因行按件区分：原生/
  普通 APE 件为 `no source tree`，baked 件为 `baked artifact`；
  runtime 模式下为 `selftest-runtime: source 组`。SKIP 逐跑核对：

  | 场景 | 总 SKIP | 明细（主 + 各组 + compat 整组） |
  |---|---|---|
  | 原生 `./ccs-audit` | 4 | 主 0 + `shardd` 3 + `win11_f` 1 + compat 0 |
  | 普通 `./ccs-audit.com` | 18 | 主 2 + 高1 6 + 高2 2 + term 1 + minor12 2 + `shardd` 3 + `win11_f` 1 + compat 1 |
  | baked `dist/…com` | 19 | 主 2 + 高1 6 + 高2 2 + term 1 + minor12 2 + `shardd` 4 + `win11_f` 1 + compat 1 |

  （baked 件 `shardd` 为 4：空目录下 dist 探针整组 SKIP；其余
  数与各组汇总行逐项相符。）
- 非支持平台早停：本机无法跑真实 macOS，改动后用进程内注入
  （`eng_probe_inject_os(OS_OTHER)`）的链接探针验证：输出上行文本，
  返回 0（见分片汇报）。

未解决：`b_profile` 的 `strcmp(NULL)` 潜伏崩溃未修（只分桶绕过，
且 APE 门使 `.com` 下不再触发；原生仓库内因模板可加载亦不触发，
但隔离原生件曾因它崩溃——现 source 组跳过后不再触发）；
`test_instance_lock` 全局锁偶发抖动未修；macOS 真机早停未实测
（仅注入探针验证）；BSD（mode 1）行为未重验（无 BSD 宿主）。
