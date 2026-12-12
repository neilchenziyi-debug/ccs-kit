# 修复报告 2026-12-09i：默认 ASan 下 20 个 pack FAIL（既有泄漏）

- 轮次：ASan pack 泄漏单项修复（用户 2026-12-09 16:59 要求修好）
- 基线：6926372（emit_node 修复点）
- 报告日期：2026-12-09（UTC）
- 状态：已修复、已验证、已提交（a348336）；未单独打包——与 deep7 修复合为一个包交付（见 fix-report-2026-12-09j.md）

## 1. 问题与复现

默认 ASan 配置（leak 检测开启）下自检失败；CI 口径（`detect_leaks=0`）下全过。

修前复现（`~/workspace/v3-fix-i/post-selftest-asan.log`，17:34，修前树）：

- `FAIL` 20 行，`SELFTEST_RC=1`
- `SUMMARY: AddressSanitizer: 8775 byte(s) leaked in 216 allocation(s).`
- 20 个 FAIL 全部是子进程断言（`rc == 0` 及其输出断言），分布在
  `test_p1_11_guesser_tiny_budget`、`test_p2_17_watch_runtimes`、
  `test_p1_2_scan_runtimes_polluted_env`、`test_p1_4_truncated_cluster_window`、
  `test_p1_5_mid_link_refused` 等组：这些测试以子进程方式调用 `ccs-audit`，
  泄漏的进程在退出时被 LSan 以 rc=1 杀死，于是断言变红。
  泄漏本身不在测试代码里，而在被调进程的退出路径上。
  泄漏栈顶以 `xmalloc`/`str_fmt` 为主，并有一处直指修前 `src/main.c:2756`
  （选项解析区）。

修法原则：修掉泄漏本身，不改配置、不在测试里关 leak 检测。
本轮没有以“有意不释放的进程生命周期内分配”为由保留任何泄漏点，
也没有改动任何测试口径。

## 2. 泄漏点清单与改动

工作树共 55 个文件，+1059/−799。分四个泄漏族：

### （1）`src/main.c`：`main()` 参数解析的自有分配（分片 A）

- `opt.pos` 数组与 6 个 `split_csv` 结果（`only`/`skip`/`overridden`/
  `excluded`/`disable`/`undismiss`，元素是 `strdup` 的 token）从不释放；
  同一选项给两次时第一次的向量也被覆盖泄漏；`main()` 全部退出路径都是
  裸 `return`，没有任何清理点。
- 改动：新增 `options_free()`（释 `opt.pos` 数组本体与 6 个 split_csv
  向量——元素逐个 free 再释数组；其余 `opt` 字段指向 `argv`，不是自有
  分配，绝不 free）；新增 `replace_strvec()`（重复选项先释旧向量再覆盖）；
  `main()` 全部退出路径收敛到单一出口（`rc + goto out`），`out` 处统一
  `options_free(&opt)` + `free(undo_paths)`。

### （2）测试 `spath()` 返回值（分片 B，最大单项）

- 各测试文件的 `static spath()` 返回 `str_fmt()` 分配的堆字符串，
  983 处调用点基本都不 free；默认 ASan 下 LSan 报 128 块 / 5786 字节。
  逐调用点加 free 改不动也容易漏。
- 改动：集中登记表（`tests/selftest.c`，`tests/selftest.h` 声明）：
  `spath_register(p)`（各文件 `spath()` 返回前登记）、
  `spath_release(p)`（已有 `free(spath 结果)` 的调用点改调本函数：
  在表中先摘除再 free，未在表中也照常 free，是 `free()` 的安全代用品）、
  `spath_free_all()`（`run_selftests_mode()` 返回前调一次，释放全部仍在
  表中的结果；可重复调用）。登记表本身随 `spath_free_all()` 一起释放，
  不产生 LSan 泄漏。51 个测试文件机械转换（`#include "selftest.h"` +
  `spath()` 登记 + `free` → `spath_release`），无断言改动。

### （3）`src/vendor/linux/checks.c` / `checks_v1.c`：fix 侧排队后的调用方副本

- 十余处 `fix_*` 在 `txn_queue_run_steps`/`txn_queue_validate_steps`/
  `q_step`/`q_step2`/`q_step3`/`q_step4` 排队后，调用方自己 `xmalloc` 的
  argv 数组与 `xstrdup`/`rp_alloc`/`str_fmt` 的元素串从不释放，
  旧注释写的是“进程短命，可接受”。
- 改动：txn 已深拷贝 argv 数组与每个字符串，排队返回后调用方释放自己的
  副本（字面量元素不释放，只释放数组本体或堆串，逐处按元素来源核对）：
  `fix_users`、`fix_permissions`、`fix_setuid`、`fix_sysctl`、
  `v2_queue_chmod`、`v2_queue_svc_enable`、`fix_aslr_enabled`、
  `fix_ctrl_alt_del_disabled`、`fix_sudoers_hardening`（checks.c）；
  `fix_hidden_users`、`fix_grub`、`prohib_collect`、
  `fix_prohibited_software`、`fix_persistence_shell`、`fix_apt_sources`、
  `fix_fail2ban`、`media_collect`、`fix_symlinks`（checks_v1.c）。
  其中 `prohib_collect`/`media_collect` 两处是“kept 接管元素串、原数组
  本体不再被引用”的数组本体释放。

### （4）`src/core/schema.c`：`check_inherits_cycle` 成环路径

- 成环 `break` 时，本轮新 `xstrdup` 的父名 `cur` 尚未存入 `seen`，
  下面的释放循环够不到它，泄漏。
- 改动：`break` 前 `free(cur)`。首轮 `cur` 是借用的 `names[i]`，
  首轮 `seen` 为空不可能成环，故此处 `cur` 必为堆串（已按代码核对）。

### 回归覆盖

本轮未新增命名测试组——回归网就是验收标准本身：默认 leak 检测开启的
全量 ASan 自检（0 FAIL、0 LSan 报错即为通过），外加 ASan 二进制下的
CLI 子进程抽查（第 4 节）与 `ci-list-checks` / `cli-smoke`。
若未来再引入同类泄漏，同一道门禁会立刻变红。

## 3. 验证结果（本机，umask 022）

集成验证链 `~/workspace/v3-fix-i/integrate-verify.sh`，日志
`~/workspace/v3-fix-i/integrate.log`（9 步全过）：

| 检查 | 结果 |
|---|---|
| `make gcc`（clean 重建） | rc=0，**警告 0 条** |
| `make selftest`（原生） | rc=0，**0 FAIL**；SKIP 6（集成链 run；复核 run 为 SKIP 2，SKIP 数随运行环境浮动，FAIL 恒为 0） |
| ASan 默认 leak 检测 `selftest` | rc=0，**0 FAIL**；9539 个 `^PASS` 行，SKIP 7；`SUMMARY: AddressSanitizer` 0 条、`ERROR: LeakSanitizer` 0 条 |
| ASan 二进制子进程抽查（`--only`/`--skip` 重复选项、`--skip` 未知 id、`scan --json`） | 4 次调用 `LeakSanitizer` 行数均为 0；rc 分别为 0/2/1/2（scan rc=2 为检出问题项，属预期；`--skip` 未知 id rc=1 属预期） |
| `tests/ci-list-checks.sh` + `tests/cli-smoke.sh`（ASan 二进制） | rc=0 / rc=0 |
| UBSan `selftest` | rc=0，**0 FAIL**；`runtime error` 0 条，SKIP 6 |
| `make selftest-sanitizers`（CI 口径，`detect_leaks=0`） | rc=0 |
| `make fuzz-run`（默认 2000 轮） | rc=0，**result PASS**；4 入口各 500 轮，新 crash 0、timeout 0、known crashes 0 |
| `make cp-artifact`（含 [4/5] 门禁） | rc=0；[1/5]–[5/5] 全过；产物 `dist/ccs-audit-cp-debian.com` |

复核（集成链跑完后，本人另行重跑，非链内数据）：

- `./ccs-audit selftest`：rc=0，9723 个 `^PASS` 行，0 FAIL，SKIP 2。
- `./tests/cli-smoke.sh ./ccs-audit`：rc=0，10 项全 ok（含 `--json` 契约）。

动态复现对照：

- 修前（默认 ASan）：20 FAIL，8775 字节 / 216 处泄漏，`SELFTEST_RC=1`。
- 修后（默认 ASan）：0 FAIL，0 泄漏，rc=0。

## 4. 过程注记

- 上一任协调员 2026-12-09 18:24 提前结束、未给最终回报：修复代码已在
  工作树（未提交，55 文件），集成验证链当时脱离启动在跑（`make selftest`
  进行中）。本人接手后第一件事是确认该链在跑、等它跑完，未在它运行时
  另起构建；随后通读全部 diff（`main.c` 全量、`schema.c`、`checks.c`、
  `checks_v1.c`、`selftest.c`/`selftest.h` 及抽样测试文件），逐处核对
  元素所有权与释放点（如 `fix_users` 两处 `PUSH_STEP` 的 `av[3]` 均为
  `xstrdup`、`schema.c` 首轮不可能成环），确认全部改动均为泄漏修复相关、
  无无关或可疑改动；确认分片日志里的 bad-free/double-free（`asan-run-post*.log`）
  是各分片单独树的状态，合入树集成验证 ASan 0 报错，未复现。
- 分片 D 22:36 的 `cli-smoke` 曾报 `FAIL --json 契约`（JSON 截断）：
  合入树上两次复核均通过（集成链第 5 步 rc=0；本人重跑 rc=0，
  `--json` 契约 ok，第 4 步 `scan --json` 的 174 项 Python 严格解析也通过），
  判定为分片树/当时环境下的偶发，未复现，不列为残余。
- 前轮教训“sanitizers 后须先 `make clean && make gcc` 重建再跑
  `cp-artifact`，否则既有泄漏致 pack 子进程 exit 1”：本轮修好后，
  集成链第 9 步直接 `make cp-artifact` 一次通过（cp_rc=0），该问题
  不再出现。

## 5. 残余待办（本轮未动，如实记录）

1. 既有抖动用例 `test_p1_1_forensics_output_links:260`：断言对含实时
   进程命令行的底稿做 "OLD" 子串匹配，多次偶发失败，单独跑通过；
   建议后续换 marker 串。
2. `050-deep-nest-40000` 仍在已知崩溃清单（N1 项；其实已不崩，
   只未同步移除）。
3. N2 写路径未动（假根下 `sysctl -w` 仍排队写活体内核，仅测试基础设施可见）；
   `cp-artifact-win` 无 APE runtime 门禁；CI 未接 `fuzz-run`；
   libFuzzer/AFL++ 未验证（本机无 clang）。
4. 长期未验证项不变：Windows/macOS 真机、MinGW 构建、GitHub Actions
   全流程、容器执行、M7 真镜像。
5. deep7 第七轮独立审查 F1–F8（用户 2026-12-09 18:37 选“全部都要修”）
   为下一轮范围，本轮未动（报告 `docs/review-2026-12-09-independent.md`，
   对象 commit 6926372）。
