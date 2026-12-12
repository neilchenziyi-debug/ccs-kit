# ccs-kit v3 deep6 N1–N5 修复报告（2026-12-08g）

- 审查报告：`docs/review-v3-deep6-2026-12-08.md`（用户 2026-12-08 20:24 上传的 Mac 静态审查报告，对象为 deep4 修复后的树，未做动态复现；P0/P1 0 个，新发现仅 N1–N5 低危及以下）
- 修复范围：**N1–N5 全部修完**（用户 2026-12-08 20:34 选定）。报告里的架构建议（forensics.c/txn.c 拆分、首次跑通 CI、Windows 真机冒烟）是 P2 之外的长期项，本轮不做，见第四节残余。
- 基线：deep5 收尾后的主树（7d7e45c，见 `docs/fix-report-2026-12-08f.md`）。deep6 四个分片在集成树克隆里并行开发，合入主树：
  - N1：`9bc0010` → 合并 `87a7176`
  - N2+N5：`06e3b13` → 合并 `5351e87`
  - N3：`f310d2e` → 合并 `1899993`
  - N4：`1b7b7c8` → 合并 `2d7bae0`（与 N3 在 Makefile / tests/selftest.c 的注册表冲突手工解开，两边条目全保留）
- 分片报告：`~/workspace/v3-fix-fg/{n1,n2n5,n3,n4}-REPORT.md`；合并树验证日志 `~/workspace/v3-fix-fg/main-fg-verify.log`。

## 一、逐项修复

### N1（低危）：compat 正则解析器递归无深度上限，栈溢出 DoS
- 位置：`src/compat.c:266-272`（`parse_atom` 括号递归）、`compat.c:399`（`parse_concat`）。手写正则引擎（Pike VM，Thompson NFA 无回溯，无 ReDoS），但解析器递归无上限：`parse_alt→parse_concat→parse_repeat→parse_atom` 每层 4 帧，恶意模式 `((((((…` 数万层可耗尽 8MB 默认栈。`ps->depth` 仅用于 glibc 兼容语义判定，不是深度限制；`CCS_REG_MAX_INS` 熔断（1M 指令）管不到这里——括号根本不产生指令，崩溃发生在解析期。
- 修复：新增 `CCS_REG_MAX_DEPTH 256`，在 `parse_atom` 的 `'('` 分支（解析递归唯一入口）加深度上限——达 256 层即干净返回 `REG_BADPAT`，不再递归；`ps->depth` 的 glibc 口径语义（深度 0 的 `')'` 当字面）不受影响。
- 回归测试：`tests/selftest_compat.c` 新增 `run_depth_cap_cases()`，**11 个新断言**（配平嵌套 1/2/100/255/256 层可编可匹配；257/258/1000/100000 层、未闭合 10 万层、深嵌套分支 300 层均拒绝）。
- 动态复现（Linux 测试钩子，`compat_engine.o` 以 `-DCCS_COMPAT_REGEX` 编）：修前 `'('`×10 万层在 -O2/8MB 栈下 SIGSEGV（exit 139），实测崩溃阈值约 5.8–6.0 万层；修后 10 万层配平/未闭合均干净返回 `rc=2`，256 层可编、257 层拒绝。复现程序在 `~/workspace/v3-fix-fg/n1-repro.c`。
- 影响面说明：该引擎仅在无 `regex.h` 的平台激活，实践中即 MinGW/Windows 原生构建；APE 与 Linux 均不受影响。本机无 MinGW，MinGW 原生构建未验证。

### N2（很低）：`src/custom.c` 的 `sysctl_read` 绕过假根前缀
- 主检查的 `sysctl_current`（`src/vendor/linux/checks.c:2716-2720`）已修复为经 `RP()` 读 `<root>/proc/sys/...`；但 custom 检查（CT_SYSCTL）的 `sysctl_read` 仍直读宿主 `/proc/sys`。
- 修复：`sysctl_read` 改为经既有 `rooted()` 读 `<root>/proc/sys/...`，与主检查同口径；生产环境为恒等。custom sysctl 检查在自检夹具模式下行为与主检查一致、能正确夹具化测试。
- 写路径未动：CT_SYSCTL 的 fix 在假根下仍会排队 `sysctl -w` 写活体内核——主检查 `fix_sysctl` 同样无条件排队，动它属行为变更，已记为残余（见第四节）。
- 回归测试：新组 `fix20261208g_n2n5` 中的 N2 假根夹具 **8 条**断言（假根里的值被读到、不是宿主值）。区分性验证通过：修前对照恰在 2 条区分断言失败，修后全过。

### N3（质量门回归）：fuzz 基础设施在 v3 失传
- 现状：v2 基线有 `make fuzz-run` 质量门（设计文档 §1.1 自述“fuzz 2000 轮 0 crash”）。当前 v3：Makefile 无任何 fuzz 目标，全仓库 `find -iname '*fuzz*'` 零命中；`selftest-asan` / `selftest-ubsan` 便捷目标同样失传（CI 手工传 sanitizer 标志，本地复现须自行拼命令）；deep4 审查的 34 个畸形配置 fuzz 是审查员手工一次性工作，未固化为可重复的质量门。
- 修复：v2 harness 不可恢复（git 历史只到 v3 快照），故按报告建议新建——4 个 standalone 驱动（`tests/fuzz/fuzz_{config,regex,detect,diff_json}.c`）+ 确定性变异 runner（`run-fuzz.py`）+ 119 份语料（`gen-corpus.py` 生成）+ `README.md`；`make fuzz` / `make fuzz-run`（默认 500 轮/入口，合计 2000 轮）/ `fuzz-corpus`。本机无 clang/AFL++，用 standalone 驱动 + 变异循环，选型与限制已写进分片报告。
- 另补 `make selftest-asan` / `selftest-ubsan` / `selftest-sanitizers` 便捷目标，与 CI `sanitizers` job 同口径（`-O1 -fsanitize=address,undefined`，`ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`；sanitizers 另加 scan 冒烟）。
- 附带小重构：`path_components_nofollow_ok` 从 `src/main.c` 纯搬移到新建的 `src/pathutil.{c,h}`（95 行逐字节一致，`diff` 验证过）——否则 fuzz 驱动链接缺符号（`forensics.c` 经 extern 引用它）。
- 实跑证明：`make fuzz-run`：119 语料 + 2000 轮变异，**新 crash 0、超时 0**，全 PASS。三个 sanitizer 目标的自检阶段均在安静重跑中 0 FAIL、0 sanitizer 报错。
- 首跑发现的新问题：见第四节第 1 条（`emit_node` 左深递归栈溢出，已记入 `tests/fuzz/known-crashes.txt`，修复被系统 execution-risk 检查拦截、待用户批准）。

### N4（很低）：JSON 报告对非法 UTF-8 字节透传
- `src/report.c` 的 `json_escape` 正确转义引号/反斜杠/控制字符，但 ≥0x20 的字节原样透传。文件名等攻击者可控文本含非法 UTF-8 序列时，输出的“JSON”技术上不是合法 UTF-8 JSON，严格解析器（Python `json` 默认严格）会拒绝整个报告。
- 修复：`src/util.c/h` 新增共享校验 `utf8_valid_seq_len()`——非法判定覆盖孤立 continuation、截断序列、overlong、代理区 U+D800–U+DFFF、超 U+10FFFF；`src/report.c` 的 `json_escape` 及同缺陷的 `src/core/forensics.c`（`fr_json_escape`）、`src/core/guesser.c`（`gr_json_escape`）同策修改：合法多字节 UTF-8 原样保留，非法序列逐字节替换为 `\ufffd`；引号/反斜杠/控制字符转义不变。
- 回归测试：新组 `fix20261208g_n4`，**69 断言，0 FAIL**（U 组校验器 40 条 + R 组 report 端到端 15 条 + F 组取证收集 7 条 + G 组 guesser CLI 7 条；R 组钉死 7 个非法字节 → 恰好 7 个 `\ufffd`、中文原样、无原始非法字节）。
- 动态验证（真实二进制 + Python 严格解析）：forensics `report --json-output` 通过（53 entries；`bad→\ufffd\ufffd`、`trunc→\ufffd\ufffd`、中文原样、无原始 0xFF/0xFE）；guesser `--json` 通过（候选 `job中文\ufffd\ufffd.sh`）。report.c 路径无 CLI 入口可喂非法字节，以自检内严格 UTF-8 校验覆盖（分片报告中如实说明）。
- 与 diff-scan 契约消费方是自家解析器（宽容）不冲突，改动只影响输出的合法性，不改变自家解析器的消费结果；全量自检确认无回归。

### N5（极低）：`ccs_fopen_nofollow` 的 `fdopen` 失败路径遗留空文件
- 位置：`src/util.c:879`——`fdopen` 失败时 `close(fd)` 但未 unlink 刚创建的文件。触发需内存耗尽级别的罕见失败，残留物是 0600 空文件，无安全后果。
- 修复：`fdopen` 失败分支补 `unlink(path)`，并保留 `fdopen` 的 errno。
- 回归测试：新组 `fix20261208g_n2n5` 中的 N5 部分——正常路径 8 条 + fork/rlimit 强制 `fdopen` 失败子测 1 条。区分性验证通过：修前对照 N5 fork 子测子进程退出码 10（残留）失败，修后全过。
- 测试开发注记（分片报告有探针实证）：GCC -O2 会把返回值被丢弃的 malloc 循环整个优化掉（objdump 证实），须让返回值全部参与判定；只排空 4096/512/64 不够——glibc tcache 按尺寸类分桶，其它类空闲块（如 472B 类）碰不到，且 `fordblks` 不统计 tcache（实测排空后 `fordblks` 仅 8528B，`malloc(472)` 仍成功）；改为先 4KB 吃 VM 余量、再扫全部小尺寸类（16..2048 步进 16）。

## 二、验证结果（合并树，主树实测，日志 `~/workspace/v3-fix-fg/main-fg-verify.log`）

| 检查 | 结果 |
|---|---|
| `make gcc`（clean 重建） | rc=0，**警告 0 条** |
| `make selftest`（原生） | rc=0，**9556 个 `^PASS` 断言行；summary 加总 7183；FAIL 0；SKIP 6，SKIP-GROUP 0 组**。新组：compat 190/190（基线 179 + N1 的 11）、`fix20261208f_env` 57/57、`fix20261208g_n2n5` 17/17、`fix20261208g_n4` 69/69 |
| ASan+UBSan（新目标 `make selftest-sanitizers`：ASan / UBSan / 双开三路 + list-checks、cli-smoke、scan JSON 契约） | rc=0，三路自检均为 **0 FAIL、0 sanitizer 报错**；ASan 构建警告 6 条全部既有（3× 系统头 stdio2.h null format string + 3× forensics.c format-truncation），新增 0 条 |
| `make fuzz-run` | rc=0；4 个入口各 500 轮变异（合计 2000 轮）+ 119 份语料，**新 crash 0、超时 0**；`023-long-literal` 记为 `[KNOWN]`（已知 crash，见第四节第 1 条），不计入失败 |
| `make win32-syntax-check` | 门禁集 10/10 PASS（deep5 收尾验证时跑过；本次合并不动 Windows 代码，未重跑） |
| `make cp-artifact`（含 [4/5] 门禁） | rc=0（见下注）；[1/5]–[5/5] 全过；**[4/5] 门禁：树内 0 FAIL（SKIP 15）、树外空目录 0 FAIL（SKIP 29）**；产物 `dist/ccs-audit-cp-debian.com` 6,230,169 B；manifest `source_commit` 与树 HEAD 一致、`artifact_sha256` 与产物一致（最终打包前重打一次，见打包验证） |

注：`make cp-artifact` 第一次尝试失败（rc=2），原因是我方验证链的编排问题而非产品回归——sanitizers 阶段结束后树内留的是 ASan 构建的二进制，`cp-artifact` 内部调用 `make selftest` 时未带 `ASAN_OPTIONS=detect_leaks=0`，既有泄漏（`main.c:2795`，见第四节第 2 条）在默认 leak 检测下使 pack 子进程 exit 1。改从 `make gcc` 干净重建后重跑即 rc=0。教训：sanitizers 之后跑 `cp-artifact` 前须先 `make gcc` 重建。

新增测试组与断言数（各分片实测，合并树复核）：

| 组 | 断言数 | 内容 |
|---|---|---|
| compat `run_depth_cap_cases`（并入既有 compat 组） | 11 | N1 深嵌套拒绝、边界 256/257 |
| `fix20261208g_n2n5` | 17 | N2 假根夹具 8、N5 正常路径 8、N5 fork/rlimit 强制失败 1 |
| `fix20261208g_n4` | 69 | N4 校验器 40、report 端到端 15、forensics 7、guesser 7 |
| fuzz（非自检断言） | — | N3：4 驱动 × 500 轮变异 + 119 语料，0 新 crash |
| 合计（自检断言） | **97** | |

## 三、合并说明

- 四个分片均以 deep5 收尾后的集成树（d69591a + 门禁补丁）为基线、在独立克隆里开发，合入主树时除 N4 一处外全部干净合并。
- 唯一冲突：N4 与 N3 在 `Makefile`（`M1_TEST_SRC` 测试源表）与 `tests/selftest.c`（组声明 + `ST_RUN` 注册）上冲突——两边都是“在同一位置追加一行”，手工解开为两边条目全保留（n2n5 与 n4 的声明与注册均在）；`src/util.c` 的自动合并经核对同时含 N5 的 `unlink(path)` 与 N4 的 `utf8_valid_seq_len()`，无丢失。
- N3 的 `src/pathutil.{c,h}` 抽取与 N1 的 compat 改动、N4 的 util 改动无交集。

## 四、残余与未验证项

1. **`emit_node` 左深递归栈溢出（N3 fuzz 首跑发现的新问题，未修）**：compat 正则 `emit_node` 对平坦长字面量栈溢出（5000 字符字面量，ASan 下约 3–4k 字符即溢出；`parse_concat` 左折叠致左深 AST）。与 N1 同组件、不同递归点——N1 的“解析嵌套深度上限”修法兜不住它（无需嵌套即可触发）。已记入 `tests/fuzz/known-crashes.txt`（条目 `023-long-literal`，另有 N1 自身的 `050-deep-nest-40000`）；`make fuzz-run` 将其记为 `[KNOWN]`，不计入失败。补丁分片已开工但在第二步被系统 execution-risk 检查拦截，已按规矩停下、未绕过，待用户明确批准后再修（该批准不在本次“打包验证可直接继续”的批准范围内）。`ast_free` 的递归仍在（括号不产生 AST 节点，解析入口 cap 已覆盖 N1 范围；超长模式的左深 A_CAT 链属报告范围外）。
2. **默认 ASan 配置（leak 检测开启）下 20 个 pack FAIL（既有）**：唯一 sanitizer 报告是 LeakSanitizer——`main.c:2795` 经 `xrealloc` 的 8 字节 argv 泄漏（pack 路径累计 8775 字节/216 处），致 pack 子进程被 LeakSanitizer 以 exit 1 结束且丢弃 stdout。CI 口径（`detect_leaks=0`）下全部通过。本轮未修。
3. **既有抖动用例 `test_p1_1_forensics_output_links:260`**（deep4 trust 组）：断言对现场生成的取证底稿做全文件子串匹配 `!file_contains(plain, "OLD")`，而底稿含实时进程命令行转储，任一进程命令行含 `OLD` 子串即触发；在各分片验证中多次偶发失败（N2N5 分片统计 14 次中 10 次失败、N3 分片 sanitizer 自检 13 次中 5 次失败），单独跑通过，与本次改动无关。建议后续换 marker 串，本轮未动。
4. **N2 写路径未动**：CT_SYSCTL 的 fix 在假根下仍会排队 `sysctl -w` 写活体内核——当前仅测试基础设施可见，若未来 `--root` 离线模式成为用户功能，这处会变成真 bug；主检查 `fix_sysctl` 同样无条件排队，动它属行为变更。
5. **CI 未接 `fuzz-run`**：N3 恢复了本地 `make fuzz-run`，但 CI 工作流未加 fuzz 步骤（建议后续加；CI 本身从未跑过）。
6. **libFuzzer/AFL++ 未验证**：本机无 clang/AFL++，fuzz 用 standalone 驱动 + 变异循环；libFuzzer/AFL++ 形态、MinGW 真机、macOS、APE 下 fuzz 均未验证。
7. **架构建议未做（报告原文，本轮范围外）**：forensics.c（267KB）/txn.c（175KB）等巨型文件拆分、首次跑通 CI、Windows 真机冒烟（58 项 win11 检查零真实执行证据）。M7 真镜像、GitHub Actions 全流程、容器执行仍未验证（既有阻塞）。
