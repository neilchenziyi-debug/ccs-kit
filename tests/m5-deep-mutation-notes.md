# M5 deep 变异自证记录（§5.5）

## 方法

驱动脚本：`/tmp/m5-mutations/run.sh`（不在工作树内，协调员复核时可取）。

每变异一轮：

1. `cp src/core/forensics.c src/core/guesser.c` 快照到 `/tmp/m5-mutations/*.orig`；
2. 用 python 精确替换恰好一处源码（替换前断言出现次数 == 1）；
3. `make gcc`（须零警告构建通过——变异是语义变异，不是语法破坏）；
4. `umask 022 && ./ccs-audit selftest`，记录目标测试转红证据；
5. 从快照 `cp` 还原，`diff` 校验还原干净，再 `make gcc`；
6. 全部变异结束后全量复核：`make gcc` 零警告 + `make selftest` 0 FAIL。

基线（变异前）：`./ccs-audit selftest` rc=0，**4435 `^PASS` / 0 `^FAIL`**
（M5 deep forensics 201、M5 guesser deep 27；M4 各组未变）。

> 计数说明：驱动脚本 `run.sh` 的 `run_case` 用了未分组的 grep 交替模式
> `^FAIL.*a|b`，第 2/3 个分支会误数 PASS 行，导致 summary.txt 里
> M2/M5/M6/M7 的 "target FAIL lines" 数字偏大（M2 记 45、M5 记 14、
> M6 记 8、M7 记 11）。本文件所列数字均为事后用分组模式
> `^FAIL.*(a|b)` 直接复核的真实 FAIL 行数，与各变异日志
> `/tmp/m5-mutations/M<N>-selftest.txt` 的 `grep -c '^FAIL'` 一致。
> 驱动本身的变异/还原/构建逻辑不受影响（每次还原均经 diff 校验）。

## 变异表

### M1 — WMI 三元组判定放宽（`&&` → `||`）

- 文件：`src/core/forensics.c`，`forensics_wmi_triple_complete`
- 变异：
  - 旧：`return filter && *filter && consumer && *consumer && binding && *binding;`
  - 新：`return (filter && *filter) || (consumer && *consumer) || (binding && *binding);`
  - 语义：任一部件存在即算三元组完整（孤儿订阅不再识别）。
- 命令：`bash /tmp/m5-mutations/run.sh`（M1 段）
- 结果：自检 rc=4，**FAIL=4**（全部为目标行）
  - `FAIL test_wmi_triple:373  (forensics_wmi_triple_complete("", "C", "B") == 0)`
  - `FAIL test_wmi_triple:374  (forensics_wmi_triple_complete("F", "", "B") == 0)`
  - `FAIL test_wmi_triple:375  (forensics_wmi_triple_complete("F", "C", "") == 0)`
  - `FAIL test_wmi_triple:377  (forensics_wmi_triple_complete(NULL, "C", "B") == 0)`
- 结论：三元组"缺一即孤儿"的判定被测试锁死；变异后孤儿全部误判为完整。

### M2 — fileless 分类去掉 `-enc`

- 文件：`src/core/forensics.c`，`forensics_fileless_classify` 的 powershell 分支
- 变异：
  - 旧：`if (strstr(low, "-enc") || strstr(low, "frombase64string")) {`
  - 新：`if (strstr(low, "-enx") || strstr(low, "frombase64string")) {`
  - 语义：`powershell -enc` / `-EncodedCommand` 不再识别为编码载荷。
- 命令：同上（M2 段）
- 结果：自检 rc=7，**FAIL=7**（全部为目标行）
  - `FAIL test_fileless_classify:319/320  ("powershell.exe -enc SQBFAFg=" 应为 powershell-encoded)`
  - `FAIL test_fileless_classify:326/327  ("powershell -EncodedCommand SQBFAFg=")`
  - `FAIL test_fileless_classify:328  ("pwsh -enc SQBFAFg=")`
  - `FAIL test_startup_win_deep:963  (FILELESS-CANDIDATE: powershell-encoded 出现 ≥3 次)`
  - `FAIL test_startup_win_deep:964  (含"只报告，不判定为确定后门")`
- 结论：`-enc` 编码载荷识别被测试锁死；`frombase64string` 分支未受影响（同函数内其余断言仍绿）。

### M3 — 伪装名阈值收紧到 0（`<=2` → `<=0`）

- 文件：`src/core/forensics.c`，`fr_win_masquerade`
- 变异：
  - 旧：`if (!best_name || best < 1 || best > 2) return 0;`
  - 新：`if (!best_name || best < 1 || best > 0) return 0;`
  - 语义：编辑距离 1/2 的近似系统名不再报警（只有距离 0 才报警，但距离 0 已被 `best < 1` 排除，故永不报警）。
- 命令：同上（M3 段）
- 结果：自检 rc=2，**FAIL=2**
  - `FAIL test_startup_win_deep:981  (count_occurrences(out, "MASQUERADE-CANDIDATE") == 2)`
  - `FAIL test_startup_win_deep:983  (contains(out, "系统名 svchost"))`
- 结论：距离 ≤2 的伪装判定被测试锁死；合法 `Spooler`（System32 路径）负对照在变异前后均不报警。

### M4 — 记录缺口缺失数少算 1（`rec-prev-1` → `rec-prev-2`）

- 文件：`src/core/forensics.c`，`forensics_record_gaps`
- 变异：
  - 旧：`out[ng].missing = rec - prev - 1;`
  - 新：`out[ng].missing = rec - prev - 2;`
  - 语义：缺失条数估计系统性少算 1。
- 命令：同上（M4 段）
- 结果：自检 rc=3，**FAIL=3**
  - `FAIL test_record_gaps:224  (gaps[0].missing == 3)`（缺口 102–104）
  - `FAIL test_record_gaps:239  (gaps[0].start_record == 11 && gaps[0].missing == 1)`
  - `FAIL test_record_gaps:240  (gaps[1].start_record == 13 && gaps[1].end_record == 19 && gaps[1].missing == 7)`
- 结论：缺口量化（起止 RecordID、缺失条数）被测试锁死；乱序/重复记录忽略逻辑未受影响。

### M5 — log-clear 三联判定放宽（`&&` → `||`）

- 文件：`src/core/forensics.c`，`forensics_logclear_triple`
- 变异：
  - 旧：`return has_clear && has_gap && has_residual;`
  - 新：`return has_clear || has_gap || has_residual;`
  - 语义：任一单信号（仅清除 / 仅缺口 / 仅残留索引）即报警。
- 命令：同上（M5 段）
- 结果：自检 rc=11，**FAIL=11**（全部为目标行）
  - 纯函数真值表：`test_logclear_triple:250/251/252/254/255`（(1,1,0)、(1,0,1)、(0,1,1)、(1,0,0)、(0,0,1) 均应为 0）
  - Linux 仅清除负对照：`test_logs_linux_clear_only:1164/1166/1167`（不应出现 `LOG-CLEAR-TRIPLE`，应出现"单信号"与"清除=1"）
  - Windows 仅轮转负对照：`test_logs_win_rotation_only:1123/1124/1125`（不应出现 `LOG-CLEAR-TRIPLE`，应出现"单信号"与"残留索引=1"）
- 结论：三联"三者缺一不可"被测试锁死；正常轮转/单独清除不报警的 negative 对照同时被锁死。

### M6 — 批量时间戳的包管理日志交叉排除失效

- 文件：`src/core/forensics.c`，`fr_batch_timestamp_report`
- 变异：
  - 旧：`if (hits >= 3 && nmem > 0 && nsys * 2 >= nmem) {`
  - 新：`if (hits >= 999 && nmem > 0 && nsys * 2 >= nmem) {`
  - 语义：包管理日志交叉排除永不触发，正常批量安装也被报为批量改时间戳。
- 命令：同上（M6 段）
- 结果：自检 rc=5，**FAIL=5**（全部为目标行）
  - `FAIL test_timeline_linux_deep:745  (含 "BATCH-TIMESTAMP-EXCLUDED: mtime=2026-11-20 10:15:00")`
  - `FAIL test_timeline_linux_deep:746  (count_occurrences(out, "BATCH-TIMESTAMP: mtime=") == 1)`
  - `FAIL test_antiforensics_linux:763  (rc == 4)`
  - `FAIL test_antiforensics_linux:766  (含 "BATCH-TIMESTAMP=1")`
  - `FAIL test_antiforensics_linux:768  (含 "存在 4 个反取证信号")`
- 结论：正常批量安装（dpkg 日志 3 行 + 多数系统路径）的排除规则被测试锁死。

### M7 — timestomp 去掉第三方佐证要求

- 文件：`src/core/forensics.c`，`forensics_timestomp_cross`
- 变异：函数末尾 `return 0;` → `return 1;`（ctime−mtime > 30 天即报警，不再要求日志/USN 时间佐证 ctime）
  - 旧（末尾）：`if (journal_time ...) return 1;  return 0;`
  - 新（末尾）：`if (journal_time ...) return 1;  return 1;`
  - 语义：无第三方佐证的纯 ctime/mtime 矛盾也报警。
- 命令：同上（M7 段）
- 结果：自检 rc=10，**FAIL=10**（全部由本变异引起）
  - 纯函数：`test_timestomp_cross:297/300/309`（无第三方佐证、佐证 mtime、佐证旧时间均应为 0）
  - Linux 时间线：`test_timeline_linux_deep:749/751`（`TIMESTOMP-CROSS:` 应恰好 1 条且为 stomped2.txt；变异后备份恢复文件也被报，变为 2 条）
  - Windows 时间线：`test_timeline_win_deep:1038`（同上）
  - 反取证汇总：`test_antiforensics_linux:763/768`、`test_antiforensics_win:1051/1055`（信号计数与 `TIMESTOMP-CROSS=1` 均变）
- 结论：第三方佐证（日志时间落在 ctime 前后 7 天内）才报警的规则被测试锁死；备份恢复/归档解压（mtime 真实、ctime 新）不报警的 negative 对照同时被锁死。

### M8 — 痕迹链去掉 24 小时时间窗

- 文件：`src/core/forensics.c`，`forensics_trace_chains`（R1 与 R2 两处）
- 变异：
  - 旧：`gr->tmax - gr->tmin <= 24L * 3600`（R1、R2 各一处）
  - 新：`gr->tmax - gr->tmin <= 24L * 3600 * 1000`（两处）
  - 语义：时间窗事实上取消，跨数天同用户证据也被链成 R1/R2。
- 命令：同上（M8 段）
- 结果：自检 rc=3，**FAIL=3**
  - `FAIL test_chains_synthetic:510  (含 "rule=R3")`（48 小时跨度的同路径同用户应为 R3 而非 R1）
  - `FAIL test_chains_synthetic:511  (不含 "rule=R1")`
  - `FAIL test_chains_synthetic:526  (n == 0)`（同用户 3 节、时间跨度 48 小时应不成链）
- 结论：R1/R2 的 24 小时窗被测试锁死；R3（不限时间）不受影响。

### M9 — Guesser 跨证据加分关闭

- 文件：`src/core/guesser.c`，`gr_pattern_backdoor`
- 变异：
  - 旧：`if (nclass >= 4) { conf += 0.25; ... } else if (nclass >= 3) { conf += 0.15; ... }`
  - 新：`if (nclass >= 99) { ... } else if (nclass >= 99) { ... }`
  - 语义：跨证据加分永不触发（四类与三类分支同时关闭）。
- 命令：同上（M9 段）
- 结果：自检 rc=6，**FAIL=6**（全部为目标行）
  - `FAIL test_backdoor_cross_evidence:336  (第一候选含 evil.exe)`（排序变化：EvilRun 0.95→0.70 后不再是第一候选）
  - `FAIL test_backdoor_cross_evidence:339  (conf >= 0.94 && conf <= 0.96)`（0.95→0.70）
  - `FAIL test_backdoor_cross_evidence:341  (含 "cross-evidence classes=4")`
  - `FAIL test_backdoor_cross_evidence:342  (含 "timeline+startup+procs+find-media")`
  - `FAIL test_backdoor_cross_evidence:343  (含 "cross-evidence classes=3: timeline+startup+procs")`
  - `FAIL test_backdoor_cross_evidence:347  (aconf >= 0.84 && aconf <= 0.86)`（AgentRun 0.85→0.70）
- 结论：跨证据加分（四类 +0.25、三类 +0.15）被测试锁死；成对 startup↔procs +0.30 与 procs `listen=` +0.20 未受影响（其余候选分数不变）。

### M10 — Guesser 可疑命令标记去掉 `mshta`

- 文件：`src/core/guesser.c`，`gr_susp_cmd_marker`
- 变异：
  - 旧：`strstr(low, "mshta") != NULL || strstr(low, "rundll32") != NULL ||`
  - 新：`strstr(low, "mshtb") != NULL || strstr(low, "rundll32") != NULL ||`
  - 语义：`mshta` 命令不再视为可疑命令标记。
- 命令：同上（M10 段）
- 结果：自检 rc=1，**FAIL=1**
  - `FAIL test_backdoor_cross_evidence:355  (mconf >= 0.65)`（mshta 候选 0.70→0.30）
- 结论：`mshta` 可疑命令标记被测试锁死。

## 变异后还原复核

全部 10 个变异逐轮还原后，`diff` 校验与快照一致，最终复核：

- `make gcc`：零警告（`grep -ci warning` = 0）
- `umask 022 && ./ccs-audit selftest`：rc=0，**4435 `^PASS` / 0 `^FAIL`**
- 驱动运行时间：2026-12-02T04:41:33Z–04:48:01Z；日志在 `/tmp/m5-mutations/`（summary.txt + M<N>-selftest.txt + M<N>-build.txt）。

## 未覆盖的变异面（已知缺口）

- `fr_line_has_user` 的 `USER=` 跳过逻辑（sudo 目标非行为者）无对应变异——该修复是调试中发现的防御性修正，其断言隐含在 `TIMESTOMP-CROSS` 计数（恰好 1 条）中，未做独立变异用例。
- `forensics_record_gaps` 的乱序/重复记录忽略逻辑无独立变异——纯函数测试有乱序/重复输入断言（通过），但未做"删除忽略逻辑"的变异。
- 批量时间戳"ctime 全相同则不成组"的分支无独立变异——纯函数测试有该输入断言（通过），未做变异。
- Guesser 的 `gr_object_needle` 长度/含点校验无独立变异——M4 既有测试锁定 `unauthorized_user` 不变（needle 无效时加分不触发），未做变异。
