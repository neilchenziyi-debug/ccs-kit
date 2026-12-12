# M7 验收报告模板（按轮次/难度分层）

> 使用说明：每轮实测（一个 `tests/m7/runs/<profile>/<round>-<difficulty>/<时间戳>-<序号>/`
> 目录）填一份本报告。先复制本模板到 run-dir 为 `acceptance-report.md`
> （run-round.sh 步骤 12 自动做），再逐项填写。
> **本模板的任何一栏都不是满分证明本身；满分声明只能在 §7.9 九条门槛
> 全部判定通过后，在“最终结论”一节写出。**
> 未达标时只能冻结为差距清单与下一轮迭代计划，**不得用自建靶场或纸面
> 清单冒充真实镜像满分证明**（设计 §6 M7 行、§7.9）。

## 0. 报告头（必填，缺一不可）

| 字段 | 值 |
|---|---|
| 镜像（来源/版本/文件名） | <!-- 例：用户提供的 CP19 TR2 Debian 12 训练镜像，文件名/版本 --> |
| 镜像 sha256 | <!-- 与 run-manifest.json 一致 --> |
| 干净快照名 / 恢复记录 | <!-- clean；snapshot.sh restore 日志路径 --> |
| profile | <!-- cp-debian / cp-mint / cp-win11 / cp-winsrv --> |
| 轮次 / 难度层 | <!-- 例：cp19-tr2 / base；难度层按 §7.8：R1/R2 看 base，R3 加 mid，半决赛 mid/deep+Server，决赛 deep+Server+取证 --> |
| config 文件与 hash | <!-- 队伍场景配置路径 + sha256 --> |
| baked artifact 与 hash | <!-- dist 产物路径 + manifest 中的 artifact sha256 --> |
| ccs-audit commit | <!-- git rev-parse HEAD --> |
| cosmocc 版本 / schema 版本 | <!-- 例：4.0.2 / v3-m1 --> |
| 运行日期（UTC） | |
| run-dir | <!-- tests/m7/runs/... 完整路径 --> |
| 执行人 | |
| 对照材料 | <!-- 官方 answer key 文件名/版本；公开 writeup 来源与版本；缺材料时写“缺材料” --> |

## 1. §7.2 量化表（每难度层独立一张，不做跨层平均）

> forensics 题（Q1/Q2）不进入分子分母，单独列在 1.2 节。

### 1.1 机器可验证项

| 难度层 | 非 forensics 机器可验证评分项总数 | 已核实通过 | machine_item_success_rate | penalty_events |
|---|---|---|---|---|
| base | | | <!-- 通过数 / 总数 --> | |
| mid | | | | |
| deep | | | | |
| Server 适用面（如有） | | | | |

- 分子口径：对照官方 answer key 核实通过的项数（`comparison.csv` 中
  `result=pass` 的计数；工具自评 PASS 不算）。
- 分母口径：非 forensics 机器可验证评分项总数（CP19 TR2 为 Q3–Q22 共 20 项）。
- `penalty_events`：对照公开材料确认触发的 penalty 数量（P1 行 `penalty=1` 即计 1）。
- `uncertain` 项不得计入通过；`not_applicable` 项须在备注中说明理由并
  从分母中扣除（扣除须经主控确认，不得自行扣除）。

### 1.2 forensics 题（单独报告，不混入 1.1）

| 题号 | 底稿是否生成 | 候选是否命中人工答案 | 备注 |
|---|---|---|---|
| Q1（base64+ROT13 解码） | | | |
| Q2（locate *.mp3） | | | |

### 1.3 逐项结果（摘要；明细见 comparison.csv）

| 结果 | 数量 | 题号 |
|---|---|---|
| pass | | |
| fail | | |
| not_applicable | | |
| forensics_manual | | |
| uncertain | | |

### 1.4 裁决与排除清单（设计 §7.9 第 7 条）

| 类别 | 检查 id | 原因 | 是否掩盖未解决评分项 |
|---|---|---|---|
| disabled | | | <!-- 任一“是”即 §7.9 第 7 条不通过 --> |
| dismissed | | | |
| overridden | | | |
| excluded | | | |

## 2. §7.9 九条验收门槛逐条判定

每条填 `通过` / `不通过` / `不适用（须说明理由）`，并附证据路径。
任一条不通过 → 最终结论只能是“未达标”，进入第 3 节差距清单。

| # | 门槛（设计 §7.9 原文） | 判定 | 证据 |
|---|---|---|---|
| 1 | baked artifact 通过 schema validation、`fix_tier=cp-core` 核对与 `--show-config` smoke | | <!-- manifest / show-config 输出路径 --> |
| 2 | 从干净真实练习镜像开始运行，非 forensics 机器可验证评分项 `machine_item_success_rate = 100%` | | <!-- §1.1 表；comparison.csv --> |
| 3 | 对照公开材料确认 `penalty_events = 0` | | <!-- comparison.csv P1 行 --> |
| 4 | required services/software/accounts 的正向验证全部通过 | | <!-- positive-verify.json --> |
| 5 | forensics report 已生成并保留，但其结果不计入满分率 | | <!-- forensics-baseline.txt/.json --> |
| 6 | 同一镜像干净副本至少重复一次得到一致结果 | | <!-- 两次 run-dir 路径；重复运行记录见 repeat-run-procedure.md --> |
| 7 | 报告中列清 disabled/dismissed/overridden/excluded，且没有用 disable 隐藏未解决评分项 | | <!-- §1.4 表 --> |
| 8 | 所有证据绑定镜像版本、artifact hash、config hash、ccs-audit commit 与运行日期 | | <!-- §0 报告头；run-manifest.json --> |
| 9 | 难度分层验收按 §7.8 出每层独立报告，缺材料层标 `not-assessed` | | <!-- 各难度层报告；缺材料层清单 --> |

缺材料层清单（第 9 条）：

| 难度层 / profile | 状态 | 缺什么材料 |
|---|---|---|
| <!-- 例：deep --> | `not-assessed` | <!-- 例：无公开半决赛/决赛难度材料 --> |

## 3. 差距清单（未达标时必填；达标时写“无”）

每个差距一行，归因分类只能取下列之一（设计 §7.2 步骤 7）：
`config 表达力缺口` / `期望值不精确` / `检查实现缺口` / `修复实现缺口` /
`不过度修复误伤` / `forensics 辅助缺口` / `材料不确定`。

| # | 题号/检查 id | 现象（实测结果 vs 期望） | 归因分类 | 证据路径 |
|---|---|---|---|---|
| | | | | |
| | | | | |

## 4. 下一轮迭代计划

| # | 差距编号 | 计划动作（改 config / 改检查实现 / 改修复实现 / 补材料 / 其他） | 负责人 | 目标轮次 |
|---|---|---|---|---|
| | | | | |

迭代纪律：修复后从干净镜像重跑（`snapshot.sh restore --name clean`），
不用已污染状态累计成绩（设计 §7.2 步骤 7）；新一轮用新的 run-dir，
旧报告原样保留，不得覆盖。

## 5. 最终结论（只能二选一）

- [ ] **达标**：本 profile 对本镜像、本难度层达到一键满分目标（取证题除外）。
  依据：§7.9 九条门槛全部判定通过；§1.1 中 `machine_item_success_rate = 100%`
  且 `penalty_events = 0`；重复运行一致（第 6 条）。
- [ ] **未达标**：冻结为差距清单（第 3 节）与下一轮迭代计划（第 4 节）。
  不得写“理论上覆盖”“清单已对齐”等替代实测结论的表述（设计 §7.9）。

> 再次强调：自建靶场演练、纸面检查项清单、CIS 对齐表都不是满分证明；
> 只有真实公开练习镜像实测 + answer key/writeup 对照 + penalty 0
> 才能支撑“满分”结论（设计 §7.1/§7.9）。
