# CP19 TR2 Debian 12 逐项对照表说明

文件：`cp19-tr2-comparison.csv`（本表）——按设计文档 §7.3 映射逐项列出
CP19 Training Round 2 Debian 12 的 22 个评分项 + 1 个 penalty。
**本表是设计映射，不是实测成绩。** 实测结果列在实测前一律留空；
没有经过真实镜像实测前，不得声称 `cp-debian` 已能满分（设计 §7.3）。

## 列定义

| 列 | 含义 | 填写规则 |
|---|---|---|
| `cp19_no` | 官方题号（Q1/Q2/3–22/P1） | 固定，不得改 |
| `category` | CP 公开通用漏洞类别（设计 §2.2 的 13 类） | 固定；类别归属按 §2.2 公开类别表推导 |
| `scored_item` | 评分项内容（设计 §7.3 原文） | 固定 |
| `points` | 分值（设计 §7.3） | 固定；22 项合计 100 分，与官方公开计分表（每镜像 100 分）一致 |
| `expected_check_id` | 期望检查 id（设计 §7.3 的 v2 映射列） | 固定 |
| `expected_value_or_criterion` | 期望值/判定标准（设计 §7.3 v3 动作列 + §7.5 精确期望值） | 固定 |
| `result` | **实测结果列，实测前留空** | 实测后逐项填：`pass` / `fail` / `not_applicable` / `forensics_manual` / `uncertain` |
| `penalty` | **penalty 列，实测前留空** | 仅 P1 行填写：触发记 `1`，未触发记 `0`；其余行留空 |
| `notes` | 备注（映射状态、已知限制、注意事项） | 固定；实测中发现的新情况可追加，不得改写原有映射结论 |

## 结果取值说明

- `pass`：对照官方 answer key 核实通过（不是工具自评 PASS；设计 §7.2
  步骤 6：不得只看工具自评 PASS）。
- `fail`：对照 answer key 未通过；须在验收报告差距清单中归因
  （config 表达力缺口 / 期望值不精确 / 检查实现缺口 / 修复实现缺口 /
  不过度修复误伤 / forensics 辅助缺口 / 材料不确定）。
- `not_applicable`：该项在本镜像/场景中不适用（须写明理由）。
- `forensics_manual`：仅 Q1/Q2：forensics 题由人工回答，工具只提供
  候选底稿，不计入 machine_item_success_rate。
- `uncertain`：公开材料无法确认某项 scorer 精确状态时标此值，
  **不得计入通过**（设计 §7.2）。

## §7.2 量化公式

```text
machine_item_success_rate = 已核实通过的非 forensics 机器可验证评分项
                            / 非 forensics 机器可验证评分项总数
penalty_events            = 对照公开材料确认触发的 penalty 数量
```

- 分子/分母口径：Q1、Q2 为 forensics 题，**不进入分子分母**；
  分母 = Q3–Q22 共 20 项（forensics 题单独报告“底稿覆盖率/候选命中率观察”）。
- 分值口径（仅作交叉核对，不作公式输入）：22 项分值合计 100 分；
  非 forensics 20 项合计 88 分，forensics 2 项合计 12 分。
- 达到 v3 北星的必要条件：`machine_item_success_rate = 100%` 且
  `penalty_events = 0`（设计 §7.2）。
- 这两个指标均不是官方分数；不得把它们写成官方得分。

## 映射状态总览（设计 §7.3 静态结论，实测前状态）

- v2 原材料约覆盖 18 项；真实缺口集中在 forensics 解码/速查（Q1/Q2）、
  login.defs/nullok/20auto-upgrades 的深度精确核查、netcat 后门的 CP
  场景化 fix，以及所有项的精确期望值数据化。
- 逐项映射状态（`notes` 列有标注）：
  - v2 映射 ✓：Q3、Q4、Q6、Q8、Q9、Q11、Q12、Q13、Q14、Q15、Q16、Q18、Q19、Q20、Q22（15 项）
  - 部分覆盖：Q5（1 项）
  - 待确认：Q7、Q10、Q17（3 项；M2 已在 cp-debian.conf 填入精确期望值，
    待真实镜像复核）
  - 无映射（forensics 新增）：Q1、Q2（2 项）
  - 检测 ✓ 但 fix 缺口：Q21（1 项；persistence_cron 默认 audit-only）
  - penalty 正向保护：P1（required_software；Chromium 必须保留）

## 来源与诚实边界

- 全部 22+1 项内容、分值、映射关系均来自设计文档 §7.3；未引入任何
  非公开评分细则、答案或 live-round 内容。
- 类别列按设计 §2.2 的官方 13 个公开通用类别归属；该归属是本表的
  推导标注，不是官方 scoring mapping。
- 官方 answer key 本身尚未提供：对照填写须等用户提供的 CP19 TR2
  官方 Answer Key 到位后进行；在此之前 `result`/`penalty` 两列保持空白。
- Q9 的 "notify" 含义未解（M2 已知限制）：实测中若 answer key 对
  "notify" 的要求与本表期望值不一致，该项标 `uncertain` 并记入差距清单。
