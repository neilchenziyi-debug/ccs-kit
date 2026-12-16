/* report.h — 报告层（设计文档 §6）：文本报告落盘 + --json 纯净单文档。
 * --json 时 stdout 只输出一个 JSON 文档（P2-11 纪律），其余信息走 stderr。 */
#ifndef CCS_REPORT_H
#define CCS_REPORT_H

#include <stdio.h>
#include "core/registry.h"

struct report;

struct report *report_new(void);
void report_add(struct report *r, const struct check_item *it, const struct findings *f);
/* 写文本报告到 path（形如 ./ccs-audit-out/report-<时间戳>.txt）；0=成功 */
int report_write_text(struct report *r, const char *path);
/* JSON 输出到 out（通常 stdout）。含 schema 版本字段，供 M4 diff-scan 跨版本比对。 */
void report_print_json(struct report *r, FILE *out);
void report_counts(struct report *r, int *pass, int *fail, int *warn, int *unsup, int *disabled);
/* deep16 B-P1-2：MANUAL 单列计数（不并入 fail/pass）。 */
int report_count_manual(struct report *r);
void report_free(struct report *r);
/* 只读访问器（diff 内存比对 / auto 汇总用） */
int report_count(struct report *r);
const char *report_entry_id(struct report *r, int i);
int report_entry_status(struct report *r, int i);
int report_entry_finding_count(struct report *r, int i);
int report_entry_finding_status(struct report *r, int i, int j);
const char *report_entry_finding_detail(struct report *r, int i, int j);

/* ---- M1：CP checklist 视图 + Override/Disable 报告模型（v3 设计 §3.11/§4.4） ---- */
/* 检查结果显示状态（六态）。判定优先级见 cp_display_status（report.c）：
 * disabled > dismissed > excluded > overridden > 按 findings 状态。 */
enum cp_result_status {
    CP_AUTO_PASS = 0,
    CP_AUTO_FAIL,
    CP_OVERRIDDEN,
    CP_DISMISSED,
    CP_EXCLUDED,
    CP_DISABLED
};

/* 判定某检查项的显示状态。findings_status 取 registry.h 的
 * F_PASS/F_FAIL/F_WARN/F_UNSUPPORTED。配置键一律经 cfg_get_list 读取：
 * [core] disabled_checks、[overrides] dismissed/excluded/overridden；
 * CLI 侧 overridden/excluded 由 cp_set_cli_sets 传入，CLI 侧 disabled
 * 由 cp_set_cli_disabled 传入（main.c 在 phase 2 调用）。 */
int cp_display_status(const char *check_id, int findings_status);
/* 显示状态名：auto-pass/auto-fail/overridden/dismissed/excluded/disabled；未知值返回 "?"。 */
const char *cp_status_name(int s);
/* 设置 CLI 侧 override/exclude 集合（main.c 在 phase 2 传入；调用后覆盖原集合；
 * 传 NULL 表示该侧无集合）。内部深拷贝，调用方保留/释放原数组均可。 */
void cp_set_cli_sets(char **overridden, int n_over, char **excluded, int n_exc);
/* 设置 CLI 侧 disabled 集合（--skip/--disable；与 [core] disabled_checks 取并集）。
 * 与 cp_set_cli_sets 同为深拷贝/覆盖语义；main.c phase 2 未调用时仅配置侧生效。 */
void cp_set_cli_disabled(char **disabled, int n_dis);
/* 设置 CLI 侧 undismissed 集合（--undismiss；M1 phase-2 新增，加法式 API）。
 * 本次运行内解除对应 id 的 dismissed 显示态（cp_display_status 在 dismissed
 * 判定前先排除本集合；不改六态优先级）。持久解除请编辑配置
 * [overrides] dismissed 入口，M1 不重写配置文件。深拷贝/覆盖语义同上。 */
void cp_set_cli_undismissed(char **undismissed, int n_und);
/* CP checklist 视图：按 13 个官方公开类别聚合打印到 out（只读 report 数据，
 * 不另起判断逻辑）。行格式与聚合规则见 report.c；末尾含 disabled 总计行
 * 与“本视图不是官方分数”声明。 */
void report_print_checklist(FILE *out, struct report *r);

#endif /* CCS_REPORT_H */
