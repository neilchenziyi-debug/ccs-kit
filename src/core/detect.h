/* detect.h — 声明式环境探测求值器（v3 M1，设计文档 §3.1.2 / §4.1）。
 * 引擎只提供本通用求值器与三类声明式原语（on_command / on_file /
 * fact）；不含任何 profile 专用分支。事实键不足时加到 facts 层。
 *
 * struct detect_pred 与 struct profile 的定义在 core/profile.h
 *（profile 子模块所有；冻结契约见该头）。
 * 选择语义：显式 --profile 由调用方在调用 detect_select 之前短路，
 * 本函数只做探测选择（故无 explicit 字段：它恒为 0，属死字段，已删）。 */
#ifndef CCS_CORE_DETECT_H
#define CCS_CORE_DETECT_H

#include "core/facts.h"
#include "core/profile.h"

/* 求单个谓词。
 * 返回 1=命中、0=未命中、-1=求值错误（命令不在白名单、命令执行失败/
 * 超时、文件不可读、正则编译失败、谓词本身非法）。错误永远不是命中，
 * 也不静默当作未命中：调用方应在报告中把 -1 记为求值错误。
 * detail_out 非 NULL 时总被置为 malloc'd 说明文字（调用方释放）；
 * 为 NULL 时不写说明。 */
int detect_eval_pred(const struct detect_pred *p, const struct fact_set *facts,
                     char **detail_out);

/* 候选逐项求值结果：cond_hit 按 detect 在前、detect_any 在后的顺序，
 * 逐谓词记录 1=命中 / 0=未命中 / -1=求值错误。 */
struct detect_candidate_result {
    const struct profile *profile;
    int matched;    /* 全部条件命中（detect[] 全 AND + detect_any 组内 ≥1 命中） */
    int chain_len;  /* 继承链长度（profile_chain_len） */
    int *cond_hit;  /* 长 n_cond，归本结构所有 */
    int n_cond;
};

struct detect_select_result {
    const struct profile *selected; /* 唯一匹配（多匹配取最长链）；无则 NULL */
    int ambiguous;                  /* 多匹配且无唯一最长链时为 1 */
    struct detect_candidate_result *cands; /* 长 n_cands，归本结构所有 */
    int n_cands;
};

/* 逐候选求 detect[]（AND）与 detect_any[]（组内 OR；未包进 any 的顶层
 * 条件仍全部必须命中）。唯一匹配即 selected；多匹配取继承链最长者；
 * 无唯一最长者时 selected=NULL、ambiguous=1；零匹配时 selected=NULL、
 * ambiguous=0。成功返回 0；参数非法返回 -1（out 不可用）。 */
int detect_select(const struct profile **cands, int n_cands,
                  const struct fact_set *facts,
                  struct detect_select_result *out);

void detect_select_result_free(struct detect_select_result *r);

#endif /* CCS_CORE_DETECT_H */
