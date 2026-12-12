/* guesser.h — 自动 Guesser（v3 M4-B3，设计文档 §3.13）。
 * 定位写死：Guesser 是“候选排序”，不是“答案推导”；它根据已观察证据
 * 把最像答案的对象排在前面，最终判断和填写始终由选手完成。
 *   - 只读：不写答案文件、不改系统、不访问 scoring service；输出只到
 *     stdout（--json 时同样只到 stdout，无 --output 写文件选项）。
 *   - 置信度只用于排序，报告中不得显示为“正确答案概率”。
 * pattern 库：代码内静态 pattern 表（7 个）+ config 可覆写权重
 * （[guesser] <pattern-id>.weight，缺省 1.0；<pattern-id>.enabled=false
 * 可停用单个 pattern）。pattern id、匹配输入、排名字段、置信度权重、
 * 适用 profile 选择器的完整 config schema 声明留给 M6；本批只做
 * 权重覆写与停用开关。
 * 输入证据：复用 forensics 收集器（机读条目快照）与 timeline --cluster
 * 输出；不重新实现探测逻辑。 */
#ifndef CCS_CORE_GUESSER_H
#define CCS_CORE_GUESSER_H

#include <stdio.h>

/* Guesser 运行选项（由 guesser_cmd 解析 CLI 填充）。 */
struct guesser_opts {
    const char *path;        /* --path：取证作用域（转交给 forensics 收集器） */
    const char *user;        /* --user：按 owner 过滤 */
    const char *since;       /* --since：时间窗下界 */
    const char *until;       /* --until：时间窗上界 */
    long limit;              /* --limit N：每 pattern 候选上限（0=缺省 3） */
    const char *decode_input; /* --decode <编码串>：供 decoded_message pattern 用 */
    const char *pattern;     /* --pattern <id>：只跑单个 pattern */
    int json;                /* --json：stdout 输出 JSON（仍不写文件） */
    long time_budget_ms;     /* --time-budget <秒> 换算成的毫秒（D4-P1-11：
                              * guesser 收集器须受同一全局预算约束；
                              * 0=未指定（走环境变量或 120 秒默认），
                              * -1=不限）。 */
};

/* 子命令入口：argv[0] 应为 "guesser" 后的第一个参数。返回进程退出码
 *（0=成功，1=执行失败，2=用法错误）。 */
int guesser_cmd(int argc, char **argv, FILE *out);

/* 直接运行（供自检与 forensics report 未来集成）：收集证据、按 7 个
 * pattern 排序并打印到 out。返回候选总数，<0=执行错误。 */
int guesser_run(const struct guesser_opts *o, FILE *out);

/* pattern 权重覆写：读 [guesser] <id>.weight（缺省 1.0，夹取到 0..2）；
 * 未加载配置时返回 1.0。 */
double guesser_pattern_weight(const char *id);

/* pattern 停用开关：读 [guesser] <id>.enabled（缺省启用）。 */
int guesser_pattern_enabled(const char *id);

/* pattern 表条目（静态表，见 guesser.c）。 */
struct guesser_pattern_def {
    const char *id;
    const char *title;   /* 人类可读题型 */
    const char *input;   /* 输入证据 */
    const char *rank_by; /* 排序依据 */
};

/* 返回静态 pattern 表（不拥有，调用方不得释放）；*n_out 置个数。 */
const struct guesser_pattern_def *guesser_patterns(int *n_out);

#endif /* CCS_CORE_GUESSER_H */
