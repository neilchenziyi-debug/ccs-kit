/* fix_tier.h — M1 fix_tier 预求值（设计 v3-design.md §3.14、§4.1）。
 *
 * 档位 = config 预求值后实际开放应用的修复集，与 profile 数据正交。
 * 四档严格包含：base ⊂ cp-core ⊂ cp-aggressive ⊂ full。
 * 引擎只读求值后的 checks.<id>.fix_enabled，本模块不含任何
 * "if tier == ..." 运行时分支，只做 config 求值。
 *
 * 配置键（INI 序列化）：
 *   [core] fix_tier = base|cp-core|cp-aggressive|full
 *     （无显式档位时缺省 base；cp-* 出厂模板自带 fix_tier=cp-core，
 *     由 profile 子模块写入此键。）
 *   [fix_tier_defaults.<tier>] includes = <lower-tier>|none
 *   [fix_tier_defaults.<tier>] checks.<id>.fix_enabled = 0|1
 *   [checks.<id>] fix_tier_override = base|cp-core|cp-aggressive|full|audit-only
 * 求值后写入生效 config（供 --show-config / 引擎读取）：
 *   [checks.<id>] fix_enabled = 0|1
 *   [checks.<id>] fix_tier = base|cp-core|cp-aggressive|full|audit-only
 *   [checks.<id>] fix_tier_source = builtin-template|config|baked|explicit|CLI|override|cwd-template|env-template
 *
 * ---- config 层 API（由 src/config.{c,h} 提供）----
 * 本模块只读 cfg_get，写操作走 cfg_set_sourced，来源查询走
 * cfg_source_of，枚举走 cfg_list_sections / cfg_list_keys。
 * cfg_source_of 返回值是来源码（见 FIX_TIER_SRC_*），不是字符串；
 * 与 §4.3 优先级链上的来源名一一对应（CLI 为规范大写）。
 * cfg_list_sections / cfg_list_keys 返回 malloc'd 字符串数组，
 * 用既有 cfg_free_list(list, n) 释放；段不存在时返回 NULL（*n=0）。
 * 枚举必须覆盖已合并的整张 config 表（多次 cfg_load 累积后的状态），
 * 不能只读最后一次加载的文件，否则未知 id 校验会漏报。
 */
#ifndef CCS_FIX_TIER_H
#define CCS_FIX_TIER_H
#include <stddef.h>

/* 档位序：数值越大包含越多。 */
#define FIX_TIER_BASE 0
#define FIX_TIER_CP_CORE 1
#define FIX_TIER_CP_AGGRESSIVE 2
#define FIX_TIER_FULL 3
/* fix_tier_check_tier() 对 audit-only 的返回值（不是档位）。 */
#define FIX_TIER_AUDIT_ONLY (-2)

/* cfg_source_of() 来源码 → 来源名（fix_tier_source 写入值）：
 *   0 builtin-template  1 config  2 baked  3 explicit  4 CLI  5 override
 *   6 cwd-template  7 env-template */
#define FIX_TIER_SRC_BUILTIN_TEMPLATE 0
#define FIX_TIER_SRC_CONFIG 1
#define FIX_TIER_SRC_BAKED 2
#define FIX_TIER_SRC_EXPLICIT 3
#define FIX_TIER_SRC_CLI 4
#define FIX_TIER_SRC_OVERRIDE 5
#define FIX_TIER_SRC_CWD_TEMPLATE 6
#define FIX_TIER_SRC_ENV_TEMPLATE 7

/* ---- config 子模块提供的 API（声明见 src/config.h）---- */
/* 某条目 (section, key) 的来源码；条目不存在时返回值无意义（调用方
 * 只对已确认存在的声明条目查询）。 */
extern int cfg_source_of(const char *section, const char *key);
/* 写生效 config 条目并记来源（来源码为上表 int 码）。 */
extern void cfg_set_sourced(const char *section, const char *key,
                            const char *value, int source);
/* 枚举全部段名；返回 malloc'd 数组，用 cfg_free_list(list, n) 释放。 */
extern char **cfg_list_sections(int *n);
/* 枚举某段下全部键名；返回 malloc'd 数组，用 cfg_free_list(list, n) 释放。 */
extern char **cfg_list_keys(const char *section, int *n);

/* 解析档位名：base=0、cp-core=1、cp-aggressive=2、full=3；
 * 非法（含 NULL、空串、"audit-only"、大小写不符）返回 -1。
 * "audit-only" 不是档位：override 解析时由调用方先行比对。 */
int fix_tier_parse(const char *s);
/* 档位名：0..3 返回 "base"/"cp-core"/"cp-aggressive"/"full"，越界返回 NULL。 */
const char *fix_tier_name(int tier);
/* tier 是否包含 lower（纯档位序比较：tier >= lower）：1=包含，0=不包含
 * （含任一参数越界）。与 config 里的 includes 链无关；链本身由
 * fix_tier_evaluate() 校验为严格线性链。 */
int fix_tier_includes_ok(int tier, int lower);

/* 按 §3.14 求值：读 [core] fix_tier、fix_tier_defaults.*、
 * [checks.<id>] fix_tier_override；校验通过后把每个已知检查项的
 * fix_enabled / fix_tier / fix_tier_source 写入生效 config。
 * 缺省策略 fail-closed（D4-P1-6）：未在任何档位声明、且无 override
 * 的项 fix_enabled=0（归属 base，来源 builtin-template）；出厂表须显
 * 式声明每一个有意启用的项。defaults 表里的未知 check id 与 override
 * 段同口径硬拒绝（拼写错误不得静默跳过）。
 * 校验失败（非法档位值、includes 链断裂/成环/跳级、破坏严格包含的
 * 默认表、非法 0/1 值、未知 check id）时返回 -1，不写任何结果，
 * 且之前一次成功求值的状态失效（其后查询返回 -1）。
 * 幂等：重复调用结果一致。0=成功，-1=校验失败。 */
int fix_tier_evaluate(void);

/* 求值后查询：读生效 config。未求值、id 为 NULL 或未知 id 时返回 -1；
 * 否则返回 fix_enabled（0 或 1）。 */
int fix_tier_check_enabled(const char *check_id);
/* 求值后查询归属档位：audit-only 返回 FIX_TIER_AUDIT_ONLY(-2)，
 * 其余返回 0..3；未求值、id 为 NULL 或未知 id 时返回 -1。
 * 未在任何档位默认表/override 声明的项归属 base（0）。 */
int fix_tier_check_tier(const char *check_id);
/* deep28 B-P1-3：scan 报告项头标注（[audit-only] /
 * [fix档位 X] / [fix档位 X 未开放]），写入 buf 返回 buf；
 * 未知 id 返回空串。 */
const char *fix_tier_annotation(const char *check_id, char *buf, size_t n);

#endif /* CCS_FIX_TIER_H */
