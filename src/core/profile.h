/* profile.h — M1 config-defined profile（v3 设计 §3.1/§3.1.1、§4.1、§4.3）。
 * profile 是 config 一等数据：[profiles.<name>] 段定义检查项启用集、
 * 期望值、fix_tier、场景提示、声明式 detect 与 inherits 继承链。
 * 本文件只负责 profile 的解析/合并/选择/生效编排与 --show-config 输出；
 * detect 求值见 detect.h（detect 子模块），fix_tier 求值见 fix_tier.h
 * （fix_tier 子模块）。引擎只消费求值后的生效 config。 */
#ifndef CCS_PROFILE_H
#define CCS_PROFILE_H

#include <stdio.h>

/* 声明式探测谓词（detect 子模块共用，字段冻结，勿改）。
 * kind: 0=on_command（target 为 argv 串，空白分隔），1=on_file（target 为
 * 路径），2=fact（target 为事实键）。匹配键按 kind 取用，见 v3-design §3.1.2。 */
struct detect_pred {
    int kind;             /* 0=on_command, 1=on_file, 2=fact */
    char *target;         /* 命令 argv 串 / 文件路径 / 事实键 */
    char *expect;         /* 精确值（on_command stdout / fact 值） */
    char *expect_regex;   /* ERE（stdout / 文件内容 / fact 值） */
    char *expect_contains;/* 子串（仅 on_command stdout） */
    int expect_exit;      /* 期望退出码（仅 on_command） */
    int has_expect_exit;
    int exists;           /* 期望存在性（仅 on_file） */
    int has_exists;
};

/* 一个 profile 的继承展开后形态（build 时已把父链合并进来）。
 * enabled/disabled 为最终集合（启停冲突由子 profile 决定）；
 * expected_values / scenario_prompts 为合并后平行数组（同名键子覆写父）；
 * fix_tier_override 为合并后平行数组（同 check 子覆写父；只对选中本
 * profile 时生效，见 write_effective_profile 与 M3-C 议定）；
 * detect / detect_any 为合并后谓词（同目标条件子覆写父，不同目标叠加）。
 * source 为定义该 profile 的最高优先级层来源（enum cfg_source）。 */
struct profile {
    char *name;
    char *inherits;       /* 父 profile 名；无父为 NULL（inherits=none 亦然） */
    char *fix_tier;       /* base|cp-core|cp-aggressive|full；未声明为 NULL */
    char **enabled;       /* 最终启用集 */
    int n_enabled;
    char **disabled;      /* 最终禁用集 */
    int n_disabled;
    char **ev_check;      /* expected_values 平行数组：check id */
    char **ev_key;        /* expected_values 平行数组：键 */
    char **ev_val;        /* expected_values 平行数组：值 */
    int n_ev;
    char **ov_check;      /* fix_tier_override 平行数组：check id */
    char **ov_val;        /* fix_tier_override 平行数组：值
                           * （base|cp-core|cp-aggressive|full|audit-only） */
    int n_ov;
    char **sp_id;         /* scenario_prompts 平行数组：提示 id */
    char **sp_text;       /* scenario_prompts 平行数组：提示文本 */
    int n_sp;
    struct detect_pred *detect;      /* AND 组 */
    int n_detect;
    struct detect_pred *detect_any;  /* OR 组：任一命中即组命中 */
    int n_detect_any;
    int source;
};

/* 出厂模板目录搜索（v3-design §3.1.1/§4.3；2026-12-05 Critical-1 修复后）：
 * 环境变量 CCS_AUDIT_PROFILES_DIR（显式意图，非空时直接采用，不再向下回退）
 * > baked 在场（/zip/ccs-audit.conf 存在）时返回 NULL，不返回任何磁盘目录
 * > exe 目录 profiles/ > exe 目录 ../configs/profiles
 * > ./configs/profiles（仅原生开发构建保留；APE/release 构建已移除该回退）。
 * 返回 malloc'd 路径（调用方释放），无一存在返回 NULL。
 * 注意：磁盘模板目录文件加载前须过 profiles-only 预检（profile.c 内），
 * 且生效重放时 builtin-template 来源的非 profiles.* 条目会被丢弃。
 * 注意（新发现 2 (a)，2026-12-05）：本函数仍按上序返回 env 目录——
 * baked 在场时 env 目录的拒绝由 profile_load_all 入口经
 * profile_baked_env_conflict() 执行（fail-closed），不在本函数内；
 * 本函数是纯定位查询，调用方只有 profile_load_all（与自检）。 */
char *profile_builtin_dir(void);

/* D4-P1-2：同 profile_builtin_dir，另经 *src_out 报告模板目录来源：
 * 二进制旁目录为 CFG_SRC_BUILTIN_TEMPLATE；环境变量 CCS_AUDIT_PROFILES_DIR
 * 为 CFG_SRC_ENV_TEMPLATE（D5-P1-1：env 目录未经校验，其画像不得参与自动
 * 选择，root 下自动选择直接 fail-closed）；CWD 回退 ./configs/profiles
 * 若与二进制自家源码树的 configs/profiles 是同一目录（自源码树内运行
 * 原生二进制）同样记 builtin-template，否则记 CFG_SRC_CWD_TEMPLATE
 * （不可信 CWD 模板：其画像不得参与自动选择，root 下自动选择直接
 * fail-closed）。无目录时 *src_out 置 -1。
 * src_out 为 NULL 时退化为 profile_builtin_dir()。 */
char *profile_builtin_dir_ex(int *src_out);

/* 新发现 2 (a)：baked 在场且 CCS_AUDIT_PROFILES_DIR 非空时为 1——
 * profile_load_all 入口据此 fail-closed 拒绝加载（baked artifact 是
 * 自包含的；env 是持久的隐性环境状态，与每次调用的显式 --config 有
 * 本质区别）。无 baked 时为 0（env 仍是合法的显式意图通道）。 */
int profile_baked_env_conflict(void);

/* 从当前已加载的各层 config 中构建候选 profile 目录并解析 inherits。
 * 合并规则见 struct profile 注释；禁止继承环、未知父 profile、未知
 * check id（对照 linux+windows+bsd 三表并集），违规则返回 -1 并向
 * stderr 说明。成功返回 0。重建会使旧的选中结果失效（选中清空）。 */
int profile_build_candidates(void);

/* 候选目录访问（profile_build_candidates 成功后有效；按名字排序）。 */
const struct profile *profile_find(const char *name);
int profile_candidate_count(void);
const struct profile *profile_candidate(int i);
/* 继承链长度（含自身；无父为 1）。p 为 NULL 返回 0。 */
int profile_chain_len(const struct profile *p);

/* 选择与生效编排（二阶段，v3-design §3.1.1/§4.3；2026-12-05 Critical-1 修复后）：
 * (a) 按优先级从低到高分层加载：fix_tier 默认表（builtin）→ 出厂模板目录
 *     全部 *.conf（builtin-template；加载前过 profiles-only 预检，含 [core]/
 *     顶层 [checks.*] 等全局段的文件整轮拒绝）→ ambient（exe 目录
 *     ccs-audit.conf 与 /etc/ccs-audit.conf，各存在者各为一层，来源 config，
 *     信任校验沿用 cfg_privileged_file_trust_ok；baked 未显式允许时 ambient
 *     被清除）→ /zip/ccs-audit.conf（若存在，baked 层，钉住安全关键 [core] 键）
 *     → explicit_config_path（来源 explicit，唯一可覆盖 baked 钉值的显式通道）；
 * (b) profile_build_candidates；
 * (c) 选择：explicit_profile 非空则跳过探测直接选中（找不到则失败）；
 *     否则调 detect_select 探测；零匹配回落 generic（generic 模板不
 *     存在时回落为“无 profile”，行为与 v2 一致）；多匹配由 detect_select
 *     按继承链最长裁决，ambiguous 时回落 generic 并在结果中标注。
 *     自动选择候选资格（新发现 2 (c)/(d)，2026-12-05）：generic 恒不参
 *     选；无 detect 条件的 template 来源（CFG_SRC_BUILTIN_TEMPLATE）
 *     profile 同样不参选（空 AND 恒真，参选即永远命中，只能显式
 *     --profile 选中；baked/explicit 来源的无 detect profile 不受此限，
 *     因其来源已是可信/显式意图）；不可信 CWD 模板来源
 *     （CFG_SRC_CWD_TEMPLATE）与 env 模板来源（CFG_SRC_ENV_TEMPLATE，
 *     D5-P1-1）的 profile 无论有无 detect 条件一律不参选，只能显式
 *     --profile 选中；root 下出厂模板取自 CWD 回退或 env 目录时自动
 *     选择直接 fail-closed（profile_load_all 入口）；baked 或显式
 *     --config 来源的 [core] allowed_profiles 非空时，自动选择只在白名
 *     单内候选（显式 --profile 不受白名单限制；模板/ambient 来源的同名
 *     键一律忽略，空值 = 不限制；白名单过滤后零匹配仍回落 generic）。
 * (d) 生效：cfg_reset 后重建——先把选中 profile 的继承展开值写入生效
 *     config 最底层（[profile.effective] 与 [core] fix_tier，来源取该
 *     profile 的 source），再按 (a) 的层顺序重放各层非 profiles.* 条目
 *     （后层覆盖），最后调 fix_tier_evaluate() 求值填入各检查项 fix_enabled。
 *     重放守卫：来源为 builtin-template 的条目只允许 profiles.* 与
 *     fix_tier_defaults.*，其余段丢弃并告警（第二道防线）。
 * 成功返回 0，任一步失败返回 -1。 */
int profile_load_all(const char *explicit_config_path, const char *explicit_profile);

/* 选中结果访问器（profile_load_all 成功后有效）。 */
const char *profile_selected_name(void);      /* 未选中返回 NULL */
int profile_selected_explicit(void);          /* 1=显式 --profile 指定 */
const struct profile *profile_selected(void); /* 未选中返回 NULL */
int profile_selection_ambiguous(void);        /* 1=探测多匹配歧义，回落 generic */

/* P0-3 运行时 schema 校验结果（profile_load_all 成功后有效；加载失败
 * 时 profile_load_all 已返回 -1，本组值不更新——调用方不得在失败后
 * 读它们）：
 *   profile_schema_validated()：本次加载是否跑过运行时 schema 校验；
 *   profile_schema_warn_count()：warn 模式下仅告警的错误数（strict 通
 *     过时为 0）；
 *   profile_schema_mode()：本次生效的校验模式，"strict" 或 "warn"
 *     （[core] schema_validation，缺省 strict；baked artifact 下恒
 *     strict，见 profile.c profile_load_all 末尾）。 */
int profile_schema_validated(void);
int profile_schema_warn_count(void);
const char *profile_schema_mode(void);

/* 新发现 2 (b)：scan/report 头部画像行（与 show-config 同一口径）：
 *   selected_profile: <名> (source: <来源>, explicit: yes/no)
 * 来源取选中画像的定义层（cfg_source_name：baked / builtin-template /
 * explicit / config …）；explicit 取 profile_selected_explicit()
 * （--profile 是否显式指定）。未选中时名 "(none)"、来源 "-"。
 * 经 fprintf_term 输出：画像名来自配置文件（模板/env/显式文件内容
 * 均可由攻击者控制），须过 sanitize_terminal（复审新发现 1 的同族面）。
 * 调用方：main.c cmd_scan（scan stdout 头部；--json 时走 stderr，
 * 保 stdout 为单一 JSON 文档）与 report.c report_write_text（文本
 * 报告文件头部）。 */
void profile_print_selected_header(FILE *out);

/* M2 期望值读取辅助（v3-design §7.5，供全体 M2 子代理用；签名冻结）：
 * 读 [profile.effective] 下 checks.<check-id>.expected_values.<key>
 * （profile_load_all 生效步骤写入；带点键如 net.ipv4.tcp_syncookies
 * 取 ".expected_values." 之后整段，故键内可含 '.'）。
 * 未设置（或 check_id/key 为 NULL/空、或值为空串）返回 NULL。返回指针归 config
 * 存储所有，调用方不得释放/修改；下次 cfg_reset/重载后失效。 */
const char *profile_expected_value(const char *check_id, const char *key);

/* --show-config 数据输出：selected_profile、是否显式指定、候选列表及每个
 * 候选命中/未命中条件、inherits 展开链、fix_tier、逐项 fix_tier /
 * fix_enabled / fix_tier_source、disabled/dismissed/overridden/excluded
 * 集合、schema 版本（"v3-m1"）、逐项来源标注。键名含 password/secret/
 * token 的值打印为 ***。 */
void profile_show_config(FILE *out);

#endif /* CCS_PROFILE_H */
