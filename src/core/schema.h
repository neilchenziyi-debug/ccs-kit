/* schema.h — bake-in config 的 schema 校验（M6-A，设计文档 §4.3 第 1 条）。
 *
 * pack 在嵌入配置之前必须先跑本校验（见 schema_validate_file）；
 * 校验失败时不得产出 artifact。v2 的 placeholder scrub 在当前树内
 * 并不存在（grep 无 scrub 代码），本校验是 placeholder 残留的唯一
 * 门禁；若日后补 scrub，它也只是防呆层，不能替代本校验。
 *
 * schema 版本与 M1 profile 序列化格式一致：v3-m1（见 profile.c）。
 */
#ifndef CCS_SCHEMA_H
#define CCS_SCHEMA_H

/* bake-in config schema 版本。 */
#define CCS_SCHEMA_VERSION "v3-m1"

/* 校验配置文件 path：先 cfg_load 解析（语法错误即失败），再做语义校验。
 * 0=通过（打印一行通过信息到 stdout），-1=失败（每条错误打印到
 * stderr，形如 "schema: <path>: [<section>] <key>: <原因>"）。
 * 失败时调用方不得产出 artifact（cmd_pack 在校验通过前不触碰输出）。 */
int schema_validate_file(const char *path);
/* deep11：最近一次校验的警告数（未知 EV/scenario/sshd 键、危险组合）。 */
int schema_last_warnings(void);
int schema_last_errors(void);
/* deep11 A-P2-4：EV 键是否在消费方注册表内（含开放形态）。 */
int schema_ev_known(const char *check, const char *key);
/* deep11 A-P2-6：画像名合法性（[A-Za-z0-9_-]+ 且非 none）。 */
int schema_profile_name_valid(const char *name);
/* 对当前已加载的 cfg 条目做语义校验（path 仅用于错误信息中的定位）。 */
int schema_validate_loaded(const char *path);
/* P0-3 运行时校验：对 profile_load_all() 分层加载完成后的合并生效
 * 配置做 schema 校验。跳过求值输出条目（[profile.effective] 整段与
 * [checks.<id>] 的 fix_enabled/fix_tier/fix_tier_source——均由 profile
 * 生效/fix_tier 求值写入，手写同名键已被求值覆盖，故跳过不会漏掉手写
 * 非法输入）；其余条目与跨字段规则与 pack 路径同口径。成功不向 stdout
 * 打印（scan --json 的 stdout 须保持纯净）；错误逐条打印到 stderr。
 * 0=通过，-1=失败；*n_errors_out / *n_entries_out（可 NULL）得错误数 /
 * 校验条目数。开关语义（[core] schema_validation，strict 默认 / warn
 * 开发兼容；baked artifact 下 warn 不生效）由调用方 profile_load_all
 * 决定，本函数只做校验本身。 */
int schema_validate_runtime(const char *path, int *n_errors_out, int *n_entries_out);
/* deep22 P2-2：quiet=1 只计数不逐条打印（--scenario 复验去重）。 */
int schema_validate_runtime_ex(const char *path, int *n_errors_out,
                               int *n_entries_out, int quiet);

#endif /* CCS_SCHEMA_H */
