/* config.h — 新配置系统（设计文档 §7）：INI 风格，语义继承旧 conf，语法重写。
 * M1 只实现新 INI 语法 + Linux 16 项实际消费的键子集。
 * 查找顺序：--config 显式指定 → /zip 内嵌（仅 cosmopolitan 构建） →
 * exe 所在目录 ccs-audit.conf → /etc/ccs-audit.conf。不用 cwd。 */
#ifndef CCS_CONFIG_H
#define CCS_CONFIG_H

#include <stdio.h>

/* D4-P2-03：INI 解析上限（config.c 与 custom.c 共用）：文件大小上限
 * 64 MiB（同 eng_read 口径），单行上限 64 KiB（仓库内配置最长行约
 * 1.6 KiB，留足余量）；超限即拒绝加载，不做无界增长。 */
#define CCS_CONFIG_MAX_FILE_SIZE (64u << 20)
#define CCS_CONFIG_MAX_LINE_LEN (64u << 10)

/* 解析文件；0=成功。语法错误打印 "路径:行号: 原因" 到 stderr 并返回 -1。 */
int cfg_load(const char *path);
/* 分层加载：与 cfg_load 同语法，按给定来源记录每个键；后加载的层覆盖
 * 同名键的值与来源。0=成功，-1=解析失败。
 * M6-B B2：以 CFG_SRC_BAKED 成功加载后，若 baked 层自身未写
 * [core] allow_ambient_config = true，则清除全部 ambient 层
 * （CFG_SRC_CONFIG）条目并计数（见 cfg_ambient_suppressed_count）。 */
int cfg_load_layered(const char *path, int source);
/* --scenario <file>：只允许 [scenario] 段的场景声明文件（授权用户/
 * 管理员/组任务/弱密码用户等，见 README）。以 CFG_SRC_EXPLICIT 加载
 * （操作员显式意图，可覆盖 baked 的同名 scenario 键，但文件内出现
 * [core] 等其他段一律拒绝——那是 --config 的事，防止 scenario 文件
 * 夹带 destructive/auto_fix_authorized 等钉值覆写）。空文件/无键
 * 同样拒绝（操作员多半指错了文件，静默无-op 会让账户项继续不判定）。
 * 0=成功，-1=解析/段限制失败（已打印原因，本次条目不合并）。 */
int cfg_load_scenario_file(const char *path);
/* M6-B B2 审计状态（一次 profile_load_all 分层加载会话）：baked 层
 * 是否已加载、baked 是否显式允许 ambient、被清除的 ambient 条目数。
 * cfg_reset() 不清零它们（(d) 步重放时也要复位 store）；会话开始时
 * 由 profile_load_all 调 cfg_reset_load_audit() 显式清零。 */
int cfg_baked_loaded(void);
int cfg_ambient_allowed_by_baked(void);
int cfg_ambient_suppressed_count(void);
void cfg_reset_load_audit(void);
/* M6-B B4：把出厂 fix_tier 默认表（configs/fix_tier_defaults.conf）
 * 作为 builtin-template 最底层读入；缺失静默跳过（返回 0），存在但
 * 解析失败返回 -1。profiles_dir 为出厂模板目录（可为 NULL）。 */
int cfg_load_fix_tier_defaults(const char *profiles_dir);
/* 以指定来源写入单个键（存在则覆盖值与来源，不存在则新增）。 */
void cfg_set_sourced(const char *section, const char *key, const char *value, int source);
/* 某键的来源（enum cfg_source），无此键返回 -1。 */
int cfg_source_of(const char *section, const char *key);
/* 清空全部条目与来源路径（供 profile 二阶段重建用）。 */
void cfg_reset(void);
/* 条目枚举（profile 候选目录构建与分层重放用）：i 越界时返回 NULL/-1。 */
int cfg_entry_count(void);
const char *cfg_entry_section(int i);
const char *cfg_entry_key(int i);
const char *cfg_entry_value(int i);
int cfg_entry_source(int i);
/* 枚举全部段名 / 某段下全部键名（首次出现顺序，去重）：返回 malloc'd
 * 数组，用 cfg_free_list(list, n) 释放；无段/无键时返回 NULL（*n=0）。 */
char **cfg_list_sections(int *n);
char **cfg_list_keys(const char *section, int *n);

/* 配置键来源（M1 分层模型；枚举值顺序即优先级从低到高）。 */
enum cfg_source {
    CFG_SRC_BUILTIN_TEMPLATE = 0, /* 出厂模板目录 *.conf */
    CFG_SRC_CONFIG = 1,           /* ambient：exe 目录 / /etc 配置 */
    CFG_SRC_BAKED = 2,            /* /zip/ccs-audit.conf（bake-in 层） */
    CFG_SRC_EXPLICIT = 3,         /* --config 显式指定 */
    CFG_SRC_CLI = 4,              /* 命令行参数 */
    CFG_SRC_OVERRIDE = 5,         /* [overrides] 人工覆写 */
    CFG_SRC_CWD_TEMPLATE = 6,     /* D4-P1-2：不可信 CWD 回退模板目录
                                  * （./configs/profiles，且与二进制自家
                                  * 源码树不是同一目录）里的 *.conf。
                                  * 枚举值最高：候选来源取链上最大值，故
                                  * 继承了 CWD 模板的画像同样记为该来源，
                                  * 不得参与自动选择；重放守卫同 builtin-
                                  * template 口径丢弃其全局条目。 */
    CFG_SRC_ENV_TEMPLATE = 7      /* D5-P1-1：CCS_AUDIT_PROFILES_DIR 指向
                                  * 的模板目录里的 *.conf。env 是持久的
                                  * 隐性环境状态（可藏在共享 playbook、
                                  * wrapper 脚本、CI 环境或被污染的 shell
                                  * 配置里），未经属主/模式/链接校验，故
                                  * 与 CWD 回退同口径：其画像永不参与自动
                                  * 选择（只允许显式 --profile），root 下
                                  * 自动选择直接 fail-closed；枚举值最高，
                                  * 继承了 env 模板的画像同样记为该来源；
                                  * 重放守卫同 builtin-template 口径丢弃
                                  * 其全局条目。baked 在场时 env 仍由
                                  * profile_baked_env_conflict 在入口
                                  * 直接拒绝（不受本枚举影响）。 */
};
/* 来源名：builtin-template/config/baked/explicit/CLI/override；越界返回 "?"。 */
const char *cfg_source_name(int source);
/* 按 §7 顺序查找并加载；找到并加载成功返回 0，未找到任何配置返回 1
 * （用内置默认，不算错误），解析失败返回 -1。 */
int cfg_load_default_search(const char *explicit_path);
const char *cfg_source_path(void); /* 实际加载的路径，未加载为 NULL */
/* 高权数据文件信任边界：root/提权运行时拒绝非 root/SYSTEM 所有或组/他人可写；
 * 非提权仅警告。1=可加载，0=拒绝。 */
int cfg_privileged_file_trust_ok(const char *path);
#ifdef _WIN32
/* P1-6（2026-12-05）：Windows 句柄级可信打开——CreateFileA 打开后在
 * 同一 HANDLE 上做重解析点强制拒绝 + GetSecurityInfo 信任判定，再把
 * 同一 HANDLE 经 _open_osfhandle/_fdopen 转成 FILE* 解析（校验与读取
 * 同一对象，不按路径二次打开）。enforce_trust=1 时不跟随重解析点并做
 * ACL 信任判定（ambient/custom 路径）；=0 时跟随链接、只校验普通文件
 *（与 POSIX 侧 enforce_trust=0 的 open()+fstat S_ISREG 同口径）。
 * 返回 NULL=拒绝或打不开（原因已打印）。未验证：无 MinGW、未编译、
 * 未真机验证；MinGW/MSVC CRT 均提供 _open_osfhandle/_fdopen。 */
FILE *cfg_win_fopen_trusted(const char *path, int enforce_trust);
#endif

const char *cfg_get(const char *section, const char *key); /* 原始字符串，无则 NULL */
int   cfg_get_bool(const char *section, const char *key, int def);
long  cfg_get_int(const char *section, const char *key, long def);
/* list 类型：空格或逗号分隔。返回 malloc'd 数组（*n 为个数），无键返回 NULL。 */
char **cfg_get_list(const char *section, const char *key, int *n);
void   cfg_free_list(char **list, int n);

/* init-config：生成全注释默认配置 */
void cfg_write_default(FILE *out);

#endif /* CCS_CONFIG_H */
