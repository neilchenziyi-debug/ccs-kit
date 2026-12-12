/* checks.h — Linux vendor 检查项表（设计文档 §4 首版 16 项） */
#ifndef CCS_LINUX_CHECKS_H
#define CCS_LINUX_CHECKS_H

#include "../../core/registry.h"
#include "../../util.h"

struct txn;

/* deep12 A 片：统一 PAM 语义模型（实现 checks.c，checks_v2s.c 共用）。
 * 逻辑行拼接续行（行尾 '\'，C-P0-1）；类型/控制字段大小写不敏感
 * （libpam 实证，C-P1-3）；参数 token 精确匹配、'#' 后注释不计。 */
struct ccs_pam_line {
    char type[32];      /* 已剥 '-' 前缀并小写化 */
    char control[256];  /* 单词控制字段小写化；bracket 整体小写化 */
    char module[256];   /* 原样（路径大小写敏感） */
    char args[1024];    /* 参数 token 空格连接（注释已剥） */
};
int ccs_pam_parse_line(const char *line, struct ccs_pam_line *out);
int ccs_pam_module_is(const struct ccs_pam_line *pl, const char *mod);
int ccs_pam_arg_present(const struct ccs_pam_line *pl, const char *key);
int ccs_pam_arg_long(const struct ccs_pam_line *pl, const char *key, long *out);
int ccs_pam_arg_value(const struct ccs_pam_line *pl, const char *key,
                      char *buf, size_t bufsz);
int ccs_pam_arg_token(const struct ccs_pam_line *pl, const char *tok);
/* 续行拼接后的逻辑行数组；ccs_pam_free_lines 释放。 */
char **ccs_pam_logical_lines(const char *content, int *n_out);
void ccs_pam_free_lines(char **v, int n);
/* pam-auth-update profile 同步（A-P1-4，实现 checks.c）：
 * 存在 /usr/share/pam-configs 时返回 1。 */
int ccs_pam_configs_present(void);
/* profile Password 段 module 行 token 同步：剥 prefix* 后追加 token
 * （token 为 NULL 时只剥）；返回排队的 profile 文件数。 */
int ccs_pam_profile_password_token(struct txn *t, const char *module,
                                   const char *prefix, const char *token);
/* profile 全部段 module 行剥指定 token（如 nullok）。 */
int ccs_pam_profile_strip_token(struct txn *t, const char *module,
                                const char *tok);
/* profile Password 段 module 行是否已有 prefix 数值 >= want
 * （want<0 时只查 token 存在）。无 pam-configs 返回 1（不判定）。 */
int ccs_pam_profile_password_token_ok(const char *module, const char *prefix,
                                      long want);
/* profile Auth/Password 段 pam_unix 是否仍含 nullok（A-P1-4）。 */
int ccs_pam_profile_nullok_present(void);

/* deep11 E-P2-1/E-P1-3..5：required 清单与 firewall 关键端口的
 * 统一入口（实现 checks_m2.c，checks.c/checks_v1.c 共用，杜绝
 * 两份副本口径漂移）。required = [scenario] ∪ profile EV 预声明
 * （scenario 声明不再整表替换 EV）。返回数组用 cfg_free_list 释放。 */
char **ccs_required_services_list(int *n_out);
int ccs_required_service_has(const char *name);
/* 关键服务入站端口串（"2222/tcp" 形）：sshd 全部实际监听端口
 * （Include 展开、Port/ListenAddress 累积、等号形态）、required
 * 已知映射、vsftpd（required 含 vsftpd 或 Mint）控制+被动段、
 * [linux.firewall] allow_ports。 */
void ccs_fw_critical_ports(struct strvec *out);
/* ufw status 中 "allow X" 是否已有 ALLOW IN Anywhere 规则；
 * 仅有来源受限的 ALLOW IN 时返回 0 且 *restricted_out=1；
 * ALLOW OUT 不算已放行。 */
int ccs_ufw_rule_present(const char *status, const char *rule,
                         int *restricted_out);
/* vsftpd 是否关键服务（required 含 vsftpd/ftp 或 Mint 发行版）；
 * 仅 vsftpd.conf 残留不算（E-P2-2）。 */
int ccs_vsftpd_wanted(void);
/* 被动段是否已钉进 vsftpd.conf（pasv_min/max 均已配置）；
 * 非关键服务返回 1。fix 钉配置用 ccs_vsftpd_pin_pasv。 */
int ccs_vsftpd_pasv_pinned(void);
void ccs_vsftpd_pin_pasv(struct txn *t);

extern const struct check_item linux_checks[];
extern const int linux_checks_count;

/* v1 移植表（bash 59 项中 checks.c 未覆盖的 39 项，见 checks_v1.c）。
 * 对外顺序由 core/registry.c 按 bash 注册表顺序与 linux_checks 合并。 */
extern const struct check_item linux_v1_checks[];
extern const int linux_v1_checks_count;

/* v2 补充项（docs/2026-11-16-v2-supplement-design.md §4.1 增量，见 checks_v2s.c）。 */
extern const struct check_item linux_v2s_checks[];
extern const int linux_v2s_checks_count;

/* M2 Linux 共享新增项（设计 §3.3，见 checks_m2.c）。 */
extern const struct check_item linux_m2_checks[];
extern const int linux_m2_checks_count;

/* M2 Mint 差异项（设计 §3.4，见 checks_mint.c）。 */
extern const struct check_item linux_mint_checks[];
extern const int linux_mint_checks_count;

/* M3 Debian 差异项（设计 §3.5，见 checks_debian.c）。 */
extern const struct check_item linux_debian_checks[];
extern const int linux_debian_checks_count;

/* 自检钩子：转发 checks_v1.c 的 static run_cap（高-1 回归用，
 * 断言子进程退出码不被 eng_result_free 清零）；生产路径不调用。 */
int ccs_test_run_cap(const char *const *argv, char **out);

/* 自检钩子：sysctl 基线条目比对（">=N" 与 "?" 可选前缀语义）。 */
int ccs_test_sysctl_entry_ok(const char *entry, const char *cur, int *optional_out);

#endif /* CCS_LINUX_CHECKS_H */
