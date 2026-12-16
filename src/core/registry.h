/* registry.h — 检查项注册表（设计文档 §2）：vendor 表拼接、过滤、修复依赖序。
 * findings/check_item 的规范定义在本头文件。 */
#ifndef CCS_REGISTRY_H
#define CCS_REGISTRY_H

#include <stdarg.h>
#include "../util.h"

enum risk_level { RISK_LOW = 0, RISK_MED = 1, RISK_HIGH = 2 };

/* F_UNSUPPORTED = FAIL-with-reason（能力缺失/平台不支持，绝不盲目执行） */
/* F_DISABLED = 未扫描（已禁用，见 main.c cmd_scan 合成条目；不计入 PASS）。 */
/* F_MANUAL = 已知需人工处理（deep16 B-P1-2）：自动修复面已收敛、
 * 剩余项只能人工（如 audit-only CIS 行）；不计失败、不使 scan/fix/auto
 * 退出非零，汇总单列 partial/manual，避免 audit 行永计失败无法收敛。 */
enum finding_status { F_PASS = 0, F_FAIL = 1, F_WARN = 2, F_UNSUPPORTED = 3, F_DISABLED = 4, F_MANUAL = 5 };

struct finding { int status; char *detail; };
struct findings { struct finding *v; int n, cap; };

void findings_add(struct findings *f, int status, const char *fmt, ...) CCS_FMT_ATTR(3, 4);
void findings_free(struct findings *f);
/* 项总体状态：FAIL > UNSUPPORTED > MANUAL > WARN > DISABLED > PASS。
 * 空 findings 视为 PASS。MANUAL 单独存在不计失败（deep16 B-P1-2）。 */
int findings_status(const struct findings *f);

struct txn; /* 前置声明，定义在 txn.h */

struct check_item {
    const char *id;       /* 脚本内部分辨用，如 "passwd_policy" */
    const char *name;     /* 给人看的名称，如 "密码策略" */
    const char *group;    /* 分组：accounts/ssh/persistence/... */
    int  risk;            /* RISK_LOW/MED/HIGH：高危二次确认只看 HIGH；--all-safe 只认 LOW */
    int  (*scan)(struct findings *out);  /* 只读探测，产出 findings */
    int  (*fix)(struct txn *t);          /* 只排队不执行。0=已排队 / 1=失败 / 2=跳过 */
};

/* 当前平台的全部检查项（注册顺序 = §4 表格顺序）。
 * P0-4（Devin 审查 §P0-4）：OS_OTHER 无对应 vendor 表，返回空表——
 * 绝不回落 Linux 表（macOS 用户体系不等于 Linux /etc/passwd 模型，
 * 复审实测 scan --only users 在 macOS 上误出 PASS）。调用方
 * （cmd_scan / cmd_list_checks 默认路径）另以
 * registry_platform_supported() 显式 fail-closed（醒目错误 + 非零退出）；
 * 本函数返空表是第二道防线：即使某调用方漏了门禁，也跑不到 Linux 检查。 */
/* deep29 B-P2-12 scan 中央包装（reg 采集失败追加 UNSUPPORTED） */
int ccs_scan_item(const struct check_item *it, struct findings *out);
const struct check_item *registry_all(int *n);
/* registry_all 合并表当前容量（动态扩容，恒 >= 上次返回项数；
 * P2-5：不再有 256 静默截断）。供自检断言无截断。 */
int registry_all_capacity(void);
const struct check_item *registry_find(const char *id);
/* 当前宿主平台是否有对应 vendor 表（OS_OTHER 无表 → 0）。
 * registry_all 在不支持平台上返空表；scan/list-checks 据此拒绝继续。 */
int registry_platform_supported(void);
/* 指定平台 vendor 表（不含 custom）：plat = linux|windows|bsd，其他值回退 linux */
const struct check_item *registry_platform_all(const char *plat, int *n);

/* 过滤器（main 在解析参数与配置后设置一次） */
void registry_set_filters(char **only, int nonly, char **skip, int nskip,
                          char **disabled, int ndisabled);
int registry_is_selected(const struct check_item *it);

/* 修复依赖序（照搬 bash 版 _auto_fix_order 的类别序：
 * 持久化守护→环境→账户→服务→网络→安全→桌面→文件）。返回序号，未知 id 靠后。 */
int registry_fix_order_index(const char *id);

/* deep18 B P1-4 补轮资格（纯函数）：终扫 FAIL/UNSUPPORTED 且
 * （初扫非 FAIL/UNSUPPORTED 且本轮未尝试——修复副作用打坏的
 * 初扫 PASS 项，如 admins 摘组后 group_members、新建用户后
 * chage 同步、apt 升级后 PAM 回退）或属保活类
 * （required_services/group_members/PAM/密码时效，幂等，
 * 初扫 FAIL 已修又被后续项打坏亦补一轮）。只补一轮防循环，
 * 由 main 执行器保证。attempted=本轮已尝试修复。 */
int ccs_second_round_eligible(const char *id, int init_status,
                              int now_status, int attempted);

/* deep14 C 速度：无依赖纯只读检查的并行安全标记。引擎暂无并行
 * 执行机制（cfg/facts/遍历缓存为进程全局，贸然多线程有竞态）；
 * 先补齐标记供后续并行化，当前仍串行执行。标记口径保守：scan
 * 只读文件/目录、不跑子进程、不写全局状态者才入表。 */
int registry_scan_parallel_safe(const char *id);

const char *risk_name(int r);
const char *status_name(int s);

/* 全局 id 唯一守卫：返回重复条数（并逐条报告），0=通过。 */
int registry_check_unique_ids(void);

/* 内置表里是否已有该 id（custom 加载时用于冲突检测）。 */
int registry_builtin_id_exists(const char *id);

#endif /* CCS_REGISTRY_H */
