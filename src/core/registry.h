/* registry.h — 检查项注册表（设计文档 §2）：vendor 表拼接、过滤、修复依赖序。
 * findings/check_item 的规范定义在本头文件。 */
#ifndef CCS_REGISTRY_H
#define CCS_REGISTRY_H

#include <stdarg.h>

enum risk_level { RISK_LOW = 0, RISK_MED = 1, RISK_HIGH = 2 };

/* F_UNSUPPORTED = FAIL-with-reason（能力缺失/平台不支持，绝不盲目执行） */
/* F_DISABLED = 未扫描（已禁用，见 main.c cmd_scan 合成条目；不计入 PASS）。 */
enum finding_status { F_PASS = 0, F_FAIL = 1, F_WARN = 2, F_UNSUPPORTED = 3, F_DISABLED = 4 };

struct finding { int status; char *detail; };
struct findings { struct finding *v; int n, cap; };

void findings_add(struct findings *f, int status, const char *fmt, ...);
void findings_free(struct findings *f);
/* 项总体状态：任一 FAIL→FAIL；否则任一 UNSUPPORTED→UNSUPPORTED；
 * 否则任一 WARN→WARN；否则 PASS。空 findings 视为 PASS。 */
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

const char *risk_name(int r);
const char *status_name(int s);

/* 全局 id 唯一守卫：返回重复条数（并逐条报告），0=通过。 */
int registry_check_unique_ids(void);

/* 内置表里是否已有该 id（custom 加载时用于冲突检测）。 */
int registry_builtin_id_exists(const char *id);

#endif /* CCS_REGISTRY_H */
