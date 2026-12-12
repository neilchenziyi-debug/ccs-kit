/* ops.h — 运维小工具（只读）：ff / recent / listen / who / user / pkgs。
 * 全部只读；动态值走 argv 直传，不拼 shell 串。 */
#ifndef CCS_OPS_H
#define CCS_OPS_H

int ops_ff(const char *pattern, const char *dir);       /* 递归找文件名含 pattern（深度受限） */
int ops_recent(const char *hours_arg, const char *dir); /* 最近 hours 小时内修改的文件 */
int ops_listen(void);  /* 解析 /proc/net/{tcp,tcp6,udp,udp6} 的 LISTEN/监听项 */
int ops_who(void);     /* 解析 utmp，失败回退 who argv */
int ops_user(const char *name); /* /etc/passwd + /etc/group 成员信息 */
int ops_pkgs(const char *pattern); /* 按包管理器 argv 直传列出（pattern 可为 NULL） */

#endif /* CCS_OPS_H */
