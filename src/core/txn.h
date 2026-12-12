/* txn.h — 事务引擎（设计文档 §3，平台无关，core 层）。
 *
 * 动词集 1:1 迁移自 bash 版：
 *   FS_SET FS_APPEND FS_WRITE FS_COMMENT FS_INSERT_BEFORE FS_INSERT_AFTER
 *   FS_BUMP_SUCCESS FS_STRIP_TOKEN FS_TOKEN_APPEND
 *   RUN RUN_REQ VALIDATE QUARANTINE PKG_INSTALL SVC FW
 *
 * 失败语义（逐字对齐 bash 版 apply_actions/_apply_one，写死）：
 *   1. 一批 = 一个检查项的动作队列；快照按批隔离（.txn-<item> 目录）。
 *   2. RUN_REQ/VALIDATE/PKG_INSTALL/FS/SVC/FW 失败 → 立即停止本项队列，
 *      回滚本项已完成的全部文件修改（本项快照优先），新建文件删除，本项计失败。
 *   3. 上层继续执行下一个选中项；任一项失败整体退出码非零。
 *   4. 前序项已成功的修改永不被后项失败撤销（回滚只用本项快照）。
 *   例外消除：本项快照目录创建失败 → fail-hard（txn_new 返回 NULL），不降级。
 *
 * 回滚覆盖边界（诚实标注，见 action 的 irreversible 标记）：
 *   文件快照回滚只覆盖文件内容/链接/属主/权限；服务、防火墙、包管理、
 *   账户删除、进程终止等副作用不在快照覆盖内——排队时即标
 *   为不可回滚，并在 dry-run 与修复日志的动作描述后明示“（不可回滚）”。
 *   递归权限修改（chmod/chown/chgrp -R、cp -r）与 find -exec 有受限
 *   目录树快照覆盖（文件内容+模式/属主、目录自身模式/属主；上限 512
 *   文件/32 MiB，超限拒绝执行）；递归删除在隔离开启时走隔离、隔离
 *   关闭时须双确认+树快照。
 *   其中 SVC 变更动作执行前会记录服务原 active/enabled 状态，回滚时尽力
 *   逆向恢复（DISABLE↔ENABLE、MASK↔UNMASK、STOP/KILL→START、START→STOP、
 *   RELOAD→STOP），但不保证成功，仍标不可回滚。
 *
 * 正则：动词参数一律 POSIX ERE（regcomp）；词参数一律 fnmatch glob；
 * FS_TOKEN_APPEND 幂等判据是同键前缀判重，非整词匹配。
 * 全程序禁止调用 setlocale（C locale 锁定，见 §3）。
 */
#ifndef CCS_TXN_H
#define CCS_TXN_H

#include <stdio.h>
#include <sys/stat.h> /* mode_t（FS_WRITE 强制模式参数） */
#include <sys/types.h>
#include "../engine/engine.h"

struct txn;
struct txn_round;

/* 一轮修复的共享状态：整轮 undo 快照目录（备份目录）+ 修复日志。
 * backup_dir 形如 /var/backups/ccs-audit/<时间戳>（chmod 700）。 */
int txn_item_id_valid(const char *id);
/* 路径规范性：绝对、无 ".."、无空分量、无控制字符（进入快照/quarantine/undo 的统一入口校验）。 */
int txn_path_safe(const char *p);
/* 还原目标 denylist：命中须显式 --yes（undo 用；forensics --output 等
 * 写入口复用同一清单，见 forensics.c fr_open_output_nofollow）。 */
int txn_undo_target_needs_yes(const char *p);
struct txn_round *txn_round_begin(const char *backup_dir, FILE *log);
void txn_round_end(struct txn_round *round);
const char *txn_round_dir(const struct txn_round *round);

/* 开始一个检查项的事务。dry_run=1 时不建任何目录、commit 只打印动作清单。
 * 非 dry-run 时快照目录创建失败返回 NULL（fail-hard，本项直接计失败）。 */
struct txn *txn_new(struct txn_round *round, const char *item_id, int dry_run);
void txn_set_log(struct txn *t, FILE *log);
int txn_action_count(const struct txn *t);
/* 本事务是否为 dry-run（fix 据此决定预览排队与真实执行的差异，如
 * 非 root 真实执行跳过 chown、dry 预览仍列出）。 */
int txn_is_dry_run(const struct txn *t);

/* ---- FS 动词排队（fix 只排队不执行；返回 0=已排队，-1=参数错误） ---- */
/* FS_SET：找到首个 token == key 的非注释行整行替换为 line；无则追加。
 * token 以空白或 '=' 分隔（兼容 login.defs 空格式与 sysctl '=' 式）。 */
int txn_queue_fs_set(struct txn *t, const char *path, const char *key, const char *line);
/* FS_APPEND：行不存在（整行比对）才追加，幂等。 */
int txn_queue_fs_append(struct txn *t, const char *path, const char *line);
/* FS_WRITE：整文件重写（自带备份/回滚）。 */
int txn_queue_fs_write(struct txn *t, const char *path, const char *content);
/* FS_WRITE 的严格变体：目标是符号链接时拒绝执行（不跟随写），用于
 * 用户可控命名空间（家目录、Web 根等）的重写。 */
int txn_queue_fs_write_nofollow(struct txn *t, const char *path, const char *content);
/* 不跟随 + 强制模式写：新建与既有文件一律按 mode 落盘（审查 P1），
 * 用于含敏感内容的文件（弱密码记录 0600）。 */
int txn_queue_fs_write_nofollow_mode(struct txn *t, const char *path, const char *content, mode_t mode);
/* FS_COMMENT：匹配 ere 的未注释行加 '#' 前缀，幂等。 */
int txn_queue_fs_comment(struct txn *t, const char *path, const char *ere);
/* FS_COMMENT 的严格变体（同上：不跟随符号链接）。 */
int txn_queue_fs_comment_nofollow(struct txn *t, const char *path, const char *ere);
/* FS_INSERT_BEFORE/AFTER：line 已存在则跳过；锚点（ere）未命中则无操作
 *（返回成功、不修改文件，bash 语义：禁止追加到文件末尾）。 */
int txn_queue_fs_insert_before(struct txn *t, const char *path, const char *anchor_ere, const char *line);
int txn_queue_fs_insert_after(struct txn *t, const char *path, const char *anchor_ere, const char *line);
/* FS_BUMP_SUCCESS（bash 事故语义）：仅当锚点行含 [success=1] 且其下一行
 * 匹配 pam_faillock…authfail 时，才把该行 success 置 2；已是 2 不动（幂等）；
 * 下一行不匹配则不动；前视行无论命中与否必须原样写回。delta 仅为兼容
 * 旧签名保留，不再做通用算术 bump。 */
int txn_queue_fs_bump_success(struct txn *t, const char *path, const char *ere, int delta);
/* FS_STRIP_TOKEN：line_ere 命中的行（NULL=全部行）内，删除与 glob 匹配的空白分隔 token。 */
int txn_queue_fs_strip_token(struct txn *t, const char *path, const char *line_ere, const char *glob);
/* FS_TOKEN_APPEND：line_ere 命中的首行内，若无 token 以 key_prefix 开头则行尾追加 token。 */
int txn_queue_fs_token_append(struct txn *t, const char *path, const char *line_ere,
                              const char *key_prefix, const char *token);

/* ---- 执行类动词：静态串与 argv 步骤序列两形态（动态值不得进 shell 串） ---- */
enum { ONFAIL_ABORT, ONFAIL_CONTINUE, ONFAIL_TRY_NEXT };
/* onfail：ABORT=任一步非零整条失败（&& 链）；CONTINUE=吞错继续不计失败（|| true）；
 * TRY_NEXT=本步失败改走下一步（A || B 回退链，成功后跳过备选步）。
 * stdin_data 喂本步 stdin（步骤间无管道）；sensitive=含凭据，dry-run/日志强制脱敏。 */
struct txn_step {
    const char **argv;
    const char *stdin_data;
    unsigned char onfail;
    unsigned sensitive : 1;
};

/* P2-34（deep9）：静态 shell 命令串入队接口已删除（生产无调用方）；
 * RUN/RUN_REQ/VALIDATE 只接受 argv 步骤，shell 元字符按字面 argv
 * 传递，永不经 shell 解释。 */
int txn_queue_run_steps(struct txn *t, const struct txn_step *steps, int nsteps, int required);
int txn_queue_validate_steps(struct txn *t, const struct txn_step *steps, int nsteps);

/* QUARANTINE：隔离文件到 <备份目录>/quarantine/<原路径>，保留路径结构；
 * 不因后续动作失败而自动恢复（走 undo 还原）。 */
int txn_queue_quarantine(struct txn *t, const char *path);
/* M2（2026-12-06 深度审查）：递归删除/递归权限修改确认门。
 * 本次运行的显式确认状态由 main.c 按 --confirm-recursive-delete 置位
 * （默认未确认）；与配置 [core] allow_recursive_delete=true 共同构成
 * 双重门，隔离关闭时缺任一即拒绝执行递归操作。 */
void txn_set_recursive_delete_confirmed(int confirmed);
int txn_recursive_delete_confirmed(void);
/* PKG_INSTALL：失败语义等同 RUN_REQ。local_deb_dir 非空时在执行期展开为
 * 离线安装（枚举 *.deb → apt-get install 直传），全程在 txn 体系内。 */
int txn_queue_pkg_install(struct txn *t, const char *const *pkgs, int npkgs, const char *local_deb_dir);
/* SVC/FW 语义动词：执行体调 eng_service/eng_fw_rule；dry-run 输出语义化描述。 */
int txn_queue_svc(struct txn *t, EngSvcOp op, const char *unit);
int txn_queue_fw(struct txn *t, EngFwOp op, const char *rule);

/* 提交本项动作队列。0=成功；1=动作失败、回滚成功；2=收到中断、回滚成功；
 * 3=动作失败、回滚未完全成功；4=收到中断、回滚未完全成功。
 * 3/4 时本项快照目录保留（见 txn_last_rollback_*），上层不得宣称“已还原”。
 * dry-run 时只向 log 打印动作清单，不改系统，恒返回 0。 */
int txn_commit(struct txn *t);
/* A10：上次回滚的失败还原个数（无回滚或回滚成功时 0）与保留的快照目录
 *（回滚成功或无快照时 NULL；返回指针归 txn 所有，txn_free 后失效）。 */
int txn_last_rollback_bad(const struct txn *t);
const char *txn_last_rollback_snap_dir(const struct txn *t);
void txn_free(struct txn *t);

/* undo（bash 协议）：undo <备份目录> [绝对路径...]
 * 无路径参数时整目录还原（含 quarantine，隔离物须 manifest Q 登记
 * 且哈希校验通过，未登记默认不还原）；路径以 /quarantine/ 开头时
 * 还原隔离物到原路径；.txn-* 目录不参与。返回失败个数。
 * txn_undo_set_dry_run(1) 时只列将还原/将拒绝条目，不写盘。 */
int txn_undo(const char *backup_dir, char **paths, int npaths, FILE *out);

#endif /* CCS_TXN_H */
