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
/* deep29 B-P2-9：排队被拒累计与首个原因（msg_out 可为 NULL） */
int txn_queue_failures(const struct txn *t, const char **msg_out);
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
    /* deep16 B-P1-1：逆操作 argv（NULL=无）。本步已执行且本项回滚时，
     * txn 按逆序执行逆操作（如注册表写回原值/删除新建值）；逆操作
     * 失败计入回滚失败。带逆操作的不可回滚类步不再标“不可回滚”。 */
    const char **inverse_argv;
    const char *stdin_data;
    unsigned char onfail;
    unsigned sensitive : 1;
    /* deep13 B：本步显式超时预算（秒，0=全局 cmd_timeout）。apt
     * update/full-upgrade/purge 等已知长耗时步须设长预算，否则被
     * 60 秒全局上限中途杀掉整项失败回滚。引擎硬顶 3600。 */
    int timeout_secs;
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
/* deep14 B：容错装包，失败只 WARN 不回滚全批（安全栈/自动更新）。 */
int txn_queue_pkg_install_tolerant(struct txn *t, const char *const *pkgs, int npkgs, const char *local_deb_dir);
/* SVC/FW 语义动词：执行体调 eng_service/eng_fw_rule；dry-run 输出语义化描述。 */
int txn_queue_svc(struct txn *t, EngSvcOp op, const char *unit);
/* deep34：SVC 变更中央判定（回调直调 eng_service 前同查） */
int txn_svc_op_forbidden(EngSvcOp op, const char *unit);
int txn_queue_fw(struct txn *t, EngFwOp op, const char *rule);

/* deep19 A P0-2：保活（keepalive）服务动作——ENABLE/START/UNMASK
 * 标记为 finally + 不可逆向回滚。语义：
 *  - 本项前序动作失败回滚后，finally 动作仍执行（apt 步失败
 *    不得把升级中途被停掉的 required 服务留在停机状态）；
 *  - 回滚永不逆向停止/禁用/重新 mask 本动作刚救活的服务
 *    （回滚语义与保活目标冲突，deep19 P0-2 缺陷二）；
 *  - keepalive 动作自身失败不中止队列、不回滚其余动作，
 *    只使本项计失败（逐服务容错，一个坏单元不拖累同批保活）。 */
int txn_queue_svc_keepalive(struct txn *t, EngSvcOp op, const char *unit);
/* deep24 真机：独立提交动作（多服务禁用/多文件隔离等互不依赖
 * 的同批动作）。自身失败只计本项 partial（txn_commit 返回 5），
 * 不中止队列、不回滚同批已成功动作；回滚（后续非独立动作
 * 失败触发）亦不逆向已成功的独立动作。单服务/单包失败不得
 * 把已禁用的 apache2/vsftpd 恢复 enabled+监听（deep23 TR2：
 * 不存在 socket 的 stop 失败整项回滚）。依赖序列（写配置+
 * 重启校验等）不得标独立。 */
int txn_queue_svc_independent(struct txn *t, EngSvcOp op, const char *unit);
int txn_queue_quarantine_independent(struct txn *t, const char *path);
/* deep25 A-P2-10：把末个已排队动作标独立/finally 必须带
 * expected_count（排队前计数+1）校验——排队被中央拦截拒绝
 * 时末动作是前一个，旧无参版误标会把依赖动作降级容错或
 * 把 apt 步误标 finally 绕守卫。计数不符返回 -1 且不标。 */
int txn_mark_last_independent(struct txn *t, int expected_count);
/* 把末个已排队动作标为 finally（失败回滚后仍执行）且其失败
 * 只计本项失败、不再触发二次回滚。updates 的 enable --now /
 * is-active validate 收尾步用。expected_count 同上校验。 */
int txn_mark_last_finally(struct txn *t, int expected_count);
/* deep25 A-P1-1：中央拦截预检（重启/关机/切 DM/grub/DM-boot
 * 包变更）。调用方在排守卫回调等前置动作前先预检 argv，
 * 被拒时不得留下孤儿守卫（其 skip_next 会误伤下一动作）。
 * 1=将被 txn_queue_run_steps 拒绝，0=可排队。 */
int txn_step_forbidden(const char *const *argv);
int txn_step_forbidden_stdin(const char *const *argv,
                             const char *stdin_data);
/* deep25 A-P1-1：撤销队尾回调动作（expected_count 校验且末
 * 动作须为 CALLBACK 才撤销并释放 ctx）。apt 步排队失败时
 * 回收已排的守卫回调，防孤儿守卫 skip_next 误伤下一动作。 */
int txn_drop_last_callback(struct txn *t, int expected_count);

/* deep19 A P0-1/P1-1/P1-12：执行期守卫回调动作。回调在动作
 * 执行时（而非 fix 排队时）运行——full-upgrade 守卫排在
 * apt-get update 之后，模拟用的是 update 之后的新 lists；
 * purge/install 守卫同理消除排队-执行时点漂移。
 * 返回：0=放行；1=跳过下一个动作（purge/install 单步拦截）；
 * 2=跳过本项剩余全部非 finally 动作（full-upgrade 拦截，
 * finally 保活照常）；-1=失败（整项失败+回滚+finally）。
 * reason 缓冲供回调写拦截原因（日志明示）。desc 为 dry-run
 * 清单描述。ctx 归 txn 所有，txn_free 时调 ctx_free 释放。
 * tolerant=1 时回调返回 -1 只记 WARN 不回滚（容错装包）。 */
typedef int (*txn_callback_fn)(void *ctx, char *reason, size_t reason_sz);
int txn_queue_callback(struct txn *t, txn_callback_fn fn, void *ctx,
                       void (*ctx_free)(void *), const char *desc,
                       int tolerant);
/* deep19 A P2-2：整轮 deadline（epoch 秒，0=关）传入 txn，
 * apt/dpkg 步超时取 min(步预算, deadline 剩余)，deadline
 * 已过则 apt 步不再启动（防单步跑满预算越过整轮时限）。 */
void txn_set_round_deadline_end(long epoch_secs);
long txn_round_deadline_remaining(void); /* -1=未设，<=0=已过 */
int txn_round_deadline_is_set(void); /* deep35：区分未设与已过期 */
/* deep38 B-P2-4：超时按 deadline 剩余封顶、带最小值
 * floor_to（未设 deadline 返回 base）。audit/query/hold/
 * 排队模拟共用，防固定超时吃穿整轮预算。 */
int txn_deadline_capped_timeout(int base, int floor_to);
/* deep19 A P1-6：dpkg --audit 非空时先 dpkg --configure -a
 * 恢复（进程内一次）；沙箱根下不碰宿主。0=无需/已恢复。 */
int txn_dpkg_recover_if_needed(struct txn *t);
/* deep26 B-P1-5：离线装包删除集判定回调（vendor 注入，
 * core 不依赖 vendor 保护集）。fn 返回 1=删除集坏。 */
typedef int (*txn_pkg_removals_checker_fn)(const char *sim_out,
    const char *const *targets, int ntargets,
    char *bad_out, size_t bad_sz);
void txn_set_pkg_removals_checker(txn_pkg_removals_checker_fn fn);
/* Debian 包名合法性（防 scenario token 注入 apt 选项）。 */
int txn_pkg_name_valid(const char *pkg);
/* deep23 真机 P0：display manager 包判定（gdm3/lightdm/sddm
 * 等 + 桌面元包）。fix 绝不自动安装/删除 DM 包、绝不重启、
 * 绝不切换 DM——txn 队列中央拦截，check 层据此 audit-only。 */
int txn_dm_pkg_forbidden(const char *pkg);
/* 仅真实 DM 包（不含桌面元包）：apt 级联删除元包本身不切 DM，
 * 走既有 meta 收窄口径；删真实 DM 仍硬拦。 */
int txn_dm_actual_pkg_forbidden(const char *pkg);
/* deep23 补充：grub/bootloader 包判定（grub、shim、systemd-boot
 * 等）。fix 绝不自动安装/升级/删除引导包（维护脚本可重建
 * 引导面），grub 类只查不改、人工处理。 */
int txn_boot_pkg_forbidden(const char *pkg);
/* dpkg-query 待配置集判定：含 DM/引导包返回 1（拒绝
 * --configure -a）；无证据 fail-closed 返回 1。 */
int txn_dpkg_pending_forbidden(const char *query_out);
/* 立即执行装包（守卫回调在模拟通过后调用；离线临时源+
 * 逐包重试语义同 PKG_INSTALL 动作）。0=全装上。 */
int txn_pkg_install_now(const char *const *pkgs, int npkgs,
                        const char *local_deb_dir);
/* deep20 P2-9：同上，失败时 errbuf 带回末个 apt stderr 摘要
 * （守卫回调 reason 用；旧版传 NULL txn，logf_ 细节全丢）。 */
int txn_pkg_install_now_ex(const char *const *pkgs, int npkgs,
                           const char *local_deb_dir,
                           char *errbuf, size_t errbuf_sz);

/* 提交本项动作队列。0=成功；1=动作失败、回滚成功；2=收到中断、回滚成功；
 * 3=动作失败、回滚未完全成功；4=收到中断、回滚未完全成功；
 * 5=已提交但保活（keepalive）/独立动作失败、未回滚（deep20 P1-1：前序动作
 * 全部已生效，只是保活/validate 步失败，上层不得宣称“已还原”，
 * 须计 committed 并以复扫判定 partial/failed）。
 * 3/4 时本项快照目录保留（见 txn_last_rollback_*），上层不得宣称“已还原”。
 * dry-run 时只向 log 打印动作清单，不改系统，恒返回 0。 */
int txn_commit(struct txn *t);
/* bx: 提交纪元。每次非 dry-run txn_commit/txn_undo 后递增（失败/
 * 回滚/中断亦然：系统状态可能已变）。进程内采集缓存（secedit 密码
 * 快照、holder ctx、reg 缺失探针）以此为键，纪元变化即失效重采，
 * 防同进程 fix 提交后复扫读 stale 值假 FAIL/假收敛。dry-run 不递增。 */
unsigned long txn_commit_epoch(void);
/* A10：上次回滚的失败还原个数（无回滚或回滚成功时 0）与保留的快照目录
 *（回滚成功或无快照时 NULL；返回指针归 txn 所有，txn_free 后失效）。 */
int txn_last_rollback_bad(const struct txn *t);
const char *txn_last_rollback_snap_dir(const struct txn *t);
/* deep16 B-P1-1：上次回滚中已执行但无逆操作覆盖的命令副作用数
 *（注册表/secedit/auditpol/装包/防火墙/隔离等）。>0 时上层不得宣称
 * “已还原本项”，只能说文件快照已还原、N 个命令副作用未回滚。 */
int txn_last_rollback_unreversed(const struct txn *t);
/* deep16 B-P1-1：把一条人工还原注记（如 Windows 注册表备份目录）
 * 写进整轮 undo manifest（M 记录）；undo 时打印、不自动执行。
 * kind/text 不得含 tab/换行/控制字符。dry-run 只列计划。 */
int txn_queue_manifest_note(struct txn *t, const char *kind, const char *text);
void txn_free(struct txn *t);

/* undo（bash 协议）：undo <备份目录> [绝对路径...]
 * 无路径参数时整目录还原（含 quarantine，隔离物须 manifest Q 登记
 * 且哈希校验通过，未登记默认不还原）；路径以 /quarantine/ 开头时
 * 还原隔离物到原路径；.txn-* 目录不参与。返回失败个数。
 * txn_undo_set_dry_run(1) 时只列将还原/将拒绝条目，不写盘。 */
int txn_undo(const char *backup_dir, char **paths, int npaths, FILE *out);

#endif /* CCS_TXN_H */
