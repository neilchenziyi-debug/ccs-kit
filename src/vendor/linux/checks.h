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
    int truncated;      /* deep45 B-P1-7: 任一字段截断 */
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
 * 两份副本口径漂移）。required 保护清单 = [scenario] ∪ profile
 * EV 预声明（保护面只增不减，与基线声明 scenario 覆盖 baked
 * 不并集的铁律不冲突：覆盖管安装/启用义务，并集管保护）。
 * 返回数组用 cfg_free_list 释放。 */
char **ccs_required_services_list(int *n_out);
int ccs_required_service_has(const char *name);
/* deep17 P1-6：服务别名归一唯一入口（实现 checks_m2.c）。
 * apache/httpd->apache2、mail/smtp->postfix、sshd/openssh-server->ssh、
 * gdm->gdm3、dns/named->bind9、ftp->vsftpd 等；剥 .service 后缀、
 * 大小写不敏感。required 清单出口即归一，required/firewall/deny/
 * strict 全部同口径，scenario 照 ReadMe 写别名不再防误伤失效。 */
/* deep17 P1-2：apt purge 连带删除守卫（Purg/Remv 行解析）。
 * 1=模拟显示会连带删 required/关键包、模拟失败或输出截断，
 * 调用方须跳过 purge。沙箱无 apt 恒 0。 */
char **ccs_required_software_list(int *n_out);
/* deep17 P2-3：段感知 INI 取值（末值胜）+ 后序 drop-in 坏行注释。
 * our_name 之后排序的文件会覆盖我们的 drop-in，须注释其坏键行。 */
int ccs_ini_get(const char *content, const char *section, const char *key,
                char *val, size_t vsz);
int ccs_comment_later_dropins(struct txn *t, const char *dir_orig,
                              const char *our_name, const char *suffix,
                              const char *bad_ere);
/* cy：systemd 配置有效值（分节、全层 drop-in、同名掩盖、
 * 空值重置）。conf_name 如 "journald.conf"，section 如
 * "Journal"。返回 malloc'd 或 NULL（未设/已重置）。 */
char *ccs_systemd_effective_kv(const char *conf_name, const char *section,
                               const char *key);
int ccs_apt_purge_cascade_bad(const char *ppkg);
/* deep19 A P1-12：purge 模拟输出判定（allowed=目标+同批 deny/
 * 不安全客户端，但受保护包永不放行）。执行期守卫与排队期
 * ccs_apt_purge_cascade_bad 共用同一口径。 */
int ccs_apt_purge_removals_bad(const char *sim_out, const char *target,
                               char *bad_out, size_t bad_sz);
void ccs_svc_canonical(const char *name, char *buf, size_t bufsz);
int ccs_svc_name_eq(const char *a, const char *b);
/* deep18 B P2 服务别名家族：同一守护进程的伴随单元/别名 unit
 * （telnet.socket、samba 的 smbd/nmbd、bind9/named、NFS 的
 * nfs-server/rpcbind、Postfix 伴随单元）家族匹配。保护判定
 * （required 豁免 deny/strict/purge）用家族口径，身份去重仍用
 * ccs_svc_name_eq，避免 smbd+nmbd 双声明被去重只验一个。 */
int ccs_svc_family_eq(const char *a, const char *b);
void ccs_svc_family(const char *name, char *buf, size_t bufsz);
/* 服务 -> 提供它的 apt 包名（smbd->samba、nfs-server->
 * nfs-kernel-server、ssh->openssh-server 等）；无映射返回 svc
 * 本身（借指针/静态串，勿 free）。装包与 purge 保护集共用。 */
const char *ccs_svc_pkg_for(const char *svc);
/* 包是否在 purge/full-upgrade 保护集（关键包 + required 服务
 * 及其包映射/家族 + required_software）。实现 checks.c。
 * deep20 P1-5 分层：hard=精确清单+required 声明（硬拦）；
 * meta=已知元包精确形态（mint-meta 前缀/task 桌面/发行版桌面
 * 元包/openjdk 版本 jre 精确结尾；deep21 收窄，headless
 * 真实运行时归 hard）
 * ccs_pkg_protected = hard||meta（旧口径）。 */
int ccs_pkg_protected(const char *pkg);
int ccs_pkg_protected_hard(const char *pkg);
int ccs_pkg_meta_pattern(const char *pkg);
int ccs_pkg_required_declared(const char *pkg);
/* apt 模拟输出 Remv/Purg 行解析（纯函数）：删除集含 hard 包
 * 返回 1 并把首个坏包名写 bad_out（可 NULL）；strict_any=1 时
 * allowed 之外任何额外删除都算坏（purge 级联守卫：连带删任何
 * 额外包即跳过 purge、只 mask），meta 连带删除在 strict 下
 * 同样算坏；非 strict 时 meta 单独删除不拦、首个元包写
 * warn_out（可 NULL）供 WARN 明示。exempt_allowed_targets=1
 * 时 allowed 内的 purge 目标本身豁免 protected-first
 * （required 声明目标不豁免，deep20 P2-8）。 */
int ccs_apt_removals_bad(const char *sim_out, const char *const *allowed,
                         int nallowed, int strict_any,
                         char *bad_out, size_t bad_sz);
int ccs_apt_removals_bad_ex(const char *sim_out,
                            const char *const *allowed, int nallowed,
                            int strict_any, int exempt_allowed_targets,
                            char *bad_out, size_t bad_sz,
                            char *warn_out, size_t warn_sz);
/* deep24：purge 批量级联判定（allowed=同批目标，家族成员级联
 * 删除放行、required/protected/DM/boot 仍硬拦）。 */
int ccs_apt_purge_batch_removals_bad(const char *sim_out,
                                     const char *const *targets,
                                     int ntargets,
                                     char *bad_out, size_t bad_sz);
/* deep24 updates：解析模拟中 DM/boot 包 Inst/Conf。已装包升级
 * （Inst 带 [旧版]）收集进 upgrades（调用方 apt-mark hold 后
 * 其余更新照常真执行，DM/boot 只查不改）；新装/待配置
 * （Conf 无对应升级 Inst）写 new_out 并返回 1（硬拦整步，
 * 防切 DM/改引导面）。无 DM/boot 动作返回 0。 */
int ccs_apt_dm_boot_upgrades(const char *sim_out, struct strvec *upgrades,
                             char *new_out, size_t new_sz);
/* full-upgrade 守卫专用：DM/boot 已 hold 后判定删除集，
 * 模拟中 DM/boot 升级 Inst/Conf 不再硬拦（hold 使其实际
 * 不执行）；新装 DM/boot 仍硬拦。 */
int ccs_apt_upgrade_removals_bad(const char *sim_out,
                                 char *bad_out, size_t bad_sz,
                                 char *warn_out, size_t warn_sz);

/* deep38 B-P2-5：autoremove 保护集口径（只拦 required/
 * 关键/DM/boot 连带删除，普通孤儿删除放行）。 */
int ccs_apt_autoremove_removals_bad(const char *sim_out,
                                    char *bad_out, size_t bad_sz,
                                    char *warn_out, size_t warn_sz);
/* deep18 B P1-6：apt/dpkg 步统一排队 helper——超时下限 900 秒
 * （install/upgrade 类 1800）、apt 变更步自动补
 * DPkg::Lock::Timeout=300。所有 apt 调用点一律走此 helper
 * （txn 入队层另有超时下限兜底，防漏网调用点 60 秒被杀）。 */
/* 返回 0=已排队（守卫+apt 步成对）；-1=被中央拦截/排队失败，
 * 此时绝不留下孤儿守卫回调（deep25 A-P1-1），跳过原因已写入
 * skip_reason 明示。调用方应查返回值决定 queued 计数。 */
/* deep38 B-P2-6：保活执行期重判回调排队（unmask 后重查
 * static 省略 ENABLE、未知补 ENABLE、inactive START；
 * reload_if_active 时 active 改 RELOAD）。 */
int ccs_queue_svc_keepalive_recheck(struct txn *t, const char *svc,
                                    int reload_if_active,
                                    int finally_flag);
int ccs_queue_apt_step(struct txn *t, const char *const *argv,
                       int onfail, int required, int timeout_secs);
/* deep19 A P1-1/P1-2：守卫装包唯一入口（替代 linux 侧全部
 * txn_queue_pkg_install* 直排）。执行期：dpkg 中断恢复 ->
 * lists 过期先 update -> 逐包模拟级联删除（连带删受保护包
 * 的包单独剔除上报）-> 合并装包、失败逐包重试。已装包默认
 * 不排队（防 install 顺带升级+重启服务开无保活升级通道）；
 * force=1 时已装也装（libpam .so 缺失类重装修复）。
 * tolerant=1 失败只 WARN 不回滚。返回排队的包数（过滤后），
 * 0=无可装（全已装/全非法），调用方据此决定 queued。 */
int ccs_queue_pkg_install_guarded(struct txn *t, const char *const *pkgs,
                                  int npkgs, const char *local_deb_dir,
                                  int tolerant, int force);
/* deep19 A P1-11：ufw status 中目标端口在首个 ALLOW IN 之前
 * 是否有 DENY/REJECT IN Anywhere 规则（有则 ALLOW 不生效）。
 * 纯函数，rule 形如 "allow 80/tcp"。 */
int ccs_apt_conf_danger_present(void);
int ccs_ufw_deny_before_allow(const char *status, const char *rule);
/* deep18 B 速度：svc_enabled_state 批量缓存——单次
 * `systemctl show -p Id,UnitFileState,ActiveState -- <units...>`
 * 预填缓存，后续逐个查询命中缓存不再逐 unit 子进程。epoch =
 * walk cache epoch（扫描期共享，fix/复扫期 epoch 变化自动失效；
 * epoch 外不缓存）。units 为裸名或带后缀均可。 */
void ccs_svc_state_prefetch(char **units, int nunits);
int ccs_svc_enabled_state_cached(const char *svc);
int ccs_svc_active_state_cached(const char *svc);
/* deep24：unit 文件存在性（mask 链接不算存在）与 enabled/active
 * 状态统一出口（checks_m2.c 实现）。enabled: 1=enabled 0=disabled
 * 2=static/indirect 3=masked -1=未知；active: 1/0/-1。updates
 * 保活与 services_deny socket 门共用，杜绝无 .socket 单元无条件
 * disable 失败整项回滚（P0-2）、static/未装保活假失败（P1-2）。 */
int ccs_unit_named_file_exists(const char *unit);
int ccs_unit_file_exists(const char *svc);
int ccs_svc_enabled_state(const char *svc);
void ccs_svc_state_cache_invalidate(const char *svc);
int ccs_svc_unmask_all(const char *svc);
void ccs_queue_svc_ensure_enabled(struct txn *t,
                                  const char *unit, int now);
int ccs_svc_active_state(const char *svc);
/* deep24 家族包判定：pkg 与 target 同家族（子包 target-*、父包、
 * 已知根兄弟 avahi/cups/wireshark/squid、策展伴随 avahi-utils/
 * ipp-usb）。purge 级联 allowed 扩家族用；required/protected
 * 判定仍优先，家族不放行受保护包。 */
int ccs_pkg_family_related(const char *target, const char *pkg);
/* deep14 B P0-1/P0-4：统一 cp 门与身份 oracle（实现 checks.c）。
 * cp_destructive EV（cp-debian/cp-mint 画像）放行隔离/明确后门类
 * fix，baked destructive=false 不再整类关死；真删除仍走 quarantine。
 * 身份：os-release ID 为主，/etc/linuxmint/info 仅 ID 未知时兜底，
 * ID=debian 时残留 info 不得串台成 Mint（反之亦然）。
 * 返回 1=Mint 2=Debian 0=其他/未知。 */
int ccs_cp_destructive(void);
int ccs_destructive_or_cp(void);
int ccs_quarantine_or_cp(void);
int ccs_distro_kind(void);
int ccs_pam_time_window_hit(int day_today, int day_yesterday,
                            int a, int b, int now_hhmm);
int ccs_path_is_cp_client(const char *path);
/* deep13 A：账户 scenario 统一入口（实现 checks.c，checks_v1.c 共用）。
 * 根因：[scenario] authorized_users/admins 此前只被 scenario_baseline
 * 汇总、users/admins/group_members 只读 [linux.accounts] expected_*，
 * 操作员按 TIP 声明 scenario 后账户项仍不判定/不动（Debian 真机
 * athorne/pbaelish/jlannister/bselmy 全漏）。deep23 真机 P0
 * 后统一口径 = scenario 覆盖：scenario 声明即当轮完整基线，
 * 不与 baked/config 预声明取并集（并集会把上一轮名单叠进
 * 本轮）；仅 scenario 未声明时回落 config：
 *  - authorized = scenario.authorized_users ∪ scenario.admins
 *                 （管理员当然是授权用户）；两者皆空才回落
 *                 linux.accounts.expected_users；
 *  - admins     = scenario.admins，空才回落 expected_admins；
 *  - group_members / required_groups / weak_password_users
 *                 同理 scenario 优先、config 回落。
 * 返回数组用 cfg_free_list 释放。 */
char **ccs_scenario_authorized_users(int *n_out);
char **ccs_scenario_admins(int *n_out);
char **ccs_scenario_group_members(int *n_out);
char **ccs_scenario_required_groups(int *n_out);
char **ccs_scenario_weak_password_users(int *n_out);
/* scenario 键是否已声明（非空清单）且来源可信：ambient 配置/
 * explicit/CLI 认，baked（画像自带）与模板层（builtin/cwd/env）
 * 不认（deep25 A-P2-10：baked 计可信会让画像将来夹带 scenario
 * 键自我授权删账户/摘组）。声明本身即操作员对该键的显式意图，
 * fix 的删除/摘组门据此开放（高危确认仍在 main 层逐项执行）。
 * 空声明不算 declared（账户类空值绝不开删除门）。 */
int ccs_scenario_declared_trusted(const char *key);
/* deep25 A-P2-1：键存在（可为空值）且来源可信。正向义务键
 * （required_services/required_software）空声明=显式空基线，
 * 覆盖 baked/EV 预声明不回落；账户类删除门仍只认非空
 * declared_trusted，空声明不开门。 */
int ccs_scenario_key_present_trusted(const char *key);
/* deep25 A-P2-3：scenario prohibited_items/prohibited_services
 * 是否明示禁止该包/服务（包名精确、服务名 canonical 比较）。
 * Mint apache2 baked 硬编码豁免的破豁免通道：scenario 明示
 * 禁止时 deny/firewall/apache_harden/protected 同步让位。 */
int ccs_scenario_prohibited_has(const char *name);
/* scenario 本身（不含 baked/EV 回落）是否声明该必需服务/软件。
 * 破豁免判定用：prohibited 明示 + scenario 未声明 required
 * 时 baked 豁免让位；两者都声明时 required 保护优先。 */
int ccs_scenario_required_has(const char *name);
/* deep52 B-P2-1: single apache waiver predicate -
 * prohibited apache2 defeats baked exemption only when
 * neither apache2 nor httpd is scenario-required. */
int ccs_apache_waived(void);
/* [scenario] 是否有任一可信非空声明（当轮基线已注入）。
 * 正向义务门用：已注入但某正向键未声明时，baked 预声明
 * 不得驱动安装/启用/浏览器变更（声明什么修什么）。 */
int ccs_scenario_any_declared(void);
/* deep27 A-P1-6：DM validate 纯判定。declared_active=声明 DM 本体
 * active，en_state 同 ccs_svc_enabled_state 口径，link_target=
 * display-manager.service 符号链接目标 basename（可空）。
 * 返回 0=达标，-1=partial/MANUAL（reason 明示实际 DM/未启用，
 * 绝不自动 enable/切换 DM）。 */
int ccs_dm_validate_decide(const char *svc, int declared_active,
                           int en_state, const char *link_target,
                           char *reason, size_t reason_sz);
/* display-manager.service 链接目标 basename 写入 buf，返回 1 有
 * 链接、0 无/非链接。沙箱走假根。 */
int ccs_dm_link_target(char *buf, size_t buf_sz);
/* 当前操作用户（SUDO_USER，标识符合法才返回，否则 NULL；借指针）。
 * fix 永不删除/摘除操作用户本人；操作用户不在授权清单时拒绝批量
 * 删除（清单多半不全，删下去会锁死自己）。 */
const char *ccs_scenario_operator_user(void);
/* deep18 A P1-2: destructive account actions protect the union of the
 * trusted declared operator_user and a valid SUDO_USER (either may be
 * the live session; protecting only one can lock out the other). */
int ccs_operator_protected(const char *user);
char **ccs_operator_users(int *n_out);
/* deep18 A P1-1/P1-8: required_group_members (user:group) exemption
 * queries shared by admins/hidden_users/accounts_hygiene/users. */
int ccs_required_group_member_pair(const char *user, const char *group);
int ccs_required_group_member_user(const char *user);
/* deep14 P0：全局可用管理员路径不变量（实现 checks.c）。
 * exclude_user 模拟该账户被锁/删/摘后、exclude_autologin 模拟
 * 关 autologin 后，是否仍至少一条可用管理员路径（root/管理员
 * 口令已设未锁，或 autologin 管理员会话）。组合锁死守卫共用。 */
int ccs_usable_admin_path(const char *exclude_user, int exclude_autologin);
/* deep26 A-P0-5 纯判定/探针（回归用）：过期/未来 lastchg 不计可用；
 * NSS 非 files 来源时可用管理员不可证明。 */
int ccs_shadow_pw_usable_days(const char *pw, long lastchg, long maxage,
                              long inactive, long expire, long today);
int ccs_nsswitch_nonfiles(void);
int ccs_sudo_defaults_dangerous(const char *line);
int ccs_cron_env_line_dangerous(const char *line);
int ccs_cron_line_level(const char *line);
int ccs_ak_options_dangerous(const char *line);
int ccs_pwquality_key_present(const char *line, const char *key);
int ccs_cap_xattr_dangerous(const unsigned char *buf, size_t len);
int ccs_sshd_akf_bad(const char *val);
int ccs_apt_install_removals_bad(const char *sim_out,
                                 const char *const *targets, int ntargets,
                                 char *bad_out, size_t bad_sz);
/* deep15 P0-2 batch final-state simulation */
int ccs_usable_admin_path_excluding(char **exclude, int n_exclude, int exclude_autologin);
/* deep15 P1-8 per-class destructive gate */
int ccs_destructive_gate_class(const char *cls);
/* 关键服务入站端口串（"2222/tcp" 形）：sshd 全部实际监听端口
 * （Include 展开、Port/ListenAddress 累积、等号形态）、required
 * 已知映射、vsftpd（required 含 vsftpd 或 Mint）控制+被动段、
 * [linux.firewall] allow_ports。 */
void ccs_fw_critical_ports(struct strvec *out);
int ccs_svc_proc_alias_match(const char *proc,
                             char **required, int n);
int ccs_svc_proc_is_deny(const char *proc);
void ccs_fw_ports_from_ss_text(const char *text,
                               char **required, int nreq,
                               struct strvec *out);
int ccs_fw_unknown_required(struct strvec *out);
/* deep41 B-P2: shared LightDM config file list in read
 * order (/usr/share, /etc/xdg, /etc/lightdm conf.d .conf
 * sorted, main file last). Caller sv_free. */
int ccs_lightdm_conf_files(struct strvec *out);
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

/* deep14 C 速度：扫描期共享遍历缓存 epoch。main 在初扫循环外
 * begin/end（扫描期无文件变更，缓存安全）；fix/复扫期不开启，
 * 每项重新遍历，杜绝修复后读到陈旧清单。计数为真实遍历次数
 * （缓存命中不计），供 selftest 断言不重复遍历。 */
void ccs_walk_cache_begin(void);
void ccs_walk_cache_end(void);
int ccs_walk_cache_active(void);
long ccs_walk_count(void);
long ccs_walk_epoch_gen(void);
void ccs_walk_count_reset(void);
void ccs_walk_count_inc(void);
/* deep16 速度：dpkg 查询统一入口（epoch 全表缓存 + 沙箱 admindir
 * + 截断计 query_failed）。各 vendor 文件的 pkg_installed 副本
 * 一律转发至此，禁止再逐包子进程。 */
int ccs_pkg_installed(const char *pkg);
int ccs_pkg_query_failed(void);

/* 自检钩子：转发 checks_v1.c 的 static run_cap（高-1 回归用，
 * 断言子进程退出码不被 eng_result_free 清零）；生产路径不调用。 */
int ccs_test_run_cap(const char *const *argv, char **out);

/* 自检钩子：sysctl 基线条目比对（">=N" 与 "?" 可选前缀语义）。 */
int ccs_test_sysctl_entry_ok(const char *entry, const char *cur, int *optional_out);

#endif /* CCS_LINUX_CHECKS_H */
