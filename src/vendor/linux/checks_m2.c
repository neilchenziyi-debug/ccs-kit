/* checks_m2.c — v3 M2 Linux 共享新增项（设计文档 §3.3）。
 *
 * 本文件只含 §3.3 表格中的 6 个 Mint/Debian 共享新项（scenario_baseline
 * 已在 M1 落地于 checks.c，不在此）：
 *   required_services   必需服务正向验证（已安装+enabled+active）
 *   user_password_age   普通用户密码时效（长期未改/永不过期/批量同模式）
 *   samba_shares        Samba 共享（guest/可写/valid users/路径权限）
 *   nfs_exports         NFS 导出（*、insecure、no_root_squash、rw 过宽）
 *   linux_update_reboot 更新后待重启（reboot-required/待启内核，只读）
 *   linux_av_status     Linux AV 状态（场景要求 ClamAV 时才检查）
 *
 * 通则沿用 checks_v2s.c：scan 只读；fix 只排队；文件改动走 FS_* 动词
 * （整文件内容在排队期由 C 文本变换产生再 FS_WRITE，不用 sed/awk）；
 * 动态值一律 argv 步骤；路径经 RP()，沙箱根只在 selftest 内生效。
 * 服务类修复只排队 ENABLE/START，绝不默认 RESTART/STOP/KILL；
 * destructive/隔离动作一律走既有 txn/确认/quarantine 机制，不直接删。
 *
 * 期望值读取（M2 冻结约定）：统一用 profile_expected_value() 读
 * [profile.effective] 下 checks.<id>.expected_values.<key>，未设置
 * 返回 NULL 即走内置缺省。该函数由 M2-D 实现，声明将落入
 * src/core/profile.h；此处先本地 extern 声明，私有副本用返回 NULL
 * 的 stub（见 src/core/m2_expected_stub.c，私有副本专用，勿拷回）。
 * 本文件不另造读取路径。
 *
 * difficulty（设计 §3.1.1/§3.2.1，元数据，不在 struct check_item 中——
 * registry.h 经核实无 difficulty 字段）：required_services/user_password_age/
 * linux_update_reboot/linux_av_status 为 base；samba_shares/nfs_exports
 * 为 mid（共享有效权限组合语义）；6 项均无 deep，故无 §5.5 默认
 * audit-only 项。fix_tier 建议见各节注释，由 M2-D 写入模板。
 */
#include "checks.h"
#include "../../config.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

/* M2-D 将在 src/core/profile.h 中声明；此处先本地 extern 声明。 */
extern const char *profile_expected_value(const char *check_id, const char *key);

/* ---------- 通用辅助（本 TU 副本，与 checks.c/checks_v1.c/checks_v2s.c 同口径） ---------- */
static const char *RP(const char *abs)
{
    static char bufs[4][PATH_MAX];
    static unsigned idx = 0;
    const char *root = ccs_audit_root();
    if (!root || !*root) return abs;
    idx = (idx + 1) % 4;
    snprintf(bufs[idx], sizeof(bufs[idx]), "%s%s", root, abs);
    return bufs[idx];
}

static int in_sandbox(void)
{
    const char *r = ccs_audit_root();
    return r && *r;
}

static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) { sv_push_dup(&sv, p); break; }
        sv_push(&sv, xstrndup(p, (size_t)(nl - p)));
        p = nl + 1;
    }
    *n_out = (int)sv.n;
    return sv.v;
}

static void free_lines(char **v, int n)
{
    for (int i = 0; i < n; i++) free(v[i]);
    free(v);
}

static const char *skip_sp(const char *s)
{
    while (*s == ' ' || *s == '\t') s++;
    return s;
}

static int line_is_data(const char *line)
{
    const char *p = skip_sp(line);
    return *p != '\0' && *p != '#';
}

static int read_text(const char *abs, char **out)
{
    return eng_read(RP(abs), out, NULL);
}

/* 期望值读取：profile_expected_value 未设置时走缺省。 */
static long expected_long(const char *id, const char *key, long def)
{
    const char *v = profile_expected_value(id, key);
    if (!v || !*v) return def;
    char *e = NULL;
    long x = strtol(v, &e, 10);
    if (e == v) return def;
    return x;
}

/* 期望布尔：true/yes/1 → 1；false/no/0 → 0；未设置/不可解析 → -1。 */
static int expected_bool(const char *id, const char *key)
{
    const char *v = profile_expected_value(id, key);
    if (!v || !*v) return -1;
    if (strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0 || strcmp(v, "1") == 0) return 1;
    if (strcasecmp(v, "false") == 0 || strcasecmp(v, "no") == 0 || strcmp(v, "0") == 0) return 0;
    return -1;
}

/* 期望列表：空白/逗号分隔；返回 malloc'd 数组（*n 为个数），未设置返回 NULL。 */
static char **expected_list(const char *id, const char *key, int *n_out)
{
    const char *v = profile_expected_value(id, key);
    *n_out = 0;
    if (!v || !*v) return NULL;
    char *c = xstrdup(v);
    struct strvec sv = {0};
    for (char *p = c; *p; p++)
        if (*p == ',') *p = ' ';
    char *save = NULL;
    for (char *tok = strtok_r(c, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save))
        sv_push_dup(&sv, tok);
    free(c);
    *n_out = (int)sv.n;
    return sv.v;
}

static int list_contains(char **list, int n, const char *val)
{
    if (!list) return 0;
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], val) == 0) return 1;
    return 0;
}

/* 包是否已安装。沙箱下把 dpkg 管理目录指到夹具（<root>/var/lib/dpkg），避免宿主状态渗入。 */
static int pkg_installed(const char *name)
{
    char *admin = NULL;
    const char *av[6];
    int n = 0;
    av[n++] = "dpkg-query";
    if (in_sandbox()) {
        admin = str_fmt("--admindir=%s", RP("/var/lib/dpkg"));
        av[n++] = admin;
    }
    av[n++] = "-W";
    av[n++] = "--showformat=${Status}";
    av[n++] = name;
    av[n] = NULL;
    EngResult r = eng_shell_argv(av);
    int ok = r.rc == 0 && r.out && strstr(r.out, "install ok installed") != NULL;
    eng_result_free(&r);
    free(admin);
    return ok;
}

/* RP 路径的 stat：成功返回 0 并填 mode。 */
static int rp_stat_mode(const char *abs, mode_t *mode_out)
{
    struct stat st;
    if (stat(RP(abs), &st) != 0) return -1;
    if (mode_out) *mode_out = st.st_mode;
    return 0;
}

/* ---------- 服务状态辅助（systemd 优先，文件证据回退） ---------- */
/* 服务名补 .service 后缀（已有 '.' 时不动）。 */
static void svc_unit_name(const char *svc, char *out, size_t n)
{
    if (strchr(svc, '.')) snprintf(out, n, "%s", svc);
    else snprintf(out, n, "%s.service", svc);
}

/* unit 文件或 sysv 脚本是否存在（沙箱下只看 RP 假根）。 */
static int unit_file_exists(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    static const char *const dirs[] = {
        "/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system",
        "/run/systemd/system", NULL };
    for (int i = 0; dirs[i]; i++) {
        char *p = str_fmt("%s/%s", dirs[i], unit);
        int ok = eng_is_regular_file(RP(p));
        free(p);
        if (ok) return 1;
    }
    char *init = str_fmt("/etc/init.d/%s", svc);
    int ok = eng_is_executable_file(RP(init));
    free(init);
    return ok;
}

/* enabled：1=已启用，0=未启用，-1=无法查询。
 * eng_service 查询失败（无 systemd 运行时等）时回退到 wants 符号链接证据：
 * /etc/systemd/system/ 下某 target.wants 目录含该 unit 即视为已启用。 */
static int svc_enabled_state(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    int r = eng_service(ENGSVC_IS_ENABLED, unit, NULL);
    if (r == 0) return 1;
    if (r == 1) return 0;
    static const char *const wants[] = {
        "/etc/systemd/system/multi-user.target.wants",
        "/etc/systemd/system/graphical.target.wants",
        "/etc/systemd/system/default.target.wants", NULL };
    for (int i = 0; wants[i]; i++) {
        char *p = str_fmt("%s/%s", wants[i], unit);
        struct stat wst;
        int ok = lstat(RP(p), &wst) == 0; /* wants 符号链接本身即启用证据 */
        free(p);
        if (ok) return 1;
    }
    return -1;
}

/* active：1=运行中，0=未运行，-1=无法查询（无 systemd 运行时等，不做文件回退，
 * 运行态不能由静态文件证明）。 */
static int svc_active_state(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    int r = eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
    if (r == 0) return 1;
    if (r == 1) return 0;
    return -1;
}

/* ================= 1. required_services 必需服务正向验证 =================
 * 设计 §3.3：对 [scenario] required_services 声明的必需服务做
 * “已安装+enabled+active”正向验证（与 services_strict 的“多余服务”
 * 语义分离）。未声明时 INFO 不误报；只读优先，fix 只排队 ENABLE/START，
 * 绝不默认 RESTART/STOP/KILL 关键服务。
 * difficulty: base。fix_tier 建议：cp-core（必需服务保活是满分防线，
 * 与 §7.5 Chromium 必需软件正向保护同理）。 */
static int scan_required_services(struct findings *out)
{
    int n = 0;
    char **list = cfg_get_list("scenario", "required_services", &n);
    if (!list || n == 0) {
        findings_add(out, F_PASS, "INFO：未声明 [scenario] required_services，本项不适用（声明后做正向验证）");
        cfg_free_list(list, n);
        return 0;
    }
    for (int i = 0; i < n; i++) {
        const char *svc = list[i];
        /* 已安装只凭 unit 文件/init 脚本判定：eng_service 的 IS_ENABLED 在
         * 旧版 systemctl 上对不存在的 unit 也返回“未启用”，不能据此反推已安装。 */
        int installed = unit_file_exists(svc);
        if (!installed) {
            findings_add(out, F_FAIL, "必需服务 %s 未安装（无 unit 文件/init 脚本，服务管理器亦未知）", svc);
            continue;
        }
        int en = svc_enabled_state(svc);
        int ac = svc_active_state(svc);
        if (en == 0)
            findings_add(out, F_FAIL, "必需服务 %s 已安装但未启用", svc);
        else if (en < 0)
            findings_add(out, F_WARN, "必需服务 %s 启用状态无法查询（无 systemd 运行时/查询失败），请人工确认已启用", svc);
        if (ac == 0)
            findings_add(out, F_FAIL, "必需服务 %s 已启用但未运行", svc);
        else if (ac < 0)
            findings_add(out, F_WARN, "必需服务 %s 运行状态无法查询（无 systemd 运行时/查询失败），请人工确认正在运行", svc);
        else if (en == 1)
            findings_add(out, F_PASS, "必需服务 %s：已安装、已启用、正在运行", svc);
    }
    cfg_free_list(list, n);
    return 0;
}

static int fix_required_services(struct txn *t)
{
    int queued = 0;
    int n = 0;
    char **list = cfg_get_list("scenario", "required_services", &n);
    if (!list || n == 0) { cfg_free_list(list, n); return 2; }
    for (int i = 0; i < n; i++) {
        const char *svc = list[i];
        if (!unit_file_exists(svc)) continue;   /* 未安装：enable 无从谈起 */
        int en = svc_enabled_state(svc);
        char unit[128];
        svc_unit_name(svc, unit, sizeof(unit));
        int ac = svc_active_state(svc);
        if (en == 0) {
            txn_queue_svc(t, ENGSVC_ENABLE, unit);
            queued = 1;
        }
        /* 只拉起已启用（或刚排队启用）的服务；绝不 restart。 */
        if (ac == 0 && en != -1) {
            txn_queue_svc(t, ENGSVC_START, unit);
            queued = 1;
        }
    }
    cfg_free_list(list, n);
    return queued ? 0 : 2;
}

/* ================= 2. required_software 必需软件正向验证 =================
 * 设计 §3.3：对 [scenario] required_software 声明的必需软件做“已安装”
 * 正向验证（与 prohibited_software 的“禁用软件”语义分离；B2：此前
 * 注册表无此项，M7 步骤 09 的 --only required_software 直接退出 1）。
 * 未声明时 INFO 不误报（与 required_services 同款零配置语义）。
 * 判定（U4 修订）：区分两种证据、不合并成单一"已安装"结论——
 * dpkg 已登记（install ok installed）报"包已安装"；仅同名可执行体
 * 存在报"同名可执行体存在（dpkg 未登记）"并 WARN（便携/手工安装
 * 可能满足场景，但与包安装不是一回事）。可执行体须为普通文件且
 * access(X_OK)：同名目录/非可执行文件不算。沙箱下均走假根（RP）。
 * 典型 penalty 面：Debian 12 Answer Key Penalties 1“Chromium 已删”
 * 此前无正向检查可验，全靠人工。
 * difficulty: base。fix_tier 建议：cp-core；但 fix 不自动 apt 安装——
 * 装包需联网、可能改动场景基线且超出 fix 档位授权，缺失项由 scan 报
 * FAIL，选手按场景说明手动安装，故 fix 恒返回 2（跳过）。 */
static int scan_required_software(struct findings *out)
{
    int n = 0;
    char **list = cfg_get_list("scenario", "required_software", &n);
    if (!list || n == 0) {
        findings_add(out, F_PASS, "INFO：未声明 [scenario] required_software，本项不适用（声明后做正向验证）");
        cfg_free_list(list, n);
        return 0;
    }
    for (int i = 0; i < n; i++) {
        const char *pkg = list[i];
        if (pkg_installed(pkg)) {
            findings_add(out, F_PASS, "必需软件 %s：包已安装（dpkg 已登记）", pkg);
            continue;
        }
        char *exe_path = NULL;
        static const char *const dirs[] = { "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", NULL };
        for (int d = 0; dirs[d] && !exe_path; d++) {
            char *p = str_fmt("%s%s", dirs[d], pkg);
            if (eng_is_executable_file(RP(p))) exe_path = p;
            else free(p);
        }
        if (exe_path) {
            findings_add(out, F_WARN,
                         "必需软件 %s：dpkg 未登记，但同名可执行体存在（%s）；包未安装与可执行体存在是两种证据，请确认场景接受手工/便携安装",
                         pkg, exe_path);
            free(exe_path);
        } else {
            findings_add(out, F_FAIL, "必需软件 %s 未安装（dpkg 未登记且 /usr/bin 等路径下无同名可执行体）", pkg);
        }
    }
    cfg_free_list(list, n);
    return 0;
}

static int fix_required_software(struct txn *t)
{
    (void)t;
    /* 不自动 apt 安装（见上），恒跳过。 */
    return 2;
}

/* ================= 3. user_password_age 用户密码时效 =================
 * 设计 §3.3：检查普通用户 shadow last-change/password aging，发现
 * 长期未改、永不过期或批量共享同一异常模式；不能证明密码强度。
 * 判定（P1-12 修订）：UID≥1000 且可登录 shell 的用户；锁定账户
 * （口令字段以 ! 开头或为 *）与系统账户跳过。FAIL 只判 shadow max
 * 字段（未设置/≥99999/>上限，与 Answer Key chage -M 90 口径一致）
 * 与 last-change 缺失；口令年龄超限只 WARN——CP 镜像构建于比赛前
 * 数月，年龄 >90 天是常态，按年龄 FAIL 会全员误报。上限缺省 90 天，
 * 可由 expected_values.max_days 或 [linux.password_age] max_days 覆盖。
 * fix：只对 max 未设置/过宽的用户排队 chage -M <上限>；绝不对
 * "年龄超限但 max 正确"的用户 chage -d 0 强制全员改密。chage 不
 * 感知沙箱根，沙箱内 fix 返回 2。
 * difficulty: base。fix_tier 建议：cp-core（密码策略属 §3.14 cp-core 例）。 */
static long days_today(void)
{
    return (long)(time(NULL) / 86400);
}

/* passwd 行取第 idx（0 起）字段到 buf；失败返回 0。 */
static int passwd_field(const char *line, int idx, char *buf, size_t n)
{
    const char *p = line;
    for (int i = 0; i < idx; i++) {
        p = strchr(p, ':');
        if (!p) return 0;
        p++;
    }
    const char *e = strchr(p, ':');
    size_t l = e ? (size_t)(e - p) : strlen(p);
    if (l >= n) l = n - 1;
    memcpy(buf, p, l);
    buf[l] = '\0';
    return 1;
}

/* shadow 行按用户名查找，取第 idx（0 起）字段；失败返回 0。 */
static int shadow_field_for(const char *content, const char *user, int idx, char *buf, size_t n)
{
    int ln = 0;
    char **lines = split_lines(content, &ln);
    int found = 0;
    size_t ul = strlen(user);
    for (int i = 0; i < ln && !found; i++) {
        if (strncmp(lines[i], user, ul) == 0 && lines[i][ul] == ':')
            found = passwd_field(lines[i], idx, buf, n);
    }
    free_lines(lines, ln);
    return found;
}

static int shell_is_nologin(const char *sh)
{
    return strstr(sh, "nologin") != NULL || strstr(sh, "/false") != NULL;
}

static int scan_user_password_age(struct findings *out)
{
    long max_days = expected_long("user_password_age", "max_days",
                                  cfg_get_int("linux.password_age", "max_days", 90));
    if (max_days <= 0) max_days = 90;
    char *pw = NULL;
    if (read_text("/etc/passwd", &pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd，无法判定用户密码时效");
        return 0;
    }
    char *sh = NULL;
    if (read_text("/etc/shadow", &sh) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/shadow，无法判定用户密码时效");
        free(pw);
        return 0;
    }
    long today = days_today();
    int nusers = 0, bad = 0;
    struct strvec stale_lastchg = {0};
    int ln = 0;
    char **lines = split_lines(pw, &ln);
    for (int i = 0; i < ln; i++) {
        if (!line_is_data(lines[i])) continue;
        char user[128], uid_s[32], shell[256];
        if (!passwd_field(lines[i], 0, user, sizeof(user))) continue;
        if (!passwd_field(lines[i], 2, uid_s, sizeof(uid_s))) continue;
        if (!passwd_field(lines[i], 6, shell, sizeof(shell))) shell[0] = '\0';
        long uid = strtol(uid_s, NULL, 10);
        if (uid < 1000) continue;                       /* 系统账户跳过 */
        if (shell_is_nologin(shell)) continue;          /* 不可登录 shell 跳过 */
        char pwfield[256];
        if (!shadow_field_for(sh, user, 1, pwfield, sizeof(pwfield))) {
            findings_add(out, F_WARN, "用户 %s 在 /etc/shadow 中无记录", user);
            bad++;
            nusers++;
            continue;
        }
        if (pwfield[0] == '!' || strcmp(pwfield, "*") == 0) continue;  /* 锁定/无口令登录 */
        nusers++;
        char last_s[32], max_s[32];
        int has_last = shadow_field_for(sh, user, 2, last_s, sizeof(last_s));
        int has_max = shadow_field_for(sh, user, 4, max_s, sizeof(max_s));
        if (!has_last || !*last_s) {
            findings_add(out, F_WARN, "用户 %s 未设置 last-change（密码年龄未知）", user);
            bad++;
            continue;
        }
        long last = strtol(last_s, NULL, 10);
        if (last == 0) {
            findings_add(out, F_WARN, "用户 %s 密码已标记下次登录强制更换（last-change=0），请确认用户已知晓", user);
            bad++;
            continue;
        }
        if (last > today) {
            findings_add(out, F_WARN, "用户 %s last-change 在未来（%ld 天后），疑似时钟异常", user, last - today);
            bad++;
            continue;
        }
        long maxv = (has_max && *max_s) ? strtol(max_s, NULL, 10) : -1;
        int never = maxv < 0 || maxv >= 99999;
        long age = today - last;
        if (never) {
            findings_add(out, F_FAIL, "用户 %s 密码永不过期（shadow max=%s），且已 %ld 天未改",
                         user, has_max ? max_s : "(未设置)", age);
            bad++;
        } else if (maxv > max_days) {
            findings_add(out, F_FAIL, "用户 %s shadow max=%ld 天，超过上限 %ld 天（chage -M %ld）",
                         user, maxv, max_days, max_days);
            bad++;
        } else if (age > maxv) {
            /* max 字段正确但口令已超龄：WARN 提示，不 FAIL、不强制改密。 */
            findings_add(out, F_WARN, "用户 %s 密码已 %ld 天未改（shadow max=%ld 天已正确设置，口令已超龄，请提示用户改密）",
                         user, age, maxv);
            bad++;
            sv_push_dup(&stale_lastchg, last_s);
        }
    }
    free_lines(lines, ln);
    /* 批量同模式：≥3 个 stale 用户共享同一 last-change 值。 */
    for (size_t i = 0; i < stale_lastchg.n; i++) {
        int cnt = 0;
        for (size_t j = 0; j < stale_lastchg.n; j++)
            if (strcmp(stale_lastchg.v[i], stale_lastchg.v[j]) == 0) cnt++;
        if (cnt >= 3) {
            findings_add(out, F_WARN, "%d 个用户共享同一 last-change（%s），疑似批量设密/同一异常模式，请人工逐一核查",
                         cnt, stale_lastchg.v[i]);
            break;
        }
    }
    sv_free(&stale_lastchg);
    free(pw);
    free(sh);
    if (nusers == 0)
        findings_add(out, F_PASS, "无普通用户（UID≥1000 且可登录 shell），不适用");
    else if (!bad)
        findings_add(out, F_PASS, "普通用户 %d 个：shadow max 均 ≤%ld 天且口令未超龄，无永不过期", nusers, max_days);
    return 0;
}

static int fix_user_password_age(struct txn *t)
{
    if (in_sandbox()) return 2;   /* chage 不感知沙箱根，沙箱内不排队 */
    long max_days = expected_long("user_password_age", "max_days",
                                  cfg_get_int("linux.password_age", "max_days", 90));
    if (max_days <= 0) max_days = 90;
    char *pw = NULL, *sh = NULL;
    if (read_text("/etc/passwd", &pw) != 0) return 2;
    if (read_text("/etc/shadow", &sh) != 0) { free(pw); return 2; }
    int queued = 0;
    int ln = 0;
    char **lines = split_lines(pw, &ln);
    for (int i = 0; i < ln; i++) {
        if (!line_is_data(lines[i])) continue;
        char user[128], uid_s[32], shell[256];
        if (!passwd_field(lines[i], 0, user, sizeof(user))) continue;
        if (!passwd_field(lines[i], 2, uid_s, sizeof(uid_s))) continue;
        if (!passwd_field(lines[i], 6, shell, sizeof(shell))) shell[0] = '\0';
        if (strtol(uid_s, NULL, 10) < 1000) continue;
        if (shell_is_nologin(shell)) continue;
        char pwfield[256];
        if (!shadow_field_for(sh, user, 1, pwfield, sizeof(pwfield))) continue;
        if (pwfield[0] == '!' || strcmp(pwfield, "*") == 0) continue;
        char max_s[32];
        int has_max = shadow_field_for(sh, user, 4, max_s, sizeof(max_s));
        long maxv = (has_max && *max_s) ? strtol(max_s, NULL, 10) : -1;
        /* P1-12：只修 max 字段；年龄超限但 max 正确时绝不 chage -d 0。 */
        if (maxv >= 0 && maxv < 99999 && maxv <= max_days) continue;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.onfail = ONFAIL_CONTINUE;
        char *maxbuf = str_fmt("%ld", max_days);
        const char *av[] = {"chage", "-M", maxbuf, "--", user, NULL};
        st.argv = av;
        txn_queue_run_steps(t, &st, 1, 0);
        free(maxbuf);
        queued = 1;
    }
    free_lines(lines, ln);
    free(pw);
    free(sh);
    return queued ? 0 : 2;
}

/* ================= 4. samba_shares Samba 共享 =================
 * 设计 §3.3：若 Samba 存在，解析 shares、guest access、writable、
 * valid users、路径权限；与场景共享基线比对（expected_values
 * required_shares/allowed_shares，未设置时只做安全语义检查）。
 * smb.conf 的 include 指令不跟随（已知限制，见汇报）。
 * fix：仅把违规共享的 guest ok 置 no（整文件 C 文本变换后 FS_WRITE，
 * nofollow）；不注释/删除共享（保必需共享），不改共享路径权限；
 * 非沙箱且 smbd 在运行时追加 smbcontrol reload-config。
 * difficulty: mid（共享有效权限组合语义）。fix_tier 建议：cp-core。 */
static int smb_bool_yes(const char *v)
{
    return strcasecmp(v, "yes") == 0 || strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0;
}

/* smb.conf 行取值：key 后可跟 '=' 或空白分隔（samba 两种写法都接受）。 */
static int smb_kv(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = skip_sp(line);
    size_t kl = strlen(key);
    if (strncasecmp(p, key, kl) != 0) return 0;
    p += kl;
    if (*p != ' ' && *p != '\t' && *p != '=') return 0;
    p = skip_sp(p);
    if (*p == '=') p = skip_sp(p + 1);
    snprintf(val, vsz, "%s", p);
    char *e = val + strlen(val);
    while (e > val && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    /* 去掉行尾注释（" # ..."） */
    char *hash = strstr(val, " #");
    if (hash) *hash = '\0';
    return 1;
}

static int smb_section_header(const char *line, char *name, size_t nsz)
{
    const char *p = skip_sp(line);
    if (*p != '[') return 0;
    const char *e = strchr(p, ']');
    if (!e) return 0;
    size_t l = (size_t)(e - p - 1);
    if (l >= nsz) l = nsz - 1;
    memcpy(name, p + 1, l);
    name[l] = '\0';
    return 1;
}

struct smb_share {
    char name[128];
    int guest;          /* guest ok / public = yes */
    int writable;       /* writable = yes 或 read only = no */
    int has_valid_users;
    char path[PATH_MAX];
};

/* 解析一个共享节内的键。 */
static void smb_parse_share(char **lines, int start, int end, struct smb_share *s)
{
    memset(s, 0, sizeof(*s));
    s->path[0] = '\0';
    char v[PATH_MAX];
    for (int i = start; i < end; i++) {
        if (!line_is_data(lines[i])) continue;
        if (smb_kv(lines[i], "guest ok", v, sizeof(v)) || smb_kv(lines[i], "public", v, sizeof(v))) {
            if (smb_bool_yes(v)) s->guest = 1;
        } else if (smb_kv(lines[i], "writable", v, sizeof(v)) || smb_kv(lines[i], "writeable", v, sizeof(v))) {
            if (smb_bool_yes(v)) s->writable = 1;
        } else if (smb_kv(lines[i], "read only", v, sizeof(v))) {
            if (!smb_bool_yes(v)) s->writable = 1;
        } else if (smb_kv(lines[i], "valid users", v, sizeof(v))) {
            if (*skip_sp(v)) s->has_valid_users = 1;
        } else if (smb_kv(lines[i], "path", v, sizeof(v))) {
            snprintf(s->path, sizeof(s->path), "%s", v);
        }
    }
}

static int scan_samba_shares(struct findings *out)
{
    int have_conf = eng_is_regular_file(RP("/etc/samba/smb.conf"));
    int have_bin = eng_is_executable_file(RP("/usr/sbin/smbd")) || eng_is_executable_file(RP("/usr/bin/smbd")) ||
                   pkg_installed("samba");
    if (!have_conf && !have_bin) {
        findings_add(out, F_PASS, "INFO：未安装 Samba（无 /etc/samba/smb.conf 与 smbd），不适用");
        return 0;
    }
    if (!have_conf) {
        findings_add(out, F_WARN, "已安装 smbd 但无 /etc/samba/smb.conf，请人工确认共享配置位置");
        return 0;
    }
    char *c = NULL;
    if (read_text("/etc/samba/smb.conf", &c) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/samba/smb.conf");
        return 0;
    }
    int nreq = 0, nallow = 0;
    char **req = expected_list("samba_shares", "required_shares", &nreq);
    char **allow = expected_list("samba_shares", "allowed_shares", &nallow);
    int n = 0, nshares = 0, bad = 0;
    char **lines = split_lines(c, &n);
    struct strvec seen_shares = {0};
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (!smb_section_header(lines[i], sec, sizeof(sec))) continue;
        if (strcasecmp(sec, "global") == 0) continue;
        int end = i + 1;
        while (end < n) {
            char nx[128];
            if (smb_section_header(lines[end], nx, sizeof(nx))) break;
            end++;
        }
        struct smb_share s;
        snprintf(s.name, sizeof(s.name), "%s", sec);
        smb_parse_share(lines, i + 1, end, &s);
        nshares++;
        sv_push_dup(&seen_shares, sec);
        if (s.guest && s.writable) {
            findings_add(out, F_FAIL, "共享 [%s]：guest 可访问且可写（guest ok + writable）", sec);
            bad++;
        } else if (s.guest) {
            findings_add(out, F_FAIL, "共享 [%s]：允许 guest 访问（guest ok）", sec);
            bad++;
        }
        if (s.writable && !s.has_valid_users)
            findings_add(out, F_WARN, "共享 [%s]：可写但未限定 valid users（任意认证用户可写）", sec);
        if (!s.path[0])
            findings_add(out, F_WARN, "共享 [%s]：未声明 path", sec);
        else {
            mode_t mode;
            if (rp_stat_mode(s.path, &mode) != 0)
                findings_add(out, F_WARN, "共享 [%s]：路径 %s 不存在", sec, s.path);
            else if (mode & 0002) {
                findings_add(out, F_FAIL, "共享 [%s]：路径 %s 全局可写（mode %04o）", sec, s.path, (unsigned)(mode & 07777));
                bad++;
            }
        }
        if (allow && nallow > 0 && !list_contains(allow, nallow, sec))
            findings_add(out, F_WARN, "共享 [%s]：不在场景共享基线（allowed_shares）中，请人工确认是否保留", sec);
    }
    for (int i = 0; i < nreq; i++) {
        if (!list_contains(seen_shares.v, (int)seen_shares.n, req[i])) {
            findings_add(out, F_FAIL, "场景必需共享 [%s] 未在 smb.conf 中声明", req[i]);
            bad++;
        }
    }
    sv_free(&seen_shares);
    free_lines(lines, n);
    free(c);
    cfg_free_list(req, nreq);
    cfg_free_list(allow, nallow);
    if (nshares == 0)
        findings_add(out, F_PASS, "smb.conf 中无共享定义（仅 [global]）");
    else if (!bad)
        findings_add(out, F_PASS, "Samba 共享 %d 个：无 guest 访问、无越权可写，路径权限正常", nshares);
    return 0;
}

static int fix_samba_shares(struct txn *t)
{
    char *c = NULL;
    if (read_text("/etc/samba/smb.conf", &c) != 0) return 2;
    int n = 0;
    char **lines = split_lines(c, &n);
    /* 第一遍：标出 guest 违规的节。 */
    struct strvec bad_secs = {0};
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (!smb_section_header(lines[i], sec, sizeof(sec))) continue;
        if (strcasecmp(sec, "global") == 0) continue;
        int end = i + 1;
        while (end < n) {
            char nx[128];
            if (smb_section_header(lines[end], nx, sizeof(nx))) break;
            end++;
        }
        struct smb_share s;
        snprintf(s.name, sizeof(s.name), "%s", sec);
        smb_parse_share(lines, i + 1, end, &s);
        if (s.guest) sv_push_dup(&bad_secs, sec);
    }
    if (bad_secs.n == 0) {
        sv_free(&bad_secs);
        free_lines(lines, n);
        free(c);
        return 2;
    }
    /* 第二遍：重建内容——违规节内 guest 行改写为 guest ok = no；无 guest 行
     * 的违规节在节尾补一行；其余行原样保留。 */
    struct sbuf sb;
    sb_init(&sb);
    char cur[128] = "";
    int cur_bad = 0, cur_has_guest = 0;
    for (int i = 0; i <= n; i++) {
        char sec[128];
        int is_header = i < n && smb_section_header(lines[i], sec, sizeof(sec));
        if (is_header || i == n) {
            if (cur_bad && !cur_has_guest) sb_addf(&sb, "guest ok = no\n");
            if (i == n) break;
            cur_bad = strcasecmp(sec, "global") != 0 && list_contains(bad_secs.v, (int)bad_secs.n, sec);
            cur_has_guest = 0;
            snprintf(cur, sizeof(cur), "%s", sec);
            sb_addf(&sb, "%s\n", lines[i]);
            continue;
        }
        if (cur_bad) {
            char v[PATH_MAX];
            if (smb_kv(lines[i], "guest ok", v, sizeof(v)) || smb_kv(lines[i], "public", v, sizeof(v))) {
                sb_addf(&sb, "guest ok = no\n");
                cur_has_guest = 1;
                continue;
            }
        }
        sb_addf(&sb, "%s\n", lines[i]);
    }
    sv_free(&bad_secs);
    free_lines(lines, n);
    free(c);
    txn_queue_fs_write_nofollow(t, RP("/etc/samba/smb.conf"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    if (!in_sandbox() && svc_active_state("smbd") == 1) {
        static const char *rc[] = {"smbcontrol", "smbd", "reload-config", NULL};
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = rc;
        st.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &st, 1, 0);
    }
    return 0;
}

/* ================= 5. nfs_exports NFS 导出 =================
 * 设计 §3.3：解析 /etc/exports 与 exportfs 运行态，检查 *、insecure、
 * no_root_squash、rw 过宽。exportfs 不可用时只审配置文件（不误报）。
 * fix：含 * 的行整行注释禁用；其余行 no_root_squash→root_squash、
 * 去 insecure；非沙箱时追加 exportfs -ra（失败可容忍）。
 * difficulty: mid。fix_tier 建议：cp-core。 */
struct nfs_spec {
    char host[256];
    char opts[512];
};

/* 解析一行导出：path + 若干 host(opts)/host。返回 client 规格数（-1=空/注释行）。
 * 空白分隔，但括号内空白不分隔：exports 允许 "(rw, no_root_squash)" 这类
 * 写法；旧实现 strtok 按空白切分会把括号内空格当分隔符，造出幽灵 host、
 * 并截断 opts 使 no_root_squash 漏判（审查 P2）。 */
static int nfs_parse_line(const char *line, char *path, size_t psz, struct nfs_spec *specs, int maxspec)
{
    const char *p = skip_sp(line);
    if (*p == '\0' || *p == '#') return -1;
    /* 去行尾注释 */
    char *copy = xstrdup(line);
    char *hash = strstr(copy, " #");
    if (hash) *hash = '\0';
    int nspec = 0;
    int first = 1;
    char *cur = copy;
    while (*cur) {
        while (*cur == ' ' || *cur == '\t') cur++;
        if (!*cur) break;
        char *start = cur;
        int depth = 0;
        while (*cur && (depth > 0 || (*cur != ' ' && *cur != '\t'))) {
            if (*cur == '(') depth++;
            else if (*cur == ')') depth--;
            cur++;
        }
        char save = *cur;
        *cur = '\0';
        char *tok = start;
        if (first) {
            snprintf(path, psz, "%s", tok);
            first = 0;
        } else {
            if (nspec >= maxspec) { if (save == '\0') break; cur++; continue; }
            char *lp = strchr(tok, '(');
            if (lp) {
                size_t hl = (size_t)(lp - tok);
                if (hl >= sizeof(specs[nspec].host)) hl = sizeof(specs[nspec].host) - 1;
                memcpy(specs[nspec].host, tok, hl);
                specs[nspec].host[hl] = '\0';
                const char *rp = strchr(lp, ')');
                size_t ol = rp ? (size_t)(rp - lp - 1) : strlen(lp + 1);
                if (ol >= sizeof(specs[nspec].opts)) ol = sizeof(specs[nspec].opts) - 1;
                memcpy(specs[nspec].opts, lp + 1, ol);
                specs[nspec].opts[ol] = '\0';
            } else {
                snprintf(specs[nspec].host, sizeof(specs[nspec].host), "%s", tok);
                specs[nspec].opts[0] = '\0';
            }
            nspec++;
        }
        if (save == '\0') break;
        cur++;
    }
    free(copy);
    if (first) return -1;   /* 只有空白 */
    return nspec;
}

static int opts_has(const char *opts, const char *tok)
{
    char *c = xstrdup(opts);
    int found = 0;
    char *save = NULL;
    for (char *p = strtok_r(c, ",", &save); p; p = strtok_r(NULL, ",", &save)) {
        while (*p == ' ' || *p == '\t') p++;
        if (strcmp(p, tok) == 0) found = 1;
    }
    free(c);
    return found;
}

/* host 为 CIDR 时返回前缀长度，否则 -1。 */
static int cidr_prefix(const char *host)
{
    const char *slash = strchr(host, '/');
    if (!slash) return -1;
    return atoi(slash + 1);
}

static int scan_nfs_exports(struct findings *out)
{
    char *c = NULL;
    if (read_text("/etc/exports", &c) != 0) {
        findings_add(out, F_PASS, "INFO：未配置 /etc/exports，不适用");
        return 0;
    }
    int n = 0, nexports = 0, bad = 0;
    char **lines = split_lines(c, &n);
    struct strvec file_exports = {0};   /* "path|host" 集合，供 exportfs 比对 */
    for (int i = 0; i < n; i++) {
        char path[PATH_MAX];
        struct nfs_spec specs[16];
        int ns = nfs_parse_line(lines[i], path, sizeof(path), specs, 16);
        if (ns < 0) continue;
        nexports++;
        mode_t mode;
        if (rp_stat_mode(path, &mode) != 0)
            findings_add(out, F_WARN, "NFS 导出路径 %s 不存在", path);
        for (int j = 0; j < ns; j++) {
            char *key = str_fmt("%s|%s", path, specs[j].host);
            sv_push(&file_exports, key);
            if (strcmp(specs[j].host, "*") == 0) {
                findings_add(out, F_FAIL, "NFS 导出 %s 对 * 开放（%s）", path, specs[j].opts);
                bad++;
                continue;
            }
            if (opts_has(specs[j].opts, "no_root_squash")) {
                findings_add(out, F_FAIL, "NFS 导出 %s（%s）：no_root_squash（客户端 root 即服务端 root）", path, specs[j].host);
                bad++;
            }
            if (opts_has(specs[j].opts, "insecure")) {
                findings_add(out, F_FAIL, "NFS 导出 %s（%s）：insecure（允许非特权端口连接）", path, specs[j].host);
                bad++;
            }
            if (opts_has(specs[j].opts, "rw")) {
                int pfx = cidr_prefix(specs[j].host);
                if (pfx >= 0 && pfx < 24)
                    findings_add(out, F_WARN, "NFS 导出 %s（%s）：rw 且网段过宽（/%d）", path, specs[j].host, pfx);
            }
        }
    }
    free_lines(lines, n);
    free(c);
    if (nexports == 0) {
        findings_add(out, F_PASS, "INFO：/etc/exports 为空/仅注释，无 NFS 导出");
        sv_free(&file_exports);
        return 0;
    }
    /* exportfs 运行态比对（exportfs 不可用时静默跳过，不误报）。 */
    const char *ev[] = {"exportfs", "-v", NULL};
    EngResult r = eng_shell_argv(ev);
    if (r.rc == 0 && r.out) {
        int ln2 = 0;
        char **l2 = split_lines(r.out, &ln2);
        for (int i = 0; i < ln2; i++) {
            char path[PATH_MAX];
            struct nfs_spec specs[16];
            int ns = nfs_parse_line(l2[i], path, sizeof(path), specs, 16);
            if (ns < 0) continue;
            for (int j = 0; j < ns; j++) {
                char *key = str_fmt("%s|%s", path, specs[j].host);
                int known = 0;
                for (size_t k = 0; k < file_exports.n; k++)
                    if (strcmp(file_exports.v[k], key) == 0) known = 1;
                if (!known)
                    findings_add(out, F_WARN, "运行态导出 %s（%s）不在 /etc/exports 中（exportfs -v）", path, specs[j].host);
                free(key);
            }
        }
        free_lines(l2, ln2);
    }
    eng_result_free(&r);
    sv_free(&file_exports);
    if (!bad)
        findings_add(out, F_PASS, "NFS 导出 %d 条：无 *、no_root_squash、insecure，rw 范围合理", nexports);
    return 0;
}

static int fix_nfs_exports(struct txn *t)
{
    char *c = NULL;
    if (read_text("/etc/exports", &c) != 0) return 2;
    int n = 0, changed = 0;
    char **lines = split_lines(c, &n);
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n; i++) {
        char path[PATH_MAX];
        struct nfs_spec specs[16];
        int ns = nfs_parse_line(lines[i], path, sizeof(path), specs, 16);
        if (ns < 0) { sb_addf(&sb, "%s\n", lines[i]); continue; }
        int has_star = 0;
        for (int j = 0; j < ns; j++)
            if (strcmp(specs[j].host, "*") == 0) has_star = 1;
        if (has_star) {
            sb_addf(&sb, "# ccs-audit disabled wildcard export: %s\n", lines[i]);
            changed = 1;
            continue;
        }
        /* 逐规格修选项：no_root_squash→root_squash，去 insecure。 */
        struct sbuf lb;
        sb_init(&lb);
        sb_addf(&lb, "%s", path);
        for (int j = 0; j < ns; j++) {
            char *o = xstrdup(specs[j].opts);
            struct strvec toks = {0};
            char *save = NULL;
            for (char *p = strtok_r(o, ",", &save); p; p = strtok_r(NULL, ",", &save)) {
                while (*p == ' ' || *p == '\t') p++;
                if (strcmp(p, "insecure") == 0) { changed = 1; continue; }
                if (strcmp(p, "no_root_squash") == 0) { sv_push_dup(&toks, "root_squash"); changed = 1; continue; }
                sv_push_dup(&toks, p);
            }
            free(o);
            sb_addf(&lb, " %s", specs[j].host);
            if (toks.n > 0) {
                sb_add(&lb, "(");
                for (size_t k = 0; k < toks.n; k++) {
                    if (k) sb_add(&lb, ",");
                    sb_add(&lb, toks.v[k]);
                }
                sb_add(&lb, ")");
            }
            sv_free(&toks);
        }
        sb_addf(&sb, "%s\n", lb.buf ? lb.buf : path);
        sb_free(&lb);
    }
    free_lines(lines, n);
    free(c);
    if (!changed) {
        sb_free(&sb);
        return 2;
    }
    txn_queue_fs_write_nofollow(t, RP("/etc/exports"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    if (!in_sandbox()) {
        static const char *ra[] = {"exportfs", "-ra", NULL};
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = ra;
        st.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &st, 1, 0);
    }
    return 0;
}

/* ================= 6. linux_update_reboot 更新后待重启 =================
 * 设计 §3.3：检查 reboot-required、待启内核、unattended-upgrades 后
 * 待重启状态。只读提示；不自动重启。fix 恒返回 2。
 * difficulty: base。fix_tier 建议：audit-only（只读项，无修复）。 */
static int ver_cmp(const char *a, const char *b)
{
    /* 按数字段序列比较（6.8.0-40 > 6.8.0-31），序列相等时回落字典序。 */
    const char *pa = a, *pb = b;
    for (;;) {
        while (*pa && !isdigit((unsigned char)*pa)) pa++;
        while (*pb && !isdigit((unsigned char)*pb)) pb++;
        if (!*pa && !*pb) break;
        if (!*pa) return -1;
        if (!*pb) return 1;
        long na = strtol(pa, (char **)&pa, 10);
        long nb = strtol(pb, (char **)&pb, 10);
        if (na != nb) return na < nb ? -1 : 1;
    }
    return strcmp(a, b);
}

static void trim_nl(char *s)
{
    size_t l = strlen(s);
    while (l > 0 && (s[l - 1] == '\n' || s[l - 1] == '\r' || s[l - 1] == ' ' || s[l - 1] == '\t')) s[--l] = '\0';
}

static int scan_linux_update_reboot(struct findings *out)
{
    int need = 0;
    if (eng_is_regular_file(RP("/var/run/reboot-required"))) {
        need = 1;
        char *pkgs = NULL;
        if (read_text("/var/run/reboot-required.pkgs", &pkgs) == 0) {
            /* 只列前 5 个包名，避免超长 detail。 */
            int ln = 0, shown = 0;
            char **pl = split_lines(pkgs, &ln);
            struct sbuf sb;
            sb_init(&sb);
            for (int i = 0; i < ln && shown < 5; i++) {
                if (!*skip_sp(pl[i])) continue;
                if (shown) sb_add(&sb, ", ");
                sb_add(&sb, skip_sp(pl[i]));
                shown++;
            }
            findings_add(out, F_FAIL, "需要重启：/var/run/reboot-required 存在（触发包：%s）",
                         sb.buf && *sb.buf ? sb.buf : "未知");
            sb_free(&sb);
            free_lines(pl, ln);
            free(pkgs);
        } else {
            findings_add(out, F_FAIL, "需要重启：/var/run/reboot-required 存在（更新后待重启）");
        }
    }
    /* 待启内核：运行内核 vs /boot 下最新已安装内核。 */
    char *rel = NULL;
    int compared = 0, kernel_pending = 0;
    char newest[256] = "";
    if (read_text("/proc/sys/kernel/osrelease", &rel) == 0) {
        trim_nl(rel);
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP("/boot"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (strncmp(names[i], "vmlinuz-", 8) != 0) continue;
                const char *v = names[i] + 8;
                if (!isdigit((unsigned char)*v)) continue;
                compared = 1;
                if (!*newest || ver_cmp(v, newest) > 0) snprintf(newest, sizeof(newest), "%s", v);
            }
            eng_listdir_free(names, nn);
        }
        if (compared && *newest && *rel && ver_cmp(newest, rel) > 0) {
            kernel_pending = 1;
            findings_add(out, F_WARN, "已安装更新内核 %s（运行中 %s），重启后生效", newest, rel);
        }
        free(rel);
    }
    if (!need && !kernel_pending) {
        if (compared)
            findings_add(out, F_PASS, "无需重启（无 reboot-required 标记；运行内核 %s 即最新已安装）", *newest ? newest : "未知");
        else
            findings_add(out, F_PASS, "无需重启（无 reboot-required 标记；内核比对信息不可用）");
    }
    return 0;
}

static int fix_linux_update_reboot(struct txn *t)
{
    (void)t;
    return 2;   /* 只读项：绝不自动重启 */
}

/* ================= 7. linux_av_status Linux AV 状态 =================
 * 设计 §3.3：若场景/基线要求 ClamAV（expected_values.required=true，
 * 或 [linux.av] required=true），检查安装、服务、freshclam/签名年龄；
 * 不要求时 INFO。签名年龄上限缺省 7 天（expected_values.max_sig_age_days
 * 或 [linux.av] max_sig_age_days）。
 * fix：仅交互确认后安装/启用——缺包时排队 PKG_INSTALL clamav+clamav-daemon；
 * 守护进程未运行时排队 ENABLE/START；签名过期时排队 freshclam
 * （ONFAIL_CONTINUE）。安装类动作不感知沙箱根，沙箱内 fix 返回 2。
 * difficulty: base。fix_tier 建议：cp-core（Antivirus 为 CP 公开类别；
 * 安装动作本身经交互确认，避免引入重型依赖见 §3.3）。
 * 注意：与 v2 既有 malware_scanner_present（仅“装没装扫描器”存在性
 * 检查）互补，本项是“场景要求时”的安装+服务+签名年龄三维检查。 */
static int av_required(void)
{
    int eb = expected_bool("linux_av_status", "required");
    if (eb == 1) return 1;
    const char *av = profile_expected_value("linux_av_status", "av");
    if (av && strcasecmp(av, "clamav") == 0) return 1;
    if (eb == 0) return 0;
    return cfg_get_bool("linux.av", "required", 0);
}

static int scan_linux_av_status(struct findings *out)
{
    if (!av_required()) {
        findings_add(out, F_PASS, "INFO：场景未要求 Linux AV（[linux.av] required 未设置），不检查");
        return 0;
    }
    int installed = pkg_installed("clamav") || eng_is_executable_file(RP("/usr/bin/clamscan")) ||
                    eng_is_executable_file(RP("/usr/bin/freshclam"));
    if (!installed) {
        findings_add(out, F_FAIL, "场景要求 ClamAV，但未安装（无 clamav 包、clamscan 与 freshclam）");
        return 0;
    }
    int bad = 0;
    /* 守护进程存在性只凭 unit 文件判定（同 required_services 的原因：
     * 旧版 systemctl 对不存在的 unit 也报“未启用”，不可反推存在）。 */
    if (unit_file_exists("clamav-daemon")) {
        int ac = svc_active_state("clamav-daemon");
        if (ac == 1)
            findings_add(out, F_PASS, "clamav-daemon 正在运行");
        else if (ac == 0) {
            findings_add(out, F_FAIL, "clamav-daemon 已安装但未运行");
            bad++;
        } else
            findings_add(out, F_WARN, "clamav-daemon 运行状态无法查询（无 systemd 运行时/查询失败）");
    } else {
        findings_add(out, F_PASS, "未安装 clamav-daemon（仅 clamscan 按需扫描可用）");
    }
    static const char *const sigs[] = {
        "/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld",
        "/var/lib/clamav/main.cvd", "/var/lib/clamav/main.cld",
        "/var/lib/clamav/bytecode.cvd", NULL };
    time_t newest_mtime = 0;
    for (int i = 0; sigs[i]; i++) {
        struct stat st;
        if (stat(RP(sigs[i]), &st) == 0 && st.st_mtime > newest_mtime)
            newest_mtime = st.st_mtime;
    }
    if (newest_mtime == 0) {
        findings_add(out, F_FAIL, "未找到 ClamAV 病毒库（/var/lib/clamav 下无 .cvd/.cld），请运行 freshclam");
        bad++;
    } else {
        long max_age = expected_long("linux_av_status", "max_sig_age_days",
                                     cfg_get_int("linux.av", "max_sig_age_days", 7));
        if (max_age <= 0) max_age = 7;
        long age = (long)((time(NULL) - newest_mtime) / 86400);
        if (age < 0) age = 0;
        if (age > max_age) {
            findings_add(out, F_FAIL, "ClamAV 病毒库已 %ld 天未更新（上限 %ld 天），请运行 freshclam", age, max_age);
            bad++;
        } else {
            findings_add(out, F_PASS, "ClamAV 病毒库最新（%ld 天前更新，上限 %ld 天）", age, max_age);
        }
    }
    if (!bad)
        findings_add(out, F_PASS, "ClamAV 已安装且签名在有效期内");
    return 0;
}

static int fix_linux_av_status(struct txn *t)
{
    if (in_sandbox()) return 2;   /* 安装类动作不感知沙箱根，沙箱内不排队 */
    if (!av_required()) return 2;
    int queued = 0;
    int installed = pkg_installed("clamav") || eng_is_executable_file(RP("/usr/bin/clamscan")) ||
                    eng_is_executable_file(RP("/usr/bin/freshclam"));
    if (!installed) {
        static const char *pkgs[] = {"clamav", "clamav-daemon"};
        txn_queue_pkg_install(t, pkgs, 2, NULL);
        return 0;
    }
    if (unit_file_exists("clamav-daemon")) {
        int ac = svc_active_state("clamav-daemon");
        if (ac == 0) {
            if (svc_enabled_state("clamav-daemon") == 0)
                txn_queue_svc(t, ENGSVC_ENABLE, "clamav-daemon.service");
            txn_queue_svc(t, ENGSVC_START, "clamav-daemon.service");
            queued = 1;
        }
    }
    /* 签名过期/缺失：尝试 freshclam（需联网，失败可容忍）。 */
    static const char *const sigs[] = {
        "/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld",
        "/var/lib/clamav/main.cvd", "/var/lib/clamav/main.cld",
        "/var/lib/clamav/bytecode.cvd", NULL };
    time_t newest_mtime = 0;
    for (int i = 0; sigs[i]; i++) {
        struct stat st;
        if (stat(RP(sigs[i]), &st) == 0 && st.st_mtime > newest_mtime)
            newest_mtime = st.st_mtime;
    }
    long max_age = expected_long("linux_av_status", "max_sig_age_days",
                                 cfg_get_int("linux.av", "max_sig_age_days", 7));
    if (max_age <= 0) max_age = 7;
    long age = newest_mtime == 0 ? (long)max_age + 1
                                 : (long)((time(NULL) - newest_mtime) / 86400);
    if (age > max_age) {
        static const char *fc[] = {"freshclam", NULL};
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = fc;
        st.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &st, 1, 0);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ---------- 注册表 ---------- */
const struct check_item linux_m2_checks[] = {
    {"required_services",   "必需服务正向验证",   "services", RISK_MED, scan_required_services,   fix_required_services},
    {"required_software",   "必需软件正向验证",   "services", RISK_MED, scan_required_software,   fix_required_software},
    {"user_password_age",   "用户密码时效",       "accounts", RISK_MED, scan_user_password_age,   fix_user_password_age},
    {"samba_shares",        "Samba 共享",         "network",  RISK_MED, scan_samba_shares,        fix_samba_shares},
    {"nfs_exports",         "NFS 导出",           "network",  RISK_MED, scan_nfs_exports,         fix_nfs_exports},
    {"linux_update_reboot", "更新后待重启",       "updates",  RISK_LOW, scan_linux_update_reboot, fix_linux_update_reboot},
    {"linux_av_status",     "Linux 杀毒软件状态", "security", RISK_MED, scan_linux_av_status,     fix_linux_av_status},
};
const int linux_m2_checks_count = (int)(sizeof(linux_m2_checks) / sizeof(linux_m2_checks[0]));
