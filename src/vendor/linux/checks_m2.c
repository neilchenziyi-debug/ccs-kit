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
#if defined(__has_include) && __has_include(<fnmatch.h>)
#include <fnmatch.h>
#else
#include "../../compat.h" /* 平台缺 fnmatch.h（如 MinGW）：用 compat 实现 */
#define fnmatch ccs_fnmatch
#endif
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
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

/* 逐行切分；行尾 \r 一律剥离（2026-12-12m V3：CRLF 文件的空行须被
 * 识别为段分隔，值尾不得残留 \r；与 Windows 侧 split_lines 同口径）。
 * 注意：以 split_lines 重组整文件写回的 fix 会把 CRLF 归一为 LF，
 * undo 靠事务快照逐字节还原原文件，不受影响。 */
static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && p[len - 1] == '\r') len--;
        sv_push(&sv, xstrndup(p, len));
        if (!nl) break;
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
    while (*s == ' ' || *s == '\t' || *s == '\r') s++; /* V3：\r 视为空白 */
    return s;
}

static int line_is_data(const char *line)
{
    const char *p = skip_sp(line);
    return *p != '\0' && *p != '#';
}

/* deep52 B-P2-11: strict numeric parse (ERANGE/junk
 * -> def, never a truncated 0) */
static long m2_strtol_strict(const char *s, long def)
{
    if (!s || !*s) return def;
    char *e = NULL;
    errno = 0;
    long v = strtol(s, &e, 10);
    if (errno == ERANGE || e == s || *e != '\0') return def;
    return v;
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

/* 期望布尔：ccs_parse_bool 取值集；未设置/不可解析 → -1。 */
static int expected_bool(const char *id, const char *key)
{
    const char *v = profile_expected_value(id, key);
    int b;
    if (!v || !*v) return -1;
    return ccs_parse_bool(v, &b) ? b : -1;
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
    return ccs_pkg_installed(name); /* deep16 速度：统一 dpkg 缓存 */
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

/* unit 文件或 sysv 脚本是否存在（沙箱下只看 RP 假根）。
 * deep18 B P2：lstat 认符号链接——alias 单元是 -> 真 unit 的
 * 链接（sshd.service -> ssh.service），算已安装。
 * deep19 A P1-9：指向 /dev/null 的 mask 链接本身不算已安装
 * ——purge+mask 后包已删、只剩 mask 链接时，旧判定以为已
 * 安装不装包，unmask 后单元不存在 enable/start 必失败。
 * mask 链接只证明"被屏蔽"，不证明包还在；真 unit 文件在
 * /lib|/usr/lib 下另行命中才算已安装。目录不算 unit 文件。 */
static int unit_path_is_mask_link(const char *abs)
{
    struct stat st;
    if (lstat(RP(abs), &st) != 0 || !S_ISLNK(st.st_mode)) return 0;
    char lb[PATH_MAX];
    ssize_t rd = readlink(RP(abs), lb, sizeof(lb) - 1);
    if (rd < 0) return 0;
    lb[rd] = '\0';
    return strcmp(lb, "/dev/null") == 0;
}
static int unit_path_exists(const char *abs)
{
    struct stat st;
    if (lstat(RP(abs), &st) != 0) return 0;
    if (S_ISDIR(st.st_mode)) return 0;
    if (unit_path_is_mask_link(abs)) return 0; /* P1-9 */
    return 1;
}
/* 单元是否只剩 mask 链接（包已删/未装但被 mask）：required
 * 复活路径须先装包再 unmask。 */
static int unit_mask_link_only(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    static const char *const dirs[] = {
        "/etc/systemd/system", "/run/systemd/system", NULL };
    for (int i = 0; dirs[i]; i++) {
        char *p = str_fmt("%s/%s", dirs[i], unit);
        int m = unit_path_is_mask_link(p);
        free(p);
        if (m) return 1;
    }
    return 0;
}
static int unit_file_exists(const char *svc)
{
    /* deep22 P2-11：含 '/' 的服务名是路径穿越形态
     * （../../etc/passwd 曾判已安装）、超长名截断成另一 unit，
     * 一律按不存在判（schema 侧另有超长警告）。 */
    if (!svc || !*svc || strlen(svc) > 100 || strchr(svc, '/'))
        return 0;
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    static const char *const dirs[] = {
        "/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system",
        "/run/systemd/system", NULL };
    for (int i = 0; dirs[i]; i++) {
        char *p = str_fmt("%s/%s", dirs[i], unit);
        int ok = unit_path_exists(p);
        free(p);
        if (ok) return 1;
    }
    /* dl: template instance openvpn@server -> openvpn@.service */
    {
        char *at = strchr(unit, '@');
        if (at) {
            char tmpl[128];
            snprintf(tmpl, sizeof(tmpl), "%.*s@.service",
                     (int)(at - unit), unit);
            for (int i = 0; dirs[i]; i++) {
                char *p = str_fmt("%s/%s", dirs[i], tmpl);
                int ok = unit_path_exists(p);
                free(p);
                if (ok) return 1;
            }
            /* wants link for the instance */
            static const char *const wants[] = {
                "/etc/systemd/system/multi-user.target.wants",
                "/run/systemd/system/multi-user.target.wants", NULL };
            for (int i = 0; wants[i]; i++) {
                char *p = str_fmt("%s/%s", wants[i], unit);
                struct stat st;
                int ok = lstat(RP(p), &st) == 0;
                free(p);
                if (ok) return 1;
            }
        }
    }
    char *init = str_fmt("/etc/init.d/%s", svc);
    int ok = eng_is_executable_file(RP(init));
    free(init);
    return ok;
}

/* enabled：1=已启用，0=未启用，-1=无法查询。
 * eng_service 查询失败（无 systemd 运行时等）时回退到 wants 符号链接证据：
 * /etc/systemd/system/ 下某 target.wants 目录含该 unit 即视为已启用。 */
/* enabled：1=已启用 0=未启用 2=static/indirect（不能 enable，active 即达标）
 * 3=masked（须先 unmask 才能 enable/start，deep11 E-P1-6）
 * -1=无法查询。A-P2-2。 */
/* deep18 B 速度：服务状态批量缓存。旧 svc_enabled_state 每 unit
 * 最多 3 次子进程（IS_MASKED + is-enabled + IS_ENABLED），
 * services_deny/required/strict 同一 unit 反复查。扫描 epoch 内
 * 用单次 `systemctl show` 批量预填（prefetch 多 unit 或单查
 * 自动入缓存），epoch 变化（fix 后复扫新 epoch）自动失效，
 * epoch 外/沙箱不缓存、行为与旧版一致。 */
struct svc_state_ent { char *unit; int en; int ac; };
static struct svc_state_ent *g_svc_cache = NULL;
static int g_svc_cache_n = 0, g_svc_cache_cap = 0;
static long g_svc_cache_gen = -1;
static void svc_cache_reset_if_stale(void)
{
    long gen = ccs_walk_epoch_gen();
    if (g_svc_cache_gen == gen) return;
    for (int i = 0; i < g_svc_cache_n; i++) free(g_svc_cache[i].unit);
    g_svc_cache_n = 0;
    g_svc_cache_gen = gen;
}
static struct svc_state_ent *svc_cache_find(const char *unit)
{
    svc_cache_reset_if_stale();
    for (int i = 0; i < g_svc_cache_n; i++)
        if (strcmp(g_svc_cache[i].unit, unit) == 0) return &g_svc_cache[i];
    return NULL;
}
static void svc_cache_put(const char *unit, int en, int ac)
{
    struct svc_state_ent *e = svc_cache_find(unit);
    if (!e) {
        if (g_svc_cache_n == g_svc_cache_cap) {
            g_svc_cache_cap = g_svc_cache_cap ? g_svc_cache_cap * 2 : 32;
            g_svc_cache = xrealloc(g_svc_cache,
                (size_t)g_svc_cache_cap * sizeof(*g_svc_cache));
        }
        e = &g_svc_cache[g_svc_cache_n++];
        e->unit = xstrdup(unit);
        e->en = -1; e->ac = -1;
    }
    if (en != -1) e->en = en;
    if (ac != -1) e->ac = ac;
}
void ccs_svc_state_prefetch(char **units, int nunits)
{
    if (in_sandbox() || !ccs_walk_cache_active() || !units || nunits <= 0)
        return;
    svc_cache_reset_if_stale();
    /* 只查未缓存的，分批 64 个一次 systemctl show */
    for (int base = 0; base < nunits; base += 64) {
        const char **av = xmalloc((size_t)(64 + 6) * sizeof(char *));
        char (*names)[128] = xmalloc(64 * sizeof(*names));
        int nav = 0, cnt = 0;
        av[nav++] = "systemctl"; av[nav++] = "show";
        av[nav++] = "-p"; av[nav++] = "Id,UnitFileState,ActiveState";
        av[nav++] = "--";
        for (int i = base; i < nunits && cnt < 64; i++) {
            if (!units[i] || !*units[i]) continue;
            svc_unit_name(units[i], names[cnt], sizeof(names[cnt]));
            if (svc_cache_find(names[cnt])) continue;
            av[nav++] = names[cnt];
            cnt++;
        }
        av[nav] = NULL;
        if (cnt > 0) {
            EngResult rr = eng_shell_argv(av);
            if (rr.out && !rr.truncated) {
                /* 块格式：Id=x.service / UnitFileState=enabled /
                 * ActiveState=active，块间空行。未知 unit 亦出块
                 * （UnitFileState 空/bad），映射 -1 不入缓存判定。 */
                char cur[128] = "";
                int en = -1, ac = -1;
                int n = 0;
                char **lines = split_lines(rr.out, &n);
                for (int i = 0; i <= n; i++) {
                    const char *ln = i < n ? lines[i] : "";
                    if (strncmp(ln, "Id=", 3) == 0 || i == n) {
                        if (cur[0] && (en != -1 || ac != -1))
                            svc_cache_put(cur, en, ac);
                        snprintf(cur, sizeof(cur), "%s",
                                 i < n ? ln + 3 : "");
                        en = -1; ac = -1;
                    } else if (strncmp(ln, "UnitFileState=", 14) == 0) {
                        /* deep41 B-P1-1: exact shared mapping;
                         * prefix match read enabled-runtime
                         * as persistent en=1, masked-runtime
                         * as masked en=3 */
                        en = eng_systemd_unitfile_state(ln + 14);
                    } else if (strncmp(ln, "ActiveState=", 12) == 0) {
                        ac = eng_systemd_active_state(ln + 12);
                    }
                }
                free_lines(lines, n);
            }
            eng_result_free(&rr);
        }
        free(names);
        free((void *)av);
    }
}
int ccs_svc_enabled_state_cached(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    struct svc_state_ent *e = svc_cache_find(unit);
    return e ? e->en : -1;
}
int ccs_svc_active_state_cached(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    struct svc_state_ent *e = svc_cache_find(unit);
    return e ? e->ac : -1;
}
static int svc_enabled_state(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    if (!in_sandbox() && ccs_walk_cache_active()) {
        int c = ccs_svc_enabled_state_cached(svc);
        if (c != -1) return c;
        char *one[1] = { (char *)svc };
        ccs_svc_state_prefetch(one, 1);
        c = ccs_svc_enabled_state_cached(svc);
        if (c != -1) return c;
    }
    if (eng_service(ENGSVC_IS_MASKED, unit, NULL) == 0) return 3;
    if (!in_sandbox()) {
        const char *av[] = {"systemctl", "is-enabled", "--", unit, NULL};
        EngResult rr = eng_shell_argv(av);
        if (rr.out && !rr.truncated) {
            int wst = eng_systemd_unitfile_state(rr.out);
            eng_result_free(&rr);
            if (wst == 2) return 2;
            if (wst == 4) return 4; /* masked-runtime */
            if (wst == 5) return 5; /* enabled-runtime */
        } else eng_result_free(&rr);
    }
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

/* deep49 B-P1-2: shared unmask loop - persistent
 * mask (3) and runtime mask (4) can stack; unmask
 * one layer, invalidate cache, re-query, repeat.
 * Returns the final enabled state. */
/* deep51 B-P1-6: queued ensure-enabled - masked (3),
 * masked-runtime (4) and unknown (-1) queue BOTH
 * persistent and runtime unmask before enable, so a
 * stacked runtime mask cannot silently defeat the
 * enable; enabled-runtime (5) queues persistent
 * enable. now=1 also starts (enable --now). */
static void queue_systemctl_step(struct txn *t,
                                 const char *verb,
                                 const char *opt,
                                 const char *unit)
{
    const char *av[6]; int n = 0;
    av[n++] = "systemctl";
    av[n++] = verb;
    if (opt) av[n++] = opt;
    av[n++] = "--";
    av[n++] = unit;
    av[n] = NULL;
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av;
    st.onfail = ONFAIL_CONTINUE;
    txn_queue_run_steps(t, &st, 1, 0);
}
void ccs_queue_svc_ensure_enabled(struct txn *t,
                                  const char *unit, int now)
{
    int en = ccs_svc_enabled_state(unit);
    if (en == 3 || en == 4 || en < 0) {
        queue_systemctl_step(t, "unmask", NULL, unit);
        queue_systemctl_step(t, "unmask", "--runtime", unit);
    }
    if (en != 1 || now)
        queue_systemctl_step(t, "enable",
                             now ? "--now" : NULL, unit);
}
int ccs_svc_unmask_all(const char *svc)
{
    int en = svc_enabled_state(svc);
    for (int i = 0; i < 3 && (en == 3 || en == 4); i++) {
        if (en == 4) {
            const char *uav[] = {"systemctl", "unmask",
                                 "--runtime", "--", svc,
                                 NULL};
            EngResult ur = eng_shell_argv(uav);
            eng_result_free(&ur);
        } else {
            eng_service(ENGSVC_UNMASK, svc, NULL);
        }
        ccs_svc_state_cache_invalidate(svc);
        en = svc_enabled_state(svc);
    }
    return en;
}

/* active：1=运行中，0=未运行，-1=无法查询（无 systemd 运行时等，不做文件回退，
 * 运行态不能由静态文件证明）。 */
static int svc_active_state(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    if (!in_sandbox() && ccs_walk_cache_active()) {
        int c = ccs_svc_active_state_cached(svc);
        if (c != -1) return c;
        char *one[1] = { (char *)svc };
        ccs_svc_state_prefetch(one, 1);
        c = ccs_svc_active_state_cached(svc);
        if (c != -1) return c;
    }
    int r = eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
    if (r == 0) return 1;
    if (r == 1) return 0;
    return -1;
}

/* A-P2-3：socket 激活模型（Debian 12 ssh.socket 默认）。
 * <base>.socket unit 存在且 enabled+active 时服务可由连接拉起，
 * service 本身 disabled/inactive 是正常形态。 */
static void svc_socket_name(const char *svc, char *out, size_t n)
{
    const char *dot = strrchr(svc, '.');
    if (dot && strcmp(dot, ".service") == 0)
        snprintf(out, n, "%.*s.socket", (int)(dot - svc), svc);
    else if (!dot)
        snprintf(out, n, "%s.socket", svc);
    else
        snprintf(out, n, "%s", svc);
}
static int unit_named_file_exists(const char *unit)
{
    static const char *const dirs[] = {
        "/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system",
        "/run/systemd/system", NULL };
    for (int i = 0; dirs[i]; i++) {
        char *p = str_fmt("%s/%s", dirs[i], unit);
        int ok = unit_path_exists(p); /* masked/alias 符号链接同认 */
        free(p);
        if (ok) return 1;
    }
    return 0;
}
int ccs_unit_named_file_exists(const char *unit)
{
    if (!unit || !*unit || strlen(unit) > 120 || strchr(unit, '/'))
        return 0;
    return unit_named_file_exists(unit);
}
int ccs_unit_file_exists(const char *svc) { return unit_file_exists(svc); }
int ccs_svc_enabled_state(const char *svc) { return svc_enabled_state(svc); }
/* deep39 B-P1-8：UNMASK/ENABLE/START 后失效缓存，复查
 * enabled state 不得读 epoch 内旧值 */
void ccs_svc_state_cache_invalidate(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    struct svc_state_ent *e = svc_cache_find(unit);
    if (e) { e->en = -1; e->ac = -1; }
    char sock[128];
    svc_socket_name(svc, sock, sizeof(sock));
    e = svc_cache_find(sock);
    if (e) { e->en = -1; e->ac = -1; }
}
int ccs_svc_active_state(const char *svc) { return svc_active_state(svc); }
static int svc_socket_ok(const char *svc, int *exists_out)
{
    char sock[128];
    svc_socket_name(svc, sock, sizeof(sock));
    int exists = unit_named_file_exists(sock);
    if (exists_out) *exists_out = exists;
    if (!exists) return 0;
    int en = svc_enabled_state(sock);
    int ac = svc_active_state(sock);
    return (en == 1 || en == 2) && ac == 1;
}
/* RP 化路径的 malloc 版（调用方释放）。 */
static char *rp_alloc_m2(const char *abs)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(abs);
    return str_fmt("%s%s", root, abs);
}

/* deep41 B-P2: required 清单统一入口口径（与下方
 * required_list_fallback 实现一致，旧 deep11 并集注释
 * 已废）：scenario 一旦声明即为当轮完整基线，覆盖
 * baked/profile EV 预声明，绝不取并集；空声明不回落；
 * 仅完全无 scenario 时 EV 回落。全部消费方共用本入口。
 * 返回数组用 cfg_free_list 释放。 */
/* deep17 P1-6：别名归一唯一实现（原 checks.c svc_canonical 与本
 * 文件 svc_name_eq_m2 两套口径，m2 侧不认别名致 required/firewall
 * 防误伤失效）。归一：剥 .service 后缀 + 别名表 + 小写化规范名
 * （systemd unit 名大小写敏感，规范名均为小写；ModemManager 等
 * 驼峰 unit 不在别名表内，原样保留大小写）。 */
void ccs_svc_canonical(const char *name, char *buf, size_t bufsz)
{
    static const struct { const char *alias, *canon; } A[] = {
        {"ftp", "vsftpd"}, {"ftp-server", "vsftpd"},
        {"apache", "apache2"}, {"httpd", "apache2"},
        {"dns", "bind9"}, {"named", "bind9"}, {"bind", "bind9"},
        {"dhcp", "isc-dhcp-server"}, {"dhcpd", "isc-dhcp-server"},
        {"mail", "postfix"}, {"smtp", "postfix"}, {"mail-server", "postfix"},
        {"sshd", "ssh"}, {"openssh", "ssh"}, {"openssh-server", "ssh"},
        {"ssh-server", "ssh"},
        {"gdm", "gdm3"}, {"nfs", "nfs-server"}, {"ldap", "slapd"},
        {"snmp", "snmpd"}, {"tftp", "tftpd-hpa"}, {"samba", "smbd"},
        {"web-server", "apache2"},
        /* deep18 B P2 别名家族身份归一：nfs-kernel-server 是
         * nfs-server 的包名/unit 别名，telnetd 是 telnet 守护名 */
        {"nfs-kernel-server", "nfs-server"}, {"telnetd", "telnet"},
        {"inetutils-telnetd", "telnet"}, {NULL, NULL}
    };
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", name ? name : "");
    /* 伴随单元后缀剥离：telnet.socket/timer/path 与 telnet 同一
     * 服务身份（deny 清单同时列 telnet.socket 与 telnet，required
     * 声明任一都须豁免两者）；模板实例 postfix@-.service 归
     * postfix 本体。 */
    static const char *const suffixes[] = {
        ".service", ".socket", ".timer", ".path", NULL };
    for (int i = 0; suffixes[i]; i++) {
        size_t tl = strlen(tmp), sl = strlen(suffixes[i]);
        if (tl > sl && strcmp(tmp + tl - sl, suffixes[i]) == 0) {
            tmp[tl - sl] = '\0';
            break;
        }
    }
    /* deep31 A-P2-5：模板实例保留实例后缀（openvpn@server
     * 与 openvpn@client 是不同实例，截成本体致 dedup/身份
     * 误合）；postfix@- 仍归本体（伴随单元）。 */
    if (strcmp(tmp, "postfix@-") == 0) tmp[7] = '\0';
    for (int i = 0; A[i].alias; i++)
        if (strcasecmp(tmp, A[i].alias) == 0) {
            snprintf(buf, bufsz, "%s", A[i].canon);
            return;
        }
    /* deep31 A-P2-5：已知小写服务名大小写变体归一
     * （Apache2/LightDM 写错大小写仍认本体）；ModemManager
     * 等驼峰 unit 不在表内原样保留。 */
    static const char *const KNOWN_LOWER[] = {
        "apache2", "lightdm", "ssh", "postfix", "vsftpd", "nginx",
        "mysql", "mariadb", "postgresql", "smbd", "nmbd", "dovecot",
        "bind9", "cups", "bluetooth", "avahi-daemon", "cron",
        "rsyslog", "ufw", "fail2ban", "squid", "openvpn", "rsync",
        "slapd", "snmpd", "xrdp", "telnet", "gdm3", "sddm",
        "isc-dhcp-server", "nfs-server", "rpcbind", "exim4",
        "proftpd", "chrony", "memcached", "redis-server", NULL
    };
    for (int i = 0; KNOWN_LOWER[i]; i++)
        if (strcasecmp(tmp, KNOWN_LOWER[i]) == 0) {
            snprintf(buf, bufsz, "%s", KNOWN_LOWER[i]);
            return;
        }
    snprintf(buf, bufsz, "%s", tmp);
}
int ccs_svc_name_eq(const char *a, const char *b)
{
    char ca[256], cb[256];
    ccs_svc_canonical(a, ca, sizeof(ca));
    ccs_svc_canonical(b, cb, sizeof(cb));
    return strcasecmp(ca, cb) == 0;
}
/* deep18 B P2：服务家族（同一守护进程的伴随/别名 unit）。
 * required 声明 smbd 须豁免 deny 里的 nmbd（同一 samba 包、
 * 停 nmbd 断 NetBIOS 浏览），声明 nfs-server 豁免 rpcbind，
 * 声明 bind9 豁免 named（已 canonical 同名），Postfix 伴随
 * 单元 postfix@- 已 canonical 归本体。无家族返回空串。 */
void ccs_svc_family(const char *name, char *buf, size_t bufsz)
{
    char canon[256];
    ccs_svc_canonical(name, canon, sizeof(canon));
    static const struct { const char *member, *family; } F[] = {
        {"smbd", "samba"}, {"nmbd", "samba"}, {"samba-ad-dc", "samba"},
        {"winbind", "samba"},
        {"nfs-server", "nfs"}, {"rpcbind", "nfs"},
        {"nfs-blkmap", "nfs"}, {"nfs-idmapd", "nfs"},
        {"nfs-mountd", "nfs"}, {"nfs-common", "nfs"},
        {"bind9", "bind"},
        {"postfix", "postfix"},
        {"ssh", "ssh"},
        {"telnet", "telnet"},
        {"apache2", "apache"},
        {"isc-dhcp-server", "dhcp"},
        {"dovecot", "dovecot"},
        {NULL, NULL}
    };
    for (int i = 0; F[i].member; i++)
        if (strcasecmp(canon, F[i].member) == 0) {
            snprintf(buf, bufsz, "%s", F[i].family);
            return;
        }
    if (bufsz) buf[0] = '\0';
}
int ccs_svc_family_eq(const char *a, const char *b)
{
    if (ccs_svc_name_eq(a, b)) return 1;
    char fa[64], fb[64];
    ccs_svc_family(a, fa, sizeof(fa));
    ccs_svc_family(b, fb, sizeof(fb));
    return fa[0] && strcasecmp(fa, fb) == 0;
}
/* 服务 -> apt 包名映射（装包/保护集共用唯一表）。 */
const char *ccs_svc_pkg_for(const char *svc)
{
    char canon[256];
    ccs_svc_canonical(svc, canon, sizeof(canon));
    /* dl: instance name maps by template prefix */
    {
        char *at = strchr(canon, '@');
        if (at) *at = '\0';
    }
    static const struct { const char *svc, *pkg; } M[] = {
        {"ssh", "openssh-server"}, {"smbd", "samba"}, {"nmbd", "samba"},
        {"samba-ad-dc", "samba"}, {"winbind", "winbind"},
        {"nfs-server", "nfs-kernel-server"}, {"rpcbind", "rpcbind"},
        {"bind9", "bind9"}, {"apache2", "apache2"},
        {"postfix", "postfix"}, {"vsftpd", "vsftpd"},
        {"slapd", "slapd"}, {"isc-dhcp-server", "isc-dhcp-server"},
        {"snmpd", "snmpd"}, {"tftpd-hpa", "tftpd-hpa"},
        {"dovecot", "dovecot-core"}, {"gdm3", "gdm3"},
        {"lightdm", "lightdm"}, {"nginx", "nginx"},
        {"mariadb", "mariadb-server"}, {"mysql", "mariadb-server"},
        {"postgresql", "postgresql"}, {"telnet", "telnetd"},
        {"squid", "squid"}, {"avahi-daemon", "avahi-daemon"},
        {"cups", "cups"}, {"bluetooth", "bluez"},
        {"ModemManager", "modemmanager"}, {"openvpn", "openvpn"},
        {"rsync", "rsync"}, {"cron", "cron"}, {"rsyslog", "rsyslog"},
        {NULL, NULL}
    };
    for (int i = 0; M[i].svc; i++)
        if (strcasecmp(canon, M[i].svc) == 0) return M[i].pkg;
    if (strchr(svc, '@')) {
        static char pkgbuf[256];
        snprintf(pkgbuf, sizeof(pkgbuf), "%s", canon);
        return pkgbuf;
    }
    return svc;
}
/* ================= deep19 A apt 执行期守卫与守卫装包 =================
 * P0-1：full-upgrade 守卫是排在 update 之后的回调动作，执行
 * 时用 update 之后的新 lists 重新模拟（旧守卫在排队时用旧
 * lists 模拟、update 后实际删除集漂移无人拦）。
 * P1-12：purge 守卫同理执行期重模拟（同轮前序项装/删包后
 * 连带集漂移）。
 * P1-1：install 守卫逐包模拟，连带删受保护包的包单独剔除。
 * P1-6：任一 apt 变更步前先 dpkg 中断恢复（进程内一次）。
 * P2-6：模拟带 DPkg::Lock::Timeout=120 + 300 秒预算（旧
 * 60 秒无锁等待，apt-daily 占锁即模拟失败误判）。 */
struct apt_guard_ctx {
    char *verb;        /* full-upgrade / purge / remove / install */
    char **pkgs; int npkgs;
    int skip_rest;     /* full-upgrade=1，其余跳过单步 */
};
static void apt_guard_ctx_free(void *v)
{
    struct apt_guard_ctx *c = v;
    if (!c) return;
    free(c->verb);
    for (int i = 0; i < c->npkgs; i++) free(c->pkgs[i]);
    free(c->pkgs);
    free(c);
}
/* apt 模拟：返回 0 且 *out_out 为输出；失败/截断返回 -1。
 * extra_opts 可为 NULL（离线源 sourcelist 选项串数组）。 */
static int apt_simulate_argv(const char *verb, const char *const *pkgs,
                             int npkgs, const char *const *extra_opts,
                             char **out_out)
{
    *out_out = NULL;
    const char **av = xmalloc((size_t)(npkgs + 16) * sizeof(char *));
    size_t ai = 0;
    av[ai++] = "apt-get"; av[ai++] = "-s"; av[ai++] = verb;
    av[ai++] = "-y";
    av[ai++] = "-o"; av[ai++] = "DPkg::Lock::Timeout=120";
    if (extra_opts)
        for (int i = 0; extra_opts[i]; i++) av[ai++] = extra_opts[i];
    if (npkgs > 0) {
        av[ai++] = "--";
        for (int i = 0; i < npkgs; i++) av[ai++] = pkgs[i];
    }
    av[ai] = NULL;
    /* deep37 B-P1-5：模拟超时 min(300, deadline 剩余)，
     * 剩余不足 30 秒不启动模拟直接失败（fail-closed，
     * 调用方 partial/MANUAL），不让模拟吃穿整轮预算 */
    int sim_to = 300;
    if (txn_round_deadline_is_set()) {
        long rem = txn_round_deadline_remaining();
        if (rem < 30) { free((void *)av); return -1; }
        if (rem < sim_to) sim_to = (int)rem;
    }
    EngResult r = eng_shell_argv_long(av, NULL, sim_to);
    free((void *)av);
    int ok = r.rc == 0 && !r.truncated && r.out;
    if (ok) { *out_out = r.out; r.out = NULL; }
    eng_result_free(&r);
    return ok ? 0 : -1;
}
static int apt_guard_cb(void *v, char *reason, size_t reason_sz)
{
    struct apt_guard_ctx *c = v;
    if (in_sandbox()) return 0; /* 沙箱不碰宿主 apt（同排队期口径） */
    /* deep35 B-P1-1：回调入口查 deadline（模拟/hold 本身
     * 耗时，剩余不足 300 秒不启动变更链，partial/MANUAL） */
    if (txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 300) {
        snprintf(reason, reason_sz,
                 "整轮 deadline 剩余 %ld 秒不足 300 秒，已拦截 %s",
                 txn_round_deadline_remaining(), c->verb);
        ccs_fix_skip_reason_set(
            "apt 守卫：deadline 剩余不足 300 秒，已拦截该 apt 步"
            "（计 partial/MANUAL，保活照常）");
        return c->skip_rest ? 2 : 1;
    }
    (void)txn_dpkg_recover_if_needed(NULL);
    /* P1-7：危险 apt.conf.d 开关未清除时不许 full-upgrade/
     * install 在校验关闭状态下装包（apt_sources fix 排在
     * updates 前正常已注释；仍在 = 注释失败/新写入，拦截）。 */
    /* deep47 B-P1-6: purge/remove also execute DPkg
     * hooks and read redirected config - same gate */
    {
        extern int ccs_apt_conf_danger_present(void);
        if (ccs_apt_conf_danger_present()) {
            snprintf(reason, reason_sz,
                     "apt.conf.d 仍含关闭包校验的危险开关"
                     "（AllowUnauthenticated 等），已拦截 %s，"
                     "先跑 apt_sources 修复后重跑", c->verb);
            ccs_fix_skip_reason_set(
                "apt 守卫：apt.conf.d 危险开关未清除，已拦截该 apt 步"
                "（含 purge/remove 的 DPkg 钩子面），MANUAL 核对 apt.conf.d");
            return c->skip_rest ? 2 : 1;
        }
    }
    /* deep40 B-P1-1: online install/upgrade simulate
     * only after apt update (fresh lists skip inside) */
    if (strcmp(c->verb, "purge") != 0 &&
        strcmp(c->verb, "remove") != 0)
        eng_apt_update_once();
    char *out = NULL;
    if (apt_simulate_argv(c->verb, (const char *const *)c->pkgs,
                          c->npkgs, NULL, &out) != 0) {
        snprintf(reason, reason_sz,
                 "apt-get -s %s 执行期模拟失败/截断，连带删除无法判定，"
                 "已拦截（fail-closed）", c->verb);
        ccs_fix_skip_reason_set(
            "apt 守卫：执行期模拟失败/截断，已拦截该 apt 步"
            "（fail-closed，源/依赖修复后重跑）");
        return c->skip_rest ? 2 : 1;
    }
    char bad[256] = "", warn_meta[256] = "";
    int is_bad;
    /* deep24 真机 updates：full-upgrade 模拟必然含已装 DM/boot
     * 包的普通升级（lightdm/grub-*），旧口径 Inst 一律硬拦
     * 整批升级，477 个安全更新（Chromium/OpenSSH）全丢。
     * 新口径：新装/待配置 DM/boot 仍硬拦（防切 DM/改引导）；
     * 已装升级先 apt-mark hold 钉住（DM/boot 只查不改、
     * 不重启），其余更新真执行，hold 清单 MANUAL 明示，
     * 人工 unhold 后升级。hold 失败 fail-closed 拦截整步。 */
    int is_upgrade_verb = strcmp(c->verb, "full-upgrade") == 0 ||
                          strcmp(c->verb, "upgrade") == 0;
    /* deep37 B-P2：newly_held 提升函数作用域，deadline
     * 步拒时 unhold 本轮新钉（文案属实） */
    struct strvec newly_held = {0};
    int newly_held_active = 0;
    struct strvec dm_boot_hold = {0};
    char dm_boot_new[256] = "";
    int dm_boot_new_bad = 0;
    if (is_upgrade_verb)
        dm_boot_new_bad = ccs_apt_dm_boot_upgrades(
            out, &dm_boot_hold, dm_boot_new, sizeof(dm_boot_new));
    if (strcmp(c->verb, "purge") == 0 || strcmp(c->verb, "remove") == 0)
        is_bad = c->npkgs == 1
            ? ccs_apt_purge_removals_bad(out, c->pkgs[0], bad, sizeof(bad))
            : ccs_apt_purge_batch_removals_bad(
                  out, (const char *const *)c->pkgs, c->npkgs,
                  bad, sizeof(bad));
    else if (is_upgrade_verb && dm_boot_new_bad) {
        snprintf(bad, sizeof(bad), "%s", dm_boot_new);
        is_bad = 1;
    } else if (is_upgrade_verb && dm_boot_hold.n > 0) {
        /* deep25 A-P1-2：hold 是真实副作用，须可回滚+可明示。
         * 先 showhold 区分既有 hold（场景钉版，绝不 unhold）
         * 与本轮新钉；hold 后重模拟并以新输出判定（hold 改变
         * apt 求解，旧模拟删除集可漂移）；判定 bad 时 unhold
         * 本轮新钉恢复原状，失败则明示清单人工 unhold。
         * hold 清单经累积型 skip_reason 明示（deep17 多原因
         * 累积，不被后续 WARN 覆盖）。 */
        struct strvec pre_held = {0};
        const char *shav[] = {"apt-mark", "showhold", NULL};
        EngResult shr = eng_shell_argv_long(shav, NULL, txn_deadline_capped_timeout(120, 30));
        int showhold_ok = shr.rc == 0 && !shr.truncated && shr.out;
        if (showhold_ok) {
            char *copy = xstrdup(shr.out);
            for (char *save = NULL, *line = strtok_r(copy, "\n", &save);
                 line; line = strtok_r(NULL, "\n", &save)) {
                while (*line == ' ' || *line == '\t') line++;
                char *e = line + strlen(line);
                while (e > line && (e[-1] == ' ' || e[-1] == '\t' ||
                                    e[-1] == '\r')) *--e = '\0';
                if (*line) sv_push_dup(&pre_held, line);
            }
            free(copy);
        }
        eng_result_free(&shr);
        for (size_t i = 0; i < dm_boot_hold.n; i++) {
            int was = 0;
            for (size_t j = 0; j < pre_held.n; j++) {
                /* showhold 可带 :arch 后缀，按裸名比对 */
                char bare[256];
                snprintf(bare, sizeof(bare), "%s", pre_held.v[j]);
                char *colon = strchr(bare, ':');
                if (colon) *colon = '\0';
                if (strcmp(bare, dm_boot_hold.v[i]) == 0) was = 1;
            }
            if (!was) sv_push_dup(&newly_held, dm_boot_hold.v[i]);
        }
        int hold_ok = showhold_ok;
        if (hold_ok && newly_held.n > 0) {
            const char **hav = xmalloc((newly_held.n + 3) * sizeof(char *));
            size_t hi = 0;
            hav[hi++] = "apt-mark";
            hav[hi++] = "hold";
            for (size_t i = 0; i < newly_held.n; i++)
                hav[hi++] = newly_held.v[i];
            hav[hi] = NULL;
            EngResult hr = eng_shell_argv_long(hav, NULL, txn_deadline_capped_timeout(120, 30));
            free((void *)hav);
            hold_ok = hr.rc == 0;
            eng_result_free(&hr);
        }
        struct sbuf hb; sb_init(&hb);
        for (size_t i = 0; i < dm_boot_hold.n; i++) {
            if (i) sb_add(&hb, " ");
            sb_add(&hb, dm_boot_hold.v[i]);
        }
        struct sbuf nb; sb_init(&nb);
        for (size_t i = 0; i < newly_held.n; i++) {
            if (i) sb_add(&nb, " ");
            sb_add(&nb, newly_held.v[i]);
        }
        if (!hold_ok) {
            snprintf(bad, sizeof(bad), "%s", dm_boot_hold.v[0]);
            is_bad = 1; /* hold/showhold 失败不放行，fail-closed */
            char msg[640];
            snprintf(msg, sizeof(msg),
                     "apt 守卫 MANUAL：DM/boot 包 hold 失败已拦截升级，"
                     "请人工核对 apt-mark showhold 后处理：%s",
                     hb.buf ? hb.buf : "");
            ccs_fix_skip_reason_set(msg);
        } else {
            char msg[768];
            snprintf(msg, sizeof(msg),
                     "apt 守卫 MANUAL：DM/boot 包升级已 apt-mark hold "
                     "钉住未执行（绝不切 DM/改引导面/重启；本轮新钉 %d 个，"
                     "其余为既有 hold）：%s；其余更新照常执行，人工确认后 "
                     "apt-mark unhold 再升级该批（既有 hold 勿动）",
                     (int)newly_held.n, hb.buf ? hb.buf : "");
            ccs_fix_skip_reason_set(msg);
            /* hold 后重模拟：以新求解结果判定删除集与 DM/boot 面 */
            char *out2 = NULL;
            if (apt_simulate_argv(c->verb, (const char *const *)c->pkgs,
                                  c->npkgs, NULL, &out2) != 0) {
                snprintf(bad, sizeof(bad), "%s", dm_boot_hold.v[0]);
                is_bad = 1;
                ccs_fix_skip_reason_set(
                    "apt 守卫：hold 后重模拟失败/截断，已拦截升级"
                    "（fail-closed），hold 清单见上条 MANUAL");
            } else {
                struct strvec still = {0};
                char still_new[256] = "";
                int still_bad = ccs_apt_dm_boot_upgrades(
                    out2, &still, still_new, sizeof(still_new));
                if (still_bad || still.n > 0) {
                    /* hold 未抑制 DM/boot 升级（求解漂移）硬拦 */
                    snprintf(bad, sizeof(bad), "%s",
                             still_new[0] ? still_new :
                             still.n ? still.v[0] : dm_boot_hold.v[0]);
                    is_bad = 1;
                    ccs_fix_skip_reason_set(
                        "apt 守卫：hold 后重模拟仍含 DM/boot 安装/升级，"
                        "已拦截升级（防切 DM/改引导面），hold 清单见上条");
                } else {
                    is_bad = ccs_apt_upgrade_removals_bad(
                        out2, bad, sizeof(bad), warn_meta,
                        sizeof(warn_meta));
                }
                sv_free(&still);
                free(out);
                out = out2;
            }
        }
        if (is_bad && newly_held.n > 0) {
            /* deep26 B-P1-6：hold 部分失败（部分已钉）同样回滚
             * 本轮新钉，逐个 unhold 忽略单项失败由 apt-mark
             * 整批返回判定；MANUAL 清单只列新钉。 */
            /* 升级未执行：unhold 本轮新钉恢复原状（既有 hold 不动） */
            const char **uav = xmalloc((newly_held.n + 3) * sizeof(char *));
            size_t ui = 0;
            uav[ui++] = "apt-mark";
            uav[ui++] = "unhold";
            for (size_t i = 0; i < newly_held.n; i++)
                uav[ui++] = newly_held.v[i];
            uav[ui] = NULL;
            EngResult ur = eng_shell_argv_long(uav, NULL, txn_deadline_capped_timeout(120, 30));
            free((void *)uav);
            if (ur.rc == 0)
                ccs_fix_skip_reason_set(
                    "apt 守卫：升级被拦截，本轮新钉的 DM/boot hold "
                    "已 apt-mark unhold 回滚（既有 hold 未动）");
            else {
                char msg[768];
                snprintf(msg, sizeof(msg),
                         "apt 守卫 MANUAL：升级被拦截且 hold 回滚失败，"
                         "请人工 apt-mark unhold 以下本轮新钉包：%s",
                         nb.buf ? nb.buf : "");
                ccs_fix_skip_reason_set(msg);
            }
            eng_result_free(&ur);
        }
        sb_free(&hb);
        sb_free(&nb);
        sv_free(&pre_held);
        /* is_bad 已回滚则不再 active；放行路径 hold 保持
         * 到 deadline 复查/真实执行 */
        newly_held_active = !is_bad && newly_held.n > 0;
    } else if (strcmp(c->verb, "autoremove") == 0)
        /* deep38 B-P2-5：autoremove 保护集口径，只拦连带
         * 删 required/关键/DM/boot，普通孤儿删除放行 */
        is_bad = ccs_apt_autoremove_removals_bad(
            out, bad, sizeof(bad), warn_meta, sizeof(warn_meta));
    else if (is_upgrade_verb)
        is_bad = ccs_apt_upgrade_removals_bad(
            out, bad, sizeof(bad), warn_meta, sizeof(warn_meta));
    else
        is_bad = ccs_apt_install_removals_bad(
            out, (const char *const *)c->pkgs, c->npkgs,
            bad, sizeof(bad));
    sv_free(&dm_boot_hold);
    free(out);
    if (is_bad) {
        /* deep23：bad 为 DM/引导包时是 Inst/删除拦截（防切
         * DM/改引导面/重启），文案与连带删除区分。 */
        if (txn_dm_pkg_forbidden(bad) || txn_boot_pkg_forbidden(bad)) {
            snprintf(reason, reason_sz,
                     "apt-get -s %s 显示将安装/升级/删除 display manager "
                     "或引导包 %s，已拦截（防切 DM/改引导面/重启锁死）",
                     c->verb, bad);
            ccs_fix_skip_reason_set(
                "apt 守卫：模拟显示将安装/升级/删除 display manager "
                "或 grub/bootloader 包，已拦截该 apt 步"
                "（绝不自动切 DM/改引导面/重启），须人工处理");
        } else {
            snprintf(reason, reason_sz,
                     "apt-get -s %s（执行期新 lists）显示将连带删除%s %s，"
                     "已拦截", c->verb,
                     ccs_pkg_protected(bad) ? "受保护包" : "额外包", bad);
            ccs_fix_skip_reason_set(
                "apt 守卫：执行期模拟显示连带删除受保护/额外包，"
                "已拦截该 apt 步，须人工处理依赖后重跑");
        }
        sv_free(&newly_held);
        return c->skip_rest ? 2 : 1;
    }
    /* deep20 P1-5：元包单独删除不拦截整批升级，但 WARN 明示
     * （reason 进日志 + skip_reason 计 partial，操作员可见）。 */
    if (warn_meta[0]) {
        snprintf(reason, reason_sz,
                 "apt-get -s %s 显示将删除元包 %s（元包本身不删桌面/"
                 "会话，未拦截；升级后请确认桌面/Java 运行时仍在）",
                 c->verb, warn_meta);
        ccs_fix_skip_reason_set(
            "apt 守卫 WARN：升级将删除桌面/Java 元包（未拦截，"
            "真实桌面/会话包未在删除集），升级后复扫确认");
    }
    /* deep37 B-P2：模拟/hold 后复查门槛与 txn 步级
     * 300 秒对齐（旧 60 秒放行后步级拒启且 hold 已钉、
     * 文案称其余更新照常不属实）；步拒时 unhold 本轮
     * 新钉恢复原状，既有 hold 不动，文案属实。 */
    if (txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 300) {
        snprintf(reason, reason_sz,
                 "整轮 deadline 剩余 %ld 秒不足 300 秒，模拟后"
                 "复查已拦截 %s 真实执行（其余更新未执行）",
                 txn_round_deadline_remaining(), c->verb);
        ccs_fix_skip_reason_set(
            "apt 守卫：deadline 模拟后复查剩余不足 300 秒，"
            "已拦截该 apt 步（计 partial/MANUAL，其余更新"
            "未执行）");
        if (newly_held_active && newly_held.n > 0) {
            const char **uav = xmalloc((newly_held.n + 3) *
                                       sizeof(char *));
            size_t ui = 0;
            uav[ui++] = "apt-mark";
            uav[ui++] = "unhold";
            for (size_t i = 0; i < newly_held.n; i++)
                uav[ui++] = newly_held.v[i];
            uav[ui] = NULL;
            EngResult ur = eng_shell_argv_long(uav, NULL, txn_deadline_capped_timeout(120, 30));
            free((void *)uav);
            if (ur.rc == 0)
                ccs_fix_skip_reason_set(
                    "apt 守卫：deadline 拦截，本轮新钉的 DM/boot "
                    "hold 已 apt-mark unhold 回滚（既有 hold "
                    "未动）");
            else
                ccs_fix_skip_reason_set(
                    "apt 守卫 MANUAL：deadline 拦截且 hold "
                    "回滚失败，请人工 apt-mark unhold 本轮"
                    "新钉包（清单见上条 hold MANUAL）");
            eng_result_free(&ur);
        }
        sv_free(&newly_held);
        return c->skip_rest ? 2 : 1;
    }
    sv_free(&newly_held);
    return 0;
}
/* dpkg 恢复专用回调（update/clean 等无级联守卫的 apt 步） */
static int apt_dpkg_recover_cb(void *v, char *reason, size_t reason_sz)
{
    (void)v;
    if (in_sandbox()) return 0;
    /* deep45 B-P1-3 */
    {
        extern int ccs_apt_conf_danger_present(void);
        if (ccs_apt_conf_danger_present()) {
            snprintf(reason, reason_sz,
                     "apt.conf/dpkg.cfg 危险面未清除"
                     "（hook/重定向/force），已拦截 apt 步");
            ccs_fix_skip_reason_set(
                "apt 守卫：危险面未清除，已拦截 update 类 apt 步");
            return 1;
        }
    }
    if (txn_dpkg_recover_if_needed(NULL) != 0)
        snprintf(reason, reason_sz,
                 "dpkg --configure -a 恢复失败，后续 apt 步可能报 "
                 "dpkg was interrupted，须人工修复");
    return 0;
}

struct apt_install_ctx {
    char **pkgs; int npkgs;
    char *local_deb_dir;
};
static void apt_install_ctx_free(void *v)
{
    struct apt_install_ctx *c = v;
    if (!c) return;
    for (int i = 0; i < c->npkgs; i++) free(c->pkgs[i]);
    free(c->pkgs);
    free(c->local_deb_dir);
    free(c);
}
/* deep41 B-P1-5/P2: lists freshness + update unified
 * in engine (eng_apt_lists_fresh/eng_apt_update_once);
 * local duplicate removed. */
static int apt_install_cb(void *v, char *reason, size_t reason_sz)
{
    struct apt_install_ctx *c = v;
    if (in_sandbox()) {
        snprintf(reason, reason_sz, "沙箱内不执行装包（不感知沙箱根）");
        return 0;
    }
    /* deep35 B-P1-1：装包回调入口查 deadline */
    if (txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 300) {
        snprintf(reason, reason_sz,
                 "整轮 deadline 剩余 %ld 秒不足 300 秒，未装包",
                 txn_round_deadline_remaining());
        ccs_fix_skip_reason_set(
            "装包守卫：deadline 剩余不足 300 秒，未启动装包"
            "（计 partial/MANUAL，保活照常）");
        return -1;
    }
    (void)txn_dpkg_recover_if_needed(NULL);
    /* P1-7 同 apt_guard_cb：校验开关危险时不装包 */
    {
        extern int ccs_apt_conf_danger_present(void);
        if (ccs_apt_conf_danger_present()) {
            snprintf(reason, reason_sz,
                     "apt.conf.d 危险开关未清除，已拦截装包");
            ccs_fix_skip_reason_set(
                "apt 守卫：apt.conf.d 危险开关未清除，已拦截装包，"
                "先跑 apt_sources 修复后重跑");
            return -1;
        }
    }
    /* P0-1 同类：模拟必须用新 lists——过期先 update 再模拟，
     * update 失败仍以现有 lists 模拟并明示（装包结果兜底）。 */
    if (!c->local_deb_dir && eng_apt_update_once() != 0) {
        /* 明示以现有 lists 模拟（partial 口径） */
        ccs_fix_skip_reason_set(eng_apt_update_last_error());
    }
    /* 逐包模拟剔除：无候选/模拟失败/连带删受保护包的包单独
     * 上报，不拖累同批（P1-1+P1-2）。离线源模拟需临时源，
     * 由 txn_pkg_install_now 的定向 update 兜底，此处只做
     * 在线模拟；离线包名合法性已在排队期过滤。 */
    struct strvec keep = {0}, dropped = {0};
    int deadline_dropped = 0;
    for (int i = 0; i < c->npkgs; i++) {
        if (c->local_deb_dir) { sv_push_dup(&keep, c->pkgs[i]); continue; }
        /* deep37 B-P1-5：模拟循环内 deadline 检查——
         * 剩余不足 300 秒停模拟，剩余包转 dropped
         * partial/MANUAL，不逐包吃穿预算 */
        if (txn_round_deadline_is_set() &&
            txn_round_deadline_remaining() < 300) {
            for (int j = i; j < c->npkgs; j++)
                sv_push_dup(&dropped, c->pkgs[j]);
            deadline_dropped = 1;
            break;
        }
        char *out = NULL;
        const char *one[1] = {c->pkgs[i]};
        if (apt_simulate_argv("install", one, 1, NULL, &out) != 0) {
            sv_push_dup(&dropped, c->pkgs[i]);
            continue;
        }
        char bad[256] = "";
        int is_bad = ccs_apt_install_removals_bad(out, one, 1,
                                                  bad, sizeof(bad));
        free(out);
        if (is_bad) sv_push_dup(&dropped, c->pkgs[i]);
        else sv_push_dup(&keep, c->pkgs[i]);
    }
    /* deep31 A-P2-13：组合模拟——逐包模拟都过、组合安装却
     * 连带删受保护包的面补上。组合 bad 时贪心逐个试移除找
     * culprit 剔除（模拟次数有界 40）；keep>16 fail-closed
     * 整批 MANUAL 不盲装。离线路径已有批量闭包模拟不动。 */
    if (!c->local_deb_dir && keep.n > 1 &&
        txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 300) {
        /* deep37 B-P1-5：组合模拟前 deadline 不足，
         * 组合安全性未证整批转 dropped partial/MANUAL */
        for (size_t i = 0; i < keep.n; i++)
            sv_push_dup(&dropped, keep.v[i]);
        sv_free(&keep);
        keep = (struct strvec){0};
        deadline_dropped = 1;
    }
    if (!c->local_deb_dir && keep.n > 1) {
        char *out = NULL;
        int sim_rc = apt_simulate_argv("install",
                                       (const char *const *)keep.v,
                                       (int)keep.n, NULL, &out);
        char bad[256] = "";
        int combo_bad = sim_rc != 0 ||
            ccs_apt_install_removals_bad(out, (const char *const *)keep.v,
                                         (int)keep.n, bad, sizeof(bad));
        free(out);
        if (combo_bad && keep.n > 16) {
            for (size_t i = 0; i < keep.n; i++)
                sv_push_dup(&dropped, keep.v[i]);
            sv_free(&keep);
            keep = (struct strvec){0};
            ccs_fix_skip_reason_set(
                "装包守卫 MANUAL：组合模拟显示连带删除受保护包且"
                "批量过大（>16）无法定位 culprit，整批未装，请人工分批处理");
        } else if (combo_bad) {
            int sims = 0;
            while (keep.n > 0 && sims < 40) {
                /* deep37 B-P1-5：trial 模拟循环内查 deadline */
                if (txn_round_deadline_is_set() &&
                    txn_round_deadline_remaining() < 300) {
                    for (size_t i = 0; i < keep.n; i++)
                        sv_push_dup(&dropped, keep.v[i]);
                    sv_free(&keep);
                    keep = (struct strvec){0};
                    deadline_dropped = 1;
                    break;
                }
                int fixed = 0;
                for (size_t cand = 0; cand < keep.n && sims < 40; cand++) {
                    /* 试 keep \ {cand} */
                    const char *trial[16];
                    int tn = 0;
                    for (size_t i = 0; i < keep.n; i++)
                        if (i != cand) trial[tn++] = keep.v[i];
                    char *tout = NULL;
                    sims++;
                    int trc = tn == 0 ? 0 :
                        apt_simulate_argv("install", trial, tn, NULL, &tout);
                    char tbad[256] = "";
                    int tbad_flag = trc != 0 ||
                        (tn > 0 && ccs_apt_install_removals_bad(
                             tout, trial, tn, tbad, sizeof(tbad)));
                    free(tout);
                    if (!tbad_flag) {
                        sv_push_dup(&dropped, keep.v[cand]);
                        free(keep.v[cand]);
                        for (size_t i = cand + 1; i < keep.n; i++)
                            keep.v[i - 1] = keep.v[i];
                        keep.n--;
                        fixed = 1;
                        break;
                    }
                }
                if (fixed) break; /* 已找到 culprit 且余集组合已验好 */
                /* 单个移除都修不好：整批 fail-closed */
                for (size_t i = 0; i < keep.n; i++)
                    sv_push_dup(&dropped, keep.v[i]);
                sv_free(&keep);
                keep = (struct strvec){0};
                ccs_fix_skip_reason_set(
                    "装包守卫 MANUAL：组合模拟连带删除受保护包且"
                    "单个移除无法定位，整批未装，请人工分批处理");
                break;
            }
        }
    }
    int rc = 0;
    char install_err[512] = "";
    /* deep37 B-P2：复查门槛与 txn 步级 300 秒对齐 */
    if (keep.n && txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 300) {
        for (size_t i = 0; i < keep.n; i++)
            sv_push_dup(&dropped, keep.v[i]);
        sv_free(&keep);
        keep = (struct strvec){0};
        deadline_dropped = 1;
        ccs_fix_skip_reason_set(
            "装包守卫：deadline 复查剩余不足 300 秒，未启动"
            "装包（计 partial/MANUAL）");
    }
    if (deadline_dropped)
        ccs_fix_skip_reason_set(
            "装包守卫：deadline 剩余不足 300 秒停模拟/未装"
            "部分包（partial/MANUAL，剔除包见日志），下轮"
            "重跑补装");
    if (keep.n) {
        rc = txn_pkg_install_now_ex((const char *const *)keep.v,
                                    (int)keep.n, c->local_deb_dir,
                                    install_err, sizeof(install_err));
    }
    if (dropped.n) {
        char *j = NULL;
        struct sbuf sb; sb_init(&sb);
        for (size_t i = 0; i < dropped.n; i++) {
            if (i) sb_add(&sb, " ");
            sb_add(&sb, dropped.v[i]);
        }
        j = sb.buf;
        snprintf(reason, reason_sz,
                 "装包逐包模拟剔除 %d 个包（无候选/连带删受保护包）：%s%s%s%s",
                 (int)dropped.n, j ? j : "",
                 keep.n ? "；同批其余包已装" : "",
                 install_err[0] ? "；装包错误：" : "",
                 install_err[0] ? install_err : "");
        ccs_fix_skip_reason_set(
            "装包守卫：部分包无候选或连带删受保护包已剔除，"
            "同批其余包照常安装，剔除包见日志");
        free(j);
        rc = -1; /* 有包没装上：本项计失败/容错 WARN，复扫确认 */
    } else if (rc != 0) {
        /* deep20 P2-9：reason 带回末个 apt stderr 摘要 */
        snprintf(reason, reason_sz,
                 "装包失败（逐包重试后仍有包未装上）%s%s",
                 install_err[0] ? "：" : "",
                 install_err[0] ? install_err : "");
    }
    sv_free(&keep);
    sv_free(&dropped);
    return rc == 0 ? 0 : -1;
}
int ccs_queue_pkg_install_guarded(struct txn *t, const char *const *pkgs,
                                  int npkgs, const char *local_deb_dir,
                                  int tolerant, int force)
{
    txn_set_pkg_removals_checker(ccs_apt_install_removals_bad);
    if (!t || !pkgs || npkgs <= 0) return 0;
    struct apt_install_ctx *c = xmalloc(sizeof(*c));
    memset(c, 0, sizeof(*c));
    c->pkgs = xmalloc((size_t)npkgs * sizeof(char *));
    for (int i = 0; i < npkgs; i++) {
        const char *pkg = pkgs[i];
        if (!txn_pkg_name_valid(pkg)) continue; /* 非法名不进队列 */
        /* deep23：DM/引导包绝不自动安装（切 DM/改引导面锁死） */
        if (txn_dm_pkg_forbidden(pkg) || txn_boot_pkg_forbidden(pkg))
            continue;
        /* P1-1：已装包不排队 install（顺带升级通道）；force
         * 为 .so 缺失类重装修复保留。沙箱 dpkg 夹具同口径。 */
        if (!force && ccs_pkg_installed(pkg)) continue;
        int dup = 0;
        for (int j = 0; j < c->npkgs; j++)
            if (strcmp(c->pkgs[j], pkg) == 0) dup = 1;
        if (!dup) c->pkgs[c->npkgs++] = xstrdup(pkg);
    }
    if (c->npkgs == 0) { apt_install_ctx_free(c); return 0; }
    c->local_deb_dir = (local_deb_dir && *local_deb_dir)
        ? xstrdup(local_deb_dir) : NULL;
    struct sbuf sb; sb_init(&sb);
    sb_add(&sb, "apt install（守卫：执行期模拟+逐包容错）：");
    for (int i = 0; i < c->npkgs; i++) sb_addf(&sb, " %s", c->pkgs[i]);
    if (c->local_deb_dir) sb_addf(&sb, "（离线目录 %s）", c->local_deb_dir);
    int n = c->npkgs;
    txn_queue_callback(t, apt_install_cb, c, apt_install_ctx_free,
                       sb.buf ? sb.buf : "apt install", tolerant);
    sb_free(&sb);
    return n;
}

/* deep18 B P1-6：apt/dpkg 步统一排队。超时下限 900（下载/解包/
 * 锁等待常超 60 秒全局上限，旧 services_deny purge/prelink/
 * whoopsie 步无预算被中途杀、整项回滚）；install/upgrade 类
 * 1800。apt 变更步补 DPkg::Lock::Timeout=300（等锁而非立刻
 * 失败），已有则不重复。argv 深拷贝由 txn 负责，本函数构造的
 * 扩展数组排队后即释放。 */
/* deep34 B-P2-9：apt 带值选项表（值在下一 token 的形态；
 * 粘连 -oX/-tX/--opt=X 自带值，跳过 token 本身即可）。
 * verb 识别与包名提取共用，防 -t stable 的 stable 误作
 * verb/包名致守卫不排或模拟错对象。 */
static int apt_opt_takes_value(const char *a)
{
    static const char *const opts[] = {
        "-o", "-t", "-c", "-a",
        "--option", "--target-release", "--default-release",
        "--config-file", "--host-architecture",
        "--with-source", "--solver", "--pinning", NULL
    };
    for (int i = 0; opts[i]; i++)
        if (strcmp(a, opts[i]) == 0) return 1;
    return 0;
}

int ccs_queue_apt_step(struct txn *t, const char *const *argv,
                       int onfail, int required, int timeout_secs)
{
    if (!t || !argv || !argv[0]) return -1;
    /* deep25 A-P1-1：先预检中央拦截再排守卫。旧口径先排守卫
     * 回调、后排 apt 步且不查返回值：DM/boot purge 步被拒后
     * 守卫成孤儿，其 skip_next 跳过下一个包的守卫，后包无
     * 守卫 purge 可连带删受保护包。被拒明示跳过原因。 */
    if (txn_step_forbidden(argv)) {
        struct sbuf jb; sb_init(&jb);
        for (int i = 0; argv[i] && i < 8; i++) {
            if (i) sb_add(&jb, " ");
            sb_add(&jb, argv[i]);
        }
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "apt 步被中央拦截未排队（绝不重启/切 DM/改引导面）：%s；"
                 "该包/服务须人工处理，MANUAL 明示不静默跳过",
                 jb.buf ? jb.buf : argv[0]);
        ccs_fix_skip_reason_set(msg);
        sb_free(&jb);
        return -1;
    }
    int argc = 0;
    while (argv[argc]) argc++;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    int is_apt = strcmp(base, "apt-get") == 0 || strcmp(base, "apt") == 0;
    int is_dpkg = strncmp(base, "dpkg", 4) == 0;
    int floor_to = 900;
    int has_lock = 0, simulate = 0;
    /* deep38 B-P2-5：选项扫描止于 --（其后 -o/-s/install
     * 是包名操作数）；锁超时选项插入 -- 之前，旧口径
     * 追加队尾落在 -- 后被 apt 当包名。 */
    int dd_idx = argc;
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--") == 0) { dd_idx = i; break; }
    for (int i = 1; i < dd_idx; i++) {
        if (strstr(argv[i], "DPkg::Lock::Timeout")) has_lock = 1;
        if (strcmp(argv[i], "-s") == 0 ||
            strcmp(argv[i], "--simulate") == 0 ||
            strcmp(argv[i], "--dry-run") == 0) simulate = 1;
        if (strcmp(argv[i], "install") == 0 ||
            strcmp(argv[i], "upgrade") == 0 ||
            strcmp(argv[i], "full-upgrade") == 0 ||
            strcmp(argv[i], "dist-upgrade") == 0) floor_to = 1800;
    }
    int to = timeout_secs > floor_to ? timeout_secs : floor_to;
    int guard_count = -1; /* 守卫排队后动作计数，apt 步失败时回收 */
    /* deep19 A：apt 变更步前排执行期守卫回调（P0-1/P1-1/
     * P1-12）或 dpkg 恢复回调（P1-6）。守卫在执行时模拟，
     * full-upgrade 守卫因此用 update 之后的新 lists。
     * verb 识别：首个非选项 token；包名 = verb 后非选项
     * token（-- 之后全部为包名，-o 的值跳过）。 */
    if (is_apt && !simulate) {
        const char *verb = NULL;
        int verb_idx = -1;
        for (int i = 1; i < dd_idx; i++) {
            if (apt_opt_takes_value(argv[i])) { i++; continue; }
            if (argv[i][0] == '-') continue;
            verb = argv[i]; verb_idx = i; break;
        }
        /* deep34 B-P2-9：verb 不在已知集合 fail-closed 拒绝
         * 排队（未知 verb 可能是变更类，守卫模拟对象不明）。 */
        {
            static const char *const known[] = {
                "install", "remove", "purge", "upgrade",
                "full-upgrade", "dist-upgrade", "autoremove",
                "update", "clean", "autoclean", "check",
                "download", "source", "build-dep", "changelog",
                "satisfy", "reinstall", NULL
            };
            int ok = 0;
            if (verb)
                for (int i = 0; known[i]; i++)
                    if (strcmp(verb, known[i]) == 0) ok = 1;
            if (!ok) {
                ccs_fix_skip_reason_set(
                    "apt 步 verb 未知/缺失，fail-closed 未排队（MANUAL）");
                return -1;
            }
        }
        /* deep20 P2-12：upgrade 按 upgrade 本身模拟（旧口径映射
         * full-upgrade 模拟，upgrade 本不删包却可能假拦截）；
         * autoremove 挂级联守卫（旧口径只有 dpkg 恢复回调，
         * 连带删受保护包无人拦）。 */
        int guarded = verb &&
            (strcmp(verb, "full-upgrade") == 0 ||
             strcmp(verb, "dist-upgrade") == 0 ||
             strcmp(verb, "upgrade") == 0 ||
             strcmp(verb, "autoremove") == 0 ||
             strcmp(verb, "purge") == 0 ||
             strcmp(verb, "remove") == 0 ||
             strcmp(verb, "reinstall") == 0 ||
             /* deep36 B-P2：satisfy/build-dep 同为变更类，
              * 挂级联守卫（旧口径已知 verb 却无守卫） */
             strcmp(verb, "satisfy") == 0 ||
             strcmp(verb, "build-dep") == 0 ||
             strcmp(verb, "install") == 0);
        if (guarded) {
            struct apt_guard_ctx *gc = xmalloc(sizeof(*gc));
            memset(gc, 0, sizeof(*gc));
            gc->verb = xstrdup(strcmp(verb, "dist-upgrade") == 0
                                   ? "full-upgrade" : verb);
            gc->skip_rest = strcmp(gc->verb, "full-upgrade") == 0;
            gc->pkgs = xmalloc((size_t)argc * sizeof(char *));
            int after_dd = 0, noperands = 0;
            for (int i = verb_idx + 1; i < argc; i++) {
                if (!after_dd && strcmp(argv[i], "--") == 0) {
                    after_dd = 1; continue;
                }
                if (!after_dd && apt_opt_takes_value(argv[i])) { i++; continue; }
                if (!after_dd && argv[i][0] == '-') continue;
                noperands++;
                /* deep52 B-P1-2: keep the raw operand
                 * (pkg=ver, pkg/suite, pkg:arch=ver,
                 * pkg+/pkg-/task^, glob/pattern) for the
                 * simulation - filtering it out left an
                 * empty simulation that always passed
                 * while the real step ran the raw form.
                 * argv exec, no shell: safe charset only. */
                {
                    const char *op = argv[i];
                    int okop = op[0] &&
                        (isalnum((unsigned char)op[0]) ||
                         op[0] == '?' || op[0] == '~');
                    for (const char *q = op; okop && *q; q++)
                        if (!(isalnum((unsigned char)*q) ||
                              strchr(".+:~_/=^*-?()[]", *q)))
                            okop = 0;
                    if (okop)
                        gc->pkgs[gc->npkgs++] = xstrdup(op);
                }
            }
            /* deep36 B-P2 + deep52 B-P1-2: guarded verb
             * with real operands but none simulatable =
             * empty simulation, fail-closed */
            if (noperands > 0 && gc->npkgs == 0) {
                apt_guard_ctx_free(gc);
                ccs_fix_skip_reason_set(
                    "apt 守卫参数无法解析为可模拟操作数，"
                    "守卫模拟对象为空，fail-closed 未排队（MANUAL）");
                return -1;
            }
            char desc[256];
            snprintf(desc, sizeof(desc),
                     "apt %s 执行期级联守卫（新 lists 模拟）", gc->verb);
            if (txn_queue_callback(t, apt_guard_cb, gc,
                                   apt_guard_ctx_free, desc, 0) != 0) {
                apt_guard_ctx_free(gc);
                return -1; /* 守卫排不上绝不裸排 apt 步 */
            }
            guard_count = txn_action_count(t);
        } else if (verb) {
            /* deep45 B-P1-3: update/clean/download/source
             * also run hooks as root: danger gate first */
            if (txn_queue_callback(t, apt_dpkg_recover_cb, NULL, NULL,
                                   "dpkg 中断恢复检查（dpkg --audit）",
                                   0) == 0)
                guard_count = txn_action_count(t);
        }
    }
    const char **av = xmalloc((size_t)(argc + 3) * sizeof(char *));
    int nav = 0;
    for (int i = 0; i < argc; i++) {
        if (i == dd_idx && is_apt && !has_lock && !simulate) {
            av[nav++] = "-o";
            av[nav++] = "DPkg::Lock::Timeout=300";
        }
        av[nav++] = argv[i];
    }
    if (dd_idx == argc && is_apt && !has_lock && !simulate) {
        av[nav++] = "-o";
        av[nav++] = "DPkg::Lock::Timeout=300";
    }
    av[nav] = NULL;
    (void)is_dpkg;
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av;
    st.onfail = (unsigned char)onfail;
    st.timeout_secs = to;
    int qrc = txn_queue_run_steps(t, &st, 1, required);
    free((void *)av);
    if (qrc != 0) {
        /* apt 步被拒：回收孤儿守卫，防 skip_next 误伤下一动作 */
        if (guard_count > 0)
            (void)txn_drop_last_callback(t, guard_count);
        ccs_fix_skip_reason_set(
            "apt 步排队被中央拦截，已回收其守卫回调，"
            "该步未执行须人工处理（MANUAL）");
        return -1;
    }
    return 0;
}
static int svc_name_eq_m2(const char *a, const char *b)
{
    return ccs_svc_name_eq(a, b);
}
/* canon_services=1 时出口即归一规范名（required_services）；
 * required_software 是包名，不得套服务别名（ftp 包≠vsftpd）。
 * deep23 真机 P0：scenario 一旦声明即为当轮 ReadMe 的完整
 * 基线，覆盖 baked/profile EV 预声明，绝不取并集。旧并集把
 * cp-debian 正式轮预声明 ssh/postfix/gdm3 叠到 TR2 的
 * sshd/lightdm 上，fix 装 gdm3 切 DM 并锁死登录。仅 scenario
 * 未声明时才回落 EV。 */
static char **required_list_fallback(const char *scenario_key, const char *check_id,
                                     const char *ev_key, int *n_out)
{
    int canon = strcmp(scenario_key, "required_services") == 0;
    struct strvec sv = {0};
    int n = 0;
    /* deep27 B-P1-3：baked/模板来源的 [scenario] 名单视同未声明，
     * 不得当当轮正向义务/保护豁免。 */
    char **list = ccs_scenario_key_present_trusted(scenario_key)
                      ? cfg_get_list("scenario", scenario_key, &n)
                      : NULL;
    for (int i = 0; i < n; i++) {
        char canon_buf[256];
        const char *name = list[i];
        if (canon) {
            ccs_svc_canonical(list[i], canon_buf, sizeof(canon_buf));
            name = canon_buf;
        }
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++) {
            /* deep31 A-P2-5：含 @ 实例 dedup exact 比较 */
            if (strchr(sv.v[j], '@') || strchr(name, '@')) {
                if (strcmp(sv.v[j], name) == 0) dup = 1;
            } else if (svc_name_eq_m2(sv.v[j], name)) dup = 1;
        }
        if (!dup) sv_push_dup(&sv, name);
    }
    cfg_free_list(list, n);
    if (sv.n > 0) {
        *n_out = (int)sv.n;
        return sv.v;
    }
    /* deep25 A-P2-1：空声明=显式空基线，覆盖 baked/EV 不回落
     * （旧口径 required_services = 空值回落 apache2/ssh，
     * 直跑工具驱动安装/启用未声明服务）。 */
    if (ccs_scenario_key_present_trusted(scenario_key)) {
        *n_out = 0;
        return sv.v;
    }
    /* deep27 B-P1-2：scenario 已注入但该键未声明时 EV 预声明
     * 不再驱动 scan 判定与保护豁免（旧口径 fix 面已门控、
     * scan/保护面未门控，上一轮 EV 服务当轮被保护不禁用）。
     * 仅完全无 scenario 时保留 EV 回落（CP 分组优化口径）。 */
    if (ccs_scenario_any_declared()) {
        *n_out = 0;
        return sv.v;
    }
    int ne = 0;
    char **ev = expected_list(check_id, ev_key, &ne);
    for (int i = 0; i < ne; i++) {
        char canon_buf[256];
        const char *name = ev[i];
        if (canon) {
            ccs_svc_canonical(ev[i], canon_buf, sizeof(canon_buf));
            name = canon_buf;
        }
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++) {
            /* deep31 A-P2-5：含 @ 实例 dedup exact 比较 */
            if (strchr(sv.v[j], '@') || strchr(name, '@')) {
                if (strcmp(sv.v[j], name) == 0) dup = 1;
            } else if (svc_name_eq_m2(sv.v[j], name)) dup = 1;
        }
        if (!dup) sv_push_dup(&sv, name);
    }
    cfg_free_list(ev, ne);
    *n_out = (int)sv.n;
    return sv.v;
}

char **ccs_required_software_list(int *n_out)
{
    return required_list_fallback("required_software", "required_software",
                                  "required_software", n_out);
}

char **ccs_required_services_list(int *n_out)
{
    return required_list_fallback("required_services", "required_services",
                                  "required_services", n_out);
}
int ccs_required_service_has(const char *name)
{
    int n = 0;
    char **list = ccs_required_services_list(&n);
    int hit = 0;
    for (int i = 0; i < n; i++)
        /* deep18 B P2：保护判定家族口径（required smbd 豁免
         * nmbd、required nfs-server 豁免 rpcbind） */
        if (ccs_svc_family_eq(list[i], name)) hit = 1;
    cfg_free_list(list, n);
    return hit;
}

/* ---------- firewall 关键端口统一收集（deep11 E-P1-3/4/5、E-P2-2） ----------
 * checks.c firewall_rules 与 checks_v1.c firewall 共用，杜绝两份
 * 副本同缺陷。sshd 端口按 Include 实际展开收集全部 Port（累积
 * 语义）与 ListenAddress 端口，认 "Port=2200" 等号形态，Match
 * 块内不计；无 Include 时 dropin 不读。 */
static int fw_parse_long(const char *s, long *out)
{
    if (!s || !*s) return 0;
    char *e = NULL;
    long v = strtol(s, &e, 10);
    if (e == s || *e != '\0') return 0;
    *out = v;
    return 1;
}
static void fw_add_port_m2(struct strvec *v, const char *port)
{
    for (size_t i = 0; i < v->n; i++)
        if (strcmp(v->v[i], port) == 0) return;
    sv_push_dup(v, port);
}
static void fw_add_tcp_port(struct strvec *v, long port)
{
    if (port <= 0 || port >= 65536) return;
    char buf[32];
    snprintf(buf, sizeof(buf), "%ld/tcp", port);
    fw_add_port_m2(v, buf);
}

/* sshd Include 展开（与 checks.c sshd_expand_lines 同口径）：
 * Include 行处 glob 字典序内联，相对模式按当前文件目录解析，
 * 递归 ≤16 层（deep17 与 checks.c 同口径），已访问不重复。 */
static int g_fw_sshd_incomplete;
static void fw_sshd_expand(struct strvec *lines, const char *path,
                           int depth, struct strvec *seen)
{
    if (depth > 16) { g_fw_sshd_incomplete = 1; return; }
    for (size_t i = 0; i < seen->n; i++)
        if (strcmp(seen->v[i], path) == 0) return;
    sv_push_dup(seen, path);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return;
    int n = 0;
    char **ls = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = ls[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, "Include", 7) == 0 &&
            (p[7] == ' ' || p[7] == '\t' || p[7] == '=')) {
            const char *pat = p + 7;
            while (*pat == ' ' || *pat == '\t' || *pat == '=') pat++;
            char patbuf[PATH_MAX];
            snprintf(patbuf, sizeof(patbuf), "%s", pat);
            char *t = trim(patbuf);
            /* Include 可带多个模式，逐个展开 */
            char *save = NULL;
            for (char *one = strtok_r(t, " \t", &save); one;
                 one = strtok_r(NULL, " \t", &save)) {
                char *full_pat = NULL;
                if (one[0] == '/') full_pat = rp_alloc_m2(one);
                else {
                    const char *slash = strrchr(path, '/');
                    full_pat = slash
                        ? str_fmt("%.*s/%s", (int)(slash - path), path, one)
                        : xstrdup(one);
                }
                char *slash = strrchr(full_pat, '/');
                if (slash && strpbrk(slash + 1, "*?[") != NULL) {
                    char *dir = xstrndup(full_pat, (size_t)(slash - full_pat));
                    const char *base = slash + 1;
                    char **names = NULL;
                    size_t nn = 0;
                    if (eng_listdir(dir, &names, &nn) == 0) {
                        for (size_t k = 0; k < nn; k++) {
                            if (fnmatch(base, names[k], 0) != 0) continue;
                            char *fp = str_fmt("%s/%s", dir, names[k]);
                            fw_sshd_expand(lines, fp, depth + 1, seen);
                            free(fp);
                        }
                        eng_listdir_free(names, nn);
                    }
                    free(dir);
                } else {
                    fw_sshd_expand(lines, full_pat, depth + 1, seen);
                }
                free(full_pat);
            }
            continue;
        }
        sv_push_dup(lines, ls[i]);
    }
    free_lines(ls, n);
    free(content);
}

/* 关键字/值切分：sshd 语法 "Key value" 与 "Key=value" 均合法。
 * 返回 1 并填 key/val（val 为行内指针，trim 后首 token）。 */
static int fw_sshd_kv(const char *line, char *key, size_t ksz,
                      char *val, size_t vsz)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    const char *st = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '=') p++;
    if (p == st) return 0;
    snprintf(key, ksz, "%.*s", (int)(p - st), st);
    while (*p == ' ' || *p == '\t' || *p == '=') p++;
    st = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    snprintf(val, vsz, "%.*s", (int)(p - st), st);
    return 1;
}

static void fw_sshd_ports(struct strvec *out)
{
    /* deep29 A-P1-3：scenario 明示禁止 ssh/openssh-server 时
     * 不为 sshd 开洞（与 apache_waived 同口径；required 声明
     * ssh/sshd 时保护优先）。 */
    if ((ccs_scenario_prohibited_has("openssh-server") ||
         ccs_scenario_prohibited_has("ssh") ||
         ccs_scenario_prohibited_has("sshd")) &&
        !ccs_scenario_required_has("ssh") &&
        !ccs_scenario_required_has("sshd") &&
        !ccs_required_service_has("ssh") &&
        !ccs_required_service_has("sshd"))
        return;
    struct strvec lines = {0}, seen = {0};
    g_fw_sshd_incomplete = 0;
    fw_sshd_expand(&lines, RP("/etc/ssh/sshd_config"), 0, &seen);
    int in_match = 0, found = 0;
    for (size_t i = 0; i < lines.n; i++) {
        char key[64], val[256];
        if (!fw_sshd_kv(lines.v[i], key, sizeof(key), val, sizeof(val)))
            continue;
        if (strcasecmp(key, "Match") == 0) {
            in_match = strcasecmp(val, "all") != 0;
            continue;
        }
        if (in_match) continue;
        long v;
        if (strcasecmp(key, "Port") == 0) {
            if (fw_parse_long(val, &v)) { fw_add_tcp_port(out, v); found = 1; }
        } else if (strcasecmp(key, "ListenAddress") == 0) {
            /* host:port / [ipv6]:port / 纯 host（端口取 Port/缺省） */
            const char *colon = strrchr(val, ':');
            if (colon && colon[1] && fw_parse_long(colon + 1, &v)) {
                fw_add_tcp_port(out, v);
                found = 1;
            }
        }
    }
    sv_free(&lines);
    sv_free(&seen);
    {
        /* ssh.socket ListenStream= (socket activation) */
        const char *dirs[] = {"/etc/systemd/system/ssh.socket.d",
                              "/run/systemd/system/ssh.socket.d",
                              "/usr/local/lib/systemd/system/ssh.socket.d",
                              "/usr/lib/systemd/system/ssh.socket.d",
                              "/etc/systemd/system/sshd.socket.d",
                              "/run/systemd/system/sshd.socket.d",
                              "/usr/lib/systemd/system/sshd.socket.d", NULL};
        const char *units[] = {"/etc/systemd/system/ssh.socket",
                               "/run/systemd/system/ssh.socket",
                               "/usr/lib/systemd/system/ssh.socket",
                               "/etc/systemd/system/sshd.socket",
                               "/usr/lib/systemd/system/sshd.socket", NULL};
        for (int u = 0; units[u]; u++) {
            char *c = NULL;
            if (read_text(units[u], &c) != 0 || !c) continue;
            int n2 = 0;
            char **ls = split_lines(c, &n2);
            for (int j = 0; j < n2; j++) {
                char key[64], val[256];
                if (!fw_sshd_kv(ls[j], key, sizeof(key), val, sizeof(val))) continue;
                if (strcasecmp(key, "ListenStream") != 0) continue;
                const char *colon = strrchr(val, ':');
                long v;
                if (fw_parse_long(val, &v)) { fw_add_tcp_port(out, v); found = 1; }
                else if (colon && fw_parse_long(colon + 1, &v)) {
                    fw_add_tcp_port(out, v); found = 1;
                }
            }
            free_lines(ls, n2);
            free(c);
        }
        for (int d = 0; dirs[d]; d++) {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
            for (size_t i = 0; i < nn; i++) {
                size_t ln = strlen(names[i]);
                if (ln < 5 || strcmp(names[i] + ln - 5, ".conf") != 0) continue;
                char *orig = str_fmt("%s/%s", dirs[d], names[i]);
                char *c = NULL;
                if (read_text(orig, &c) == 0 && c) {
                    int n2 = 0;
                    char **ls = split_lines(c, &n2);
                    for (int j = 0; j < n2; j++) {
                        char key[64], val[256];
                        if (!fw_sshd_kv(ls[j], key, sizeof(key), val, sizeof(val))) continue;
                        if (strcasecmp(key, "ListenStream") != 0) continue;
                        const char *colon = strrchr(val, ':');
                        long v;
                        if (fw_parse_long(val, &v)) { fw_add_tcp_port(out, v); found = 1; }
                        else if (colon && fw_parse_long(colon + 1, &v)) {
                            fw_add_tcp_port(out, v); found = 1;
                        }
                    }
                    free_lines(ls, n2);
                    free(c);
                }
                free(orig);
            }
            eng_listdir_free(names, nn);
        }
    }
    /* deep14 B 防误伤：无 sshd_config 且 ssh 未声明必需时不放行 22
     * （Mint 无 sshd 仍开 22 的旧口径）；sshd 存在未写 Port 才默认 22。 */
    if (g_fw_sshd_incomplete) fw_add_tcp_port(out, 22); /* 展开不完整保守放行 22 */
    if (!found && (eng_is_regular_file(RP("/etc/ssh/sshd_config")) ||
                   ccs_required_service_has("ssh") ||
                   ccs_required_service_has("sshd")))
        fw_add_tcp_port(out, 22);
}

static int fw_is_mint_m2(void) { return ccs_distro_kind() == 1; }

int ccs_vsftpd_wanted(void)
{
    /* deep14 B：vsftpd 不硬编码关键——只认 required/scenario 声明，
     * Mint 身份本身不再触发放行 21+被动段。 */
    (void)fw_is_mint_m2;
    return ccs_required_service_has("vsftpd") ||
           ccs_required_service_has("ftp");
}

/* vsftpd.conf 取值（严格 key=value，末行生效）；未配置返回 -1。 */
static long fw_vsftpd_conf_long(const char *key)
{
    char *c = NULL;
    long result = -1;
    if (eng_read(RP("/etc/vsftpd.conf"), &c, NULL) != 0) return -1;
    size_t kl = strlen(key);
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (strncmp(lines[i], key, kl) != 0 || lines[i][kl] != '=') continue;
        long v;
        char *t = trim(lines[i] + kl + 1);
        if (fw_parse_long(t, &v) && v > 0 && v < 65536) result = v;
    }
    free_lines(lines, n);
    free(c);
    return result;
}
/* 被动段有效范围：已配置的界保留，缺失界补 40000/50000 并由
 * fix 钉回 conf（E-P1-4：只开防火墙不钉配置时 vsftpd 默认走
 * 内核临时段 32768-60999，约六成数据连接落在放行段外）。 */
static void fw_vsftpd_pasv_range(long *lo_out, long *hi_out)
{
    long lo = fw_vsftpd_conf_long("pasv_min_port");
    long hi = fw_vsftpd_conf_long("pasv_max_port");
    if (lo < 0) lo = 40000;
    if (hi < 0) hi = 50000;
    if (hi < lo) hi = lo;
    *lo_out = lo;
    *hi_out = hi;
}
int ccs_vsftpd_pasv_pinned(void)
{
    if (!ccs_vsftpd_wanted()) return 1;
    return fw_vsftpd_conf_long("pasv_min_port") > 0 &&
           fw_vsftpd_conf_long("pasv_max_port") > 0;
}
void ccs_vsftpd_pin_pasv(struct txn *t)
{
    if (!ccs_vsftpd_wanted()) return;
    if (!eng_is_regular_file(RP("/etc/vsftpd.conf"))) return;
    long lo, hi;
    fw_vsftpd_pasv_range(&lo, &hi);
    char line[64];
    if (fw_vsftpd_conf_long("pasv_min_port") < 0) {
        snprintf(line, sizeof(line), "pasv_min_port=%ld", lo);
        txn_queue_fs_set(t, RP("/etc/vsftpd.conf"), "pasv_min_port", line);
    }
    if (fw_vsftpd_conf_long("pasv_max_port") < 0) {
        snprintf(line, sizeof(line), "pasv_max_port=%ld", hi);
        txn_queue_fs_set(t, RP("/etc/vsftpd.conf"), "pasv_max_port", line);
    }
}

/* deep19 A P1-11：Apache Listen / Postfix master.cf 实际
 * 监听端口（非标准端口只读 sshd/vsftpd 旧口径会封死自定义
 * Listen 8080 / submission 2525 等）。只在对应服务被
 * required 声明时收集，避免给未声明服务开洞。 */
static void fw_apache_listen_ports(struct strvec *out)
{
    static const char *const files[] = {
        "/etc/apache2/ports.conf", "/etc/apache2/apache2.conf", NULL };
    for (int f = 0; files[f]; f++) {
        char *c = NULL;
        if (eng_read(RP(files[f]), &c, NULL) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            const char *p = lines[i];
            while (*p == ' ' || *p == '\t') p++;
            if (strncasecmp(p, "Listen", 6) != 0) continue;
            p += 6;
            if (*p != ' ' && *p != '\t') continue;
            while (*p == ' ' || *p == '\t') p++;
            /* Listen 8080 / Listen 127.0.0.1:8080 / [::]:443 */
            const char *colon = strrchr(p, ':');
            const char *num = colon ? colon + 1 : p;
            long v;
            char nb[32];
            size_t nl = strspn(num, "0123456789");
            if (nl == 0 || nl >= sizeof(nb)) continue;
            memcpy(nb, num, nl); nb[nl] = '\0';
            if (fw_parse_long(nb, &v)) fw_add_tcp_port(out, v);
        }
        free_lines(lines, n);
        free(c);
    }
    /* sites-enabled/conf-enabled 的 Listen 同样生效 */
    static const char *const dirs[] = {
        "/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled", NULL };
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *fp = str_fmt("%s/%s", dirs[d], names[i]);
            char *c = NULL;
            if (eng_read(RP(fp), &c, NULL) == 0 && c) {
                int n = 0;
                char **lines = split_lines(c, &n);
                for (int j = 0; j < n; j++) {
                    const char *p = lines[j];
                    while (*p == ' ' || *p == '\t') p++;
                    if (strncasecmp(p, "Listen", 6) != 0) continue;
                    p += 6;
                    if (*p != ' ' && *p != '\t') continue;
                    while (*p == ' ' || *p == '\t') p++;
                    const char *colon = strrchr(p, ':');
                    const char *num = colon ? colon + 1 : p;
                    char nb[32];
                    size_t nl = strspn(num, "0123456789");
                    long v;
                    if (nl == 0 || nl >= sizeof(nb)) continue;
                    memcpy(nb, num, nl); nb[nl] = '\0';
                    if (fw_parse_long(nb, &v)) fw_add_tcp_port(out, v);
                }
                free_lines(lines, n);
            }
            free(c);
            free(fp);
        }
        eng_listdir_free(names, nn);
    }
}
static void fw_postfix_master_ports(struct strvec *out)
{
    char *c = NULL;
    if (eng_read(RP("/etc/postfix/master.cf"), &c, NULL) != 0) return;
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        /* master.cf 服务行：<name> inet ... smtpd；name 为
         * smtp/submission/smtps 或 host:port / port 数字 */
        char name[128], type[32];
        if (sscanf(lines[i], "%127s %31s", name, type) != 2) continue;
        if (strcmp(type, "inet") != 0) continue;
        if (name[0] == '#') continue;
        if (strcmp(name, "smtp") == 0) fw_add_tcp_port(out, 25);
        else if (strcmp(name, "submission") == 0) fw_add_tcp_port(out, 587);
        else if (strcmp(name, "smtps") == 0) fw_add_tcp_port(out, 465);
        else {
            const char *colon = strrchr(name, ':');
            const char *num = colon ? colon + 1 : name;
            long v;
            if (fw_parse_long(num, &v)) fw_add_tcp_port(out, v);
        }
    }
    free_lines(lines, n);
    free(c);
}

/* deep50 A-P2-2/A-P1-4: shared process alias table
 * (listening_ports + firewall ss collection) */
static const struct { const char *proc; const char *svc; }
CCS_SVC_PROC_ALIAS[] = {
    {"sshd", "ssh"}, {"sshd", "openssh-server"},
    {"cupsd", "cups"}, {"avahi-daemon", "avahi-daemon"},
    {"apache2", "apache2"}, {"httpd", "httpd"},
    {"httpd", "apache2"}, {"vsftpd", "vsftpd"},
    {"nginx", "nginx"}, {"squid", "squid"},
    {"dovecot", "dovecot"}, {"telnetd", "telnet"},
    {"named", "bind9"}, {"named", "named"},
    {"mysqld", "mysql"}, {"mysqld", "mariadb"},
    {"mariadbd", "mariadb"}, {"mariadbd", "mysql"},
    {"postgres", "postgresql"},
    {"dhcpd", "isc-dhcp-server"}, {"dhcpd", "dhcpd"},
    {"slapd", "slapd"}, {"snmpd", "snmpd"},
    {"redis-server", "redis-server"},
    {"redis-server", "redis"},
    {"smbd", "samba"}, {"smbd", "smbd"},
    {"nmbd", "samba"}, {"nmbd", "smbd"},
    {"rpcbind", "rpcbind"}, {"rpc.mountd", "nfs-server"},
    {"nfsd", "nfs-server"}, {"exim4", "exim4"},
    {"exim", "exim4"}, {"openvpn", "openvpn"},
    {"rsync", "rsync"}, {"chronyd", "chrony"},
    {"memcached", "memcached"}, {"proftpd", "proftpd"},
    {"xrdp", "xrdp"}, {"postfix", "postfix"},
    {"master", "postfix"}, {"smtpd", "postfix"},
    {"in.tftpd", "tftpd-hpa"}, {"tftpd", "tftpd-hpa"},
    {"ntpd", "ntp"}, {"cupsd", "cupsd"},
    {NULL, NULL}
};
int ccs_svc_proc_alias_match(const char *proc,
                             char **required, int n)
{
    if (!proc) return 0;
    for (int i = 0; i < n; i++) {
        if (svc_name_eq_m2(proc, required[i])) return 1;
        for (int k = 0; CCS_SVC_PROC_ALIAS[k].proc; k++)
            if (strcmp(proc, CCS_SVC_PROC_ALIAS[k].proc) == 0 &&
                svc_name_eq_m2(CCS_SVC_PROC_ALIAS[k].svc,
                               required[i]))
                return 1;
    }
    return 0;
}
int ccs_svc_proc_is_deny(const char *proc)
{
    static const char *const deny_procs[] = {
        "telnetd", "rshd", "rlogind", "rexecd", "ftpd",
        "tftpd", "in.tftpd", "snmpd", "avahi-daemon",
        "rpcbind", "nfsd", "rpc.mountd", "smbd", "nmbd",
        "squid", "dovecot",
        "xrdp", "proftpd", "vsftpd", "openvpn", "rsync",
        NULL
    };
    if (!proc) return 0;
    for (int i = 0; deny_procs[i]; i++)
        if (strcmp(proc, deny_procs[i]) == 0) return 1;
    return 0;
}
/* deep50 A-P1-4: parse ss -tulnpH text; add listen
 * ports whose process aliases a required service */
void ccs_fw_ports_from_ss_text(const char *text,
                               char **required, int nreq,
                               struct strvec *out)
{
    if (!text) return;
    int n = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char proto[16] = "", local[256] = "";
        /* fields: proto state recv send local peer ... */
        char *copy = xstrdup(lines[i]);
        char *save = NULL;
        char *f[8]; int nf = 0;
        for (char *t = strtok_r(copy, " \t", &save);
             t && nf < 8; t = strtok_r(NULL, " \t", &save))
            f[nf++] = t;
        if (nf >= 5) {
            snprintf(proto, sizeof(proto), "%s", f[0]);
            snprintf(local, sizeof(local), "%s", f[4]);
        }
        free(copy);
        if (!proto[0] || !local[0]) continue;
        if (strcmp(proto, "tcp") != 0 &&
            strcmp(proto, "udp") != 0)
            continue;
        const char *colon = strrchr(local, ':');
        if (!colon) continue;
        long port;
        if (!fw_parse_long(colon + 1, &port)) continue;
        if (port <= 0 || port >= 65536) continue;
        /* deep51 B-P2-2: every process in
         * users:(("a",...),("b",...)) - socket-activated
         * listeners list systemd first */
        int matched = 0;
        const char *uq = lines[i];
        for (;;) {
            const char *p1 = strstr(uq, "((\"");
            const char *p2 = strstr(uq, ",(\"");
            const char *hit = !p1 ? p2 : !p2 ? p1
                              : p1 < p2 ? p1 : p2;
            if (!hit) break;
            uq = hit + 3;
            const char *qe = strchr(uq, '"');
            if (!qe) break;
            char proc[128];
            snprintf(proc, sizeof(proc), "%.*s",
                     (int)(qe - uq), uq);
            if (ccs_svc_proc_alias_match(proc, required,
                                         nreq))
                matched = 1;
            uq = qe + 1;
        }
        if (!matched) continue;
        char buf[64];
        snprintf(buf, sizeof(buf), "%ld/%s", port, proto);
        fw_add_port_m2(out, buf);
    }
    free_lines(lines, n);
}
static void fw_config_kv_ports_s(const char *path,
                                 const char *key,
                                 const char *proto,
                                 struct strvec *out,
                                 int mysql_sections)
{
    char *c = NULL;
    if (eng_read(RP(path), &c, NULL) != 0) return;
    int n = 0;
    char **lines = split_lines(c, &n);
    size_t kl = strlen(key);
    int in_server_section = !mysql_sections;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == ';' || !*p) continue;
        if (mysql_sections && *p == '[') {
            char sec[64] = "";
            const char *cb = strchr(p, ']');
            if (cb && (size_t)(cb - p - 1) < sizeof(sec)) {
                memcpy(sec, p + 1, (size_t)(cb - p - 1));
                sec[cb - p - 1] = '\0';
            }
            in_server_section =
                strcmp(sec, "mysqld") == 0 ||
                strcmp(sec, "mariadb") == 0 ||
                strcmp(sec, "server") == 0 ||
                strncmp(sec, "mysqld-", 7) == 0 ||
                strncmp(sec, "mariadb-", 8) == 0;
            continue;
        }
        if (!in_server_section) continue;
        if (strncasecmp(p, key, kl) != 0) continue;
        const char *q = p + kl;
        if (*q != ' ' && *q != '\t' && *q != '=') continue;
        while (*q == ' ' || *q == '\t' || *q == '=') q++;
        char tok[64]; size_t li = 0;
        while (q[li] && !strchr(" \t;#", q[li]) &&
               li < sizeof(tok) - 1) {
            tok[li] = q[li]; li++;
        }
        tok[li] = '\0';
        long v;
        const char *num = tok;
        if (!fw_parse_long(num, &v)) {
            /* squid http_port 127.0.0.1:3128 */
            const char *colon = strrchr(tok, ':');
            if (colon) num = colon + 1;
        }
        if (fw_parse_long(num, &v) && v > 0 && v < 65536) {
            char buf[64];
            snprintf(buf, sizeof(buf), "%ld/%s", v, proto);
            fw_add_port_m2(out, buf);
        }
    }
    free_lines(lines, n);
    free(c);
}
static void fw_config_kv_ports(const char *path,
                               const char *key,
                               const char *proto,
                               struct strvec *out)
{
    fw_config_kv_ports_s(path, key, proto, out, 0);
}
static void fw_nginx_listen_ports(struct strvec *out)
{
    static const char *const files[] = {
        "/etc/nginx/nginx.conf", NULL
    };
    struct strvec all = {0};
    for (int i = 0; files[i]; i++) sv_push_dup(&all, files[i]);
    static const char *const dirs[] = {
        "/etc/nginx/conf.d", "/etc/nginx/sites-enabled",
        NULL
    };
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                char *p = str_fmt("%s/%s", dirs[d], names[i]);
                sv_push_dup(&all, p);
                free(p);
                free(names[i]);
            }
            free(names);
        }
    }
    for (size_t fi = 0; fi < all.n; fi++) {
        char *c = NULL;
        if (eng_read(RP(all.v[fi]), &c, NULL) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            const char *p = lines[i];
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '#') continue;
            if (strncasecmp(p, "listen", 6) != 0) continue;
            const char *q = p + 6;
            if (*q != ' ' && *q != '\t') continue;
            while (*q == ' ' || *q == '\t') q++;
            /* [addr:]port or unix:... */
            if (strncmp(q, "unix:", 5) == 0) continue;
            char tok[128]; size_t li = 0;
            while (q[li] && !strchr(" \t;", q[li]) &&
                   li < sizeof(tok) - 1) {
                tok[li] = q[li]; li++;
            }
            tok[li] = '\0';
            const char *colon = strrchr(tok, ':');
            const char *num = colon ? colon + 1 : tok;
            long v;
            if (fw_parse_long(num, &v))
                fw_add_tcp_port(out, v);
        }
        free_lines(lines, n);
        free(c);
    }
    sv_free(&all);
}
static void fw_actual_config_ports(struct strvec *out)
{
    if (ccs_required_service_has("nginx"))
        fw_nginx_listen_ports(out);
    if (ccs_required_service_has("mysql") ||
        ccs_required_service_has("mariadb")) {
        fw_config_kv_ports_s("/etc/mysql/my.cnf", "port",
                             "tcp", out, 1);
        fw_config_kv_ports_s(
            "/etc/mysql/mariadb.conf.d/50-server.cnf",
            "port", "tcp", out, 1);
        fw_config_kv_ports_s(
            "/etc/mysql/mysql.conf.d/mysqld.cnf", "port",
            "tcp", out, 1);
    }
    if (ccs_required_service_has("postgresql")) {
        fw_config_kv_ports("/etc/postgresql/postgresql.conf",
                           "port", "tcp", out);
        /* Debian layout: /etc/postgresql/<ver>/main/ */
        char **vers = NULL; size_t nv = 0;
        if (eng_listdir(RP("/etc/postgresql"), &vers,
                        &nv) == 0) {
            for (size_t i = 0; i < nv; i++) {
                char *p = str_fmt(
                    "/etc/postgresql/%s/main/postgresql.conf",
                    vers[i]);
                fw_config_kv_ports(p, "port", "tcp", out);
                free(p);
            }
            eng_listdir_free(vers, nv);
        }
    }
    if (ccs_required_service_has("squid"))
        fw_config_kv_ports("/etc/squid/squid.conf",
                           "http_port", "tcp", out);
    if (ccs_required_service_has("redis-server") ||
        ccs_required_service_has("redis"))
        fw_config_kv_ports("/etc/redis/redis.conf", "port",
                           "tcp", out);
    if (ccs_required_service_has("openvpn")) {
        /* dl: server.conf plus server/client conf dirs;
         * default proto is UDP when unset */
        struct strvec ovpn_files = {0};
        sv_push_dup(&ovpn_files, "/etc/openvpn/server.conf");
        {
            static const char *const odirs[] = {
                "/etc/openvpn/server", "/etc/openvpn/client", NULL };
            for (int d = 0; odirs[d]; d++) {
                char **names = NULL; size_t nn = 0;
                if (eng_listdir(RP(odirs[d]), &names, &nn) == 0) {
                    for (size_t i = 0; i < nn; i++) {
                        if (!ends_with(names[i], ".conf")) continue;
                        char *path = str_fmt("%s/%s", odirs[d], names[i]);
                        sv_push_dup(&ovpn_files, path);
                        free(path);
                    }
                    eng_listdir_free(names, nn);
                }
            }
        }
        for (size_t ofi = 0; ofi < ovpn_files.n; ofi++) {
        char *c = NULL;
        if (eng_read(RP(ovpn_files.v[ofi]), &c, NULL) == 0) {
            const char *proto = "udp";
            {
                int pn = 0;
                char **pl = split_lines(c, &pn);
                for (int i = 0; i < pn; i++) {
                    const char *p = pl[i];
                    while (*p == ' ' || *p == '\t') p++;
                    if (strncmp(p, "proto", 5) == 0 &&
                        (p[5] == ' ' || p[5] == '\t')) {
                        const char *q = p + 5;
                        while (*q == ' ' || *q == '\t') q++;
                        if (strncmp(q, "tcp", 3) == 0) proto = "tcp";
                        else if (strncmp(q, "udp", 3) == 0) proto = "udp";
                    }
                }
                free_lines(pl, pn);
            }
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int i = 0; i < n; i++) {
                const char *p = lines[i];
                while (*p == ' ' || *p == '\t') p++;
                if (strncmp(p, "port", 4) == 0 &&
                    (p[4] == ' ' || p[4] == '\t')) {
                    char tok[32]; size_t li = 0;
                    const char *q = p + 4;
                    while (*q == ' ' || *q == '\t') q++;
                    while (q[li] && !strchr(" \t;#", q[li]) &&
                           li < sizeof(tok) - 1) {
                        tok[li] = q[li]; li++;
                    }
                    tok[li] = '\0';
                    long v;
                    if (fw_parse_long(tok, &v) && v > 0 &&
                        v < 65536) {
                        char buf[64];
                        snprintf(buf, sizeof(buf),
                                 "%ld/%s", v, proto);
                        fw_add_port_m2(out, buf);
                    }
                }
            }
            free_lines(lines, n);
            free(c);
        }
        }
        sv_free(&ovpn_files);
    }
}
/* deep50 A-P1-4: required services with no known port
 * mapping and no allow_ports declaration */
int ccs_fw_unknown_required(struct strvec *out)
{
    static const char *const known[] = {
        "ssh", "openssh-server", "apache2", "httpd",
        "nginx", "mysql", "mariadb", "postgresql",
        "smbd", "samba", "nfs-server", "dovecot",
        "postfix", "bind9", "named", "squid", "openvpn",
        "rsync", "cups", "isc-dhcp-server", "dhcpd",
        "slapd", "snmpd", "tftpd-hpa", "tftp", "rpcbind",
        "exim4", "exim", "telnet", "xrdp", "proftpd",
        "chrony", "ntp", "memcached", "redis-server",
        "redis", "vsftpd", NULL
    };
    /* deep51 B-P2-2: allow_ports cannot prove coverage
     * of a service with no known port mapping; unknown
     * required services stay MANUAL regardless */
    int nr = 0, bad = 0;
    char **req = ccs_required_services_list(&nr);
    for (int i = 0; i < nr; i++) {
        int is_known = 0;
        for (int k = 0; known[k]; k++)
            if (svc_name_eq_m2(req[i], known[k]))
                is_known = 1;
        if (!is_known) {
            sv_push_dup(out, req[i]);
            bad++;
        }
    }
    cfg_free_list(req, nr);
    return bad;
}

void ccs_fw_critical_ports(struct strvec *out)
{
    fw_sshd_ports(out);
    /* deep24 P1-4：Mint 上 Apache 为必需服务硬编码豁免禁用，
     * scenario 漏声明 apache2 时 UFW 关键端口同口径补
     * 80/443+Listen（unit 存在且 enabled/active 才补，
     * 未装/已停不给未声明服务开洞）。 */
    /* deep25 A-P2-3：scenario prohibited apache2 破豁免时
     * 不再为 apache 开 80/443/Listen（required 同声明时保护优先） */
    int apache_waived = ccs_apache_waived();
    int mint_apache = !apache_waived && ccs_distro_kind() == 1 &&
        unit_file_exists("apache2") &&
        (svc_enabled_state("apache2") == 1 ||
         svc_enabled_state("apache2") == 5 ||
         svc_active_state("apache2") == 1);
    /* deep29 A-P2-6：Apache Listen 只在 apache/httpd/mint_apache
     * 分支收集；仅 required nginx 时不收集残留 Apache 配置端口。 */
    if ((!apache_waived && ccs_required_service_has("apache2")) ||
        ccs_required_service_has("httpd") || mint_apache) {
        fw_apache_listen_ports(out);
        if (mint_apache) {
            fw_add_port_m2(out, "80/tcp");
            fw_add_port_m2(out, "443/tcp");
        }
    }
    if (ccs_required_service_has("postfix"))
        fw_postfix_master_ports(out);
    int nr = 0;
    char **req = ccs_required_services_list(&nr);
    static const struct { const char *svc; const char *port; } map[] = {
        {"apache2", "80/tcp"}, {"apache2", "443/tcp"},
        {"httpd", "80/tcp"}, {"httpd", "443/tcp"},
        {"nginx", "80/tcp"}, {"nginx", "443/tcp"},
        {"mysql", "3306/tcp"}, {"mariadb", "3306/tcp"},
        {"postgresql", "5432/tcp"},
        {"smbd", "445/tcp"}, {"smbd", "139/tcp"},
        {"samba", "445/tcp"}, {"samba", "139/tcp"},
        {"samba", "137/udp"}, {"samba", "138/udp"},
        {"smbd", "137/udp"}, {"smbd", "138/udp"},
        {"nfs-server", "2049/tcp"}, {"nfs-server", "111/tcp"},
        {"nfs-server", "111/udp"},
        {"dovecot", "143/tcp"}, {"dovecot", "993/tcp"},
        {"dovecot", "110/tcp"}, {"dovecot", "995/tcp"},
        {"postfix", "25/tcp"}, {"postfix", "587/tcp"},
        {"postfix", "465/tcp"},
        {"bind9", "53/udp"}, {"bind9", "53/tcp"},
        {"named", "53/udp"}, {"named", "53/tcp"},
        /* deep19 A P1-11：映射补齐（required 声明这些服务时
         * UFW 启用即封的缺项） */
        {"squid", "3128/tcp"},
        {"openvpn", "1194/udp"}, {"openvpn", "1194/tcp"},
        {"rsync", "873/tcp"},
        {"cups", "631/tcp"}, {"cups", "631/udp"},
        {"isc-dhcp-server", "67/udp"},
        {"dhcpd", "67/udp"},
        {"slapd", "389/tcp"}, {"slapd", "636/tcp"},
        {"snmpd", "161/udp"},
        {"tftpd-hpa", "69/udp"}, {"tftp", "69/udp"},
        {"rpcbind", "111/tcp"}, {"rpcbind", "111/udp"},
        {"exim4", "25/tcp"}, {"exim4", "587/tcp"},
        {"dovecot", "4190/tcp"},
        {"telnet", "23/tcp"},
        {"xrdp", "3389/tcp"},
        /* vsftpd 端口由 vsftpd.conf 实际 listen_port 决定，不入映射 */
        {"proftpd", "21/tcp"},
        {"chrony", "123/udp"}, {"ntp", "123/udp"},
        {"memcached", "11211/tcp"},
        {"redis-server", "6379/tcp"}, {"redis", "6379/tcp"},
        {NULL, NULL}
    };
    for (int i = 0; i < nr; i++)
        for (int m = 0; map[m].svc; m++) {
            if (apache_waived && svc_name_eq_m2(map[m].svc, "apache2"))
                continue;
            if (svc_name_eq_m2(req[i], map[m].svc))
                fw_add_port_m2(out, map[m].port);
        }
    cfg_free_list(req, nr);
    if (ccs_vsftpd_wanted()) {
        long ctrl = fw_vsftpd_conf_long("listen_port");
        fw_add_tcp_port(out, ctrl > 0 ? ctrl : 21);
        long lo, hi;
        fw_vsftpd_pasv_range(&lo, &hi);
        char buf[64];
        snprintf(buf, sizeof(buf), "%ld:%ld/tcp", lo, hi);
        fw_add_port_m2(out, buf);
    }
    /* deep50 A-P1-4: actual config ports + live listen
     * sockets of required services (non-sandbox only) */
    fw_actual_config_ports(out);
    if (!in_sandbox()) {
        int nrq = 0;
        char **rq = ccs_required_services_list(&nrq);
        if (rq && nrq > 0) {
            const char *ssav[] = {"ss", "-tulnpH", NULL};
            EngResult sr = eng_shell_argv(ssav);
            if (sr.out && !sr.truncated)
                ccs_fw_ports_from_ss_text(sr.out, rq, nrq,
                                          out);
            eng_result_free(&sr);
        }
        cfg_free_list(rq, nrq);
    }
    int np = 0;
    char **ports = cfg_get_list("linux.firewall", "allow_ports", &np);
    for (int i = 0; i < np; i++) fw_add_port_m2(out, ports[i]);
    cfg_free_list(ports, np);
}

/* E-P1-5：方向与来源都须核对。"22/tcp ALLOW OUT Anywhere" 不是
 * 入站放行；"ALLOW IN 192.168.1.0/24" 来源受限，计分器从其他
 * 网段连接仍被拒，只算 restricted 不算已放行。ufw status 行形如
 * "22/tcp  ALLOW IN  Anywhere" / "22/tcp (v6)  ALLOW IN  Anywhere (v6)"。
 * deep31 A-P1-5：双族判定——v6-only ALLOW 不算放行（IPv4 计分
 * 连接仍被拒）；status 存在任何 (v6) 规则时关键端口须 v4+v6
 * 双放行（IPV6=no 无 v6 行时 v4-only 算完整）；LIMIT 不计 deny；
 * app profile（Apache/OpenSSH 等）映射端口、裸端口 80 匹配
 * 80/tcp 与 80/udp、interface-specific（on eth0）算 restricted、
 * 来源 0.0.0.0/0 算 v4 Anywhere、::/0 算 v6 Anywhere。 */
struct ufw_line {
    int match;       /* To 字段命中目标端口 */
    int v6;          /* 该行属 IPv6 族 */
    int action;      /* 1=ALLOW 2=DENY/REJECT 3=LIMIT */
    int anywhere;    /* 来源 Anywhere（含 0.0.0.0/0、::/0） */
    int restricted;  /* 来源受限或 interface-specific */
};
static int ufw_target_port(const char *rule, char *target, size_t tsz)
{
    const char *p = rule;
    while (*p && *p != ' ' && *p != '\t') p++;
    while (*p == ' ' || *p == '\t') p++;
    const char *st = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (p == st) return 0;
    snprintf(target, tsz, "%.*s", (int)(p - st), st);
    return 1;
}
/* app profile 名 -> 覆盖的端口集（ufw app list 常见项） */
static int ufw_profile_covers(const char *to, const char *target)
{
    static const struct { const char *name; const char *ports[4]; } prof[] = {
        {"Apache", {"80/tcp", NULL}},
        {"Apache Secure", {"443/tcp", NULL}},
        {"Apache Full", {"80/tcp", "443/tcp", NULL}},
        {"OpenSSH", {"22/tcp", NULL}},
        {"WWW", {"80/tcp", NULL}},
        {"WWW Secure", {"443/tcp", NULL}},
        {"WWW Full", {"80/tcp", "443/tcp", NULL}},
        {"CUPS", {"631/tcp", "631/udp", NULL}},
        {"Samba", {"137/udp", "138/udp", "139/tcp", "445/tcp"}},
        {"Postfix", {"25/tcp", NULL}},
        {"Dovecot IMAP", {"143/tcp", "993/tcp", NULL}},
        {"Dovecot POP3", {"110/tcp", "995/tcp", NULL}},
        {"Bind9", {"53/tcp", "53/udp", NULL}},
        {"NFS", {"2049/tcp", NULL}},
        {NULL, {NULL}}
    };
    for (int i = 0; prof[i].name; i++) {
        if (strcasecmp(to, prof[i].name) != 0) continue;
        for (int j = 0; prof[i].ports[j]; j++)
            if (strcmp(prof[i].ports[j], target) == 0) return 1;
        return 0;
    }
    return 0;
}
static int ufw_to_matches(const char *to, const char *target)
{
    if (strcmp(to, target) == 0) return 1;
    /* 裸端口 "80" 同时覆盖 tcp/udp */
    char bare[64];
    snprintf(bare, sizeof(bare), "%s", target);
    char *slash = strchr(bare, '/');
    if (slash) {
        *slash = '\0';
        if (strcmp(to, bare) == 0) return 1;
    }
    /* 目标裸端口时 "80/tcp" 行也算命中 tcp 面 */
    if (!strchr(target, '/')) {
        char cand[80];
        snprintf(cand, sizeof(cand), "%s/tcp", target);
        if (strcmp(to, cand) == 0) return 1;
    }
    return ufw_profile_covers(to, target);
}
/* 解析一行 status；返回 1 表示是规则行（action 已填）。 */
static int ufw_parse_line(const char *line, const char *target,
                          struct ufw_line *out)
{
    memset(out, 0, sizeof(*out));
    char toks[12][64];
    int nt = 0;
    const char *p = line;
    while (*p && nt < 12) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        snprintf(toks[nt], sizeof(toks[nt]), "%.*s", (int)(p - st), st);
        nt++;
    }
    /* 找 action token（后跟 IN） */
    int ai = -1;
    for (int i = 1; i + 1 < nt; i++) {
        if (strcmp(toks[i + 1], "IN") != 0) continue;
        if (strcmp(toks[i], "ALLOW") == 0) { out->action = 1; ai = i; break; }
        if (strcmp(toks[i], "DENY") == 0 ||
            strcmp(toks[i], "REJECT") == 0) { out->action = 2; ai = i; break; }
        if (strcmp(toks[i], "LIMIT") == 0) { out->action = 3; ai = i; break; }
    }
    if (ai < 0) return 0;
    /* To 字段 = action 前 token（剥 (v6)/on <iface>） */
    char to[800] = ""; /* 12 token x 64 上限，防截断警告 */
    int iface = 0;
    for (int i = 0; i < ai; i++) {
        if (strcmp(toks[i], "(v6)") == 0) { out->v6 = 1; continue; }
        if (strcmp(toks[i], "on") == 0) { iface = 1; continue; }
        if (iface == 1) { iface = 2; continue; } /* 接口名 */
        size_t tl = strlen(to);
        snprintf(to + tl, sizeof(to) - tl, "%s%s",
                 to[0] ? " " : "", toks[i]);
    }
    out->match = ufw_to_matches(to, target);
    /* From 字段 */
    const char *from = (ai + 2 < nt) ? toks[ai + 2] : "";
    if (ai + 3 < nt && strcmp(toks[ai + 3], "(v6)") == 0) out->v6 = 1;
    if (strcmp(from, "Anywhere") == 0) out->anywhere = 1;
    else if (strcmp(from, "0.0.0.0/0") == 0) { out->anywhere = 1; out->v6 = 0; }
    else if (strcmp(from, "::/0") == 0) { out->anywhere = 1; out->v6 = 1; }
    if (iface) { out->anywhere = 0; out->restricted = 1; }
    else if (!out->anywhere) out->restricted = 1;
    return 1;
}
int ccs_ufw_rule_present(const char *status, const char *rule,
                         int *restricted_out)
{
    if (restricted_out) *restricted_out = 0;
    if (!status || !rule) return 0;
    char target[64] = "";
    if (!ufw_target_port(rule, target, sizeof(target))) return 0;
    int n = 0;
    char **lines = split_lines(status, &n);
    int has_v6 = 0, allow4 = 0, allow6 = 0;
    for (int i = 0; i < n; i++) {
        if (strstr(lines[i], "(v6)")) has_v6 = 1;
        struct ufw_line ul;
        if (!ufw_parse_line(lines[i], target, &ul)) continue;
        if (!ul.match || ul.action != 1) continue;
        if (ul.anywhere) {
            if (ul.v6) allow6 = 1; else allow4 = 1;
        } else if (restricted_out) *restricted_out = 1;
    }
    free_lines(lines, n);
    if (!allow4) return 0; /* v6-only 不算放行 */
    if (has_v6 && !allow6) return 0;
    return 1;
}

/* deep19 A P1-11 + deep31 A-P1-5：同族 DENY/REJECT 排在该族
 * 首个 ALLOW 之前、或某族有 DENY 无 ALLOW 而另一族有 ALLOW
 * （需 insert 1 补该族）时返回 1。LIMIT 不计 deny。 */
int ccs_ufw_deny_before_allow(const char *status, const char *rule)
{
    if (!status || !rule) return 0;
    char target[64] = "";
    if (!ufw_target_port(rule, target, sizeof(target))) return 0;
    int n = 0;
    char **lines = split_lines(status, &n);
    int deny[2] = {0, 0}, allow[2] = {0, 0}, blocked = 0;
    for (int i = 0; i < n; i++) {
        struct ufw_line ul;
        if (!ufw_parse_line(lines[i], target, &ul)) continue;
        if (!ul.match || !ul.anywhere) continue;
        int fam = ul.v6 ? 1 : 0;
        if (ul.action == 2) deny[fam] = 1;
        else if (ul.action == 1) {
            if (deny[fam]) blocked = 1;
            allow[fam] = 1;
        }
        /* LIMIT（action 3）不计 deny、不算 allow */
    }
    free_lines(lines, n);
    if (blocked) return 1;
    for (int f = 0; f < 2; f++)
        if (deny[f] && !allow[f] && allow[1 - f]) return 1;
    if ((deny[0] || deny[1]) && !allow[0] && !allow[1]) return 1;
    return 0;
}

/* ================= 1. required_services 必需服务正向验证 =================
 * 设计 §3.3：对 [scenario] required_services 声明的必需服务做
 * “已安装+enabled+active”正向验证（与 services_strict 的“多余服务”
 * 语义分离）。未声明（scenario 与 EV 均无）WARN 未验证（A-P1-5）；只读优先，fix 只排队 ENABLE/START，
 * 绝不默认 RESTART/STOP/KILL 关键服务。
 * difficulty: base。fix_tier 建议：cp-core（必需服务保活是满分防线，
 * 与 §7.5 Chromium 必需软件正向保护同理）。 */
/* deep19 A P2-7：socket 激活放行只对已知 socket 模型
 * （ssh/cups 本体 inactive 是正常形态）；其余服务 socket
 * 监听但本体 inactive 时，计分器查 service active 仍扣分，
 * 不得 PASS 放行。 */
static int svc_socket_model_known(const char *svc)
{
    char canon[128];
    ccs_svc_canonical(svc, canon, sizeof(canon));
    return strcmp(canon, "ssh") == 0 || strcmp(canon, "cups") == 0;
}
static int scan_required_services(struct findings *out)
{
    int n = 0;
    char **list = required_list_fallback("required_services", "required_services",
                                         "required_services", &n);
    if (!list || n == 0) {
        if (ccs_scenario_key_present_trusted("required_services"))
            findings_add(out, F_PASS, "required_services 已显式声明为空（无必需服务，baked 预声明不生效）");
        else
            findings_add(out, F_WARN, "未声明 required_services（scenario 未声明时 EV 预声明不生效），必需服务存活未验证；请对照 ReadMe 声明");
        cfg_free_list(list, n);
        return 0;
    }
    /* deep18 B 速度：required 本体+socket 伴随一次 systemctl
     * show 批量预取（epoch 内缓存与 deny/strict 共享）。 */
    {
        char **units = xmalloc((size_t)(2 * n) * sizeof(char *));
        char (*socks)[128] = xmalloc((size_t)n * sizeof(*socks));
        for (int i = 0; i < n; i++) {
            units[2 * i] = list[i];
            svc_socket_name(list[i], socks[i], sizeof(socks[i]));
            units[2 * i + 1] = socks[i];
        }
        ccs_svc_state_prefetch(units, 2 * n);
        free(socks);
        free(units);
    }
    for (int i = 0; i < n; i++) {
        const char *svc = list[i];
        /* 已安装只凭 unit 文件/init 脚本判定：eng_service 的 IS_ENABLED 在
         * 旧版 systemctl 上对不存在的 unit 也返回“未启用”，不能据此反推已安装。 */
        int installed = unit_file_exists(svc);
        int sock_exists = 0;
        int sock_ok = svc_socket_ok(svc, &sock_exists);
        if (!installed && !sock_exists) {
            /* deep23：DM 未装只 audit 明示，fix 绝不自动装
             * DM（切 DM 锁死），须人工按 ReadMe 处理。 */
            findings_add(out, F_FAIL, "必需服务 %s 未安装（无 unit 文件/init 脚本%s）%s",
                         svc, unit_mask_link_only(svc)
                             ? "，只剩 mask 链接，包已删/未装" : "",
                         txn_dm_pkg_forbidden(svc)
                             ? "；display manager 不自动安装（防切 DM 锁死），请人工确认 ReadMe 的 DM 要求"
                             : "");
            continue;
        }
        int en = svc_enabled_state(svc);
        if (sock_ok && en != 3 && en != 4 && svc_socket_model_known(svc)) {
            char sock[128];
            svc_socket_name(svc, sock, sizeof(sock));
            findings_add(out, F_PASS,
                         "必需服务 %s：socket 激活（%s 已启用且监听，连接时拉起服务）",
                         svc, sock);
            continue;
        }
        if (sock_ok && en != 3 && en != 4 && !svc_socket_model_known(svc) &&
            svc_active_state(svc) != 1) {
            /* P2-7：非已知 socket 模型本体未运行不放行 */
            findings_add(out, F_WARN,
                         "必需服务 %s：socket 已监听但服务本体未运行，"
                         "非 ssh/cups socket 模型，计分器查 service "
                         "active 可能扣分，fix 将拉起本体", svc);
            continue;
        }
        int ac = svc_active_state(svc);
        if (en == 2 && ac == 1) {
            findings_add(out, F_PASS, "必需服务 %s：static 单元正在运行（static 不能 enable，active 即达标）", svc);
            continue;
        }
        if (en == 3)
            findings_add(out, F_FAIL, "必需服务 %s 已被 masked（屏蔽），须先 unmask 再启用", svc);
        else if (en == 4)
            findings_add(out, F_FAIL, "必需服务 %s 已被 masked-runtime（运行时屏蔽），须 unmask --runtime 再启用", svc);
        else if (en == 5)
            findings_add(out, F_FAIL, "必需服务 %s 仅 enabled-runtime（非持久启用，重启即丢），须 enable 持久化", svc);
        else if (en == 0)
            findings_add(out, F_FAIL, "必需服务 %s 已安装但未启用", svc);
        else if (en < 0)
            findings_add(out, F_WARN, "必需服务 %s 启用状态无法查询（无 systemd 运行时/查询失败），请人工确认已启用", svc);
        if (ac == 0)
            /* deep11 建议16：文案按 en 状态，不再 disabled/masked 时
             * 仍写「已启用但未运行」自相矛盾。 */
            findings_add(out, F_FAIL, "必需服务 %s 未运行（启用状态：%s）", svc,
                         en == 1 ? "已启用" : en == 3 ? "masked" :
                         en == 4 ? "masked-runtime" :
                         en == 5 ? "enabled-runtime" :
                         en == 2 ? "static" : en == 0 ? "未启用" : "未知");
        else if (ac < 0)
            findings_add(out, F_WARN, "必需服务 %s 运行状态无法查询（无 systemd 运行时/查询失败），请人工确认正在运行", svc);
        else if (en == 1)
            findings_add(out, F_PASS, "必需服务 %s：已安装、已启用、正在运行", svc);
    }
    cfg_free_list(list, n);
    return 0;
}


/* deep26 B-P1-8：required_services 执行期重判回调——同批
 * 装包/前置项执行后 unit/en/ac/socket 状态已变，排队期
 * 快照会漏 unmask/enable 或误排。回调现查现拉起并 validate；
 * DM 只读 validate。 */
struct reqsvc_ctx { char *svc; int can_install; int dm; };
static void reqsvc_ctx_free(void *p)
{
    struct reqsvc_ctx *c = p;
    if (c) { free(c->svc); free(c); }
}
static int reqsvc_cb(void *vctx, char *reason, size_t reason_sz)
{
    struct reqsvc_ctx *c = vctx;
    const char *root = ccs_audit_root();
    if (root && *root) return 0;
    const char *svc = c->svc;
    /* deep34 B-P2-8：回调直调 eng_service 前过中央 SVC
     * 判定（danger unit 不得借保活回调拉起）。 */
    if (!c->dm && txn_svc_op_forbidden(ENGSVC_START, svc)) {
        snprintf(reason, reason_sz,
                 "required_services MANUAL：%s 为 danger unit，中央防线拒绝变更",
                 svc);
        return -1; /* deep42 B-P2-1: MANUAL counts partial */
    }
    if (c->dm) {
        /* deep27 A-P1-6：核声明 DM 本体 active + 链接目标 +
         * enabled，任一 DM active 不再掩盖装错 DM。 */
        char link[128] = "";
        (void)ccs_dm_link_target(link, sizeof(link));
        return ccs_dm_validate_decide(svc, svc_active_state(svc) == 1,
                                      svc_enabled_state(svc), link,
                                      reason, reason_sz);
    }
    int sock_exists = 0;
    int sock_ok = svc_socket_ok(svc, &sock_exists);
    int en = svc_enabled_state(svc);
    if (sock_ok && en != 3 && en != 4 && svc_socket_model_known(svc))
        return 0;
    if (sock_ok && en != 3 && en != 4 && !svc_socket_model_known(svc)) {
        /* deep50 A-P1-3: non-known socket model needs
         * persistent ENABLE, not START only */
        if (en == 0 || en == 5 || en < 0)
            eng_service(ENGSVC_ENABLE, svc, NULL);
        if (svc_active_state(svc) != 1)
            eng_service(ENGSVC_START, svc, NULL);
    } else if (!unit_file_exists(svc) && !sock_exists) {
        if (!c->can_install) {
            snprintf(reason, reason_sz,
                     "required_services MANUAL：%s 执行期仍未安装且不可自动装包",
                     svc);
            return -1; /* deep42 B-P2-1 */
        }
        if (unit_mask_link_only(svc))
            eng_service(ENGSVC_UNMASK, svc, NULL);
        /* deep37 B-P2：masked+static 只 START 不 enable */
        if (svc_enabled_state(svc) != 2)
            eng_service(ENGSVC_ENABLE, svc, NULL);
        eng_service(ENGSVC_START, svc, NULL);
    } else if (sock_exists && !unit_file_exists(svc)) {
        char sock[128];
        svc_socket_name(svc, sock, sizeof(sock));
        int sen = ccs_svc_unmask_all(sock);
        if ((sen == 3 || sen == 4 || sen == 0 || sen == 5 ||
             sen < 0) && sen != 2)
            eng_service(ENGSVC_ENABLE, sock, NULL);
        if (svc_active_state(sock) != 1)
            eng_service(ENGSVC_START, sock, NULL);
    } else {
        char unit[128];
        svc_unit_name(svc, unit, sizeof(unit));
        if (en == 3 || en == 4) {
            int enu = ccs_svc_unmask_all(unit);
            /* masked+static unmask 后重查，static 只
             * START 不 enable */
            if (enu != 2)
                eng_service(ENGSVC_ENABLE, unit, NULL);
        } else if (en == 0 || en == 5 || en < 0) {
            eng_service(ENGSVC_ENABLE, unit, NULL);
        }
        if (svc_active_state(svc) != 1)
            eng_service(ENGSVC_START, unit, NULL);
    }
    /* deep31 A-P2-5：ok 须 (enabled 或 static) + active；
     * socket 模型只限 ssh/cups（与 scan 同口径，旧口径任意
     * socket_ok 假收敛、disabled+active 也假收敛）。 */
    int sock2 = 0;
    ccs_svc_state_cache_invalidate(svc);
    int en2 = svc_enabled_state(svc);
    int ok = ((en2 == 1 || en2 == 2) &&
              svc_active_state(svc) == 1) ||
             (svc_socket_model_known(svc) &&
              svc_socket_ok(svc, &sock2) && en2 != 3 && en2 != 4);
    if (!ok)
        snprintf(reason, reason_sz,
                 "required_services 执行期重判后 %s 仍未达标"
                 "（active=%d enabled_state=%d，UNMASK/ENABLE "
                 "失败计 partial）",
                 svc, svc_active_state(svc), en2);
    return ok ? 0 : -1;
}
/* deep38 B-P2-6：保活执行期重判回调（clamav/vsftpd 同
 * reqsvc 口径）。排队期状态会漂移且 masked 掩盖底层
 * static：执行期 unmask 后重查，static 省略 ENABLE
 * （enable 必失败），disabled/未知补 ENABLE，已
 * enabled 不重复；active 时按 reload_if_active 重载
 * （vsftpd 配置生效）或不动（clamav），inactive START。 */
struct svc_keepalive_ctx { char *svc; int reload_if_active; };
static void svc_keepalive_ctx_free(void *v)
{
    struct svc_keepalive_ctx *c = v;
    if (c) { free(c->svc); free(c); }
}
static int svc_keepalive_cb(void *vctx, char *reason, size_t reason_sz)
{
    struct svc_keepalive_ctx *c = vctx;
    if (in_sandbox()) return 0;
    if (txn_svc_op_forbidden(ENGSVC_START, c->svc)) {
        snprintf(reason, reason_sz,
                 "保活 MANUAL：%s 为 danger unit，中央防线拒绝变更",
                 c->svc);
        return -1; /* deep42 B-P2-1 */
    }
    int en = ccs_svc_unmask_all(c->svc);
    if (en == 3 || en == 4) {
        snprintf(reason, reason_sz,
                 "保活 MANUAL：%s masked%s 且 unmask "
                 "未解除，计 partial",
                 c->svc, en == 4 ? "-runtime" : "");
        return -1;
    }
    if (en == 0 || en == 5 || en < 0)
        eng_service(ENGSVC_ENABLE, c->svc, NULL);
    /* en==2 static 省略 ENABLE；en==1 已启用不重复 */
    if (svc_active_state(c->svc) == 1) {
        if (c->reload_if_active &&
            eng_service(ENGSVC_RELOAD, c->svc, NULL) != 0) {
            snprintf(reason, reason_sz,
                     "保活：%s reload 失败（配置可能未生效）", c->svc);
            return -1;
        }
    } else {
        eng_service(ENGSVC_START, c->svc, NULL);
    }
    /* deep39 B-P1-8：UNMASK/ENABLE 失败复查 enabled
     * state——active 但仍 masked/disabled/未知计 partial
     * （下次开机即丢），static/enabled 才达标 */
    ccs_svc_state_cache_invalidate(c->svc);
    int en2 = svc_enabled_state(c->svc);
    /* deep45 B-P2-8: socket-activated model counts;
     * deep47 B-P2-4: same calibre as required path -
     * masked (en2==3) or unknown socket model does not
     * count, and an unmet reload need is not success */
    {
        int sock_exists = 0;
        if (svc_active_state(c->svc) != 1 &&
            svc_socket_ok(c->svc, &sock_exists) && sock_exists &&
            en2 != 3 && en2 != 4 && svc_socket_model_known(c->svc)) {
            if (c->reload_if_active) {
                snprintf(reason, reason_sz,
                         "保活：%s 仅 socket 激活且 reload 需求"
                         "未满足（计 partial）", c->svc);
                return -1;
            }
            return 0;
        }
    }
    if (svc_active_state(c->svc) != 1) {
        snprintf(reason, reason_sz,
                 "保活执行期重判后 %s 仍未 active", c->svc);
        return -1;
    }
    if (en2 != 1 && en2 != 2) {
        snprintf(reason, reason_sz,
                 "保活：%s 已 active 但 enabled_state=%d"
                 "（UNMASK/ENABLE 未生效，计 partial）",
                 c->svc, en2);
        return -1;
    }
    return 0;
}
int ccs_queue_svc_keepalive_recheck(struct txn *t, const char *svc,
                                    int reload_if_active,
                                    int finally_flag)
{
    struct svc_keepalive_ctx *kc = xmalloc(sizeof(*kc));
    kc->svc = xstrdup(svc);
    kc->reload_if_active = reload_if_active;
    char desc[192];
    snprintf(desc, sizeof(desc),
             "unmask 后启用服务 %s exec-recheck", svc);
    int before = txn_action_count(t);
    if (txn_queue_callback(t, svc_keepalive_cb, kc,
                           svc_keepalive_ctx_free, desc, 0) != 0) {
        svc_keepalive_ctx_free(kc);
        return -1;
    }
    if (txn_action_count(t) == before + 1) {
        (void)txn_mark_last_independent(t, before + 1);
        if (finally_flag)
            (void)txn_mark_last_finally(t, before + 1);
    }
    return 0;
}
static int fix_required_services(struct txn *t)
{
    /* deep23 收尾残余 1：scenario 已注入但未声明
     * required_services 时，baked 预声明（ssh/postfix/
     * apache2）只作 scan/保护参考，不驱动安装/启用/启动
     * （声明什么修什么；collector 已要求必填，此为工具层
     * 兜底）。无 scenario 时保留 CP 分组优化口径。 */
    if (ccs_scenario_any_declared() &&
        !ccs_scenario_key_present_trusted("required_services")) {
        ccs_fix_skip_reason_set(
            "required_services audit-only：scenario 未声明 "
            "required_services，baked 预声明不驱动安装/启用；"
            "请对照 ReadMe 在 scenario 声明后重跑");
        return 2;
    }
    int queued = 0;
    int n = 0;
    char **list = required_list_fallback("required_services", "required_services",
                                         "required_services", &n);
    if (!list || n == 0) { cfg_free_list(list, n); return 2; }
    /* deep18 B 速度：装包合并——缺失必需服务先收集、映射包名
     * （smbd->samba、nfs-server->nfs-kernel-server、ssh->
     * openssh-server，ccs_svc_pkg_for 唯一表）去重后一次
     * pkg_install（旧逐服务装包，每包一次 apt update+install）。
     * deep14 B 门不变：cp 画像才容错装包，非 cp 不盲装。 */
    int can_install = ccs_destructive_gate_class("software") &&
                      eng_probe()->pkg == PKG_APT;
    struct strvec missing_pkgs = {0};
    if (can_install) {
        for (int i = 0; i < n; i++) {
            /* deep23：DM 绝不自动安装（切 DM 锁死），audit-only */
            if (txn_dm_pkg_forbidden(list[i])) continue;
            int sock_exists = 0;
            (void)svc_socket_ok(list[i], &sock_exists);
            if (unit_file_exists(list[i]) || sock_exists) continue;
            const char *pkg = ccs_svc_pkg_for(list[i]);
            if (txn_dm_pkg_forbidden(pkg)) continue;
            int dup = 0;
            for (size_t j = 0; j < missing_pkgs.n; j++)
                if (strcmp(missing_pkgs.v[j], pkg) == 0) dup = 1;
            if (!dup) sv_push_dup(&missing_pkgs, pkg);
        }
        if (missing_pkgs.n) {
            const char *ldd = cfg_get("core", "local_deb_dir");
            /* deep19 A P1-1/P1-2/P1-9：守卫装包（执行期模拟+
             * 逐包容错）；force=1：unit 缺失但包已装时重装
             * 恢复 unit 文件是修复动作。mask 残留同走此路
             * （unit_file_exists 已排除 mask 链接）。 */
            if (ccs_queue_pkg_install_guarded(
                    t, (const char *const *)missing_pkgs.v,
                    (int)missing_pkgs.n, (ldd && *ldd) ? ldd : NULL,
                    1, 1) > 0)
                queued = 1;
        }
    }
    sv_free(&missing_pkgs);
    for (int i = 0; i < n; i++) {
        const char *svc = list[i];
        /* 排队门控：已收敛不排回调（fix 返回 2 口径不变）；
         * 未收敛/装包后由回调执行期重判。 */
        {
            int sock_exists0 = 0;
            int sock_ok0 = svc_socket_ok(svc, &sock_exists0);
            int en0 = svc_enabled_state(svc);
            int ac0 = svc_active_state(svc);
            int need;
            if (txn_dm_pkg_forbidden(svc)) {
                /* deep27 A-P1-6：active 但 disabled/masked、或
                 * 链接指向别的 DM 时也排 validate 回调计
                 * MANUAL partial，不再静默返回 2。 */
                char link0[128] = "";
                int link_bad = ccs_dm_link_target(link0, sizeof(link0)) &&
                    ccs_dm_validate_decide(svc, 1, 1, link0,
                                           NULL, 0) != 0;
                need = ac0 != 1 || en0 == 0 || en0 == 3 ||
                       en0 == 4 || en0 == 5 || link_bad;
            }
            else if (sock_ok0 && en0 != 3 && en0 != 4 &&
                     svc_socket_model_known(svc))
                need = 0;
            else if (!unit_file_exists(svc) && !sock_exists0)
                /* deep31 A-P2-5：缺失且不可装也排回调计
                 * MANUAL reason，不再静默不排假收敛 */
                need = 1;
            else
                need = !(en0 == 1 || en0 == 2) || ac0 != 1 ||
                       en0 == 3 || en0 == 4;
            if (!need) continue;
        }
        struct reqsvc_ctx *kc = xmalloc(sizeof(*kc));
        kc->svc = xstrdup(svc);
        kc->can_install = can_install;
        kc->dm = txn_dm_pkg_forbidden(svc);
        char desc[192];
        if (kc->dm)
            snprintf(desc, sizeof(desc),
                     "required-svc dm validate-only exec-recheck");
        else
            snprintf(desc, sizeof(desc),
                     "unmask 后启用服务 %s exec-recheck", svc);
        /* deep27 A-P1-2：每服务回调独立提交——单服务失败只计
         * partial，不中止其余关键服务、不整项回滚（旧口径靠前
         * 服务失败时靠后 ssh/apache2 永远拿不到 enable/start）。 */
        int before = txn_action_count(t);
        if (txn_queue_callback(t, reqsvc_cb, kc, reqsvc_ctx_free,
                               desc, 0) == 0) {
            if (txn_action_count(t) == before + 1) {
                (void)txn_mark_last_independent(t, before + 1);
                /* deep45 B-P2-8: finally recheck after
                 * any later apt install in this txn */
                (void)txn_mark_last_finally(t, before + 1);
            }
            queued = 1;
        } else
            reqsvc_ctx_free(kc);
    }
    cfg_free_list(list, n);
    return queued ? 0 : 2;
}


/* ================= 2. required_software 必需软件正向验证 =================
 * 设计 §3.3：对 [scenario] required_software 声明的必需软件做“已安装”
 * 正向验证（与 prohibited_software 的“禁用软件”语义分离；B2：此前
 * 注册表无此项，M7 步骤 09 的 --only required_software 直接退出 1）。
 * 未声明（scenario 与 EV 均无）WARN 未验证（A-P1-5，与 required_services 同款）。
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
    char **list = required_list_fallback("required_software", "required_software",
                                         "required_software", &n);
    if (!list || n == 0) {
        if (ccs_scenario_key_present_trusted("required_software"))
            findings_add(out, F_PASS, "required_software 已显式声明为空（无必需软件，baked 预声明不生效）");
        else
            findings_add(out, F_WARN, "未声明 required_software（scenario 未声明时 EV 预声明不生效），必需软件未验证；请对照 ReadMe 声明");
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
    /* 残余 1 同口径：scenario 已注入但未声明
     * required_software 时 baked chromium 不驱动安装。 */
    if (ccs_scenario_any_declared() &&
        !ccs_scenario_key_present_trusted("required_software")) {
        ccs_fix_skip_reason_set(
            "required_software audit-only：scenario 未声明 "
            "required_software，baked 预声明不驱动安装；"
            "请对照 ReadMe 在 scenario 声明后重跑");
        return 2;
    }
    /* deep14 B：cp 画像下声明的必需软件缺失容错装包（Chromium
     * 删除惩罚面）；非 cp 仍不自动装。 */
    if (!ccs_destructive_gate_class("software") || eng_probe()->pkg != PKG_APT) return 2;
    int n = 0, queued = 0;
    char **list = required_list_fallback("required_software", "required_software",
                                         "required_software", &n);
    /* deep18 B 速度：缺失包合并一次装包（旧逐包 apt） */
    struct strvec missing = {0};
    for (int i = 0; i < n; i++)
        if (!pkg_installed(list[i])) sv_push_dup(&missing, list[i]);
    if (missing.n) {
        const char *ldd = cfg_get("core", "local_deb_dir");
        if (ccs_queue_pkg_install_guarded(
                t, (const char *const *)missing.v, (int)missing.n,
                (ldd && *ldd) ? ldd : NULL, 1, 0) > 0)
            queued = 1;
    }
    sv_free(&missing);
    cfg_free_list(list, n);
    return queued ? 0 : 2;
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
    /* A-P2-8/9：空 shell 默认 /bin/sh 可登录；basename 精确判定
     *（/usr/bin/falsey 类不算 nologin）。 */
    if (!sh || !*sh) return 0;
    const char *base = strrchr(sh, '/');
    base = base ? base + 1 : sh;
    return strcmp(base, "nologin") == 0 || strcmp(base, "false") == 0 ||
           strcmp(base, "sync") == 0 || strcmp(base, "shutdown") == 0 ||
           strcmp(base, "halt") == 0;
}

/* deep14：min age 期望仅来自 CP 画像 EV 或显式配置；无期望
 * 返回 -1（非 CP 画像保持原值，不判不 sync）。 */
static long min_days_expected(void)
{
    const char *v = profile_expected_value("user_password_age", "min_days");
    if (v && *v) {
        char *e = NULL;
        long x = strtol(v, &e, 10);
        if (e != v && x >= 0) return x;
    }
    long c = cfg_get_int("linux.password_age", "min_days", -1);
    return c >= 0 ? c : -1;
}
/* deep16 A-P1-3：reset_last_change 同意通道——config/EV 旧路 +
 * scenario 新键 reset_last_change=true（全局）或
 * reset_last_change_users=<名单>（逐用户）。scenario 是现场
 * 操作员唯一可达通道（cp 画像不设 EV、baked 钉死 config）。 */
static int reset_last_change_consent(const char *user)
{
    if (cfg_get_bool("linux.password_age", "reset_last_change", 0))
        return 1;
    const char *ev = profile_expected_value("user_password_age",
                                            "reset_last_change");
    if (ev && (strcmp(ev, "true") == 0 || strcmp(ev, "1") == 0))
        return 1;
    /* deep27 同类：baked 来源 scenario 同意不算当轮同意 */
    if (ccs_scenario_key_present_trusted("reset_last_change") &&
        cfg_get_bool("scenario", "reset_last_change", 0))
        return 1;
    if (user && ccs_scenario_key_present_trusted(
                    "reset_last_change_users")) {
        int n = 0;
        char **list = cfg_get_list("scenario",
                                   "reset_last_change_users", &n);
        int hit = 0;
        for (int i = 0; i < n; i++)
            if (strcmp(list[i], user) == 0) hit = 1;
        cfg_free_list(list, n);
        if (hit) return 1;
    }
    return 0;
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
        long uid = m2_strtol_strict(uid_s, -1);
        if (shell_is_nologin(shell)) continue;          /* 不可登录 shell 跳过 */
        if (uid == 0) continue;                         /* root 单独口径 */
        if (uid < 1000) {
            /* deep26 A-P1-7：uid<1000 可登录且口令未锁 = 隐藏
             * 管理员面，纳入 aging；锁定系统账户跳过。 */
            char pf0[256];
            if (!shadow_field_for(sh, user, 1, pf0, sizeof(pf0)) ||
                !pf0[0] || pf0[0] == '!' || strcmp(pf0, "*") == 0)
                continue;
        }
        char pwfield[256];
        if (!shadow_field_for(sh, user, 1, pwfield, sizeof(pwfield))) {
            findings_add(out, F_WARN, "用户 %s 在 /etc/shadow 中无记录", user);
            bad++;
            nusers++;
            continue;
        }
        /* A-P2-4：锁定不跳过 max 判定（AK 查 max 字段与锁定无关）；
         * 锁定用户只判 max，不判年龄超龄。 */
        int locked = pwfield[0] == '!' || strcmp(pwfield, "*") == 0;
        nusers++;
        /* deep18 A P2：inactive/expire 是真实锁因，只看 max 会
         * 误判"策略正确但登不上"。expire 到期=账户过期；
         * last+max+inactive 到期=非活动锁定。fix 不自动清除
         * （可能为管理员停用），MANUAL 确认后 chage -E/-I。 */
        {
            char inact_s[32], expire_s[32], last0_s[32], max0_s[32];
            int has_inact = shadow_field_for(sh, user, 6, inact_s, sizeof(inact_s));
            int has_expire = shadow_field_for(sh, user, 7, expire_s, sizeof(expire_s));
            long expire_v = (has_expire && *expire_s) ? m2_strtol_strict(expire_s, -1) : -1;
            long inact_v = (has_inact && *inact_s) ? m2_strtol_strict(inact_s, -1) : -1;
            if (expire_v > 0 && expire_v <= today) {
                findings_add(out, F_FAIL,
                    "用户 %s 账户已过期（shadow expire 字段 %ld <= 今日 %ld，真实锁因与密码 max 无关；MANUAL 确认后 sudo chage -E -1 %s 解除，fix 不自动清除停用标记）",
                    user, expire_v, today, user);
                bad++;
            } else if (expire_v > today) {
                findings_add(out, F_WARN,
                    "用户 %s 账户将于 %ld 天后过期（shadow expire 字段，chage -E 设定）",
                    user, expire_v - today);
                bad++;
            }
            if (inact_v >= 0 &&
                shadow_field_for(sh, user, 2, last0_s, sizeof(last0_s)) &&
                shadow_field_for(sh, user, 4, max0_s, sizeof(max0_s)) &&
                *last0_s && *max0_s) {
                long last0 = m2_strtol_strict(last0_s, -1);
                long max0 = m2_strtol_strict(max0_s, -1);
                if (last0 > 0 && max0 > 0 && max0 < 99999 &&
                    last0 + max0 + inact_v <= today) {
                    findings_add(out, F_FAIL,
                        "用户 %s 已因非活动期锁定（last-change+max+inactive=%ld <= 今日 %ld，shadow inactive 字段=%ld；MANUAL 改密后 sudo chage -I -1 %s，fix 不自动清除）",
                        user, last0 + max0 + inact_v, today, inact_v, user);
                    bad++;
                } else if (inact_v == 0) {
                    findings_add(out, F_WARN,
                        "用户 %s shadow inactive=0（密码过期后立即锁定，确认是否为预期停用策略）",
                        user);
                    bad++;
                }
            }
        }
        {
            long want_min = min_days_expected();
            if (want_min >= 0) {
                char min_s[32];
                int has_min = shadow_field_for(sh, user, 3, min_s, sizeof(min_s));
                long minv = (has_min && *min_s) ? m2_strtol_strict(min_s, -1) : -1;
                if (minv < want_min) {
                    findings_add(out, F_FAIL,
                                 "用户 %s shadow min=%s（目标至少 %ld 天，只收紧不放宽更严值）",
                                 user, has_min && *min_s ? min_s : "(未设置)",
                                 want_min);
                    bad++;
                }
            }
        }
        {
            long want_warn = cfg_get_int("linux.password_age", "warn_days", 7);
            char warn_s[32];
            int has_warn = shadow_field_for(sh, user, 5, warn_s, sizeof(warn_s));
            long warnv = (has_warn && *warn_s) ? m2_strtol_strict(warn_s, -1) : -1;
            /* deep29 A-P2-14：warn 更大=更早提醒=更严，只收紧
             * 不放宽（warn=14 不改松到 7，与 passwd_policy 同口径） */
            if (want_warn >= 0 && warnv < want_warn) {
                findings_add(out, F_FAIL,
                             "用户 %s shadow warn=%s（目标至少 %ld 天，chage -W 同步；"
                             "注：min_days 限制用户自助改密间隔，管理员 sudo passwd 改密不受限）",
                             user, has_warn && *warn_s ? warn_s : "(未设置)",
                             want_warn);
                bad++;
            }
        }
        char last_s[32], max_s[32];
        int has_last = shadow_field_for(sh, user, 2, last_s, sizeof(last_s));
        int has_max = shadow_field_for(sh, user, 4, max_s, sizeof(max_s));
        if (!has_last || !*last_s) {
            if (!locked) {
                findings_add(out, F_WARN, "用户 %s 未设置 last-change（密码年龄未知）", user);
                bad++;
            }
            /* 锁定用户仍继续判 max（下方） */
            long maxv0 = (has_max && *max_s) ? m2_strtol_strict(max_s, -1) : -1;
            if (maxv0 <= 0 || maxv0 >= 99999 || maxv0 > max_days) {
                findings_add(out, F_FAIL, "用户 %s shadow max=%s 超过上限 %ld 天（锁定不豁免）",
                             user, has_max ? max_s : "(未设置)", max_days);
                bad++;
            }
            continue;
        }
        long last = m2_strtol_strict(last_s, -1);
        long maxv = (has_max && *max_s) ? m2_strtol_strict(max_s, -1) : -1;
        int never = maxv < 0 || maxv >= 99999;
        /* A-P2-8：last=0/未来不再跳过 max 判定；max=0 语义异常
         *（立即过期）判 FAIL，不再当正确设置。 */
        if (maxv == 0) {
            findings_add(out, F_FAIL, "用户 %s shadow max=0（语义异常/立即过期，目标 ≤%ld 天）",
                         user, max_days);
            bad++;
        }
        if (last == 0) {
            findings_add(out, F_WARN, "用户 %s 密码已标记下次登录强制更换（last-change=0），请确认用户已知晓", user);
            bad++;
            if (never || maxv > max_days) {
                findings_add(out, F_FAIL, "用户 %s shadow max=%s 超过上限 %ld 天（last-change=0 不豁免）",
                             user, has_max ? max_s : "(未设置)", max_days);
                bad++;
            }
            continue;
        }
        if (last > today) {
            findings_add(out, F_FAIL, "用户 %s last-change 在未来（%ld 天后，密码年龄判定被绕过，fix 将校正为今天）",
                         user, last - today);
            bad++;
            if (never || maxv > max_days) {
                findings_add(out, F_FAIL, "用户 %s shadow max=%s 超过上限 %ld 天",
                             user, has_max ? max_s : "(未设置)", max_days);
                bad++;
            }
            continue;
        }
        long age = today - last;
        if (never) {
            findings_add(out, F_FAIL, "用户 %s 密码永不过期（shadow max=%s），且已 %ld 天未改",
                         user, has_max ? max_s : "(未设置)", age);
            bad++;
        } else if (maxv > max_days) {
            findings_add(out, F_FAIL, "用户 %s shadow max=%ld 天，超过上限 %ld 天（chage -M %ld）",
                         user, maxv, max_days, max_days);
            bad++;
        } else if (!locked && age > maxv) {
            /* max 字段正确但口令已超龄：WARN 提示，不 FAIL、不强制改密。 */
            /* deep16 A-P1-3：文案与实际一致——无同意时 fix 不重置。 */
            if (reset_last_change_consent(user))
                findings_add(out, F_WARN, "用户 %s 密码已 %ld 天未改（shadow max=%ld 天已正确设置，口令已超龄；已获 reset_last_change 同意，同步 min/max 时 fix 先把 last-change 重置为今天防当场过期，并请提示用户改密）",
                             user, age, maxv);
            else
                findings_add(out, F_WARN, "用户 %s 密码已 %ld 天未改（shadow max=%ld 天已正确设置，口令已超龄；未获 reset_last_change 同意，fix 不会重置 last-change、将跳过其 max 收紧——请人工改密，或在 scenario 声明 reset_last_change=true / reset_last_change_users 含 %s 后重跑）",
                             user, age, maxv, user);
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
    /* chage 不感知沙箱根：沙箱真实执行不排（防动宿主），dry
     * 预览排队可见顺序（先 -d 今天，再 -m/-M）。 */
    if (in_sandbox() && !txn_is_dry_run(t)) {
        ccs_fix_skip_reason_set("user_password_age：chage 不感知沙箱根，沙箱内不执行（真机先重置 last-change 为今天再同步 min/max）");
        return 2;
    }
    long max_days = expected_long("user_password_age", "max_days",
                                  cfg_get_int("linux.password_age", "max_days", 90));
    if (max_days <= 0) max_days = 90;
    long want_min = min_days_expected();
    if (want_min > max_days) {
        ccs_fix_skip_reason_set("user_password_age：min_days 大于 max_days 配置冲突，未同步（防 chage 拒绝/锁死）");
        return 2;
    }
    char *pw = NULL, *sh = NULL;
    if (read_text("/etc/passwd", &pw) != 0) return 2;
    if (read_text("/etc/shadow", &sh) != 0) { free(pw); return 2; }
    long today = days_today();
    int queued = 0;
    int ln = 0;
    char **lines = split_lines(pw, &ln);
    for (int i = 0; i < ln; i++) {
        if (!line_is_data(lines[i])) continue;
        char user[128], uid_s[32], shell[256];
        if (!passwd_field(lines[i], 0, user, sizeof(user))) continue;
        if (!passwd_field(lines[i], 2, uid_s, sizeof(uid_s))) continue;
        if (!passwd_field(lines[i], 6, shell, sizeof(shell))) shell[0] = '\0';
        if (shell_is_nologin(shell)) continue;
        if (m2_strtol_strict(uid_s, -1) == 0) continue;
        char pwfield[256];
        if (!shadow_field_for(sh, user, 1, pwfield, sizeof(pwfield))) continue;
        int locked = pwfield[0] == '!' || strcmp(pwfield, "*") == 0;
        if (m2_strtol_strict(uid_s, -1) < 1000 &&
            (locked || !pwfield[0]))
            continue; /* 锁定系统账户跳过；隐藏管理员纳入 */
        long expire_v = -1, inact_v = -1;
        {
            char expire_s[32], inact_s[32];
            expire_v = shadow_field_for(sh, user, 7, expire_s, sizeof(expire_s)) && *expire_s
                                ? m2_strtol_strict(expire_s, -1) : -1;
            inact_v = shadow_field_for(sh, user, 6, inact_s, sizeof(inact_s)) && *inact_s
                               ? m2_strtol_strict(inact_s, -1) : -1;
            if ((expire_v > 0 && expire_v <= today) || inact_v == 0)
                ccs_fix_skip_reason_set("user_password_age：部分用户存在 shadow expire/inactive 锁定字段（真实锁因），fix 不自动清除停用标记：MANUAL 确认后 chage -E -1 / -I -1 解除");
        }
        char max_s[32], last_s[32], min_s[32];
        int has_last = shadow_field_for(sh, user, 2, last_s, sizeof(last_s));
        int has_max = shadow_field_for(sh, user, 4, max_s, sizeof(max_s));
        int has_min = shadow_field_for(sh, user, 3, min_s, sizeof(min_s));
        long maxv = (has_max && *max_s) ? m2_strtol_strict(max_s, -1) : -1;
        long minv = (has_min && *min_s) ? m2_strtol_strict(min_s, -1) : -1;
        long last = (has_last && *last_s) ? m2_strtol_strict(last_s, -1) : 0;
        int need_max = maxv <= 0 || maxv >= 99999 || maxv > max_days;
        int need_min = want_min >= 0 && minv < want_min;
        /* deep15 P1-9: 重置 last-change 会取消强制改密/续命，
         * 仅 scenario/config 明确同意才做；否则收紧 max 后若
         * 当场超龄则跳过该用户 max（MANUAL），不掩盖年龄。 */
        int reset_consent = reset_last_change_consent(user);
        long eff_max = need_max ? max_days : maxv;
        /* deep26 A-P1-7：inactive/expire 组合锁定——收紧后
         * last+eff_max+inactive 到期即当场锁定，整用户跳过。 */
        int combo_lock = !locked &&
            ((expire_v > 0 && expire_v <= today) ||
             (inact_v >= 0 && last > 0 && eff_max > 0 &&
              last + eff_max + inact_v <= today));
        if (combo_lock && !reset_consent && (need_max || need_min)) {
            ccs_fix_skip_reason_set("user_password_age：部分用户 inactive/expire 组合下收紧 aging 会当场锁定，已整用户跳过（MANUAL 改密/确认停用标记后重跑）");
            need_max = 0;
            need_min = 0;
        }
        int would_expire = eff_max > 0 &&
            (!has_last || !*last_s || last == 0 || last > today ||
             today - last > eff_max);
        if (need_max && would_expire && !reset_consent) {
            ccs_fix_skip_reason_set("user_password_age：部分用户口令已超龄/强制改密，收紧 max 会当场过期且未获 reset_last_change 同意，已跳过其 max（partial/MANUAL：请人工改密，或 scenario 声明 reset_last_change=true / reset_last_change_users 后重跑）");
            need_max = 0;
        }
        /* deep30 A-P2-3：last-change 在 min 窗口内（含未来）
         * 时同步 chage -m 会挡非 root 自助改密（弱密码
         * MANUAL 的 sudo passwd 虽不受限，自助路径不该被
         * 工具堵死）；超龄用户 last 久远，min 同步无害保留。 */
        if (!reset_consent && need_min &&
            last > today - (want_min > 0 ? want_min : 0)) {
            ccs_fix_skip_reason_set("user_password_age partial: 部分用户 last-change 在 min 窗口内（含未来日期），min 同步已跳过防挡自助改密（MANUAL/等待窗口或声明 reset_last_change 后重跑）");
            need_min = 0;
        }
        /* deep14 P0/P2：绝不 chage -M 批量老化而不重置
         * last-change；过旧/为 0/为空/未来时先重置为今天
         * （不回拨宽限掩盖年龄），再同步 min/max。操作用户/
         * 唯一管理员同口径（先重置后同步即防锁死）。锁定用户
         * 只同步字段不重置。 */
        int stale = !locked &&
                    (!has_last || !*last_s || last <= 0 || last > today ||
                     today - last > max_days);
        long want_warn = cfg_get_int("linux.password_age", "warn_days", 7);
        char warn_s[32];
        int has_warn = shadow_field_for(sh, user, 5, warn_s, sizeof(warn_s));
        long warnv = (has_warn && *warn_s) ? m2_strtol_strict(warn_s, -1) : -1;
        int need_warn = want_warn >= 0 && warnv < want_warn && !combo_lock; /* deep29 A-P2-14 只收紧 */
        if (!need_max && !need_min && !need_warn &&
            !(stale && last > today)) continue;
        if (reset_consent && stale && (need_max || need_min || last > today)) {
            char *dbuf = str_fmt("%ld", today);
            const char *avd[] = {"chage", "-d", dbuf, "--", user, NULL};
            struct txn_step std_;
            memset(&std_, 0, sizeof(std_));
            std_.argv = avd;
            std_.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &std_, 1, 0);
            free(dbuf);
            queued = 1;
        }
        if (need_max || need_min || need_warn) {
            char *minbuf = str_fmt("%ld", want_min);
            char *maxbuf = str_fmt("%ld", max_days);
            char *warnbuf = str_fmt("%ld", want_warn);
            const char *av[10];
            int ai = 0;
            av[ai++] = "chage";
            if (need_min) { av[ai++] = "-m"; av[ai++] = minbuf; }
            if (need_max) { av[ai++] = "-M"; av[ai++] = maxbuf; }
            if (need_warn) { av[ai++] = "-W"; av[ai++] = warnbuf; }
            av[ai++] = "--";
            av[ai++] = user;
            av[ai] = NULL;
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = av;
            st.onfail = ONFAIL_CONTINUE;
            txn_queue_run_steps(t, &st, 1, 0);
            free(minbuf);
            free(maxbuf);
            free(warnbuf);
            queued = 1;
        }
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
    int b;
    return ccs_parse_bool(v, &b) && b == 1; /* V2：共享取值集（含 on/enable） */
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

/* 解析一个共享节内的键。cw：last-wins（后值覆盖前值，与 Samba
 * 一致）；defaults 为 [global] 的共享参数默认值（Samba 中 global
 * 的 guest ok/writable/valid users 是所有共享的初值），节内键覆盖。
 * defaults 可为 NULL。 */
static void smb_parse_share(char **lines, int start, int end, struct smb_share *s,
                            const struct smb_share *defaults)
{
    memset(s, 0, sizeof(*s));
    s->path[0] = '\0';
    if (defaults) {
        s->guest = defaults->guest;
        s->writable = defaults->writable;
        s->has_valid_users = defaults->has_valid_users;
    }
    char v[PATH_MAX];
    for (int i = start; i < end; i++) {
        if (!line_is_data(lines[i])) continue;
        if (smb_kv(lines[i], "guest ok", v, sizeof(v)) || smb_kv(lines[i], "public", v, sizeof(v))) {
            s->guest = smb_bool_yes(v);
        } else if (smb_kv(lines[i], "writable", v, sizeof(v)) || smb_kv(lines[i], "writeable", v, sizeof(v))) {
            s->writable = smb_bool_yes(v);
        } else if (smb_kv(lines[i], "read only", v, sizeof(v))) {
            s->writable = !smb_bool_yes(v);
        } else if (smb_kv(lines[i], "valid users", v, sizeof(v))) {
            s->has_valid_users = *skip_sp(v) != '\0';
        } else if (smb_kv(lines[i], "path", v, sizeof(v))) {
            snprintf(s->path, sizeof(s->path), "%s", v);
        }
    }
}

/* cw：[global] 共享参数默认值 + map/anon last-wins 判定，scan/fix
 * 共用同一口径（旧 fix any-wins 与 scan 不一致、永不收敛）。 */
static void smb_global_state(char **lines, int n, struct smb_share *defaults,
                             int *map_bad, int *anon_bad, int *has_global)
{
    memset(defaults, 0, sizeof(*defaults));
    *map_bad = 0;
    *anon_bad = 1;
    *has_global = 0;
    int in_global = 0;
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (smb_section_header(lines[i], sec, sizeof(sec))) {
            in_global = strcasecmp(sec, "global") == 0;
            if (in_global) *has_global = 1;
            continue;
        }
        if (!in_global || !line_is_data(lines[i])) continue;
        char v[PATH_MAX];
        if (smb_kv(lines[i], "map to guest", v, sizeof(v)))
            *map_bad = strcasecmp(v, "never") != 0;
        else if (smb_kv(lines[i], "restrict anonymous", v, sizeof(v)))
            *anon_bad = m2_strtol_strict(v, -1) < 2;
        else if (smb_kv(lines[i], "guest ok", v, sizeof(v)) || smb_kv(lines[i], "public", v, sizeof(v)))
            defaults->guest = smb_bool_yes(v);
        else if (smb_kv(lines[i], "writable", v, sizeof(v)) || smb_kv(lines[i], "writeable", v, sizeof(v)))
            defaults->writable = smb_bool_yes(v);
        else if (smb_kv(lines[i], "read only", v, sizeof(v)))
            defaults->writable = !smb_bool_yes(v);
        else if (smb_kv(lines[i], "valid users", v, sizeof(v)))
            defaults->has_valid_users = *skip_sp(v) != '\0';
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
    /* deep21 P1-2 scenario shares 消费；deep23 覆盖口径：
     * scenario 声明即完整基线，不与 EV 并集，未声明才回落 EV。 */
    {
        struct strvec rq = {0}, al = {0};
        int ns = 0;
        /* deep27 同类：来源可信才认 scenario；空声明/已注入未
         * 声明不回落 EV（required 正向义务、allowed 豁免同口径） */
        char **sc = ccs_scenario_key_present_trusted("required_shares")
                        ? cfg_get_list("scenario", "required_shares", &ns)
                        : NULL;
        if (ccs_scenario_key_present_trusted("required_shares") ||
            ccs_scenario_any_declared()) {
            for (int i = 0; i < ns; i++)
                if (!list_contains(rq.v, (int)rq.n, sc[i]))
                    sv_push_dup(&rq, sc[i]);
        } else {
            for (int i = 0; i < nreq; i++) sv_push_dup(&rq, req[i]);
        }
        cfg_free_list(sc, ns);
        ns = 0;
        sc = ccs_scenario_key_present_trusted("allowed_shares")
                 ? cfg_get_list("scenario", "allowed_shares", &ns)
                 : NULL;
        if (ccs_scenario_key_present_trusted("allowed_shares") ||
            ccs_scenario_any_declared()) {
            for (int i = 0; i < ns; i++)
                if (!list_contains(al.v, (int)al.n, sc[i]))
                    sv_push_dup(&al, sc[i]);
        } else {
            for (int i = 0; i < nallow; i++) sv_push_dup(&al, allow[i]);
        }
        cfg_free_list(sc, ns);
        cfg_free_list(req, nreq);
        cfg_free_list(allow, nallow);
        req = rq.v; nreq = (int)rq.n;
        allow = al.v; nallow = (int)al.n;
    }
    int n = 0, nshares = 0, bad = 0;
    char **lines = split_lines(c, &n);
    /* dk: follow smb.conf include (guest share could hide
     * in included file); unexpandable include/copy WARNs
     * and blocks PASS. Depth-limited, absolute paths only. */
    int smb_include_unresolved = 0;
    for (int pass = 0; pass < 3; pass++) {
        struct strvec expanded = {0};
        int any_include = 0;
        for (int i = 0; i < n; i++) {
            char inc[PATH_MAX];
            if (smb_kv(lines[i], "include", inc, sizeof(inc))) {
                any_include = 1;
                char *ic = NULL;
                if (inc[0] == '/' && !strchr(inc, '%') &&
                    read_text(inc, &ic) == 0 && ic) {
                    int in2 = 0;
                    char **il = split_lines(ic, &in2);
                    for (int j = 0; j < in2; j++)
                        sv_push_dup(&expanded, il[j]);
                    free_lines(il, in2);
                    free(ic);
                } else {
                    smb_include_unresolved = 1;
                    sv_push_dup(&expanded, lines[i]);
                }
                continue;
            }
            char cpv[256];
            if (smb_kv(lines[i], "copy", cpv, sizeof(cpv)))
                smb_include_unresolved = 1;
            sv_push_dup(&expanded, lines[i]);
        }
        free_lines(lines, n);
        lines = expanded.v;
        n = (int)expanded.n;
        if (!any_include) break;
    }
    if (smb_include_unresolved)
        findings_add(out, F_WARN,
                     "smb.conf 含无法展开的 include/copy，共享判定不完整，请人工核查被包含文件");
    struct strvec seen_shares = {0};
    /* deep14 B：[global] guest 映射——map to guest 非 never 或
     * restrict anonymous <2 时匿名可映射 guest 访问共享。 */
    struct smb_share smb_defaults;
    {
        int map_bad = 0, anon_bad = 1, has_global = 0;
        smb_global_state(lines, n, &smb_defaults, &map_bad, &anon_bad, &has_global);
        if (map_bad) { findings_add(out, F_FAIL, "[global] map to guest 非 never（匿名映射 guest）"); bad++; }
        if (anon_bad) { findings_add(out, F_FAIL, "[global] restrict anonymous 未设为 2（匿名枚举/访问）"); bad++; }
        if (smb_defaults.guest) { findings_add(out, F_FAIL, "[global] guest ok = yes（所有共享默认 guest 可访问）"); bad++; }
    }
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
        smb_parse_share(lines, i + 1, end, &s, &smb_defaults);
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
    if (nshares == 0 && !smb_include_unresolved)
        findings_add(out, F_PASS, "smb.conf 中无共享定义（仅 [global]）");
    else if (!bad && !smb_include_unresolved)
        findings_add(out, F_PASS, "Samba 共享 %d 个：无 guest 访问、无越权可写，路径权限正常", nshares);
    return 0;
}

static int fix_samba_shares(struct txn *t)
{
    char *c = NULL;
    if (read_text("/etc/samba/smb.conf", &c) != 0) return 2;
    int n = 0;
    char **lines = split_lines(c, &n);
    struct smb_share smb_defaults;
    int map_bad = 0, anon_bad = 1, has_global = 0;
    smb_global_state(lines, n, &smb_defaults, &map_bad, &anon_bad, &has_global);
    /* 第一遍：标出 guest 违规的节（有效值含 [global] 默认）。 */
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
        smb_parse_share(lines, i + 1, end, &s, &smb_defaults);
        if (s.guest) sv_push_dup(&bad_secs, sec);
    }
    int global_bad = map_bad || anon_bad || smb_defaults.guest;
    if (bad_secs.n == 0 && !global_bad) {
        sv_free(&bad_secs);
        free_lines(lines, n);
        free(c);
        return 2;
    }
    /* 第二遍：重建内容——违规节内 guest 行改写为 guest ok = no；无 guest 行
     * 的违规节在节尾补一行；其余行原样保留。 */
    struct sbuf sb;
    sb_init(&sb);
    if (global_bad && !has_global)
        sb_addf(&sb, "[global]\nmap to guest = never\nrestrict anonymous = 2\nguest ok = no\n");
    char cur[128] = "";
    int cur_bad = 0, cur_has_guest = 0, cur_global = 0, global_done = 0;
    for (int i = 0; i <= n; i++) {
        char sec[128];
        int is_header = i < n && smb_section_header(lines[i], sec, sizeof(sec));
        if (is_header || i == n) {
            if (cur_bad && !cur_has_guest) sb_addf(&sb, "guest ok = no\n");
            if (cur_global && global_bad && !global_done) {
                sb_addf(&sb, "map to guest = never\nrestrict anonymous = 2\nguest ok = no\n");
                global_done = 1;
            }
            if (i == n) break;
            cur_global = strcasecmp(sec, "global") == 0;
            cur_bad = strcasecmp(sec, "global") != 0 && list_contains(bad_secs.v, (int)bad_secs.n, sec);
            cur_has_guest = 0;
            snprintf(cur, sizeof(cur), "%s", sec);
            sb_addf(&sb, "%s\n", lines[i]);
            continue;
        }
        if (cur_global && global_bad) {
            char v[PATH_MAX];
            if (smb_kv(lines[i], "map to guest", v, sizeof(v)) ||
                smb_kv(lines[i], "restrict anonymous", v, sizeof(v)) ||
                smb_kv(lines[i], "guest ok", v, sizeof(v)) ||
                smb_kv(lines[i], "public", v, sizeof(v)))
                continue; /* 旧值删掉，节尾统一写正确值 */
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

/* 解析一行导出：path + 若干 host(opts)/host。返回 client 规格数
 * （-1=空/注释行，-2=规格超限或 host/opts/path 超长截断——cw：
 * 旧实现静默丢弃 17+ 规格，scan 漏判且 fix 整行重写删合法规格；
 * 超限 fail-closed，scan 报 WARN、fix 原样保留该行）。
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
    char default_opts[512] = "";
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
            if (strlen(tok) >= psz) { free(copy); return -2; }
            snprintf(path, psz, "%s", tok);
            first = 0;
        } else if (tok[0] == '-') {
            /* dk: exports(5) -opts default for following specs */
            if (strlen(tok + 1) >= sizeof(default_opts)) { free(copy); return -2; }
            snprintf(default_opts, sizeof(default_opts), "%s", tok + 1);
        } else {
            if (nspec >= maxspec) { free(copy); return -2; }
            char *lp = strchr(tok, '(');
            if (lp) {
                size_t hl = (size_t)(lp - tok);
                if (hl >= sizeof(specs[nspec].host)) { free(copy); return -2; }
                memcpy(specs[nspec].host, tok, hl);
                specs[nspec].host[hl] = '\0';
                const char *rp = strchr(lp, ')');
                size_t ol = rp ? (size_t)(rp - lp - 1) : strlen(lp + 1);
                if (ol >= sizeof(specs[nspec].opts)) { free(copy); return -2; }
                memcpy(specs[nspec].opts, lp + 1, ol);
                specs[nspec].opts[ol] = '\0';
            } else {
                if (strlen(tok) >= sizeof(specs[nspec].host)) { free(copy); return -2; }
                snprintf(specs[nspec].host, sizeof(specs[nspec].host), "%s", tok);
                specs[nspec].opts[0] = '\0';
            }
            if (default_opts[0] &&
                strlen(default_opts) + strlen(specs[nspec].opts) + 1 <
                    sizeof(specs[nspec].opts)) {
                char merged[512];
                size_t dl = strlen(default_opts);
                size_t ol2 = strlen(specs[nspec].opts);
                memcpy(merged, default_opts, dl);
                if (ol2) {
                    merged[dl] = ',';
                    memcpy(merged + dl + 1, specs[nspec].opts, ol2);
                    merged[dl + 1 + ol2] = '\0';
                } else merged[dl] = '\0';
                memcpy(specs[nspec].opts, merged, strlen(merged) + 1);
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
        char *e = p + strlen(p);
        while (e > p && (e[-1] == ' ' || e[-1] == '\t')) *--e = '\0';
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


/* dk: exports.d .exports files also effective */
static void nfs_export_files(struct strvec *files)
{
    sv_push_dup(files, "/etc/exports");
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/exports.d"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++)
            for (size_t j = i + 1; j < nn; j++)
                if (strcmp(names[i], names[j]) > 0) {
                    char *tmp = names[i]; names[i] = names[j]; names[j] = tmp;
                }
        for (size_t i = 0; i < nn; i++) {
            if (names[i][0] == '.') continue;
            if (!ends_with(names[i], ".exports")) continue;
            char *path = str_fmt("/etc/exports.d/%s", names[i]);
            sv_push_dup(files, path);
            free(path);
        }
        eng_listdir_free(names, nn);
    }
}

static int scan_nfs_exports(struct findings *out)
{
    struct strvec files = {0};
    nfs_export_files(&files);
    int nexports = 0, bad = 0, incomplete = 0, any_file = 0;
    struct strvec file_exports = {0};
    for (size_t fi = 0; fi < files.n; fi++) {
    char *c = NULL;
    if (read_text(files.v[fi], &c) != 0) continue;
    any_file = 1;
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        char path[PATH_MAX];
        struct nfs_spec specs[16];
        int ns = nfs_parse_line(lines[i], path, sizeof(path), specs, 16);
        if (ns == -2) {
            findings_add(out, F_WARN, "NFS 导出行规格过多/过长，判定不完整，请人工核查：%.120s", lines[i]);
            incomplete = 1;
            nexports++;
            continue;
        }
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
    }
    sv_free(&files);
    if (!any_file) {
        findings_add(out, F_PASS, "INFO：未配置 /etc/exports 与 exports.d，不适用");
        sv_free(&file_exports);
        return 0;
    }
    if (nexports == 0) {
        findings_add(out, F_PASS, "INFO：exports 为空/仅注释，无 NFS 导出");
        sv_free(&file_exports);
        return 0;
    }
    /* exportfs 运行态比对（exportfs 不可用时静默跳过，不误报）。 */
    const char *ev[] = {"exportfs", "-v", NULL};
    EngResult r = eng_shell_argv(ev);
    if (r.truncated)
        findings_add(out, F_WARN, "exportfs -v 输出已截断，运行态导出判定可能不完整");
    if (r.rc == 0 && r.out) {
        int ln2 = 0;
        char **l2 = split_lines(r.out, &ln2);
        for (int i = 0; i < ln2; i++) {
            char path[PATH_MAX];
            struct nfs_spec specs[16];
            int ns = nfs_parse_line(l2[i], path, sizeof(path), specs, 16);
            if (ns == -2) { incomplete = 1; continue; }
            if (ns < 0) continue;
            for (int j = 0; j < ns; j++) {
                char *key = str_fmt("%s|%s", path, specs[j].host);
                int known = 0;
                for (size_t k = 0; k < file_exports.n; k++)
                    if (strcmp(file_exports.v[k], key) == 0) known = 1;
                if (!known) {
                    int danger = strcmp(specs[j].host, "*") == 0 ||
                                 opts_has(specs[j].opts, "no_root_squash") ||
                                 opts_has(specs[j].opts, "insecure");
                    findings_add(out, danger ? F_FAIL : F_WARN,
                                 "运行态导出 %s（%s）不在 exports 配置中（exportfs -v）%s",
                                 path, specs[j].host,
                                 danger ? "且含危险选项" : "");
                    if (danger) bad++;
                }
                free(key);
            }
        }
        free_lines(l2, ln2);
    }
    int exportfs_trunc = r.truncated;
    eng_result_free(&r);
    sv_free(&file_exports);
    if (!bad && !exportfs_trunc && !incomplete)
        findings_add(out, F_PASS, "NFS 导出 %d 条：无 *、no_root_squash、insecure，rw 范围合理", nexports);
    return 0;
}

static int fix_nfs_exports(struct txn *t)
{
    struct strvec files = {0};
    nfs_export_files(&files);
    int any_changed = 0;
    for (size_t fi = 0; fi < files.n; fi++) {
    char *c = NULL;
    if (read_text(files.v[fi], &c) != 0) continue;
    int n = 0, changed = 0;
    char **lines = split_lines(c, &n);
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n; i++) {
        char path[PATH_MAX];
        struct nfs_spec specs[16];
        int ns = nfs_parse_line(lines[i], path, sizeof(path), specs, 16);
        if (ns < 0) { sb_addf(&sb, "%s\n", lines[i]); continue; } /* -2 超限行原样保留，绝不重写删规格 */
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
                char *e = p + strlen(p);
                while (e > p && (e[-1] == ' ' || e[-1] == '\t')) *--e = '\0';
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
        continue;
    }
    any_changed = 1;
    txn_queue_fs_write_nofollow(t, RP(files.v[fi]), sb.buf ? sb.buf : "");
    sb_free(&sb);
    }
    sv_free(&files);
    if (!any_changed) return 2;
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


/* cy：签名新鲜度以 daily 为准。旧实现五文件取最新 mtime：
 * daily 过期数月、main 被 touch 即 PASS 且 fix 不跑 freshclam；
 * 未来 mtime 钳为 age 0 永久最新；空文件也计数。返回 daily
 * 最新 mtime（0=缺失/空），*future=1 表示 mtime 在未来。 */
static time_t clamav_daily_mtime(int *future)
{
    static const char *const daily[] = {
        "/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld", NULL
    };
    time_t newest = 0;
    *future = 0;
    for (int i = 0; daily[i]; i++) {
        struct stat st;
        if (stat(RP(daily[i]), &st) == 0 && st.st_size > 0 &&
            st.st_mtime > newest)
            newest = st.st_mtime;
    }
    if (newest > time(NULL) + 86400) *future = 1;
    return newest;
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
    int sig_future = 0;
    time_t newest_mtime = clamav_daily_mtime(&sig_future);
    if (newest_mtime == 0) {
        findings_add(out, F_FAIL, "未找到 ClamAV daily 病毒库（/var/lib/clamav/daily.cvd/.cld 缺失或为空），请运行 freshclam");
        bad++;
    } else if (sig_future) {
        findings_add(out, F_FAIL, "ClamAV daily 病毒库 mtime 在未来（时钟或文件异常），请运行 freshclam 并核查系统时间");
        bad++;
    } else {
        long max_age = expected_long("linux_av_status", "max_sig_age_days",
                                     cfg_get_int("linux.av", "max_sig_age_days", 7));
        if (max_age <= 0) max_age = 7;
        long age = (long)((time(NULL) - newest_mtime) / 86400);
        if (age < 0) age = 0;
        if (age > max_age) {
            findings_add(out, F_FAIL, "ClamAV daily 病毒库已 %ld 天未更新（上限 %ld 天），请运行 freshclam", age, max_age);
            bad++;
        } else {
            findings_add(out, F_PASS, "ClamAV daily 病毒库最新（%ld 天前更新，上限 %ld 天）", age, max_age);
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
        return ccs_queue_pkg_install_guarded(t, pkgs, 2, NULL, 1, 0) > 0
            ? 0 : 2;
    }
    if (unit_file_exists("clamav-daemon")) {
        int ac = svc_active_state("clamav-daemon");
        int clam_en = svc_enabled_state("clamav-daemon");
        /* deep38 B-P2-6：执行期重判回调（masked+static
         * 省略 ENABLE、未知补 ENABLE）；active 但
         * masked/disabled/未知同样排（重启后不自启） */
        if (ac != 1 || clam_en == 0 || clam_en == 3 ||
            clam_en == 4 || clam_en == 5 || clam_en < 0) {
            if (ccs_queue_svc_keepalive_recheck(
                    t, "clamav-daemon.service", 0, 1) == 0)
                queued = 1;
        }
    }
    /* 签名过期/缺失：尝试 freshclam（需联网，失败可容忍）。 */
    int sig_future = 0;
    time_t newest_mtime = clamav_daily_mtime(&sig_future);
    long max_age = expected_long("linux_av_status", "max_sig_age_days",
                                 cfg_get_int("linux.av", "max_sig_age_days", 7));
    if (max_age <= 0) max_age = 7;
    long age = (newest_mtime == 0 || sig_future) ? (long)max_age + 1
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
