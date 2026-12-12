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
/* enabled：1=已启用 0=未启用 2=static/indirect（不能 enable，active 即达标）
 * 3=masked（须先 unmask 才能 enable/start，deep11 E-P1-6）
 * -1=无法查询。A-P2-2。 */
static int svc_enabled_state(const char *svc)
{
    char unit[128];
    svc_unit_name(svc, unit, sizeof(unit));
    if (eng_service(ENGSVC_IS_MASKED, unit, NULL) == 0) return 3;
    if (!in_sandbox()) {
        const char *av[] = {"systemctl", "is-enabled", "--", unit, NULL};
        EngResult rr = eng_shell_argv(av);
        if (rr.out) {
            char *t = trim(rr.out);
            int is_static = strcmp(t, "static") == 0 || strcmp(t, "indirect") == 0;
            eng_result_free(&rr);
            if (is_static) return 2;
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
        int ok = eng_is_regular_file(RP(p));
        free(p);
        if (ok) return 1;
    }
    return 0;
}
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

/* deep11 E-P2-1：required 清单统一入口 = [scenario] ∪ profile EV
 * 预声明（cp-mint: vsftpd,ssh；cp-debian: chromium）。旧口径
 * scenario 一声明就整表替换 EV，操作员加一个服务即失去 vsftpd/ssh
 * 预声明保护，且 EV 只被 required 检查自身消费，firewall/strict/
 * deny 看不到。全部消费方共用本入口。返回数组用 cfg_free_list
 * 释放（strvec 拷贝，兼容 free）。 */
static int svc_name_eq_m2(const char *a, const char *b)
{
    char ba[256], bb[256];
    snprintf(ba, sizeof(ba), "%s", a);
    snprintf(bb, sizeof(bb), "%s", b);
    char *d;
    if ((d = strstr(ba, ".service")) && d[8] == '\0') *d = '\0';
    if ((d = strstr(bb, ".service")) && d[8] == '\0') *d = '\0';
    return strcasecmp(ba, bb) == 0;
}
static char **required_list_fallback(const char *scenario_key, const char *check_id,
                                     const char *ev_key, int *n_out)
{
    struct strvec sv = {0};
    int n = 0;
    char **list = cfg_get_list("scenario", scenario_key, &n);
    for (int i = 0; i < n; i++) {
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++)
            if (svc_name_eq_m2(sv.v[j], list[i])) dup = 1;
        if (!dup) sv_push_dup(&sv, list[i]);
    }
    cfg_free_list(list, n);
    int ne = 0;
    char **ev = expected_list(check_id, ev_key, &ne);
    for (int i = 0; i < ne; i++) {
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++)
            if (svc_name_eq_m2(sv.v[j], ev[i])) dup = 1;
        if (!dup) sv_push_dup(&sv, ev[i]);
    }
    cfg_free_list(ev, ne);
    *n_out = (int)sv.n;
    return sv.v;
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
        if (svc_name_eq_m2(list[i], name)) hit = 1;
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
 * 递归 ≤4 层，已访问不重复。path 须为已 RP 化路径。 */
static void fw_sshd_expand(struct strvec *lines, const char *path,
                           int depth, struct strvec *seen)
{
    if (depth > 4) return;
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
    struct strvec lines = {0}, seen = {0};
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
    if (!found) fw_add_tcp_port(out, 22);
}

static int fw_is_mint_m2(void)
{
    if (eng_is_regular_file(RP("/etc/linuxmint/info"))) return 1;
    char *c = NULL;
    int mint = 0;
    if (eng_read(RP("/etc/os-release"), &c, NULL) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++)
            if (strcmp(lines[i], "ID=linuxmint") == 0 ||
                strcmp(lines[i], "ID=\"linuxmint\"") == 0) mint = 1;
        free_lines(lines, n);
        free(c);
    }
    return mint;
}

int ccs_vsftpd_wanted(void)
{
    /* E-P2-2：Debian 上 vsftpd 是 deny 服务，残留 conf 不得触发
     * 放行 21+被动段 10001 个端口；只认 required 声明或 Mint。 */
    return fw_is_mint_m2() || ccs_required_service_has("vsftpd") ||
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

void ccs_fw_critical_ports(struct strvec *out)
{
    fw_sshd_ports(out);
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
        {"nfs-server", "2049/tcp"},
        {"dovecot", "143/tcp"}, {"dovecot", "993/tcp"},
        {"dovecot", "110/tcp"}, {"dovecot", "995/tcp"},
        {"postfix", "25/tcp"}, {"postfix", "587/tcp"},
        {"bind9", "53/udp"}, {"bind9", "53/tcp"},
        {"named", "53/udp"}, {"named", "53/tcp"},
        {NULL, NULL}
    };
    for (int i = 0; i < nr; i++)
        for (int m = 0; map[m].svc; m++)
            if (svc_name_eq_m2(req[i], map[m].svc))
                fw_add_port_m2(out, map[m].port);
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
    int np = 0;
    char **ports = cfg_get_list("linux.firewall", "allow_ports", &np);
    for (int i = 0; i < np; i++) fw_add_port_m2(out, ports[i]);
    cfg_free_list(ports, np);
}

/* E-P1-5：方向与来源都须核对。"22/tcp ALLOW OUT Anywhere" 不是
 * 入站放行；"ALLOW IN 192.168.1.0/24" 来源受限，计分器从其他
 * 网段连接仍被拒，只算 restricted 不算已放行。ufw status 行形如
 * "22/tcp  ALLOW IN  Anywhere" / "22/tcp (v6)  ALLOW IN  Anywhere (v6)"。 */
int ccs_ufw_rule_present(const char *status, const char *rule,
                         int *restricted_out)
{
    if (restricted_out) *restricted_out = 0;
    if (!status || !rule) return 0;
    /* rule 形如 "allow 22/tcp"；目标取第二 token */
    char target[64] = "";
    {
        const char *p = rule;
        while (*p && *p != ' ' && *p != '\t') p++;
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (p == st) return 0;
        snprintf(target, sizeof(target), "%.*s", (int)(p - st), st);
    }
    int n = 0, found = 0;
    char **lines = split_lines(status, &n);
    for (int i = 0; i < n && !found; i++) {
        /* token 化：首 token 须精确等于目标（防 22/tcp 被 222/tcp 误判） */
        char toks[8][64];
        int nt = 0;
        const char *p = lines[i];
        while (*p && nt < 8) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            const char *st = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            snprintf(toks[nt], sizeof(toks[nt]), "%.*s", (int)(p - st), st);
            nt++;
        }
        if (nt < 3 || strcmp(toks[0], target) != 0) continue;
        int k = 1;
        if (k < nt && strcmp(toks[k], "(v6)") == 0) k++;
        if (k + 1 >= nt) continue;
        if (strcmp(toks[k], "ALLOW") != 0) continue;
        if (strcmp(toks[k + 1], "IN") != 0) continue; /* OUT/FWD 不算 */
        const char *from = (k + 2 < nt) ? toks[k + 2] : "";
        if (strcmp(from, "Anywhere") == 0) found = 1;
        else if (restricted_out) *restricted_out = 1;
    }
    free_lines(lines, n);
    return found;
}


/* ================= 1. required_services 必需服务正向验证 =================
 * 设计 §3.3：对 [scenario] required_services 声明的必需服务做
 * “已安装+enabled+active”正向验证（与 services_strict 的“多余服务”
 * 语义分离）。未声明（scenario 与 EV 均无）WARN 未验证（A-P1-5）；只读优先，fix 只排队 ENABLE/START，
 * 绝不默认 RESTART/STOP/KILL 关键服务。
 * difficulty: base。fix_tier 建议：cp-core（必需服务保活是满分防线，
 * 与 §7.5 Chromium 必需软件正向保护同理）。 */
static int scan_required_services(struct findings *out)
{
    int n = 0;
    char **list = required_list_fallback("required_services", "required_services",
                                         "required_services", &n);
    if (!list || n == 0) {
        findings_add(out, F_WARN, "未声明 required_services（scenario 与 profile EV 均无），必需服务存活未验证");
        cfg_free_list(list, n);
        return 0;
    }
    for (int i = 0; i < n; i++) {
        const char *svc = list[i];
        /* 已安装只凭 unit 文件/init 脚本判定：eng_service 的 IS_ENABLED 在
         * 旧版 systemctl 上对不存在的 unit 也返回“未启用”，不能据此反推已安装。 */
        int installed = unit_file_exists(svc);
        int sock_exists = 0;
        int sock_ok = svc_socket_ok(svc, &sock_exists);
        if (!installed && !sock_exists) {
            findings_add(out, F_FAIL, "必需服务 %s 未安装（无 unit 文件/init 脚本，服务管理器亦未知）", svc);
            continue;
        }
        int en = svc_enabled_state(svc);
        if (sock_ok && en != 3) {
            char sock[128];
            svc_socket_name(svc, sock, sizeof(sock));
            findings_add(out, F_PASS,
                         "必需服务 %s：socket 激活（%s 已启用且监听，连接时拉起服务）",
                         svc, sock);
            continue;
        }
        int ac = svc_active_state(svc);
        if (en == 2 && ac == 1) {
            findings_add(out, F_PASS, "必需服务 %s：static 单元正在运行（static 不能 enable，active 即达标）", svc);
            continue;
        }
        if (en == 3)
            findings_add(out, F_FAIL, "必需服务 %s 已被 masked（屏蔽），须先 unmask 再启用", svc);
        else if (en == 0)
            findings_add(out, F_FAIL, "必需服务 %s 已安装但未启用", svc);
        else if (en < 0)
            findings_add(out, F_WARN, "必需服务 %s 启用状态无法查询（无 systemd 运行时/查询失败），请人工确认已启用", svc);
        if (ac == 0)
            /* deep11 建议16：文案按 en 状态，不再 disabled/masked 时
             * 仍写「已启用但未运行」自相矛盾。 */
            findings_add(out, F_FAIL, "必需服务 %s 未运行（启用状态：%s）", svc,
                         en == 1 ? "已启用" : en == 3 ? "masked" :
                         en == 2 ? "static" : en == 0 ? "未启用" : "未知");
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
    char **list = required_list_fallback("required_services", "required_services",
                                         "required_services", &n);
    if (!list || n == 0) { cfg_free_list(list, n); return 2; }
    for (int i = 0; i < n; i++) {
        const char *svc = list[i];
        int sock_exists = 0;
        int sock_ok = svc_socket_ok(svc, &sock_exists);
        if (sock_ok) continue; /* socket 激活已达标，不 enable service */
        if (!unit_file_exists(svc) && !sock_exists) continue;
        /* socket 存在但未启用、service unit 缺失时走 socket 路径；
         * service 模型为默认时仍 enable service（不改变 Mint 形态）。 */
        if (sock_exists && !unit_file_exists(svc)) {
            char sock[128];
            svc_socket_name(svc, sock, sizeof(sock));
            int sen = svc_enabled_state(sock);
            int sac = svc_active_state(sock);
            if (sen == 3) txn_queue_svc(t, ENGSVC_UNMASK, sock);
            if (sen == 3 || sen == 0) { txn_queue_svc(t, ENGSVC_ENABLE, sock); queued = 1; }
            if (sac == 0 && sen != -1) { txn_queue_svc(t, ENGSVC_START, sock); queued = 1; }
            continue;
        }
        int en = svc_enabled_state(svc);
        char unit[128];
        svc_unit_name(svc, unit, sizeof(unit));
        int ac = svc_active_state(svc);
        if (en == 3) {
            /* E-P1-6：masked 单元 systemctl enable 直接失败，须先
             * unmask 再 enable/start，否则 fix 必然不收敛。 */
            txn_queue_svc(t, ENGSVC_UNMASK, unit);
            txn_queue_svc(t, ENGSVC_ENABLE, unit);
            queued = 1;
        } else if (en == 0) {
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
        findings_add(out, F_WARN, "未声明 required_software（scenario 与 profile EV 均无），必需软件未验证");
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
    /* A-P2-8/9：空 shell 默认 /bin/sh 可登录；basename 精确判定
     *（/usr/bin/falsey 类不算 nologin）。 */
    if (!sh || !*sh) return 0;
    const char *base = strrchr(sh, '/');
    base = base ? base + 1 : sh;
    return strcmp(base, "nologin") == 0 || strcmp(base, "false") == 0 ||
           strcmp(base, "sync") == 0 || strcmp(base, "shutdown") == 0 ||
           strcmp(base, "halt") == 0;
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
        /* A-P2-4：锁定不跳过 max 判定（AK 查 max 字段与锁定无关）；
         * 锁定用户只判 max，不判年龄超龄。 */
        int locked = pwfield[0] == '!' || strcmp(pwfield, "*") == 0;
        nusers++;
        char last_s[32], max_s[32];
        int has_last = shadow_field_for(sh, user, 2, last_s, sizeof(last_s));
        int has_max = shadow_field_for(sh, user, 4, max_s, sizeof(max_s));
        if (!has_last || !*last_s) {
            if (!locked) {
                findings_add(out, F_WARN, "用户 %s 未设置 last-change（密码年龄未知）", user);
                bad++;
            }
            /* 锁定用户仍继续判 max（下方） */
            long maxv0 = (has_max && *max_s) ? strtol(max_s, NULL, 10) : -1;
            if (maxv0 <= 0 || maxv0 >= 99999 || maxv0 > max_days) {
                findings_add(out, F_FAIL, "用户 %s shadow max=%s 超过上限 %ld 天（锁定不豁免）",
                             user, has_max ? max_s : "(未设置)", max_days);
                bad++;
            }
            continue;
        }
        long last = strtol(last_s, NULL, 10);
        long maxv = (has_max && *max_s) ? strtol(max_s, NULL, 10) : -1;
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
        /* 锁定用户同样修 max（A-P2-4） */
        char max_s[32], last_s[32];
        int has_last = shadow_field_for(sh, user, 2, last_s, sizeof(last_s));
        int has_max = shadow_field_for(sh, user, 4, max_s, sizeof(max_s));
        long maxv = (has_max && *max_s) ? strtol(max_s, NULL, 10) : -1;
        long last0 = (has_last && *last_s) ? strtol(last_s, NULL, 10) : 0;
        int future_last = last0 > days_today();
        /* P1-12：只修 max 字段；年龄超限但 max 正确时绝不 chage -d 0。
         * A-P2-8：max=0 与未来 last-change 例外修复。 */
        if (maxv > 0 && maxv < 99999 && maxv <= max_days && !future_last) continue;
        if (future_last && maxv > 0 && maxv < 99999 && maxv <= max_days) {
            char *dbuf = str_fmt("%ld", days_today());
            struct txn_step stf;
            memset(&stf, 0, sizeof(stf));
            stf.onfail = ONFAIL_CONTINUE;
            const char *avf[] = {"chage", "-d", dbuf, "--", user, NULL};
            stf.argv = avf;
            txn_queue_run_steps(t, &stf, 1, 0);
            free(dbuf);
            queued = 1;
            continue;
        }
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.onfail = ONFAIL_CONTINUE;
        char *maxbuf = str_fmt("%ld", max_days);
        const char *av[] = {"chage", "-M", maxbuf, "--", user, NULL};
        st.argv = av;
        txn_queue_run_steps(t, &st, 1, 0);
        free(maxbuf);
        /* B-P2-10：老镜像密码年龄已超上限时，chage -M 会当场过期；
         * 同步把 last-change 调到留 7 天宽限（today-(max-7)），
         * 避免下次 sudo/登录被迫改密锁死。 */
        long last = (has_last && *last_s) ? strtol(last_s, NULL, 10) : 0;
        long today = days_today();
        if (last > 0 && today - last > max_days && max_days > 7) {
            char *dbuf = str_fmt("%ld", today - (max_days - 7));
            struct txn_step st2;
            memset(&st2, 0, sizeof(st2));
            st2.onfail = ONFAIL_CONTINUE;
            const char *av2[] = {"chage", "-d", dbuf, "--", user, NULL};
            st2.argv = av2;
            txn_queue_run_steps(t, &st2, 1, 0);
            free(dbuf);
        }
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
            int clam_en = svc_enabled_state("clamav-daemon");
            if (clam_en == 3)
                txn_queue_svc(t, ENGSVC_UNMASK, "clamav-daemon.service");
            if (clam_en == 0 || clam_en == 3)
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
