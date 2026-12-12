/* checks_server.c — Windows Server 角色检查 3 项（v3 M3S-B，设计 §3.8）。
 *
 *   win_server_role_baseline   角色基线（Miscellaneous / base / audit-only）
 *   win_server_role_services   角色必需服务正向验证（Insecure services / base / cp-core）
 *   win_server_role_hardening  角色链与服务器特有面（Malware / deep / audit-only）
 *
 * 通则（与 vendor/windows/checks.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn/facts 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（sc.exe / wevtutil.exe /
 *   icacls.exe），PowerShell 只走 -EncodedCommand 静态脚本（动态值不进
 *   -Command 字符串）；fix 只向 txn 排队 ENABLE/START，绝不默认 restart
 *   关键服务、不直接删除任何东西。
 * - 事实：3 项检查共用 facts_collect_cached()（按扫描缓存），不各自调
 *   facts_collect；一次 Get-WindowsFeature 约数秒，单次扫描只采一次。
 *   角色事实（windows.roles / windows.features）缺失时 3 项一律
 *   F_UNSUPPORTED——非 Server 宿主、Server Core 最小化安装（零角色时
 *   两键均缺席，无法与采集失败区分）与采集失败都走此口径，诚实降级。
 * - 角色→服务映射写死在代码数据表（公开知识，见 win_server_role_services）；
 *   角色"已安装"按 windows.roles ∪ windows.features 的并集判定（FS-FileServer
 *   等角色服务的 FeatureType 为 Role Service，只在 features 里出现）。
 * - D5-P1-7：服务二进制路径面与角色关键文件 ACL 面取系统根一律走
 *   engine.h 的 win_verified_system_root（GetWindowsDirectoryW + 环境
 *   交叉校验），不再 getenv("SystemRoot")；校验失败时整面 WARN 跳过，
 *   不回落 C:\Windows。win_server_path_is_system 本体的匹配口径未动
 *   （D5-P2-32 子串匹配是 P2，本轮不修）。未在真机验证。
 * - 场景角色清单：EV checks.win_server_role_baseline.expected_values.
 *   required_roles / prohibited_roles 优先，其次 [scenario] 同名键；
 *   未声明时 baseline 只 INFO，不误判 FAIL。
 * - deep 项（role_hardening）按 §5.5 走 deep 纪律：本批默认 audit-only，
 *   只审计不修复（fix 恒返回 2）；误报面（企业监控代理、合法管理工具）
 *   写进 finding 文案。独立终审与变异自证见自检
 *   tests/selftest_m3s_roles.c（纯解析器变异用例）。
 * - 正向保护：win_server_service_exempt() 供 win_dangerous_services 调用，
 *   豁免语义见其注释（已安装角色的必需服务，场景未禁止即豁免；场景
 *   required_roles 声明时 required 优先于 prohibited）。
 *
 * 本文件消费的配置/期望值：
 *   [scenario]  required_roles / prohibited_roles（逗号或空白分隔）
 *   EV win_server_role_baseline.required_roles / .prohibited_roles
 *   EV win_server_role_hardening.allowed_iis_sites（缺省 "Default Web Site"）
 *   EV win_server_role_hardening.allowed_app_pools（缺省 "DefaultAppPool"）
 */
#include "checks_server.h"
#include "checks_win_b.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../engine/winutil.h"
#include "../../util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------- 通用辅助（与 vendor/windows/checks.c 同口径的小副本） ---------- */

static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) { sv_push_dup(&sv, p); break; }
        size_t len = (size_t)(nl - p);
        while (len > 0 && p[len - 1] == '\r') len--;
        sv_push(&sv, xstrndup(p, len));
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

static const char *find_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return NULL;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return p;
    }
    return NULL;
}

/* 逗号分隔的清单：拆成 trim 后的 token（空 token 跳过）。 */
static void csv_tokens(const char *csv, struct strvec *out)
{
    if (!csv) return;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != ',' && *e != ' ' && *e != '\t') e++;
        sv_push(out, xstrndup(p, (size_t)(e - p)));
        p = e;
    }
}

/* 仅逗号分隔的清单匹配（条目本身可含空格，如 IIS 站点名
 * "Default Web Site"）：按逗号切分、trim 后整条比对，大小写不敏感。 */
int win_server_list_has(const char *list_csv, const char *name)
{
    if (!list_csv || !name) return 0;
    const char *p = list_csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        if (len > 0 && len == strlen(name) &&
            strncasecmp(p, name, len) == 0)
            return 1;
        p = e ? e + 1 : p + len;
    }
    return 0;
}

static int csv_has(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], name) == 0) found = 1;
    sv_free(&tv);
    return found;
}

static EngResult run_av(const char *const *argv)
{
    return eng_shell_argv((const char **)argv);
}

static EngResult run_ps_static(const char *script)
{
    /* deep10 D-37：与 win_a–f 同口径的 UTF-8 前缀，防本地化输出乱码 */
    char *full = str_fmt(
        "$OutputEncoding=[Console]::OutputEncoding="
        "[System.Text.Encoding]::UTF8;" WIN_PS_PIPE_ESCAPE_FN "%s", script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) {
        EngResult r;
        r.rc = -1; r.out = xstrdup(""); r.err = xstrdup("encoded command failed");
        return r;
    }
    const char *av[6];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-EncodedCommand";
    av[4] = enc;
    av[5] = NULL;
    EngResult r = eng_shell_argv(av);
    free(enc);
    return r;
}

/* ---------- 角色→必需服务映射表（公开知识；可测、可扩展） ---------- */

struct role_svc_map {
    const char *role;
    const char *services[6];
    int n_services;
};

/* deep12 B-P1-8：角色名以 Get-WindowsFeature 的 Name 为准——旧表
 * 含死名 WSUS（真实名 UpdateServices，永不命中）与 FTP（与
 * Web-Ftp-Server 重复），且缺 UpdateServices/ADFS/FS-Resource-
 * Manager/FS-iSCSITarget-Server/Failover-Clustering/RDS-Gateway/
 * RDS-Licensing/RDS-Connection-Broker/SMTP-Server/SNMP-Service
 * 等；AD-Domain-Services 缺 DFSR（SYSVOL 复制，停用即断复制）。
 * ADLDS 服务名含实例名（ADAM_<instance>），无法静态映射，不入表
 * （role_services 对其不做正向验证，属已知残余）。 */
static const struct role_svc_map ROLE_SVC_MAP[] = {
    { "DNS",                { "DNS",  NULL, NULL, NULL, NULL, NULL }, 1 },
    { "DHCP",               { "DHCPServer", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "Web-Server",         { "W3SVC", "WAS", NULL, NULL, NULL, NULL }, 2 },
    { "FS-FileServer",      { "LanmanServer", NULL, NULL, NULL, NULL, NULL }, 1 },
    /* deep10 D-42：AD 不假设 DNS 必装（DNS 是独立角色） */
    { "AD-Domain-Services", { "NTDS", "KDC", "Netlogon", "DFSR", NULL, NULL }, 4 },
    { "Web-Ftp-Server",     { "FTPSVC", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "Remote-Desktop-Services", { "TermService", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "RDS-RD-Server",      { "TermService", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "RDS-Gateway",        { "TSGateway", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "RDS-Licensing",      { "TermServLicensing", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "RDS-Connection-Broker", { "Tssdis", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "RDS-Web-Access",     { "W3SVC", "WAS", NULL, NULL, NULL, NULL }, 2 },
    { "Print-Services",     { "Spooler", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "Print-Server",       { "Spooler", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "ADCS-Cert-Authority", { "CertSvc", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "ADFS-Federation",    { "adfssrv", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "NPAS",               { "IAS", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "Routing",            { "RemoteAccess", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "RemoteAccess",       { "RemoteAccess", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "Hyper-V",            { "vmms", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "FS-DFS-Replication", { "DFSR", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "FS-DFS-Namespace",   { "DFSN", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "FS-Resource-Manager", { "SrmSvc", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "FS-iSCSITarget-Server", { "WinTarget", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "Failover-Clustering", { "ClusSvc", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "WDS",                { "WDSServer", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "UpdateServices",     { "WsusService", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "SMTP-Server",        { "SMTPSVC", NULL, NULL, NULL, NULL, NULL }, 1 },
    { "SNMP-Service",       { "SNMP", NULL, NULL, NULL, NULL, NULL }, 1 },
};

const char *const *win_server_role_services(const char *role, int *n_out)
{
    if (n_out) *n_out = 0;
    if (!role) return NULL;
    for (size_t i = 0; i < sizeof(ROLE_SVC_MAP) / sizeof(ROLE_SVC_MAP[0]); i++) {
        if (strcasecmp(ROLE_SVC_MAP[i].role, role) == 0) {
            if (n_out) *n_out = ROLE_SVC_MAP[i].n_services;
            return ROLE_SVC_MAP[i].services;
        }
    }
    return NULL;
}

int win_server_role_installed(const char *roles_csv, const char *role)
{
    return csv_has(roles_csv, role);
}

int win_server_service_protected_by_role(const char *svc,
                                         const char *roles_csv,
                                         const char *feats_csv)
{
    if (!svc || !*svc) return 0;
    const char *lists[2] = { roles_csv, feats_csv };
    for (int li = 0; li < 2; li++) {
        if (!lists[li] || !*lists[li]) continue;
        struct strvec tv = {0};
        csv_tokens(lists[li], &tv);
        int hit = 0;
        for (size_t i = 0; i < tv.n && !hit; i++) {
            int ns = 0;
            const char *const *svcs = win_server_role_services(tv.v[i], &ns);
            if (!svcs) continue;
            for (int j = 0; j < ns; j++)
                if (strcasecmp(svcs[j], svc) == 0) hit = 1;
        }
        sv_free(&tv);
        if (hit) return 1;
    }
    return 0;
}

/* ---------- 场景角色清单与已安装角色清单 ---------- */

char *win_server_scenario_roles(const char *key)
{
    if (!key || !*key) return NULL;
    const char *ev = profile_expected_value("win_server_role_baseline", key);
    if (ev && *ev) return xstrdup(ev);
    int n = 0;
    char **list = cfg_get_list("scenario", key, &n);
    if (!list || n == 0) { cfg_free_list(list, n); return NULL; }
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n; i++) {
        if (i) sb_add(&sb, ",");
        sb_add(&sb, list[i]);
    }
    cfg_free_list(list, n);
    return sb.buf ? sb.buf : NULL;
}

/* 已安装角色清单：windows.roles ∪ windows.features 的并集（去重，
 * 逗号串）；两事实键均缺失/均空时返回 NULL（调用方判 F_UNSUPPORTED）。 */
static char *installed_roles_csv(void)
{
    const struct fact_set *fs = facts_collect_cached();
    if (!fs) return NULL;
    const char *roles = fact_get(fs, "windows.roles");
    const char *feats = fact_get(fs, "windows.features");
    if ((!roles || !*roles) && (!feats || !*feats)) return NULL;
    struct strvec sv = {0};
    struct strvec tmp = {0};
    csv_tokens(roles, &tmp);
    csv_tokens(feats, &tmp);
    for (size_t i = 0; i < tmp.n; i++) {
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++)
            if (strcasecmp(sv.v[j], tmp.v[i]) == 0) dup = 1;
        if (!dup) sv_push_dup(&sv, tmp.v[i]);
    }
    sv_free(&tmp);
    if (sv.n == 0) { sv_free(&sv); return NULL; }
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < sv.n; i++) {
        if (i) sb_add(&sb, ",");
        sb_add(&sb, sv.v[i]);
    }
    sv_free(&sv);
    return sb.buf ? sb.buf : xstrdup("");
}

int win_server_rds_installed(void)
{
    char *roles = installed_roles_csv();
    if (!roles) return 0;
    static const char *const RDS_ROLES[] = {
        "Remote-Desktop-Services", "RDS-RD-Server", "RDS-Gateway",
        "RDS-Connection-Broker", "RDS-Web-Access", NULL
    };
    int hit = 0;
    for (int i = 0; RDS_ROLES[i]; i++)
        if (csv_has(roles, RDS_ROLES[i])) hit = 1;
    free(roles);
    return hit;
}

/* ---------- 正向保护豁免判定 ---------- */

int win_server_service_exempt(const char *svc, char *role_out, size_t role_sz)
{
    if (!svc || !*svc) return 0;
    if (role_out && role_sz) role_out[0] = '\0';
    char *roles = installed_roles_csv();
    if (!roles) return 0;
    char *req = win_server_scenario_roles("required_roles");
    char *proh = win_server_scenario_roles("prohibited_roles");
    int exempt = 0;
    char hit[128] = "";
    struct strvec tv = {0};
    csv_tokens(roles, &tv);
    for (size_t i = 0; i < tv.n && !exempt; i++) {
        int ns = 0;
        const char *const *svcs = win_server_role_services(tv.v[i], &ns);
        if (!svcs) continue;
        for (int j = 0; j < ns; j++) {
            if (strcasecmp(svcs[j], svc) != 0) continue;
            /* 角色命中：required 声明时 required 优先于 prohibited；
             * 否则（未声明 required）只要角色不在 prohibited 里即豁免。
             * 只有"明确禁止且未被 required 覆盖"的角色才不豁免。 */
            if (req && csv_has(req, tv.v[i])) {
                exempt = 1;
            } else if (proh && csv_has(proh, tv.v[i])) {
                exempt = 0;
            } else {
                exempt = 1;
            }
            if (exempt) snprintf(hit, sizeof(hit), "%s", tv.v[i]);
            break;
        }
    }
    sv_free(&tv);
    free(req);
    free(proh);
    free(roles);
    if (exempt && role_out && role_sz) snprintf(role_out, role_sz, "%s", hit);
    return exempt;
}

/* ---------- 纯文本解析器 ---------- */

int win_server_parse_sc_qc_path(const char *text, char *path_out, size_t sz)
{
    if (path_out && sz) path_out[0] = '\0';
    if (!text) return -1;
    int n = 0;
    char **lines = split_lines(text, &n);
    int rc = -1;
    for (int i = 0; i < n && rc != 0; i++) {
        const char *hit = find_ci(lines[i], "BINARY_PATH_NAME");
        if (!hit) continue;
        const char *colon = strchr(hit, ':');
        if (!colon) continue;
        const char *p = colon + 1;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        /* deep10 D-18 同款：未加引号含空格路径按可执行后缀边界取，
         * 不再在首个空格处截断 */
        char buf[1024];
        if (win_b_parse_service_path(p, NULL, buf, sizeof(buf)) != 0)
            continue;
        if (!buf[0]) continue;
        if (path_out && sz) snprintf(path_out, sz, "%s", buf);
        rc = 0;
    }
    free_lines(lines, n);
    return rc;
}

int win_server_path_is_system(const char *path, const char *sysroot)
{
    if (!path || !*path) return 0;
    char lower[1024];
    size_t i = 0;
    for (; path[i] && i < sizeof(lower) - 1; i++)
        lower[i] = (char)tolower((unsigned char)path[i]);
    lower[i] = '\0';
    /* deep10 D-17 同类：%SystemRoot% 后须跟 \System32\ 或 \SysWOW64\，
     * %SystemRoot%\evil.exe 不算系统路径 */
    if (starts_with(lower, "%systemroot%\\system32\\") ||
        starts_with(lower, "%systemroot%\\syswow64\\") ||
        starts_with(lower, "%windir%\\system32\\") ||
        starts_with(lower, "%windir%\\syswow64\\"))
        return 1;
    char root[256];
    if (sysroot && *sysroot) {
        size_t j = 0;
        for (; sysroot[j] && j < sizeof(root) - 1; j++)
            root[j] = (char)tolower((unsigned char)sysroot[j]);
        root[j] = '\0';
    } else {
        snprintf(root, sizeof(root), "c:\\windows");
    }
    /* 根路径尾部反斜杠归一化：C:\Windows\ 与 C:\Windows 等价 */
    size_t rl = strlen(root);
    while (rl > 0 && root[rl - 1] == '\\') root[--rl] = '\0';
    char pfx[300];
    snprintf(pfx, sizeof(pfx), "%s\\system32\\", root);
    if (starts_with(lower, pfx)) return 1;
    snprintf(pfx, sizeof(pfx), "%s\\syswow64\\", root);
    if (starts_with(lower, pfx)) return 1;
    /* Program Files 盘符按 sysroot 盘符派生（系统装 D 盘时 C:\\Program
     * Files 不是系统程序目录）；sysroot 缺失时回落 C: 保旧口径 */
    {
        char drive = (root[0] && root[1] == ':') ? root[0] : 'c';
        char pf[64];
        snprintf(pf, sizeof(pf), "%c:\\program files\\", drive);
        if (starts_with(lower, pf)) return 1;
        snprintf(pf, sizeof(pf), "%c:\\program files (x86)\\", drive);
        if (starts_with(lower, pf)) return 1;
    }
    return 0;
}

int win_server_parse_iis_names(const char *text, const char *kind,
                               char ***names_out)
{
    if (names_out) *names_out = NULL;
    if (!text || !kind) return 0;
    char pfx[32];
    snprintf(pfx, sizeof(pfx), "%s=", kind);
    size_t plen = strlen(pfx);
    struct strvec sv = {0};
    int n = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, pfx, plen) != 0) continue;
        const char *v = t + plen;
        const char *bar = strchr(v, '|');
        size_t len = bar ? (size_t)(bar - v) : strlen(v);
        while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;
        if (len == 0) continue;
        char *nmv = xstrndup(v, len);
        win_pipe_unescape(nmv);
        sv_push(&sv, nmv);
    }
    free_lines(lines, n);
    int count = (int)sv.n;
    if (names_out) *names_out = sv.v;
    else sv_free(&sv);
    return count;
}

/* 可疑持久化标记（与 vendor/windows/checks.c 的 WIN_SUSPICIOUS_MARKERS
 * 同源，补 Windows 常见项；WMI 消费者命令行命中任一即判可疑）。 */
static const char *const WIN_SERVER_SUSPICIOUS_MARKERS[] = {
    "\\Temp\\", "AppData", "%TEMP%", "Users\\Public", "\\ProgramData\\",
    "powershell", "-enc", "http://", "https://", "mshta", "bitsadmin",
    "certutil -urlcache", "curl", "wget", "rundll32", "regsvr32 /s http",
    "wscript", "cscript", NULL
};

static int content_suspicious_server(const char *s)
{
    if (!s) return 0;
    for (int i = 0; WIN_SERVER_SUSPICIOUS_MARKERS[i]; i++)
        if (find_ci(s, WIN_SERVER_SUSPICIOUS_MARKERS[i])) return 1;
    return 0;
}

int win_server_parse_wmi2(const char *text, int *n_bindings,
                          int *n_suspicious, int *n_orphan_suspicious,
                          char *bad_out, size_t bad_sz)
{
    if (n_bindings) *n_bindings = 0;
    if (n_suspicious) *n_suspicious = 0;
    if (n_orphan_suspicious) *n_orphan_suspicious = 0;
    if (bad_out && bad_sz) bad_out[0] = '\0';
    if (!text) return -1;
    int n = 0;
    char **lines = split_lines(text, &n);
    int nb = 0, ns = 0, no = 0;
    char bad[512] = "";
    /* 先收集绑定行文本，用于判断 consumer 是否已被绑定 */
    struct sbuf binds;
    sb_init(&binds);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "BIND=", 5) == 0) {
            nb++;
            sb_add(&binds, t);
            sb_add(&binds, "\n");
        }
    }
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "CONSUMER=", 9) != 0) continue;
        const char *cls = t + 9;
        const char *bar = strchr(cls, '|');
        char cname[128] = "";
        size_t cl = bar ? (size_t)(bar - cls) : strlen(cls);
        if (cl >= sizeof(cname)) cl = sizeof(cname) - 1;
        memcpy(cname, cls, cl);
        cname[cl] = '\0';
        /* consumer 名（新格式 NAME=；旧格式无名则按已绑定处理保旧语义） */
        char name[128] = "";
        const char *nm = find_ci(t, "|NAME=");
        if (nm) {
            const char *v = nm + 6;
            const char *e = strchr(v, '|');
            size_t ll = e ? (size_t)(e - v) : strlen(v);
            if (ll >= sizeof(name)) ll = sizeof(name) - 1;
            memcpy(name, v, ll);
            name[ll] = '\0';
        }
        /* 三个执行面全查（D-43）：CommandLineTemplate/ScriptText/ExecutablePath */
        static const char *const FIELDS[] = { "|CMD=", "|SCRIPT=", "|EXE=",
                                              "|FILE=", "|SMTP=", NULL };
        const char *hit_val = NULL;
        for (int k = 0; FIELDS[k]; k++) {
            const char *v = find_ci(t, FIELDS[k]);
            if (!v) continue;
            v += strlen(FIELDS[k]);
            char val[512];
            const char *e = strchr(v, '|');
            size_t ll = e ? (size_t)(e - v) : strlen(v);
            if (ll >= sizeof(val)) ll = sizeof(val) - 1;
            memcpy(val, v, ll);
            val[ll] = '\0';
            win_pipe_unescape(val);
            if (content_suspicious_server(val)) { hit_val = v; break; }
        }
        if (!hit_val) continue;
        int bound = 1;
        if (name[0] && binds.buf) {
            /* 绑定引用形如 __EventConsumer.Name="<名>" */
            bound = find_ci(binds.buf, name) != NULL;
        } else if (name[0] && nb == 0) {
            bound = 0;
        }
        if (bound) ns++;
        else no++;
        if (!bad[0])
            snprintf(bad, sizeof(bad), "%s%s: %.120s",
                     cname[0] ? cname : "?", bound ? "" : "（未绑定）",
                     hit_val);
    }
    sb_free(&binds);
    free_lines(lines, n);
    if (n_bindings) *n_bindings = nb;
    if (n_suspicious) *n_suspicious = ns;
    if (n_orphan_suspicious) *n_orphan_suspicious = no;
    if (bad_out && bad_sz && bad[0]) snprintf(bad_out, bad_sz, "%s", bad);
    return 0;
}

int win_server_parse_wmi(const char *text, int *n_bindings, int *n_suspicious,
                         char *bad_out, size_t bad_sz)
{
    return win_server_parse_wmi2(text, n_bindings, n_suspicious, NULL,
                                 bad_out, bad_sz);
}

int win_server_log_listed(const char *text, const char *log)
{
    if (!text || !log) return 0;
    int n = 0;
    char **lines = split_lines(text, &n);
    int found = 0;
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strcasecmp(t, log) == 0) found = 1;
    }
    free_lines(lines, n);
    return found;
}

int win_server_parse_icacls_wide(const char *text, char *grant_out,
                                 size_t grant_sz)
{
    if (grant_out && grant_sz) grant_out[0] = '\0';
    if (!text) return 0;
    static const char *const WIDE_PRINCIPALS[] = {
        "Everyone:", "BUILTIN\\Users:", "NT AUTHORITY\\Authenticated Users:",
        NULL
    };
    int n = 0;
    char **lines = split_lines(text, &n);
    int hit = 0;
    for (int i = 0; i < n && !hit; i++) {
        for (int k = 0; WIDE_PRINCIPALS[k]; k++) {
            const char *p = find_ci(lines[i], WIDE_PRINCIPALS[k]);
            if (!p) continue;
            const char *grant = p + strlen(WIDE_PRINCIPALS[k]);
            /* deep10 D-43：(DENY) 行是拒绝项，不算过宽授权 */
            if (find_ci(grant, "(DENY)")) continue;
            /* 只有 (F)/(M) 算过宽；(RX)/(R)/(W) 等读/写不算 */
            if (find_ci(grant, "(F)") || find_ci(grant, "(M)")) {
                hit = 1;
                if (grant_out && grant_sz) {
                    char *t = trim(lines[i]);
                    snprintf(grant_out, grant_sz, "%.200s", t);
                }
            }
            break;
        }
    }
    free_lines(lines, n);
    return hit;
}

/* ================= 1. win_server_role_baseline 角色基线 =================
 * 设计 §3.8：读 windows.roles/windows.features 事实，列出已安装角色，
 * 与场景 required_roles / prohibited_roles 比对。场景未声明时只 INFO，
 * 不误判 FAIL；角色事实缺失时 F_UNSUPPORTED。audit-only：fix 恒返回 2。 */
static int scan_win_server_role_baseline(struct findings *out)
{
    char *roles = installed_roles_csv();
    if (!roles) {
        findings_add(out, F_UNSUPPORTED,
                     "角色事实缺失（windows.roles/windows.features 均未采集到："
                     "非 Server 宿主、零角色安装或 Get-WindowsFeature 采集失败），"
                     "本项不适用");
        return 0;
    }
    /* 分开展示两事实键：roles 是角色名，features 还含角色服务等功能名 */
    const struct fact_set *fs = facts_collect_cached();
    const char *r = fact_get(fs, "windows.roles");
    const char *f = fact_get(fs, "windows.features");
    if (r && *r)
        findings_add(out, F_PASS, "已安装服务器角色：%s", r);
    if (f && *f)
        findings_add(out, F_PASS, "已安装服务器功能：%s", f);
    char *req = win_server_scenario_roles("required_roles");
    char *proh = win_server_scenario_roles("prohibited_roles");
    if (!req && !proh) {
        findings_add(out, F_PASS,
                     "INFO：未声明场景角色基线（required_roles/prohibited_roles），"
                     "仅列出已安装角色，不误判");
    } else {
        if (req) {
            struct strvec tv = {0};
            csv_tokens(req, &tv);
            for (size_t i = 0; i < tv.n; i++) {
                if (win_server_role_installed(roles, tv.v[i]))
                    findings_add(out, F_PASS, "场景必需角色 %s 已安装", tv.v[i]);
                else
                    findings_add(out, F_FAIL, "场景必需角色 %s 未安装", tv.v[i]);
            }
            sv_free(&tv);
        }
        if (proh) {
            struct strvec tv = {0};
            csv_tokens(proh, &tv);
            for (size_t i = 0; i < tv.n; i++) {
                if (win_server_role_installed(roles, tv.v[i]))
                    findings_add(out, F_FAIL, "禁止角色 %s 已安装", tv.v[i]);
                else
                    findings_add(out, F_PASS, "禁止角色 %s 未安装", tv.v[i]);
            }
            sv_free(&tv);
        }
    }
    free(req);
    free(proh);
    free(roles);
    return 0;
}

static int fix_win_server_role_baseline(struct txn *t)
{
    (void)t;
    /* audit-only：角色基线是清单比对，无自动修复语义，返回 2 人工研判 */
    return 2;
}

/* ================= 2. win_server_role_services 角色必需服务正向验证 =================
 * 设计 §3.8：对每个已安装角色做必需服务正向验证（installed+enabled+
 * running）。只读优先，fix 只排队 ENABLE/START（交互式），绝不默认
 * restart 关键服务；未安装的服务不排队 ENABLE（sc query 探活）。
 * 角色事实缺失时 scan 为 F_UNSUPPORTED、fix 返回 2。 */
static int scan_win_server_role_services(struct findings *out)
{
    char *roles = installed_roles_csv();
    if (!roles) {
        findings_add(out, F_UNSUPPORTED,
                     "角色事实缺失（windows.roles/windows.features 均未采集到），"
                     "无法确定已安装角色，本项不适用");
        return 0;
    }
    struct strvec tv = {0};
    csv_tokens(roles, &tv);
    int checked = 0, unmapped = 0;
    struct sbuf unmapped_names;
    sb_init(&unmapped_names);
    /* 同一服务可属多个角色（如 DNS 同时是 DNS 角色与 AD DS 的必需服务）：
     * 只验一次，归属首次命中的角色，避免重复 finding。 */
    struct strvec done = {0};
    for (size_t i = 0; i < tv.n; i++) {
        int ns = 0;
        const char *const *svcs = win_server_role_services(tv.v[i], &ns);
        if (!svcs) {
            unmapped++;
            if (unmapped_names.len) sb_add(&unmapped_names, ",");
            sb_add(&unmapped_names, tv.v[i]);
            continue;
        }
        for (int j = 0; j < ns; j++) {
            const char *svc = svcs[j];
            int seen = 0;
            for (size_t k = 0; k < done.n; k++)
                if (strcasecmp(done.v[k], svc) == 0) seen = 1;
            if (seen) continue;
            sv_push_dup(&done, svc);
            checked++;
            int en = eng_service(ENGSVC_IS_ENABLED, svc, NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, svc, NULL);
            if (en == 0 && ac == 0) {
                findings_add(out, F_PASS, "角色 %s 必需服务 %s：已启用、正在运行",
                             tv.v[i], svc);
            } else if (en == 1) {
                findings_add(out, F_FAIL,
                             "角色 %s 必需服务 %s 未启用或未安装（IS_ENABLED 假）",
                             tv.v[i], svc);
            } else if (en < 0 && ac < 0) {
                findings_add(out, F_WARN,
                             "角色 %s 必需服务 %s 启用与运行状态均无法判定"
                             "（enabled rc=%d, active rc=%d），请人工确认",
                             tv.v[i], svc, en, ac);
            } else if (en < 0) {
                findings_add(out, F_WARN,
                             "角色 %s 必需服务 %s 启用状态无法判定（rc=%d），请人工确认",
                             tv.v[i], svc, en);
                if (ac == 1)
                    findings_add(out, F_FAIL, "角色 %s 必需服务 %s 未运行",
                                 tv.v[i], svc);
            } else { /* en == 0 */
                if (ac == 1)
                    findings_add(out, F_FAIL, "角色 %s 必需服务 %s 已启用但未运行",
                                 tv.v[i], svc);
                else
                    findings_add(out, F_WARN,
                                 "角色 %s 必需服务 %s 运行状态无法判定（rc=%d），"
                                 "请人工确认", tv.v[i], svc, ac);
            }
        }
    }
    if (unmapped > 0)
        findings_add(out, F_PASS,
                     "INFO：%d 个已安装角色无内置服务映射（映射表未覆盖），"
                     "跳过其正向验证：%s", unmapped,
                     unmapped_names.buf ? unmapped_names.buf : "");
    if (checked == 0)
        findings_add(out, F_PASS,
                     "INFO：已安装的 %d 个角色均无内置服务映射，无正向验证项",
                     (int)tv.n);
    sb_free(&unmapped_names);
    sv_free(&done);
    sv_free(&tv);
    free(roles);
    return 0;
}

/* sc.exe query 探活：rc==0 为已安装；其余（1060 未安装、工具缺失）为未安装/未知。
 * fix 只对已安装服务排队 ENABLE/START，避免对不存在的服务提交失败动作。 */
static int win_svc_installed(const char *svc)
{
    const char *av[4];
    av[0] = "sc.exe"; av[1] = "query"; av[2] = svc; av[3] = NULL;
    EngResult r = run_av(av);
    int ok = (r.rc == 0);
    eng_result_free(&r);
    return ok;
}

static int fix_win_server_role_services(struct txn *t)
{
    char *roles = installed_roles_csv();
    if (!roles) return 2;
    int queued = 0;
    struct strvec tv = {0};
    csv_tokens(roles, &tv);
    struct strvec done = {0};
    for (size_t i = 0; i < tv.n; i++) {
        int ns = 0;
        const char *const *svcs = win_server_role_services(tv.v[i], &ns);
        if (!svcs) continue;
        for (int j = 0; j < ns; j++) {
            const char *svc = svcs[j];
            int seen = 0;
            for (size_t k = 0; k < done.n; k++)
                if (strcasecmp(done.v[k], svc) == 0) seen = 1;
            if (seen) continue;
            sv_push_dup(&done, svc);
            if (!win_svc_installed(svc)) continue;
            int en = eng_service(ENGSVC_IS_ENABLED, svc, NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, svc, NULL);
            if (en == 1) {
                txn_queue_svc(t, ENGSVC_ENABLE, svc);
                queued = 1;
            }
            /* 只拉起已启用（或刚排队启用）的服务；绝不 restart。 */
            if (ac == 1 && en != -1) {
                txn_queue_svc(t, ENGSVC_START, svc);
                queued = 1;
            }
        }
    }
    sv_free(&tv);
    sv_free(&done);
    free(roles);
    return queued ? 0 : 2;
}

/* ================= 3. win_server_role_hardening 角色加固审计 =================
 * 设计 §3.8 deep 面：未授权 IIS 站点/应用池（仅 Web-Server 命中时）、
 * 服务二进制路径劫持、WMI 事件订阅、角色事件日志缺口、角色关键文件 ACL。
 * 按 §5.5 走 deep 纪律：本批默认 audit-only，只审计不修复（fix 恒返回 2）；
 * 各面探查失败时 WARN（需人工确认），不谎报 PASS、不误判 FAIL。
 * 误报面：企业监控代理（WMI 订阅/计划任务链）、合法管理工具（ACL 放宽）。 */
static void harden_iis_face(struct findings *out)
{
    const char *ev_sites = profile_expected_value("win_server_role_hardening",
                                                  "allowed_iis_sites");
    const char *ev_pools = profile_expected_value("win_server_role_hardening",
                                                  "allowed_app_pools");
    const char *sites_allow = (ev_sites && *ev_sites) ? ev_sites : "Default Web Site";
    const char *pools_allow = (ev_pools && *ev_pools) ? ev_pools : "DefaultAppPool";

    EngResult r = run_ps_static(
        "if(Get-Command Get-Website -ErrorAction SilentlyContinue){'IIS_OK=1'};"
        "Get-Website | ForEach-Object { 'SITE=' + (ccsE $_.Name) + '|STATE=' + (ccsE $_.State) }");
    if (r.rc != 0 || !r.out || !find_ci(r.out, "IIS_OK=1")) {
        /* deep10 D-43：cmdlet 不可用时空输出不假 PASS */
        findings_add(out, F_WARN,
                     "无法枚举 IIS 站点（PowerShell 查询失败），需人工确认站点清单");
    } else {
        char **names = NULL;
        int n = win_server_parse_iis_names(r.out, "SITE", &names);
        int bad = 0;
        for (int i = 0; i < n; i++) {
            /* 站点名含空格：必须用仅逗号分隔的匹配，csv_has 会把
             * "Default Web Site" 拆散而误判 */
            if (!win_server_list_has(sites_allow, names[i])) {
                findings_add(out, F_FAIL,
                             "未授权 IIS 站点：%s（场景允许：%s），需人工研判",
                             names[i], sites_allow);
                bad++;
            }
            free(names[i]);
        }
        free(names);
        if (bad == 0)
            findings_add(out, F_PASS, "IIS 站点共 %d 个，均在场景允许清单内", n);
    }
    eng_result_free(&r);

    r = run_ps_static(
        "if(Get-Command Get-IISAppPool -ErrorAction SilentlyContinue){'IIS_OK=1'};"
        "Get-IISAppPool | ForEach-Object { 'POOL=' + (ccsE $_.Name) + '|STATE=' + (ccsE $_.State) }");
    if (r.rc != 0 || !r.out || !find_ci(r.out, "IIS_OK=1")) {
        findings_add(out, F_WARN,
                     "无法枚举 IIS 应用池（PowerShell 查询失败，Server Core 或 "
                     "WebAdministration 模块缺失时常见），需人工确认");
    } else {
        char **names = NULL;
        int n = win_server_parse_iis_names(r.out, "POOL", &names);
        int bad = 0;
        for (int i = 0; i < n; i++) {
            if (!win_server_list_has(pools_allow, names[i])) {
                findings_add(out, F_FAIL,
                             "未授权 IIS 应用池：%s（场景允许：%s），需人工研判",
                             names[i], pools_allow);
                bad++;
            }
            free(names[i]);
        }
        free(names);
        if (bad == 0)
            findings_add(out, F_PASS, "IIS 应用池共 %d 个，均在场景允许清单内", n);
    }
    eng_result_free(&r);
}

static void harden_svc_path_face(struct findings *out, const char *roles)
{
    struct strvec tv = {0};
#ifdef _WIN32
    /* D5-P1-7：系统根取经校验的值（GetWindowsDirectoryW + 环境交叉校验，
     * 见 engine.h 的 win_verified_system_root），不用进程环境里的
     * SystemRoot——环境被污染时旧写法会把 win_server_path_is_system
     * 的 System32 前缀判据一并骗过而报 PASS。校验失败时 fail-closed：
     * 整面跳过并 WARN，不以 C:\Windows 缺省猜测（win_server_path_is_system
     * 的 NULL 缺省正是报告指出会被污染的口径）。未在真机验证。 */
    char sysroot_buf[512];
    const char *sysroot = NULL;
    if (win_verified_system_root(sysroot_buf, sizeof(sysroot_buf)) == 0)
        sysroot = sysroot_buf;
    if (!sysroot) {
        findings_add(out, F_WARN,
                     "无法确定系统目录（经校验的系统根不可用），"
                     "跳过服务二进制路径面");
        return;
    }
#else
    /* 非 Windows 构建：本面只在 Windows 宿主上执行，此处仅为 Linux
     * 语法检查保留旧口径，不进入运行时判定。 */
    const char *sysroot = getenv("SystemRoot");
#endif
    csv_tokens(roles, &tv);
    for (size_t i = 0; i < tv.n; i++) {
        int ns = 0;
        const char *const *svcs = win_server_role_services(tv.v[i], &ns);
        if (!svcs) continue;
        for (int j = 0; j < ns; j++) {
            const char *av[4];
            av[0] = "sc.exe"; av[1] = "qc"; av[2] = svcs[j]; av[3] = NULL;
            EngResult r = run_av(av);
            if (r.rc != 0 || !r.out) {
                findings_add(out, F_WARN,
                             "无法查询服务 %s 的二进制路径（sc qc 失败），需人工确认",
                             svcs[j]);
                eng_result_free(&r);
                continue;
            }
            char path[1024];
            if (win_server_parse_sc_qc_path(r.out, path, sizeof(path)) != 0) {
                findings_add(out, F_WARN,
                             "服务 %s 的 sc qc 输出无法解析出二进制路径，需人工确认",
                             svcs[j]);
            } else if (!win_server_path_is_system(path, sysroot)) {
                findings_add(out, F_FAIL,
                             "服务 %s 二进制路径异常：%s（不在系统/程序目录下，"
                             "疑似路径劫持，需人工研判）", svcs[j], path);
            } else {
                findings_add(out, F_PASS, "服务 %s 二进制路径正常：%s",
                             svcs[j], path);
            }
            eng_result_free(&r);
        }
    }
    sv_free(&tv);
}

static void harden_wmi_face(struct findings *out)
{
    EngResult r = run_ps_static(
        "Get-WmiObject -Namespace root\\subscription "
        "-Class __FilterToConsumerBinding | ForEach-Object "
        "{ 'BIND=' + $_.Filter + '=>' + $_.Consumer }; "
        "Get-WmiObject -Namespace root\\subscription -Class __EventConsumer | "
        "ForEach-Object { 'CONSUMER=' + (ccsE $_.__CLASS) + '|NAME=' + (ccsE $_.Name) + "
        "'|CMD=' + (ccsE $_.CommandLineTemplate) + '|SCRIPT=' + (ccsE $_.ScriptText) + "
        "'|EXE=' + (ccsE $_.ExecutablePath) + '|FILE=' + (ccsE $_.Filename) + "
        "'|SMTP=' + (ccsE $_.ToLine) }");
    if (r.rc != 0 || !r.out) {
        findings_add(out, F_WARN,
                     "无法查询 WMI 事件订阅（PowerShell 查询失败），需人工确认");
        eng_result_free(&r);
        return;
    }
    int nb = 0, ns = 0, no = 0;
    char bad[512];
    if (win_server_parse_wmi2(r.out, &nb, &ns, &no, bad, sizeof(bad)) != 0) {
        findings_add(out, F_WARN, "WMI 事件订阅输出无法解析，需人工确认");
    } else if (ns > 0) {
        findings_add(out, F_FAIL,
                     "发现 %d 个可疑 WMI 事件消费者（%s）——WMI 订阅是常见持久化"
                     "手段，需人工研判（误报面：企业监控代理）", ns, bad);
    } else if (no > 0) {
        /* 未绑定可疑 consumer 与 win_f 孤儿语义对齐：只 WARN 不 FAIL */
        findings_add(out, F_WARN,
                     "发现 %d 个未绑定的可疑 WMI 事件消费者（%s），"
                     "未构成订阅，仅报告", no, bad);
    } else if (nb > 0) {
        findings_add(out, F_WARN,
                     "发现 %d 个 WMI 事件订阅绑定，均无可疑命令行"
                     "（企业监控代理亦用此机制，需人工核对消费者）", nb);
    } else {
        findings_add(out, F_PASS, "无 WMI 事件订阅绑定");
    }
    eng_result_free(&r);
}

static void harden_eventlog_face(struct findings *out, const char *roles)
{
    static const struct { const char *role, *log; } ROLE_LOGS[] = {
        { "DNS", "DNS Server" },
        { "AD-Domain-Services", "Directory Service" },
    };
    const char *av[3];
    av[0] = "wevtutil.exe"; av[1] = "el"; av[2] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) {
        findings_add(out, F_WARN,
                     "无法列出事件日志（wevtutil 失败），无法核查角色日志缺口");
        eng_result_free(&r);
        return;
    }
    for (size_t i = 0; i < sizeof(ROLE_LOGS) / sizeof(ROLE_LOGS[0]); i++) {
        if (!win_server_role_installed(roles, ROLE_LOGS[i].role)) continue;
        if (win_server_log_listed(r.out, ROLE_LOGS[i].log))
            findings_add(out, F_PASS, "角色 %s 的事件日志 %s 存在",
                         ROLE_LOGS[i].role, ROLE_LOGS[i].log);
        else
            findings_add(out, F_WARN,
                         "角色 %s 的事件日志 %s 缺失（取证缺口：该角色审计事件"
                         "无处可查）", ROLE_LOGS[i].role, ROLE_LOGS[i].log);
    }
    eng_result_free(&r);
}

static void harden_acl_face(struct findings *out, const char *roles)
{
    static const struct { const char *role, *rel; } ROLE_FILES[] = {
        { "DNS", "System32\\dns" },
        { "AD-Domain-Services", "NTDS" },
        { "Web-Server", "System32\\inetsrv\\config\\applicationHost.config" },
    };
#ifdef _WIN32
    /* D5-P1-7：同 harden_svc_path_face，系统根取经校验的值；校验失败时
     * 跳过整面并 WARN，不以被污染的环境值拼 icacls 路径。 */
    char sysroot_buf[512];
    const char *sysroot = NULL;
    if (win_verified_system_root(sysroot_buf, sizeof(sysroot_buf)) == 0)
        sysroot = sysroot_buf;
#else
    /* 非 Windows 构建：仅为 Linux 语法检查保留旧口径。 */
    const char *sysroot = getenv("SystemRoot");
#endif
    if (!sysroot || !*sysroot) {
        findings_add(out, F_WARN,
                     "无法确定系统目录（经校验的系统根不可用），"
                     "跳过角色关键文件 ACL 面");
        return;
    }
    for (size_t i = 0; i < sizeof(ROLE_FILES) / sizeof(ROLE_FILES[0]); i++) {
        if (!win_server_role_installed(roles, ROLE_FILES[i].role)) continue;
        char *path = str_fmt("%s\\%s", sysroot, ROLE_FILES[i].rel);
        const char *av[3];
        av[0] = "icacls.exe"; av[1] = path; av[2] = NULL;
        EngResult r = run_av(av);
        if (r.rc != 0 || !r.out) {
            findings_add(out, F_WARN,
                         "无法读取 %s 的 ACL（icacls 失败：文件不存在或无权限）",
                         path);
        } else {
            char grant[256];
            if (win_server_parse_icacls_wide(r.out, grant, sizeof(grant)))
                findings_add(out, F_FAIL,
                             "角色关键文件 %s 含过宽授权：%s"
                             "（误报面：合法管理工具/安装程序可能放宽）",
                             path, grant);
            else
                findings_add(out, F_PASS, "角色关键文件 %s 的 ACL 无过宽授权",
                             path);
        }
        eng_result_free(&r);
        free(path);
    }
}

static int scan_win_server_role_hardening(struct findings *out)
{
    char *roles = installed_roles_csv();
    if (!roles) {
        findings_add(out, F_UNSUPPORTED,
                     "角色事实缺失（windows.roles/windows.features 均未采集到），"
                     "无法确定已安装角色，本项不适用");
        return 0;
    }
    if (win_server_role_installed(roles, "Web-Server"))
        harden_iis_face(out);
    else
        findings_add(out, F_PASS,
                     "INFO：未安装 Web-Server 角色，IIS 站点/应用池面不适用");
    harden_svc_path_face(out, roles);
    harden_wmi_face(out);
    harden_eventlog_face(out, roles);
    harden_acl_face(out, roles);
    free(roles);
    return 0;
}

static int fix_win_server_role_hardening(struct txn *t)
{
    (void)t;
    /* deep + audit-only（§5.5）：角色链/WMI/ACL 面误报面宽，无自动修复
     * 语义，返回 2 人工研判；独立终审与变异自证通过前不得提档 */
    return 2;
}

/* ================= 注册表 ================= */
const struct check_item windows_server_checks[] = {
    {"win_server_role_baseline",  "服务器角色基线",           "system",   RISK_MED,  scan_win_server_role_baseline,  fix_win_server_role_baseline},
    {"win_server_role_services",  "角色必需服务正向验证",     "services", RISK_HIGH, scan_win_server_role_services,  fix_win_server_role_services},
    {"win_server_role_hardening", "服务器角色加固审计",       "security", RISK_HIGH, scan_win_server_role_hardening, fix_win_server_role_hardening},
};
const int windows_server_checks_count = (int)(sizeof(windows_server_checks) / sizeof(windows_server_checks[0]));
