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
#include "checks_win_a.h"
#include "checks_win_b.h"
#include "checks_win_e.h"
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
#include <time.h>
#include <unistd.h>

/* ---------- 通用辅助（与 vendor/windows/checks.c 同口径的小副本） ---------- */

/* deep49 A-P1-6: backup temp dir derived from a
 * validated absolute USERPROFILE, never parent TEMP,
 * never C:\Windows\Temp fallback. NULL = fail-closed. */
static char *win_backup_temp_dir49(void)
{
    const char *up = getenv("USERPROFILE");
    if (!up || !isalpha((unsigned char)up[0]) ||
        up[1] != ':' || up[2] != '\\' ||
        strpbrk(up, ";\"'\r\n\t") || strstr(up, ".."))
        return NULL;
    return str_fmt("%s\\AppData\\Local\\Temp", up);
}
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
    /* deep44 A-11 unified grammar (schema/ps1 same):
     * quoted item = one token (commas/spaces kept);
     * closing quote must be followed by comma/space/end
     * (apostrophe in O'Brien kept); junk after closing
     * quote until comma discarded; unclosed quote takes
     * the rest; unquoted items split on commas only. */
    if (!csv) return;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            const char *e = p;
            while (*e) {
                if (*e == q &&
                    (q == '"' || e[1] == '\0' || e[1] == ',' ||
                     e[1] == ' ' || e[1] == '\t'))
                    break;
                e++;
            }
            if (e > p) sv_push(out, xstrndup(p, (size_t)(e - p)));
            p = *e ? e + 1 : e;
            while (*p && *p != ',') p++; /* discard junk */
            continue;
        }
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        if (len > 0) sv_push(out, xstrndup(p, len));
        p = e ? e + 1 : p + len;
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

/* deep44 A-11: installed role/feature lists are
 * comma/space separated (role names never contain
 * spaces); scenario lists keep csv_tokens grammar */
static void role_tokens(const char *csv, struct strvec *out)
{
    if (!csv) return;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t' ||
               *p == ';') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != ',' && *e != ' ' && *e != '\t' &&
               *e != ';') e++;
        sv_push(out, xstrndup(p, (size_t)(e - p)));
        p = e;
    }
}

static int csv_has(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    role_tokens(csv, &tv);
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
        "$ErrorActionPreference='Stop';"
        "$OutputEncoding=[Console]::OutputEncoding="
        "[System.Text.Encoding]::UTF8;%s%s",
        WIN_PS_PIPE_ESCAPE_FN, script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) {
        EngResult r;
        r.rc = -1; r.out = xstrdup(""); r.err = xstrdup("encoded command failed"); r.truncated = 0;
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
    { "AD-Domain-Services", { "NTDS", "KDC", "Netlogon", "DFSR", "KDSSVC", NULL }, 5 },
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
    { "Hyper-V",            { "vmms", "vmcompute", NULL, NULL, NULL, NULL }, 2 },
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
        role_tokens(lists[li], &tv);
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
    /* deep27 B-P1-4：统一走 win_a_scenario_list（scenario
     * 覆盖 EV、空声明不回落、required_roles 正向义务已注入
     * 未声明不回落；prohibited_roles 保护性保留 EV 回落）。
     * 旧 EV-first 使现场 scenario 声明被静默吞掉。 */
    return win_a_scenario_list("win_server_role_baseline", key);
}

/* 已安装角色清单：windows.roles ∪ windows.features 的并集（去重，
 * 逗号串）；两事实键均缺失/均空时返回 NULL（调用方判 F_UNSUPPORTED）。 */
static char *installed_roles_csv(void)
{
    const struct fact_set *fs = facts_collect_cached();
    if (!fs) return NULL;
    const char *roles = fact_get(fs, "windows.roles");
    const char *feats = fact_get(fs, "windows.features");
    /* deep27 B-P2-6：采集成功但零角色（空串事实）与采集失败
     * （键缺席）区分；截断事实降 UNSUPPORTED 不误判未安装 */
    if (fact_get(fs, "windows.roles_truncated")) return NULL;
    if (!roles && !feats) return NULL;
    struct strvec sv = {0};
    struct strvec tmp = {0};
    role_tokens(roles, &tmp);
    role_tokens(feats, &tmp);
    for (size_t i = 0; i < tmp.n; i++) {
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++)
            if (strcasecmp(sv.v[j], tmp.v[i]) == 0) dup = 1;
        if (!dup) sv_push_dup(&sv, tmp.v[i]);
    }
    sv_free(&tmp);
    if (sv.n == 0) { sv_free(&sv); return xstrdup(""); }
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
    role_tokens(roles, &tv);
    for (size_t i = 0; i < tv.n && !exempt; i++) {
        int ns = 0;
        const char *const *svcs = win_server_role_services(tv.v[i], &ns);
        if (!svcs) continue;
        for (int j = 0; j < ns; j++) {
            if (strcasecmp(svcs[j], svc) != 0) continue;
            /* 角色命中：required 声明时 required 优先于 prohibited；
             * 否则（未声明 required）只要角色不在 prohibited 里即豁免。
             * 只有"明确禁止且未被 required 覆盖"的角色才不豁免。 */
            /* deep15 P1-6 required_roles declared = protection set
             * is exactly those roles; undeclared installed role
             * services are not exempt. No declaration: installed
             * role protects unless prohibited. */
            if (req && csv_has(req, tv.v[i])) {
                exempt = 1;
            } else if (req) {
                exempt = 0;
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

int win_server_role_fix_eligible(const char *role,
                                 const char *required_csv,
                                 const char *prohibited_csv,
                                 int is_dc)
{
    if (!role || !*role) return 0;
    if (strcasecmp(role, "AD-Domain-Services") == 0 && is_dc != 1)
        return 0; /* 未提升/无法判定：不拉 NTDS/KDC/Netlogon/DFSR */
    if (required_csv && *required_csv)
        return csv_has(required_csv, role);
    if (prohibited_csv && *prohibited_csv &&
        csv_has(prohibited_csv, role))
        return 0;
    return 1;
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
    /* deep19 P2-14：过宽主体集补 Authenticated Users（无前缀形态）与
     * 任意域的 Domain Users（"\\Domain Users:" 段匹配）；权利补仅写
     * (W)——Change 级在 NTFS icacls 呈现为 (M)，已覆盖。 */
    static const char *const WIDE_PRINCIPALS[] = {
        "Everyone:", "BUILTIN\\Users:", "NT AUTHORITY\\Authenticated Users:",
        "Authenticated Users:", "\\Domain Users:", "Domain Users:",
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
            /* (F)/(M) 全控/修改、(W) 仅写均算过宽；(RX)/(R) 读不算 */
            if (find_ci(grant, "(F)") || find_ci(grant, "(M)") ||
                find_ci(grant, "(W)")) {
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

/* deep19 P2-19：audit-only fix 语义（不使用 txn，NULL 安全，
 * 返回值只由复扫决定）：无 FAIL/MANUAL 时返回 0（不再恒 2
 * 刷复扫噪声）；有 FAIL/MANUAL 返回 2 并 set skip reason 说明
 * 手动路径；F_UNSUPPORTED（事实缺失/本项不适用）也返回 2——
 * 若返回 0，主流程 fr=0+0 动作+复扫 UNSUPPORTED 会计「失败」
 * 而非「跳过」。以 scan 结果为准（多一次只读采集可接受）。 */
static int audit_only_fix_rc(int (*scan)(struct findings *),
                             const char *reason)
{
    struct findings f = {0};
    scan(&f);
    int bad = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == F_FAIL || f.v[i].status == F_MANUAL ||
            f.v[i].status == F_UNSUPPORTED) bad = 1;
    findings_free(&f);
    if (!bad) return 0;
    ccs_fix_skip_reason_set(reason);
    return 2;
}

/* ================= 1. win_server_role_baseline 角色基线 =================
 * 设计 §3.8：读 windows.roles/windows.features 事实，列出已安装角色，
 * 与场景 required_roles / prohibited_roles 比对。场景未声明时只 INFO，
 * 不误判 FAIL；角色事实缺失时 F_UNSUPPORTED。audit-only：fix 见
 * audit_only_fix_rc 语义（无 FAIL/MANUAL 返回 0）。 */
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
            role_tokens(req, &tv);
            for (size_t i = 0; i < tv.n; i++) {
                if (win_server_role_installed(roles, tv.v[i]))
                    findings_add(out, F_PASS, "场景必需角色 %s 已安装", tv.v[i]);
                else
                    findings_add(out, F_FAIL,
                                 "场景必需角色 %s 未安装（MANUAL：Install-WindowsFeature %s "
                                 "-IncludeManagementTools 后按 ReadMe 配置；AD DS 还须 "
                                 "Install-ADDSDomainController 提升，工具不自动装角色）",
                                 tv.v[i], tv.v[i]);
            }
            sv_free(&tv);
        }
        if (proh) {
            struct strvec tv = {0};
            role_tokens(proh, &tv);
            for (size_t i = 0; i < tv.n; i++) {
                if (win_server_role_installed(roles, tv.v[i]))
                    findings_add(out, F_FAIL,
                                 "禁止角色 %s 已安装（MANUAL：确认无场景依赖后 "
                                 "Uninstall-WindowsFeature %s；警告：AD-Domain-Services "
                                 "卸载前必须先降级 DC（Uninstall-ADDSDomainController），"
                                 "直接卸角色会毁域）", tv.v[i], tv.v[i]);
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
    /* audit-only：角色基线是清单比对，无自动修复语义 */
    return audit_only_fix_rc(scan_win_server_role_baseline,
        "role baseline audit-only (MANUAL Install/Uninstall-WindowsFeature, see scan)");
}

/* ================= 2. win_server_role_services 角色必需服务正向验证 =================
 * 设计 §3.8：对每个已安装角色做必需服务正向验证（installed+enabled+
 * running）。只读优先，fix 只排队 ENABLE/START（交互式），绝不默认
 * restart 关键服务；未安装的服务不排队 ENABLE（sc query 探活）。
 * 角色事实缺失时 scan 为 F_UNSUPPORTED、fix 返回 2。 */
/* deep18 B P1-10：AD DS 提升判定。ProductType 明确为 DC/成员
 * 服务器时以其为准；采集不到（-1）时以 NTDS 是否正在运行
 * 佐证——未提升的成员服务器 NTDS 不会 active，已提升 DC
 * 即使 ProductType 采集失败也应验/拉域服务。 */
static int role_dc_effective(void)
{
    /* NTDS 正在运行只可能发生在已提升 DC 上，优先于
     * ProductType（采集失败/缓存过期时仍可佐证） */
    if (eng_service(ENGSVC_IS_ACTIVE, "NTDS", NULL) == 0) return 1;
    return win_server_host_is_dc();
}

/* deep41 A-P2: role required-service FAIL detail with
 * current StartType/Status (sc qc/query) + target command */
static void role_svc_detail(const char *svc, char *buf,
                            size_t bufsz)
{
    char start[64] = "未知", state[64] = "未知";
    const char *avq[4] = {"sc.exe", "qc", svc, NULL};
    EngResult r = run_av(avq);
    if (r.out) {
        const char *p = strstr(r.out, "START_TYPE");
        if (p) {
            p = strchr(p, ':');
            if (p) {
                long v = strtol(p + 1, NULL, 10);
                snprintf(start, sizeof(start), "%s(%ld)",
                         v == 2 ? "Automatic" :
                         v == 3 ? "Manual" :
                         v == 4 ? "Disabled" : "Other", v);
            }
        }
    }
    eng_result_free(&r);
    const char *av2[4] = {"sc.exe", "query", svc, NULL};
    r = run_av(av2);
    if (r.out) {
        const char *p = strstr(r.out, "STATE");
        if (p) {
            p = strchr(p, ':');
            if (p) {
                long v = strtol(p + 1, NULL, 10);
                snprintf(state, sizeof(state), "%s(%ld)",
                         v == 4 ? "Running" :
                         v == 1 ? "Stopped" :
                         v == 7 ? "Paused" : "Other", v);
            }
        }
    }
    eng_result_free(&r);
    snprintf(buf, bufsz,
             "现 StartType=%s Status=%s；目标 "
             "StartType=Automatic Status=Running；命令："
             "Set-Service -Name %s -StartupType Automatic; "
             "Start-Service -Name %s",
             start, state, svc, svc);
}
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
    role_tokens(roles, &tv);
    /* deep18 B P1-10：只验证可拉起角色（required 声明内，
     * 或未声明且非 prohibited）；prohibited 角色服务未运行
     * 不是 FAIL，AD DS 未提升不验 NTDS/KDC/Netlogon/DFSR */
    char *req_roles = win_server_scenario_roles("required_roles");
    char *proh_roles = win_server_scenario_roles("prohibited_roles");
    int is_dc = role_dc_effective();
    int checked = 0, unmapped = 0;
    struct sbuf unmapped_names;
    sb_init(&unmapped_names);
    /* 同一服务可属多个角色（如 DNS 同时是 DNS 角色与 AD DS 的必需服务）：
     * 只验一次，归属首次命中的角色，避免重复 finding。 */
    struct strvec done = {0};
    for (size_t i = 0; i < tv.n; i++) {
        if (!win_server_role_fix_eligible(tv.v[i], req_roles,
                                          proh_roles, is_dc)) {
            if (strcasecmp(tv.v[i], "AD-Domain-Services") == 0 &&
                is_dc != 1)
                findings_add(out, F_MANUAL,
                             "AD DS 角色已安装但未提升为域控制器"
                             "（或无法判定），不验证/不拉起 "
                             "NTDS/KDC/Netlogon/DFSR；提升后复扫");
            else
                findings_add(out, F_PASS,
                             "INFO：角色 %s 不在 required 声明内或在 "
                             "prohibited 声明内，其服务不做正向验证/不拉起",
                             tv.v[i]);
            continue;
        }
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
                char detail[512];
                role_svc_detail(svc, detail, sizeof(detail));
                findings_add(out, F_FAIL,
                             "角色 %s 必需服务 %s 未启用或未安装（%s）",
                             tv.v[i], svc, detail);
            } else if (en < 0 && ac < 0) {
                findings_add(out, F_WARN,
                             "角色 %s 必需服务 %s 启用与运行状态均无法判定"
                             "（enabled rc=%d, active rc=%d），请人工确认",
                             tv.v[i], svc, en, ac);
            } else if (en < 0) {
                findings_add(out, F_WARN,
                             "角色 %s 必需服务 %s 启用状态无法判定（rc=%d），请人工确认",
                             tv.v[i], svc, en);
                if (ac == 1) {
                    char detail[512];
                    role_svc_detail(svc, detail, sizeof(detail));
                    findings_add(out, F_FAIL,
                                 "角色 %s 必需服务 %s 未运行（%s）",
                                 tv.v[i], svc, detail);
                }
            } else { /* en == 0 */
                if (ac == 1) {
                    char detail[512];
                    role_svc_detail(svc, detail, sizeof(detail));
                    findings_add(out, F_FAIL,
                                 "角色 %s 必需服务 %s 已启用但未运行（%s）",
                                 tv.v[i], svc, detail);
                }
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
    free(req_roles);
    free(proh_roles);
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
    role_tokens(roles, &tv);
    struct strvec done = {0};
    /* deep18 B P1-10：只拉起 required 声明（或未声明且非
     * prohibited）角色服务，prohibited 绝不拉起，AD DS 未
     * 提升不拉 NTDS/KDC/Netlogon/DFSR（旧实现全部已装角色
     * 一律拉起，与场景声明对着干） */
    char *req_roles = win_server_scenario_roles("required_roles");
    char *proh_roles = win_server_scenario_roles("prohibited_roles");
    int is_dc = role_dc_effective();
    int skipped_role = 0;
    for (size_t i = 0; i < tv.n; i++) {
        if (!win_server_role_fix_eligible(tv.v[i], req_roles,
                                          proh_roles, is_dc)) {
            skipped_role = 1;
            continue;
        }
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
    free(req_roles);
    free(proh_roles);
    free(roles);
    if (skipped_role && !queued)
        ccs_fix_skip_reason_set("win_server_role_services：已装角色不在 required 声明内/在 prohibited 内或 AD DS 未提升，未拉起其服务");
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
    if (r.rc != 0 || !r.out || r.truncated || !find_ci(r.out, "IIS_OK=1")) {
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
    if (r.rc != 0 || !r.out || r.truncated || !find_ci(r.out, "IIS_OK=1")) {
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
    role_tokens(roles, &tv);
    struct strvec done = {0};
    for (size_t i = 0; i < tv.n; i++) {
        int ns = 0;
        const char *const *svcs = win_server_role_services(tv.v[i], &ns);
        if (!svcs) continue;
        for (int j = 0; j < ns; j++) {
            /* eb: dedup shared services across roles */
            int seen = 0;
            for (size_t k = 0; k < done.n; k++)
                if (strcasecmp(done.v[k], svcs[j]) == 0) seen = 1;
            if (seen) continue;
            sv_push_dup(&done, svcs[j]);
            const char *av[4];
            av[0] = "sc.exe"; av[1] = "qc"; av[2] = svcs[j]; av[3] = NULL;
            EngResult r = run_av(av);
            if (r.rc != 0 || !r.out || r.truncated) {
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
    sv_free(&done);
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
    if (r.rc != 0 || !r.out || r.truncated) {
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
    if (r.rc != 0 || !r.out || r.truncated) {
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
        if (r.rc != 0 || !r.out || r.truncated) {
            findings_add(out, F_WARN,
                         "无法读取 %s 的 ACL（icacls 失败：文件不存在或无权限）",
                         path);
        } else {
            char grant[256];
            if (win_server_parse_icacls_wide(r.out, grant, sizeof(grant)))
                findings_add(out, F_FAIL,
                             "角色关键文件 %s 含过宽授权：现 %s；目标 仅 "
                             "SYSTEM/Administrators 完全控制（MANUAL：icacls "
                             "复核并移除过宽授权；误报面：合法管理工具/"
                             "安装程序可能放宽）",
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


/* ================= deep14 Server 2022 专属 8 项 =================
 * 背景：正式轮 Server 2022 39/100。既有 62 项以 Win11 工作站面
 * 为主，AD/DC/SYSVOL/LDAP/域策略面几乎空白。本批 8 项只进
 * windows-server/cp-winsrv/cp-server2022 启用集，不进 win11。
 * 通则：fix 幂等（已达标不排队）、注册表/策略类先备份再写、
 * 关键服务（win_server_critical_service）与 scenario
 * required_services 绝不停、DC 上不做成员机式本地账户操作、
 * SYSVOL/NETLOGON 绝不删绝不改 ACL（audit-only fix，见 audit_only_fix_rc）。
 * 真机未验证（本机无 Windows/MinGW，CI windows job 未跑）：
 * 全部 PowerShell/注册表语义为代码级实现，残余见报告。 */

/* ---------- deep14 通用辅助 ---------- */
static void q_argv_s(struct txn *t, const char *const *argv, int required,
                     int onfail)
{
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)argv;
    st.onfail = (unsigned char)onfail;
    txn_queue_run_steps(t, &st, 1, required);
}

static void q_ps_s(struct txn *t, const char *script, int required)
{
    char *full = str_fmt(
        "$ErrorActionPreference='Stop';"
        "$OutputEncoding=[Console]::OutputEncoding="
        "[System.Text.Encoding]::UTF8;%s%s",
        WIN_PS_PIPE_ESCAPE_FN, script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) return;
    const char *av[6];
    av[0] = "powershell.exe"; av[1] = "-NoProfile";
    av[2] = "-NonInteractive"; av[3] = "-EncodedCommand";
    av[4] = enc; av[5] = NULL;
    q_argv_s(t, av, required, ONFAIL_ABORT);
    free(enc);
}

static char *ps_sq_escape_s(const char *s)
{
    struct sbuf sb;
    sb_init(&sb);
    for (const char *p = s; *p; p++) {
        if (*p == '\'') sb_add(&sb, "''");
        else sb_addn(&sb, p, 1);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

static void q_reg_dword_s(struct txn *t, const char *key, const char *name,
                          long data)
{
    char *dstr = str_fmt("%lu", (unsigned long)data); /* DWORD 无符号写回 */
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d";
    av[8] = dstr; av[9] = "/f"; av[10] = NULL;
    q_argv_s(t, av, 1, ONFAIL_ABORT);
    free(dstr);
}

/* deep15 P1-2 backup hard gate: unique dir, any export failure /
 * missing / empty / unparseable .reg throws; required+ABORT so
 * subsequent writes never run without a recoverable backup. */
static void q_reg_backup(struct txn *t, const char *const *keys)
{
    /* deep16 B-P1-1: deterministic dir from C so path can enter
     * undo manifest as M note (was PS-chosen random, unrecoverable
     * from manifest). */
    char *tmp = win_backup_temp_dir49();
    char rnd[25];
    if (!tmp || ccs_random_hex(rnd, 24) != 0) {
        free(tmp);
        q_ps_s(t, "throw 'registry backup temp dir "
                  "unavailable (USERPROFILE invalid)'", 1);
        return;
    }
    char *dir = str_fmt("%s\\ccs-reg-backup-%s", tmp, rnd);
    free(tmp);
    char *edir = ps_sq_escape_s(dir);
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "$ErrorActionPreference='Stop';$d='%s';"
                 "if(Test-Path -LiteralPath $d){throw 'reg backup dir exists'};"
                 "New-Item -ItemType Directory -Path $d|Out-Null;"
                 "if(([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint)){throw 'reg backup dir is a reparse point'};", edir);
    free(edir);
    for (int i = 0; keys[i]; i++) {
        char *esc = ps_sq_escape_s(keys[i]);
        char *part = str_fmt("$f=Join-Path $d 'key%d.reg';"
            "$rk='Registry::'+('%s' -replace '^HKLM\\\\','HKEY_LOCAL_MACHINE\\\\' -replace '^HKCU\\\\','HKEY_CURRENT_USER\\\\');"
            "if(Test-Path -LiteralPath $rk){"
            "reg.exe export '%s' $f /y|Out-Null;"
            "if($LASTEXITCODE -ne 0){throw 'reg export backup failed'};"
            "if(-not (Test-Path -LiteralPath $f)){throw 'reg backup missing'};"
            "$fi=Get-Item -LiteralPath $f;"
            "if($fi.Length -le 0){throw 'reg backup empty'};"
            "$h=Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction Stop;"
            "if($h -notmatch 'Registry Editor'){throw 'reg backup unparseable'}"
            "}else{"
            "[IO.File]::WriteAllText($f,'CCS-ABSENT-KEY %s');"
            "if(-not (Test-Path -LiteralPath $f)){throw 'reg backup marker missing'}"
            "};",
            i, esc, esc, esc);
        sb_add(&sb, part);
        free(part);
        free(esc);
    }
    sb_add(&sb, "'REG_BACKUP='+$d");
    q_ps_s(t, sb.buf ? sb.buf : "", 1);
    sb_free(&sb);
    char *note = str_fmt("registry backup dir: %s (reg.exe import keyN.reg "
                         "to restore; CCS-ABSENT-KEY marker = key was absent)",
                         dir);
    txn_queue_manifest_note(t, "win-registry-backup", note);
    free(note);
    free(dir);
}


/* du: CIS registry key-group cache - one whole-key
 * reg query per distinct key within a scan/fix sweep
 * (271 rows share Policies keys; was per-row reg.exe).
 * Active only between cis_reg_cache_begin/end. */
struct cis_key_cache { char *key; char *out; int rc; int truncated; char *err; };
static struct cis_key_cache *g_cis_cache = NULL;
static int g_cis_cache_n = 0, g_cis_cache_cap = 0, g_cis_cache_on = 0;
static void cis_reg_cache_begin(void)
{
    g_cis_cache_on = 1;
}
static void cis_reg_cache_end(void)
{
    for (int i = 0; i < g_cis_cache_n; i++) {
        free(g_cis_cache[i].key); free(g_cis_cache[i].out);
        free(g_cis_cache[i].err);
    }
    free(g_cis_cache);
    g_cis_cache = NULL;
    g_cis_cache_n = g_cis_cache_cap = 0;
    g_cis_cache_on = 0;
}
static struct cis_key_cache *cis_key_lookup(const char *key)
{
    if (!g_cis_cache_on) return NULL;
    for (int i = 0; i < g_cis_cache_n; i++)
        if (strcasecmp(g_cis_cache[i].key, key) == 0)
            return &g_cis_cache[i];
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = NULL;
    EngResult r = run_av(av);
    if (g_cis_cache_n == g_cis_cache_cap) {
        g_cis_cache_cap = g_cis_cache_cap ? g_cis_cache_cap * 2 : 16;
        g_cis_cache = xrealloc(g_cis_cache,
            (size_t)g_cis_cache_cap * sizeof(*g_cis_cache));
    }
    struct cis_key_cache *e = &g_cis_cache[g_cis_cache_n++];
    e->key = xstrdup(key);
    e->out = r.out; e->err = r.err;
    e->rc = r.rc; e->truncated = r.truncated;
    r.out = r.err = NULL;
    eng_result_free(&r);
    return e;
}

/* deep16 B-P1-1: raw registry value (type+data) for inverse ops. */
static int reg_raw_s(const char *key, const char *name,
                     char *type, size_t tsz, char *data, size_t dsz)
{
    struct cis_key_cache *ce = cis_key_lookup(key);
    EngResult r;
    memset(&r, 0, sizeof(r));
    if (ce) {
        r.rc = ce->rc; r.out = ce->out; r.err = ce->err;
        r.truncated = ce->truncated;
    } else {
        const char *av[6];
        av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = "/v";
        av[4] = name; av[5] = NULL;
        r = run_av(av);
    }
    if (r.rc != 0 || !r.out || r.truncated) {
        int cls = r.truncated ? -2
                              : win_reg_query_classify_key(r.rc, r.out, r.err, key);
        if (cls == -2)
            win_reg_error_note(key, name, r.truncated ? "输出截断" : "ACL/超时/采集失败");
        if (!ce) eng_result_free(&r);
        return cls == 0 ? -2 : cls; /* deep27 B-P2-2 */
    }
    int rc = -1, n = 0;
    char **lines = split_lines(r.out, &n);
    size_t nlen = strlen(name);
    for (int i = 0; i < n && rc != 0; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, name, nlen) != 0) continue;
        if (p[nlen] != ' ' && p[nlen] != '\t') continue;
        p += nlen;
        while (*p == ' ' || *p == '\t') p++;
        const char *sp = p;
        while (*sp && *sp != ' ' && *sp != '\t') sp++;
        if (sp == p) continue;
        snprintf(type, tsz, "%.*s", (int)(sp - p), p);
        while (*sp == ' ' || *sp == '\t') sp++;
        /* deep28 B-P2-1：截断返回 1，调用方不得以截断值回滚 */
        rc = strlen(sp) >= dsz ? 1 : 0;
        snprintf(data, dsz, "%s", sp);
    }
    free_lines(lines, n);
    if (!ce) eng_result_free(&r);
    return rc;
}

static void q_reg_write_inv_s(struct txn *t, const char *key,
                              const char *name, const char *type,
                              const char *data, int old_present,
                              const char *old_type, const char *old_data)
{
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = "/t"; av[6] = type; av[7] = "/d";
    av[8] = data; av[9] = "/f"; av[10] = NULL;
    const char *inv[11];
    if (old_present) {
        inv[0] = "reg.exe"; inv[1] = "add"; inv[2] = key; inv[3] = "/v";
        inv[4] = name; inv[5] = "/t"; inv[6] = old_type; inv[7] = "/d";
        inv[8] = old_data; inv[9] = "/f"; inv[10] = NULL;
    } else {
        inv[0] = "reg.exe"; inv[1] = "delete"; inv[2] = key;
        inv[3] = "/v"; inv[4] = name; inv[5] = "/f"; inv[6] = NULL;
    }
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av; st.inverse_argv = inv; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
}

static void q_reg_delete_inv_s(struct txn *t, const char *key,
                               const char *name, int old_present,
                               const char *old_type, const char *old_data)
{
    const char *av[7];
    av[0] = "reg.exe"; av[1] = "delete"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = "/f"; av[6] = NULL;
    const char *inv[11];
    if (old_present) {
        inv[0] = "reg.exe"; inv[1] = "add"; inv[2] = key; inv[3] = "/v";
        inv[4] = name; inv[5] = "/t"; inv[6] = old_type; inv[7] = "/d";
        inv[8] = old_data; inv[9] = "/f"; inv[10] = NULL;
    } else {
        inv[0] = "reg.exe"; inv[1] = "delete"; inv[2] = key;
        inv[3] = "/v"; inv[4] = name; inv[5] = "/f"; inv[6] = NULL;
    }
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av; st.inverse_argv = inv; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
}

/* deep30 B-P1-4：三分类与 checks.c/win_a/win_b/win_d 同口径：
 * 0=找到 -1=缺失 -2=采集失败 -3=类型不符（win_reg_error_note
 * 点名）；解析走 reg_raw_s 的锚定类型 token，值数据含
 * "REG_DWORD" 字样不再误解析。 */
static int reg_dword_s(const char *key, const char *name, long *out)
{
    char type[64] = "", data[256] = "";
    int qrc = reg_raw_s(key, name, type, sizeof(type), data, sizeof(data));
    if (qrc == 1) { /* 数据截断 */
        win_reg_error_note(key, name, "输出截断");
        return -2;
    }
    if (qrc != 0) return qrc;
    if (strcasecmp(type, "REG_DWORD") != 0) {
        win_reg_error_note(key, name, "类型非 REG_DWORD");
        return -3;
    }
    long v;
    if (win_parse_dword_data(data, &v) != 0) {
        win_reg_error_note(key, name, "REG_DWORD 数据形态异常");
        return -1;
    }
    *out = v;
    return 0;
}

static long ev_long_s(const char *check, const char *key, long dflt)
{
    const char *ev = profile_expected_value(check, key);
    if (!ev || !*ev) return dflt;
    char *end = NULL;
    long v = strtol(ev, &end, 10);
    if (end == ev || *end) return dflt;
    return v;
}

static int ev_bool_s(const char *check, const char *key)
{
    const char *ev = profile_expected_value(check, key);
    if (!ev || !*ev) return 0;
    return strcasecmp(ev, "1") == 0 || strcasecmp(ev, "true") == 0 ||
           strcasecmp(ev, "yes") == 0 || strcasecmp(ev, "on") == 0;
}

/* deep14 P1-3 cp 旁路：baked 钉 destructive=false 时 Windows
 * 可逆/场景驱动类 fix（禁用、摘组、隔离、删持久化/共享）此前
 * 全不可达。cp-server2022/cp-winsrv 画像 EV
 * win_scenario_baseline.cp_destructive=true 放行该类；真删除
 * （软件卸载、ACL 改权、LSA/CredGuard/ASR 等 win_e 高 blast
 * 项）不走旁路，仍须 destructive+确认双开。win11 画像不设此
 * EV，工作站口径不变（画像分离维护）。 */
int win_cp_destructive_allowed(void)
{
    return ev_bool_s("win_scenario_baseline", "cp_destructive");
}

int win_cp_gate(int confirm_bool)
{
    /* deep15 P1-8: cp_destructive replaces only the destructive
     * master gate, never the per-item confirm. */
    if (!confirm_bool) return 0;
    return win_cp_destructive_allowed() ||
           cfg_get_bool("core", "destructive", 0);
}
int win_cp_destructive_gate(void)
{
    return win_cp_destructive_allowed() ||
           cfg_get_bool("core", "destructive", 0);
}

/* scenario 清单槽：deep23 同类——[scenario] 声明覆盖 baked
 * EV win_scenario_baseline.<key>，未声明才回落 EV。
 * 返回 malloc'd 逗号串或 NULL。 */
static char *scenario_list_s(const char *key)
{
    /* deep25 B-P1-8：统一委托 win_a_scenario_list（逗号切分
     * 保留空格名、正向键不回落 EV），旧 cfg_get_list 空格
     * 切分拆含空格人名/组名。 */
    return win_a_scenario_list("win_scenario_baseline", key);
}

int win_server_service_required(const char *svc)
{
    if (!svc || !*svc) return 0;
    char *req = scenario_list_s("required_services");
    if (!req) return 0;
    /* deep36 A-P2：required_services 显示名归一——声明
     * "Windows Event Log" 与目标 EventLog 同集比对 */
    char want[256];
    eng_win_service_canonical(svc, want, sizeof(want));
    int hit = 0;
    char *copy = xstrdup(req);
    for (char *save = NULL, *tok = strtok_r(copy, ",", &save);
         tok && !hit; tok = strtok_r(NULL, ",", &save)) {
        char *t = trim(tok);
        char canon[256];
        eng_win_service_canonical(t, canon, sizeof(canon));
        if (strcmp(canon, want) == 0) hit = 1;
    }
    free(copy);
    free(req);
    return hit;
}

int win_server_critical_service(const char *svc)
{
    if (!svc || !*svc) return 0;
    /* 只含无条件关键：AD 核心 + 系统核心。DNS/DHCP/IIS/RDS 等
     * 角色服务由角色豁免/scenario required 保护——场景明确禁止
     * 某角色时仍可禁用其服务（test_danger_exemption 语义）。 */
    /* deep43 A-P2-10: KDSSVC is AD-core unconditional;
     * ClusSvc/vmms/vmcompute are role-critical in the
     * central eng table + role map, scenario required
     * protection same calibre */
    static const char *const CRITICAL[] = {
        "NTDS", "KDC", "Netlogon", "DFSR", "KDSSVC",
        "EventLog", "RpcSs", "Winmgmt", "LSM", "SamSs", "gpsvc",
        "ProfSvc", "WinDefend", "mpssvc", NULL
    };
    for (int i = 0; CRITICAL[i]; i++)
        if (strcasecmp(svc, CRITICAL[i]) == 0) return 1;
    return 0;
}

/* ---------- deep14 纯函数 ---------- */
int win_server2022_identity(const char *product_type, const char *build,
                            const char *caption)
{
    if (!product_type || !*product_type) return -1;
    if (strcasecmp(product_type, "Client") == 0) return 0;
    if (strcasecmp(product_type, "Server") != 0) return -1;
    if (build && strcmp(build, "20348") == 0) return 1;
    if (caption && find_ci(caption, "Server 2022")) return 1;
    if (build && *build) return 0;
    return -1;
}

int win_server_dc_verdict(const char *product_type_raw,
                          const char *roles_csv)
{
    (void)roles_csv; /* 角色已装未必已提升，不单独定案 */
    if (!product_type_raw || !*product_type_raw) return -1;
    if (strcasecmp(product_type_raw, "LanmanNT") == 0) return 1;
    if (strcasecmp(product_type_raw, "ServerNT") == 0 ||
        strcasecmp(product_type_raw, "WinNT") == 0) return 0;
    return -1;
}

int win_server_host_is_dc(void)
{
    static int cached = -2;
    if (cached != -2) return cached;
    const char *av[6];
    av[0] = "reg.exe"; av[1] = "query";
    av[2] = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions";
    av[3] = "/v"; av[4] = "ProductType"; av[5] = NULL;
    EngResult r = run_av(av);
    int v = -1;
    if (r.rc == 0 && r.out && !r.truncated) {
        if (find_ci(r.out, "LanmanNT")) v = 1;
        else if (find_ci(r.out, "ServerNT") || find_ci(r.out, "WinNT"))
            v = 0;
    }
    eng_result_free(&r);
    /* deep45 A-P2 B-7: do not cache unknown */
    if (v >= 0) cached = v;
    return v;
}

int win_server_path_is_protected(const char *path)
{
    if (!path || !*path) return 0;
    static const char *const SEGS[] = { "SYSVOL", "NETLOGON", "NTDS", NULL };
    const char *p = path;
    while (*p) {
        while (*p == '\\' || *p == '/') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '\\' && *e != '/') e++;
        size_t len = (size_t)(e - p);
        for (int i = 0; SEGS[i]; i++)
            if (len == strlen(SEGS[i]) &&
                strncasecmp(p, SEGS[i], len) == 0)
                return 1;
        p = e;
    }
    return 0;
}

int win_server_kv_long(const char *text, const char *key, long *out)
{
    if (!text || !key || !*key || !out) return -1;
    size_t klen = strlen(key);
    int n = 0;
    char **lines = split_lines(text, &n);
    int rc = -1;
    for (int i = 0; i < n && rc != 0; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, key, klen) != 0 || t[klen] != '=') continue;
        const char *v = t + klen + 1;
        while (*v == ' ' || *v == '\t') v++;
        char *end = NULL;
        long val = strtol(v, &end, 10);
        if (end == v) continue;
        while (*end == ' ' || *end == '\t') end++;
        if (*end) continue;
        *out = val;
        rc = 0;
    }
    free_lines(lines, n);
    return rc;
}

static const char *bare_name_s(const char *name)
{
    const char *bs = name ? strrchr(name, '\\') : NULL;
    return bs ? bs + 1 : name;
}

static int csv_has_bare(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int hit = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(bare_name_s(tv.v[i]), bare_name_s(name)) == 0)
            hit = 1;
    sv_free(&tv);
    return hit;
}

int win_server_priv_removal_safe(const char *members_csv,
                                 const char *declared_csv,
                                 const char *candidate,
                                 const char *current_user)
{
    if (!members_csv || !declared_csv || !candidate || !*candidate)
        return 0;
    if (strcasecmp(bare_name_s(candidate), "Administrator") == 0) return 0;
    if (current_user && *current_user &&
        strcasecmp(bare_name_s(candidate), bare_name_s(current_user)) == 0)
        return 0;
    if (!csv_has_bare(members_csv, candidate)) return 0;
    if (csv_has_bare(declared_csv, candidate)) return 0;
    /* 防锁死：声明管理员至少一人确实在组内 */
    struct strvec tv = {0};
    csv_tokens(declared_csv, &tv);
    int present = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (csv_has_bare(members_csv, tv.v[i])) present = 1;
    sv_free(&tv);
    return present;
}

int win_server_snmp_community_bad(const char *text)
{
    if (!text) return 0;
    int n = 0, bad = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "COMMUNITY=", 10) != 0) continue;
        const char *v = t + 10;
        /* ds: collector emits COMMUNITY=x|RIGHTS=n */
        size_t vl = strcspn(v, "|");
        if ((vl == 6 && strncasecmp(v, "public", 6) == 0) ||
            (vl == 7 && strncasecmp(v, "private", 7) == 0))
            bad = 1;
    }
    free_lines(lines, n);
    return bad;
}

int win_server_fw_default_inbound(const char *text, const char *profile)
{
    if (!text || !profile) return -1;
    int n = 0, rc = -1;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n && rc < 0; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "PROFILE=", 8) != 0) continue;
        const char *bar = strchr(t, '|');
        if (!bar) continue;
        size_t plen = (size_t)(bar - (t + 8));
        if (plen != strlen(profile) ||
            strncasecmp(t + 8, profile, plen) != 0)
            continue;
        const char *in = find_ci(bar, "INBOUND=");
        if (!in) continue;
        rc = strncasecmp(in + 8, "Block", 5) == 0 ? 1 : 0;
    }
    free_lines(lines, n);
    return rc;
}

int win_server_fw_profile_enabled(const char *text, const char *profile)
{
    if (!text || !profile) return -1;
    int n = 0, rc = -1;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n && rc < 0; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "PROFILE=", 8) != 0) continue;
        const char *bar = strchr(t, '|');
        if (!bar) continue;
        size_t plen = (size_t)(bar - (t + 8));
        if (plen != strlen(profile) || strncasecmp(t + 8, profile, plen) != 0)
            continue;
        const char *en = find_ci(bar, "ENABLED=");
        if (!en) continue;
        en += 8;
        if (strncasecmp(en, "True", 4) == 0 || *en == '1') rc = 1;
        else if (strncasecmp(en, "False", 5) == 0 || *en == '0') rc = 0;
    }
    free_lines(lines, n);
    return rc;
}

/* ---- deep19 纯判定 helper（无系统接触，供自检断言） ---- */

/* CIS 注册表行目标描述：mode 与 enum cis_mode 同序（0 eq/1 ge/
 * 2 le_pos/3 range/4 set2/5 set3/6 sz/7 absent/8 multi）。 */
void win_server_cis_target_desc(int mode, long t, long t2, long t3,
                                const char *sz, int multi_kind,
                                char *buf, size_t bufsz)
{
    if (!buf || !bufsz) return;
    switch (mode) {
    case 0: snprintf(buf, bufsz, "目标=%ld（REG_DWORD）", t); break;
    case 1: snprintf(buf, bufsz, "目标≥%ld（REG_DWORD）", t); break;
    case 2: snprintf(buf, bufsz, "目标 1..%ld（REG_DWORD，0 不达标）", t); break;
    case 3: snprintf(buf, bufsz, "目标 %ld..%ld（REG_DWORD）", t, t2); break;
    case 4: snprintf(buf, bufsz, "目标∈{%ld,%ld}（REG_DWORD）", t, t2); break;
    case 5: snprintf(buf, bufsz, "目标∈{%ld,%ld,%ld}（REG_DWORD）", t, t2, t3); break;
    case 6: snprintf(buf, bufsz, "目标=\"%s\"（REG_SZ）", sz ? sz : ""); break;
    case 7: snprintf(buf, bufsz, "目标=值不存在（任意类型存在即不达标）"); break;
    case 8:
        if (multi_kind == 2)
            snprintf(buf, bufsz, "目标=空集合（REG_MULTI_SZ）");
        else if (multi_kind == 1)
            snprintf(buf, bufsz, "目标=空或仅 {%s}（REG_MULTI_SZ）", sz ? sz : "");
        else
            snprintf(buf, bufsz, "目标集合={%s}（REG_MULTI_SZ，| 分隔）", sz ? sz : "");
        break;
    default: snprintf(buf, bufsz, "目标=%ld", t); break;
    }
}

/* well-known SID → 名字（P2-18）；域 SID 按 RID 语义标注。 */
const char *win_server_sid_name(const char *sid)
{
    if (!sid) return NULL;
    if (*sid == '*') sid++;
    static const struct { const char *sid, *name; } MAP[] = {
        { "S-1-1-0", "Everyone" },
        { "S-1-5-7", "Anonymous Logon" },
        { "S-1-5-9", "ENTERPRISE DOMAIN CONTROLLERS" },
        { "S-1-5-11", "Authenticated Users" },
        { "S-1-5-18", "Local System" },
        { "S-1-5-19", "LOCAL SERVICE" },
        { "S-1-5-20", "NETWORK SERVICE" },
        { "S-1-5-32-544", "Administrators" },
        { "S-1-5-32-545", "Users" },
        { "S-1-5-32-546", "Guests" },
        { "S-1-5-113", "Local account" },
        { "S-1-5-114", "Local account and member of Administrators group" },
        { "S-1-5-32-547", "Power Users" },
        { "S-1-5-32-548", "Account Operators" },
        { "S-1-5-32-549", "Server Operators" },
        { "S-1-5-32-550", "Print Operators" },
        { "S-1-5-32-551", "Backup Operators" },
        { "S-1-5-32-552", "Replicators" },
        { "S-1-5-32-555", "Remote Desktop Users" },
        { "S-1-5-32-556", "Network Configuration Operators" },
        { "S-1-5-32-557", "Incoming Forest Trust Builders" },
        { "S-1-5-32-558", "Performance Monitor Users" },
        { "S-1-5-32-559", "Performance Log Users" },
        { "S-1-5-32-560", "Windows Authorization Access Group" },
        { "S-1-5-32-561", "Terminal Server License Servers" },
        { "S-1-5-32-562", "Distributed COM Users" },
        { "S-1-5-32-568", "IIS_IUSRS" },
        { "S-1-5-32-569", "Cryptographic Operators" },
        { "S-1-5-32-573", "Event Log Readers" },
        { "S-1-5-32-574", "Certificate Service DCOM Access" },
        { "S-1-5-32-575", "RDS Remote Access Servers" },
        { "S-1-5-32-576", "RDS Endpoint Servers" },
        { "S-1-5-32-577", "RDS Management Servers" },
        { "S-1-5-32-578", "Hyper-V Administrators" },
        { "S-1-5-32-579", "Access Control Assistance Operators" },
        { "S-1-5-32-580", "Remote Management Users" },
        { "S-1-5-32-581", "System Managed Accounts Group" },
        { "S-1-5-32-582", "Storage Replica Administrators" },
        { "S-1-5-5-0", "All Services" },
        { NULL, NULL }
    };
    for (int i = 0; MAP[i].sid; i++)
        if (strcasecmp(sid, MAP[i].sid) == 0) return MAP[i].name;
    /* 域 SID（S-1-5-21-...-RID）按 RID 语义 */
    if (strncasecmp(sid, "S-1-5-21-", 9) == 0) {
        const char *dash = strrchr(sid, '-');
        if (dash) {
            long rid = strtol(dash + 1, NULL, 10);
            switch (rid) {
            case 500: return "域内置 Administrator (RID 500)";
            case 501: return "域 Guest (RID 501)";
            case 502: return "krbtgt (RID 502)";
            case 512: return "Domain Admins (RID 512)";
            case 513: return "Domain Users (RID 513)";
            case 514: return "Domain Guests (RID 514)";
            case 515: return "Domain Computers (RID 515)";
            case 516: return "Domain Controllers (RID 516)";
            case 517: return "Cert Publishers (RID 517)";
            case 518: return "Schema Admins (RID 518)";
            case 519: return "Enterprise Admins (RID 519)";
            case 520: return "Group Policy Creator Owners (RID 520)";
            case 521: return "Read-only Domain Controllers (RID 521)";
            case 522: return "Cloneable Domain Controllers (RID 522)";
            case 525: return "Protected Users (RID 525)";
            case 526: return "Key Admins (RID 526)";
            case 527: return "Enterprise Key Admins (RID 527)";
            case 553: return "RAS and IAS Servers (RID 553)";
            default: return "域账户/组（按 RID 在 ADUC 核对）";
            }
        }
    }
    if (strncasecmp(sid, "S-1-5-80-", 9) == 0) return "NT SERVICE 服务 SID";
    if (strncasecmp(sid, "S-1-5-82-", 9) == 0) return "IIS AppPool SID";
    return NULL;
}

/* 持有者 CSV 标注名字：*S-1-5-32-544 → *S-1-5-32-544(Administrators) */
void win_server_sid_annotate(const char *csv, char *buf, size_t bufsz)
{
    if (!buf || !bufsz) return;
    buf[0] = '\0';
    if (!csv || !*csv) { snprintf(buf, bufsz, "No One"); return; }
    struct sbuf sb; sb_init(&sb);
    const char *p = csv;
    int first = 1;
    while (*p) {
        while (*p == ',' || *p == ' ') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != ',') e++;
        while (e > p && e[-1] == ' ') e--;
        char *tok = xstrndup(p, (size_t)(e - p));
        const char *name = win_server_sid_name(tok);
        if (!first) sb_add(&sb, ", ");
        first = 0;
        sb_add(&sb, tok);
        if (name) sb_addf(&sb, "(%s)", name);
        free(tok);
        p = *e ? e + 1 : e;
    }
    snprintf(buf, bufsz, "%s", sb.buf ? sb.buf : csv);
    sb_free(&sb);
}

/* 特权组表（P1-3）：strict=日常应为空/仅内置 Administrator；
 * 非 strict 按 scenario admins 声明核对。DnsAdmins 可劫持 DNS
 * 服务加载任意 DLL，特别标 strict。 */
static const struct { const char *group; int strict; } PRIV_GROUP_ROWS[] = {
    { "Domain Admins", 0 },
    { "Enterprise Admins", 1 },
    { "Schema Admins", 1 },
    { "Administrators", 0 },
    { "Account Operators", 1 },
    { "Server Operators", 1 },
    { "Print Operators", 1 },
    { "Backup Operators", 0 },
    { "DnsAdmins", 1 },
    { "Group Policy Creator Owners", 1 },
    { NULL, 0 }
};
int win_server_priv_group_count(void)
{
    int n = 0;
    while (PRIV_GROUP_ROWS[n].group) n++;
    return n;
}
int win_server_priv_group_at(int idx, const char **group, int *strict)
{
    if (idx < 0 || idx >= win_server_priv_group_count()) return -1;
    if (group) *group = PRIV_GROUP_ROWS[idx].group;
    if (strict) *strict = PRIV_GROUP_ROWS[idx].strict;
    return 0;
}

/* Credential Guard 目标（P1-4，CIS Server 2022 原文裁决）：
 * 18.9.5.5 MS Only = Enabled with UEFI lock（LsaCfgFlags 1/2）；
 * 18.9.5.6 DC Only = Disabled（LsaCfgFlags=0，DC 上 CG 不受
 * 支持、可致崩溃）。is_dc=1 返回 0，=0 返回 1，未知返回 -1。 */
int win_server_credguard_target(int is_dc)
{
    if (is_dc == 1) return 0;
    if (is_dc == 0) return 1;
    return -1;
}

/* DHCP 自授权精确匹配（P2-12）：授权清单文本每行一个 DnsName，
 * 与本机名比对须 FQDN 精确或主机名段（首个 '.' 前）精确，
 * SRV1 不误认 SRV10。 */
int win_server_dhcp_self_authorized(const char *dns_names_text,
                                    const char *hostname)
{
    if (!dns_names_text || !hostname || !*hostname) return 0;
    size_t hl = strlen(hostname);
    int n = 0;
    char **lines = split_lines(dns_names_text, &n);
    int hit = 0;
    for (int i = 0; i < n && !hit; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (strcasecmp(t, hostname) == 0) hit = 1;
        else if (strncasecmp(t, hostname, hl) == 0 && t[hl] == '.')
            hit = 1;
    }
    free_lines(lines, n);
    return hit;
}

/* DNS 区域动态更新判定（P2-12）：0=Secure（达标）1=Nonsecure
 * （FAIL）2=None（MANUAL：静态区域可能为场景设计）-1=未知。 */
int win_server_dns_dynamic_update_verdict(const char *value)
{
    if (!value || !*value) return -1;
    if (strcasecmp(value, "Secure") == 0) return 0;
    if (strcasecmp(value, "NonsecureAndSecure") == 0 ||
        strcasecmp(value, "Nonsecure") == 0) return 1;
    if (strcasecmp(value, "None") == 0) return 2;
    return -1;
}

/* 防火墙入站 allow 端口覆盖判定（P1-5）：ports_text 每行一个
 * LocalPort 值（Any / 单端口 / 逗号清单 / a-b 范围，PS 采集
 * 形态）；port 被任一覆盖返回 1。 */
int win_server_fw_port_covered(const char *ports_text, int port)
{
    if (!ports_text || port <= 0) return 0;
    int n = 0;
    char **lines = split_lines(ports_text, &n);
    int hit = 0;
    for (int i = 0; i < n && !hit; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (strcasecmp(t, "Any") == 0) { hit = 1; break; }
        /* 逗号清单与范围 */
        char *copy = xstrdup(t);
        char *save = NULL;
        for (char *tok = strtok_r(copy, ",", &save); tok && !hit;
             tok = strtok_r(NULL, ",", &save)) {
            while (*tok == ' ') tok++;
            char *dash = strchr(tok, '-');
            if (dash) {
                long a = strtol(tok, NULL, 10);
                long b = strtol(dash + 1, NULL, 10);
                if (a > 0 && b >= a && port >= a && port <= b) hit = 1;
            } else if (strtol(tok, NULL, 10) == port) hit = 1;
        }
        free(copy);
    }
    free_lines(lines, n);
    return hit;
}

/* deep20 P2-13：结构化覆盖判定。每行
 * "PORT=<LocalPort>|PROTO=<TCP|UDP|Any>|PROFILE=<Domain,Private|Any>
 *  |REMOTE=<Any|...>|PROGRAM=<Any|路径>"。
 * 旧口径只看 LocalPort：Public-only 规则、错协议、限定
 * RemoteAddress/程序的规则都假放行，启用 Block 后必需面
 * 可能断。收窄为：端口覆盖 + 协议匹配（或 Any）+ profile
 * 含 Domain/Private/Any（Public-only 不覆盖域流量）+
 * Remote=Any + Program=Any。限定型规则判未覆盖 -> fix 降
 * MANUAL 人工裁决（安全方向，不假放行启用 Block）。 */
static int fw_field_eq_any(const char *field)
{
    return field && strcasecmp(field, "Any") == 0;
}
static int fw_profile_covers(const char *profile)
{
    if (!profile || !*profile) return 0;
    if (fw_field_eq_any(profile)) return 1;
    /* 逗号清单 token 精确匹配 */
    char *copy = xstrdup(profile);
    int hit = 0;
    for (char *save = NULL, *tok = strtok_r(copy, ",", &save);
         tok; tok = strtok_r(NULL, ",", &save)) {
        char *t = trim(tok);
        if (strcasecmp(t, "Domain") == 0 ||
            strcasecmp(t, "Private") == 0 ||
            strcasecmp(t, "Any") == 0)
            hit = 1;
    }
    free(copy);
    return hit;
}
int win_server_fw_port_covered2(const char *rules_text, int port,
                                const char *proto)
{
    if (!rules_text || port <= 0 || !proto) return 0;
    int n = 0, hit = 0;
    char **lines = split_lines(rules_text, &n);
    for (int i = 0; i < n && !hit; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        /* 字段拆分（值内不含 '|'，PS 采集口径） */
        char *copy = xstrdup(t);
        const char *f_port = NULL, *f_proto = NULL, *f_profile = NULL;
        const char *f_remote = NULL, *f_program = NULL;
        const char *f_iface = NULL; /* deep21 P2-7 InterfaceType */
        const char *f_service = NULL;
        for (char *save = NULL, *tok = strtok_r(copy, "|", &save);
             tok; tok = strtok_r(NULL, "|", &save)) {
            char *eq = strchr(tok, '=');
            if (!eq) continue;
            *eq = '\0';
            const char *val = eq + 1;
            if (strcasecmp(tok, "PORT") == 0) f_port = val;
            else if (strcasecmp(tok, "PROTO") == 0) f_proto = val;
            else if (strcasecmp(tok, "PROFILE") == 0) f_profile = val;
            else if (strcasecmp(tok, "REMOTE") == 0) f_remote = val;
            else if (strcasecmp(tok, "PROGRAM") == 0) f_program = val;
            else if (strcasecmp(tok, "IFACE") == 0) f_iface = val;
            else if (strcasecmp(tok, "SERVICE") == 0) f_service = val;
        }
        if (f_port && f_proto && f_profile && f_remote && f_program &&
            (fw_field_eq_any(f_proto) ||
             strcasecmp(f_proto, proto) == 0) &&
            fw_profile_covers(f_profile) &&
            fw_field_eq_any(f_remote) &&
            /* dv: predefined system program/service rules
             * (dns.exe, lsass, W3SVC) do cover required ports */
            (fw_field_eq_any(f_program) ||
             find_ci(f_program, "\\System32\\") ||
             find_ci(f_program, "\\SysWOW64\\") ||
             (f_service && *f_service &&
              !fw_field_eq_any(f_service))) &&
            /* deep21 P2-7：限定接口类型（Wired/Wireless 等）
             * 的规则不算全覆盖；旧采集无 IFACE 字段时不拦
             * （兼容既有夹具/旧采集文本） */
            (!f_iface || fw_field_eq_any(f_iface)) &&
            win_server_fw_port_covered(f_port, port))
            hit = 1;
        free(copy);
    }
    free_lines(lines, n);
    return hit;
}

struct prohibited_app { const char *name; const char *cat; };
static const struct prohibited_app PROHIBITED_APPS[] = {
    { "Steam", "game" }, { "Epic Games Launcher", "game" },
    { "Battle.net", "game" }, { "GOG Galaxy", "game" },
    { "Roblox", "game" }, { "Minecraft", "game" },
    { "Origin", "game" }, { "EA app", "game" },
    { "uTorrent", "p2p" }, { "BitTorrent", "p2p" },
    { "qBittorrent", "p2p" }, { "Vuze", "p2p" },
    { "TeamViewer", "remote-control" }, { "AnyDesk", "remote-control" },
    { "LogMeIn", "remote-control" }, { "RealVNC", "remote-control" },
    { "TightVNC", "remote-control" }, { "UltraVNC", "remote-control" },
    { "Ammyy Admin", "remote-control" }, { "AeroAdmin", "remote-control" },
    { "Splashtop", "remote-control" }, { "GoToMyPC", "remote-control" },
    { "Wireshark", "hacking" }, { "Nmap", "hacking" },
    { "Cain & Abel", "hacking" }, { "Ophcrack", "hacking" },
    { "John the Ripper", "hacking" }, { "Hashcat", "hacking" },
    { "Mimikatz", "hacking" }, { "Metasploit", "hacking" },
    { "Kodi", "media" }, { "Plex Media Server", "media" },
    { "iTunes", "media" }, { "Spotify", "media" },
    { "VLC media player", "media" },
    { NULL, NULL }
};

int win_server_prohibited_app_match(const char *display_name,
                                    char *cat_out, size_t cat_sz)
{
    if (cat_out && cat_sz) cat_out[0] = '\0';
    if (!display_name || !*display_name) return 0;
    for (int i = 0; PROHIBITED_APPS[i].name; i++) {
        const char *needle = PROHIBITED_APPS[i].name;
        size_t nl = strlen(needle);
        for (const char *p = display_name; *p; p++) {
            if (strncasecmp(p, needle, nl) != 0) continue;
            int before_ok = p == display_name ||
                !isalnum((unsigned char)p[-1]);
            int after_ok = !isalnum((unsigned char)p[nl]);
            if (before_ok && after_ok) {
                if (cat_out && cat_sz)
                    snprintf(cat_out, cat_sz, "%s", PROHIBITED_APPS[i].cat);
                return 1;
            }
        }
    }
    return 0;
}

/* ---------- 4. win_server_dc_policy 域密码/Kerberos 策略 ---------- */
const char *win_server_dc_policy_scan_script(void)
{
    return
    "$cs=Get-CimInstance Win32_ComputerSystem;"
    "'DOMAINROLE='+$cs.DomainRole;"
    "'DOMAIN='+$cs.Domain;"
    "if(Get-Command Get-ADDefaultDomainPasswordPolicy -ErrorAction SilentlyContinue){"
    "'AD_MODULE=1';"
    "try{$p=Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop;"
    "'MINLEN='+$p.MinPasswordLength;"
    "'COMPLEXITY='+$(if($p.ComplexityEnabled){1}else{0});"
    "'HISTORY='+$p.PasswordHistoryCount;"
    "'MAXAGE_DAYS='+$p.MaxPasswordAge.Days;"
    "'MINAGE_DAYS='+$p.MinPasswordAge.Days;"
    "'LOCKOUT_THRESHOLD='+$p.LockoutThreshold;"
    "'LOCKOUT_DURATION_MIN='+$p.LockoutDuration.TotalMinutes;"
    "'LOCKOUT_WINDOW_MIN='+$p.LockoutObservationWindow.TotalMinutes;"
    "'REVERSIBLE='+$(if($p.ReversibleEncryptionEnabled){1}else{0})"
    "}catch{'AD_ERR=1'}}else{'AD_MODULE=0'};"
    "$f=[IO.Path]::Combine([IO.Path]::GetTempPath(),[IO.Path]::GetRandomFileName()+'.inf');"
    "try{& secedit.exe /export /cfg $f /areas SECURITYPOLICY /quiet|Out-Null;"
    "if($LASTEXITCODE -eq 0){"
    "$b=[IO.File]::ReadAllBytes($f);$enc=[Text.Encoding]::Default;"
    "if($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE){$enc=[Text.Encoding]::Unicode}"
    "elseif($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF){$enc=[Text.Encoding]::UTF8};"
    "$txt=$enc.GetString($b);"
    "foreach($k in @('MaxTicketAge','MaxRenewAge','MaxServiceAge','MaxClockSkew')){"
    "if($txt -match ('(?m)^\\s*'+$k+'\\s*=\\s*(\\d+)')){'KERB_'+$k+'='+$Matches[1]}}"
    "}}finally{Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue}";
}

const char *win_server_dc_policy_fix_script(void)
{
    /* 先备份（Export-Clixml 当前域策略 + secedit /export），再只
     * 收紧不达标项；幂等；绝不写任何账户口令。Kerberos 票据
     * 寿命属 Default Domain Policy 组策略面，本脚本不改（scan
     * 以 MANUAL 提示），避免 secedit 最小 INF 误伤其他策略。 */
    return
    "if(-not (Get-Command Get-ADDefaultDomainPasswordPolicy -ErrorAction SilentlyContinue))"
    "{throw 'ActiveDirectory module not available'};"
    "$g=[guid]::NewGuid().ToString('N');"
    "$bak=Join-Path $env:TEMP ('ccs-dc-policy-backup-'+$g+'.xml');"
    "$sbak=Join-Path $env:TEMP ('ccs-secedit-backup-'+$g+'.inf');"
    "if((Test-Path -LiteralPath $bak) -or (Test-Path -LiteralPath $sbak)){throw 'dc policy backup path exists'};"
    "$p=Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop;"
    "$p|Export-Clixml -LiteralPath $bak;"
    "& secedit.exe /export /cfg $sbak /areas SECURITYPOLICY /quiet|Out-Null;"
    "if($LASTEXITCODE -ne 0){throw 'secedit backup export failed'};"
    "'DC_POLICY_BACKUP='+$bak;"
    "$set=@{};"
    "if($p.MinPasswordLength -lt 14){$set['MinPasswordLength']=14};"
    "if(-not $p.ComplexityEnabled){$set['ComplexityEnabled']=$true};"
    "if($p.PasswordHistoryCount -lt 24){$set['PasswordHistoryCount']=24};"
    "if($p.MaxPasswordAge.Days -le 0 -or $p.MaxPasswordAge.Days -gt 365)"
    "{$set['MaxPasswordAge']=[TimeSpan]::FromDays(365)};"
    "if($p.LockoutThreshold -lt 5 -or $p.LockoutThreshold -gt 10)"
    "{$set['LockoutThreshold']=5};"
    "if($p.LockoutDuration.TotalMinutes -lt 15)"
    "{$set['LockoutDuration']=[TimeSpan]::FromMinutes(15)};"
    "if($p.LockoutObservationWindow.TotalMinutes -lt 15)"
    "{$set['LockoutObservationWindow']=[TimeSpan]::FromMinutes(15)};"
    "if($p.ReversibleEncryptionEnabled){$set['ReversibleEncryptionEnabled']=$false};"
    "if($set.Count -gt 0){Set-ADDefaultDomainPasswordPolicy -Identity $p.DistinguishedName @set -ErrorAction Stop;"
    "'DC_POLICY_SET='+(($set.Keys|Sort-Object) -join ',')}"
    "else{'DC_POLICY_SET=none'}";
}

static void scan_dc_weak_manual(struct findings *out)
{
    /* 弱密码声明与 Linux 侧同口径：逐人 MANUAL，fix 不写口令 */
    int n = 0;
    char **list = win_scenario_key_present_trusted("weak_password_users") ? cfg_get_list("scenario", "weak_password_users", &n) : NULL; /* deep27 B-P1-3 */
    for (int i = 0; i < n; i++)
        findings_add(out, F_FAIL,
                     "MANUAL：弱密码声明用户 %s（哈希无法验证强度）；手动在 DC 上"
                     "以 ADUC 或 net user %s * /domain 设置 ≥14 位强口令，"
                     "改完从 weak_password_users 移除后复扫（工具不自动写口令）",
                     list[i], list[i]);
    cfg_free_list(list, n);
}

static int scan_win_server_dc_policy(struct findings *out)
{
    scan_dc_weak_manual(out);
    EngResult r = run_ps_static(win_server_dc_policy_scan_script());
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_UNSUPPORTED,
                     "无法探测域角色/域密码策略（PowerShell 查询失败），"
                     "请人工以 Get-ADDefaultDomainPasswordPolicy 核查");
        eng_result_free(&r);
        return 0;
    }
    long role = -1;
    win_server_kv_long(r.out, "DOMAINROLE", &role);
    if (role >= 0 && role != 4 && role != 5) {
        findings_add(out, F_PASS,
                     "INFO：本机不是域控制器（DomainRole=%ld），域密码/Kerberos "
                     "策略由 DC 的 Default Domain Policy 下发，本机以本地策略"
                     "检查（win_password_policy/win_account_lockout）为准；"
                     "成员机式改域策略不在此执行", role);
        eng_result_free(&r);
        return 0;
    }
    long admod = -1;
    win_server_kv_long(r.out, "AD_MODULE", &admod);
    if (admod != 1) {
        findings_add(out, F_WARN,
                     "MANUAL：本机为 DC 但 ActiveDirectory PowerShell 模块不可用，"
                     "无法读取域密码策略（不假 PASS）；请装 RSAT-AD-PowerShell "
                     "或以组策略管理控制台核查 Default Domain Policy");
        eng_result_free(&r);
        return 0;
    }
    /* deep19 P1-2：补判锁定持续时间/观察窗口/最小密码期限
     * （CIS 1.2.1/1.2.4/1.1.3 域面，此前采而不判）；每行带
     * GPMC 手动路径，FAIL 照着就能改。 */
    struct { const char *key, *label, *gpo; long target; int mode; } rows[] = {
        /* mode: 0=至少 target，1=至多 target（且 >0），2=恰为 target */
        { "MINLEN", "域最小密码长度",
          "计算机配置→Windows 设置→安全设置→账户策略→密码策略→密码长度最小值", 14, 0 },
        { "COMPLEXITY", "域密码复杂度",
          "计算机配置→Windows 设置→安全设置→账户策略→密码策略→密码必须符合复杂性要求", 1, 2 },
        { "HISTORY", "域密码历史",
          "计算机配置→Windows 设置→安全设置→账户策略→密码策略→强制密码历史", 24, 0 },
        { "MAXAGE_DAYS", "域密码最长使用期限（天）",
          "计算机配置→Windows 设置→安全设置→账户策略→密码策略→密码最长使用期限", 365, 1 },
        { "MINAGE_DAYS", "域密码最短使用期限（天）",
          "计算机配置→Windows 设置→安全设置→账户策略→密码策略→密码最短使用期限", 1, 0 },
        { "REVERSIBLE", "可逆加密存储口令",
          "计算机配置→Windows 设置→安全设置→账户策略→密码策略→用可逆加密存储密码", 0, 2 },
        { "LOCKOUT_DURATION_MIN", "域账户锁定持续时间（分钟）",
          "计算机配置→Windows 设置→安全设置→账户策略→账户锁定策略→账户锁定时间", 15, 0 },
        { "LOCKOUT_WINDOW_MIN", "域账户锁定观察窗口（分钟）",
          "计算机配置→Windows 设置→安全设置→账户策略→账户锁定策略→重置账户锁定计数器", 15, 0 },
        { NULL, NULL, NULL, 0, 0 }
    };
    rows[0].target = ev_long_s("win_server_dc_policy", "min_password_length", 14);
    rows[2].target = ev_long_s("win_server_dc_policy", "password_history", 24);
    rows[3].target = ev_long_s("win_server_dc_policy", "max_password_age_days", 365);
    rows[4].target = ev_long_s("win_server_dc_policy", "min_password_age_days", 1);
    rows[6].target = ev_long_s("win_server_dc_policy", "lockout_duration_min", 15);
    rows[7].target = ev_long_s("win_server_dc_policy", "lockout_window_min", 15);
    for (int i = 0; rows[i].key; i++) {
        long v;
        if (win_server_kv_long(r.out, rows[i].key, &v) != 0) {
            findings_add(out, F_WARN, "域策略字段 %s 未读到，需人工核查",
                         rows[i].key);
            continue;
        }
        int ok = rows[i].mode == 0 ? v >= rows[i].target
               : rows[i].mode == 1 ? (v > 0 && v <= rows[i].target)
               : v == rows[i].target;
        if (ok)
            findings_add(out, F_PASS, "%s=%ld 符合目标（%s%ld）",
                         rows[i].label, v,
                         rows[i].mode == 0 ? "≥" : rows[i].mode == 1 ? "≤" : "=",
                         rows[i].target);
        else
            findings_add(out, F_FAIL,
                         "%s=%ld 不符合目标（%s%ld）；MANUAL：GPMC→Default Domain "
                         "Policy→%s 设为 %s%ld，改后 gpupdate /force 并等 AD 复制"
                         "（或 repadmin /syncall）再复扫%s",
                         rows[i].label, v,
                         rows[i].mode == 0 ? "≥" : rows[i].mode == 1 ? "≤" : "=",
                         rows[i].target, rows[i].gpo,
                         rows[i].mode == 0 ? "≥" : rows[i].mode == 1 ? "≤" : "=",
                         rows[i].target,
                         strcmp(rows[i].key, "MAXAGE_DAYS") == 0
                             ? "；警告：收紧最长使用期限会使超龄密码下次登录即到期，"
                               "先通知全员改密窗口再改" : "");
    }
    long thr;
    if (win_server_kv_long(r.out, "LOCKOUT_THRESHOLD", &thr) == 0) {
        if (thr >= 5 && thr <= 10)
            findings_add(out, F_PASS, "域账户锁定阈值=%ld（5..10）", thr);
        else
            findings_add(out, F_FAIL,
                         "域账户锁定阈值=%ld（要求 5..10；0=永不锁定，<5 易误锁）；"
                         "MANUAL：GPMC→Default Domain Policy→计算机配置→Windows "
                         "设置→安全设置→账户策略→账户锁定策略→账户锁定阈值 设为 5，"
                         "改后 gpupdate /force 并等复制再复扫", thr);
    } else findings_add(out, F_WARN, "域锁定阈值未读到，需人工核查");
    struct { const char *key, *label; long target; } krows[] = {
        { "KERB_MaxTicketAge", "Kerberos 票据最长寿命（小时）", 10 },
        { "KERB_MaxRenewAge", "Kerberos 票据续订最长寿命（天）", 7 },
        { "KERB_MaxServiceAge", "Kerberos 服务票据最长寿命（分钟）", 600 },
        { "KERB_MaxClockSkew", "Kerberos 时钟偏差容忍（分钟）", 5 },
        { NULL, NULL, 0 }
    };
    for (int i = 0; krows[i].key; i++) {
        long v;
        if (win_server_kv_long(r.out, krows[i].key, &v) != 0)
            findings_add(out, F_WARN,
                         "MANUAL：%s 未从 secedit 导出读到（组策略未显式配置时"
                         "为系统默认），请在 Default Domain Policy 的 Kerberos "
                         "策略中核查 ≤%ld", krows[i].label, krows[i].target);
        else if (v > 0 && v <= krows[i].target)
            findings_add(out, F_PASS, "%s=%ld 符合目标 ≤%ld",
                         krows[i].label, v, krows[i].target);
        else
            findings_add(out, F_FAIL,
                         "%s=%ld 超过目标 ≤%ld；MANUAL：GPMC→Default Domain Policy→"
                         "计算机配置→Windows 设置→安全设置→账户策略→Kerberos 策略"
                         "对应项设为 ≤%ld，改后 gpupdate /force 并等复制再复扫",
                         krows[i].label, v, krows[i].target, krows[i].target);
    }
    eng_result_free(&r);
    return 0;
}

static int fix_win_server_dc_policy(struct txn *t)
{
    /* deep15 P0-4 audit-only until real Server validation */
    (void)t;
    ccs_fix_skip_reason_set("domain policy audit-only (MANUAL via GPO)");
    return 2;
#if 0
    if (win_server_host_is_dc() != 1) return 2;
    /* 域策略影响全域：须 EV confirm_dc_policy_fix 显式开（cp-
     * server2022 出厂 0）；未开返回 2，scan 已列 MANUAL 路径。 */
    if (!ev_bool_s("win_server_dc_policy", "confirm_dc_policy_fix"))
        return 2;
    q_ps_s(t, win_server_dc_policy_fix_script(), 1);
    return 0;
#endif
}

/* ---------- 5. win_server_ldap_hardening LDAP/Netlogon/NTLM ---------- */
#define REG_NTDS_PARAMS "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters"
#define REG_NETLOGON_PARAMS "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters"
#define REG_MSV1_0 "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0"

struct ldap_row {
    const char *key, *name, *label;
    long target;
    int mode;      /* 0=至少，1=位掩码全含，2=恰为 */
    int gated;     /* 1=须 confirm_ldap_fix（可能断旧客户端） */
    int dc_only;
};
static const struct ldap_row LDAP_ROWS[] = {
    { REG_NTDS_PARAMS, "LDAPServerIntegrity",
      "LDAP 服务器签名要求（2=Require signing）", 2, 0, 1, 1 },
    { REG_NTDS_PARAMS, "LdapEnforceChannelBinding",
      "LDAP 通道绑定（2=Always）", 2, 0, 1, 1 },
    { REG_NETLOGON_PARAMS, "RequireSignOrSeal",
      "Netlogon 安全通道签名或密封", 1, 2, 0, 0 },
    { REG_NETLOGON_PARAMS, "SealSecureChannel",
      "Netlogon 安全通道密封", 1, 2, 0, 0 },
    { REG_NETLOGON_PARAMS, "SignSecureChannel",
      "Netlogon 安全通道签名", 1, 2, 0, 0 },
    { REG_NETLOGON_PARAMS, "RequireStrongKey",
      "Netlogon 安全通道强密钥", 1, 2, 0, 0 },
    { REG_MSV1_0, "NtlmMinClientSec",
      "NTLM 客户端最小会话安全（NTLMv2+128 位）", 0x20080000L, 1, 0, 0 },
    { REG_MSV1_0, "NtlmMinServerSec",
      "NTLM 服务器最小会话安全（NTLMv2+128 位）", 0x20080000L, 1, 0, 0 },
    { NULL, NULL, NULL, 0, 0, 0, 0 }
};

static int ldap_row_ok(const struct ldap_row *row, long v, int present)
{
    if (!present) return 0;
    if (row->mode == 0 && (v < 0 || v > 2)) return 0; /* deep15 P1-4 enum range */
    if (row->mode == 0) return v >= row->target;
    if (row->mode == 1) return (v & row->target) == row->target;
    return v == row->target;
}

static int scan_win_server_ldap(struct findings *out)
{
    int dc = win_server_host_is_dc();
    for (int i = 0; LDAP_ROWS[i].key; i++) {
        const struct ldap_row *row = &LDAP_ROWS[i];
        if (row->dc_only && dc == 0) {
            findings_add(out, F_PASS,
                         "INFO：%s 为 DC 面，本机非 DC 不适用", row->label);
            continue;
        }
        if (row->dc_only && dc < 0) {
            findings_add(out, F_WARN, "DC identity unknown, %s not judged (MANUAL)", row->label);
            continue;
        }
        long v = 0;
        int qrc = reg_dword_s(row->key, row->name, &v);
        int present = qrc == 0;
        if (qrc == -2)
            findings_add(out, F_UNSUPPORTED,
                         "%s：%s\\%s 采集失败（ACL/超时，非未设置），无法判定",
                         row->label, row->key, row->name);
        else if (qrc == -3)
            findings_add(out, F_FAIL,
                         "%s：%s\\%s 存在但类型非 REG_DWORD，目标 %ld",
                         row->label, row->key, row->name, row->target);
        else if (ldap_row_ok(row, v, present))
            findings_add(out, F_PASS, "%s：%s\\%s=%ld 符合目标 %ld",
                         row->label, row->key, row->name, v, row->target);
        else if (present)
            findings_add(out, F_FAIL,
                         "%s：%s\\%s 现值=%ld 不符合目标 %ld%s（MANUAL：组策略"
                         "计算机配置→Windows 设置→安全设置→本地策略→安全选项 "
                         "对应项，或注册表该键改到目标值后重启相关服务/等 GPO 刷新）",
                         row->label, row->key, row->name, v, row->target,
                         row->gated ? "（fix 须 confirm_ldap_fix，防断旧客户端）" : "");
        else
            /* deep19 P2-16：未显式设置与显式弱值分级——系统默认
             * 可能已达标、GPO 下发时本地注册表不反映胜出策略，
             * 缺失降 WARN 并标注，不与真不安全混排。 */
            findings_add(out, F_WARN,
                         "%s：%s\\%s 未显式设置（目标 %ld；未显式≠不安全："
                         "系统默认可能已达标、域 GPO 下发值本地注册表可能不反映，"
                         "请以 gpresult /R 核胜出策略；要求显式值时经 GPO 设置）%s",
                         row->label, row->key, row->name, row->target,
                         row->gated ? "（fix 须 confirm_ldap_fix，防断旧客户端）" : "");
    }
    findings_add(out, F_PASS,
                 "INFO：NTLMv1/LmCompatibilityLevel 与匿名枚举面见 "
                 "win_smbv1_lanman / anon_access；SMB 签名见 smb_signing");
    return 0;
}

static int fix_win_server_ldap(struct txn *t)
{
    /* deep15 P1-4: gated rows skipped alone; non-gated rows fix. */
    int dc = win_server_host_is_dc();
    int confirm = ev_bool_s("win_server_ldap_hardening", "confirm_ldap_fix");
    int pending = 0, skipped = 0;
    for (int i = 0; LDAP_ROWS[i].key; i++) {
        const struct ldap_row *row = &LDAP_ROWS[i];
        if (row->dc_only && dc != 1) { if (dc < 0) skipped++; continue; }
        if (row->gated && !confirm) { skipped++; continue; }
        long v = 0;
        int qrc = reg_dword_s(row->key, row->name, &v);
        if (qrc == -2) { skipped++; continue; } /* 采集失败不盲写 */
        int present = qrc == 0;
        if (!ldap_row_ok(row, v, present)) pending++;
    }
    if (pending == 0) {
        if (skipped) {
            ccs_fix_skip_reason_set("LDAP gated rows unconfirmed/DC unknown (MANUAL)");
            return 2;
        }
        return 0;
    }
    static const char *const BK_KEYS[] = { REG_NETLOGON_PARAMS, REG_MSV1_0, NULL };
    static const char *const BK_KEYS_DC[] = { REG_NTDS_PARAMS, REG_NETLOGON_PARAMS, REG_MSV1_0, NULL };
    q_reg_backup(t, (dc == 1 && confirm) ? BK_KEYS_DC : BK_KEYS);
    for (int i = 0; LDAP_ROWS[i].key; i++) {
        const struct ldap_row *row = &LDAP_ROWS[i];
        if (row->dc_only && dc != 1) continue;
        if (row->gated && !confirm) continue;
        long v = 0;
        int qrc = reg_dword_s(row->key, row->name, &v);
        if (qrc == -2) continue; /* 采集失败不盲写 */
        int present = qrc == 0;
        if (ldap_row_ok(row, v, present)) continue;
        long write = row->mode == 1 && present ? (v | row->target) : row->target;
        q_reg_dword_s(t, row->key, row->name, write);
    }
    if (skipped)
        ccs_fix_skip_reason_set("partial: LDAP gated/collect-failed rows unconfirmed (MANUAL)");
    return 0;
}

/* ---------- 6. win_server_sysvol_guard SYSVOL/NETLOGON 保护 ---------- */
static int scan_win_server_sysvol(struct findings *out)
{
    int dc = win_server_host_is_dc();
    EngResult r = run_ps_static(
        "Get-SmbShare | Where-Object { $_.Name -eq 'SYSVOL' -or $_.Name -eq 'NETLOGON' }"
        " | ForEach-Object { 'SHARE='+(ccsE $_.Name)+'|PATH='+(ccsE $_.Path) }");
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_WARN,
                     "无法枚举 SYSVOL/NETLOGON 共享（Get-SmbShare 失败），"
                     "请人工 net share 核查；切勿删除或改其 ACL");
        eng_result_free(&r);
        return 0;
    }
    const char *want[2] = { "SYSVOL", "NETLOGON" };
    for (int w = 0; w < 2; w++) {
        char *path = NULL;
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n && !path; i++) {
            char *t = trim(lines[i]);
            if (strncasecmp(t, "SHARE=", 6) != 0) continue;
            char *bar = strchr(t, '|');
            if (!bar) continue;
            *bar = '\0';
            if (strcasecmp(t + 6, want[w]) != 0) continue;
            if (strncasecmp(bar + 1, "PATH=", 5) == 0) {
                path = xstrdup(bar + 6);
                win_pipe_unescape(path);
            }
        }
        free_lines(lines, n);
        if (!path) {
            if (dc == 1)
                findings_add(out, F_FAIL,
                             "DC 缺失 %s 共享（组策略/登录脚本分发中断），"
                             "MANUAL：查 Netlogon/DFSR 服务与 SYSVOL 复制状态，"
                             "勿手工重建共享掩盖复制故障", want[w]);
            else if (dc == 0)
                findings_add(out, F_PASS,
                             "INFO：非 DC 无 %s 共享为预期", want[w]);
            else
                findings_add(out, F_WARN,
                             "未见 %s 共享且 DC 身份无法判定，需人工核查",
                             want[w]);
            continue;
        }
        findings_add(out, F_PASS,
                     "%s 共享存在（%s，AD 必需：永不删除、永不自动改 ACL）",
                     want[w], path);
        const char *av[3];
        av[0] = "icacls.exe"; av[1] = path; av[2] = NULL;
        EngResult ir = run_av(av);
        if (ir.rc != 0 || !ir.out || ir.truncated) {
            findings_add(out, F_WARN, "无法读取 %s 的 ACL（icacls 失败）",
                         path);
        } else {
            char grant[256];
            if (win_server_parse_icacls_wide(ir.out, grant, sizeof(grant)))
                findings_add(out, F_FAIL,
                             "%s 含过宽授权：%s（MANUAL：按微软 SYSVOL "
                             "默认 ACL 人工复核，工具绝不自动改 SYSVOL 权限）",
                             path, grant);
            else
                findings_add(out, F_PASS, "%s 的 ACL 无 Everyone/Users 全控授权",
                             path);
        }
        eng_result_free(&ir);
        free(path);
    }
    eng_result_free(&r);
    if (dc == 1) {
        /* deep15 P2-4 只读完整性：共享 ACL 面 + GPO Policies
         * 结构存在性；异常 MANUAL，绝不自动改 ACL。 */
        EngResult sr = run_ps_static(
            "Get-SmbShareAccess -Name SYSVOL,NETLOGON -ErrorAction SilentlyContinue|"
            "ForEach-Object{'SACL='+(ccsE $_.Name)+'|'+(ccsE $_.AccountName)+'|'+$_.AccessRight}");
        if (sr.rc == 0 && sr.out && !sr.truncated &&
            strstr(sr.out, "SACL=SYSVOL|") &&
            strstr(sr.out, "SACL=NETLOGON|")) {
            /* deep19 P2-14：过宽主体补 Authenticated Users/Domain
             * Users，Change 级也报（不只 Full）。 */
            static const char *const WIDE_SACL[] = {
                "Everyone|Full", "Everyone|Change",
                "BUILTIN\\Users|Full", "BUILTIN\\Users|Change",
                "Authenticated Users|Full", "Authenticated Users|Change",
                "Domain Users|Full", "Domain Users|Change", NULL
            };
            const char *hit = NULL;
            for (int k = 0; WIDE_SACL[k]; k++)
                if (strstr(sr.out, WIDE_SACL[k])) { hit = WIDE_SACL[k]; break; }
            if (hit)
                findings_add(out, F_FAIL,
                    "SYSVOL/NETLOGON 共享 ACL 含过宽授权 %s（MANUAL 按微软默认 ACL 复核，工具绝不自动改 SYSVOL 权限）", hit);
            else
                findings_add(out, F_PASS,
                    "SYSVOL/NETLOGON 共享 ACL 无 Everyone/Users/Authenticated Users/Domain Users 的 Full/Change 授权");
        } else {
            findings_add(out, F_WARN,
                "无法读取 SYSVOL/NETLOGON 共享 ACL（Get-SmbShareAccess 失败），MANUAL 核查");
        }
        eng_result_free(&sr);
        EngResult gr = run_ps_static(
            "$d=Join-Path $env:SystemRoot 'SYSVOL\\sysvol';"
            "$p=Get-ChildItem $d -Directory -ErrorAction SilentlyContinue|"
            "ForEach-Object{Join-Path $_.FullName 'Policies'};"
            "if($p|Where-Object{Test-Path $_}){'GPO_POLICIES=1'}else{'GPO_POLICIES=0'}");
        if (gr.rc == 0 && gr.out && !gr.truncated && strstr(gr.out, "GPO_POLICIES=1"))
            findings_add(out, F_PASS, "SYSVOL Policies 结构存在（只读核查）");
        else
            findings_add(out, F_WARN,
                "SYSVOL Policies 结构未确认（复制/GPO 异常可能，MANUAL 查 DFSR 复制状态，勿手工重建）");
        eng_result_free(&gr);
    }
    if (dc == 1) {
        const char *svcs[2] = { "Netlogon", "DFSR" };
        for (int i = 0; i < 2; i++) {
            int ac = eng_service(ENGSVC_IS_ACTIVE, svcs[i], NULL);
            if (ac == 0)
                findings_add(out, F_PASS, "DC 关键服务 %s 正在运行", svcs[i]);
            else if (ac == 1)
                findings_add(out, F_FAIL,
                             "DC 关键服务 %s 未运行（SYSVOL/登录受影响）",
                             svcs[i]);
            else
                findings_add(out, F_WARN, "DC 关键服务 %s 状态无法判定",
                             svcs[i]);
        }
    }
    return 0;
}

static int fix_win_server_sysvol(struct txn *t)
{
    (void)t;
    /* SYSVOL/NETLOGON 绝不删、绝不改 ACL（deep12 P0） */
    return audit_only_fix_rc(scan_win_server_sysvol,
        "SYSVOL/NETLOGON audit-only (MANUAL per default ACL, never auto-change)");
}

/* ---------- 7. win_server_priv_groups 域特权组 ---------- */
static const char *PRIV_GROUPS_PS =
    "$cs=Get-CimInstance Win32_ComputerSystem;"
    "'DOMAINROLE='+$cs.DomainRole;"
    "'CURRENT='+$env:USERNAME;"
    "if(Get-Command Get-ADGroupMember -ErrorAction SilentlyContinue){"
    "'AD_MODULE=1';"
    /* deep19 P1-3：特权组扩全（Account/Server/Print Operators、
     * DnsAdmins、GPO Creator Owners、域内置 Administrators、
     * Backup Operators）；同时输出直接成员（DIRECT=，含嵌套组，
     * 手动移除入口）与递归叶子（MEMBER=，判定面）。 */
    "foreach($g in @('Domain Admins','Enterprise Admins','Schema Admins',"
    "'Administrators','Account Operators','Server Operators','Print Operators',"
    "'Backup Operators','DnsAdmins','Group Policy Creator Owners')){"
    "try{Get-ADGroupMember -Identity $g -ErrorAction Stop|"
    "ForEach-Object{'GROUP='+(ccsE $g)+'|DIRECT='+(ccsE ($_.SamAccountName+' ('+$_.objectClass+')'))};"
    "Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop|"
    "ForEach-Object{'GROUP='+(ccsE $g)+'|MEMBER='+(ccsE $_.SamAccountName)}}"
    "catch{'GROUP_ERR='+(ccsE $g)}};"
    "try{$sid=(Get-ADDomain).DomainSID.Value;"
    "$guest=Get-ADUser -Identity ($sid+'-501') -ErrorAction Stop;"
    "'GUEST_NAME='+(ccsE $guest.SamAccountName);"
    "'GUEST_ENABLED='+$(if($guest.Enabled){1}else{0});"
    "$adm=Get-ADUser -Identity ($sid+'-500') -ErrorAction Stop;"
    "'ADMIN_NAME='+(ccsE $adm.SamAccountName);"
    "'ADMIN_ENABLED='+$(if($adm.Enabled){1}else{0})"
    "}catch{'BUILTIN_ERR=1'}"
    "}else{'AD_MODULE=0'}";

struct priv_state {
    char *csv[16];       /* 递归叶子成员，按 PRIV_GROUP_ROWS 序 */
    char *direct[16];    /* 直接成员（含嵌套组，手动移除入口） */
    char *da_csv;        /* = csv[0] 别名（fix 旧路径） */
    char *current;
    long guest_enabled, admin_enabled;
    char admin_name[128];
    int ad_module;
    int collect_error; /* deep15 P0-5 */
};

static int collect_priv_state(struct priv_state *st)
{
    memset(st, 0, sizeof(*st));
    st->guest_enabled = -1;
    st->admin_enabled = -1;
    EngResult r = run_ps_static(PRIV_GROUPS_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    long role = -1, admod = -1;
    win_server_kv_long(r.out, "DOMAINROLE", &role);
    win_server_kv_long(r.out, "AD_MODULE", &admod);
    st->ad_module = admod == 1;
    if (role >= 0 && role != 4 && role != 5) {
        eng_result_free(&r);
        return 1; /* 非 DC */
    }
    int ngroups = win_server_priv_group_count();
    struct sbuf bufs[16], dbufs[16];
    for (int i = 0; i < 16; i++) { sb_init(&bufs[i]); sb_init(&dbufs[i]); }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "GROUP=", 6) == 0) {
            char *bar = strchr(t, '|');
            if (!bar) continue;
            *bar = '\0';
            const char *grp = t + 6;
            const char *mem = bar + 1;
            int direct = 0;
            if (strncasecmp(mem, "MEMBER=", 7) == 0) mem += 7;
            else if (strncasecmp(mem, "DIRECT=", 7) == 0) { mem += 7; direct = 1; }
            else continue;
            int gi = -1;
            for (int g = 0; g < ngroups; g++) {
                const char *gn = NULL;
                win_server_priv_group_at(g, &gn, NULL);
                if (gn && strcasecmp(grp, gn) == 0) gi = g;
            }
            if (gi < 0) continue;
            char *m = xstrdup(mem);
            win_pipe_unescape(m);
            struct sbuf *dst = direct ? &dbufs[gi] : &bufs[gi];
            if (dst->len) sb_add(dst, direct ? "; " : ",");
            sb_add(dst, m);
            free(m);
        } else if (strncasecmp(t, "GROUP_ERR=", 10) == 0 ||
                   strcmp(t, "BUILTIN_ERR=1") == 0) {
            st->collect_error = 1;
        } else if (strncasecmp(t, "CURRENT=", 8) == 0) {
            free(st->current);
            st->current = xstrdup(t + 8);
        } else if (strncasecmp(t, "ADMIN_NAME=", 11) == 0) {
            snprintf(st->admin_name, sizeof(st->admin_name), "%s", t + 11);
            win_pipe_unescape(st->admin_name);
        }
    }
    free_lines(lines, n);
    win_server_kv_long(r.out, "GUEST_ENABLED", &st->guest_enabled);
    win_server_kv_long(r.out, "ADMIN_ENABLED", &st->admin_enabled);
    for (int i = 0; i < 16; i++) {
        st->csv[i] = bufs[i].buf ? bufs[i].buf : xstrdup("");
        st->direct[i] = dbufs[i].buf ? dbufs[i].buf : xstrdup("");
    }
    st->da_csv = st->csv[0];
    eng_result_free(&r);
    return 0;
}

static void free_priv_state(struct priv_state *st)
{
    for (int i = 0; i < 16; i++) { free(st->csv[i]); free(st->direct[i]); }
    free(st->current);
}

static int scan_win_server_priv_groups(struct findings *out)
{
    struct priv_state st;
    int rc = collect_priv_state(&st);
    if (rc == 1) {
        findings_add(out, F_PASS,
                     "INFO：本机非 DC，域特权组面不适用（本地特权组见 "
                     "win_group_membership/win_guest_admin_accounts）");
        return 0;
    }
    if (rc == 3) {
        findings_add(out, F_WARN,
                     "MANUAL: domain-user enumeration partially failed "
                     "(USERS_ERR); incomplete result not judged compliant");
        return 0;
    }
    if (rc != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举域特权组（PowerShell 查询失败），请人工核查 "
                     "Domain/Enterprise/Schema Admins 成员");
        return 0;
    }
    if (!st.ad_module) {
        findings_add(out, F_WARN,
                     "MANUAL：DC 上 ActiveDirectory 模块不可用，无法枚举域"
                     "特权组（不假 PASS），请装 RSAT-AD-PowerShell 后复扫");
        free_priv_state(&st);
        return 0;
    }
    if (st.collect_error) {
        findings_add(out, F_WARN,
                     "MANUAL: privileged-group enumeration partially failed "
                     "(GROUP_ERR/BUILTIN_ERR); incomplete result not judged compliant");
        free_priv_state(&st);
        return 0;
    }
    char *declared = scenario_list_s("admins");
    int ngroups = win_server_priv_group_count();
    for (int g = 0; g < ngroups; g++) {
        const char *label = NULL;
        int strict = 0;
        win_server_priv_group_at(g, &label, &strict);
        struct strvec tv = {0};
        csv_tokens(st.csv[g], &tv);
        int bad = 0;
        for (size_t i = 0; i < tv.n; i++) {
            const char *m = tv.v[i];
            if (strcasecmp(m, "Administrator") == 0) continue;
            if (st.admin_name[0] && strcasecmp(m, st.admin_name) == 0)
                continue;
            if (declared && csv_has_bare(declared, m)) continue;
            bad++;
            if (declared || strict)
                findings_add(out, F_FAIL,
                             "未授权 %s 成员：%s%s；MANUAL：先确认非嵌套组/服务账户"
                             "（直接成员：%s），再 Remove-ADGroupMember -Identity "
                             "'%s' -Members '%s'（工具不自动移除特权组成员）",
                             label, m,
                             strcasecmp(label, "DnsAdmins") == 0
                                 ? "（DnsAdmins 可经 DNS 服务加载任意 DLL，等同 DC 完全控制）"
                                 : strict
                                     ? "（该组日常应为空/仅内置 Administrator）"
                                     : "（scenario admins 未声明此人）",
                             st.direct[g][0] ? st.direct[g] : "（无直接成员记录）",
                             label, m);
            else
                findings_add(out, F_WARN,
                             "%s 成员 %s 未经 scenario admins 声明核对"
                             "（未声明不误判 FAIL，请对照 README 填 admins；"
                             "直接成员：%s）",
                             label, m,
                             st.direct[g][0] ? st.direct[g] : "（无）");
        }
        if (bad == 0)
            findings_add(out, F_PASS, "%s 共 %d 名成员，无未授权成员（直接成员：%s）",
                         label, (int)tv.n,
                         st.direct[g][0] ? st.direct[g] : "（空）");
        sv_free(&tv);
    }
    if (st.guest_enabled == 1)
        findings_add(out, F_FAIL,
                     "域 Guest 账户（RID 501）处于启用状态；MANUAL：Disable-ADAccount "
                     "-Identity 'Guest'（先确认无场景依赖，工具不自动禁用）");
    else if (st.guest_enabled == 0)
        findings_add(out, F_PASS, "域 Guest 账户（RID 501）已禁用");
    else
        findings_add(out, F_WARN, "域 Guest 账户状态无法判定，需人工核查");
    if (st.admin_enabled == 1)
        findings_add(out, F_WARN,
                     "MANUAL：域内置 Administrator（当前名 %s）处于启用状态；"
                     "确认另一可用域管理员后禁用/重命名（防锁死，工具不自动禁"
                     "RID 500）%s",
                     st.admin_name[0] ? st.admin_name : "?",
                     strcasecmp(st.admin_name, "Administrator") == 0
                         ? "，且仍为默认名应重命名" : "");
    else if (st.admin_enabled == 0)
        findings_add(out, F_PASS, "域内置 Administrator（RID 500）已禁用");
    else
        findings_add(out, F_WARN, "built-in Administrator state unknown (MANUAL)");
    free(declared);
    free_priv_state(&st);
    return 0;
}

static int fix_win_server_priv_groups(struct txn *t)
{
    /* deep15 P0-5 audit-only until real Server validation */
    (void)t;
    ccs_fix_skip_reason_set("privileged groups audit-only (MANUAL)");
    return 2;
#if 0
    struct priv_state st;
    if (collect_priv_state(&st) != 0 || !st.ad_module) {
        free_priv_state(&st);
        return 2;
    }
    char *declared = scenario_list_s("admins");
    struct strvec tv = {0};
    csv_tokens(st.da_csv, &tv);
    struct strvec todo = {0};
    for (size_t i = 0; i < tv.n; i++)
        if (win_server_priv_removal_safe(st.da_csv, declared, tv.v[i],
                                         st.current))
            sv_push_dup(&todo, tv.v[i]);
    sv_free(&tv);
    int guest_pending = st.guest_enabled == 1;
    if (todo.n == 0 && !guest_pending) {
        sv_free(&todo);
        free(declared);
        free_priv_state(&st);
        return 0;
    }
    /* 三重门：destructive + EV confirm_priv_group_fix + scenario
     * admins 声明（防锁死判定已含声明人在组内）。EA/SA 成员
     * 永不自动移除（人工研判）。 */
    if (!win_cp_destructive_gate() ||
        !ev_bool_s("win_server_priv_groups", "confirm_priv_group_fix") ||
        !declared) {
        sv_free(&todo);
        free(declared);
        free_priv_state(&st);
        return 2;
    }
    for (size_t i = 0; i < todo.n; i++) {
        char *esc = ps_sq_escape_s(todo.v[i]);
        char *script = str_fmt(
            "Remove-ADGroupMember -Identity 'Domain Admins' -Members '%s' "
            "-Confirm:$false -ErrorAction Stop", esc);
        q_ps_s(t, script, 1);
        free(script);
        free(esc);
    }
    if (guest_pending)
        q_ps_s(t,
               "$sid=(Get-ADDomain).DomainSID.Value;"
               "Disable-ADAccount -Identity ($sid+'-501') -ErrorAction Stop",
               1);
    sv_free(&todo);
    free(declared);
    free_priv_state(&st);
    return 0;
#endif
}

/* ---------- 8. win_server_fw_default_inbound 防火墙默认入站 ---------- */
static int collect_fw_profiles(char **text_out)
{
    EngResult r = run_ps_static(
        "Get-NetFirewallProfile | ForEach-Object {"
        "'PROFILE='+$_.Name+'|ENABLED='+$_.Enabled+'|INBOUND='+$_.DefaultInboundAction"
        "+'|OUTBOUND='+$_.DefaultOutboundAction }");
    if (r.rc != 0 || !r.out || r.truncated || !find_ci(r.out, "PROFILE=")) {
        eng_result_free(&r);
        return -1;
    }
    *text_out = r.out;
    r.out = NULL;
    eng_result_free(&r);
    return 0;
}

/* deep19 P1-5：启用 profile/默认 Block 前清点必需入站放行。
 * 必需端口按 DC 身份/已装角色/scenario required_services 推导；
 * 启用中入站 allow 规则（批量 filter 关联）覆盖判定走纯函数。 */
int win_server_fw_missing_required_ports(char *missing_out, size_t sz)
{
    if (missing_out && sz) missing_out[0] = '\0';
    struct { int port; const char *what; const char *proto; } req[32];
    int nreq = 0;
    int dc = win_server_host_is_dc();
    /* da：DC 身份未知无法清点必需面（实际可能是 DC），
     * fail-closed 返回 -1，调用方 MANUAL。 */
    if (dc < 0) return -1;
    char *roles = installed_roles_csv();
    if (!roles) {
        /* 角色采集失败：Server 上无法确认无必需角色面；
         * 客户端 SKU 无 Get-WindowsFeature 属正常，不拦。 */
        const struct fact_set *fs = facts_collect_cached();
        const char *raw = fs ? fact_get(fs, "windows.product_type_raw") : NULL;
        if (raw && (strcasecmp(raw, "ServerNT") == 0 ||
                    strcasecmp(raw, "LanmanNT") == 0))
            return -1;
    }
    #define FW_REQ(port_, what_, proto_) do { \
        int dup_ = 0; \
        for (int i_ = 0; i_ < nreq; i_++) \
            if (req[i_].port == (port_) && \
                strcmp(req[i_].proto, (proto_)) == 0) dup_ = 1; \
        if (!dup_ && nreq < 32) { req[nreq].port = (port_); \
            req[nreq].what = (what_); req[nreq].proto = (proto_); nreq++; } \
    } while (0)
    /* deep21 P2-7：DNS/Kerberos/改密双协议、LDAP 补 UDP
     * （CLDAP）；旧口径只 UDP/只 TCP 时另一协议面假放行，
     * 启用 Block 后 TCP DNS/Kerberos 仍断。 */
    if (dc == 1) {
        FW_REQ(53, "DNS", "UDP"); FW_REQ(53, "DNS", "TCP");
        FW_REQ(88, "Kerberos", "UDP"); FW_REQ(88, "Kerberos", "TCP");
        FW_REQ(389, "LDAP", "TCP"); FW_REQ(389, "LDAP", "UDP");
        FW_REQ(636, "LDAPS", "TCP"); FW_REQ(445, "SMB/SYSVOL", "TCP"); FW_REQ(135, "RPC", "TCP");
        FW_REQ(3268, "GC LDAP", "TCP");
        FW_REQ(464, "Kerberos 改密", "UDP"); FW_REQ(464, "Kerberos 改密", "TCP");
    }
    if (roles && win_server_role_installed(roles, "DNS")) {
        FW_REQ(53, "DNS", "UDP"); FW_REQ(53, "DNS", "TCP");
    }
    if (roles && win_server_role_installed(roles, "DHCP")) FW_REQ(67, "DHCP", "UDP");
    if (roles && win_server_role_installed(roles, "Web-Server")) {
        FW_REQ(80, "HTTP/IIS", "TCP"); FW_REQ(443, "HTTPS/IIS", "TCP");
    }
    if (roles && (win_server_role_installed(roles, "Remote-Desktop-Services") ||
                  win_server_role_installed(roles, "RDS-RD-Server")))
        FW_REQ(3389, "RDP", "TCP");
    if (win_server_service_required("TermService") ||
        win_server_service_required("RDP")) FW_REQ(3389, "RDP", "TCP");
    if (win_server_service_required("DNS")) {
        FW_REQ(53, "DNS", "UDP"); FW_REQ(53, "DNS", "TCP");
    }
    if (win_server_service_required("DHCPServer")) FW_REQ(67, "DHCP", "UDP");
    if (win_server_service_required("W3SVC")) { FW_REQ(80, "HTTP/IIS", "TCP"); FW_REQ(443, "HTTPS/IIS", "TCP"); }
    free(roles);
    #undef FW_REQ
    if (nreq == 0) return 0;
    /* deep20 P2-13：结构化采集 PORT/PROTO/PROFILE/REMOTE/
     * PROGRAM（批量 filter 关联），覆盖判定走 covered2。 */
    EngResult r = run_ps_static(
        "$pm=@{};$pr=@{};try{Get-NetFirewallPortFilter -All -ErrorAction Stop|"
        "ForEach-Object{$pm[$_.InstanceID]=$_.LocalPort;"
        "$pr[$_.InstanceID]=$_.Protocol}}catch{'FW_ERR=1'};"
        "$am=@{};try{Get-NetFirewallAddressFilter -All -ErrorAction Stop|"
        "ForEach-Object{$am[$_.InstanceID]=$_.RemoteAddress}}catch{'FW_ERR=1'};"
        "$gm=@{};try{Get-NetFirewallApplicationFilter -All -ErrorAction Stop|"
        "ForEach-Object{$gm[$_.InstanceID]=$_.Program}}catch{'FW_ERR=1'};"
        "$im=@{};try{Get-NetFirewallInterfaceTypeFilter -All -ErrorAction Stop|"
        "ForEach-Object{$im[$_.InstanceID]=$_.InterfaceType}}catch{'FW_ERR=1'};"
        "$sm=@{};try{Get-NetFirewallServiceFilter -All -ErrorAction Stop|"
        "ForEach-Object{$sm[$_.InstanceID]=$_.Service}}catch{'FW_ERR=1'};"
        "try{Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow "
        "-ErrorAction Stop|ForEach-Object{if($pm.ContainsKey($_.InstanceID))"
        "{'PORT='+($pm[$_.InstanceID] -join ',')+'|PROTO='+$pr[$_.InstanceID]"
        "+'|PROFILE='+($_.Profile -join ',')+'|REMOTE='+($am[$_.InstanceID] -join ',')"
        "+'|PROGRAM='+$gm[$_.InstanceID]+'|IFACE='+$im[$_.InstanceID]+'|SERVICE='+$sm[$_.InstanceID]}}}catch{'FW_ERR=1'}");
    if (r.rc != 0 || !r.out || r.truncated || find_ci(r.out, "FW_ERR=1")) {
        eng_result_free(&r);
        return -1;
    }
    /* PORT= 结构化行汇集供 covered2 判定 */
    struct sbuf ports; sb_init(&ports);
    int nl = 0;
    char **lines = split_lines(r.out, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "PORT=", 5) == 0) { sb_add(&ports, t); sb_add(&ports, "\n"); }
    }
    free_lines(lines, nl);
    eng_result_free(&r);
    int missing = 0;
    struct sbuf miss; sb_init(&miss);
    for (int i = 0; i < nreq; i++) {
        if (win_server_fw_port_covered2(ports.buf ? ports.buf : "",
                                        req[i].port, req[i].proto))
            continue;
        missing++;
        if (miss.len) sb_add(&miss, ", ");
        sb_addf(&miss, "%d/%s/%s", req[i].port, req[i].proto, req[i].what);
    }
    sb_free(&ports);
    if (missing_out && sz)
        snprintf(missing_out, sz, "%s", miss.buf ? miss.buf : "");
    sb_free(&miss);
    return missing;
}

static int scan_win_server_fw_default(struct findings *out)
{
    char *text = NULL;
    if (collect_fw_profiles(&text) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法读取防火墙 profile 默认动作（Get-NetFirewallProfile "
                     "失败），请人工 netsh advfirewall show allprofiles 核查");
        return 0;
    }
    const char *profiles[3] = { "Domain", "Private", "Public" };
    for (int i = 0; i < 3; i++) {
        int v = win_server_fw_default_inbound(text, profiles[i]);
        int en = win_server_fw_profile_enabled(text, profiles[i]);
        if (en == 0)
            findings_add(out, F_FAIL,
                         "防火墙 %s profile 现 Enabled=False；目标 "
                         "Enabled=True（命令：Set-NetFirewallProfile "
                         "-Profile %s -Enabled True）",
                         profiles[i], profiles[i]);
        else if (en < 0)
            findings_add(out, F_WARN, "firewall %s profile enabled-state unknown", profiles[i]);
        else if (v == 1)
            findings_add(out, F_PASS,
                         "防火墙 %s profile 默认入站=Block（场景放行规则不受影响）",
                         profiles[i]);
        else if (v == 0)
            findings_add(out, F_FAIL,
                         "防火墙 %s profile 默认入站不是 Block（未匹配规则的"
                         "入站流量被放行）", profiles[i]);
        else
            findings_add(out, F_WARN,
                         "防火墙 %s profile 默认入站动作无法判定", profiles[i]);
    }
    free(text);
    return 0;
}

static int fix_win_server_fw_default(struct txn *t)
{
    /* deep15 P1-5: per-profile enable+inbound Block only; outbound
     * default preserved (never allowoutbound widening). */
    char *text = NULL;
    if (collect_fw_profiles(&text) != 0) return 2;
    /* deep19 P1-5：启用/Block 前清点必需放行；缺失或（DC 上）
     * 无法清点则降 MANUAL，列出将断的面，绝不一开即断域服务。 */
    {
        int need_change = 0;
        const char *pf[3] = { "Domain", "Private", "Public" };
        for (int i = 0; i < 3; i++) {
            int en = win_server_fw_profile_enabled(text, pf[i]);
            int v = win_server_fw_default_inbound(text, pf[i]);
            if (!(en == 1 && v == 1) && en >= 0 && v >= 0) need_change = 1;
        }
        if (need_change) {
            char missing[512];
            int nm = win_server_fw_missing_required_ports(missing, sizeof(missing));
            if (nm > 0) {
                char *reason = str_fmt(
                    "firewall enable/Block MANUAL: required inbound allow rules "
                    "missing for %s; add allow rules first or traffic will break",
                    missing);
                ccs_fix_skip_reason_set(reason);
                free(reason);
                free(text);
                return 2;
            }
            if (nm < 0) {
                ccs_fix_skip_reason_set(
                    "firewall enable/Block MANUAL: cannot inventory "
                    "required inbound allow rules (identity/roles/filter "
                    "unknown), refusing to risk breaking services");
                free(text);
                return 2;
            }
        }
    }
    const char *profiles[3] = { "Domain", "Private", "Public" };
    int queued = 0, unknown = 0;
    for (int i = 0; i < 3; i++) {
        int en = win_server_fw_profile_enabled(text, profiles[i]);
        int v = win_server_fw_default_inbound(text, profiles[i]);
        if (en == 1 && v == 1) continue;
        if (en < 0 || v < 0) { unknown = 1; continue; }
        char *script = str_fmt(
            "Set-NetFirewallProfile -Profile %s -Enabled True "
            "-DefaultInboundAction Block -ErrorAction Stop", profiles[i]);
        q_ps_s(t, script, 1);
        free(script);
        queued = 1;
    }
    free(text);
    if (!queued && unknown) {
        ccs_fix_skip_reason_set("firewall profile state unknown (MANUAL)");
        return 2;
    }
    if (unknown)
        ccs_fix_skip_reason_set("partial: some firewall profiles unknown (MANUAL)");
    return 0;
}

static int reg_sz_s(const char *key, const char *name, char *out, size_t sz);

/* ---------- 9. win_server_audit_advanced 高级审计+PS 转录 ---------- */
#define REG_PS_TRANSCRIPTION "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription"

/* deep15 P1-2 auditpol backup hard gate */
static void q_auditpol_backup(struct txn *t)
{
    q_ps_s(t,
        "$ErrorActionPreference='Stop';"
        "$f=Join-Path $env:TEMP ('ccs-auditpol-backup-'+"
        "(Get-Date -Format yyyyMMddHHmmssfff)+'-'+"
        "[guid]::NewGuid().ToString('N')+'.csv');"
        "if(Test-Path -LiteralPath $f){throw 'auditpol backup path exists'};"
        "auditpol.exe /backup /file:$f|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'auditpol backup failed'};"
        "if(-not (Test-Path -LiteralPath $f)){throw 'auditpol backup missing'};"
        "if((Get-Item -LiteralPath $f).Length -le 0){throw 'auditpol backup empty'};"
        "'AUDITPOL_BACKUP='+$f", 1);
}
static char *auditpol_text_s(void)
{
    const char *av[4];
    av[0] = "auditpol.exe"; av[1] = "/get"; av[2] = "/category:*";
    av[3] = NULL;
    EngResult r = run_av(av);
    /* deep16 B-P1-8：截断即不可判定。 */
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return NULL; }
    char *out = r.out;
    r.out = NULL;
    eng_result_free(&r);
    return out;
}

static int scan_win_server_audit_advanced(struct findings *out)
{
    /* deep15 P2-3 去重：高级审计子类别唯一判定面为
     * win_server_cis_audit_full（17.x 全表，Sensitive Privilege
     * Use 成功 only 口径）；本项只管 PS 转录，避免三表重叠与
     * 口径冲突。本地化子类别名无稳定标识，cis_audit_full
     * 未找到时 WARN 不猜。 */
    findings_add(out, F_PASS,
                 "INFO：高级审计子类别见 win_server_cis_audit_full（本项只判 PS 转录）");
    long v;
    if (reg_dword_s(REG_PS_TRANSCRIPTION, "EnableTranscripting", &v) == 0 &&
        v == 1) {
        findings_add(out, F_PASS, "PowerShell 转录日志已启用（EnableTranscripting=1）");
        /* deep19 P2-24：只开转录无输出目录落点不明确 */
        char odir[512] = "";
        if (reg_sz_s(REG_PS_TRANSCRIPTION, "OutputDirectory",
                     odir, sizeof(odir)) == 0 && odir[0])
            findings_add(out, F_PASS, "PS 转录输出目录 OutputDirectory=%s", odir);
        else
            findings_add(out, F_WARN,
                         "PS 转录已开但 OutputDirectory 未设置（落点随用户文档目录，"
                         "收集/保护不明确）；MANUAL：组策略 计算机配置→管理模板→"
                         "Windows 组件→Windows PowerShell→打开 PowerShell 脚本块"
                         "日志记录 同区设置转录输出目录（如 C:\\PSLogs，ACL 仅管理员）");
    } else
        findings_add(out, F_FAIL,
                     "PowerShell 转录日志未启用（%s\\EnableTranscripting 现值未设为 1，"
                     "目标 1 并建议同键 OutputDirectory 指向受保护目录如 C:\\PSLogs；"
                     "脚本块/模块日志见 ps_logging）", REG_PS_TRANSCRIPTION);
    return 0;
}

static int fix_win_server_audit_advanced(struct txn *t)
{
    int queued = 0; /* 子类别 fix 归 win_server_cis_audit_full */
    long v;
    int qrc = reg_dword_s(REG_PS_TRANSCRIPTION, "EnableTranscripting", &v);
    if (qrc == -2) { /* 采集失败不盲写 */
        ccs_fix_skip_reason_set("partial: PS transcription collect failed (MANUAL)");
        return 2;
    }
    if (!(qrc == 0 && v == 1)) {
        static const char *const BK[] = { REG_PS_TRANSCRIPTION, NULL };
        q_reg_backup(t, BK);
        q_reg_dword_s(t, REG_PS_TRANSCRIPTION, "EnableTranscripting", 1);
        q_reg_dword_s(t, REG_PS_TRANSCRIPTION, "EnableInvocationHeader", 1);
        queued = 1;
    }
    (void)queued;
    return 0;
}

/* ---------- 10. win_server_prohibited_apps 禁用软件清单 ---------- */
static int scan_win_server_prohibited_apps(struct findings *out)
{
    /* deep19 P2-13：补 HKCU per-user 安装与版本/路径/卸载串，
     * FAIL 照着能找到卸载入口。 */
    EngResult r = run_ps_static(
        "$paths=@('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*');"
        "Get-ItemProperty $paths -ErrorAction SilentlyContinue|"
        "Where-Object{$_.DisplayName}|ForEach-Object{'APP='+(ccsE $_.DisplayName)"
        "+'|VER='+(ccsE $_.DisplayVersion)+'|LOC='+(ccsE $_.InstallLocation)"
        "+'|UNINSTALL='+(ccsE $_.UninstallString)}");
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举已安装软件（卸载注册表键查询失败），"
                     "请人工核查游戏/P2P/远程控制/hacking 工具");
        eng_result_free(&r);
        return 0;
    }
    char *required = scenario_list_s("required_software");
    char *prohibited = scenario_list_s("prohibited_items");
    int n = 0, bad = 0, total = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "APP=", 4) != 0) continue;
        char *bar = strchr(t, '|');
        char *name = bar ? xstrndup(t + 4, (size_t)(bar - (t + 4)))
                         : xstrdup(t + 4);
        win_pipe_unescape(name);
        char *detail = bar ? xstrdup(bar + 1) : xstrdup("");
        win_pipe_unescape(detail);
        total++;
        int exempt = 0;
        if (required) {
            struct strvec tv = {0};
            csv_tokens(required, &tv);
            for (size_t j = 0; j < tv.n; j++)
                if (tv.v[j][0] && find_ci(name, tv.v[j])) exempt = 1;
            sv_free(&tv);
        }
        char cat[32];
        int hit = win_server_prohibited_app_match(name, cat, sizeof(cat));
        int scen_hit = 0;
        if (prohibited) {
            struct strvec tv = {0};
            csv_tokens(prohibited, &tv);
            for (size_t j = 0; j < tv.n; j++)
                if (tv.v[j][0] && find_ci(name, tv.v[j])) scen_hit = 1;
            sv_free(&tv);
        }
        if ((hit || scen_hit) && exempt)
            findings_add(out, F_PASS,
                         "软件 %s 在 scenario required_software 内，豁免禁用判定",
                         name);
        else if (hit) {
            findings_add(out, F_FAIL,
                         "禁用软件已安装：%s（类别 %s；%s；MANUAL：经设置→应用 "
                         "或其 UninstallString 卸载，工具不自动卸载）",
                         name, cat, detail[0] ? detail : "无版本/路径记录");
            bad++;
        } else if (scen_hit) {
            findings_add(out, F_FAIL,
                         "场景禁止软件已安装：现 %s（%s）；目标 未安装"
                         "（MANUAL：经设置→应用或其 UninstallString 卸载）",
                         name, detail[0] ? detail : "无版本/路径记录");
            bad++;
        }
        free(detail);
        free(name);
    }
    free_lines(lines, n);
    if (bad == 0)
        findings_add(out, F_PASS,
                     "已安装软件共 %d 项，未命中禁用清单（游戏/P2P/远程控制/"
                     "hacking/媒体；默认浏览器口径见 win_browser_policies）",
                     total);
    free(required);
    free(prohibited);
    eng_result_free(&r);
    return 0;
}

static int fix_win_server_prohibited_apps(struct txn *t)
{
    (void)t;
    /* 卸载是破坏性且各软件卸载器行为不一：audit-only，MANUAL */
    return audit_only_fix_rc(scan_win_server_prohibited_apps,
        "prohibited apps audit-only (MANUAL uninstall, see scan paths)");
}

/* ---------- 11. win_server_service_hardening 服务器服务加固 ---------- */
struct svc_row {
    const char *svc;
    const char *exempt_role; /* 已装此角色则豁免（NULL=无） */
    const char *label;
};
static const struct svc_row SVC_ROWS[] = {
    { "Spooler", "Print-Server",
      "Print Spooler（非打印服务器应禁用，PrintNightmare 面）" },
    { "FTPSVC", "Web-Ftp-Server", "FTP 服务（非 FTP 角色应禁用）" },
    { "TlntSvr", NULL, "Telnet 服务器" },
    { "SNMP", "SNMP-Service", "SNMP 服务（非网管场景应禁用）" },
    { "XblGameSave", NULL, "Xbox 游戏存档服务" },
    { "XblAuthManager", NULL, "Xbox 身份验证服务" },
    { "XboxGipSvc", NULL, "Xbox 游戏输入服务" },
    { "XboxNetApiSvc", NULL, "Xbox 网络服务" },
    { "icssvc", NULL, "移动热点服务" },
    { "PhoneSvc", NULL, "电话服务" },
    { "WalletService", NULL, "钱包服务" },
    { "RetailDemo", NULL, "零售演示服务" },
    { "DiagTrack", NULL, "诊断跟踪服务" },
    { "lfsvc", NULL, "地理位置服务" },
    { NULL, NULL, NULL }
};

static int svc_start_type_s(const char *name)
{
    const char *av[4];
    av[0] = "sc.exe"; av[1] = "qc"; av[2] = name; av[3] = NULL;
    EngResult r = run_av(av);
    int st;
    if (r.rc == 0 && r.out && !r.truncated) st = win_sc_start_type(r.out);
    else if ((r.out && win_sc_error_is(r.out, 1060)) ||
             (r.err && win_sc_error_is(r.err, 1060))) st = -2;
    else st = -1;
    eng_result_free(&r);
    return st;
}

static int svc_row_exempt(const struct svc_row *row, const char *roles)
{
    if (win_server_critical_service(row->svc)) return 1;
    if (win_server_service_required(row->svc)) return 1;
    if (row->exempt_role && roles &&
        win_server_role_installed(roles, row->exempt_role))
        return 1;
    if (strcmp(row->svc, "Spooler") == 0 && roles &&
        win_server_role_installed(roles, "Print-Services"))
        return 1;
    return 0;
}

static char *snmp_community_text(void)
{
    /* deep19 P2-24：社区串带权限值（4=只读 8=读写）+ 允许管理器 */
    EngResult r = run_ps_static(
        "$k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities';"
        "if(Test-Path $k){$p=Get-ItemProperty $k;(Get-Item $k).Property|"
        "ForEach-Object{'COMMUNITY='+$_+'|RIGHTS='+$p.$_}}"
        "else{'COMMUNITY_NONE=1'};"
        "$m='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\PermittedManagers';"
        "if(Test-Path $m){$mp=Get-ItemProperty $m;(Get-Item $m).Property|"
        "ForEach-Object{'MANAGER='+$mp.$_}}else{'MANAGER_NONE=1'}");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return NULL; }
    char *out = r.out;
    r.out = NULL;
    eng_result_free(&r);
    return out;
}

static int scan_win_server_service_hardening(struct findings *out)
{
    char *roles = installed_roles_csv();
    /* deep19 P2-24：不存在服务合并一行汇总，不逐项 PASS 刷屏 */
    struct sbuf absent; sb_init(&absent);
    int n_absent = 0;
    for (int i = 0; SVC_ROWS[i].svc; i++) {
        const struct svc_row *row = &SVC_ROWS[i];
        if (svc_row_exempt(row, roles)) {
            findings_add(out, F_PASS,
                         "服务 %s 因角色/场景必需豁免禁用判定（%s）",
                         row->svc, row->label);
            continue;
        }
        int st = svc_start_type_s(row->svc);
        int ac = eng_service(ENGSVC_IS_ACTIVE, row->svc, NULL);
        if (st == -2) {
            if (absent.len) sb_add(&absent, ", ");
            sb_add(&absent, row->svc);
            n_absent++;
        }
        else if (st == 4 && ac != 0)
            findings_add(out, F_PASS, "%s：服务 %s 已禁用且未运行",
                         row->label, row->svc);
        else if (st >= 0 && st <= 3)
            findings_add(out, F_FAIL,
                         "%s：服务 %s 未禁用（START_TYPE=%d，要求 Disabled）",
                         row->label, row->svc, st);
        else if (ac == 0)
            findings_add(out, F_FAIL, "%s：服务 %s 正在运行", row->label,
                         row->svc);
        else
            findings_add(out, F_WARN, "服务 %s 状态无法判定", row->svc);
    }
    if (n_absent)
        findings_add(out, F_PASS, "以下 %d 个禁用面服务未安装（汇总）：%s",
                     n_absent, absent.buf ? absent.buf : "");
    sb_free(&absent);
    free(roles);
    char *comm = snmp_community_text();
    if (!comm)
        findings_add(out, F_WARN, "无法读取 SNMP 社区串配置，需人工核查");
    else if (win_server_snmp_community_bad(comm))
        findings_add(out, F_FAIL,
                     "SNMP 现含默认社区串 public/private；目标 无默认串"
                     "（明文社区串等同口令，fix 先备份注册表再移除默认串）");
    else
        findings_add(out, F_PASS, "SNMP 无 public/private 默认社区串");
    if (comm) {
        if (find_ci(comm, "|RIGHTS=8") || find_ci(comm, "|RIGHTS=16"))
            findings_add(out, F_FAIL,
                         "SNMP 社区串含读写权限（RIGHTS=8/16；MANUAL：SNMP 服务属性→"
                         "安全→社区权限改只读或禁用 SNMP，工具不自动改社区权限）");
        if (find_ci(comm, "MANAGER_NONE=1") && !find_ci(comm, "COMMUNITY_NONE=1"))
            findings_add(out, F_WARN,
                         "SNMP 未限制允许管理器（PermittedManagers 空，任意主机可查询；"
                         "MANUAL：SNMP 安全页勾选仅接受指定主机）");
        else if (find_ci(comm, "MANAGER="))
            findings_add(out, F_PASS, "SNMP 已限制允许管理器（PermittedManagers 非空）");
    }
    free(comm);
    return 0;
}

static int fix_win_server_service_hardening(struct txn *t)
{
    char *roles = installed_roles_csv();
    int queued = 0;
    for (int i = 0; SVC_ROWS[i].svc; i++) {
        const struct svc_row *row = &SVC_ROWS[i];
        if (svc_row_exempt(row, roles)) continue;
        int st = svc_start_type_s(row->svc);
        int ac = eng_service(ENGSVC_IS_ACTIVE, row->svc, NULL);
        if (st == -2) continue;
        if (st == 4 && ac != 0) continue;
        if (st < 0 && ac != 0) continue;
        if (txn_queue_svc_independent(t, ENGSVC_STOP, row->svc) == 0)
            queued = 1;
        if (txn_queue_svc_independent(t, ENGSVC_DISABLE, row->svc) == 0)
            queued = 1;
    }
    free(roles);
    char *comm = snmp_community_text();
    if (comm && win_server_snmp_community_bad(comm)) {
        static const char *const BK[] = {
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters",
            NULL
        };
        q_reg_backup(t, BK);
        q_ps_s(t,
               "$k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities';"
               "foreach($c in @('public','private')){"
               "Remove-ItemProperty -Path $k -Name $c -ErrorAction SilentlyContinue}",
               1);
        queued = 1;
    }
    free(comm);
    (void)queued;
    return 0;
}


/* ---------- 12. win_server_domain_users 域用户基线 ----------
 * deep14 P0-3：DC 上 Get-LocalUser 不存在，域用户面此前整类
 * 缺失。本项以 Get-ADUser 枚举域用户，scenario authorized_users
 * ∪ admins 为授权集；fix 只禁用（Disable-ADAccount，可逆）
 * 未授权启用账户，绝不删除、绝不动 RID 500/501/当前用户，
 * 声明授权人无一存在时整批拒绝（防锁死）。 */
static const char *DOMAIN_USERS_PS =
    "$cs=Get-CimInstance Win32_ComputerSystem;"
    "'DOMAINROLE='+$cs.DomainRole;"
    "'CURRENT='+$env:USERNAME;"
    "if(Get-Command Get-ADUser -ErrorAction SilentlyContinue){"
    "'AD_MODULE=1';"
    /* deep19 P2-11：补采永不过期/AdminCount/最后登录/SPN */
    "try{Get-ADUser -Filter * -Properties Enabled,LockedOut,PasswordExpired,"
    "PasswordNeverExpires,AdminCount,LastLogonDate,ServicePrincipalNames -ErrorAction Stop|"
    "ForEach-Object{'USER='+(ccsE $_.SamAccountName)+'|SID='+$_.SID.Value"
    "+'|ENABLED='+$(if($_.Enabled){1}else{0})"
    "+'|LOCKED='+$(if($_.LockedOut){1}else{0})"
    "+'|PWEXPIRED='+$(if($_.PasswordExpired){1}else{0})"
    "+'|NEVEREXP='+$(if($_.PasswordNeverExpires){1}else{0})"
    "+'|ADMINCOUNT='+$(if($_.AdminCount){1}else{0})"
    "+'|LASTLOGON='+(ccsE $_.LastLogonDate)"
    "+'|SPN='+$(if($_.ServicePrincipalNames){1}else{0})}}"
    "catch{'USERS_ERR=1'}"
    "}else{'AD_MODULE=0'}";

struct dom_user { char *name; char *sid; int enabled;
                  int locked, pwexpired, neverexp, admincount, spn; };

static int collect_domain_users(struct dom_user **out, int *n_out,
                                char **current_out)
{
    *out = NULL; *n_out = 0; *current_out = NULL;
    EngResult r = run_ps_static(DOMAIN_USERS_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    long role = -1, admod = -1;
    win_server_kv_long(r.out, "DOMAINROLE", &role);
    win_server_kv_long(r.out, "AD_MODULE", &admod);
    if (role >= 0 && role != 4 && role != 5) {
        eng_result_free(&r);
        return 1;
    }
    if (admod != 1) { eng_result_free(&r); return 2; }
    if (find_ci(r.out, "USERS_ERR=1")) { eng_result_free(&r); return 3; }
    struct dom_user *v = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(r.out, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "CURRENT=", 8) == 0) {
            free(*current_out);
            *current_out = xstrdup(t + 8);
            continue;
        }
        if (strncasecmp(t, "USER=", 5) != 0) continue;
        char *bar1 = strchr(t, '|');
        if (!bar1) continue;
        *bar1 = '\0';
        char *sidp = bar1 + 1;
        char *bar2 = strchr(sidp, '|');
        if (!bar2) continue;
        *bar2 = '\0';
        if (strncasecmp(sidp, "SID=", 4) != 0) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            v = xrealloc(v, (size_t)cap * sizeof(*v));
        }
        v[n].name = xstrdup(t + 5);
        win_pipe_unescape(v[n].name);
        v[n].sid = xstrdup(sidp + 4);
        v[n].enabled = strstr(bar2 + 1, "ENABLED=1") != NULL;
        v[n].locked = strstr(bar2 + 1, "LOCKED=1") != NULL;
        v[n].pwexpired = strstr(bar2 + 1, "PWEXPIRED=1") != NULL;
        v[n].neverexp = strstr(bar2 + 1, "NEVEREXP=1") != NULL;
        v[n].admincount = strstr(bar2 + 1, "ADMINCOUNT=1") != NULL;
        v[n].spn = strstr(bar2 + 1, "SPN=1") != NULL;
        n++;
    }
    free_lines(lines, nl);
    eng_result_free(&r);
    *out = v;
    *n_out = n;
    return 0;
}

static void free_domain_users(struct dom_user *v, int n)
{
    for (int i = 0; i < n; i++) { free(v[i].name); free(v[i].sid); }
    free(v);
}

static int sid_rid_is(const char *sid, const char *rid)
{
    const char *dash = sid ? strrchr(sid, '-') : NULL;
    return dash && strcmp(dash + 1, rid) == 0;
}

static char *authorized_domain_csv(void)
{
    char *a = scenario_list_s("authorized_users");
    char *b = scenario_list_s("admins");
    if (!a) return b;
    if (!b) return a;
    char *both = str_fmt("%s,%s", a, b);
    free(a); free(b);
    return both;
}

static int scan_win_server_domain_users(struct findings *out)
{
    struct dom_user *users = NULL;
    int n = 0;
    char *current = NULL;
    int rc = collect_domain_users(&users, &n, &current);
    if (rc == 1) {
        findings_add(out, F_PASS,
                     "INFO：本机非 DC，域用户面不适用（本地账户见 "
                     "win_account_baseline）");
        return 0;
    }
    if (rc == 2) {
        findings_add(out, F_WARN,
                     "MANUAL：DC 上 ActiveDirectory 模块不可用，无法枚举域"
                     "用户（不假 PASS），请装 RSAT-AD-PowerShell 后复扫");
        return 0;
    }
    if (rc != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举域用户（PowerShell 查询失败），请人工以 "
                     "Get-ADUser 核查未授权域账户");
        return 0;
    }
    char *declared = authorized_domain_csv();
    if (!declared) {
        int enabled = 0;
        for (int i = 0; i < n; i++) if (users[i].enabled) enabled++;
        findings_add(out, F_WARN,
                     "域用户共 %d 个（启用 %d 个），未声明 scenario "
                     "authorized_users/admins 无法判定未授权账户——请对照 "
                     "README 填写后复扫（未声明不误判 FAIL）", n, enabled);
    } else {
        int bad = 0;
        for (int i = 0; i < n; i++) {
            if (sid_rid_is(users[i].sid, "500") ||
                sid_rid_is(users[i].sid, "501") ||
                sid_rid_is(users[i].sid, "502")) /* krbtgt */
                continue;
            if (csv_has_bare(declared, users[i].name)) continue;
            if (users[i].enabled) {
                findings_add(out, F_FAIL,
                             "未授权域用户（启用）：%s（scenario 未声明）；"
                             "MANUAL：先确认非服务账户（SPN=%s），再 "
                             "Disable-ADAccount -Identity '%s'（只禁用不删除，"
                             "工具 audit-only 不自动禁用）",
                             users[i].name, users[i].spn ? "有" : "无",
                             users[i].name);
                bad++;
            } else {
                findings_add(out, F_PASS,
                             "未授权域用户 %s 已禁用", users[i].name);
            }
        }
        struct strvec tv = {0};
        csv_tokens(declared, &tv);
        for (size_t i = 0; i < tv.n; i++) {
            int found = 0;
            for (int j = 0; j < n; j++)
                if (strcasecmp(users[j].name, tv.v[i]) == 0) found = 1;
            if (!found)
                findings_add(out, F_WARN,
                             "声明授权用户在域中不存在：%s（核对拼写，"
                             "工具不自动创建域账户）", tv.v[i]);
        }
        sv_free(&tv);
        if (bad == 0)
            findings_add(out, F_PASS,
                         "域用户共 %d 个，无未授权启用账户", n);
    }
    /* deep19 P2-11：永不过期/AdminCount/锁定/过期单独提示 */
    for (int i = 0; i < n; i++) {
        if (sid_rid_is(users[i].sid, "500") ||
            sid_rid_is(users[i].sid, "501") ||
            sid_rid_is(users[i].sid, "502"))
            continue;
        if (users[i].enabled && users[i].neverexp)
            findings_add(out, F_WARN,
                         "域用户 %s 密码永不过期（MANUAL：确认非服务账户后 "
                         "Set-ADUser -Identity '%s' -PasswordNeverExpires $false）",
                         users[i].name, users[i].name);
        if (users[i].admincount)
            findings_add(out, F_WARN,
                         "域用户 %s AdminCount=1（曾/现为特权组成员，ACL 受 "
                         "AdminSDHolder 保护；核对现特权组归属，移出后人工清 AdminCount）",
                         users[i].name);
        if (users[i].locked)
            findings_add(out, F_WARN, "域用户 %s 当前被锁定（LockedOut）",
                         users[i].name);
        if (users[i].enabled && users[i].pwexpired)
            findings_add(out, F_WARN, "域用户 %s 密码已过期但账户仍启用",
                         users[i].name);
    }
    free(declared);
    free(current);
    free_domain_users(users, n);
    return 0;
}

static int fix_win_server_domain_users(struct txn *t)
{
    /* deep15 P0-1 audit-only until real Server validation */
    (void)t;
    ccs_fix_skip_reason_set("domain users audit-only (MANUAL)");
    return 2;
#if 0
    struct dom_user *users = NULL;
    int n = 0;
    char *current = NULL;
    if (collect_domain_users(&users, &n, &current) != 0) {
        free(current);
        return 2;
    }
    char *declared = authorized_domain_csv();
    if (!declared) {
        free(current);
        free_domain_users(users, n);
        return 2;
    }
    /* 防锁死：声明授权人至少一人存在且启用 */
    int declared_present = 0;
    for (int i = 0; i < n; i++)
        if (users[i].enabled && csv_has_bare(declared, users[i].name))
            declared_present = 1;
    struct strvec todo = {0};
    for (int i = 0; i < n; i++) {
        if (!users[i].enabled) continue;
        if (sid_rid_is(users[i].sid, "500") ||
            sid_rid_is(users[i].sid, "501") ||
            sid_rid_is(users[i].sid, "502"))
            continue;
        if (csv_has_bare(declared, users[i].name)) continue;
        if (current && strcasecmp(users[i].name, current) == 0) continue;
        sv_push_dup(&todo, users[i].name);
    }
    if (todo.n == 0) {
        sv_free(&todo);
        free(declared);
        free(current);
        free_domain_users(users, n);
        return 0;
    }
    if (!declared_present ||
        (!cfg_get_bool("core", "destructive", 0) &&
         !ev_bool_s("win_scenario_baseline", "cp_destructive")) ||
        !ev_bool_s("win_server_domain_users", "confirm_domain_user_fix")) {
        sv_free(&todo);
        free(declared);
        free(current);
        free_domain_users(users, n);
        return 2;
    }
    for (size_t i = 0; i < todo.n; i++) {
        char *esc = ps_sq_escape_s(todo.v[i]);
        char *script = str_fmt(
            "Disable-ADAccount -Identity '%s' -ErrorAction Stop", esc);
        q_ps_s(t, script, 1);
        free(script);
        free(esc);
    }
    sv_free(&todo);
    free(declared);
    free(current);
    free_domain_users(users, n);
    return 0;
#endif
}

/* ---------- 13. win_server_dns_dhcp DNS/DHCP 角色加固 ----------
 * deep14 P2-8：DNS scavenging/安全动态更新、DHCP AD 授权与
 * 审计日志此前无检查。scan 只读；audit-only fix（scavenging 误删
 * 记录、DHCP 授权变更均须人工研判，MANUAL 路径写明）。 */
static int scan_win_server_dns_dhcp(struct findings *out)
{
    char *roles = installed_roles_csv();
    int has_dns = roles && win_server_role_installed(roles, "DNS");
    int has_dhcp = roles && win_server_role_installed(roles, "DHCP");
    if (!has_dns && !has_dhcp) {
        findings_add(out, F_PASS,
                     "INFO：未安装 DNS/DHCP 角色，本项不适用");
        free(roles);
        return 0;
    }
    EngResult r = run_ps_static(
        "if(Get-Command Get-DnsServerScavenging -ErrorAction SilentlyContinue){"
        "try{$s=Get-DnsServerScavenging -ErrorAction Stop;"
        "'DNS_SCAVENGING='+$(if($s.ScavengingState){1}else{0})}catch{'DNS_ERR=1'}}"
        "else{'DNS_CMD=0'};"
        "if(Get-Command Get-DhcpServerInDC -ErrorAction SilentlyContinue){"
        "try{$auth=@(Get-DhcpServerInDC -ErrorAction Stop);"
        "'DHCP_AUTHORIZED_COUNT='+$auth.Count;"
        "$auth|ForEach-Object{'DHCP_AUTH_DNS='+$_.DnsName}"
        "}catch{'DHCP_ERR=1'}}else{'DHCP_CMD=0'};"
        /* deep19 P2-12：逐区域动态更新实际值 */
        "if(Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue){"
        "try{Get-DnsServerZone -ErrorAction Stop|Where-Object{-not $_.IsReverseLookupZone}|"
        "ForEach-Object{'DNS_ZONE='+(ccsE $_.ZoneName)+'|DYN='+$_.DynamicUpdate}}"
        "catch{'DNS_ZONE_ERR=1'}};"
        "if(Get-Command Get-DhcpServerAuditLog -ErrorAction SilentlyContinue){"
        "try{$a=Get-DhcpServerAuditLog -ErrorAction Stop;"
        "'DHCP_AUDIT='+$(if($a.Enable){1}else{0})}catch{}}");
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_WARN,
                     "无法查询 DNS/DHCP 角色加固状态（PowerShell 失败），"
                     "需人工核查 scavenging/DHCP 授权");
        eng_result_free(&r);
        free(roles);
        return 0;
    }
    long v;
    if (has_dns) {
        if (win_server_kv_long(r.out, "DNS_SCAVENGING", &v) == 0) {
            if (v == 1)
                findings_add(out, F_PASS, "DNS 老化/清理（scavenging）已启用");
            else
                findings_add(out, F_WARN,
                             "MANUAL：DNS scavenging 未启用（陈旧记录堆积；"
                             "启用前先确认静态记录时间戳，工具不自动开）");
        } else
            findings_add(out, F_WARN,
                         "无法判定 DNS scavenging 状态（DnsServer 模块"
                         "不可用？），需人工核查");
        /* deep19 P2-12：逐区域判 DynamicUpdate，不再恒 INFO PASS */
        {
            int zones = 0, nl = 0;
            char **lines = split_lines(r.out, &nl);
            for (int i = 0; i < nl; i++) {
                char *t = trim(lines[i]);
                if (strncasecmp(t, "DNS_ZONE=", 9) != 0) continue;
                char *bar = strchr(t, '|');
                if (!bar) continue;
                *bar = '\0';
                const char *dyn = bar + 1;
                if (strncasecmp(dyn, "DYN=", 4) == 0) dyn += 4;
                zones++;
                int verdict = win_server_dns_dynamic_update_verdict(dyn);
                if (verdict == 0)
                    findings_add(out, F_PASS,
                                 "DNS 区域 %s 动态更新=Secure（仅安全更新）", t + 9);
                else if (verdict == 1)
                    findings_add(out, F_FAIL,
                                 "DNS 区域 %s 动态更新=%s（非安全更新可被任意主机"
                                 "劫持记录；MANUAL：DNS 管理器→区域属性→常规→"
                                 "动态更新 改为仅安全，或 Set-DnsServerPrimaryZone "
                                 "-Name '%s' -DynamicUpdate Secure）",
                                 t + 9, dyn, t + 9);
                else if (verdict == 2)
                    findings_add(out, F_WARN,
                                 "DNS 区域 %s 动态更新=None（静态区域；确认非 AD "
                                 "集成动态注册面，域成员注册将失败）", t + 9);
                else
                    findings_add(out, F_WARN,
                                 "DNS 区域 %s 动态更新值无法判定：%s", t + 9, dyn);
            }
            free_lines(lines, nl);
            if (zones == 0)
                findings_add(out, F_WARN,
                             "未读到 DNS 区域动态更新设置（Get-DnsServerZone "
                             "失败/无区域），需人工在 DNS 管理器逐区域核查");
        }
    }
    if (has_dhcp) {
        /* deep19 P2-12：授权匹配 FQDN/主机名段精确（纯函数），
         * 不再 -like 前缀误认 SRV10。 */
        {
            struct sbuf names; sb_init(&names);
            int nl = 0;
            char **lines = split_lines(r.out, &nl);
            for (int i = 0; i < nl; i++) {
                char *t = trim(lines[i]);
                if (strncasecmp(t, "DHCP_AUTH_DNS=", 14) == 0) {
                    sb_add(&names, t + 14); sb_add(&names, "\n");
                }
            }
            free_lines(lines, nl);
            const char *me = getenv("COMPUTERNAME");
            long cnt = -1;
            int have = win_server_kv_long(r.out, "DHCP_AUTHORIZED_COUNT", &cnt) == 0;
            v = (have && me &&
                 win_server_dhcp_self_authorized(names.buf ? names.buf : "", me))
                    ? 1 : 0;
            sb_free(&names);
            if (!have) v = -1;
        }
        if (v >= 0) {
            if (v == 1)
                findings_add(out, F_PASS, "本机 DHCP 服务器已在 AD 中授权");
            else
                findings_add(out, F_FAIL,
                             "本机 DHCP 服务器未在 AD 中授权（未授权 DHCP "
                             "不应发租约；MANUAL：Add-DhcpServerInDC 或"
                             "停用 DHCP 角色，二选一人工裁决）");
        } else
            findings_add(out, F_WARN,
                         "无法判定 DHCP AD 授权状态，需人工 "
                         "Get-DhcpServerInDC 核查");
        if (win_server_kv_long(r.out, "DHCP_AUDIT", &v) == 0) {
            if (v == 1)
                findings_add(out, F_PASS, "DHCP 审计日志已启用");
            else
                findings_add(out, F_WARN, "DHCP 审计日志未启用");
        }
    }
    eng_result_free(&r);
    free(roles);
    return 0;
}

static int fix_win_server_dns_dhcp(struct txn *t)
{
    (void)t;
    /* audit-only：见 scan MANUAL 路径 */
    return audit_only_fix_rc(scan_win_server_dns_dhcp,
        "DNS/DHCP audit-only (MANUAL zone/scavenging/authorization, see scan)");
}


/* ---------- deep14 E：CIS Server 2022 v5.1.0 覆盖补齐（6 项） ----------
 * win_server_cis_security_options  2.3 安全选项 + 1.1.3/1.1.6/1.1.7/
 *                                  1.2.3/2.3.1.3/2.3.1.4 特殊面
 * win_server_cis_network_policy    9.x 防火墙通知/日志策略键 +
 *                                  18.4/18.5/18.6/18.11 网络策略
 * win_server_cis_system_policy     18.1/18.3/18.7/18.8/18.9 系统策略
 * win_server_cis_components_policy 18.10 组件 + 19.x 用户策略(HKCU)
 * win_server_cis_audit_full        17.x 高级审计全表（成功/失败分判）
 * win_server_cis_user_rights       2.2 用户权限分配全表（audit-only）
 * 对照表 docs/cis-coverage-server2022.md（405 条逐条标注）。
 * 通则：注册表行表驱动；scan 逐行 reg query（缺失=未显式配置判
 * FAIL，要求显式值）；fix 先 q_reg_backup 备份全部涉及键、只写
 * 不达标行（幂等）、audit_only 行（MANUAL：可能断旧客户端/域
 * 信任/固件依赖/场景远管，或多字符串/SDDL 语义）绝不自动写，
 * scan 明示 MANUAL。DC/MS scope 行按 win_server_host_is_dc
 * 守卫：不适用 PASS-INFO，无法判定 WARN 不猜。绝不触碰关键
 * 服务（NTDS/KDC/Netlogon/DFSR/DNS/DHCP）与 SYSVOL/NETLOGON：
 * 本批只写策略注册表/auditpol/net accounts minpwage。域 GPO
 * 下发的值本地写入会被 GPO 覆盖，scan 文案不假装域级生效；
 * DC 上 1.x/2.3 域面以 Default Domain Policy 为准（见
 * win_server_dc_policy）。真机未验证（无 Windows/MinGW）。 */
/* deep17 P0-2: CIS_MULTI = REG_MULTI_SZ content set compare.
 * CIS_ABSENT is ONLY for values CIS says must not exist
 * (VulnerableChannelAllowList / DisableBkGndGroupPolicy);
 * multi-string rows must never use CIS_ABSENT (present!=bad)
 * and must never be auto-written/deleted (fix stays MANUAL,
 * enforced in cis_fix_rows regardless of audit_only). */
enum cis_mode { CIS_EQ, CIS_GE, CIS_LE_POS, CIS_RANGE, CIS_SET2,
                CIS_SET3, CIS_SZ, CIS_ABSENT, CIS_MULTI };
enum cis_scope { CIS_ANY, CIS_DC, CIS_MS };
struct cis_row {
    const char *cis, *key, *name, *label;
    long target, target2, target3;
    int mode, scope, audit_only;
    const char *sz; /* SZ target, or MULTI expected set ('|'-joined) */
    /* deep17: scenario dependency tag (winrm/rpc/smb/firewall/
     * ntp/laps); declared in scenario -> MANUAL, else auto-fix.
     * multi_kind: 0 exact set, 1 empty-or-single(sz), 2 empty. */
    const char *scenario_tag;
    int multi_kind;
};
struct cis_audit_row {
    const char *cis, *subcat;
    int need_success, need_failure, dc_only;
};
struct cis_right_row {
    const char *cis, *privilege;
    int scope, mode; /* mode 0=持有者须为 allowed 子集，1=须包含 allowed */
    const char *allowed; /* SID/名逗号串，空=No One */
};

/* 纯判定：present=0 且 mode!=CIS_ABSENT 一律不达标（要求显式值）。
 * 返回 0=达标，1=不达标。SZ 行不走本函数（见 cis_sz_ok）。 */
int win_server_cis_row_verdict(int mode, long target, long target2,
                               long target3, int present, long value)
{
    if (mode == CIS_ABSENT) return present ? 1 : 0;
    if (!present) return 1;
    /* LLP64：DWORD 高位值经 (long) 变负，真实值 >LONG_MAX */
    if (value < 0) return mode == CIS_GE ? 0 : 1;
    switch (mode) {
    case CIS_EQ: return value == target ? 0 : 1;
    case CIS_GE: return value >= target ? 0 : 1;
    case CIS_LE_POS: return (value > 0 && value <= target) ? 0 : 1;
    case CIS_RANGE:
        return (value >= target && value <= target2) ? 0 : 1;
    case CIS_SET2:
        return (value == target || value == target2) ? 0 : 1;
    case CIS_SET3:
        return (value == target || value == target2 ||
                value == target3) ? 0 : 1;
    default: return 1;
    }
}

/* deep17 P0-2 pure REG_MULTI_SZ verdict: 0=达标 1=不达标.
 * expected_pipe: '|'-joined expected entries (kind 0 exact set;
 * kind 1: empty or exactly the single entry; kind 2: empty).
 * actual: reg.exe REG_MULTI_SZ data text; entries separated by
 * literal "\0", comma, semicolon, pipe or newline. Compare is
 * case-insensitive set equality (order/duplicates ignored,
 * trailing backslash ignored). Absent value counts as empty
 * for kinds 1/2 (blank) and fails kind 0 (explicit list). */
static void multi_tokens(const char *text, struct strvec *out)
{
    if (!text) return;
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' ||
               *p == ',' || *p == ';' || *p == '|')
            p++;
        if (p[0] == '\\' && p[1] == '0') { p += 2; continue; }
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '\r' && *e != '\n' && *e != ',' &&
               *e != ';' && *e != '|' &&
               !(e[0] == '\\' && e[1] == '0'))
            e++;
        const char *t = e;
        while (t > p && (t[-1] == ' ' || t[-1] == '\t' ||
                         t[-1] == '\\'))
            t--;
        if (t > p) {
            char *tok = xstrndup(p, (size_t)(t - p));
            int dup = 0;
            for (size_t i = 0; i < out->n; i++)
                if (strcasecmp(out->v[i], tok) == 0) dup = 1;
            if (dup) free(tok); else sv_push(out, tok);
        }
        p = e;
    }
}
int win_server_cis_multi_verdict(const char *expected_pipe, int kind,
                                 int present, const char *actual)
{
    struct strvec exp = {0}, act = {0};
    if (kind != 2) multi_tokens(expected_pipe, &exp);
    if (present) multi_tokens(actual, &act);
    int ok;
    if (kind == 2) {
        ok = act.n == 0;
    } else if (kind == 1) {
        ok = act.n == 0 ||
             (act.n == 1 && exp.n == 1 &&
              strcasecmp(act.v[0], exp.v[0]) == 0);
    } else {
        ok = present && act.n == exp.n;
        for (size_t i = 0; ok && i < exp.n; i++) {
            int found = 0;
            for (size_t j = 0; j < act.n; j++)
                if (strcasecmp(exp.v[i], act.v[j]) == 0) found = 1;
            if (!found) ok = 0;
        }
    }
    sv_free(&exp);
    sv_free(&act);
    return ok ? 0 : 1;
}

/* deep17 scenario gate (mirrors win_d win_cis_scenario_gated):
 * scenario required_services/required_software/required_roles
 * (EV win_scenario_baseline.* first via scenario_list_s) naming
 * the tagged surface -> row is MANUAL, never auto-written. */
static int cis_scenario_gated(const struct cis_row *row)
{
    if (!row->scenario_tag) return 0;
    static const char *const W_WINRM[] = {"winrm", "winrs",
        "remoteshell", "remote shell", NULL};
    static const char *const W_RPC[] = {"rpc", "rpcss",
        "remote procedure", NULL};
    static const char *const W_SMB[] = {"smb", "lanmanserver",
        "lanmanworkstation", "file server", "fileserver",
        "samba", NULL};
    static const char *const W_FW[] = {"firewall", "mpssvc",
        "ipsec", NULL};
    static const char *const W_NTP[] = {"ntp", "w32time",
        "time server", "timeserver", NULL};
    static const char *const W_LAPS[] = {"laps", NULL};
    static const struct { const char *tag;
                          const char *const *words; } ALIAS[] = {
        { "winrm", W_WINRM }, { "rpc", W_RPC }, { "smb", W_SMB },
        { "firewall", W_FW }, { "ntp", W_NTP }, { "laps", W_LAPS },
        { NULL, NULL }
    };
    const char *const *words = NULL;
    for (int i = 0; ALIAS[i].tag; i++)
        if (strcmp(ALIAS[i].tag, row->scenario_tag) == 0)
            words = ALIAS[i].words;
    if (!words) return 0;
    const char *keys[] = {"required_services", "required_software",
                          "required_roles", NULL};
    for (int k = 0; keys[k]; k++) {
        /* deep27 B-P2-3：整词匹配（子串误门控同 win_d） */
        char *list = scenario_list_s(keys[k]);
        if (!list) continue;
        struct strvec tv = {0};
        csv_tokens(list, &tv);
        int hit = 0;
        for (size_t i = 0; i < tv.n && !hit; i++)
            if (win_cis_alias_match(tv.v[i], words)) hit = 1;
        sv_free(&tv);
        free(list);
        if (hit) return 1;
    }
    return 0;
}

/* auditpol /get 全文逐行找子类别（行首 trim 后以子类别名开头，
 * 其后含 Success/Failure/No Auditing）：返回 0=满足 need，
 * 1=不满足，-1=未找到（本地化输出等）。纯函数供自检。 */
int win_server_cis_audit_verdict(const char *text, const char *subcat,
                                 int need_success, int need_failure)
{
    if (!text || !subcat) return -1;
    size_t sl = strlen(subcat);
    int n = 0, rc = -1;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n && rc < 0; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, subcat, sl) != 0) continue;
        const char *rest = t + sl;
        if (*rest && *rest != ' ' && *rest != '\t') continue;
        int has_s = find_ci(rest, "Success") != NULL;
        int has_f = find_ci(rest, "Failure") != NULL;
        if (!has_s && !has_f && !find_ci(rest, "No Auditing"))
            continue;
        rc = (!need_success || has_s) && (!need_failure || has_f)
                 ? 0 : 1;
    }
    free_lines(lines, n);
    return rc;
}

static void cis_csv_tokens(const char *csv, struct strvec *out);
/* 用户权限持有者判定：holders_csv 为 secedit 导出持有者逗号串
 * （可带 *SID 前缀/域名前缀），allowed_csv 为 CIS 允许集。
 * mode 0：每个持有者都须在 allowed 内（allowed 空=须无人持有）；
 * mode 1：allowed 每项都须出现在持有者中（Deny 类 include 语义）。
 * 返回 0=达标，1=不达标。纯函数供自检。 */
static const char *rights_normalize(const char *h)
{
    /* deep15 P1-3 stable identity: map well-known names (any
     * domain prefix, localized builtin names not guessed) to SID */
    if (!h) return "";
    if (*h == '*') h++;
    const char *bare = strrchr(h, '\\');
    bare = bare ? bare + 1 : h;
    static const struct { const char *name, *sid; } MAP[] = {
        { "Administrators", "S-1-5-32-544" },
        { "Guests", "S-1-5-32-546" },
        { "Users", "S-1-5-32-545" },
        { "Authenticated Users", "S-1-5-11" },
        { "Enterprise Domain Controllers", "S-1-5-9" },
        { "Local account", "S-1-5-113" },
        { "Local account and member of Administrators group", "S-1-5-114" },
        { "LOCAL SERVICE", "S-1-5-19" },
        { "NETWORK SERVICE", "S-1-5-20" },
        { "SYSTEM", "S-1-5-18" },
        { NULL, NULL }
    };
    /* ds: only bare / BUILTIN / NT AUTHORITY names map to
     * builtin SIDs; OTHER\\Administrators must not */
    int prefix_ok = bare == h ||
                    strncasecmp(h, "BUILTIN\\", 8) == 0 ||
                    strncasecmp(h, "NT AUTHORITY\\", 13) == 0;
    if (prefix_ok)
        for (int i = 0; MAP[i].name; i++)
            if (strcasecmp(bare, MAP[i].name) == 0)
                return MAP[i].sid;
    return h;
}
int win_server_cis_rights_verdict(const char *holders_csv,
                                  const char *allowed_csv, int mode)
{
    struct strvec holders = {0}, allowed = {0};
    cis_csv_tokens(holders_csv, &holders);
    cis_csv_tokens(allowed_csv, &allowed);
    int bad = 0;
    if (mode == 1) {
        for (size_t i = 0; i < allowed.n && !bad; i++) {
            int found = 0;
            for (size_t j = 0; j < holders.n; j++)
                if (strcasecmp(rights_normalize(holders.v[j]),
                               rights_normalize(allowed.v[i])) == 0)
                    found = 1;
            if (!found) bad = 1;
        }
    } else {
        for (size_t j = 0; j < holders.n && !bad; j++) {
            int found = 0;
            for (size_t i = 0; i < allowed.n; i++)
                if (strcasecmp(rights_normalize(holders.v[j]),
                               rights_normalize(allowed.v[i])) == 0)
                    found = 1;
            if (!found) bad = 1;
        }
    }
    sv_free(&holders);
    sv_free(&allowed);
    return bad ? 1 : 0;
}

/* 仅逗号切分（持有者名可含空格，如 NT SERVICE\WdiServiceHost） */
static void cis_csv_tokens(const char *csv, struct strvec *out)
{
    if (!csv) return;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t'))
            len--;
        if (len > 0) sv_push(out, xstrndup(p, len));
        p = e ? e + 1 : p + len;
    }
}

static const struct cis_row CIS_SECURITY_ROWS[] = {
    { "1.1.6", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SAM", "RelaxMinimumPasswordLengthLimits", "放宽最小密码长度限制（允许>14）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.2.1", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "SCENoApplyLegacyAuditPolicy", "高级审计子类别覆盖类别策略", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.2.2", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "CrashOnAuditFail", "无法记录安全审计时不立即关机", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.4.1", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Providers\\LanMan Print Services\\Servers", "AddPrinterDrivers", "阻止用户安装打印机驱动", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.5.1", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "SubmitControl", "DC 不允许服务器操作员计划任务", 0, 0, 0, CIS_EQ, CIS_DC, 0, NULL, NULL, 0 },
    { "2.3.5.2", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "VulnerableChannelAllowList", "DC 无脆弱 Netlogon 通道允许清单（MANUAL：删除可能断旧设备）", 0, 0, 0, CIS_ABSENT, CIS_DC, 1, NULL, NULL, 0 },
    { "2.3.5.5", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "RefusePasswordChange", "DC 不拒绝机器账户密码更改", 0, 0, 0, CIS_EQ, CIS_DC, 0, NULL, NULL, 0 },
    { "2.3.6.4", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "DisablePasswordChange", "不禁用机器账户密码更改", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.6.5", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "MaximumPasswordAge", "机器账户密码最长使用期限≤30天", 30, 0, 0, CIS_LE_POS, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.7.6", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "CachedLogonsCount", "缓存的先前登录数=4", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "4", NULL, 0 },
    { "2.3.7.7", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "PasswordExpiryWarning", "密码到期前提示 5..14 天", 5, 14, 0, CIS_RANGE, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.7.8", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "ForceUnlockLogon", "解锁须 DC 身份验证", 1, 0, 0, CIS_EQ, CIS_MS, 0, NULL, NULL, 0 },
    { "2.3.7.9", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "ScRemoveOption", "智能卡移除行为=锁定", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "1", NULL, 0 },
    { "2.3.8.2", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", "EnablePlainTextPassword", "不向第三方 SMB 服务器发送未加密密码", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.9.1", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "autodisconnect", "SMB 会话空闲断开≤15分钟", 15, 0, 0, CIS_LE_POS, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.9.3", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "enableforcedlogoff", "登录时间到期断开 SMB 客户端", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.9.4", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMBServerNameHardeningLevel", "SMB 服务器 SPN 目标名验证≥接受客户端提供", 1, 2, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.10.4", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "DisableDomainCreds", "不存储网络身份验证密码/凭据", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.10.5", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "EveryoneIncludesAnonymous", "Everyone 权限不适用于匿名用户", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.10.6", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "NullSessionPipes", "DC 匿名命名管道清单=LSARPC/NETLOGON/SAMR（MANUAL：工具不改多字符串，绝不删除）", 0, 0, 0, CIS_MULTI, CIS_DC, 1, "LSARPC|NETLOGON|SAMR", NULL, 0 },
    { "2.3.10.7", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "NullSessionPipes", "成员机匿名命名管道为空或仅 BROWSER（MANUAL：工具不改多字符串）", 0, 0, 0, CIS_MULTI, CIS_MS, 1, "BROWSER", NULL, 1 },
    { "2.3.10.8", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedExactPaths", "Machine", "远程可访问注册表路径清单=系统默认（MANUAL：工具不改多字符串）", 0, 0, 0, CIS_MULTI, CIS_ANY, 1, "System\\CurrentControlSet\\Control\\ProductOptions|System\\CurrentControlSet\\Control\\Server Applications|Software\\Microsoft\\Windows NT\\CurrentVersion", NULL, 0 },
    { "2.3.10.9", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedPaths", "Machine", "远程可访问注册表路径及子路径=系统默认（MANUAL：工具不改多字符串）", 0, 0, 0, CIS_MULTI, CIS_ANY, 1, "System\\CurrentControlSet\\Control\\Print\\Printers|System\\CurrentControlSet\\Services\\Eventlog|Software\\Microsoft\\OLAP Server|Software\\Microsoft\\Windows NT\\CurrentVersion\\Print|Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows|System\\CurrentControlSet\\Control\\ContentIndex|System\\CurrentControlSet\\Control\\Terminal Server|System\\CurrentControlSet\\Control\\Terminal Server\\UserConfig|System\\CurrentControlSet\\Control\\Terminal Server\\DefaultUserConfiguration|Software\\Microsoft\\Windows NT\\CurrentVersion\\Perflib|System\\CurrentControlSet\\Services\\SysmonLog|System\\CurrentControlSet\\Services\\CertSvc|System\\CurrentControlSet\\Services\\WINS", NULL, 0 },
    { "2.3.10.10", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "RestrictNullSessAccess", "限制匿名访问命名管道和共享", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.10.11", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "RestrictRemoteSAM", "成员机限制远程调用 SAM 的客户端=仅管理员", 0, 0, 0, CIS_SZ, CIS_MS, 0, "O:BAG:BAD:(A;;RC;;;BA)", NULL, 0 },
    { "2.3.10.11", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "RestrictRemoteSAM", "DC 限制远程调用 SAM 的客户端（MANUAL：CIS 为 MS only，DC 远程管理面人工定）", 0, 0, 0, CIS_SZ, CIS_DC, 1, "O:BAG:BAD:(A;;RC;;;BA)", NULL, 0 },
    { "2.3.10.12", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "NullSessionShares", "可匿名访问的共享为空（MANUAL：工具不改多字符串）", 0, 0, 0, CIS_MULTI, CIS_ANY, 1, NULL, NULL, 2 },
    { "2.3.10.13", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "ForceGuest", "本地账户共享和安全模型=经典", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.1", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "UseMachineId", "Local System 使用计算机标识进行 NTLM", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.2", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "AllowNullSessionFallback", "不允许 LocalSystem 空会话回退", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.3", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\pku2u", "AllowOnlineID", "不允许 PKU2U 在线标识身份验证", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.4", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters", "SupportedEncryptionTypes", "Kerberos 加密类型仅 AES+未来类型（MANUAL：可能断旧客户端/信任）", 2147483640, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { "2.3.11.5", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "NoLMHash", "不存储 LAN Manager 哈希", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.8", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LDAP", "LDAPClientIntegrity", "LDAP 客户端签名≥协商", 1, 2, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.11", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "AuditReceivingNTLMTraffic", "审核传入 NTLM 流量（全部账户）", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.11.12", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "AuditNTLMInDomain", "DC 审核域内 NTLM 身份验证（全部启用）", 7, 0, 0, CIS_EQ, CIS_DC, 0, NULL, NULL, 0 },
    { "2.3.11.13", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "RestrictSendingNTLMTraffic", "传出 NTLM 流量≥审核全部", 1, 2, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.13.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ShutdownWithoutLogon", "不允许无登录关机", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.15.1", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Kernel", "ObCaseInsensitive", "非 Windows 子系统要求不区分大小写", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.15.2", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager", "ProtectionMode", "加强内部系统对象默认权限", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.17.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "FilterAdministratorToken", "内置管理员管理员批准模式", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.17.3", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorUser", "标准用户提升提示=自动拒绝", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.17.4", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableInstallerDetection", "检测应用程序安装并提示提升", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.17.5", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableSecureUIAPaths", "仅提升安全位置的 UIAccess 应用", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "2.3.17.8", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableVirtualization", "文件/注册表写入失败虚拟化到每用户位置", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.4.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "LocalAccountTokenFilterPolicy", "对网络登录本地账户应用 UAC 限制", 0, 0, 0, CIS_EQ, CIS_MS, 0, NULL, NULL, 0 },
    { NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, NULL, NULL, 0 }
};
static const struct cis_row CIS_NETWORK_ROWS[] = {
    { "9.1.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile", "DisableNotifications", "域防火墙不显示通知", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.2.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile", "DisableNotifications", "专用防火墙不显示通知", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.3.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", "DisableNotifications", "公用防火墙不显示通知", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.3.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", "AllowLocalPolicyMerge", "公用防火墙不应用本地防火墙规则（scenario 声明 firewall 依赖时 MANUAL）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, "firewall", 0 },
    { "9.3.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", "AllowLocalIPsecPolicyMerge", "公用防火墙不应用本地连接安全规则（scenario 声明 firewall/ipsec 依赖时 MANUAL）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, "firewall", 0 },
    { "18.4.4", "HKLM\\SOFTWARE\\Microsoft\\Cryptography\\Wintrust\\Config", "EnableCertPaddingCheck", "启用证书填充检查", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "1", NULL, 0 },
    { "18.4.5", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel", "DisableExceptionChainValidation", "启用 SEHOP", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.4.6", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters", "NodeType", "NetBT NodeType=P-node", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.2", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", "DisableIPSourceRouting", "IPv6 IP 源路由保护=最高", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.3", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "DisableIPSourceRouting", "IPv4 IP 源路由保护=最高", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.4", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "EnableICMPRedirect", "不允许 ICMP 重定向覆盖 OSPF 路由", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.5", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "KeepAliveTime", "TCP keep-alive 间隔 300000ms", 300000, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.6", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters", "NoNameReleaseOnDemand", "忽略 NetBIOS 名称释放请求（除 WINS）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.7", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "PerformRouterDiscovery", "不允许 IRDP 检测默认网关", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.8", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager", "SafeDllSearchMode", "启用安全 DLL 搜索模式", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.9", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", "TcpMaxDataRetransmissions", "IPv6 TCP 最大重传=3", 3, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.10", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "TcpMaxDataRetransmissions", "IPv4 TCP 最大重传=3", 3, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.5.11", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security", "WarningLevel", "安全事件日志警告阈值 90%", 90, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.4.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMDNS", "禁用多播 DNS (mDNS)", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.4.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableNetbios", "NetBIOS 设置=禁用或在公用网络禁用", 0, 2, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.4.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "DisableIPv6DefaultDnsServers", "关闭默认 IPv6 DNS 服务器", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.4.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast", "关闭多播名称解析 (LLMNR)", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.5.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnableFontProviders", "禁用字体提供程序", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.7.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", "MinSmb2Dialect", "SMB 最低版本 3.1.1（scenario 声明 smb 依赖时 MANUAL）", 785, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, "smb", 0 },
    { "18.6.8.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", "AllowInsecureGuestAuth", "禁用不安全来宾 SMB 登录", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.8.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", "RequireEncryption", "SMB 客户端要求加密（scenario 声明 smb 依赖时 MANUAL）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, "smb", 0 },
    { "18.6.9.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowLLTDIOOnDomain", "禁用 Mapper I/O (LLTDIO) 驱动策略", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowRspndrOnDomain", "禁用 Responder (RSPNDR) 驱动策略", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.10.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Peernet", "Disabled", "关闭 Microsoft 对等网络服务", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.11.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\NetworkConnections", "NC_AllowNetBridge_NLA", "禁止在 DNS 域网络安装/配置网络桥", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.11.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\NetworkConnections", "NC_ShowSharedAccessUI", "禁止在 DNS 域网络使用 ICS", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.11.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\NetworkConnections", "NC_StdDomainUserSetLocation", "域用户设置网络位置须提升", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.19.2.1", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\TCPIP6\\Parameters", "DisabledComponents", "禁用 IPv6（MANUAL：AD/DC 依赖 IPv6 时绝不自动禁用）", 255, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { "18.6.20.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "EnableRegistrars", "禁用 Windows Connect Now 无线设置配置", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.20.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\UI", "DisableWcnUi", "禁止访问 Windows Connect Now 向导", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.21.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy", "fMinimizeConnections", "最小化同时连接数=以太网时防 Wi-Fi", 3, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.21.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy", "fBlockNonDomain", "禁止连接域时连接非域网络", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.11.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp", "DisableWpad", "禁用 WPAD", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.11.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "DisableProxyAuthenticationSchemes", "禁用代理身份验证方案", 256, 287, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowLLTDIOOnPublicNet", "禁用 LLTDIO（公用网络）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "ProhibitLLTDIOOnPrivateNet", "禁用 LLTDIO（专用网络）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowRspndrOnPublicNet", "禁用 RSPNDR（公用网络）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "ProhibitRspndrOnPrivateNet", "禁用 RSPNDR（专用网络）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "EnableLLTDIO", "禁用 LLTDIO 驱动", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.9.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "EnableRspndr", "禁用 RSPNDR 驱动", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.20.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableUPnPRegistrar", "禁用 WCN UPnP 注册", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.20.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableInBand802DOT11Registrar", "禁用 WCN 带内 802.11 注册", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.20.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableFlashConfigRegistrar", "禁用 WCN 闪存配置注册", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.6.20.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableWPDRegistrar", "禁用 WCN WPD 注册", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.1.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging", "LogFileSize", "DomainProfile 防火墙日志大小≥16384KB", 16384, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.1.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging", "LogDroppedPackets", "DomainProfile 防火墙记录丢包", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.1.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging", "LogSuccessfulConnections", "DomainProfile 防火墙记录成功连接", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.2.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging", "LogFileSize", "PrivateProfile 防火墙日志大小≥16384KB", 16384, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.2.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging", "LogDroppedPackets", "PrivateProfile 防火墙记录丢包", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.2.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging", "LogSuccessfulConnections", "PrivateProfile 防火墙记录成功连接", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.3.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging", "LogFileSize", "PublicProfile 防火墙日志大小≥16384KB", 16384, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.3.8", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging", "LogDroppedPackets", "PublicProfile 防火墙记录丢包", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "9.3.9", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging", "LogSuccessfulConnections", "PublicProfile 防火墙记录成功连接", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, NULL, NULL, 0 }
};
static const struct cis_row CIS_SYSTEM_ROWS[] = {
    { "18.1.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization", "NoLockScreenCamera", "阻止启用锁屏相机", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.1.1.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization", "NoLockScreenSlideshow", "阻止启用锁屏幻灯片", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.1.2.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization", "AllowInputPersonalization", "不允许在线语音识别服务", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.1.3", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "AllowOnlineTips", "不允许在线提示", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "RegisterSpoolerRemoteRpcEndPoint", "Print Spooler 不接受客户端连接", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "RedirectionGuardPolicy", "打印重定向防护已启用", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC", "RpcUseNamedPipeProtocol", "打印 RPC 出站协议=TCP", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC", "RpcAuthentication", "打印 RPC 出站身份验证=默认", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC", "RpcProtocols", "打印 RPC 入站协议=命名管道+TCP", 5, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC", "ForceKerberosForRpc", "打印 RPC 入站身份验证协议", 0, 1, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC", "RpcTcpPort", "打印 RPC over TCP 端口=0（动态）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.8", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print", "RpcAuthnLevelPrivacyEnabled", "打印 RPC 数据包级隐私", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.10", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "CopyFilesPolicy", "队列特定文件处理=仅颜色配置文件", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.7.12", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint", "UpdatePromptSettings", "Point and Print 更新驱动时显示警告/提升", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.8.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications", "NoCloudApplicationNotification", "关闭通知网络使用", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.3.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit", "ProcessCreationIncludeCmdLine_Enabled", "进程创建事件包含命令行", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.4.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters", "AllowEncryptionOracle", "加密预言修复=强制更新的客户端", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.4.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation", "AllowProtectedCreds", "远程主机允许委派不可导出凭据", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.5.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "RequirePlatformSecurityFeatures", "VBS 平台安全级别（MANUAL：固件/Secure Boot 依赖）", 1, 3, 0, CIS_SET2, CIS_ANY, 1, NULL, NULL, 0 },
    { "18.9.5.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "HypervisorEnforcedCodeIntegrity", "VBS 代码完整性保护（MANUAL：驱动兼容/重启）", 1, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { "18.9.5.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "HVCIMATRequired", "VBS 要求 UEFI 内存属性表（MANUAL）", 1, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { "18.9.5.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "LsaCfgFlags", "DC Credential Guard 配置=禁用（MANUAL：CIS 18.9.5.6 DC Only，DC 上 CG 不受支持可致崩溃；成员机 18.9.5.5 启用见 vbs_credguard）", 0, 0, 0, CIS_EQ, CIS_DC, 1, NULL, NULL, 0 },
    { "18.9.5.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "ConfigureSystemGuardLaunch", "VBS Secure Launch（MANUAL：固件依赖）", 1, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { "18.9.7.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceMetadata", "PreventDeviceMetadataFromNetwork", "阻止自动下载设备元数据应用", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.13.1", "HKLM\\SYSTEM\\CurrentControlSet\\Policies\\EarlyLaunch", "DriverLoadPolicy", "启动驱动初始化策略=好/未知/坏但关键", 3, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.17.1", "HKLM\\SYSTEM\\CurrentControlSet\\Policies", "ClfsAuthenticationChecking", "CLFS 日志文件身份验证", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.19.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Group Policy\\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}", "NoBackgroundPolicy", "安全策略处理：定期后台处理时应用", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.19.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Group Policy\\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}", "NoGPOListChanges", "安全策略处理：GPO 未更改也处理", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.19.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnableCdp", "禁用此设备上的继续体验", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.19.5", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableBkGndGroupPolicy", "不关闭组策略后台刷新（值不存在）", 0, 0, 0, CIS_ABSENT, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "DisableWebPnPDownload", "关闭通过 HTTP 下载打印驱动", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\TabletPC", "PreventHandwritingDataSharing", "关闭手写个性化数据共享", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\HandwritingErrorReports", "PreventHandwritingErrorReports", "关闭手写识别错误报告", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Internet Connection Wizard", "ExitOnMSICW", "关闭 ICW（URL 指向 Microsoft.com 时）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.5", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoWebServices", "关闭 Web 发布/在线订购向导 Internet 下载", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "DisableHTTPPrinting", "关闭通过 HTTP 打印", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Registration Wizard Control", "NoRegistration", "关闭注册（URL 指向 Microsoft.com 时）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.8", "HKLM\\SOFTWARE\\Policies\\Microsoft\\SearchCompanion", "DisableContentFileUpdates", "关闭搜索伙伴内容文件更新", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.9", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoOnlinePrintsWizard", "关闭“订购图片”图片任务", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.10", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoPublishingWizard", "关闭“发布到 Web”任务", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.11", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Messenger\\Client", "CEIP", "关闭 Messenger CEIP", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.12", "HKLM\\SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows", "CEIPEnable", "关闭 Windows CEIP", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.20.1.13", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting", "Disabled", "关闭 Windows 错误报告", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.23.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\kerberos\\parameters", "DevicePKInitEnabled", "证书设备身份验证（MANUAL：AD CS 依赖）", 1, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { "18.9.24.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection", "DeviceEnumerationPolicy", "与 Kernel DMA 保护不兼容的外部设备枚举策略", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.26.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "BackupDirectory", "LAPS 密码备份目录（MANUAL：需 AD 架构/Entra）", 1, 2, 0, CIS_SET2, CIS_MS, 1, NULL, NULL, 0 },
    { "18.9.26.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "PasswordExpirationProtectionEnabled", "LAPS 不允许密码过期时间长于策略（scenario 声明 laps 依赖时 MANUAL）", 1, 0, 0, CIS_EQ, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.26.3", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "ADPasswordEncryptionEnabled", "LAPS 启用密码加密（scenario 声明 laps 依赖时 MANUAL）", 1, 0, 0, CIS_EQ, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.26.4", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "PasswordComplexity", "LAPS 密码复杂性（scenario 声明 laps 依赖时 MANUAL）", 4, 0, 0, CIS_EQ, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.26.5", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "PasswordLength", "LAPS 密码长度≥15（scenario 声明 laps 依赖时 MANUAL）", 15, 0, 0, CIS_GE, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.26.6", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "PasswordAgeDays", "LAPS 密码期限≤30天（scenario 声明 laps 依赖时 MANUAL）", 30, 0, 0, CIS_LE_POS, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.26.7", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "PostAuthenticationResetDelay", "LAPS 身份验证后宽限期≤8小时（scenario 声明 laps 依赖时 MANUAL）", 8, 0, 0, CIS_LE_POS, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.26.8", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS", "PostAuthenticationActions", "LAPS 身份验证后操作（scenario 声明 laps 依赖时 MANUAL）", 3, 5, 11, CIS_SET3, CIS_MS, 0, NULL, "laps", 0 },
    { "18.9.27.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "AllowCustomSSPsAPs", "DC 不允许自定义 SSP/AP 加载到 LSASS", 0, 0, 0, CIS_EQ, CIS_DC, 0, NULL, NULL, 0 },
    { "18.9.28.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Control Panel\\International", "BlockUserInputMethodsForSignIn", "禁止将用户输入法复制到系统账户登录", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.29.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "BlockUserFromShowingAccountDetailsOnSignin", "阻止用户在登录时显示账户详细信息", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.29.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "DontDisplayNetworkSelectionUI", "不显示网络选择 UI", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.29.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "DontEnumerateConnectedUsers", "不枚举域加入计算机上的已连接用户", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.29.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnumerateLocalUsers", "不枚举域加入计算机上的本地用户", 0, 0, 0, CIS_EQ, CIS_MS, 0, NULL, NULL, 0 },
    { "18.9.29.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "DisableLockScreenAppNotifications", "关闭锁屏应用通知", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.29.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "AllowDomainPINLogon", "关闭方便 PIN 登录", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.33.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "AllowCrossDeviceClipboard", "不允许跨设备剪贴板同步", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.33.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "UploadUserActivities", "不允许上传用户活动", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.35.6.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings\\f15576e8-98b7-4186-b944-eafa664402d9", "DCSettingIndex", "连接待机时不允许网络连接（电池）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.35.6.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings\\f15576e8-98b7-4186-b944-eafa664402d9", "ACSettingIndex", "连接待机时不允许网络连接（插电）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.35.6.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings\\0e796bdb-100d-47d6-a2d5-f7d2daa51f51", "DCSettingIndex", "计算机唤醒时要求密码（电池）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.35.6.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings\\0e796bdb-100d-47d6-a2d5-f7d2daa51f51", "ACSettingIndex", "计算机唤醒时要求密码（插电）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.38.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Rpc", "EnableAuthEpResolution", "启用 RPC 终结点映射程序客户端身份验证", 1, 0, 0, CIS_EQ, CIS_MS, 0, NULL, NULL, 0 },
    { "18.9.38.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Rpc", "RestrictRemoteClients", "限制未经身份验证的 RPC 客户端（scenario 声明 rpc 依赖时 MANUAL）", 1, 0, 0, CIS_EQ, CIS_MS, 0, NULL, "rpc", 0 },
    { "18.9.41.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\SAM", "SamNGCKeyROCAValidation", "身份验证时验证 ROCA 易受攻击的 WHfB 密钥", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.49.5.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\ScriptedDiagnosticsProvider\\Policy", "DisableQueryRemoteServer", "MSDT 与支持提供程序交互通信设置", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.49.11.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WDI\\{9c5a40da-b965-4fc3-8781-88dd50a6299d}", "ScenarioExecutionEnabled", "禁用 PerfTrack", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.51.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo", "DisabledByGroupPolicy", "关闭广告 ID", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.53.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpClient", "Enabled", "启用 Windows NTP 客户端", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.53.1.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpServer", "Enabled", "成员机禁用 Windows NTP 服务器（scenario 声明 ntp 依赖时 MANUAL；DC 不适用）", 0, 0, 0, CIS_EQ, CIS_MS, 0, NULL, "ntp", 0 },
    { "18.9.20.1.13", "HKLM\\SOFTWARE\\Policies\\Microsoft\\PCHealth\\ErrorReporting", "DoReport", "Windows 错误报告不发送报告", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.9.23.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\kerberos\\parameters", "DevicePKInitBehavior", "证书设备身份验证行为=自动（MANUAL）", 0, 0, 0, CIS_EQ, CIS_ANY, 1, NULL, NULL, 0 },
    { NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, NULL, NULL, 0 }
};
static const struct cis_row CIS_COMPONENTS_ROWS[] = {
    { "18.10.4.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\AppModel\\StateManager", "AllowSharedLocalAppData", "不允许 Windows 应用在用户间共享应用数据", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.6.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "MSAOptional", "允许 Microsoft 账户为可选", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.8.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer", "NoAutoplayfornonVolume", "禁止非卷设备自动播放", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.8.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoAutorun", "自动运行默认行为=不执行任何命令", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.9.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Biometrics\\FacialFeatures", "EnhancedAntiSpoofing", "配置增强型防欺骗", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.11.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Camera", "AllowCamera", "不允许使用相机", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.13.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableConsumerAccountStateContent", "关闭云消费者账户状态内容", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.13.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableCloudOptimizedContent", "关闭云优化内容", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.14.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Connect", "RequirePinForPairing", "配对要求 PIN", 1, 2, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.15.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CredUI", "DisablePasswordReveal", "不显示密码显示按钮", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.16.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "AllowTelemetry", "允许诊断数据=关闭或必需", 0, 1, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.16.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "DisableEnterpriseAuthProxy", "遥测服务不使用已验证代理", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.16.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "DoNotShowFeedbackNotifications", "不显示反馈通知", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.16.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "EnableOneSettingsAuditing", "启用 OneSettings 审核", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.16.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "LimitDiagnosticLogCollection", "限制诊断日志收集", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.16.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "LimitDumpCollection", "限制转储收集", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableAppInstaller", "禁用 App Installer", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableExperimentalFeatures", "禁用 App Installer 实验功能", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableHashOverride", "禁用 App Installer 哈希替代", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableLocalArchiveMalwareScanOverride", "禁用 App Installer 本地存档恶意软件扫描替代", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableBypassCertificatePinningForMicrosoftStore", "禁用 App Installer 商店源证书验证绕过", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableMSAppInstallerProtocol", "禁用 ms-appinstaller 协议", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.18.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableWindowsPackageManagerCommandLineInterfaces", "禁用 Windows 包管理器命令行", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.26.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Application", "Retention", "Application 日志满时覆盖事件", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "0", NULL, 0 },
    { "18.10.26.1.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Application", "MaxSize", "Application 日志最大大小≥32768KB", 32768, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.26.2.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Security", "Retention", "Security 日志满时覆盖事件", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "0", NULL, 0 },
    { "18.10.26.2.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Security", "MaxSize", "Security 日志最大大小≥196608KB", 196608, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.26.3.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Setup", "Retention", "Setup 日志满时覆盖事件", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "0", NULL, 0 },
    { "18.10.26.3.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Setup", "MaxSize", "Setup 日志最大大小≥32768KB", 32768, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.26.4.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\System", "Retention", "System 日志满时覆盖事件", 0, 0, 0, CIS_SZ, CIS_ANY, 0, "0", NULL, 0 },
    { "18.10.26.4.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\System", "MaxSize", "System 日志最大大小≥32768KB", 32768, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.29.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer", "DisableMotWOnInsecurePathCopy", "对不安全源复制文件应用 Mark of the Web", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.29.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer", "NoDataExecutionPrevention", "不关闭 Explorer 数据执行保护", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.29.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer", "NoHeapTerminationOnCorruption", "不关闭损坏时堆终止", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.29.5", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "PreXPSP2ShellProtocolBehavior", "不关闭 shell 协议保护模式", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.36.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors", "DisableLocation", "关闭位置", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.40.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Messaging", "AllowMessageSync", "不允许消息服务云同步", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.41.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\MicrosoftAccount", "DisableUserAuth", "阻止所有消费者 Microsoft 账户用户身份验证", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.56.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\PushToInstall", "DisablePushToInstall", "关闭推送安装服务", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.2.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "DisablePasswordSaving", "RDP 不允许保存密码", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.2.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fSingleSessionPerUser", "RDS 用户限制为单个会话", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "EnableUiaRedirection", "不允许 UI 自动化重定向", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableCcm", "不允许 COM 端口重定向", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableCdm", "不允许驱动器重定向", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableLocationRedir", "不允许位置重定向", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableLPT", "不允许 LPT 端口重定向", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisablePNPRedir", "不允许受支持的即插即用设备重定向", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.3.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableWebAuthn", "不允许 WebAuthn 重定向", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.9.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fPromptForPassword", "RDP 连接时始终提示密码", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.9.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fEncryptRPCTraffic", "RDP 要求安全 RPC 通信", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.9.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "SecurityLayer", "RDP 安全层=SSL", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.9.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "UserAuthentication", "RDP 要求 NLA 用户身份验证", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.9.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "MinEncryptionLevel", "RDP 客户端连接加密级别>=高", 3, 0, 0, CIS_GE, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.10.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "MaxIdleTime", "RDS 空闲会话时间限制≤15分钟", 900000, 0, 0, CIS_LE_POS, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.11.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "DeleteTempDirsOnExit", "RDS 退出时删除临时文件夹", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.57.3.11.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "PerSessionTempDir", "RDS 每会话使用临时文件夹", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.58.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Feeds", "DisableEnclosureDownload", "阻止下载附件", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.58.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Feeds", "AllowBasicAuthInClear", "不通过 HTTP 打开基本源身份验证", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.59.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "AllowCloudSearch", "云搜索=禁用", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.59.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "AllowIndexingEncryptedStoresOrItems", "不允许索引加密文件", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.59.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "EnableDynamicContentInWSB", "不允许搜索亮点", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.63.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\CurrentVersion\\Software Protection Platform", "NoGenTicket", "关闭 KMS 客户端联机 AVS 验证", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.81.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace", "AllowSuggestedAppsInWindowsInkWorkspace", "不允许 Windows Ink 工作区建议应用", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.81.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace", "AllowWindowsInkWorkspace", "Windows Ink 工作区=关闭或锁屏上禁用", 0, 1, 0, CIS_SET2, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.82.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", "EnableUserControl", "不允许用户控制安装", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.82.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", "AlwaysInstallElevated", "不始终以提升权限安装", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.82.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", "SafeForScripting", "不阻止 IE 安全提示（Installer 脚本）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.83.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableMPR", "MPR 通知不传输用户密码", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.83.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableAutomaticRestartSignOn", "重启后不自动登录并锁定上次用户", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.90.1.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Client", "AllowDigest", "WinRM 客户端不允许摘要身份验证", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.90.2.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service", "AllowAutoConfig", "不允许通过 WinRM 远程服务器管理（scenario 声明 winrm 依赖时 MANUAL）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, "winrm", 0 },
    { "18.10.90.2.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service", "DisableRunAs", "禁止 WinRM 存储 RunAs 凭据", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.91.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service\\WinRS", "AllowRemoteShellAccess", "不允许远程 Shell 访问（scenario 声明 winrm 依赖时 MANUAL）", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, "winrm", 0 },
    { "18.10.93.2.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Defender Security Center\\App and Browser protection", "DisallowExploitProtectionOverride", "阻止用户修改 Windows 安全设置", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.94.1.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoRebootWithLoggedOnUsers", "有登录用户时自动更新不自动重启设置", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.94.2.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "ScheduledInstallDay", "自动更新计划安装日=每天", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.94.4.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", "ManagePreviewBuildsPolicyValue", "禁用预览版本管理", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.94.4.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", "DeferQualityUpdatesPeriodInDays", "质量更新接收延迟=0天", 0, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.5.1.1", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications", "NoToastApplicationNotificationOnLockScreen", "关闭锁屏 toast 通知（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.6.6.1.1", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Assistance\\Client\\1.0", "NoImplicitFeedback", "关闭帮助体验改进计划（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.5.1", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments", "SaveZoneInformation", "保留附件区域信息（当前用户）", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.5.2", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments", "ScanWithAntiVirus", "打开附件时通知防病毒程序（当前用户）", 3, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.8.1", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "ConfigureWindowsSpotlight", "锁屏 Windows 聚焦=禁用（当前用户）", 2, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.8.2", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableThirdPartySuggestions", "不建议第三方内容（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.8.3", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableTailoredExperiencesWithDiagnosticData", "不使用诊断数据定制体验（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.8.4", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableWindowsSpotlightFeatures", "关闭所有 Windows 聚焦功能（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.8.5", "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableSpotlightCollectionOnDesktop", "关闭桌面 Spotlight 集合（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.26.1", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoInplaceSharing", "阻止用户在配置文件内共享文件（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "19.7.46.2.1", "HKCU\\SOFTWARE\\Policies\\Microsoft\\WindowsMediaPlayer", "PreventCodecDownload", "阻止编解码器下载（当前用户）", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { "18.10.94.4.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", "DeferQualityUpdates", "启用质量更新接收设置", 1, 0, 0, CIS_EQ, CIS_ANY, 0, NULL, NULL, 0 },
    { NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, NULL, NULL, 0 }
};
static const struct cis_audit_row CIS_AUDIT_ROWS[] = {
    { "17.1.1", "Credential Validation", 1, 1, 0 },
    { "17.1.2", "Kerberos Authentication Service", 1, 1, 1 },
    { "17.1.3", "Kerberos Service Ticket Operations", 1, 1, 1 },
    { "17.2.1", "Application Group Management", 1, 1, 0 },
    { "17.2.2", "Computer Account Management", 1, 0, 1 },
    { "17.2.3", "Distribution Group Management", 1, 0, 1 },
    { "17.2.4", "Other Account Management Events", 1, 0, 1 },
    { "17.2.5", "Security Group Management", 1, 0, 0 },
    { "17.2.6", "User Account Management", 1, 1, 0 },
    { "17.3.1", "PNP Activity", 1, 0, 0 },
    { "17.3.2", "Process Creation", 1, 0, 0 },
    { "17.4.1", "Directory Service Access", 0, 1, 1 },
    { "17.4.2", "Directory Service Changes", 1, 0, 1 },
    { "17.5.1", "Account Lockout", 0, 1, 0 },
    { "17.5.2", "Group Membership", 1, 0, 0 },
    { "17.5.3", "Logoff", 1, 0, 0 },
    { "17.5.4", "Logon", 1, 1, 0 },
    { "17.5.5", "Other Logon/Logoff Events", 1, 1, 0 },
    { "17.5.6", "Special Logon", 1, 0, 0 },
    { "17.6.1", "Detailed File Share", 0, 1, 0 },
    { "17.6.2", "File Share", 1, 1, 0 },
    { "17.6.3", "Other Object Access Events", 1, 1, 0 },
    { "17.6.4", "Removable Storage", 1, 1, 0 },
    { "17.7.1", "Audit Policy Change", 1, 0, 0 },
    { "17.7.2", "Authentication Policy Change", 1, 0, 0 },
    { "17.7.3", "Authorization Policy Change", 1, 0, 0 },
    { "17.7.4", "MPSSVC Rule-Level Policy Change", 1, 1, 0 },
    { "17.7.5", "Other Policy Change Events", 0, 1, 0 },
    { "17.8.1", "Sensitive Privilege Use", 1, 0, 0 },
    { "17.9.1", "IPsec Driver", 1, 1, 0 },
    { "17.9.2", "Other System Events", 1, 1, 0 },
    { "17.9.3", "Security State Change", 1, 0, 0 },
    { "17.9.4", "Security System Extension", 1, 0, 0 },
    { "17.9.5", "System Integrity", 1, 1, 0 },
    { NULL, NULL, 0, 0, 0 }
};
static const struct cis_right_row CIS_RIGHT_ROWS[] = {
    { "2.2.1", "SeTrustedCredManAccessPrivilege", CIS_ANY, 0, "" },
    { "2.2.2", "SeNetworkLogonRight", CIS_DC, 0, "S-1-5-32-544,S-1-5-11,S-1-5-9" },
    { "2.2.3", "SeNetworkLogonRight", CIS_MS, 0, "S-1-5-32-544,S-1-5-11" },
    { "2.2.4", "SeTcbPrivilege", CIS_ANY, 0, "" },
    { "2.2.5", "SeMachineAccountPrivilege", CIS_DC, 0, "S-1-5-32-544" },
    { "2.2.6", "SeIncreaseQuotaPrivilege", CIS_ANY, 0, "S-1-5-32-544,S-1-5-19,S-1-5-20" },
    { "2.2.7", "SeInteractiveLogonRight", CIS_DC, 0, "S-1-5-32-544,S-1-5-9" },
    { "2.2.8", "SeInteractiveLogonRight", CIS_MS, 0, "S-1-5-32-544" },
    { "2.2.9", "SeRemoteInteractiveLogonRight", CIS_DC, 0, "S-1-5-32-544" },
    { "2.2.10", "SeRemoteInteractiveLogonRight", CIS_MS, 0, "S-1-5-32-544,S-1-5-32-555" },
    { "2.2.11", "SeBackupPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.12", "SeSystemtimePrivilege", CIS_ANY, 0, "S-1-5-32-544,S-1-5-19" },
    { "2.2.13", "SeCreatePagefilePrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.14", "SeCreateTokenPrivilege", CIS_ANY, 0, "" },
    { "2.2.15", "SeCreateGlobalPrivilege", CIS_ANY, 0, "S-1-5-32-544,S-1-5-19,S-1-5-20,S-1-5-6" },
    { "2.2.16", "SeCreatePermanentPrivilege", CIS_ANY, 0, "" },
    { "2.2.17", "SeCreateSymbolicLinkPrivilege", CIS_DC, 0, "S-1-5-32-544" },
    { "2.2.18", "SeCreateSymbolicLinkPrivilege", CIS_MS, 0, "S-1-5-32-544,S-1-5-83-0" },
    { "2.2.19", "SeDebugPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.20", "SeDenyNetworkLogonRight", CIS_DC, 1, "S-1-5-32-546" },
    { "2.2.21", "SeDenyNetworkLogonRight", CIS_MS, 1, "S-1-5-32-546,S-1-5-114" },
    { "2.2.22", "SeDenyBatchLogonRight", CIS_ANY, 1, "S-1-5-32-546" },
    { "2.2.23", "SeDenyServiceLogonRight", CIS_ANY, 1, "S-1-5-32-546" },
    { "2.2.24", "SeDenyInteractiveLogonRight", CIS_ANY, 1, "S-1-5-32-546" },
    { "2.2.25", "SeDenyRemoteInteractiveLogonRight", CIS_DC, 1, "S-1-5-32-546" },
    { "2.2.26", "SeDenyRemoteInteractiveLogonRight", CIS_MS, 1, "S-1-5-32-546,S-1-5-113" },
    { "2.2.27", "SeEnableDelegationPrivilege", CIS_DC, 0, "S-1-5-32-544" },
    { "2.2.28", "SeEnableDelegationPrivilege", CIS_MS, 0, "" },
    { "2.2.29", "SeRemoteShutdownPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.30", "SeAuditPrivilege", CIS_ANY, 0, "S-1-5-19,S-1-5-20" },
    { "2.2.31", "SeImpersonatePrivilege", CIS_DC, 0, "S-1-5-32-544,S-1-5-19,S-1-5-20,S-1-5-6" },
    { "2.2.32", "SeImpersonatePrivilege", CIS_MS, 0, "S-1-5-32-544,S-1-5-19,S-1-5-20,S-1-5-6" },
    { "2.2.33", "SeIncreaseBasePriorityPrivilege", CIS_ANY, 0, "S-1-5-32-544,S-1-5-90-0" },
    { "2.2.34", "SeLoadDriverPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.35", "SeLockMemoryPrivilege", CIS_ANY, 0, "" },
    { "2.2.36", "SeBatchLogonRight", CIS_DC, 0, "S-1-5-32-544" },
    { "2.2.37", "SeSecurityPrivilege", CIS_DC, 0, "S-1-5-32-544" },
    { "2.2.38", "SeSecurityPrivilege", CIS_MS, 0, "S-1-5-32-544" },
    { "2.2.39", "SeRelabelPrivilege", CIS_ANY, 0, "" },
    { "2.2.40", "SeSystemEnvironmentPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.41", "SeManageVolumePrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.42", "SeProfileSingleProcessPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.43", "SeSystemProfilePrivilege", CIS_ANY, 0, "S-1-5-32-544,NT SERVICE\\WdiServiceHost" },
    { "2.2.44", "SeAssignPrimaryTokenPrivilege", CIS_ANY, 0, "S-1-5-19,S-1-5-20" },
    { "2.2.45", "SeRestorePrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.46", "SeShutdownPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { "2.2.47", "SeSyncAgentPrivilege", CIS_DC, 0, "" },
    { "2.2.48", "SeTakeOwnershipPrivilege", CIS_ANY, 0, "S-1-5-32-544" },
    { NULL, NULL, 0, 0, NULL }
};

static int reg_sz_s(const char *key, const char *name, char *out,
                    size_t sz)
{
    char type[64] = "";
    char *data = xmalloc(sz ? sz : 1);
    int qrc = reg_raw_s(key, name, type, sizeof(type), data, sz);
    if (qrc == 1) {
        win_reg_error_note(key, name, "输出截断");
        free(data);
        return -2;
    }
    if (qrc != 0) { free(data); return qrc; }
    if (strcasecmp(type, "REG_SZ") != 0 &&
        strcasecmp(type, "REG_EXPAND_SZ") != 0) {
        win_reg_error_note(key, name, "类型非 REG_SZ");
        free(data);
        return -3;
    }
    snprintf(out, sz, "%s", trim(data));
    free(data);
    return 0;
}

/* 返回 1=存在 2=存在但类型不符 0=缺失 -1=采集失败 */
static int cis_row_present(const struct cis_row *row, long *v,
                           char *szbuf, size_t szsz)
{
    if (row->mode == CIS_SZ) {
        int qrc = reg_sz_s(row->key, row->name, szbuf, szsz);
        if (qrc == -3) {
            /* deep41 A-P2: no control char in detail */
            snprintf(szbuf, szsz,
                     "wrong-type (expected REG_SZ)");
            return 2;
        }
        return qrc == 0 ? 1 : qrc == -2 ? -1 : 0;
    }
    if (row->mode == CIS_MULTI) {
        char type[64] = "";
        int qrc = reg_raw_s(row->key, row->name, type, sizeof(type),
                            szbuf, szsz);
        if (qrc != 0) return (qrc == -2 || qrc == 1) ? -1 : 0;
        if (strcasecmp(type, "REG_MULTI_SZ") != 0) {
            /* deep41 A-P2: present=2 aligned with other
             * modes, actual type named, no control char */
            snprintf(szbuf, szsz,
                     "wrong-type:%s (expected REG_MULTI_SZ)",
                     type);
            return 2;
        }
        return 1;
    }
    if (row->mode == CIS_ABSENT) {
        /* 任意类型（DWORD/SZ/MULTI_SZ/BINARY）存在即不达标：
         * reg query 成功即值存在，不按类型解析 */
        const char *av[6];
        av[0] = "reg.exe"; av[1] = "query"; av[2] = row->key;
        av[3] = "/v"; av[4] = row->name; av[5] = NULL;
        EngResult r = run_av(av);
        int exists = r.rc == 0 ? 1
                     : win_reg_query_classify_key(r.rc, r.out, r.err, row->key) == -2 ? -1 : 0;
        eng_result_free(&r);
        (void)szbuf; (void)szsz;
        return exists;
    }
    {
        int qrc = reg_dword_s(row->key, row->name, v);
        return qrc == 0 ? 1 : qrc == -2 ? -1 : qrc == -3 ? 2 : 0;
    }
}

static int cis_row_ok(const struct cis_row *row, int present, long v,
                      const char *szbuf)
{
    if (present == 2) return 0; /* wrong type never ok */
    if (row->mode == CIS_SZ)
        return present && row->sz &&
               strcasecmp(szbuf, row->sz) == 0;
    if (row->mode == CIS_MULTI)
        return win_server_cis_multi_verdict(row->sz,
                                            row->multi_kind,
                                            present, szbuf) == 0;
    if (present == 2) return 0; /* 类型不符不达标 */
    return win_server_cis_row_verdict(row->mode, row->target,
                                      row->target2, row->target3,
                                      present, v) == 0;
}

/* scope 守卫：1=适用，0=不适用（PASS-INFO），-1=无法判定（WARN） */
static int cis_scope_applies(int scope, int dc)
{
    if (scope == CIS_ANY) return 1;
    if (dc < 0) return -1;
    if (scope == CIS_DC) return dc == 1 ? 1 : 0;
    return dc == 0 ? 1 : 0;
}

static void cis_scan_rows(struct findings *out,
                          const struct cis_row *rows)
{
    cis_reg_cache_begin();
    int dc = win_server_host_is_dc();
    int collect_failed = 0;
    for (int i = 0; rows[i].cis; i++) {
        const struct cis_row *row = &rows[i];
        int ap = cis_scope_applies(row->scope, dc);
        if (ap == 0) {
            findings_add(out, F_PASS,
                         "INFO：CIS %s %s 为%s面，本机不适用",
                         row->cis, row->label,
                         row->scope == CIS_DC ? "DC" : "成员服务器");
            continue;
        }
        if (ap < 0) {
            findings_add(out, F_WARN,
                         "CIS %s %s：无法判定本机 DC/成员身份，"
                         "请人工核查（不猜测）", row->cis, row->label);
            continue;
        }
        long v = 0;
        char szbuf[4096] = "";
        int present = cis_row_present(row, &v, szbuf, sizeof(szbuf));
        if (present < 0) {
            collect_failed++;
            findings_add(out, F_UNSUPPORTED,
                         "CIS %s %s 采集失败（%s\\%s reg 查询执行失败/ACL "
                         "拒绝，非值缺失），本行无法判定",
                         row->cis, row->label, row->key, row->name);
            continue;
        }
        /* deep19 P1-1：finding 带键路径\\值名、现值、目标值与
         * 类型，MANUAL 行带 GPO 位置，照着报告就能手动修。 */
        char target[512];
        win_server_cis_target_desc(row->mode, row->target, row->target2,
                                   row->target3, row->sz, row->multi_kind,
                                   target, sizeof(target));
        char current[512];
        if (present == 2)
            snprintf(current, sizeof(current),
                     "现值=存在但类型不符（%s）",
                     szbuf[0] ? szbuf : "wrong-type");
        else if (!present)
            snprintf(current, sizeof(current), "现值=未显式设置");
        else if (row->mode == CIS_SZ || row->mode == CIS_MULTI)
            snprintf(current, sizeof(current), "现值=\"%s\"", szbuf);
        else if (row->mode == CIS_ABSENT)
            snprintf(current, sizeof(current), "现值=值存在");
        else
            snprintf(current, sizeof(current), "现值=%ld", v);
        /* deep28 B-P1-8：HKCU 行归属运行账户，与 operator_user
         * 不一致时降 MANUAL 不假收敛。 */
        char hkcu_cur[128], hkcu_op[128];
        int hkcu_mismatch = strncmp(row->key, "HKCU", 4) == 0 &&
            win_hkcu_operator_mismatch(hkcu_cur, sizeof(hkcu_cur),
                                       hkcu_op, sizeof(hkcu_op));
        if (hkcu_mismatch)
            findings_add(out, F_MANUAL,
                         "CIS %s %s：%s\\%s %s，%s（MANUAL：HKCU 为运行"
                         "账户 %s 的 hive ≠ operator_user %s，判定不作用"
                         "于场景用户；以场景用户重跑或经用户配置 GPO 下发）",
                         row->cis, row->label, row->key, row->name,
                         current, target, hkcu_cur, hkcu_op);
        else if (cis_row_ok(row, present, v, szbuf))
            findings_add(out, F_PASS, "CIS %s %s：%s\\%s %s，%s，已显式达标",
                         row->cis, row->label, row->key, row->name,
                         current, target);
        else if (row->audit_only || row->mode == CIS_MULTI ||
                 cis_scenario_gated(row))
            findings_add(out, F_MANUAL,
                         "CIS %s %s：%s\\%s %s，%s（%s，工具不自动写；"
                         "手动：组策略 计算机配置→管理模板 对应策略设为目标值，"
                         "或注册表该键改到目标值；域环境以胜出 GPO 为准，"
                         "改后 gpupdate /force 复扫）",
                         row->cis, row->label, row->key, row->name,
                         current, target,
                         row->mode == CIS_MULTI
                             ? "MANUAL：多字符串只判定不改写"
                             : row->audit_only
                                 ? "MANUAL：audit-only"
                                 : "MANUAL：scenario 声明依赖该面");
        else
            findings_add(out, F_FAIL,
                         "CIS %s %s：%s\\%s %s，要求显式达标值 %s"
                         "（fix 备份后写目标值；手动同上经组策略/注册表）",
                         row->cis, row->label, row->key, row->name,
                         current, target);
    }
    if (collect_failed)
        findings_add(out, F_UNSUPPORTED,
                     "CIS 本表共 %d 行采集失败，以上行无法判定，"
                     "不得按未达标解读", collect_failed);
    cis_reg_cache_end();
}


/* 通用 fix：先备份涉及键（去重），只写不达标的非 audit 行；
 * 返回排队的写动作数。写值取 CIS 目标（range/set 取首值，
 * lepos/ge 取目标本身，均不弱化已更严的现值——达标行不写）。 */
static int cis_fix_rows(struct txn *t, const struct cis_row *rows)
{
    /* deep15 P2-11 single snapshot pass: collect pending rows and
     * backup keys in one query sweep (was three). */
    cis_reg_cache_begin();
    int dc = win_server_host_is_dc();
    struct pend { const struct cis_row *row; int present;
                  char old_type[64]; char old_data[4096]; } *pending = NULL;
    size_t npend = 0, capp = 0;
    const char **keys = NULL;
    size_t nkeys = 0, capk = 0;
    int audit_bad = 0;
    for (int i = 0; rows[i].cis; i++) {
        const struct cis_row *row = &rows[i];
        int ap = cis_scope_applies(row->scope, dc);
        /* deep36 A-P1：scope 未知（DC 身份无法判定）计
         * audit_bad，不静默跳过假报完成 */
        if (ap < 0) { audit_bad++; continue; }
        if (ap != 1) continue;
        long v = 0;
        char szbuf[4096] = "";
        int present = cis_row_present(row, &v, szbuf, sizeof(szbuf));
        /* deep30 B-P1-4：采集失败行不盲写（旧口径 present<0
         * 入 pending，逆操作 delete 会删掉原本存在的值） */
        if (present < 0) { audit_bad++; continue; }
        if (cis_row_ok(row, present, v, szbuf)) continue;
        /* deep17 P0-2 hard lock: CIS_MULTI rows are never
         * written or deleted here, even if audit_only is
         * flipped by mistake (NullSessionPipes on a DC). */
        if (row->audit_only || row->mode == CIS_MULTI ||
            cis_scenario_gated(row)) { audit_bad++; continue; }
        /* deep28 B-P1-8：HKCU 行运行账户≠operator_user 不写 */
        if (strncmp(row->key, "HKCU", 4) == 0 &&
            win_hkcu_operator_mismatch(NULL, 0, NULL, 0)) {
            audit_bad++; continue;
        }
        if (npend == capp) {
            capp = capp ? capp * 2 : 16;
            pending = xrealloc(pending, capp * sizeof(*pending));
        }
        pending[npend].row = row;
        {
            int qrc = reg_raw_s(row->key, row->name,
                pending[npend].old_type, sizeof(pending[npend].old_type),
                pending[npend].old_data, sizeof(pending[npend].old_data));
            if (qrc == 1 || qrc == -2) { audit_bad++; continue; }
            /* qrc=-1 缺失 present=0；qrc=0 存在（含类型不符，
             * old_type/old_data 保留供逆操作还原） */
            pending[npend].present = qrc == 0;
        }
        npend++;
        int dup = 0;
        for (size_t k = 0; k < nkeys; k++)
            if (strcmp(keys[k], row->key) == 0) dup = 1;
        if (!dup) {
            if (nkeys + 2 > capk) {
                capk = capk ? capk * 2 : 16;
                keys = xrealloc(keys, capk * sizeof(*keys));
            }
            keys[nkeys++] = row->key;
            keys[nkeys] = NULL;
        }
    }
    if (audit_bad)
        ccs_fix_skip_reason_set("partial: CIS audit-only/scenario-gated/multi-string rows not written (MANUAL, see scan)");
    if (npend > 0)
        /* deep25 B-P1-9：Policies 直写本地注册表，域 GPO 下发
         * 值会覆盖——明示以胜出 GPO 为准、gpupdate 后复扫，
         * 不假装域级收敛。 */
        ccs_fix_skip_reason_set(
            "CIS fix 为本地注册表写入：域环境 Policies 值可能被 "
            "GPO 覆盖，请以胜出 GPO 为准并 gpupdate 后复扫确认");
    /* deep19 P2-19 同类：无待写且无 audit 剩余返回 0（全 PASS
     * 不再报未修复）；仅 audit 剩余返回 -1 由调用方转 2。 */
    cis_reg_cache_end();
    if (npend == 0) { free(pending); free(keys); return audit_bad ? -1 : 0; }
    if (keys) q_reg_backup(t, keys);
    free(keys);
    for (size_t i = 0; i < npend; i++) {
        const struct cis_row *row = pending[i].row;
        if (row->mode == CIS_SZ)
            q_reg_write_inv_s(t, row->key, row->name, "REG_SZ", row->sz,
                              pending[i].present, pending[i].old_type,
                              pending[i].old_data);
        else if (row->mode == CIS_ABSENT)
            q_reg_delete_inv_s(t, row->key, row->name,
                               pending[i].present, pending[i].old_type,
                               pending[i].old_data);
        else {
            char dstr[32];
            snprintf(dstr, sizeof(dstr), "%ld", row->target);
            q_reg_write_inv_s(t, row->key, row->name, "REG_DWORD", dstr,
                              pending[i].present, pending[i].old_type,
                              pending[i].old_data);
        }
    }
    free(pending);
    return (int)npend;
}

/* ---- security_options 特殊面：secedit [System Access] 四值 +
 * net accounts 最小密码期限 + 内置账户重命名 MANUAL ---- */
static const char *cis_secedit_script(void)
{
    return "$f=[IO.Path]::Combine([IO.Path]::GetTempPath(),"
           "[IO.Path]::GetRandomFileName()+'.inf');"
           "try{& secedit.exe /export /cfg $f /areas SECURITYPOLICY "
           "/quiet|Out-Null;"
           "if($LASTEXITCODE -ne 0){'SECEDIT_FAIL=1'}else{"
           "$b=[IO.File]::ReadAllBytes($f);"
           "$t=[Text.Encoding]::Unicode.GetString($b);"
           "foreach($k in @('ClearTextPassword',"
           "'AllowAdministratorLockout','LSAAnonymousNameLookup',"
           "'ForceLogoffWhenHourExpire')){"
           "$m=[regex]::Match($t,'(?m)^'+$k+'\\s*=\\s*(\\d+)');"
           "if($m.Success){$k+'='+$m.Groups[1].Value}"
           "else{$k+'=-1'}}}}"
           "finally{Remove-Item -LiteralPath $f -Force "
           "-ErrorAction SilentlyContinue}";
}

static void cis_security_special_scan(struct findings *out)
{
    int dc = win_server_host_is_dc();
    /* 1.1.3 最小密码期限（net accounts 本地口径；DC 上域策略
     * 由 Default Domain Policy 下发，本地值仅供参考） */
    const char *av[3];
    av[0] = "net.exe"; av[1] = "accounts"; av[2] = NULL;
    EngResult r = run_av(av);
    long minage = -1;
    if (r.rc == 0 && r.out && !r.truncated) {
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            char *t = trim(lines[i]);
            if (strncasecmp(t, "Minimum password age", 20) != 0)
                continue;
            const char *colon = strchr(t, ':');
            if (colon) minage = strtol(colon + 1, NULL, 10);
        }
        free_lines(lines, n);
    }
    eng_result_free(&r);
    if (minage >= 1)
        findings_add(out, F_PASS,
                     "CIS 1.1.3 最小密码期限=%ld 天（≥1）", minage);
    else if (minage == 0)
        findings_add(out, F_FAIL,
                     "CIS 1.1.3 最小密码期限=0 天，要求 ≥1"
                     "（fix 写 net accounts /minpwage:1；DC 上"
                     "另须 Default Domain Policy 同步）");
    else
        findings_add(out, F_WARN,
                     "CIS 1.1.3 最小密码期限未读到（net accounts "
                     "输出解析失败/本地化），请人工核查");
    /* secedit 四值：三值可自动修（deep16），AllowAdministratorLockout
     * 保持 MANUAL（管理员锁定风险） */
    EngResult sr = run_ps_static(cis_secedit_script());
    struct { const char *cis, *key, *label; long target; int ms_only; }
    srows[] = {
        { "1.1.7", "ClearTextPassword",
          "不以可逆加密存储密码", 0, 0 },
        { "1.2.3", "AllowAdministratorLockout",
          "允许内置 Administrator 账户锁定", 1, 1 },
        { "2.3.10.1", "LSAAnonymousNameLookup",
          "不允许匿名 SID/名称转换", 0, 0 },
        { "2.3.11.6", "ForceLogoffWhenHourExpire",
          "登录时间到期强制注销", 1, 0 },
        { NULL, NULL, NULL, 0, 0 }
    };
    for (int i = 0; srows[i].cis; i++) {
        if (srows[i].ms_only && dc == 1) {
            findings_add(out, F_PASS,
                         "INFO：CIS %s %s 为成员服务器面，DC 不适用",
                         srows[i].cis, srows[i].label);
            continue;
        }
        long v = -1;
        int unreadable = !sr.out || sr.truncated ||
                         find_ci(sr.out, "SECEDIT_FAIL");
        int got = !unreadable &&
                  win_server_kv_long(sr.out, srows[i].key, &v) == 0 &&
                  v >= 0;
        int manual_row = strcmp(srows[i].key,
                                "AllowAdministratorLockout") == 0;
        if (unreadable)
            findings_add(out, F_WARN,
                         "CIS %s %s：secedit 导出失败/截断，无法判定 %s，"
                         "请人工核查（不猜测）",
                         srows[i].cis, srows[i].label, srows[i].key);
        else if (got && v == srows[i].target)
            findings_add(out, F_PASS, "CIS %s %s：%s=%ld 达标",
                         srows[i].cis, srows[i].label,
                         srows[i].key, v);
        else if (dc != 0)
            findings_add(out, F_MANUAL,
                         "CIS %s %s：%s %s，要求 %ld（MANUAL：DC/身份未知，"
                         "本地 secedit 写回会被域 GPO 覆盖，fix 不本地写；"
                         "经 Default Domain Controllers Policy/GPO 设置后 "
                         "gpupdate 复扫）",
                         srows[i].cis, srows[i].label, srows[i].key,
                         got ? "已设置但不达标" : "未显式设置",
                         srows[i].target);
        else if (manual_row)
            findings_add(out, F_MANUAL,
                         "CIS %s %s：%s %s（MANUAL：管理员锁定风险，"
                         "经组策略人工设置）",
                         srows[i].cis, srows[i].label, srows[i].key,
                         got ? "已设置但不达标" : "未显式设置");
        else
            findings_add(out, F_FAIL,
                         "CIS %s %s：%s %s，要求 %ld"
                         "（fix 备份后 secedit 写回）",
                         srows[i].cis, srows[i].label, srows[i].key,
                         got ? "已设置但不达标" : "未显式设置",
                         srows[i].target);
    }
    eng_result_free(&sr);
    findings_add(out, F_MANUAL,
                 "CIS 2.3.1.3/2.3.1.4 内置 Administrator/Guest "
                 "重命名：MANUAL（audit-only；改名影响场景脚本与"
                 "服务账户引用，工具不自动改名，请按 README "
                 "确认后经组策略人工设置）");
}

static int scan_win_server_cis_security(struct findings *out)
{
    cis_scan_rows(out, CIS_SECURITY_ROWS);
    cis_security_special_scan(out);
    return 0;
}
/* deep16: secedit SECURITYPOLICY three automatable values.
 * Backup export first (deterministic path, manifest note),
 * verify non-empty/parseable, write only needed values,
 * preserve rest. AllowAdministratorLockout stays MANUAL.
 * bx return contract aligned with cis_fix_rows: 1=queued,
 * 0=all values already on target and no MANUAL remainder,
 * -1=MANUAL remainder with nothing queued. Previously
 * unreadable returned 0 and DC/tmp MANUAL returned 2, while
 * the caller only treats <0 as manual - both fake-succeeded
 * when nothing else queued. */
static int cis_secedit_fix(struct txn *t)
{
    EngResult sr = run_ps_static(cis_secedit_script());
    if (!sr.out || sr.truncated || find_ci(sr.out, "SECEDIT_FAIL")) {
        eng_result_free(&sr);
        ccs_fix_skip_reason_set(
            "partial: secedit SECURITYPOLICY unreadable; no blind write (MANUAL)");
        return -1;
    }
    static const struct { const char *key; long target; } WANT[] = {
        { "ClearTextPassword", 0 },
        { "LSAAnonymousNameLookup", 0 },
        { "ForceLogoffWhenHourExpire", 1 },
        { NULL, 0 }
    };
    int need = 0, manual_bad = 0;
    long lockv = -1;
    if (win_server_kv_long(sr.out, "AllowAdministratorLockout",
                           &lockv) != 0 || lockv != 1)
        manual_bad = 1;
    struct sbuf sets;
    sb_init(&sets);
    for (int i = 0; WANT[i].key; i++) {
        long v = -1;
        int got = win_server_kv_long(sr.out, WANT[i].key, &v) == 0 && v >= 0;
        if (got && v == WANT[i].target) continue;
        need++;
        sb_addf(&sets, "$want['%s']='%ld';", WANT[i].key, WANT[i].target);
    }
    eng_result_free(&sr);
    if (manual_bad)
        ccs_fix_skip_reason_set(
            "partial: AllowAdministratorLockout + account rename MANUAL");
    if (!need) { sb_free(&sets); return manual_bad ? -1 : 0; }
    /* deep43 A-P2-12: on a DC (or unknown identity) local
     * secedit /configure is overwritten by domain GPO and
     * must not fake convergence: MANUAL via GPO. */
    if (win_server_host_is_dc() != 0) {
        sb_free(&sets);
        ccs_fix_skip_reason_set(
            "MANUAL: DC/unknown identity, secedit SECURITYPOLICY "
            "not configured locally; set via Default Domain "
            "Controllers Policy/GPO then gpupdate and rescan");
        return -1; /* bx: caller maps <0 to manual_left */
    }
    char *tmp = win_backup_temp_dir49();
    char rnd[25];
    if (!tmp || ccs_random_hex(rnd, 24) != 0) {
        free(tmp);
        sb_free(&sets);
        ccs_fix_skip_reason_set(
            "MANUAL: secedit backup temp dir unavailable "
            "(USERPROFILE invalid), not configuring blind");
        return -1;
    }
    char *bak = str_fmt("%s\\ccs-secedit-security-%s.bak.inf",
                        tmp, rnd);
    free(tmp);
    char *ebak = ps_sq_escape_s(bak);
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "$ErrorActionPreference='Stop';$bak='%s';"
                 "$cfg=$bak+'.new.inf';$db=$bak+'.sdb';"
                 "if((Test-Path $bak) -or (Test-Path $cfg) -or (Test-Path $db)){throw 'secedit backup/cfg/db exists'};"
                 "secedit.exe /export /cfg $bak /areas SECURITYPOLICY /quiet|Out-Null;"
                 "if($LASTEXITCODE -ne 0){throw 'secedit export backup failed'};"
                 "$fi=Get-Item -LiteralPath $bak;"
                 "if($fi.Length -le 0){throw 'secedit backup empty'};"
                 "$b=[IO.File]::ReadAllBytes($bak);"
                 "$t=[Text.Encoding]::Unicode.GetString($b);"
                 "if($t -notmatch 'System Access'){throw 'secedit backup unparseable'};"
                 "$want=@{};", ebak);
    sb_add(&sb, sets.buf ? sets.buf : "");
    sb_free(&sets);
    sb_add(&sb,
        "$lines=$t -split '`r?`n';$in=$false;$out=@();$seen=@{};"
        "foreach($l in $lines){"
        "if($l -match '^\\[System Access\\]'){$in=$true;$out+=$l;continue};"
        "if($l -match '^\\['){if($in){foreach($k in $want.Keys){"
        "if(-not $seen[$k]){$out+=($k+' = '+$want[$k])}}};$in=$false;$out+=$l;continue};"
        "if($in -and $l -match '^\\s*(\\w+)\\s*='){"
        "$n=$Matches[1];if($want.ContainsKey($n)){"
        "$out+=($n+' = '+$want[$n]);$seen[$n]=$true;continue}};"
        "$out+=$l};"
        "if($in){foreach($k in $want.Keys){"
        "if(-not $seen[$k]){$out+=($k+' = '+$want[$k])}}};"
        "if(-not ($out -match 'System Access')){"
        "$out=@('[System Access]')+@($want.Keys|ForEach-Object{$_+' = '+$want[$_]})+$out};"
        "[IO.File]::WriteAllText($cfg,($out -join '`r`n'),[Text.Encoding]::Unicode);"
        "secedit.exe /configure /db $db /cfg $cfg /areas SECURITYPOLICY /quiet|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'secedit configure failed'};"
        "'SECEDIT_BACKUP='+$bak");
    q_ps_s(t, sb.buf ? sb.buf : "", 1);
    sb_free(&sb);
    char *note = str_fmt("secedit SECURITYPOLICY backup: %s "
                         "(secedit /configure /cfg <backup> to restore)", bak);
    txn_queue_manifest_note(t, "win-secedit-backup", note);
    free(note);
    free(ebak);
    free(bak);
    return 1;
}

static int fix_win_server_cis_security(struct txn *t)
{
    int cis_rc = cis_fix_rows(t, CIS_SECURITY_ROWS);
    int queued = cis_rc > 0 ? cis_rc : 0;
    int manual_left = cis_rc < 0;
    int sec_rc = cis_secedit_fix(t);
    if (sec_rc > 0) queued += sec_rc;
    else if (sec_rc < 0) manual_left = 1;
    /* 1.1.3：本地最小密码期限 <1 时写 /minpwage:1（幂等） */
    const char *av[3];
    av[0] = "net.exe"; av[1] = "accounts"; av[2] = NULL;
    EngResult r = run_av(av);
    long minage = -1;
    if (r.rc == 0 && r.out && !r.truncated) {
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            char *tline = trim(lines[i]);
            if (strncasecmp(tline, "Minimum password age", 20) != 0)
                continue;
            const char *colon = strchr(tline, ':');
            if (colon) minage = strtol(colon + 1, NULL, 10);
        }
        free_lines(lines, n);
    }
    eng_result_free(&r);
    if (minage == 0) {
        /* deep25 B-P1-9：DC/身份未知时不写 net accounts
         * （域策略以 Default Domain Policy/GPO 为准，本地写
         * 会被覆盖假收敛或改域面），MANUAL 明示。 */
        int dc = win_server_host_is_dc();
        if (dc == 0) {
            const char *wav[4];
            wav[0] = "net.exe"; wav[1] = "accounts";
            wav[2] = "/minpwage:1"; wav[3] = NULL;
            q_argv_s(t, wav, 1, ONFAIL_ABORT);
            queued++;
        } else {
            ccs_fix_skip_reason_set(
                "CIS 1.1.3 MANUAL：DC/身份未知未写 net accounts "
                "/minpwage（域面以 Default Domain Policy 为准，"
                "请在 GPO 设置最小密码期限≥1 后 gpupdate 复扫）");
            manual_left = 1;
        }
    }
    if (queued && manual_left)
        ccs_fix_skip_reason_set(
            "partial: CIS security 已排队可写行，MANUAL/audit-only "
            "剩余见 scan（不假成功）");
    if (queued) return 0;
    return manual_left ? 2 : 0;
}
static int scan_win_server_cis_network(struct findings *out)
{
    cis_scan_rows(out, CIS_NETWORK_ROWS);
    return 0;
}
static int fix_win_server_cis_network(struct txn *t)
{
    int rc = cis_fix_rows(t, CIS_NETWORK_ROWS);
    return rc < 0 ? 2 : 0;
}
static int scan_win_server_cis_system(struct findings *out)
{
    cis_scan_rows(out, CIS_SYSTEM_ROWS);
    return 0;
}
static int fix_win_server_cis_system(struct txn *t)
{
    int rc = cis_fix_rows(t, CIS_SYSTEM_ROWS);
    return rc < 0 ? 2 : 0;
}
static int scan_win_server_cis_components(struct findings *out)
{
    cis_scan_rows(out, CIS_COMPONENTS_ROWS);
    findings_add(out, F_PASS,
                 "INFO：19.x 用户策略写当前用户 HKCU；域环境应以"
                 "用户配置 GPO 下发到全部用户，本地写入只覆盖"
                 "当前账户");
    return 0;
}
static int fix_win_server_cis_components(struct txn *t)
{
    int rc = cis_fix_rows(t, CIS_COMPONENTS_ROWS);
    return rc < 0 ? 2 : 0;
}

/* ---- 17.x 高级审计全表 ---- */
static int scan_win_server_cis_audit(struct findings *out)
{
    int dc = win_server_host_is_dc();
    char *text = auditpol_text_s();
    if (!text) {
        findings_add(out, F_UNSUPPORTED,
                     "auditpol /get 执行失败，无法判定 CIS 17.x "
                     "高级审计策略");
        return 0;
    }
    for (int i = 0; CIS_AUDIT_ROWS[i].cis; i++) {
        const struct cis_audit_row *row = &CIS_AUDIT_ROWS[i];
        if (row->dc_only && dc == 0) {
            findings_add(out, F_PASS,
                         "INFO：CIS %s Audit %s 为 DC 面，本机不适用",
                         row->cis, row->subcat);
            continue;
        }
        if (row->dc_only && dc < 0) {
            findings_add(out, F_WARN,
                         "CIS %s Audit %s 为 DC 面，无法判定本机 "
                         "DC/成员身份，请人工核查",
                         row->cis, row->subcat);
            continue;
        }
        int v = win_server_cis_audit_verdict(text, row->subcat,
                                             row->need_success,
                                             row->need_failure);
        if (v == 0)
            findings_add(out, F_PASS,
                         "CIS %s Audit %s 已记录%s", row->cis,
                         row->subcat,
                         row->need_success && row->need_failure
                             ? "成功+失败"
                             : row->need_success ? "成功" : "失败");
        else if (v == 1)
            findings_add(out, F_FAIL,
                         "CIS %s Audit %s 未记录%s（目标：记录%s；手动：组策略 "
                         "计算机配置→Windows 设置→安全设置→高级审计策略配置→"
                         "系统审核策略 对应子类别勾选，或 auditpol /set "
                         "/subcategory:\"%s\"%s）", row->cis,
                         row->subcat,
                         row->need_success && row->need_failure
                             ? "成功+失败"
                             : row->need_success ? "成功" : "失败",
                         row->need_success && row->need_failure
                             ? "成功+失败"
                             : row->need_success ? "成功" : "失败",
                         row->subcat,
                         row->need_success && row->need_failure
                             ? " /success:enable /failure:enable"
                             : row->need_success ? " /success:enable"
                                                 : " /failure:enable");
        else
            findings_add(out, F_WARN,
                         "CIS %s Audit %s 未在 auditpol 输出中找到"
                         "（本地化输出？），请人工核查",
                         row->cis, row->subcat);
    }
    free(text);
    return 0;
}

static int fix_win_server_cis_audit(struct txn *t)
{
    int dc = win_server_host_is_dc();
    char *text = auditpol_text_s();
    if (!text) {
        /* deep15 P2-3: unreadable auditpol = no blind write */
        ccs_fix_skip_reason_set("auditpol unreadable; no blind audit write (MANUAL)");
        return 2;
    }
    int pending = 0, manual_bad = 0;
    for (int i = 0; CIS_AUDIT_ROWS[i].cis; i++) {
        const struct cis_audit_row *row = &CIS_AUDIT_ROWS[i];
        if (row->dc_only && dc == 0) continue;
        if (row->dc_only && dc < 0) { manual_bad++; continue; }
        int v = win_server_cis_audit_verdict(text, row->subcat,
                                             row->need_success,
                                             row->need_failure);
        /* deep36 A-P1：子类别未找到（本地化）不盲写英文名 */
        if (v < 0) manual_bad++;
        else if (v != 0) pending++;
    }
    if (pending == 0) {
        free(text);
        if (manual_bad) {
            ccs_fix_skip_reason_set(
                "partial: audit subcategories not found (localized "
                "auditpol) or DC identity unknown; MANUAL");
            return 2;
        }
        return 0; /* 全达标不报未修复 */
    }
    /* 先备份审计策略再改（与 win_server_audit_advanced 同口径） */
    q_auditpol_backup(t);
    for (int i = 0; CIS_AUDIT_ROWS[i].cis; i++) {
        const struct cis_audit_row *row = &CIS_AUDIT_ROWS[i];
        if (row->dc_only && dc != 1) continue;
        if (text &&
            win_server_cis_audit_verdict(text, row->subcat,
                                         row->need_success,
                                         row->need_failure) != 1)
            continue; /* 达标或未找到（本地化）不盲写 */
        char *sub = str_fmt("/subcategory:%s", row->subcat);
        /* 只启用 CIS 要求项，不关掉已有的更严记录（双开保留） */
        const char *av[6];
        int ai = 0;
        av[ai++] = "auditpol.exe"; av[ai++] = "/set"; av[ai++] = sub;
        if (row->need_success) av[ai++] = "/success:enable";
        if (row->need_failure) av[ai++] = "/failure:enable";
        av[ai] = NULL;
        q_argv_s(t, av, 1, ONFAIL_ABORT);
        free(sub);
    }
    free(text);
    if (manual_bad)
        ccs_fix_skip_reason_set(
            "partial: audit subcategories not found (localized "
            "auditpol) or DC identity unknown; MANUAL");
    return 0;
}

/* ---- 2.2 用户权限分配全表（audit-only/MANUAL） ----
 * 移除权限可能断服务账户/DC 功能，且域面由 GPO 下发：只审计
 * 明示，不自动写。scan 经 secedit 导出 USER_RIGHTS 解析。 */
static const char *cis_rights_script(void)
{
    return "$f=[IO.Path]::Combine([IO.Path]::GetTempPath(),"
           "[IO.Path]::GetRandomFileName()+'.inf');"
           "try{& secedit.exe /export /cfg $f /areas USER_RIGHTS "
           "/quiet|Out-Null;"
           "if($LASTEXITCODE -ne 0){'SECEDIT_FAIL=1'}else{"
           "$b=[IO.File]::ReadAllBytes($f);"
           "$t=[Text.Encoding]::Unicode.GetString($b);"
           "foreach($line in ($t -split \"`r?`n\")){"
           "if($line -match '^\\s*(Se\\w+)\\s*=\\s*(.*)$'){"
           "'PRIV='+$Matches[1]+'|'+$Matches[2].Trim()}}}}"
           "finally{Remove-Item -LiteralPath $f -Force "
           "-ErrorAction SilentlyContinue}";
}

static int holders_has_sid(const char *holders, const char *sid)
{
    if (!holders || !sid) return 0;
    size_t sl = strlen(sid);
    const char *p = holders;
    while ((p = strcasestr(p, sid)) != NULL) {
        int before_ok = p == holders || p[-1] == ',' || p[-1] == '*' ||
                        p[-1] == ' ';
        char after = p[sl];
        int after_ok = !after || after == ',' || after == ' ';
        if (before_ok && after_ok) return 1;
        p += sl;
    }
    return 0;
}

/* bx: Deny (mode 1) rows require EVERY allowed SID present
 * (MS network: Guests+114, MS remote interactive: Guests+113).
 * Scan/fix previously only checked/appended Guests 546, so a
 * row holding 546 but missing 113/114 fell to MANUAL and the
 * append script never added them. Returns missing count and
 * writes the missing SID csv (holders NULL = all missing). */
static int deny_missing_sids(const char *holders,
                             const char *allowed_csv,
                             char *out, size_t outsz)
{
    if (out && outsz) out[0] = '\0';
    struct strvec allowed = {0};
    cis_csv_tokens(allowed_csv, &allowed);
    int missing = 0;
    for (size_t i = 0; i < allowed.n; i++) {
        if (holders && holders_has_sid(holders, allowed.v[i]))
            continue;
        /* name-form holder (secedit may export names) counts too */
        if (holders) {
            struct strvec hv = {0};
            cis_csv_tokens(holders, &hv);
            int found = 0;
            for (size_t j = 0; j < hv.n; j++)
                if (strcasecmp(rights_normalize(hv.v[j]),
                               allowed.v[i]) == 0)
                    found = 1;
            sv_free(&hv);
            if (found) continue;
        }
        missing++;
        if (out && outsz) {
            size_t l = strlen(out);
            snprintf(out + l, outsz - l, "%s%s",
                     l ? "," : "", allowed.v[i]);
        }
    }
    sv_free(&allowed);
    return missing;
}

extern const char *ccs_scenario_operator_user(void);
/* CIS rights 违规持有者分类：mode0 行中不在允许集、非豁免的
 * 持有者计数；其中可自动收回（本地普通用户，画像
 * auto_revoke_nonadmin 开门）计数写入 *removable_out，
 * 保留持有者 CSV（malloc'd）写入 *kept_out（可为 NULL）。 */
static int cis_rights_violations(const char *holders_csv,
                                 const char *allowed_csv,
                                 int auto_gate,
                                 const struct win_e_holder_ctx *ctx,
                                 int ctx_ok, int *removable_out,
                                 char **kept_out)
{
    struct strvec holders = {0}, allowed = {0};
    cis_csv_tokens(holders_csv, &holders);
    cis_csv_tokens(allowed_csv, &allowed);
    struct sbuf kept;
    sb_init(&kept);
    int bad = 0, removable = 0, kept_n = 0;
    for (size_t j = 0; j < holders.n; j++) {
        const char *h = holders.v[j];
        int ok = 0;
        for (size_t i = 0; i < allowed.n; i++)
            if (strcasecmp(rights_normalize(h),
                           rights_normalize(allowed.v[i])) == 0)
                ok = 1;
        if (!ok && win_e_holder_exempt(h)) ok = 1;
        int rem = 0;
        if (!ok) {
            bad++;
            if (auto_gate &&
                ((ctx_ok && win_e_holder_auto_revocable(
                      h, ctx, ccs_scenario_operator_user())) ||
                 win_e_holder_scenario_revocable(h))) {
                rem = 1;
                removable++;
            }
        }
        if (!rem) {
            if (kept_n) sb_add(&kept, ",");
            sb_add(&kept, h);
            kept_n++;
        }
    }
    sv_free(&holders);
    sv_free(&allowed);
    if (removable_out) *removable_out = removable;
    if (kept_out) *kept_out = kept.buf ? kept.buf : xstrdup("");
    else sb_free(&kept);
    return bad;
}

static int scan_win_server_cis_rights(struct findings *out)
{
    int dc = win_server_host_is_dc();
    EngResult r = run_ps_static(cis_rights_script());
    if (r.rc != 0 || !r.out || r.truncated || find_ci(r.out, "SECEDIT_FAIL")) {
        findings_add(out, F_UNSUPPORTED,
                     "secedit 导出用户权限分配失败/输出截断，无法判定 CIS "
                     "2.2（请人工 secedit /export /areas "
                     "USER_RIGHTS 核查）");
        eng_result_free(&r);
        return 0;
    }
    int auto_gate = win_e_auto_revoke_enabled("win_server_cis_user_rights");
    struct win_e_holder_ctx hctx;
    memset(&hctx, 0, sizeof(hctx));
    int ctx_ok = dc == 0 && auto_gate && win_e_collect_holder_ctx(&hctx) == 0;
    for (int i = 0; CIS_RIGHT_ROWS[i].cis; i++) {
        const struct cis_right_row *row = &CIS_RIGHT_ROWS[i];
        int ap = cis_scope_applies(row->scope, dc);
        if (ap == 0) {
            findings_add(out, F_PASS,
                         "INFO：CIS %s %s 为%s面，本机不适用",
                         row->cis, row->privilege,
                         row->scope == CIS_DC ? "DC" : "成员服务器");
            continue;
        }
        if (ap < 0) {
            findings_add(out, F_WARN,
                         "CIS %s %s：无法判定 DC/成员身份，请人工核查",
                         row->cis, row->privilege);
            continue;
        }
        /* deep15 P1-3 dynamic holders (no truncation); a missing
         * line is unknown (default holders unproven), not empty */
        char *holders = NULL;
        int found = 0, n = 0;
        char **lines = split_lines(r.out, &n);
        size_t plen = strlen(row->privilege);
        for (int j = 0; j < n; j++) {
            char *tline = trim(lines[j]);
            if (strncasecmp(tline, "PRIV=", 5) != 0) continue;
            if (strncasecmp(tline + 5, row->privilege, plen) != 0)
                continue;
            if (tline[5 + plen] != '|') continue;
            free(holders);
            holders = xstrdup(tline + 5 + plen + 1);
            found = 1;
        }
        free_lines(lines, n);
        if (!found) {
            /* deep16: Deny rows missing line = Guests not granted,
             * auto-appendable; others MANUAL verify. */
            if (row->mode == 1)
                findings_add(out, dc != 0 ? F_MANUAL : F_FAIL,
                             dc != 0
                             ? "CIS %s %s 未在导出中（Deny 必需 SID [%s] 未授予；"
                               "MANUAL：DC/身份未知 fix 不本地写，经 GPO 追加后 gpupdate 复扫）"
                             : "CIS %s %s 未在导出中（Deny 必需 SID [%s] 未授予；"
                               "fix 备份后追加，不移除任何持有者）",
                             row->cis, row->privilege, row->allowed);
            else
                findings_add(out, F_MANUAL,
                             "CIS %s %s not in secedit export; default "
                             "holders unproven, MANUAL verify",
                             row->cis, row->privilege);
            continue;
        }
        int v = win_server_cis_rights_verdict(
            holders ? holders : "", row->allowed, row->mode);
        int removable = 0;
        int violations = row->mode == 0
            ? cis_rights_violations(holders ? holders : "", row->allowed,
                                    auto_gate, &hctx, ctx_ok,
                                    &removable, NULL)
            : 0;
        if (row->mode == 0 && violations == 0) v = 0;
        char miss[256] = "";
        int nmiss = row->mode == 1
            ? deny_missing_sids(holders, row->allowed,
                                miss, sizeof(miss)) : 0;
        if (v == 0) {
            char hbuf[2048];
            win_server_sid_annotate(holders ? holders : "", hbuf, sizeof(hbuf));
            findings_add(out, F_PASS,
                         "CIS %s %s 持有者 [%s] 符合 CIS 允许集",
                         row->cis, row->privilege, hbuf);
        }
        else if (row->mode == 1 && nmiss > 0) {
            findings_add(out, dc != 0 ? F_MANUAL : F_FAIL,
                         dc != 0
                         ? "CIS %s %s 持有者 [%s] 缺 Deny 必需 SID [%s]"
                           "（MANUAL：DC/身份未知 fix 不本地写，经 GPO 追加后 gpupdate 复扫）"
                         : "CIS %s %s 持有者 [%s] 缺 Deny 必需 SID [%s]"
                           "（fix 备份后逐个追加，不移除任何持有者）",
                         row->cis, row->privilege,
                         holders ? holders : "", miss);
        }
        else if (row->mode == 0 && removable > 0) {
            char hbuf[2048], abuf[1024];
            win_server_sid_annotate(holders ? holders : "", hbuf, sizeof(hbuf));
            win_server_sid_annotate(row->allowed, abuf, sizeof(abuf));
            findings_add(out, F_FAIL,
                         "CIS %s %s 持有者 [%s] 不符合 CIS 允许集 [%s]；"
                         "其中 %d 个基线外本地普通用户 fix 备份后自动收回"
                         "（画像 auto_revoke_nonadmin）%s",
                         row->cis, row->privilege, hbuf, abuf, removable,
                         removable < violations
                             ? "，其余管理员/组/服务/域/未知持有者 MANUAL"
                             : "");
        } else {
            /* deep19 P2-18：SID 附名字，手动改组策略不用逐个翻译 */
            char hbuf[2048], abuf[1024];
            win_server_sid_annotate(holders ? holders : "", hbuf, sizeof(hbuf));
            win_server_sid_annotate(row->allowed, abuf, sizeof(abuf));
            findings_add(out, F_MANUAL,
                         "CIS %s %s 持有者 [%s] 不符合 CIS 允许集 "
                         "[%s]（MANUAL：GPMC→计算机配置→Windows 设置→安全设置→"
                         "本地策略→用户权限分配 对应项人工调整，移除前"
                         "确认服务账户/DC 依赖，改后 gpupdate /force 复扫）",
                         row->cis, row->privilege, hbuf, abuf);
        }
        free(holders);
    }
    win_e_free_holder_ctx(&hctx);
    eng_result_free(&r);
    return 0;
}

static int fix_win_server_cis_rights(struct txn *t)
{
    /* deep16 Deny Guests append-only + 89pts 同类：非 Deny 行
     * 基线外本地普通用户持有者在画像 auto_revoke_nonadmin 开门
     * 时自动收回（管理员/组/服务/域/未知不摘，MANUAL）。
     * Export first (backup + manifest note). */
    int dc = win_server_host_is_dc();
    EngResult r = run_ps_static(cis_rights_script());
    if (r.rc != 0 || !r.out || r.truncated ||
        find_ci(r.out, "SECEDIT_FAIL")) {
        eng_result_free(&r);
        ccs_fix_skip_reason_set(
            "partial: secedit USER_RIGHTS unreadable; no blind write (MANUAL)");
        return 2;
    }
    int auto_gate = win_e_auto_revoke_enabled("win_server_cis_user_rights");
    struct win_e_holder_ctx hctx;
    memset(&hctx, 0, sizeof(hctx));
    int ctx_ok = auto_gate && dc == 0 &&
                 win_e_collect_holder_ctx(&hctx) == 0;
    struct sbuf want, revoke;
    sb_init(&want);
    sb_init(&revoke);
    int need = 0, manual_bad = 0;
    for (int i = 0; CIS_RIGHT_ROWS[i].cis; i++) {
        const struct cis_right_row *row = &CIS_RIGHT_ROWS[i];
        int ap = cis_scope_applies(row->scope, dc);
        if (ap < 0) { manual_bad++; continue; }
        if (ap != 1) continue;
        char *holders = NULL;
        int found = 0, n = 0;
        char **lines = split_lines(r.out, &n);
        size_t plen = strlen(row->privilege);
        for (int j = 0; j < n; j++) {
            char *tl = trim(lines[j]);
            if (strncasecmp(tl, "PRIV=", 5) != 0) continue;
            if (strncasecmp(tl + 5, row->privilege, plen) != 0) continue;
            if (tl[5 + plen] != '|') continue;
            free(holders);
            holders = xstrdup(tl + 5 + plen + 1);
            found = 1;
        }
        free_lines(lines, n);
        if (row->mode == 1) {
            /* bx: append every missing required SID (546 and,
             * on MS rows, 113/114), not Guests only. */
            if (!found ||
                deny_missing_sids(holders, row->allowed,
                                  NULL, 0) > 0) {
                need++;
                sb_addf(&want, "$want['%s']='%s';", row->privilege,
                        row->allowed);
            } else if (win_server_cis_rights_verdict(
                           holders ? holders : "", row->allowed,
                           row->mode) != 0)
                manual_bad++;
        } else if (!found)
            manual_bad++;
        else {
            int removable = 0;
            char *kept = NULL;
            int violations = cis_rights_violations(
                holders ? holders : "", row->allowed, auto_gate,
                &hctx, ctx_ok, &removable, &kept);
            if (removable > 0) {
                need++;
                char *esc = ps_sq_escape_s(kept ? kept : "");
                sb_addf(&revoke, "$revoke['%s']='%s';",
                        row->privilege, esc);
                free(esc);
            }
            if (violations > removable) manual_bad++;
            free(kept);
        }
        free(holders);
    }
    win_e_free_holder_ctx(&hctx);
    eng_result_free(&r);
    if (manual_bad)
        ccs_fix_skip_reason_set(
            "partial: some user-rights holders remain MANUAL "
            "(admin/group/service/domain/unknown, see scan)");
    /* deep36 A-P2：全达标 0；MANUAL 剩余无排队 2 */
    if (!need) { sb_free(&want); sb_free(&revoke); return manual_bad ? 2 : 0; }
    /* deep43 A-P2-12: DC/unknown user-rights via GPO only */
    if (dc != 0) {
        sb_free(&want);
        sb_free(&revoke);
        ccs_fix_skip_reason_set(
            "MANUAL: DC/unknown identity, secedit USER_RIGHTS "
            "not configured locally; set Deny rights via "
            "Default Domain Controllers Policy/GPO then "
            "gpupdate and rescan");
        return 2;
    }
    char *tmp = win_backup_temp_dir49();
    char rnd[25];
    if (!tmp || ccs_random_hex(rnd, 24) != 0) {
        free(tmp);
        sb_free(&want);
        sb_free(&revoke);
        ccs_fix_skip_reason_set(
            "MANUAL: secedit backup temp dir unavailable "
            "(USERPROFILE invalid), not configuring blind");
        return 2;
    }
    char *bak = str_fmt("%s\\ccs-secedit-rights-%s.bak.inf",
                        tmp, rnd);
    free(tmp);
    char *ebak = ps_sq_escape_s(bak);
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "$ErrorActionPreference='Stop';$bak='%s';"
                 "$cfg=$bak+'.new.inf';$db=$bak+'.sdb';"
                 "if((Test-Path $bak) -or (Test-Path $cfg) -or (Test-Path $db)){throw 'secedit backup/cfg/db exists'};"
                 "secedit.exe /export /cfg $bak /areas USER_RIGHTS /quiet|Out-Null;"
                 "if($LASTEXITCODE -ne 0){throw 'secedit export backup failed'};"
                 "$fi=Get-Item -LiteralPath $bak;"
                 "if($fi.Length -le 0){throw 'secedit backup empty'};"
                 "$b=[IO.File]::ReadAllBytes($bak);"
                 "$t=[Text.Encoding]::Unicode.GetString($b);"
                 "if($t -notmatch 'Privilege Rights'){throw 'secedit backup unparseable'};"
                 "$want=@{};$revoke=@{};", ebak);
    sb_add(&sb, want.buf ? want.buf : "");
    sb_free(&want);
    sb_add(&sb, revoke.buf ? revoke.buf : "");
    sb_free(&revoke);
    sb_add(&sb,
        "$lines=$t -split '`r?`n';$in=$false;$out=@();$seen=@{};"
        "foreach($l in $lines){"
        "if($l -match '^\\[Privilege Rights\\]'){$in=$true;$out+=$l;continue};"
        "if($l -match '^\\['){if($in){foreach($k in $want.Keys){"
        "if(-not $seen[$k]){$sids=($want[$k] -split ','|ForEach-Object{'*'+$_}) -join ',';"
        "$out+=($k+' = '+$sids)}}};$in=$false;$out+=$l;continue};"
        "if($in -and $l -match '^\\s*(Se\\w+)\\s*=\\s*(.*)$'){"
        "$n=$Matches[1];$cur=$Matches[2].Trim();"
        "if($revoke.ContainsKey($n)){$out+=($n+' = '+$revoke[$n]);continue};"
        "if($want.ContainsKey($n)){$seen[$n]=$true;"
        "foreach($sid in ($want[$n] -split ',')){"
        "if($cur -notmatch [regex]::Escape($sid)){"
        "if($cur){$cur=$cur+',*'+$sid}else{$cur='*'+$sid}}};"
        "$out+=($n+' = '+$cur);continue}};"
        "$out+=$l};"
        "if($in){foreach($k in $want.Keys){"
        "if(-not $seen[$k]){$sids=($want[$k] -split ','|ForEach-Object{'*'+$_}) -join ',';"
        "$out+=($k+' = '+$sids)}}};"
        "[IO.File]::WriteAllText($cfg,($out -join '`r`n'),[Text.Encoding]::Unicode);"
        "secedit.exe /configure /db $db /cfg $cfg /areas USER_RIGHTS /quiet|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'secedit configure failed'};"
        "'SECEDIT_BACKUP='+$bak");
    q_ps_s(t, sb.buf ? sb.buf : "", 1);
    sb_free(&sb);
    char *note = str_fmt("secedit USER_RIGHTS backup: %s "
                         "(secedit /configure /cfg <backup> to restore)", bak);
    txn_queue_manifest_note(t, "win-secedit-backup", note);
    free(note);
    free(ebak);
    free(bak);
    return 0;
}

/* 行数访问器（自检断言用） */
int win_server_cis_row_count(const char *check_id)
{
    const struct cis_row *rows = NULL;
    if (!check_id) return -1;
    if (strcmp(check_id, "win_server_cis_security_options") == 0)
        rows = CIS_SECURITY_ROWS;
    else if (strcmp(check_id, "win_server_cis_network_policy") == 0)
        rows = CIS_NETWORK_ROWS;
    else if (strcmp(check_id, "win_server_cis_system_policy") == 0)
        rows = CIS_SYSTEM_ROWS;
    else if (strcmp(check_id, "win_server_cis_components_policy") == 0)
        rows = CIS_COMPONENTS_ROWS;
    else if (strcmp(check_id, "win_server_cis_audit_full") == 0) {
        int n = 0;
        while (CIS_AUDIT_ROWS[n].cis) n++;
        return n;
    } else if (strcmp(check_id, "win_server_cis_user_rights") == 0) {
        int n = 0;
        while (CIS_RIGHT_ROWS[n].cis) n++;
        return n;
    } else
        return -1;
    int n = 0;
    while (rows[n].cis) n++;
    return n;
}

/* deep16 B-P1-4: normalized CIS registry row accessor for
 * cross-table (Win11 vs Server) same-CIS diff in selftest. */
int win_server_cis_reg_row_at(const char *check_id, int idx,
                              struct win_server_cis_reg_row *out)
{
    const struct cis_row *rows = NULL;
    if (!check_id || !out || idx < 0) return -1;
    if (strcmp(check_id, "win_server_cis_security_options") == 0)
        rows = CIS_SECURITY_ROWS;
    else if (strcmp(check_id, "win_server_cis_network_policy") == 0)
        rows = CIS_NETWORK_ROWS;
    else if (strcmp(check_id, "win_server_cis_system_policy") == 0)
        rows = CIS_SYSTEM_ROWS;
    else if (strcmp(check_id, "win_server_cis_components_policy") == 0)
        rows = CIS_COMPONENTS_ROWS;
    else return -1;
    int n = 0;
    while (rows[n].cis) n++;
    if (idx >= n) return -1;
    out->cis = rows[idx].cis;
    out->key = rows[idx].key;
    out->name = rows[idx].name;
    out->target = rows[idx].target;
    out->sz = rows[idx].sz;
    out->audit = rows[idx].audit_only;
    out->mode = rows[idx].mode;
    out->scope = rows[idx].scope;
    out->target2 = rows[idx].target2;
    out->target3 = rows[idx].target3;
    out->scenario_tag = rows[idx].scenario_tag;
    out->multi_kind = rows[idx].multi_kind;
    return 0;
}

/* ================= 注册表 ================= */
const struct check_item windows_server_checks[] = {
    {"win_server_role_baseline",  "服务器角色基线",           "system",   RISK_MED,  scan_win_server_role_baseline,  fix_win_server_role_baseline},
    {"win_server_role_services",  "角色必需服务正向验证",     "services", RISK_HIGH, scan_win_server_role_services,  fix_win_server_role_services},
    {"win_server_role_hardening", "服务器角色加固审计",       "security", RISK_HIGH, scan_win_server_role_hardening, fix_win_server_role_hardening},
    {"win_server_dc_policy",      "域密码与 Kerberos 策略",   "accounts", RISK_HIGH, scan_win_server_dc_policy,      fix_win_server_dc_policy},
    {"win_server_ldap_hardening", "LDAP/Netlogon/NTLM 加固",  "network",  RISK_HIGH, scan_win_server_ldap,           fix_win_server_ldap},
    {"win_server_sysvol_guard",   "SYSVOL/NETLOGON 保护",     "files",    RISK_HIGH, scan_win_server_sysvol,         fix_win_server_sysvol},
    {"win_server_priv_groups",    "域特权组最小化",           "accounts", RISK_HIGH, scan_win_server_priv_groups,    fix_win_server_priv_groups},
    {"win_server_fw_default_inbound", "防火墙默认入站阻止",   "network",  RISK_MED,  scan_win_server_fw_default,     fix_win_server_fw_default},
    {"win_server_audit_advanced", "高级审计与 PS 转录",       "logging",  RISK_MED,  scan_win_server_audit_advanced, fix_win_server_audit_advanced},
    {"win_server_prohibited_apps", "服务器禁用软件清单",      "files",    RISK_HIGH, scan_win_server_prohibited_apps, fix_win_server_prohibited_apps},
    {"win_server_service_hardening", "服务器服务加固",        "services", RISK_MED,  scan_win_server_service_hardening, fix_win_server_service_hardening},
    {"win_server_domain_users",   "域用户基线",               "accounts", RISK_HIGH, scan_win_server_domain_users,   fix_win_server_domain_users},
    {"win_server_dns_dhcp",       "DNS/DHCP 角色加固",        "network",  RISK_MED,  scan_win_server_dns_dhcp,       fix_win_server_dns_dhcp},
    {"win_server_cis_security_options", "CIS 安全选项策略",   "security", RISK_MED,  scan_win_server_cis_security,   fix_win_server_cis_security},
    {"win_server_cis_network_policy",   "CIS 网络策略",       "network",  RISK_MED,  scan_win_server_cis_network,    fix_win_server_cis_network},
    {"win_server_cis_system_policy",    "CIS 系统策略",       "security", RISK_MED,  scan_win_server_cis_system,     fix_win_server_cis_system},
    {"win_server_cis_components_policy","CIS 组件与用户策略", "security", RISK_LOW,  scan_win_server_cis_components, fix_win_server_cis_components},
    {"win_server_cis_audit_full",       "CIS 高级审计全表",   "logging",  RISK_MED,  scan_win_server_cis_audit,      fix_win_server_cis_audit},
    {"win_server_cis_user_rights",      "CIS 用户权限分配",   "accounts", RISK_HIGH, scan_win_server_cis_rights,     fix_win_server_cis_rights},
};
const int windows_server_checks_count = (int)(sizeof(windows_server_checks) / sizeof(windows_server_checks[0]));
