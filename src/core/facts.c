/* facts.c — 通用事实层（v3 M1，设计文档 §3.1.2 / §4.1）。
 * 事实值一律去引号、trim。os-release 解析不依赖已不存在的
 * src/vendor/linux/distro.c：本层直接解析 /etc/os-release。
 * 平台事实取 eng_probe()（运行时探测，与 APE 多平台分派一致）。
 */
#include "facts.h"

#include "../util.h"
#include "../engine/engine.h"
#include "../engine/winutil.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifndef _WIN32
#include <sys/utsname.h>
#endif

/* ---- 键值表 ---- */

void facts_put(struct fact_set *fs, const char *key, const char *value)
{
    if (!fs || !key || !*key || !value) return;
    for (int i = 0; i < fs->n; i++) {
        if (strcmp(fs->entries[i].key, key) == 0) {
            free(fs->entries[i].value);
            fs->entries[i].value = xstrdup(value);
            return;
        }
    }
    if (fs->n == fs->cap) {
        int ncap = fs->cap ? fs->cap * 2 : 16;
        fs->entries = xrealloc(fs->entries, (size_t)ncap * sizeof(*fs->entries));
        fs->cap = ncap;
    }
    fs->entries[fs->n].key = xstrdup(key);
    fs->entries[fs->n].value = xstrdup(value);
    fs->n++;
}

struct fact_set *facts_new_empty(void)
{
    struct fact_set *fs = xmalloc(sizeof(*fs));
    memset(fs, 0, sizeof(*fs));
    return fs;
}

const char *fact_get(const struct fact_set *fs, const char *key)
{
    if (!fs || !key) return NULL;
    for (int i = 0; i < fs->n; i++) {
        if (strcmp(fs->entries[i].key, key) == 0) return fs->entries[i].value;
    }
    return NULL;
}

void facts_free(struct fact_set *fs)
{
    if (!fs) return;
    for (int i = 0; i < fs->n; i++) {
        free(fs->entries[i].key);
        free(fs->entries[i].value);
    }
    free(fs->entries);
    free(fs);
}

/* ---- os-release 解析 ---- */

/* 根前缀：与 custom.c rooted() 同语义（ccs_audit_root 闸门，只在
 * selftest 显式启用后生效）；相对路径不加前缀。 */
static char *facts_rooted(const char *path)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(path);
    if (path[0] != '/') return xstrdup(path);
    return str_fmt("%s%s", root, path);
}

/* 去一对匹配的外层引号（单/双均可）；双引号内只处理 \\ 与 \" 两个
 * 最常见的 os-release 转义，其余反斜杠序列原样保留。返回 malloc'd。 */
static char *unquote_value(const char *v)
{
    size_t len = strlen(v);
    if (len >= 2 &&
        ((v[0] == '"' && v[len - 1] == '"') ||
         (v[0] == '\'' && v[len - 1] == '\''))) {
        int dbl = (v[0] == '"');
        char *out = xmalloc(len - 1); /* 去掉两侧引号后最长 len-2 + NUL */
        size_t j = 0;
        for (size_t i = 1; i + 1 < len; i++) {
            if (dbl && v[i] == '\\' && i + 2 < len &&
                (v[i + 1] == '"' || v[i + 1] == '\\' ||
                 v[i + 1] == '$' || v[i + 1] == '`')) {
                out[j++] = v[i + 1];
                i++;
            } else {
                out[j++] = v[i];
            }
        }
        out[j] = '\0';
        return out;
    }
    return xstrdup(v);
}

/* 解析一整份 os-release 文本：每行 KEY=VALUE；键只接受 [A-Za-z0-9_]+，
 * 存为 os_release.<小写键名>。空行、# 注释、坏行跳过。 */
static void parse_os_release(struct fact_set *fs, const char *text)
{
    char *copy = xstrdup(text);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t || *t == '#') continue;
        char *eq = strchr(t, '=');
        if (!eq || eq == t) continue;
        *eq = '\0';
        char *key = trim(t);
        char *val = trim(eq + 1);
        /* 键字符集校验：非法键整行跳过，不进事实表 */
        int ok = 1;
        for (const char *p = key; *p; p++) {
            if (!isalnum((unsigned char)*p) && *p != '_') { ok = 0; break; }
        }
        if (!ok) continue;
        char *v = unquote_value(val);
        /* 值再 trim 一次：引号外残留空白（如 ID="x" 后的空格）不应进事实 */
        char *vt = trim(v);
        char *lkey = xstrdup(key);
        for (char *p = lkey; *p; p++) *p = (char)tolower((unsigned char)*p);
        char *fkey = str_fmt("os_release.%s", lkey);
        facts_put(fs, fkey, vt);
        free(fkey);
        free(lkey);
        free(v);
    }
    free(copy);
}

/* ---- 平台事实（eng_probe 映射） ---- */

static const char *os_name_str(OsKind os)
{
    switch (os) {
    case OS_LINUX: return "Linux";
    case OS_WINDOWS: return "Windows";
    case OS_FREEBSD: return "FreeBSD";
    case OS_OPENBSD: return "OpenBSD";
    case OS_NETBSD: return "NetBSD";
    default: return "Other";
    }
}

static const char *pkg_mgr_str(PkgMgr pkg)
{
    switch (pkg) {
    case PKG_APT: return "apt";
    case PKG_DNF: return "dnf";
    case PKG_PACMAN: return "pacman";
    case PKG_ZYPPER: return "zypper";
    case PKG_APK: return "apk";
    case PKG_PKG: return "pkg";
    case PKG_PKG_ADD: return "pkg_add";
    case PKG_PKGSRC: return "pkgsrc";
    default: return "none";
    }
}

static const char *svc_mgr_str(ServiceMgrKind svc)
{
    switch (svc) {
    case SVC_SYSTEMD: return "systemd";
    case SVC_OPENRC: return "openrc";
    case SVC_RCD: return "rc.d";
    default: return "none";
    }
}

static const char *fw_str(FirewallKind fw)
{
    switch (fw) {
    case FW_UFW: return "ufw";
    case FW_FIREWALLD: return "firewalld";
    case FW_NFT: return "nft";
    case FW_PF: return "pf";
    default: return "none";
    }
}

/* ---- Windows 事实（M3S；仅 Windows 宿主采集） ---- */

/* 去行尾空白（含 CRLF 的 \r）：原地截断。 */
static void win_trim_tail(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' ||
                     s[n - 1] == '\n'))
        s[--n] = '\0';
}

/* reg.exe query 单值：解析 "名 / 类型 / 数据" 值行（与
 * vendor/windows/checks.c 的 reg_query_value 同口径；本层不依赖
 * vendor 代码，故各写一份小解析器）。成功返回 0 并填 data_out；
 * 工具失败/值不存在返回 -1（调用方只缺失对应键）。
 * D4-S9：值名按前缀精确匹配（名后须为空白分隔），不再按空白切 token0——
 * 旧实现在值名含空格时把名的第一段当 token0，会错配到同前缀的另一值。 */
static int win_reg_query_value(const char *key, const char *name,
                               char *data_out, size_t dsz)
{
    const char *av[6];
    av[0] = "reg.exe";
    av[1] = "query";
    av[2] = key;
    av[3] = "/v";
    av[4] = name;
    av[5] = NULL;
    EngResult r = eng_shell_argv(av);
    if (r.rc != 0 || !r.out) {
        eng_result_free(&r);
        return -1;
    }
    int rc = -1;
    char *copy = xstrdup(r.out);
    char *save = NULL;
    size_t nlen = strlen(name);
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        win_trim_tail(line);
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        if (strncmp(p, "HKEY_", 5) == 0) continue; /* 键路径回显行 */
        /* 值名前缀精确匹配：名后必须是空白（防 "ProductName" 命中
         * "ProductName2" 之类同前缀值） */
        if (strncasecmp(p, name, nlen) != 0) continue;
        if (p[nlen] != ' ' && p[nlen] != '\t') continue;
        const char *q = p + nlen;
        while (*q == ' ' || *q == '\t') q++;
        if (!*q) continue; /* 有值名无类型/数据：不是有效值行 */
        while (*q && *q != ' ' && *q != '\t') q++; /* 跳过类型 token */
        while (*q == ' ' || *q == '\t') q++;
        if (!*q) continue;
        snprintf(data_out, dsz, "%s", q);
        win_trim_tail(data_out);
        rc = 0;
        break;
    }
    free(copy);
    eng_result_free(&r);
    return rc;
}

/* ProductType 归一化：WinNT→Client、ServerNT→Server、LanmanNT→Server
 *（域控制器亦为 Server 安装）；未知原值原样收录，不编造。 */
static const char *win_product_type_map(const char *raw, char *buf, size_t bsz)
{
    if (strcasecmp(raw, "WinNT") == 0) return "Client";
    if (strcasecmp(raw, "ServerNT") == 0) return "Server";
    if (strcasecmp(raw, "LanmanNT") == 0) return "Server";
    snprintf(buf, bsz, "%s", raw);
    return buf;
}

/* InstallationType 归一化："Server"→Desktop Experience（完整安装）、
 * "Server Core" 保持；未知原值原样收录。 */
static const char *win_installation_type_map(const char *raw, char *buf,
                                             size_t bsz)
{
    if (strcasecmp(raw, "Server") == 0) return "Desktop Experience";
    if (strcasecmp(raw, "Server Core") == 0) return "Server Core";
    snprintf(buf, bsz, "%s", raw);
    return buf;
}

/* 已安装角色/功能清单：一次 PowerShell -EncodedCommand 只读枚举
 *（静态脚本，无动态值；编码走 win_ps_encoded_command，与
 * vendor/windows/checks.c 的 run_ps_static 同通道）。
 * 输出两行 ROLES=<逗号串> / FEATURES=<逗号串>；任一行值为空时对应
 * 键缺席。Get-WindowsFeature 在客户端 SKU 上不存在（命令失败）→
 * 两键均缺席。成功返回 0。 */
static int win_roles_features(char *roles_out, size_t rsz, char *feats_out,
                              size_t fsz, int *truncated_out)
{
    static const char script[] =
        "$f = Get-WindowsFeature | Where-Object { $_.Installed }; "
        "'ROLES=' + (($f | Where-Object { $_.FeatureType -eq 'Role' } | "
        "Select-Object -ExpandProperty Name) -join ','); "
        "'FEATURES=' + (($f | Select-Object -ExpandProperty Name) "
        "-join ',')";
    char *enc = win_ps_encoded_command(script);
    if (!enc) return -1;
    const char *av[6];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-EncodedCommand";
    av[4] = enc;
    av[5] = NULL;
    EngResult r = eng_shell_argv(av);
    free(enc);
    if (r.rc != 0 || !r.out) {
        eng_result_free(&r);
        return -1;
    }
    int got = 0; /* bit1 ROLES bit2 FEATURES */
    if (truncated_out) *truncated_out = r.truncated;
    char *copy = xstrdup(r.out);
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        win_trim_tail(line);
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        /* deep27 B-P2-6：空值行也算采集成功（零角色与采集
         * 失败区分）；超缓冲置截断标记不静默截断 */
        if (strncmp(p, "ROLES=", 6) == 0) {
            if (strlen(p + 6) >= rsz && truncated_out)
                *truncated_out = 1;
            snprintf(roles_out, rsz, "%s", p + 6);
            got |= 1;
        } else if (strncmp(p, "FEATURES=", 9) == 0) {
            if (strlen(p + 9) >= fsz && truncated_out)
                *truncated_out = 1;
            snprintf(feats_out, fsz, "%s", p + 9);
            got |= 2;
        }
    }
    free(copy);
    eng_result_free(&r);
    return got == 3 ? 0 : -1;
}

/* Windows 事实采集（只在 Windows 宿主上调用；任一通道失败只缺失
 * 对应键）。注意：每次 facts_collect 都重新探测，不缓存；一次
 * Get-WindowsFeature 约数秒，调用方按需复用事实集。 */
static void collect_windows_facts(struct fact_set *fs)
{
    char data[256];
    char mapped[256];
    static const char cv_key[] =
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

    if (win_reg_query_value(
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions",
            "ProductType", data, sizeof(data)) == 0) {
        facts_put(fs, "windows.product_type",
                  win_product_type_map(data, mapped, sizeof(mapped)));
        /* deep14：保留 ProductType 原值与 DC 身份（LanmanNT=DC）。
         * 旧归一化把 LanmanNT 并入 Server，DC 与成员服务器不可分，
         * 本地账户 API 在 DC 上的差异守卫无从判定。 */
        facts_put(fs, "windows.product_type_raw", data);
        if (strcasecmp(data, "LanmanNT") == 0)
            facts_put(fs, "windows.is_dc", "1");
        else if (strcasecmp(data, "ServerNT") == 0 ||
                 strcasecmp(data, "WinNT") == 0)
            facts_put(fs, "windows.is_dc", "0");
    }
    if (win_reg_query_value(cv_key, "CurrentBuildNumber", data,
                            sizeof(data)) == 0) {
        facts_put(fs, "windows.build", data);
    }
    if (win_reg_query_value(cv_key, "ProductName", data, sizeof(data)) == 0) {
        facts_put(fs, "windows.caption", data);
    }
    if (win_reg_query_value(cv_key, "InstallationType", data,
                            sizeof(data)) == 0) {
        facts_put(fs, "windows.installation_type",
                  win_installation_type_map(data, mapped, sizeof(mapped)));
    }
    /* deep27 B-P2-6：64KiB 堆缓冲（旧 4096 静默截断尾部角色） */
    char *roles = xmalloc(65536);
    char *feats = xmalloc(65536);
    roles[0] = '\0';
    feats[0] = '\0';
    int roles_truncated = 0;
    if (win_roles_features(roles, 65536, feats, 65536,
                           &roles_truncated) == 0) {
        facts_put(fs, "windows.roles", roles);
        facts_put(fs, "windows.features", feats);
        if (roles_truncated)
            facts_put(fs, "windows.roles_truncated", "1");
    }
    free(roles);
    free(feats);
}

struct fact_set *facts_collect(void)
{
    struct fact_set *fs = xmalloc(sizeof(*fs));
    memset(fs, 0, sizeof(*fs));

    /* os-release：文件不存在（如 Windows）时静默跳过，只留平台事实 */
    char *osrel_path = facts_rooted("/etc/os-release");
    char *osrel = NULL;
    if (eng_read(osrel_path, &osrel, NULL) != 0) {
        free(osrel_path);
        osrel_path = facts_rooted("/usr/lib/os-release");
        eng_read(osrel_path, &osrel, NULL);
    }
    if (osrel) { parse_os_release(fs, osrel); free(osrel); }
    free(osrel_path);

    /* 平台事实一律取 eng_probe() */
    const struct eng_platform *p = eng_probe();
    facts_put(fs, "os.name", os_name_str(p->os));
    if (p->version[0]) {
        facts_put(fs, "os.version", p->version);
    } else {
        /* eng_probe 只在 Linux 填 version；其余平台用 uname release
         * 补齐（与 eng_probe 同源信息，不引入新事实源）。 */
#ifndef _WIN32
        struct utsname un;
        if (uname(&un) == 0 && un.release[0])
            facts_put(fs, "os.version", un.release);
        else
            facts_put(fs, "os.version", "");
#else
        facts_put(fs, "os.version", "");
#endif
    }
    facts_put(fs, "default_shell", p->shell[0] ? p->shell : "/bin/sh");
    facts_put(fs, "pkg_manager", pkg_mgr_str(p->pkg));
    facts_put(fs, "service_manager", svc_mgr_str(p->svc));
    facts_put(fs, "firewall_backend", fw_str(p->fw));

    /* Windows 事实只在 Windows 宿主上采集；非 Windows 宿主上
     * windows.* 键一律缺席（unknown），不伪造、不猜测。 */
    if (p->os == OS_WINDOWS) collect_windows_facts(fs);
    return fs;
}

/* ---- 按扫描缓存（M3S-B） ---- */

static struct fact_set *g_facts_cache = NULL;

struct fact_set *facts_collect_cached(void)
{
    if (!g_facts_cache) g_facts_cache = facts_collect();
    return g_facts_cache;
}

void facts_cached_release(void)
{
    facts_free(g_facts_cache);
    g_facts_cache = NULL;
}

void facts_cached_inject(struct fact_set *fs)
{
    if (!fs) return;
    facts_free(g_facts_cache);
    g_facts_cache = fs;
}
