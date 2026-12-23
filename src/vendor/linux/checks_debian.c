/* checks_debian.c — M3 cp-debian 模板差异项（v3 设计文档 §3.5）。
 *
 * 数据基础：Linux 共享 69 项 + §3.3 新增项；Debian 12 不是 Ubuntu 系，
 * 不能复用 MintUpdate/Ubuntu 源/Mint 桌面假设。本文件只含 §3.5 表格的 6 项：
 *   debian_release_identity      Debian 版本与 EOL 识别（只读）
 *   debian_security_sources      Debian 安全源形态（deb822 与 legacy sources）
 *   gdm3_security                GDM3 自动登录、Xorg/Xwayland 会话安全面
 *   debian_desktop_session_policy Debian 常见 GNOME/Xfce/KDE/LightDM 组合适用性判断
 *   debian_apparmor_enforce      enforce/complain profile 比例与关键服务 profile（只读审计）
 *   debian_network_stack         NetworkManager/ifupdown/systemd-networkd 识别（只读）
 *
 * 通则沿用 checks_v2s.c：scan 只读；fix 只排队；文件改动走 FS_* 动词
 * （整文件内容在排队期由 C 文本变换产生再 FS_WRITE，不用 sed/awk）；
 * 动态值一律 argv 步骤；路径经 RP()，沙箱根只在 selftest 内生效。
 *
 * 适用性纪律：6 项都只在 Debian 环境适用。Debian 判定复用 M1 通用 facts
 * （os_release.id == "debian"，见 src/core/facts.h），辅以
 * /etc/debian_version 存在性（要求 id_like 含 debian，避免把 Ubuntu/Mint
 * 的 Debian 血缘误认）；非 Debian 环境一律 F_UNSUPPORTED，不误报、不误修。
 * 不写 Debian 专用事实键；版本/代号均取通用 os_release.* 事实与
 * /etc/debian_version 文本。
 *
 * 与既有项的分工（不重复判定、不重复 FAIL）：
 *   - desktop_autologin 已覆盖 GDM AutomaticLoginEnable/TimedLoginEnable
 *     的自动登录扫描与修复（生效文件按发行版取：Debian 用 daemon.conf，
 *     其余用 custom.conf）；gdm3_security
 *     只补 TimedLogin 用户面、WaylandEnable、DefaultSession 与 DisallowTCP。
 *   - login_screen_hardening 已覆盖 gdm3 disable-user-list 与 XDMCP；
 *     gdm3_security 不再重复查这两项。
 *   - screen_lock 已覆盖 GNOME/Cinnamon/MATE 的 dconf 锁屏默认值与
 *     automount 键；debian_desktop_session_policy 只补 Xfce/KDE 的
 *     系统级锁屏配置，并对 GNOME/MATE/Cinnamon/LightDM 只做适用性说明。
 *   - apparmor_status 已覆盖 AppArmor 是否加载与 grub 禁用告警；
 *     debian_apparmor_enforce 只补 enforce/complain 比例与关键服务 profile。
 *   - apt_sources 已查 trusted=yes / deb-src / apt.conf.d 校验开关，本项
 *     不重复查；debian_security_sources 只补 Debian 安全源存在性、代号
 *     一致性、错误发行版源与 cdrom 行。
 *   - resolv/firewall 已查 DNS 与防火墙状态；debian_network_stack 只提供
 *     网络栈归属事实，不重复判定。
 *
 * 期望值读取统一用 profile_expected_value()（M2-D 在 src/core/profile.h
 * 声明并实现；读 [profile.effective] 下 checks.<id>.expected_values.<key>，
 * 未设置返回 NULL）。本文件只做同签名 extern 声明，不另造读取路径。
 *
 * dconf fix 文件命名说明：沿用既有 00-mint-audit-* 前缀约定，本批 Debian
 * 项如需写 dconf 默认值，用 00-debian-audit-* 前缀（本批实际未写 dconf
 * 文件：GDM/Xfce/KDE 修复均走各服务自有配置文件）。 */
#include "checks.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* 期望值读取（M2-D 实现，见文件头说明）。本 TU 只声明，不定义。 */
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

/* 去一对匹配的外层引号（单/双均可），返回 malloc'd；无引号返回原样副本。 */
static char *unquote_dup(const char *v)
{
    size_t len = strlen(v);
    if (len >= 2 &&
        ((v[0] == '"' && v[len - 1] == '"') ||
         (v[0] == '\'' && v[len - 1] == '\'')))
        return xstrndup(v + 1, len - 2);
    return xstrdup(v);
}

/* "key = value" / "key=value" 行取值（去首尾空白、去引号）；key 须在行首（允许前导空白）。 */
static int kv_line_value(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = skip_sp(line);
    size_t kl = strlen(key);
    if (strncmp(p, key, kl) != 0) return 0;
    p += kl;
    p = skip_sp(p);
    if (*p != '=') return 0;
    p = skip_sp(p + 1);
    char *raw = xstrdup(p);
    char *t = trim(raw);
    char *uq = unquote_dup(t);
    snprintf(val, vsz, "%s", uq);
    free(uq);
    free(raw);
    return 1;
}

/* 布尔解析用 util 共享实现 ccs_parse_bool（V2：apt 全取值集，
 * 与 checks_mint 共用一份，不再各存拷贝）。 */

/* dconf 数值可能是 "uint32 300" 或纯数字；取首个整数。
 * 注意 "uint32" 本身含数字 3、2：必须先跳过类型前缀再找数字，
 * 否则 "uint32 300" 会被误读成 32。 */
static int parse_uint_val(const char *v, long *out)
{
    const char *p = v;
    const char *sp = strchr(p, ' ');
    if (sp) {
        int ok = 1;
        for (const char *q = p; q < sp; q++)
            if (!isalnum((unsigned char)*q)) ok = 0;
        if (ok) p = sp + 1; /* 跳过 uint32/int32/uint64 等类型前缀 */
    }
    while (*p && !(isdigit((unsigned char)*p) || *p == '-')) p++;
    if (!*p) return 0;
    char *end = NULL;
    long n = strtol(p, &end, 10);
    if (end == p || n < 0) return 0;
    *out = n;
    return 1;
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* ---------- INI 小工具（与 checks_v2s.c 同口径） ---------- */
static int ini_section_header(const char *line, char *name, size_t nsz)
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

static int ini_get(const char *content, const char *section, const char *key, char *val, size_t vsz)
{
    int n = 0, found = 0, in = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (ini_section_header(lines[i], sec, sizeof(sec))) { in = strcasecmp(sec, section) == 0; continue; }
        if (!in || !line_is_data(lines[i])) continue;
        if (kv_line_value(lines[i], key, val, vsz)) found = 1;
    }
    free_lines(lines, n);
    return found;
}

static char *ini_set(const char *content, const char *section, const char *key, const char *value)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int in = 0, done = 0, seen_section = 0, insert_at = -1;
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (ini_section_header(lines[i], sec, sizeof(sec))) {
            if (in && insert_at < 0) insert_at = i;
            in = strcasecmp(sec, section) == 0;
            if (in) seen_section = 1;
        } else if (in && line_is_data(lines[i])) {
            char tmp[256];
            if (kv_line_value(lines[i], key, tmp, sizeof(tmp))) {
                lines[i] = (free(lines[i]), str_fmt("%s=%s", key, value));
                done = 1;
            }
        }
    }
    if (in && insert_at < 0) insert_at = n;
    for (int i = 0; i < n; i++) {
        if (!done && seen_section && i == insert_at) sb_addf(&sb, "%s=%s\n", key, value);
        sb_addf(&sb, "%s\n", lines[i]);
    }
    if (!done && seen_section && insert_at == n) sb_addf(&sb, "%s=%s\n", key, value);
    if (!seen_section) sb_addf(&sb, "\n[%s]\n%s=%s\n", section, key, value);
    free_lines(lines, n);
    char *res = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return res;
}

/* ---------- 期望值辅助（profile_expected_value 未设置返回 NULL → 走内置缺省） ---------- */
static long exp_long(const char *check_id, const char *key, long def)
{
    const char *v = profile_expected_value(check_id, key);
    if (!v || !*v) return def;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v || *end != '\0' || n < 0) return def;
    return n;
}

static const char *exp_str(const char *check_id, const char *key)
{
    const char *v = profile_expected_value(check_id, key);
    return (v && *v) ? v : NULL;
}

/* 包是否已安装。沙箱下把 dpkg 管理目录指到夹具（<root>/var/lib/dpkg），避免宿主状态渗入。 */
static int pkg_installed(const char *name)
{
    return ccs_pkg_installed(name); /* deep16 速度：统一 dpkg 缓存 */
}

/* ---------- Debian 身份（通用 facts + /etc/debian_version，不写 Debian 专用事实键） ---------- */
struct debian_info {
    int is_debian;            /* os-release ID 为 debian，或非 Ubuntu 家族的 Debian 衍生版 */
    char id[64];              /* os_release.id */
    int have_version_file;
    char version[32];         /* /etc/debian_version 首行，如 12.7 */
    char major[16];           /* 主号，如 12 */
    char codename[64];        /* os_release.version_codename，如 bookworm */
    char version_id[32];      /* os_release.version_id */
    char id_like[128];        /* os_release.id_like */
};

static void major_of(const char *ver, char *out, size_t osz)
{
    size_t i = 0;
    while (ver[i] && ver[i] != '.' && i + 1 < osz) { out[i] = ver[i]; i++; }
    out[i] = '\0';
}

/* 已知代号表（发布时代号；未知代号返回 NULL，调用方按“无法判定”处理，不硬猜）。 */
static const char *debian_codename_for_major(const char *major)
{
    static const struct { const char *major; const char *codename; } map[] = {
        {"8", "jessie"}, {"9", "stretch"}, {"10", "buster"}, {"11", "bullseye"},
        {"12", "bookworm"}, {"13", "trixie"}, {"14", "forky"},
        {NULL, NULL},
    };
    if (!major || !*major) return NULL;
    for (int i = 0; map[i].major; i++)
        if (strcmp(major, map[i].major) == 0) return map[i].codename;
    return NULL;
}

/* 支持状态（P2-28：生命周期表含截止日，按运行当日判定，不再硬编码
 * 基准日；日期为各版本 LTS 截止日，trixie 为 LTS 预计截止）。
 * 返回 1=在支持期内，0=已过支持期，-1=无法判定。 */
static int debian_support_status(const char *major)
{
    static const struct { const char *major; long lts_end; } table[] = {
        {"8", 20220630}, {"9", 20240630}, {"10", 20240630},
        {"11", 20260831}, {"12", 20280630}, {"13", 20300831},
        {NULL, 0},
    };
    if (!major || !*major) return -1;
    time_t now = time(NULL);
    struct tm tmv;
    if (!localtime_r(&now, &tmv)) return -1;
    long today = (long)(tmv.tm_year + 1900) * 10000 +
                 (long)(tmv.tm_mon + 1) * 100 + tmv.tm_mday;
    for (int i = 0; table[i].major; i++)
        if (strcmp(major, table[i].major) == 0)
            return today <= table[i].lts_end ? 1 : 0;
    return -1; /* forky 及未知版本：未发布/无法判定 */
}

static void debian_info_load(struct debian_info *di)
{
    memset(di, 0, sizeof(*di));
    struct fact_set *fs = facts_collect();
    const char *id = fact_get(fs, "os_release.id");
    const char *vid = fact_get(fs, "os_release.version_id");
    const char *vcod = fact_get(fs, "os_release.version_codename");
    const char *like = fact_get(fs, "os_release.id_like");
    if (id) snprintf(di->id, sizeof(di->id), "%s", id);
    if (id && strcasecmp(id, "debian") == 0) di->is_debian = 1;
    if (vid) snprintf(di->version_id, sizeof(di->version_id), "%s", vid);
    if (vcod) snprintf(di->codename, sizeof(di->codename), "%s", vcod);
    if (like) snprintf(di->id_like, sizeof(di->id_like), "%s", like);
    facts_free(fs);
    char *c = NULL;
    if (read_text("/etc/debian_version", &c) == 0) {
        di->have_version_file = 1;
        /* 首行即版本号（如 "12.7"），去首尾空白。 */
        char *t = trim(c);
        char *nl = strchr(t, '\n');
        size_t l = nl ? (size_t)(nl - t) : strlen(t);
        if (l >= sizeof(di->version)) l = sizeof(di->version) - 1;
        memcpy(di->version, t, l);
        di->version[l] = '\0';
        /* P1-5：stock Ubuntu/Mint 都自带 /etc/debian_version 且
         * ID_LIKE 含 debian，旧 fallback 把它们误判为 Debian 并注释
         * 宿主自己的源。fallback 只认非 Ubuntu 家族的 Debian 衍生版
         *（如 Kali：ID_LIKE=debian）：ID_LIKE 含 ubuntu 一律排除，
         * 已知 Ubuntu 家族 ID 亦排除；ID=debian 本体不受影响。 */
        if (!di->is_debian && ccs_distro_kind() != 1 && di->id_like[0] && strstr(di->id_like, "debian") &&
            !strstr(di->id_like, "ubuntu") &&
            strcasecmp(di->id, "ubuntu") != 0 &&
            strcasecmp(di->id, "linuxmint") != 0 &&
            strcasecmp(di->id, "pop") != 0 &&
            strcasecmp(di->id, "elementary") != 0 &&
            strcasecmp(di->id, "zorin") != 0 &&
            strcasecmp(di->id, "neon") != 0)
            di->is_debian = 1;
        free(c);
    }
    major_of(di->version[0] ? di->version : di->version_id, di->major, sizeof(di->major));
}

/* 期望的 Debian 代号：os-release 事实 > profile 期望值 > 主号映射。
 * 事实优先：VERSION_CODENAME 是机器真实代号；profile 期望值只在事实
 * 缺失时补位。旧实现期望值优先，bookworm 模板套到 trixie 机器上会把
 * 其正确的 trixie 源误判为缺失（审查 P2）。 */
static const char *expected_debian_codename(const struct debian_info *di, char *buf, size_t bsz)
{
    if (di->codename[0]) { snprintf(buf, bsz, "%s", di->codename); return buf; }
    const char *exp = exp_str("debian_release_identity", "expected_codename");
    if (exp) { snprintf(buf, bsz, "%s", exp); return buf; }
    const char *mapped = debian_codename_for_major(di->major);
    if (mapped) { snprintf(buf, bsz, "%s", mapped); return buf; }
    return NULL;
}

/* ================= 1. debian_release_identity Debian 版本识别（只读） =================
 * 识别 Debian 12/13 与 EOL 状态；非预期版本只 INFO/WARN，不误用 Debian 12
 * security 源规则。期望版本缺省 12（profile expected_values.expected_release
 * 可覆写）。 */
static int scan_debian_release_identity(struct findings *out)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) {
        findings_add(out, F_UNSUPPORTED,
                     "非 Debian 环境（os-release ID 非 debian 且无 /etc/debian_version），本项不适用");
        return 0;
    }
    /* 版本无法确认时 WARN，不判 PASS：空的 /etc/debian_version 文件
     *（have_version_file 为真但 version 为空）此前会漏过上一行守卫，
     * 一路落到末尾的“在支持期内”PASS（审查 P2）。 */
    if ((!di.have_version_file || !di.version[0]) && !di.version_id[0]) {
        findings_add(out, F_WARN, "Debian 环境，但无法确认版本（/etc/debian_version 为空或缺失且 os-release 无 VERSION_ID）");
        return 0;
    }
    const char *exp_rel = exp_str("debian_release_identity", "expected_release");
    if (!exp_rel) exp_rel = "12";
    char cbuf[64];
    const char *cod = expected_debian_codename(&di, cbuf, sizeof(cbuf));
    if (di.major[0] && strcmp(di.major, exp_rel) != 0) {
        findings_add(out, F_WARN,
                     "当前为 Debian %s（%s），非模板预期版本 %s：其余 Debian 检查仍按通用语义执行，"
                     "不套用 Debian 12 security 源规则",
                     di.major, cod ? cod : "?", exp_rel);
    }
    const char *mapped = debian_codename_for_major(di.major);
    if (di.codename[0] && mapped && strcasecmp(di.codename, mapped) != 0)
        findings_add(out, F_WARN, "os-release VERSION_CODENAME=%s 与版本主号 %s 的已知代号 %s 不一致",
                     di.codename, di.major, mapped);
    int sup = debian_support_status(di.major);
    if (sup == 0)
        findings_add(out, F_WARN,
                     "Debian %s（%s）已过标准支持期（Debian 11 LTS 至 2026-08-31；更早版本亦然），"
                     "安全更新可能已停止，请确认是否仍在 ELTS/扩展支持期内",
                     di.major, cod ? cod : "?");
    else if (sup < 0 && di.major[0])
        findings_add(out, F_PASS, "Debian %s（%s）：版本支持状态无法判定（尚未正式发布或未知版本），按通用语义执行",
                     di.major, cod ? cod : "?");
    else
        findings_add(out, F_PASS, "Debian %s（%s），在支持期内",
                     di.version[0] ? di.version : di.major, cod ? cod : "?");
    return 0;
}

static int fix_debian_release_identity(struct txn *t)
{
    (void)t;
    return 2; /* 只读：版本识别无可修复内容 */
}

/* ================= 2. debian_security_sources Debian 安全源策略 =================
 * 在通用 apt_sources 之上补 Debian 语义（apt_sources 已覆盖 trusted=yes /
 * deb-src / apt.conf.d 校验开关，本项不重复查、不重复修）：
 *   - Debian 安全源 <代号>-security 必须存在（security.debian.org 或等效镜像）
 *   - 主源代号须为当前 Debian 代号；有效套件为 <代号>、<代号>-security、
 *     <代号>-updates、<代号>-backports、<代号>-proposed-updates
 *   - cdrom: 行为明确错误（修：.list 注释掉该行，.sources 注释掉整段）
 *   - Ubuntu/Mint 专属源（security.ubuntu.com、packages.linuxmint.com 等）
 *     出现在 Debian 上是错误发行版源（修：同上；含 ppa.launchpad.net）
 *   - 被注释禁用的官方安全源（# deb ... security.debian.org）只 WARN
 *   - deb822 段设为 Enabled: no 时整段跳过（apt 同款：停用段不读），
 *     不计入主源/安全源、不判错代号/错发行版；停用的官方安全源段只 WARN
 *   - 错代号只对能 positively 认定为 Debian 发行版源的条目判（官方
 *     debian.org URI，或套件是已知 Debian 代号/代号派生套件）；供应商
 *     自有套件（stable 等）无法归类，只提示（记为自定义镜像保留），
 *     不判 FAIL、不进修复队列（审查 A3）
 *   - 用户自定义镜像（非 debian.org 域名的正常源）只 INFO 记录，绝不改动
 *   - deb822 .sources 文件同理（URIs/Suites）
 * 期望安全套件取 profile expected_values.security_suite（cp-debian.conf
 * 已填 bookworm-security），缺省由当前代号推导。 */
struct debsrc_bad_stanza { char *file; int start; int end; }; /* .sources 坏段行范围（含首尾行） */

struct debsrc_state {
    int have_main;
    int have_updates;
    int have_security;
    int security_via_official; /* 安全源走 security.debian.org（否则为等效镜像） */
    int have_any_file;
    struct strvec bad_cdrom_files;      /* 含 cdrom: 行的文件 */
    struct strvec bad_codename_files;   /* 含错代号行的文件 */
    struct strvec bad_codename_suites;  /* 与上者平行：错代号 token（作注释 ere） */
    struct strvec bad_distro_files;     /* 含错误发行版源行的文件 */
    struct strvec bad_distro_tokens;    /* 与上者平行：错误发行版源 URI 特征（作注释 ere） */
    struct strvec disabled_official_files; /* 官方安全源被注释禁用的文件 */
    struct strvec disabled_official_stanzas; /* 官方安全源段被 Enabled: no 停用的 .sources 文件 */
    struct strvec custom_mirrors;       /* 用户自定义镜像 URI（只记录，不修） */
    struct strvec bad_enabled_files;    /* Enabled 值无法识别（V2：fail-closed 按停用 + WARN） */
    struct strvec lookalike_uris;       /* 后缀仿冒官方域名的 URI（V5：只 WARN，不修） */
    struct strvec unclassified_files;   /* 未归类仓库（P2-38：只 WARN 未校验，不修） */
    struct strvec insecure_files;       /* A-P1-5：trusted/allow-insecure/异地 signed-by，不计入存在性 */
    struct strvec unclassified_suites;  /* 与上者平行 */
    struct debsrc_bad_stanza *bad_stanzas; /* .sources 坏段（供 fix 整段注释） */
    int n_bad_stanzas, cap_bad_stanzas;
};

static void debsrc_note_bad(struct strvec *files, struct strvec *tokens, const char *file, const char *token)
{
    /* (文件, token) 按对去重：两向量严格平行，同一文件含两个错项时各记一条。 */
    for (size_t i = 0; i < files->n; i++)
        if (strcmp(files->v[i], file) == 0 && strcmp(tokens->v[i], token) == 0) return;
    sv_push_dup(files, file);
    if (tokens) sv_push_dup(tokens, token);
}

static void debsrc_note_file(struct strvec *files, const char *file)
{
    for (size_t i = 0; i < files->n; i++)
        if (strcmp(files->v[i], file) == 0) return;
    sv_push_dup(files, file);
}

static int debsrc_strvec_contains(const struct strvec *sv, const char *s)
{
    for (size_t i = 0; i < sv->n; i++)
        if (strcmp(sv->v[i], s) == 0) return 1;
    return 0;
}

/* 记一条 .sources 坏段行范围（同一文件同一起始行去重）。 */
static void debsrc_note_stanza(struct debsrc_state *st, const char *file, int start, int end)
{
    for (int i = 0; i < st->n_bad_stanzas; i++)
        if (strcmp(st->bad_stanzas[i].file, file) == 0 && st->bad_stanzas[i].start == start) return;
    if (st->n_bad_stanzas == st->cap_bad_stanzas) {
        st->cap_bad_stanzas = st->cap_bad_stanzas ? st->cap_bad_stanzas * 2 : 8;
        st->bad_stanzas = xrealloc(st->bad_stanzas,
                                   (size_t)st->cap_bad_stanzas * sizeof(*st->bad_stanzas));
    }
    struct debsrc_bad_stanza *e = &st->bad_stanzas[st->n_bad_stanzas++];
    e->file = xstrdup(file);
    e->start = start;
    e->end = end;
}

static void debsrc_note_mirror(struct debsrc_state *st, const char *uri)
{
    for (size_t i = 0; i < st->custom_mirrors.n; i++)
        if (strcmp(st->custom_mirrors.v[i], uri) == 0) return;
    sv_push_dup(&st->custom_mirrors, uri);
}

/* 套件是否属于当前 Debian 代号的有效套件。 */
static int suite_is_debian_valid(const char *suite_in, const char *cod)
{
    if (!cod || !*cod) return 1; /* 无法判定不误报 */
    char sbuf[128];
    snprintf(sbuf, sizeof(sbuf), "%s", suite_in);
    size_t sl2 = strlen(sbuf);
    while (sl2 > 1 && sbuf[sl2 - 1] == '/') sbuf[--sl2] = '\0';
    const char *suite = sbuf;
    if (strcmp(suite, cod) == 0) return 1;
    static const char *const suffixes[] = {
        "-security", "-updates", "-backports", "-proposed-updates", NULL };
    size_t l = strlen(cod);
    if (strncmp(suite, cod, l) != 0) return 0;
    for (int i = 0; suffixes[i]; i++)
        if (strcmp(suite + l, suffixes[i]) == 0) return 1;
    return 0;
}

/* 套件是否为已知 Debian 代号或其派生套件（<代号>-security/-updates/
 * -backports/-proposed-updates）。用于 A3 归类：只有含这类套件的条目
 * 才能 positively 认定为 Debian 发行版源。注意 stable/testing/
 * unstable 是 APT 套件别名而非代号，供应商也用它们作自有套件名，
 * 故有意不在此表内——含它们的条目无法归类，只提示、不判错代号。 */
static int suite_is_known_debian_suite(const char *suite)
{
    static const char *const codenames[] = {
        "jessie", "stretch", "buster", "bullseye", "bookworm", "trixie", "forky", NULL };
    static const char *const suffixes[] = {
        "-security", "-updates", "-backports", "-proposed-updates", NULL };
    for (int i = 0; codenames[i]; i++) {
        if (strcmp(suite, codenames[i]) == 0) return 1;
        size_t l = strlen(codenames[i]);
        if (strncmp(suite, codenames[i], l) == 0)
            for (int j = 0; suffixes[j]; j++)
                if (strcmp(suite + l, suffixes[j]) == 0) return 1;
    }
    return 0;
}

/* 期望的安全套件：机器真实代号推导 > profile 期望值 > 代号推导。
 * 事实优先（与 expected_debian_codename 同款）：trixie 机器的正确套件
 * 是 trixie-security，模板写着 bookworm-security 也不得误判其缺失
 *（审查 P2）；期望值只在真实代号未知时补位。 */
static const char *expected_security_suite(const struct debian_info *di, char *buf, size_t bsz)
{
    if (di->codename[0]) {
        snprintf(buf, bsz, "%s-security", di->codename);
        return buf;
    }
    const char *exp = exp_str("debian_security_sources", "security_suite");
    if (exp) { snprintf(buf, bsz, "%s", exp); return buf; }
    char cbuf[64];
    const char *cod = expected_debian_codename(di, cbuf, sizeof(cbuf));
    if (!cod) return NULL;
    snprintf(buf, bsz, "%s-security", cod);
    return buf;
}

/* ---- URI host 解析（U2：禁止子串式域名判定）----
 * debian.org.evil.example、example.com/debian-security 这类伪造/路径
 * 含域名串的 URI 不得被当作官方源或错误发行版源；一律解析
 * scheme://[userinfo@]host[:port]/path 后按域名边界比较。 */
static int uri_host(const char *uri, char *host, size_t hsz)
{
    const char *p = strstr(uri, "://");
    if (!p) return 0;
    p += 3;
    const char *at = strchr(p, '@');
    const char *slash = strchr(p, '/');
    if (at && (!slash || at < slash)) p = at + 1;
    const char *e = p;
    if (*e == '[') { /* IPv6 字面量 */
        const char *cb = strchr(e, ']');
        if (!cb) return 0;
        e = cb + 1;
    } else {
        while (*e && *e != '/' && *e != ':' && *e != '?' && *e != '#') e++;
    }
    size_t l = (size_t)(e - p);
    if (l == 0 || l >= hsz) return 0;
    memcpy(host, p, l);
    host[l] = '\0';
    if (l > 0 && host[l - 1] == '.') host[l - 1] = '\0'; /* FQDN 尾点 */
    return 1;
}
/* host == domain 或 host 以 .domain 结尾（域名边界，大小写不敏感）。 */
static int host_is_domain(const char *host, const char *domain)
{
    size_t hl = strlen(host), dl = strlen(domain);
    if (hl == dl) return strcasecmp(host, domain) == 0;
    return hl > dl && host[hl - dl - 1] == '.' &&
           strcasecmp(host + hl - dl, domain) == 0;
}
static int uri_host_is(const char *uri, const char *domain)
{
    char host[256];
    return uri_host(uri, host, sizeof(host)) && host_is_domain(host, domain);
}
static int uri_path_first_is(const char *uri, const char *seg)
{
    const char *p = strstr(uri, "://");
    if (!p) return 0;
    p = strchr(p + 3, '/');
    if (!p) return 0;
    p++;
    size_t l = strlen(seg);
    return strncmp(p, seg, l) == 0 && (p[l] == '/' || p[l] == '\0');
}

static int uri_is_wrong_distro(const char *uri, char *token, size_t tsz)
{
    static const char *const bad_domains[] = {
        "security.ubuntu.com", "archive.ubuntu.com", "packages.linuxmint.com",
        "ppa.launchpad.net", "launchpad.net", NULL };
    char host[256];
    if (!uri_host(uri, host, sizeof(host))) return 0;
    for (int i = 0; bad_domains[i]; i++)
        if (host_is_domain(host, bad_domains[i])) {
            snprintf(token, tsz, "%s", host);
            return 1;
        }
    if (host_is_domain(host, "ubuntu.com") && uri_path_first_is(uri, "ubuntu")) {
        snprintf(token, tsz, "%s", host);
        return 1;
    }
    return 0;
}

static int uri_is_debian_official(const char *uri)
{
    return uri_host_is(uri, "debian.org");
}
static int uri_is_debian_security_official(const char *uri)
{
    char host[256];
    return uri_host(uri, host, sizeof(host)) &&
           strcasecmp(host, "security.debian.org") == 0;
}
/* V5：URI host 是否后缀仿冒官方域名（官方域名作为完整标签序列嵌在
 * 非后缀位置，如 security.debian.org.evil.example）。命中记入状态供
 * scan WARN；不改变存在性/修复判定（不自动禁用、不注释），合法
 * 自定义镜像（debian-mirror.example.com 等）不命中。返回 1=仿冒。 */
static int debsrc_note_lookalike(struct debsrc_state *st, const char *uri)
{
    static const char *const official[] = {
        "debian.org", "ubuntu.com", "linuxmint.com", "launchpad.net", NULL };
    char host[256];
    if (!uri_host(uri, host, sizeof(host))) return 0;
    for (int i = 0; official[i]; i++) {
        if (!ccs_host_lookalike_domain(host, official[i])) continue;
        for (size_t k = 0; k < st->lookalike_uris.n; k++)
            if (strcmp(st->lookalike_uris.v[k], uri) == 0) return 1;
        sv_push_dup(&st->lookalike_uris, uri);
        return 1;
    }
    return 0;
}
/* 空格分隔的 URIs 串里是否有任一官方安全源 URI。 */
static int uris_have_security_official(const char *uris)
{
    char *copy = xstrdup(uris);
    char *save = NULL;
    int found = 0;
    for (char *u = strtok_r(copy, " \t", &save); u; u = strtok_r(NULL, " \t", &save))
        if (uri_is_debian_security_official(u)) { found = 1; break; }
    free(copy);
    return found;
}

/* A-P1-5：源存在性资格。suite 名对了不等于源可用：组件须含
 * main（exact-path suite 以 / 结尾除外），且不得带
 * trusted/allow-insecure 类绕过签名选项，signed-by 须指向
 * 标准 keyring 目录。 */
static int debsrc_signed_by_ok(const char *path)
{
    static const char *const dirs[] = {
        "/usr/share/keyrings/", "/etc/apt/keyrings/",
        "/etc/apt/trusted.gpg.d/", NULL
    };
    for (int i = 0; dirs[i]; i++)
        if (strncmp(path, dirs[i], strlen(dirs[i])) == 0) return 1;
    return 0;
}
static int debsrc_options_insecure(const char *opts)
{
    /* opts 为 [] 内原文或 deb822 字段拼串，token 形如 key=value。 */
    if (!opts) return 0;
    char *copy = xstrdup(opts);
    char *save = NULL;
    int bad = 0;
    for (char *tk = strtok_r(copy, " \t", &save); tk;
         tk = strtok_r(NULL, " \t", &save)) {
        char *eq = strchr(tk, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *val = eq + 1;
        int b;
        int is_true = ccs_parse_bool(val, &b) ? b : 1;
        if ((strcasecmp(tk, "trusted") == 0 ||
             strcasecmp(tk, "allow-insecure") == 0 ||
             strcasecmp(tk, "allow-weak") == 0 ||
             strcasecmp(tk, "allow-downgrade-to-insecure") == 0) && is_true)
            bad = 1;
        if (strcasecmp(tk, "signed-by") == 0 && !debsrc_signed_by_ok(val))
            bad = 1;
    }
    free(copy);
    return bad;
}

/* dz: arch=限定与本机架构比对 */
static int debsrc_arch_ok(const char *opts)
{
    if (!opts) return 1;
    const char *a = strstr(opts, "arch=");
    if (!a) return 1;
    a += 5;
    struct utsname un;
    const char *native = "amd64";
    if (uname(&un) == 0) {
        if (strcmp(un.machine, "aarch64") == 0) native = "arm64";
        else if (strcmp(un.machine, "x86_64") == 0) native = "amd64";
        else if (strncmp(un.machine, "arm", 3) == 0) native = "armhf";
        else native = un.machine;
    }
    size_t nl = strlen(native);
    const char *p = a;
    while (*p && *p != ' ' && *p != '\t') {
        const char *e = p;
        while (*e && *e != ',' && *e != ' ' && *e != '\t') e++;
        if ((size_t)(e - p) == nl && strncmp(p, native, nl) == 0)
            return 1;
        if ((size_t)(e - p) == 3 && strncmp(p, "all", 3) == 0)
            return 1;
        p = *e == ',' ? e + 1 : e;
    }
    return 0;
}

static int debsrc_components_have_main(const char *comps)
{
    if (!comps) return 0;
    char *copy = xstrdup(comps);
    char *save = NULL;
    int hit = 0;
    for (char *tk = strtok_r(copy, " \t", &save); tk;
         tk = strtok_r(NULL, " \t", &save))
        if (strcmp(tk, "main") == 0) hit = 1;
    free(copy);
    return hit;
}
static void debsrc_suite_norm(const char *suite, char *buf, size_t n)
{
    snprintf(buf, n, "%s", suite);
    size_t l = strlen(buf);
    while (l > 1 && buf[l - 1] == '/') buf[--l] = '\0';
}
/* 检查一条 deb/deb-src 行（已去注释）。is_deb_src 时不计入存在性。
 * 坏行按 (文件,行号) 记录供 fix 精确注释该行（U1：绝不把不可信
 * suite 当 ERE 模式）。 */
static void debsrc_check_deb_line(struct debsrc_state *st, const char *line, const char *file,
                                  int line_no, const char *cod, const char *sec_suite)
{
    const char *p = skip_sp(line);
    int is_src = strncmp(p, "deb-src", 7) == 0;
    if (!is_src && strncmp(p, "deb", 3) != 0) return;
    if ((p[is_src ? 7 : 3] != ' ' && p[is_src ? 7 : 3] != '\t')) return;
    p += is_src ? 7 : 3;
    p = skip_sp(p);
    char *opts = NULL;
    if (*p == '[') {
        const char *close = strchr(p, ']');
        if (!close) return;
        opts = xstrndup(p + 1, (size_t)(close - (p + 1)));
        p = skip_sp(close + 1);
    }
    const char *uri_beg = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (p == uri_beg) return;
    char *uri = xstrndup(uri_beg, (size_t)(p - uri_beg));
    if (strncmp(uri, "cdrom:", 6) == 0) {
        debsrc_note_file(&st->bad_cdrom_files, file);
        debsrc_note_stanza(st, file, line_no, line_no);
        free(uri);
        free(opts);
        return;
    }
    p = skip_sp(p);
    const char *suite_beg = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (p == suite_beg) { free(uri); free(opts); return; }
    char *suite = xstrndup(suite_beg, (size_t)(p - suite_beg));
    const char *comps = skip_sp(p);
    int exact_path = suite[0] && suite[strlen(suite) - 1] == '/';
    int insecure = debsrc_options_insecure(opts);
    int eligible = !insecure && debsrc_arch_ok(opts) &&
                   (exact_path || debsrc_components_have_main(comps));
    if (insecure) {
        debsrc_note_file(&st->insecure_files, file);
        debsrc_note_stanza(st, file, line_no, line_no);
    }
    char suite_n[128];
    debsrc_suite_norm(suite, suite_n, sizeof(suite_n));
    char token[256];
    if (uri_is_wrong_distro(uri, token, sizeof(token))) {
        debsrc_note_bad(&st->bad_distro_files, &st->bad_distro_tokens, file, token);
        debsrc_note_stanza(st, file, line_no, line_no);
        if (!suite_is_debian_valid(suite, cod))
            debsrc_note_bad(&st->bad_codename_files, &st->bad_codename_suites, file, suite);
    } else {
        int is_distro = uri_is_debian_official(uri) || suite_is_known_debian_suite(suite_n);
        if (!is_src && eligible) {
            if (cod && *cod && strcmp(suite_n, cod) == 0) st->have_main = 1;
            if (cod && *cod) {
                char upd[96];
                snprintf(upd, sizeof(upd), "%s-updates", cod);
                if (strcmp(suite_n, upd) == 0) st->have_updates = 1;
            }
            if (sec_suite && *sec_suite && strcmp(suite_n, sec_suite) == 0) {
                st->have_security = 1;
                if (uri_is_debian_security_official(uri)) st->security_via_official = 1;
            }
            if (!debsrc_note_lookalike(st, uri) && !uri_is_debian_official(uri))
                debsrc_note_mirror(st, uri);
        }
        /* A3：错代号只对能 positively 认定为 Debian 发行版源的条目判；
         * 未归类（供应商 stable 等，P2-38）只 WARN 未校验、不修。 */
        if (is_distro && !suite_is_debian_valid(suite, cod)) {
            debsrc_note_bad(&st->bad_codename_files, &st->bad_codename_suites, file, suite);
            debsrc_note_stanza(st, file, line_no, line_no);
        } else if (!is_distro && !suite_is_debian_valid(suite, cod)) {
            debsrc_note_bad(&st->unclassified_files, &st->unclassified_suites, file, suite);
        }
    }
    free(uri);
    free(suite);
    free(opts);
}

/* deb822 .sources 文件：按 URIs/Suites 段检查。
 * 一个文件可含多个 stanza（空行分隔），逐 stanza 独立判定。
 * 返回 1=本段有明确错误（已记入 bad_*），调用方据此记录段行范围
 * 供 fix 整段注释；0=无错误或段不完整（URIs/Suites 缺一即跳过，
 * 与 apt 对缺字段段的处理一致——不完整段不判定、不修）。 */
static int debsrc_check_one_stanza(struct debsrc_state *st, const char *uris, const char *suites,
                                   const char *types, const char *components,
                                   const char *opts, int enabled, const char *file,
                                   const char *cod, const char *sec_suite)
{
    if (!uris || !*uris || !suites || !*suites) return 0;
    if (!enabled) {
        /* 停用段：apt 完全不读（审查 A2）。整段跳过，不计入主源/安全源、
         * 不判错代号/错发行版/cdrom、不记镜像；但官方安全源被停用时按
         * .list 注释行同款记 WARN，供 scan 提示人工确认、不自动恢复。 */
        if (uris_have_security_official(uris) && sec_suite && *sec_suite) {
            char *scopy = xstrdup(suites);
            char *save = NULL;
            for (char *suite = strtok_r(scopy, " \t", &save); suite; suite = strtok_r(NULL, " \t", &save))
                if (strcmp(suite, sec_suite) == 0) {
                    debsrc_note_file(&st->disabled_official_stanzas, file);
                    break;
                }
            free(scopy);
        }
        return 0;
    }
    {
        char *uc0 = xstrdup(uris); char *sv0 = NULL; int cd = 0;
        for (char *u = strtok_r(uc0, " \t", &sv0); u; u = strtok_r(NULL, " \t", &sv0))
            if (strncmp(u, "cdrom:", 6) == 0) cd = 1;
        free(uc0);
        if (cd) { debsrc_note_file(&st->bad_cdrom_files, file); return 1; }
    }
    int bad = 0;
    int insecure = debsrc_options_insecure(opts);
    if (insecure) {
        debsrc_note_file(&st->insecure_files, file);
        bad = 1; /* 整段注释，fix 补官方源 */
    }
    /* 本段是否为 Debian 发行版源（审查 A3）：任一 URI 属 debian.org，
     * 或任一套件是已知 Debian 代号/代号派生套件。未明确归类的段（供应
     * 商自有套件）只提示，不判错代号、不修。 */
    int is_distro = 0;
    {
        char *uc = xstrdup(uris);
        char *sv = NULL;
        for (char *u = strtok_r(uc, " \t", &sv); u; u = strtok_r(NULL, " \t", &sv))
            if (uri_is_debian_official(u)) { is_distro = 1; break; }
        free(uc);
    }
    if (!is_distro) {
        char *sc = xstrdup(suites);
        char *sv = NULL;
        for (char *s = strtok_r(sc, " \t", &sv); s; s = strtok_r(NULL, " \t", &sv))
            if (suite_is_known_debian_suite(s)) { is_distro = 1; break; }
        free(sc);
    }
    /* Types 缺省为 deb；仅含 deb-src 的段不提供二进制包，不计入存在性
     *（legacy .list 路径同理：deb-src 行不计入主源/安全源）。错代号与
     * 错发行版仍记——过期/错版源段本身就是错误，不论提供何种包。 */
    int is_binary = 1;
    if (types && *types) {
        is_binary = 0;
        char *tcopy = xstrdup(types);
        char *save = NULL;
        for (char *tk = strtok_r(tcopy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
            if (strcmp(tk, "deb") == 0) { is_binary = 1; break; }
        free(tcopy);
    }
    /* URIs 可含多个空格分隔的地址：逐个判定，任一错误发行版源即记。
     * 错发行版源本身就是发行版源：后续错代号判定同样适用（与 .list
     * 路径一致；m3 既有断言锁定）。 */
    int any_wrong_distro = 0;
    char *ucopy = xstrdup(uris);
    char *save = NULL;
    for (char *u = strtok_r(ucopy, " \t", &save); u; u = strtok_r(NULL, " \t", &save)) {
        char token[128];
        if (uri_is_wrong_distro(u, token, sizeof(token))) {
            debsrc_note_bad(&st->bad_distro_files, &st->bad_distro_tokens, file, token);
            bad = 1;
            any_wrong_distro = 1;
        } else if (!debsrc_note_lookalike(st, u) && !uri_is_debian_official(u))
            debsrc_note_mirror(st, u);
    }
    free(ucopy);
    int loc_main = 0, loc_updates = 0, loc_security = 0, loc_sec_official = 0;
    char *scopy = xstrdup(suites);
    save = NULL;
    for (char *suite = strtok_r(scopy, " \t", &save); suite; suite = strtok_r(NULL, " \t", &save)) {
        char suite_n[128];
        debsrc_suite_norm(suite, suite_n, sizeof(suite_n));
        int exact_path = suite[0] && suite[strlen(suite) - 1] == '/';
        int eligible = !insecure && debsrc_arch_ok(opts) &&
                       (exact_path || debsrc_components_have_main(components));
        if (is_binary && eligible) {
            /* deep19 A P1-13：have_* 先记本地，段最终判 bad
             * （整段注释）时不提交——旧口径多 suite 段一个
             * suite 正确即 have_main，整段注释后不补源 */
            if (cod && *cod && strcmp(suite_n, cod) == 0) loc_main = 1;
            if (cod && *cod) {
                char upd[96];
                snprintf(upd, sizeof(upd), "%s-updates", cod);
                if (strcmp(suite_n, upd) == 0) loc_updates = 1;
            }
            if (sec_suite && *sec_suite && strcmp(suite_n, sec_suite) == 0) {
                loc_security = 1;
                if (uris_have_security_official(uris)) loc_sec_official = 1;
            }
        }
        if (!suite_is_debian_valid(suite, cod) && (is_distro || any_wrong_distro)) {
            debsrc_note_bad(&st->bad_codename_files, &st->bad_codename_suites, file, suite);
            bad = 1;
        } else if (!suite_is_debian_valid(suite, cod) && !any_wrong_distro) {
            debsrc_note_bad(&st->unclassified_files, &st->unclassified_suites, file, suite);
        }
    }
    free(scopy);
    if (!bad) {
        if (loc_main) st->have_main = 1;
        if (loc_updates) st->have_updates = 1;
        if (loc_security) st->have_security = 1;
        if (loc_sec_official) st->security_via_official = 1;
    }
    return bad;
}

/* deb822 .sources 文件用 "Key: value"（冒号）分隔，与 INI 的 '=' 不同；
 * 只按第一个冒号切分（值里可含 "http://" 等冒号）。 */
static int kv_colon_line_value(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = skip_sp(line);
    size_t kl = strlen(key);
    if (strncasecmp(p, key, kl) != 0) return 0; /* V4：deb822 字段名大小写不敏感 */
    p += kl;
    if (*p != ':') return 0;
    p = skip_sp(p + 1);
    snprintf(val, vsz, "%s", p);
    char *e = val + strlen(val);
    while (e > val && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    return 1;
}

static void debsrc_check_sources_file(struct debsrc_state *st, const char *content, const char *file,
                                      const char *cod, const char *sec_suite)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char uris[1024] = "", suites[1024] = "", types[1024] = "";
    char components[1024] = "", opts[1024] = "";
    int enabled = 1; /* deb822 缺省启用（apt 同款）；Enabled 假值（no/off/disable 等）整段停用 */
    int stanza_start = -1; /* 本段首行行号（-1=段外/空行间） */
    int last_key = 0;      /* 1=URIs 2=Suites 3=Types 4=Components（供续行并入） */
    for (int i = 0; i <= n; i++) {
        int blank = (i == n) || (skip_sp(lines[i])[0] == '\0');
        if (blank) {
            if (stanza_start >= 0) {
                if (debsrc_check_one_stanza(st, uris, suites, types, components,
                                            opts, enabled, file, cod, sec_suite))
                    debsrc_note_stanza(st, file, stanza_start, i - 1);
                stanza_start = -1;
            }
            uris[0] = suites[0] = types[0] = components[0] = opts[0] = '\0';
            enabled = 1;
            last_key = 0;
            continue;
        }
        if (stanza_start < 0) stanza_start = i;
        char v[1024];
        if (kv_colon_line_value(lines[i], "URIs", v, sizeof(v))) {
            snprintf(uris, sizeof(uris), "%s", v);
            last_key = 1;
        } else if (kv_colon_line_value(lines[i], "Suites", v, sizeof(v))) {
            snprintf(suites, sizeof(suites), "%s", v);
            last_key = 2;
        } else if (kv_colon_line_value(lines[i], "Types", v, sizeof(v))) {
            snprintf(types, sizeof(types), "%s", v);
            last_key = 3;
        } else if (kv_colon_line_value(lines[i], "Components", v, sizeof(v))) {
            snprintf(components, sizeof(components), "%s", v);
            last_key = 4;
        } else if (kv_colon_line_value(lines[i], "Architectures", v, sizeof(v))) {
            size_t ol = strlen(opts);
            char archv[256];
            snprintf(archv, sizeof(archv), "%.200s", v);
            for (char *q = archv; *q; q++) if (*q == ' ' || *q == '\t') *q = ',';
            snprintf(opts + ol, sizeof(opts) - ol, "%sarch=%.200s", ol ? " " : "", archv);
            last_key = 0;
        } else if (kv_colon_line_value(lines[i], "Signed-By", v, sizeof(v))) {
            size_t ol = strlen(opts);
            snprintf(opts + ol, sizeof(opts) - ol, "%ssigned-by=%.200s", ol ? " " : "", v);
            last_key = 0;
        } else if (kv_colon_line_value(lines[i], "Trusted", v, sizeof(v))) {
            size_t ol = strlen(opts);
            snprintf(opts + ol, sizeof(opts) - ol, "%strusted=%.200s", ol ? " " : "", v);
            last_key = 0;
        } else if (kv_colon_line_value(lines[i], "Allow-Insecure", v, sizeof(v))) {
            size_t ol = strlen(opts);
            snprintf(opts + ol, sizeof(opts) - ol, "%sallow-insecure=%.200s", ol ? " " : "", v);
            last_key = 0;
        } else if (kv_colon_line_value(lines[i], "Enabled", v, sizeof(v))) {
            /* Enabled 单值布尔，不并入续行。无法识别的值 fail-closed
             * 按停用处理（V2：绝不把不明段当启用计入安全源造成
             * false PASS），并记文件供 scan WARN 明示。 */
            int b;
            if (ccs_parse_bool(v, &b)) enabled = b;
            else {
                enabled = 0;
                debsrc_note_file(&st->bad_enabled_files, file);
            }
            last_key = 0;
        } else if (lines[i][0] == ' ' || lines[i][0] == '\t') {
            /* deb822 续行（行首空白）：并入上一键的值；上一键不是
             * URIs/Suites/Types 时忽略。 */
            if (last_key != 0) {
                const char *cv = skip_sp(lines[i]);
                char *dst = last_key == 1 ? uris : last_key == 2 ? suites :
                            last_key == 4 ? components : types;
                size_t dl = strlen(dst), cl = strlen(cv);
                /* 续行折叠：上一值以 . / - 结尾时为同一 token 被折行，
                 * 直接拼接（如 security. + ubuntu.com）；否则空格分隔。 */
                int join_direct = dl > 0 && (dst[dl - 1] == '.' || dst[dl - 1] == '/' || dst[dl - 1] == '-');
                if (dl + 1 + cl < 1024) {
                    if (join_direct) snprintf(dst + dl, 1024 - dl, "%s", cv);
                    else { dst[dl] = ' '; snprintf(dst + dl + 1, 1024 - dl - 1, "%s", cv); }
                }
            }
        } else {
            /* 其它 "Key:" 行（Components 等）或注释行：续行不再属于上一键。 */
            last_key = 0;
        }
        /* Components 行不参与存在性判定；Types 由 debsrc_check_one_stanza
         * 单独处理二进制判定。 */
    }
    free_lines(lines, n);
}

static void debsrc_collect(struct debsrc_state *st, const struct debian_info *di)
{
    memset(st, 0, sizeof(*st));
    char cbuf[64], sbuf[96];
    const char *cod = expected_debian_codename(di, cbuf, sizeof(cbuf));
    const char *sec_suite = expected_security_suite(di, sbuf, sizeof(sbuf));
    struct strvec files = {0};
    if (eng_is_regular_file(RP("/etc/apt/sources.list"))) sv_push_dup(&files, "/etc/apt/sources.list");
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/etc/apt/sources.list.d"), &names, &nn) == 0) {
        qsort(names, nn, sizeof(char *), name_cmp);
        for (size_t i = 0; i < nn; i++)
            if (ends_with(names[i], ".list") || ends_with(names[i], ".sources"))
                sv_push(&files, str_fmt("/etc/apt/sources.list.d/%s", names[i]));
        eng_listdir_free(names, nn);
    }
    for (size_t i = 0; i < files.n; i++) {
        char *c = NULL;
        if (read_text(files.v[i], &c) != 0) continue;
        st->have_any_file = 1;
        int is_sources = ends_with(files.v[i], ".sources");
        if (is_sources) {
            debsrc_check_sources_file(st, c, files.v[i], cod, sec_suite);
        } else {
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++) {
                const char *p = skip_sp(lines[j]);
                if (*p == '#') {
                    /* 被注释禁用的官方安全源：# deb ... security.debian.org */
                    const char *q = skip_sp(p + 1);
                    if (strncmp(q, "deb", 3) == 0) {
                        char *copy = xstrdup(q); char *sv2 = NULL;
                        for (char *tk = strtok_r(copy, " \t", &sv2); tk; tk = strtok_r(NULL, " \t", &sv2))
                            if (uri_is_debian_security_official(tk)) {
                                debsrc_note_file(&st->disabled_official_files, files.v[i]);
                                break;
                            }
                        free(copy);
                    }
                    continue;
                }
                if (!line_is_data(lines[j])) continue;
                debsrc_check_deb_line(st, lines[j], files.v[i], j, cod, sec_suite);
            }
            free_lines(lines, n);
        }
        free(c);
    }
    sv_free(&files);
}

static void debsrc_free(struct debsrc_state *st)
{
    sv_free(&st->bad_cdrom_files);
    sv_free(&st->bad_codename_files);
    sv_free(&st->bad_codename_suites);
    sv_free(&st->bad_distro_files);
    sv_free(&st->bad_distro_tokens);
    sv_free(&st->disabled_official_files);
    sv_free(&st->disabled_official_stanzas);
    sv_free(&st->bad_enabled_files);
    sv_free(&st->lookalike_uris);
    sv_free(&st->custom_mirrors);
    sv_free(&st->unclassified_files);
    sv_free(&st->insecure_files);
    sv_free(&st->unclassified_suites);
    for (int i = 0; i < st->n_bad_stanzas; i++) free(st->bad_stanzas[i].file);
    free(st->bad_stanzas);
    st->bad_stanzas = NULL;
    st->n_bad_stanzas = st->cap_bad_stanzas = 0;
}

static int scan_debian_security_sources(struct findings *out)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) {
        findings_add(out, F_UNSUPPORTED, "非 Debian 环境，本项不适用");
        return 0;
    }
    char cbuf[64], sbuf[96];
    const char *cod = expected_debian_codename(&di, cbuf, sizeof(cbuf));
    const char *sec_suite = expected_security_suite(&di, sbuf, sizeof(sbuf));
    struct debsrc_state st;
    debsrc_collect(&st, &di);
    if (!st.have_any_file) {
        findings_add(out, F_WARN, "未发现 apt 源配置文件（/etc/apt/sources.list 与 sources.list.d 均无），无法核查安全源；apt_sources 项复核");
        debsrc_free(&st);
        return 0;
    }
    if (!st.have_main)
        findings_add(out, F_FAIL, "缺少 Debian 主源（代号 %s 的 deb 行）", cod ? cod : "?");
    else
        findings_add(out, F_PASS, "Debian 主源存在（代号 %s）", cod ? cod : "?");
    if (cod && *cod && !st.have_updates)
        findings_add(out, F_FAIL, "缺少 Debian 更新源（%s-updates，Debian Key 要求 main/-updates/-security 三仓齐全）", cod);
    else if (cod && *cod)
        findings_add(out, F_PASS, "Debian 更新源存在（%s-updates）", cod);
    if (!st.have_security)
        findings_add(out, F_FAIL, "缺少 Debian 安全源（%s，security.debian.org 或等效镜像）",
                     sec_suite ? sec_suite : "?");
    else if (st.security_via_official)
        findings_add(out, F_PASS, "Debian 安全源存在（%s，security.debian.org）",
                     sec_suite ? sec_suite : "?");
    else
        findings_add(out, F_PASS, "Debian 安全源存在（%s，经自定义镜像提供，已保留）",
                     sec_suite ? sec_suite : "?");
    for (size_t i = 0; i < st.insecure_files.n; i++)
        findings_add(out, F_FAIL,
                     "软件源带 trusted/allow-insecure 或 signed-by 指向非标准 keyring 路径，不计入有效源：%s（fix 可注释并补官方源）",
                     st.insecure_files.v[i]);
    for (size_t i = 0; i < st.bad_cdrom_files.n; i++)
        findings_add(out, F_FAIL, "软件源含过期 CD-ROM 条目：%s（fix 可注释该行）", st.bad_cdrom_files.v[i]);
    for (size_t i = 0; i < st.bad_codename_files.n; i++)
        findings_add(out, F_FAIL, "软件源代号与当前 Debian 代号（%s）不符：%s 含套件 %s（过期/错版源，fix 可注释该行）",
                     cod ? cod : "未知", st.bad_codename_files.v[i], st.bad_codename_suites.v[i]);
    for (size_t i = 0; i < st.bad_distro_files.n; i++)
        findings_add(out, F_FAIL, "软件源含错误发行版源：%s 含 %s（Ubuntu/Mint 源不适用于 Debian，fix 可注释该行）",
                     st.bad_distro_files.v[i], st.bad_distro_tokens.v[i]);
    for (size_t i = 0; i < st.disabled_official_files.n; i++)
        findings_add(out, F_WARN, "官方安全源被注释禁用：%s（含 # deb security.debian.org 行，需人工确认是否恢复）",
                     st.disabled_official_files.v[i]);
    for (size_t i = 0; i < st.disabled_official_stanzas.n; i++)
        findings_add(out, F_WARN, "官方安全源已停用：%s（deb822 段设为 Enabled: no，需人工确认是否恢复）",
                     st.disabled_official_stanzas.v[i]);
    for (size_t i = 0; i < st.bad_enabled_files.n; i++)
        findings_add(out, F_WARN, "软件源 Enabled 值无法识别：%s（已按停用处理、该段不计入有效源，请人工确认）",
                     st.bad_enabled_files.v[i]);
    for (size_t i = 0; i < st.lookalike_uris.n; i++)
        findings_add(out, F_WARN, "疑似仿冒官方域名：%s（官方域名嵌在非后缀位置、并非官方子域名，未自动修改，请人工确认该源可信）",
                     st.lookalike_uris.v[i]);
    for (size_t i = 0; i < st.unclassified_files.n; i++)
        findings_add(out, F_WARN,
                     "未归类仓库（非官方 URI 且套件 %s 非已知 Debian 代号）：%s 未校验代号、未修改（第三方仓库只提示，人工确认）",
                     st.unclassified_suites.v[i], st.unclassified_files.v[i]);
    if (st.custom_mirrors.n > 0) {
        struct sbuf sb;
        sb_init(&sb);
        size_t shown = st.custom_mirrors.n > 5 ? 5 : st.custom_mirrors.n;
        for (size_t i = 0; i < shown; i++) {
            if (i) sb_add(&sb, "、");
            sb_add(&sb, st.custom_mirrors.v[i]);
        }
        if (st.custom_mirrors.n > shown) sb_addf(&sb, " 等 %llu 个", (unsigned long long)st.custom_mirrors.n);
        findings_add(out, F_PASS, "用户自定义镜像已保留（不修改）：%s", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    debsrc_free(&st);
    return 0;
}

/* deep19 A P1-5：snapshot URI 按解析变换（旧全局字符串替换
 * 生成 deb.debian.org/debian/<时间戳>/ 不存在路径，还改注释
 * 行与仿冒域名 snapshot.debian.org.evil.example）。
 * 只认 host 精确 snapshot.debian.org 且路径
 * /archive/debian[-security]/<ts>/...，剥时间戳段映射到
 * 官方源；其余原样返回 NULL。 */
static char *snapshot_rewrite_uri(const char *uri)
{
    const char *scheme_end = strstr(uri, "://");
    if (!scheme_end) return NULL;
    const char *host = scheme_end + 3;
    const char *slash = strchr(host, '/');
    if (!slash) return NULL;
    size_t hl = (size_t)(slash - host);
    /* host 可带端口，剥端口比对 */
    const char *colon = memchr(host, ':', hl);
    if (colon) hl = (size_t)(colon - host);
    if (hl != strlen("snapshot.debian.org") ||
        strncasecmp(host, "snapshot.debian.org", hl) != 0)
        return NULL;
    const char *path = slash;
    if (strncmp(path, "/archive/debian-security/", 25) == 0)
        return xstrdup("https://security.debian.org/debian-security");
    if (strncmp(path, "/archive/debian/", 16) == 0)
        return xstrdup("https://deb.debian.org/debian");
    if (strcmp(path, "/archive/debian-security") == 0)
        return xstrdup("https://security.debian.org/debian-security");
    if (strcmp(path, "/archive/debian") == 0)
        return xstrdup("https://deb.debian.org/debian");
    return NULL;
}
/* 改写一行源配置：.list deb 行（剥 check-valid-until 选项）
 * 与 deb822 URIs: 行。注释行不改。返回 malloc 新行或 NULL。 */
static char *snapshot_rewrite_line(const char *line)
{
    const char *p = skip_sp(line);
    if (!*p || *p == '#') return NULL;
    /* deb822 URIs: */
    if (strncasecmp(p, "URIs:", 5) == 0) {
        struct sbuf sb; sb_init(&sb);
        sb_addn(&sb, line, (size_t)(p - line));
        sb_add(&sb, "URIs:");
        int changed = 0;
        char *copy = xstrdup(p + 5);
        char *save = NULL;
        for (char *tk = strtok_r(copy, " \t", &save); tk;
             tk = strtok_r(NULL, " \t", &save)) {
            char *rw = snapshot_rewrite_uri(tk);
            sb_addf(&sb, " %s", rw ? rw : tk);
            if (rw) changed = 1;
            free(rw);
        }
        free(copy);
        if (!changed) { sb_free(&sb); return NULL; }
        return sb.buf;
    }
    int is_src = strncmp(p, "deb-src", 7) == 0;
    if (!is_src && strncmp(p, "deb", 3) != 0) return NULL;
    const char *q = p + (is_src ? 7 : 3);
    if (*q != ' ' && *q != '\t') return NULL;
    q = skip_sp(q);
    char *opts = NULL;
    if (*q == '[') {
        const char *close = strchr(q, ']');
        if (!close) return NULL;
        opts = xstrndup(q + 1, (size_t)(close - (q + 1)));
        q = skip_sp(close + 1);
    }
    const char *uri_beg = q;
    while (*q && *q != ' ' && *q != '\t') q++;
    if (q == uri_beg) { free(opts); return NULL; }
    char *uri = xstrndup(uri_beg, (size_t)(q - uri_beg));
    char *rw = snapshot_rewrite_uri(uri);
    free(uri);
    if (!rw) { free(opts); return NULL; }
    /* 剥 check-valid-until=no/false 选项（snapshot 冻结源
     * 配套选项，换官方源后留着会关 Valid-Until 校验） */
    struct sbuf ob; sb_init(&ob);
    if (opts) {
        char *save = NULL;
        for (char *tk = strtok_r(opts, " \t", &save); tk;
             tk = strtok_r(NULL, " \t", &save)) {
            if (strncasecmp(tk, "check-valid-until=", 18) == 0) continue;
            if (ob.len) sb_add(&ob, " ");
            sb_add(&ob, tk);
        }
    }
    free(opts);
    struct sbuf sb; sb_init(&sb);
    sb_addn(&sb, line, (size_t)(p - line));
    sb_add(&sb, is_src ? "deb-src" : "deb");
    if (ob.len) sb_addf(&sb, " [%s]", ob.buf);
    sb_free(&ob);
    sb_addf(&sb, " %s%s", rw, q);
    free(rw);
    return sb.buf;
}

static int fix_debian_security_sources(struct txn *t)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) return 2;
    struct debsrc_state st;
    debsrc_collect(&st, &di);
    int queued = 0;
    /* deep19 A P1-5：坏段注释 + snapshot 变换同文件单趟
     * 合并一次整写（旧先注释 FS_WRITE、后 snapshot 基于
     * 原文 FS_WRITE 覆盖，坏段注释被撤销）。 */
    {
        struct strvec files = {0};
        if (eng_is_regular_file(RP("/etc/apt/sources.list")))
            sv_push_dup(&files, "/etc/apt/sources.list");
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/apt/sources.list.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++)
                if (ends_with(names[i], ".list") || ends_with(names[i], ".sources"))
                    sv_push(&files, str_fmt("/etc/apt/sources.list.d/%s", names[i]));
            eng_listdir_free(names, nn);
        }
        for (int i = 0; i < st.n_bad_stanzas; i++)
            if (!debsrc_strvec_contains(&files, st.bad_stanzas[i].file))
                sv_push_dup(&files, st.bad_stanzas[i].file);
        for (size_t fi = 0; fi < files.n; fi++) {
            const char *f = files.v[fi];
            char *c = NULL;
            if (read_text(f, &c) != 0 || !c) { free(c); continue; }
            int n = 0, changed = 0, snap_changed = 0;
            char **lines = split_lines(c, &n);
            struct sbuf sb; sb_init(&sb);
            for (int i = 0; i < n; i++) {
                int in_bad = 0;
                for (int j = 0; j < st.n_bad_stanzas; j++)
                    if (strcmp(st.bad_stanzas[j].file, f) == 0 &&
                        i >= st.bad_stanzas[j].start &&
                        i <= st.bad_stanzas[j].end) { in_bad = 1; break; }
                const char *p = skip_sp(lines[i]);
                if (in_bad && *p != '\0' && *p != '#') {
                    sb_addf(&sb, "#%s\n", lines[i]);
                    changed = 1;
                    continue;
                }
                char *rw = in_bad ? NULL : snapshot_rewrite_line(lines[i]);
                if (rw) {
                    sb_addf(&sb, "%s\n", rw);
                    free(rw);
                    changed = 1;
                    snap_changed = 1;
                } else {
                    sb_addf(&sb, "%s\n", lines[i]);
                }
            }
            free_lines(lines, n);
            free(c);
            /* deb822 Check-Valid-Until: no 字段随 snapshot
             * 变换一并注释（第二趟基于已变换内容） */
            if (snap_changed && sb.buf &&
                strstr(sb.buf, "Check-Valid-Until")) {
                int n2 = 0;
                char **l2 = split_lines(sb.buf, &n2);
                struct sbuf sb2; sb_init(&sb2);
                for (int i = 0; i < n2; i++) {
                    const char *p = skip_sp(l2[i]);
                    if (strncasecmp(p, "Check-Valid-Until:", 18) == 0)
                        sb_addf(&sb2, "#%s\n", l2[i]);
                    else
                        sb_addf(&sb2, "%s\n", l2[i]);
                }
                free_lines(l2, n2);
                sb_free(&sb);
                sb = sb2;
            }
            if (changed && sb.buf) {
                txn_queue_fs_write_nofollow(t, RP(f), sb.buf);
                queued = 1;
            }
            sb_free(&sb);
        }
        sv_free(&files);
    }
    /* 缺源补官方行：have_* 已按终态口径（坏段不提交，
     * P1-13），注释坏段后缺的源在此补齐 */
    {
        char cbuf[64], sbuf[96];
        const char *cod = expected_debian_codename(&di, cbuf, sizeof(cbuf));
        const char *sec_suite = expected_security_suite(&di, sbuf, sizeof(sbuf));
        int cod_known = cod && (strcmp(cod, "bullseye") == 0 ||
                                strcmp(cod, "bookworm") == 0 ||
                                strcmp(cod, "trixie") == 0);
        if (cod && *cod && cod_known &&
            strcasecmp(di.id, "debian") == 0) {
            if (!st.have_main) {
                char *line = str_fmt("deb http://deb.debian.org/debian %s main", cod);
                txn_queue_fs_append(t, RP("/etc/apt/sources.list"), line);
                free(line);
                queued = 1;
            }
            if (!st.have_updates) {
                char *line = str_fmt("deb http://deb.debian.org/debian %s-updates main", cod);
                txn_queue_fs_append(t, RP("/etc/apt/sources.list"), line);
                free(line);
                queued = 1;
            }
            if (!st.have_security && sec_suite && *sec_suite) {
                char *line = str_fmt("deb http://security.debian.org/debian-security %s main",
                                     sec_suite);
                txn_queue_fs_append(t, RP("/etc/apt/sources.list"), line);
                free(line);
                queued = 1;
            }
        }
    }
    debsrc_free(&st);
    return queued ? 0 : 2;
}

/* ================= 3. gdm3_security GDM3 登录安全 =================
 * 覆盖 desktop_autologin 与 login_screen_hardening 未覆盖的 GDM3 安全面：
 *   - [daemon] TimedLoginEnable/TimedLogin：定时自动登录（与 AutomaticLogin
 *     不同的第二条自动登录路径；desktop_autologin 只扫 AutomaticLoginEnable）
 *   - [daemon] WaylandEnable=false：GDM 以 Xorg 运行，会话隔离弱于 Wayland
 *   - [daemon] DefaultSession=*-xorg：默认会话为 Xorg 会话
 *   - [security] DisallowTCP=false：允许 X TCP 连接
 * 生效文件只取 /etc/gdm3/daemon.conf（Debian 的 GDM3 只读它；Ubuntu 才用
 * custom.conf。custom.conf 的违规值只作“死配置”WARN，不判 FAIL、不修）。
 * 自动登录（AutomaticLoginEnable）与用户列表/XDMCP 分别由 desktop_autologin
 * 与 login_screen_hardening 判定，本项不重复 FAIL。GDM3 未安装时
 * F_UNSUPPORTED（不误报 FAIL）。 */
struct gdm3_state {
    int present;
    int timed_enable;      /* -1 未设置，0 false，1 true（daemon.conf 的值） */
    char timed_user[128];
    int wayland_disabled;  /* WaylandEnable=false */
    char default_session[128];
    int disallow_tcp_off;  /* [security] DisallowTCP=false */
    int custom_timed;      /* custom.conf 置了 TimedLoginEnable=true（不生效，见下） */
    int custom_tcp_off;    /* custom.conf 置了 DisallowTCP=false（不生效） */
    int allow_root;        /* [security] AllowRoot=true（deep14，容忍空格） */
    int custom_allow_root; /* custom.conf AllowRoot=true（不生效） */
};

static void gdm3_collect(struct gdm3_state *st)
{
    memset(st, 0, sizeof(*st));
    st->timed_enable = -1;
    if (eng_is_directory(RP("/etc/gdm3")) || eng_is_executable_file(RP("/usr/sbin/gdm3")) || pkg_installed("gdm3"))
        st->present = 1;
    if (!st->present) return;
    /* Debian 的 GDM3 只读 /etc/gdm3/daemon.conf（man gdm3）；Ubuntu 才用
     * custom.conf。custom.conf 的值在 Debian 上不生效（审查 P1：旧实现
     * 把 custom.conf 当有效配置，会误报 FAIL、修错文件）。只读它来
     * 提示“死配置”，不参与判定。 */
    char *c = NULL;
    if (read_text("/etc/gdm3/daemon.conf", &c) == 0) {
        char v[128];
        if (ini_get(c, "daemon", "TimedLoginEnable", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b)) st->timed_enable = b;
        }
        if (ini_get(c, "daemon", "TimedLogin", v, sizeof(v)))
            snprintf(st->timed_user, sizeof(st->timed_user), "%s", v);
        if (ini_get(c, "daemon", "WaylandEnable", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b) && b == 0) st->wayland_disabled = 1;
        }
        if (ini_get(c, "daemon", "DefaultSession", v, sizeof(v)))
            snprintf(st->default_session, sizeof(st->default_session), "%s", v);
        if (ini_get(c, "security", "DisallowTCP", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b) && b == 0) st->disallow_tcp_off = 1;
        }
        if (ini_get(c, "security", "AllowRoot", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b) && b == 1) st->allow_root = 1;
        }
        free(c);
    }
    char *cc = NULL;
    if (read_text("/etc/gdm3/custom.conf", &cc) == 0) {
        char v[128];
        if (ini_get(cc, "daemon", "TimedLoginEnable", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b) && b == 1) st->custom_timed = 1;
        }
        if (ini_get(cc, "security", "DisallowTCP", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b) && b == 0) st->custom_tcp_off = 1;
        }
        if (ini_get(cc, "security", "AllowRoot", v, sizeof(v))) {
            int b;
            if (ccs_parse_bool(v, &b) && b == 1) st->custom_allow_root = 1;
        }
        free(cc);
    }
}

static int gdm_timed_exempt(const char *user)
{
    if (!user || !*user) return 0;
    if (ccs_scenario_key_present_trusted("allow_autologin_user")) {
        const char *v = cfg_get("scenario", "allow_autologin_user");
        return v && strcmp(v, user) == 0;
    }
    const char *ev = profile_expected_value("lightdm_slick_security",
                                            "allow_autologin_user");
    return ev && strcmp(ev, user) == 0;
}
static int scan_gdm3_security(struct findings *out)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) {
        findings_add(out, F_UNSUPPORTED, "非 Debian 环境，本项不适用");
        return 0;
    }
    struct gdm3_state st;
    gdm3_collect(&st);
    if (!st.present) {
        findings_add(out, F_UNSUPPORTED, "未安装 GDM3（无 /etc/gdm3 与 gdm3 包），本项不适用");
        return 0;
    }
    if (st.timed_enable == 1 && gdm_timed_exempt(st.timed_user)) {
        findings_add(out, F_PASS, "GDM3 定时自动登录用户 %s 为场景要求（allow_autologin_user 已声明），保留", st.timed_user);
    } else if (st.timed_enable == 1) {
        if (st.timed_user[0])
            findings_add(out, F_FAIL, "GDM3 定时自动登录已启用：%s（TimedLoginEnable=true，绕过登录认证）", st.timed_user);
        else
            findings_add(out, F_FAIL, "GDM3 定时自动登录已启用（TimedLoginEnable=true，绕过登录认证）");
    }
    else if (st.timed_enable == 0)
        findings_add(out, F_PASS, "GDM3 定时自动登录已关闭");
    else if (st.timed_user[0])
        findings_add(out, F_FAIL, "GDM3 TimedLogin 残留行：%s（未启用但残留行须清理，保留 GDM 本身）",
                     st.timed_user);
    else
        findings_add(out, F_PASS, "GDM3 未配置定时自动登录（使用发行版默认：关闭）");
    if (st.wayland_disabled)
        findings_add(out, F_WARN, "GDM3 以 Xorg 运行（WaylandEnable=false），X11 会话无 Wayland 隔离");
    if (st.default_session[0] && ends_with(st.default_session, "-xorg"))
        findings_add(out, F_WARN, "GDM3 默认会话为 Xorg 会话（DefaultSession=%s）", st.default_session);
    else if (st.default_session[0])
        findings_add(out, F_PASS, "GDM3 默认会话为 %s", st.default_session);
    if (st.allow_root)
        findings_add(out, F_FAIL, "GDM3 AllowRoot=true（允许 root 图形登录，[security]）");
    else
        findings_add(out, F_PASS, "GDM3 AllowRoot 未开启（root 图形登录已禁）");
    if (st.disallow_tcp_off)
        findings_add(out, F_FAIL, "GDM3 允许 X TCP 连接（[security] DisallowTCP=false）");
    else
        findings_add(out, F_PASS, "GDM3 X TCP 已禁（DisallowTCP 未显式关闭）");
    /* 死配置提示：custom.conf 的值在 Debian 上不生效，只告警不判 FAIL。 */
    if (st.custom_timed)
        findings_add(out, F_WARN, "custom.conf 含 TimedLoginEnable=true，但 Debian GDM3 只读 daemon.conf，该设置不生效");
    if (st.custom_tcp_off)
        findings_add(out, F_WARN, "custom.conf 含 DisallowTCP=false，但 Debian GDM3 只读 daemon.conf，该设置不生效");
    if (st.custom_allow_root)
        findings_add(out, F_WARN, "custom.conf 含 AllowRoot=true，但 Debian GDM3 只读 daemon.conf，该设置不生效");
    return 0;
}

static int fix_gdm3_security(struct txn *t)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) return 2;
    struct gdm3_state st;
    gdm3_collect(&st);
    if (!st.present) return 2;
    /* 只修本项独占的键：TimedLoginEnable 与 DisallowTCP，写入 daemon.conf
     *（Debian 唯一生效文件；custom.conf 不修）。AutomaticLoginEnable
     * 由 desktop_autologin 修，WaylandEnable/DefaultSession 改动可能影响
     * NVIDIA 等 Xorg 依赖场景，只报告不修。 */
    int timed_bad = (st.timed_enable == 1 || st.timed_user[0]) &&
                    !gdm_timed_exempt(st.timed_user);
    if (!timed_bad && !st.disallow_tcp_off && !st.allow_root) return 2;
    /* deep14 P0：关 timed autologin 前模拟管理员路径 */
    int close_ok = ccs_usable_admin_path(NULL, 1);
    if (timed_bad && !close_ok && !st.disallow_tcp_off && !st.allow_root) {
        ccs_fix_skip_reason_set("无口令型可用管理员路径，未关闭 GDM 定时自动登录（防组合锁死）");
        return 2;
    }
    char *c = NULL;
    if (read_text("/etc/gdm3/daemon.conf", &c) != 0) return 2;
    char *edited = c;
    if (timed_bad && close_ok && st.timed_user[0]) {
        /* 注释 TimedLogin 残留行（容忍行首空格），保留 GDM 本身 */
        int n = 0;
        char **lines = split_lines(edited, &n);
        struct sbuf sb; sb_init(&sb);
        for (int i = 0; i < n; i++) {
            const char *q = lines[i];
            while (*q == ' ' || *q == '\t') q++;
            if (strncmp(q, "TimedLogin", 10) == 0 && q[10] != 'E')
                sb_add(&sb, "#");
            sb_add(&sb, lines[i]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(edited);
        edited = xstrdup(sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    if (timed_bad && close_ok) {
        char *n2 = ini_set(edited, "daemon", "TimedLoginEnable", "false");
        free(edited); edited = n2;
    }
    if (st.disallow_tcp_off) {
        char *n2 = ini_set(edited, "security", "DisallowTCP", "true");
        free(edited); edited = n2;
    }
    if (st.allow_root) {
        char *n2 = ini_set(edited, "security", "AllowRoot", "false");
        free(edited); edited = n2;
    }
    txn_queue_fs_write(t, RP("/etc/gdm3/daemon.conf"), edited);
    free(edited);
    return 0;
}

/* ================= 4. debian_desktop_session_policy Debian 桌面会话策略 =================
 * 对 Debian 常见 GNOME/Xfce/KDE/LightDM 组合做适用性判断：
 *   - Xfce：系统级 xfce4-screensaver 配置（lock-enabled、idle-activation-delay、
 *     lock-delay）与 thunar-volman 自动挂载（screen_lock 只覆盖 GNOME/Cinnamon）
 *   - KDE：系统级 kscreenlockerrc（Autolock、Timeout、LockOnResume）
 *   - GNOME/MATE/Cinnamon：锁屏与自动挂载由 screen_lock 项覆盖，本项只作适用性说明
 *   - LightDM：自动登录/来宾由 desktop_autologin 项判定，本项只作适用性说明
 * 桌面缺失时 F_UNSUPPORTED，不误报。修复只改明确违规的显式值（Xfce XML
 * 与 KDE INI 均走整文件文本变换再 FS_WRITE）；用户级/缺省配置不碰。 */
struct debdesk_state {
    int have_gnome, have_xfce, have_kde, have_mate, have_cinnamon, have_lightdm;
    int xfce_present;       /* 系统级 xfce4-screensaver.xml 存在 */
    int xfce_lock;          /* -1 未设置，0 false，1 true */
    long xfce_idle_min;     /* -1 未设置（分钟） */
    long xfce_lock_delay;   /* -1 未设置（秒） */
    int xfce_automount;     /* thunar-volman automount-drives/media 为 true */
    int kde_present;        /* 系统级 kscreenlockerrc 存在 */
    int kde_autolock;       /* -1 未设置，0 false，1 true */
    long kde_timeout_min;   /* -1 未设置（分钟） */
    int kde_lock_on_resume; /* -1 未设置，0 false，1 true */
};

/* xfconf XML 单行属性取值：行含 name="<prop>" 时取同行 value="..."。 */
static int xfconf_prop_value(const char *content, const char *prop, char *val, size_t vsz)
{
    int n = 0, found = 0;
    char **lines = split_lines(content, &n);
    char *pat = str_fmt("name=\"%s\"", prop);
    for (int i = 0; i < n && !found; i++) {
        if (!strstr(lines[i], pat)) continue;
        const char *v = strstr(lines[i], "value=\"");
        if (!v) continue;
        v += 7;
        const char *e = strchr(v, '"');
        if (!e) continue;
        size_t l = (size_t)(e - v);
        if (l >= vsz) l = vsz - 1;
        memcpy(val, v, l);
        val[l] = '\0';
        found = 1;
    }
    free(pat);
    free_lines(lines, n);
    return found;
}

/* xfconf XML 单行属性改值：含 name="<prop>" 的行内 value="..." 替换为新值。 */
static char *xfconf_prop_set(const char *content, const char *prop, const char *newval)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *pat = str_fmt("name=\"%s\"", prop);
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n; i++) {
        if (strstr(lines[i], pat)) {
            const char *v = strstr(lines[i], "value=\"");
            if (v) {
                const char *e = strchr(v + 7, '"');
                if (e) {
                    sb_addf(&sb, "%.*svalue=\"%s\"%s\n",
                            (int)(v - lines[i]), lines[i], newval, e + 1);
                    continue;
                }
            }
        }
        sb_addf(&sb, "%s\n", lines[i]);
    }
    free(pat);
    free_lines(lines, n);
    char *res = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return res;
}

static void debdesk_collect(struct debdesk_state *st)
{
    memset(st, 0, sizeof(*st));
    st->xfce_lock = st->kde_autolock = st->kde_lock_on_resume = -1;
    st->xfce_idle_min = st->xfce_lock_delay = st->kde_timeout_min = -1;
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/usr/share/xsessions"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            if (strcmp(names[i], "gnome.desktop") == 0 || strcmp(names[i], "gnome-xorg.desktop") == 0)
                st->have_gnome = 1;
            else if (strcmp(names[i], "xfce.desktop") == 0)
                st->have_xfce = 1;
            else if (strcmp(names[i], "plasma.desktop") == 0)
                st->have_kde = 1;
            else if (strcmp(names[i], "mate.desktop") == 0)
                st->have_mate = 1;
            else if (strcmp(names[i], "cinnamon.desktop") == 0)
                st->have_cinnamon = 1;
        }
        eng_listdir_free(names, nn);
    }
    names = NULL;
    nn = 0;
    if (eng_listdir(RP("/usr/share/wayland-sessions"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++)
            if (strcmp(names[i], "gnome.desktop") == 0 || strcmp(names[i], "plasma.desktop") == 0) {
                if (strcmp(names[i], "gnome.desktop") == 0) st->have_gnome = 1;
                else st->have_kde = 1;
            }
        eng_listdir_free(names, nn);
    }
    if (eng_is_directory(RP("/etc/lightdm"))) st->have_lightdm = 1;
    /* Xfce 系统级配置 */
    char *xc = NULL;
    if (read_text("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml", &xc) == 0) {
        st->xfce_present = 1;
        char v[64];
        int b;
        if (xfconf_prop_value(xc, "lock-enabled", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->xfce_lock = b;
        long tmp;
        if (xfconf_prop_value(xc, "idle-activation-delay", v, sizeof(v)) && parse_uint_val(v, &tmp))
            st->xfce_idle_min = tmp; /* xfce4-screensaver 空闲延迟单位为分钟 */
        if (xfconf_prop_value(xc, "lock-delay", v, sizeof(v)) && parse_uint_val(v, &tmp))
            st->xfce_lock_delay = tmp; /* 锁屏延迟单位为秒 */
        free(xc);
    }
    char *tv = NULL;
    if (read_text("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/thunar-volman.xml", &tv) == 0) {
        char v[64];
        int b;
        if ((xfconf_prop_value(tv, "automount-drives", v, sizeof(v)) && ccs_parse_bool(v, &b) && b == 1) ||
            (xfconf_prop_value(tv, "automount-media", v, sizeof(v)) && ccs_parse_bool(v, &b) && b == 1))
            st->xfce_automount = 1;
        free(tv);
    }
    /* KDE 系统级配置 */
    char *kc = NULL;
    if (read_text("/etc/xdg/kscreenlockerrc", &kc) == 0) {
        st->kde_present = 1;
        char v[64];
        int b;
        long tmp;
        if (ini_get(kc, "Daemon", "Autolock", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->kde_autolock = b;
        if (ini_get(kc, "Daemon", "Timeout", v, sizeof(v)) && parse_uint_val(v, &tmp))
            st->kde_timeout_min = tmp; /* kscreenlocker 超时单位为分钟 */
        if (ini_get(kc, "Daemon", "LockOnResume", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->kde_lock_on_resume = b;
        free(kc);
    }
}

static int scan_debian_desktop_session_policy(struct findings *out)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) {
        findings_add(out, F_UNSUPPORTED, "非 Debian 环境，本项不适用");
        return 0;
    }
    struct debdesk_state st;
    debdesk_collect(&st);
    if (!st.have_gnome && !st.have_xfce && !st.have_kde && !st.have_mate && !st.have_cinnamon) {
        findings_add(out, F_UNSUPPORTED, "未安装图形桌面会话（/usr/share/xsessions 下无 GNOME/Xfce/KDE/MATE/Cinnamon），本项不适用");
        return 0;
    }
    struct sbuf sb;
    sb_init(&sb);
    if (st.have_gnome) sb_add(&sb, "GNOME");
    if (st.have_xfce) sb_addf(&sb, "%sXfce", sb.buf && *sb.buf ? "、" : "");
    if (st.have_kde) sb_addf(&sb, "%sKDE Plasma", sb.buf && *sb.buf ? "、" : "");
    if (st.have_mate) sb_addf(&sb, "%sMATE", sb.buf && *sb.buf ? "、" : "");
    if (st.have_cinnamon) sb_addf(&sb, "%sCinnamon", sb.buf && *sb.buf ? "、" : "");
    findings_add(out, F_PASS, "已安装桌面会话：%s", sb.buf ? sb.buf : "?");
    sb_free(&sb);
    if (st.have_gnome)
        findings_add(out, F_PASS, "GNOME 锁屏与自动挂载由 screen_lock 项覆盖，本项不重复判定");
    if (st.have_mate)
        findings_add(out, F_PASS, "MATE 锁屏由 screen_lock 项覆盖（org.mate.screensaver），本项不重复判定");
    if (st.have_cinnamon)
        findings_add(out, F_PASS, "Cinnamon 锁屏由 screen_lock 项覆盖（org.cinnamon 键），本项不重复判定");
    if (st.have_lightdm)
        findings_add(out, F_PASS, "LightDM 自动登录/来宾由 desktop_autologin 项判定，本项不重复判定");
    if (st.have_xfce) {
        if (!st.xfce_present) {
            findings_add(out, F_PASS, "Xfce 已安装但无系统级 xfce4-screensaver 配置（使用用户/上游默认，不误报）");
        } else {
            long max_idle = exp_long("debian_desktop_session_policy", "max_idle_minutes", 15);
            long max_delay = exp_long("debian_desktop_session_policy", "max_lock_delay_seconds", 60);
            if (st.xfce_lock == 0)
                findings_add(out, F_FAIL, "Xfce 屏保锁定已关闭（xfce4-screensaver lock-enabled=false）");
            else
                findings_add(out, F_PASS, "Xfce 屏保锁定已启用%s",
                             st.xfce_lock < 0 ? "（未显式设置，使用上游默认）" : "");
            if (st.xfce_idle_min >= 0 && st.xfce_idle_min > max_idle)
                findings_add(out, F_FAIL, "Xfce 屏保空闲延迟 %ld 分钟，超过上限 %ld 分钟", st.xfce_idle_min, max_idle);
            else if (st.xfce_idle_min >= 0)
                findings_add(out, F_PASS, "Xfce 屏保空闲延迟 %ld 分钟", st.xfce_idle_min);
            if (st.xfce_lock_delay >= 0 && st.xfce_lock_delay > max_delay)
                findings_add(out, F_FAIL, "Xfce 锁屏延迟 %ld 秒，超过上限 %ld 秒", st.xfce_lock_delay, max_delay);
            else if (st.xfce_lock_delay >= 0)
                findings_add(out, F_PASS, "Xfce 锁屏延迟 %ld 秒", st.xfce_lock_delay);
        }
        if (st.xfce_automount)
            findings_add(out, F_WARN, "Xfce 自动挂载已启用（thunar-volman automount-drives/media=true），可移动介质插入即挂载");
    }
    if (st.have_kde) {
        if (!st.kde_present) {
            findings_add(out, F_PASS, "KDE 已安装但无系统级 kscreenlockerrc 配置（使用用户/上游默认，不误报）");
        } else {
            long max_timeout = exp_long("debian_desktop_session_policy", "max_lock_timeout_minutes", 15);
            if (st.kde_autolock == 0)
                findings_add(out, F_FAIL, "KDE 屏幕锁定已关闭（kscreenlockerrc [Daemon] Autolock=false）");
            else
                findings_add(out, F_PASS, "KDE 屏幕自动锁定已启用%s",
                             st.kde_autolock < 0 ? "（未显式设置，使用上游默认）" : "");
            if (st.kde_timeout_min >= 0 && st.kde_timeout_min > max_timeout)
                findings_add(out, F_FAIL, "KDE 锁屏超时 %ld 分钟，超过上限 %ld 分钟", st.kde_timeout_min, max_timeout);
            else if (st.kde_timeout_min >= 0)
                findings_add(out, F_PASS, "KDE 锁屏超时 %ld 分钟", st.kde_timeout_min);
            if (st.kde_lock_on_resume == 0)
                findings_add(out, F_WARN, "KDE 从挂起恢复时不锁定屏幕（LockOnResume=false）");
        }
    }
    return 0;
}

static int fix_debian_desktop_session_policy(struct txn *t)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) return 2;
    struct debdesk_state st;
    debdesk_collect(&st);
    int queued = 0;
    long max_idle = exp_long("debian_desktop_session_policy", "max_idle_minutes", 15);
    long max_delay = exp_long("debian_desktop_session_policy", "max_lock_delay_seconds", 60);
    long max_timeout = exp_long("debian_desktop_session_policy", "max_lock_timeout_minutes", 15);
    /* Xfce：只修明确违规的显式值。 */
    if (st.have_xfce && st.xfce_present) {
        int bad_lock = st.xfce_lock == 0;
        int bad_idle = st.xfce_idle_min >= 0 && st.xfce_idle_min > max_idle;
        int bad_delay = st.xfce_lock_delay >= 0 && st.xfce_lock_delay > max_delay;
        if (bad_lock || bad_idle || bad_delay) {
            char *c = NULL;
            if (read_text("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml", &c) == 0) {
                char *edited = c;
                if (bad_lock) {
                    char *n2 = xfconf_prop_set(edited, "lock-enabled", "true");
                    free(edited); edited = n2;
                }
                if (bad_idle) {
                    char *buf = str_fmt("%ld", max_idle);
                    char *n2 = xfconf_prop_set(edited, "idle-activation-delay", buf);
                    free(buf);
                    free(edited); edited = n2;
                }
                if (bad_delay) {
                    char *buf = str_fmt("%ld", max_delay);
                    char *n2 = xfconf_prop_set(edited, "lock-delay", buf);
                    free(buf);
                    free(edited); edited = n2;
                }
                txn_queue_fs_write(t, RP("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml"), edited);
                free(edited);
                queued = 1;
            }
        }
    }
    /* KDE：只修明确违规的显式值。 */
    if (st.have_kde && st.kde_present) {
        int bad_auto = st.kde_autolock == 0;
        int bad_timeout = st.kde_timeout_min >= 0 && st.kde_timeout_min > max_timeout;
        if (bad_auto || bad_timeout) {
            char *c = NULL;
            if (read_text("/etc/xdg/kscreenlockerrc", &c) == 0) {
                char *edited = c;
                if (bad_auto) {
                    char *n2 = ini_set(edited, "Daemon", "Autolock", "true");
                    free(edited); edited = n2;
                }
                if (bad_timeout) {
                    char *buf = str_fmt("%ld", max_timeout);
                    char *n2 = ini_set(edited, "Daemon", "Timeout", buf);
                    free(buf);
                    free(edited); edited = n2;
                }
                txn_queue_fs_write(t, RP("/etc/xdg/kscreenlockerrc"), edited);
                free(edited);
                queued = 1;
            }
        }
    }
    return queued ? 0 : 2;
}

/* ================= 5. debian_apparmor_enforce AppArmor 强制比例（只读审计） =================
 * 在现有 apparmor_status（是否加载）基础上检查 enforce/complain profile
 * 比例与关键服务 profile：解析 /sys/kernel/security/apparmor/profiles
 * （走 RP，沙箱夹具可用；不调 aa-status CLI，避免宿主状态渗入）；
 * 关键服务以 /usr/sbin 下二进制存在为准，profile 名按内核侧写法归一化
 * （去前导 "/"、"/" 转 "."，如 /usr/sbin/sshd → usr.sbin.sshd）。
 * 只读优先：enforce 变更需人工确认，本项 fix 恒返回 2（仿照
 * linux_update_reboot 的只读姿态）。 */
struct aa_profile {
    char name[256];   /* 归一化后的 profile 名 */
    int mode;         /* 0 enforce，1 complain，2 其他（kill/unconfined 等） */
};

/* 内核侧 profile 名归一化：去前导 "/"、"/" 转 "."（如 /usr/sbin/sshd →
 * usr.sbin.sshd）。内核名可能含 usrmerge 交替前缀 "/{,usr/}" 或
 * "/{usr/,}"（dhclient 的 profile 名即 "/{,usr/}sbin/dhclient"，覆盖
 * /sbin 与 /usr/sbin 两个挂载点，见 Debian Handbook 的 aa-status 输出）；
 * 归一化时按 /usr/ 侧取值（Debian 已 usrmerge），否则该名永不与目标
 * "usr.sbin.dhclient" 匹配，关键服务检查恒报缺失（审查 P1）。 */
static void aa_normalize_name(const char *raw, char *out, size_t osz)
{
    size_t j = 0;
    const char *p = raw;
    if (strncmp(p, "/{,usr/}", 8) == 0 || strncmp(p, "/{usr/,}", 8) == 0) {
        if (osz > 5) { memcpy(out, "usr.", 4); j = 4; }
        p += 8;
    }
    for (size_t i = 0; p[i] && j + 1 < osz; i++) {
        if (i == 0 && p[i] == '/') continue;
        out[j++] = p[i] == '/' ? '.' : p[i];
    }
    out[j] = '\0';
}

static int scan_debian_apparmor_enforce(struct findings *out)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) {
        findings_add(out, F_UNSUPPORTED, "非 Debian 环境，本项不适用");
        return 0;
    }
    char *content = NULL;
    if (read_text("/sys/kernel/security/apparmor/profiles", &content) != 0) {
        if (eng_is_directory(RP("/etc/apparmor.d")) || eng_is_executable_file(RP("/usr/sbin/aa-status")))
            findings_add(out, F_UNSUPPORTED,
                         "AppArmor profiles 未加载（/sys/kernel/security/apparmor/profiles 不可读），"
                         "启用状态由 apparmor_status 项判定");
        else
            findings_add(out, F_UNSUPPORTED, "未发现 AppArmor（无 profiles 与 /etc/apparmor.d），本项不适用");
        return 0;
    }
    int n = 0;
    char **lines = split_lines(content, &n);
    struct aa_profile *profiles = NULL;
    int nprof = 0, cap = 0;
    int enf = 0, comp = 0, other = 0;
    for (int i = 0; i < n; i++) {
        const char *line = lines[i];
        if (!*skip_sp(line)) continue;
        const char *lp = strrchr(line, '(');
        if (!lp) continue;
        int mode = 2;
        if (strncmp(lp, "(enforce)", 9) == 0) mode = 0;
        else if (strncmp(lp, "(complain)", 10) == 0) mode = 1;
        /* 名字 = 左括号前的部分，去尾部空白。 */
        size_t nl = (size_t)(lp - line);
        while (nl > 0 && (line[nl - 1] == ' ' || line[nl - 1] == '\t')) nl--;
        if (nl == 0) continue;
        char *raw = xstrndup(line, nl);
        if (nprof >= cap) {
            cap = cap ? cap * 2 : 16;
            profiles = xrealloc(profiles, (size_t)cap * sizeof(*profiles));
        }
        aa_normalize_name(raw, profiles[nprof].name, sizeof(profiles[nprof].name));
        profiles[nprof].mode = mode;
        nprof++;
        if (mode == 0) enf++;
        else if (mode == 1) comp++;
        else other++;
        free(raw);
    }
    free_lines(lines, n);
    free(content);
    if (nprof == 0) {
        findings_add(out, F_WARN, "AppArmor profiles 文件为空（无已加载 profile）");
        free(profiles);
        return 0;
    }
    long min_ratio = exp_long("debian_apparmor_enforce", "min_enforce_ratio_pct", 80);
    if (min_ratio < 0) min_ratio = 0;
    if (min_ratio > 100) min_ratio = 100;
    /* P2-27：分母为全部已加载 profile（含 unconfined/kill 等其他
     * 模式），1 enforce + 50 其他不得报 PASS。 */
    long pct = (long)(100 * enf / nprof);
    if (enf == 0) {
        findings_add(out, F_FAIL, "AppArmor 已加载 %d 个 profile，但无一为 enforce 模式（%d complain、%d 其他）",
                     nprof, comp, other);
    } else if (pct < min_ratio) {
        findings_add(out, F_FAIL,
                     "AppArmor enforce 比例仅 %ld%%（%d enforce / %d complain / %d 其他，共 %d），低于期望 %ld%%",
                     pct, enf, comp, other, nprof, min_ratio);
    } else if (comp == 0 && other == 0) {
        findings_add(out, F_PASS, "AppArmor 全部 %d 个 profile 为 enforce 模式", enf);
    } else {
        findings_add(out, F_PASS,
                     "AppArmor enforce 比例 %ld%%（%d enforce / %d complain / %d 其他，共 %d）",
                     pct, enf, comp, other, nprof);
    }
    /* 关键服务 profile：二进制存在但 profile 缺失/为 complain 时 WARN。 */
    static const char *const KEY_SERVICES[] = {
        "sshd", "apache2", "cupsd", "dhclient", "named", "smbd", "nmbd",
        "dovecot", "chronyd", "dnsmasq", NULL };
    struct sbuf sb;
    sb_init(&sb);
    int enforced_n = 0;
    for (int i = 0; KEY_SERVICES[i]; i++) {
        char *bin = str_fmt("/usr/sbin/%s", KEY_SERVICES[i]);
        if (!eng_is_executable_file(RP(bin))) { free(bin); continue; }
        char want[256];
        snprintf(want, sizeof(want), "usr.sbin.%s", KEY_SERVICES[i]);
        int found_mode = -1;
        for (int j = 0; j < nprof; j++)
            if (strcmp(profiles[j].name, want) == 0) { found_mode = profiles[j].mode; break; }
        if (found_mode < 0)
            findings_add(out, F_WARN, "关键服务 %s 已安装但无 AppArmor profile", KEY_SERVICES[i]);
        else if (found_mode == 1)
            findings_add(out, F_WARN, "关键服务 %s 的 AppArmor profile 为 complain 模式（不拦截）", KEY_SERVICES[i]);
        else {
            if (enforced_n) sb_add(&sb, "、");
            sb_add(&sb, KEY_SERVICES[i]);
            enforced_n++;
        }
        free(bin);
    }
    if (enforced_n > 0)
        findings_add(out, F_PASS, "关键服务 AppArmor profile 已 enforce：%s", sb.buf ? sb.buf : "");
    sb_free(&sb);
    free(profiles);
    return 0;
}

static int fix_debian_apparmor_enforce(struct txn *t)
{
    (void)t;
    return 2; /* 只读审计：enforce 变更（aa-enforce）需人工确认，本批不实现 */
}

/* ================= 6. debian_network_stack Debian 网络栈识别（只读） =================
 * 识别 NetworkManager/ifupdown/systemd-networkd，避免把 Ubuntu netplan
 * 逻辑误套到 Debian；为 resolv/firewall 提供事实（DNS 解析方式与防火墙
 * 后端存在性）。只读：fix 恒返回 2。 */
struct debnet_state {
    int have_nm;        /* NetworkManager */
    int have_ifupdown;  /* /etc/network/interfaces 含非 lo 的 iface 行 */
    int have_networkd;  /* systemd-networkd 单元 + .network 文件 */
    int networkd_unit;  /* 仅单元存在，无 .network 文件 */
    int have_netplan_yaml;
    int have_netplan_bin;
    int ns_count;       /* resolv.conf nameserver 行数 */
    int via_resolved_stub; /* 经 127.0.0.53 存根解析 */
    int have_resolv_conf;
    struct strvec fw_backends; /* 已发现的防火墙后端名 */
};

static void debnet_collect(struct debnet_state *st)
{
    memset(st, 0, sizeof(*st));
    if (eng_is_executable_file(RP("/usr/sbin/NetworkManager")) ||
        eng_is_regular_file(RP("/lib/systemd/system/NetworkManager.service")) ||
        eng_is_regular_file(RP("/etc/NetworkManager/NetworkManager.conf")))
        st->have_nm = 1;
    char *ifs = NULL;
    if (read_text("/etc/network/interfaces", &ifs) == 0) {
        int n = 0;
        char **lines = split_lines(ifs, &n);
        for (int i = 0; i < n; i++) {
            const char *p = skip_sp(lines[i]);
            if (strncmp(p, "iface", 5) != 0) continue;
            p = skip_sp(p + 5);
            if (strncmp(p, "lo", 2) == 0 && (p[2] == ' ' || p[2] == '\t')) continue;
            st->have_ifupdown = 1;
        }
        free_lines(lines, n);
        free(ifs);
    }
    if (eng_is_regular_file(RP("/lib/systemd/system/systemd-networkd.service"))) {
        st->networkd_unit = 1;
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP("/etc/systemd/network"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++)
                if (ends_with(names[i], ".network")) st->have_networkd = 1;
            eng_listdir_free(names, nn);
        }
    }
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/etc/netplan"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++)
            if (ends_with(names[i], ".yaml") || ends_with(names[i], ".yml")) st->have_netplan_yaml = 1;
        eng_listdir_free(names, nn);
    }
    if (eng_is_executable_file(RP("/usr/sbin/netplan"))) st->have_netplan_bin = 1;
    char *rc = NULL;
    if (read_text("/etc/resolv.conf", &rc) == 0) {
        st->have_resolv_conf = 1;
        int n = 0;
        char **lines = split_lines(rc, &n);
        for (int i = 0; i < n; i++) {
            const char *p = skip_sp(lines[i]);
            if (strncmp(p, "nameserver", 10) != 0) continue;
            st->ns_count++;
            if (strstr(p, "127.0.0.53")) st->via_resolved_stub = 1;
        }
        free_lines(lines, n);
        free(rc);
    }
    if (eng_is_executable_file(RP("/usr/sbin/nft"))) sv_push_dup(&st->fw_backends, "nftables");
    if (eng_is_executable_file(RP("/usr/sbin/iptables"))) sv_push_dup(&st->fw_backends, "iptables");
    if (eng_is_executable_file(RP("/usr/sbin/ufw"))) sv_push_dup(&st->fw_backends, "ufw");
    if (eng_is_executable_file(RP("/usr/sbin/firewalld"))) sv_push_dup(&st->fw_backends, "firewalld");
}

static int scan_debian_network_stack(struct findings *out)
{
    struct debian_info di;
    debian_info_load(&di);
    if (!di.is_debian) {
        findings_add(out, F_UNSUPPORTED, "非 Debian 环境，本项不适用");
        return 0;
    }
    struct debnet_state st;
    debnet_collect(&st);
    int managers = (st.have_nm ? 1 : 0) + (st.have_ifupdown ? 1 : 0) + (st.have_networkd ? 1 : 0);
    if (managers == 0) {
        if (st.networkd_unit)
            findings_add(out, F_WARN, "未识别到网络管理后端（NetworkManager/ifupdown/systemd-networkd 均无配置）；但存在 systemd-networkd 单元（仅单元，无 .network 配置），可能未生效");
        else
            findings_add(out, F_WARN, "未识别到网络管理后端（NetworkManager/ifupdown/systemd-networkd 均无痕迹）");
    } else {
        struct sbuf sb;
        sb_init(&sb);
        if (st.have_nm) sb_add(&sb, "NetworkManager");
        if (st.have_ifupdown) sb_addf(&sb, "%sifupdown（/etc/network/interfaces）", sb.buf && *sb.buf ? " + " : "");
        if (st.have_networkd) sb_addf(&sb, "%ssystemd-networkd", sb.buf && *sb.buf ? " + " : "");
        else if (st.networkd_unit) sb_addf(&sb, "%ssystemd-networkd（仅单元，无 .network 配置）", sb.buf && *sb.buf ? " + " : "");
        findings_add(out, F_PASS, "网络管理后端：%s", sb.buf ? sb.buf : "?");
        sb_free(&sb);
        if (managers > 1)
            findings_add(out, F_PASS, "多种网络管理后端并存，各接口以实际生效配置为准（不套用单一后端假设）");
    }
    if (st.have_netplan_yaml)
        findings_add(out, F_WARN, "发现 netplan 配置（/etc/netplan/*.yaml，Ubuntu 网络管理方式）：Debian 下不由 netplan 管理网络，请勿套用 Ubuntu netplan 规则");
    else if (st.have_netplan_bin)
        findings_add(out, F_PASS, "已安装 netplan 工具但无 /etc/netplan 配置（未生效，不套用 netplan 规则）");
    if (!st.have_resolv_conf)
        findings_add(out, F_WARN, "无 /etc/resolv.conf（DNS 未配置，resolv 项将复核）");
    else if (st.ns_count == 0)
        findings_add(out, F_WARN, "resolv.conf 无 nameserver 行（DNS 未配置，resolv 项将复核）");
    else if (st.via_resolved_stub)
        findings_add(out, F_PASS, "DNS 经 systemd-resolved 存根解析（127.0.0.53，%d 个 nameserver 行）", st.ns_count);
    else
        findings_add(out, F_PASS, "DNS 直连解析（%d 个 nameserver 行）", st.ns_count);
    if (st.fw_backends.n == 0)
        findings_add(out, F_WARN, "未发现防火墙后端（nft/iptables/ufw/firewalld），firewall 项将复核");
    else {
        struct sbuf sb;
        sb_init(&sb);
        for (size_t i = 0; i < st.fw_backends.n; i++) {
            if (i) sb_add(&sb, "、");
            sb_add(&sb, st.fw_backends.v[i]);
        }
        findings_add(out, F_PASS, "防火墙后端可用：%s（为 firewall/firewall_rules 提供事实）", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    sv_free(&st.fw_backends);
    return 0;
}

static int fix_debian_network_stack(struct txn *t)
{
    (void)t;
    return 2; /* 只读：网络栈识别只提供事实，不改动网络配置 */
}

/* ---------- 注册表 ---------- */
const struct check_item linux_debian_checks[] = {
    {"debian_release_identity",       "Debian 版本识别",     "system",   RISK_LOW, scan_debian_release_identity,       fix_debian_release_identity},
    {"debian_security_sources",       "Debian 安全源策略",   "updates",  RISK_MED, scan_debian_security_sources,       fix_debian_security_sources},
    {"gdm3_security",                 "GDM3 登录安全",      "desktop",  RISK_MED, scan_gdm3_security,                 fix_gdm3_security},
    {"debian_desktop_session_policy", "Debian 桌面会话策略", "desktop",  RISK_MED, scan_debian_desktop_session_policy, fix_debian_desktop_session_policy},
    {"debian_apparmor_enforce",       "AppArmor 强制比例",   "security", RISK_MED, scan_debian_apparmor_enforce,       fix_debian_apparmor_enforce},
    {"debian_network_stack",          "Debian 网络栈识别",   "network",  RISK_LOW, scan_debian_network_stack,          fix_debian_network_stack},
};
const int linux_debian_checks_count = (int)(sizeof(linux_debian_checks) / sizeof(linux_debian_checks[0]));
