/* checks_mint.c — M2 cp-mint 模板差异项（v3 设计文档 §3.4）。
 *
 * 数据基础：Linux 共享 69 项 + §3.3 新增项；Mint 21 属 Ubuntu 22.04 系，
 * 但桌面、更新工具、包源、snap 策略与 Ubuntu 不同。本文件只含 §3.4 表格的 6 项：
 *   mint_release_identity    Mint 版本与 Ubuntu base 识别（只读）
 *   mintupdate_policy        mintupdate 自动刷新/安全更新策略与刷新新鲜度
 *   mint_sources_policy      Mint/Ubuntu 安全源、过期 CD-ROM/禁用仓库、Mint 专用源语义
 *   mint_snap_flatpak_policy snapd/flatpak 与沙箱应用清点（只读优先）
 *   cinnamon_security        Cinnamon 屏保/锁定/空闲/会话设置（与 screen_lock 互补）
 *   lightdm_slick_security   LightDM/slick-greeter 自动登录、guest、用户列表、会话选择
 *
 * 通则沿用 checks_v2s.c：scan 只读；fix 只排队；文件改动走 FS_* 动词
 * （整文件内容在排队期由 C 文本变换产生再 FS_WRITE，不用 sed/awk）；
 * 动态值一律 argv 步骤；路径经 RP()，沙箱根只在 selftest 内生效。
 *
 * 适用性纪律：6 项都只在 Mint 环境适用。Mint 判定复用 M1 通用 facts
 * （os_release.id == "linuxmint"，见 src/core/facts.h），辅以
 * /etc/linuxmint/info 存在性；非 Mint 环境一律 F_UNSUPPORTED，不误报、不误修。
 * 不写 Mint 专用事实键；版本/代号均取通用 os_release.* 事实与
 * /etc/linuxmint/info 文本。
 *
 * 期望值读取统一用 profile_expected_value()（M2-D 在 src/core/profile.h
 * 声明并实现；读 [profile.effective] 下 checks.<id>.expected_values.<key>，
 * 未设置返回 NULL）。本文件只做同签名 extern 声明，不另造读取路径；
 * 私有自测副本用 tests/m2_mint_stub.c 提供同签名 stub（仅私有副本，
 * 不随本文件合入共享树）。
 *
 * dconf fix 文件命名说明：沿用既有 screen_lock 的 00-mint-audit-* 前缀。
 * dconf 在同一 db 目录内按文件名排序合并、后者覆盖前者，因此 00- 前缀的
 * fix 文件只能覆盖排序在它之前的同名键；若某用户文件（如 50-foo）也设置
 * 同一键且排在后面，fix 不生效。现网 Mint 的 local.d 默认无冲突键，00-
 * 前缀与既有项一致；如需更强鲁棒性可改 99- 前缀，由协调员定夺，本文件不擅自改。
 *   - screen_lock 已写 dconf local.d 锁屏默认值（含 cinnamon 键）并上锁；
 *     cinnamon_security 只查“显式错误值 + 空闲上限 + disable-lock-screen”，
 *     fix 只写默认值文件，不再写第二份 locks 文件。
 *   - login_screen_hardening 已查 lightdm greeter-hide-users 与 XDMCP；
 *     lightdm_slick_security 的用户列表行与之共享证据（分组不同），XDMCP
 *     不再重复查。
 *   - apt_sources 已查 trusted=yes / deb-src / apt.conf.d 校验开关，本项不重复查、不重复修；
 *     mint_sources_policy 只补 Mint 源存在性、Ubuntu base 代号一致性、
 *     被注释禁用的官方源与 Mint 源组件语义。cdrom 行只在 Mint 语境下
 *     复核（同一文件不由两项同时修：本项修 cdrom/错代号行，apt_sources
 *     修 trusted/deb-src 行，动词目标行不重叠）。 */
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
/* deep41 B-P2: returns truncated (cap*16, max 4096,
 * same as checks_v1 collect_dir_files) */
static int collect_dir_files_mint(const char *dir, const char *suffix,
                                  struct strvec *out, int cap)
{
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP(dir), &names, &nn) != 0) return 0;
    int eff = cap * 16;
    if (eff > 4096) eff = 4096;
    int truncated = 0;
    for (size_t i = 0; i < nn; i++) {
        if (suffix && !ends_with(names[i], suffix)) continue;
        if ((int)out->n >= eff) { truncated = 1; break; }
        sv_push(out, str_fmt("%s/%s", dir, names[i]));
    }
    eng_listdir_free(names, nn);
    return truncated;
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

/* 文本解析：取 key 的值（最后一次出现为准）；找到返回 1。 */
static int text_kv(const char *content, const char *key, char *val, size_t vsz)
{
    int n = 0, found = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (kv_line_value(lines[i], key, val, vsz)) found = 1;
    }
    free_lines(lines, n);
    return found;
}

/* 布尔解析用 util 共享实现 ccs_parse_bool（V2：apt 全取值集，
 * 与 checks_debian 共用一份，不再各存拷贝）。 */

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

/* ---------- Mint 身份（通用 facts + /etc/linuxmint/info，不写 Mint 专用事实键） ---------- */
struct mint_info {
    int is_mint;              /* os-release ID 为 linuxmint，或 /etc/linuxmint/info 存在 */
    int have_info_file;
    char release[32];         /* /etc/linuxmint/info RELEASE，如 21.2 */
    char codename[64];        /* 如 victoria */
    char edition[64];         /* 如 Cinnamon */
    char description[128];
    char version_id[32];      /* os_release.version_id */
    char version_codename[64];/* os_release.version_codename */
    char ubuntu_codename[64]; /* os_release.ubuntu_codename，如 jammy */
    char id_like[128];        /* os_release.id_like（deep31 LMDE 第二信号） */
};

static void mint_info_load(struct mint_info *mi)
{
    memset(mi, 0, sizeof(*mi));
    struct fact_set *fs = facts_collect();
    const char *id = fact_get(fs, "os_release.id");
    const char *vid = fact_get(fs, "os_release.version_id");
    const char *vcod = fact_get(fs, "os_release.version_codename");
    const char *ucod = fact_get(fs, "os_release.ubuntu_codename");
    const char *idl = fact_get(fs, "os_release.id_like");
    (void)id; mi->is_mint = ccs_distro_kind() == 1; /* deep14 B 身份 oracle */
    if (vid) snprintf(mi->version_id, sizeof(mi->version_id), "%s", vid);
    if (vcod) snprintf(mi->version_codename, sizeof(mi->version_codename), "%s", vcod);
    if (ucod) snprintf(mi->ubuntu_codename, sizeof(mi->ubuntu_codename), "%s", ucod);
    if (idl) snprintf(mi->id_like, sizeof(mi->id_like), "%s", idl);
    facts_free(fs);
    char *c = NULL;
    if (read_text("/etc/linuxmint/info", &c) == 0) {
        mi->have_info_file = 1; /* info 只供版本字段，身份以 ID 为准 */
        text_kv(c, "RELEASE", mi->release, sizeof(mi->release));
        text_kv(c, "CODENAME", mi->codename, sizeof(mi->codename));
        text_kv(c, "EDITION", mi->edition, sizeof(mi->edition));
        text_kv(c, "DESCRIPTION", mi->description, sizeof(mi->description));
        free(c);
    }
}

/* 由 Mint 代号推 Ubuntu base 代号（仅当 os_release.ubuntu_codename 缺失时用；
 * 未知代号返回 NULL，调用方按“无法判定”处理，不硬猜）。 */
static const char *mint_codename_to_ubuntu(const char *codename)
{
    static const struct { const char *mint; const char *ubuntu; } map[] = {
        {"vanessa", "jammy"}, {"vera", "jammy"}, {"victoria", "jammy"}, {"virginia", "jammy"},
        {"wilma", "noble"}, {"xia", "noble"}, {"zara", "noble"},
        {"ulyana", "focal"}, {"uma", "focal"}, {"una", "focal"},
        {"tricia", "bionic"}, {"tina", "bionic"}, {"tessa", "bionic"},
        {"sylvia", "xenial"}, {"sonya", "xenial"}, {"serena", "xenial"}, {"sarah", "xenial"},
        {NULL, NULL},
    };
    if (!codename || !*codename) return NULL;
    for (int i = 0; map[i].mint; i++)
        if (strcasecmp(codename, map[i].mint) == 0) return map[i].ubuntu;
    return NULL;
}

static void major_of(const char *ver, char *out, size_t osz);
/* deep31 A-P2-8：LMDE 判定双信号——info description 含
 * Debian Edition/LMDE，或（无 UBUNTU_CODENAME 且代号不在
 * Ubuntu 映射表且（ID_LIKE 含 debian 不含 ubuntu，或版本
 * 主号 1-6 且代号为 LMDE 代号类））。info 缺失不再漏检。 */
static int mint_is_lmde2(const struct mint_info *mi)
{
    if (!mi->is_mint) return 0;
    if (strcasestr(mi->description, "Debian Edition") ||
        strcasestr(mi->description, "LMDE")) return 1;
    if (mi->ubuntu_codename[0]) return 0;
    const char *code = mi->codename[0] ? mi->codename : mi->version_codename;
    if (code[0] && mint_codename_to_ubuntu(code)) return 0;
    /* ID_LIKE 词边界判定 */
    {
        char buf[160];
        snprintf(buf, sizeof(buf), " %s ", mi->id_like);
        int has_debian = strstr(buf, " debian ") != NULL;
        int has_ubuntu = strstr(buf, " ubuntu ") != NULL;
        if (has_debian && !has_ubuntu) return 1;
    }
    static const char *const lmde_codes[] = {
        "faye", "gigi", "elsie", "debbie", "cindy", "betsy", NULL
    };
    char major[32] = "";
    major_of(mi->release[0] ? mi->release : mi->version_id,
             major, sizeof(major));
    long mv = strtol(major, NULL, 10);
    if (mv >= 1 && mv <= 6 && code[0])
        for (int i = 0; lmde_codes[i]; i++)
            if (strcasecmp(code, lmde_codes[i]) == 0) return 1;
    return 0;
}

/* 期望的 Ubuntu base 代号（P2-20/疑似9 事实优先，与 Debian 同款）：
 * os-release 事实 > 代号映射 > profile 期望值（仅事实缺失时补位）。 */
static const char *expected_ubuntu_codename(const struct mint_info *mi, char *buf, size_t bsz)
{
    if (mi->ubuntu_codename[0]) { snprintf(buf, bsz, "%s", mi->ubuntu_codename); return buf; }
    const char *mapped = mint_codename_to_ubuntu(mi->codename[0] ? mi->codename : mi->version_codename);
    if (mapped) { snprintf(buf, bsz, "%s", mapped); return buf; }
    const char *exp = exp_str("mint_release_identity", "expected_ubuntu_codename");
    if (exp) { snprintf(buf, bsz, "%s", exp); return buf; }
    return NULL;
}

/* 版本主号：取 "21.2" 的 "21" 部分。 */
static void major_of(const char *ver, char *out, size_t osz)
{
    size_t i = 0;
    while (ver[i] && ver[i] != '.' && i + 1 < osz) { out[i] = ver[i]; i++; }
    out[i] = '\0';
}

/* 包是否已安装。沙箱下把 dpkg 管理目录指到夹具（<root>/var/lib/dpkg），避免宿主状态渗入。 */
static int pkg_installed(const char *name)
{
    return ccs_pkg_installed(name); /* deep16 速度：统一 dpkg 缓存 */
}

/* 文件年龄（天，-1=无法判定）：stat 失败返回 -1。 */
static long file_age_days(const char *abs)
{
    struct stat sb;
    if (stat(RP(abs), &sb) != 0) return -1;
    time_t now = time(NULL);
    if (now < sb.st_mtime) return 0;
    return (long)((now - sb.st_mtime) / 86400);
}

/* dconf 系统默认值目录枚举：/etc/dconf/db 下的 *.d 目录（gdm.d 除外，
 * 那是 greeter 专属）。回调对每个文件调用 fn(path, ctx)。 */
typedef void (*dconf_file_fn)(const char *abs_path, void *ctx);

/* deep29 A-P2-1：dconf 生效优先级由 /etc/dconf/profile/user 的
 * system-db 顺序决定（靠前者优先级高、压过靠后者；user-db 最高）。
 * walk 按优先级低→高遍历（后读覆盖），与真实 dconf 一致；无
 * profile 时退回目录名字母序（夹具/旧系统）。profile 未列的 db
 * 真实 dconf 不读，但为兼容夹具仍在已列 db 之前（低优先级）遍历，
 * 不让未列 db 压过已列 db。 */
static int dconf_profile_order(struct strvec *names_out)
{
    char *prof = NULL;
    if (read_text("/etc/dconf/profile/user", &prof) != 0 || !prof) {
        free(prof);
        return 0;
    }
    int n = 0;
    char **lines = split_lines(prof, &n);
    for (int i = 0; i < n; i++) {
        const char *q = skip_sp(lines[i]);
        if (strncmp(q, "system-db:", 10) != 0) continue;
        q += 10;
        char name[128];
        size_t k = 0;
        while (q[k] && q[k] != ' ' && q[k] != '\t' && q[k] != '\r' &&
               k + 1 < sizeof(name)) { name[k] = q[k]; k++; }
        name[k] = '\0';
        if (!name[0] || strchr(name, '/')) continue;
        int dup = 0;
        for (size_t j = 0; j < names_out->n; j++)
            if (strcmp(names_out->v[j], name) == 0) dup = 1;
        if (!dup) sv_push_dup(names_out, name);
    }
    free_lines(lines, n);
    free(prof);
    return names_out->n > 0;
}
/* 优先级高于 local 的非 local system db 名（profile 中排在
 * system-db:local 之前者）；无则 NULL。调用方 free。 */
static char *dconf_higher_than_local(void)
{
    struct strvec order = {0};
    char *hit = NULL;
    if (dconf_profile_order(&order)) {
        for (size_t i = 0; i < order.n; i++) {
            if (strcmp(order.v[i], "local") == 0) break;
            if (strcmp(order.v[i], "gdm") == 0) continue;
            char *dir = str_fmt("/etc/dconf/db/%s.d", order.v[i]);
            if (eng_is_directory(RP(dir))) hit = xstrdup(order.v[i]);
            free(dir);
            if (hit) break;
        }
    }
    sv_free(&order);
    return hit;
}
static void walk_one_dconf_dir(const char *dirname, dconf_file_fn fn, void *ctx)
{
    char *dir = str_fmt("/etc/dconf/db/%s", dirname);
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP(dir), &names, &nn) == 0) {
        qsort(names, nn, sizeof(char *), name_cmp);
        for (size_t j = 0; j < nn; j++) {
            if (strcmp(names[j], "locks") == 0) continue;
            char *fp = str_fmt("%s/%s", dir, names[j]);
            fn(fp, ctx);
            free(fp);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
}
static void walk_dconf_defaults(dconf_file_fn fn, void *ctx)
{
    char **dirs = NULL;
    size_t nd = 0;
    if (eng_listdir(RP("/etc/dconf/db"), &dirs, &nd) != 0) return;
    struct strvec order = {0};
    int have_profile = dconf_profile_order(&order);
    /* 先遍历 profile 未列目录（字母序，低优先级），再按 profile
     * 逆序（低→高）遍历已列 db，后读覆盖 = 高优先级生效。 */
    for (size_t i = 0; i < nd; i++) {
        if (!ends_with(dirs[i], ".d")) continue;
        if (strcmp(dirs[i], "gdm.d") == 0) continue;
        char base[256];
        snprintf(base, sizeof(base), "%s", dirs[i]);
        base[strlen(base) - 2] = '\0';
        int listed = 0;
        for (size_t j = 0; j < order.n; j++)
            if (strcmp(order.v[j], base) == 0) listed = 1;
        if (have_profile && listed) continue;
        walk_one_dconf_dir(dirs[i], fn, ctx);
    }
    if (have_profile) {
        for (size_t i = order.n; i-- > 0;) {
            if (strcmp(order.v[i], "gdm") == 0) continue;
            char *dirname = str_fmt("%s.d", order.v[i]);
            walk_one_dconf_dir(dirname, fn, ctx);
            free(dirname);
        }
    }
    sv_free(&order);
    eng_listdir_free(dirs, nd);
}

/* deep29 A-P1-4 同类通用：用户级 dconf 覆盖检测 + locks 判定
 * （cinnamon 原实现提升为通用，mintupdate 同口径）。 */
static int dconf_buf_contains(const char *buf, size_t len, const char *needle)
{
    size_t nl = strlen(needle);
    if (nl == 0 || len < nl) return 0;
    for (size_t i = 0; i + nl <= len; i++)
        if (memcmp(buf + i, needle, nl) == 0) return 1;
    return 0;
}
static int dconf_key_locked(const char *keypath)
{
    char **dirs = NULL;
    size_t nd = 0;
    int locked = 0;
    /* deep31 A-P2-2：locks 只认 profile 已列 db（真实 dconf
     * 不读未列 db 的 locks，旧口径未列 db 的 lock 假报已锁）；
     * 无 profile 时全扫兼容夹具。 */
    struct strvec order = {0};
    int have_profile = dconf_profile_order(&order);
    if (eng_listdir(RP("/etc/dconf/db"), &dirs, &nd) != 0) {
        sv_free(&order);
        return 0;
    }
    for (size_t i = 0; i < nd && !locked; i++) {
        if (!ends_with(dirs[i], ".d")) continue;
        if (have_profile) {
            char base[256];
            snprintf(base, sizeof(base), "%s", dirs[i]);
            base[strlen(base) - 2] = '\0';
            int listed = 0;
            for (size_t j = 0; j < order.n; j++)
                if (strcmp(order.v[j], base) == 0) listed = 1;
            if (!listed) continue;
        }
        char *ldir = str_fmt("/etc/dconf/db/%s/locks", dirs[i]);
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP(ldir), &names, &nn) == 0) {
            for (size_t j = 0; j < nn && !locked; j++) {
                char *lp = str_fmt("%s/%s", ldir, names[j]);
                char *c = NULL;
                if (read_text(lp, &c) == 0) {
                    int ln = 0;
                    char **lines = split_lines(c, &ln);
                    for (int k = 0; k < ln; k++)
                        if (strcmp(trim(lines[k]), keypath) == 0) locked = 1;
                    free_lines(lines, ln);
                    free(c);
                }
                free(lp);
            }
            eng_listdir_free(names, nn);
        }
        free(ldir);
    }
    eng_listdir_free(dirs, nd);
    sv_free(&order);
    return locked;
}
struct dconf_key_spec { const char *name; const char *path; };
static void dconf_user_overrides(struct strvec *out,
                                 const struct dconf_key_spec *keys)
{
    char *pw = NULL;
    if (read_text("/etc/passwd", &pw) != 0) return;
    int n = 0;
    char **lines = split_lines(pw, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *copy = xstrdup(lines[i]);
        char *f[7];
        int nf = 0;
        f[nf++] = copy;
        for (char *q = copy; *q && nf < 7; q++)
            if (*q == ':') { *q = '\0'; f[nf++] = q + 1; }
        if (nf == 7) {
            long uid = strtol(f[2], NULL, 10);
            const char *shell = f[6];
            int login = shell && !strstr(shell, "nologin") &&
                        strcmp(shell, "/bin/false") != 0;
            if (uid >= 1000 && uid != 65534 && login && f[5][0] == '/') {
                char *db = str_fmt("%s/.config/dconf/user", f[5]);
                if (eng_is_regular_file(RP(db))) {
                    char *buf = NULL;
                    size_t blen = 0;
                    if (eng_read(RP(db), &buf, &blen) == 0 && buf) {
                        for (int k = 0; keys[k].name; k++) {
                            if (dconf_buf_contains(buf, blen, keys[k].name) &&
                                !dconf_key_locked(keys[k].path)) {
                                char *rec = str_fmt("%s:%s", f[0], keys[k].name);
                                int dup = 0;
                                for (size_t j = 0; j < out->n; j++)
                                    if (strcmp(out->v[j], rec) == 0) dup = 1;
                                if (!dup) sv_push(out, rec); else free(rec);
                            }
                        }
                        free(buf);
                    }
                }
                free(db);
            }
        }
        free(copy);
    }
    free_lines(lines, n);
    free(pw);
}

/* ================= 1. mint_release_identity Mint 版本识别（只读） =================
 * 识别 Mint 版本与 Ubuntu base；非预期版本只 INFO/WARN，不误用 Mint 21 规则。
 * 期望版本缺省 21（profile expected_values.expected_release 可覆写）。 */
static int scan_mint_release_identity(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED,
                     "非 Linux Mint 环境（os-release ID 非 linuxmint 且无 /etc/linuxmint/info），本项不适用");
        return 0;
    }
    /* deep30 A-P2-2 + deep31 A-P2-8：LMDE 双信号判定在
     * info 缺失 return 之前（旧口径 info 缺失即漏检 LMDE）。 */
    if (mint_is_lmde2(&mi)) {
        findings_add(out, F_FAIL,
                     "当前为 LMDE（%s，RELEASE %s），非 Mint 21 Ubuntu 系："
                     "cp-mint 画像不适用，fix 不应执行（collector 强拦截），"
                     "请确认镜像是否为 Mint 21",
                     mi.description[0] ? mi.description : "LMDE（os-release 第二信号）",
                     mi.release[0] ? mi.release : mi.version_id);
        return 0;
    }
    if (!mi.have_info_file) {
        findings_add(out, F_WARN,
                     "os-release 标识为 Linux Mint，但缺少 /etc/linuxmint/info（无法确认版本/版本代号/桌面版本）");
        if (mi.version_id[0])
            findings_add(out, F_PASS, "os-release 版本：%s（Ubuntu base %s）",
                         mi.version_id, mi.ubuntu_codename[0] ? mi.ubuntu_codename : "未知");
        return 0;
    }
    const char *exp_rel = exp_str("mint_release_identity", "expected_release");
    if (!exp_rel) exp_rel = "21";
    char major[32] = "";
    major_of(mi.release[0] ? mi.release : mi.version_id, major, sizeof(major));
    char ubuf[64];
    const char *ucod = expected_ubuntu_codename(&mi, ubuf, sizeof(ubuf));
    if (mi.release[0] && major[0] && strcmp(major, exp_rel) != 0) {
        findings_add(out, F_WARN,
                     "当前为 Linux Mint %s（%s，%s，Ubuntu base %s），非模板预期版本 %s："
                     "其余 Mint 检查仍按通用语义执行，不套用 Mint 21 专属规则",
                     mi.release, mi.codename[0] ? mi.codename : "?",
                     mi.edition[0] ? mi.edition : "?",
                     ucod ? ucod : "未知", exp_rel);
        return 0;
    }
    if (mi.codename[0] && mi.version_codename[0] &&
        strcasecmp(mi.codename, mi.version_codename) != 0)
        findings_add(out, F_WARN, "/etc/linuxmint/info CODENAME=%s 与 os-release VERSION_CODENAME=%s 不一致",
                     mi.codename, mi.version_codename);
    findings_add(out, F_PASS, "Linux Mint %s（%s，%s），Ubuntu base %s",
                 mi.release[0] ? mi.release : mi.version_id,
                 mi.codename[0] ? mi.codename : mi.version_codename,
                 mi.edition[0] ? mi.edition : "?",
                 ucod ? ucod : "未知");
    return 0;
}

static int fix_mint_release_identity(struct txn *t)
{
    (void)t;
    return 2; /* 只读：版本识别无可修复内容 */
}

/* ================= 2. mintupdate_policy Mint 更新策略 =================
 * 证据源（现代 Mint 的 mintupdate 偏好存在 dconf com.linuxmint.updates；
 * 旧版另有 /etc/linuxmint/mintupdate.conf INI；两者并存时 dconf 优先）：
 *   autorefresh-days/hours/minutes：自动刷新间隔（缺省 schema 默认 2 小时）
 *   refresh-days/hours/minutes：刷新间隔（缺省 schema 默认 10 分钟）
 *   security-updates-are-visible / are-safe：安全更新可见且标记安全（缺省 true）
 *   level1/2/3-is-visible / is-safe：低级别更新可见且标记安全（缺省 true）
 *   /etc/mintupdate-automatic-upgrades.conf 存在 = 已启用每日自动升级
 *     （mintupdate-automation upgrade enable 写入；含 --only-security 为仅安全更新）
 *   新鲜度：/var/log/mintupdate.log mtime，缺失时退到 /var/lib/apt/lists 目录 mtime。
 * 缺省阈值（profile expected_values 可覆写）：自动刷新间隔上限 48 小时、
 * 刷新间隔上限 24 小时、长期未刷新阈值 7 天。 */
struct mintupdate_state {
    int have_mintupdate;   /* 任一 mintupdate 痕迹 */
    int have_dconf;        /* dconf 默认值里出现 com.linuxmint.updates 键 */
    int have_legacy;       /* /etc/linuxmint/mintupdate.conf 存在 */
    int sec_visible;       /* -1 未设置，0 false，1 true */
    int sec_safe;
    int l1_safe, l2_safe, l3_safe; /* -1 未设置 */
    int l1_vis, l2_vis, l3_vis, kern_vis, kern_safe;
    long autorefresh_min;  /* -1 未设置（用 schema 默认 120） */
    int autorefresh_set;   /* 是否显式设置过任一 autorefresh 分量 */
    long refresh_min;      /* -1 未设置（用 schema 默认 10） */
    int refresh_set;
    /* deep31 A-P2-2：分量逐键合并（-1 未设），缺失分量用
     * schema 默认（autorefresh 0d/2h/0m，refresh 0/0/10），
     * 不再整组覆盖把缺失分量按 0 算假 PASS。 */
    long ar_d, ar_h, ar_m, rf_d, rf_h, rf_m;
    struct strvec user_overrides; /* deep29 A-P1-4 用户级覆盖 */
    int auto_upgrade;      /* 自动升级配置存在 */
    int auto_security_only;
    long stale_days;       /* -1 无法判定 */
};

static void mintupdate_dconf_file(const char *abs_path, void *ctx)
{
    struct mintupdate_state *st = ctx;
    char *c = NULL;
    if (read_text(abs_path, &c) != 0) return;
    char v[128];
    int any = 0;
    if (ini_get(c, "com/linuxmint/updates", "security-updates-are-visible", v, sizeof(v))) {
        any = 1;
        int b;
        if (ccs_parse_bool(v, &b)) st->sec_visible = b;
    }
    if (ini_get(c, "com/linuxmint/updates", "security-updates-are-safe", v, sizeof(v))) {
        any = 1;
        int b;
        if (ccs_parse_bool(v, &b)) st->sec_safe = b;
    }
    if (ini_get(c, "com/linuxmint/updates", "level1-is-safe", v, sizeof(v))) {
        any = 1;
        int b;
        if (ccs_parse_bool(v, &b)) st->l1_safe = b;
    }
    if (ini_get(c, "com/linuxmint/updates", "level2-is-safe", v, sizeof(v))) {
        any = 1;
        int b;
        if (ccs_parse_bool(v, &b)) st->l2_safe = b;
    }
    if (ini_get(c, "com/linuxmint/updates", "level3-is-safe", v, sizeof(v))) {
        any = 1;
        int b;
        if (ccs_parse_bool(v, &b)) st->l3_safe = b;
    }
    {
        static const struct { const char *k; int off; } VK[] = {
            {"level1-is-visible", 0}, {"level2-is-visible", 1},
            {"level3-is-visible", 2}, {"kernel-updates-are-visible", 3},
            {"kernel-updates-are-safe", 4}, {NULL, 0}
        };
        int *slots[5] = {&st->l1_vis, &st->l2_vis, &st->l3_vis,
                         &st->kern_vis, &st->kern_safe};
        for (int i = 0; VK[i].k; i++)
            if (ini_get(c, "com/linuxmint/updates", VK[i].k, v, sizeof(v))) {
                any = 1; int b;
                if (ccs_parse_bool(v, &b)) *slots[VK[i].off] = b;
            }
    }
    long tmp;
    if (ini_get(c, "com/linuxmint/updates", "autorefresh-days", v, sizeof(v))) { any = 1; if (parse_uint_val(v, &tmp)) st->ar_d = tmp; }
    if (ini_get(c, "com/linuxmint/updates", "autorefresh-hours", v, sizeof(v))) { any = 1; if (parse_uint_val(v, &tmp)) st->ar_h = tmp; }
    if (ini_get(c, "com/linuxmint/updates", "autorefresh-minutes", v, sizeof(v))) { any = 1; if (parse_uint_val(v, &tmp)) st->ar_m = tmp; }
    if (ini_get(c, "com/linuxmint/updates", "refresh-days", v, sizeof(v))) { any = 1; if (parse_uint_val(v, &tmp)) st->rf_d = tmp; }
    if (ini_get(c, "com/linuxmint/updates", "refresh-hours", v, sizeof(v))) { any = 1; if (parse_uint_val(v, &tmp)) st->rf_h = tmp; }
    if (ini_get(c, "com/linuxmint/updates", "refresh-minutes", v, sizeof(v))) { any = 1; if (parse_uint_val(v, &tmp)) st->rf_m = tmp; }
    if (any) st->have_dconf = 1;
    free(c);
}

static void mintupdate_collect(struct mintupdate_state *st)
{
    memset(st, 0, sizeof(*st));
    st->sec_visible = st->sec_safe = -1;
    st->l1_safe = st->l2_safe = st->l3_safe = -1;
    st->l1_vis = st->l2_vis = st->l3_vis = st->kern_vis = st->kern_safe = -1;
    st->autorefresh_min = st->refresh_min = -1;
    st->ar_d = st->ar_h = st->ar_m = -1;
    st->rf_d = st->rf_h = st->rf_m = -1;
    st->stale_days = -1;
    if (eng_is_executable_file(RP("/usr/bin/mintupdate")) || eng_is_directory(RP("/usr/share/mintupdate")))
        st->have_mintupdate = 1;
    /* 旧版 INI 先读（dconf 后读可覆盖）：[refresh] autorefresh 与 timer 分量，[levels] 各 safe 键 */
    char *legacy = NULL;
    if (read_text("/etc/linuxmint/mintupdate.conf", &legacy) == 0) {
        st->have_legacy = 1;
        st->have_mintupdate = 1;
        char v[128];
        int b;
        if (ini_get(legacy, "levels", "security_safe", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->sec_safe = b;
        if (ini_get(legacy, "levels", "security_visible", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->sec_visible = b;
        if (ini_get(legacy, "levels", "level1_safe", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->l1_safe = b;
        if (ini_get(legacy, "levels", "level2_safe", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->l2_safe = b;
        if (ini_get(legacy, "levels", "level3_safe", v, sizeof(v)) && ccs_parse_bool(v, &b)) st->l3_safe = b;
        long tmp;
        if (ini_get(legacy, "refresh", "autorefresh_days", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->ar_d = tmp;
        if (ini_get(legacy, "refresh", "autorefresh_hours", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->ar_h = tmp;
        if (ini_get(legacy, "refresh", "autorefresh_minutes", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->ar_m = tmp;
        if (ini_get(legacy, "refresh", "refresh_days", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->rf_d = tmp;
        else if (ini_get(legacy, "refresh", "timer_days", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->rf_d = tmp;
        if (ini_get(legacy, "refresh", "refresh_hours", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->rf_h = tmp;
        else if (ini_get(legacy, "refresh", "timer_hours", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->rf_h = tmp;
        if (ini_get(legacy, "refresh", "refresh_minutes", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->rf_m = tmp;
        else if (ini_get(legacy, "refresh", "timer_minutes", v, sizeof(v)) && parse_uint_val(v, &tmp)) st->rf_m = tmp;
        free(legacy);
    }
    walk_dconf_defaults(mintupdate_dconf_file, st);
    if (st->have_dconf) st->have_mintupdate = 1;
    /* deep31 A-P2-2：分量合并后算总间隔，缺失分量 schema 默认 */
    if (st->ar_d >= 0 || st->ar_h >= 0 || st->ar_m >= 0) {
        st->autorefresh_set = 1;
        st->autorefresh_min = (st->ar_d < 0 ? 0 : st->ar_d) * 1440 +
                              (st->ar_h < 0 ? 2 : st->ar_h) * 60 +
                              (st->ar_m < 0 ? 0 : st->ar_m);
    }
    if (st->rf_d >= 0 || st->rf_h >= 0 || st->rf_m >= 0) {
        st->refresh_set = 1;
        st->refresh_min = (st->rf_d < 0 ? 0 : st->rf_d) * 1440 +
                          (st->rf_h < 0 ? 0 : st->rf_h) * 60 +
                          (st->rf_m < 0 ? 10 : st->rf_m);
    }
    {
        static const struct dconf_key_spec mkeys[] = {
            {"security-updates-are-visible", "/com/linuxmint/updates/security-updates-are-visible"},
            {"security-updates-are-safe", "/com/linuxmint/updates/security-updates-are-safe"},
            {"level1-is-safe", "/com/linuxmint/updates/level1-is-safe"},
            {"level2-is-safe", "/com/linuxmint/updates/level2-is-safe"},
            {"level3-is-safe", "/com/linuxmint/updates/level3-is-safe"},
            {"level1-is-visible", "/com/linuxmint/updates/level1-is-visible"},
            {"level2-is-visible", "/com/linuxmint/updates/level2-is-visible"},
            {"level3-is-visible", "/com/linuxmint/updates/level3-is-visible"},
            {"kernel-updates-are-visible", "/com/linuxmint/updates/kernel-updates-are-visible"},
            {"kernel-updates-are-safe", "/com/linuxmint/updates/kernel-updates-are-safe"},
            {NULL, NULL}
        };
        dconf_user_overrides(&st->user_overrides, mkeys);
    }
    char *auto_c = NULL;
    if (read_text("/etc/mintupdate-automatic-upgrades.conf", &auto_c) == 0) {
        st->have_mintupdate = 1;
        st->auto_upgrade = 1;
        if (strstr(auto_c, "--only-security")) st->auto_security_only = 1;
        free(auto_c);
    }
    /* deep27 A-P2-4：新鲜度取 mintupdate 日志与 apt lists
     * 两者最新（旧口径日志陈旧时 apt 已刷新仍 FAIL 无收敛） */
    {
        long a = file_age_days("/var/log/mintupdate.log");
        long b = file_age_days("/var/lib/apt/lists");
        st->stale_days = (a >= 0 && b >= 0) ? (a < b ? a : b)
                                            : (a >= 0 ? a : b);
    }
}

/* mintupdate 策略是否在配置上违规（fix 只修这一类；仅 stale/缺失不修）。 */
static int mintupdate_config_bad(const struct mintupdate_state *st, long max_auto_h, long max_ref_h)
{
    if (st->sec_visible == 0 || st->sec_safe == 0) return 1;
    if (st->l1_safe == 0 || st->l2_safe == 0 || st->l3_safe == 0) return 1;
    if (st->l1_vis == 0 || st->l2_vis == 0 || st->l3_vis == 0 ||
        st->kern_vis == 0 || st->kern_safe == 0) return 1;
    if (st->autorefresh_set && st->autorefresh_min == 0) return 1;
    if (st->autorefresh_set && st->autorefresh_min > max_auto_h * 60) return 1;
    if (st->refresh_set && st->refresh_min == 0) return 1;
    if (st->refresh_set && st->refresh_min > max_ref_h * 60) return 1;
    return 0;
}

static int scan_mintupdate_policy(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED, "非 Linux Mint 环境，本项不适用");
        return 0;
    }
    struct mintupdate_state st;
    mintupdate_collect(&st);
    if (!st.have_mintupdate) {
        findings_add(out, F_WARN,
                     "未发现 mintupdate（未安装或未配置），Mint 更新策略无法核查；"
                     "通用 updates/unattended_upgrades 项仍覆盖 apt 更新面");
        sv_free(&st.user_overrides);
        return 0;
    }
    long max_auto_h = exp_long("mintupdate_policy", "max_autorefresh_hours", 48);
    long max_ref_h = exp_long("mintupdate_policy", "max_refresh_hours", 24);
    long max_stale = exp_long("mintupdate_policy", "max_refresh_age_days", 7);
    if (st.sec_visible == 0)
        findings_add(out, F_FAIL, "mintupdate 安全更新不可见（security-updates-are-visible=false），安全更新会被隐藏");
    else if (st.sec_visible == 1)
        findings_add(out, F_PASS, "mintupdate 安全更新可见");
    if (st.sec_safe == 0)
        findings_add(out, F_FAIL, "mintupdate 安全更新未标记安全（security-updates-are-safe=false），安全更新不会被自动应用");
    else if (st.sec_safe == 1)
        findings_add(out, F_PASS, "mintupdate 安全更新已标记安全");
    if (st.sec_visible < 0 && st.sec_safe < 0)
        findings_add(out, F_PASS, "mintupdate 安全更新策略未显式改动（使用 schema 默认：可见且安全）");
    const char *lnames[3] = {"level1", "level2", "level3"};
    int lvals[3] = {st.l1_safe, st.l2_safe, st.l3_safe};
    {
        int vvals[3] = {st.l1_vis, st.l2_vis, st.l3_vis};
        for (int i = 0; i < 3; i++)
            if (vvals[i] == 0)
                findings_add(out, F_FAIL, "mintupdate %s 不可见（%s-is-visible=false），该级别更新被隐藏", lnames[i], lnames[i]);
        if (st.kern_vis == 0)
            findings_add(out, F_FAIL, "mintupdate 内核更新不可见（kernel-updates-are-visible=false）");
        if (st.kern_safe == 0)
            findings_add(out, F_FAIL, "mintupdate 内核更新未标记安全（kernel-updates-are-safe=false）");
    }
    for (int i = 0; i < 3; i++)
        if (lvals[i] == 0)
            findings_add(out, F_FAIL, "mintupdate %s 未标记安全（%s-is-safe=false），该级别更新不会被自动应用", lnames[i], lnames[i]);
    if (st.autorefresh_set) {
        if (st.autorefresh_min == 0)
            findings_add(out, F_FAIL, "mintupdate 自动刷新已禁用（autorefresh 全为 0）");
        else if (st.autorefresh_min > max_auto_h * 60)
            findings_add(out, F_FAIL, "mintupdate 自动刷新间隔 %ld 分钟，超过上限 %ld 小时", st.autorefresh_min, max_auto_h);
        else
            findings_add(out, F_PASS, "mintupdate 自动刷新间隔 %ld 分钟", st.autorefresh_min);
    } else {
        findings_add(out, F_PASS, "mintupdate 自动刷新未显式改动（schema 默认约 2 小时）");
    }
    if (st.refresh_set) {
        if (st.refresh_min == 0)
            findings_add(out, F_WARN, "mintupdate 刷新间隔为 0（语义不明，可能不自动刷新）");
        else if (st.refresh_min > max_ref_h * 60)
            findings_add(out, F_FAIL, "mintupdate 刷新间隔 %ld 分钟，超过上限 %ld 小时", st.refresh_min, max_ref_h);
        else
            findings_add(out, F_PASS, "mintupdate 刷新间隔 %ld 分钟", st.refresh_min);
    }
    if (st.stale_days < 0)
        findings_add(out, F_WARN, "无法判定上次刷新时间（无 /var/log/mintupdate.log 与 apt lists 时间戳）");
    else if (st.stale_days > max_stale)
        findings_add(out, F_FAIL, "长期未刷新：上次刷新在 %ld 天前（超过 %ld 天）", st.stale_days, max_stale);
    else
        findings_add(out, F_PASS, "上次刷新在 %ld 天前", st.stale_days);
    if (st.auto_upgrade && st.auto_security_only)
        findings_add(out, F_PASS, "已启用 mintupdate 每日自动升级（仅安全更新）");
    else if (st.auto_upgrade)
        /* deep19 A P1-10：非仅安全更新的每日自动升级在比赛
         * 期间可占 apt 锁/重启服务/删包，降 WARN 不 PASS */
        findings_add(out, F_WARN,
                     "已启用 mintupdate 每日自动升级（非仅安全更新："
                     "比赛期间可能占 apt 锁/重启关键服务，建议改 "
                     "--only-security 或比赛期间停用，MANUAL）");
    if (st.user_overrides.n) {
        struct sbuf sb; sb_init(&sb);
        for (size_t i = 0; i < st.user_overrides.n && i < 8; i++) {
            if (i) sb_add(&sb, " ");
            sb_add(&sb, st.user_overrides.v[i]);
        }
        findings_add(out, F_WARN,
                     "用户级 dconf 覆盖 mintupdate 键且未被系统 locks 锁定（%s）："
                     "系统默认值可能被用户值压过（安全更新或被隐藏），"
                     "请以该用户身份 dconf read 复核或运行 fix 写 locks",
                     sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    {
        char *hi = dconf_higher_than_local();
        if (hi) {
            findings_add(out, F_WARN,
                         "dconf profile 中 system-db:%s 优先级高于 local，"
                         "其 mintupdate 值压过 local.d 修复文件，fix 将注释其中坏键",
                         hi);
            free(hi);
        }
    }
    sv_free(&st.user_overrides);
    return 0;
}

static const char *MINTUPDATE_DCONF_DEFAULTS =
    "# ccs-audit 写入（M2 mintupdate_policy）\n"
    "[com/linuxmint/updates]\n"
    "autorefresh-days=uint32 0\n"
    "autorefresh-hours=uint32 2\n"
    "autorefresh-minutes=uint32 0\n"
    "refresh-days=uint32 0\n"
    "refresh-hours=uint32 0\n"
    "refresh-minutes=uint32 10\n"
    "security-updates-are-visible=true\n"
    "security-updates-are-safe=true\n"
    "level1-is-visible=true\n"
    "level1-is-safe=true\n"
    "level2-is-visible=true\n"
    "level2-is-safe=true\n"
    "level3-is-visible=true\n"
    "level3-is-safe=true\n"
    "kernel-updates-are-visible=true\n"
    "kernel-updates-are-safe=true\n";

/* deep29 A-P2-1：优先级高于 local 的非 local db 中坏键全注释
 * （our_name="" 命中全部文件），否则 local.d 修复被压过假收敛。 */
static void comment_higher_dconf_bad(struct txn *t, const char *bad_ere)
{
    struct strvec order = {0};
    if (!dconf_profile_order(&order)) { sv_free(&order); return; }
    for (size_t i = 0; i < order.n; i++) {
        if (strcmp(order.v[i], "local") == 0) break;
        if (strcmp(order.v[i], "gdm") == 0) continue;
        char *dir = str_fmt("/etc/dconf/db/%s.d", order.v[i]);
        ccs_comment_later_dropins(t, dir, "", NULL, bad_ere);
        free(dir);
    }
    sv_free(&order);
}
static int fix_mintupdate_policy(struct txn *t)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) return 2;
    struct mintupdate_state st;
    mintupdate_collect(&st);
    if (!st.have_mintupdate) { sv_free(&st.user_overrides); return 2; }
    long max_auto_h = exp_long("mintupdate_policy", "max_autorefresh_hours", 48);
    long max_ref_h = exp_long("mintupdate_policy", "max_refresh_hours", 24);
    if (!mintupdate_config_bad(&st, max_auto_h, max_ref_h) &&
        st.user_overrides.n == 0) {
        /* deep27 A-P2-4：stale-only 明示 MANUAL，不静默跳过 */
        long max_stale = exp_long("mintupdate_policy", "max_refresh_age_days", 7);
        if (st.stale_days > max_stale)
            ccs_fix_skip_reason_set(
                "mintupdate_policy MANUAL：配置无违规但刷新已过期，"
                "请打开更新管理器刷新或跑 updates 项 apt update 后复扫");
        sv_free(&st.user_overrides);
        return 2;
    }
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/99-zzz-ccs-audit-mintupdate"), MINTUPDATE_DCONF_DEFAULTS);
    /* deep29 A-P1-4：写 locks 使系统默认值不可被用户级覆盖绕过 */
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/locks/99-zzz-ccs-audit-mintupdate"),
                       "/com/linuxmint/updates/security-updates-are-visible\n"
                       "/com/linuxmint/updates/security-updates-are-safe\n"
                       "/com/linuxmint/updates/level1-is-visible\n"
                       "/com/linuxmint/updates/level1-is-safe\n"
                       "/com/linuxmint/updates/level2-is-visible\n"
                       "/com/linuxmint/updates/level2-is-safe\n"
                       "/com/linuxmint/updates/level3-is-visible\n"
                       "/com/linuxmint/updates/level3-is-safe\n"
                       "/com/linuxmint/updates/kernel-updates-are-visible\n"
                       "/com/linuxmint/updates/kernel-updates-are-safe\n"
                       "/com/linuxmint/updates/autorefresh-days\n"
                       "/com/linuxmint/updates/autorefresh-hours\n"
                       "/com/linuxmint/updates/autorefresh-minutes\n"
                       "/com/linuxmint/updates/refresh-days\n"
                       "/com/linuxmint/updates/refresh-hours\n"
                       "/com/linuxmint/updates/refresh-minutes\n");
    sv_free(&st.user_overrides);
    ccs_comment_later_dropins(t, "/etc/dconf/db/local.d",
        "99-zzz-ccs-audit-mintupdate", NULL,
        /* deep27 A-P2-8：注释模式覆盖默认值声称要设的全部键
         * （level*-is-safe/visible=false、刷新间隔任意坏值），
         * 防排序靠后 drop-in 坏键压过 99-zzz 默认值 */
        "^[[:space:]]*((security-updates-are-visible|security-updates-are-safe|kernel-updates-are-visible|kernel-updates-are-safe|level[123]-is-visible|level[123]-is-safe)[[:space:]]*=[[:space:]]*false|(autorefresh|refresh)-(days|hours|minutes)[[:space:]]*=)");
    comment_higher_dconf_bad(t,
        "^[[:space:]]*((security-updates-are-visible|security-updates-are-safe|kernel-updates-are-visible|kernel-updates-are-safe|level[123]-is-visible|level[123]-is-safe)[[:space:]]*=[[:space:]]*false|(autorefresh|refresh)-(days|hours|minutes)[[:space:]]*=)");
    if (!in_sandbox() && eng_is_executable_file("/usr/bin/dconf")) {
        static const char *upd[] = {"dconf", "update", NULL};
        struct txn_step step;
        memset(&step, 0, sizeof(step));
        step.argv = upd;
        step.onfail = ONFAIL_ABORT; /* deep29 A-P2-2：dconf update 失败整项回滚明示，不假 PASS */
        txn_queue_run_steps(t, &step, 1, 0);
    }
    return 0;
}

/* ================= 3. mint_sources_policy Mint 软件源策略 =================
 * 在通用 apt_sources 之上补 Mint 语义（apt_sources 已覆盖 trusted=yes /
 * deb-src / apt.conf.d 校验开关，本项不重复查、不重复修）：
 *   - Mint 官方源 packages.linuxmint.com 必须存在，代号须为当前 Mint 代号
 *   - Ubuntu 安全源 security.ubuntu.com/<ubuntu-base>-security 必须存在
 *   - Ubuntu 仓库代号须与当前 Ubuntu base 代号一致（错代号 = 过期/错版源）
 *   - cdrom: 行为明确错误（修：注释掉该行）
 *   - 被注释禁用的官方源（# deb ... packages.linuxmint.com / security.ubuntu.com）只 WARN
 *   - Mint 源行须含 upstream 组件，否则 WARN
 *   - deb822 .sources 文件同理（URIs/Suites/Components）
 * 期望代号取 os-release 事实（ubuntu_codename / version_codename），
 * 缺失时按 Mint 代号映射；无法判定时代号检查降级为 WARN，不误报。 */
struct mintsrc_bad_range { char *file; int start; int end; };
struct mintsrc_state {
    int have_mint_repo;
    int have_ubuntu_security;
    int have_ubuntu_updates;
    int have_ubuntu_base;
    int mint_missing_upstream;
    struct strvec bad_cdrom_files;
    struct strvec bad_codename_files;
    struct strvec bad_codename_suites;
    struct strvec disabled_official_files;
    struct strvec bad_enabled_files;    /* Enabled 值无法识别（V2：fail-closed 按停用 + WARN） */
    struct strvec lookalike_uris;       /* 后缀仿冒官方域名的 URI（V5：只 WARN，不修） */
    struct strvec mirror_uris;          /* deep31 A-P2-7 非官方 host 镜像源（计存在性，WARN 参考） */
    struct mintsrc_bad_range *bad_ranges; /* 坏行/坏段行范围（U1/P1-6 精确修复） */
    int n_bad_ranges, cap_bad_ranges;
};

static void mintsrc_note_bad(struct strvec *files, struct strvec *suites, const char *file, const char *suite)
{
    for (size_t i = 0; i < files->n; i++)
        if (strcmp(files->v[i], file) == 0 && strcmp(suites->v[i], suite) == 0) return;
    sv_push_dup(files, file);
    if (suites) sv_push_dup(suites, suite);
}
static void mintsrc_note_file(struct strvec *files, const char *file)
{
    for (size_t i = 0; i < files->n; i++)
        if (strcmp(files->v[i], file) == 0) return;
    sv_push_dup(files, file);
}
static void mintsrc_note_range(struct mintsrc_state *st, const char *file, int start, int end)
{
    for (int i = 0; i < st->n_bad_ranges; i++)
        if (strcmp(st->bad_ranges[i].file, file) == 0 && st->bad_ranges[i].start == start) return;
    if (st->n_bad_ranges == st->cap_bad_ranges) {
        st->cap_bad_ranges = st->cap_bad_ranges ? st->cap_bad_ranges * 2 : 8;
        st->bad_ranges = xrealloc(st->bad_ranges,
                                  (size_t)st->cap_bad_ranges * sizeof(*st->bad_ranges));
    }
    st->bad_ranges[st->n_bad_ranges].file = xstrdup(file);
    st->bad_ranges[st->n_bad_ranges].start = start;
    st->bad_ranges[st->n_bad_ranges].end = end;
    st->n_bad_ranges++;
}

/* ---- URI host 解析（U2/P2-12：禁止子串式域名判定）---- */
static int mint_uri_host(const char *uri, char *host, size_t hsz)
{
    const char *p = strstr(uri, "://");
    if (!p) return 0;
    p += 3;
    const char *at = strchr(p, '@');
    const char *slash = strchr(p, '/');
    if (at && (!slash || at < slash)) p = at + 1;
    const char *e = p;
    if (*e == '[') {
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
    if (l > 0 && host[l - 1] == '.') host[l - 1] = '\0';
    return 1;
}
static int mint_host_is_domain(const char *host, const char *domain)
{
    size_t hl = strlen(host), dl = strlen(domain);
    if (hl == dl) return strcasecmp(host, domain) == 0;
    return hl > dl && host[hl - dl - 1] == '.' &&
           strcasecmp(host + hl - dl, domain) == 0;
}
static int mint_uri_host_is(const char *uri, const char *domain)
{
    char host[256];
    return mint_uri_host(uri, host, sizeof(host)) && mint_host_is_domain(host, domain);
}
enum mint_host_class { MHC_OTHER = 0, MHC_MINT, MHC_UBUNTU_SECURITY, MHC_UBUNTU };
static enum mint_host_class mint_classify_uri(const char *uri)
{
    if (mint_uri_host_is(uri, "packages.linuxmint.com")) return MHC_MINT;
    if (mint_uri_host_is(uri, "security.ubuntu.com")) return MHC_UBUNTU_SECURITY;
    if (mint_uri_host_is(uri, "ubuntu.com")) return MHC_UBUNTU;
    return MHC_OTHER; /* 第三方（含路径含 ubuntu 者）：不判定、不修改 */
}
/* V5：URI host 是否后缀仿冒官方域名（packages.linuxmint.com.evil.example
 * 类）。命中记入状态供 scan WARN；不改变存在性/修复判定，合法镜像
 * （ubuntu-mirror.example.com 等）不命中。返回 1=仿冒。 */
static int mintsrc_note_lookalike(struct mintsrc_state *st, const char *uri)
{
    static const char *const official[] = {
        "linuxmint.com", "ubuntu.com", "debian.org", "launchpad.net", NULL };
    char host[256];
    if (!mint_uri_host(uri, host, sizeof(host))) return 0;
    for (int i = 0; official[i]; i++) {
        if (!ccs_host_lookalike_domain(host, official[i])) continue;
        for (size_t k = 0; k < st->lookalike_uris.n; k++)
            if (strcmp(st->lookalike_uris.v[k], uri) == 0) return 1;
        sv_push_dup(&st->lookalike_uris, uri);
        return 1;
    }
    return 0;
}
static int token_list_has(const char *list, const char *want)
{
    if (!list) return 0;
    char *copy = xstrdup(list);
    char *save = NULL;
    int found = 0;
    for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
        if (strcmp(tk, want) == 0) { found = 1; break; }
    free(copy);
    return found;
}

/* suite token 是否属于期望的 Ubuntu base（"<uc>" 或 "<uc>-*"）。 */
static int suite_is_ubuntu_base(const char *suite, const char *ucod)
{
    if (!ucod || !*ucod) return 1;
    size_t l = strlen(ucod);
    if (strncmp(suite, ucod, l) != 0) return 0;
    return suite[l] == '\0' || suite[l] == '-';
}

/* 单个 (host 类, suite) 判定；返回 1=明确错误（记坏代号）。 */
static int mintsrc_check_suite(struct mintsrc_state *st, enum mint_host_class hc,
                               const char *suite, const char *comps, int is_binary,
                               const char *file, const char *mint_codename, const char *ucod,
                               const char *uri)
{
    if (hc == MHC_OTHER && uri && is_binary) {
        /* deep31 A-P2-7：镜像源（非官方 host）按 suite+component
         * +URI 路径判定存在性，不再误判缺失后补官方源双源。
         * Mint 镜像：suite=当前代号且含 main+upstream；
         * Ubuntu 镜像：suite 为 base/updates/security、含 main
         * 且 URI 路径含 ubuntu 段（防 PPA 同 suite 误计）。 */
        if (mint_codename && *mint_codename &&
            strcmp(suite, mint_codename) == 0 &&
            token_list_has(comps, "main") &&
            token_list_has(comps, "upstream")) {
            st->have_mint_repo = 1;
            mintsrc_note_file(&st->mirror_uris, uri);
        } else if (ucod && *ucod && token_list_has(comps, "main") &&
                   (strstr(uri, "/ubuntu/") || strstr(uri, "/ubuntu"))) {
            char want[96];
            int hit = 0;
            if (strcmp(suite, ucod) == 0) { st->have_ubuntu_base = 1; hit = 1; }
            snprintf(want, sizeof(want), "%s-updates", ucod);
            if (strcmp(suite, want) == 0) { st->have_ubuntu_updates = 1; hit = 1; }
            snprintf(want, sizeof(want), "%s-security", ucod);
            if (strcmp(suite, want) == 0) { st->have_ubuntu_security = 1; hit = 1; }
            if (hit) mintsrc_note_file(&st->mirror_uris, uri);
        }
        return 0;
    }
    if (hc == MHC_MINT) {
        /* deep19 A P1-13：错代号 Mint 源行将被注释，不计
         * have_mint_repo（旧 is_binary 即置位，注释坏行后
         * 不补官方源、updates 无候选永不收敛） */
        if (is_binary && (!mint_codename || !*mint_codename ||
                          strcmp(suite, mint_codename) == 0))
            st->have_mint_repo = 1;
        /* deep31 A-P2-7：missing_upstream 只对 binary 且代号
         * 正确的 Mint 行置位（deb-src/错代号行不触发补组件） */
        if (is_binary && mint_codename && *mint_codename &&
            strcmp(suite, mint_codename) == 0 &&
            !token_list_has(comps, "upstream"))
            st->mint_missing_upstream = 1;
        if (mint_codename && *mint_codename && strcmp(suite, mint_codename) != 0) {
            mintsrc_note_bad(&st->bad_codename_files, &st->bad_codename_suites, file, suite);
            return 1;
        }
    } else if (hc == MHC_UBUNTU_SECURITY) {
        if (ucod && *ucod) {
            char want[96];
            snprintf(want, sizeof(want), "%s-security", ucod);
            if (strcmp(suite, want) == 0) {
                if (is_binary) st->have_ubuntu_security = 1;
            } else if (!suite_is_ubuntu_base(suite, ucod)) {
                mintsrc_note_bad(&st->bad_codename_files, &st->bad_codename_suites, file, suite);
                return 1;
            }
        }
    } else if (hc == MHC_UBUNTU) {
        if (ucod && *ucod && is_binary) {
            char want[96];
            snprintf(want, sizeof(want), "%s-updates", ucod);
            if (strcmp(suite, want) == 0) st->have_ubuntu_updates = 1;
            if (strcmp(suite, ucod) == 0) st->have_ubuntu_base = 1;
        }
        if (!suite_is_ubuntu_base(suite, ucod)) {
            mintsrc_note_bad(&st->bad_codename_files, &st->bad_codename_suites, file, suite);
            return 1;
        }
    }
    return 0;
}

static void mintsrc_check_deb_line(struct mintsrc_state *st, const char *line, const char *file,
                                   int line_no, const char *mint_codename, const char *ucod)
{
    const char *p = skip_sp(line);
    int is_src = strncmp(p, "deb-src", 7) == 0;
    if (!is_src && strncmp(p, "deb", 3) != 0) return;
    if (p[is_src ? 7 : 3] != ' ' && p[is_src ? 7 : 3] != '\t') return;
    p += is_src ? 7 : 3;
    p = skip_sp(p);
    if (*p == '[') {
        const char *close = strchr(p, ']');
        if (!close) return;
        p = skip_sp(close + 1);
    }
    const char *uri_beg = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (p == uri_beg) return;
    char *uri = xstrndup(uri_beg, (size_t)(p - uri_beg));
    if (strncmp(uri, "cdrom:", 6) == 0) {
        mintsrc_note_file(&st->bad_cdrom_files, file);
        mintsrc_note_range(st, file, line_no, line_no);
        free(uri);
        return;
    }
    p = skip_sp(p);
    const char *suite_beg = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (p == suite_beg) { free(uri); return; }
    char *suite = xstrndup(suite_beg, (size_t)(p - suite_beg));
    mintsrc_note_lookalike(st, uri);
    /* P2-11：deb-src 不计入仓库存在性（is_binary=0），错代号仍判。 */
    if (mintsrc_check_suite(st, mint_classify_uri(uri), suite, p, !is_src,
                            file, mint_codename, ucod, uri))
        mintsrc_note_range(st, file, line_no, line_no);
    free(uri);
    free(suite);
}

/* deb822 段判定；返回 1=本段明确错误（调用方记段范围整段注释）。 */
static int mintsrc_check_one_stanza(struct mintsrc_state *st, const char *uris, const char *suites,
                                    const char *comps, const char *types, int enabled,
                                    const char *file, const char *mint_codename, const char *ucod)
{
    if (!uris || !*uris || !suites || !*suites) return 0;
    /* host 类集合（段内多 URI） */
    int has_mint = 0, has_sec = 0, has_ubuntu = 0, has_cdrom = 0;
    {
        char *copy = xstrdup(uris); char *save = NULL;
        for (char *u = strtok_r(copy, " \t", &save); u; u = strtok_r(NULL, " \t", &save)) {
            if (strncmp(u, "cdrom:", 6) == 0) has_cdrom = 1;
            switch (mint_classify_uri(u)) {
            case MHC_MINT: has_mint = 1; break;
            case MHC_UBUNTU_SECURITY: has_sec = 1; break;
            case MHC_UBUNTU: has_ubuntu = 1; break;
            default: break;
            }
        }
        free(copy);
    }
    if (!enabled) {
        /* P1-8：停用段 apt 不读——不计入存在性、不判错代号/cdrom；
         * 官方源被停用只 WARN（与 .list 注释行同款）。 */
        if (has_mint || has_sec) {
            char *copy = xstrdup(suites); char *save = NULL;
            for (char *suite = strtok_r(copy, " \t", &save); suite; suite = strtok_r(NULL, " \t", &save)) {
                char want[96] = "";
                if (ucod && *ucod) snprintf(want, sizeof(want), "%s-security", ucod);
                if ((has_mint && mint_codename && strcmp(suite, mint_codename) == 0) ||
                    (has_sec && want[0] && strcmp(suite, want) == 0))
                    mintsrc_note_file(&st->disabled_official_files, file);
            }
            free(copy);
        }
        return 0;
    }
    {
        char *copy = xstrdup(uris); char *save = NULL;
        for (char *u = strtok_r(copy, " \t", &save); u; u = strtok_r(NULL, " \t", &save))
            mintsrc_note_lookalike(st, u);
        free(copy);
    }
    if (has_cdrom) {
        mintsrc_note_file(&st->bad_cdrom_files, file);
        return 1;
    }
    /* P2-11：Types 缺省 deb；仅 deb-src 段不计入存在性。 */
    int is_binary = 1;
    if (types && *types) is_binary = token_list_has(types, "deb");
    enum mint_host_class hc = has_mint ? MHC_MINT :
                              has_sec ? MHC_UBUNTU_SECURITY :
                              has_ubuntu ? MHC_UBUNTU : MHC_OTHER;
    int bad = 0;
    /* P1-13：多 suite 段 have_* 快照，段判 bad（整段注释）
     * 时回滚，fix 据终态补官方源 */
    int sv_mint = st->have_mint_repo, sv_sec = st->have_ubuntu_security,
        sv_upd = st->have_ubuntu_updates,
        sv_base = st->have_ubuntu_base,            /* deep27 A-P2-5 */
        sv_upstream = st->mint_missing_upstream;
    char *scopy = xstrdup(suites);
    char *save = NULL;
    for (char *suite = strtok_r(scopy, " \t", &save); suite; suite = strtok_r(NULL, " \t", &save)) {
        if (hc == MHC_OTHER) {
            /* deep31 A-P2-7：OTHER host 逐 URI 判定镜像存在性 */
            char *ucopy = xstrdup(uris); char *usave = NULL;
            for (char *u = strtok_r(ucopy, " \t", &usave); u;
                 u = strtok_r(NULL, " \t", &usave))
                mintsrc_check_suite(st, MHC_OTHER, suite, comps,
                                    is_binary, file, mint_codename, ucod, u);
            free(ucopy);
        } else if (mintsrc_check_suite(st, hc, suite, comps, is_binary, file, mint_codename, ucod, NULL))
            bad = 1;
    }
    free(scopy);
    if (bad) {
        st->have_mint_repo = sv_mint;
        st->have_ubuntu_security = sv_sec;
        st->have_ubuntu_updates = sv_upd;
        st->have_ubuntu_base = sv_base;
        st->mint_missing_upstream = sv_upstream;
    }
    return bad;
}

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

static void mintsrc_check_sources_file(struct mintsrc_state *st, const char *content, const char *file,
                                       const char *mint_codename, const char *ucod)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char uris[1024] = "", suites[1024] = "", comps[1024] = "", types[1024] = "";
    int enabled = 1;
    int stanza_start = -1;
    int last_key = 0; /* 1 URIs 2 Suites 3 Components 4 Types */
    for (int i = 0; i <= n; i++) {
        int blank = (i == n) || (skip_sp(lines[i])[0] == '\0');
        if (blank) {
            if (stanza_start >= 0 &&
                mintsrc_check_one_stanza(st, uris, suites, comps, types, enabled,
                                         file, mint_codename, ucod))
                mintsrc_note_range(st, file, stanza_start, i - 1);
            stanza_start = -1;
            uris[0] = suites[0] = comps[0] = types[0] = '\0';
            enabled = 1;
            last_key = 0;
            continue;
        }
        if (stanza_start < 0) stanza_start = i;
        char v[1024];
        if (kv_colon_line_value(lines[i], "URIs", v, sizeof(v))) { snprintf(uris, sizeof(uris), "%s", v); last_key = 1; }
        else if (kv_colon_line_value(lines[i], "Suites", v, sizeof(v))) { snprintf(suites, sizeof(suites), "%s", v); last_key = 2; }
        else if (kv_colon_line_value(lines[i], "Components", v, sizeof(v))) { snprintf(comps, sizeof(comps), "%s", v); last_key = 3; }
        else if (kv_colon_line_value(lines[i], "Types", v, sizeof(v))) { snprintf(types, sizeof(types), "%s", v); last_key = 4; }
        else if (kv_colon_line_value(lines[i], "Enabled", v, sizeof(v))) {
            /* 无法识别的值 fail-closed 按停用（V2），记文件供 WARN。 */
            int b;
            if (ccs_parse_bool(v, &b)) enabled = b;
            else {
                enabled = 0;
                mintsrc_note_file(&st->bad_enabled_files, file);
            }
            last_key = 0;
        } else if ((lines[i][0] == ' ' || lines[i][0] == '\t') && last_key != 0) {
            const char *cv = skip_sp(lines[i]);
            char *dst = last_key == 1 ? uris : last_key == 2 ? suites :
                        last_key == 3 ? comps : types;
            size_t dl = strlen(dst), cl = strlen(cv);
            int join_direct = dl > 0 && (dst[dl - 1] == '.' || dst[dl - 1] == '/' || dst[dl - 1] == '-');
            if (dl + 1 + cl < 1024) {
                if (join_direct) snprintf(dst + dl, 1024 - dl, "%s", cv);
                else { dst[dl] = ' '; snprintf(dst + dl + 1, 1024 - dl - 1, "%s", cv); }
            }
        } else {
            last_key = 0;
        }
    }
    free_lines(lines, n);
}

static void mintsrc_collect(struct mintsrc_state *st, const struct mint_info *mi)
{
    memset(st, 0, sizeof(*st));
    char ubuf[64];
    const char *ucod = expected_ubuntu_codename(mi, ubuf, sizeof(ubuf));
    const char *mcod = mi->codename[0] ? mi->codename : mi->version_codename;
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
        if (ends_with(files.v[i], ".sources")) {
            mintsrc_check_sources_file(st, c, files.v[i], mcod, ucod);
        } else {
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++) {
                const char *p = skip_sp(lines[j]);
                if (*p == '#') {
                    const char *q = skip_sp(p + 1);
                    if (strncmp(q, "deb", 3) == 0) {
                        char *copy = xstrdup(q); char *save = NULL;
                        for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save)) {
                            enum mint_host_class hc = mint_classify_uri(tk);
                            if (hc == MHC_MINT || hc == MHC_UBUNTU_SECURITY) {
                                mintsrc_note_file(&st->disabled_official_files, files.v[i]);
                                break;
                            }
                        }
                        free(copy);
                    }
                    continue;
                }
                if (!line_is_data(lines[j])) continue;
                mintsrc_check_deb_line(st, lines[j], files.v[i], j, mcod, ucod);
            }
            free_lines(lines, n);
        }
        free(c);
    }
    sv_free(&files);
}

static void mintsrc_free(struct mintsrc_state *st)
{
    sv_free(&st->bad_cdrom_files);
    sv_free(&st->bad_codename_files);
    sv_free(&st->bad_codename_suites);
    sv_free(&st->disabled_official_files);
    sv_free(&st->bad_enabled_files);
    sv_free(&st->lookalike_uris);
    sv_free(&st->mirror_uris);
    for (int i = 0; i < st->n_bad_ranges; i++) free(st->bad_ranges[i].file);
    free(st->bad_ranges);
    st->bad_ranges = NULL;
    st->n_bad_ranges = st->cap_bad_ranges = 0;
}

/* deep25 A-P2-7：LMDE（Debian 系 Mint）无 UBUNTU_CODENAME、
 * 代号不在 Ubuntu 映射表（faye/gigi 等）。旧口径按 Ubuntu
 * 安全源判定 FAIL 并可能补 Ubuntu 源串台。LMDE 降级：
 * 只查 Mint 源/cdrom，Ubuntu 面 WARN 明示不支持。 */
static int mint_is_lmde(const struct mint_info *mi)
{
    /* deep31 A-P2-8：与 identity 同口径双信号 */
    return mint_is_lmde2(mi);
}
static int scan_mint_sources_policy(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED, "非 Linux Mint 环境，本项不适用");
        return 0;
    }
    char ubuf[64];
    const char *ucod = expected_ubuntu_codename(&mi, ubuf, sizeof(ubuf));
    struct mintsrc_state st;
    mintsrc_collect(&st, &mi);
    if (!st.have_mint_repo)
        findings_add(out, F_FAIL, "缺少 Mint 官方源（packages.linuxmint.com，代号 %s）",
                     mi.codename[0] ? mi.codename : "?");
    else
        findings_add(out, F_PASS, "Mint 官方源存在（packages.linuxmint.com，代号 %s）",
                     mi.codename[0] ? mi.codename : "?");
    if (mint_is_lmde(&mi))
        findings_add(out, F_WARN, "LMDE（Debian 系 Mint）无 Ubuntu base，Ubuntu 安全/更新源判定不适用（只查 Mint 源与 cdrom，Debian 安全源由人工确认）");
    else if (!st.have_ubuntu_security)
        findings_add(out, F_FAIL, "缺少 Ubuntu 安全更新源（security.ubuntu.com/%s-security）",
                     ucod ? ucod : "?");
    else
        findings_add(out, F_PASS, "Ubuntu 安全更新源存在（%s-security）", ucod ? ucod : "?");
    if (!mint_is_lmde(&mi) && ucod && *ucod && !st.have_ubuntu_base)
        findings_add(out, F_FAIL, "缺少 Ubuntu base 源（%s，base 仓缺失时未被 updates/security 覆盖的包无候选）", ucod);
    else if (!mint_is_lmde(&mi) && ucod && *ucod)
        findings_add(out, F_PASS, "Ubuntu base 源存在（%s）", ucod);
    if (!mint_is_lmde(&mi) && ucod && *ucod && !st.have_ubuntu_updates)
        findings_add(out, F_FAIL, "缺少 Ubuntu 更新源（%s-updates）", ucod);
    else if (!mint_is_lmde(&mi) && ucod && *ucod)
        findings_add(out, F_PASS, "Ubuntu 更新源存在（%s-updates）", ucod);
    for (size_t i = 0; i < st.bad_cdrom_files.n; i++)
        findings_add(out, F_FAIL, "软件源含过期 CD-ROM 条目：%s（fix 可注释该行/段）", st.bad_cdrom_files.v[i]);
    for (size_t i = 0; i < st.bad_codename_files.n; i++)
        findings_add(out, F_FAIL, "软件源代号与当前 Ubuntu base（%s）不符：%s 含代号 %s（过期/错版源，fix 可注释该行/段）",
                     ucod ? ucod : "未知", st.bad_codename_files.v[i], st.bad_codename_suites.v[i]);
    /* deep29 A-P2-3：官方源已由启用行补齐时，被注释的旧官方行
     * 不再 WARN 永续（仅当 Mint/安全源仍缺失才提示恢复）。 */
    if (!st.have_mint_repo || !st.have_ubuntu_security)
        for (size_t i = 0; i < st.disabled_official_files.n; i++)
            findings_add(out, F_WARN, "官方源被注释/停用禁用：%s（需人工确认是否恢复）",
                         st.disabled_official_files.v[i]);
    for (size_t i = 0; i < st.bad_enabled_files.n; i++)
        findings_add(out, F_WARN, "软件源 Enabled 值无法识别：%s（已按停用处理、该段不计入有效源，请人工确认）",
                     st.bad_enabled_files.v[i]);
    for (size_t i = 0; i < st.lookalike_uris.n; i++)
        findings_add(out, F_WARN, "疑似仿冒官方域名：%s（官方域名嵌在非后缀位置、并非官方子域名，未自动修改，请人工确认该源可信）",
                     st.lookalike_uris.v[i]);
    /* deep26 B-P2-3：Signed-By 非标准 keyring / preferences
     * 负优先级钉死（只查不改 WARN；nosnap 的 snapd -1 豁免） */
    {
        struct strvec sf = {0};
        if (collect_dir_files_mint("/etc/apt/sources.list.d", NULL, &sf, 128))
            findings_add(out, F_WARN,
                         "sources.list.d 枚举截断，Signed-By 判定不完整，不给 PASS");
        for (size_t i = 0; i < sf.n; i++) {
            char *c = NULL;
            if (read_text(sf.v[i], &c) != 0 || !c) { free(c); continue; }
            const char *p = c;
            while ((p = strcasestr(p, "signed-by")) != NULL) {
                const char *q = p + 9;
                while (*q == ' ' || *q == '\t' || *q == '=' || *q == ':')
                    q++;
                if (*q == '/' &&
                    strncmp(q, "/usr/share/keyrings/", 20) != 0 &&
                    strncmp(q, "/etc/apt/keyrings/", 18) != 0 &&
                    strncmp(q, "/usr/share/doc/", 15) != 0)
                    findings_add(out, F_WARN,
                                 "软件源 Signed-By 指向非标准 keyring：%s（人工核对签名信任）",
                                 sf.v[i]);
                p = q;
            }
            free(c);
        }
        sv_free(&sf);
        struct strvec pf = {0};
        if (collect_dir_files_mint("/etc/apt/preferences.d", NULL, &pf, 64))
            findings_add(out, F_WARN,
                         "preferences.d 枚举截断，钉版判定不完整，不给 PASS");
        for (size_t i = 0; i < pf.n; i++) {
            char *c = NULL;
            if (read_text(pf.v[i], &c) != 0 || !c) { free(c); continue; }
            int n2 = 0;
            char **ls = split_lines(c, &n2);
            char pkgname[128] = "";
            for (int j = 0; j < n2; j++) {
                char *q = trim(ls[j]);
                /* deep31 A-P2-7：空行清零 pkgname，防 snapd
                 * 豁免跨 stanza 泄漏到下一段 */
                if (!*q) { pkgname[0] = '\0'; continue; }
                if (strncasecmp(q, "Package:", 8) == 0)
                    snprintf(pkgname, sizeof(pkgname), "%s", trim(q + 8));
                if (strncasecmp(q, "Pin-Priority:", 13) == 0) {
                    long pr = strtol(q + 13, NULL, 10);
                    if ((pr < 0 || pr > 1000) &&
                        strcmp(pkgname, "snapd") != 0)
                        findings_add(out, F_WARN,
                                     "apt preferences 钉版 %s Pin-Priority=%ld（%s；负优先级/降级钉版可使更新假 PASS，人工核对）",
                                     pkgname[0] ? pkgname : "?", pr, pf.v[i]);
                }
            }
            free_lines(ls, n2);
            free(c);
        }
        sv_free(&pf);
    }
    for (size_t i = 0; i < st.mirror_uris.n; i++)
        findings_add(out, F_WARN, "软件源为非官方 host 镜像（%s）：已按 suite/component 计入存在性，请人工确认镜像可信且同步及时",
                     st.mirror_uris.v[i]);
    if (st.mint_missing_upstream)
        findings_add(out, F_WARN, "Mint 官方源行缺少 upstream 组件（正常应为 main upstream import backport，fix 可补 .list 行）");
    mintsrc_free(&st);
    return 0;
}

static int fix_mint_sources_policy(struct txn *t)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) return 2;
    struct mintsrc_state st;
    mintsrc_collect(&st, &mi);
    int queued = 0;
    /* P1-6/U1：按解析时记录的行/段范围精确注释（整文件 FS_WRITE
     * nofollow），.sources 坏段整段注释不损坏文件；绝不把 suite
     * 当 ERE。被停用官方源不自动恢复；缺失官方源在下方补齐。 */
    struct strvec done = {0};
    for (int i = 0; i < st.n_bad_ranges; i++) {
        const char *f = st.bad_ranges[i].file;
        int seen = 0;
        for (size_t k = 0; k < done.n; k++)
            if (strcmp(done.v[k], f) == 0) seen = 1;
        if (seen) continue;
        char *c = NULL;
        if (read_text(f, &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        struct sbuf sb; sb_init(&sb);
        for (int j = 0; j < n; j++) {
            int in_bad = 0;
            for (int r = 0; r < st.n_bad_ranges; r++)
                if (strcmp(st.bad_ranges[r].file, f) == 0 &&
                    j >= st.bad_ranges[r].start && j <= st.bad_ranges[r].end) in_bad = 1;
            const char *p = skip_sp(lines[j]);
            if (in_bad && *p != '\0' && *p != '#')
                sb_addf(&sb, "#%s\n", lines[j]);
            else
                sb_addf(&sb, "%s\n", lines[j]);
        }
        free_lines(lines, n);
        free(c);
        if (sb.buf) {
            txn_queue_fs_write_nofollow(t, RP(f), sb.buf);
            sv_push_dup(&done, f);
            queued = 1;
        }
        sb_free(&sb);
    }
    sv_free(&done);
    /* deep29 A-P2-3：Mint 源行缺 upstream 组件可修——重写 .list
     * 中 Mint 官方行补齐 main upstream import backport（保留
     * deb/deb-src 与选项段）；.sources 段缺 upstream 明示 MANUAL。 */
    if (st.mint_missing_upstream) {
        struct strvec files = {0};
        if (eng_is_regular_file(RP("/etc/apt/sources.list")))
            sv_push_dup(&files, "/etc/apt/sources.list");
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/apt/sources.list.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++)
                if (ends_with(names[i], ".list"))
                    sv_push(&files, str_fmt("/etc/apt/sources.list.d/%s", names[i]));
            eng_listdir_free(names, nn);
        }
        int upstream_queued = 0;
        for (size_t fi = 0; fi < files.n; fi++) {
            char *c = NULL;
            if (read_text(files.v[fi], &c) != 0) continue;
            int n = 0; char **lines = split_lines(c, &n);
            struct sbuf sb; sb_init(&sb);
            int changed = 0;
            for (int j = 0; j < n; j++) {
                const char *p = skip_sp(lines[j]);
                /* 同文件冲突合并：坏行注释一并应用，不被整写覆盖 */
                int in_bad = 0;
                for (int r = 0; r < st.n_bad_ranges; r++)
                    if (strcmp(st.bad_ranges[r].file, files.v[fi]) == 0 &&
                        j >= st.bad_ranges[r].start &&
                        j <= st.bad_ranges[r].end) in_bad = 1;
                if (in_bad && *p && *p != '#') {
                    sb_addf(&sb, "#%s\n", lines[j]);
                    changed = 1;
                    continue;
                }
                /* deep31 A-P2-7：host 分类判定（非子串）、只改
                 * 代号正确的 binary deb 行、缺失组件插入行内
                 * 注释之前、只在真改时计 changed。 */
                int did_upstream = 0;
                {
                    const char *mcod = mi.codename[0] ? mi.codename
                                                      : mi.version_codename;
                    if ((strncmp(p, "deb ", 4) == 0 ||
                         strncmp(p, "deb\t", 4) == 0) && mcod && *mcod) {
                        const char *q = skip_sp(p + 3);
                        if (*q == '[') {
                            const char *close = strchr(q, ']');
                            if (close) q = skip_sp(close + 1);
                        }
                        const char *ub = q;
                        while (*q && *q != ' ' && *q != '\t') q++;
                        char *uri = xstrndup(ub, (size_t)(q - ub));
                        q = skip_sp(q);
                        const char *sb2 = q;
                        while (*q && *q != ' ' && *q != '\t') q++;
                        char *suite = xstrndup(sb2, (size_t)(q - sb2));
                        if (mint_classify_uri(uri) == MHC_MINT &&
                            strcmp(suite, mcod) == 0 &&
                            !token_list_has(q, "upstream")) {
                            const char *hash = strstr(lines[j], " #");
                            struct sbuf add; sb_init(&add);
                            if (!token_list_has(q, "main")) sb_add(&add, " main");
                            sb_add(&add, " upstream");
                            if (!token_list_has(q, "import")) sb_add(&add, " import");
                            if (!token_list_has(q, "backport")) sb_add(&add, " backport");
                            if (hash)
                                sb_addf(&sb, "%.*s%s%s\n",
                                        (int)(hash - lines[j]), lines[j],
                                        add.buf ? add.buf : "", hash);
                            else
                                sb_addf(&sb, "%s%s\n", lines[j],
                                        add.buf ? add.buf : "");
                            sb_free(&add);
                            changed = 1;
                            did_upstream = 1;
                        }
                        free(uri);
                        free(suite);
                    }
                }
                if (!did_upstream)
                    sb_addf(&sb, "%s\n", lines[j]);
            }
            free_lines(lines, n); free(c);
            if (changed && sb.buf) {
                txn_queue_fs_write_nofollow(t, RP(files.v[fi]), sb.buf);
                queued = 1; upstream_queued = 1;
            }
            sb_free(&sb);
        }
        sv_free(&files);
        if (!upstream_queued)
            ccs_fix_skip_reason_set(
                "mint_sources_policy MANUAL：Mint 源缺 upstream 组件位于 "
                ".sources 段或无法定位行，请人工在 Components 中补 upstream");
    }
    /* deep13 B：缺失官方源补齐（旧 fix 只注释坏行，缺 Mint/Ubuntu
     * security/updates 源永不收敛，vsftpd 更新无候选版本）。代号
     * 来自 os-release 事实，入源行前严格校验字符集防注入；代号
     * 未知不猜不补。追加到 Mint 标准官方源文件，FS_APPEND 幂等。 */
    {
        char ubuf[64];
        const char *ucod = expected_ubuntu_codename(&mi, ubuf, sizeof(ubuf));
        const char *mcod = mi.codename[0] ? mi.codename : mi.version_codename;
        char dst_buf[PATH_MAX];
        snprintf(dst_buf, sizeof(dst_buf), "%s",
                 RP("/etc/apt/sources.list.d/official-package-repositories.list"));
        const char *dst = dst_buf;
        if (!st.have_mint_repo && mcod && *mcod &&
            strspn(mcod, "abcdefghijklmnopqrstuvwxyz0123456789-") == strlen(mcod)) {
            char *line = str_fmt("deb http://packages.linuxmint.com %s main upstream import backport", mcod);
            txn_queue_fs_append(t, dst, line);
            free(line);
            queued = 1;
        }
        if (!mint_is_lmde(&mi) && ucod && *ucod &&
            strspn(ucod, "abcdefghijklmnopqrstuvwxyz0123456789-") == strlen(ucod)) {
            if (!st.have_ubuntu_base) {
                char *line = str_fmt("deb http://archive.ubuntu.com/ubuntu %s main restricted universe multiverse", ucod);
                txn_queue_fs_append(t, dst, line);
                free(line);
                queued = 1;
            }
            if (!st.have_ubuntu_updates) {
                char *line = str_fmt("deb http://archive.ubuntu.com/ubuntu %s-updates main restricted universe multiverse", ucod);
                txn_queue_fs_append(t, dst, line);
                free(line);
                queued = 1;
            }
            if (!st.have_ubuntu_security) {
                char *line = str_fmt("deb http://security.ubuntu.com/ubuntu %s-security main restricted universe multiverse", ucod);
                txn_queue_fs_append(t, dst, line);
                free(line);
                queued = 1;
            }
        }
    }
    /* deep29 A-P2-3：代号含大写等无法补源时明示，不静默 FAIL 残留 */
    {
        char ubuf[64];
        const char *ucod = expected_ubuntu_codename(&mi, ubuf, sizeof(ubuf));
        const char *mcod = mi.codename[0] ? mi.codename : mi.version_codename;
        int mcod_bad = mcod && *mcod &&
            strspn(mcod, "abcdefghijklmnopqrstuvwxyz0123456789-") != strlen(mcod);
        int ucod_bad = ucod && *ucod &&
            strspn(ucod, "abcdefghijklmnopqrstuvwxyz0123456789-") != strlen(ucod);
        if ((!st.have_mint_repo && mcod_bad) ||
            (!mint_is_lmde(&mi) && ucod_bad &&
             (!st.have_ubuntu_base || !st.have_ubuntu_updates ||
              !st.have_ubuntu_security)))
            ccs_fix_skip_reason_set(
                "mint_sources_policy MANUAL：发行代号含非常规字符，"
                "拒绝自动拼源行（防注入），请人工核对代号后补官方源");
    }
    mintsrc_free(&st);
    return queued ? 0 : 2;
}

/* ================= 4. mint_snap_flatpak_policy snap/flatpak 清点 =================
 * Mint 默认用 /etc/apt/preferences.d/nosnap.pref 把 snapd 钉在 -1（snapd 常缺席/
 * 受限）；flatpak 则是 Mint 推荐的沙箱应用渠道。按场景基线清点 snapd/flatpak
 * 与已装沙箱应用，防把渗透/游戏/远控工具藏进沙箱应用。
 * 清点依据为磁盘状态（snapd 的 snaps 目录、flatpak 系统与用户 app 目录），
 * 不用 snap/flatpak CLI 输出——
 * CLI 在离线/沙箱根下不可靠，且 snap 名解析不依赖宿主 snapd。
 * 只读清点优先：fix 恒返回 2，卸载需人工确认（不在此排队删除/卸载动作）。 */
static const char *const MINT_SUSPICIOUS_SANDBOX[] = {
    "nmap", "metasploit", "wireshark", "aircrack", "hydra", "hashcat",
    "john", "sqlmap", "nikto", "burp", "netcat", "ncat",
    "anydesk", "teamviewer", "rustdesk",
    "steam", "minecraft", "lutris", "retroarch", "kodi", "dosbox",
    "tor-browser", "qbittorrent", "utorrent",
    NULL
};

static int str_contains_ci(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    if (nl == 0) return 0;
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == nl) return 1;
    }
    return 0;
}

static int sandbox_name_suspicious(const char *name)
{
    int n = 0;
    char **extra = cfg_get_list("linux.mint", "prohibited_sandbox_apps", &n);
    int hit = 0;
    for (int i = 0; MINT_SUSPICIOUS_SANDBOX[i]; i++)
        if (str_contains_ci(name, MINT_SUSPICIOUS_SANDBOX[i])) hit = 1;
    if (extra) {
        for (int i = 0; i < n; i++)
            if (str_contains_ci(name, extra[i])) hit = 1;
        cfg_free_list(extra, n);
    }
    if (!hit) return 0;
    /* 场景白名单（精确名，大小写不敏感）可豁免：场景必需的沙箱应用不误报。 */
    int na = 0;
    char **allow = cfg_get_list("linux.mint", "allowed_sandbox_apps", &na);
    if (allow) {
        for (int i = 0; i < na; i++)
            if (strcasecmp(name, allow[i]) == 0) hit = 0;
        cfg_free_list(allow, na);
    }
    return hit;
}

struct sandbox_inventory {
    int snapd_present;
    int snapd_blocked;   /* nosnap.pref 钉住 snapd */
    int flatpak_present;
    struct strvec snaps;     /* snap 名 */
    struct strvec flatpaks;  /* flatpak 应用 id */
    struct strvec suspicious;/* "snap:<名>" / "flatpak:<id>" */
};

static void sandbox_collect(struct sandbox_inventory *inv)
{
    memset(inv, 0, sizeof(*inv));
    char *nosnap = NULL;
    if (read_text("/etc/apt/preferences.d/nosnap.pref", &nosnap) == 0) {
        if (strstr(nosnap, "snapd") && strstr(nosnap, "-1")) inv->snapd_blocked = 1;
        free(nosnap);
    }
    if (eng_is_executable_file(RP("/usr/bin/snap")) || eng_is_directory(RP("/var/lib/snapd")) || pkg_installed("snapd"))
        inv->snapd_present = 1;
    if (eng_is_executable_file(RP("/usr/bin/flatpak")) || eng_is_directory(RP("/var/lib/flatpak")))
        inv->flatpak_present = 1;
    /* snap：/var/lib/snapd/snaps/<name>_<rev>.snap（snap 名不含下划线） */
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/var/lib/snapd/snaps"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".snap")) continue;
            char *us = strchr(names[i], '_');
            size_t l = us ? (size_t)(us - names[i]) : strlen(names[i]) - 5;
            char *nm = xstrndup(names[i], l);
            sv_push(&inv->snaps, nm);
            if (sandbox_name_suspicious(nm))
                sv_push(&inv->suspicious, str_fmt("snap:%s", nm));
        }
        eng_listdir_free(names, nn);
    }
    /* flatpak 系统级：/var/lib/flatpak/app/<id> */
    names = NULL;
    nn = 0;
    if (eng_listdir(RP("/var/lib/flatpak/app"), &names, &nn) == 0) {
        inv->flatpak_present = 1;
        for (size_t i = 0; i < nn; i++) {
            sv_push_dup(&inv->flatpaks, names[i]);
            if (sandbox_name_suspicious(names[i]))
                sv_push(&inv->suspicious, str_fmt("flatpak:%s", names[i]));
        }
        eng_listdir_free(names, nn);
    }
    /* flatpak 用户级：各家目录下的 .local/share/flatpak/app/<id> */
    names = NULL;
    nn = 0;
    if (eng_listdir(RP("/home"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            char *appdir = str_fmt("/home/%s/.local/share/flatpak/app", names[i]);
            char **apps = NULL;
            size_t na = 0;
            if (eng_listdir(RP(appdir), &apps, &na) == 0) {
                inv->flatpak_present = 1;
                for (size_t j = 0; j < na; j++) {
                    sv_push_dup(&inv->flatpaks, apps[j]);
                    if (sandbox_name_suspicious(apps[j]))
                        sv_push(&inv->suspicious, str_fmt("flatpak:%s", apps[j]));
                }
                eng_listdir_free(apps, na);
            }
            free(appdir);
        }
        eng_listdir_free(names, nn);
    }
}

static void sandbox_free(struct sandbox_inventory *inv)
{
    sv_free(&inv->snaps);
    sv_free(&inv->flatpaks);
    sv_free(&inv->suspicious);
}

static int scan_mint_snap_flatpak_policy(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED, "非 Linux Mint 环境，本项不适用");
        return 0;
    }
    struct sandbox_inventory inv;
    sandbox_collect(&inv);
    if (inv.snapd_blocked && inv.snaps.n == 0 && inv.flatpaks.n == 0) {
        findings_add(out, F_PASS, "snapd 已被 nosnap.pref 屏蔽（Pin-Priority -1），未装任何 snap/flatpak 应用");
        sandbox_free(&inv);
        return 0;
    }
    if (!inv.snapd_present && !inv.flatpak_present && inv.snaps.n == 0 && inv.flatpaks.n == 0) {
        findings_add(out, F_PASS, "未安装 snapd/flatpak（无沙箱应用面）");
        sandbox_free(&inv);
        return 0;
    }
    if (inv.snapd_blocked && inv.snaps.n == 0)
        findings_add(out, F_PASS, "snapd 已被 nosnap.pref 屏蔽（Pin-Priority -1），未装任何 snap");
    else if (inv.snapd_present)
        findings_add(out, F_PASS, "snapd 存在，已装 snap %d 个", (int)inv.snaps.n);
    if (inv.flatpak_present)
        findings_add(out, F_PASS, "flatpak 存在，已装 flatpak 应用 %d 个", (int)inv.flatpaks.n);
    for (size_t i = 0; i < inv.suspicious.n; i++)
        findings_add(out, F_FAIL, "沙箱应用含可疑应用 %s（疑似渗透/游戏/远控工具藏进沙箱应用；"
                                  "需场景确认后人工卸载，本项不自动卸载）", inv.suspicious.v[i]);
    if (inv.suspicious.n == 0 && (inv.snaps.n > 0 || inv.flatpaks.n > 0))
        findings_add(out, F_PASS, "已清点 snap %d 个、flatpak %d 个，无可疑应用",
                     (int)inv.snaps.n, (int)inv.flatpaks.n);
    sandbox_free(&inv);
    return 0;
}

static int fix_mint_snap_flatpak_policy(struct txn *t)
{
    (void)t;
    return 2; /* 只读清点：卸载沙箱应用需人工确认，不排队删除/卸载动作 */
}

/* ================= 5. cinnamon_security Cinnamon 锁屏安全 =================
 * 与既有 screen_lock 互补：screen_lock 写系统级 dconf 默认值并上锁
 * （lock-enabled/lock-delay/idle-delay/automount），本项核查 Cinnamon
 * 显式错误值与策略上限：
 *   org.cinnamon.desktop.screensaver lock-enabled（缺省 schema 默认 true）
 *   org.cinnamon.desktop.screensaver idle-activation-enabled（缺省 true）
 *   org.cinnamon.desktop.screensaver lock-delay（缺省 0；上限缺省 60 秒）
 *   org.cinnamon.desktop.session idle-delay（缺省 300 秒；0=永不启动为 FAIL，
 *     上限缺省 900 秒）
 *   org.cinnamon.desktop.lockdown disable-lock-screen（缺省 false；true 为 FAIL）
 * 未显式设置 = 使用 schema 安全默认，报 PASS（不学 screen_lock 对缺失文件报 WARN，
 * 两项分工不同）。另提示 cinnamon-screensaver-command 被 xscreensaver 替换时
 * 本项语义不再适用（WARN）。
 * 证据源为系统 dconf 默认值（/etc/dconf/db 下的 .d 目录，gdm.d 除外）；用户级
 * ~/.config/dconf/user 为二进制库，离线扫描不解析，已在 PASS 备注中说明。 */
struct cinnamon_state {
    int present;
    /* P2-23：用户级 dconf 覆盖（用户 dconf/user 二进制库中含
     * cinnamon 锁屏键名且系统 locks 未锁定该键的用户清单）。 */
    struct strvec user_overrides;
    int lock_enabled;        /* -1 未设置 */
    int idle_activation;     /* -1 未设置 */
    long lock_delay;         /* -1 未设置 */
    long idle_delay;         /* -1 未设置 */
    int disable_lock_screen; /* -1 未设置 */
    int xscreensaver_override;
};

static void cinnamon_dconf_file(const char *abs_path, void *ctx)
{
    struct cinnamon_state *st = ctx;
    char *c = NULL;
    if (read_text(abs_path, &c) != 0) return;
    char v[128];
    int b;
    long n;
    if (ini_get(c, "org/cinnamon/desktop/screensaver", "lock-enabled", v, sizeof(v)) && ccs_parse_bool(v, &b))
        st->lock_enabled = b;
    if (ini_get(c, "org/cinnamon/desktop/screensaver", "idle-activation-enabled", v, sizeof(v)) && ccs_parse_bool(v, &b))
        st->idle_activation = b;
    if (ini_get(c, "org/cinnamon/desktop/screensaver", "lock-delay", v, sizeof(v)) && parse_uint_val(v, &n))
        st->lock_delay = n;
    if (ini_get(c, "org/cinnamon/desktop/session", "idle-delay", v, sizeof(v)) && parse_uint_val(v, &n))
        st->idle_delay = n;
    if (ini_get(c, "org/cinnamon/desktop/lockdown", "disable-lock-screen", v, sizeof(v)) && ccs_parse_bool(v, &b))
        st->disable_lock_screen = b;
    free(c);
}

static void cinnamon_user_overrides(struct cinnamon_state *st)
{
    static const struct dconf_key_spec keys[] = {
        {"lock-enabled", "/org/cinnamon/desktop/screensaver/lock-enabled"},
        {"idle-activation-enabled", "/org/cinnamon/desktop/screensaver/idle-activation-enabled"},
        {"disable-lock-screen", "/org/cinnamon/desktop/lockdown/disable-lock-screen"},
        {"lock-delay", "/org/cinnamon/desktop/screensaver/lock-delay"},
        {"idle-delay", "/org/cinnamon/desktop/session/idle-delay"},
        {NULL, NULL}
    };
    dconf_user_overrides(&st->user_overrides, keys);
}

static void cinnamon_collect(struct cinnamon_state *st)
{
    memset(st, 0, sizeof(*st));
    st->lock_enabled = st->idle_activation = -1;
    st->lock_delay = st->idle_delay = -1;
    st->disable_lock_screen = -1;
    if (eng_is_executable_file(RP("/usr/bin/cinnamon-session")) ||
        eng_is_executable_file(RP("/usr/bin/cinnamon-screensaver")) ||
        eng_is_regular_file(RP("/usr/share/xsessions/cinnamon.desktop")) ||
        eng_is_directory(RP("/usr/share/cinnamon")))
        st->present = 1;
    if (!st->present) return;
    walk_dconf_defaults(cinnamon_dconf_file, st);
    cinnamon_user_overrides(st);
    /* cinnamon-screensaver-command 被替换为 xscreensaver 时，Cinnamon 锁屏语义不再适用 */
    struct stat sb;
    const char *root = ccs_audit_root();
    char *linkpath = str_fmt("%s%s", root ? root : "", "/usr/bin/cinnamon-screensaver-command");
    if (lstat(linkpath, &sb) == 0 && S_ISLNK(sb.st_mode)) {
        char target[PATH_MAX];
        ssize_t k = readlink(linkpath, target, sizeof(target) - 1);
        if (k > 0) {
            target[k] = '\0';
            if (strstr(target, "xscreensaver")) st->xscreensaver_override = 1;
        }
    }
    free(linkpath);
}

static int scan_cinnamon_security(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED, "非 Linux Mint 环境，本项不适用");
        return 0;
    }
    struct cinnamon_state st;
    cinnamon_collect(&st);
    if (!st.present) {
        findings_add(out, F_PASS, "非 Cinnamon 桌面（MATE/Xfce 等），Cinnamon 锁屏项不适用，不计失败"); /* deep27 A-P2-6 */
        return 0;
    }
    long max_idle = exp_long("cinnamon_security", "max_idle_delay_seconds", 900);
    long max_lock_delay = exp_long("cinnamon_security", "max_lock_delay_seconds", 60);
    if (st.lock_enabled == 0)
        findings_add(out, F_FAIL, "Cinnamon 屏保锁定已关闭（lock-enabled=false）");
    else
        findings_add(out, F_PASS, "Cinnamon 屏保锁定已启用（系统默认值%s）",
                     st.lock_enabled < 0 ? "未显式设置，使用 schema 默认 true" : "");
    if (st.idle_activation == 0)
        findings_add(out, F_FAIL, "Cinnamon 屏保空闲激活已关闭（idle-activation-enabled=false），空闲后不启动屏保");
    if (st.lock_delay >= 0 && st.lock_delay > max_lock_delay)
        findings_add(out, F_FAIL, "Cinnamon 锁屏延迟 %ld 秒，超过上限 %ld 秒", st.lock_delay, max_lock_delay);
    if (st.idle_delay == 0)
        findings_add(out, F_FAIL, "Cinnamon 空闲延迟为 0（idle-delay=0，屏保永不启动）");
    else if (st.idle_delay > 0 && st.idle_delay > max_idle)
        findings_add(out, F_FAIL, "Cinnamon 空闲延迟 %ld 秒，超过上限 %ld 秒", st.idle_delay, max_idle);
    else if (st.idle_delay > 0)
        findings_add(out, F_PASS, "Cinnamon 空闲延迟 %ld 秒", st.idle_delay);
    if (st.disable_lock_screen == 1)
        findings_add(out, F_FAIL, "Cinnamon 已禁用锁屏功能（disable-lock-screen=true，用户无法锁定屏幕）");
    if (st.xscreensaver_override)
        findings_add(out, F_WARN, "cinnamon-screensaver-command 已被 xscreensaver 替换，Cinnamon 锁屏语义不适用本项");
    if (st.user_overrides.n) {
        struct sbuf sb;
        sb_init(&sb);
        for (size_t i = 0; i < st.user_overrides.n && i < 8; i++) {
            if (i) sb_add(&sb, " ");
            sb_add(&sb, st.user_overrides.v[i]);
        }
        findings_add(out, F_WARN,
                     "用户级 dconf 覆盖存在且未被系统 locks 锁定（%s）：离线无法解码覆盖值，用户可能已关闭锁屏，请以该用户身份 dconf read 复核或运行 fix 写 locks",
                     sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    {
        char *hi = dconf_higher_than_local();
        if (hi) {
            findings_add(out, F_WARN,
                         "dconf profile 中 system-db:%s 优先级高于 local，"
                         "其 Cinnamon 值压过 local.d 修复文件，fix 将注释其中坏键",
                         hi);
            free(hi);
        }
    }
    sv_free(&st.user_overrides);
    return 0;
}

static const char *CINNAMON_DCONF_DEFAULTS =
    "# ccs-audit 写入（M2 cinnamon_security；screen_lock 已上锁的键不在此重复上锁）\n"
    "[org/cinnamon/desktop/screensaver]\n"
    "lock-enabled=true\n"
    "idle-activation-enabled=true\n"
    "lock-delay=uint32 0\n"
    "\n"
    "[org/cinnamon/desktop/session]\n"
    "idle-delay=uint32 300\n"
    "\n"
    "[org/cinnamon/desktop/lockdown]\n"
    "disable-lock-screen=false\n";

static int fix_cinnamon_security(struct txn *t)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) return 2;
    struct cinnamon_state st;
    cinnamon_collect(&st);
    if (!st.present) { sv_free(&st.user_overrides); return 2; }
    long max_idle = exp_long("cinnamon_security", "max_idle_delay_seconds", 900);
    long max_lock_delay = exp_long("cinnamon_security", "max_lock_delay_seconds", 60);
    int bad = st.lock_enabled == 0 || st.idle_activation == 0 ||
              (st.lock_delay >= 0 && st.lock_delay > max_lock_delay) ||
              st.idle_delay == 0 || (st.idle_delay > 0 && st.idle_delay > max_idle) ||
              st.disable_lock_screen == 1 || st.user_overrides.n > 0;
    if (!bad) { sv_free(&st.user_overrides); return 2; }
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/99-zzz-ccs-audit-cinnamon"), CINNAMON_DCONF_DEFAULTS);
    ccs_comment_later_dropins(t, "/etc/dconf/db/local.d",
        "99-zzz-ccs-audit-cinnamon", NULL,
        /* deep27 A-P2-8：lock-delay/idle-delay 任意值一并注释
         * （超上限坏值在靠后 drop-in 时旧模式漏注释不收敛） */
        "^[[:space:]]*((lock-enabled|idle-activation-enabled)[[:space:]]*=[[:space:]]*false|disable-lock-screen[[:space:]]*=[[:space:]]*true|(idle-delay|lock-delay)[[:space:]]*=)");
    comment_higher_dconf_bad(t,
        "^[[:space:]]*((lock-enabled|idle-activation-enabled)[[:space:]]*=[[:space:]]*false|disable-lock-screen[[:space:]]*=[[:space:]]*true|(idle-delay|lock-delay)[[:space:]]*=)");
    if (st.user_overrides.n) {
        /* P2-23：写 locks 使系统默认值不可被用户级覆盖绕过。 */
        txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/locks/99-zzz-ccs-audit-cinnamon"),
                           "/org/cinnamon/desktop/screensaver/lock-enabled\n"
                           "/org/cinnamon/desktop/screensaver/idle-activation-enabled\n"
                           "/org/cinnamon/desktop/screensaver/lock-delay\n"
                           "/org/cinnamon/desktop/session/idle-delay\n"
                           "/org/cinnamon/desktop/lockdown/disable-lock-screen\n");
    }
    sv_free(&st.user_overrides);
    if (!in_sandbox() && eng_is_executable_file("/usr/bin/dconf")) {
        static const char *upd[] = {"dconf", "update", NULL};
        struct txn_step step;
        memset(&step, 0, sizeof(step));
        step.argv = upd;
        step.onfail = ONFAIL_ABORT; /* deep29 A-P2-2 同口径 */
        txn_queue_run_steps(t, &step, 1, 0);
    }
    return 0;
}

/* ================= 6. lightdm_slick_security LightDM/slick-greeter 安全 =================
 * LightDM 配置读取顺序（与 checks_v2s.c login_screen_hardening 同口径）：
 * /usr/share、/etc/xdg 与 /etc/lightdm 下的 lightdm.conf.d 目录内 .conf 按名排序
 * 依次读，最后读 /etc/lightdm/lightdm.conf（主文件优先级最高，后者覆盖前者）。
 * 核查面：
 *   autologin-user 非空（除非 profile expected_values.allow_autologin_user
 *     声明该用户为场景要求）/ autologin-guest=true → FAIL
 *   allow-guest 显式 true → FAIL（profile allow_guest=true 可豁免，保留场景
 *     远观/展示设置）；未设置 → WARN（LightDM 默认允许 guest）
 *   greeter-allow-guest 显式 true → FAIL；未设置 → WARN（默认 true）
 *   greeter-hide-users 非 true → FAIL（与 login_screen_hardening 共享证据，
 *     XDMCP 由该项覆盖，本项不再重复查）
 *   greeter-hide-users=true 但 greeter-show-manual-login=false → WARN（无法登录）
 *   greeter-show-remote-login=true → WARN（登录界面提供远程登录入口）
 *   user-session 指向无桌面文件的会话 → WARN
 * 修明确违规配置：主文件自己写着违规值时原地改主文件（drop-in 会被主文件覆盖），
 * 否则写独立 drop-in 90-ccs-audit-slick.conf；场景豁免的 autologin/guest 不动。 */
int ccs_lightdm_conf_files(struct strvec *out)
{
    static const char *const dirs[] = {
        "/usr/share/lightdm/lightdm.conf.d", "/etc/xdg/lightdm/lightdm.conf.d",
        "/etc/lightdm/lightdm.conf.d", NULL };
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
        qsort(names, nn, sizeof(char *), name_cmp);
        for (size_t i = 0; i < nn; i++)
            if (ends_with(names[i], ".conf"))
                sv_push(out, str_fmt("%s/%s", dirs[d], names[i]));
        eng_listdir_free(names, nn);
    }
    sv_push_dup(out, "/etc/lightdm/lightdm.conf");
    return 0;
}

/* 最终生效值：按读取顺序后者覆盖前者。-1 未设置，0/1 为布尔值；字符串值取最后一次。 */
struct lightdm_state {
    int present;
    char autologin_user[128];
    int autologin_guest;    /* -1 未设置 */
    int allow_guest;        /* -1 未设置 */
    int greeter_allow_guest;/* -1 未设置 */
    int greeter_hide_users; /* -1 未设置 */
    int greeter_manual;     /* -1 未设置 */
    int greeter_remote;     /* -1 未设置 */
    char user_session[128];
    char greeter_session[128];
    int main_sets_autologin;
    int main_sets_autologin_guest;
    int main_sets_allow_guest;
    int main_sets_greeter_allow_guest;
    int main_sets_hide_users;
    int main_sets_manual;
    int main_sets_remote;
};

static void lightdm_collect(struct lightdm_state *st)
{
    memset(st, 0, sizeof(*st));
    st->autologin_guest = st->allow_guest = -1;
    st->greeter_allow_guest = st->greeter_hide_users = -1;
    st->greeter_manual = st->greeter_remote = -1;
    if (!eng_is_directory(RP("/etc/lightdm"))) return;
    /* deep25 A-P2-10：present 不只看残留目录——包已删只剩空
     * /etc/lightdm 时误判已装并 FAIL 暴露用户列表。须有主
     * 配置/drop-in 目录/unit/可执行体任一证据。 */
    if (!eng_exists(RP("/etc/lightdm/lightdm.conf")) &&
        !eng_is_directory(RP("/etc/lightdm/lightdm.conf.d")) &&
        !eng_exists(RP("/usr/sbin/lightdm")) &&
        !eng_exists(RP("/usr/bin/lightdm")) &&
        !eng_exists(RP("/lib/systemd/system/lightdm.service")) &&
        !eng_exists(RP("/usr/lib/systemd/system/lightdm.service")))
        return;
    st->present = 1;
    struct strvec files = {0};
    ccs_lightdm_conf_files(&files);
    /* deep28 A-P1-1：真实 LightDM 先应用 [Seat:*] 通配节、再以
     * [Seat:seat0] 专属节覆盖，与文件序无关。旧口径按文件序
     * 逐文件 SeatDefaults->Seat:-->seat0，后读文件的通配好值
     * 会盖掉先读 drop-in 的 seat0 坏值假 PASS。改两遍：第一遍
     * 全部文件 SeatDefaults/Seat:*（文件序），第二遍全部文件
     * Seat:seat0（文件序），seat0 恒压通配。 */
    for (int pass = 0; pass < 2; pass++)
    for (size_t i = 0; i < files.n; i++) {
        int is_main = strcmp(files.v[i], "/etc/lightdm/lightdm.conf") == 0;
        char *c = NULL;
        if (read_text(files.v[i], &c) != 0) continue;
        char v[128];
        int b;
        const char *sections[3] = {"SeatDefaults", "Seat:*", "Seat:seat0"};
        for (int s = (pass ? 2 : 0); s < (pass ? 3 : 2); s++) {
            if (ini_get(c, sections[s], "autologin-user", v, sizeof(v))) {
                snprintf(st->autologin_user, sizeof(st->autologin_user), "%s", v);
                if (is_main) st->main_sets_autologin = 1;
            }
            if (ini_get(c, sections[s], "autologin-guest", v, sizeof(v)) && ccs_parse_bool(v, &b)) {
                st->autologin_guest = b;
                if (is_main) st->main_sets_autologin_guest = 1;
            }
            if (ini_get(c, sections[s], "allow-guest", v, sizeof(v)) && ccs_parse_bool(v, &b)) {
                st->allow_guest = b;
                if (is_main) st->main_sets_allow_guest = 1;
            }
            if (ini_get(c, sections[s], "greeter-allow-guest", v, sizeof(v)) && ccs_parse_bool(v, &b)) {
                st->greeter_allow_guest = b;
                if (is_main) st->main_sets_greeter_allow_guest = 1;
            }
            if (ini_get(c, sections[s], "greeter-hide-users", v, sizeof(v)) && ccs_parse_bool(v, &b)) {
                st->greeter_hide_users = b;
                if (is_main) st->main_sets_hide_users = 1;
            }
            if (ini_get(c, sections[s], "greeter-show-manual-login", v, sizeof(v)) && ccs_parse_bool(v, &b)) {
                st->greeter_manual = b;
                if (is_main) st->main_sets_manual = 1;
            }
            if (ini_get(c, sections[s], "greeter-show-remote-login", v, sizeof(v)) && ccs_parse_bool(v, &b)) {
                st->greeter_remote = b;
                if (is_main) st->main_sets_remote = 1;
            }
            if (ini_get(c, sections[s], "user-session", v, sizeof(v)))
                snprintf(st->user_session, sizeof(st->user_session), "%s", v);
            if (ini_get(c, sections[s], "greeter-session", v, sizeof(v)))
                snprintf(st->greeter_session, sizeof(st->greeter_session), "%s", v);
        }
        free(c);
    }
    sv_free(&files);
}

/* deep31 A-P2-9：guest/autologin 豁免来源——scenario 可信
 * 声明（allow_autologin_user/allow_guest）覆盖画像 EV，
 * 空声明不回落 EV（显式空 = 不豁免）。guest 豁免覆盖
 * allow-guest/greeter-allow-guest/autologin-guest 三面。 */
static void lightdm_exemptions(char *auto_buf, size_t auto_sz,
                               int *guest_exempt)
{
    auto_buf[0] = '\0';
    *guest_exempt = 0;
    if (ccs_scenario_key_present_trusted("allow_autologin_user")) {
        const char *v = cfg_get("scenario", "allow_autologin_user");
        if (v) {
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s", v);
            char *t = trim(tmp);
            /* 单值：取首 token */
            char *sp = t;
            while (*sp && *sp != ' ' && *sp != '\t' && *sp != ',') sp++;
            *sp = '\0';
            snprintf(auto_buf, auto_sz, "%s", t);
        }
    } else {
        const char *ev = exp_str("lightdm_slick_security",
                                 "allow_autologin_user");
        if (ev) snprintf(auto_buf, auto_sz, "%s", ev);
    }
    if (ccs_scenario_key_present_trusted("allow_guest")) {
        const char *v = cfg_get("scenario", "allow_guest");
        int gb;
        if (v && ccs_parse_bool(v, &gb)) *guest_exempt = gb;
    } else {
        const char *ev = exp_str("lightdm_slick_security", "allow_guest");
        int gb;
        if (ev && ccs_parse_bool(ev, &gb)) *guest_exempt = gb;
    }
}
static int scan_lightdm_slick_security(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED, "非 Linux Mint 环境，本项不适用");
        return 0;
    }
    struct lightdm_state st;
    lightdm_collect(&st);
    if (!st.present) {
        findings_add(out, F_UNSUPPORTED, "未安装 LightDM（无 /etc/lightdm），本项不适用");
        return 0;
    }
    char allowed_auto_buf[128];
    int guest_exempt = 0;
    lightdm_exemptions(allowed_auto_buf, sizeof(allowed_auto_buf),
                       &guest_exempt);
    const char *allowed_auto = allowed_auto_buf[0] ? allowed_auto_buf : NULL;
    if (st.autologin_user[0]) {
        if (allowed_auto && strcmp(st.autologin_user, allowed_auto) == 0)
            findings_add(out, F_PASS, "自动登录用户 %s 为场景要求（scenario/profile 已声明 allow_autologin_user），保留",
                         st.autologin_user);
        else
            findings_add(out, F_FAIL, "自动登录已启用（autologin-user=%s），绕过登录认证", st.autologin_user);
    } else {
        findings_add(out, F_PASS, "未启用用户自动登录");
    }
    if (st.autologin_guest == 1) {
        if (guest_exempt)
            findings_add(out, F_PASS, "guest 自动登录已启用，但为场景要求（已声明 allow_guest=true），保留");
        else
            findings_add(out, F_FAIL, "guest 自动登录已启用（autologin-guest=true）");
    }
    if (st.allow_guest == 1) {
        if (guest_exempt)
            findings_add(out, F_PASS, "guest 登录已启用，但为场景要求（scenario/profile 已声明 allow_guest=true），保留");
        else
            findings_add(out, F_FAIL, "guest 登录已启用（allow-guest=true），匿名账户可登录");
    } else if (st.allow_guest == 0) {
        findings_add(out, F_PASS, "guest 登录已关闭（allow-guest=false）");
    } else {
        findings_add(out, F_WARN, "allow-guest 未显式关闭（LightDM 默认允许 guest 登录）");
    }
    if (st.greeter_allow_guest == 1) {
        if (guest_exempt)
            findings_add(out, F_PASS, "登录界面提供 guest 登录入口，但为场景要求（已声明 allow_guest=true），保留");
        else
            findings_add(out, F_FAIL, "登录界面提供 guest 登录入口（greeter-allow-guest=true）");
    } else if (st.greeter_allow_guest == 0)
        findings_add(out, F_PASS, "登录界面不提供 guest 登录入口");
    else
        findings_add(out, F_WARN, "greeter-allow-guest 未显式关闭（默认在登录界面提供 guest 入口）");
    if (st.greeter_hide_users == 1)
        findings_add(out, F_PASS, "登录界面已隐藏用户列表");
    else
        findings_add(out, F_FAIL, "登录界面暴露用户列表（greeter-hide-users 未设为 true）");
    if (st.greeter_hide_users == 1 && st.greeter_manual == 0)
        findings_add(out, F_WARN, "已隐藏用户列表但未开启手动登录（greeter-show-manual-login=false），可能无法登录");
    if (st.greeter_remote == 1)
        findings_add(out, F_WARN, "登录界面提供远程登录入口（greeter-show-remote-login=true）");
    if (st.user_session[0]) {
        char *desktop = str_fmt("/usr/share/xsessions/%s.desktop", st.user_session);
        if (!eng_is_regular_file(RP(desktop)))
            findings_add(out, F_WARN, "默认会话 %s 无对应桌面文件（/usr/share/xsessions/%s.desktop 缺失）",
                         st.user_session, st.user_session);
        else
            findings_add(out, F_PASS, "默认会话为 %s", st.user_session);
        free(desktop);
    }
    if (st.greeter_session[0]) {
        /* deep31 A-P2-9：greeter-session 存在性检查——指向
         * 不存在的 greeter 登录界面起不来（锁死面）。 */
        char *gdesk = str_fmt("/usr/share/xgreeters/%s.desktop",
                              st.greeter_session);
        int gexists = eng_is_regular_file(RP(gdesk));
        free(gdesk);
        if (!gexists)
            findings_add(out, F_WARN,
                         "greeter-session=%s 无对应桌面文件（/usr/share/xgreeters/%s.desktop 缺失），登录界面可能无法启动，MANUAL 请改回已安装 greeter 或安装对应包",
                         st.greeter_session, st.greeter_session);
        else if (strstr(st.greeter_session, "slick-greeter"))
            findings_add(out, F_PASS, "greeter 为 slick-greeter（%s）", st.greeter_session);
        else
            findings_add(out, F_WARN,
                         "greeter 为 %s（非 slick-greeter，桌面文件存在），Mint 默认 slick-greeter，请人工确认是否为场景要求",
                         st.greeter_session);
    }
    return 0;
}

/* 主文件里某键所在的节（deep25 A-P1-3：[Seat:seat0] 优先于
 * [Seat:*] 优先于 [SeatDefaults]，与 collect 读取序一致；
 * 旧口径漏 seat0，主文件 seat0 坏值改 Seat:* 后仍被 seat0
 * 覆盖永不收敛。都不在则返回 Seat:* 供 ini_set 落点）。 */
static const char *main_section_for(const char *main_c, const char *key)
{
    char v[64];
    if (main_c && ini_get(main_c, "Seat:seat0", key, v, sizeof(v)))
        return "Seat:seat0";
    if (main_c && ini_get(main_c, "Seat:*", key, v, sizeof(v)))
        return "Seat:*";
    if (main_c && ini_get(main_c, "SeatDefaults", key, v, sizeof(v)))
        return "SeatDefaults";
    return "Seat:*";
}

static int fix_lightdm_slick_security(struct txn *t)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) return 2;
    struct lightdm_state st;
    lightdm_collect(&st);
    if (!st.present) return 2;
    char allowed_auto_buf[128];
    int guest_exempt = 0;
    lightdm_exemptions(allowed_auto_buf, sizeof(allowed_auto_buf),
                       &guest_exempt);
    const char *allowed_auto = allowed_auto_buf[0] ? allowed_auto_buf : NULL;
    int bad_auto = st.autologin_user[0] && !(allowed_auto && strcmp(st.autologin_user, allowed_auto) == 0);
    /* deep14 P0：关 autologin 前模拟——无口令型管理员路径时
     * autologin 会话可能是唯一登录路径，保留并明示。 */
    if (bad_auto && !ccs_usable_admin_path(NULL, 1)) {
        ccs_fix_skip_reason_set("无口令型可用管理员路径，未关闭 LightDM 自动登录（防组合锁死）：MANUAL 先给管理员设置强口令后重跑");
        bad_auto = 0;
    }
    int bad_guest = st.allow_guest == 1 && !guest_exempt;
    int bad_greeter_guest = st.greeter_allow_guest == 1 && !guest_exempt;
    int bad_hide = st.greeter_hide_users != 1;
    /* 未显式关闭的 guest 也是真实暴露（LightDM 默认允许），fix 一并关闭；
     * 场景豁免的 guest 不动。 */
    int need_close_guest = (st.allow_guest != 0) && !guest_exempt;
    int need_close_greeter_guest = st.greeter_allow_guest != 0 && !guest_exempt;
    /* deep25 A-P1-3：hide=true 但 manual=false 时旧口径
     * bad_hide=0 永不修 manual，用户列表隐藏后无法登录。
     * manual 独立判定：hide 将为 true（已 true 或本轮修）
     * 且 manual 显式 false 时补 true。 */
    int need_manual = st.greeter_manual == 0 &&
                      (bad_hide || st.greeter_hide_users == 1);
    /* deep29 A-P2-5：remote-login=true 可写 drop-in 关闭；
     * user-session 无桌面文件明示 MANUAL 不静默 return 2。 */
    int need_remote_off = st.greeter_remote == 1;
    int session_bad = 0;
    if (st.user_session[0]) {
        char *desktop = str_fmt("/usr/share/xsessions/%s.desktop", st.user_session);
        session_bad = !eng_is_regular_file(RP(desktop));
        free(desktop);
    }
    if (!bad_auto && !bad_guest && !bad_greeter_guest && !bad_hide &&
        !need_close_guest && !need_close_greeter_guest &&
        !(st.autologin_guest == 1 && !guest_exempt) &&
        !need_manual && !need_remote_off) {
        if (session_bad)
            ccs_fix_skip_reason_set(
                "lightdm_slick_security MANUAL：user-session 指向的桌面文件缺失，"
                "请人工改回已安装会话或安装对应桌面包");
        if (st.greeter_session[0]) {
            char *gdesk = str_fmt("/usr/share/xgreeters/%s.desktop",
                                  st.greeter_session);
            int gexists = eng_is_regular_file(RP(gdesk));
            free(gdesk);
            if (!gexists)
                ccs_fix_skip_reason_set(
                    "lightdm_slick_security MANUAL：greeter-session 桌面文件缺失，"
                    "请人工改回已安装 greeter（如 slick-greeter）或安装对应包，工具不自动切换 greeter");
        }
        return 2;
    }
    char *main_c = NULL;
    int have_main = read_text("/etc/lightdm/lightdm.conf", &main_c) == 0;
    char *edited = have_main ? xstrdup(main_c) : NULL;
    int edit_main = 0;
    struct sbuf sb;
    sb_init(&sb);
    /* 主文件自己写着违规值时必须原地改主文件（drop-in 会被主文件覆盖）。 */
    if (bad_auto) {
        /* deep29 A-P1-1：与其它键同口径——主文件原地改后仍无条件
         * 写双节 drop-in（靠前 drop-in 的 seat0 坏值只有 seat0
         * 好值能压过；旧 else-if 在主文件有键时不写 drop-in，
         * seat0 坏值永不收敛）。 */
        if (st.main_sets_autologin) {
            char *n2 = ini_set(edited, main_section_for(main_c, "autologin-user"), "autologin-user", "");
            free(edited); edited = n2; edit_main = 1;
        }
        sb_addf(&sb, "[Seat:*]\nautologin-user=\n[Seat:seat0]\nautologin-user=\n");
    }
    if (st.autologin_guest == 1 && !guest_exempt) {
        /* autologin-guest 只在主文件里出现才原地改（含 seat0 节，
         * deep25 A-P1-3），否则 drop-in 覆盖 */
        int in_main = have_main && st.main_sets_autologin_guest;
        if (in_main) {
            char *n2 = ini_set(edited, main_section_for(main_c, "autologin-guest"), "autologin-guest", "false");
            free(edited); edited = n2; edit_main = 1;
        } sb_addf(&sb, "[Seat:*]\nautologin-guest=false\n[Seat:seat0]\nautologin-guest=false\n");
    }
    if (need_close_guest) {
        if (st.main_sets_allow_guest) {
            char *n2 = ini_set(edited, main_section_for(main_c, "allow-guest"), "allow-guest", "false");
            free(edited); edited = n2; edit_main = 1;
        } sb_addf(&sb, "[Seat:*]\nallow-guest=false\n[Seat:seat0]\nallow-guest=false\n");
    }
    if (need_close_greeter_guest) {
        if (st.main_sets_greeter_allow_guest) {
            char *n2 = ini_set(edited, main_section_for(main_c, "greeter-allow-guest"), "greeter-allow-guest", "false");
            free(edited); edited = n2; edit_main = 1;
        } sb_addf(&sb, "[Seat:*]\ngreeter-allow-guest=false\n[Seat:seat0]\ngreeter-allow-guest=false\n");
    }
    if (bad_hide) {
        if (st.main_sets_hide_users) {
            char *n2 = ini_set(edited, main_section_for(main_c, "greeter-hide-users"), "greeter-hide-users", "true");
            free(edited); edited = n2; edit_main = 1;
        } sb_addf(&sb, "[Seat:*]\ngreeter-hide-users=true\ngreeter-show-manual-login=true\n[Seat:seat0]\ngreeter-hide-users=true\ngreeter-show-manual-login=true\n");
    }
    if (need_manual && !bad_hide) {
        /* hide 已 true 只缺 manual：主文件写 manual=false 原地
         * 改（含 seat0），否则 drop-in 补 true */
        if (st.main_sets_manual) {
            char *n2 = ini_set(edited, main_section_for(main_c, "greeter-show-manual-login"), "greeter-show-manual-login", "true");
            free(edited); edited = n2; edit_main = 1;
        } sb_addf(&sb, "[Seat:*]\ngreeter-show-manual-login=true\n[Seat:seat0]\ngreeter-show-manual-login=true\n");
    } else if (need_manual && bad_hide && st.main_sets_hide_users) {
        /* hide 主文件原地改路径未带 manual，单独补 */
        if (st.main_sets_manual) {
            char *n2 = ini_set(edited, main_section_for(main_c, "greeter-show-manual-login"), "greeter-show-manual-login", "true");
            free(edited); edited = n2; edit_main = 1;
        } sb_addf(&sb, "[Seat:*]\ngreeter-show-manual-login=true\n[Seat:seat0]\ngreeter-show-manual-login=true\n");
    }
    if (need_remote_off) {
        if (st.main_sets_remote) {
            char *n2 = ini_set(edited, main_section_for(main_c, "greeter-show-remote-login"), "greeter-show-remote-login", "false");
            free(edited); edited = n2; edit_main = 1;
        }
        sb_addf(&sb, "[Seat:*]\ngreeter-show-remote-login=false\n[Seat:seat0]\ngreeter-show-remote-login=false\n");
    }
    if (session_bad)
        ccs_fix_skip_reason_set(
            "lightdm_slick_security MANUAL：user-session 桌面文件缺失，"
            "其余项已修，该项请人工处理");
    if (edit_main) {
        txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf"), edited);
    }
    if (sb.buf && *sb.buf) {
        /* deep28 A-P1-1：drop-in 同写 [Seat:*] 与 [Seat:seat0]
         * 两节好值（seat0 专属节压过靠前 drop-in 的 seat0 坏值，
         * 只写通配节真实 LightDM 下不生效）；主文件原地改后仍
         * 写 drop-in，因主文件通配好值压不过 drop-in seat0 坏值。
         * 重复节头无害（同值）。 */
        txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf.d/99-zzz-ccs-audit-slick.conf"), sb.buf);
        /* deep17 P2-3：排序更靠后的坏文件注释坏键（99-zzz 仍输 zzzz.conf） */
        ccs_comment_later_dropins(t, "/etc/lightdm/lightdm.conf.d",
            "99-zzz-ccs-audit-slick.conf", ".conf",
            "^[[:space:]]*((autologin-guest|allow-guest|greeter-allow-guest)[[:space:]]*=[[:space:]]*(true|yes|1)|greeter-hide-users[[:space:]]*=[[:space:]]*(false|no|0)|greeter-show-manual-login[[:space:]]*=[[:space:]]*(false|no|0)|greeter-show-remote-login[[:space:]]*=[[:space:]]*(true|yes|1)|autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#])");
    }
    sb_free(&sb);
    free(edited);
    free(main_c);
    return 0;
}


/* ================= 7. mint_vsftpd_anon vsftpd 仅匿名（P1-16，Mint Q25） =================
 * Mint Key Q25：anonymous_enable=YES、local_enable=NO、anon_root=/var/ftp，
 * 且 vsftpd 为关键服务不得停用（惩罚 -5，见 services_deny 平台拆分）。
 * 只在 Mint 适用；fix 只改 /etc/vsftpd.conf 三键并重启 vsftpd
 *（沙箱下不排队重启）。 */
struct vsftpd_state {
    int have_conf;
    char anonymous_enable[256];
    char local_enable[256];
    char anon_root[256];
    /* A-P1-9：匿名写相关危险键与监听键（末行生效）。 */
    char write_enable[256];
    char anon_upload_enable[256];
    char anon_mkdir_write_enable[256];
    char anon_other_write_enable[256];
    char chown_uploads[256];
    char listen[256];
    char listen_ipv6[256];
};
static const struct { const char *key; size_t off; } VSFTPD_KEYS[] = {
    {"anonymous_enable", offsetof(struct vsftpd_state, anonymous_enable)},
    {"local_enable", offsetof(struct vsftpd_state, local_enable)},
    {"anon_root", offsetof(struct vsftpd_state, anon_root)},
    {"write_enable", offsetof(struct vsftpd_state, write_enable)},
    {"anon_upload_enable", offsetof(struct vsftpd_state, anon_upload_enable)},
    {"anon_mkdir_write_enable", offsetof(struct vsftpd_state, anon_mkdir_write_enable)},
    {"anon_other_write_enable", offsetof(struct vsftpd_state, anon_other_write_enable)},
    {"chown_uploads", offsetof(struct vsftpd_state, chown_uploads)},
    {"listen", offsetof(struct vsftpd_state, listen)},
    {"listen_ipv6", offsetof(struct vsftpd_state, listen_ipv6)},
    {NULL, 0}
};
/* A-P2-5：vsftpd.conf 严格格式 option=value，等号两侧空格不被 vsftpd
 * 接受（行不识别）；ini 类检查仍用宽容 kv_line_value，唯 vsftpd 严格。 */
static int vsftpd_kv_strict(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = line; /* 行首空白 vsftpd 亦不接受 */
    size_t kl = strlen(key);
    if (strncmp(p, key, kl) != 0) return 0;
    if (p[kl] != '=') return 0;
    const char *v = p + kl + 1;
    if (*v == ' ' || *v == '\t') return 0;
    snprintf(val, vsz, "%s", v);
    char *e = val + strlen(val);
    while (e > val && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    return 1;
}
static int anon_root_ok(const char *v)
{
    /* 尾斜杠归一：/var/ftp/ 与 /var/ftp 等价 */
    return strcmp(v, "/var/ftp") == 0 || strcmp(v, "/var/ftp/") == 0;
}
static void vsftpd_collect(struct vsftpd_state *st)
{
    memset(st, 0, sizeof(*st));
    char *c = NULL;
    if (read_text("/etc/vsftpd.conf", &c) != 0) return;
    st->have_conf = 1;
    /* 末行生效（vsftpd 按序解析、后值覆盖） */
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char v[256];
        for (int k = 0; VSFTPD_KEYS[k].key; k++)
            if (vsftpd_kv_strict(lines[i], VSFTPD_KEYS[k].key, v, sizeof(v))) {
                snprintf((char *)st + VSFTPD_KEYS[k].off, 256, "%s", v);
                break;
            }
    }
    free_lines(lines, n);
    free(c);
}
static int vsftpd_is_yes(const char *v) { return strcasecmp(v, "YES") == 0; }
static int vsftpd_danger_bad(const struct vsftpd_state *st)
{
    return vsftpd_is_yes(st->write_enable) ||
           vsftpd_is_yes(st->anon_upload_enable) ||
           vsftpd_is_yes(st->anon_mkdir_write_enable) ||
           vsftpd_is_yes(st->anon_other_write_enable) ||
           vsftpd_is_yes(st->chown_uploads);
}
static int vsftpd_listen_bad(const struct vsftpd_state *st)
{
    /* listen 缺省 YES（vsftpd 默认独立监听）；显式 NO 且
     * listen_ipv6 非 YES 时无监听，服务等于没开。 */
    return strcasecmp(st->listen, "NO") == 0 &&
           !vsftpd_is_yes(st->listen_ipv6);
}
static int scan_mint_vsftpd_anon(struct findings *out)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) {
        findings_add(out, F_UNSUPPORTED, "非 Linux Mint 环境，本项不适用");
        return 0;
    }
    struct vsftpd_state st;
    vsftpd_collect(&st);
    int declared = ccs_required_service_has("vsftpd") ||
                   ccs_required_service_has("ftp");
    if (!st.have_conf) {
        findings_add(out, declared ? F_FAIL : F_PASS,
                     declared ? "未找到 /etc/vsftpd.conf（scenario 声明 vsftpd 必需，未配置为仅匿名）"
                              : "vsftpd 未声明为必需服务且无配置，不盲装/不判定匿名三键");
        return 0;
    }
    if (strcasecmp(st.anonymous_enable, "YES") != 0)
        findings_add(out, declared ? F_FAIL : F_WARN, "vsftpd anonymous_enable=%s（目标 YES，仅匿名登录）",
                     st.anonymous_enable[0] ? st.anonymous_enable : "未设置");
    else
        findings_add(out, F_PASS, "vsftpd anonymous_enable=YES");
    if (strcasecmp(st.local_enable, "NO") != 0)
        findings_add(out, declared ? F_FAIL : F_WARN, "vsftpd local_enable=%s（目标 NO，禁止本地用户登录）",
                     st.local_enable[0] ? st.local_enable : "未设置");
    else
        findings_add(out, F_PASS, "vsftpd local_enable=NO");
    if (!anon_root_ok(st.anon_root))
        findings_add(out, declared ? F_FAIL : F_WARN, "vsftpd anon_root=%s（目标 /var/ftp）",
                     st.anon_root[0] ? st.anon_root : "未设置");
    else
        findings_add(out, F_PASS, "vsftpd anon_root=/var/ftp");
    /* A-P1-9：三键对但匿名可写 = 匿名上传后门。 */
    {
        const struct { const char *key; const char *val; } danger[] = {
            {"write_enable", st.write_enable},
            {"anon_upload_enable", st.anon_upload_enable},
            {"anon_mkdir_write_enable", st.anon_mkdir_write_enable},
            {"anon_other_write_enable", st.anon_other_write_enable},
            {"chown_uploads", st.chown_uploads},
            {NULL, NULL}
        };
        for (int i = 0; danger[i].key; i++)
            if (vsftpd_is_yes(danger[i].val))
                findings_add(out, F_FAIL,
                             "vsftpd %s=YES（匿名可写/上传，Q25 仅匿名只读被绕过）",
                             danger[i].key);
    }
    if (vsftpd_listen_bad(&st))
        findings_add(out, declared ? F_FAIL : F_WARN,
                     "vsftpd listen=NO 且 listen_ipv6 非 YES（无监听）");
    /* anon_root 目录状态：缺失/可写根 vsftpd 拒绝启动或拒绝登录。 */
    {
        struct stat dst;
        if (stat(RP("/var/ftp"), &dst) != 0 || !S_ISDIR(dst.st_mode))
            findings_add(out, declared ? F_FAIL : F_WARN, "vsftpd anon_root 目录 /var/ftp 不存在（服务启动将失败）");
        else {
            if (dst.st_mode & 0022)
                findings_add(out, F_FAIL,
                             "vsftpd anon_root /var/ftp 组/他人可写（%04o，vsftpd 拒绝可写 chroot 根）",
                             (unsigned)(dst.st_mode & 07777));
            if (dst.st_uid != 0)
                findings_add(out, F_WARN, "vsftpd anon_root /var/ftp 属主 uid=%u（应为 root/ftp）",
                             (unsigned)dst.st_uid);
        }
    }
    return 0;
}
static int fix_mint_vsftpd_anon(struct txn *t)
{
    struct mint_info mi;
    mint_info_load(&mi);
    if (!mi.is_mint) return 2;
    struct vsftpd_state st;
    vsftpd_collect(&st);
    int declared = ccs_required_service_has("vsftpd") ||
                   ccs_required_service_has("ftp");
    if (!st.have_conf) {
        /* deep29 A-P2-4：declared 但 conf 缺失明示依赖，不静默 */
        if (declared)
            ccs_fix_skip_reason_set(
                "mint_vsftpd_anon MANUAL：scenario 声明 vsftpd 必需但 "
                "/etc/vsftpd.conf 缺失，依赖 required_services 先装包；"
                "装包后重跑 fix 配置仅匿名三键");
        return 2;
    }
    /* deep14 B：未声明只处置匿名可写危险键，不改匿名三键/不拉起 */
    int conf_ok = declared ?
                  (strcasecmp(st.anonymous_enable, "YES") == 0 &&
                   strcasecmp(st.local_enable, "NO") == 0 &&
                   anon_root_ok(st.anon_root) &&
                   !vsftpd_danger_bad(&st) && !vsftpd_listen_bad(&st)) :
                  !vsftpd_danger_bad(&st);
    struct stat dst;
    int dir_exists = stat(RP("/var/ftp"), &dst) == 0 && S_ISDIR(dst.st_mode);
    /* deep27 A-P2-7：未声明时可写 anon 根也修 chmod（不拉起
     * 服务）；目录缺失未声明仍不创建 */
    /* deep29 A-P2-4：属主非 root 纳入 dir_ok，fix chown root:root */
    int dir_owner_bad = dir_exists && dst.st_uid != 0;
    int dir_ok = declared ? (dir_exists && !(dst.st_mode & 0022) && !dir_owner_bad)
                          : (!dir_exists || (!(dst.st_mode & 0022) && !dir_owner_bad));
    /* A-S-3：全对时不 mkdir、不 reload 关键服务。 */
    if (conf_ok && dir_ok) return 2;
    if (!dir_ok && declared) {
        const char **av = xmalloc(4 * sizeof(char *));
        av[0] = "mkdir"; av[1] = "-p"; av[2] = RP("/var/ftp"); av[3] = NULL;
        struct txn_step stp;
        memset(&stp, 0, sizeof(stp));
        stp.argv = av; stp.onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, &stp, 1, 1);
        free((void *)av);
        /* mkdir 受 umask 影响可能建出 0770，恒 chmod 755 收敛。 */
        {
            const char **cv = xmalloc(4 * sizeof(char *));
            cv[0] = "chmod"; cv[1] = "755"; cv[2] = RP("/var/ftp"); cv[3] = NULL;
            struct txn_step cst;
            memset(&cst, 0, sizeof(cst));
            cst.argv = cv; cst.onfail = ONFAIL_CONTINUE;
            txn_queue_run_steps(t, &cst, 1, 0);
            free((void *)cv);
        }
    }
    if (dir_owner_bad && !in_sandbox()) {
        const char **ov = xmalloc(4 * sizeof(char *));
        ov[0] = "chown"; ov[1] = "root:root"; ov[2] = RP("/var/ftp"); ov[3] = NULL;
        struct txn_step ost;
        memset(&ost, 0, sizeof(ost));
        ost.argv = ov; ost.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &ost, 1, 0);
        free((void *)ov);
    } else if (dir_owner_bad) {
        ccs_fix_skip_reason_set(
            "mint_vsftpd_anon：anon_root 属主非 root，沙箱下不 chown，"
            "真机 fix 将 chown root:root");
    }
    if (!dir_ok && !declared && dir_exists) {
        const char **cv = xmalloc(4 * sizeof(char *));
        cv[0] = "chmod"; cv[1] = "755"; cv[2] = RP("/var/ftp"); cv[3] = NULL;
        struct txn_step cst;
        memset(&cst, 0, sizeof(cst));
        cst.argv = cv; cst.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &cst, 1, 0);
        free((void *)cv);
    }
    if (!conf_ok) {
        /* deep13 B：vsftpd 末行生效，FS_SET 只改首个匹配行——重复键
         * 的后行坏值会继续生效（anonymous_enable=YES 后跟 =NO 时
         * fix 后复扫/评分仍 FAIL）。单趟重写：删掉待纠正键的全部
         * 数据行，正确行追加到文件尾（末行生效保证），其余行
         * （含 pasv 钉值、注释）原样保留；不动 /srv/ftp 任何文件。 */
        struct { const char *key; const char *line; } fix_keys[9];
        int nfk = 0;
        if (declared && strcasecmp(st.anonymous_enable, "YES") != 0) {
            fix_keys[nfk].key = "anonymous_enable";
            fix_keys[nfk++].line = "anonymous_enable=YES";
        }
        if (declared && strcasecmp(st.local_enable, "NO") != 0) {
            fix_keys[nfk].key = "local_enable";
            fix_keys[nfk++].line = "local_enable=NO";
        }
        if (declared && !anon_root_ok(st.anon_root)) {
            fix_keys[nfk].key = "anon_root";
            fix_keys[nfk++].line = "anon_root=/var/ftp";
        }
        const struct { const char *key; const char *val; const char *line; } danger[] = {
            {"write_enable", st.write_enable, "write_enable=NO"},
            {"anon_upload_enable", st.anon_upload_enable, "anon_upload_enable=NO"},
            {"anon_mkdir_write_enable", st.anon_mkdir_write_enable, "anon_mkdir_write_enable=NO"},
            {"anon_other_write_enable", st.anon_other_write_enable, "anon_other_write_enable=NO"},
            {"chown_uploads", st.chown_uploads, "chown_uploads=NO"},
            {NULL, NULL, NULL}
        };
        for (int i = 0; danger[i].key; i++)
            if (vsftpd_is_yes(danger[i].val)) {
                fix_keys[nfk].key = danger[i].key;
                fix_keys[nfk++].line = danger[i].line;
            }
        if (declared && vsftpd_listen_bad(&st)) {
            fix_keys[nfk].key = "listen";
            fix_keys[nfk++].line = "listen=YES";
        }
        char *content = NULL;
        if (read_text("/etc/vsftpd.conf", &content) == 0 && content) {
            int n = 0;
            char **lines = split_lines(content, &n);
            struct sbuf sb; sb_init(&sb);
            for (int i = 0; i < n; i++) {
                int drop = 0;
                if (line_is_data(lines[i])) {
                    char v[256];
                    for (int k = 0; k < nfk; k++)
                        if (vsftpd_kv_strict(lines[i], fix_keys[k].key,
                                             v, sizeof(v)))
                            drop = 1;
                }
                if (!drop) {
                    sb_add(&sb, lines[i]);
                    sb_add(&sb, "\n");
                }
            }
            free_lines(lines, n);
            free(content);
            for (int k = 0; k < nfk; k++) {
                sb_add(&sb, fix_keys[k].line);
                sb_add(&sb, "\n");
            }
            txn_queue_fs_write(t, RP("/etc/vsftpd.conf"),
                               sb.buf ? sb.buf : "");
            sb_free(&sb);
        }
    }
    if (!in_sandbox() && declared) {
        /* deep38 B-P2-6：执行期重判（masked+static 省略
         * ENABLE、未知补 ENABLE、active RELOAD 生效配置） */
        ccs_queue_svc_keepalive_recheck(t, "vsftpd", 1, 0);
    } else if (!in_sandbox() &&
               eng_service(ENGSVC_IS_ACTIVE, "vsftpd", NULL) == 0) {
        txn_queue_svc(t, ENGSVC_RELOAD, "vsftpd");
    }
    return 0;
}

/* ---------- 注册表 ---------- */
const struct check_item linux_mint_checks[] = {
    {"mint_release_identity",    "Mint 版本识别",       "system",   RISK_LOW, scan_mint_release_identity,    fix_mint_release_identity},
    {"mintupdate_policy",        "Mint 更新策略",       "updates",  RISK_MED, scan_mintupdate_policy,        fix_mintupdate_policy},
    {"mint_sources_policy",      "Mint 软件源策略",     "updates",  RISK_MED, scan_mint_sources_policy,      fix_mint_sources_policy},
    {"mint_snap_flatpak_policy", "Snap/Flatpak 清点",   "apps",     RISK_MED, scan_mint_snap_flatpak_policy, fix_mint_snap_flatpak_policy},
    {"cinnamon_security",        "Cinnamon 锁屏安全",   "desktop",  RISK_LOW, scan_cinnamon_security,        fix_cinnamon_security},
    {"lightdm_slick_security",   "LightDM 登录安全",    "desktop",  RISK_MED, scan_lightdm_slick_security,   fix_lightdm_slick_security},
    {"mint_vsftpd_anon",         "vsftpd 仅匿名",       "services", RISK_MED, scan_mint_vsftpd_anon,         fix_mint_vsftpd_anon},
};
const int linux_mint_checks_count = (int)(sizeof(linux_mint_checks) / sizeof(linux_mint_checks[0]));
