/* checks_v2s.c — v2 补充设计（docs/2026-11-16-v2-supplement-design.md §4.1）增量项。
 *
 * 在 v1 完整移植（bash 59 项）与既有扩围项之上，补 §4.1 候选表里对照现有注册表
 * 仍无覆盖的主题。本文件只含这些净增项：
 *   mta_local_only          MTA 仅本地投递（postfix / exim4）
 *   login_screen_hardening  登录界面加固（隐藏用户列表 + 禁 XDMCP；lightdm / gdm3）
 *   legacy_components       遗留组件（prelink / apport / whoopsie）
 *   bluetooth_service       蓝牙服务状态（默认只报告，配置可选收敛）
 *   pam_unix_hardening      pam_unix 去 nullok、common-password 要求 use_authtok
 *   separate_partitions     独立分区存在性（D 类：仅报告，不做修复）
 *   duplicate_ids           重复 GID/用户名/组名（D 类：仅报告；重复 UID 在 accounts_hygiene）
 * 另有两处对既有项的增量在原文件内完成：sysctl 基线（checks.c，protected_* /
 * ptrace_scope / dmesg_restrict / kptr_restrict，支持 ">=N" 与 "?" 可选写法）、
 * dangerous_modules 默认清单补 firewire-core/atm/can（checks_v1.c）。
 *
 * 通则沿用：scan 只读；fix 只排队；文件改动走 FS_* 动词（整文件内容在排队期由 C 文本
 * 变换产生再 FS_WRITE，不用 sed/awk）；动态值一律 argv 步骤；路径经 RP()，
 * 沙箱根只在 selftest 内生效。 */
#include "checks.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

/* ---------- 通用辅助（本 TU 副本，与 checks.c/checks_v1.c 同口径） ---------- */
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

/* "key = value" / "key=value" 行取值（去首尾空白）；key 须在行首（允许前导空白）。 */
static int kv_line_value(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = skip_sp(line);
    size_t kl = strlen(key);
    if (strncmp(p, key, kl) != 0) return 0;
    p += kl;
    p = skip_sp(p);
    if (*p != '=') return 0;
    p = skip_sp(p + 1);
    snprintf(val, vsz, "%s", p);
    char *e = val + strlen(val);
    while (e > val && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    return 1;
}

/* ---------- INI 小工具：读/改指定 section 下的键（排队期 C 文本变换） ---------- */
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

/* 在 content 的 [section] 下取 key 的值（最后一次出现为准）；找到返回 1。 */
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

/* 返回新内容：把 [section] 下 key 设为 value；键已存在则替换其行，section 存在无键则
 * 插入到该 section 末尾，section 不存在则文件末尾追加整节。调用方 free。 */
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
            if (in && insert_at < 0) insert_at = i;       /* 离开目标 section 前的位置 */
            in = strcasecmp(sec, section) == 0;
            if (in) seen_section = 1;
        } else if (in && line_is_data(lines[i])) {
            char tmp[256];
            if (kv_line_value(lines[i], key, tmp, sizeof(tmp))) {
                /* 保留原行前导缩进之外一律重写成 key=value */
                lines[i] = (free(lines[i]), str_fmt("%s=%s", key, value));
                done = 1;
            }
        }
    }
    if (in && insert_at < 0) insert_at = n;               /* 目标 section 是最后一节 */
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

/* ================= 1. mta_local_only MTA 仅本地投递 =================
 * CIS：postfix inet_interfaces 须为 loopback-only 或仅回环地址；exim4
 * dc_local_interfaces 须仅回环。确需对外收信的邮件服务器经
 * [linux.mta] allow_network = true 显式豁免（scan 报 PASS 并注明，fix 不动）。 */
static int tok_is_loopback(const char *t)
{
    return strcmp(t, "loopback-only") == 0 || strcmp(t, "localhost") == 0 ||
           strcmp(t, "127.0.0.1") == 0 || strcmp(t, "::1") == 0 || strcmp(t, "[::1]") == 0 ||
           strcmp(t, "::ffff:127.0.0.1") == 0;
}

/* 值里的分隔符（空白/逗号/分号/引号）拆开后，每个 token 都必须是回环；空值=全部接口。 */
static int value_all_loopback(const char *v)
{
    char *c = xstrdup(v);
    int ntok = 0, bad = 0;
    for (char *p = c; *p; p++)
        if (*p == ',' || *p == ';' || *p == '\'' || *p == '"' || *p == '\t') *p = ' ';
    char *save = NULL;
    for (char *tok = strtok_r(c, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        ntok++;
        if (!tok_is_loopback(tok)) bad = 1;
    }
    free(c);
    return ntok > 0 && !bad;
}

/* postfix：取 inet_interfaces（最后一次生效）；未设置返回 0（默认 all） */
static int postfix_inet_interfaces(char *val, size_t vsz)
{
    char *c = NULL;
    if (read_text("/etc/postfix/main.cf", &c) != 0) return -1;
    int n = 0, found = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (kv_line_value(lines[i], "inet_interfaces", val, vsz)) found = 1;
    }
    free_lines(lines, n);
    free(c);
    return found;
}

static int exim_local_interfaces(char *val, size_t vsz)
{
    char *c = NULL;
    if (read_text("/etc/exim4/update-exim4.conf.conf", &c) != 0) return -1;
    int n = 0, found = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (kv_line_value(lines[i], "dc_local_interfaces", val, vsz)) found = 1;
    }
    free_lines(lines, n);
    free(c);
    return found;
}

static int scan_mta_local_only(struct findings *out)
{
    if (cfg_get_bool("linux.mta", "allow_network", 0)) {
        findings_add(out, F_PASS, "配置声明本机为需对外收信的邮件服务器（[linux.mta] allow_network），不检查监听范围");
        return 0;
    }
    int seen = 0;
    char val[256];
    int pf = postfix_inet_interfaces(val, sizeof(val));
    if (pf >= 0) {
        seen = 1;
        if (pf == 0)
            findings_add(out, F_FAIL, "postfix 未设置 inet_interfaces（默认 all，对所有接口监听）");
        else if (value_all_loopback(val))
            findings_add(out, F_PASS, "postfix inet_interfaces = %s（仅本地）", val);
        else
            findings_add(out, F_FAIL, "postfix inet_interfaces = %s（目标 loopback-only）", val);
    }
    int ex = exim_local_interfaces(val, sizeof(val));
    if (ex >= 0) {
        seen = 1;
        if (ex == 0 || !value_all_loopback(val))
            findings_add(out, F_FAIL, "exim4 dc_local_interfaces = '%s'（目标仅 127.0.0.1 ; ::1）", ex ? val : "");
        else
            findings_add(out, F_PASS, "exim4 dc_local_interfaces = %s（仅本地）", val);
    }
    if (!seen) findings_add(out, F_PASS, "未发现 postfix/exim4 配置（无本地 MTA 对外监听面）");
    return 0;
}

static int fix_mta_local_only(struct txn *t)
{
    if (cfg_get_bool("linux.mta", "allow_network", 0)) return 2;
    char val[256];
    int queued = 0;
    int pf = postfix_inet_interfaces(val, sizeof(val));
    if (pf >= 0 && (pf == 0 || !value_all_loopback(val))) {
        txn_queue_fs_set(t, RP("/etc/postfix/main.cf"), "inet_interfaces",
                         "inet_interfaces = loopback-only");
        queued = 1;
        /* 仅当 postfix 正在运行才 reload（未运行时 reload 会失败并让本项回滚） */
        if (!in_sandbox() && eng_service(ENGSVC_IS_ACTIVE, "postfix", NULL) == 0)
            txn_queue_svc(t, ENGSVC_RELOAD, "postfix");
    }
    int ex = exim_local_interfaces(val, sizeof(val));
    if (ex >= 0 && (ex == 0 || !value_all_loopback(val))) {
        txn_queue_fs_set(t, RP("/etc/exim4/update-exim4.conf.conf"), "dc_local_interfaces",
                         "dc_local_interfaces='127.0.0.1 ; ::1'");
        queued = 1;
        if (!in_sandbox()) {
            /* exim4 配置需先 update-exim4.conf 重新生成再重启 */
            static const char *gen[] = {"update-exim4.conf", NULL};
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = gen;
            st.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &st, 1, 1);
            if (eng_service(ENGSVC_IS_ACTIVE, "exim4", NULL) == 0)
                txn_queue_svc(t, ENGSVC_RELOAD, "exim4");
        }
    }
    return queued ? 0 : 2;
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* ================= 2. login_screen_hardening 登录界面加固 =================
 * 隐藏登录界面用户列表（泄露账户名）+ 禁 XDMCP（网络可达的远程登录界面）。
 * lightdm（Mint/Ubuntu 桌面）与 gdm3（Debian 桌面）双路径；两者都没装 = 无桌面登录界面，
 * 报 PASS。 */
/* lightdm 配置读取顺序（官方文档）：/usr/share、/etc/xdg 与 /etc/lightdm 下的 lightdm.conf.d 目录里的 .conf 文件
 * 按名字排序依次读取，最后读 /etc/lightdm/lightdm.conf——主文件优先级最高，会覆盖
 * 所有 drop-in。因此"最终生效值"= 按此顺序后者覆盖前者。 */
static int lightdm_conf_files(struct strvec *out)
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
    sv_push_dup(out, "/etc/lightdm/lightdm.conf");   /* 最后读、优先级最高 */
    return 0;
}

/* lightdm 的 greeter-hide-users（[Seat:*] 或 [SeatDefaults]；后读文件覆盖先读）。返回 -1 未设置。 */
static int lightdm_hide_users(void)
{
    struct strvec files = {0};
    lightdm_conf_files(&files);
    int result = -1;
    for (size_t i = 0; i < files.n; i++) {
        char *c = NULL;
        if (read_text(files.v[i], &c) != 0) continue;
        char v[64];
        if (ini_get(c, "Seat:*", "greeter-hide-users", v, sizeof(v)) ||
            ini_get(c, "SeatDefaults", "greeter-hide-users", v, sizeof(v)))
            result = strcasecmp(v, "true") == 0 ? 1 : 0;
        free(c);
    }
    sv_free(&files);
    return result;
}

static int lightdm_xdmcp_enabled(void)
{
    struct strvec files = {0};
    lightdm_conf_files(&files);
    int on = 0;
    for (size_t i = 0; i < files.n; i++) {
        char *c = NULL;
        if (read_text(files.v[i], &c) != 0) continue;
        char v[64];
        if (ini_get(c, "XDMCPServer", "enabled", v, sizeof(v))) on = strcasecmp(v, "true") == 0;
        free(c);
    }
    sv_free(&files);
    return on;
}

/* gdm3：disable-user-list 可出现在 greeter.dconf-defaults 或 /etc/dconf/db/gdm.d 下的文件 */
static int gdm_hide_users(void)
{
    int found = 0;
    const char *fixed[] = {"/etc/gdm3/greeter.dconf-defaults", NULL};
    for (int i = 0; fixed[i]; i++) {
        char *c = NULL;
        if (read_text(fixed[i], &c) != 0) continue;
        char v[64];
        if (ini_get(c, "org/gnome/login-screen", "disable-user-list", v, sizeof(v)))
            found = strcasecmp(v, "true") == 0;
        free(c);
    }
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/etc/dconf/db/gdm.d"), &names, &nn) == 0) {
        qsort(names, nn, sizeof(char *), name_cmp);   /* dconf 按文件名顺序合并，后者覆盖前者 */
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("/etc/dconf/db/gdm.d/%s", names[i]);
            char *c = NULL;
            if (read_text(p, &c) == 0) {
                char v[64];
                if (ini_get(c, "org/gnome/login-screen", "disable-user-list", v, sizeof(v)))
                    found = strcasecmp(v, "true") == 0;
                free(c);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    return found;
}

/* GDM 生效配置文件（审查 P1，与 checks.c 的同名 helper 同款：Debian 的
 * gdm3 只读 daemon.conf，Ubuntu/上游只读 custom.conf；读错文件会误报
 * FAIL 或漏报真实 XDMCP 开启。判定取 os-release 的 ID（facts 系统）。 */
static int gdm_is_debian(void)
{
    struct fact_set *fs = facts_collect();
    const char *id = fs ? fact_get(fs, "os_release.id") : NULL;
    int d = id && strcasecmp(id, "debian") == 0;
    facts_free(fs);
    return d;
}
static const char *gdm_effective_conf(void)
{
    return gdm_is_debian() ? "/etc/gdm3/daemon.conf" : "/etc/gdm3/custom.conf";
}

static int gdm_xdmcp_enabled(void)
{
    char *c = NULL;
    if (read_text(gdm_effective_conf(), &c) != 0) return 0;
    char v[64];
    int on = ini_get(c, "xdmcp", "Enable", v, sizeof(v)) && strcasecmp(v, "true") == 0;
    free(c);
    return on;
}

static int scan_login_screen_hardening(struct findings *out)
{
    int have_lightdm = eng_is_directory(RP("/etc/lightdm"));
    int have_gdm = eng_is_directory(RP("/etc/gdm3"));
    if (!have_lightdm && !have_gdm) {
        findings_add(out, F_PASS, "未安装 lightdm/gdm3（无图形登录界面）");
        return 0;
    }
    if (have_lightdm) {
        if (lightdm_hide_users() == 1) findings_add(out, F_PASS, "lightdm：登录界面已隐藏用户列表");
        else findings_add(out, F_FAIL, "lightdm：登录界面显示用户列表（greeter-hide-users 未设为 true）");
        if (lightdm_xdmcp_enabled()) findings_add(out, F_FAIL, "lightdm：XDMCP 已启用（网络可达的远程登录界面）");
        else findings_add(out, F_PASS, "lightdm：XDMCP 未启用");
    }
    if (have_gdm) {
        if (gdm_hide_users()) findings_add(out, F_PASS, "gdm3：登录界面已隐藏用户列表");
        else findings_add(out, F_FAIL, "gdm3：登录界面显示用户列表（disable-user-list 未设为 true）");
        if (gdm_xdmcp_enabled()) findings_add(out, F_FAIL, "gdm3：XDMCP 已启用");
        else findings_add(out, F_PASS, "gdm3：XDMCP 未启用");
    }
    return 0;
}

static int fix_login_screen_hardening(struct txn *t)
{
    int queued = 0;
    if (eng_is_directory(RP("/etc/lightdm"))) {
        int need_hide = lightdm_hide_users() != 1;
        int need_xdmcp = lightdm_xdmcp_enabled();
        char *main_c = NULL;
        int have_main = read_text("/etc/lightdm/lightdm.conf", &main_c) == 0;
        char v[64];
        /* 主文件优先级最高：它自己写着违规值时，只放 drop-in 会被它覆盖，必须原地改主文件；
         * 否则用独立 drop-in（不碰用户原有配置，整文件写入，幂等）。 */
        int main_hide = have_main && (ini_get(main_c, "Seat:*", "greeter-hide-users", v, sizeof(v)) ||
                                      ini_get(main_c, "SeatDefaults", "greeter-hide-users", v, sizeof(v)));
        int main_xdmcp = have_main && ini_get(main_c, "XDMCPServer", "enabled", v, sizeof(v));
        char *edited = have_main ? xstrdup(main_c) : NULL;
        int edit_main = 0;
        struct sbuf sb;
        sb_init(&sb);
        if (need_hide) {
            if (main_hide) {
                char *n2 = ini_set(edited, ini_get(main_c, "Seat:*", "greeter-hide-users", v, sizeof(v)) ? "Seat:*" : "SeatDefaults",
                                   "greeter-hide-users", "true");
                free(edited); edited = n2; edit_main = 1;
            } else sb_addf(&sb, "[Seat:*]\ngreeter-hide-users=true\n");
        }
        if (need_xdmcp) {
            if (main_xdmcp) {
                char *n2 = ini_set(edited, "XDMCPServer", "enabled", "false");
                free(edited); edited = n2; edit_main = 1;
            } else sb_addf(&sb, "\n[XDMCPServer]\nenabled=false\n");
        }
        if (edit_main) {
            txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf"), edited);
            queued = 1;
        }
        if (sb.buf && *sb.buf) {
            txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf.d/90-ccs-audit-login.conf"), sb.buf);
            queued = 1;
        }
        sb_free(&sb);
        free(edited);
        free(main_c);
    }
    if (eng_is_directory(RP("/etc/gdm3"))) {
        if (!gdm_hide_users()) {
            txn_queue_fs_write(t, RP("/etc/dconf/db/gdm.d/90-ccs-audit-login"),
                               "[org/gnome/login-screen]\ndisable-user-list=true\n");
            if (!in_sandbox() && eng_is_executable_file("/usr/bin/dconf")) {
                static const char *upd[] = {"dconf", "update", NULL};
                struct txn_step st;
                memset(&st, 0, sizeof(st));
                st.argv = upd;
                st.onfail = ONFAIL_CONTINUE;   /* 配置已落盘；dconf 库重建失败可容忍 */
                txn_queue_run_steps(t, &st, 1, 0);
            }
            queued = 1;
        }
        if (gdm_xdmcp_enabled()) {
            char *c = NULL;
            if (read_text(gdm_effective_conf(), &c) == 0) {
                char *nc = ini_set(c, "xdmcp", "Enable", "false");
                txn_queue_fs_write(t, RP(gdm_effective_conf()), nc);
                free(nc);
                free(c);
                queued = 1;
            }
        }
    }
    return queued ? 0 : 2;
}

/* ================= 3. legacy_components 遗留组件 =================
 * prelink：改写二进制，破坏包完整性校验（CIS：必须先 prelink -ua 还原再卸载）。
 * apport/whoopsie：崩溃转储收集，可能把内存内容上报/落盘。 */
static int apport_enabled(void)
{
    char *c = NULL;
    if (read_text("/etc/default/apport", &c) != 0) return 0;
    int n = 0, on = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        char v[32];
        if (line_is_data(lines[i]) && kv_line_value(lines[i], "enabled", v, sizeof(v)))
            on = strcmp(v, "1") == 0;
    }
    free_lines(lines, n);
    free(c);
    return on;
}

static int scan_legacy_components(struct findings *out)
{
    int bad = 0;
    int have_dpkg = eng_is_executable_file("/usr/bin/dpkg-query");
    if (!have_dpkg)
        findings_add(out, F_UNSUPPORTED, "无 dpkg-query：无法判定 prelink/whoopsie 是否已安装（非 Debian 系包管理）");
    if (have_dpkg && pkg_installed("prelink")) {
        findings_add(out, F_FAIL, "prelink 已安装（会改写二进制，破坏 dpkg 完整性校验）");
        bad++;
    }
    if (apport_enabled()) {
        findings_add(out, F_FAIL, "apport 崩溃报告已启用（/etc/default/apport enabled=1）");
        bad++;
    }
    if (have_dpkg && pkg_installed("whoopsie")) {
        findings_add(out, F_FAIL, "whoopsie 已安装（崩溃报告上传守护进程）");
        bad++;
    }
    if (!bad && have_dpkg) findings_add(out, F_PASS, "未发现 prelink/apport/whoopsie 遗留组件");
    return 0;
}

static int fix_legacy_components(struct txn *t)
{
    int queued = 0;
    if (apport_enabled()) {
        txn_queue_fs_set(t, RP("/etc/default/apport"), "enabled", "enabled=0");
        queued = 1;
    }
    if (in_sandbox()) return queued ? 0 : 2;   /* 卸包动作不感知沙箱根，沙箱内不排队 */
    if (pkg_installed("prelink")) {
        /* 先还原被 prelink 改写的二进制（CIS 要求），失败可容忍；再卸载 */
        static const char *un[] = {"prelink", "-ua", NULL};
        static const char *rm[] = {"apt-get", "purge", "-y", "prelink", NULL};
        struct txn_step s1, s2;
        memset(&s1, 0, sizeof(s1)); memset(&s2, 0, sizeof(s2));
        s1.argv = un; s1.onfail = ONFAIL_CONTINUE;
        s2.argv = rm; s2.onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, &s1, 1, 0);
        txn_queue_run_steps(t, &s2, 1, 1);
        queued = 1;
    }
    if (pkg_installed("whoopsie")) {
        static const char *rm[] = {"apt-get", "purge", "-y", "whoopsie", NULL};
        struct txn_step s;
        memset(&s, 0, sizeof(s));
        s.argv = rm; s.onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, &s, 1, 1);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 4. bluetooth_service 蓝牙服务 =================
 * 默认只报告（桌面机常需要蓝牙，不替用户决定）。[linux.bluetooth] disable = true 才把
 * "已启用"升级为 FAIL 并允许 fix 停用+屏蔽服务。 */
static int bt_enabled(void)
{
    return eng_service(ENGSVC_IS_ENABLED, "bluetooth.service", NULL) == 0;
}
static int bt_active(void)
{
    return eng_service(ENGSVC_IS_ACTIVE, "bluetooth.service", NULL) == 0;
}

static int scan_bluetooth_service(struct findings *out)
{
    int want_off = cfg_get_bool("linux.bluetooth", "disable", 0);
    /* 查询失败（负值，如无 systemd）≠ "未启用"：不能据此报 PASS */
    int ren = eng_service(ENGSVC_IS_ENABLED, "bluetooth.service", NULL);
    int rac = eng_service(ENGSVC_IS_ACTIVE, "bluetooth.service", NULL);
    if (ren < 0 && rac < 0) {
        findings_add(out, F_UNSUPPORTED, "无法查询 bluetooth.service 状态（无 systemd 或查询失败）");
        return 0;
    }
    int en = ren == 0, act = rac == 0;
    if (!en && !act) {
        findings_add(out, F_PASS, "蓝牙服务未启用且未运行（或未安装）");
        return 0;
    }
    findings_add(out, want_off ? F_FAIL : F_WARN, "蓝牙服务%s%s%s",
                 en ? "已启用" : "", (en && act) ? "、" : "", act ? "正在运行" : "");
    if (!want_off)
        findings_add(out, F_WARN, "如无蓝牙设备需求建议停用（[linux.bluetooth] disable = true 后 fix 可收敛）");
    return 0;
}

static int fix_bluetooth_service(struct txn *t)
{
    if (!cfg_get_bool("linux.bluetooth", "disable", 0)) return 2;   /* 前置不适用：未要求停用 */
    if (!bt_enabled() && !bt_active()) return 2;
    if (bt_active()) txn_queue_svc(t, ENGSVC_STOP, "bluetooth.service");
    txn_queue_svc(t, ENGSVC_DISABLE, "bluetooth.service");
    txn_queue_svc(t, ENGSVC_MASK, "bluetooth.service");
    return 0;
}

/* ================= 5. pam_unix_hardening pam_unix 强化 =================
 * common-auth/common-password 的 pam_unix.so 行：不得带 nullok（允许空密码登录）；
 * common-password 的 pam_unix.so 须带 use_authtok（否则改密可绕过 pwquality 链）。 */
static const char *const PAM_UNIX_FILES[] = {"/etc/pam.d/common-auth", "/etc/pam.d/common-password", NULL};

static int pam_line_has_token(const char *line, const char *tok)
{
    char *c = xstrdup(line);
    int found = 0;
    char *save = NULL;
    for (char *p = strtok_r(c, " \t", &save); p; p = strtok_r(NULL, " \t", &save))
        if (strcmp(p, tok) == 0) found = 1;
    free(c);
    return found;
}

/* shadow 中密码字段为空（可无密码登录）的账户数。读失败返回 -1（未知），
 * 调用方不得当作 0 处理：去掉 pam_unix 的 nullok 后这些账户将无法再
 * 登录——未知时 fix 必须照有空密码账户一样拦截去 nullok（审查 P2，
 * 旧实现读失败返回 0，fail-open）。 */
static int empty_password_accounts(char *first, size_t fsz)
{
    char *c = NULL;
    int count = 0;
    if (first && fsz) first[0] = '\0';
    if (read_text("/etc/shadow", &c) != 0) return -1;
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        const char *colon = strchr(lines[i], ':');
        if (!colon || colon == lines[i]) continue;
        if (colon[1] == ':') {                       /* name:: → 第二字段为空 */
            if (count == 0 && first && fsz) {
                size_t l = (size_t)(colon - lines[i]);
                if (l >= fsz) l = fsz - 1;
                memcpy(first, lines[i], l);
                first[l] = '\0';
            }
            count++;
        }
    }
    free_lines(lines, n);
    free(c);
    return count;
}

static int scan_pam_unix_hardening(struct findings *out)
{
    int bad = 0, seen = 0;
    /* CP19 精确期望（M2-D）：nullok 期望缺省/ absent 均为“去除”；其他
     * 取值无法识别，告警并仍按去除判定（fail-closed）。 */
    const char *ev_nullok = profile_expected_value("pam_unix_hardening", "nullok");
    if (ev_nullok && *ev_nullok && strcmp(ev_nullok, "absent") != 0)
        findings_add(out, F_WARN, "pam_unix_hardening 期望值 nullok=%s 无法识别（仅支持 absent），仍按去除判定", ev_nullok);
    for (int f = 0; PAM_UNIX_FILES[f]; f++) {
        char *c = NULL;
        if (read_text(PAM_UNIX_FILES[f], &c) != 0) continue;
        int is_pw = strstr(PAM_UNIX_FILES[f], "common-password") != NULL;
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i]) || !strstr(lines[i], "pam_unix.so")) continue;
            seen = 1;
            if (pam_line_has_token(lines[i], "nullok")) {
                findings_add(out, F_FAIL, "%s：pam_unix.so 带 nullok（允许空密码登录）", PAM_UNIX_FILES[f]);
                bad++;
            }
            if (is_pw && !pam_line_has_token(lines[i], "use_authtok")) {
                findings_add(out, F_FAIL, "%s：pam_unix.so 缺 use_authtok（改密可绕过口令质量模块）", PAM_UNIX_FILES[f]);
                bad++;
            }
        }
        free_lines(lines, n);
        free(c);
    }
    char who[64];
    int empties = empty_password_accounts(who, sizeof(who));
    if (bad && empties > 0)
        findings_add(out, F_WARN, "存在 %d 个空密码账户（如 %s）：去 nullok 前须先设置密码，否则这些账户将无法登录；"
                                  "fix 在此之前不会去 nullok", empties, who);
    else if (bad && empties < 0)
        findings_add(out, F_WARN, "无法读取 /etc/shadow，无法确认是否存在空密码账户；"
                                  "fix 在此之前不会去 nullok");
    /* pam-auth-update 来源核查（M2-D）：/usr/share/pam-configs 下的 profile
     * 仍含 nullok 时，手工去除后可能被下一次 pam-auth-update 重新生成
     * 覆盖回来（Debian 的 unix profile 即含 nullok）。只告警，不改判定。 */
    {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP("/usr/share/pam-configs"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                /* read_text 内部已做 RP，此处传未拼接的绝对路径。 */
                char *p = str_fmt("/usr/share/pam-configs/%s", names[i]);
                char *c = NULL;
                if (read_text(p, &c) == 0) {
                    int n = 0, hit = 0;
                    char **lines = split_lines(c, &n);
                    for (int j = 0; j < n; j++)
                        if (line_is_data(lines[j]) && strstr(lines[j], "pam_unix.so") &&
                            pam_line_has_token(lines[j], "nullok")) hit = 1;
                    free_lines(lines, n);
                    free(c);
                    if (hit)
                        findings_add(out, F_WARN, "pam-configs profile %s 仍含 nullok：pam-auth-update 重新生成后可能恢复 nullok，请同步修正该 profile", names[i]);
                }
                free(p);
            }
            eng_listdir_free(names, nn);
        }
    }
    if (!seen) findings_add(out, F_UNSUPPORTED, "未找到含 pam_unix.so 的 common-auth/common-password（非 Debian 系 PAM 布局）");
    else if (!bad) findings_add(out, F_PASS, "pam_unix.so 无 nullok，common-password 已 use_authtok");
    return 0;
}

static int fix_pam_unix_hardening(struct txn *t)
{
    int queued = 0;
    /* 空密码账户存在（>0）或 shadow 不可读（<0，未知）时都拦截去 nullok，
     * 只补 use_authtok；未知按“可能有”处理，fail-closed。 */
    int n_empty = empty_password_accounts(NULL, 0);
    int block_nullok = n_empty != 0;
    for (int f = 0; PAM_UNIX_FILES[f]; f++) {
        char *c = NULL;
        if (read_text(PAM_UNIX_FILES[f], &c) != 0) continue;
        int is_pw = strstr(PAM_UNIX_FILES[f], "common-password") != NULL;
        int n = 0, need_strip = 0, need_authtok = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i]) || !strstr(lines[i], "pam_unix.so")) continue;
            if (pam_line_has_token(lines[i], "nullok")) need_strip = 1;
            if (is_pw && !pam_line_has_token(lines[i], "use_authtok")) need_authtok = 1;
        }
        free_lines(lines, n);
        free(c);
        if (need_strip && !block_nullok) {
            txn_queue_fs_strip_token(t, RP(PAM_UNIX_FILES[f]), "pam_unix\\.so", "nullok");
            queued = 1;
        }
        if (need_authtok) {
            txn_queue_fs_token_append(t, RP(PAM_UNIX_FILES[f]), "pam_unix\\.so", "use_authtok", "use_authtok");
            queued = 1;
        }
    }
    return queued ? 0 : 2;
}

/* ================= 6. separate_partitions 独立分区存在性（D 类） =================
 * 架构性：分区在装机时决定，运行期不可修，fix 恒返回 2；缺失只报 WARN。
 * 清单默认 /home /var /var/tmp /var/log，auditd 日志目录存在时再加 /var/log/audit；
 * [linux.partitions] required 可覆盖。数据源 /proc/mounts（沙箱下读 <root>/proc/mounts）。 */
static int mountpoint_present(const char *mounts, const char *mp)
{
    int n = 0, found = 0;
    char **lines = split_lines(mounts, &n);
    size_t ml = strlen(mp);
    for (int i = 0; i < n; i++) {
        const char *p = strchr(lines[i], ' ');           /* 第 2 列 = 挂载点 */
        if (!p) continue;
        p++;
        if (strncmp(p, mp, ml) == 0 && (p[ml] == ' ' || p[ml] == '\0')) found = 1;
    }
    free_lines(lines, n);
    return found;
}

static int scan_separate_partitions(struct findings *out)
{
    char *mounts = NULL;
    if (eng_read(RP("/proc/mounts"), &mounts, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /proc/mounts，无法判定分区布局");
        return 0;
    }
    int nreq = 0;
    char **req = cfg_get_list("linux.partitions", "required", &nreq);
    struct strvec want = {0};
    if (req && nreq > 0) {
        for (int i = 0; i < nreq; i++) sv_push_dup(&want, req[i]);
    } else {
        sv_push_dup(&want, "/home");
        sv_push_dup(&want, "/var");
        sv_push_dup(&want, "/var/tmp");
        sv_push_dup(&want, "/var/log");
        if (eng_is_directory(RP("/var/log/audit"))) sv_push_dup(&want, "/var/log/audit");
    }
    cfg_free_list(req, nreq);
    int missing = 0;
    for (size_t i = 0; i < want.n; i++) {
        if (!mountpoint_present(mounts, want.v[i])) {
            findings_add(out, F_WARN, "%s 不是独立分区（装机时决定，运行期不可修，仅报告）", want.v[i]);
            missing++;
        }
    }
    if (!missing) findings_add(out, F_PASS, "要求的目录均为独立分区");
    sv_free(&want);
    free(mounts);
    return 0;
}

static int fix_separate_partitions(struct txn *t)
{
    (void)t;
    return 2;   /* D 类：仅报告 */
}

/* ================= 7. duplicate_ids 账户/组唯一性（D 类） =================
 * 重复 UID 已由 accounts_hygiene 报告；这里补重复 GID、重复用户名、重复组名
 * （CIS 7.2.5-7.2.8）。修复要改 /etc/passwd、/etc/group 的账户归属，误改会让文件属主
 * 错位，故只报告，fix 恒返回 2。 */
static int scan_duplicate_ids(struct findings *out)
{
    int bad = 0, seen = 0;
    struct dupsrc { const char *path; const char *what_name; const char *what_id; } src[] = {
        {"/etc/passwd", "用户名", "UID"},
        {"/etc/group",  "组名",   "GID"},
    };
    for (int s = 0; s < 2; s++) {
        char *c = NULL;
        if (read_text(src[s].path, &c) != 0) continue;
        seen = 1;
        int n = 0;
        char **lines = split_lines(c, &n);
        struct strvec names = {0}, ids = {0};
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i])) continue;
            /* name:x:id:... —— 取第 1、3 字段 */
            char *copy = xstrdup(lines[i]);
            char *f1 = copy, *f3 = NULL;
            char *colon = strchr(copy, ':');
            if (colon) {
                *colon = '\0';
                char *p2 = strchr(colon + 1, ':');
                if (p2) {
                    f3 = p2 + 1;
                    char *p3 = strchr(f3, ':');
                    if (p3) *p3 = '\0';
                }
            }
            if (f3 && *f1 && *f3) {
                for (size_t k = 0; k < names.n; k++)
                    if (strcmp(names.v[k], f1) == 0) {
                        findings_add(out, F_WARN, "重复%s：%s（%s）", src[s].what_name, f1, src[s].path);
                        bad++;
                    }
                /* UID 重复归 accounts_hygiene；GID 重复在这里报 */
                if (s == 1) {
                    for (size_t k = 0; k < ids.n; k++)
                        if (strcmp(ids.v[k], f3) == 0) {
                            findings_add(out, F_WARN, "重复 %s %s：%s 与 %s 共用（%s）",
                                         src[s].what_id, f3, f1, "已列出的组", src[s].path);
                            bad++;
                            break;
                        }
                }
                sv_push_dup(&names, f1);
                sv_push_dup(&ids, f3);
            }
            free(copy);
        }
        sv_free(&names);
        sv_free(&ids);
        free_lines(lines, n);
        free(c);
    }
    if (!seen) findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd 与 /etc/group");
    else if (!bad) findings_add(out, F_PASS, "用户名、组名、GID 均无重复（UID 重复由 accounts_hygiene 检查）");
    return 0;
}

static int fix_duplicate_ids(struct txn *t)
{
    (void)t;
    return 2;   /* D 类：仅报告（改账户归属会让文件属主错位，须人工逐项处理） */
}

/* ---------- 注册表 ---------- */
const struct check_item linux_v2s_checks[] = {
    {"mta_local_only",         "MTA 仅本地投递",     "services", RISK_MED, scan_mta_local_only,         fix_mta_local_only},
    {"login_screen_hardening", "登录界面加固",       "desktop",  RISK_LOW, scan_login_screen_hardening, fix_login_screen_hardening},
    {"legacy_components",      "遗留组件",           "security", RISK_MED, scan_legacy_components,      fix_legacy_components},
    {"bluetooth_service",      "蓝牙服务",           "services", RISK_LOW, scan_bluetooth_service,      fix_bluetooth_service},
    {"pam_unix_hardening",     "pam_unix 强化",      "accounts", RISK_MED, scan_pam_unix_hardening,     fix_pam_unix_hardening},
    {"separate_partitions",    "独立分区",           "system",   RISK_LOW, scan_separate_partitions,    fix_separate_partitions},
    {"duplicate_ids",          "账户/组唯一性",      "accounts", RISK_LOW, scan_duplicate_ids,          fix_duplicate_ids},
};
const int linux_v2s_checks_count = (int)(sizeof(linux_v2s_checks) / sizeof(linux_v2s_checks[0]));
