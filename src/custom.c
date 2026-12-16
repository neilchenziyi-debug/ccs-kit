/* custom.c — 自定义检查项加载与 scan/fix 实现。
 * 数据行：id|类型|参数|修复动作（# 注释、空行跳过，坏行报错带行号）。
 * 类型/动作对（定死）：
 *   file_contains    path=..;text=..   append_line
 *   file_not_contains path=..;text=..  comment_lines
 *   file_absent      path=..           quarantine
 *   file_mode_max    path=..;mode=0644 chmod
 *   file_perm        path=..;mode=0644 chmod
 *   service_disabled unit=..           svc_disable
 *   sysctl_equals    key=..;value=..   sysctl_set
 *   cmd_empty        cmd=..            none
 * 2026-11-19 对齐 bash 版四类型（file_contains / file_not_contains /
 * file_perm / cmd_empty）：text 是 POSIX ERE 正则（bash grep -Eq 语义，
 * REG_NEWLINE 按行锚定）；file_perm 用 bash perm_le 的八进制逐段 ≤
 * 比较（与 file_mode_max 的位掩码语义不同，差异见 docs/custom-checks.md）。
 * cmd 参数不得含 '|' 与 ';'（本文件格式分隔符限制）。
 * 文件路径经 CCS_AUDIT_ROOT 根钩子（与 vendor 同语义，便于沙箱测试）。
 * scan/fix 无 item 上下文参数：用 64 个槽位 thunk 按下标分派。 */
#include "custom.h"
#include "util.h"
#include "config.h"
#include "core/txn.h"
#include "engine/engine.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#if defined(__has_include) && __has_include(<regex.h>)
#include <regex.h>
#else
#include "compat.h" /* 平台缺 regex.h（如 MinGW）：用 compat 实现 */
#define regcomp ccs_regcomp
#define regexec ccs_regexec
#define regfree ccs_regfree
#define regex_t ccs_regex_t
#define regmatch_t ccs_regmatch_t
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef _WIN32
#define getline ccs_getline /* MinGW 无 getline：compat 等价实现（声明经 util.h→compat.h） */
#else
/* High-1：config.c 提供的 fd 级信任原语（实现见 src/config.c；
 * config.h 不在本分片可改范围，此处 extern 声明，与
 * tests/selftest_m6_bake.c 对 schema_validate_profiles_only 的
 * 做法一致）。 */
extern int cfg_open_nofollow(const char *path, int *parent_fd_out);
extern int cfg_privileged_fd_trust_ok(int fd, const char *path);
#endif

#define MAX_CUSTOM 64

enum ctype { CT_CONTAINS, CT_NOT_CONTAINS, CT_ABSENT, CT_MODE, CT_PERM, CT_SVC, CT_SYSCTL, CT_CMD_EMPTY };
struct cspec {
    char *id, *name;
    enum ctype type;
    char *path;   /* file 类 */
    char *text;   /* contains / not_contains 的 ERE 模式 */
    unsigned mode;/* mode_max / perm 的数值形式 */
    char *perm;   /* file_perm 的原始八进制串（detail 展示与逐段比较） */
    char *unit;   /* svc */
    char *key, *value; /* sysctl */
    char *cmd;    /* cmd_empty 的命令串（用户数据文件自带，可信来源） */
};
static struct cspec g_specs[MAX_CUSTOM];
static struct check_item g_items[MAX_CUSTOM];
static int g_n = 0;
static int g_allow_cmd_empty = 0;
void custom_set_cmd_empty_allowed(int enabled) { g_allow_cmd_empty = enabled != 0; }
/* P1-5：二次确认（见 custom.h）。与 allowed 分离：allowed 是配置里的
 * 持久开关，confirmed 是本次运行的显式 CLI 确认；两者都为真才执行 shell。
 * clear_specs() 不复位它——它是进程级运行决策，不是随数据文件替换的
 * 加载状态；自检用例须在组末显式清零，避免毒化后续用例。 */
static int g_cmd_empty_confirmed = 0;
void custom_set_cmd_empty_confirmed(int enabled) { g_cmd_empty_confirmed = enabled != 0; }
int custom_cmd_empty_confirmed(void) { return g_cmd_empty_confirmed; }

static char *rooted(const char *abs)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(abs);
    return str_fmt("%s%s", root, abs);
}

/* bash grep -Eq 等价匹配：POSIX ERE，REG_NEWLINE 使 ^/$ 按行锚定、
 * '.' 不跨行。模式编译失败时按 bash 控制流等价处理（grep 退出码 2 →
 * 条件为假 → 视为未命中）。 */
static int ere_matches(const char *content, const char *pattern)
{
    regex_t re;
    if (regcomp(&re, pattern, REG_EXTENDED | REG_NEWLINE) != 0) return 0;
    int m = regexec(&re, content, 0, NULL, 0) == 0;
    regfree(&re);
    return m;
}

/* bash perm_le 复刻：两边各去掉一个前导 '0'（"0644" 写法兼容），
 * 必须恰为 3 位八进制数字，逐段（所有者/组/其他）数值 ≤ 才算合规。
 * 与位掩码比较不同：段内如 3 ≤ 4 即使位不互含也判合规（bash 原语义）。 */
static int perm_le_str(const char *actual, const char *max)
{
    if (actual[0] == '0' && actual[1]) actual++;
    if (max[0] == '0' && max[1]) max++;
    if (strlen(actual) != 3 || strlen(max) != 3) return 0;
    for (int i = 0; i < 3; i++) {
        if (!isdigit((unsigned char)actual[i]) || !isdigit((unsigned char)max[i])) return 0;
        if (actual[i] > max[i]) return 0;
    }
    return 1;
}

/* deep23：custom cmd_empty 即使双门确认，也绝不执行重启/关机/
 * 切 DM/grub 改动类 shell。只读查询（cat/grep/systemctl
 * is-active 等）放行；含命令替换/重定向/链式执行的危险词
 * 一律拒绝，避免借 echo 包装。 */
static int cmd_contains_ci(const char *cmd, const char *needle)
{
    size_t nl = strlen(needle);
    for (const char *p = cmd; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) ==
                   tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return 1;
    }
    return 0;
}
static int cmd_starts_with_word(const char *cmd, const char *word)
{
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    size_t wl = strlen(word);
    if (strncasecmp(cmd, word, wl) != 0) return 0;
    char c = cmd[wl];
    return c == '\0' || c == ' ' || c == '\t' || c == '/';
}
static int cmd_empty_forbidden(const char *cmd)
{
    if (!cmd || !*cmd) return 0;
    static const char *const danger[] = {
        "reboot", "shutdown", "poweroff", "halt", "kexec",
        "restart-computer", "stop-computer", "update-grub",
        "grub-install", "grub-mkconfig", "grub2-install",
        "grub2-mkconfig", "grub-reboot", "grub-set-default",
        "grub-editenv", "efibootmgr", "bcdedit", "bootctl",
        "display-manager", "default-display-manager",
        "/boot/grub", "/boot/grub2", "/boot/efi",
        "/etc/default/grub", "/etc/grub.d", "gdm3", "lightdm",
        "sddm", "xdm", "lxdm", "systemctl isolate",
        "systemctl set-default", "telinit 0", "telinit 6",
        "init 0", "init 6",
        /* deep33 B-P1-1 同类词表补齐 */
        "win32shutdown", "bcdboot", "reagentc", "daemon-reexec",
        "grub2-set-default", "grub2-editenv", "grub2-reboot",
        "terminate-session", "terminate-user", "telinit 1",
        "telinit 3", "telinit 5", "init 1", "init 3", "init 5",
        NULL
    };
    int hit = 0;
    for (int i = 0; danger[i]; i++)
        if (cmd_contains_ci(cmd, danger[i])) hit = 1;
    if (!hit) return 0;
    /* deep33 B-P1-1：只读前缀不得链式承载第二命令。命中危险词
     * 时整串出现任一 shell 元字符（; | & 换行 $ ` > < ( ) { }
     * 反斜杠转义）即拒绝——cat x; reboot / echo x | shutdown /
     * printf x & reboot 均不再借只读前缀放行。 */
    if (strpbrk(cmd, ";|&\n\r$`><(){}") || strchr(cmd, '\\'))
        return 1;
    static const char *const readonly_cmds[] = {
        "echo", "printf", "cat", "grep", "head", "tail", "ls",
        "stat", "test", "[", "systemctl is-active",
        "systemctl is-enabled", "systemctl status",
        "systemctl show", "service", NULL
    };
    for (int i = 0; readonly_cmds[i]; i++) {
        if (!cmd_starts_with_word(cmd, readonly_cmds[i])) continue;
        if (strcmp(readonly_cmds[i], "service") == 0) {
            /* deep33 B-P1-1：service 只放行恰为
             * `service <name> status`（第三 token 恰 status
             * 且其后无 token）；service lightdm stop 后缀
             * 含 status 子串不再放行。 */
            const char *p = cmd;
            int tok = 0, ok = 0;
            while (*p) {
                while (*p == ' ' || *p == '\t') p++;
                if (!*p) break;
                const char *e = p;
                while (*e && *e != ' ' && *e != '\t') e++;
                tok++;
                if (tok == 3 && (size_t)(e - p) == 6 &&
                    strncasecmp(p, "status", 6) == 0) ok = 1;
                if (tok > 3) ok = 0;
                p = e;
            }
            if (!ok || tok != 3) continue;
        }
        return 0;
    }
    return 1;
}
#ifndef CCS_NO_SELFTEST
int custom_test_cmd_empty_forbidden(const char *cmd)
{ return cmd_empty_forbidden(cmd); }
#endif

static int sysctl_read(const char *key, char *buf, size_t n)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "/proc/sys/");
    size_t off = strlen(path);
    for (const char *p = key; *p && off < sizeof(path) - 1; p++)
        path[off++] = *p == '.' ? '/' : *p;
    path[off] = '\0';
    /* deep6 N2：与主检查 sysctl_current 同口径，经 rooted() 读假根
     * <root>/proc/sys/...（自检夹具）；生产环境 rooted() 为恒等。
     * 旧实现直读宿主真实 /proc/sys，自检无法夹具化、结果随宿主而变。 */
    char *rp = rooted(path);
    char *c = NULL;
    int rc = eng_read(rp, &c, NULL);
    free(rp);
    if (rc != 0) return -1;
    char *t = trim(c);
    snprintf(buf, n, "%s", t);
    free(c);
    return 0;
}

static int scan_spec(const struct cspec *s, struct findings *out)
{
    switch (s->type) {
    case CT_CONTAINS: {
        char *rp = rooted(s->path);
        char *c = NULL;
        if (eng_read(rp, &c, NULL) != 0) {
            findings_add(out, F_FAIL, "文件不存在或不可读：%s", s->path);
        } else if (ere_matches(c, s->text)) {
            findings_add(out, F_PASS, "%s 匹配目标模式", s->path);
        } else {
            findings_add(out, F_FAIL, "%s 未匹配目标模式 %s", s->path, s->text);
        }
        free(c); free(rp);
        return 0;
    }
    case CT_NOT_CONTAINS: {
        /* bash：文件不存在或未命中都算通过（[ -f ] && grep 整体为假） */
        char *rp = rooted(s->path);
        char *c = NULL;
        if (eng_read(rp, &c, NULL) != 0) {
            findings_add(out, F_PASS, "%s 不存在或不可读，未命中禁止模式", s->path);
        } else if (ere_matches(c, s->text)) {
            findings_add(out, F_FAIL, "%s 命中禁止模式 %s", s->path, s->text);
        } else {
            findings_add(out, F_PASS, "%s 未命中禁止模式", s->path);
        }
        free(c); free(rp);
        return 0;
    }
    case CT_PERM: {
#ifdef _WIN32
        /* D4-P2-34：Windows 下文件 mode 位只是只读标志近似，不反映 ACL，
         * 权限数值比较无意义，直接 F_UNSUPPORTED（不伪造 PASS/FAIL）。
         * 未在真机验证。 */
        findings_add(out, F_UNSUPPORTED,
                     "Windows 下文件 mode 位不反映 ACL，权限上限判定不支持：%s", s->path);
        return 0;
#else
        char *rp = rooted(s->path);
        struct stat st;
        if (lstat(rp, &st) != 0) {
            /* bash perm_of 为空 → info 明细，不判失败（映射为 F_PASS 明细） */
            findings_add(out, F_PASS, "文件不存在（bash info 语义，不判失败）：%s", s->path);
        } else {
            char cur[16];
            snprintf(cur, sizeof(cur), "%o", (unsigned)(st.st_mode & 07777));
            if (perm_le_str(cur, s->perm)) {
                findings_add(out, F_PASS, "%s 权限 %s 合规（上限 %s）", s->path, cur, s->perm);
            } else {
                findings_add(out, F_FAIL, "%s 权限 %s 超过上限 %s", s->path, cur, s->perm);
            }
        }
        free(rp);
        return 0;
#endif
    }
    case CT_CMD_EMPTY: {
        /* P1-5：scan 阶段执行 shell 的项必须在输出中明示。两道门：
         * (1) 配置 [core] custom_allow_cmd_empty=true（加载时已校验，
         *     未启用时本项根本加载不进来）；(2) 本次运行显式二次确认
         *     --allow-cmd-empty-shell（custom_set_cmd_empty_confirmed）。
         * 未二次确认时拒绝执行、不碰 shell：记 F_UNSUPPORTED（不是 PASS/
         * FAIL——命令根本没跑，内容无从判定），明细含 [executes shell]
         * 标记与拒绝原因。已确认时执行的两向判定明细同样带该标记。
         * 标记文本为定值 "[executes shell]"：scan 文本/JSON 的 detail 与
         * list-checks 的项名（见 parse_line 的 name 后缀）都含它，操作者
         * 在任何输出面都能看到本项会执行 shell。 */
        if (!g_cmd_empty_confirmed) {
            findings_add(out, F_UNSUPPORTED,
                         "[executes shell] cmd_empty 未二次确认，拒绝执行 shell：%s（需本次运行加 --allow-cmd-empty-shell）",
                         s->cmd);
            return 0;
        }
        if (cmd_empty_forbidden(s->cmd)) {
            findings_add(out, F_UNSUPPORTED,
                         "[executes shell] cmd_empty 含重启/关机/切 DM/grub 改动类动作，拒绝执行 shell（deep23 绝不重启、grub 只查不改）：%s",
                         s->cmd);
            return 0;
        }
        /* 命令来自用户自己的数据文件（与 bash custom 同信任级），
         * 经 eng_shell 执行，只看 stdout（stderr 丢弃，与 bash 2>/dev/null
         * 一致）；退出码不参与判定（bash 原语义）。$() 语义：尾部换行
         * 全部剥掉后为空才算空。引擎层失败（out 为 NULL）按空处理。 */
        EngResult r = eng_shell(s->cmd);
        const char *o = r.out ? r.out : "";
        size_t n = strlen(o);
        while (n > 0 && o[n - 1] == '\n') n--;
        if (r.truncated && n == 0) {
            findings_add(out, F_UNSUPPORTED, "[executes shell] 命令输出已截断，无法判定为空：%s", s->cmd);
        } else if (n == 0) {
            findings_add(out, F_PASS, "[executes shell] 命令输出为空：%s", s->cmd);
        } else {
            char flat[121];
            size_t m = n < 120 ? n : 120;
            for (size_t i = 0; i < m; i++) flat[i] = o[i] == '\n' ? ' ' : o[i];
            flat[m] = '\0';
            findings_add(out, F_FAIL, "[executes shell] 命令输出非空：%s%s", flat, n > 120 ? "…" : "");
        }
        eng_result_free(&r);
        return 0;
    }
    case CT_ABSENT: {
        char *rp = rooted(s->path);
        struct stat ast;
        if (lstat(rp, &ast) == 0) findings_add(out, F_FAIL, "文件应不存在但存在：%s", s->path); /* U4：含断链/目录 */
        else findings_add(out, F_PASS, "文件不存在：%s", s->path);
        free(rp);
        return 0;
    }
    case CT_MODE: {
#ifdef _WIN32
        /* D4-P2-34：与 CT_PERM 同口径——Windows 下 mode 位不反映 ACL，
         * 直接 F_UNSUPPORTED。未在真机验证。 */
        findings_add(out, F_UNSUPPORTED,
                     "Windows 下文件 mode 位不反映 ACL，权限上限判定不支持：%s", s->path);
        return 0;
#else
        char *rp = rooted(s->path);
        struct stat st;
        if (lstat(rp, &st) != 0) {
            findings_add(out, F_FAIL, "文件不存在：%s", s->path);
        } else {
            unsigned cur = (unsigned)(st.st_mode & 07777);
            if (cur & ~s->mode) findings_add(out, F_FAIL, "%s 权限 %04o 超过上限 %04o", s->path, cur, s->mode);
            else findings_add(out, F_PASS, "%s 权限 %04o 在上限 %04o 内", s->path, cur, s->mode);
        }
        free(rp);
        return 0;
#endif
    }
    case CT_SVC: {
        int en = eng_service(ENGSVC_IS_ENABLED, s->unit, NULL);
        int ac = eng_service(ENGSVC_IS_ACTIVE, s->unit, NULL);
        if (en < 0 && ac < 0) {
            findings_add(out, F_UNSUPPORTED, "服务状态查询失败：%s", s->unit);
        } else if (en == 0 || ac == 0) {
            findings_add(out, F_FAIL, "服务 %s 处于%s状态（应禁用）", s->unit, en == 0 ? "已启用" : "运行中");
        } else {
            findings_add(out, F_PASS, "服务 %s 已禁用未运行", s->unit);
        }
        return 0;
    }
    case CT_SYSCTL: {
        char cur[256];
        if (sysctl_read(s->key, cur, sizeof(cur)) != 0) {
            findings_add(out, F_UNSUPPORTED, "内核参数不存在：%s", s->key);
        } else if (strcmp(cur, s->value) == 0) {
            findings_add(out, F_PASS, "%s = %s 符合目标", s->key, cur);
        } else {
            findings_add(out, F_FAIL, "%s = %s（目标 %s）", s->key, cur, s->value);
        }
        return 0;
    }
    }
    return 0;
}

static int fix_spec(const struct cspec *s, struct txn *t)
{
    switch (s->type) {
    case CT_CONTAINS: {
        /* text 是 POSIX ERE 模式，不是要写入的行：含正则元字符时把模式原文追加进文件
         * 会写出无效配置行。只有纯字面量才自动追加；否则跳过并提示人工处理。 */
        if (strpbrk(s->text, ".[]()*+?{}|^$\\")) {
            fprintf(stderr, "custom[%s]: file_contains 的 text 含正则元字符，无法自动追加为配置行；请人工处理（或改用纯字面量）\n", s->id);
            return 2;
        }
        char *rp = rooted(s->path);
        txn_queue_fs_append(t, rp, s->text);
        free(rp);
        return 0;
    }
    case CT_NOT_CONTAINS: {
        /* 命中行加 '#' 注释（FS_COMMENT 幂等；文件不存在时动词无操作） */
        char *rp = rooted(s->path);
        txn_queue_fs_comment(t, rp, s->text);
        free(rp);
        return 0;
    }
    case CT_PERM: {
        char *rp = rooted(s->path);
        struct stat st;
        if (lstat(rp, &st) != 0) { free(rp); return 2; }
        char cur[16];
        snprintf(cur, sizeof(cur), "%o", (unsigned)(st.st_mode & 07777));
        if (perm_le_str(cur, s->perm)) { free(rp); return 0; }
        char ms[16];
        snprintf(ms, sizeof(ms), "%04o", s->mode);
        const char *av[4];
        av[0] = "chmod"; av[1] = ms; av[2] = rp; av[3] = NULL;
        struct txn_step stp;
        memset(&stp, 0, sizeof(stp));
        stp.argv = av; stp.onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, &stp, 1, 1);
        free(rp);
        return 0;
    }
    case CT_CMD_EMPTY:
        return 2; /* 无通用修复（bash 的修复是用户自带命令，本格式不承载） */
    case CT_ABSENT: {
        char *rp = rooted(s->path);
        struct stat ast;
        int ex = lstat(rp, &ast) == 0;
        if (ex) txn_queue_quarantine(t, rp);
        free(rp);
        return ex ? 0 : 2;
    }
    case CT_MODE: {
        char *rp = rooted(s->path);
        struct stat st;
        if (lstat(rp, &st) != 0) { free(rp); return 2; }
        unsigned cur = (unsigned)(st.st_mode & 07777);
        unsigned target = cur & s->mode;
        if (target == cur) { free(rp); return 0; }
        char ms[16];
        snprintf(ms, sizeof(ms), "%04o", target);
        const char *av[4];
        av[0] = "chmod"; av[1] = ms; av[2] = rp; av[3] = NULL;
        struct txn_step stp;
        memset(&stp, 0, sizeof(stp));
        stp.argv = av; stp.onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, &stp, 1, 1);
        free(rp);
        return 0;
    }
    case CT_SVC: {
        int q = 0;
        if (txn_queue_svc_independent(t, ENGSVC_STOP, s->unit) == 0) q++;
        if (txn_queue_svc_independent(t, ENGSVC_DISABLE, s->unit) == 0) q++;
        return q ? 0 : 2; /* 中央防线拒绝不假成功 */
    }
    case CT_SYSCTL: {
        char *line = str_fmt("%s = %s", s->key, s->value);
        char *persist = rooted("/etc/sysctl.d/99-ccs-custom.conf");
        txn_queue_fs_set(t, persist, s->key, line);
        free(line); free(persist);
        char *kv = str_fmt("%s=%s", s->key, s->value);
        const char *av[4];
        av[0] = "sysctl"; av[1] = "-w"; av[2] = kv; av[3] = NULL;
        struct txn_step stp;
        memset(&stp, 0, sizeof(stp));
        stp.argv = av; stp.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &stp, 1, 0);
        free(kv);
        return 0;
    }
    }
    return 0;
}

#define THUNK(i) \
    static int cscan_##i(struct findings *o) { return scan_spec(&g_specs[i], o); } \
    static int cfix_##i(struct txn *t) { return fix_spec(&g_specs[i], t); }
#define THUNK_LIST \
    X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) \
    X(10) X(11) X(12) X(13) X(14) X(15) X(16) X(17) X(18) X(19) \
    X(20) X(21) X(22) X(23) X(24) X(25) X(26) X(27) X(28) X(29) \
    X(30) X(31) X(32) X(33) X(34) X(35) X(36) X(37) X(38) X(39) \
    X(40) X(41) X(42) X(43) X(44) X(45) X(46) X(47) X(48) X(49) \
    X(50) X(51) X(52) X(53) X(54) X(55) X(56) X(57) X(58) X(59) \
    X(60) X(61) X(62) X(63)
#define X(i) THUNK(i)
THUNK_LIST
#undef X
static int (*const g_scans[MAX_CUSTOM])(struct findings *) = {
#define X(i) cscan_##i,
    THUNK_LIST
#undef X
};
static int (*const g_fixes[MAX_CUSTOM])(struct txn *) = {
#define X(i) cfix_##i,
    THUNK_LIST
#undef X
};
#undef THUNK
#undef THUNK_LIST

static void clear_specs(void)
{
    for (int i = 0; i < g_n; i++) {
        free(g_specs[i].id); free(g_specs[i].name); free(g_specs[i].path);
        free(g_specs[i].text); free(g_specs[i].unit); free(g_specs[i].key);
        free(g_specs[i].value); free(g_specs[i].perm); free(g_specs[i].cmd);
    }
    memset(g_specs, 0, sizeof(g_specs));
    memset(g_items, 0, sizeof(g_items));
    g_n = 0;
}

/* 取 param 串中 key 的值（; 分隔的 k=v）；返回 malloc'd 或 NULL */
static char *param_get(const char *params, const char *key)
{
    size_t kl = strlen(key);
    const char *p = params;
    while (p && *p) {
        const char *semi = strchr(p, ';');
        size_t seglen = semi ? (size_t)(semi - p) : strlen(p);
        if (seglen > kl && strncmp(p, key, kl) == 0 && p[kl] == '=') {
            const char *v = p + kl + 1;
            size_t vl = seglen - kl - 1;
            char *r = xstrndup(v, vl);
            /* 原地 trim（memmove 保住分配首指针，调用方 free 安全） */
            char *s = r;
            while (*s == ' ' || *s == '\t') s++;
            if (s != r) memmove(r, s, strlen(s) + 1);
            size_t rl = strlen(r);
            while (rl > 0 && (r[rl - 1] == ' ' || r[rl - 1] == '\t')) r[--rl] = '\0';
            return r;
        }
        p = semi ? semi + 1 : NULL;
    }
    return NULL;
}

/* cmd_empty 专用（高-5）：cmd 是本类型唯一参数。若 cmd 段之后还有
 * 非空段，说明原始 cmd 里写了 ';'——param_get 已把它当参数分隔符
 * 切掉，命令被静默截断成另一条，必须按坏行拒绝。 */
static int cmd_seg_truncated(const char *par)
{
    const char *p = par;
    while (p && *p) {
        const char *semi = strchr(p, ';');
        size_t seglen = semi ? (size_t)(semi - p) : strlen(p);
        if (seglen > 4 && strncmp(p, "cmd=", 4) == 0) {
            if (!semi) return 0;
            const char *q = semi + 1;
            while (*q == ' ' || *q == '\t') q++;
            return *q != '\0';
        }
        p = semi ? semi + 1 : NULL;
    }
    return 0;
}


static int valid_custom_id(const char *id)
{
    if (!id || !*id || strcmp(id, ".") == 0 || strcmp(id, "..") == 0) return 0;
    for (const unsigned char *p = (const unsigned char *)id; *p; p++)
        if (!isalnum(*p) && *p != '_' && *p != '.' && *p != '-') return 0;
    return 1;
}

static int parse_line(char *line, int lineno, const char *path)
{
    /* 切 4 段：id|类型|参数|修复动作 */
    char *f[4] = {0, 0, 0, 0};
    char *p = line;
    for (int i = 0; i < 3; i++) {
        char *bar = strchr(p, '|');
        if (!bar) {
            fprintf(stderr, "custom: %s:%d: 字段不足（需 id|类型|参数|修复动作）\n", path, lineno);
            return -1;
        }
        *bar = '\0';
        f[i] = trim(p);
        p = bar + 1;
    }
    f[3] = trim(p);
    if (strchr(f[3], '|')) {
        fprintf(stderr, "custom: %s:%d: 字段过多\n", path, lineno);
        return -1;
    }
    if (!*f[0] || !*f[1] || !*f[2] || !*f[3]) {
        fprintf(stderr, "custom: %s:%d: 字段为空\n", path, lineno);
        return -1;
    }
    if (!valid_custom_id(f[0])) {
        fprintf(stderr, "custom: %s:%d: id 非法（仅允许 [A-Za-z0-9_.-]，且不得为 . 或 ..）\n", path, lineno);
        return -1;
    }
    if (registry_builtin_id_exists(f[0])) {
        fprintf(stderr, "custom: %s:%d: id \"%s\" 与内置检查项冲突（会造成重复执行/选择歧义），请改名\n",
                path, lineno, f[0]);
        return -1;
    }
    for (int k = 0; k < g_n; k++)
        if (strcmp(g_specs[k].id, f[0]) == 0) {
            fprintf(stderr, "custom: %s:%d: id \"%s\" 在 custom 文件内重复\n", path, lineno, f[0]);
            return -1;
        }
    if (g_n >= MAX_CUSTOM) {
        fprintf(stderr, "custom: %s:%d: 超过最大项数 %d\n", path, lineno, MAX_CUSTOM);
        return -1;
    }
    struct cspec *s = &g_specs[g_n];
    memset(s, 0, sizeof(*s));
    s->id = xstrdup(f[0]);
    s->name = str_fmt("自定义：%s", f[0]);
    const char *ty = f[1], *act = f[3], *par = f[2];
    int ok = 1;
    if (strcmp(ty, "file_contains") == 0 && strcmp(act, "append_line") == 0) {
        s->type = CT_CONTAINS;
        s->path = param_get(par, "path"); s->text = param_get(par, "text");
        ok = s->path && s->text;
    } else if (strcmp(ty, "file_absent") == 0 && strcmp(act, "quarantine") == 0) {
        s->type = CT_ABSENT;
        s->path = param_get(par, "path");
        ok = s->path != NULL;
    } else if (strcmp(ty, "file_mode_max") == 0 && strcmp(act, "chmod") == 0) {
        s->type = CT_MODE;
        s->path = param_get(par, "path");
        char *m = param_get(par, "mode");
        if (m) {
            /* strtoul + endptr 全量校验：整串须为合法八进制且 ≤07777。
             * 旧实现未校验，垃圾值（如 abc）得 0 → fix 时 chmod 0000（高-5）。 */
            char *end = NULL;
            unsigned long v = strtoul(m, &end, 8);
            if (end != m && end && *end == '\0' && v <= 07777) s->mode = (unsigned)v;
            else ok = 0;
            free(m);
        } else ok = 0;
        ok = ok && s->path != NULL;
    } else if (strcmp(ty, "service_disabled") == 0 && strcmp(act, "svc_disable") == 0) {
        s->type = CT_SVC;
        s->unit = param_get(par, "unit");
        ok = s->unit != NULL;
    } else if (strcmp(ty, "sysctl_equals") == 0 && strcmp(act, "sysctl_set") == 0) {
        s->type = CT_SYSCTL;
        s->key = param_get(par, "key"); s->value = param_get(par, "value");
        ok = s->key && s->value;
    } else if (strcmp(ty, "file_not_contains") == 0 && strcmp(act, "comment_lines") == 0) {
        s->type = CT_NOT_CONTAINS;
        s->path = param_get(par, "path"); s->text = param_get(par, "text");
        ok = s->path && s->text;
    } else if (strcmp(ty, "file_perm") == 0 && strcmp(act, "chmod") == 0) {
        s->type = CT_PERM;
        s->path = param_get(par, "path");
        s->perm = param_get(par, "mode");
        if (s->perm) {
            char *end = NULL;
            long v = strtol(s->perm, &end, 8);
            if (end && *end == '\0' && v >= 0 && v <= 07777) s->mode = (unsigned)v;
            else ok = 0;
        } else ok = 0;
        ok = ok && s->path != NULL;
    } else if (strcmp(ty, "cmd_empty") == 0 && strcmp(act, "none") == 0) {
        if (!g_allow_cmd_empty) {
            fprintf(stderr, "custom: %s:%d: cmd_empty 默认禁用；如确需执行自定义 shell，请在配置显式设置 [core] custom_allow_cmd_empty=true，并在本次运行加 --allow-cmd-empty-shell 二次确认\n", path, lineno);
            return -1;
        }
        s->type = CT_CMD_EMPTY;
        s->cmd = param_get(par, "cmd");
        ok = s->cmd != NULL;
        /* P1-5：项名带 [executes shell] 标记——list-checks/checklist 等
         * 不跑 scan 的输出面也能看到本项会执行 shell（scan 明细另带
         * 同一标记，见 scan_spec）。改名决策见汇报：不改 cmd_empty 原名
         *（既有配置与 baked 钉值 custom_allow_cmd_empty=false 不动），
         * 只做标记 + 二次确认。 */
        free(s->name);
        s->name = str_fmt("自定义：%s [executes shell]", f[0]);
        /* cmd 不得含 '|' 或 ';'（本格式的字段/参数分隔符）：含 ';' 时
         * param_get 会把命令静默截断，执行的与写下的不是一条（高-5）。 */
        if (ok && (strchr(s->cmd, '|') || cmd_seg_truncated(par))) {
            fprintf(stderr, "custom: %s:%d: cmd 不得含 '|' 或 ';'（格式分隔符会静默截断命令）\n", path, lineno);
            free(s->id); free(s->name); free(s->cmd);
            memset(s, 0, sizeof(*s));
            return -1;
        }
    } else {
        fprintf(stderr, "custom: %s:%d: 未知类型/动作组合：%s / %s\n", path, lineno, ty, act);
        free(s->id); free(s->name);
        memset(s, 0, sizeof(*s));
        return -1;
    }
    if (!ok) {
        fprintf(stderr, "custom: %s:%d: 参数缺失或不完整：%s\n", path, lineno, par);
        free(s->id); free(s->name); free(s->path); free(s->text);
        free(s->unit); free(s->key); free(s->value);
        free(s->perm); free(s->cmd);
        memset(s, 0, sizeof(*s));
        return -1;
    }
    struct check_item *it = &g_items[g_n];
    it->id = s->id;
    it->name = s->name;
    it->group = "custom";
    it->risk = RISK_MED;
    it->scan = g_scans[g_n];
    it->fix = g_fixes[g_n];
    g_n++;
    return 0;
}

/* High-1：按信任边界打开 custom 文件并返回 FILE*（NULL=已报错拒绝/打不开）。
 * POSIX：同一 fd 上完成 nofollow 打开 + fstat 信任判定 + 父目录
 * fstat 判定，再 fdopen 解析——校验与读取的是同一个对象；父目录
 * 拒绝符号链接（旧实现 stat(dir) 会跟随目录符号链接，且检查与打开
 * 分离）。Windows：P1-6 改为 cfg_win_fopen_trusted 句柄级打开（重解析点
 * 强制拒绝 + 同一 HANDLE 的 GetSecurityInfo 信任判定 + 同一 HANDLE 转
 * FILE* 解析）；未验证（无 MinGW、未编译、未真机验证）。 */
static FILE *custom_open_checked(const char *path)
{
#ifndef _WIN32
    int parent_fd = -1;
    int fd = cfg_open_nofollow(path, &parent_fd);
    if (fd < 0) {
        if (errno == ENOENT) fprintf(stderr, "custom: 无法打开 %s\n", path);
        else if (errno == ELOOP) fprintf(stderr, "custom: 拒绝加载 %s：路径含符号链接\n", path);
        else fprintf(stderr, "custom: 无法打开 %s（%s）\n", path, strerror(errno));
        if (parent_fd >= 0) close(parent_fd);
        return NULL;
    }
    FILE *f = NULL;
    if (!cfg_privileged_fd_trust_ok(fd, path)) {
        fprintf(stderr, "custom: 拒绝加载 %s（信任校验未通过）\n", path);
        goto out;
    }
    if (geteuid() == 0) {
        /* 父目录规则与旧实现同口径（组/他人可写且无粘滞位，或粘滞
         * 目录但非 root 所有，均拒绝），但判定对象是打开时持有的
         * 父目录 fd（fstat），不再按路径重 stat。
         * 旧实现 stat 失败时放行；此处 fstat 失败按 fail-closed 拒绝
         * （持有 fd 的 fstat 实际不可能失败）。 */
        struct stat ds;
        int bad = 1;
        if (parent_fd >= 0 && fstat(parent_fd, &ds) == 0) {
            bad = 0;
            if ((ds.st_mode & 022) && !(ds.st_mode & 01000)) bad = 1;   /* 组/他人可写且无粘滞位 */
            if ((ds.st_mode & 01000) && ds.st_uid != 0) bad = 1;         /* 粘滞目录但非 root 所有 */
        }
        if (bad) {
            fprintf(stderr, "custom: 拒绝加载 %s：所在目录对组/他人可写\n", path);
            goto out;
        }
    }
    f = fdopen(fd, "r");
    if (!f) fprintf(stderr, "custom: 无法打开 %s\n", path);
    else fd = -1; /* fd 归 FILE* 所有 */
out:
    if (fd >= 0) close(fd);
    if (parent_fd >= 0) close(parent_fd);
    return f;
#else
    /* P1-6：与 config.c 的解析路径同一口径——经 cfg_win_fopen_trusted
     * 句柄级打开（重解析点强制拒绝 + 同一 HANDLE 的 GetSecurityInfo
     * 信任判定 + 同一 HANDLE 转 FILE* 解析），校验与读取同一对象。
     * 未验证：无 MinGW、未编译、未真机验证。 */
    FILE *f = cfg_win_fopen_trusted(path, 1);
    if (!f) return NULL; /* 原因已在 helper 内打印 */
    return f;
#endif
}

int custom_load_file(const char *path)
{
    clear_specs();
    /* 信任边界：custom 里的 cmd_empty 会在 scan 阶段以当前身份经 shell 执行。
     * 与配置文件同口径校验（root 运行：属主 root 且非组/他人可写；Windows：ACL），
     * 另外父目录不得被组/他人写（否则可 rename 替换该文件）。
     * 校验与读取共用同一 fd，见 custom_open_checked。
     * P1-5：加载只是第一道门（配置 custom_allow_cmd_empty=true）。执行另须
     * 本次运行的 --allow-cmd-empty-shell 二次确认，未确认时 scan 拒绝执行
     *（见 scan_spec CT_CMD_EMPTY）；执行过的项明细与项名均带 [executes shell]。 */
    FILE *f = custom_open_checked(path);
    if (!f) return -1;
    /* D4-P2-03：与 config.c 同口径——文件大小上限 + 单行长度上限 +
     * 循环后 ferror 检查（getline 出错与 EOF 无法区分，半截文件不得
     * 当成功加载）。 */
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "custom: %s: 无法定位文件大小\n", path);
        fclose(f);
        return -1;
    }
    {
        long fsize = ftell(f);
        if (fsize < 0 || (unsigned long)fsize > CCS_CONFIG_MAX_FILE_SIZE) {
            fprintf(stderr, "custom: %s: 文件过大（上限 %u 字节）\n",
                    path, CCS_CONFIG_MAX_FILE_SIZE);
            fclose(f);
            return -1;
        }
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "custom: %s: 无法定位文件大小\n", path);
        fclose(f);
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int lineno = 0, rc = 0;
    while ((len = getline(&line, &cap, f)) >= 0) {
        lineno++;
        if ((unsigned long)len > CCS_CONFIG_MAX_LINE_LEN) {
            fprintf(stderr, "custom: %s:%d: 行过长（上限 %u 字节）\n",
                    path, lineno, CCS_CONFIG_MAX_LINE_LEN);
            rc = -1; break;
        }
        char *t = trim(line);
        if (*t == '\0' || *t == '#') continue;
        if (parse_line(t, lineno, path) != 0) { rc = -1; break; }
    }
    if (rc == 0 && ferror(f)) {
        fprintf(stderr, "custom: %s: 读取出错（第 %d 行后）\n", path, lineno);
        rc = -1;
    }
    free(line);
    fclose(f);
    if (rc != 0) clear_specs();
    return rc;
}

const struct check_item *custom_checks_items(int *n)
{
    if (n) *n = g_n;
    return g_n ? g_items : NULL;
}
int custom_checks_count(void) { return g_n; }
