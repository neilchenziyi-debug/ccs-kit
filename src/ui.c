#include "ui.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef _WIN32
#define getline ccs_getline /* MinGW 无 getline：compat 等价实现（声明经 util.h→compat.h） */
#endif

static int g_quiet = 0;
static int g_color = 0;

void ui_init(int quiet, int no_color)
{
    g_quiet = quiet;
    g_color = !no_color && isatty(STDOUT_FILENO) && getenv("NO_COLOR") == NULL;
}

int ui_is_quiet(void) { return g_quiet; }

static const char *color_of(int status)
{
    if (!g_color) return "";
    switch (status) {
    case F_PASS: return "\033[32m";
    case F_WARN: return "\033[33m";
    case F_FAIL: return "\033[31m";
    case F_UNSUPPORTED: return "\033[31m";
    case F_DISABLED: return "\033[2m";
    }
    return "";
}

static const char *color_reset(void) { return g_color ? "\033[0m" : ""; }

void ui_print_findings(const struct check_item *it, const struct findings *f)
{
    if (g_quiet) return;
    int st = findings_status(f);
    printf("[%s%s%s] %s（%s） [%s组 / 风险 %s]\n",
           color_of(st), status_name(st), color_reset(),
           it->name, it->id, it->group, risk_name(it->risk));
    for (int i = 0; i < f->n; i++) {
        /* 终端输出与报告同一脱敏出口（custom cmd_empty 输出等意外内容也不得泄漏口令），
         * 再过一层控制字符净化：findings 可含攻击者可控文本（文件名、key 注释、
         * 命令输出），不得把 ANSI 转义序列原样打到终端上。D4-P1-3：detail 行
         * 是单行语义，用 sanitize_terminal_line——行内 '\n' 转义为字面 "\\n"，
         * 含换行的文件名不得断行伪造后续 "[PASS] ..." 行。 */
        char *masked = mask_secrets(f->v[i].detail);
        char *safe = sanitize_terminal_line(masked);
        free(masked);
        printf("    %s%s%s %s\n", color_of(f->v[i].status), status_name(f->v[i].status),
               color_reset(), safe ? safe : "");
        free(safe);
    }
}

void ui_tip_scan(void)
{
    if (g_quiet) return;
    printf("提示：scan 不修改系统（唯一例外：users 检查会把 shadow 指纹写入输出目录）；判定 FAIL 的项可用 fix 修复（先 --dry-run 预览）。\n");
}

void ui_tip_fix_gate(void)
{
    if (g_quiet) return;
    printf("注意：fix 将按依赖序逐项提交（持久化守护优先）；每项独立做文件级快照，"
           "失败只还原该项的文件修改。服务、账户、包管理、递归目录操作等变更不在快照"
           "覆盖内。破坏性动作受配置 [core] destructive 开关 gate。\n");
}

int ui_prompt_selection(const char *prompt, int ncand, int *idx_out, int max_out)
{
    printf("%s", prompt);
    fflush(stdout);
    char *line = NULL;
    size_t cap = 0;
    ssize_t rd = getline(&line, &cap, stdin);
    if (rd < 0) { free(line); return -1; }
    char *t = trim(line);
    if (*t == '\0') { free(line); return -1; }
    int cnt = 0;
    if (strcmp(t, "all") == 0) {
        for (int i = 0; i < ncand && cnt < max_out; i++) idx_out[cnt++] = i;
        free(line);
        return cnt;
    }
    char *save = NULL;
    for (char *tok = strtok_r(t, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
        char *end = NULL;
        long v = strtol(tok, &end, 10);
        if (end == tok || v < 1 || v > ncand) continue;
        if (cnt < max_out) idx_out[cnt++] = (int)v - 1;
    }
    free(line);
    return cnt;
}

int ui_confirm(const char *question)
{
    if (!isatty(STDIN_FILENO)) return 0;
    printf("%s [y/N] ", question);
    fflush(stdout);
    char *line = NULL;
    size_t cap = 0;
    ssize_t rd = getline(&line, &cap, stdin);
    int yes = 0;
    if (rd > 0) {
        char *t = trim(line);
        yes = (t[0] == 'y' || t[0] == 'Y');
    }
    free(line);
    return yes;
}
