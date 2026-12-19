#include "ui.h"
#include "util.h"
#include "core/fix_tier.h"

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
    case F_MANUAL: return "\033[33m"; /* deep16 B-P1-2：需人工，黄 */
    }
    return "";
}

static const char *color_reset(void) { return g_color ? "\033[0m" : ""; }

void ui_print_findings(const struct check_item *it, const struct findings *f)
{
    if (g_quiet) return;
    int st = findings_status(f);
    /* B-P2-5（deep11）：name/id/group 可来自 custom 检查项，标题行
     * 同样走单行净化（颜色码是工具自身产生、净化后补回）。 */
    {
        char *safe = sanitize_terminal_line(it->name);
        char *safe_id = sanitize_terminal_line(it->id);
        char *safe_grp = sanitize_terminal_line(it->group);
        char ann[512]; /* deep31 B-P2-1 多门标注 */
        printf("[%s%s%s] %s（%s） [%s组 / 风险 %s] %s\n",
               color_of(st), status_name(st), color_reset(),
               safe ? safe : "", safe_id ? safe_id : "",
               safe_grp ? safe_grp : "", risk_name(it->risk),
               fix_tier_annotation(it->id, ann, sizeof(ann)));
        free(safe); free(safe_id); free(safe_grp);
    }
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

/* 建议 4（deep11）：交互选择整串校验（纯函数，供自检直调）。
 * 返回 >=0 已选个数（去重后）；-1 取消（空串）；-2 输入无效。
 * 旧实现 "1abc" 接受为 1、无效/越界号静默忽略、重复号重复
 * 修复、超 max_out 静默截断——全部改为显式无效。 */
int ui_parse_selection(const char *line, int ncand, int *idx_out, int max_out)
{
    if (!line) return -1;
    char *copy = xstrdup(line);
    char *t = trim(copy);
    if (*t == '\0') { free(copy); return -1; }
    if (strcmp(t, "all") == 0) {
        if (ncand > max_out) { free(copy); return -2; }
        for (int i = 0; i < ncand; i++) idx_out[i] = i;
        free(copy);
        return ncand;
    }
    int cnt = 0;
    char *save = NULL;
    for (char *tok = strtok_r(t, ", \t", &save); tok; tok = strtok_r(NULL, ", \t", &save)) {
        char *end = NULL;
        long v = strtol(tok, &end, 10);
        if (end == tok || *end != '\0' || v < 1 || v > ncand) {
            fprintf_term_line(stderr, "选择无效：%s（须为 1..%d 的序号、逗号分隔，或 all；回车取消）\n",
                              tok, ncand);
            free(copy);
            return -2;
        }
        int dup = 0;
        for (int i = 0; i < cnt; i++) if (idx_out[i] == (int)v - 1) dup = 1;
        if (dup) continue; /* 重复号去重，不重复修复同一项 */
        if (cnt >= max_out) { free(copy); return -2; }
        idx_out[cnt++] = (int)v - 1;
    }
    free(copy);
    return cnt == 0 ? -2 : cnt;
}

int ui_prompt_selection(const char *prompt, int ncand, int *idx_out, int max_out)
{
    /* 提示走 stderr：stdout 被重定向到日志文件时提示仍可见，
     * 否则用户看不见选号提示、进程静默等输入（Win11 真机实测）。 */
    fprintf(stderr, "%s", prompt);
    fflush(stderr);
    char *line = NULL;
    size_t cap = 0;
    ssize_t rd = getline(&line, &cap, stdin);
    if (rd < 0) { free(line); return -1; }
    int rc = ui_parse_selection(line, ncand, idx_out, max_out);
    free(line);
    return rc;
}

/* 确认答案判定（纯函数）：只认整串 y/yes。 */
int ui_answer_is_yes(const char *line)
{
    if (!line) return 0;
    char *copy = xstrdup(line);
    char *t = trim(copy);
    int yes = (strcmp(t, "y") == 0 || strcmp(t, "Y") == 0 ||
               strcmp(t, "yes") == 0 || strcmp(t, "YES") == 0 ||
               strcmp(t, "Yes") == 0);
    free(copy);
    return yes;
}

int ui_confirm(const char *question)
{
    if (!isatty(STDIN_FILENO)) return 0;
    fprintf(stderr, "%s [y/N] ", question);
    fflush(stderr);
    char *line = NULL;
    size_t cap = 0;
    ssize_t rd = getline(&line, &cap, stdin);
    /* 建议 4（deep11）：确认只认整串 y/yes，"yolo" 不算同意。 */
    int yes = rd > 0 ? ui_answer_is_yes(line) : 0;
    free(line);
    return yes;
}
