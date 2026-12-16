#include "report.h"
#include "config.h"
#include "core/check_difficulty.h"
#include "core/fix_tier.h"
#include "core/cp_categories.h"
#include "core/profile.h"
#include "util.h"
#include "engine/engine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef _WIN32
/* MinGW 无 gethostname：用 GetComputerNameA 等价实现（仅本文件） */
#include <windows.h>
static int ccs_gethostname(char *name, size_t len)
{
    DWORD n = (DWORD)len;
    if (len == 0 || !GetComputerNameA(name, &n)) return -1;
    name[len - 1] = '\0';
    return 0;
}
#define gethostname ccs_gethostname
#endif

struct report_entry {
    const struct check_item *it;
    int status;
    struct findings f; /* 深拷贝 detail */
};

struct report {
    struct report_entry *v;
    int n, cap;
    char when[32];
};

struct report *report_new(void)
{
    struct report *r = xmalloc(sizeof(*r));
    memset(r, 0, sizeof(*r));
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(r->when, sizeof(r->when), "%Y-%m-%d %H:%M:%S", &tmv);
    return r;
}

void report_add(struct report *r, const struct check_item *it, const struct findings *f)
{
    if (r->n == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 16;
        r->v = xrealloc(r->v, (size_t)r->cap * sizeof(struct report_entry));
    }
    struct report_entry *e = &r->v[r->n++];
    e->it = it;
    e->status = findings_status(f);
    memset(&e->f, 0, sizeof(e->f));
    for (int i = 0; i < f->n; i++) {
        /* 报告输出统一脱敏：detail 可能含口令类模式（password=… 等） */
        char *masked = mask_secrets(f->v[i].detail);
        findings_add(&e->f, f->v[i].status, "%s", masked ? masked : f->v[i].detail);
        free(masked);
    }
}

void report_counts(struct report *r, int *pass, int *fail, int *warn, int *unsup, int *disabled)
{
    int p = 0, f = 0, w = 0, u = 0, d = 0;
    for (int i = 0; i < r->n; i++) {
        switch (r->v[i].status) {
        case F_PASS: p++; break;
        case F_FAIL: f++; break;
        case F_WARN: w++; break;
        case F_UNSUPPORTED: u++; break;
        case F_DISABLED: d++; break;
        }
    }
    if (pass) *pass = p;
    if (fail) *fail = f;
    if (warn) *warn = w;
    if (unsup) *unsup = u;
    if (disabled) *disabled = d;
}

int report_count_manual(struct report *r)
{
    int m = 0;
    if (!r) return 0;
    for (int i = 0; i < r->n; i++)
        if (r->v[i].status == F_MANUAL) m++;
    return m;
}

int report_write_text(struct report *r, const char *path)
{
    /* D4-P2-16：裸 fopen("w") 会跟随符号链接/截断硬链接目标；改走
     * ccs_fopen_nofollow（nofollow + unlink 后 O_EXCL 重建）。 */
    FILE *out = ccs_fopen_nofollow(path, 0);
    if (!out) return -1;
    const struct eng_platform *p = eng_probe();
    char host[256] = "";
    gethostname(host, sizeof(host) - 1);
    fprintf_term(out, "ccs-audit 扫描报告\n");
    /* 新发现 2 (b)：文本报告文件头部同样显示选中画像及其来源（与
     * scan stdout 头部、show-config 同一口径同一行格式；经
     * fprintf_term 输出，画像名过 sanitize）。JSON 报告不在此列：
     * stdout 是单一 JSON 数组（v2 冻结契约，diff-scan 直接解析），
     * JSON 模式的头部行由 cmd_scan 打到 stderr。 */
    profile_print_selected_header(out);
    fprintf_term(out, "时间：%s\n主机：%s\n", r->when, host);
    fprintf_term(out, "平台：os=%d distro=%s version=%s pkg=%d fw=%d svc=%d\n",
            (int)p->os, p->distro, p->version, (int)p->pkg, (int)p->fw, (int)p->svc);
    int np, nf, nw, nu, nd;
    report_counts(r, &np, &nf, &nw, &nu, &nd);
    fprintf_term(out, "汇总：共 %d 项，PASS %d，FAIL %d，WARN %d，UNSUPPORTED %d，DISABLED %d，MANUAL %d\n\n",
            r->n, np, nf, nw, nu, nd, report_count_manual(r));
    for (int i = 0; i < r->n; i++) {
        struct report_entry *e = &r->v[i];
        char ann[512]; /* deep31 B-P2-1 多门标注 */
        fprintf_term(out, "[%s] %s（%s） [%s组 / 风险 %s] %s\n",
                status_name(e->status), e->it->name, e->it->id, e->it->group,
                risk_name(e->it->risk),
                fix_tier_annotation(e->it->id, ann, sizeof(ann)));
        for (int j = 0; j < e->f.n; j++)
            /* D4-P1-3：detail 行是单行语义（文件名等攻击者可控文本），
             * 行内 '\n' 须转义，防伪造后续行。 */
            fprintf_term_line(out, "    %s %s\n", status_name(e->f.v[j].status), e->f.v[j].detail);
    }
    /* B-P2-13（deep11）：写失败（/dev/full 等）不得报成功——
     * fflush/ferror/fclose 任一失败即返回 -1，调用方反映到退出码。 */
    int bad = ferror(out);
    if (fflush(out) != 0) bad = 1;
    if (fclose(out) != 0) bad = 1;
    return bad ? -1 : 0;
}

static void json_escape(FILE *out, const char *s)
{
    fputc('"', out);
    if (!s) s = "";
    /* deep6 N4：≥0x80 的字节不再原样透传——合法 UTF-8 多字节序列
     * 原样保留，非法序列逐字节替换为 U+FFFD（\ufffd），使输出恒为
     * 合法 UTF-8 JSON（严格解析器可解析）；每字节至多一个 U+FFFD。 */
    size_t n = strlen(s);
    const unsigned char *p = (const unsigned char *)s;
    for (size_t i = 0; i < n;) {
        unsigned char c = p[i];
        switch (c) {
        case '"': fputs("\\\"", out); i++; break;
        case '\\': fputs("\\\\", out); i++; break;
        case '\n': fputs("\\n", out); i++; break;
        case '\r': fputs("\\r", out); i++; break;
        case '\t': fputs("\\t", out); i++; break;
        default:
            if (c < 0x20) { fprintf_term(out, "\\u%04x", c); i++; }
            else if (c < 0x80) { fputc(c, out); i++; }
            else {
                size_t len = utf8_valid_seq_len(p + i, n - i);
                if (len > 0) { fwrite(p + i, 1, len, out); i += len; }
                else { fputs("\\ufffd", out); i++; }
            }
            break;
        }
    }
    fputc('"', out);
}

void report_print_json(struct report *r, FILE *out)
{
    /* v2 报告契约：stdout 是单一 JSON 数组，元素仅 {id,sev,msg} 三字段。
     * 按 finding 逐条展开；F_UNSUPPORTED 是 FAIL-with-reason，对判分器输出 FAIL。 */
    fputs("[\n", out);
    int first = 1;
    for (int i = 0; i < r->n; i++) {
        struct report_entry *e = &r->v[i];
        if (e->f.n == 0) {
            if (!first) fputs(",\n", out);
            first = 0;
            fputs("  {\"id\": ", out); json_escape(out, e->it->id);
            fputs(", \"sev\": ", out); json_escape(out, status_name(e->status));
            fputs(", \"msg\": ", out); json_escape(out, "无明细");
            fputc('}', out);
            continue;
        }
        for (int j = 0; j < e->f.n; j++) {
            if (!first) fputs(",\n", out);
            first = 0;
            const char *sev = status_name(e->f.v[j].status);
            if (e->f.v[j].status == F_UNSUPPORTED) sev = "FAIL";
            fputs("  {\"id\": ", out); json_escape(out, e->it->id);
            fputs(", \"sev\": ", out); json_escape(out, sev);
            fputs(", \"msg\": ", out); json_escape(out, e->f.v[j].detail);
            fputc('}', out);
        }
    }
    fputs("\n]\n", out);
}

int report_count(struct report *r) { return r ? r->n : 0; }
const char *report_entry_id(struct report *r, int i)
{
    if (!r || i < 0 || i >= r->n) return "";
    return r->v[i].it->id;
}
int report_entry_status(struct report *r, int i)
{
    if (!r || i < 0 || i >= r->n) return F_PASS;
    return r->v[i].status;
}
/* 建议 5（deep11）：diff 内存比对按 finding 展开（与 JSON 契约同
 * 展开方式），需要逐条 status/detail 访问器。 */
int report_entry_finding_count(struct report *r, int i)
{
    if (!r || i < 0 || i >= r->n) return 0;
    return r->v[i].f.n;
}
int report_entry_finding_status(struct report *r, int i, int j)
{
    if (!r || i < 0 || i >= r->n || j < 0 || j >= r->v[i].f.n) return F_PASS;
    return r->v[i].f.v[j].status;
}
const char *report_entry_finding_detail(struct report *r, int i, int j)
{
    if (!r || i < 0 || i >= r->n || j < 0 || j >= r->v[i].f.n) return "";
    return r->v[i].f.v[j].detail;
}

void report_free(struct report *r)
{
    if (!r) return;
    for (int i = 0; i < r->n; i++) findings_free(&r->v[i].f);
    free(r->v);
    free(r);
}

/* ================= M1：CP checklist 视图 + Override/Disable 报告模型 ============= */
/* v3 设计 §3.11/§4.4：人工裁决（override/dismiss/exclude/disable）是一等概念，
 * checklist 摘要显示计数，完整证据视图显示明细；满分率统计不得把 disabled
 * 项当作通过项。判定只读配置与 CLI 集合，不改任何报告落盘/JSON 行为。 */

/* CLI 侧集合（main.c 在 phase 2 经 cp_set_cli_sets/cp_set_cli_disabled 传入）。
 * 内部深拷贝：调用方在传入后释放原数组不影响此处。 */
static char **g_cli_overridden = NULL; static int g_n_cli_overridden = 0;
static char **g_cli_excluded = NULL;   static int g_n_cli_excluded = 0;
static char **g_cli_disabled = NULL;   static int g_n_cli_disabled = 0;
/* M1 phase-2 新增：--undismiss 集合（本次运行内解除 dismissed 显示态）。 */
static char **g_cli_undismissed = NULL; static int g_n_cli_undismissed = 0;

static void cli_list_replace(char ***dst, int *ndst, char **src, int nsrc)
{
    char **nv = NULL;
    int nn = 0;
    if (src && nsrc > 0) {
        nv = xmalloc((size_t)nsrc * sizeof(char *));
        for (int i = 0; i < nsrc; i++) nv[nn++] = xstrdup(src[i] ? src[i] : "");
    }
    if (*dst) {
        for (int i = 0; i < *ndst; i++) free((*dst)[i]);
        free(*dst);
    }
    *dst = nv;
    *ndst = nn;
}

void cp_set_cli_sets(char **overridden, int n_over, char **excluded, int n_exc)
{
    cli_list_replace(&g_cli_overridden, &g_n_cli_overridden, overridden, n_over);
    cli_list_replace(&g_cli_excluded, &g_n_cli_excluded, excluded, n_exc);
}

void cp_set_cli_disabled(char **disabled, int n_dis)
{
    cli_list_replace(&g_cli_disabled, &g_n_cli_disabled, disabled, n_dis);
}

void cp_set_cli_undismissed(char **undismissed, int n_und)
{
    cli_list_replace(&g_cli_undismissed, &g_n_cli_undismissed, undismissed, n_und);
}

/* 条目与 id 是否匹配：全等，或 "id@指纹" 前缀。dismissed 条目形如
 * check-id 或 check-id@指纹（设计 §3.11：绑定证据指纹，避免同一 id 下
 * 新出现的真实问题被永久隐藏）；其余三表沿用同一规则，避免同一 id 在
 * 不同表写法不一致。 */
static int entry_matches_id(const char *entry, const char *id)
{
    size_t n;
    if (!entry || !id || !*id) return 0;
    n = strlen(id);
    if (strncmp(entry, id, n) != 0) return 0;
    return entry[n] == '\0' || entry[n] == '@';
}

static int list_has_id(char **list, int n, const char *id)
{
    for (int i = 0; i < n; i++)
        if (entry_matches_id(list[i], id)) return 1;
    return 0;
}

int cp_display_status(const char *check_id, int findings_status)
{
    /* 优先级（M1 冻结契约）：disabled > dismissed > excluded > overridden
     * > 按 findings 状态。id 为空时无任何覆写可命中，直接走 findings 映射。 */
    if (check_id && *check_id) {
        int n = 0;
        char **dis = cfg_get_list("core", "disabled_checks", &n);
        int is_dis = list_has_id(dis, n, check_id)
                  || list_has_id(g_cli_disabled, g_n_cli_disabled, check_id);
        cfg_free_list(dis, n);
        if (is_dis) return CP_DISABLED;

        char **dsm = cfg_get_list("overrides", "dismissed", &n);
        /* --undismiss：本次运行内解除 dismissed 显示态（不改六态优先级，
         * 只是该 id 不再命中 dismissed 判定，继续向下走 excluded/overridden）。 */
        int is_dsm = list_has_id(dsm, n, check_id)
                  && !list_has_id(g_cli_undismissed, g_n_cli_undismissed, check_id);
        cfg_free_list(dsm, n);
        if (is_dsm) return CP_DISMISSED;

        char **exc = cfg_get_list("overrides", "excluded", &n);
        int is_exc = list_has_id(exc, n, check_id)
                  || list_has_id(g_cli_excluded, g_n_cli_excluded, check_id);
        cfg_free_list(exc, n);
        if (is_exc) return CP_EXCLUDED;

        char **ovr = cfg_get_list("overrides", "overridden", &n);
        int is_ovr = list_has_id(ovr, n, check_id)
                  || list_has_id(g_cli_overridden, g_n_cli_overridden, check_id);
        cfg_free_list(ovr, n);
        if (is_ovr) return CP_OVERRIDDEN;
    }
    /* findings 映射：F_FAIL→auto-fail；F_PASS/F_WARN→auto-pass。
     * F_DISABLED（未扫描）直接映射为 disabled，与 id 是否在 disabled 集
     * 中无关——findings 自身即携带该信号。
     * F_UNSUPPORTED 视为需人工、不计 auto-pass：冻结六态无独立“需人工”态，
     * 此处按既有 JSON 契约（report_print_json：“F_UNSUPPORTED 是
     * FAIL-with-reason”）映射为 auto-fail；checklist 聚合时再按原始
     * findings 状态重分为 manual（见 report_print_checklist），
     * 因此它在 checklist 中既不计 fail 也不计 pass。 */
    if (findings_status == F_DISABLED) return CP_DISABLED;
    /* deep16 B-P1-2：MANUAL 不是 auto-pass；checklist 聚合按 fs 重分
     * manual，此处映射 auto-fail 仅防误计通过（同 UNSUPPORTED 口径）。 */
    if (findings_status == F_MANUAL) return CP_AUTO_FAIL;
    if (findings_status == F_FAIL) return CP_AUTO_FAIL;
    if (findings_status == F_UNSUPPORTED) return CP_AUTO_FAIL;
    return CP_AUTO_PASS;
}

const char *cp_status_name(int s)
{
    switch (s) {
    case CP_AUTO_PASS: return "auto-pass";
    case CP_AUTO_FAIL: return "auto-fail";
    case CP_OVERRIDDEN: return "overridden";
    case CP_DISMISSED: return "dismissed";
    case CP_EXCLUDED: return "excluded";
    case CP_DISABLED: return "disabled";
    }
    return "?";
}

/* checklist 聚合（设计 §3.11 行格式；M1 冻结契约）：
 * 每类别统计 pass/fail/manual/disabled 四数——
 *   pass = CP_AUTO_PASS；
 *   fail = CP_AUTO_FAIL；
 *   manual = CP_OVERRIDDEN/CP_DISMISSED/CP_EXCLUDED，或 findings 状态为
 *            F_UNSUPPORTED / F_WARN 的需人工项（§3.11：未知不得当 PASS；
 *            WARN 即“需人工判断”，不计通过——审查 P1）；
 *   disabled = CP_DISABLED，单独计数，不计入通过率分子分母。
 * 行格式：
 *   全部 pass 且无 manual/fail："[x] <类别> — <p>/<p+f+m> 项通过"；
 *   有 fail："[!] <类别> — <f> 项需处理"，m/d>0 时附
 *            "（另有 <m> 项需人工，<d> 项已禁用）"（m/d 任一为 0 时略去该分句）；
 *   无 fail 但有 manual："[?] <类别> — <m> 项需人工"，d>0 时附
 *            "（另有 <d> 项已禁用）"。
 * 类别行只列该类别下至少有一项非 disabled 项参与的类别（仅含 disabled 项
 * 的类别不单列行，由末尾 disabled 总计行覆盖）；顺序为 13 个官方公开类别
 * 的冻结顺序。末尾打印 disabled 总计行（d>0 时）与非官方分数声明。
 * 难度聚合（设计 §3.2.1「报告按类别 × 难度聚合」；审查 P1：check_difficulty
 * 此前无调用方，难度元数据只写不用）：末尾附一行难度分布（不含已禁用项，
 * 每档“<总数> 项（<通过数> 通过）”）；行格式本身（类别行、disabled 行、
 * 声明行）保持冻结不变。 */
void report_print_checklist(FILE *out, struct report *r)
{
    struct cp_cat_agg { int pass, fail, manual, disabled; };
    struct cp_cat_agg agg[CP_CATEGORIES_N];
    int ncat = 0, total_disabled = 0;
    const char **cats = cp_categories(&ncat);
    int n, i, c;
    int diff_total[3] = { 0, 0, 0 }; /* base/mid/deep：不含已禁用项 */
    int diff_pass[3] = { 0, 0, 0 };

    if (!out) return;
    memset(agg, 0, sizeof(agg));
    n = report_count(r);
    for (i = 0; i < n; i++) {
        const char *id = report_entry_id(r, i);
        int fs = report_entry_status(r, i);
        int s = cp_display_status(id, fs);
        const char *cat = cp_category_of(id);
        int ci = CP_CATEGORIES_N - 1; /* 兜底：Miscellaneous */
        for (c = 0; c < ncat; c++)
            if (strcmp(cats[c], cat) == 0) { ci = c; break; }
        if (s == CP_DISABLED) { agg[ci].disabled++; total_disabled++; }
        else if (s == CP_OVERRIDDEN || s == CP_DISMISSED || s == CP_EXCLUDED
                 || fs == F_UNSUPPORTED || fs == F_WARN
                 || fs == F_MANUAL) agg[ci].manual++;
        else if (s == CP_AUTO_FAIL) agg[ci].fail++;
        else agg[ci].pass++;
        if (s != CP_DISABLED) {
            int d = check_difficulty(id);
            if (d < 0 || d > 2) d = DIFF_BASE;
            diff_total[d]++;
            if (s == CP_AUTO_PASS && fs == F_PASS) diff_pass[d]++; /* deep27 B-P2-4 WARN 不计通过 */
        }
    }

    fprintf_term(out, "CP checklist（按官方公开类别汇总）：\n");
    for (c = 0; c < ncat; c++) {
        int p = agg[c].pass, f = agg[c].fail, m = agg[c].manual, d = agg[c].disabled;
        if (p + f + m == 0) continue; /* 该类别无非 disabled 参与项 */
        if (f > 0) {
            fprintf_term(out, "[!] %s — %d 项需处理", cats[c], f);
            if (m > 0 || d > 0) {
                fputs("（另有 ", out);
                if (m > 0) fprintf_term(out, "%d 项需人工", m);
                if (m > 0 && d > 0) fputs("，", out);
                if (d > 0) fprintf_term(out, "%d 项已禁用", d);
                fputs("）", out);
            }
            fputc('\n', out);
        } else if (m > 0) {
            fprintf_term(out, "[?] %s — %d 项需人工", cats[c], m);
            if (d > 0) fprintf_term(out, "（另有 %d 项已禁用）", d);
            fputc('\n', out);
        } else {
            fprintf_term(out, "[x] %s — %d/%d 项通过\n", cats[c], p, p + f + m);
        }
    }
    if (total_disabled > 0)
        fprintf_term(out, "已禁用 %d 项（仍列出明细，见完整报告）\n", total_disabled);
    if (n > 0)
        fprintf_term(out, "难度分布（不含已禁用项）：base %d 项（%d 通过），mid %d 项（%d 通过），deep %d 项（%d 通过）\n",
                diff_total[0], diff_pass[0], diff_total[1], diff_pass[1],
                diff_total[2], diff_pass[2]);
    fprintf_term(out, "本视图不是官方分数，仅为公开类别自检汇总\n");
}
