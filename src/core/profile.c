/* profile.c — M1 config-defined profile：解析/合并/选择/生效编排与 --show-config。
 * 依据：v3-design §3.1/§3.1.1（画像 = config 一等数据，inherits 单继承）、
 * §3.14（fix_tier）、§4.1（接入点）、§4.3（分层优先级与 --show-config）。
 *
 * 冻结 INI 序列化格式（M1 schema，见任务书）：[profiles.<name>] 段内
 * inherits / fix_tier / enabled_checks / disabled_checks /
 * checks.<id>.expected_values.<key> / checks.<id>.fix_tier_override /
 * scenario_prompts.<id> / detect.<n>.* / detect.any.<n>.*；detect 索引
 * 从 0 起必须连续。
 * fix_tier_override（M3-C）：profile 内 override 只对选中本 profile
 * 时生效（子覆写父；见 write_effective_profile）；顶层 [checks.<id>]
 * 段的 override 仍为全局生效（显式 config 可藉此覆盖 profile 内值）。
 *
 * 注意（与 detect/fix_tier/facts 子模块的接口假设，见文件尾注释）：
 *  - 选择前经 facts_collect() 采集事实集并传给 detect_select；
 *    facts_collect() 只在内存耗尽时返回 NULL，此时退化为传 NULL
 *    （fact 类谓词求值错误、不命中，绝不崩溃）。
 *  - detect_select_result_free 只释放 cands 数组与各 cond_hit 数组，
 *    不释放其指向的 struct profile（候选目录归本文件所有）。
 *  - fix_tier_evaluate() 返回 0=成功，非 0=求值失败（本文件据此失败）。
 *  - 无 detect 条件的 profile 是否命中由 detect_select 决定（真实
 *    detect 实现为空 AND 取真，即无条件 profile 恒命中）；本文件只信
 *    任其 selected/ambiguous 输出，不复算匹配语义。
 */
#include "profile.h"

#include "../config.h"
#include "../util.h"
#include "../core/registry.h"
#include "../engine/engine.h"
#include "core/facts.h"
#include "detect.h"
#include "fix_tier.h"
#include "schema.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#ifdef _WIN32
#define getline ccs_getline /* MinGW 无 getline：compat 等价实现（声明经 util.h→compat.h） */
#endif

/* ---- 候选目录与选中状态（本文件所有） ---- */
static struct profile *g_cands = NULL;
static int g_ncands = 0;
static int g_capcands = 0;

static const struct profile *g_selected = NULL;
static int g_explicit = 0;
static int g_ambiguous = 0;
static struct detect_select_result g_det_result;
static int g_have_det_result = 0;
static int g_det_evaluated = 0; /* 本次选择是否实际跑过 detect_select */

/* P0-3 运行时 schema 校验结果（profile_load_all 末尾写入，见该函数；
 * show-config 头部与自检经本组访问器读取）。 */
static int g_schema_validated = 0;   /* 本次加载是否跑过运行时 schema 校验 */
static int g_schema_warn_count = 0;  /* warn 模式下仅告警的错误数 */
static int g_schema_entries = 0;     /* 校验时合并 store 的条目数 */
static const char *g_schema_mode = "strict"; /* 本次生效模式："strict"/"warn" */

static void profile_clear_selection(void)
{
    if (g_have_det_result) {
        detect_select_result_free(&g_det_result);
        memset(&g_det_result, 0, sizeof(g_det_result));
        g_have_det_result = 0;
    }
    g_selected = NULL;
    g_explicit = 0;
    g_ambiguous = 0;
    g_det_evaluated = 0;
}

static void pred_free(struct detect_pred *p)
{
    if (!p) return;
    free(p->target);
    free(p->expect);
    free(p->expect_regex);
    free(p->expect_contains);
    p->target = p->expect = p->expect_regex = p->expect_contains = NULL;
}

static void profile_free_contents(struct profile *p)
{
    if (!p) return;
    free(p->name);
    free(p->inherits);
    free(p->fix_tier);
    for (int i = 0; i < p->n_enabled; i++) free(p->enabled[i]);
    free(p->enabled);
    for (int i = 0; i < p->n_disabled; i++) free(p->disabled[i]);
    free(p->disabled);
    for (int i = 0; i < p->n_ev; i++) {
        free(p->ev_check[i]);
        free(p->ev_key[i]);
        free(p->ev_val[i]);
    }
    free(p->ev_check);
    free(p->ev_key);
    free(p->ev_val);
    for (int i = 0; i < p->n_ov; i++) {
        free(p->ov_check[i]);
        free(p->ov_val[i]);
    }
    free(p->ov_check);
    free(p->ov_val);
    for (int i = 0; i < p->n_sp; i++) {
        free(p->sp_id[i]);
        free(p->sp_text[i]);
    }
    free(p->sp_id);
    free(p->sp_text);
    for (int i = 0; i < p->n_detect; i++) pred_free(&p->detect[i]);
    free(p->detect);
    for (int i = 0; i < p->n_detect_any; i++) pred_free(&p->detect_any[i]);
    free(p->detect_any);
    memset(p, 0, sizeof(*p));
}

static void profile_free_all(void)
{
    profile_clear_selection();
    for (int i = 0; i < g_ncands; i++) profile_free_contents(&g_cands[i]);
    free(g_cands);
    g_cands = NULL;
    g_ncands = g_capcands = 0;
}

const struct profile *profile_find(const char *name)
{
    if (!name) return NULL;
    for (int i = 0; i < g_ncands; i++)
        if (strcmp(g_cands[i].name, name) == 0) return &g_cands[i];
    return NULL;
}

int profile_candidate_count(void) { return g_ncands; }

const struct profile *profile_candidate(int i)
{
    if (i < 0 || i >= g_ncands) return NULL;
    return &g_cands[i];
}

int profile_chain_len(const struct profile *p)
{
    if (!p) return 0;
    int len = 0;
    const struct profile *cur = p;
    /* 环已在 build 时拒绝；此处仍设上限防卫。 */
    for (int guard = 0; cur && guard <= g_ncands + 1; guard++) {
        len++;
        if (!cur->inherits) break;
        cur = profile_find(cur->inherits);
        if (!cur) break; /* 未知父已在 build 时拒绝；防卫性退出 */
    }
    return len;
}

/* Critical-1（2026-12-05，审查报告 §二 / §五 1-3）：出厂模板目录
 * 搜索顺序（显式意图优先；其余按信任从高到低）：
 *   1. 环境变量 CCS_AUDIT_PROFILES_DIR（显式意图，不再向下回退）；
 *   2. baked artifact 在场（/zip/ccs-audit.conf 存在）时不返回任何磁盘
 *      目录——单文件 artifact 的唯一模板来源是 /zip 内嵌配置
 *      （baked 层 + /zip/profiles 回落），磁盘模板（exe 旁与 CWD）一律
 *      不再作为出厂模板来源；
 *   3. exe 旁 profiles/、exe 旁 ../configs/profiles（与工具同目录部署的
 *      出厂模板；仅未打包形态）；
 *   4. ./configs/profiles（CWD 回退）：仅原生开发构建保留，APE/release
 *      构建（__COSMOPOLITAN__）直接移除，返回 NULL，不警告、不回退、
 *      不加载——部署形态下以 root 从不可信目录运行时，CWD 模板里的
 *      [core] 键曾可注入最终生效配置（真实 artifact 已复现）。
 * 关于 root：uid 单独不能作为关停 CWD 回退的开关——自检以 root 在源码
 * 树内运行并依赖该回退（m1_cli 8b、m6 G 组），且原生二进制不是交付物；
 * 真正以 root 跑在靶机上的是 APE/baked artifact，而该形态下本函数在
 * 第 2/4 步已彻底关掉磁盘模板来源（fail-closed）。原生开发构建中保留
 * 回退时，注入本身仍是 fail-closed：模板目录文件加载前强制
 * profiles-only 校验（见 profile_validate_template_dir），违规即整轮
 * 加载失败；生效重放另有守卫丢弃模板层全局条目（见 (d) 步）。
 * D4-P1-2 补强：CWD 回退目录须区分“二进制自家源码树”与“不可信 CWD”——
 * 二者是同一目录时（自源码树内运行）仍记 builtin-template；否则记
 * cwd-template（见 profile_cwd_dir_is_own_tree）：其画像不得参与自动
 * 选择（profile_auto_select_eligible），且 root 下自动选择直接
 * fail-closed（profile_load_all 入口），不再只警告。
 * D5-P1-1 补强：env 目录（第 1 步）与 CWD 回退同口径——记独立来源
 * env-template（不再冒充 builtin-template）：其画像不得参与自动选择，
 * 且 root 下自动选择直接 fail-closed（profile_load_all 入口）；只允许
 * 显式 --profile 选中。CWD fail-closed 的报错亦不得再指引用户去设置
 * CCS_AUDIT_PROFILES_DIR（该通道本身未经校验）。 */
char *profile_builtin_dir(void)
{
    return profile_builtin_dir_ex(NULL);
}

/* D4-P1-2：CWD 回退目录 ./configs/profiles 是否与二进制自家源码树的
 * configs/profiles 为同一目录（realpath 比较）。自源码树内运行原生
 * 二进制时两者相同——攻击者要毒化它须有写二进制所在目录的权限（与
 * 替换二进制本身同级）；从无关目录运行（攻击者预置 ./configs/profiles）
 * 时不同。任一 realpath 失败（如二进制旁无 configs/）即判不同。
 * 注：本函数只在原生构建的 CWD 回退分支调用（下 `profile_builtin_dir_ex`
 * 的 `#else` 分支）；APE 构建（`__COSMOPOLITAN__`）无该分支，故定义
 * 本身也以 `#ifndef __COSMOPOLITAN__` 包裹，否则 APE 构建报
 * -Wunused-function（2026-12-07e 集成时发现）。 */
#ifndef __COSMOPOLITAN__
static int profile_cwd_dir_is_own_tree(void)
{
#ifndef _WIN32
    char bdir[1024];
    if (eng_self_dir(bdir, sizeof(bdir)) != 0) return 0;
    char *own = str_fmt("%s/configs/profiles", bdir);
    char rcwd[PATH_MAX], rown[PATH_MAX];
    int same = 0;
    if (realpath("./configs/profiles", rcwd) && realpath(own, rown))
        same = strcmp(rcwd, rown) == 0;
    free(own);
    return same;
#else
    return 0;
#endif
}
#endif

/* B-P2-14（deep11）：exe 旁 configs/profiles（源码树布局）只在
 * 显式 --profile 时加入查找集——旧集漏了它，子目录运行
 * --profile cp-debian 报未找到。自动选择不加入：否则在任意目录
 * 运行都会新自动选中 general-linux、改变 fix 档位与既有 (none)
 * 回落语义，超出本项范围。显式选中是操作员意图，且与 exe 旁
 * profiles/ 同目录同信任级。 */
static char *profile_builtin_dir_impl(int *src_out, const char *explicit_profile)
{
    if (src_out) *src_out = -1;
    const char *env = getenv("CCS_AUDIT_PROFILES_DIR");
    if (env && *env) {
        /* D5-P1-1：env 目录记独立来源 CFG_SRC_ENV_TEMPLATE（"env-template"），
         * 不再冒充 builtin-template：env 未经属主/模式/链接校验，其画像
         * 永不参与自动选择（见 profile_auto_select_eligible），root 下
         * 自动选择直接 fail-closed（见 profile_load_all 入口）；只允许
         * 显式 --profile 选中。baked 在场时仍由 profile_baked_env_conflict
         * 在入口直接拒绝（本分支不执行到）。 */
        if (src_out) *src_out = CFG_SRC_ENV_TEMPLATE;
        return xstrdup(env); /* 显式意图：不再向下回退 */
    }
    /* baked artifact 在场：磁盘模板目录不再是出厂模板来源。 */
    if (eng_exists("/zip/ccs-audit.conf")) return NULL;
    char dir[1024];
    if (eng_self_dir(dir, sizeof(dir)) != 0) {
        fprintf(stderr, "config: warning: cannot determine executable "
                        "directory; ambient config layer skipped\n");
    } else {
        char *p = str_fmt("%s/profiles", dir);
        if (eng_is_directory(p)) {
            if (src_out) *src_out = CFG_SRC_BUILTIN_TEMPLATE;
            return p;
        }
        free(p);
        if (explicit_profile && *explicit_profile) {
            p = str_fmt("%s/configs/profiles", dir);
            if (eng_is_directory(p)) {
                /* 合并修正：显式画像若只在 CWD 模板目录有同名文件，
                 * 仍走 CWD 目录（显式意图，旧语义）；出厂目录有同名
                 * 文件或两处皆无时走出厂目录。 */
                int cwd_has = 0;
                if (!strchr(explicit_profile, '/')) {
                    char *cf = str_fmt("%s/%s.conf", p, explicit_profile);
                    char *wf = str_fmt("./configs/profiles/%s.conf",
                                       explicit_profile);
                    cwd_has = !eng_exists(cf) && eng_exists(wf);
                    free(cf); free(wf);
                }
                if (!cwd_has) {
                    if (src_out) *src_out = CFG_SRC_BUILTIN_TEMPLATE;
                    return p;
                }
            }
            free(p);
        }
        p = str_fmt("%s/../configs/profiles", dir);
        if (eng_is_directory(p)) {
            if (src_out) *src_out = CFG_SRC_BUILTIN_TEMPLATE;
            return p;
        }
        free(p);
    }
#ifdef __COSMOPOLITAN__
    /* APE/release 构建：直接移除 ./configs/profiles 回退。单文件
     * artifact 的模板只能来自 /zip（已打包）或显式环境变量/显式
     * --config，不得取自当前工作目录。 */
    return NULL;
#else
    /* 原生开发构建：保留 CWD 回退（源码树内运行与自检依赖），但仅作
     * 便利路径——模板内容仍受 profiles-only 校验与重放守卫约束，
     * 恶意 [core] 键一律不得生效（见上注）。D4-P1-2：再分自家源码树
     * 与不可信 CWD——后者记 cwd-template 来源。 */
    if (eng_is_directory("./configs/profiles")) {
#ifndef _WIN32
        if (geteuid() == 0)
            fprintf(stderr, "config: 警告：出厂模板取自当前目录 ./configs/profiles，"
                            "以 root 运行时请勿在不可信目录下执行\n");
#endif
        if (src_out)
            *src_out = profile_cwd_dir_is_own_tree() ? CFG_SRC_BUILTIN_TEMPLATE
                                                     : CFG_SRC_CWD_TEMPLATE;
        return xstrdup("./configs/profiles");
    }
    return NULL;
#endif
}

char *profile_builtin_dir_ex(int *src_out)
{
    return profile_builtin_dir_impl(src_out, NULL);
}

/* 新发现 2 (a)（2026-12-05）：baked 在场时 CCS_AUDIT_PROFILES_DIR
 * 触发 fail-closed 拒绝的判定谓语（profile_load_all 入口调用）。
 * 拒绝而非警告，理由：baked artifact 的意义就是自包含——/zip 内嵌
 * 配置与模板已构成完整可信画像集，磁盘模板目录在 baked 形态下本已
 * 不再是出厂模板来源（见上函数第 2 步）；环境变量与每次调用的显式
 * --config 有本质区别：env 是持久的隐性环境状态，可藏在共享
 * playbook、wrapper 脚本、CI 环境或被污染的 shell 配置里，操作员
 * 当次调用未必知晓它在场，而 --config 是当次显式动作。警告会放行
 * 一次静默画像替换（复审已实证：恶意画像可禁 users/admins/firewall/
 * sshd），与 baked 信任模型相悖，故直接拒绝。改用显式 --profile
 * （仍可选中磁盘模板外的画像）或显式 --config 的出路见调用方报错。 */
int profile_baked_env_conflict(void)
{
    const char *env = getenv("CCS_AUDIT_PROFILES_DIR");
    if (!env || !*env) return 0;
    return eng_exists("/zip/ccs-audit.conf");
}

/* ---- 小工具 ---- */

/* 字符串集合：有序去重视图（线性查找，profile 规模小）。 */
static int list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], s) == 0) return i;
    return -1;
}

static void list_add_unique(char ***listp, int *np, const char *s)
{
    if (list_has(*listp, *np, s) >= 0) return;
    *listp = xrealloc(*listp, (size_t)(*np + 1) * sizeof(char *));
    (*listp)[*np] = xstrdup(s);
    (*np)++;
}

static void list_remove(char ***listp, int *np, const char *s)
{
    int idx = list_has(*listp, *np, s);
    if (idx < 0) return;
    free((*listp)[idx]);
    for (int i = idx + 1; i < *np; i++) (*listp)[i - 1] = (*listp)[i];
    (*np)--;
}

static int valid_fix_tier(const char *s)
{
    return s && (strcmp(s, "base") == 0 || strcmp(s, "cp-core") == 0 ||
                 strcmp(s, "cp-aggressive") == 0 || strcmp(s, "full") == 0);
}

/* override 值在档位之外还接受 audit-only（钉死只审计，见 §3.14）。 */
static int valid_fix_tier_override(const char *s)
{
    return valid_fix_tier(s) || (s && strcmp(s, "audit-only") == 0);
}

/* check id 合法性：linux+windows+bsd 三表并集（registry_platform_all）。 */
static int check_id_known(const char *id)
{
    static const char *const plats[3] = { "linux", "windows", "bsd" };
    for (int pi = 0; pi < 3; pi++) {
        int n = 0;
        const struct check_item *tab = registry_platform_all(plats[pi], &n);
        for (int i = 0; i < n; i++)
            if (strcmp(tab[i].id, id) == 0) return 1;
    }
    return 0;
}

/* 严格整数：全串须为十进制整数（可带符号），否则 -1。
 * D4-P2-07：long 截断成 int 前须做范围检查（expect_exit =
 * 4294967296 曾静默变 0，fail-open）；strtol 饱和（ERANGE）同样拒绝。 */
static int parse_int_strict(const char *s, int *out)
{
    if (!s || !*s) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno == ERANGE) return -1;
    if (end == s || *end != '\0') return -1;
    if (v > INT_MAX || v < INT_MIN) return -1;
    *out = (int)v;
    return 0;
}

/* 严格布尔：ccs_parse_bool 取值集，否则 -1。 */
static int parse_bool_strict(const char *s, int *out)
{
    if (!s) return -1;
    /* V2：与 cfg_get_bool 同一共享取值集（大小写不敏感，含
     * with/without/enable/disable），此前大小写敏感与 cfg 不一致。 */
    return ccs_parse_bool(s, out) ? 0 : -1;
}

/* 键名是否含秘密标记（不区分大小写）：password/passwd/pwd/secret/token/
 * credential/private_key/api_key/access_key。 */
static int key_is_secret(const char *key)
{
    if (!key) return 0;
    const char *needle[10] = { "password", "passwd", "pwd", "secret", "token",
                               "credential", "private_key", "api_key", "apikey",
                               "access_key" };
    for (int k = 0; k < 10; k++) {
        size_t nl = strlen(needle[k]);
        for (const char *p = key; *p; p++) {
            size_t i = 0;
            while (i < nl && p[i] &&
                   tolower((unsigned char)p[i]) == needle[k][i]) i++;
            if (i == nl) return 1;
        }
    }
    return 0;
}

static void fprint_value_masked(FILE *out, const char *key, const char *value)
{
    if (key_is_secret(key)) { fputs_term(out, "***"); return; }
    /* 键名无秘密标记时仍做模式脱敏：值内嵌 password=… / ?token=… 等模式
     * 时只遮住秘密部分（scenario_prompts 文本、detect expect 值等）。 */
    char *masked = mask_secrets(value ? value : "");
    fputs_term(out, masked ? masked : (value ? value : ""));
    free(masked);
}

/* ---- 原始（未展开继承的）profile 解析 ---- */

/* 解析期谓词：struct detect_pred + 各字段是否出现过（做 kind 内字段校验用）。 */
struct raw_pred {
    struct detect_pred p;
    unsigned seen; /* 位：1=target, 2=expect, 4=expect_regex, 8=expect_contains,
                      16=expect_exit, 32=exists */
};

struct raw_profile {
    char *name;
    char *inherits;       /* NULL=无父（未写或 none） */
    char *fix_tier;       /* NULL=未声明 */
    char **enabled;
    int n_enabled;
    char **disabled;
    int n_disabled;
    char **ev_check;
    char **ev_key;
    char **ev_val;
    int n_ev;
    char **ov_check;      /* profile 内 fix_tier_override：check id */
    char **ov_val;        /* profile 内 fix_tier_override：档位值 */
    int n_ov;
    char **sp_id;
    char **sp_text;
    int n_sp;
    struct raw_pred *detect;     /* 按索引排列，n_detect = max+1 */
    int n_detect;
    struct raw_pred *detect_any;
    int n_detect_any;
    int source;           /* 自身段内条目的最高来源 */
    int state;            /* 0=未解析继承，1=解析中（环检测），2=已建成 */
    struct profile built; /* state==2 时有效 */
};

static void raw_pred_free(struct raw_pred *r)
{
    if (!r) return;
    pred_free(&r->p);
    r->seen = 0;
}

static void raw_free(struct raw_profile *r)
{
    if (!r) return;
    free(r->name);
    free(r->inherits);
    free(r->fix_tier);
    for (int i = 0; i < r->n_enabled; i++) free(r->enabled[i]);
    free(r->enabled);
    for (int i = 0; i < r->n_disabled; i++) free(r->disabled[i]);
    free(r->disabled);
    for (int i = 0; i < r->n_ev; i++) {
        free(r->ev_check[i]);
        free(r->ev_key[i]);
        free(r->ev_val[i]);
    }
    free(r->ev_check);
    free(r->ev_key);
    free(r->ev_val);
    for (int i = 0; i < r->n_ov; i++) {
        free(r->ov_check[i]);
        free(r->ov_val[i]);
    }
    free(r->ov_check);
    free(r->ov_val);
    for (int i = 0; i < r->n_sp; i++) {
        free(r->sp_id[i]);
        free(r->sp_text[i]);
    }
    free(r->sp_id);
    free(r->sp_text);
    for (int i = 0; i < r->n_detect; i++) raw_pred_free(&r->detect[i]);
    free(r->detect);
    for (int i = 0; i < r->n_detect_any; i++) raw_pred_free(&r->detect_any[i]);
    free(r->detect_any);
    if (r->state == 2) profile_free_contents(&r->built);
    memset(r, 0, sizeof(*r));
}

static struct raw_profile *raw_find(struct raw_profile *raws, int n, const char *name)
{
    for (int i = 0; i < n; i++)
        if (strcmp(raws[i].name, name) == 0) return &raws[i];
    return NULL;
}

static void ev_add_or_replace(struct raw_profile *r, const char *check,
                              const char *key, const char *val)
{
    for (int i = 0; i < r->n_ev; i++) {
        if (strcmp(r->ev_check[i], check) == 0 && strcmp(r->ev_key[i], key) == 0) {
            free(r->ev_val[i]);
            r->ev_val[i] = xstrdup(val);
            return;
        }
    }
    r->ev_check = xrealloc(r->ev_check, (size_t)(r->n_ev + 1) * sizeof(char *));
    r->ev_key = xrealloc(r->ev_key, (size_t)(r->n_ev + 1) * sizeof(char *));
    r->ev_val = xrealloc(r->ev_val, (size_t)(r->n_ev + 1) * sizeof(char *));
    r->ev_check[r->n_ev] = xstrdup(check);
    r->ev_key[r->n_ev] = xstrdup(key);
    r->ev_val[r->n_ev] = xstrdup(val);
    r->n_ev++;
}

static void sp_add_or_replace(struct raw_profile *r, const char *id, const char *text)
{
    for (int i = 0; i < r->n_sp; i++) {
        if (strcmp(r->sp_id[i], id) == 0) {
            free(r->sp_text[i]);
            r->sp_text[i] = xstrdup(text);
            return;
        }
    }
    r->sp_id = xrealloc(r->sp_id, (size_t)(r->n_sp + 1) * sizeof(char *));
    r->sp_text = xrealloc(r->sp_text, (size_t)(r->n_sp + 1) * sizeof(char *));
    r->sp_id[r->n_sp] = xstrdup(id);
    r->sp_text[r->n_sp] = xstrdup(text);
    r->n_sp++;
}

/* profile 内 fix_tier_override：同 check 后写覆写先写（层内去重）。 */
static void ov_add_or_replace(struct raw_profile *r, const char *check,
                              const char *val)
{
    for (int i = 0; i < r->n_ov; i++) {
        if (strcmp(r->ov_check[i], check) == 0) {
            free(r->ov_val[i]);
            r->ov_val[i] = xstrdup(val);
            return;
        }
    }
    r->ov_check = xrealloc(r->ov_check, (size_t)(r->n_ov + 1) * sizeof(char *));
    r->ov_val = xrealloc(r->ov_val, (size_t)(r->n_ov + 1) * sizeof(char *));
    r->ov_check[r->n_ov] = xstrdup(check);
    r->ov_val[r->n_ov] = xstrdup(val);
    r->n_ov++;
}

/* 把一个已解析谓词并入目标数组：同 (kind,target) 覆写，不同目标叠加。 */
static void pred_merge_into(struct detect_pred **arrp, int *np,
                            const struct detect_pred *src)
{
    for (int i = 0; i < *np; i++) {
        if ((*arrp)[i].kind == src->kind &&
            strcmp((*arrp)[i].target, src->target) == 0) {
            pred_free(&(*arrp)[i]);
            (*arrp)[i].target = xstrdup(src->target);
            (*arrp)[i].expect = src->expect ? xstrdup(src->expect) : NULL;
            (*arrp)[i].expect_regex = src->expect_regex ? xstrdup(src->expect_regex) : NULL;
            (*arrp)[i].expect_contains = src->expect_contains ? xstrdup(src->expect_contains) : NULL;
            (*arrp)[i].expect_exit = src->expect_exit;
            (*arrp)[i].has_expect_exit = src->has_expect_exit;
            (*arrp)[i].exists = src->exists;
            (*arrp)[i].has_exists = src->has_exists;
            return;
        }
    }
    *arrp = xrealloc(*arrp, (size_t)(*np + 1) * sizeof(struct detect_pred));
    struct detect_pred *d = &(*arrp)[*np];
    memset(d, 0, sizeof(*d));
    d->kind = src->kind;
    d->target = xstrdup(src->target);
    d->expect = src->expect ? xstrdup(src->expect) : NULL;
    d->expect_regex = src->expect_regex ? xstrdup(src->expect_regex) : NULL;
    d->expect_contains = src->expect_contains ? xstrdup(src->expect_contains) : NULL;
    d->expect_exit = src->expect_exit;
    d->has_expect_exit = src->has_expect_exit;
    d->exists = src->exists;
    d->has_exists = src->has_exists;
    (*np)++;
}

/* 解析 detect.<n>.<field> 或 detect.any.<n>.<field>：
 * 成功返回 0 并填 any_out/idx_out/field_out（field_out 指向 key 内静态段，
 * 调用方须立即使用）；格式错误打印原因并返回 -1。 */
static int parse_detect_key(const char *key, int *any_out, int *idx_out,
                            const char **field_out)
{
    /* key 形如 detect.0.on_command 或 detect.any.1.on_file */
    const char *p = key + strlen("detect.");
    int any = 0;
    if (strncmp(p, "any.", 4) == 0) {
        any = 1;
        p += 4;
    }
    char *end = NULL;
    long idx = strtol(p, &end, 10);
    if (end == p || idx < 0 || idx > 255) return -1; /* deep11 A-P2-1/2：与 schema 同上限 */
    if (*end != '.') return -1;
    const char *field = end + 1;
    if (*field == '\0' || strchr(field, '.')) return -1;
    if (strcmp(field, "on_command") != 0 && strcmp(field, "on_file") != 0 &&
        strcmp(field, "fact") != 0 && strcmp(field, "expect") != 0 &&
        strcmp(field, "expect_regex") != 0 && strcmp(field, "expect_contains") != 0 &&
        strcmp(field, "expect_exit") != 0 && strcmp(field, "exists") != 0)
        return -1;
    *any_out = any;
    *idx_out = (int)idx;
    *field_out = field;
    return 0;
}

/* 取或建指定索引的 raw_pred（索引须连续：调用方在全部解析后校验）。 */
static struct raw_pred *raw_pred_at(struct raw_pred **arrp, int *np, int idx)
{
    if (idx >= *np) {
        int old = *np;
        *arrp = xrealloc(*arrp, (size_t)(idx + 1) * sizeof(struct raw_pred));
        for (int i = old; i <= idx; i++) {
            memset(&(*arrp)[i], 0, sizeof(struct raw_pred));
            (*arrp)[i].p.kind = -1; /* 未定：须由 on_command/on_file/fact 设定 */
        }
        *np = idx + 1;
    }
    return &(*arrp)[idx];
}

/* ---- struct profile 上的合并原语（继承展开用） ---- */

static void ev_add_or_replace_profile(struct profile *p, const char *check,
                                      const char *key, const char *val);
static void sp_add_or_replace_profile(struct profile *p, const char *id,
                                      const char *text);
static void ov_add_or_replace_profile(struct profile *p, const char *check,
                                      const char *val);

static void profile_clone(struct profile *dst, const struct profile *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->name = src->name ? xstrdup(src->name) : NULL;
    dst->inherits = src->inherits ? xstrdup(src->inherits) : NULL;
    dst->fix_tier = src->fix_tier ? xstrdup(src->fix_tier) : NULL;
    for (int i = 0; i < src->n_enabled; i++)
        list_add_unique(&dst->enabled, &dst->n_enabled, src->enabled[i]);
    for (int i = 0; i < src->n_disabled; i++)
        list_add_unique(&dst->disabled, &dst->n_disabled, src->disabled[i]);
    for (int i = 0; i < src->n_ev; i++)
        ev_add_or_replace_profile(dst, src->ev_check[i], src->ev_key[i], src->ev_val[i]);
    for (int i = 0; i < src->n_ov; i++)
        ov_add_or_replace_profile(dst, src->ov_check[i], src->ov_val[i]);
    for (int i = 0; i < src->n_sp; i++)
        sp_add_or_replace_profile(dst, src->sp_id[i], src->sp_text[i]);
    for (int i = 0; i < src->n_detect; i++)
        pred_merge_into(&dst->detect, &dst->n_detect, &src->detect[i]);
    for (int i = 0; i < src->n_detect_any; i++)
        pred_merge_into(&dst->detect_any, &dst->n_detect_any, &src->detect_any[i]);
    dst->source = src->source;
}

static void ev_add_or_replace_profile(struct profile *p, const char *check,
                                      const char *key, const char *val)
{
    for (int i = 0; i < p->n_ev; i++) {
        if (strcmp(p->ev_check[i], check) == 0 && strcmp(p->ev_key[i], key) == 0) {
            free(p->ev_val[i]);
            p->ev_val[i] = xstrdup(val);
            return;
        }
    }
    p->ev_check = xrealloc(p->ev_check, (size_t)(p->n_ev + 1) * sizeof(char *));
    p->ev_key = xrealloc(p->ev_key, (size_t)(p->n_ev + 1) * sizeof(char *));
    p->ev_val = xrealloc(p->ev_val, (size_t)(p->n_ev + 1) * sizeof(char *));
    p->ev_check[p->n_ev] = xstrdup(check);
    p->ev_key[p->n_ev] = xstrdup(key);
    p->ev_val[p->n_ev] = xstrdup(val);
    p->n_ev++;
}

static void sp_add_or_replace_profile(struct profile *p, const char *id,
                                      const char *text)
{
    for (int i = 0; i < p->n_sp; i++) {
        if (strcmp(p->sp_id[i], id) == 0) {
            free(p->sp_text[i]);
            p->sp_text[i] = xstrdup(text);
            return;
        }
    }
    p->sp_id = xrealloc(p->sp_id, (size_t)(p->n_sp + 1) * sizeof(char *));
    p->sp_text = xrealloc(p->sp_text, (size_t)(p->n_sp + 1) * sizeof(char *));
    p->sp_id[p->n_sp] = xstrdup(id);
    p->sp_text[p->n_sp] = xstrdup(text);
    p->n_sp++;
}

static void ov_add_or_replace_profile(struct profile *p, const char *check,
                                      const char *val)
{
    for (int i = 0; i < p->n_ov; i++) {
        if (strcmp(p->ov_check[i], check) == 0) {
            free(p->ov_val[i]);
            p->ov_val[i] = xstrdup(val);
            return;
        }
    }
    p->ov_check = xrealloc(p->ov_check, (size_t)(p->n_ov + 1) * sizeof(char *));
    p->ov_val = xrealloc(p->ov_val, (size_t)(p->n_ov + 1) * sizeof(char *));
    p->ov_check[p->n_ov] = xstrdup(check);
    p->ov_val[p->n_ov] = xstrdup(val);
    p->n_ov++;
}

/* ---- 单个 raw profile 的校验与继承展开 ---- */

/* 校验一个 raw_pred 的字段组合（按 kind 允许的匹配键，见冻结格式）。
 * 0=通过，-1=失败（已打印原因）。 */
static int validate_raw_pred(const char *pname, int any, int idx,
                             const struct raw_pred *r)
{
    const struct detect_pred *p = &r->p;
    const char *grp = any ? "detect.any" : "detect";
    if (!(r->seen & 1) || p->kind < 0 || !p->target || !*p->target) {
        fprintf(stderr, "profile: [%s] %s.%d 缺少 on_command/on_file/fact 目标\n",
                pname, grp, idx);
        return -1;
    }
    unsigned allowed = 0, need_any = 0;
    if (p->kind == 0) { allowed = 2u | 4u | 8u | 16u; need_any = allowed; }
    else if (p->kind == 1) { allowed = 4u | 32u; need_any = allowed; }
    else { allowed = 2u | 4u; need_any = allowed; }
    /* seen 位 2/4/8/16/32 对应 expect/expect_regex/expect_contains/expect_exit/exists */
    unsigned match_bits = r->seen & (2u | 4u | 8u | 16u | 32u);
    if (match_bits & ~allowed) {
        fprintf(stderr, "profile: [%s] %s.%d 的匹配键与目标类型不符\n",
                pname, grp, idx);
        return -1;
    }
    if ((match_bits & need_any) == 0) {
        fprintf(stderr, "profile: [%s] %s.%d 缺少匹配键（expect/expect_regex/"
                        "expect_contains/expect_exit/exists）\n",
                pname, grp, idx);
        return -1;
    }
    return 0;
}

static int validate_raw(struct raw_profile *r)
{
    /* deep11 A-P2-6：同一 profile 同时 enabled+disabled 运行时拒绝
     *（旧实现静默 disabled 胜，pack 侧却拒绝，口径不一致）。 */
    for (int i = 0; i < r->n_enabled; i++)
        if (list_has(r->disabled, r->n_disabled, r->enabled[i]) >= 0) {
            fprintf(stderr, "profile: [%s] check id 同时在 enabled_checks 与 "
                            "disabled_checks：%s\n", r->name, r->enabled[i]);
            return -1;
        }
    for (int i = 0; i < r->n_enabled; i++) {
        if (!check_id_known(r->enabled[i])) {
            fprintf(stderr, "profile: [%s] enabled_checks 含未知 check id：%s\n",
                    r->name, r->enabled[i]);
            return -1;
        }
    }
    for (int i = 0; i < r->n_disabled; i++) {
        if (!check_id_known(r->disabled[i])) {
            fprintf(stderr, "profile: [%s] disabled_checks 含未知 check id：%s\n",
                    r->name, r->disabled[i]);
            return -1;
        }
    }
    for (int i = 0; i < r->n_ev; i++) {
        if (!schema_ev_known(r->ev_check[i], r->ev_key[i]))
            fprintf(stderr, "profile: 警告：[%s] 未知 expected_values 键 "
                            "checks.%s.expected_values.%s（无消费方，拼写错误将静默无效）\n",
                    r->name, r->ev_check[i], r->ev_key[i]);
        if (!check_id_known(r->ev_check[i])) {
            fprintf(stderr, "profile: [%s] expected_values 含未知 check id：%s\n",
                    r->name, r->ev_check[i]);
            return -1;
        }
    }
    for (int i = 0; i < r->n_ov; i++) {
        if (!check_id_known(r->ov_check[i])) {
            fprintf(stderr, "profile: [%s] fix_tier_override 含未知 check id：%s\n",
                    r->name, r->ov_check[i]);
            return -1;
        }
        if (!valid_fix_tier_override(r->ov_val[i])) {
            fprintf(stderr, "profile: [%s] checks.%s.fix_tier_override 非法：%s\n",
                    r->name, r->ov_check[i], r->ov_val[i]);
            return -1;
        }
    }
    for (int i = 0; i < r->n_detect; i++) {
        if (r->detect[i].seen == 0) {
            fprintf(stderr, "profile: [%s] detect 索引不连续：缺 %d\n", r->name, i);
            return -1;
        }
        if (validate_raw_pred(r->name, 0, i, &r->detect[i]) != 0) return -1;
    }
    for (int i = 0; i < r->n_detect_any; i++) {
        if (r->detect_any[i].seen == 0) {
            fprintf(stderr, "profile: [%s] detect.any 索引不连续：缺 %d\n", r->name, i);
            return -1;
        }
        if (validate_raw_pred(r->name, 1, i, &r->detect_any[i]) != 0) return -1;
    }
    return 0;
}

/* 递归展开继承：父链先建成，再把自身覆写合并进来。
 * state 1=解析中（环检测）、2=已建成。0=成功，-1=失败（已打印原因）。 */
static int resolve_raw_depth(struct raw_profile *raws, int nraw, struct raw_profile *r, int depth)
{
    if (r->state == 2) return 0;
    if (r->state == 1) {
        fprintf(stderr, "profile: 继承环涉及 %s\n", r->name);
        return -1;
    }
    if (depth > 64) {
        /* deep11 A-P2-1：继承链深度上限（与 zip 回落 64 同口径）。 */
        fprintf(stderr, "profile: 继承链过深（>64）：%s\n", r->name);
        return -1;
    }
    r->state = 1;
    struct profile *out = &r->built;
    memset(out, 0, sizeof(*out));
    if (r->inherits) {
        struct raw_profile *parent = raw_find(raws, nraw, r->inherits);
        if (!parent) {
            fprintf(stderr, "profile: %s 的父 profile 未知：%s\n", r->name, r->inherits);
            return -1;
        }
        if (resolve_raw_depth(raws, nraw, parent, depth + 1) != 0) return -1;
        profile_clone(out, &parent->built);
        free(out->name);
        out->name = xstrdup(r->name);
        free(out->inherits);
        out->inherits = xstrdup(r->inherits);
    } else {
        out->name = xstrdup(r->name);
        out->inherits = NULL;
    }
    /* 自身覆写（子决定）：fix_tier 直接覆写；启停按集合合并且子胜；
     * expected_values / scenario_prompts / fix_tier_override 同名键子覆写父；
     * detect 同目标子覆写父、不同目标叠加。 */
    if (r->fix_tier) {
        free(out->fix_tier);
        out->fix_tier = xstrdup(r->fix_tier);
    }
    for (int i = 0; i < r->n_enabled; i++) {
        list_add_unique(&out->enabled, &out->n_enabled, r->enabled[i]);
        list_remove(&out->disabled, &out->n_disabled, r->enabled[i]);
    }
    for (int i = 0; i < r->n_disabled; i++) {
        list_add_unique(&out->disabled, &out->n_disabled, r->disabled[i]);
        list_remove(&out->enabled, &out->n_enabled, r->disabled[i]);
    }
    for (int i = 0; i < r->n_ev; i++)
        ev_add_or_replace_profile(out, r->ev_check[i], r->ev_key[i], r->ev_val[i]);
    for (int i = 0; i < r->n_ov; i++)
        ov_add_or_replace_profile(out, r->ov_check[i], r->ov_val[i]);
    for (int i = 0; i < r->n_sp; i++)
        sp_add_or_replace_profile(out, r->sp_id[i], r->sp_text[i]);
    for (int i = 0; i < r->n_detect; i++)
        pred_merge_into(&out->detect, &out->n_detect, &r->detect[i].p);
    for (int i = 0; i < r->n_detect_any; i++)
        pred_merge_into(&out->detect_any, &out->n_detect_any, &r->detect_any[i].p);
    if (r->source > out->source) out->source = r->source;
    r->state = 2;
    return 0;
}

static int cmp_raw_name(const void *a, const void *b)
{
    const struct raw_profile *ra = a, *rb = b;
    return strcmp(ra->name, rb->name);
}

int profile_build_candidates(void)
{
    profile_free_all(); /* 重建使旧选中失效 */
    struct raw_profile *raws = NULL;
    int nraw = 0, capraw = 0;
    int rc = -1;

    int nent = cfg_entry_count();
    for (int ei = 0; ei < nent; ei++) {
        const char *section = cfg_entry_section(ei);
        const char *key = cfg_entry_key(ei);
        const char *value = cfg_entry_value(ei);
        int source = cfg_entry_source(ei);
        if (strncmp(section, "profiles.", 9) != 0) continue;
        const char *name = section + 9;
        if (!schema_profile_name_valid(name)) {
            fprintf_term_line(stderr, "profile: 非法 profile 名（须为 [A-Za-z0-9_-]+ 且不得为 none）：[%s]\n", section);
            goto fail;
        }
        struct raw_profile *raw = raw_find(raws, nraw, name);
        if (!raw) {
            if (nraw == capraw) {
                capraw = capraw ? capraw * 2 : 8;
                raws = xrealloc(raws, (size_t)capraw * sizeof(struct raw_profile));
            }
            raw = &raws[nraw++];
            memset(raw, 0, sizeof(*raw));
            raw->name = xstrdup(name);
            raw->source = source;
        }
        if (source > raw->source) raw->source = source;

        if (strcmp(key, "inherits") == 0) {
            if (strcmp(value, "none") == 0) {
                free(raw->inherits);
                raw->inherits = NULL;
            } else {
                free(raw->inherits);
                raw->inherits = xstrdup(value);
            }
        } else if (strcmp(key, "fix_tier") == 0) {
            if (!valid_fix_tier(value)) {
                fprintf(stderr, "profile: [%s] fix_tier 非法：%s\n", name, value);
                goto fail;
            }
            free(raw->fix_tier);
            raw->fix_tier = xstrdup(value);
        } else if (strcmp(key, "enabled_checks") == 0 ||
                   strcmp(key, "disabled_checks") == 0) {
            int n = 0;
            char **list = cfg_get_list(section, key, &n);
            int is_enabled = strcmp(key, "enabled_checks") == 0;
            for (int i = 0; i < n; i++) {
                if (is_enabled)
                    list_add_unique(&raw->enabled, &raw->n_enabled, list[i]);
                else
                    list_add_unique(&raw->disabled, &raw->n_disabled, list[i]);
            }
            cfg_free_list(list, n);
        } else if (strncmp(key, "checks.", 7) == 0) {
            /* checks.<id>.expected_values.<key> 或
             * checks.<id>.fix_tier_override（M3-C：profile 内 override）。 */
            const char *rest = key + 7;
            const char *dot = strchr(rest, '.');
            if (!dot || dot == rest) {
                fprintf(stderr, "profile: [%s] 非法键：%s\n", name, key);
                goto fail;
            }
            const char *evp = ".expected_values.";
            const char *ovp = ".fix_tier_override";
            if (strncmp(dot, evp, strlen(evp)) == 0) {
                const char *evkey = dot + strlen(evp);
                if (!*evkey) {
                    fprintf(stderr, "profile: [%s] 非法键：%s\n", name, key);
                    goto fail;
                }
                char *id = xstrndup(rest, (size_t)(dot - rest));
                ev_add_or_replace(raw, id, evkey, value);
                free(id);
            } else if (strcmp(dot, ovp) == 0) {
                /* 须为整段后缀：其后不得再有子键。 */
                char *id = xstrndup(rest, (size_t)(dot - rest));
                ov_add_or_replace(raw, id, value);
                free(id);
            } else {
                fprintf(stderr, "profile: [%s] 非法键：%s\n", name, key);
                goto fail;
            }
        } else if (strncmp(key, "scenario_prompts.", 17) == 0) {
            const char *id = key + 17;
            if (!*id) {
                fprintf(stderr, "profile: [%s] 非法键：%s\n", name, key);
                goto fail;
            }
            sp_add_or_replace(raw, id, value);
        } else if (strncmp(key, "detect.", 7) == 0) {
            int any = 0, idx = 0;
            const char *field = NULL;
            if (parse_detect_key(key, &any, &idx, &field) != 0) {
                fprintf(stderr, "profile: [%s] 非法 detect 键：%s\n", name, key);
                goto fail;
            }
            struct raw_pred *rp = raw_pred_at(any ? &raw->detect_any : &raw->detect,
                                              any ? &raw->n_detect_any : &raw->n_detect,
                                              idx);
            struct detect_pred *p = &rp->p;
            if (strcmp(field, "on_command") == 0 || strcmp(field, "on_file") == 0 ||
                strcmp(field, "fact") == 0) {
                if (rp->seen & 1) {
                    fprintf(stderr, "profile: [%s] %s.%d 有多个目标\n", name, key, idx);
                    goto fail;
                }
                p->kind = strcmp(field, "on_command") == 0 ? 0
                          : strcmp(field, "on_file") == 0 ? 1 : 2;
                free(p->target);
                p->target = xstrdup(value);
                rp->seen |= 1u;
            } else if (strcmp(field, "expect") == 0) {
                free(p->expect);
                p->expect = xstrdup(value);
                rp->seen |= 2u;
            } else if (strcmp(field, "expect_regex") == 0) {
                free(p->expect_regex);
                p->expect_regex = xstrdup(value);
                rp->seen |= 4u;
            } else if (strcmp(field, "expect_contains") == 0) {
                free(p->expect_contains);
                p->expect_contains = xstrdup(value);
                rp->seen |= 8u;
            } else if (strcmp(field, "expect_exit") == 0) {
                int v = 0;
                if (parse_int_strict(value, &v) != 0 || v < 0 || v > 255) {
                    fprintf(stderr, "profile: [%s] %s expect_exit 须为 0..255 整数：%s\n", name, key, value);
                    goto fail;
                }
                p->expect_exit = v;
                p->has_expect_exit = 1;
                rp->seen |= 16u;
            } else if (strcmp(field, "exists") == 0) {
                int v = 0;
                if (parse_bool_strict(value, &v) != 0) {
                    fprintf(stderr, "profile: [%s] %s 非法布尔值：%s\n", name, key, value);
                    goto fail;
                }
                p->exists = v;
                p->has_exists = 1;
                rp->seen |= 32u;
            }
        } else {
            fprintf(stderr, "profile: [%s] 未知键：%s\n", name, key);
            goto fail;
        }
    }

    for (int i = 0; i < nraw; i++)
        if (validate_raw(&raws[i]) != 0) goto fail;
    for (int i = 0; i < nraw; i++)
        if (resolve_raw_depth(raws, nraw, &raws[i], 0) != 0) goto fail;

    /* 按名字排序后移入候选目录（built 所有权转移）。 */
    if (nraw > 0) qsort(raws, (size_t)nraw, sizeof(struct raw_profile), cmp_raw_name);
    g_cands = xmalloc((size_t)(nraw > 0 ? nraw : 1) * sizeof(struct profile));
    g_capcands = nraw;
    g_ncands = nraw;
    for (int i = 0; i < nraw; i++) {
        g_cands[i] = raws[i].built;
        memset(&raws[i].built, 0, sizeof(struct profile));
        raws[i].state = 0;
    }
    rc = 0;

fail:
    for (int i = 0; i < nraw; i++) raw_free(&raws[i]);
    free(raws);
    if (rc != 0) profile_free_all();
    return rc;
}

/* ---- 选择与生效编排 ---- */

static char *join_list(char **list, int n)
{
    size_t len = 1;
    for (int i = 0; i < n; i++) len += strlen(list[i]) + 1;
    char *out = xmalloc(len);
    out[0] = '\0';
    for (int i = 0; i < n; i++) {
        if (i) strcat(out, " ");
        strcat(out, list[i]);
    }
    return out;
}

/* 把选中 profile 的继承展开值写入生效 config 最底层。
 * fix_tier_override（M3-C）：profile 内 override 只在选中本 profile 时
 * 写入 [checks.<id>] fix_tier_override（来源取该 profile 的 source），
 * 随后由 fix_tier_evaluate() 求值；重放步骤里各层顶层 [checks.<id>]
 * 条目仍可覆盖它（显式 config / CLI 的全局 override 优先于 profile 内值，
 * 出厂模板不得再在顶层写 [checks.*] override 以免跨 profile 泄漏）。 */
static void write_effective_profile(const struct profile *p)
{
    if (p->fix_tier) {
        cfg_set_sourced("profile.effective", "fix_tier", p->fix_tier, p->source);
        cfg_set_sourced("core", "fix_tier", p->fix_tier, p->source);
    }
    char *en = join_list(p->enabled, p->n_enabled);
    char *dis = join_list(p->disabled, p->n_disabled);
    cfg_set_sourced("profile.effective", "enabled_checks", en, p->source);
    cfg_set_sourced("profile.effective", "disabled_checks", dis, p->source);
    free(en);
    free(dis);
    for (int i = 0; i < p->n_ev; i++) {
        char *k = str_fmt("checks.%s.expected_values.%s", p->ev_check[i], p->ev_key[i]);
        cfg_set_sourced("profile.effective", k, p->ev_val[i], p->source);
        free(k);
    }
    for (int i = 0; i < p->n_ov; i++) {
        char *sec = str_fmt("checks.%s", p->ov_check[i]);
        cfg_set_sourced(sec, "fix_tier_override", p->ov_val[i], p->source);
        free(sec);
    }
    for (int i = 0; i < p->n_sp; i++) {
        char *k = str_fmt("scenario_prompts.%s", p->sp_id[i]);
        cfg_set_sourced("profile.effective", k, p->sp_text[i], p->source);
        free(k);
    }
}

struct layer_snapshot {
    char *section;
    char *key;
    char *value;
    int source;
};

/* 某 profile 名是否已在当前 cfg store 的 [profiles.<name>] 中定义。 */
static int profile_defined_in_cfg(const char *name)
{
    char *sec = str_fmt("profiles.%s", name);
    int found = 0;
    int nent = cfg_entry_count();
    for (int i = 0; i < nent; i++) {
        if (strcmp(cfg_entry_section(i), sec) == 0) { found = 1; break; }
    }
    free(sec);
    return found;
}

/* schema_validate_profiles_only（src/core/schema.c，M6-C）：原型只在
 * main.c 内 extern 声明（不改 schema.h）；本文件同样 extern 声明。 */
extern int schema_validate_profiles_only(const char *path);

/* Critical-1 (b)：模板目录预检——目录下每个 .conf 在加载前强制
 * profiles-only 校验，任一文件含 [core]、顶层 [checks.*] 等非 profiles
 * 段即整轮拒绝加载（返回 -1，fail-closed，不 warning-only）。
 * 注意：schema_validate_profiles_only() 内部调 cfg_reset() 并留下末个
 * 被校验文件的残留条目，故本函数只能在分层加载开始前调用；调用方
 * （profile_load_all）在预检后须再 cfg_reset() 一次再开始加载。 */
static int profile_validate_template_dir(const char *dir)
{
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(dir, &names, &nn) != 0) return 0; /* 不可枚举：沿用既有语义（静默无模板） */
    int rc = 0;
    for (size_t i = 0; i < nn; i++) {
        if (!ends_with(names[i], ".conf")) continue;
        char *path = str_fmt("%s/%s", dir, names[i]);
        if (schema_validate_profiles_only(path) != 0) {
            fprintf(stderr, "profile: 模板目录 %s 下 %s 含非 profiles 段，"
                            "拒绝加载（fail-closed：模板不得携带全局配置）\n",
                    dir, names[i]);
            free(path);
            rc = -1;
            break;
        }
        free(path);
    }
    eng_listdir_free(names, nn);
    return rc;
}

/* Critical-1 (b)：/zip 内嵌条目的 profiles-only 行扫描器，与
 * schema_validate_profiles_only() 同段规则（只允许 [profiles.<单名>]
 * 段），但不触碰 cfg store——真正的校验函数内部调 cfg_reset()，
 * 在 profile_load_zip_fallbacks 的分层加载中途调用会清空已加载的
 * 各层，绝不能用。段头解析与 config.c 的 cfg_parse_file 同口径：
 * 取行首 '[' 到首个 ']' 之间 trim 后的段名；注释/空行跳过；任何段
 * 之前出现的键行按 INI 语法本就是解析错误，此处同样拒绝。0=通过，
 * -1=违规或无法读取（fail-closed）。 */
static int profile_zip_entry_profiles_only(const char *zpath, const char *expected_name)
{
    FILE *f = fopen(zpath, "r");
    char *line = NULL;
    size_t lcap = 0;
    int in_section = 0;
    int rc = 0;
    if (!f) {
        fprintf(stderr, "profile: /zip 内嵌模板无法打开：%s，拒绝加载\n", zpath);
        return -1;
    }
    /* F7（deep7）：旧代码把 getline 返回值存入 llen 再比较，llen 除
     * 条件外从未被读（clang DeadStores）；直接比较返回值即可，语义不变。 */
    while (getline(&line, &lcap, f) >= 0) {
        char *t = line;
        while (*t == ' ' || *t == '\t' || *t == '\r' || *t == '\n') t++;
        char *end = t + strlen(t);
        while (end > t && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) *--end = '\0';
        if (*t == '\0' || *t == '#' || *t == ';') continue;
        if (*t == '[') {
            char *close = strchr(t, ']');
            char *sname;
            if (!close) { rc = -1; break; }
            *close = '\0';
            sname = t + 1;
            while (*sname == ' ' || *sname == '\t') sname++;
            {
                char *e2 = sname + strlen(sname);
                while (e2 > sname && (e2[-1] == ' ' || e2[-1] == '\t')) *--e2 = '\0';
            }
            /* deep11 A-P1-2：回落文件只许定义其文件名对应的 profile。
             * 旧实现只查 profiles-only，父模板文件可另定义子画像段，
             * 在 baked 层之后加载并覆盖 baked/explicit 的同名键。 */
            {
                char want[300];
                snprintf(want, sizeof(want), "profiles.%s", expected_name);
                if (strcmp(sname, want) != 0) {
                    fprintf(stderr, "profile: /zip 内嵌模板 %s 含非目标画像段 [%s]"
                                    "（只许 [%s]），拒绝加载\n",
                            zpath, sname, want);
                    rc = -1;
                    break;
                }
            }
            in_section = 1;
            continue;
        }
        if (!in_section) { rc = -1; break; } /* 段前键行：INI 解析错误 */
    }
    free(line);
    fclose(f);
    return rc;
}

/* M6-B2：/zip 内嵌父模板回落。分层加载完成后，沿已加载各层中
 * profiles.* 的 inherits 链找未定义的父 profile 名；磁盘模板目录、
 * ambient、baked、显式 --config 任一层已定义该名时不回落（磁盘/
 * 显式优先）；否则试 /zip/profiles/<name>.conf，存在即以
 * builtin-template 来源补加载一层。循环直到无新的未定义父名（父的
 * 父亦然）或 /zip 中无对应条目——后者留待 profile_build_candidates
 * 按既有语义报“父 profile 未知”。0=成功/无需回落，-1=内嵌文件解析失败。
 * 无 baked 时 /zip 条目不存在，循环首轮即返回 0，行为不变。
 * 注意：内嵌模板文件按出厂约定只含 profiles 段；Critical-1 (b) 要求
 * 此处加载前同样强制 profiles-only 校验（profile_zip_entry_profiles_only，
 * 行扫描器——真正的 schema_validate_profiles_only() 会 cfg_reset()，
 * 不能在分层加载中途调用）：若某内嵌文件含非 profiles 段，拒绝整轮
 * 加载；pack 只嵌入出厂 profiles 目录下的模板是第一道防线，本校验
 * 是第二道。
 * P1-1（2026-12-05）：链回落完成后另显式回落加载零匹配回落画像
 * /zip/profiles/generic.conf——generic 不是任何画像的父，不会经
 * inherits 链回落；但选择器零匹配/歧义时回落 profile_find("generic")，
 * 只嵌不加载仍会回落为“无 profile”。generic 在各层均未定义时才补
 * 加载（磁盘/ambient/baked/显式已定义时不回落）；无 baked 时 /zip
 * 条目不存在，跳过。 */
static int profile_load_zip_fallbacks(void)
{
    int done = 0;
    for (int guard = 0; guard < 64; guard++) {
        char *missing = NULL;
        int nent = cfg_entry_count();
        for (int i = 0; i < nent && !missing; i++) {
            const char *section = cfg_entry_section(i);
            const char *key = cfg_entry_key(i);
            const char *parent;
            if (strncmp(section, "profiles.", 9) != 0) continue;
            if (strcmp(key, "inherits") != 0) continue;
            if (!section[9] || strchr(section + 9, '.')) continue;
            parent = cfg_entry_value(i);
            if (!parent || strcmp(parent, "none") == 0) continue;
            if (!profile_defined_in_cfg(parent)) missing = xstrdup(parent);
        }
        if (!missing) { done = 1; break; }
        char *zpath = str_fmt("/zip/profiles/%s.conf", missing);
        int exists = eng_exists(zpath);
        if (!exists) {
            free(zpath);
            free(missing);
            return 0; /* 无内嵌条目：留待 build 步骤报未知父 profile */
        }
        /* Critical-1 (b)：/zip 条目先过 profiles-only 校验再加载；
         * 违规即整轮拒绝（fail-closed），不让内嵌模板在 baked 层之后
         * 补写/覆盖 baked 键。 */
        if (profile_zip_entry_profiles_only(zpath, missing) != 0) {
            free(zpath);
            free(missing);
            return -1;
        }
        if (cfg_load_layered(zpath, CFG_SRC_BUILTIN_TEMPLATE) != 0) {
            free(zpath);
            free(missing);
            return -1;
        }
        free(zpath);
        free(missing);
    }
    if (!done) {
        fprintf(stderr, "profile: /zip 回落继承链过深（>64），拒绝加载\n");
        return -1;
    }
    /* P1-1：零匹配回落画像 generic.conf 显式回落加载（见函数头注释）。 */
    if (!profile_defined_in_cfg("generic")) {
        char *zpath = str_fmt("/zip/profiles/%s.conf", "generic");
        if (eng_exists(zpath)) {
            int rc = 0;
            if (profile_zip_entry_profiles_only(zpath, "generic") != 0) rc = -1;
            else if (cfg_load_layered(zpath, CFG_SRC_BUILTIN_TEMPLATE) != 0) rc = -1;
            free(zpath);
            if (rc != 0) return -1;
        } else {
            free(zpath);
        }
    }
    return 0;
}

/* 新发现 2 (c)：自动选择候选资格。generic 是回落底座，恒不参选；
 * 无 detect 条件的 template 来源 profile 同样不参选——detect 语义为空
 * AND 取真，无条件即永远命中，任一恶意模板都可用任意深继承链赢过
 * 真实画像；只能显式 --profile 选中（显式通道在 profile_load_all
 * 的 (c) 步短路，不走本函数）。只排除 template 来源：baked/explicit
 * 来源的无 detect profile 其来源已是可信/显式意图，不受此限；有
 * detect 条件的 profile（无论来源）不受此限。注意：本判定看的是
 * 继承展开后的 detect（n_detect/n_detect_any）与展开后来源（链上
 * 最高层来源），故继承了有 detect 父模板的画像不受影响；出厂模板
 * 中除 generic 外全部画像展开后均有 detect（见 configs/profiles）。
 * D4-P1-2：不可信 CWD 模板来源（CFG_SRC_CWD_TEMPLATE）的画像一律
 * 不参选——无论有无 detect 条件：CWD 目录可由攻击者预置，有 detect
 * 的恶意画像可用更长继承链赢过真实底座（zz-evil 场景）；同样只能
 * 显式 --profile 选中。
 * D5-P1-1：env 模板来源（CFG_SRC_ENV_TEMPLATE）同口径一律不参选：
 * env 渠道未经校验，与 CWD 渠道是同一缺口（deep4 关死 CWD 后经 env
 * 原样畅通）；同样只能显式 --profile 选中。 */
static int profile_auto_select_eligible(const struct profile *p)
{
    if (strcmp(p->name, "generic") == 0) return 0;
    if (p->source == CFG_SRC_CWD_TEMPLATE) return 0;
    if (p->source == CFG_SRC_ENV_TEMPLATE) return 0;
    if (p->source == CFG_SRC_BUILTIN_TEMPLATE &&
        p->n_detect == 0 && p->n_detect_any == 0) return 0;
    return 1;
}

/* 新发现 2 (d)：取生效的 allowed_profiles 白名单。只认 baked 或显式
 * --config 来源的 [core] allowed_profiles（模板/ambient 来源的同名键
 * 一律忽略——模板层根本不允许携带 [core] 段，ambient 层在 baked 未允
 * 许时已被清除，残留的 ambient 同名键不得自授白名单）；键不存在或值
 * 为空返回 NULL（*n_out=0）= 不限制。调用方用 cfg_free_list 释放。 */
static char **profile_active_allowlist(int *n_out)
{
    *n_out = 0;
    int src = cfg_source_of("core", "allowed_profiles");
    if (src != CFG_SRC_BAKED && src != CFG_SRC_EXPLICIT) return NULL;
    int n = 0;
    char **list = cfg_get_list("core", "allowed_profiles", &n);
    if (!list || n <= 0) {
        cfg_free_list(list, n);
        return NULL;
    }
    *n_out = n;
    return list;
}

int profile_load_all(const char *explicit_config_path, const char *explicit_profile)
{
    cfg_reset();
    cfg_reset_load_audit(); /* 新会话：baked/ambient 审计计数清零 */
    profile_free_all();
    /* P0-3：新会话，运行时 schema 校验结果清零（失败返回时不更新，
     * 调用方不得在失败后读本组值）。 */
    g_schema_validated = 0;
    g_schema_warn_count = 0;
    g_schema_entries = 0;
    g_schema_mode = "strict";

    /* 新发现 2 (a)：baked 在场时 CCS_AUDIT_PROFILES_DIR 触发 fail-closed
     * 拒绝（判定见 profile_baked_env_conflict；决策与理由见该函数注释）。
     * 放在任何分层加载之前：env 目录一旦作为模板层加载，其画像（含父链）
     * 即可混入候选，事后无法干净剥离。显式 --profile 亦不豁免——显式
     * 选中仍先加载模板层，恶意父画像可经 inherits 链混入被选画像的
     * disabled_checks；出路是 unset 该变量后重试（baked 自包含），或
     * 改用显式 --config 指定可信配置（显式层在 baked 之后加载、来源
     * explicit，仍可用）。 */
    if (profile_baked_env_conflict()) {
        fprintf(stderr,
                "profile: 拒绝加载：baked artifact 在场（/zip/ccs-audit.conf 存在）"
                "时环境变量 CCS_AUDIT_PROFILES_DIR（当前值：%s）指向的磁盘模板目录"
                "不得作为出厂模板来源；baked artifact 是自包含的，环境变量是持久的"
                "隐性环境状态（可藏在共享 playbook、wrapper 脚本、CI 环境或被污染的"
                " shell 配置里），与每次调用的显式 --config 有本质区别。\n"
                "profile: 出路：unset CCS_AUDIT_PROFILES_DIR 后重试，或改用显式 "
                "--profile / --config 指定画像与配置。\n",
                getenv("CCS_AUDIT_PROFILES_DIR"));
        return -1;
    }

    /* (a) 分层加载：优先级从低到高（层优先级总表，Critical-1 (d)）：
     *   fix_tier 默认表（builtin-template，最低）< 出厂模板目录
     *   profiles.*（builtin-template）< ambient（config）< baked
     *   /zip/ccs-audit.conf（baked；钉住 [core] 安全键，见下）<
     *   显式 --config（explicit；操作员显式意图，可覆盖钉值）<
     *   CLI/overrides（本函数之外）。
     *   baked 钉值对低层胜出的机制有三重：① 模板层根本不允许携带
     *   [core]/[checks.*] 等全局段（下述预检 + (d) 步重放守卫）；
     *   ② ambient 层在 baked 未显式允许时由 cfg_load_layered 清除
     *   （config.c，M6-B B2）；③ 后加载的层覆盖同名键（baked 在模板/
     *   ambient 之后加载）。只有显式 --config 能覆盖钉值——这是有意
     *   的显式意图通道，不是低层补写。新发现 2 (a)：baked 在场时
     *   CCS_AUDIT_PROFILES_DIR 在函数入口即 fail-closed 拒绝（见函数
     *   首部与 profile_baked_env_conflict），不进入本层分层加载。
     * 最底层是出厂 fix_tier 默认表（M6-B B4）：configs/fix_tier_defaults.conf
     * （与 profiles/ 平级），缺失静默跳过（靶机只有 baked config 时无表
     * 可读，fix_tier_evaluate 按 fail-closed 缺省求值，D4-P1-6：未声明项
     * fix_enabled=0）；随后是出厂模板目录、ambient、baked、显式 --config。 */
    int tdir_src = -1; /* 出厂模板目录来源（D4-P1-2）：builtin-template
                        * 或 cwd-template（不可信 CWD 回退）；-1=无目录。 */
    char *tdir = profile_builtin_dir_impl(
        &tdir_src, (explicit_profile && *explicit_profile) ? explicit_profile : NULL);
#ifndef _WIN32
    /* D4-P1-2：原生构建以 root 从不可信 CWD 模板目录运行时，自动选择
     * fail-closed（在读任何 CWD 模板文件之前拒绝）：CWD 里的恶意画像
     * 可经 detect + 更长继承链赢过真实底座，警告不足以拦住静默劫持。
     * 显式 --profile 仍可选中（显式意图，调用方自担）；非 root 仅排除
     * 自动选择（回落 generic），不拒绝加载。自源码树内运行（tdir 与
     * 二进制自家 configs/profiles 同目录）时来源为 builtin-template，
     * 不受本限。 */
    /* D5-P1-1：本报错不得再指引用户“设置 CCS_AUDIT_PROFILES_DIR 指向
     * 可信模板目录”——该 env 渠道本身未经校验（见下 env 分支），指引
     * 即把用户引向同一缺口。 */
    if (tdir_src == CFG_SRC_CWD_TEMPLATE &&
        !(explicit_profile && *explicit_profile) && geteuid() == 0) {
        fprintf(stderr,
                "profile: 拒绝加载：原生构建以 root 在不可信当前目录运行，"
                "出厂模板取自 ./configs/profiles（与二进制自家源码树不是"
                "同一目录）；自动选择已 fail-closed，恶意模板不得经 detect/"
                "继承链劫持画像。\n"
                "profile: 出路：cd 到可信目录后重试，或用显式 --profile 选中"
                "画像，或用显式 --config 指定可信配置。\n");
        free(tdir);
        return -1;
    }
    /* D5-P1-1：原生构建以 root 且出厂模板取自 CCS_AUDIT_PROFILES_DIR
     * 时，自动选择同样 fail-closed（在读任何 env 模板文件之前拒绝）：
     * env 是持久的隐性环境状态，可藏在共享 playbook、wrapper 脚本、
     * CI 环境或被污染的 shell 配置里，未经属主/模式/链接校验，与
     * CWD 渠道是同一缺口；显式 --profile 仍可选中（显式意图，调用方
     * 自担）；非 root 仅排除自动选择（回落 generic），不拒绝加载。
     * baked 在场时 env 已在函数入口直接拒绝（profile_baked_env_conflict），
     * 本分支只覆盖原生构建。 */
    if (tdir_src == CFG_SRC_ENV_TEMPLATE &&
        !(explicit_profile && *explicit_profile) && geteuid() == 0) {
        fprintf(stderr,
                "profile: 拒绝加载：原生构建以 root 运行，出厂模板取自环境"
                "变量 CCS_AUDIT_PROFILES_DIR 指向的目录（未经校验）；自动"
                "选择已 fail-closed，恶意模板不得经 detect/继承链劫持画像。\n"
                "profile: 出路：unset CCS_AUDIT_PROFILES_DIR 后在可信目录"
                "重试，或用显式 --profile 选中画像，或用显式 --config "
                "指定可信配置。\n");
        free(tdir);
        return -1;
    }
#endif
    /* Critical-1 (b)：模板目录预检——任一 .conf 含非 profiles 段即
     * 整轮拒绝加载。预检须在任何分层加载之前（校验函数会 cfg_reset()
     * 并留残留），预检通过后立即再 cfg_reset() 一次清掉残留。 */
    if (tdir && profile_validate_template_dir(tdir) != 0) {
        free(tdir);
        return -1;
    }
    cfg_reset();
    /* Critical-1 (f)：纯部署形态（无磁盘模板目录且 baked 在场）下，
     * 档位表只取内嵌 /zip/fix_tier_defaults.conf，不走
     * cfg_load_fix_tier_defaults() 内含的 ./configs/ CWD 回退——
     * 否则 CWD 里的恶意档位表仍可在 artifact 运行时改写各档启用集。
     * 其余形态（显式环境变量/exe 旁目录/原生开发）沿用既有查找序。 */
    if (!tdir && eng_exists("/zip/ccs-audit.conf")) {
        /* deep16 B-P2-8: baked form missing defaults table must
         * fail closed, not silently default-evaluate tiers. */
        if (!eng_exists("/zip/fix_tier_defaults.conf")) {
            fprintf(stderr, "config: baked artifact missing embedded "
                            "fix_tier_defaults.conf; refusing to load "
                            "(fail-closed)\n");
            return -1;
        }
        if (cfg_load_layered("/zip/fix_tier_defaults.conf",
                             CFG_SRC_BUILTIN_TEMPLATE) != 0) {
            return -1;
        }
    } else if (tdir_src == CFG_SRC_CWD_TEMPLATE) {
        /* deep11 A-P1-3：不可信 CWD 模板目录的平级默认表同属 CWD
         * 注入面，不加载（fix_tier 按 fail-closed 缺省求值）。
         * 自家源码树（builtin-template 来源）不受影响。 */
        fprintf(stderr, "config: 警告：模板取自不可信当前目录，跳过其平级 "
                        "fix_tier_defaults.conf（CWD 注入防线）\n");
        /* 只加载 exe 旁/内嵌出厂表（profiles_dir=NULL 跳过平级候选）。 */
        if (cfg_load_fix_tier_defaults(NULL) != 0) {
            free(tdir);
            return -1;
        }
    } else if (cfg_load_fix_tier_defaults(tdir) != 0) {
        free(tdir);
        return -1;
    }
    if (tdir) {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(tdir, &names, &nn) != 0) {
            /* deep16 B-P2-8: determined template dir unreadable =
             * fail closed, not silent template-less load. */
            fprintf(stderr, "config: cannot list profile template dir %s; "
                            "refusing to load (fail-closed)\n", tdir);
            free(tdir);
            return -1;
        }
        {
            {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                char *path = str_fmt("%s/%s", tdir, names[i]);
                /* D4-P1-2：模板文件按目录来源加载——不可信 CWD 回退的
                 * 文件记 cwd-template 来源（候选来源取链上最大值，继承
                 * 链无法把 CWD 画像洗成可信来源）。 */
                int rc = cfg_load_layered(path, tdir_src);
                free(path);
                if (rc != 0) {
                    eng_listdir_free(names, nn);
                    free(tdir);
                    return -1;
                }
            }
            eng_listdir_free(names, nn);
            }
        }
        free(tdir);
    }
    /* ambient：exe 目录 ccs-audit.conf（存在者为一层，来源 config）。 */
    char dir[1024];
    if (eng_self_dir(dir, sizeof(dir)) == 0) {
        char *p = str_fmt("%s/ccs-audit.conf", dir);
        if (eng_exists(p)) {
            if (!cfg_privileged_file_trust_ok(p)) {
                free(p);
                return -1;
            }
            if (cfg_load_layered(p, CFG_SRC_CONFIG) != 0) {
                free(p);
                return -1;
            }
        }
        free(p);
    }
#ifdef _WIN32
    {
        const char *pd = getenv("PROGRAMDATA");
        if (!pd || !*pd) pd = "C:\\ProgramData";
        char *p = str_fmt("%s\\ccs-audit\\ccs-audit.conf", pd);
        if (eng_exists(p)) {
            if (!cfg_privileged_file_trust_ok(p)) {
                free(p);
                return -1;
            }
            if (cfg_load_layered(p, CFG_SRC_CONFIG) != 0) {
                free(p);
                return -1;
            }
        }
        free(p);
    }
#else
    if (eng_exists("/etc/ccs-audit.conf")) {
        if (!cfg_privileged_file_trust_ok("/etc/ccs-audit.conf")) return -1;
        if (cfg_load_layered("/etc/ccs-audit.conf", CFG_SRC_CONFIG) != 0) return -1;
    }
#endif
    /* bake-in 层（M1 只做来源标注，不实现 bake-in 嵌入）。 */
    if (eng_exists("/zip/ccs-audit.conf")) {
        if (cfg_load_layered("/zip/ccs-audit.conf", CFG_SRC_BAKED) != 0) return -1;
    }
    /* 显式 --config。 */
    if (explicit_config_path) {
        if (cfg_load_layered(explicit_config_path, CFG_SRC_EXPLICIT) != 0) return -1;
    }
    /* (a2) /zip 回落（M6-B2）：磁盘未提供的父 profile 从内嵌条目补齐。 */
    if (profile_load_zip_fallbacks() != 0) return -1;

    /* (b) 候选目录构建。 */
    if (profile_build_candidates() != 0) return -1;

    /* (c) 选择。 */
    const struct profile *sel = NULL;
    if (explicit_profile && *explicit_profile) {
        sel = profile_find(explicit_profile);
        if (!sel) {
            /* B-P2-14：报错列出搜索路径（旧报错不说查过哪里）；
             * B-P2-5：profile 名走单行净化。 */
            char dir[1024] = "(未知)";
            eng_self_dir(dir, sizeof(dir));
            const char *env = getenv("CCS_AUDIT_PROFILES_DIR");
            fprintf_term_line(stderr, "profile: 未找到显式指定的 profile：%s\n",
                              explicit_profile);
            fprintf_term(stderr,
                "profile: 已搜索：%s%s；exe 旁 %s/profiles、%s/configs/profiles、"
                "%s/../configs/profiles；./configs/profiles（仅原生构建）；"
                "/zip/profiles（baked 内嵌）；以及 --config/ambient 配置内声明的画像\n",
                env && *env ? "CCS_AUDIT_PROFILES_DIR=" : "",
                env && *env ? env : "（未设 CCS_AUDIT_PROFILES_DIR）",
                dir, dir, dir);
            return -1;
        }
        g_explicit = 1;
        /* deep14 B P0-4：显式 --profile 与宿主身份矛盾校验。宿主被
         * 正向识别为另一 CP 平台时拒绝（cp-mint 跑在 Debian /
         * cp-debian 跑在 Mint / cp-win11 跑在 Server 等），防串台
         * fix；宿主为其他发行版（开发机 Ubuntu）只警告不拦。
         * 二次确认：CCS_ALLOW_PROFILE_MISMATCH=1。 */
        {
            struct fact_set *fs = facts_collect();
            const char *id = fs ? fact_get(fs, "os_release.id") : NULL;
            /* 外部审查 P1-2 hermetic: fake-root 自检下宿主身份
             * 不参与画像矛盾判定（facts 已 rooted，缺 os-release
             * 时不得回落宿主）；生产无 audit root 不受影响。 */
            if (ccs_audit_root()) id = NULL;
            const char *pt = fs ? fact_get(fs, "windows.product_type") : NULL;
            const char *nm = sel->name;
            int mismatch = 0;
            if (id && ((strcmp(nm, "cp-mint") == 0 || strcmp(nm, "mint21") == 0) &&
                       strcmp(id, "debian") == 0))
                mismatch = 1;
            if (id && ((strcmp(nm, "cp-debian") == 0 || strcmp(nm, "debian12") == 0) &&
                       strcmp(id, "linuxmint") == 0))
                mismatch = 1;
            if (pt && ((strcmp(nm, "cp-win11") == 0 || strcmp(nm, "win11") == 0) &&
                       strcmp(pt, "Server") == 0))
                mismatch = 1;
            if (pt && ((strcmp(nm, "cp-winsrv") == 0 ||
                        strcmp(nm, "windows-server") == 0 ||
                        strcmp(nm, "cp-server2022") == 0) &&
                       strcmp(pt, "Client") == 0))
                mismatch = 1;
            /* deep15 P1-7 跨平台 + build 矛盾 */
            {
                const char *osn = fs ? fact_get(fs, "os.name") : NULL;
                const char *bld = fs ? fact_get(fs, "windows.build") : NULL;
                int win_prof = strstr(nm, "win") != NULL ||
                               strstr(nm, "server2022") != NULL;
                int lin_prof = strcmp(nm, "cp-mint") == 0 ||
                               strcmp(nm, "cp-debian") == 0 ||
                               strcmp(nm, "mint21") == 0 ||
                               strcmp(nm, "debian12") == 0 ||
                               strcmp(nm, "general-linux") == 0;
                /* 跨 OS 显式画像只警告（预览/审计异机配置合法，
                 * 异机 fix 由各 check UNSUPPORTED 降级）；同 OS
                 * 身份矛盾（Mint/Debian、Client/Server、build）
                 * 才拒绝。 */
                if (osn && ((win_prof && strcmp(osn, "Linux") == 0) ||
                            (lin_prof && strcmp(osn, "Windows") == 0)))
                    fprintf_term(stderr,
                        "profile: 警告：显式画像 %s 与宿主 OS %s 不同"
                        "（跨平台预览，fix 将按 check 降级）\n", nm, osn);
                if (bld && *bld && strcmp(nm, "cp-server2022") == 0 &&
                    strcmp(bld, "20348") != 0) mismatch = 1;
                /* deep36 A-P2：cp-win11/win11 在 Client 且
                 * build<22000（Win10）显式画像矛盾 */
                if (bld && *bld &&
                    (strcmp(nm, "cp-win11") == 0 ||
                     strcmp(nm, "win11") == 0) &&
                    pt && strcmp(pt, "Client") == 0 &&
                    atol(bld) > 0 && atol(bld) < 22000)
                    mismatch = 1;
            }
            /* deep29 A-P2-20：同 OS 身份不符的软矛盾（cp-mint 跑
             * Ubuntu、cp-debian 跑非 Debian Linux）：scan 预览只
             * 警告，fix 模式须 CCS_ALLOW_PROFILE_MISMATCH=1 二次确认 */
            if (!mismatch && id && !ccs_audit_root()) {
                int soft = 0;
                if ((strcmp(nm, "cp-mint") == 0 || strcmp(nm, "mint21") == 0) &&
                    strcmp(id, "linuxmint") != 0) soft = 1;
                if ((strcmp(nm, "cp-debian") == 0 || strcmp(nm, "debian12") == 0) &&
                    strcmp(id, "debian") != 0) soft = 1;
                if (soft) {
                    const char *fm = getenv("CCS_FIX_MODE");
                    if (fm && strcmp(fm, "1") == 0) mismatch = 1;
                    else
                        fprintf_term(stderr,
                            "profile: 警告：显式画像 %s 与宿主身份 %s 不符"
                            "（预览模式放行；fix 模式将要求 "
                            "CCS_ALLOW_PROFILE_MISMATCH=1 确认）\n", nm, id);
                }
            }
            if (mismatch) {
                const char *ov = getenv("CCS_ALLOW_PROFILE_MISMATCH");
                if (!(ov && strcmp(ov, "1") == 0)) {
                    fprintf_term(stderr,
                        "profile: 显式画像 %s 与宿主身份矛盾（os_release.id=%s"
                        " windows.product_type=%s），拒绝加载以防串台 fix；"
                        "确属有意请设 CCS_ALLOW_PROFILE_MISMATCH=1 后重试\n",
                        nm, id ? id : "-", pt ? pt : "-");
                    facts_free(fs);
                    return -1;
                }
                fprintf_term(stderr,
                    "profile: ==================================================\n"
                    "profile: 警告：画像 %s 与宿主身份矛盾，已按 "
                    "CCS_ALLOW_PROFILE_MISMATCH=1 放行\n"
                    "profile: 这是环境变量绕过，fix 可能按错误平台执行！\n"
                    "profile: ==================================================\n", nm);
            }
            facts_free(fs);
        }
    } else if (g_ncands > 0) {
        /* 自动选择候选资格（新发现 2 (c)/(d)）：见 profile_auto_select_eligible
         * 与 profile_active_allowlist。generic 是零匹配回落底座，不参与
         * detect 竞选：它无 detect 条件（空 AND 恒真），一旦参选会在任何
         * 链长 1 的匹配上制造平局，使 detect 在真实底座（如 general-linux）
         * 唯一命中时仍判歧义、永远选不出底座；(c) 把同一排除推广到全部
         * 无 detect 条件的 template 来源 profile（恶意模板可用任意深继承
         * 链赢过真实画像）。(d) 白名单进一步只留白名单内候选。零匹配或
         * 歧义时仍按老规则回落 generic（generic 模板不存在时为“无
         * profile”）；白名单把全部候选滤空时同样走该回落（detect_select
         * 对 0 候选返回零匹配）。detect_select 本身的语义（唯一/最长链/
         * 平局/零匹配）不受影响；显式 --profile 通道在上分支短路，不受
         * 本步任何过滤影响。 */
        int n_allow = 0;
        char **allow = profile_active_allowlist(&n_allow);
        int nsel = 0, n_excluded_allow = 0;
        /* deep11 A-P2-6：allowed_profiles 写不存在的名字运行时警告
         *（旧实现静默全排除后回落 generic，操作员无从察觉拼写错误）。 */
        for (int i = 0; allow && i < n_allow; i++)
            if (!profile_find(allow[i]))
                fprintf(stderr, "profile: 警告：allowed_profiles 含未知画像 %s"
                                "（无此候选，拼写错误将使自动选择落空）\n", allow[i]);
        for (int i = 0; i < g_ncands; i++) {
            if (!profile_auto_select_eligible(&g_cands[i])) continue;
            if (allow && list_has(allow, n_allow, g_cands[i].name) < 0) {
                n_excluded_allow++;
                continue;
            }
            nsel++;
        }
        if (allow && n_excluded_allow > 0)
            fprintf(stderr, "profile: baked/显式 allowed_profiles 白名单生效："
                            "已排除 %d 个自动选择候选（不在白名单内），"
                            "显式 --profile 仍可选中\n", n_excluded_allow);
        const struct profile **arr =
            xmalloc((size_t)(nsel > 0 ? nsel : 1) * sizeof(const struct profile *));
        int m = 0;
        for (int i = 0; i < g_ncands; i++) {
            if (!profile_auto_select_eligible(&g_cands[i])) continue;
            if (allow && list_has(allow, n_allow, g_cands[i].name) < 0) continue;
            arr[m++] = &g_cands[i];
        }
        struct detect_select_result out;
        memset(&out, 0, sizeof(out));
        /* 事实集由本文件采集后传入（facts 子模块）；采集失败只在内存
         * 耗尽时返回 NULL，此时传 NULL（fact 谓词求值错误、不命中）。 */
        struct fact_set *facts = facts_collect();
        int drc = detect_select(arr, m, facts, &out);
        if (facts) facts_free(facts);
        if (drc != 0) {
            fprintf(stderr, "profile: detect 求值失败\n");
            free(arr);
            return -1;
        }
        free(arr);
        /* deep30 B-P2：白名单不含 generic 时零匹配/歧义回落
         * 白名单首个存在画像，不再串台 generic（Server baked
         * 已去 generic）；无白名单或含 generic 维持老回落。 */
        if ((!out.selected || out.ambiguous) && allow &&
            list_has(allow, n_allow, "generic") < 0) {
            for (int i = 0; i < n_allow && !sel; i++)
                sel = profile_find(allow[i]);
            if (sel)
                fprintf(stderr, "profile: 零匹配/歧义且白名单不含 "
                                "generic，回落白名单画像 %s\n", sel->name);
        }
        cfg_free_list(allow, n_allow);
        g_det_result = out;
        g_have_det_result = 1;
        g_det_evaluated = 1;
        g_ambiguous = out.ambiguous;
        if (out.selected && !out.ambiguous) {
            sel = out.selected;
        } else if (!sel) {
            /* 零匹配或歧义回落 generic（白名单不含 generic 时
             * 已在上回落白名单画像）；模板不存在时为“无 profile”。 */
            sel = profile_find("generic");
        }
    }
    g_selected = sel;

    /* (d) 生效：快照各层 → cfg_reset → 写 profile 展开值 → 重放非 profiles.* 条目
     * → fix_tier 求值。快照只存每键最终值与来源（store 已按层去重），重放
     * 顺序不影响最终值；profile 展开值写在最底层，重放的后层条目可覆盖它
     * （含 [core] fix_tier——模板文件自身不应在 [core] 设 fix_tier，
     * fix_tier 只由 profiles.* 携带，见任务书 (d) 的层顺序；亦含顶层
     * [checks.<id>] fix_tier_override——显式 config 的全局 override 藉此
     * 覆盖 profile 内 override，出厂模板不得在顶层写它以免跨 profile 泄漏）。
     * Critical-1 (d) 重放守卫：来源为 builtin-template 的条目只允许
     * profiles.*（上已跳过）与 fix_tier_defaults.*（档位表，fix_tier
     * 求值需要）；其余段（[core]、顶层 [checks.*]、[linux.*] 等）一律
     * 丢弃并告警——出厂模板层不得向生效配置补写任何全局键，baked 钉值
     * 不可被低层覆盖的第二道防线（第一道是 (a) 步加载前 profiles-only
     * 预检；经预检的模板目录文件本不应触发本守卫，本守卫兜底的是档位
     * 表同级文件与 /zip 回落条目等不走预检的 builtin-template 来源）。
     * D4-P1-2：cwd-template 来源同口径丢弃全局条目（CWD 模板文件过
     * profiles-only 预检，正常不应触发；守卫兜底）。
     * D5-P1-1：env-template 来源同口径丢弃全局条目（env 模板文件同
     * 样过 profiles-only 预检，正常不应触发；守卫兜底）。
     * ambient/baked/explicit 层不受此限（ambient 已由 baked 抑制逻辑
     * 处理，explicit 是操作员显式意图）。 */
    int nent = cfg_entry_count();
    struct layer_snapshot *snap =
        xmalloc((size_t)(nent > 0 ? nent : 1) * sizeof(struct layer_snapshot));
    for (int i = 0; i < nent; i++) {
        snap[i].section = xstrdup(cfg_entry_section(i));
        snap[i].key = xstrdup(cfg_entry_key(i));
        snap[i].value = xstrdup(cfg_entry_value(i));
        snap[i].source = cfg_entry_source(i);
    }
    cfg_reset();
    if (sel) write_effective_profile(sel);
    for (int i = 0; i < nent; i++) {
        if (strncmp(snap[i].section, "profiles.", 9) == 0) continue;
        if (strcmp(snap[i].section, "profile.effective") == 0) continue;
        if ((snap[i].source == CFG_SRC_BUILTIN_TEMPLATE ||
             snap[i].source == CFG_SRC_CWD_TEMPLATE ||
             snap[i].source == CFG_SRC_ENV_TEMPLATE) &&
            strncmp(snap[i].section, "fix_tier_defaults.", 18) != 0) {
            fprintf(stderr, "profile: 丢弃出厂模板层全局条目 [%s] %s"
                            "（模板不得携带全局配置，baked 钉值不受低层覆盖）\n",
                    snap[i].section, snap[i].key);
            continue;
        }
        cfg_set_sourced(snap[i].section, snap[i].key, snap[i].value, snap[i].source);
    }
    for (int i = 0; i < nent; i++) {
        free(snap[i].section);
        free(snap[i].key);
        free(snap[i].value);
    }
    free(snap);
    if (fix_tier_evaluate() != 0) {
        fprintf(stderr, "profile: fix_tier 求值失败\n");
        return -1;
    }
    /* P0-3：运行时 schema 校验（审查报告 §P0-3；实现见
     * schema_validate_runtime，src/core/schema.c）。分层加载完成后对
     * 合并生效配置做与 pack 路径同口径的校验，使非法配置在 scan /
     * show-config / list-checks 等运行时入口也被拒绝，而不再只在
     * pack --validate-only 才被发现。求值输出条目（[profile.effective]
     * 与 [checks.<id>] fix_enabled/fix_tier/fix_tier_source）由校验
     * 入口跳过，合法配置不受影响。
     * 模式开关 [core] schema_validation（strict 默认 / warn 开发兼容，
     * 见 schema.c ENUM_SCHEMA_VALIDATION 注释）：
     *   - 缺省或 strict：校验失败即拒绝加载（返回 -1，调用方退出非 0）；
     *   - warn：只把错误逐条打印到 stderr 并在 show-config 头部计警告
     *     数，不拒绝加载；开关值本身非法（如 maybe）时不认作 warn，
     *     按 strict 拒绝（fail-closed）；
     *   - baked artifact（/zip/ccs-audit.conf 在场）下 warn 不生效，
     *     恒按 strict 拒绝——分发形态必须 fail-closed，开发模式请用
     *     原生二进制。 */
    {
        const char *sv = cfg_get("core", "schema_validation");
        /* deep11 建议 3：warn 只认 explicit/baked 来源，ambient/
         * 模板层不得静默降级校验（baked 在场时另有强制 strict）。 */
        int sv_src = cfg_source_of("core", "schema_validation");
        int warn_mode = sv && strcmp(sv, "warn") == 0 &&
                        (sv_src == CFG_SRC_EXPLICIT || sv_src == CFG_SRC_BAKED);
        if (sv && strcmp(sv, "warn") == 0 && !warn_mode)
            fprintf(stderr, "schema: 警告：schema_validation=warn 来源为 %s，"
                            "只认 explicit/baked，按 strict 处理\n",
                    cfg_source_name(sv_src));
        int allow_warn = !eng_exists("/zip/ccs-audit.conf");
        int nerr = 0, nent2 = 0;
        int vrc = schema_validate_runtime("(merged runtime config)", &nerr, &nent2);
        g_schema_mode = warn_mode ? "warn" : "strict";
        g_schema_entries = nent2;
        if (vrc != 0) {
            if (warn_mode && allow_warn) {
                g_schema_warn_count = nerr;
                g_schema_validated = 1;
                fprintf(stderr, "schema: 警告：运行时配置校验发现 %d 个错误，"
                                "schema_validation=warn（开发模式）仅告警不拒绝；"
                                "strict 模式下将被拒绝\n", nerr);
            } else {
                if (warn_mode && !allow_warn)
                    fprintf(stderr, "schema: baked artifact 下 schema_validation=warn "
                                    "不生效，仍按 strict 拒绝\n");
                fprintf(stderr, "profile: 运行时 schema 校验失败（%d 个错误），拒绝加载\n",
                        nerr);
                return -1;
            }
        } else {
            g_schema_validated = 1;
        }
    }
    return 0;
}

const char *profile_selected_name(void)
{
    return g_selected ? g_selected->name : NULL;
}

/* M2 期望值读取辅助（签名冻结，见 profile.h）：读生效 config 的
 * [profile.effective] checks.<id>.expected_values.<key>。注意 cfg_get
 * 的 key 是整串（含 '.'），与 profile_build_candidates 解析模板时
 * 取 ".expected_values." 之后整段为 evkey 的做法一致，故带点键
 * （如 net.ipv4.tcp_syncookies、/etc/shadow）均可直读。 */
const char *profile_expected_value(const char *check_id, const char *key)
{
    if (!check_id || !*check_id || !key || !*key) return NULL;
    char *k = str_fmt("checks.%s.expected_values.%s", check_id, key);
    const char *v = cfg_get("profile.effective", k);
    free(k);
    /* 空值与未设置等价：cfg_load 会把 `key =` 存为空串，各检查的 EV
     * 消费端一律以 *ev 判有无，此处统一返回 NULL 保持口径一致。 */
    if (v && !*v) return NULL;
    return v;
}

int profile_selected_explicit(void) { return g_explicit; }

int profile_schema_validated(void) { return g_schema_validated; }
int profile_schema_warn_count(void) { return g_schema_warn_count; }
const char *profile_schema_mode(void) { return g_schema_mode; }

const struct profile *profile_selected(void) { return g_selected; }

int profile_selection_ambiguous(void) { return g_ambiguous; }

/* 新发现 2 (b)：scan/report 头部画像行（声明与格式约定见 profile.h）。
 * 只读 g_selected / g_explicit，不另起选择逻辑；来源取选中画像的
 * 定义层（struct profile.source），与 show-config 候选行 source=
 * 用的同一 cfg_source_name()。未选中时名 "(none)"、来源 "-"（与
 * show-config 的 src_name_or_dash 惯例一致）。 */
void profile_print_selected_header(FILE *out)
{
    const struct profile *sel = g_selected;
    fprintf_term(out, "selected_profile: %s (source: %s, explicit: %s)\n",
                 sel ? sel->name : "(none)",
                 sel ? cfg_source_name(sel->source) : "-",
                 g_explicit ? "yes" : "no");
    /* deep11 A-P2-3：detect 求值错误计数进 scan 头部，画像因坏
     * detect 静默回落 generic 时操作员可见。 */
    if (g_det_evaluated && g_have_det_result) {
        int nerr = 0;
        for (int i = 0; i < g_det_result.n_cands; i++)
            for (int j = 0; j < g_det_result.cands[i].n_cond; j++)
                if (g_det_result.cands[i].cond_hit[j] < 0) nerr++;
        if (nerr > 0)
            fprintf_term(out, "detect_errors: %d（画像探测求值错误，详见 show-config）\n",
                         nerr);
    }
}

/* ---- --show-config ---- */

/* 收集 linux+windows+bsd 三表并集的 check id（去重，调用方释放）。 */
static char **collect_all_check_ids(int *n_out)
{
    static const char *const plats[3] = { "linux", "windows", "bsd" };
    char **ids = NULL;
    int n = 0;
    for (int pi = 0; pi < 3; pi++) {
        int cnt = 0;
        const struct check_item *tab = registry_platform_all(plats[pi], &cnt);
        for (int i = 0; i < cnt; i++)
            list_add_unique(&ids, &n, tab[i].id);
    }
    *n_out = n;
    return ids;
}

/* 来源名：无此键（-1）时印 "-"，不印 "?"。 */
static const char *src_name_or_dash(int src)
{
    return src >= 0 ? cfg_source_name(src) : "-";
}

static void print_pred(FILE *out, const struct detect_pred *p, int hit)
{
    const char *kind = p->kind == 0 ? "on_command" : p->kind == 1 ? "on_file" : "fact";
    fprintf_term(out, "%s %s", kind, p->target ? p->target : "");
    if (p->expect) {
        fputs_term(out, " expect=");
        fprint_value_masked(out, p->target, p->expect);
    }
    if (p->expect_regex) {
        fputs_term(out, " expect_regex=");
        fprint_value_masked(out, p->target, p->expect_regex);
    }
    if (p->expect_contains) {
        fputs_term(out, " expect_contains=");
        fprint_value_masked(out, p->target, p->expect_contains);
    }
    if (p->has_expect_exit) fprintf_term(out, " expect_exit=%d", p->expect_exit);
    if (p->has_exists) fprintf_term(out, " exists=%s", p->exists ? "true" : "false");
    /* cond_hit：1=命中、0=未命中、-1=求值错误（-1 绝不印成 hit）。 */
    fprintf_term(out, " -> %s\n", hit == 1 ? "hit" : hit == 0 ? "miss" : "error");
}

void profile_show_config(FILE *out)
{
    fprintf_term(out, "schema_version: v3-m1\n");
#ifndef CCS_BUILD_ID
#define CCS_BUILD_ID "unknown"
#endif
    fprintf_term(out, "build_id: %s\n", CCS_BUILD_ID);
    /* P0-3：运行时 schema 校验结果进 show-config 头部（不只藏在 stderr）：
     * 严格通过、warn 告警（警告数 + strict 下将被拒绝的提示）两种形态；
     * 拒绝时加载已失败、show-config 不会运行，拒绝原因见加载期 stderr。 */
    if (g_schema_validated) {
        if (g_schema_warn_count > 0)
            fprintf_term(out, "schema_validation: warn (mode: warn, %d warnings; "
                         "strict 模式下将被拒绝，详见 stderr)\n", g_schema_warn_count);
        else
            fprintf_term(out, "schema_validation: pass (mode: %s, schema v3-m1, %d entries)\n",
                    g_schema_mode, g_schema_entries);
    } else {
        fprintf_term(out, "schema_validation: not-run\n");
    }
    fprintf_term(out, "selected_profile: %s\n", g_selected ? g_selected->name : "(none)");
    fprintf_term(out, "selected_explicit: %s\n", g_explicit ? "yes" : "no");
    fprintf_term(out, "selection_ambiguous: %s\n", g_ambiguous ? "yes" : "no");
    fprintf_term(out, "candidates: %d\n", g_ncands);
    for (int i = 0; i < g_ncands; i++) {
        const struct profile *c = &g_cands[i];
        fprintf_term(out, "candidate: %s inherits=%s chain_len=%d fix_tier=%s source=%s",
                c->name, c->inherits ? c->inherits : "none",
                profile_chain_len(c), c->fix_tier ? c->fix_tier : "(none)",
                cfg_source_name(c->source));
        if (g_det_evaluated && g_have_det_result) {
            const struct detect_candidate_result *cr = NULL;
            for (int j = 0; j < g_det_result.n_cands; j++) {
                if (g_det_result.cands[j].profile == c) { cr = &g_det_result.cands[j]; break; }
            }
            if (cr) {
                fprintf_term(out, " matched=%s\n", cr->matched ? "yes" : "no");
                for (int j = 0; j < cr->n_cond; j++) {
                    int hit = cr->cond_hit ? cr->cond_hit[j] : 0;
                    if (j < c->n_detect) {
                        fprintf_term(out, "  cond[%d] detect ", j);
                        print_pred(out, &c->detect[j], hit);
                    } else if (j - c->n_detect < c->n_detect_any) {
                        fprintf_term(out, "  cond[%d] detect.any ", j);
                        print_pred(out, &c->detect_any[j - c->n_detect], hit);
                    }
                }
            } else if (strcmp(c->name, "generic") == 0) {
                /* 回落底座不参与 detect 竞选，故无逐条件命中记录。 */
                fputs_term(out, " matched=n/a (fallback: not a detect candidate)\n");
            } else if (!profile_auto_select_eligible(c)) {
                if (c->source == CFG_SRC_CWD_TEMPLATE) {
                    /* D4-P1-2：不可信 CWD 模板来源的画像一律不参选（无论
                     * 有无 detect 条件），只能显式 --profile 选中，此处
                     * 明示原因，避免操作员把“未参选”误读为求值失败。 */
                    fputs_term(out, " matched=n/a (not a detect candidate: cwd-template "
                          "source -- explicit --profile only)\n");
                } else if (c->source == CFG_SRC_ENV_TEMPLATE) {
                    /* D5-P1-1：env 模板来源的画像一律不参选（无论有无
                     * detect 条件），只能显式 --profile 选中，此处明示
                     * 原因，避免操作员把“未参选”误读为求值失败。 */
                    fputs_term(out, " matched=n/a (not a detect candidate: env-template "
                          "source -- explicit --profile only)\n");
                } else {
                    /* 新发现 2 (c)：无 detect 条件的 template 来源 profile
                     * 同样不参选（只能显式 --profile 选中），此处明示原因，
                     * 避免操作员把“未参选”误读为求值失败。 */
                    fputs_term(out, " matched=n/a (not a detect candidate: no detect "
                          "conditions, template source -- explicit --profile only)\n");
                }
            } else {
                fputs_term(out, " matched=(unknown)\n");
            }
        } else {
            fputs_term(out, " detect=not-evaluated\n");
        }
    }
    /* 新发现 2 (d)：生效的画像白名单钉值（仅 baked/显式来源时打印；
     * 无白名单时不打印本行）。 */
    {
        int n_allow = 0;
        char **allow = profile_active_allowlist(&n_allow);
        if (allow) {
            fprintf_term(out, "allowed_profiles (pin, source: %s): ",
                    cfg_source_name(cfg_source_of("core", "allowed_profiles")));
            for (int i = 0; i < n_allow; i++)
                fprintf_term(out, "%s%s", i ? " " : "", allow[i]);
            fputs_term(out, "\n");
            cfg_free_list(allow, n_allow);
        }
    }
    if (g_selected) {
        fprintf_term(out, "inherits_chain: %s", g_selected->name);
        const struct profile *cur = g_selected;
        for (int guard = 0; cur && cur->inherits && guard <= g_ncands; guard++) {
            cur = profile_find(cur->inherits);
            if (!cur) break;
            fprintf_term(out, " <- %s", cur->name);
        }
        fputs_term(out, "\n");
        const char *ft = cfg_get("core", "fix_tier");
        int ftsrc = cfg_source_of("core", "fix_tier");
        if (!ft) ft = g_selected->fix_tier;
        if (ftsrc < 0) ftsrc = g_selected->source;
        fprintf_term(out, "fix_tier: %s (source: %s)\n", ft ? ft : "(none)",
                cfg_source_name(ftsrc));
        const char *en = cfg_get("profile.effective", "enabled_checks");
        const char *dis = cfg_get("profile.effective", "disabled_checks");
        fprintf_term(out, "effective_enabled_checks: %s (source: %s)\n",
                en ? en : "", src_name_or_dash(cfg_source_of("profile.effective", "enabled_checks")));
        fprintf_term(out, "effective_disabled_checks: %s (source: %s)\n",
                dis ? dis : "", src_name_or_dash(cfg_source_of("profile.effective", "disabled_checks")));
        fprintf_term(out, "expected_values:\n");
        for (int i = 0; i < g_selected->n_ev; i++) {
            char *k = str_fmt("checks.%s.expected_values.%s",
                              g_selected->ev_check[i], g_selected->ev_key[i]);
            fprintf_term(out, "  %s = ", k);
            fprint_value_masked(out, k, g_selected->ev_val[i]);
            fprintf_term(out, " (source: %s)\n",
                    src_name_or_dash(cfg_source_of("profile.effective", k)));
            free(k);
        }
        fprintf_term(out, "scenario_prompts:\n");
        for (int i = 0; i < g_selected->n_sp; i++) {
            char *k = str_fmt("scenario_prompts.%s", g_selected->sp_id[i]);
            fprintf_term(out, "  %s = ", k);
            fprint_value_masked(out, k, g_selected->sp_text[i]);
            fprintf_term(out, " (source: %s)\n",
                    src_name_or_dash(cfg_source_of("profile.effective", k)));
            free(k);
        }
        /* profile 内 fix_tier_override：只对选中本 profile 生效，来源
         * 标注为 profile 名（层来源另见逐项 fix_tier_source）。 */
        fprintf_term(out, "fix_tier_overrides:\n");
        if (g_selected->n_ov == 0) {
            fprintf_term(out, "  (none)\n");
        }
        for (int i = 0; i < g_selected->n_ov; i++) {
            fprintf_term(out, "  checks.%s.fix_tier_override = %s (source: %s)\n",
                    g_selected->ov_check[i], g_selected->ov_val[i],
                    g_selected->name);
        }
    }
    /* 逐项 fix_tier / fix_enabled / fix_tier_source（读生效 config）。 */
    int nids = 0;
    char **ids = collect_all_check_ids(&nids);
    fprintf_term(out, "checks:\n");
    for (int i = 0; i < nids; i++) {
        char *sec = str_fmt("checks.%s", ids[i]);
        const char *fe = cfg_get(sec, "fix_enabled");
        int fe_src = cfg_source_of(sec, "fix_enabled");
        const char *ft = cfg_get(sec, "fix_tier");
        int ft_src = cfg_source_of(sec, "fix_tier");
        if (!ft) {
            ft = cfg_get(sec, "fix_tier_override");
            ft_src = cfg_source_of(sec, "fix_tier_override");
        }
        int src = fe_src >= 0 ? fe_src : ft_src;
        fprintf_term(out, "  %s: fix_tier=%s fix_enabled=%s fix_tier_source=%s\n",
                ids[i], ft ? ft : "-",
                fe ? fe : "-",
                src >= 0 ? cfg_source_name(src) : "-");
        free(sec);
    }
    for (int i = 0; i < nids; i++) free(ids[i]);
    free(ids);
    const char *core_dis = cfg_get("core", "disabled_checks");
    fprintf_term(out, "disabled_checks (core): %s (source: %s)\n",
            core_dis ? core_dis : "",
            src_name_or_dash(cfg_source_of("core", "disabled_checks")));
    const char *dismissed = cfg_get("overrides", "dismissed");
    const char *excluded = cfg_get("overrides", "excluded");
    const char *overridden = cfg_get("overrides", "overridden");
    fprintf_term(out, "dismissed: %s (source: %s)\n",
            dismissed ? dismissed : "(none)",
            src_name_or_dash(cfg_source_of("overrides", "dismissed")));
    fprintf_term(out, "excluded: %s (source: %s)\n",
            excluded ? excluded : "(none)",
            src_name_or_dash(cfg_source_of("overrides", "excluded")));
    fprintf_term(out, "overridden: %s (source: %s)\n",
            overridden ? overridden : "(none)",
            src_name_or_dash(cfg_source_of("overrides", "overridden")));
    /* deep28 A-P2-6：show-config 打印 scenario 声明值原文，
     * 并明示 EV 覆盖/豁免口径（旧口径只打印 baked EV，
     * 现场误读 scenario 未生效或豁免不存在）。 */
    {
        int nsk = 0;
        char **sk = cfg_list_keys("scenario", &nsk);
        fprintf_term(out, "scenario:\n");
        if (!sk || nsk == 0)
            fprintf_term(out, "  (none: 未注入 scenario，baked/profile EV 预声明生效)\n");
        for (int i = 0; i < nsk; i++) {
            const char *v = cfg_get("scenario", sk[i]);
            fprintf_term(out, "  %s = ", sk[i]);
            fprint_value_masked(out, sk[i], v ? v : "");
            fprintf_term(out, " (source: %s)\n",
                    src_name_or_dash(cfg_source_of("scenario", sk[i])));
        }
        if (sk && nsk > 0)
            fprintf_term(out, "  note: scenario 基线覆盖 baked EV 正向声明"
                         "（required_services/required_software/账户面）；"
                         "baked 保护性豁免（allowed_packages/apache2/SSH "
                         "端口）靠省略关不掉，禁用须写 prohibited_items，"
                         "生效豁免见 scenario_baseline WARN\n");
        cfg_free_list(sk, nsk);
    }
}

/* ---- 与 detect / fix_tier / facts 子模块的接口假设（交接备忘） ----
 * 1. detect_select(const struct profile **cands, int n_cands,
 *    const struct fact_set *facts, struct detect_select_result *out)：
 *    事实集由本文件经 facts_collect() 采集后传入；out 由调用方
 *    （本文件）持有，旧结果须先经 detect_select_result_free 释放。
 *    匹配语义以 detect 子模块为准：顶层 detect 全命中且 detect.any
 *    至少一命中（无 any 条件时只看顶层）；无 detect 条件的 profile
 *    在真实实现中为空 AND 取真（恒命中）；多匹配取继承链最长，链长
 *    并列为歧义（selected=NULL, ambiguous=1）；cond_hit 取值
 *    1=命中 / 0=未命中 / -1=求值错误。
 * 2. detect_select_result_free(struct detect_select_result *) 只释放 cands
 *    数组与各 cond_hit 数组，不释放其指向的 struct profile。
 * 3. fix_tier_evaluate(void)：0=成功并已填入各 [checks.<id>] fix_enabled，
 *    非 0=求值失败，profile_load_all 据此返回 -1。
 * 4. 未决冲突（需协调员对齐，见 M1 交接报告）：fix_tier.h 把
 *    cfg_set_sourced 的第 4 参数声明为 const char *（来源名），而
 *    config.h（本文件）按任务书定义为 int（enum cfg_source）；两者
 *    同名不同型，同时包含即编译错误，分开编译即静默 ABI 错配。
 *    建议统一为 int：fix_tier.c 内已有 source_name(int) 做码→名
 *    转换，调用处改传来源码即可。
 * 5. detect.h / fix_tier.h / facts.h 由对应子模块所有；本文件只依赖
 *    上述签名，不解释 struct fact_set 的布局。
 */
