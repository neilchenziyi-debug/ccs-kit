/* fix_tier.c — M1 fix_tier 预求值（设计 v3-design.md §3.14、§4.1）。
 *
 * 只做 config 求值，不碰引擎/vendor：读 [core] fix_tier、
 * fix_tier_defaults.* 与 [checks.<id>] fix_tier_override，
 * 把每个已知检查项的 fix_enabled / fix_tier / fix_tier_source
 * 写入生效 config。引擎只读求值后的 fix_enabled。
 *
 * 求值规则（id 全集 = linux+windows+bsd 三表并集）：
 *  1. override == audit-only → fix_enabled=0，归属 audit-only；
 *  2. override 为某档位 T → fix_enabled = (选中档位 ⊇ T)，归属 T；
 *  3. 否则取不高于选中档位的最高档位中声明过该 id 的 fix_enabled；
 *     高于选中档位才声明过 → fix_enabled=0；
 *     任何档位都未声明过 → 缺省 fix_enabled=0，归属 base，来源
 *     builtin-template（fail-closed，D4-P1-6：未声明即禁用；出厂表
 *     configs/fix_tier_defaults.conf 须显式声明每一个有意启用的项，
 *     漏声明的项默认不修复，拼写错误不再默默放行）。
 * 归属档位（defaults 分支）是项的固有属性，与选中档位无关：
 * 取该项有效启用值首次为 1 的最低档位（opening tier）；从不在
 * 任何档位启用则取声明过它的最高档位；无声明则为 base。
 * 这样 base=0、full=1 的项在任何选中档位下都归属 full（而不是
 * 在 cp-core 下被说成归属 base），与“调整归属档位即调整开放档位”
 * 的设计语义一致。来源则始终取决定当前 fix_enabled 值的那一层
 * 条目（见规则 4），与归属档位解耦。
 * 来源取声明它的那一层条目的来源（cfg_source_of）；无声明时为
 * builtin-template。
 *
 * 校验（任一失败返回 -1 且不写任何结果）：
 *  a. includes 链必须是 none→base→cp-core→cp-aggressive→full；
 *     任何覆写导致链断裂/成环/跳级都拒绝；
 *  b. 四档生效启用集逐档校验后档 ⊇ 前档：闭包内某档对某 check 无
 *     数据按未启用（0）计；违反时写 stderr 说明是哪个检查项在
 *     哪两档之间破坏了包含；
 *  c. defaults 表/override 里出现未知 check id、非法档位值、
 *     非 0/1 的 fix_enabled 值，都拒绝（D4-P1-6：defaults 表未知 id
 *     与 override 段同口径硬拒绝——出厂表曾含 M2-M5 前瞻 id 而只警告
 *     跳过，现全部前瞻 id 均已在注册表落地，拼写错误必须 loud fail，
 *     不得再静默跳过）。
 * 注意：override 本身不可能破坏包含（override=T 时启用集随选中
 * 档位单调），故包含校验只针对 defaults 表的闭包。
 */
#include "fix_tier.h"

#include "config.h"
#include "registry.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const k_tier_names[4] = {
    "base", "cp-core", "cp-aggressive", "full"
};

/* D4-P1-2：与 cfg_source_name() 的规范名一一对应；新增
 * CFG_SRC_CWD_TEMPLATE（=6，"cwd-template"）。
 * D5-P1-1：新增 CFG_SRC_ENV_TEMPLATE（=7，"env-template"）——
 * env 模板画像的 fix_tier_source 须能写回该名，否则 source_code
 * 返回 -1，显式 --profile 选中 env 画像时 fix_tier 求值失败。 */
static const char *const k_source_names[8] = {
    "builtin-template", "config", "baked", "explicit", "CLI", "override",
    "cwd-template", "env-template"
};

/* 上一次 fix_tier_evaluate() 是否成功。失败（或从未求值）时查询函数
 * 一律返回 -1，不让调用方读到过期/半份结果。 */
static int g_evaluated = 0;

int fix_tier_parse(const char *s)
{
    int i;
    if (!s) return -1;
    for (i = 0; i < 4; i++)
        if (strcmp(s, k_tier_names[i]) == 0) return i;
    return -1;
}

const char *fix_tier_name(int tier)
{
    if (tier < 0 || tier > 3) return NULL;
    return k_tier_names[tier];
}

int fix_tier_includes_ok(int tier, int lower)
{
    if (tier < 0 || tier > 3 || lower < 0 || lower > 3) return 0;
    return tier >= lower;
}

/* 来源码 → 来源名；未知码返回 NULL（调用方按校验失败处理）。 */
static const char *source_name(int code)
{
    if (code < 0 || code > 7) return NULL;
    return k_source_names[code];
}

/* 来源名 → 来源码（写回 cfg_set_sourced 用；非法名返回 -1）。
 * 与 cfg_source_name() 的规范名一一对应（CLI 大写）。 */
static int source_code(const char *name)
{
    int i;
    if (!name) return -1;
    for (i = 0; i < 8; i++)
        if (strcmp(name, k_source_names[i]) == 0) return i;
    return -1;
}

/* 已知检查项：在三表并集中。registry_check_unique_ids() 保证跨表
 * 无重复 id（同名跨表出现属自检失败项），此处仍按并集处理。 */
static int known_id(const char *id)
{
    static const char *const plats[3] = { "linux", "windows", "bsd" };
    int p;
    if (!id) return 0;
    for (p = 0; p < 3; p++) {
        int n = 0, i;
        const struct check_item *tab = registry_platform_all(plats[p], &n);
        for (i = 0; i < n; i++)
            if (strcmp(tab[i].id, id) == 0) return 1;
    }
    return 0;
}

/* 收集 id 全集（去重）。返回 malloc'd 数组，*n_out 为个数；失败返回 NULL。 */
static char **collect_known_ids(int *n_out)
{
    static const char *const plats[3] = { "linux", "windows", "bsd" };
    char **ids = NULL;
    int n = 0, cap = 0, p;
    *n_out = 0;
    for (p = 0; p < 3; p++) {
        int tn = 0, i;
        const struct check_item *tab = registry_platform_all(plats[p], &tn);
        for (i = 0; i < tn; i++) {
            int j, dup = 0;
            for (j = 0; j < n; j++)
                if (strcmp(ids[j], tab[i].id) == 0) { dup = 1; break; }
            if (dup) continue;
            if (n == cap) {
                cap = cap ? cap * 2 : 64;
                ids = xrealloc(ids, (size_t)cap * sizeof(char *));
            }
            ids[n++] = xstrdup(tab[i].id);
        }
    }
    *n_out = n;
    return ids;
}

static void free_ids(char **ids, int n)
{
    int i;
    if (!ids) return;
    for (i = 0; i < n; i++) free(ids[i]);
    free(ids);
}

static int id_index(char **ids, int n, const char *id)
{
    int i;
    for (i = 0; i < n; i++)
        if (strcmp(ids[i], id) == 0) return i;
    return -1;
}

/* 解析 defaults 表键 "checks.<id>.fix_enabled"：成功时把 id 拷入
 * id_out（长于缓冲则失败），返回 0；形状不对返回 -1。 */
static int parse_defaults_key(const char *key, char *id_out, size_t id_cap)
{
    static const char prefix[] = "checks.";
    static const char suffix[] = ".fix_enabled";
    size_t klen, plen = sizeof(prefix) - 1, slen = sizeof(suffix) - 1;
    size_t midlen;
    if (!key) return -1;
    klen = strlen(key);
    if (klen <= plen + slen) return -1;
    if (strncmp(key, prefix, plen) != 0) return -1;
    if (strcmp(key + klen - slen, suffix) != 0) return -1;
    midlen = klen - plen - slen;
    if (midlen == 0 || midlen >= id_cap) return -1;
    if (memchr(key + plen, '.', midlen) != NULL) return -1; /* id 内不得含 '.' */
    memcpy(id_out, key + plen, midlen);
    id_out[midlen] = '\0';
    return 0;
}

/* 每项的求值结果（先全算好，再统一写，避免半份写入）。 */
struct tier_result {
    int enabled;          /* 0 或 1 */
    const char *tier;     /* 档位名或 "audit-only"（指向静态串） */
    const char *source;   /* 来源名（指向静态串） */
};

int fix_tier_evaluate(void)
{
    const char *sel;
    int selected = FIX_TIER_BASE;
    int includes[4];
    char **ids = NULL;
    int nids = 0;
    /* decl_present[t * nids + i] / decl_value[...]: defaults 表声明。 */
    unsigned char *decl_present = NULL;
    unsigned char *decl_value = NULL;
    /* override_kind[i]: 0=无，1=audit-only，2=某档位；override_tier[i] 为档位。 */
    unsigned char *override_kind = NULL;
    int *override_tier = NULL;
    struct tier_result *results = NULL;
    int rc = -1; /* 校验失败时保持 -1；全部通过后置 0 */
    int t, i;

    g_evaluated = 0;

    /* ---- 1. 选中档位：无显式档位时缺省 base ---- */
    sel = cfg_get("core", "fix_tier");
    if (sel) {
        selected = fix_tier_parse(sel);
        if (selected < 0) {
            fprintf(stderr, "fix_tier: [core] fix_tier = \"%s\" 非法，"
                            "须为 base|cp-core|cp-aggressive|full\n", sel);
            goto done;
        }
    }

    /* ---- 2. includes 链：缺失按默认链；必须是严格线性链 ---- */
    for (t = 0; t < 4; t++) {
        char section[64];
        const char *v;
        snprintf(section, sizeof(section), "fix_tier_defaults.%s", k_tier_names[t]);
        v = cfg_get(section, "includes");
        if (!v) {
            includes[t] = (t == 0) ? -1 : t - 1;
        } else if (strcmp(v, "none") == 0) {
            includes[t] = -1;
        } else {
            includes[t] = fix_tier_parse(v);
            if (includes[t] < 0) {
                fprintf(stderr, "fix_tier: [%s] includes = \"%s\" 非法，"
                                "须为 none|base|cp-core|cp-aggressive|full\n",
                        section, v);
                goto done;
            }
        }
    }
    if (includes[0] != -1) {
        fprintf(stderr, "fix_tier: includes 链断裂：base.includes 须为 none，"
                        "当前为 %s\n", k_tier_names[includes[0]]);
        goto done;
    }
    for (t = 1; t < 4; t++) {
        if (includes[t] != t - 1) {
            fprintf(stderr, "fix_tier: includes 链断裂：%s.includes 须为 %s，"
                            "当前为 %s\n",
                    k_tier_names[t], k_tier_names[t - 1],
                    includes[t] < 0 ? "none" : k_tier_names[includes[t]]);
            goto done;
        }
    }

    /* ---- 3. id 全集 ---- */
    ids = collect_known_ids(&nids);
    if (!ids || nids <= 0) {
        fprintf(stderr, "fix_tier: 检查项全集为空，无法求值\n");
        goto done;
    }
    decl_present = xmalloc((size_t)4 * (size_t)nids * sizeof(unsigned char));
    decl_value = xmalloc((size_t)4 * (size_t)nids * sizeof(unsigned char));
    memset(decl_present, 0, (size_t)4 * (size_t)nids);
    memset(decl_value, 0, (size_t)4 * (size_t)nids);
    override_kind = xmalloc((size_t)nids * sizeof(unsigned char));
    override_tier = xmalloc((size_t)nids * sizeof(int));
    memset(override_kind, 0, (size_t)nids);
    for (i = 0; i < nids; i++) override_tier[i] = -1;
    results = xmalloc((size_t)nids * sizeof(struct tier_result));

    /* ---- 4. 读 defaults 表：未知键 / 非 0/1 值 / 未知 id 都拒绝
     * （D4-P1-6：与 override 段未知 id 硬拒绝同口径；出厂表的前瞻 id
     * 均已在注册表落地，拼写错误不得再静默跳过）---- */
    for (t = 0; t < 4; t++) {
        char section[64];
        char **keys = NULL;
        int nkeys = 0, k;
        snprintf(section, sizeof(section), "fix_tier_defaults.%s", k_tier_names[t]);
        keys = cfg_list_keys(section, &nkeys);
        if (!keys) continue;
        for (k = 0; k < nkeys; k++) {
            const char *key = keys[k];
            char idbuf[128];
            int idx;
            const char *v;
            if (strcmp(key, "includes") == 0) continue;
            if (parse_defaults_key(key, idbuf, sizeof(idbuf)) != 0) {
                fprintf(stderr, "fix_tier: [%s] 含未知键 \"%s\"，"
                                "只允许 includes 与 checks.<id>.fix_enabled\n",
                        section, key);
                cfg_free_list(keys, nkeys);
                goto done;
            }
            idx = id_index(ids, nids, idbuf);
            if (idx < 0) {
                fprintf(stderr, "fix_tier: [%s] %s 引用未知检查项 \"%s\"，"
                                "拒绝求值（与 override 段未知 id 同口径；"
                                "拼写错误不得静默跳过）\n",
                        section, key, idbuf);
                cfg_free_list(keys, nkeys);
                goto done;
            }
            v = cfg_get(section, key);
            if (!v || (strcmp(v, "0") != 0 && strcmp(v, "1") != 0)) {
                fprintf(stderr, "fix_tier: [%s] %s = \"%s\" 非法，须为 0|1\n",
                        section, key, v ? v : "(null)");
                cfg_free_list(keys, nkeys);
                goto done;
            }
            decl_present[(size_t)t * (size_t)nids + (size_t)idx] = 1;
            decl_value[(size_t)t * (size_t)nids + (size_t)idx] =
                (unsigned char)(v[0] == '1' ? 1 : 0);
        }
        cfg_free_list(keys, nkeys);
    }

    /* ---- 5. 读 override：未知 id / 非法值都拒绝 ----
     * 扫描顺序先 defaults 表、后 override 段（见函数头注释）。 */
    {
        char **sections = NULL;
        int nsec = 0, s;
        sections = cfg_list_sections(&nsec);
        if (sections) {
            for (s = 0; s < nsec; s++) {
                const char *secname = sections[s];
                const char *id;
                int idx;
                const char *ov;
                if (strncmp(secname, "checks.", 7) != 0) continue;
                id = secname + 7;
                if (*id == '\0' || strchr(id, '.') != NULL) {
                    fprintf(stderr, "fix_tier: 段 [%s] 不是合法的 checks.<id> 段\n",
                            secname);
                    cfg_free_list(sections, nsec);
                    goto done;
                }
                idx = id_index(ids, nids, id);
                if (idx < 0) {
                    fprintf(stderr, "fix_tier: [%s] 引用未知检查项 \"%s\"\n",
                            secname, id);
                    cfg_free_list(sections, nsec);
                    goto done;
                }
                ov = cfg_get(secname, "fix_tier_override");
                if (!ov) continue; /* 该段无 override：fix_enabled 等输出键不算输入 */
                if (strcmp(ov, "audit-only") == 0) {
                    override_kind[idx] = 1;
                } else {
                    int ot = fix_tier_parse(ov);
                    if (ot < 0) {
                        fprintf(stderr, "fix_tier: [%s] fix_tier_override = \"%s\" 非法，"
                                        "须为 base|cp-core|cp-aggressive|full|audit-only\n",
                                secname, ov);
                        cfg_free_list(sections, nsec);
                        goto done;
                    }
                    override_kind[idx] = 2;
                    override_tier[idx] = ot;
                }
            }
            cfg_free_list(sections, nsec);
        }
    }

    /* ---- 6. 严格包含校验：逐档比较生效启用集 ----
     * eff[t][i]：本档声明优先，否则沿 includes 链继承；无数据按未启用（0）。
     * （未在任何档声明的项在最终求值时同样按缺省 fix_enabled=0 处理，
     * 校验阶段仍按 0 计，与 fail-closed 缺省一致。） */
    for (t = 1; t < 4; t++) {
        for (i = 0; i < nids; i++) {
            /* 有效值 = 不高于该档的最高声明档的值；无声明按未启用（0）。
             * includes 链已校验为严格线性，故沿档位向上取最高声明即可。 */
            int lo_eff = 0, hi_eff = 0, tt;
            for (tt = 0; tt <= t - 1; tt++)
                if (decl_present[(size_t)tt * (size_t)nids + (size_t)i])
                    lo_eff = decl_value[(size_t)tt * (size_t)nids + (size_t)i];
            for (tt = 0; tt <= t; tt++)
                if (decl_present[(size_t)tt * (size_t)nids + (size_t)i])
                    hi_eff = decl_value[(size_t)tt * (size_t)nids + (size_t)i];
            if (lo_eff == 1 && hi_eff == 0) {
                fprintf(stderr, "fix_tier: 严格包含被破坏：检查项 \"%s\" 在 %s 档启用、"
                                "%s 档禁用（%s ⊉ %s）\n",
                        ids[i], k_tier_names[t - 1], k_tier_names[t],
                        k_tier_names[t], k_tier_names[t - 1]);
                goto done;
            }
        }
    }

    /* ---- 7. 逐项求值（只算不写）---- */
    for (i = 0; i < nids; i++) {
        if (override_kind[i] == 1) {
            const char *src;
            char secname[256];
            snprintf(secname, sizeof(secname), "checks.%s", ids[i]);
            src = source_name(cfg_source_of(secname, "fix_tier_override"));
            if (!src) {
                fprintf(stderr, "fix_tier: [%s] fix_tier_override 来源码未知\n", secname);
                goto done;
            }
            results[i].enabled = 0;
            results[i].tier = "audit-only";
            results[i].source = src;
        } else if (override_kind[i] == 2) {
            const char *src;
            char secname[256];
            int ot = override_tier[i];
            snprintf(secname, sizeof(secname), "checks.%s", ids[i]);
            src = source_name(cfg_source_of(secname, "fix_tier_override"));
            if (!src) {
                fprintf(stderr, "fix_tier: [%s] fix_tier_override 来源码未知\n", secname);
                goto done;
            }
            results[i].enabled = fix_tier_includes_ok(selected, ot) ? 1 : 0;
            results[i].tier = k_tier_names[ot];
            results[i].source = src;
        } else {
            int d, found = -1, above = -1;
            int opening = -1, highest_decl = -1, tt;
            /* 归属档位：有效值首次为 1 的最低档；从不启用取最高声明档。 */
            for (d = 0; d < 4; d++) {
                int eff = 0;
                for (tt = 0; tt <= d; tt++)
                    if (decl_present[(size_t)tt * (size_t)nids + (size_t)i])
                        eff = decl_value[(size_t)tt * (size_t)nids + (size_t)i] ? 1 : 0;
                if (eff == 1 && opening < 0) opening = d;
                if (decl_present[(size_t)d * (size_t)nids + (size_t)i]) highest_decl = d;
            }
            results[i].tier = opening >= 0
                ? k_tier_names[opening]
                : (highest_decl >= 0 ? k_tier_names[highest_decl] : "base");
            for (d = selected; d >= 0; d--)
                if (decl_present[(size_t)d * (size_t)nids + (size_t)i]) { found = d; break; }
            if (found >= 0) {
                const char *src;
                char secname[64];
                char *key;
                snprintf(secname, sizeof(secname), "fix_tier_defaults.%s",
                         k_tier_names[found]);
                key = str_fmt("checks.%s.fix_enabled", ids[i]);
                src = source_name(cfg_source_of(secname, key));
                free(key);
                if (!src) {
                    fprintf(stderr, "fix_tier: [%s] checks.%s.fix_enabled 来源码未知\n",
                            secname, ids[i]);
                    goto done;
                }
                results[i].enabled =
                    decl_value[(size_t)found * (size_t)nids + (size_t)i] ? 1 : 0;
                results[i].source = src;
            } else {
                for (d = selected + 1; d < 4; d++)
                    if (decl_present[(size_t)d * (size_t)nids + (size_t)i]) { above = d; break; }
                if (above >= 0) {
                    const char *src;
                    char secname[64];
                    char *key;
                    snprintf(secname, sizeof(secname), "fix_tier_defaults.%s",
                             k_tier_names[above]);
                    key = str_fmt("checks.%s.fix_enabled", ids[i]);
                    src = source_name(cfg_source_of(secname, key));
                    free(key);
                    if (!src) {
                        fprintf(stderr, "fix_tier: [%s] checks.%s.fix_enabled 来源码未知\n",
                                secname, ids[i]);
                        goto done;
                    }
                    results[i].enabled = 0;
                    results[i].source = src;
                } else {
                    /* D4-P1-6 fail-closed：任何档位都未声明过 → 禁用。
                     * 来源仍记 builtin-template（内置缺省策略），归属 base。 */
                    results[i].enabled = 0;
                    results[i].source = "builtin-template";
                }
            }
        }
    }

    /* ---- 8. 统一写生效 config（校验已全部通过）----
     * cfg_set_sourced 取 int 来源码；fix_tier_source 的值写规范来源名。 */
    for (i = 0; i < nids; i++) {
        char secname[256];
        int scode = source_code(results[i].source);
        if (scode < 0) {
            fprintf(stderr, "fix_tier: checks.%s 来源名未知：%s\n",
                    ids[i], results[i].source ? results[i].source : "(null)");
            goto done;
        }
        snprintf(secname, sizeof(secname), "checks.%s", ids[i]);
        cfg_set_sourced(secname, "fix_enabled",
                        results[i].enabled ? "1" : "0", scode);
        cfg_set_sourced(secname, "fix_tier", results[i].tier, scode);
        cfg_set_sourced(secname, "fix_tier_source", results[i].source, scode);
    }
    g_evaluated = 1;
    rc = 0;

done:
    free(results);
    free(override_tier);
    free(override_kind);
    free(decl_value);
    free(decl_present);
    free_ids(ids, nids);
    if (rc != 0) g_evaluated = 0;
    return rc;
}

int fix_tier_check_enabled(const char *check_id)
{
    char secname[256];
    const char *v;
    if (!g_evaluated || !check_id || !known_id(check_id)) return -1;
    snprintf(secname, sizeof(secname), "checks.%s", check_id);
    v = cfg_get(secname, "fix_enabled");
    if (!v) return -1;
    if (strcmp(v, "1") == 0) return 1;
    if (strcmp(v, "0") == 0) return 0;
    return -1;
}

int fix_tier_check_tier(const char *check_id)
{
    char secname[256];
    const char *v;
    if (!g_evaluated || !check_id || !known_id(check_id)) return -1;
    snprintf(secname, sizeof(secname), "checks.%s", check_id);
    v = cfg_get(secname, "fix_tier");
    if (!v) return -1;
    if (strcmp(v, "audit-only") == 0) return FIX_TIER_AUDIT_ONLY;
    return fix_tier_parse(v);
}
