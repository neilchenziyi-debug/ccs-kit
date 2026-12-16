/* guesser.c — 自动 Guesser 实现（v3 M4-B3，设计文档 §3.13）。
 * 只做候选排序：输入为 forensics 收集器的机读条目快照与 timeline
 * --cluster 输出；输出为按 pattern 分组的有序候选列表（pattern /
 * candidate / confidence / evidence 三要素）。置信度只用于排序，
 * 文案中不得出现“正确答案概率”一类表述。本文件不写任何文件、不改
 * 系统、不访问 scoring service；唯一 I/O 是读探测数据与写 stdout。
 */
#include "guesser.h"

#include "../util.h"
#include "../config.h"
#include "../engine/engine.h"
#include "forensics.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>

/* ---- pattern 静态表（§3.13 的 6 个 + 新增第 7 个“出题人埋点文件清单”） ---- */

static const struct guesser_pattern_def k_patterns[] = {
    { "recent_modified_file", "最近被修改的文件", "timeline",
      "mtime/ctime 新近度、用户目录相关性、异常扩展名" },
    { "planted_files_cluster", "出题人埋点文件清单", "timeline ctime/mtime 聚类",
      "峰值窗内、偏离安装时间程度、时间集中度" },
    { "unauthorized_user", "攻击者添加的用户", "users + scenario 授权用户",
      "不在授权集、UID/组异常、登录痕迹、home 创建时间" },
    { "malicious_media", "恶意/禁止媒体文件路径", "find-media",
      "后缀与 magic 不一致、隐藏路径、媒体类型" },
    { "backdoor_persistence", "后门或持久化命令", "startup + procs",
      "触发方式、监听后门特征、二进制路径异常；M5 deep 跨证据加分：同一对象"
      "（路径 basename）在 ≥3 类证据（timeline/users/startup/procs/logs/browser/"
      "find-media）中出现 +0.15，≥4 类 +0.25（替代 +0.15）；另有 startup↔procs"
      " 同路径 +0.30、procs listen= +0.20；fileless 标记（frombase64string/"
      "encodedcommand/downloadstring/downloadfile/invoke-expression/iex/mshta/"
      "rundll32/wscript/cscript/bitsadmin/certutil/regsvr32/webclient）计入可疑命令标记 +0.40" },
    { "decoded_message", "编码消息明文", "decode",
      "解码链长度、可读字符比例、字典/题型关键词命中" },
    { "browser_download", "浏览器下载可疑文件", "browser + find-media",
      "下载时间、文件是否仍存在、扩展名/路径风险" },
};

const struct guesser_pattern_def *guesser_patterns(int *n_out)
{
    if (n_out) *n_out = (int)(sizeof(k_patterns) / sizeof(k_patterns[0]));
    return k_patterns;
}

/* ---- config 覆写（权重与停用；完整 schema 声明留给 M6） ---- */

static int g_cfg_loaded = 0;
static int g_cfg_broken = 0;

/* P2-6 同类：配置解析失败 fail-closed——清空部分条目，权重/停用
 * 回落默认，不让坏了一半的配置按一半生效。 */
static void gr_ensure_config(void)
{
    if (g_cfg_loaded) return;
    g_cfg_loaded = 1;
    if (cfg_load_default_search(NULL) < 0) {
        cfg_reset();
        g_cfg_broken = 1;
        fprintf(stderr, "guesser：配置文件解析失败，已清空部分条目，"
                        "权重/停用回落默认（fail-closed）\n");
    }
}

double guesser_pattern_weight(const char *id)
{
    if (!id || !*id) return 1.0;
    char *key = str_fmt("%s.weight", id);
    const char *v = cfg_get("guesser", key);
    free(key);
    if (!v || !*v) return 1.0;
    char *end = NULL;
    double w = strtod(v, &end);
    /* C-P2-5（deep10）：NaN/inf 回落默认权重（纵深：schema 已拒，
     * 此处防配置未经 schema 直达）。 */
    if (!end || *end != '\0' || !isfinite(w)) return 1.0;
    if (w < 0.0) w = 0.0;
    if (w > 2.0) w = 2.0;
    return w;
}

int guesser_pattern_enabled(const char *id)
{
    if (!id || !*id) return 1;
    char *key = str_fmt("%s.enabled", id);
    int en = cfg_get_bool("guesser", key, 1);
    free(key);
    return en;
}

/* deep12 建议：weight=0 视同停用（不再列 confidence 0.000 候选）。 */
static int gr_pattern_active(const char *id)
{
    return guesser_pattern_enabled(id) && guesser_pattern_weight(id) > 0.0;
}

/* ---- 候选表 ---- */

struct gr_cand {
    char *candidate;
    double confidence;
    double raw_conf; /* D11-P2-20：权重前置信度（饱和排序次键） */
    struct sbuf ev; /* 证据行（每行以 "\n" 分隔，不含末尾换行） */
    int n_ev;
};

struct gr_list {
    struct gr_cand *v;
    int n, cap;
    int total; /* D-P2-2：limit 截断前候选总数 */
    /* C-P2-3（deep10）：candidate->下标哈希索引（开放寻址，
     * 存 idx+1）。gr_add 旧实现逐条线性 strcmp 去重，候选多时
     * 二次。gr_sort 重排后索引失效，但排序后不再 gr_add。 */
    int *index;
    int index_cap;
};

static void gr_list_free(struct gr_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].candidate);
        sb_free(&l->v[i].ev);
    }
    free(l->v);
    free(l->index);
    l->v = NULL;
    l->index = NULL;
    l->n = l->cap = l->index_cap = 0;
}

/* 建议10：候选哈希抗洪水——进程级随机种子 + FNV-1a +
 * splitmix64 finalizer，预构造 djb2 碰撞串不再能把开放寻址
 * 退化成线性探测。 */
static uint64_t gr_hash_str(const char *s)
{
    static uint64_t seed = 0;
    if (!seed) {
        seed = (uint64_t)time(NULL) * 2654435761ull ^
               (uint64_t)getpid() * 40503ull ^
               (uint64_t)(uintptr_t)&seed;
        if (!seed) seed = 0x9e3779b97f4a7c15ull;
    }
    uint64_t h = 1469598103934665603ull ^ seed;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++) {
        h ^= *q;
        h *= 1099511628211ull;
    }
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ull;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebull;
    h ^= h >> 31;
    return h;
}
static int gr_list_find(struct gr_list *l, const char *candidate)
{
    if (!l->index_cap) return -1;
    size_t j = gr_hash_str(candidate) & (size_t)(l->index_cap - 1);
    while (l->index[j]) {
        int idx = l->index[j] - 1;
        if (strcmp(l->v[idx].candidate, candidate) == 0) return idx;
        j = (j + 1) & (size_t)(l->index_cap - 1);
    }
    return -1;
}
static void gr_list_index_add(struct gr_list *l, int idx)
{
    if (!l->index_cap || (l->n + 1) * 10 >= l->index_cap * 7) {
        int ncap = l->index_cap ? l->index_cap * 2 : 64;
        int *ni = xmalloc((size_t)ncap * sizeof(int));
        memset(ni, 0, (size_t)ncap * sizeof(int));
        for (int i = 0; i < l->n; i++) {
            size_t j = gr_hash_str(l->v[i].candidate) & (size_t)(ncap - 1);
            while (ni[j]) j = (j + 1) & (size_t)(ncap - 1);
            ni[j] = i + 1;
        }
        free(l->index);
        l->index = ni;
        l->index_cap = ncap;
        if (idx < l->n) return; /* 重建已含 idx（调用时 n 已增） */
    }
    size_t j = gr_hash_str(l->v[idx].candidate) &
               (size_t)(l->index_cap - 1);
    while (l->index[j]) j = (j + 1) & (size_t)(l->index_cap - 1);
    l->index[j] = idx + 1;
}

static double gr_clamp01(double x)
{
    if (!isfinite(x)) return 0.0; /* C-P2-5：NaN 不得进 JSON/qsort */
    if (x < 0.0) return 0.0;
    if (x > 1.0) return 1.0;
    return x;
}

/* 按 candidate 去重：已存在则保留更高置信度并合并证据（最多 3 行）。 */
static void gr_add(struct gr_list *l, const char *candidate, double conf,
                   const char *evidence)
{
    if (!candidate || !*candidate) return;
    conf = gr_clamp01(conf);
    {
        int i = gr_list_find(l, candidate); /* C-P2-3 哈希去重 */
        if (i >= 0) {
            if (conf > l->v[i].confidence) l->v[i].confidence = conf;
            if (conf > l->v[i].raw_conf) l->v[i].raw_conf = conf;
            if (evidence && l->v[i].n_ev < 3) {
                if (l->v[i].n_ev > 0) sb_add(&l->v[i].ev, "\n");
                sb_add(&l->v[i].ev, evidence);
                l->v[i].n_ev++;
            }
            return;
        }
    }
    if (l->n == l->cap) {
        int ncap = l->cap ? l->cap * 2 : 16;
        l->v = xrealloc(l->v, (size_t)ncap * sizeof(*l->v));
        l->cap = ncap;
    }
    struct gr_cand *c = &l->v[l->n++];
    c->candidate = xstrdup(candidate);
    gr_list_index_add(l, l->n - 1);
    c->confidence = conf;
    c->raw_conf = conf;
    sb_init(&c->ev);
    c->n_ev = 0;
    if (evidence) {
        sb_add(&c->ev, evidence);
        c->n_ev = 1;
    }
}

static int gr_cmp_cand(const void *a, const void *b)
{
    const struct gr_cand *x = a, *y = b;
    if (y->confidence != x->confidence) return y->confidence > x->confidence ? 1 : -1;
    /* D11-P2-20：权重饱和同分时按权重前分、证据数排序，
     * 不再只剩字母序（排序信息不被 clamp 毁掉）。 */
    if (y->raw_conf != x->raw_conf) return y->raw_conf > x->raw_conf ? 1 : -1;
    if (y->n_ev != x->n_ev) return y->n_ev - x->n_ev;
    return strcmp(x->candidate, y->candidate);
}

static void gr_sort(struct gr_list *l)
{
    if (l->n > 1)
        qsort(l->v, (size_t)l->n, sizeof(*l->v), gr_cmp_cand);
}

/* ---- 小工具 ---- */

static int gr_has_ext(const char *path, const char *ext)
{
    const char *dot = strrchr(path, '.');
    if (!dot) return 0;
    return strcasecmp(dot + 1, ext) == 0;
}

static int gr_susp_ext(const char *path)
{
    static const char *exts[] = { "sh", "ps1", "exe", "bat", "py", "pl",
                                  "vbs", "msi", "scr", "dll", "zip", "rar",
                                  "7z", "iso", "jar", "com", "hta", "js",
                                  "jse", "wsf", "lnk", NULL };
    for (int i = 0; exts[i]; i++)
        if (gr_has_ext(path, exts[i])) return 1;
    return 0;
}

/* D-P2-1：分量边界匹配。prefix 须在分量起点出现（串首或 '/' 后），
 * 且其后为 '/'、'\\' 或串尾——/home/al 不再误关联 /home/alice。 */
static int gr_path_prefix_component(const char *path, const char *prefix)
{
    size_t pl = strlen(prefix);
    const char *p = path;
    while ((p = strstr(p, prefix)) != NULL) {
        /* prefix 以 '/' 开头时斜杠本身即分量边界（假根沙箱前缀
         * /tmp/xxx/home/alice 同样成立）；C:/ 形态要求串首/分隔。 */
        int before_ok = prefix[0] == '/' || p == path ||
                        p[-1] == '/' || p[-1] == '\\' || p[-1] == ' ' ||
                        p[-1] == '=' || p[-1] == '"' || p[-1] == '\'';
        char after = p[pl];
        int after_ok = after == '\0' || after == '/' || after == '\\';
        if (before_ok && after_ok) return 1;
        p++;
    }
    return 0;
}
static int gr_in_user_dir(const char *path)
{
    /* /home/<user>/... 或 C:/Users/<user>/...（user 分量非空）。
     * 任意路径中段含 /home/ 段（如 /srv/home/x 本就是家目录形态）
     * 仍算用户目录，但 /home 本身或 /home/ 尾不算。 */
    static const char *const roots[] = { "/home/", "C:/Users/",
                                         "C:\\Users\\", "/Users/", NULL };
    for (int i = 0; roots[i]; i++) {
        const char *p = path;
        size_t rl = strlen(roots[i]);
        while ((p = strstr(p, roots[i])) != NULL) {
            int before_ok = roots[i][0] == '/' || p == path ||
                            p[-1] == '/' || p[-1] == '\\' ||
                            (p > path && p[-1] == ':');
            const char *user = p + rl;
            if (before_ok && *user && *user != '/' && *user != '\\')
                return 1;
            p++;
        }
    }
    return 0;
}

/* D11-P1-3：与 forensics fr_is_hidden_path 同口径——basename 隐藏
 * 或紧邻父目录隐藏且非常规配置目录（.config 等不算隐藏）。 */
static int gr_is_hidden_path(const char *path)
{
    static const char *common[] = {
        ".config", ".cache", ".local", ".mozilla", ".gnome", ".kde",
        ".vscode", ".pki", ".ssh", ".gnupg", ".thunderbird", ".java",
        ".var", ".snap", ".dbus", ".fontconfig", ".icons", ".themes",
        NULL
    };
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (base[0] == '.' && base[1] && base[1] != '/') return 1;
    if (base > path + 1) {
        const char *pend = base - 1;
        const char *pstart = pend;
        while (pstart > path && pstart[-1] != '/') pstart--;
        size_t plen = (size_t)(pend - pstart);
        if (plen > 1 && pstart[0] == '.') {
            for (int i = 0; common[i]; i++)
                if (strlen(common[i]) == plen &&
                    strncmp(pstart, common[i], plen) == 0)
                    return 0;
            return 1;
        }
    }
    return 0;
}

/* P2-22：词元级标记匹配。旧实现裸 strstr："curl" 命中含 curl 子串
 * 的合法词、"/tmp/" 命中 /home/u/tmp/、"nc " 误伤等，给合法路径
 * 加分。现：命令名须词边界（前后非 [A-Za-z0-9_-]，路径形态
 * /usr/bin/curl 的 '/' 是边界仍命中）；路径标记须分量边界
 *（/tmp/、/dev/shm 在分量起点，或 /var/tmp/）。 */
static int gr_token_boundary_before(const char *low, const char *p)
{
    if (p == low) return 1;
    char c = p[-1];
    return !(isalnum((unsigned char)c) || c == '_' || c == '-');
}

static int gr_token_hit(const char *low, const char *word)
{
    size_t wl = strlen(word);
    const char *p = low;
    while ((p = strstr(p, word)) != NULL) {
        char after = p[wl];
        int after_ok = !(isalnum((unsigned char)after) || after == '_' ||
                         after == '-');
        if (gr_token_boundary_before(low, p) && after_ok) return 1;
        p++;
    }
    return 0;
}

/* 路径分量标记：needle 形如 "/tmp/"，要求其前一字符不是路径分量
 * 字符（即 /tmp 是分量起点，而非 /home/u/tmp 的尾段）。 */
static int gr_path_component_hit(const char *low, const char *needle)
{
    const char *p = low;
    while ((p = strstr(p, needle)) != NULL) {
        if (p == low) return 1;
        char c = p[-1];
        if (!(isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.'))
            return 1;
        p++;
    }
    return 0;
}

static int gr_susp_cmd_marker(const char *s)
{
    if (!s) return 0;
    char *low = xstrdup(s);
    for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
    static const char *const words[] = {
        "nc", "ncat", "netcat", "curl", "wget", "base64", "powershell",
        "mshta", "rundll32", "wscript", "cscript", "bitsadmin",
        "certutil", "regsvr32", "webclient", "iex",
        "frombase64string", "encodedcommand", "downloadstring",
        "downloadfile", "invoke-expression", NULL
    };
    int hit = 0;
    for (int i = 0; words[i] && !hit; i++)
        hit = gr_token_hit(low, words[i]);
    if (!hit) hit = gr_token_hit(low, "-enc");
    if (!hit) hit = gr_path_component_hit(low, "/tmp/") ||
                    gr_path_component_hit(low, "/var/tmp/") ||
                    gr_path_component_hit(low, "/dev/shm") ||
                    gr_path_component_hit(low, "\\temp\\") ||
                    gr_path_component_hit(low, "/appdata/") ||
                    gr_path_component_hit(low, "\\appdata\\");
    free(low);
    return hit;
}

/* ---- 各 pattern 评分 ---- */

struct gr_ctx {
    struct forensic_entry *ents;
    int nents;
    char *cluster_text; /* timeline --cluster 输出全文（可为 NULL） */
    time_t install_time;
    const char *decode_input;
    /* C-P2-3（deep10）预计算（guesser_run 填充，与 ents 同长）：
     * detail 小写、对象针、nc 词元命中。旧实现 backdoor 内层
     * 对每对 startup×procs 重复 xstrdup+tolower 整段 detail，
     * object_class_count 对每候选重算全部条目针。 */
    char **detail_low;
    char (*needles)[256];
    int *needle_ok;
    int *nc_hit;
};

/* 解析 CLUSTER-WINDOW 行：start/end/score/status。返回 1 并填充。 */
struct gr_window {
    time_t start, end;
    int n_files;
    double score;
    int excluded;
    int signal_ctime; /* 1=ctime 峰，0=mtime 峰（signal= 字段） */
};

static int gr_parse_windows(const char *text, struct gr_window *out, int cap)
{
    int n = 0;
    if (!text) return 0;
    const char *p = text;
    while (*p && n < cap) {
        const char *line = p;
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        p = nl ? nl + 1 : p + len;
        if (len < 16 || strncmp(line, "CLUSTER-WINDOW:", 15) != 0) continue;
        char *tmp = xstrndup(line, len);
        /* 时间串含空格（"YYYY-MM-DD HH:MM:SS"），手工按键取值。 */
        const char *s1 = strstr(tmp, "start=");
        const char *s2 = strstr(tmp, "end=");
        const char *s3 = strstr(tmp, "files=");
        const char *s4 = strstr(tmp, "score=");
        const char *s5 = strstr(tmp, "status=");
        if (s1 && s2 && s3 && s4 && s5) {
            /* D5-P1-4：start=/end= 后剩余行长不足 19 字节时，下面的
             * 固定 19 字节 memcpy 会堆越界读（行尾截断的伪造
             * CLUSTER-WINDOW 行，如文件名含换行注入的 start=X）；
             * 不足即跳过该行。tmp 为行拷贝（NUL 结尾），strlen 安全。
             * 同类 memcpy(...,19) 在 forensics.c 三处均有 strlen>=19
             * 守卫，此处补齐；不改 forensics 输出（D5-P2-07 根治是 P2）。 */
            if (strlen(s1 + 6) >= 19 && strlen(s2 + 4) >= 19) {
                char t1[20], t2[20];
                memcpy(t1, s1 + 6, 19); t1[19] = '\0';
                memcpy(t2, s2 + 4, 19); t2[19] = '\0';
                out[n].start = forensics_parse_time(t1);
                out[n].end = forensics_parse_time(t2);
                out[n].n_files = (int)strtol(s3 + 6, NULL, 10);
                out[n].score = strtod(s4 + 6, NULL);
                if (!isfinite(out[n].score)) out[n].score = 0.0; /* C-P2-5 同类 */
                out[n].excluded = strncmp(s5 + 7, "excluded", 8) == 0;
                const char *sg = strstr(tmp, "signal=");
                out[n].signal_ctime = sg && strncmp(sg + 7, "ctime", 5) == 0;
                /* D11-P1-2 纵深：窗须自洽（end>start、files>=0）。 */
                if (out[n].start != (time_t)-1 &&
                    out[n].end > out[n].start && out[n].n_files >= 0)
                    n++;
            }
        }
        free(tmp);
    }
    return n;
}

static void gr_pattern_recent(const struct gr_ctx *c, struct gr_list *out)
{
    time_t now = time(NULL);
    time_t newest = 0;
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "timeline") != 0) continue;
        time_t t = forensics_parse_time(c->ents[i].time_s);
        /* D11-P2-2：未来时间戳诱饵不得拉高 newest 基准。 */
        if (t > now) t = now;
        if (t > newest) newest = t;
    }
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "timeline") != 0) continue;
        time_t t = forensics_parse_time(c->ents[i].time_s);
        double rec = 0.5;
        int future = (t != (time_t)-1 && t > now + 86400);
        if (t != (time_t)-1 && newest > 0) {
            time_t tc = t > now ? now : t;
            double age_h = (double)(newest - tc) / 3600.0;
            if (age_h < 0) age_h = 0;
            rec = 1.0 / (1.0 + age_h / 24.0);
        }
        if (future) rec = 0.25; /* 未来戳降权并在证据标注 */
        int userdir = gr_in_user_dir(c->ents[i].path);
        int susp = gr_susp_ext(c->ents[i].path) || gr_is_hidden_path(c->ents[i].path);
        double conf = 0.45 * rec + 0.25 * (userdir ? 1.0 : 0.0) +
                      0.20 * (susp ? 1.0 : 0.0) + 0.10;
        char ev[512];
        snprintf(ev, sizeof(ev), "timeline: mtime=%s user=%s%s",
                 c->ents[i].time_s, c->ents[i].user,
                 future ? " future-timestamp" : "");
        gr_add(out, c->ents[i].path, conf, ev);
    }
}

static void gr_pattern_planted(const struct gr_ctx *c, struct gr_list *out)
{
    struct gr_window wins[16]; /* 候选+排除各至多 5，留余量 */
    int nw = gr_parse_windows(c->cluster_text, wins, 16);
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "timeline-cluster") != 0) continue;
        time_t t = forensics_parse_time(c->ents[i].time_s);
        /* D-P1-5 同类：ctime 峰窗内文件 mtime 被 timestomp 摊开，
         * 以 detail 的 ctime= 作窗归属与安装偏离的实际时间。 */
        time_t ct = (time_t)-1;
        const char *cp = strstr(c->ents[i].detail, "ctime=");
        if (cp && strlen(cp + 6) >= 19) {
            char tb[20];
            memcpy(tb, cp + 6, 19);
            tb[19] = '\0';
            ct = forensics_parse_time(tb);
        }
        time_t eff = ct > t ? ct : t;
        /* 所属窗：候选/排除各取最高分包含窗（mtime 或 ctime 落窗）；
         * D-P2-3：排除窗分数 >= 候选窗时排除优先，不按窗序先到先得。 */
        const struct gr_window *w = NULL, *wx = NULL;
        for (int k = 0; k < nw; k++) {
            int in_m = (t >= wins[k].start && t < wins[k].end);
            int in_c = (ct >= wins[k].start && ct < wins[k].end);
            if (!in_m && !in_c) continue;
            if (wins[k].excluded) {
                if (!wx || wins[k].score > wx->score) wx = &wins[k];
            } else if (!w || wins[k].score > w->score) w = &wins[k];
        }
        if (!w) continue;
        /* 排除优先只在同一时间信号内成立：mtime 埋点峰不被
         * ctime 安装/批量拷贝排除窗否决（同一批文件两路成峰时
         * ctime 分更高，旧口径把真埋点整批吞掉）。 */
        if (wx && wx->score >= w->score &&
            wx->signal_ctime == w->signal_ctime) continue;
        double dev = 0.5; /* 安装时间 unknown 时取中性值，不猜测 */
        int pre_install = 0;
        if (c->install_time > 0 && eff != (time_t)-1) {
            if (eff > c->install_time) {
                double days = (double)(eff - c->install_time) / 86400.0;
                dev = days / 30.0;
                if (dev > 1.0) dev = 1.0;
            } else {
                /* D-P2-3：安装前（含 timestomp 到安装前）dev=0，
                 * 不再比“安装后 1 天”得分更高。 */
                dev = 0.0;
                pre_install = 1;
            }
        }
        double conc = (double)w->n_files / 10.0;
        if (conc > 1.0) conc = 1.0;
        double conf = 0.4 + 0.3 * dev + 0.3 * conc;
        char ws[32], we[32];
        struct tm tmv;
        char *ev = NULL;
        if (localtime_r(&w->start, &tmv) && strftime(ws, sizeof(ws), "%Y-%m-%d %H:%M:%S", &tmv) > 0 &&
            localtime_r(&w->end, &tmv) && strftime(we, sizeof(we), "%Y-%m-%d %H:%M:%S", &tmv) > 0) {
            ev = str_fmt("timeline-cluster: window=%s..%s files=%d user=%s%s",
                         ws, we, w->n_files, c->ents[i].user,
                         pre_install ? " pre-install-timestamp" : "");
        } else {
            ev = str_fmt("timeline-cluster: user=%s%s", c->ents[i].user,
                         pre_install ? " pre-install-timestamp" : "");
        }
        gr_add(out, c->ents[i].path, conf, ev);
        free(ev);
    }
}

static void gr_pattern_user(const struct gr_ctx *c, struct gr_list *out)
{
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "users") != 0) continue;
        const char *detail = c->ents[i].detail;
        /* D11-P2-14：normal-account 基础分低；ANOMALY/重复/主组
         * 特权/系统段登录 shell 明确加分（svc999 类不再垫底）。 */
        double conf = strstr(detail, "normal-account") ? 0.15 : 0.30;
        if (strstr(detail, "不在 scenario")) conf += 0.25;
        if (strstr(detail, "UID 0")) conf += 0.25;
        if (strstr(detail, "重复账户名") || strstr(detail, "重复 UID"))
            conf += 0.30;
        int anomaly_bonus = 0;
        if (strstr(detail, "primary-group=") &&
            !strstr(detail, "primary-group=root"))
            anomaly_bonus = 1, conf += 0.30;
        if (strstr(detail, "系统 UID 配登录 shell"))
            anomaly_bonus = 1, conf += 0.35;
        else if (!anomaly_bonus && strstr(detail, "ANOMALY"))
            conf += 0.20;
        /* 跨证据：timeline 里有该用户的 home 目录条目。 */
        char home1[256], home2[256];
        snprintf(home1, sizeof(home1), "/home/%s", c->ents[i].user);
        snprintf(home2, sizeof(home2), "C:/Users/%s", c->ents[i].user);
        int cross = 0;
        for (int j = 0; j < c->nents; j++) {
            if ((j & 255) == 0 && j > 0 && forensics_budget_expired())
                break; /* C-P2-3 */
            if (strcmp(c->ents[j].section, "timeline") != 0 &&
                strcmp(c->ents[j].section, "timeline-cluster") != 0)
                continue;
            if (gr_path_prefix_component(c->ents[j].path, home1) ||
                gr_path_prefix_component(c->ents[j].path, home2) ||
                (c->ents[j].user && c->ents[i].user &&
                 strcmp(c->ents[j].user, "unknown") != 0 &&
                 strcmp(c->ents[j].user, c->ents[i].user) == 0)) {
                cross = 1;
                break;
            }
        }
        if (cross) conf += 0.20;
        char ev[512];
        snprintf(ev, sizeof(ev), "users: %s", detail);
        gr_add(out, c->ents[i].user, conf, ev);
    }
}

static void gr_pattern_media(const struct gr_ctx *c, struct gr_list *out)
{
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "find-media") != 0) continue;
        const char *detail = c->ents[i].detail;
        double conf = 0.10;
        if (strstr(detail, "MISMATCH")) conf += 0.50;
        if (strstr(detail, "DOUBLE-EXT")) conf += 0.35;
        if (strstr(detail, "POLYGLOT")) conf += 0.40;
        if (strstr(detail, "ZIP-RISKY")) conf += 0.30;
        if (strstr(detail, "hidden")) conf += 0.25;
        long long size = 0;
        const char *sp = strstr(detail, "size=");
        if (sp) size = strtoll(sp + 5, NULL, 10);
        if (size > 100LL * 1024 * 1024) conf += 0.15;
        if (strstr(detail, "ext_kind=exec") || strstr(detail, "ext_kind=archive"))
            conf += 0.10;
        char ev[512];
        snprintf(ev, sizeof(ev), "find-media: %s", detail);
        gr_add(out, c->ents[i].path, conf, ev);
    }
}

/* ---- M5 deep：跨证据对象关联 ---- */

/* 对象针：detail/path 中最长路径型 token 的 basename。路径型 token
 * 含 '/' 或 '\'。有效针：≥4 字符且含 '.'（如 evil.exe），或 P2-22
 * 放宽的无扩展名形态（≥6 字符、词字符、非常见系统名，如 evilbin）。
 * needle 的类间比较不区分大小写（见 gr_object_class_count）。 */
static int gr_object_needle(const char *detail, const char *path,
                            char *out, size_t out_n)
{
    /* D11-P2-18：token 评分选针（风险扩展名/可疑目录/与 path
     * basename 一致加分、超长扣分），不再纯最长——垫位长 token
     * 抢针失效。通用名不作针。 */
    const char *best = NULL;
    size_t best_len = 0;
    int best_score = -1000000;
    const char *path_base = path ? strrchr(path, '/') : NULL;
    path_base = path_base ? path_base + 1 : path;
    const char *srcs[2] = { detail, path };
    for (int s = 0; s < 2; s++) {
        const char *p = srcs[s];
        if (!p) continue;
        const char *tok = p;
        while (*tok) {
            while (*tok && (isspace((unsigned char)*tok) || *tok == '"' ||
                            *tok == '\'' || *tok == ',' || *tok == ';' ||
                            *tok == '|' || *tok == '=')) tok++;
            if (!*tok) break;
            const char *start = tok;
            while (*tok && !isspace((unsigned char)*tok) && *tok != '"' &&
                   *tok != '\'' && *tok != ',' && *tok != ';' && *tok != '|')
                tok++;
            size_t len = (size_t)(tok - start);
            if (len > 0 && len < 512) {
                int pathlike = 0;
                for (size_t k = 0; k < len; k++)
                    if (start[k] == '/' || start[k] == '\\') { pathlike = 1; break; }
                if (!pathlike) continue;
                char tokbuf[512];
                memcpy(tokbuf, start, len);
                tokbuf[len] = '\0';
                const char *tb = strrchr(tokbuf, '/');
                tb = tb ? tb + 1 : tokbuf;
                int score = 0;
                if (gr_susp_ext(tb)) score += 50;
                /* 系统解释器/宿主名不是对象针（powershell.exe 垫位
                 * 抢 agent.dat 的针会毁跨证据关联）。 */
                static const char *sysnames[] = {
                    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe",
                    "mshta.exe", "wscript.exe", "cscript.exe",
                    "regsvr32.exe", "conhost.exe", "svchost.exe",
                    "explorer.exe", "notepad.exe", "python.exe",
                    "python3.exe", NULL
                };
                for (int q = 0; sysnames[q]; q++)
                    if (strcasecmp(tb, sysnames[q]) == 0) score -= 80;
                if (strstr(tokbuf, "/tmp/") || strstr(tokbuf, "/dev/shm") ||
                    strstr(tokbuf, "/home/") || strstr(tokbuf, "AppData") ||
                    strstr(tokbuf, "ProgramData") || strstr(tokbuf, "\\Users\\"))
                    score += 20;
                if (path_base && strcmp(tb, path_base) == 0 && gr_susp_ext(tb))
                    score += 30; /* 容器文件（runkeys.txt）不抢针 */
                if (strchr(tb, '.')) score += 10;
                score -= (int)(len / 16); /* 垫位长 token 扣分 */
                if (score > best_score) {
                    best_score = score;
                    best = start;
                    best_len = len;
                }
            }
        }
    }
    if (!best || best_len == 0) return 0;
    const char *base = best;
    for (size_t k = 0; k < best_len; k++)
        if (best[k] == '/' || best[k] == '\\') base = best + k + 1;
    size_t blen = (size_t)(best + best_len - base);
    while (blen > 0 && (base[blen - 1] == '.' || base[blen - 1] == ')' ||
                        base[blen - 1] == ']' || base[blen - 1] == ':'))
        blen--;
    if (blen < 4 || blen >= out_n) return 0;
    {
        static const char *generic[] = {
            "history", "places.sqlite", "cookies", "auth.log", "syslog",
            "secure", "messages", "passwd", "shadow", "crontab",
            "authorized_keys", "config", "settings", "index", "main",
            "data", "cache", "default", "manifest.json",
            /* D-P2-5：通用脚本/安装名不作跨证据针（不同目录同名
             * update.sh 刷类数）。 */
            "update.sh", "install.sh", "run.sh", "setup.sh", "start.sh",
            "main.sh", "update.exe", "install.exe", "setup.exe",
            "run.exe", "start.exe", "service.sh", "agent.sh",
            "index.html", "index.php", NULL
        };
        for (int i = 0; generic[i]; i++)
            if (strlen(generic[i]) == blen &&
                strncasecmp(base, generic[i], blen) == 0)
                return 0;
    }
    int has_dot = 0;
    for (size_t k = 0; k < blen; k++) if (base[k] == '.') has_dot = 1;
    if (!has_dot) {
        /* P2-22(c)：无扩展名后门二进制也要能拿交叉证据。放宽条件：
         * 长度 >=6、全 [A-Za-z0-9_-]、且非常见系统程序名（否则
         * python3/systemd 等会在多类证据里误关联）。 */
        if (blen < 6) return 0;
        for (size_t k = 0; k < blen; k++) {
            char ch = base[k];
            if (!(isalnum((unsigned char)ch) || ch == '_' || ch == '-'))
                return 0;
        }
        static const char *const common[] = {
            "systemd", "python", "python3", "perl", "ruby", "node",
            "java", "sshd", "cron", "nginx", "apache2", "httpd",
            "mysqld", "postgres", "dockerd", "containerd", "init",
            "bash", "sh", "users", "programdata", "windows", "system32",
            NULL
        };
        for (int i = 0; common[i]; i++)
            if (strlen(common[i]) == blen &&
                strncasecmp(base, common[i], blen) == 0)
                return 0;
    }
    memcpy(out, base, blen);
    out[blen] = '\0';
    return 1;
}

/* 统计含该对象的证据类别数（timeline-cluster 并入 timeline）。
 * classes_out 写类别名（以 '+' 连接，如 "timeline+startup+procs"）。 */
/* 返回同用户（已知）类别数；*unknown_out 回报仅靠 user=unknown
 * 条目凑出的类别数（D-P2-5：unknown 不作通配，调用方降档加分）。 */
static int gr_object_class_count_u(const struct gr_ctx *c, const char *needle,
                                   const char *user,
                                   char *classes_out, size_t out_n,
                                   int *unknown_out)
{
    static const char *classes[] = { "timeline", "users", "startup", "procs",
                                     "logs", "browser", "find-media", NULL };
    int seen[7] = { 0 };
    int seen_unknown[7] = { 0 };
    int n = 0;
    /* 候选 user unknown 时，以首个已知用户为准：同用户类别计
     * known，异用户类别不计，user=unknown 类别降档（D-P2-5）。 */
    char known_user[128] = "";
    if (user && *user && strcmp(user, "unknown") != 0)
        snprintf(known_user, sizeof(known_user), "%s", user);
    if (unknown_out) *unknown_out = 0;
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        const char *sec = c->ents[i].section;
        if (strcmp(sec, "timeline-cluster") == 0) sec = "timeline";
        int ci = -1;
        for (int k = 0; classes[k]; k++)
            if (strcmp(sec, classes[k]) == 0) { ci = k; break; }
        if (ci < 0 || seen[ci]) continue;
        /* C-P2-3：预计算针，不再每候选重算全部条目。 */
        char nd[256] = "";
        const char *ndp = nd;
        if (c->needles) {
            if (!c->needle_ok[i]) continue;
            ndp = c->needles[i];
        } else if (!gr_object_needle(c->ents[i].detail, c->ents[i].path,
                                     nd, sizeof(nd)))
            continue;
        if (strcasecmp(ndp, needle) != 0) continue;
        int entry_known = c->ents[i].user && *c->ents[i].user &&
                          strcmp(c->ents[i].user, "unknown") != 0;
        if (entry_known && !known_user[0])
            snprintf(known_user, sizeof(known_user), "%s", c->ents[i].user);
        /* 用户规范化比较：DOMAIN\\user 与 user 同人，大小写不敏感。 */
        const char *eu = c->ents[i].user;
        const char *ku = known_user;
        const char *bs;
        if ((bs = strrchr(eu, '\\')) != NULL) eu = bs + 1;
        if ((bs = strrchr(ku, '\\')) != NULL) ku = bs + 1;
        int user_known = entry_known && strcasecmp(eu, ku) == 0;
        if (entry_known && !user_known) continue;
        if (!user_known && seen_unknown[ci]) continue;
        if (user_known) {
            seen[ci] = 1;
            n++;
        } else {
            seen_unknown[ci] = 1;
        }
    }
    if (unknown_out) {
        int un = 0;
        for (int k = 0; classes[k]; k++)
            if (seen_unknown[k] && !seen[k]) un++;
        *unknown_out = un;
    }
    if (classes_out && out_n > 0) {
        classes_out[0] = '\0';
        for (int k = 0; classes[k]; k++) {
            if (!seen[k] && !seen_unknown[k]) continue;
            if (classes_out[0])
                strncat(classes_out, "+", out_n - strlen(classes_out) - 1);
            strncat(classes_out, classes[k], out_n - strlen(classes_out) - 1);
        }
    }
    return n;
}

static void gr_pattern_backdoor(const struct gr_ctx *c, struct gr_list *out)
{
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "startup") != 0 &&
            strcmp(c->ents[i].section, "procs") != 0)
            continue;
        const char *detail = c->ents[i].detail;
        double conf = 0.30;
        if (gr_susp_cmd_marker(detail)) conf += 0.40;
        /* 跨证据：procs 里有同名/同路径的监听或可疑进程。 */
        int cross = 0;
        if (strcmp(c->ents[i].section, "startup") == 0) {
            /* P2-22(a)：裸 strstr(detail,"nc") 改词元匹配，
             * 含 nc 子串的合法词不再误触发交叉加分。
             * C-P2-3：nc_hit 预计算一次，不再内层重复
             * xstrdup+tolower 整段 detail。 */
            int nc_hit = c->nc_hit ? c->nc_hit[i] : 0;
            if (!c->nc_hit) {
                char *dlow = xstrdup(detail);
                for (char *q = dlow; *q; q++)
                    *q = (char)tolower((unsigned char)*q);
                nc_hit = gr_token_hit(dlow, "nc") ||
                         gr_token_hit(dlow, "ncat") ||
                         gr_token_hit(dlow, "netcat");
                free(dlow);
            }
            for (int j = 0; j < c->nents; j++) {
                if ((j & 255) == 0 && j > 0 && forensics_budget_expired())
                    break;
                if (strcmp(c->ents[j].section, "procs") != 0) continue;
                const char *pp = c->ents[j].path;
                if ((pp && *pp && strstr(detail, pp)) ||
                    (nc_hit && strstr(c->ents[j].detail, "netcat"))) {
                    cross = 1;
                    break;
                }
            }
        }
        if (cross) conf += 0.30;
        if (strcmp(c->ents[i].section, "procs") == 0 &&
            strstr(detail, "listen=")) conf += 0.20;
        /* M5 deep：跨证据加分——同一对象（路径 basename）在 ≥3 类证据中
         * 出现：≥3 类 +0.15，≥4 类 +0.25（替代 +0.15）。与上面成对
         * startup↔procs +0.30、procs listen= +0.20 各自独立叠加。
         * 针无效（过短/无点，如 URL 尾段）时不加分。 */
        char cross_ev[512] = "";
        char needle[256] = "";
        int have_needle = c->needles
            ? (c->needle_ok[i] &&
               (snprintf(needle, sizeof(needle), "%s", c->needles[i]), 1))
            : gr_object_needle(detail, c->ents[i].path, needle,
                               sizeof(needle));
        if (have_needle) {
            char classes[256] = "";
            int nunknown = 0;
            int nclass = gr_object_class_count_u(c, needle, c->ents[i].user,
                                                 classes, sizeof(classes),
                                                 &nunknown);
            if (nclass >= 4) {
                conf += 0.25;
                snprintf(cross_ev, sizeof(cross_ev),
                         "cross-evidence classes=%d%s: %s", nclass,
                         nunknown ? " (+unknown-user not counted)" : "",
                         classes);
            } else if (nclass >= 3) {
                conf += 0.15;
                snprintf(cross_ev, sizeof(cross_ev),
                         "cross-evidence classes=%d%s: %s", nclass,
                         nunknown ? " (+unknown-user not counted)" : "",
                         classes);
            } else if (nclass + nunknown >= 4) {
                /* D-P2-5：unknown 用户凑类降档（旧通配给满分）。 */
                conf += 0.10;
                snprintf(cross_ev, sizeof(cross_ev),
                         "cross-evidence classes=%d+%d-unknown-user (downgraded): %s",
                         nclass, nunknown, classes);
            } else if (nclass + nunknown >= 3) {
                conf += 0.05;
                snprintf(cross_ev, sizeof(cross_ev),
                         "cross-evidence classes=%d+%d-unknown-user (downgraded): %s",
                         nclass, nunknown, classes);
            }
        }
        char ev[640];
        snprintf(ev, sizeof(ev), "%s: %s", c->ents[i].section, detail);
        /* 候选：startup 用命令文本（detail），procs 用可执行路径。 */
        const char *cand = c->ents[i].path;
        if (strcmp(c->ents[i].section, "startup") == 0) cand = detail;
        gr_add(out, cand, conf, ev);
        if (cross_ev[0]) gr_add(out, cand, conf, cross_ev);
    }
}

static void gr_pattern_decode(const struct gr_ctx *c, struct gr_list *out)
{
    (void)c;
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break; /* C-P2-3 */
        if (strcmp(c->ents[i].section, "decode") != 0) continue;
        const char *detail = c->ents[i].detail;
        /* detail 形如 "chain=base64->rot13 conf=0.700 plain=hello secret"。
         * D11：须以 chain= 开头才解析，防证据内容注入 plain= 子串。 */
        if (strncmp(detail, "chain=", 6) != 0) continue;
        const char *pp = strstr(detail, " plain=");
        if (!pp) continue;
        pp += 7;
        const char *cp = strstr(detail, " conf=");
        double base = c->ents[i].confidence;
        if (cp) { double b2 = strtod(cp + 6, NULL); if (isfinite(b2)) base = b2; } /* C-P2-5 同类 */
        const char *ch = strstr(detail, "chain=");
        int steps = 1;
        if (ch) {
            const char *e = strchr(ch, ' ');
            size_t clen = e ? (size_t)(e - ch) : strlen(ch);
            for (size_t k = 0; k < clen; k++)
                if (ch[k] == '-' && ch[k + 1] == '>') steps++;
        }
        double conf = base - 0.05 * (double)(steps - 1);
        if (conf < 0.10) conf = 0.10;
        char ev[640];
        snprintf(ev, sizeof(ev), "decode: %s", detail);
        gr_add(out, pp, conf, ev);
    }
}

/* D-P2-4：按路径末个有意义分量的扩展名判定。剥 #fragment 与
 * ?query、路径参数（;jsessionid=）、尾部 /./.. 分量，并做
 * %XX 解码（evil%2eexe）；notes.exe.bak / evil.msi.txt 的末
 * 扩展名不是风险扩展名，不再子串误判。 */
static int gr_path_susp_ext(const char *cand)
{
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", cand);
    char *cut = strchr(buf, '#');
    if (cut) *cut = '\0';
    cut = strchr(buf, '?');
    if (cut) *cut = '\0';
    /* %XX 解码（仅解出可打印 ASCII，其余保留原样） */
    char dec[1024];
    size_t di = 0;
    for (size_t i = 0; buf[i] && di + 1 < sizeof(dec); i++) {
        if (buf[i] == '%' && isxdigit((unsigned char)buf[i + 1]) &&
            isxdigit((unsigned char)buf[i + 2])) {
            char hx[3] = { buf[i + 1], buf[i + 2], '\0' };
            long v = strtol(hx, NULL, 16);
            if (v >= 0x20 && v < 0x7f) {
                dec[di++] = (char)v;
                i += 2;
                continue;
            }
        }
        dec[di++] = buf[i];
    }
    dec[di] = '\0';
    /* 尾部 /、/.、/.. 分量剥掉，取末个有意义分量 */
    size_t len = strlen(dec);
    for (;;) {
        while (len > 0 && dec[len - 1] == '/') dec[--len] = '\0';
        char *slash = strrchr(dec, '/');
        const char *seg = slash ? slash + 1 : dec;
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0) {
            if (!slash) return 0;
            *slash = '\0';
            len = strlen(dec);
            continue;
        }
        break;
    }
    char *slash = strrchr(dec, '/');
    char *seg = slash ? slash + 1 : dec;
    char *semi = strchr(seg, ';');
    if (semi) *semi = '\0';
    return gr_susp_ext(seg);
}

static void gr_pattern_browser(const struct gr_ctx *c, struct gr_list *out)
{
    time_t now = time(NULL);
    for (int i = 0; i < c->nents; i++) {
        if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) break;
        if (strcmp(c->ents[i].section, "browser") != 0) continue;
        const char *detail = c->ents[i].detail;
        /* D11-P2-17：按 source= 区分 history/downloads/extension/
         * strings。history 只认 URL 本身风险扩展名（标题含 .exe
         * 不算下载）；downloads 候选=target_path 做存在性判定；
         * 时间分按真实 time_s 年龄。legacy 无 source 时提取
         * http token 判扩展名。 */
        const char *source = "legacy";
        if (strncmp(detail, "source=", 7) == 0) {
            if (strncmp(detail + 7, "history", 7) == 0) source = "history";
            else if (strncmp(detail + 7, "downloads", 9) == 0) source = "downloads";
            else if (strncmp(detail + 7, "extension", 9) == 0) source = "extension";
            else if (strncmp(detail + 7, "strings", 7) == 0) source = "strings";
        }
        if (strcmp(source, "extension") == 0) continue;
        char candbuf[1024] = "";
        const char *cand = NULL;
        if (strcmp(source, "downloads") == 0) {
            /* path 字段即 target_path */
            if (!c->ents[i].path || !*c->ents[i].path) continue;
            snprintf(candbuf, sizeof(candbuf), "%s", c->ents[i].path);
            cand = candbuf;
            if (!gr_path_susp_ext(cand)) continue;
        } else {
            /* URL token：path 字段（新口径）或 detail 中 http 子串 */
            const char *url = NULL;
            if (c->ents[i].path && strncmp(c->ents[i].path, "http", 4) == 0)
                url = c->ents[i].path;
            else
                url = strstr(detail, "http");
            if (!url) continue;
            size_t k = 0;
            while (url[k] && !isspace((unsigned char)url[k]) &&
                   url[k] != '"' && url[k] != '\'' && url[k] != '\t' &&
                   k + 1 < sizeof(candbuf)) {
                candbuf[k] = url[k];
                k++;
            }
            candbuf[k] = '\0';
            cand = candbuf;
            if (!gr_path_susp_ext(cand)) continue;
        }
        double conf = strcmp(source, "downloads") == 0 ? 0.45 : 0.35;
        if (strcmp(source, "strings") == 0) conf = 0.25; /* 粘连风险降权 */
        size_t clen = strlen(cand);
        if (cand[0] == '/' || (clen >= 3 && cand[1] == ':' &&
                               (cand[2] == '/' || cand[2] == '\\'))) {
            conf += eng_is_regular_file(cand) ? 0.30 : 0.0;
        } else {
            conf += 0.15;
        }
        /* 时间分按年龄衰减；unknown 中性。 */
        time_t t = forensics_parse_time(c->ents[i].time_s);
        if (t != (time_t)-1 && t <= now) {
            double age_d = (double)(now - t) / 86400.0;
            conf += 0.20 / (1.0 + age_d / 30.0);
        } else if (t != (time_t)-1) {
            conf += 0.05; /* 未来时间降权 */
        } else {
            conf += 0.10;
        }
        char ev[640];
        snprintf(ev, sizeof(ev), "browser: %s", detail);
        gr_add(out, cand, conf, ev);
    }
}

/* ---- 输出 ---- */

/* deep6 N4：与 report.c json_escape 同策——合法 UTF-8 多字节序列原样
 * 保留，非法序列逐字节替换为 U+FFFD（\ufffd），输出恒为合法 UTF-8。 */
static void gr_json_escape(struct sbuf *sb, const char *s)
{
    if (!s) s = "";
    size_t n = strlen(s);
    const unsigned char *p = (const unsigned char *)s;
    for (size_t i = 0; i < n;) {
        unsigned char c = p[i];
        switch (c) {
        case '"': sb_add(sb, "\\\""); i++; break;
        case '\\': sb_add(sb, "\\\\"); i++; break;
        case '\n': sb_add(sb, "\\n"); i++; break;
        case '\r': sb_add(sb, "\\r"); i++; break;
        case '\t': sb_add(sb, "\\t"); i++; break;
        default:
            if (c < 0x20) { sb_addf(sb, "\\u%04x", c); i++; }
            else if (c < 0x80) { sb_addn(sb, (const char *)p + i, 1); i++; }
            else {
                size_t len = utf8_valid_seq_len(p + i, n - i);
                if (len > 0) { sb_addn(sb, (const char *)p + i, len); i += len; }
                else { sb_add(sb, "\\ufffd"); i++; }
            }
            break;
        }
    }
}

static void gr_print_text(FILE *out, const struct guesser_pattern_def *defs,
                          int ndefs, struct gr_list *lists, const char *only)
{
    fprintf_term(out, "guesser：候选排序（不是答案推导；置信度只用于排序，"
                 "不是正确答案概率）\n");
    fprintf_term(out, "guesses:\n");
    for (int d = 0; d < ndefs; d++) {
        if (only && strcmp(defs[d].id, only) != 0) continue;
        if (!gr_pattern_active(defs[d].id)) continue;
        fprintf_term(out, "  - pattern: %s\n", defs[d].id);
        fprintf_term(out, "    title: %s\n", defs[d].title);
        fprintf_term(out, "    input: %s\n", defs[d].input);
        fprintf_term(out, "    rank_by: %s\n", defs[d].rank_by);
        if (lists[d].n == 0) {
            fprintf_term(out, "    candidates: （无候选）\n");
            continue;
        }
        if (lists[d].total > lists[d].n)
            fprintf_term(out, "    candidates: 显示 %d/共 %d（已截断）\n",
                         lists[d].n, lists[d].total);
        else
            fprintf_term(out, "    candidates:\n");
        for (int i = 0; i < lists[d].n; i++) {
            struct gr_cand *cd = &lists[d].v[i];
            fprintf_term(out, "      - candidate: %s\n", cd->candidate);
            fprintf_term(out, "        confidence: %.3f\n", cd->confidence);
            fprintf_term(out, "        evidence:\n");
            char *evcopy = xstrdup(cd->ev.buf ? cd->ev.buf : "");
            char *save = NULL;
            for (char *line = strtok_r(evcopy, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save))
                fprintf_term(out, "          - %s\n", line);
            free(evcopy);
        }
    }
    fprintf_term(out, "说明：Guesser 不写答案文件、不改系统、不访问 scoring service；"
                 "最终判断与填写由选手完成。\n");
}

static int g_collect_truncated = 0; /* P2-22(d)：500 上限截断 */
static int g_limit_truncated = 0;   /* D-P2-2：每 pattern limit 截断 */
static int g_budget_exceeded = 0;   /* D11-P2-1：JSON 内标记 */
static long g_dropped_entries = 0;  /* D11-P1-7：条目表丢弃 */

static void gr_print_json(FILE *out, const struct guesser_pattern_def *defs,
                          int ndefs, struct gr_list *lists, const char *only,
                          int budget_exceeded)
{
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "{\"draft\":true,\"truncated\":%s,\"budget_exceeded\":%s,"
                 "\"dropped_entries\":%ld,\"note\":\"confidence is ranking-only, not a probability\",\"guesses\":[",
            (g_collect_truncated || budget_exceeded || g_limit_truncated ||
             g_dropped_entries > 0) ? "true" : "false",
            budget_exceeded ? "true" : "false", g_dropped_entries);
    int first = 1;
    for (int d = 0; d < ndefs; d++) {
        if (only && strcmp(defs[d].id, only) != 0) continue;
        if (!gr_pattern_active(defs[d].id)) continue;
        for (int i = 0; i < lists[d].n; i++) {
            struct gr_cand *cd = &lists[d].v[i];
            if (!first) sb_add(&sb, ",");
            first = 0;
            sb_add(&sb, "{\"pattern\":\"");
            gr_json_escape(&sb, defs[d].id);
            sb_add(&sb, "\",\"candidate\":\"");
            gr_json_escape(&sb, cd->candidate);
            sb_addf(&sb, "\",\"confidence\":%.3f,\"evidence\":[", cd->confidence);
            int first_ev = 1;
            char *evcopy = xstrdup(cd->ev.buf ? cd->ev.buf : "");
            char *save = NULL;
            for (char *line = strtok_r(evcopy, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                if (!first_ev) sb_add(&sb, ",");
                first_ev = 0;
                sb_add(&sb, "\"");
                gr_json_escape(&sb, line);
                sb_add(&sb, "\"");
            }
            free(evcopy);
            sb_add(&sb, "]}");
        }
    }
    sb_add(&sb, "],\"pattern_totals\":{");
    int first_total = 1;
    for (int d = 0; d < ndefs; d++) {
        if (only && strcmp(defs[d].id, only) != 0) continue;
        if (!gr_pattern_active(defs[d].id)) continue;
        if (!first_total) sb_add(&sb, ",");
        first_total = 0;
        sb_add(&sb, "\"");
        gr_json_escape(&sb, defs[d].id);
        sb_addf(&sb, "\":%d", lists[d].total);
    }
    sb_add(&sb, "}}\n");
    fputs_term(out, sb.buf);
    sb_free(&sb);
}

/* ---- 主流程 ---- */

int guesser_run(const struct guesser_opts *o, FILE *out)
{
    gr_ensure_config();
    g_limit_truncated = 0;
    int ndefs = 0;
    const struct guesser_pattern_def *defs = guesser_patterns(&ndefs);
    long per = o->limit > 0 ? o->limit : 3;
    if (per > 20) per = 20;

    /* D4-P1-11：guesser 收集器同样受全局时间预算约束——入口启动预算
     *（CLI --time-budget 优先，缺省走环境变量或 120 秒默认），出口
     * finish；超时即干净停止，已产出部分照常输出并注明。 */
    struct forensics_opts fo;
    memset(&fo, 0, sizeof(fo));
    fo.path = o->path;
    fo.user = o->user;
    fo.since = o->since;
    fo.until = o->until;
    fo.limit = 500;
    fo.time_budget_ms = o->time_budget_ms;
    forensics_budget_start(&fo);

    /* 证据收集：forensics 收集器 + timeline --cluster，输出进 tmpfile。 */
    FILE *tmp = tmpfile();
    if (!tmp) {
        fprintf_term(out, "guesser：无法创建临时缓冲\n");
        forensics_budget_finish();
        return -1;
    }
    forensics_collect_enable(1);
    forensics_collect_reset();
    /* P2-22(d)：收集上限 500 截断须明示。timeline 返回文件总数
     *（>500 即条目被截断），find-media 返回已显示数（==500 时
     * 上限外可能仍有候选，find-media 自身输出另有“已截断”行进
     * tmp 缓冲，此处保守按可能截断提示）。 */
    int tl_total = forensics_run_timeline(&fo, tmp);
    (void)forensics_run_users(&fo, tmp);
    int fm_shown = forensics_run_find_media(&fo, tmp);
    g_collect_truncated = (tl_total > 500 || fm_shown >= 500);
    (void)forensics_run_startup(&fo, tmp);
    (void)forensics_run_procs(&fo, tmp);
    (void)forensics_run_browser(&fo, tmp);
    (void)forensics_run_logs(&fo, tmp);
    if (o->decode_input) {
        struct forensics_opts dfo = fo;
        dfo.decode_input = o->decode_input;
        dfo.decode_is_file = 0;
        (void)forensics_run_decode(&dfo, tmp);
    }
    struct forensics_opts cfo = fo;
    cfo.limit = 0;
    (void)forensics_run_timeline_cluster(&cfo, tmp);

    /* 读回 tmpfile（供聚类窗解析）与条目快照。建议11：读回上限
     * 16MiB，超限标 truncated（旧版无界读回）。 */
    g_dropped_entries = forensics_collect_dropped();
    rewind(tmp);
    struct sbuf tsb;
    sb_init(&tsb);
    char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), tmp)) > 0) {
        if (tsb.len + r > 16u * 1024 * 1024) {
            g_collect_truncated = 1;
            break;
        }
        sb_addn(&tsb, buf, r);
    }
    fclose(tmp);

    struct forensic_entry *ents = NULL;
    int nents = forensics_collect_snapshot(&ents);
    forensics_collect_reset();
    forensics_collect_enable(0);

    struct gr_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ents = ents;
    ctx.nents = nents;
    ctx.cluster_text = tsb.buf;
    ctx.install_time = forensics_install_time();
    ctx.decode_input = o->decode_input;
    /* C-P2-3：预计算 detail 小写/对象针/nc 命中（各一次）。 */
    if (nents > 0) {
        ctx.detail_low = xmalloc((size_t)nents * sizeof(char *));
        ctx.needles = xmalloc((size_t)nents * sizeof(*ctx.needles));
        ctx.needle_ok = xmalloc((size_t)nents * sizeof(int));
        ctx.nc_hit = xmalloc((size_t)nents * sizeof(int));
        for (int i = 0; i < nents; i++) {
            if ((i & 63) == 0 && i > 0 && forensics_budget_expired()) {
                /* 预算耗尽：余下填空值，pattern 循环亦会停。 */
                for (int k = i; k < nents; k++) {
                    ctx.detail_low[k] = xstrdup("");
                    ctx.needles[k][0] = '\0';
                    ctx.needle_ok[k] = 0;
                    ctx.nc_hit[k] = 0;
                }
                break;
            }
            char *low = xstrdup(ents[i].detail ? ents[i].detail : "");
            for (char *q = low; *q; q++)
                *q = (char)tolower((unsigned char)*q);
            ctx.detail_low[i] = low;
            ctx.needle_ok[i] = gr_object_needle(
                ents[i].detail, ents[i].path, ctx.needles[i],
                sizeof(ctx.needles[i]));
            ctx.nc_hit[i] = gr_token_hit(low, "nc") ||
                            gr_token_hit(low, "ncat") ||
                            gr_token_hit(low, "netcat");
        }
    }

    struct gr_list *lists = xmalloc((size_t)ndefs * sizeof(*lists));
    for (int d = 0; d < ndefs; d++) {
        memset(&lists[d], 0, sizeof(lists[d]));
        if (o->pattern && strcmp(defs[d].id, o->pattern) != 0) continue;
        if (!gr_pattern_active(defs[d].id)) continue;
        if (strcmp(defs[d].id, "recent_modified_file") == 0)
            gr_pattern_recent(&ctx, &lists[d]);
        else if (strcmp(defs[d].id, "planted_files_cluster") == 0)
            gr_pattern_planted(&ctx, &lists[d]);
        else if (strcmp(defs[d].id, "unauthorized_user") == 0)
            gr_pattern_user(&ctx, &lists[d]);
        else if (strcmp(defs[d].id, "malicious_media") == 0)
            gr_pattern_media(&ctx, &lists[d]);
        else if (strcmp(defs[d].id, "backdoor_persistence") == 0)
            gr_pattern_backdoor(&ctx, &lists[d]);
        else if (strcmp(defs[d].id, "decoded_message") == 0)
            gr_pattern_decode(&ctx, &lists[d]);
        else if (strcmp(defs[d].id, "browser_download") == 0)
            gr_pattern_browser(&ctx, &lists[d]);
        /* config 权重覆写（排序后仍按置信度重排）。 */
        double w = guesser_pattern_weight(defs[d].id);
        if (w != 1.0) {
            for (int i = 0; i < lists[d].n; i++)
                lists[d].v[i].confidence = gr_clamp01(lists[d].v[i].confidence * w);
        }
        gr_sort(&lists[d]);
        lists[d].total = lists[d].n;
        if (lists[d].n > per) {
            g_limit_truncated = 1; /* D-P2-2 */
            /* 截断到 per 条：释放多余候选。 */
            for (int i = (int)per; i < lists[d].n; i++) {
                free(lists[d].v[i].candidate);
                sb_free(&lists[d].v[i].ev);
            }
            lists[d].n = (int)per;
        }
    }

    int total = 0;
    for (int d = 0; d < ndefs; d++) total += lists[d].n;
    /* D4-P1-11 + B-P1-5：预算 flag 先读（finish 会清）；JSON 模式
     * 进 budget_exceeded 字段且提示走 stderr，stdout 保纯 JSON。 */
    int budget_exceeded = forensics_budget_expired();
    g_budget_exceeded = budget_exceeded;
    double budget_sec = forensics_budget_seconds();
    if (o->json) gr_print_json(out, defs, ndefs, lists, o->pattern,
                               budget_exceeded);
    else gr_print_text(out, defs, ndefs, lists, o->pattern);
    if (g_collect_truncated && !o->json)
        fprintf_term(out, "（注意：证据收集已达 500 条上限，结果已截断、"
                        "可能不完整，排在上限之后的 planted 文件可能被漏掉；"
                        "请用 --path 缩小范围后重跑）\n");
    if (budget_exceeded)
        fprintf_term(o->json ? stderr : out,
                     "（注意：时间预算耗尽（预算 %.3g 秒）；本次输出不完整，"
                     "需人工复核，或用 --time-budget 调大预算后重跑）\n",
                     budget_sec);
    forensics_budget_finish();

    for (int d = 0; d < ndefs; d++) gr_list_free(&lists[d]);
    free(lists);
    if (ctx.detail_low) {
        for (int i = 0; i < nents; i++) free(ctx.detail_low[i]);
        free(ctx.detail_low);
    }
    free(ctx.needles);
    free(ctx.needle_ok);
    free(ctx.nc_hit);
    forensics_collect_snapshot_free(ents, nents);
    sb_free(&tsb);
    return total;
}

/* ---- CLI ---- */

static void guesser_usage(FILE *out)
{
    fprintf_term(out,
        "用法：ccs-audit guesser [--path DIR] [--user U] [--since T] [--until T]\n"
        "                      [--limit N] [--decode <编码串>] [--pattern <id>] [--json]\n"
        "                      [--time-budget <秒>]\n"
        "自动 Guesser（设计文档 §3.13）：候选排序，不是答案推导。\n"
        "7 个 pattern：recent_modified_file / planted_files_cluster /\n"
        "  unauthorized_user / malicious_media / backdoor_persistence /\n"
        "  decoded_message / browser_download。\n"
        "只读：不写答案文件、不改系统、不访问 scoring service；输出只到 stdout。\n"
        "置信度只用于排序，不是正确答案概率。\n"
        "时间预算：--time-budget <秒>（可带小数，0=不限；缺省走环境变量\n"
        "  CCS_AUDIT_FORENSICS_TIME_BUDGET 或 120 秒默认）；超时即干净停止\n"
        "  收集，已产出部分结果照常输出并注明“时间预算耗尽”，不是错误。\n"
        "权重覆写：[guesser] <pattern-id>.weight（缺省 1.0，0 视同停用）；停用：<pattern-id>.enabled=false。\n"
        "--limit N：每 pattern 候选上限 1..20（缺省 3，越界报错不钳制）。\n"
        "--json 时 stdout 只输出一个 JSON 文档（含 budget_exceeded 字段），提示走 stderr。\n"
        "选项支持 --opt=value；-- 后不再解析选项。退出码：0 完成（候选多少不影响）、1 执行失败、2 用法错误。\n");
}

/* B-P2-7/8/10（deep11）：guesser 子解析器与主解析器同口径——
 * --opt=value、-- 结束选项、值不得吞已知选项、缺值明示、空值拒绝、
 * 数值溢出/inf 拒绝、重复标量警告（后值覆盖）。 */
static const char *const k_gr_value_opts[] = {
    "--path", "--user", "--since", "--until", "--limit", "--decode",
    "--pattern", "--time-budget", NULL
};
static int gr_is_known_opt(const char *a)
{
    if (!a) return 0;
    for (int i = 0; k_gr_value_opts[i]; i++)
        if (strcmp(a, k_gr_value_opts[i]) == 0) return 1;
    return strcmp(a, "--json") == 0 || strcmp(a, "--help") == 0 ||
           strcmp(a, "-h") == 0 || strcmp(a, "--") == 0;
}

int guesser_cmd(int argc, char **argv, FILE *out)
{
    gr_ensure_config();
    struct guesser_opts o;
    memset(&o, 0, sizeof(o));
    int help = 0, seen_limit = 0, seen_budget = 0, end_opts = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (end_opts) {
            fprintf_term_line(stderr, "guesser：多余参数：%s\n", a);
            guesser_usage(stderr);
            return 2;
        }
        if (strcmp(a, "--") == 0) { end_opts = 1; continue; }
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) { help = 1; continue; }
        if (strcmp(a, "--json") == 0) { o.json = 1; continue; }
        /* 值选项：--opt value 或 --opt=value */
        const char *name = NULL, *value = NULL;
        char namebuf[32];
        for (int k = 0; k_gr_value_opts[k]; k++) {
            size_t nl = strlen(k_gr_value_opts[k]);
            if (strcmp(a, k_gr_value_opts[k]) == 0) {
                name = k_gr_value_opts[k];
                if (i + 1 >= argc || gr_is_known_opt(argv[i + 1])) {
                    fprintf_term(stderr, "guesser：选项 %s 需要一个参数值\n", name);
                    return 2;
                }
                value = argv[++i];
                break;
            }
            if (strncmp(a, k_gr_value_opts[k], nl) == 0 && a[nl] == '=') {
                snprintf(namebuf, sizeof(namebuf), "%s", k_gr_value_opts[k]);
                name = namebuf;
                value = a + nl + 1;
                break;
            }
        }
        if (!name) {
            fprintf_term_line(stderr, "guesser：未知选项：%s\n", a);
            guesser_usage(stderr);
            return 2;
        }
        if (!*value) {
            fprintf_term(stderr, "guesser：选项 %s 的值不得为空\n", name);
            return 2;
        }
        if (strcmp(name, "--path") == 0) {
            if (o.path) fprintf_term(stderr, "guesser：警告：--path 重复给出，后值覆盖前值\n");
            o.path = value;
        } else if (strcmp(name, "--user") == 0) {
            if (o.user) fprintf_term(stderr, "guesser：警告：--user 重复给出，后值覆盖前值\n");
            o.user = value;
        } else if (strcmp(name, "--since") == 0) {
            if (o.since) fprintf_term(stderr, "guesser：警告：--since 重复给出，后值覆盖前值\n");
            o.since = value;
        } else if (strcmp(name, "--until") == 0) {
            if (o.until) fprintf_term(stderr, "guesser：警告：--until 重复给出，后值覆盖前值\n");
            o.until = value;
        } else if (strcmp(name, "--decode") == 0) {
            if (o.decode_input) fprintf_term(stderr, "guesser：警告：--decode 重复给出，后值覆盖前值\n");
            o.decode_input = value;
        } else if (strcmp(name, "--limit") == 0) {
            if (seen_limit) fprintf_term(stderr, "guesser：警告：--limit 重复给出，后值覆盖前值\n");
            seen_limit = 1;
            char *end = NULL;
            errno = 0;
            long v = strtol(value, &end, 10);
            /* B-P2-10：0 不再静默变默认 3、>20 不再静默钳制。 */
            if (errno == ERANGE || end == value || *end != '\0' ||
                v < 1 || v > 20) {
                fprintf_term(stderr, "guesser：--limit 须为 1..20 的整数（每 pattern 候选上限，缺省 3）\n");
                return 2;
            }
            o.limit = v;
        } else if (strcmp(name, "--pattern") == 0) {
            if (o.pattern) fprintf_term(stderr, "guesser：警告：--pattern 重复给出，后值覆盖前值\n");
            o.pattern = value;
            int ndefs = 0;
            const struct guesser_pattern_def *defs = guesser_patterns(&ndefs);
            int ok = 0;
            for (int d = 0; d < ndefs; d++)
                if (strcmp(defs[d].id, o.pattern) == 0) ok = 1;
            if (!ok) {
                fprintf_term_line(stderr, "guesser：未知 pattern：%s\n", o.pattern);
                guesser_usage(stderr);
                return 2;
            }
        } else if (strcmp(name, "--time-budget") == 0) {
            if (seen_budget) fprintf_term(stderr, "guesser：警告：--time-budget 重复给出，后值覆盖前值\n");
            seen_budget = 1;
            char *end = NULL;
            errno = 0;
            double sec = strtod(value, &end);
            if (end == value || *end != '\0' || !isfinite(sec) ||
                sec < 0.0 || sec > 2147483.0 /* LLP64: ms 不溢出 long */) {
                fprintf_term(stderr, "guesser：--time-budget 须为有限非负数秒（0=不限，inf/溢出拒绝）\n");
                return 2;
            }
            if (sec == 0.0) o.time_budget_ms = -1;
            else {
                long ms = (long)(sec * 1000.0 + 0.5);
                o.time_budget_ms = ms < 1 ? 1 : ms;
            }
        }
    }
    if (help) { guesser_usage(out); return 0; }
    int rc = guesser_run(&o, out);
    return rc < 0 ? 1 : 0;
}
