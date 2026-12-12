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
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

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
    if (!end || *end != '\0') return 1.0;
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

/* ---- 候选表 ---- */

struct gr_cand {
    char *candidate;
    double confidence;
    struct sbuf ev; /* 证据行（每行以 "\n" 分隔，不含末尾换行） */
    int n_ev;
};

struct gr_list {
    struct gr_cand *v;
    int n, cap;
};

static void gr_list_free(struct gr_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].candidate);
        sb_free(&l->v[i].ev);
    }
    free(l->v);
    l->v = NULL;
    l->n = l->cap = 0;
}

static double gr_clamp01(double x)
{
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
    for (int i = 0; i < l->n; i++) {
        if (strcmp(l->v[i].candidate, candidate) == 0) {
            if (conf > l->v[i].confidence) l->v[i].confidence = conf;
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
    c->confidence = conf;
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
                                  "vbs", "msi", "scr", "dll", NULL };
    for (int i = 0; exts[i]; i++)
        if (gr_has_ext(path, exts[i])) return 1;
    return 0;
}

static int gr_in_user_dir(const char *path)
{
    return strstr(path, "/home/") != NULL || strstr(path, "C:/Users/") != NULL ||
           strstr(path, "C:\\Users\\") != NULL;
}

static int gr_is_hidden_path(const char *path)
{
    const char *p = path;
    while (*p) {
        if (*p == '/' && p[1] == '.' && p[2] != '\0' && p[2] != '/')
            return 1;
        p++;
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
};

/* 解析 CLUSTER-WINDOW 行：start/end/score/status。返回 1 并填充。 */
struct gr_window {
    time_t start, end;
    int n_files;
    double score;
    int excluded;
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
                out[n].excluded = strncmp(s5 + 7, "excluded", 8) == 0;
                if (out[n].start != (time_t)-1) n++;
            }
        }
        free(tmp);
    }
    return n;
}

static void gr_pattern_recent(const struct gr_ctx *c, struct gr_list *out)
{
    time_t newest = 0;
    for (int i = 0; i < c->nents; i++) {
        if (strcmp(c->ents[i].section, "timeline") != 0) continue;
        time_t t = forensics_parse_time(c->ents[i].time_s);
        if (t > newest) newest = t;
    }
    for (int i = 0; i < c->nents; i++) {
        if (strcmp(c->ents[i].section, "timeline") != 0) continue;
        time_t t = forensics_parse_time(c->ents[i].time_s);
        double rec = 0.5;
        if (t != (time_t)-1 && newest > 0) {
            double age_h = (double)(newest - t) / 3600.0;
            if (age_h < 0) age_h = 0;
            rec = 1.0 / (1.0 + age_h / 24.0);
        }
        int userdir = gr_in_user_dir(c->ents[i].path);
        int susp = gr_susp_ext(c->ents[i].path) || gr_is_hidden_path(c->ents[i].path);
        double conf = 0.45 * rec + 0.25 * (userdir ? 1.0 : 0.0) +
                      0.20 * (susp ? 1.0 : 0.0) + 0.10;
        char ev[512];
        snprintf(ev, sizeof(ev), "timeline: mtime=%s user=%s",
                 c->ents[i].time_s, c->ents[i].user);
        gr_add(out, c->ents[i].path, conf, ev);
    }
}

static void gr_pattern_planted(const struct gr_ctx *c, struct gr_list *out)
{
    struct gr_window wins[FORENSICS_CLUSTER_MAX_WINDOWS];
    int nw = gr_parse_windows(c->cluster_text, wins, FORENSICS_CLUSTER_MAX_WINDOWS);
    for (int i = 0; i < c->nents; i++) {
        if (strcmp(c->ents[i].section, "timeline-cluster") != 0) continue;
        time_t t = forensics_parse_time(c->ents[i].time_s);
        /* 所属窗（候选窗才计分；已排除窗的条目不入选）。 */
        const struct gr_window *w = NULL;
        for (int k = 0; k < nw; k++) {
            if (wins[k].excluded) continue;
            if (t >= wins[k].start && t < wins[k].end) { w = &wins[k]; break; }
        }
        if (!w) continue;
        double dev = 0.5; /* 安装时间 unknown 时取中性值，不猜测 */
        if (c->install_time > 0 && t != (time_t)-1 && t > c->install_time) {
            double days = (double)(t - c->install_time) / 86400.0;
            dev = days / 30.0;
            if (dev > 1.0) dev = 1.0;
        }
        double conc = (double)w->n_files / 10.0;
        if (conc > 1.0) conc = 1.0;
        double conf = 0.4 + 0.3 * dev + 0.3 * conc;
        char ws[32], we[32];
        struct tm tmv;
        char *ev = NULL;
        if (localtime_r(&w->start, &tmv) && strftime(ws, sizeof(ws), "%Y-%m-%d %H:%M:%S", &tmv) > 0 &&
            localtime_r(&w->end, &tmv) && strftime(we, sizeof(we), "%Y-%m-%d %H:%M:%S", &tmv) > 0) {
            ev = str_fmt("timeline-cluster: window=%s..%s files=%d user=%s",
                         ws, we, w->n_files, c->ents[i].user);
        } else {
            ev = str_fmt("timeline-cluster: user=%s", c->ents[i].user);
        }
        gr_add(out, c->ents[i].path, conf, ev);
        free(ev);
    }
}

static void gr_pattern_user(const struct gr_ctx *c, struct gr_list *out)
{
    for (int i = 0; i < c->nents; i++) {
        if (strcmp(c->ents[i].section, "users") != 0) continue;
        const char *detail = c->ents[i].detail;
        double conf = 0.30;
        if (strstr(detail, "不在 scenario")) conf += 0.25;
        if (strstr(detail, "UID 0")) conf += 0.25;
        /* 跨证据：timeline 里有该用户的 home 目录条目。 */
        char home1[256], home2[256];
        snprintf(home1, sizeof(home1), "/home/%s", c->ents[i].user);
        snprintf(home2, sizeof(home2), "C:/Users/%s", c->ents[i].user);
        int cross = 0;
        for (int j = 0; j < c->nents; j++) {
            if (strcmp(c->ents[j].section, "timeline") != 0 &&
                strcmp(c->ents[j].section, "timeline-cluster") != 0)
                continue;
            if (strstr(c->ents[j].path, home1) || strstr(c->ents[j].path, home2)) {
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
        if (strcmp(c->ents[i].section, "find-media") != 0) continue;
        const char *detail = c->ents[i].detail;
        double conf = 0.10;
        if (strstr(detail, "MISMATCH")) conf += 0.50;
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
    const char *best = NULL;
    size_t best_len = 0;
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
            if (len > best_len && len > 0) {
                int pathlike = 0;
                for (size_t k = 0; k < len; k++)
                    if (start[k] == '/' || start[k] == '\\') { pathlike = 1; break; }
                if (pathlike) { best = start; best_len = len; }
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
static int gr_object_class_count(const struct gr_ctx *c, const char *needle,
                                 char *classes_out, size_t out_n)
{
    static const char *classes[] = { "timeline", "users", "startup", "procs",
                                     "logs", "browser", "find-media", NULL };
    int seen[7] = { 0 };
    int n = 0;
    for (int i = 0; i < c->nents; i++) {
        const char *sec = c->ents[i].section;
        if (strcmp(sec, "timeline-cluster") == 0) sec = "timeline";
        int ci = -1;
        for (int k = 0; classes[k]; k++)
            if (strcmp(sec, classes[k]) == 0) { ci = k; break; }
        if (ci < 0 || seen[ci]) continue;
        char nd[256] = "";
        if (!gr_object_needle(c->ents[i].detail, c->ents[i].path, nd, sizeof(nd)))
            continue;
        if (strcasecmp(nd, needle) != 0) continue;
        seen[ci] = 1;
        n++;
    }
    if (classes_out && out_n > 0) {
        classes_out[0] = '\0';
        for (int k = 0; classes[k]; k++) {
            if (!seen[k]) continue;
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
        if (strcmp(c->ents[i].section, "startup") != 0 &&
            strcmp(c->ents[i].section, "procs") != 0)
            continue;
        const char *detail = c->ents[i].detail;
        double conf = 0.30;
        if (gr_susp_cmd_marker(detail)) conf += 0.40;
        /* 跨证据：procs 里有同名/同路径的监听或可疑进程。 */
        int cross = 0;
        if (strcmp(c->ents[i].section, "startup") == 0) {
            for (int j = 0; j < c->nents; j++) {
                if (strcmp(c->ents[j].section, "procs") != 0) continue;
                const char *pp = c->ents[j].path;
                /* P2-22(a)：裸 strstr(detail,"nc") 改词元匹配，
                 * 含 nc 子串的合法词不再误触发交叉加分。 */
                char *dlow = xstrdup(detail);
                for (char *q = dlow; *q; q++)
                    *q = (char)tolower((unsigned char)*q);
                int nc_hit = gr_token_hit(dlow, "nc") ||
                             gr_token_hit(dlow, "ncat") ||
                             gr_token_hit(dlow, "netcat");
                free(dlow);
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
        if (gr_object_needle(detail, c->ents[i].path, needle, sizeof(needle))) {
            char classes[256] = "";
            int nclass = gr_object_class_count(c, needle, classes, sizeof(classes));
            if (nclass >= 4) {
                conf += 0.25;
                snprintf(cross_ev, sizeof(cross_ev),
                         "cross-evidence classes=%d: %s", nclass, classes);
            } else if (nclass >= 3) {
                conf += 0.15;
                snprintf(cross_ev, sizeof(cross_ev),
                         "cross-evidence classes=%d: %s", nclass, classes);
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
        if (strcmp(c->ents[i].section, "decode") != 0) continue;
        const char *detail = c->ents[i].detail;
        /* detail 形如 "chain=base64->rot13 conf=0.700 plain=hello secret"。 */
        const char *pp = strstr(detail, "plain=");
        if (!pp) continue;
        pp += 6;
        const char *cp = strstr(detail, "conf=");
        double base = c->ents[i].confidence;
        if (cp) base = strtod(cp + 5, NULL);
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

static void gr_pattern_browser(const struct gr_ctx *c, struct gr_list *out)
{
    for (int i = 0; i < c->nents; i++) {
        if (strcmp(c->ents[i].section, "browser") != 0) continue;
        const char *detail = c->ents[i].detail;
        /* detail 为 SQL 行 "时间\t路径/URL\t..." 或 strings 回退的 URL。
         * 候选：含风险扩展名的下载目标路径或 URL。 */
        int risky = gr_susp_ext(detail) ||
                    strstr(detail, ".exe") != NULL || strstr(detail, ".msi") != NULL;
        if (!risky) continue;
        const char *cand = detail;
        /* 取第一个含 "http" 的子串为候选，否则取含风险扩展名的字段。 */
        char *url = strstr(detail, "http");
        char candbuf[1024];
        if (url) {
            size_t k = 0;
            while (url[k] && !isspace((unsigned char)url[k]) && url[k] != '"' &&
                   url[k] != '\'' && k + 1 < sizeof(candbuf)) {
                candbuf[k] = url[k];
                k++;
            }
            candbuf[k] = '\0';
            cand = candbuf;
        }
        double conf = 0.35;
        /* 文件是否仍存在（只读探测；路径无法判定写 unknown，取中性值）。
         * deep7 F4：cand[0] 读 NUL 终止符恒合法，但 Windows 盘符分支
         * 读 cand[1]/cand[2]；cand 可能来自短 detail（空串/1–2 字符），
         * 须先判长度再索引，否则越界读。 */
        size_t clen = strlen(cand);
        if (cand[0] == '/' || (clen >= 3 && cand[1] == ':' &&
                               (cand[2] == '/' || cand[2] == '\\'))) {
            conf += eng_is_regular_file(cand) ? 0.30 : 0.0; /* U4：目录同名不加分 */
        } else {
            conf += 0.15;
        }
        /* 时间：有时间戳计近期分，无时间戳取中性值。 */
        if (strcmp(c->ents[i].time_s, "unknown") != 0) conf += 0.20;
        else conf += 0.15;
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
        if (!guesser_pattern_enabled(defs[d].id)) continue;
        fprintf_term(out, "  - pattern: %s\n", defs[d].id);
        fprintf_term(out, "    title: %s\n", defs[d].title);
        fprintf_term(out, "    input: %s\n", defs[d].input);
        fprintf_term(out, "    rank_by: %s\n", defs[d].rank_by);
        if (lists[d].n == 0) {
            fprintf_term(out, "    candidates: （无候选）\n");
            continue;
        }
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

static void gr_print_json(FILE *out, const struct guesser_pattern_def *defs,
                          int ndefs, struct gr_list *lists, const char *only)
{
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "{\"draft\":true,\"truncated\":%s,\"note\":\"confidence is ranking-only, not a probability\",\"guesses\":[",
            g_collect_truncated ? "true" : "false");
    int first = 1;
    for (int d = 0; d < ndefs; d++) {
        if (only && strcmp(defs[d].id, only) != 0) continue;
        if (!guesser_pattern_enabled(defs[d].id)) continue;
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
    sb_add(&sb, "]}\n");
    fputs_term(out, sb.buf);
    sb_free(&sb);
}

/* ---- 主流程 ---- */

int guesser_run(const struct guesser_opts *o, FILE *out)
{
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

    /* 读回 tmpfile 全文（供聚类窗解析）与条目快照。 */
    rewind(tmp);
    struct sbuf tsb;
    sb_init(&tsb);
    char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), tmp)) > 0) sb_addn(&tsb, buf, r);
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

    struct gr_list *lists = xmalloc((size_t)ndefs * sizeof(*lists));
    for (int d = 0; d < ndefs; d++) {
        memset(&lists[d], 0, sizeof(lists[d]));
        if (o->pattern && strcmp(defs[d].id, o->pattern) != 0) continue;
        if (!guesser_pattern_enabled(defs[d].id)) continue;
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
        if (lists[d].n > per) {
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
    if (o->json) gr_print_json(out, defs, ndefs, lists, o->pattern);
    else gr_print_text(out, defs, ndefs, lists, o->pattern);
    if (g_collect_truncated && !o->json)
        fprintf_term(out, "（注意：证据收集已达 500 条上限，结果已截断、"
                        "可能不完整，排在上限之后的 planted 文件可能被漏掉；"
                        "请用 --path 缩小范围后重跑）\n");

    /* D4-P1-11：预算耗尽时注明输出不完整（先读 flag 再 finish，
     * finish 会清 flag）。 */
    if (forensics_budget_exceeded_flag())
        fprintf_term(out, "（注意：时间预算耗尽（预算 %.3g 秒）；本次输出不完整，"
                        "需人工复核，或用 --time-budget 调大预算后重跑）\n",
                     forensics_budget_seconds());
    forensics_budget_finish();

    for (int d = 0; d < ndefs; d++) gr_list_free(&lists[d]);
    free(lists);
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
        "权重覆写：[guesser] <pattern-id>.weight（缺省 1.0）；停用：<pattern-id>.enabled=false。\n");
}

int guesser_cmd(int argc, char **argv, FILE *out)
{
    if (argc >= 1 && (strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0)) {
        guesser_usage(out);
        return 0;
    }
    gr_ensure_config();
    struct guesser_opts o;
    memset(&o, 0, sizeof(o));
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--path") == 0 && i + 1 < argc) o.path = argv[++i];
        else if (strcmp(a, "--user") == 0 && i + 1 < argc) o.user = argv[++i];
        else if (strcmp(a, "--since") == 0 && i + 1 < argc) o.since = argv[++i];
        else if (strcmp(a, "--until") == 0 && i + 1 < argc) o.until = argv[++i];
        else if (strcmp(a, "--limit") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (end && *end == '\0' && v >= 0) o.limit = v;
            else { fprintf_term(stderr, "guesser：--limit 须为非负整数\n"); return 2; }
        }
        else if (strcmp(a, "--decode") == 0 && i + 1 < argc) o.decode_input = argv[++i];
        else if (strcmp(a, "--pattern") == 0 && i + 1 < argc) {
            o.pattern = argv[++i];
            int ndefs = 0;
            const struct guesser_pattern_def *defs = guesser_patterns(&ndefs);
            int ok = 0;
            for (int d = 0; d < ndefs; d++)
                if (strcmp(defs[d].id, o.pattern) == 0) ok = 1;
            if (!ok) {
                fprintf_term(stderr, "guesser：未知 pattern：%s\n", o.pattern);
                guesser_usage(stderr);
                return 2;
            }
        }
        else if (strcmp(a, "--json") == 0) o.json = 1;
        else if (strcmp(a, "--time-budget") == 0 && i + 1 < argc) {
            /* D4-P1-11：与 forensics --time-budget 同口径（秒，可带小数；
             * 0=不限；负数/非数字拒绝）。 */
            char *end = NULL;
            const char *varg = argv[++i];
            double sec = strtod(varg, &end);
            if (end == varg || *end != '\0' || sec != sec || sec < 0.0) {
                fprintf_term(stderr, "guesser：--time-budget 须为非负数秒（0=不限）\n");
                return 2;
            }
            if (sec == 0.0) o.time_budget_ms = -1;
            else if (sec * 1000.0 >= (double)(LONG_MAX / 2)) o.time_budget_ms = LONG_MAX / 2;
            else o.time_budget_ms = (long)(sec * 1000.0 + 0.5);
        }
        else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            guesser_usage(out);
            return 0;
        }
        else {
            fprintf_term(stderr, "guesser：未知选项：%s\n", a);
            guesser_usage(stderr);
            return 2;
        }
    }
    int rc = guesser_run(&o, out);
    return rc < 0 ? 1 : 0;
}
