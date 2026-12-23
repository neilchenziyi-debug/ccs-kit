#include "config.h"
#include "util.h"
#include "engine/engine.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/syscall.h>
#endif

#ifdef _WIN32
#define getline ccs_getline /* MinGW 无 getline：compat 等价实现（声明经 util.h→compat.h） */
#endif

struct cfg_entry { char *section, *key, *value; int source; };
static struct cfg_entry *g_entries = NULL;
static size_t g_n = 0, g_cap = 0;
static char *g_source = NULL;

/* deep11 A-P2-1：(section,key) 哈希索引。旧 cfg_add_sourced/cfg_get
 * 全表线性查找，3 万键配置解析呈二次复杂度（validate 约 31s）。
 * 开放寻址表存条目下标+1（0=空槽）；条目只追加/原地覆写，删除
 * （ambient 清除）后整表重建。 */
static size_t *g_hash = NULL;
static size_t g_hash_cap = 0;

static size_t cfg_hash_key(const char *section, const char *key)
{
    size_t h = (size_t)1469598103934665603ULL;
    const unsigned char *p;
    for (p = (const unsigned char *)section; *p; p++) { h ^= *p; h *= (size_t)1099511628211ULL; }
    h ^= 0xffu; h *= (size_t)1099511628211ULL;
    for (p = (const unsigned char *)key; *p; p++) { h ^= *p; h *= (size_t)1099511628211ULL; }
    return h;
}

static void cfg_hash_rebuild(size_t cap)
{
    free(g_hash);
    g_hash = NULL;
    g_hash_cap = 0;
    if (cap < 64) cap = 64;
    g_hash = xmalloc(cap * sizeof(size_t));
    memset(g_hash, 0, cap * sizeof(size_t));
    g_hash_cap = cap;
    for (size_t i = 0; i < g_n; i++) {
        size_t h = cfg_hash_key(g_entries[i].section, g_entries[i].key) & (cap - 1);
        while (g_hash[h]) h = (h + 1) & (cap - 1);
        g_hash[h] = i + 1;
    }
}

static long cfg_index_find(const char *section, const char *key)
{
    if (!g_hash_cap) return -1;
    size_t h = cfg_hash_key(section, key) & (g_hash_cap - 1);
    while (g_hash[h]) {
        size_t i = g_hash[h] - 1;
        if (strcmp(g_entries[i].section, section) == 0 &&
            strcmp(g_entries[i].key, key) == 0)
            return (long)i;
        h = (h + 1) & (g_hash_cap - 1);
    }
    return -1;
}

/* ---- M6-B baked-vs-ambient 审计状态（设计 §4.3 第 2 条） ----
 * 由 profile_load_all 的一次分层加载会话填写；cfg_reset() 不清零
 * （(d) 步快照/重放时也要复位 store，审计状态须活到会话结束），
 * 会话开始时由 cfg_reset_load_audit() 显式清零。 */
static int g_baked_loaded = 0;      /* 本次会话是否加载过 baked 层 */
static int g_ambient_allowed = 0;   /* baked 是否显式允许 ambient 参与 */
static int g_ambient_suppressed = 0; /* 被清除的 ambient 条目数 */

int cfg_baked_loaded(void) { return g_baked_loaded; }
int cfg_ambient_allowed_by_baked(void) { return g_ambient_allowed; }
int cfg_ambient_suppressed_count(void) { return g_ambient_suppressed; }

void cfg_reset_load_audit(void)
{
    g_baked_loaded = 0;
    g_ambient_allowed = 0;
    g_ambient_suppressed = 0;
}

const char *cfg_source_path(void) { return g_source; }

const char *cfg_source_name(int source)
{
    switch (source) {
    case CFG_SRC_BUILTIN_TEMPLATE: return "builtin-template";
    case CFG_SRC_CONFIG: return "config";
    case CFG_SRC_BAKED: return "baked";
    case CFG_SRC_EXPLICIT: return "explicit";
    case CFG_SRC_CLI: return "CLI";
    case CFG_SRC_OVERRIDE: return "override";
    case CFG_SRC_CWD_TEMPLATE: return "cwd-template";
    case CFG_SRC_ENV_TEMPLATE: return "env-template";
    default: return "?";
    }
}

int cfg_entry_count(void) { return (int)g_n; }

static const struct cfg_entry *cfg_entry_at(int i)
{
    if (i < 0 || (size_t)i >= g_n) return NULL;
    return &g_entries[i];
}

const char *cfg_entry_section(int i)
{
    const struct cfg_entry *e = cfg_entry_at(i);
    return e ? e->section : NULL;
}

const char *cfg_entry_key(int i)
{
    const struct cfg_entry *e = cfg_entry_at(i);
    return e ? e->key : NULL;
}

const char *cfg_entry_value(int i)
{
    const struct cfg_entry *e = cfg_entry_at(i);
    return e ? e->value : NULL;
}

int cfg_entry_source(int i)
{
    const struct cfg_entry *e = cfg_entry_at(i);
    return e ? e->source : -1;
}

/* deep11 A-P2-1：字符串集合（开放寻址，借指针不拥有），供
 * cfg_list_sections/cfg_list_keys 去重，避免 O(n^2)。 */
struct strset { const char **slots; size_t cap, n; };
static int strset_add(struct strset *set, const char *s)
{
    if (!set->cap || (set->n + 1) * 10 > set->cap * 7) {
        size_t ncap = set->cap ? set->cap * 2 : 64;
        const char **nslots = xmalloc(ncap * sizeof(char *));
        memset(nslots, 0, ncap * sizeof(char *));
        for (size_t i = 0; i < set->cap; i++) {
            if (!set->slots[i]) continue;
            size_t h = cfg_hash_key("", set->slots[i]) & (ncap - 1);
            while (nslots[h]) h = (h + 1) & (ncap - 1);
            nslots[h] = set->slots[i];
        }
        free(set->slots);
        set->slots = nslots;
        set->cap = ncap;
    }
    size_t h = cfg_hash_key("", s) & (set->cap - 1);
    while (set->slots[h]) {
        if (strcmp(set->slots[h], s) == 0) return 0;
        h = (h + 1) & (set->cap - 1);
    }
    set->slots[h] = s;
    set->n++;
    return 1;
}

char **cfg_list_sections(int *n)
{
    char **out = NULL;
    int cnt = 0;
    struct strset seen = { 0 };
    for (size_t i = 0; i < g_n; i++) {
        if (!strset_add(&seen, g_entries[i].section)) continue;
        out = xrealloc(out, (size_t)(cnt + 1) * sizeof(char *));
        out[cnt++] = xstrdup(g_entries[i].section);
    }
    free(seen.slots);
    if (n) *n = cnt;
    return out;
}

char **cfg_list_keys(const char *section, int *n)
{
    char **out = NULL;
    int cnt = 0;
    if (section) {
        struct strset seen = { 0 };
        for (size_t i = 0; i < g_n; i++) {
            if (strcmp(g_entries[i].section, section) != 0) continue;
            if (!strset_add(&seen, g_entries[i].key)) continue;
            out = xrealloc(out, (size_t)(cnt + 1) * sizeof(char *));
            out[cnt++] = xstrdup(g_entries[i].key);
        }
        free(seen.slots);
    }
    if (n) *n = cnt;
    return out;
}

int cfg_source_of(const char *section, const char *key)
{
    long i = cfg_index_find(section, key);
    return i >= 0 ? g_entries[i].source : -1;
}

void cfg_reset(void)
{
    for (size_t i = 0; i < g_n; i++) {
        free(g_entries[i].section);
        free(g_entries[i].key);
        free(g_entries[i].value);
    }
    free(g_entries);
    g_entries = NULL;
    g_n = g_cap = 0;
    free(g_hash);
    g_hash = NULL;
    g_hash_cap = 0;
    free(g_source);
    g_source = NULL;
}

/* 同 (section,key) 的条目后写覆盖先写（last-write-wins）：分层加载时
 * 用户配置层覆盖模板层、后加载的层覆盖先加载的层均依赖此语义；
 * 覆盖时来源一并更新为后写者的来源。 */
static void cfg_add_sourced(const char *section, const char *key, const char *value, int source)
{
    long found = cfg_index_find(section, key);
    if (found >= 0) {
        free(g_entries[found].value);
        g_entries[found].value = xstrdup(value);
        g_entries[found].source = source;
        return;
    }
    if (g_n == g_cap) {
        g_cap = g_cap ? g_cap * 2 : 32;
        g_entries = xrealloc(g_entries, g_cap * sizeof(struct cfg_entry));
    }
    if (!g_hash_cap || (g_n + 1) * 10 > g_hash_cap * 7)
        cfg_hash_rebuild(g_hash_cap ? g_hash_cap * 2 : 64);
    g_entries[g_n].section = xstrdup(section);
    g_entries[g_n].key = xstrdup(key);
    g_entries[g_n].value = xstrdup(value);
    g_entries[g_n].source = source;
    {
        size_t h = cfg_hash_key(section, key) & (g_hash_cap - 1);
        while (g_hash[h]) h = (h + 1) & (g_hash_cap - 1);
        g_hash[h] = g_n + 1;
    }
    g_n++;
}

void cfg_set_sourced(const char *section, const char *key, const char *value, int source)
{
    cfg_add_sourced(section, key, value, source);
}

#ifndef _WIN32
/* ---- High-1（审查报告 §二）：不跟随符号链接的文件打开与 fd 级信任判定 ----
 * 旧实现是 stat(path) 校验 + 调用方按路径 fopen() 读取：stat 跟随符号
 * 链接，且校验与读取之间可被替换，是典型 check-then-open TOCTOU。
 * 新实现的三条规则：
 *  1. 最终文件只经 open(O_RDONLY | O_NOFOLLOW | O_CLOEXEC) 打开；
 *     校验（fstat）与读取（fdopen）共用同一个 fd，绝不按路径二次打开。
 *  2. 父目录逐级 openat 解析：每段用 O_NOFOLLOW 打开并持有 fd，
 *     下一段相对该 fd 解析，不经过路径字符串重解析；目录性由
 *     每段的 fstat S_ISDIR 判定（不用 O_DIRECTORY：它会使符号
 *     链接成分报 ENOTDIR 而非 ELOOP）。
 *     Linux 优先用一次 openat2(RESOLVE_NO_SYMLINKS) 原子完成；
 *     openat2 不可用/失败时退回逐级 openat（同等拒绝 symlink，
 *     绝不退回 stat 方案）。
 *  3. 特权信任策略（属主 root 且非组/他人可写；root 拒绝、非 root
 *     警告放行）只在已打开的 fd 上用 fstat() 判定。
 * 信任策略只对搜索路径（ambient，来源 CFG_SRC_CONFIG）生效：显式
 * --config / 出厂模板 / baked 层仍用普通 open（允许符号链接），但
 * 同样解析自同一 fd；custom 文件走同一套原语（见 custom.c）。 */
#ifdef __linux__
/* openat2 入参结构（与 <linux/openat2.h> 的 struct open_how 同布局；
 * 本地定义以免依赖 _GNU_SOURCE 才可见的 libc 包装）。 */
struct ccs_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
#define CCS_RESOLVE_NO_SYMLINKS 0x04ULL /* RESOLVE_NO_SYMLINKS */
#endif

/* 逐级 openat 解析：从已验证的目录 fd 出发逐段打开，任一段为符号
 * 链接即 ELOOP 失败；最终段同样 O_NOFOLLOW。parent_fd_out 非空时
 * 返回直接父目录的 fd（调用方负责 close；两个 fd 都是打开时那个
 * 对象，校验必须 fstat 它们，绝不按路径重 stat）。
 * O_NONBLOCK：FIFO/设备文件 open 不阻塞——随后 fstat 的 S_ISREG
 * 判定会拒绝非普通文件，绝不在此挂住。 */
static int ccs_open_nofollow_walk(const char *path, int *parent_fd_out)
{
    if (parent_fd_out) *parent_fd_out = -1;
    if (!path || !*path) { errno = EINVAL; return -1; }
    int dirfd;
    const char *p = path;
    if (*p == '/') {
        dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) return -1;
        while (*p == '/') p++;
    } else {
        /* 相对路径：先 pin 住当前工作目录，后续全程不再碰路径字符串。 */
        dirfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) return -1;
    }
    if (!*p) { close(dirfd); errno = EINVAL; return -1; } /* "/" 或 "" */
    /* 分词：跳过空段与 "."；".." 保留（openat 相对已持 fd 解析，
     * 指向该目录的真实父目录，不是符号链接）。 */
    char *copy = xstrdup(p);
    char *toks[256];
    int ntok = 0, overflow = 0;
    char *save = NULL, *tok = strtok_r(copy, "/", &save);
    while (tok) {
        if (strcmp(tok, ".") != 0) {
            if (ntok >= (int)(sizeof(toks) / sizeof(toks[0]))) { overflow = 1; break; }
            toks[ntok++] = tok;
        }
        tok = strtok_r(NULL, "/", &save);
    }
    int fd = -1;
    if (overflow || ntok == 0) {
        errno = EINVAL;
        goto out;
    }
    for (int i = 0; i < ntok - 1; i++) {
        /* 注意：此处不用 O_DIRECTORY——它会使符号链接成分报 ENOTDIR
         * 而非 ELOOP；目录性由紧随的 fstat S_ISDIR 判定（非目录同样
         * 报 ENOTDIR）。O_NONBLOCK 防 FIFO 成分阻塞 open。 */
        int nfd = openat(dirfd, toks[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (nfd < 0) goto out;
        struct stat st;
        if (fstat(nfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
            close(nfd);
            errno = ENOTDIR;
            goto out;
        }
        close(dirfd);
        dirfd = nfd;
    }
    fd = openat(dirfd, toks[ntok - 1], O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) goto out;
    if (parent_fd_out) {
        *parent_fd_out = dirfd;
        dirfd = -1; /* 父目录 fd 所有权交给调用方 */
    }
out:
    if (dirfd >= 0) close(dirfd);
    free(copy);
    if (fd < 0 && parent_fd_out) *parent_fd_out = -1;
    return fd;
}

/* 不跟随任何符号链接成分打开 path，返回文件 fd（失败 -1，errno 置位）。
 * parent_fd_out 非空时同时返回直接父目录 fd（调用方 close）。
 * parent_fd_out 非空时直接走逐级解析（openat2 不返回父目录 fd）；
 * 否则 Linux 先试 openat2，失败即退回逐级解析。 */
int cfg_open_nofollow(const char *path, int *parent_fd_out)
{
    if (!path || !*path) { errno = EINVAL; return -1; }
    if (parent_fd_out) {
        *parent_fd_out = -1;
        return ccs_open_nofollow_walk(path, parent_fd_out);
    }
#if defined(__linux__) && defined(SYS_openat2)
    {
        struct ccs_open_how how;
        memset(&how, 0, sizeof(how));
        how.flags = (uint64_t)(O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        how.resolve = CCS_RESOLVE_NO_SYMLINKS;
        long r = syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
        if (r >= 0) return (int)r;
        /* 失败即退回逐级解析：openat2 的 ELOOP/ENOENT 等在逐级解析中
         * 会以同样原因失败，不掩盖错误；ENOSYS（老内核）则走退路。 */
    }
#endif
    return ccs_open_nofollow_walk(path, NULL);
}

/* 对已打开 fd 做特权信任判定（与 cfg_privileged_file_trust_ok 同口径，
 * 但用 fstat(fd) 而非 stat(path)：校验与读取的是同一个对象）。
 * 1=可加载（root+可信，或非 root 警告放行），0=拒绝。 */
int cfg_privileged_fd_trust_ok(int fd, const char *path)
{
    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "config: 无法校验 %s（fstat 失败），按不可信处理\n", path);
        return 0;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "config: 拒绝加载 %s：不是普通文件\n", path);
        return 0;
    }
    if (st.st_uid == 0 && (st.st_mode & 022) == 0) return 1;
    if (geteuid() == 0) {
        fprintf(stderr, "config: 拒绝加载 %s：搜索路径配置须属主为 root 且非组/其他可写"
                        "（当前 uid=%d mode=%03o）；请 chown root、chmod 600 后再试\n",
                path, (int)st.st_uid, (unsigned)(st.st_mode & 0777));
        return 0;
    }
    fprintf(stderr, "config: 警告：%s 属主非 root 或组/其他可写（uid=%d mode=%03o），"
                    "以 root 运行时将被拒绝加载\n",
            path, (int)st.st_uid, (unsigned)(st.st_mode & 0777));
    return 1;
}
#endif /* _WIN32 */

/* 解析已打开 FILE* 的 INI 内容并按 source 记录；cfg_parse_file_mode 共用。
 * P2-24：先解析到临时表，完整成功才合并进全局 store；语法错误返回
 * -1 且本次解析的全部条目回滚（不污染已加载层、不让 pack 合并校验
 * 拿到截断配置）。只有完整成功才更新 g_source。 */
static int cfg_parse_stream(FILE *f, const char *path, int source,
                            const char *only_section)
{
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen;
    int lineno = 0, rc = 0;
    char section[128] = "";
    struct cfg_entry *tmp = NULL;
    size_t ntmp = 0, captmp = 0;
    struct strset dup_seen = { 0 }; /* deep11 A-P2-5 同文件重复键检测 */
    char **dup_owned = NULL;
    size_t ndup_owned = 0;
    /* D4-P2-03：文件大小上限（fseek/ftell；不可定位或超限即拒绝。
     * 调用方只传普通文件，fseek 失败按 fail-closed 处理）。 */
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "config: %s: 无法定位文件大小\n", path);
        fclose(f);
        return -1;
    }
    {
        long fsize = ftell(f);
        if (fsize < 0 || (unsigned long)fsize > CCS_CONFIG_MAX_FILE_SIZE) {
            fprintf(stderr, "config: %s: 文件过大（上限 %u 字节）\n",
                    path, CCS_CONFIG_MAX_FILE_SIZE);
            fclose(f);
            return -1;
        }
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "config: %s: 无法定位文件大小\n", path);
        fclose(f);
        return -1;
    }
    while ((llen = getline(&line, &lcap, f)) >= 0) {
        lineno++;
        /* D4-P2-03：单行长度上限；超长行拒绝加载（getline 本身无界）。 */
        if ((size_t)llen > CCS_CONFIG_MAX_LINE_LEN) {
            fprintf(stderr, "config: %s:%d: 行过长（上限 %u 字节）\n",
                    path, lineno, CCS_CONFIG_MAX_LINE_LEN);
            rc = -1; break;
        }
        /* deep11 A-P2-5：含 NUL 的行整行拒绝（旧实现按 C 串处理，
         * NUL 后内容不可见，destructive=false\0true 可藏尾）。 */
        if (memchr(line, '\0', (size_t)llen) != NULL) {
            fprintf(stderr, "config: %s:%d: 行含 NUL 字节，拒绝加载\n",
                    path, lineno);
            rc = -1; break;
        }
        /* deep11 建议 1：UTF-8 BOM 自动剥离（Windows 编辑器常见）；
         * UTF-16 BOM 明确报错，不再给含糊的 key=value 期望。 */
        if (lineno == 1 && llen >= 3 &&
            (unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB &&
            (unsigned char)line[2] == 0xBF) {
            memmove(line, line + 3, (size_t)llen - 2);
            llen -= 3;
        } else if (lineno == 1 && llen >= 2 &&
                   (((unsigned char)line[0] == 0xFF && (unsigned char)line[1] == 0xFE) ||
                    ((unsigned char)line[0] == 0xFE && (unsigned char)line[1] == 0xFF))) {
            fprintf(stderr, "config: %s:%d: 文件为 UTF-16 编码，请另存为 UTF-8\n",
                    path, lineno);
            rc = -1; break;
        }
        char *t = trim(line);
        if (*t == '\0' || *t == '#' || *t == ';') continue;
        if (*t == '[') {
            char *close = strchr(t, ']');
            if (!close) {
                fprintf(stderr, "config: %s:%d: 段头缺少 ']'\n", path, lineno);
                rc = -1; break;
            }
            /* deep11 A-P2-5：段头 ']' 后只许空白/注释。旧实现丢弃
             * 尾随内容，[core] destructive = true junk 会静默丢键。 */
            {
                char *rest = trim(close + 1);
                if (*rest != '\0' && *rest != '#' && *rest != ';') {
                    fprintf(stderr, "config: %s:%d: 段头 ']' 后有尾随内容：%s"
                                    "（只许空白或注释；键值请另起一行）\n",
                            path, lineno, rest);
                    rc = -1; break;
                }
            }
            *close = '\0';
            const char *sname = trim(t + 1);
            if (strlen(sname) >= sizeof(section)) {
                fprintf(stderr, "config: %s:%d: 段名过长（上限 %llu 字符）\n",
                        path, lineno, (unsigned long long)(sizeof(section) - 1));
                rc = -1; break;
            }
            snprintf(section, sizeof(section), "%s", sname);
            if (only_section && strcmp(section, only_section) != 0) {
                fprintf(stderr, "config: %s:%d: --scenario 文件只允许 [%s] 段，"
                                "出现 [%s] 段拒绝加载（其他段请用 --config）\n",
                        path, lineno, only_section, section);
                rc = -1; break;
            }
            if (section[0] == '\0') {
                fprintf(stderr, "config: %s:%d: 空段名\n", path, lineno);
                rc = -1; break;
            }
            continue;
        }
        char *eq = strchr(t, '=');
        if (!eq) {
            fprintf(stderr, "config: %s:%d: 期望 'key = value' 形式\n", path, lineno);
            rc = -1; break;
        }
        if (section[0] == '\0') {
            fprintf(stderr, "config: %s:%d: 键出现在任何段之前\n", path, lineno);
            rc = -1; break;
        }
        *eq = '\0';
        char *key = trim(t);
        char *val = trim(eq + 1);
        /* deep16 A-P1-5：[scenario] 行内注释剥离。操作员照 ReadMe
         * 手写 "authorized_users = root # 清单" 时，旧解析把 # 与
         * 注释词当用户名（生成 #/x 期望用户、删除门基线被污染）。
         * 只剥 scenario 段（其他段值可含合法 #/;，如口令策略串）；
         * 注释须以空白+#/; 起（值内无空白的 # 不剥）；引号包裹的
         * 值不剥（引号内 # 是数据）。 */
        if (strcmp(section, "scenario") == 0) {
            /* deep48 A-P1-4: quote-aware inline comment
             * scan (ps1 Strip-InlineComment same table):
             * #/; inside quotes is data even when the
             * value does not start with a quote
             * (alice, "Smith # Jr"); apostrophe inside
             * a word (O'Brien) does not open a quote -
             * single quote opens only at start or after
             * comma/space and closes only before
             * comma/space/end. */
            if (val[0] == '#' || val[0] == ';') val[0] = '\0';
            int in_s = 0, in_d = 0;
            for (char *p = val; *p; p++) {
                if (*p == '"' && !in_s) { in_d = !in_d; continue; }
                if (*p == '\'' && !in_d) {
                    if (in_s) {
                        if (p[1] == '\0' || p[1] == ',' ||
                            p[1] == ' ' || p[1] == '\t')
                            in_s = 0;
                    } else if (p == val || p[-1] == ',' ||
                               p[-1] == ' ' || p[-1] == '\t') {
                        in_s = 1;
                    }
                    continue;
                }
                if (!in_s && !in_d && p > val &&
                    (p[-1] == ' ' || p[-1] == '\t') &&
                    (*p == '#' || *p == ';')) {
                    p[-1] = '\0';
                    break;
                }
            }
            val = trim(val);
        }
        /* 去掉值两侧的引号。deep48 A-P1-3: a quoted
         * value containing a comma is ONE list item
         * ("Smith, John"); stripping the outer quotes
         * would split it into two names downstream,
         * so keep the quotes for cfg_get_list /
         * csv_tokens to honour. Scalar consumers see
         * the quoted form only for comma values. */
        size_t vl = strlen(val);
        if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') || (val[0] == '\'' && val[vl - 1] == '\''))) {
            int inner_comma = 0, inner_other = 0;
            for (size_t k = 1; k + 1 < vl; k++) {
                if (val[k] == ',') inner_comma = 1;
                else if (val[k] != ' ' && val[k] != '\t')
                    inner_other = 1;
            }
            if (!inner_other) inner_comma = 0;
            if (!inner_comma) {
                val[vl - 1] = '\0';
                val++;
            }
        }
        if (*key == '\0') {
            fprintf(stderr, "config: %s:%d: 空键名\n", path, lineno);
            rc = -1; break;
        }
        /* deep11 A-P2-1/A-P2-5：临时表只追加（合并时 cfg_add 按
         * 哈希 last-write-wins，位置取首次）；同文件重复键至少警告，
         * [core] 钉值键重复直接拒绝（重复覆写曾可绕过钉值 grep 探针：
         * 先写 destructive=false 满足探针、后写 true 生效）。 */
        {
            char *tag = str_fmt("%s\x1f%s", section, key);
            dup_owned = xrealloc(dup_owned, (ndup_owned + 1) * sizeof(char *));
            dup_owned[ndup_owned++] = tag;
            if (!strset_add(&dup_seen, tag)) {
                static const char *const pinned[] = {
                    "destructive", "quarantine_enabled", "fix_tier",
                    "allowed_profiles", "allow_ambient_config",
                    "auto_fix_authorized", "custom_allow_cmd_empty",
                    "allow_recursive_delete", "schema_validation",
                    "output_dir", "local_deb_dir", "disabled_checks",
                    "custom_checks_file", NULL
                };
                int is_pinned = 0;
                if (strcmp(section, "core") == 0)
                    for (int pi = 0; pinned[pi]; pi++)
                        if (strcmp(key, pinned[pi]) == 0) is_pinned = 1;
                if (is_pinned) {
                    fprintf(stderr, "config: %s:%d: [core] 钉值键 %s 在同一文件内重复，拒绝加载\n",
                            path, lineno, key);
                    rc = -1; break;
                }
                /* deep20 P1-3：[scenario] 同键重复拒绝加载。
                 * 操作员把长名单拆两行写（直觉并集）时旧口径
                 * 后写覆盖，第一行用户落到基线外会被删除门当
                 * 未授权用户。选拒绝而非并集：标量键
                 * （remote_access 等）并集无语义，且并集会
                 * 静默复活本想覆盖掉的旧名单；拒绝迫使合并
                 * 成一行人工核对。跨文件分层覆盖不受影响。 */
                if (strcmp(section, "scenario") == 0) {
                    fprintf(stderr, "config: %s:%d: [scenario] %s 在同一文件内重复，拒绝加载（请合并为一行，重复行后写覆盖会截断名单）\n",
                            path, lineno, key);
                    rc = -1; break;
                }
                fprintf(stderr, "config: 警告：%s:%d: [%s] %s 在同一文件内重复，后写值生效\n",
                        path, lineno, section, key);
            }
        }
        if (ntmp == captmp) {
            captmp = captmp ? captmp * 2 : 32;
            tmp = xrealloc(tmp, captmp * sizeof(struct cfg_entry));
        }
        tmp[ntmp].section = xstrdup(section);
        tmp[ntmp].key = xstrdup(key);
        tmp[ntmp].value = xstrdup(val);
        tmp[ntmp].source = source;
        ntmp++;
    }
    /* D4-P2-03：getline 出错与 EOF 无法区分——循环结束后 ferror(f)
     * 为真说明中途读错，半截配置不得当成功加载。 */
    if (rc == 0 && ferror(f)) {
        fprintf(stderr, "config: %s: 读取出错（第 %d 行后）\n", path, lineno);
        rc = -1;
    }
    free(line);
    fclose(f);
    if (rc == 0 && only_section && ntmp == 0) {
        fprintf(stderr, "config: %s: --scenario 文件未声明任何 [%s] 键，拒绝加载\n",
                path, only_section);
        rc = -1;
    }
    if (rc == 0) {
        for (size_t i = 0; i < ntmp; i++)
            cfg_add_sourced(tmp[i].section, tmp[i].key, tmp[i].value, tmp[i].source);
        free(g_source);
        g_source = xstrdup(path);
    }
    for (size_t i = 0; i < ntmp; i++) {
        free(tmp[i].section);
        free(tmp[i].key);
        free(tmp[i].value);
    }
    free(tmp);
    for (size_t i = 0; i < ndup_owned; i++) free(dup_owned[i]);
    free(dup_owned);
    free(dup_seen.slots);
    return rc;
}

/* 解析 path 的 INI 内容并按 source 记录；cfg_load 与 cfg_load_layered 共用。
 * enforce_trust=1（仅搜索路径 ambient 层）：nofollow 打开 + 同一 fd 上
 * fstat 信任判定 + 同一 fd 解析；enforce_trust=0（显式/模板/baked）：
 * 普通打开（允许符号链接），但同样解析自同一 fd，不二次打开；打开后
 * 同一 fd 上 fstat 校验 S_ISREG（复审新发现 3-2），非普通文件拒绝。 */
static int cfg_parse_file_mode(const char *path, int source, int enforce_trust,
                               const char *only_section)
{
#ifdef _WIN32
    /* P1-6：Windows 侧经句柄可信打开（见 cfg_win_fopen_trusted）：
     * 同一 HANDLE 上完成重解析点强制拒绝 + 信任判定 + 解析，不按路径
     * 二次打开；enforce_trust=1（ambient 层）不跟随重解析点。 */
    FILE *f = cfg_win_fopen_trusted(path, enforce_trust);
    if (!f) return -1;
    return cfg_parse_stream(f, path, source, only_section);
#else
    int fd;
    if (enforce_trust) {
        fd = cfg_open_nofollow(path, NULL);
        if (fd < 0) {
            fprintf(stderr, "config: 无法打开 %s（%s）\n", path, strerror(errno));
            return -1;
        }
        if (!cfg_privileged_fd_trust_ok(fd, path)) { close(fd); return -1; }
    } else {
        /* 复审新发现 3-2：模板/显式/baked 配置路径打开后须在同一 fd 上
         * fstat 校验 S_ISREG，非普通文件拒绝加载并报错——与 High-1 的
         * cfg_privileged_fd_trust_ok 同口径，不按路径重 stat。/dev/zero
         * 等设备文件若进入解析层，getline 会无界增长内存；FIFO/目录
         * 同样拒绝。O_NONBLOCK 使 FIFO/设备文件不阻塞 open。
         * Windows 分支的同口径实现是 cfg_win_fopen_trusted（同一 HANDLE
         * 上校验 + 解析，见本文件 Windows 节）。 */
        fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            fprintf(stderr, "config: 无法打开 %s\n", path);
            return -1;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            fprintf(stderr, "config: 拒绝加载 %s：不是普通文件\n", path);
            close(fd);
            return -1;
        }
    }
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        fprintf(stderr, "config: 无法打开 %s\n", path);
        return -1;
    }
    return cfg_parse_stream(f, path, source, only_section);
#endif
}

static int cfg_parse_file(const char *path, int source)
{
    return cfg_parse_file_mode(path, source, 0, NULL);
}

int cfg_load(const char *path)
{
    return cfg_parse_file(path, CFG_SRC_CONFIG);
}

int cfg_load_scenario_file(const char *path)
{
    return cfg_parse_file_mode(path, CFG_SRC_EXPLICIT, 0, "scenario");
}

int cfg_load_layered(const char *path, int source)
{
    /* High-1：来源 CFG_SRC_CONFIG 即搜索路径 ambient 层（profile.c 的
     * exe 目录//etc/PROGRAMDATA 加载），是特权信任边界：同一 fd 上
     * nofollow 打开 + fstat 判定 + 解析。其它来源（模板/baked/显式）
     * 不经特权策略（见 cfg_parse_file_mode）。 */
    int rc = cfg_parse_file_mode(path, source, source == CFG_SRC_CONFIG, NULL);
    if (rc == 0 && source == CFG_SRC_BAKED) {
        /* M6-B B2：baked 层加载成功后，ambient（来源 CFG_SRC_CONFIG）
         * 只有在 baked config 自身显式允许时才能参与最终生效配置。
         * 允许开关只认 baked 层写的 [core] allow_ambient_config=true——
         * ambient 自己写的同名键（来源仍是 config）不算允许；否则清除
         * 全部 ambient 条目：baked artifact 是自包含的，ambient 既不得
         * 覆盖 baked 值，也不得补 baked 没有的键。无 baked 层时 ambient
         * 照常生效（本分支不执行）。显式 --config 在 baked 之后加载，
         * 不受清除影响。 */
        g_baked_loaded = 1;
        g_ambient_allowed = 0;
        g_ambient_suppressed = 0;
        if (cfg_source_of("core", "allow_ambient_config") == CFG_SRC_BAKED)
            g_ambient_allowed = cfg_get_bool("core", "allow_ambient_config", 0);
        if (!g_ambient_allowed) {
            size_t w = 0;
            for (size_t i = 0; i < g_n; i++) {
                if (g_entries[i].source == CFG_SRC_CONFIG) {
                    free(g_entries[i].section);
                    free(g_entries[i].key);
                    free(g_entries[i].value);
                    g_ambient_suppressed++;
                } else {
                    if (w != i) g_entries[w] = g_entries[i];
                    w++;
                }
            }
            g_n = w;
            cfg_hash_rebuild(g_hash_cap ? g_hash_cap : 64);
            if (g_ambient_suppressed > 0)
                fprintf(stderr, "config: baked 配置未显式允许 ambient，"
                                "已清除 %d 条 ambient 配置（exe 目录//etc），"
                                "baked 值不受影响\n", g_ambient_suppressed);
        }
    }
    return rc;
}

/* M6-B B4：把出厂 fix_tier 默认表（configs/fix_tier_defaults.conf）
 * 作为 builtin-template 最底层读入生产加载路径。文件与 profiles/
 * 目录平级：只试 <profiles_dir>/../fix_tier_defaults.conf 与内嵌
 * /zip 条目（deep11 A-P1-3：删除 ./configs CWD 回退——root 在
 * 不可信目录运行时 CWD 默认表曾可注入 fix_enabled 且来源伪装
 * builtin-template；自源码树运行由 exe 旁 ../configs/profiles
 * 的平级路径覆盖）；都不存在时静默跳过（靶机上只有
 * baked config，没有 configs/ 目录——此时档位表缺失，fix_tier_evaluate
 * 按 fail-closed 缺省（D4-P1-6：未声明项 fix_enabled=0）求值，不再
 * “未声明→缺省启用”兜底）。存在但解析失败返回 -1，与其它 builtin
 * 层同等 fail-hard。
 * M6-B2：磁盘上两处都找不到时，回落到 baked artifact 内嵌的
 * /zip/fix_tier_defaults.conf（pack 嵌入；来源仍记 builtin-template，
 * 与磁盘默认表同层）。仅当磁盘无文件时回落，磁盘文件优先；无 baked
 * 时 eng_exists("/zip/...") 为假，行为不变。 */
int cfg_load_fix_tier_defaults(const char *profiles_dir)
{
    if (profiles_dir && *profiles_dir) {
        char *cand = str_fmt("%s/../fix_tier_defaults.conf", profiles_dir);
        if (eng_exists(cand)) {
            int rc = cfg_load_layered(cand, CFG_SRC_BUILTIN_TEMPLATE);
            free(cand);
            return rc;
        }
        free(cand);
    }
    /* 合并修正：env/CWD 模板目录无平级默认表时，回落 exe 旁出厂表
     * （与二进制同信任级），不回落 CWD。源码树布局 exe 在根目录，
     * configs/ 在 exe 旁；安装布局 exe 在 bin/，configs/ 在 ../。 */
    {
        char dir[1024];
        if (eng_self_dir(dir, sizeof(dir)) == 0) {
            const char *subs[] = {"configs/fix_tier_defaults.conf",
                                  "../configs/fix_tier_defaults.conf", NULL};
            for (int i = 0; subs[i]; i++) {
                char *cand = str_fmt("%s/%s", dir, subs[i]);
                if (eng_exists(cand)) {
                    int rc = cfg_load_layered(cand, CFG_SRC_BUILTIN_TEMPLATE);
                    free(cand);
                    return rc;
                }
                free(cand);
            }
        }
    }
    if (eng_exists("/zip/fix_tier_defaults.conf"))
        return cfg_load_layered("/zip/fix_tier_defaults.conf",
                                CFG_SRC_BUILTIN_TEMPLATE);
    /* deep17 P2-12：默认表缺失不得静默——fail-closed 仍成立
     *（整批 fix 不可达），但须明示原因，每进程只报一次。 */
    {
        static int warned_missing = 0;
        if (!warned_missing) {
            warned_missing = 1;
            fprintf(stderr, "config: 警告：未找到 fix_tier_defaults.conf"
                            "（profiles 平级/exe 旁//zip 均无），fix 档位按 "
                            "fail-closed 求值，未声明项 fix_enabled=0\n");
        }
    }
    return 0;
}

/* 经 cfg_load_default_search 实际加载成功时，把来源记一行到 stderr
 * （高-4：配置是信任边界，加载了哪一份必须可审计）。 */
static int load_and_log(const char *path)
{
    if (cfg_load(path) != 0) return -1;
    fprintf(stderr, "config: 已加载配置文件 %s\n", path);
    return 0;
}

/* High-1：搜索路径（ambient）加载专用——同一 fd 上完成 nofollow 打开
 * + fstat 信任判定 + 解析，不再是“先 trust_ok、再按路径 cfg_load”
 * 的两步。显式 --config 与 /zip 不走此路（见 cfg_parse_file_mode）。 */
static int load_and_log_trusted(const char *path)
{
    if (cfg_parse_file_mode(path, CFG_SRC_CONFIG, 1, NULL) != 0) return -1;
    fprintf(stderr, "config: 已加载配置文件 %s\n", path);
    return 0;
}

/* 高-4 信任校验：搜索路径的 exe 目录配置与 /etc 配置可携带明文初始
 * 密码（default_new_password）、离线 .deb 目录（local_deb_dir）、经
 * shell 执行的 custom cmd（custom_checks_file）等高权内容。
 * 以 root 运行时只接受「属主为 root 且非组/其他可写」，不满足则
 * 拒绝加载并报错；非 root 运行时只警告仍加载，避免破坏普通用户与
 * 自检的既有用法。--config 显式指定（调用方明确意图）与 /zip 内嵌
 * （随二进制分发）不经此校验。 */
#ifndef _WIN32
/* High-1：旧实现 stat(path) 跟随符号链接、随后调用方按路径 fopen()，
 * 是典型 check-then-open TOCTOU。现改为经 cfg_open_nofollow 打开后
 * 对同一 fd 做 fstat 判定（cfg_privileged_fd_trust_ok），符号链接
 * 在 open 一步即被拒绝（ELOOP），校验与读取的对象同一。
 * 不存在的文件仍返回 1（交给 cfg_load 报打开错误，与旧行为一致）。 */
int cfg_privileged_file_trust_ok(const char *path)
{
    int fd = cfg_open_nofollow(path, NULL);
    if (fd < 0) {
        if (errno == ENOENT) return 1; /* stat 失败交给 cfg_load 报打开错误 */
        if (errno == ELOOP)
            fprintf(stderr, "config: 拒绝加载 %s：路径含符号链接，信任校验不跟随符号链接\n", path);
        else
            fprintf(stderr, "config: 无法打开 %s（%s），按不可信处理\n", path, strerror(errno));
        return 0;
    }
    int ok = cfg_privileged_fd_trust_ok(fd, path);
    close(fd);
    return ok;
}
#else
/* Windows 口径（高-4 的等价实现）：MinGW 的 stat 不提供真实属主/权限位，
 * 改用安全描述符判定——属主须为 SYSTEM 或 Administrators，且 Everyone /
 * Authenticated Users / BUILTIN\Users 三个宽组均不得拥有写类权限；
 * 提权运行时不满足则拒绝加载，非提权只警告仍加载，与 POSIX 侧
 * root/非 root 的口径对应。
 * P1-6：判定改为句柄级——CreateFileA 打开后用 GetSecurityInfo(handle)
 * 取安全描述符（不再是按路径的 GetNamedSecurityInfoA），并在同一句柄
 * 上以 GetFileInformationByHandle 强制拒绝重解析点；校验与读取同一对象。
 * 中-9（fail-closed）：判定全程失败即不信任——无 DACL 在 Windows 上
 * 等于人人可写，直接判不信任；任一安全 API（GetSecurityInfo /
 * AllocateAndInitializeSid / GetEffectiveRightsFromAclA）失败同样判
 * 不信任并报错，不默认放行（与 POSIX 侧 stat 失败的放行不同：那边
 * 失败意味着文件多半不存在、cfg_load 会报打开错误；这边文件已由
 * 调用方确认存在，取不到安全信息只能按不可信处理）。 */
#include <windows.h>
#include <aclapi.h>
#include <io.h>      /* _open_osfhandle/_fdopen：句柄转 FILE*（P1-6） */
#include <fcntl.h>   /* _O_RDONLY */
static int sid_is_trusted_owner(PSID sid)
{
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    PSID sys = NULL, adm = NULL;
    int ok = 0;
    if (AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID,
                                 0, 0, 0, 0, 0, 0, 0, &sys))
        ok |= EqualSid(sid, sys);
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adm))
        ok |= EqualSid(sid, adm);
    if (sys) FreeSid(sys);
    if (adm) FreeSid(adm);
    return ok;
}

/* 指定 SID 经 DACL 的有效写类权限：1=可写，0=不可写，-1=API 失败。 */
static int sid_write_rights(PACL dacl, PSID sid)
{
    TRUSTEE_A tr;
    ACCESS_MASK rights = 0;
    BuildTrusteeWithSidA(&tr, sid);
    if (GetEffectiveRightsFromAclA(dacl, &tr, &rights) != ERROR_SUCCESS)
        return -1;
    const ACCESS_MASK write_bits =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
        GENERIC_WRITE | GENERIC_ALL;
    return (rights & write_bits) ? 1 : 0;
}

/* P1-6（2026-12-05）：对已打开 HANDLE 做特权信任判定（与
 * cfg_privileged_fd_trust_ok 同口径，但用 GetSecurityInfo(handle) 而非
 * GetNamedSecurityInfoA(path)：校验与读取的是同一个对象，不存在路径
 * 被替换后校验与打开脱节的窗口）。调用方须已确认句柄不是重解析点。
 * 1=可信，0=不可信（原因已打印）。属主/宽组口径与旧路径式实现一致：
 * 属主须为 SYSTEM 或 Administrators；Everyone / Authenticated Users /
 * BUILTIN\\Users 三个宽组均不得拥有写类权限；无 DACL = 人人可写，
 * 直接不信任；任一安全 API 失败同样不信任（中-9 fail-closed）。
 * 未验证：无 MinGW、未编译、未真机验证。 */
static int cfg_win_handle_trust_ok(HANDLE h, const char *path)
{
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    int trusted = 0;
    DWORD grc = GetSecurityInfo(h, SE_FILE_OBJECT,
                                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                &owner, NULL, &dacl, NULL, &sd);
    if (grc != ERROR_SUCCESS) {
        fprintf(stderr, "config: 无法读取 %s 的安全描述符（错误 %lu），按不可信处理\n",
                path, (unsigned long)grc);
    } else if (!sid_is_trusted_owner(owner)) {
        trusted = 0; /* 属主非 SYSTEM/Administrators */
    } else if (!dacl) {
        trusted = 0; /* 无 DACL = 人人可写（中-9） */
    } else {
        /* 三个宽组逐一查：任一可写或任一 API 失败即不信任（中-9）。 */
        SID_IDENTIFIER_AUTHORITY world = { SECURITY_WORLD_SID_AUTHORITY };
        SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
        struct { SID_IDENTIFIER_AUTHORITY *auth; BYTE n; DWORD rid0; DWORD rid1; } groups[3];
        groups[0].auth = &world; groups[0].n = 1;
        groups[0].rid0 = SECURITY_WORLD_RID; groups[0].rid1 = 0;
        groups[1].auth = &nt; groups[1].n = 1;
        groups[1].rid0 = SECURITY_AUTHENTICATED_USER_RID; groups[1].rid1 = 0;
        groups[2].auth = &nt; groups[2].n = 2;
        groups[2].rid0 = SECURITY_BUILTIN_DOMAIN_RID;
        groups[2].rid1 = DOMAIN_ALIAS_RID_USERS;
        trusted = 1;
        for (int i = 0; i < 3 && trusted; i++) {
            PSID sid = NULL;
            if (!AllocateAndInitializeSid(groups[i].auth, groups[i].n,
                                          groups[i].rid0, groups[i].rid1,
                                          0, 0, 0, 0, 0, 0, &sid)) {
                trusted = 0;
                break;
            }
            if (sid_write_rights(dacl, sid) != 0) trusted = 0;
            FreeSid(sid);
        }
    }
    if (sd) LocalFree(sd);
    return trusted;
}

int cfg_privileged_file_trust_ok(const char *path)
{
    /* P1-6：句柄级信任检查。CreateFileA 带 FILE_FLAG_OPEN_REPARSE_POINT
     * 打开链接本身（不跟随），再以 GetFileInformationByHandle 在同一
     * 句柄上强制拒绝重解析点/目录；随后同一句柄做安全描述符判定。
     * dwShareMode 只给 FILE_SHARE_READ：持有句柄期间他人不得以写方式
     * 打开同一文件，校验对象在判定期间不会被替换。
     * 不存在的文件返回 1（交给调用方报打开错误，与 POSIX 侧 ENOENT
     * 口径一致）。重解析点/目录/文件信息不可读是硬拒绝：不论提权与
     * 否都返回 0（不走下面的非提权警告放行）；只有属主/ACL 不满足时
     * 才沿用旧口径（提权拒绝、非提权警告放行）。 */
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                           NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return 1;
        fprintf(stderr, "config: 无法打开 %s（错误 %lu），按不可信处理\n",
                path, (unsigned long)e);
        return 0;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        fprintf(stderr, "config: 无法读取 %s 的文件信息（错误 %lu），按不可信处理\n",
                path, (unsigned long)GetLastError());
        CloseHandle(h);
        return 0;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        fprintf(stderr, "config: 拒绝加载 %s：路径含重解析点（符号链接/junction），信任校验不跟随重解析点\n", path);
        CloseHandle(h);
        return 0;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        fprintf(stderr, "config: 拒绝加载 %s：不是普通文件\n", path);
        CloseHandle(h);
        return 0;
    }
    int trusted = cfg_win_handle_trust_ok(h, path);
    CloseHandle(h);
    if (trusted) return 1;
    /* selftest 沙箱文件属主为运行用户，提权 CI runner 上必被拒，
     * 使 custom 组全 FAIL 继而空指针崩（run #26/Wine 复现）。
     * test hooks 仅 selftest 命令开启（production 无此命令）：
     * 豁免属主/ACL，上面重解析点/目录硬拒绝不豁免。 */
    if (ccs_test_root_hooks_enabled()) return 1;
    if (geteuid() == 0) {
        fprintf(stderr, "config: 拒绝加载 %s：搜索路径配置须属主为 SYSTEM/Administrators"
                        "且 Everyone/Authenticated Users/BUILTIN\\Users 均无写权限；"
                        "请调整文件 ACL 后再试\n", path);
        return 0;
    }
    fprintf(stderr, "config: 警告：%s 未通过信任校验（属主非 SYSTEM/Administrators、"
                    "宽组可写或安全信息不可读），以管理员运行时将被拒绝加载\n", path);
    return 1;
}

/* P1-6：句柄级可信打开（声明见 config.h）。同一 HANDLE 上完成
 * 打开 + 重解析点强制拒绝 + 信任判定 + 解析，校验与读取同一对象：
 * _open_osfhandle 接管句柄所有权（成功时不再 CloseHandle），_fdopen
 * 再接管 fd；任一步失败时按所有权链释放（_fdopen 失败用 _close(fd)，
 * 它会连带关闭底层句柄；_open_osfhandle 失败时句柄仍归本函数）。
 * enforce_trust=1（ambient/custom）：带 FILE_FLAG_OPEN_REPARSE_POINT
 * 打开链接本身并拒绝；enforce_trust=0（显式/模板/baked）：不带该标志
 * 跟随链接，只校验普通文件——与 POSIX 侧 open()+fstat S_ISREG 同口径。
 * 信任判定失败时沿用 cfg_privileged_file_trust_ok 的提权口径：提权
 * 拒绝，非提权警告后仍用同一句柄解析（不重开、不回退到 fopen）。
 * 未验证：无 MinGW、未编译、未真机验证。 */
FILE *cfg_win_fopen_trusted(const char *path, int enforce_trust)
{
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (enforce_trust) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, flags, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            fprintf(stderr, "config: 无法打开 %s\n", path);
        else
            fprintf(stderr, "config: 无法打开 %s（错误 %lu）\n", path, (unsigned long)e);
        return NULL;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        fprintf(stderr, "config: 无法读取 %s 的文件信息（错误 %lu）\n",
                path, (unsigned long)GetLastError());
        CloseHandle(h);
        return NULL;
    }
    if (enforce_trust && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fprintf(stderr, "config: 拒绝加载 %s：路径含重解析点（符号链接/junction），信任校验不跟随重解析点\n", path);
        CloseHandle(h);
        return NULL;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        fprintf(stderr, "config: 拒绝加载 %s：不是普通文件\n", path);
        CloseHandle(h);
        return NULL;
    }
    if (enforce_trust && !cfg_win_handle_trust_ok(h, path) &&
        !ccs_test_root_hooks_enabled()) {
        if (geteuid() == 0) {
            fprintf(stderr, "config: 拒绝加载 %s：搜索路径配置须属主为 SYSTEM/Administrators"
                            "且 Everyone/Authenticated Users/BUILTIN\\Users 均无写权限；"
                            "请调整文件 ACL 后再试\n", path);
            CloseHandle(h);
            return NULL;
        }
        fprintf(stderr, "config: 警告：%s 未通过信任校验（属主非 SYSTEM/Administrators、"
                        "宽组可写或安全信息不可读），以管理员运行时将被拒绝加载\n", path);
    }
    int fd = _open_osfhandle((intptr_t)h, _O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "config: 无法打开 %s（句柄转文件描述符失败）\n", path);
        CloseHandle(h);
        return NULL;
    }
    FILE *f = _fdopen(fd, "r");
    if (!f) {
        fprintf(stderr, "config: 无法打开 %s\n", path);
        _close(fd);
        return NULL;
    }
    return f;
}
#endif /* _WIN32 */

int cfg_load_default_search(const char *explicit_path)
{
    if (explicit_path) return load_and_log(explicit_path);
#ifdef __COSMOPOLITAN__
    /* pack 产物内嵌配置（zipos）：/zip/ccs-audit.conf */
    if (eng_exists("/zip/ccs-audit.conf")) return load_and_log("/zip/ccs-audit.conf");
#endif
    char dir[1024];
    if (eng_self_dir(dir, sizeof(dir)) == 0) {
        char *p = str_fmt("%s/ccs-audit.conf", dir);
        int ex = eng_exists(p);
        if (ex) {
            int rc = load_and_log_trusted(p);
            free(p);
            return rc;
        }
        free(p);
    }
#ifdef _WIN32
    /* 系统级配置：%PROGRAMDATA%\\ccs-audit\\ccs-audit.conf（/etc 在 Windows 上无意义）。
     * 同样要过信任校验（属主须为 SYSTEM/Administrators、非人人可写）。 */
    {
        const char *pd = getenv("PROGRAMDATA");
        if (!pd || !*pd) pd = "C:\\ProgramData"; /* 与 docs/windows-paths.md 一致的回退 */
        {
            char *p = str_fmt("%s\\ccs-audit\\ccs-audit.conf", pd);
            if (eng_exists(p)) {
                int rc = load_and_log_trusted(p);
                free(p);
                return rc;
            }
            free(p);
        }
    }
#else
    if (eng_exists("/etc/ccs-audit.conf")) {
        return load_and_log_trusted("/etc/ccs-audit.conf");
    }
#endif
    return 1; /* 无配置文件：内置默认 */
}

const char *cfg_get(const char *section, const char *key)
{
    long i = cfg_index_find(section, key);
    return i >= 0 ? g_entries[i].value : NULL;
}

/* deep17 P2-12：非法值告警去重表动态扩容（旧固定 16 键后
 * 静默吞后续非法值）。每 (section,key,value, kind) 只报一次。 */
static int cfg_warn_once(const char *kind, const char *section,
                         const char *key, const char *v)
{
    static struct strvec warned = {0};
    char *tag = str_fmt("%s\x1f%s\x1f%s\x1f%s", kind, section, key, v);
    for (size_t i = 0; i < warned.n; i++)
        if (strcmp(warned.v[i], tag) == 0) { free(tag); return 0; }
    sv_push(&warned, tag);
    return 1;
}

int cfg_get_bool(const char *section, const char *key, int def)
{
    const char *v = cfg_get(section, key);
    if (!v) return def;
    { int b; if (ccs_parse_bool(v, &b)) return b; } /* V2：共享取值集 */
    if (cfg_warn_once("bool", section, key, v))
        fprintf(stderr, "config: [%s] %s = %s 不是合法布尔值"
                        "（true/false/yes/no/on/off/1/0/with/without/enable/disable），使用默认值 %s\n",
                section, key, v, def ? "true" : "false");
    return def;
}

long cfg_get_int(const char *section, const char *key, long def)
{
    const char *v = cfg_get(section, key);
    if (!v) return def;
    char *end = NULL;
    errno = 0;
    long x = strtol(v, &end, 10);
    if (errno == ERANGE) {
        fprintf(stderr, "config: [%s] %s = %s 整数溢出，使用默认值 %ld\n",
                section, key, v, def);
        return def;
    }
    if (end == v) {
        /* deep17 P2-12：纯非数字不得静默回落默认。 */
        if (*v && cfg_warn_once("int", section, key, v))
            fprintf(stderr, "config: [%s] %s = %s 不是合法整数，使用默认值 %ld\n",
                    section, key, v, def);
        return def;
    }
    while (*end == ' ' || *end == '\t') end++;
    if (*end) {
        /* "90abc" 不再被悄悄当成 90：配置错误要明确报警，并回落默认值 */
        fprintf(stderr, "config: [%s] %s = %s 不是合法整数（含尾部垃圾），使用默认值 %ld\n",
                section, key, v, def);
        return def;
    }
    return x;
}

char **cfg_get_list(const char *section, const char *key, int *n)
{
    const char *v = cfg_get(section, key);
    if (!v) { if (n) *n = 0; return NULL; }
    /* dj: unify with schema split_list grammar - comma
     * present means comma-split only, unquoted items keep
     * inner spaces ("John Smith, alice" = 2 items, not 3);
     * quoted junk discarded to comma. No comma keeps
     * whitespace split below. */
    if (strcmp(section, "scenario") == 0 && strchr(v, ',')) {
        struct strvec sv = {0};
        const char *p2 = v;
        for (;;) {
            while (*p2 == ' ' || *p2 == '\t') p2++;
            if (!*p2) break;
            if (*p2 == '"' || *p2 == '\'') {
                char q = *p2++;
                const char *e = p2;
                while (*e && !(*e == q &&
                       (q == '"' || e[1] == '\0' || e[1] == ',' ||
                        e[1] == ' ' || e[1] == '\t')))
                    e++;
                if (e > p2)
                    sv_push(&sv, xstrndup(p2, (size_t)(e - p2)));
                p2 = *e ? e + 1 : e;
                while (*p2 && *p2 != ',') p2++;
                if (*p2 == ',') p2++;
                continue;
            }
            const char *comma = strchr(p2, ',');
            size_t len = comma ? (size_t)(comma - p2) : strlen(p2);
            while (len > 0 && (p2[len - 1] == ' ' || p2[len - 1] == '\t'))
                len--;
            if (len > 0) sv_push(&sv, xstrndup(p2, len));
            if (!comma) break;
            p2 = comma + 1;
        }
        if (n) *n = (int)sv.n;
        return sv.v;
    }
    char *copy = xstrdup(v);
    struct strvec sv = {0};
    char *p = copy;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (!*p) break;
        /* deep40 A-P1-4: quoted item keeps spaces (service
         * DisplayName "Windows Remote Management") */
        if (*p == '"' || *p == '\'') {
            /* deep44 A-11 unified grammar: closing quote
             * followed by comma/space/end; cz: junk after
             * closing quote discarded to separator */
            char q = *p++;
            char *start = p;
            while (*p && !(*p == q &&
                   (q == '"' || p[1] == '\0' || p[1] == ',' ||
                    isspace((unsigned char)p[1]))))
                p++;
            if (*p) *p++ = '\0';
            if (*start) sv_push_dup(&sv, start);
            /* cz：闭引号后紧贴 junk（"svc"junk）丢弃到分隔符，
             * 不得变独立名单项；空格/逗号后的后续项照常解析 */
            if (*p && !isspace((unsigned char)*p) && *p != ',')
                while (*p && !isspace((unsigned char)*p) && *p != ',') p++;
            continue;
        }
        char *start = p;
        while (*p && !isspace((unsigned char)*p) && *p != ',') p++;
        if (*p) *p++ = '\0';
        sv_push_dup(&sv, start);
    }
    free(copy);
    if (n) *n = (int)sv.n;
    return sv.v;
}

void cfg_free_list(char **list, int n)
{
    if (!list) return;
    for (int i = 0; i < n; i++) free(list[i]);
    free(list);
}

/* ---- 默认配置模板（init-config 输出；与代码内默认值保持一致） ----
 * deep11 建议 1：不支持行内注释（值后 #/; 属于值的一部分）；
 * UTF-8 BOM 自动剥离（cfg_parse_stream）。说明放 C 注释而非模板内
 * （DEFAULT_CONFIG 字符串已近 4095 字节上限）。 */
static const char DEFAULT_CONFIG[] =
"# ccs-audit 配置（INI 风格）。语义继承 mint-audit.conf，语法为新设计。\n"
"# 类型：bool(true/false) / int / string / list(空格或逗号分隔)。\n"
"# 查找顺序：--config → /zip 内嵌 → exe 所在目录 → /etc/ccs-audit.conf。\n"
"\n"
"[core]\n"
"# 破坏性动作总开关（删账户、kill 进程等）；false 时这些动作在 fix 内部被 gate 掉\n"
"destructive = false\n"
"# 隔离（quarantine）动作开关\n"
"quarantine_enabled = true\n"
/* M2：递归删除配置侧确认。隔离关闭时，递归操作须同时满足本项为 true
 * 与本次运行显式 --confirm-recursive-delete；缺省 false，隔离开启时无效果。
 * 注：说明放 C 注释而非模板内——DEFAULT_CONFIG 字符串已近 4095 字节上限。 */
"allow_recursive_delete = false\n"
"# 服务白名单严格模式（services_strict 项）；false 时该项跳过\n"
"service_allowlist_mode = false\n"
"# 离线 .deb 目录（PKG_INSTALL 离线模式展开用）；空 = 在线安装\n"
"local_deb_dir =\n"
"# 报告输出目录（users 影子指纹 .shadowfp 也落在这里）；空 = ./ccs-audit-out\n"
"#output_dir =\n"
"# 单条子进程命令的执行超时秒数（engine 层）；<=0 无效、回落 60——不允许无上限\n"
"#cmd_timeout_secs = 60\n"
"# 禁用的检查项 id 列表（等价于 --skip）\n"
"disabled_checks =\n"
"# 自定义检查项数据文件（格式见 docs/custom-checks.md）；空 = 不加载\n"
"#custom_checks_file =\n"
"# cmd_empty 类型会以当前权限执行 shell 命令；默认拒绝，显式 true 才允许\n"
"custom_allow_cmd_empty = false\n"
"\n"
"[linux.accounts]\n"
"# 期望存在的普通用户（账户基线）；空 = 不做基线比对\n"
"expected_users =\n"
"# 期望存在的系统用户（缺失仅 WARN）\n"
"std_sys_users = root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody\n"
"# 桌面自动登录用户（语义继承旧 conf）\n"
"desktop_autologin_users =\n"
"# 是否允许 fix 删除基线外普通用户（还需 [core] destructive = true）\n"
"remove_unexpected_users = false\n"
"# 已知弱口令清单（语义继承旧 conf；passwd_policy 消费：口令命中清单的账户判 FAIL）\n"
"known_passwords =\n"
"\n"
"[linux.password]\n"
"# 密码最长使用天数（PASS_MAX_DAYS 目标）\n"
"pass_max_days = 90\n"
"# 密码最短使用天数（PASS_MIN_DAYS 目标）\n"
"pass_min_days = 1\n"
"# 密码到期预警天数（PASS_WARN_AGE 目标）\n"
"pass_warn_age = 7\n"
"# 最小密码长度（pwquality minlen 目标）\n"
"pass_min_len = 14\n"
"# 登录失败锁定次数（pam_faillock deny）\n"
"lockout_attempts = 5\n"
"# 锁定时长秒数（pam_faillock unlock_time）\n"
"lockout_unlock_time = 900\n"
"# 空密码账户的初始密码（走 chpasswd stdin 通道，不落命令行）；空 = 不设置\n"
"default_new_password =\n"
"\n"
;
/* deep19 收尾：DEFAULT_CONFIG 超 4095 字节上限（-Woverlength-strings），
 * 按 DEFAULT_CONFIG2..5 既有模式拆段，输出顺序不变。 */
static const char DEFAULT_CONFIG1B[] =
"[linux.services]\n"
"# 危险服务禁用清单；空 = 平台默认（见 services_deny）\n"
"deny_services =\n"
"# 业务白名单：永不禁用的服务（压过 deny 清单与严格模式）\n"
"business_allowlist =\n"
"# 严格模式允许保留的服务清单（services_strict）\n"
"allowlist_services = ssh sshd cron rsyslog systemd-journald systemd-logind dbus NetworkManager network-manager systemd-udevd lightdm gdm gdm3 sddm accounts-daemon polkit udisks2 upower wpa_supplicant systemd-resolved systemd-networkd systemd-timesyncd thermald power-profiles-daemon\n"
"\n"
"[linux.ssh]\n"
"# authorized_keys 白名单：条目为完整 key blob 或 MD5 指纹（可带 MD5: 前缀），注释不参与判定；空 = 不判定\n"
"authorized_keys_whitelist =\n"
"# sshd MaxAuthTries 目标上限\n"
"max_auth_tries = 4\n"
"\n"
"[linux.firewall]\n"
"# 必备 ufw 规则（ufw 原生串，如 allow 22/tcp）\n"
"rules =\n"
"\n"
"[linux.sysctl]\n"
"# 内核参数目标，格式 key=value；空 = 用内置基线\n"
"# 写法：\">=N\" 表示不低于 N（如 kernel.yama.ptrace_scope=>=1）；\n"
"#       键名前加 ? 表示该参数在部分内核上不存在属正常，缺失时静默跳过。\n"
"params =\n"
"\n"
"[linux.permissions]\n"
"# 权限基线，格式 path:octal；空 = 用内置基线\n"
"file_modes =\n"
"\n"
"[linux.setuid]\n"
"# 允许保留 SUID/SGID 的额外路径（内置基线之外）\n"
"allowed_suid =\n"
"\n"
"[linux.modules]\n"
"# 要禁用的未用文件系统模块清单\n"
"#disabled_filesystems = cramfs freevxfs jffs2 hfs hfsplus udf\n"
"\n"
"[linux.files]\n"
"# 全局可写/无属主扫描目录清单\n"
"#world_writable_scan_dirs = /tmp /var/tmp /home /srv\n"
"\n"
"[linux.system]\n"
"# 默认 umask 目标\n"
"#umask = 027\n"
"\n"
"[linux.shell]\n"
"# Shell 空闲超时秒数（TMOUT）\n"
"#tmout_seconds = 900\n"
"\n"
"# [linux.password] 扩围键（写在此处备查，段在上方已定义）：\n"
"#pwhistory_remember = 5\n"
"#inactive_days = 30\n"
"#encrypt_method = YESCRYPT\n"
"\n"
;
static const char DEFAULT_CONFIG2[] =
"[windows.password]\n"
"# 最小密码长度\n"
"#pass_min_len = 14\n"
"# 密码最长使用天数\n"
"#pass_max_age_days = 365\n"
"# 密码历史个数\n"
"#password_history = 24\n"
"# 账户锁定阈值（次）\n"
"#lockout_threshold = 5\n"
"# 锁定时长（分钟）\n"
"#lockout_duration_min = 15\n"
"# 锁定观察窗口（分钟）\n"
"#lockout_window_min = 15\n"
"\n"
"[windows.accounts]\n"
"# 期望存在的普通用户清单；空 = 不比对\n"
"#expected_users =\n"
"# 期望的管理员清单；空 = 不比对\n"
"#expected_admins =\n"
"# 是否删除基线外普通用户（还需 [core] destructive = true）\n"
"#remove_unexpected_users = false\n"
"# 是否移除基线外管理员（还需 [core] destructive = true）\n"
"#remove_unexpected_admins = false\n"
"\n"
"[windows.services]\n"
"# 危险服务禁用清单\n"
"#deny_services =\n"
"# 业务白名单：永不禁用的服务\n"
"#business_allowlist =\n"
"\n"
"[windows.network]\n"
"# LAN Manager 兼容级别目标（LmCompatibilityLevel）\n"
"#lm_compatibility_level = 5\n"
"\n"
"[windows.persistence]\n"
"# 允许的计划任务清单\n"
"#allowed_tasks =\n"
"# Run 键白名单\n"
"#runkey_allowlist =\n"
"\n"
"[windows.shares]\n"
"# 允许的共享清单\n"
"#allowed_shares =\n"
"\n"
"[windows.defender]\n"
"# Defender 排除项白名单\n"
"#exclusion_allowlist =\n"
"\n"
"[bsd.login]\n"
"# 最小密码长度（login.conf）\n"
"#min_password_len = 14\n"
"# 密码最长使用天数\n"
"#max_password_days = 90\n"
"\n"
"[bsd.ssh]\n"
"# sshd MaxAuthTries 目标上限\n"
"#max_auth_tries = 4\n"
"# authorized_keys 白名单（完整 key blob 或 MD5 指纹，可带 MD5: 前缀）；空 = 不判定\n"
"#authorized_keys_whitelist =\n"
"\n"
"[bsd.services]\n"
"# 危险服务禁用清单\n"
"#deny_services = inetd ftpd nfsd rpcbind mountd\n"
"# 业务白名单：永不禁用的服务\n"
"#business_allowlist =\n"
"\n"
"[bsd.sysctl]\n"
"# 内核参数目标，格式 key=value；空 = 用内置基线\n"
"#params =\n"
"\n"
"[bsd.permissions]\n"
"# 权限基线，格式 path:octal；空 = 用内置基线\n"
"#file_modes =\n"
"\n"
"[bsd.accounts]\n"
"# 期望存在的普通用户清单；空 = 不比对\n"
"#expected_users =\n"
"# wheel 组成员清单；空 = 仅报告现状\n"
"#wheel_members =\n"
"# 是否删除基线外用户（还需 [core] destructive = true）\n"
"#remove_unexpected_users = false\n"
"# 是否摘除 wheel 基线外成员（还需 [core] destructive = true；唯一管理员/当前用户永不摘）\n"
"#remove_wheel_members = false\n";

/* ---- v1 移植键（语义继承 bash 版 mint-audit.conf；默认值在各检查代码内，
 * 模板中多为注释备查，与 windows/bsd 段风格一致） ---- */
static const char DEFAULT_CONFIG3[] =
"\n"
"# ===== v1（bash 全量移植）新增键 =====\n"
"\n"
"[linux.accounts]\n"
"# 期望管理员清单（admins 与 sudo 组比对；空 = 仅列现状）\n"
"#expected_admins =\n"
"# 管理组清单\n"
"#admin_groups = sudo wheel\n"
"# 关键组成员基线，格式 user:group（group_members）\n"
"#required_group_members =\n"
"# 高权组与允许成员（admins）\n"
"#powerful_groups = shadow disk docker lxd\n"
"#powerful_groups_members = root\n"
"# hidden_users 白名单与弱哈希告警（empty_passwd 差集）\n"
"#hidden_users_whitelist = postgres\n"
"#warn_weak_hashes = true\n"
"# 是否要求 root 密码锁定（root_lock）\n"
"#require_root_locked = true\n"
"# 强制改密用户清单（root 在其中时 root_lock 让位于改密）\n"
"#force_password_reset_users =\n"
"# 是否允许 fix 移出基线外管理员（还需 [core] destructive = true）\n"
"#remove_unexpected_admins = false\n"
"\n"
"[linux.system]\n"
"# 危险内核模块清单（kernel_modules）\n"
"#dangerous_modules = cramfs freevxfs jffs2 hfs hfsplus udf squashfs tipc rds sctp dccp usb-storage\n"
"# GRUB 加固/危险启动参数（grub，只查不改/audit-only）\n"
"#kernel_cmdline = audit=1 slab_nomerge init_on_alloc=1 init_on_free=1 page_poison=1 vsyscall=none\n"
"#kernel_cmdline_danger = apparmor=0 audit=0 noaudit pti=off nosmep nokaslr\n"
"#enable_fix_grub = false（兼容键，deep23 起不再授权自动改 grub）\n"
"#enable_grub_add_params = false（兼容键，不自动追加）\n"
"# fstab 修复与挂载点基线（mounts）\n"
"#enable_fix_fstab = true\n"
"#mount_hard_points = /tmp /var/tmp /dev/shm\n"
"#mount_nodev_points = /home /var /var/log\n"
"# statoverride 白名单正则（system_hardening）\n"
"#statoverride_whitelist_re =\n"
"# 是否开启 dpkg --verify 二进制完整性（pkg_tamper，默认关）\n"
"#enable_dpkg_verify = false\n"
"# 默认 umask 目标（umask 项；shell TMOUT 用 [linux.shell] tmout_seconds）\n"
"#default_umask = 027\n"
"\n"
"[linux.services]\n"
"# 禁用软件包名正则（prohibited_software；四条 ERE，空 = 内置默认）\n"
"#prohibited_hacking_re =\n"
"#prohibited_games_re =\n"
"#prohibited_p2p_re =\n"
"#prohibited_remote_re =\n"
"# 禁用工具散落文件名 glob 清单\n"
"#prohibited_loose_names =\n"
"# 业务保留的服务包（命中禁用名单也豁免）\n"
"#expected_server_packages =\n"
"# 桌面自启基线/白名单（autostart）\n"
"#autostart_baseline =\n"
"#autostart_whitelist =\n"
"#autostart_scan_user_homes = true\n"
"\n"
"[linux.network]\n"
"# 期望监听端口（listening_ports；空 = 仅报告现状）\n"
"#expected_listen_ports =\n"
"# 可疑监听进程名正则片段（空格分隔）\n"
"#listener_suspicious_procs =\n"
"# hosts 期望行（分号分隔整行）、劫持观察域名、允许的额外主机名\n"
"#hosts_expected_lines =\n"
"#hosts_watch_domains =\n"
"#hosts_allow_extra_names =\n"
"# 期望 DNS 服务器（resolv）\n"
"#expected_dns =\n"
"\n"
"[linux.firewall]\n"
"# 防火墙后端 auto/ufw/nftables/iptables 与默认策略、放行端口（firewall）\n"
"#backend = auto\n"
"#default_incoming = deny\n"
"#default_outgoing = allow\n"
"#allow_ports =\n"
"\n"
;
static const char DEFAULT_CONFIG4[] =
"[linux.ssh]\n"
"# sshd 基线参数覆盖，键名 sshd_<Param>（如 sshd_PermitRootLogin）；空 = 不判定该参数\n"
"#sshd_PermitRootLogin = no\n"
"# 是否优先用 sshd -T 取生效值（离线/沙箱自动走静态解析）\n"
"#sshd_use_t = true\n"
"# SSH 失败登录告警阈值（ssh_brute）\n"
"#ssh_max_failed = 100\n"
"# /etc/issue 等文件禁止内容正则\n"
"#issue_must_not_contain =\n"
"\n"
"[linux.security]\n"
"# 必需安全组件（security_tools；apparmor 项的 gating 亦用此清单口径）\n"
"#required_security_tools = apparmor auditd rsyslog fail2ban\n"
"# 是否部署 auditd 规则集（auditd_rules）\n"
"#enable_audit_rules = true\n"
"# fail2ban 基线（fail2ban）\n"
"#fail2ban_bantime = 3600\n"
"#fail2ban_findtime = 600\n"
"#fail2ban_maxretry = 5\n"
"#fail2ban_ignoreip =\n"
"\n"
"[linux.persistence]\n"
"# shell 持久化可疑命令正则与排除正则（persistence_shell）\n"
"#persistence_re =\n"
"#persistence_re_exclude =\n"
"\n"
"[linux.updates]\n"
"# 更新检查开关与模式（updates；ask = 有更新时排队 apt 升级）\n"
"#update_check = true\n"
"#update_mode = ask\n"
"# 软件源标记开关（apt_sources）\n"
"#apt_flag_trusted = true\n"
"#apt_flag_cdrom = true\n"
"#apt_flag_debsrc = true\n"
"#apt_require_security = true\n"
"\n"
"[linux.files]\n"
"# 媒体文件清查（media_files）\n"
"#media_ext =\n"
"#media_image_ext =\n"
"#media_scan_dirs = /home /root /srv /var/www /tmp /var/tmp /opt /media /mnt\n"
"#media_exclude_dirs = .cache .config .local .thumbnails .mozilla .vscode node_modules\n"
"#media_exclude_paths = /opt/CyberPatriot\n"
"#media_action = quarantine\n"
"# 可疑文件清查（suspicious_files）\n"
"#suspicious_extensions = sh pl cgi bat vbs ps1 exe\n"
"#suspicious_names =\n"
"#suspicious_max_kb = 100\n"
"#suspicious_scan_dirs = /tmp /dev/shm /var/tmp /home /root /srv /opt /usr/local /var/www\n"
"#suspicious_exclude_dirs =\n"
"# 无主文件扫描目录（orphan_files；显式置空 = 禁用）\n"
"#orphan_scan_dirs = /home /tmp /var/tmp /srv /opt /var/spool\n"
"# 符号链接扫描目录（symlinks）\n"
"#symlink_scan_dirs = /etc /usr/local /opt\n"
"# 取证答案文件，分号分隔 path|answer 条目（answer_files）\n"
"#answer_files =\n"
"\n"
"[linux.apps]\n"
"# 浏览器 managed 策略 JSON（chrome_policies/firefox_policies）\n"
"#chrome_policy_json =\n"
"#firefox_policy_json =\n"
"# 用户默认程序对比（user_apps）\n"
"#apps_compare_homes = true\n"
"#apps_baseline_user =\n"
"# 默认浏览器基线（default_browser；空 = 跳过）\n"
"#default_browser_required =\n"
"# 运行时清点（runtimes）\n"
"#watch_runtimes = node npm python3 pip3 ruby php java go\n"
"#node_min_major = 18\n"
"#python_min_minor = 8\n"
"\n"
"[linux.desktop]\n"
"# 是否部署系统级锁屏（screen_lock）\n"
"#enable_fix_desktop_lock = true\n"
;

/* v2 补充项（checks_v2s.c）的配置段：单独成段，避免单个字符串字面量超过 C 标准下限 4095 字符 */
static const char DEFAULT_CONFIG5[] =
"[linux.mta]\n"
"# true = 本机是需对外收信的邮件服务器，mta_local_only 不检查监听范围也不修改\n"
"#allow_network = false\n"
"\n"
"[linux.bluetooth]\n"
"# true = 不需要蓝牙：bluetooth_service 把已启用判为 FAIL，fix 可停用并屏蔽服务（默认只报告）\n"
"#disable = false\n"
"\n"
"[linux.partitions]\n"
"# separate_partitions 要求为独立分区的挂载点（空格或逗号分隔）；空 = /home /var /var/tmp /var/log\n"
"# （存在 /var/log/audit 时再加）。仅报告，分区在装机时决定，运行期不可修。\n"
"#required =\n"
"\n"
"[scenario]\n"
"# 场景声明（对照 ReadMe 填写；也可单独写文件用 --scenario 注入，\n"
"# 该文件只允许本段）。声明后未授权用户删除、非管理员摘 sudo、\n"
"# 建组加成员才可执行（高危确认不变）；无声明绝不盲删。\n"
"#authorized_users =\n"
"#admins =\n"
"#required_group_members =\n"
"#required_groups =\n"
"# ReadMe 提到弱/短口令用户时声明（哈希看不出长度）；fix 不自动\n"
"# 重置未声明用户密码，声明用户进 MANUAL 改密清单，改完移除复扫\n"
"#weak_password_users =\n"
"#required_services =\n"
"#required_software =\n"
;

void cfg_write_default(FILE *out)
{
    fputs(DEFAULT_CONFIG, out);
    fputs(DEFAULT_CONFIG1B, out);
    fputs(DEFAULT_CONFIG2, out);
    fputs(DEFAULT_CONFIG3, out);
    fputs(DEFAULT_CONFIG4, out);
    fputs(DEFAULT_CONFIG5, out);
}
