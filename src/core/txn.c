/* txn.c — 事务引擎实现（设计文档 §3）。
 * 语义表见 docs/verb-semantics.md（从 bash 版 _apply_one 语义提取的 C 版规格）。
 * 全文件禁止 setlocale：C locale 锁定，正则字符类按 ASCII 展开。 */
#include "txn.h"
#include "../util.h"
#include "../config.h" /* cfg_get_bool：递归操作确认门读隔离/确认配置 */

#include <errno.h>
#if defined(__has_include) && __has_include(<fnmatch.h>)
#include <fnmatch.h>
#else
#include "../compat.h" /* 平台缺 fnmatch.h（如 MinGW）：用 compat 实现 */
#define fnmatch ccs_fnmatch
#endif
#include <stdarg.h>
#include <limits.h>
#if defined(__has_include) && __has_include(<regex.h>)
#include <regex.h>
#else
#include "../compat.h" /* 平台缺 regex.h（如 MinGW）：用 compat 实现 */
#define regcomp ccs_regcomp
#define regexec ccs_regexec
#define regfree ccs_regfree
#define regex_t ccs_regex_t
#define regmatch_t ccs_regmatch_t
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>

#ifdef _WIN32
#include <io.h> /* _commit / _chmod */
#include <windows.h> /* MoveFileExA */
/* Windows 口径（与 util.h 的 lstat→stat、S_ISLNK→0 一致）：本工程的
 * Windows 模型不解析符号链接，atomic_write 的 realpath 分支恒不执行；
 * 这里给出 _fullpath 词法规范化替身仅为保持同一代码形状可编译/链接。
 * fsync 的等价物是 _commit；fchmod 无按 fd 的等价物，调用点改按路径
 * _chmod（Windows 文件只有只读位，见 atomic_write 内说明）。 */
static char *win_realpath(const char *path, char *resolved)
{
    return _fullpath(resolved, path, PATH_MAX) ? resolved : NULL;
}
#define realpath win_realpath
#define fsync _commit
/* F1（deep7）：glibc 已定义 uid_t/gid_t 时（__uid_t_defined /
 * __gid_t_defined，Linux 桩头检查环境）不再重复定义，避免冲突；
 * 真实 MinGW 的 sys/types.h 无此二类型，守卫恒假、定义照常生效。 */
#ifndef __uid_t_defined
typedef int uid_t; /* Windows 无 POSIX 属主概念：snap_entry 的 uid/gid 仅占位 */
#endif
#ifndef __gid_t_defined
typedef int gid_t;
#endif
#endif

/* mkdir 双参数形态：MinGW 的 mkdir 只有单参数（_mkdir 在 <direct.h>），
 * 双参数 mkdir(path, mode) 在真实 MinGW 下是硬错误（F1，deep7）。
 * mode 在 Windows 侧无意义（目录权限走 ACL 继承；与 util.c 的
 * ccs_mkdir_one 同口径——那里是文件内宏，本文件另给同名义的本地宏，
 * 不改 util.h 的公开接口）。 */
#ifdef _WIN32
#include <direct.h> /* _mkdir */
#define txn_mkdir(p, m) ((void)(m), _mkdir(p))
#else
#define txn_mkdir(p, m) mkdir(p, m)
#endif

/* D5-P1-9：内核路径上限（Linux PATH_MAX=4096，含 NUL；合法路径最长
 * 4095 字符）。Cosmopolitan libc 的 PATH_MAX 只有 1024——本文件旧代码
 * 以 PATH_MAX 定路径缓冲（realpath 目标、readlink 缓冲、mkstemp 模板、
 * 父目录缓冲），在 APE 下对近上限的合法路径一律失败：4094 字符链接目标
 * 的 txn_commit 在 APE 上失败、原生通过；微探针 probe/probe.c 以
 * gcc/cosmocc 对照证实 open/openat 等系统调用本身正常，只坏在
 * PATH_MAX 缓冲上（realpath ENAMETOOLONG、readlink 截断到 1023、
 * mkstemp 模板截断 EINVAL）。路径缓冲一律以本常量定长；D4-P2-02 的
 * “rd == 缓冲-1 即按截断拒绝”守卫随之以 4095 为界，与原生口径一致
 * （4095 字符目标仍按失败处理，见 test_p202）。
 * 另：Cosmopolitan 的 realpath 本身内部以 PATH_MAX=1024 定缓冲，与调用方
 * 缓冲无关——4096 字节调用方缓冲下仍 ENAMETOOLONG（探针第二轮证实）。
 * 故 atomic_write_impl 的 follow 分支在 realpath 报 ENAMETOOLONG 时退化
 * 为 readlink 链式解析（resolve_link_final），见该处注释。 */
#define CCS_TXN_PATH_MAX 4096

/* D5-P1-9：txn 失败路径诊断。默认关闭；CCS_AUDIT_TXN_DIAG=1 时把失败
 * 站点 + 路径长度 + errno 写到 stderr（自检在进程内调 txn_commit，txn
 * 日志常指 /dev/null，stderr 是唯一可观测通道）。只用于定位分叉，
 * 不进入正常日志，不含路径明文（只记长度，防敏感路径外泄）。 */
static int txn_diag_enabled(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *e = getenv("CCS_AUDIT_TXN_DIAG");
        cached = (e && strcmp(e, "1") == 0) ? 1 : 0;
    }
    return cached;
}
static void txn_diag(const char *site, const char *path, int err)
{
    if (!txn_diag_enabled()) return;
    fprintf(stderr, "txn-diag: %s path_len=%zu errno=%d (%s)\n",
            site, path ? strlen(path) : 0, err, err ? strerror(err) : "ok");
}

enum verb {
    V_FS_SET, V_FS_APPEND, V_FS_WRITE, V_FS_COMMENT,
    V_FS_INSERT_BEFORE, V_FS_INSERT_AFTER, V_FS_BUMP_SUCCESS,
    V_FS_STRIP_TOKEN, V_FS_TOKEN_APPEND,
    V_RUN, V_RUN_REQ, V_VALIDATE, V_QUARANTINE, V_PKG_INSTALL, V_SVC, V_FW
};

struct step_store {
    char **argv;        /* NULL 结尾，深拷贝 */
    char *stdin_data;   /* 可为 NULL */
    int onfail;
    int sensitive;
};

struct action {
    enum verb verb;
    char *path;         /* FS/QUARANTINE */
    char *key;          /* FS_SET */
    char *line;         /* FS_SET/APPEND/INSERT 的整行文本 */
    char *text;         /* FS_WRITE 全文 */
    char *pattern;      /* ERE：COMMENT/INSERT 锚点/BUMP/STRIP/TOKEN_APPEND 行匹配 */
    char *glob;         /* STRIP_TOKEN 的 fnmatch 词模式 */
    char *key_prefix;   /* TOKEN_APPEND 判重前缀 */
    char *token;        /* TOKEN_APPEND */
    int delta;          /* BUMP_SUCCESS */
    struct step_store *steps; int nsteps;   /* argv 步骤序列形态 */
    char **pkgs; int npkgs;                 /* PKG_INSTALL */
    char *local_deb_dir;
    EngSvcOp svc_op; char *unit;            /* SVC */
    EngFwOp fw_op; char *rule;              /* FW */
    /* no_follow：FS 动词不跟随符号链接（用户可控路径专用；见 atomic_write_nofollow）。
     * write_mode：FS_WRITE 强制新建模式（0=默认 0644/保留原模式；非 0 时
     * 新建与既有文件一律按此模式写，用于含敏感内容的文件，如弱密码记录
     * 0600——避免先 0644 落盘再 chmod 的短暂可读窗口，审查 P1）。
     * irreversible：本动作不受文件快照回滚覆盖（服务/防火墙/包管理/用户删除/
     * 进程终止/递归目录操作等），失败时不保证恢复，须在 dry-run 与日志中明示。 */
    int no_follow;
    mode_t write_mode;
    int irreversible;
    /* SVC 逆向恢复用：执行变更类操作前记录的服务原状态（0=是，1=否，-1=未知） */
    int svc_prev_active;
    int svc_prev_enabled;
    int svc_prev_masked; /* B-P2-4：0=原 masked，1=原未 masked，-1=未知 */
    int have_svc_prev;
};

typedef struct {
    uint32_t h[8];
    uint64_t total;
    unsigned char buf[64];
    size_t buflen;
} ccs_sha256_ctx;

/* C-P2-2（deep10）：字符串哈希集（开放寻址），快照/隔离/manifest
 * 去重共用，替代逐条线性 strcmp 扫描。键形如 "S\t<path>"/"Q\t<path>"。 */
struct txn_strset { char **keys; size_t cap, n; };
static unsigned long txn_strset_hash(const char *s)
{
    unsigned long h = 5381;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++)
        h = h * 33 + *q;
    return h;
}
static int txn_strset_contains(struct txn_strset *ks, const char *key)
{
    if (!ks->cap) return 0;
    size_t j = txn_strset_hash(key) & (ks->cap - 1);
    while (ks->keys[j]) {
        if (strcmp(ks->keys[j], key) == 0) return 1;
        j = (j + 1) & (ks->cap - 1);
    }
    return 0;
}
/* 返回 1=已存在，0=新插入。 */
static int txn_strset_add(struct txn_strset *ks, const char *key)
{
    if (!ks->cap || (ks->n + 1) * 10 >= ks->cap * 7) {
        size_t ncap = ks->cap ? ks->cap * 2 : 64;
        char **nk = xmalloc(ncap * sizeof(char *));
        memset(nk, 0, ncap * sizeof(char *));
        for (size_t i = 0; i < ks->cap; i++) {
            if (!ks->keys[i]) continue;
            size_t j = txn_strset_hash(ks->keys[i]) & (ncap - 1);
            while (nk[j]) j = (j + 1) & (ncap - 1);
            nk[j] = ks->keys[i];
        }
        free(ks->keys);
        ks->keys = nk;
        ks->cap = ncap;
    }
    size_t j = txn_strset_hash(key) & (ks->cap - 1);
    while (ks->keys[j]) {
        if (strcmp(ks->keys[j], key) == 0) return 1;
        j = (j + 1) & (ks->cap - 1);
    }
    ks->keys[j] = xstrdup(key);
    ks->n++;
    return 0;
}
static void txn_strset_free(struct txn_strset *ks)
{
    for (size_t i = 0; i < ks->cap; i++) free(ks->keys[i]);
    free(ks->keys);
    memset(ks, 0, sizeof(*ks));
}
static int txn_snapset_contains(struct txn_strset *ks, int is_q,
                                const char *path)
{
    char *key = str_fmt("%c\t%s", is_q ? 'Q' : 'S', path);
    int hit = txn_strset_contains(ks, key);
    free(key);
    return hit;
}
static void txn_snapset_add(struct txn_strset *ks, int is_q,
                            const char *path)
{
    char *key = str_fmt("%c\t%s", is_q ? 'Q' : 'S', path);
    (void)txn_strset_add(ks, key);
    free(key);
}

struct snap_entry {
    char *path;
    int existed;
    int is_link;
    int is_dir;         /* 目录元数据快照（D4-P2-26）：只记 mode/uid/gid，无内容镜像 */
    int link_dangling;  /* is_link 且目标不存在：无目标内容可快照，还原只重建链接本身 */
    char *link_target;  /* is_link 时有效 */
    mode_t mode;        /* 原文件（或链接目标）权限位 */
    int have_owner;     /* uid/gid 是否可信（manifest 还原条目不带属主，为 0） */
    uid_t uid;          /* 原文件属主（原子写/回滚尽量保真） */
    gid_t gid;          /* 原文件属组 */
    char sha256[65];    /* 快照内容 sha256 hex（普通文件与非悬空链接目标） */
    int have_sha;       /* sha256 是否有效（悬空链接为 0） */
    int is_quarantine;  /* P1-17：隔离登记（manifest Q 记录），不进本项回滚 */
    char qkind;         /* Q 记录类型：'f' 文件 / 'l' 链接 / 'd' 目录 / 'o' 其它 */
    /* C-P2-4（deep10）：原 mtime（秒+纳秒）与硬链接数。manifest
     * 扩展字段落盘（旧字段数仍可读，have_mtime=0 时不还原时间）；
     * 硬链接关系不重建，nlink>1 时 undo 明示。xattr 经快照镜像
     * 携带（copy_file_bytes_checked 复制源 xattr 到镜像，还原时
     * 同步镜像 xattr 到目标，Linux）。 */
    int have_mtime;
    long long mtime_sec;
    long mtime_nsec;
    unsigned long nlink;
};

struct txn_round {
    char *backup_dir;   /* 可为 NULL（仅 dry-run 时） */
    FILE *log;
    struct snap_entry *snaps; int nsnaps, capsnaps;
    /* C-P2-2（deep10）：manifest 增量摘要状态。旧实现每追加一条
     * 全量重读 manifest 算 sha256（整轮 O(n^2) 字节哈希）；现维护
     * 运行中 sha256 上下文 + 已计入字节数，追加时只喂新行。
     * digest_ctx_valid=0 或文件大小与 digest_bytes 不符（外部改动/
     * 跨轮追加）时全量重算一次并重建状态。 */
    struct txn_strset snapset; /* C-P2-2：整轮快照/隔离去重 */
    ccs_sha256_ctx digest_ctx;
    int digest_ctx_valid;
    uint64_t digest_bytes;
};

struct txn {
    struct txn_round *round;
    char *item_id;
    int dry_run;
    FILE *log;
    char *snap_dir;     /* <backup_dir>/.txn-<item>，dry-run 时为 NULL */
    struct action *acts; int nacts, capacts;
    struct snap_entry *snaps; int nsnaps, capsnaps;
    struct txn_strset snapset; /* C-P2-2：本项快照去重 */
    /* A10（2026-12-10 deep8）：上次回滚的结果，供上层区分“动作失败、
     * 回滚成功”与“动作失败、回滚未完全成功”。 */
    int last_rollback_bad;    /* 上次回滚失败还原个数（无回滚或全成功时 0） */
    char *last_rollback_snap; /* 回滚未完全成功时保留的快照目录（否则 NULL） */
};

/* ---------- High-2 / Medium-1 加固原语（2026-12-05 深度审查修复） ----------
 * 设计要点：
 *  - SHA-256：自含实现（FIPS 180-4，无外部依赖），manifest 条目哈希与
 *    整轮 manifest 摘要都用它；不引入 OpenSSL 依赖（APE/原生双构建）。
 *  - HMAC/签名：未做。原因：密钥管理无法干净落地——密钥若放备份目录，
 *    攻击者拿到备份即拿到密钥，签名失去意义；密钥若放工具侧，单文件
 *    artifact 分发形态下没有可信的本机密钥库可用，硬编码密钥等于明文。
 *    因此只做无密钥的 sha256 摘要：它防“备份目录被静默篡改后仍按旧
 *    manifest 还原”（摘要文件与 manifest 同目录，篡改者须同时改两处
 *    且算对摘要——摘要本身不防有准备的攻击者，只防误操作/单文件损坏/
 *    旧备份混用），并把摘要打印给用户人工核对。真正的防篡改边界是
 *    备份目录自身的信任检查（属主/模式/非链接）+ 条目 hash 校验。
 *  - follow 白名单：只有 /etc 等 root-owned 系统配置路径允许跟随语义
 *    （atomic_write_impl 的 follow=1 分支，见其注释；/etc/motd 之类
 *    常为链接，跟随写才是正确语义）。用户可控命名空间（家目录、Web
 *    根、临时目录）一律 nofollow；exec 层对 /home、Web 根、$HOME 再
 *    强制升级（见 txn_path_force_nofollow 的注释，/tmp 除外）。
 *  - openat 化覆盖：快照源读取、快照镜像读取、manifest 读取、还原目
 *    标父目录校验全部逐段 openat（O_NOFOLLOW）。残余缺口见各函数注释：
 *    atomic_write 的 mkstemp/rename 仍按路径字符串操作（父目录已先经
 *    openat 校验，但校验与 rename 之间仍有竞态窗口；rename 替换的是
 *    目录项本身，不会写到链接目标）；mirror 父目录的 mkdir_p 仍按路
 *    径创建（备份目录本身已受信任检查约束）；quarantine 移动仍用
 *    rename/move_file_preserving 路径语义。 */

/* ---- SHA-256（FIPS 180-4） ---- */

static const uint32_t ccs_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};
#define CCS_ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void ccs_sha256_init(ccs_sha256_ctx *c)
{
    static const uint32_t iv[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    memcpy(c->h, iv, sizeof(iv));
    c->total = 0;
    c->buflen = 0;
}

static void ccs_sha256_block(ccs_sha256_ctx *c, const unsigned char *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = CCS_ROR32(w[i - 15], 7) ^ CCS_ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = CCS_ROR32(w[i - 2], 17) ^ CCS_ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = CCS_ROR32(e, 6) ^ CCS_ROR32(e, 11) ^ CCS_ROR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + ccs_sha256_k[i] + w[i];
        uint32_t s0 = CCS_ROR32(a, 2) ^ CCS_ROR32(a, 13) ^ CCS_ROR32(a, 22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = s0 + mj;
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void ccs_sha256_update(ccs_sha256_ctx *c, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    c->total += len;
    while (len > 0) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        if (take > 0) memcpy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        len -= take;
        if (c->buflen == 64) { ccs_sha256_block(c, c->buf); c->buflen = 0; }
    }
}

static void ccs_sha256_final(ccs_sha256_ctx *c, unsigned char out[32])
{
    uint64_t bits = c->total * 8; /* 填充前先取长度；填充用的 update 会改 total */
    unsigned char pad = 0x80, zero = 0;
    ccs_sha256_update(c, &pad, 1);
    while (c->buflen != 56) ccs_sha256_update(c, &zero, 1);
    unsigned char lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - 8 * i));
    ccs_sha256_update(c, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(c->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)c->h[i];
    }
}

static void ccs_sha256_to_hex(const unsigned char dg[32], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { out[i * 2] = hexd[dg[i] >> 4]; out[i * 2 + 1] = hexd[dg[i] & 15]; }
    out[64] = '\0';
}

/* Windows 分支与 P1-17 隔离登记（链接目标串哈希）用。 */
static void ccs_sha256_hex_mem(const void *data, size_t len, char out[65])
{
    ccs_sha256_ctx c;
    unsigned char dg[32];
    ccs_sha256_init(&c);
    ccs_sha256_update(&c, data, len);
    ccs_sha256_final(&c, dg);
    ccs_sha256_to_hex(dg, out);
}

/* 流式算 fd 内容的 sha256（fd 须已定位到起始处；读到 EOF）。
 * 调用方均在 POSIX 分支，Windows 下不编译（CI run #1 MinGW
 * -Werror=unused-function 实测）。 */
#ifndef _WIN32
static int ccs_sha256_fd_hex(int fd, char out[65])
{
    ccs_sha256_ctx c;
    unsigned char dg[32];
    char buf[8192];
    ccs_sha256_init(&c);
    for (;;) {
        ssize_t rd = read(fd, buf, sizeof(buf));
        if (rd < 0) { if (errno == EINTR) continue; return -1; }
        if (rd == 0) break;
        ccs_sha256_update(&c, buf, (size_t)rd);
    }
    ccs_sha256_final(&c, dg);
    ccs_sha256_to_hex(dg, out);
    return 0;
}
#endif /* !_WIN32 */

/* P2-10(b) + C-P1-1（deep10）：词法规范化绝对路径（消 "." 与 ".."
 * 分量、空分量，根上 ".." 停在根）。链接目标含 ".." 时 dest 是词法
 * 拼接，未规范化会让父目录信任判定算错父目录（如 /etc/../x 的父
 * 被算成 /etc/..）；undo 目标含 "." 分量（/etc/./passwd）曾绕过
 * denylist/user-controlled 字面前缀判定。故一切安全判定（denylist、
 * user-controlled、force-nofollow）与入口登记（manifest 解析、快照、
 * 隔离、undo CLI 路径）先经本函数规范化再判定/存储。
 * 非绝对路径原样返回（调用方 dest 恒绝对，此为纵深防御）。 */
static char *normalize_abs_path(const char *p)
{
    if (!p || p[0] != '/') return xstrdup(p ? p : "");
    char *copy = xstrdup(p);
    char **parts = NULL;
    int n = 0, cap = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) {
            if (n > 0) free(parts[--n]);
            continue;
        }
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            parts = xrealloc(parts, (size_t)cap * sizeof(char *));
        }
        parts[n++] = xstrdup(tok);
    }
    free(copy);
    struct sbuf sb;
    sb_init(&sb);
    if (n == 0) sb_add(&sb, "/");
    for (int i = 0; i < n; i++) {
        sb_add(&sb, "/");
        sb_add(&sb, parts[i]);
        free(parts[i]);
    }
    free(parts);
    if (!sb.buf) { sb.buf = xstrdup("/"); sb.cap = 1; }
    return sb.buf;
}

static int txn_path_has_prefix(const char *p, const char *pre)
{
    size_t n = strlen(pre);
    return strncmp(p, pre, n) == 0;
}

/* exec 层强制 nofollow 的命名空间：家目录、Web 根、$HOME。
 * /tmp 与 /var/tmp 不在此列：工具自身的测试沙箱与既有“经链接写目标”
 * 语义测试（selftest.c 的 sp6/sp7、test_rollback_symlink_target）都在
 * /tmp 下，且生产检查里没有 follow 动词写 /tmp 的调用（grep 核实：
 * follow 排队调用的目标全在 /etc 下；/tmp 只出现在 RUN 步骤与快照
 * 路径）。/tmp 的快照/还原仍受本文件的 nofollow 复制 + openat 父目
 * 录校验保护；exec 层跟随写 /tmp 是残余缺口，见汇报。 */
static int txn_path_force_nofollow(const char *p)
{
    if (!p) return 0;
    char *np = normalize_abs_path(p); /* C-P1-1：/./home/... 不得绕过 */
    static const char *const pres[] = { "/home/", "/var/www/", "/srv/", "/dev/shm/", NULL };
    int hit = 0;
    for (int i = 0; pres[i] && !hit; i++)
        if (txn_path_has_prefix(np, pres[i])) hit = 1;
    const char *home = getenv("HOME");
    if (!hit && home && *home) {
        char *hn = normalize_abs_path(home);
        char *hp = str_fmt("%s/", hn);
        hit = txn_path_has_prefix(np, hp);
        free(hp);
        free(hn);
    }
    free(np);
    return hit;
}

/* 用户可控命名空间（快照/还原/openat 侧）：force_nofollow 集 + 临时目录。 */
static int txn_path_is_user_controlled(const char *p)
{
    if (!p) return 0;
    if (txn_path_force_nofollow(p)) return 1;
    char *np = normalize_abs_path(p); /* C-P1-1：/./tmp/... 同样用户可控 */
    int hit = txn_path_has_prefix(np, "/tmp/") ||
              txn_path_has_prefix(np, "/var/tmp/");
    free(np);
    return hit;
}

/* 还原目标 denylist：命中须显式 --yes（undo 的 opt->yes 经
 * txn_undo_set_yes 传入）。返回 1=敏感目标。
 * 清单：passwd/shadow/gshadow（含 - 后缀）与 sudoers、系统二进制与
 * 库目录（/usr/bin、/usr/sbin、/bin、/sbin、/usr/lib、/lib、/lib64、
 * /usr/local/bin、/usr/local/sbin）、/boot、/etc/sudoers.d、/etc/ssh
 *（主机密钥）。测试缝：tests/selftest_fix20251205_high2.c 直接断言。 */
int txn_undo_target_needs_yes(const char *p)
{
    if (!p) return 0;
    /* C-P1-1（deep10）：先词法规范化再匹配——/etc/./passwd、
     * /usr/./bin/evil、/etc/../etc/passwd 与规范形同判。 */
    char *np = normalize_abs_path(p);
    p = np;
    static const char *const exact[] = {
        "/etc/passwd", "/etc/shadow", "/etc/gshadow",
        "/etc/passwd-", "/etc/shadow-", "/etc/gshadow-",
        "/etc/sudoers", NULL
    };
    for (int i = 0; exact[i]; i++)
        if (strcmp(p, exact[i]) == 0) { free(np); return 1; }
    static const char *const pres[] = {
        "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
        "/usr/lib/", "/lib/", "/lib64/", "/usr/local/bin/", "/usr/local/sbin/",
        "/boot/", "/etc/sudoers.d/", "/etc/ssh/", NULL
    };
    int hit = 0;
    for (int i = 0; pres[i] && !hit; i++)
        if (txn_path_has_prefix(p, pres[i])) hit = 1;
    free(np);
    return hit;
}

/* C-P1-1（deep10）：父链 realpath 后的有效目标。词法路径的中间
 * 分量是符号链接时（如 /tmp/linkdir/victim、/etc/link -> /tmp），
 * 字面 denylist/user-controlled 判定看不到真实落点。取最长已存在
 * 祖先目录 realpath，再拼回其余分量（祖先不存在时逐级上溯；
 * 全部不存在则退回词法规范形）。返回 malloc'd 路径。Windows 无
 * 符号链接模型，退回词法规范形（代码级，未真机验证）。 */
static char *txn_effective_path(const char *path)
{
    char *np = normalize_abs_path(path ? path : "");
#ifndef _WIN32
    if (np[0] != '/') return np;
    char *work = xstrdup(np);
    for (;;) {
        char rp[CCS_TXN_PATH_MAX];
        if (realpath(work, rp) != NULL) {
            /* work 是已存在祖先（或目标本身）：拼回 np 的剩余分量。
             * 目标本身已存在且为链接时 realpath 给出链接目标——
             * 对写/删判定这正是真实落点；但 undo 还原链接本身时
             * 调用方另有 dest 判定，此处只用于父链门。 */
            size_t wl = strlen(work);
            const char *rest = np + wl;
            if (wl == 1) rest = np + 1; /* work="/" */
            char *joined;
            if (!*rest) joined = xstrdup(rp);
            else if (strcmp(rp, "/") == 0) joined = str_fmt("/%s", rest[0] == '/' ? rest + 1 : rest);
            else joined = str_fmt("%s/%s", rp, rest[0] == '/' ? rest + 1 : rest);
            char *norm = normalize_abs_path(joined);
            free(joined);
            free(work);
            free(np);
            return norm;
        }
        char *slash = strrchr(work, '/');
        if (!slash || slash == work) {
            if (slash == work && work[1] != '\0') { work[1] = '\0'; continue; }
            break;
        }
        *slash = '\0';
    }
    free(work);
#endif
    return np;
}

/* 有效目标（词法 + 父链 realpath）是否敏感 / 用户可控。 */
static int txn_effective_needs_yes(const char *path)
{
    if (txn_undo_target_needs_yes(path)) return 1;
    char *eff = txn_effective_path(path);
    int hit = txn_undo_target_needs_yes(eff);
    free(eff);
    return hit;
}

static int txn_effective_user_controlled(const char *path)
{
    if (txn_path_is_user_controlled(path)) return 1;
    char *eff = txn_effective_path(path);
    int hit = txn_path_is_user_controlled(eff);
    free(eff);
    return hit;
}

#ifndef _WIN32
/* 逐段 openat 解析绝对路径：中间分量须为目录且非符号链接
 *（O_NOFOLLOW|O_DIRECTORY，遇 symlink 得 ELOOP），最终分量按 flags
 * 打开（同样 O_NOFOLLOW）。返回 fd；fst 非 NULL 时回填最终分量的
 * fstat（调用方与 lstat 比对 dev/ino/mode/size，防 check-then-open
 * 竞态）。path 须为 txn_path_safe 规范路径。 */
static int open_path_nofollow(const char *path, int flags, struct stat *fst)
{
    if (!path || path[0] != '/') return -1;
    int dfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) { txn_diag("open_path_nofollow/root", path, errno); return -1; }
    const char *p = path + 1;
    int fd = -1;
    for (;;) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0 || len >= PATH_MAX) { txn_diag("open_path_nofollow/component", path, errno); close(dfd); return -1; }
        char comp[PATH_MAX];
        memcpy(comp, p, len);
        comp[len] = '\0';
        if (!slash) {
            fd = openat(dfd, comp, flags | O_NOFOLLOW | O_CLOEXEC);
            close(dfd);
            if (fd < 0) { txn_diag("open_path_nofollow/final", path, errno); return -1; }
            if (fst && fstat(fd, fst) != 0) { txn_diag("open_path_nofollow/fstat", path, errno); close(fd); return -1; }
            return fd;
        }
        int nd = openat(dfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dfd);
        if (nd < 0) { txn_diag("open_path_nofollow/component", path, errno); return -1; }
        dfd = nd;
        p = slash + 1;
    }
}

/* 打开 path 的父目录 fd（逐段 nofollow）；-1=父链含符号链接或不可达。 */
static int open_parent_dir_nofollow(const char *path)
{
    if (!path || path[0] != '/') return -1;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) return open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    char *parent = xstrndup(path, (size_t)(slash - path));
    int fd = open_path_nofollow(parent, O_RDONLY | O_DIRECTORY, NULL);
    free(parent);
    return fd;
}
#else
/* Windows 模型不解析符号链接（见文件头注释）：退化为普通 open。
 * F1（deep7）：MinGW 没有 O_CLOEXEC，旧代码 `flags | O_CLOEXEC`
 * 在真实 MinGW 下是硬错误；Windows 分支本就声明退化为普通 open，
 * 此处直接用 flags，不再附加不存在的标志。 */
/* 调用方均在 POSIX 分支，Windows 下暂未用；保留退化实现供将来
 * Windows 调用方，attribute 免 -Werror=unused-function（CI run #1）。 */
static __attribute__((unused)) int open_path_nofollow(const char *path, int flags, struct stat *fst)
{
    int fd = open(path, flags);
    if (fd < 0) return -1;
    if (fst && fstat(fd, fst) != 0) { close(fd); return -1; }
    return fd;
}
static __attribute__((unused)) int open_parent_dir_nofollow(const char *path)
{
    (void)path;
    return -1;
}
#endif

/* 可信文件口径（与输出目录同口径，main.c ensure_out_dir）：
 * lstat 成功、普通文件、属主为 euid、非组/他人可写。 */
static int txn_trusted_file_ok(const char *path, struct stat *out_st)
{
    struct stat st;
#ifdef _WIN32
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
#else
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISREG(st.st_mode)) return 0;
    if (st.st_uid != geteuid()) return 0;
    if (st.st_mode & 022) return 0;
#endif
    if (out_st) *out_st = st;
    return 1;
}

/* 可信目录口径：lstat 成功、目录、属主为 euid、非组/他人可写。 */
static int txn_trusted_dir_ok(const char *path)
{
    struct stat st;
#ifdef _WIN32
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
#else
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return 0;
    if (st.st_uid != geteuid()) return 0;
    if (st.st_mode & 022) return 0;
#endif
    return 1;
}

/* 经校验父目录 unlink：用户可控路径用已验证的父目录 fd + unlinkat，
 * 避免“校验后父目录被换成 symlink”的竞态；其余路径沿用 unlink。 */
static int unlink_path_checked(const char *path)
{
#ifndef _WIN32
    /* C-P1-1：父链含链接指向用户可控区时同样走逐段 nofollow。 */
    if (txn_effective_user_controlled(path)) {
        int dfd = open_parent_dir_nofollow(path);
        if (dfd < 0) return -1;
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        int rc = unlinkat(dfd, base, 0);
        close(dfd);
        return rc;
    }
#endif
    return unlink(path);
}

/* undo 选项（main.c 经 extern 设置；txn.h 未动，故不用头文件声明）：
 * g_undo_yes：--yes 已给，允许还原 denylist 目标；
 * g_undo_allow_unregistered：--undo-allow-unregistered 已给，允许还原
 * manifest 无记录但镜像存在的路径（默认关闭，见 txn_undo）。 */
static int g_undo_yes = 0;
static int g_undo_allow_unregistered = 0;
void txn_undo_set_yes(int yes) { g_undo_yes = !!yes; }
void txn_undo_set_allow_unregistered(int v) { g_undo_allow_unregistered = !!v; }
static int g_undo_dry_run = 0; /* P2-36：undo 预览（只列不写盘） */
/* C-P1-2（deep10）：当前是否在 txn_undo 内。restore_entry 为回滚
 * 与 undo 共用：回滚还原敏感文件是修复的逆操作（不设 denylist
 * 门），undo 还原（含 L 条目 dest 写盘）须过 denylist 门。 */
static int g_undo_active = 0;
void txn_undo_set_dry_run(int v) { g_undo_dry_run = !!v; }

/* P2-37（deep9）：回滚故障注入（测试专用，使返回 3/4 在 CLI 路径
 * 可复现并断言摘要/快照路径/失败计数，覆盖中断分支）。
 * 环境变量（任一设置即在 stderr 大声警告）：
 *   CCS_TXN_TEST_FAIL_RESTORE=<子串>  restore_entry 对路径含子串者失败
 *   CCS_TXN_TEST_FAIL_ACTION_AT=<n>   完成 n 个动作后模拟动作失败
 *   CCS_TXN_TEST_INTERRUPT_AT=<n>     完成 n 个动作后模拟中断信号
 * 安全方向：注入只会让动作/还原失败（快照保留、宣称更保守），
 * 不会放行任何检查；能设置 root 进程环境者本已控制该进程。
 * 生产运行不应设置这些变量。 */
static int txn_fault_restore(const char *path)
{
    const char *e = getenv("CCS_TXN_TEST_FAIL_RESTORE");
    if (!e || !*e || !path) return 0;
    if (!strstr(path, e)) return 0;
    fprintf(stderr, "txn: 故障注入 CCS_TXN_TEST_FAIL_RESTORE 命中 %s（测试专用）\n", path);
    return 1;
}

static int txn_fault_at(const char *name, int idx1)
{
    const char *e = getenv(name);
    if (!e || !*e) return 0;
    char *end = NULL;
    long v = strtol(e, &end, 10);
    if (end == e || *end != '\0' || v != idx1) return 0;
    fprintf(stderr, "txn: 故障注入 %s=%ld 命中（测试专用）\n", name, v);
    return 1;
}

/* ---------- 基础辅助 ---------- */
static void logf_(struct txn *t, const char *fmt, ...)
{
    FILE *f = t ? t->log : NULL;
    if (!f) return;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return; }
    char *buf = xmalloc((size_t)need + 1);
    vsnprintf(buf, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    char *masked = mask_secrets(buf); /* 修复日志统一脱敏出口 */
    /* D4-P1-3：日志行是单行语义——文件名等攻击者可控文本里的 '\n' 不得
     * 断行伪造后续行（如伪造 "[PASS] ..." 行进 fix-*.log 或 dry-run
     * stdout）。先脱敏再单行净化（顺序不变：脱敏依赖真实换行做行边界；
     * 行尾至多一个真实 '\n' 由 sanitize_terminal_line 保留）。 */
    char *single = sanitize_terminal_line(masked ? masked : buf);
    fputs(single ? single : (masked ? masked : buf), f);
    free(single);
    free(masked);
    free(buf);
    fflush(f);
}

/* 原子写：同目录 mkstemp 临时文件 → fsync → rename。
 * follow=1（默认，atomic_write）：path 为符号链接时写其真实目标
 * （不替换链接本身），沿用于 /etc 等 root 持有目录下的系统路径
 * （如 /etc/motd 常为指向 /var/run/motd 的链接，跟随写才是正确语义）。
 * D4-S7：跟随写只发生在可信父目录上——链接所在直接父目录与解析后
 * 目标的直接父目录须可信（真实目录、属主为 root 或当前用户、非组/他
 * 人可写），否则拒绝跟随。/tmp（1777）等用户可控目录里预置的链接因此
 * 无法把特权写重定向到系统文件；普通文件与新建文件不受此限（无链接
 * 可跟随），/etc/motd → /var/run/motd 等 root 目录内链接照常工作。
 * 口径说明：只验直接父目录（与 scan 输出目录 ensure_out_dir、P2-22
 * 备份目录同一口径）。逐级验整条父链会把 /tmp（1777）本身判为不可
 * 信，导致 /tmp 下可信子目录（如自检沙箱）里的合法链接跟随也被拒
 * ——既有自检 sp6/sp7（符号链接快照）即因此失败；直接父目录可信时，
 * 链接与目标文件都只能由 root/当前用户放置，攻击者须先攻破该目录
 * 才能换链。残余：验后与使用之间的竞态窗口（与 atomic_write 的
 * rename 窗口同一口径），以及可写非粘滞祖先目录被替换的可能（系统
 * 临时目录均为粘滞位，属 misconfiguration 范畴）。
 * follow=0（atomic_write_nofollow）：绝不解析符号链接，用于用户可控
 * 命名空间（家目录、Web 根等）。最终路径是符号链接直接拒绝；rename 前
 * 复核目标仍非符号链接——即使复核与 rename 之间出现竞态，rename 替换
 * 的也是链接本身所在目录项，链接目标不会被触及。Windows 下 follow=0
 * 走重解析点等价实现（D4-P2-30：GetFileAttributes 判重解析点 + 写前
 * 复核），“符号链接”在 Windows 上即重解析点（含联接 junction）。
 * 任一步失败原文件保持不动（mktemp/IO 失败绝不静默截断）。 */
#ifndef _WIN32
static void copy_xattrs(const char *src, const char *dst);   /* 定义在 move_file_preserving 附近 */
static void sync_xattrs(const char *src, const char *dst);   /* C-P2-4：同上 */

/* D4-S7：直接父目录信任检查（与 scan 输出目录同口径，放宽到“属主为
 * root 或当前用户”——系统路径的父目录属主是 root）。path 的直接父目
 * 录须为真实目录（非符号链接）、属主为 root 或 euid、非组/他人可写；
 * 无父目录分量（CWD 内文件）或父目录即根 "/" 时返回 1。 */
static int atomic_parent_chain_trusted(const char *path)
{
    if (!path || !*path) return 0;
    const char *slash = strrchr(path, '/');
    if (!slash) return 1; /* 无父目录分量：CWD 内文件，父链为空 */
    if (slash == path) return 1; /* 父目录即根 "/" */
    char parent[CCS_TXN_PATH_MAX];
    size_t plen = (size_t)(slash - path);
    if (plen >= CCS_TXN_PATH_MAX) return 0;
    memcpy(parent, path, plen);
    parent[plen] = '\0';
    struct stat st;
    if (lstat(parent, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) return 0;
    if (st.st_uid != 0 && st.st_uid != geteuid()) return 0;
    if (st.st_mode & 022) return 0;
    return 1;
}
#endif

/* D5-P1-9：readlink 链式解析（定义在后，供 atomic_write_impl 的 realpath
 * 回落用；与快照侧同一函数，不另写一份）。 */
static char *resolve_link_final(const char *link_path, const char *target);

static int atomic_write_impl(const char *path, const char *data, size_t len, int follow, mode_t force_mode)
{
    char target[CCS_TXN_PATH_MAX];
    struct stat st;
    if (follow) {
        if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode)) {
            if (!realpath(path, target)) {
                /* D5-P1-9：Cosmopolitan 的 realpath 内部以 PATH_MAX=1024 定缓冲，
                 * 与调用方缓冲大小无关——4094 字符合法目标在 APE 上恒
                 * ENAMETOOLONG（微探针 probe/probe.c 以 4096 字节调用方缓冲
                 * 对照证实；readlink/mkstemp/rename 同条件均通过）。ENAMETOOLONG
                 * 时退化为 readlink 链式解析（与快照侧 resolve_link_final
                 * 同口径：最多 8 层，相对目标按链接所在目录解析；目标含 ".."
                 * 时不做词法规范化，由内核逐段解析）。其余 errno（如 ENOENT、
                 * ELOOP）不回落，直接失败——realpath 已判定路径不可达/成环。 */
                if (errno != ENAMETOOLONG) { txn_diag("atomic_write/realpath", path, errno); return -1; }
                txn_diag("atomic_write/realpath_fallback", path, errno);
                char lb[CCS_TXN_PATH_MAX];
                ssize_t rd = readlink(path, lb, sizeof(lb) - 1);
                if (rd < 0 || rd == (ssize_t)(sizeof(lb) - 1)) { txn_diag("atomic_write/readlink", path, errno); return -1; }
                lb[rd] = '\0';
                char *resolved = resolve_link_final(path, lb);
                if (!resolved) { txn_diag("atomic_write/resolve", path, errno); return -1; }
                if (strlen(resolved) >= sizeof(target)) { free(resolved); txn_diag("atomic_write/resolved_too_long", path, 0); return -1; }
                strcpy(target, resolved);
                free(resolved);
            }
#ifndef _WIN32
            /* D4-S7：跟随写须链接父目录与目标父目录链双可信，否则拒绝
             *（/tmp 预置链接重定向特权写即被此门挡住）。 */
            if (!atomic_parent_chain_trusted(path) ||
                !atomic_parent_chain_trusted(target)) { txn_diag("atomic_write/parent_trust", target, 0); return -1; }
#endif
        } else {
            if (strlen(path) >= sizeof(target)) return -1;
            strcpy(target, path);
        }
    } else {
#ifdef _WIN32
        /* D4-P2-30：Windows 等价实现——末级是重解析点（符号链接/联接）
         * 直接拒绝；已存在目标须为普通文件（stat 跟随链接，但重解析点
         * 已先排除，故安全）。ccs_win_is_reparse_point 在 compat.c，
         * 经 util.h 可见；返回 -1（不存在/无法判定）时不按重解析点处理，
         * 由后继 stat 分支决定。未在真机验证。 */
        if (ccs_win_is_reparse_point(path) == 1) return -1;
        if (stat(path, &st) == 0 && !S_ISREG(st.st_mode)) return -1;
#else
        /* 不跟随：符号链接直接拒绝；已存在目标须为普通文件 */
        if (lstat(path, &st) == 0) {
            if (S_ISLNK(st.st_mode)) return -1;
            if (!S_ISREG(st.st_mode)) return -1;
        } else if (errno != ENOENT) return -1;
#endif
        if (strlen(path) >= sizeof(target)) return -1;
        strcpy(target, path);
    }
    /* force_mode 非 0 时新建与既有文件一律按此模式写（审查 P1：含敏感
     * 内容的文件须从创建起就是 0600，不能先 0644 落盘再 chmod）。 */
    mode_t mode = force_mode ? force_mode : 0644;
    struct stat tst;
    int have_old_stat = (stat(target, &tst) == 0);
    /* 绝不改写设备/管道/套接字/目录：rename 覆盖 /dev/null 之类会毁掉系统节点
     * （符号链接解析后指向特殊文件时尤其危险，如被 mask 的单元 -> /dev/null）。 */
    if (have_old_stat && !S_ISREG(tst.st_mode)) return -1;
    if (have_old_stat && !force_mode) mode = tst.st_mode & 07777;

    char tmpl[CCS_TXN_PATH_MAX];
    const char *slash = strrchr(target, '/');
#ifdef _WIN32
    /* Windows 路径分隔符也可能是 '\\'：取最后一个分隔符定父目录，
     * 否则临时文件会落到当前目录（只读 CWD 时原子写直接失败） */
    const char *bslash = strrchr(target, '\\');
    if (bslash && (!slash || bslash > slash)) slash = bslash;
#endif
    int tn = slash ? snprintf(tmpl, sizeof(tmpl), "%.*s/.ccs-tmp-XXXXXX", (int)(slash - target), target)
                   : snprintf(tmpl, sizeof(tmpl), ".ccs-tmp-XXXXXX");
    if (tn < 0 || (size_t)tn >= sizeof(tmpl)) { txn_diag("atomic_write/tmpl", target, 0); return -1; }   /* 路径过长：模板被截断会写到错误位置 */
    int fd = mkstemp(tmpl);
    if (fd < 0) { txn_diag("atomic_write/mkstemp", target, errno); return -1; }
    size_t off = 0;
    int bad = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) { if (errno == EINTR) continue; bad = 1; break; }
        off += (size_t)w;
    }
#ifdef _WIN32
    /* MSVCRT 无 fchmod：对刚建的临时文件按路径 _chmod（只有只读位：
     * mode 含属主写位 → 可写，否则只读，是 Windows 侧的诚实等价） */
    if (!bad && _chmod(tmpl, (mode & 0200) ? (_S_IREAD | _S_IWRITE) : _S_IREAD) != 0) bad = 1;
#else
    if (!bad && have_old_stat) {
        /* 重写不得丢元数据（均在 rename 之前，失败不留半成品）：
         * xattr（含 POSIX ACL、SELinux 标签）先复制；再 fchown；最后 fchmod——
         * 顺序保证最终 mode 精确等于原 mode（chown 会清 setuid/setgid，ACL 复制会改 mask）。 */
        copy_xattrs(target, tmpl);
        if ((tst.st_uid != geteuid() || tst.st_gid != getegid()) &&
            fchown(fd, tst.st_uid, tst.st_gid) != 0)
            bad = 1;   /* 绝不静默把用户文件改成 root 属主：失败即整个动作失败 */
    }
    if (!bad && fchmod(fd, mode) != 0) bad = 1;
#endif
    if (!bad && fsync(fd) != 0) bad = 1;
    if (close(fd) != 0) bad = 1;
    if (bad) { unlink(tmpl); return -1; }
#ifndef _WIN32
    /* nofollow：rename 前复核目标仍非符号链接。即使复核与 rename 之间
     * 仍有竞态窗口，rename 替换的是链接本身所在目录项，不会写到目标。 */
    if (!follow) {
        struct stat rst;
        if (lstat(target, &rst) == 0 && S_ISLNK(rst.st_mode)) { unlink(tmpl); return -1; }
    }
#endif
#ifdef _WIN32
    /* D4-P2-30：Windows 等价复核——MoveFileEx（REPLACE_EXISTING）前目标
     * 仍不得是重解析点；替换的是链接本身所在目录项，不会写到目标，
     * 残余竞态与 POSIX 侧同口径。未在真机验证。 */
    if (!follow && ccs_win_is_reparse_point(target) == 1) { unlink(tmpl); return -1; }
#endif
#ifdef _WIN32
    /* MSVCRT 的 rename 不覆盖已存在目标（EEXIST），与 POSIX 语义不同：
     * 用 MoveFileExA 的 REPLACE_EXISTING 才是等价的原子替换。 */
    if (!MoveFileExA(tmpl, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        unlink(tmpl);
        return -1;
    }
#else
    if (rename(tmpl, target) != 0) { txn_diag("atomic_write/rename", target, errno); unlink(tmpl); return -1; }
    /* rename 之后还要 fsync 父目录，目录项才持久：否则崩溃后可能"文件内容已落盘但
     * 目录里找不到它"，与 manifest 的先落盘设计不一致。 */
    {
        char dir[CCS_TXN_PATH_MAX];
        const char *sl2 = strrchr(target, '/');
        int dn = (sl2 && sl2 != target) ? snprintf(dir, sizeof(dir), "%.*s", (int)(sl2 - target), target)
                                        : snprintf(dir, sizeof(dir), sl2 ? "/" : ".");
        int dfd = (dn >= 0 && (size_t)dn < sizeof(dir)) ? open(dir, O_RDONLY | O_DIRECTORY) : -1;
        if (dfd >= 0) {
            int frc = fsync(dfd);
            int ferr = errno;
            close(dfd);
            if (frc != 0 && ferr != EINVAL && ferr != ENOTSUP) return -1;  /* 如 EIO：持久性无法保证 */
        }
    }
#endif
    return 0;
}

/* 跟随符号链接的原子写（默认）：见 atomic_write_impl 的 follow=1 分支。 */
static int atomic_write(const char *path, const char *data, size_t len)
{
    return atomic_write_impl(path, data, len, 1, 0);
}

/* 严格原子写（不跟随符号链接）：用于用户可控命名空间的文件重写。
 * 目标是符号链接时拒绝执行（-1），调用方不得降级为跟随写。
 * Windows 模型不解析符号链接（见 atomic_write_impl 注释），直接沿用 atomic_write。 */
static int atomic_write_nofollow(const char *path, const char *data, size_t len)
{
#ifdef _WIN32
    return atomic_write(path, data, len);
#else
    return atomic_write_impl(path, data, len, 0, 0);
#endif
}

/* 不跟随 + 强制模式写：新建与既有文件一律按 mode 落盘（审查 P1，
 * 弱密码记录 0600）。mode 为 0 时等同 atomic_write_nofollow。 */
static int atomic_write_nofollow_mode(const char *path, const char *data, size_t len, mode_t mode)
{
#ifdef _WIN32
    (void)mode;
    return atomic_write(path, data, len);
#else
    return atomic_write_impl(path, data, len, 0, mode);
#endif
}

/* 不跟随符号链接读文件（exec_fs 的 nofollow 分支用）：O_NOFOLLOW 打开，
 * 拒绝符号链接与非普通文件；大小同样受 CCS_ENG_MAX_READ_BYTES 约束。
 * expect 非 NULL 时 fstat 须与期望的 lstat 结果一致（dev/ino/mode/size），
 * 防 lstat 与 open 之间的替换竞态。 */
static int read_file_nofollow(const char *path, char **buf, size_t *len, const struct stat *expect)
{
#ifdef _WIN32
    (void)expect;
    return eng_read(path, buf, len); /* Windows 模型不解析符号链接 */
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size > (off_t)CCS_ENG_MAX_READ_BYTES) {
        close(fd);
        return -1;
    }
    if (expect && (st.st_dev != expect->st_dev || st.st_ino != expect->st_ino ||
                   st.st_mode != expect->st_mode || st.st_size != expect->st_size)) {
        close(fd);
        return -1;
    }
    struct sbuf sb;
    sb_init(&sb);
    char chunk[8192];
    ssize_t rd;
    int bad = 0;
    while ((rd = read(fd, chunk, sizeof(chunk))) > 0) {
        if (sb.len + (size_t)rd > CCS_ENG_MAX_READ_BYTES) { bad = 1; break; }
        sb_addn(&sb, chunk, (size_t)rd);
    }
    if (rd < 0) bad = 1;
    close(fd);
    if (bad) { sb_free(&sb); return -1; }
    if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
    *buf = sb.buf;
    if (len) *len = sb.len;
    return 0;
#endif
}

#ifdef _WIN32
/* Windows：沿用整文件复制（POSIX 流式/元数据保真路径依赖 open(O_NOFOLLOW)/fchown/utimensat）。
 * 元数据（ACL/属主）保真随 Windows 事务动词一并做，见终修报告。 */
static void ensure_parent_dir(const char *path, mode_t mode)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, mode); }
    free(dir);
}

static int copy_file_bytes(const char *src, const char *dst)
{
    char *data = NULL; size_t len = 0;
    if (eng_read(src, &data, &len) != 0) return -1;
    ensure_parent_dir(dst, 0700);
    /* P2-8（deep9）：裸 fopen("wb") 跟随重解析点。改 ccs_fopen_nofollow
     *（重解析点预检 + remove 后 "wx" 独占重建，硬链接另一端不受影响）。 */
    FILE *f = ccs_fopen_nofollow(dst, 0);
    if (!f) { free(data); return -1; }
    int bad = 0;
    if (len > 0 && fwrite(data, 1, len, f) != len) bad = 1;
    if (fclose(f) != 0) bad = 1;
    free(data);
    return bad ? -1 : 0;
}

static int move_file_preserving(const char *src, const char *dst)
{
    return (copy_file_bytes(src, dst) == 0 && unlink(src) == 0) ? 0 : -1;
}

/* Windows 等价实现（与 POSIX 版同名同契约，供 snapshot_into 两处共享
 * 调用点在 Windows 下编译/链接；F1，deep7）。
 * POSIX 版依赖 lstat/O_NOFOLLOW/fchmod/fsync，MinGW 均无等价物，故
 * 不能复用：此处只用 Windows 模型下存在的原语——
 *  - 源须为普通文件（Windows 模型不解析符号链接，stat 即 lstat，
 *    见 util.h；S_ISLNK 恒假，故 snapshot_into 的链接分支在 Windows
 *    下恒不走，但仍须可编译）；
 *  - expect 只比对 size/mode：MinGW stat 的 st_dev/st_ino 不可跨
 *    调用稳定比对，不比对（POSIX 版比对四元组，见 #else 分支）；
 *  - 单次 eng_read + 写盘 + 同块算 sha256：写入内容与哈希是同一份
 *    读出数据（POSIX 版流式同读同算的等价物）；读出长度须等于
 *    stat 尺寸，否则源在读期间被改，拒绝；
 *  - 写盘用 open/write（不用 O_NOFOLLOW）+ fsync（本文件已映射为
 *    _commit），失败删目标。mode 0600 经 open 的第三参数表达意图
 *    （MSVCRT 只取读写位，见 util.c ccs_mkdir_one 同口径注释）。
 * 真实 MinGW 未验证；Windows 下大文件整块入内存（POSIX 版流式），
 * 与本文件既有 Windows copy_file_bytes 的取舍一致。 */
static int copy_file_bytes_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65])
{
    struct stat lst;
    if (stat(src, &lst) != 0) return -1;
    if (!S_ISREG(lst.st_mode)) return -1;
    if (expect && (lst.st_mode != expect->st_mode || lst.st_size != expect->st_size)) return -1;
    char *data = NULL;
    size_t len = 0;
    if (eng_read(src, &data, &len) != 0) return -1;
    if ((off_t)len != lst.st_size) { free(data); return -1; }
    ensure_parent_dir(dst, 0700);
    /* P2-8：写前重解析点预检 + unlink 后 O_EXCL 独占重建，绝不
     * O_TRUNC 跟随重解析点/硬链接原地截断。 */
    if (ccs_win_is_reparse_point(dst) == 1) { free(data); return -1; }
    unlink(dst);
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (out < 0) { free(data); return -1; }
    int bad = 0;
    for (size_t off = 0; off < len; ) {
        ssize_t wr = write(out, data + off, len - off);
        if (wr < 0) { if (errno == EINTR) continue; bad = -1; break; }
        off += (size_t)wr;
    }
    if (bad == 0 && fsync(out) != 0) bad = -1;
    if (close(out) != 0) bad = -1;
    if (bad) { free(data); unlink(dst); return -1; }
    if (sha_hex) ccs_sha256_hex_mem(data, len, sha_hex);
    free(data);
    return 0;
}
#else
/* 流式复制 in→out（64KiB 块，不整文件入内存；处理 EINTR/短写）。 */
static int stream_copy_fd(int in, int out)
{
    char *buf = (char *)malloc(65536);
    if (!buf) return -1;
    int rc = 0;
    for (;;) {
        ssize_t rd = read(in, buf, 65536);
        if (rd < 0) { if (errno == EINTR) continue; rc = -1; break; }
        if (rd == 0) break;
        for (ssize_t off = 0; off < rd; ) {
            ssize_t wr = write(out, buf + off, (size_t)(rd - off));
            if (wr < 0) { if (errno == EINTR) continue; rc = -1; goto done; }
            off += wr;
        }
    }
done:
    free(buf);
    return rc;
}

static void ensure_parent_dir(const char *path, mode_t mode)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, mode); }
    free(dir);
}

/* 快照副本：流式复制（大文件不占内存）。元数据另记在 manifest，不在此保真。
 * Medium-1 修复：源文件经 open_path_nofollow 逐段解析（最终分量
 * O_NOFOLLOW），fstat 须与 lstat/expect 的 dev/ino/mode/size 一致，
 * 否则失败且不写目标——lstat 是普通文件、打开时已被换成 symlink 或
 * hardlink 时，fstat 比对即失败。复制同时流式算源内容 sha256。 */
static int copy_file_bytes_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65])
{
    struct stat lst, fst;
    if (lstat(src, &lst) != 0) return -1;
    if (!S_ISREG(lst.st_mode)) return -1;
    if (expect) {
        if (lst.st_dev != expect->st_dev || lst.st_ino != expect->st_ino ||
            lst.st_mode != expect->st_mode || lst.st_size != expect->st_size) return -1;
    }
    int in = open_path_nofollow(src, O_RDONLY, &fst);
    if (in < 0) { txn_diag("copy_file_bytes_checked/open", src, errno); return -1; }
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
        fst.st_mode != lst.st_mode || fst.st_size != lst.st_size) { close(in); return -1; }
    ensure_parent_dir(dst, 0700);
    /* P2-9（deep9）：已存在目标不得 O_TRUNC 原地截断——预置硬链接
     * 会截断另一端（eng_write 早有 nlink 检查，此处漏了）。口径：
     * 先不带 O_TRUNC 打开，fstat 验常规文件且 nlink==1 才 ftruncate；
     * 不符（硬链接/非常规）则关闭、unlink 该名字（另一端不受影响）、
     * O_EXCL 独占重建。符号链接由 O_NOFOLLOW 直接拒绝后同样重建。 */
    int out = open(dst, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
    if (out >= 0) {
        struct stat ost;
        if (fstat(out, &ost) != 0 || !S_ISREG(ost.st_mode) ||
            ost.st_nlink != 1) {
            close(out);
            out = -1;
            if (unlink(dst) == 0)
                out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        } else if (ftruncate(out, 0) != 0) {
            close(out);
            out = -1;
        }
    } else if (errno == ELOOP) {
        if (unlink(dst) == 0)
            out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    }
    if (out < 0) { close(in); return -1; }
    (void)fchmod(out, 0600); /* umask 再大也要保证镜像 0600（undo 信任口径） */
    ccs_sha256_ctx hctx;
    unsigned char dg[32];
    ccs_sha256_init(&hctx);
    char *buf = (char *)malloc(65536);
    if (!buf) { close(in); close(out); unlink(dst); return -1; }
    int bad = 0;
    for (;;) {
        ssize_t rd = read(in, buf, 65536);
        if (rd < 0) { if (errno == EINTR) continue; bad = -1; break; }
        if (rd == 0) break;
        ccs_sha256_update(&hctx, buf, (size_t)rd);
        for (ssize_t off = 0; off < rd; ) {
            ssize_t wr = write(out, buf + off, (size_t)(rd - off));
            if (wr < 0) { if (errno == EINTR) continue; bad = -1; goto done; }
            off += wr;
        }
    }
done:
    free(buf);
    if (bad == 0 && fsync(out) != 0) bad = -1;
    close(in);
    if (close(out) != 0) bad = -1;
    if (bad) { unlink(dst); return -1; }
    /* C-P2-4：镜像携带源文件 xattr 与时间戳，还原时据此同步目标
     * （manifest 另记 mtime，旧备份无扩展字段时镜像时间仍可作
     * 参考但不自动采用，见 restore_entry）。 */
    sync_xattrs(src, dst);
    {
        struct timespec ts[2] = { lst.st_atim, lst.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, 0);
    }
    ccs_sha256_final(&hctx, dg);
    if (sha_hex) ccs_sha256_to_hex(dg, sha_hex);
    return 0;
}

int txn_test_open_parent_nofollow(const char *path)
{
    int fd = open_parent_dir_nofollow(path);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

#ifdef __linux__
#include <sys/xattr.h>
/* 复制全部 xattr（POSIX ACL 以 system.posix_acl_* xattr 存放，一并保真；
 * security.selinux 等无权限设置时忽略该项，不视为整体失败）。 */
static void copy_xattrs(const char *src, const char *dst)
{
    ssize_t n = llistxattr(src, NULL, 0);
    if (n <= 0) return;
    char *names = (char *)malloc((size_t)n);
    if (!names) return;
    n = llistxattr(src, names, (size_t)n);
    for (ssize_t i = 0; n > 0 && i < n; i += (ssize_t)strlen(names + i) + 1) {
        const char *nm = names + i;
        ssize_t vl = lgetxattr(src, nm, NULL, 0);
        if (vl < 0) continue;
        char *val = (char *)malloc(vl ? (size_t)vl : 1);
        if (!val) continue;
        vl = lgetxattr(src, nm, val, (size_t)vl);
        if (vl >= 0) (void)lsetxattr(dst, nm, val, (size_t)vl, 0);
        free(val);
    }
    free(names);
}
/* C-P2-4（deep10）：把 dst 的 xattr 同步为 src 的集合：先删 dst
 * 独有项，再复制 src 全部项。还原时 src=快照镜像（快照瞬间原
 * 文件的 xattr），dst=还原目标——atomic_write 复制的是当前
 * （已修改）文件的 xattr，此步将其纠正回快照时集合。无权限项
 * （security.*）忽略，与 copy_xattrs 同口径。 */
static void sync_xattrs(const char *src, const char *dst)
{
    ssize_t dn = llistxattr(dst, NULL, 0);
    if (dn > 0) {
        char *dnames = (char *)malloc((size_t)dn);
        if (dnames) {
            dn = llistxattr(dst, dnames, (size_t)dn);
            ssize_t sn = llistxattr(src, NULL, 0);
            char *snames = sn > 0 ? (char *)malloc((size_t)sn) : NULL;
            if (snames) sn = llistxattr(src, snames, (size_t)sn);
            for (ssize_t i = 0; dn > 0 && i < dn; i += (ssize_t)strlen(dnames + i) + 1) {
                const char *nm = dnames + i;
                int in_src = 0;
                for (ssize_t j = 0; snames && sn > 0 && j < sn;
                     j += (ssize_t)strlen(snames + j) + 1)
                    if (strcmp(snames + j, nm) == 0) { in_src = 1; break; }
                if (!in_src) (void)lremovexattr(dst, nm);
            }
            free(snames);
            free(dnames);
        }
    }
    copy_xattrs(src, dst);
}
#else
static void copy_xattrs(const char *src, const char *dst) { (void)src; (void)dst; }
static void sync_xattrs(const char *src, const char *dst) { (void)src; (void)dst; }
#endif

/* 跨文件系统"移动"（rename 失败时的回退），带元数据保真：
 *  - 普通文件：流式复制到同目录临时名 → fsync → 恢复 mode/owner/group/时间戳/xattr/ACL
 *    → rename 到位 → 全部成功后才 unlink 原文件；任一步失败清理临时文件、原文件保持不动。
 *  - 符号链接：重建链接本身（不跟随），保留属主。
 *  - 其它类型（目录/设备/管道）：拒绝。
 * quarantine 与 undo 还原共用，保证两个方向的元数据语义对称。 */
static int move_file_preserving(const char *src, const char *dst)
{
    struct stat st;
    if (lstat(src, &st) != 0) return -1;
    ensure_parent_dir(dst, 0700);
    if (S_ISLNK(st.st_mode)) {
        char tgt[CCS_TXN_PATH_MAX];
        ssize_t n = readlink(src, tgt, sizeof(tgt) - 1);
        if (n < 0) return -1;
        tgt[n] = '\0';
        char *tmp = str_fmt("%s.ccs-tmp.%ld", dst, (long)getpid());
        unlink(tmp);
        if (symlink(tgt, tmp) != 0) { free(tmp); return -1; }
        if (geteuid() == 0) (void)!lchown(tmp, st.st_uid, st.st_gid);
        if (rename(tmp, dst) != 0) { unlink(tmp); free(tmp); return -1; }
        free(tmp);
        return unlink(src) == 0 ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode)) return -1;
    int in = open(src, O_RDONLY | O_NOFOLLOW);
    if (in < 0) return -1;
    char *tmp = str_fmt("%s.ccs-tmp.%ld", dst, (long)getpid());
    unlink(tmp);
    int out = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (out < 0) { close(in); free(tmp); return -1; }
    int bad = stream_copy_fd(in, out);
    if (bad == 0 && fsync(out) != 0) bad = -1;
    close(in);
    if (bad == 0) {
        /* 先 chown 再 chmod（chown 会清 setuid/setgid 位） */
        if (geteuid() == 0 && fchown(out, st.st_uid, st.st_gid) != 0) bad = -1;
        if (bad == 0 && fchmod(out, st.st_mode & 07777) != 0) bad = -1;
    }
    if (close(out) != 0) bad = -1;
    if (bad == 0) {
        copy_xattrs(src, tmp);
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, tmp, ts, 0);
        if (rename(tmp, dst) != 0) bad = -1;
    }
    if (bad) { unlink(tmp); free(tmp); return -1; }
    free(tmp);
    return unlink(src) == 0 ? 0 : -1;   /* 复制+元数据全部成功后才删原件 */
}

#endif /* _WIN32 */

/* 测试缝（仅供 tests/selftest_fix20251205_high2.c 与
 * tests/selftest_fix20261209j_win.c）：直接 exercising
 * copy_file_bytes_checked，供竞态回归测试用。两分支（_WIN32 /
 * POSIX）各有 copy_file_bytes_checked 定义，故缝放在 #endif 之后
 * 的共享区，双平台均有定义。 */
int txn_test_copy_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65])
{
    return copy_file_bytes_checked(src, dst, expect, sha_hex);
}

/* 快照镜像路径：snapdir 下按原路径全路径镜像存放快照副本。
 * POSIX：原路径以 '/' 开头，直接拼接即镜像。
 * Windows：原路径带驱动器号（C:）与 '\\' 分隔符，直接拼接会得到含
 * 冒号的非法文件名——镜像时去掉驱动器前缀、'\\' 统一成 '/'，保证
 * 镜像树可建可读；写入与还原共用本函数计算，天然对称。 */
/* M1：进入事务/undo 的路径必须"规范"——绝对路径、无 ".." 分量、无空分量（"//"）、
 * 无控制字符（manifest 以 tab/换行分隔，含这些字符的路径会破坏解析）。
 * mirror_path 只做字符串拼接，所以在每个入口 fail-closed，而不是依赖拼接结果。 */
int txn_path_safe(const char *p)
{
    if (!p || !*p) return 0;
    const char *c = p;
#ifdef _WIN32
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') c = p + 2;
    if (*c != '/' && *c != '\\') return 0;
#else
    if (*c != '/') return 0;
#endif
    for (const char *q = c; *q; q++)
        if (*q == '\t' || *q == '\n' || *q == '\r' || (unsigned char)*q < 0x20) return 0;
    const char *comp = c + 1;
    for (;;) {
        const char *end = comp;
#ifdef _WIN32
        while (*end && *end != '/' && *end != '\\') end++;
#else
        while (*end && *end != '/') end++;
#endif
        size_t len = (size_t)(end - comp);
        if (len == 0 && *end) return 0;                          /* 空分量 "//" */
        if (len == 1 && comp[0] == '.') return 0;                /* "."（C-P1-1：入口须先规范化） */
        if (len == 2 && comp[0] == '.' && comp[1] == '.') return 0; /* ".." */
        if (!*end) break;
        comp = end + 1;
    }
    return 1;
}

static char *mirror_path(const char *snapdir, const char *path)
{
    const char *p = path;
#ifdef _WIN32
    if (p[0] && p[1] == ':') p += 2;
#endif
    char *dst = str_fmt("%s%s", snapdir, p);
#ifdef _WIN32
    for (char *q = dst + strlen(snapdir); *q; q++)
        if (*q == '\\') *q = '/';
#endif
    return dst;
}

/* ---------- 快照 ---------- */
/* P1-17：同路径可同时有 Q（隔离登记）与一条快照记录（S/L/D/N）；
 * 快照去重只认非 Q 记录，隔离登记去重只认 Q 记录。 */
static void snapvec_push(struct snap_entry **v, int *n, int *cap, struct snap_entry *e)
{
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *v = xrealloc(*v, (size_t)*cap * sizeof(struct snap_entry));
    }
    (*v)[(*n)++] = *e;
}

/* D4-P2-02：链接目标是否含控制字符（与 txn_path_safe 同口径：<0x20
 * 或 0x7f）。含控制字符的目标写入 \t 分隔的 manifest 会污染行结构，
 * 导致整轮 undo 被拒绝，故快照侧直接拒该项、写盘侧纵深防御。 */
static int link_target_has_ctrl(const char *s)
{
    if (!s) return 0;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++)
        if (*q < 0x20 || *q == 0x7f) return 1;
    return 0;
}

/* 把链接目标解析到最终普通文件（最多跟 8 层链接；相对目标按链接所在
 * 目录解析；含 ".." 分量时由 openat 逐段解析，不做词法规范化）。
 * 返回 malloc'd 绝对/拼接路径，失败返回 NULL（目标不存在、层数超限等）。 */
static char *resolve_link_final(const char *link_path, const char *target)
{
    char *cur;
    if (target[0] == '/') cur = xstrdup(target);
    else {
        char *dir = xstrdup(link_path);
        char *slash = strrchr(dir, '/');
        if (slash) *slash = '\0'; else strcpy(dir, ".");
        cur = str_fmt("%s/%s", dir, target);
        free(dir);
    }
    for (int depth = 0; depth < 8; depth++) {
        struct stat st;
        if (lstat(cur, &st) != 0) { free(cur); return NULL; }
        if (!S_ISLNK(st.st_mode)) return cur;
        char lb[CCS_TXN_PATH_MAX];
        ssize_t rd = readlink(cur, lb, sizeof(lb) - 1);
        /* D4-P2-02：rd == CCS_TXN_PATH_MAX-1 时无法区分“恰好这么长”与“被截断”，
         * 按失败处理（不把截断目标当完整目标解析）。 */
        if (rd < 0 || rd == (ssize_t)(sizeof(lb) - 1)) { txn_diag("resolve_link_final/readlink", cur, errno); free(cur); return NULL; }
        lb[rd] = '\0';
        char *next;
        if (lb[0] == '/') next = xstrdup(lb);
        else {
            char *dir = xstrdup(cur);
            char *slash = strrchr(dir, '/');
            if (slash) *slash = '\0'; else strcpy(dir, ".");
            next = str_fmt("%s/%s", dir, lb);
            free(dir);
        }
        free(cur);
        cur = next;
    }
    free(cur);
    return NULL; /* 链接层数超限 */
}

/* 把 path 的当前状态快照到 snapdir（snapdir + path 全路径镜像）。
 * 已在 vec 中则跳过。失败返回 -1。
 * D4-P2-25：单文件上限与还原上限对齐——普通文件或链接目标内容超过
 * CCS_ENG_MAX_READ_BYTES（64 MiB）即 fail-hard（快照了却还不回来比
 * 直接拒绝更坏；还原路径仍保持该上限，见 read_snapshot_mirror）。 */
static int snapshot_into(const char *snapdir, struct snap_entry **v, int *n, int *cap,
                         struct txn_strset *set, const char *path)
{
    if (txn_snapset_contains(set, 0, path)) return 0; /* C-P2-2 哈希去重 */
    struct snap_entry e;
    memset(&e, 0, sizeof(e));
    e.path = xstrdup(path);
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno != ENOENT) { free(e.path); return -1; }
        e.existed = 0;
        snapvec_push(v, n, cap, &e);
        return 0;
    }
    if (S_ISDIR(st.st_mode)) { free(e.path); return -1; }
    if (S_ISREG(st.st_mode) && st.st_size > (off_t)CCS_ENG_MAX_READ_BYTES) {
        free(e.path);
        return -1;
    }
    e.existed = 1;
    e.mode = st.st_mode & 07777;
    e.have_owner = 1;
    e.uid = st.st_uid;
    e.gid = st.st_gid;
    e.have_mtime = 1; /* C-P2-4 */
    e.mtime_sec = (long long)st.st_mtime;
#ifndef _WIN32
    e.mtime_nsec = st.st_mtim.tv_nsec;
#endif
    e.nlink = (unsigned long)st.st_nlink;
    char *dst = mirror_path(snapdir, path);
    if (S_ISLNK(st.st_mode)) {
        char lb[CCS_TXN_PATH_MAX];
        ssize_t rd = readlink(path, lb, sizeof(lb) - 1);
        /* D4-P2-02：rd == CCS_TXN_PATH_MAX-1 时无法区分“恰好这么长”与“被截断”，
         * 按失败处理（宁可该项快照失败，不写截断目标进 manifest）。 */
        if (rd < 0 || rd == (ssize_t)(sizeof(lb) - 1)) { txn_diag("snapshot_into/readlink", path, errno); free(e.path); free(dst); return -1; }
        lb[rd] = '\0';
        /* D4-P2-02：链接目标含控制字符（\t/\n 等）会污染 \t 分隔的
         * manifest，导致整轮 undo 被拒绝；只拒该项（本项快照失败，
         * manifest 保持干净、其余项 undo 不受影响）。 */
        if (link_target_has_ctrl(lb)) { free(e.path); free(dst); return -1; }
        e.is_link = 1;
        e.link_target = xstrdup(lb);
        struct stat tst;
        if (stat(path, &tst) == 0) {
            e.mode = tst.st_mode & 07777;
            e.mtime_sec = (long long)tst.st_mtime; /* 目标内容时间 */
#ifndef _WIN32
            e.mtime_nsec = tst.st_mtim.tv_nsec;
#endif
            e.nlink = (unsigned long)tst.st_nlink;
            /* D4-P2-25：链接目标内容同样受 64 MiB 还原上限约束，超限 fail-hard。 */
            if (S_ISREG(tst.st_mode) && tst.st_size > (off_t)CCS_ENG_MAX_READ_BYTES) {
                free(e.path); free(e.link_target); free(dst);
                return -1;
            }
        } else {
            /* 悬空链接：没有目标内容可复制，链接元数据即全部状态。
             * 旧实现在此 copy 跟随失败 → 整项快照失败（rm 悬空链接的
             * 修复会被误杀）；改为只登记链接本身。 */
            e.link_dangling = 1;
            free(dst);
            snapvec_push(v, n, cap, &e);
            return 0;
        }
        /* 链接目标内容经解析后的最终目标路径 nofollow 读（不再对链接
         * 本身 open 跟随）：目标在快照瞬间被换成 symlink/hardlink 时，
         * copy_file_bytes_checked 的 fstat 比对即失败。 */
        char *tgt_abs = resolve_link_final(path, lb);
        char sha[65];
        if (!tgt_abs || copy_file_bytes_checked(tgt_abs, dst, &tst, sha) != 0) {
            txn_diag("snapshot_into/resolve_copy", path, errno);
            free(tgt_abs);
            free(e.path); free(e.link_target); free(dst);
            return -1;
        }
        free(tgt_abs);
        memcpy(e.sha256, sha, sizeof(e.sha256));
        e.have_sha = 1;
        free(dst);
        snapvec_push(v, n, cap, &e);
        return 0;
    }
    /* 普通文件：nofollow 复制 + fstat 比对 + 内容 sha256 一并记录。 */
    {
        char sha[65];
        if (copy_file_bytes_checked(path, dst, &st, sha) != 0) {
            free(e.path); free(e.link_target); free(dst);
            return -1;
        }
        memcpy(e.sha256, sha, sizeof(e.sha256));
        e.have_sha = 1;
    }
    free(dst);
    snapvec_push(v, n, cap, &e);
    return 0;
}

/* 整轮 manifest 摘要：算 .manifest 全文 sha256，写
 * .manifest.sha256（hex + 换行，0600，临时文件 + rename 落盘）。
 * 摘要与 manifest 同目录：它只防“单文件损坏/旧备份混用/误操作篡改”，
 * 不防有准备的攻击者同时改两处（密钥管理无法干净落地，故不用 HMAC，
 * 见文件头 High-2/Medium-1 原语注释）；undo 时校验并把摘要打印给
 * 用户人工核对。 */
/* 建议1（deep10）：fsync 目录（目录项持久化）。失败忽略
 * EINVAL/ENOTSUP（部分文件系统不支持），其余失败返回 -1。 */
static int txn_fsync_dir(const char *dir)
{
#ifdef _WIN32
    (void)dir;
    return 0; /* Windows 目录 fsync 无等价物（代码级残余） */
#else
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = fsync(fd);
    int e = errno;
    close(fd);
    if (rc != 0 && e != EINVAL && e != ENOTSUP) return -1;
    return 0;
#endif
}

/* 把给定 hex 写 .manifest.sha256（mkstemp+fsync+rename+目录 fsync）。 */
static int manifest_write_digest_hex(const char *backup_dir, const char *hex)
{
    int rc = -1;
#ifdef _WIN32
    char *dp = str_fmt("%s/.manifest.sha256", backup_dir);
    FILE *f = ccs_fopen_nofollow(dp, 0);
    if (f) {
        if (fprintf(f, "%s\n", hex) >= 0 && fflush(f) == 0 &&
            fsync(fileno(f)) == 0)
            rc = 0;
        if (fclose(f) != 0) rc = -1;
    }
    free(dp);
#else
    char *dp = str_fmt("%s/.manifest.sha256", backup_dir);
    char *tmp = str_fmt("%s/.manifest.sha256.XXXXXX", backup_dir);
    int tfd = mkstemp(tmp);
    FILE *f = tfd >= 0 ? fdopen(tfd, "w") : NULL;
    if (!f) {
        if (tfd >= 0) close(tfd);
        unlink(tmp);
    }
    if (f) {
        if (fprintf(f, "%s\n", hex) < 0 || fflush(f) != 0 ||
            fsync(fileno(f)) != 0)
            rc = -1;
        else if (fclose(f) != 0) rc = -1;
        else if (rename(tmp, dp) == 0 &&
                 txn_fsync_dir(backup_dir) == 0)
            rc = 0;
        if (rc != 0) unlink(tmp);
    }
    free(tmp);
    free(dp);
#endif
    return rc;
}

/* 全量重算 manifest 摘要并写盘，同时（r 非 NULL 时）重建增量
 * 状态。仅在增量状态不可用/文件大小不符时调用（C-P2-2）。 */
static int manifest_write_digest(struct txn_round *r, const char *backup_dir)
{
    char *mp = str_fmt("%s/.manifest", backup_dir);
    char hex[65];
    int rc = -1;
#ifdef _WIN32
    char *data = NULL;
    size_t dlen = 0;
    if (eng_read(mp, &data, &dlen) == 0) {
        ccs_sha256_hex_mem(data, dlen, hex);
        if (r) {
            ccs_sha256_init(&r->digest_ctx);
            ccs_sha256_update(&r->digest_ctx, data, dlen);
            r->digest_bytes = dlen;
            r->digest_ctx_valid = 1;
        }
        free(data);
        rc = 0;
    }
#else
    int fd = open(mp, O_RDONLY | O_NOFOLLOW);
    if (fd >= 0) {
        ccs_sha256_ctx ctx;
        ccs_sha256_init(&ctx);
        char buf[8192];
        uint64_t total = 0;
        int bad = 0;
        for (;;) {
            ssize_t rd = read(fd, buf, sizeof(buf));
            if (rd < 0) { if (errno == EINTR) continue; bad = 1; break; }
            if (rd == 0) break;
            ccs_sha256_update(&ctx, buf, (size_t)rd);
            total += (uint64_t)rd;
        }
        close(fd);
        if (!bad) {
            ccs_sha256_ctx fin = ctx;
            unsigned char dg[32];
            ccs_sha256_final(&fin, dg);
            ccs_sha256_to_hex(dg, hex);
            if (r) {
                r->digest_ctx = ctx;
                r->digest_bytes = total;
                r->digest_ctx_valid = 1;
            }
            rc = 0;
        }
    }
#endif
    free(mp);
    if (rc != 0) return -1;
    return manifest_write_digest_hex(backup_dir, hex);
}

/* manifest v2 格式（2026-12-05 修复；旧格式见下）：
 *   首行：V\t2
 *   N\t<path>                                  （修复时新建，undo 删除）
 *   S\t<mode8>\t<uid>\t<gid>\t<sha256hex>\t<path>
 *   L\t<mode8>\t<uid>\t<gid>\t<sha256hex|->\t<target>\t<path>
 *     （L 的 sha256 是链接目标内容的哈希；悬空链接记 "-"，无镜像文件）
 *   D\t<mode8>\t<uid>\t<gid>\t<path>            （目录元数据快照，D4-P2-26：
 *     目录自身 mode/uid/gid，无内容镜像；undo/还原时恢复目录元数据）
 *   Q\t<mode8>\t<uid>\t<gid>\t<sha256hex|->\t<kind>\t<target|->\t<path>
 *     （P1-17 隔离登记：kind=f/l/d/o；f 的 sha 是隔离物内容哈希，
 *      l 的 sha 是链接目标串哈希且 target 为目标串，d/o 无 sha。
 *      隔离物 undo 必须有 Q 登记且校验通过才还原；同路径可另有一条
 *      S/L/D/N 快照记录。旧版 undo 读到 Q 整轮拒绝，fail-closed。）
 * C-P2-4（deep10）扩展：S/L/D/Q 行在 path 前加三字段
 * <mtime_sec>\t<mtime_nsec>\t<nlink>（S 9 字段、L 10、D 8、Q 11）。
 * 新版解析同时接受旧字段数（have_mtime=0，不还原时间）；旧版
 * undo 读到扩展行字段数不符整轮拒绝（fail-closed，同 D/Q 先例）。
 * 兼容性：旧 manifest（无 V\t2 首行、S/L 只有 mode+path）会被 undo
 * 明确拒绝并报错（见 txn_undo），绝不按旧语义还原；追加时遇到旧
 * manifest 同样拒绝（不混写新旧语义）。D 记录是 v2 内的新增记录类型：
 * 旧版 undo 读到 D 会整轮拒绝（fail-closed），新版读旧 manifest 正常。 */
static int round_manifest_append(struct txn_round *r, const struct snap_entry *e)
{
    if (!r->backup_dir) return -1;
    char *mp = str_fmt("%s/.manifest", r->backup_dir);
    struct stat mst;
    int have = (stat(mp, &mst) == 0);
    int need_header = !have || mst.st_size == 0;
    if (have && mst.st_size > 0) {
        /* 已有内容须是 v2（首行 V\t2），否则拒绝追加。O_NOFOLLOW 打开读首行。 */
        int ok = 0;
#ifdef _WIN32
        /* P2-8：manifest 是重解析点时拒绝读写（不跟随）。 */
        if (ccs_win_is_reparse_point(mp) == 1) { free(mp); return -1; }
        FILE *rf = fopen(mp, "r");
        char h[16] = {0};
        ok = rf && fgets(h, sizeof(h), rf) && strcmp(h, "V\t2\n") == 0;
        if (rf) fclose(rf);
#else
        int rfd = open(mp, O_RDONLY | O_NOFOLLOW);
        if (rfd >= 0) {
            char h[16] = {0};
            ssize_t rd = read(rfd, h, 4);
            close(rfd);
            ok = rd == 4 && memcmp(h, "V\t2\n", 4) == 0;
        }
#endif
        if (!ok) { free(mp); return -1; }
    }
#ifdef _WIN32
    /* P2-8：追加写前重解析点预检（ccs_fopen_nofollow 只覆盖截断
     * 重建语义，append 须保留既有 manifest，故预检后 fopen("a")；
     * 残余竞态与 atomic_write 的 Windows 复核同口径，未真机验证）。 */
    if (ccs_win_is_reparse_point(mp) == 1) { free(mp); return -1; }
#endif
#ifdef _WIN32
    FILE *f = fopen(mp, "a");
#else
    /* POSIX 同口径：O_NOFOLLOW 追加打开，预置符号链接 manifest
     * 不得被跟随写（旧 fopen("a") 会跟随）。 */
    int mfd = open(mp, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    FILE *f = mfd >= 0 ? fdopen(mfd, "a") : NULL;
    if (!f && mfd >= 0) close(mfd);
#endif
    free(mp);
    if (!f) return -1;
#ifndef _WIN32
    (void)fchmod(fileno(f), 0600); /* manifest 属主可信口径：0600 */
#endif
    /* C-P2-2：整行先拼成串，写盘与增量摘要喂同一份字节。 */
    char *line = NULL;
    int bad = 0;
    if (e->is_quarantine) {
        if (e->qkind == 'l' && link_target_has_ctrl(e->link_target)) bad = 1;
        else line = str_fmt("Q\t%o\t%u\t%u\t%s\t%c\t%s\t%lld\t%ld\t%lu\t%s\n",
                           (unsigned)e->mode, (unsigned)e->uid, (unsigned)e->gid,
                           e->have_sha ? e->sha256 : "-",
                           e->qkind ? e->qkind : 'o',
                           e->qkind == 'l' && e->link_target ? e->link_target : "-",
                           e->mtime_sec, e->mtime_nsec, e->nlink, e->path);
    }
    else if (!e->existed) line = str_fmt("N\t%s\n", e->path);
    else if (e->is_dir) {
        line = str_fmt("D\t%o\t%u\t%u\t%lld\t%ld\t%lu\t%s\n",
                       (unsigned)e->mode, (unsigned)e->uid, (unsigned)e->gid,
                       e->mtime_sec, e->mtime_nsec, e->nlink, e->path);
    } else if (e->is_link) {
        if (!e->link_dangling && !e->have_sha) bad = 1;
        else if (link_target_has_ctrl(e->link_target)) bad = 1;
        else line = str_fmt("L\t%o\t%u\t%u\t%s\t%s\t%lld\t%ld\t%lu\t%s\n",
                            (unsigned)e->mode, (unsigned)e->uid, (unsigned)e->gid,
                            e->link_dangling ? "-" : e->sha256,
                            e->link_target,
                            e->mtime_sec, e->mtime_nsec, e->nlink, e->path);
    } else {
        if (!e->have_sha) bad = 1;
        else line = str_fmt("S\t%o\t%u\t%u\t%s\t%lld\t%ld\t%lu\t%s\n",
                            (unsigned)e->mode, (unsigned)e->uid, (unsigned)e->gid,
                            e->sha256,
                            e->mtime_sec, e->mtime_nsec, e->nlink, e->path);
    }
    if (bad || !line) { free(line); fclose(f); return -1; }
    /* 增量摘要可用性：状态有效且追加前文件大小与已计入字节一致。
     * need_header 时文件为空/不存在，增量从空上下文起算。 */
    uint64_t before = have && mst.st_size > 0 ? (uint64_t)mst.st_size : 0;
    int incr = need_header ||
               (r->digest_ctx_valid && r->digest_bytes == before);
    if (need_header) {
        if (fputs("V\t2\n", f) == EOF) bad = 1;
    }
    if (!bad && fputs(line, f) == EOF) bad = 1;
    /* 建议1（deep10）：manifest 落盘 fsync（文件 + 备份目录），
     * 与快照镜像同口径，断电不丢登记/摘要不符。 */
    if (!bad && fflush(f) != 0) bad = 1;
    if (!bad && fsync(fileno(f)) != 0) bad = 1;
    if (fclose(f) != 0) bad = 1;
    if (!bad && txn_fsync_dir(r->backup_dir) != 0) bad = 1;
    if (bad) {
        r->digest_ctx_valid = 0;
        free(line);
        return -1;
    }
    if (incr) {
        if (need_header) {
            ccs_sha256_init(&r->digest_ctx);
            r->digest_bytes = 0;
            ccs_sha256_update(&r->digest_ctx, "V\t2\n", 4);
            r->digest_bytes += 4;
        }
        ccs_sha256_update(&r->digest_ctx, line, strlen(line));
        r->digest_bytes += strlen(line);
        r->digest_ctx_valid = 1;
        ccs_sha256_ctx fin = r->digest_ctx;
        unsigned char dg[32];
        char hex[65];
        ccs_sha256_final(&fin, dg);
        ccs_sha256_to_hex(dg, hex);
        free(line);
        if (manifest_write_digest_hex(r->backup_dir, hex) != 0) {
            r->digest_ctx_valid = 0;
            return -1;
        }
        return 0;
    }
    free(line);
    /* 增量状态不可用（跨轮/外部改动）：全量重算一次并重建状态。 */
    if (manifest_write_digest(r, r->backup_dir) != 0) return -1;
    return 0;
}

/* 同时登记本项快照与整轮快照（整轮只记首次，undo 用） */
static int ensure_snapshots(struct txn *t, const char *path)
{
    /* C-P1-1：入口统一词法规范化消 "." 分量后再校验/登记，
     * manifest 与去重只见规范形。 */
    char *np = path ? normalize_abs_path(path) : NULL;
    if (!np || !txn_path_safe(np)) {
        logf_(t, "  [snapshot] 拒绝非规范路径（须绝对、无 ..、无空分量/控制字符）：%s\n", path ? path : "(null)");
        free(np);
        return -1;
    }
    int before = t->round->nsnaps;
    int rc = -1;
    if (snapshot_into(t->round->backup_dir, &t->round->snaps, &t->round->nsnaps,
                      &t->round->capsnaps, &t->round->snapset, np) != 0)
        goto done;
    if (t->round->nsnaps > before) {
        txn_snapset_add(&t->round->snapset, 0, np);
        if (round_manifest_append(t->round, &t->round->snaps[t->round->nsnaps - 1]) != 0)
            goto done; /* undo 登记失败必须 fail-hard：修复“成功”但不可 undo 是致命降级 */
    }
    {
        int b2 = t->nsnaps;
        if (snapshot_into(t->snap_dir, &t->snaps, &t->nsnaps, &t->capsnaps,
                          &t->snapset, np) != 0)
            goto done;
        if (t->nsnaps > b2) txn_snapset_add(&t->snapset, 0, np);
    }
    rc = 0;
done:
    free(np);
    return rc;
}

/* 目录元数据快照（D4-P2-26）：只登记目录自身的 mode/uid/gid，不复制
 * 内容、无镜像文件。已存在目录记 existed=1；尚不存在的目录（如
 * install -d 将新建者）记 existed=0，还原时删除空目录。非目录返回 -1。
 * 与 snapshot_into 同口径：同一 vec 内按路径去重。 */
static int snapshot_dir_meta(struct snap_entry **v, int *n, int *cap,
                             struct txn_strset *set, const char *path)
{
    if (txn_snapset_contains(set, 0, path)) return 0; /* C-P2-2 */
    struct snap_entry e;
    memset(&e, 0, sizeof(e));
    e.path = xstrdup(path);
    e.is_dir = 1;
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno != ENOENT) { free(e.path); return -1; }
        e.existed = 0;
        snapvec_push(v, n, cap, &e);
        return 0;
    }
    if (!S_ISDIR(st.st_mode)) { free(e.path); return -1; }
    e.existed = 1;
    e.mode = st.st_mode & 07777;
    e.have_owner = 1;
    e.uid = st.st_uid;
    e.gid = st.st_gid;
    e.have_mtime = 1; /* C-P2-4 */
    e.mtime_sec = (long long)st.st_mtime;
#ifndef _WIN32
    e.mtime_nsec = st.st_mtim.tv_nsec;
#endif
    e.nlink = (unsigned long)st.st_nlink;
    snapvec_push(v, n, cap, &e);
    return 0;
}

/* 目录快照的 ensure_snapshots 对等物：本项 + 整轮两向量登记，整轮
 * manifest 追加 D（已存在）或 N（新建）记录。 */
static int ensure_dir_snapshot(struct txn *t, const char *path)
{
    char *np = path ? normalize_abs_path(path) : NULL; /* C-P1-1 */
    if (!np || !txn_path_safe(np)) {
        logf_(t, "  [snapshot] 拒绝非规范路径（须绝对、无 ..、无空分量/控制字符）：%s\n", path ? path : "(null)");
        free(np);
        return -1;
    }
    int before = t->round->nsnaps;
    int rc = -1;
    if (snapshot_dir_meta(&t->round->snaps, &t->round->nsnaps,
                          &t->round->capsnaps, &t->round->snapset, np) != 0)
        goto done;
    if (t->round->nsnaps > before) {
        txn_snapset_add(&t->round->snapset, 0, np);
        if (round_manifest_append(t->round, &t->round->snaps[t->round->nsnaps - 1]) != 0)
            goto done; /* undo 登记失败必须 fail-hard（同 ensure_snapshots） */
    }
    {
        int b2 = t->nsnaps;
        if (snapshot_dir_meta(&t->snaps, &t->nsnaps, &t->capsnaps,
                              &t->snapset, np) != 0)
            goto done;
        if (t->nsnaps > b2) txn_snapset_add(&t->snapset, 0, np);
    }
    rc = 0;
done:
    free(np);
    return rc;
}

/* 读快照镜像（还原用）：镜像文件须通过信任口径（属主 euid、非组/他人
 * 可写、非符号链接），再经 open_path_nofollow 逐段打开，fstat 与 lstat
 * 比对一致，最后流式校验内容 sha256 与快照登记值一致。任一步失败返回
 * -1（调用方计还原失败，不写目标）。 */
static int read_snapshot_mirror(const char *snapdir, const struct snap_entry *e, char **buf, size_t *len)
{
    char *src = mirror_path(snapdir, e->path);
    struct stat lst;
    if (!txn_trusted_file_ok(src, &lst)) { free(src); return -1; }
#ifndef _WIN32
    struct stat fst;
    int fd = open_path_nofollow(src, O_RDONLY, &fst);
    free(src);
    if (fd < 0) return -1;
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
        fst.st_mode != lst.st_mode || fst.st_size != lst.st_size ||
        fst.st_size > (off_t)CCS_ENG_MAX_READ_BYTES) {
        close(fd);
        return -1;
    }
    struct sbuf sb;
    sb_init(&sb);
    ccs_sha256_ctx hctx;
    ccs_sha256_init(&hctx);
    char chunk[8192];
    ssize_t rd;
    int bad = 0;
    while ((rd = read(fd, chunk, sizeof(chunk))) > 0) {
        if (sb.len + (size_t)rd > CCS_ENG_MAX_READ_BYTES) { bad = 1; break; }
        ccs_sha256_update(&hctx, chunk, (size_t)rd);
        sb_addn(&sb, chunk, (size_t)rd);
    }
    if (rd < 0) bad = 1;
    close(fd);
    if (bad) { sb_free(&sb); return -1; }
    if (e->have_sha) {
        unsigned char dg[32];
        char hex[65];
        ccs_sha256_final(&hctx, dg);
        ccs_sha256_to_hex(dg, hex);
        if (strcmp(hex, e->sha256) != 0) { sb_free(&sb); return -1; }
    }
    if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
    *buf = sb.buf;
    if (len) *len = sb.len;
    return 0;
#else
    int rc = eng_read(src, buf, len);
    free(src);
    return rc;
#endif
}

/* P2-10(a)：恢复链接自身属主（lchown，仅 root 且有属主记录）。
 * 失败返回 -1（与文件分支 chown 失败同口径，不静默）。 */
static int restore_link_owner(const struct snap_entry *e)
{
#ifndef _WIN32
    if (e->have_owner && geteuid() == 0 &&
        lchown(e->path, e->uid, e->gid) != 0)
        return -1;
#else
    (void)e;
#endif
    return 0;
}

/* C-P1-2（deep10）：L 条目实际写盘 dest（链接目标解析：绝对目标
 * 原样、相对目标按链接所在目录拼接，词法规范化）。返回 malloc'd。
 * undo denylist/dry-run 与 restore_entry 共用同一口径。 */
static char *txn_link_dest(const char *link_path, const char *target)
{
    char *joined;
    if (target[0] == '/') {
        joined = xstrdup(target);
    } else {
        char *dir = xstrdup(link_path);
        char *slash = strrchr(dir, '/');
        if (slash) *slash = '\0'; else strcpy(dir, ".");
        joined = str_fmt("%s/%s", dir, target);
        free(dir);
    }
    char *norm = normalize_abs_path(joined);
    free(joined);
    return norm;
}

/* C-P2-4：还原 mtime（atime 一并设为同一时刻；快照未记 atime，
 * 明示口径）。follow=0 时对链接本身设时。失败返回 -1。 */
static int restore_mtime(const struct snap_entry *e, const char *path, int follow)
{
    if (!e->have_mtime) return 0;
#ifndef _WIN32
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)e->mtime_sec;
    ts[0].tv_nsec = e->mtime_nsec;
    ts[1] = ts[0];
    return utimensat(AT_FDCWD, path, ts,
                     follow ? 0 : AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -1;
#else
    (void)path; (void)follow;
    return 0; /* Windows 时间保真未做（代码级残余，undo 明示） */
#endif
}

/* 从 snapdir 还原一个 entry 到原路径 */
static int restore_entry(const char *snapdir, const struct snap_entry *e)
{
    if (txn_fault_restore(e->path)) return -1; /* P2-37 */
    if (e->is_dir) {
        /* D4-P2-26：目录元数据快照还原。新建目录只删空目录（非空即失败
         * 计入 bad，绝不递归删）；既有目录被删则重建，随后恢复自身
         * mode/uid/gid（先 chown 再 chmod，chown 会清 setuid/setgid 位
         * 的顺序与文件分支一致）；既有目录被换成非目录先摘掉再重建。 */
        if (!e->existed) {
            if (rmdir(e->path) != 0 && errno != ENOENT) return -1;
            return 0;
        }
        struct stat cur;
        if (lstat(e->path, &cur) != 0) {
            if (errno != ENOENT) return -1;
            char *dir = xstrdup(e->path);
            char *slash = strrchr(dir, '/');
            if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
            free(dir);
            if (txn_mkdir(e->path, 0755) != 0 && errno != EEXIST) return -1;
        } else if (!S_ISDIR(cur.st_mode)) {
            if (unlink_path_checked(e->path) != 0) return -1;
            if (txn_mkdir(e->path, 0755) != 0 && errno != EEXIST) return -1;
        }
#ifndef _WIN32
        if (e->have_owner && geteuid() == 0 && chown(e->path, e->uid, e->gid) != 0)
            return -1;
#endif
        if (chmod(e->path, e->mode) != 0) return -1;
        if (restore_mtime(e, e->path, 1) != 0) return -1; /* C-P2-4 */
        return 0;
    }
    if (!e->existed) {
        /* D4-P2-24：新建物删除失败必须计入 bad，不得静默报成功。
         * unlink 失败且非 ENOENT 时，新建物可能是事务中建出的目录
         *（install -d / cp -r 落点）：空目录尝试 rmdir；仍失败返回 -1。 */
        if (unlink_path_checked(e->path) != 0) {
            if (errno == ENOENT) return 0;
            if (rmdir(e->path) != 0) return -1;
        }
        return 0;
    }
    if (e->is_link && e->link_dangling) {
        /* 悬空链接还原：只需链接本身回到原样，无目标内容可写。
         * 当前仍是链接时也要比对 target：事务中途被改指（如 ln -sf 换目标）
         * 必须恢复快照 target，不能只看“还是个链接”就放过。 */
        struct stat st;
        int need_rebuild = 0;
        if (lstat(e->path, &st) != 0 || !S_ISLNK(st.st_mode)) need_rebuild = 1;
        else {
            char lb[CCS_TXN_PATH_MAX];
            ssize_t rd = readlink(e->path, lb, sizeof(lb) - 1);
            if (rd < 0) need_rebuild = 1;
            else {
                lb[rd] = '\0';
                if (strcmp(lb, e->link_target) != 0) need_rebuild = 1;
            }
        }
        if (need_rebuild) {
            unlink_path_checked(e->path);
            char *dir = xstrdup(e->path);
            char *slash = strrchr(dir, '/');
            if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
            free(dir);
            if (symlink(e->link_target, e->path) != 0) return -1;
        }
        if (restore_link_owner(e) != 0) return -1; /* P2-10(a) */
        return restore_mtime(e, e->path, 0); /* C-P2-4：链接本身时间 */
    }
    char *data = NULL; size_t len = 0;
    if (read_snapshot_mirror(snapdir, e, &data, &len) != 0) return -1;
    const char *dest = e->path;
    char destbuf[CCS_TXN_PATH_MAX];
    if (!e->is_link) {
        /* 原状是普通文件而现在被替换成了符号链接（ln -sf）：先摘掉链接，否则
         * 写入会顺着链接落到目标（如 /dev/null）。 */
        struct stat cur;
        if (lstat(e->path, &cur) == 0 && S_ISLNK(cur.st_mode)) unlink_path_checked(e->path);
    }
    if (e->is_link) {
        /* 原状是链接：当前不是链接、或链接 target 已被改指（如事务内 ln -sf），
         * 都先按快照重建链接本身；内容写到快照 target（不是当前 target）。 */
        struct stat st;
        int need_rebuild = 0;
        if (lstat(e->path, &st) != 0 || !S_ISLNK(st.st_mode)) need_rebuild = 1;
        else {
            char lb[CCS_TXN_PATH_MAX];
            ssize_t rd = readlink(e->path, lb, sizeof(lb) - 1);
            if (rd < 0) need_rebuild = 1;
            else {
                lb[rd] = '\0';
                if (strcmp(lb, e->link_target) != 0) need_rebuild = 1;
            }
        }
        if (need_rebuild) {
            unlink_path_checked(e->path);
            char *dir = xstrdup(e->path);
            char *slash = strrchr(dir, '/');
            if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
            free(dir);
            if (symlink(e->link_target, e->path) != 0) { free(data); return -1; }
        }
        if (restore_link_owner(e) != 0) { free(data); return -1; } /* P2-10(a) */
        /* 内容写到链接目标（相对目标按链接所在目录解析）；
         * P2-10(b)：dest 写盘前词法规范化消 ".."/"."，父目录信任
         * 与 user_ctrl 判定都基于规范化后的真实父目录。 */
        {
            char *norm = txn_link_dest(e->path, e->link_target);
            if (strlen(norm) >= sizeof(destbuf)) {
                free(norm);
                free(data);
                return -1;
            }
            snprintf(destbuf, sizeof(destbuf), "%s", norm);
            free(norm);
            dest = destbuf;
        }
        /* C-P1-2（deep10）：undo 时 dest（实际写盘目标）过 denylist
         * 门（含父链 realpath 有效目标）；回滚不设此门（见
         * g_undo_active 注释）。undo_restore_one 已先行检查并
         * 报错，此处为纵深防御（任何 undo 调用路径都不得绕过）。 */
        if (g_undo_active && !g_undo_yes && txn_effective_needs_yes(dest)) {
            free(data);
            return -1;
        }
        char *dd = xstrdup(dest);
        char *dslash = strrchr(dd, '/');
        if (dslash) { *dslash = '\0'; mkdir_p(dd, 0755); }
        free(dd);
    }
    if (!e->is_link) {
        /* M2：被递归删除的目录树还原时父目录可能已不存在（atomic_write
         * 不建父目录）；按快照路径重建父目录（0755，与链接分支同口径），
         * 否则树内文件无法还原。随后仍做 nofollow 父目录校验。 */
        char *dir = xstrdup(e->path);
        char *slash = strrchr(dir, '/');
        if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
        free(dir);
    }
    /* Medium-1：用户可控命名空间的还原目标，父目录须经逐段 openat 校验
     * 无符号链接分量，否则拒绝还原；写本身也用 nofollow 变体。其余路径
     * （/etc 等 root-owned 系统配置）沿用跟随语义白名单。残余缺口：
     * atomic_write 内部的 mkstemp/rename 仍按路径字符串操作（父目录已
     * 先校验，但校验与 rename 之间仍有竞态窗口；rename 替换的是目录项
     * 本身，不会写到链接目标）。 */
    int user_ctrl = txn_effective_user_controlled(dest); /* C-P1-1 父链 */
#ifndef _WIN32
    if (user_ctrl) {
        int dfd = open_parent_dir_nofollow(dest);
        if (dfd < 0) { free(data); return -1; }
        close(dfd);
    }
#endif
    int rc = user_ctrl ? atomic_write_nofollow(dest, data, len)
                       : atomic_write(dest, data, len);
    if (rc == 0) {
        /* 顺序：先 chown 再 chmod——Linux 上 chown 会清掉 setuid/setgid 位，
         * 先 chmod 后 chown 会把快照的 setuid/setgid 丢掉（与
         * move_file_preserving 的顺序一致）。chmod 失败计入还原失败，不静默。
         * chown 只在 have_owner 且当前是 root 时执行（非 root 无权 chown，
         * manifest 条目不带属主时 have_owner=0，均跳过不判失败）。 */
#ifndef _WIN32
        if (e->have_owner && geteuid() == 0 && chown(dest, e->uid, e->gid) != 0)
            rc = -1;
#endif
        if (rc == 0 && chmod(dest, e->mode) != 0)
            rc = -1;
        if (rc == 0) {
            /* C-P2-4：xattr 同步回快照镜像集合（atomic_write 复制
             * 的是当前文件 xattr），随后还原 mtime。xattr 同步为
             * best-effort（无权限项忽略）；mtime 失败计还原失败。 */
#ifndef _WIN32
            char *mirror = mirror_path(snapdir, e->path);
            sync_xattrs(mirror, dest);
            free(mirror);
#endif
            if (restore_mtime(e, dest, 1) != 0) rc = -1;
        }
    }
    free(data);
    return rc;
}

/* 返回还原失败的条数。失败时调用方必须保留本项快照目录（M7）。 */
static int rollback_services(struct txn *t); /* 定义在 rollback_item 之后 */
static int rollback_item(struct txn *t)
{
    int bad = 0;
    for (int i = t->nsnaps - 1; i >= 0; i--) {
        if (restore_entry(t->snap_dir, &t->snaps[i]) != 0) {
            logf_(t, "  [rollback] 警告：还原 %s 失败\n", t->snaps[i].path);
            bad++;
        }
    }
    bad += rollback_services(t);
    return bad;
}

/* 回滚服务状态（best-effort）：按执行前记录的原状态逆向恢复。
 * DISABLE→ENABLE、MASK→UNMASK、ENABLE→DISABLE、START→STOP、
 * UNMASK→MASK；随后按原 active 状态拉起或停止（RELOAD 若把已停服务
 * 拉起，则逆向停止；START 若拉起了原先未运行的服务，则逆向停止）。
 * 逆向恢复失败计入 bad；不保证成功，故 SVC 变更动作本身标“不可回滚”。
 * 逆向操作全部是 eng_service 已实现的 op（各平台均有 DISABLE/STOP/
 * MASK/START/ENABLE/UNMASK，见 engine.h），无“某类引擎上无法实现”
 * 而须标单向的情形。 */

/* D4-P2-23：SVC 逆向恢复的纯决策。给定原操作与执行前状态（0=是、1=否、
 * -1=未知，见 struct action 注释），算出逆向操作序列（至多 2 步：先恢复
 * enabled/masked 位，再恢复 active 位）。未知位不恢复。
 * DISABLE/MASK/STOP/KILL/RELOAD 的既有口径原样保留；新增 ENABLE→DISABLE、
 * START→STOP、UNMASK→MASK 三组对称逆向。 */
/* B-P2-4（deep10）：MASK/UNMASK 逆向按原 masked 位判定，不再
 * 只看 enabled——原 disabled/static 被 MASK 后回滚须 UNMASK
 * （恢复未 masked 的 disabled/static），原已 masked 不得
 * UNMASK；反向 UNMASK 仅原 masked 时才 MASK 回去，原 disabled
 * 不得凭空 MASK。prev_masked：0=原 masked，1=原未 masked，
 * -1=未知（未知时 MASK 仅原 enabled 才 UNMASK 的旧保守口径，
 * UNMASK 不 MASK）。mask_native=0（Windows/BSD 降级 disable+
 * stop、UNMASK 降级 enable）时逆向为 ENABLE/DISABLE。 */
static int svc_inverse_ops(EngSvcOp op, int prev_active, int prev_enabled,
                           int prev_masked, int mask_native,
                           EngSvcOp out[2])
{
    int n = 0;
    switch (op) {
    case ENGSVC_DISABLE:
        if (prev_enabled == 0) out[n++] = ENGSVC_ENABLE;
        break;
    case ENGSVC_MASK:
        if (mask_native) {
            if (prev_masked == 1 ||
                (prev_masked < 0 && prev_enabled == 0))
                out[n++] = ENGSVC_UNMASK;
        } else if (prev_enabled == 0) out[n++] = ENGSVC_ENABLE;
        break;
    case ENGSVC_ENABLE:
        if (prev_enabled == 1) out[n++] = ENGSVC_DISABLE;
        break;
    case ENGSVC_UNMASK:
        if (mask_native) {
            if (prev_masked == 0) out[n++] = ENGSVC_MASK;
        } else if (prev_enabled == 1) out[n++] = ENGSVC_DISABLE;
        break;
    default:
        break;
    }
    if (prev_active == 0 &&
        (op == ENGSVC_DISABLE || op == ENGSVC_MASK ||
         op == ENGSVC_STOP || op == ENGSVC_KILL))
        out[n++] = ENGSVC_START;
    else if (prev_active == 1 && op == ENGSVC_RELOAD)
        out[n++] = ENGSVC_STOP;
    else if (prev_active == 1 && op == ENGSVC_START)
        out[n++] = ENGSVC_STOP;
    return n;
}

static int rollback_services(struct txn *t)
{
    int bad = 0;
    for (int i = t->nacts - 1; i >= 0; i--) {
        struct action *a = &t->acts[i];
        if (a->verb != V_SVC || !a->have_svc_prev) continue;
        EngSvcOp inv[2];
        int ninv = svc_inverse_ops(a->svc_op, a->svc_prev_active,
                                   a->svc_prev_enabled, a->svc_prev_masked,
                                   eng_probe()->svc == SVC_SYSTEMD, inv);
        if (ninv == 0) continue;
        EngResult diag = {0, NULL, NULL};
        int rc = 0;
        for (int k = 0; k < ninv; k++) {
            rc = eng_service(inv[k], a->unit, &diag);
            if (rc != 0) break; /* 首步失败即停，不继续拉起/停止 */
        }
        if (rc != 0) {
            logf_(t, "  [rollback] 警告：服务 %s 状态逆向恢复失败（原 active=%d enabled=%d）%s%s\n",
                  a->unit, a->svc_prev_active, a->svc_prev_enabled,
                  diag.err ? "：" : "", diag.err ? diag.err : "");
            bad++;
        } else if (diag.err) {
            logf_(t, "  [rollback] 服务 %s 已恢复原状态（%s）\n", a->unit, diag.err);
        }
        eng_result_free(&diag);
    }
    return bad;
}

/* 回滚后的善后：全部还原成功才删本项快照；否则保留并给出恢复指引（不丢证据）。
 * A10：把回滚结果记进 txn（失败个数 + 保留的快照目录），供 txn_commit
 * 以不同返回码传回上层；上层据此决定是否宣称“已还原”。 */
static void finish_rollback(struct txn *t, int bad)
{
    t->last_rollback_bad = bad;
    free(t->last_rollback_snap);
    t->last_rollback_snap = NULL;
    if (bad == 0) { if (t->snap_dir) rm_rf(t->snap_dir); return; }
    if (t->snap_dir) t->last_rollback_snap = xstrdup(t->snap_dir);
    logf_(t, "[%s] 还原未完全成功（%d 个文件还原失败），已保留本项快照目录：%s\n"
             "    恢复：对失败的路径用整轮备份执行 `ccs-audit undo <备份目录> <路径>`，"
             "或从上述快照目录手工复制回原位。\n",
          t->item_id, bad, t->snap_dir ? t->snap_dir : "(无)");
    if (t->round && t->round->log && t->round->log != stderr)
        fprintf(stderr, "[%s] 还原未完全成功（%d 个文件），快照目录已保留：%s；详见修复日志\n",
                t->item_id, bad, t->snap_dir ? t->snap_dir : "(无)");
}

/* ---------- round / txn 生命周期 ---------- */
struct txn_round *txn_round_begin(const char *backup_dir, FILE *log)
{
    struct txn_round *r = xmalloc(sizeof(*r));
    memset(r, 0, sizeof(*r));
    r->backup_dir = backup_dir ? xstrdup(backup_dir) : NULL;
    r->log = log;
    return r;
}

void txn_round_end(struct txn_round *r)
{
    if (!r) return;
    for (int i = 0; i < r->nsnaps; i++) { free(r->snaps[i].path); free(r->snaps[i].link_target); }
    free(r->snaps);
    txn_strset_free(&r->snapset);
    free(r->backup_dir);
    free(r);
}

const char *txn_round_dir(const struct txn_round *r) { return r ? r->backup_dir : NULL; }

/* item_id 会拼进 .txn-<id> 并在事务结束时 rm_rf：只允许 [A-Za-z0-9_.-]，不以 '.' 开头、
 * 不含 ".."，≤64 字符。内置项与 custom 项统一在此兜底（纵深防御）。 */
int txn_item_id_valid(const char *id)
{
    if (!id || !*id || strlen(id) > 64 || id[0] == '.' || strstr(id, "..")) return 0;
    for (const char *c = id; *c; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
              (*c >= '0' && *c <= '9') || *c == '_' || *c == '.' || *c == '-'))
            return 0;
    return 1;
}

#ifndef _WIN32
/* D4-P2-22：备份目录父链预检——backup_dir 的已存在中间分量不得为
 * 符号链接（mkdir_p 会跟随中间链接，见 txn_new）。只验“存在且非链接、
 * 是目录”；缺失的分量由 mkdir_p 新建（属主为当前用户），不预判。
 * 相对路径按 CWD 解析。 */
static int txn_backup_parent_chain_ok(const char *path)
{
    if (!path || !*path) return 0;
    const char *slash = strrchr(path, '/');
    if (!slash) return 1;
    size_t plen = (size_t)(slash - path);
    if (plen == 0) return 1;
    if (plen >= PATH_MAX) return 0;
    char parent[PATH_MAX];
    memcpy(parent, path, plen);
    parent[plen] = '\0';
    const char *p = parent;
    char prefix[PATH_MAX];
    size_t prelen = 0;
    if (parent[0] == '/') { prefix[0] = '/'; prefix[1] = '\0'; prelen = 1; p++; }
    else { prefix[0] = '\0'; prelen = 0; }
    while (*p) {
        const char *s = strchr(p, '/');
        size_t len = s ? (size_t)(s - p) : strlen(p);
        if (len == 0 || (len == 1 && p[0] == '.')) {
            p = s ? s + 1 : p + len;
            continue;
        }
        if (len >= sizeof(prefix) - prelen - 1) return 0;
        if (prelen > 0 && prefix[prelen - 1] != '/') prefix[prelen++] = '/';
        memcpy(prefix + prelen, p, len);
        prelen += len;
        prefix[prelen] = '\0';
        struct stat st;
        if (lstat(prefix[0] ? prefix : ".", &st) != 0) {
            if (errno == ENOENT) return 1; /* 其余分量随之缺失，mkdir_p 新建 */
            return 0;
        }
        if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) return 0;
        p = s ? s + 1 : p + len;
    }
    return 1;
}

/* D4-P2-22：备份目录本身与直接父目录的信任复验（建后，ensure_out_dir
 * 同口径）：真实目录、非符号链接、属主为当前用户、非组/他人可写。 */
static int txn_backup_dir_trusted(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) return 0;
    if (st.st_uid != geteuid() || (st.st_mode & 022)) return 0;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) return 1; /* 父目录即根或 CWD，无可验 */
    char parent[PATH_MAX];
    size_t plen = (size_t)(slash - path);
    if (plen >= sizeof(parent)) return 0;
    memcpy(parent, path, plen);
    parent[plen] = '\0';
    struct stat pst;
    if (lstat(parent, &pst) != 0) return 0;
    if (!S_ISDIR(pst.st_mode) || S_ISLNK(pst.st_mode)) return 0;
    if (pst.st_uid != geteuid() || (pst.st_mode & 022)) return 0;
    return 1;
}
#endif

struct txn *txn_new(struct txn_round *round, const char *item_id, int dry_run)
{
    if (!txn_item_id_valid(item_id)) return NULL;
    struct txn *t = xmalloc(sizeof(*t));
    memset(t, 0, sizeof(*t));
    t->round = round;
    t->item_id = xstrdup(item_id);
    t->dry_run = dry_run;
    t->log = round ? round->log : NULL;
    if (!dry_run) {
        if (!round || !round->backup_dir) { free(t->item_id); free(t); return NULL; }
#ifndef _WIN32
        /* D4-P2-22：root 备份目录信任检查（与 ensure_out_dir 同口径）。
         * round->backup_dir 对 root 是 /var/backups/ccs-audit/<时间戳>，
         * mkdir_p 会跟随中间分量的符号链接——预置的链接可把整轮备份
         * （含快照与 manifest）引到攻击者目录。建前先验已存在的中间
         * 分量不得为符号链接；建后复验备份目录本身与直接父目录（真实
         * 目录、属主为当前用户、非组/他人可写），任一不满足即本项失败、
         * 绝不降级。残余：验后与使用之间的竞态窗口（与 atomic_write
         * 的 rename 窗口同一口径，见该函数注释）。 */
        if (!txn_backup_parent_chain_ok(round->backup_dir)) {
            free(t->item_id); free(t); return NULL;
        }
#endif
        /* fail-hard：备份/快照目录建不出来 → 本项直接失败，绝不降级 */
        if (mkdir_p(round->backup_dir, 0700) != 0) { free(t->item_id); free(t); return NULL; }
        chmod(round->backup_dir, 0700);
#ifndef _WIN32
        /* 建后复验父链（堵“预检通过后、mkdir_p 前父目录被换成链接”的窗口）与目录本身。 */
        if (!txn_backup_parent_chain_ok(round->backup_dir) ||
            !txn_backup_dir_trusted(round->backup_dir)) {
            free(t->item_id); free(t); return NULL;
        }
#endif
        t->snap_dir = str_fmt("%s/.txn-%s", round->backup_dir, item_id);
        if (mkdir_p(t->snap_dir, 0700) != 0) {
            free(t->snap_dir); free(t->item_id); free(t);
            return NULL;
        }
    }
    return t;
}

void txn_set_log(struct txn *t, FILE *log) { if (t) t->log = log; }
int txn_action_count(const struct txn *t) { return t ? t->nacts : 0; }
int txn_is_dry_run(const struct txn *t) { return t ? t->dry_run : 0; }

static void free_action(struct action *a)
{
    free(a->path); free(a->key); free(a->line); free(a->text);
    free(a->pattern); free(a->glob); free(a->key_prefix); free(a->token);
    for (int i = 0; i < a->nsteps; i++) {
        if (a->steps[i].argv) {
            for (int j = 0; a->steps[i].argv[j]; j++) free(a->steps[i].argv[j]);
            free(a->steps[i].argv);
        }
        free(a->steps[i].stdin_data);
    }
    free(a->steps);
    if (a->pkgs) { for (int i = 0; i < a->npkgs; i++) free(a->pkgs[i]); free(a->pkgs); }
    free(a->local_deb_dir);
    free(a->unit); free(a->rule);
}

void txn_free(struct txn *t)
{
    if (!t) return;
    for (int i = 0; i < t->nacts; i++) free_action(&t->acts[i]);
    free(t->acts);
    for (int i = 0; i < t->nsnaps; i++) { free(t->snaps[i].path); free(t->snaps[i].link_target); }
    free(t->snaps);
    txn_strset_free(&t->snapset);
    free(t->snap_dir);
    free(t->last_rollback_snap);
    free(t->item_id);
    free(t);
}

/* A10：上次回滚的失败还原个数（无回滚或回滚成功时 0）与保留的快照目录
 *（回滚成功或无快照时 NULL；返回指针归 txn 所有，txn_free 后失效）。 */
int txn_last_rollback_bad(const struct txn *t) { return t ? t->last_rollback_bad : 0; }
const char *txn_last_rollback_snap_dir(const struct txn *t)
{ return t ? t->last_rollback_snap : NULL; }

static struct action *queue_action(struct txn *t, enum verb v)
{
    if (t->nacts == t->capacts) {
        t->capacts = t->capacts ? t->capacts * 2 : 16;
        t->acts = xrealloc(t->acts, (size_t)t->capacts * sizeof(struct action));
    }
    struct action *a = &t->acts[t->nacts++];
    memset(a, 0, sizeof(*a));
    a->verb = v;
    return a;
}

/* ---------- FS 动词排队 ---------- */
int txn_queue_fs_set(struct txn *t, const char *path, const char *key, const char *line)
{
    if (!t || !path || !key || !line) return -1;
    struct action *a = queue_action(t, V_FS_SET);
    a->path = xstrdup(path); a->key = xstrdup(key); a->line = xstrdup(line);
    return 0;
}

int txn_queue_fs_append(struct txn *t, const char *path, const char *line)
{
    if (!t || !path || !line) return -1;
    struct action *a = queue_action(t, V_FS_APPEND);
    a->path = xstrdup(path); a->line = xstrdup(line);
    return 0;
}

int txn_queue_fs_write(struct txn *t, const char *path, const char *content)
{
    if (!t || !path || !content) return -1;
    struct action *a = queue_action(t, V_FS_WRITE);
    a->path = xstrdup(path); a->text = xstrdup(content);
    return 0;
}

/* FS_WRITE 的严格变体：目标是符号链接时拒绝执行（不跟随写），用于
 * 用户可控命名空间（家目录、Web 根等）的重写。 */
int txn_queue_fs_write_nofollow(struct txn *t, const char *path, const char *content)
{
    if (!t || !path || !content) return -1;
    struct action *a = queue_action(t, V_FS_WRITE);
    a->path = xstrdup(path); a->text = xstrdup(content);
    a->no_follow = 1;
    return 0;
}

/* 不跟随 + 强制模式写（审查 P1）：新建与既有文件一律按 mode 落盘，
 * 用于含敏感内容的文件（弱密码记录 0600）。 */
int txn_queue_fs_write_nofollow_mode(struct txn *t, const char *path, const char *content, mode_t mode)
{
    if (!t || !path || !content) return -1;
    struct action *a = queue_action(t, V_FS_WRITE);
    a->path = xstrdup(path); a->text = xstrdup(content);
    a->no_follow = 1;
    a->write_mode = mode;
    return 0;
}

int txn_queue_fs_comment(struct txn *t, const char *path, const char *ere)
{
    if (!t || !path || !ere) return -1;
    struct action *a = queue_action(t, V_FS_COMMENT);
    a->path = xstrdup(path); a->pattern = xstrdup(ere);
    return 0;
}

/* FS_COMMENT 的严格变体（同上：不跟随符号链接）。 */
int txn_queue_fs_comment_nofollow(struct txn *t, const char *path, const char *ere)
{
    if (!t || !path || !ere) return -1;
    struct action *a = queue_action(t, V_FS_COMMENT);
    a->path = xstrdup(path); a->pattern = xstrdup(ere);
    a->no_follow = 1;
    return 0;
}

static int queue_insert(struct txn *t, enum verb v, const char *path, const char *anchor, const char *line)
{
    if (!t || !path || !anchor || !line) return -1;
    struct action *a = queue_action(t, v);
    a->path = xstrdup(path); a->pattern = xstrdup(anchor); a->line = xstrdup(line);
    return 0;
}

int txn_queue_fs_insert_before(struct txn *t, const char *path, const char *anchor_ere, const char *line)
{
    return queue_insert(t, V_FS_INSERT_BEFORE, path, anchor_ere, line);
}

int txn_queue_fs_insert_after(struct txn *t, const char *path, const char *anchor_ere, const char *line)
{
    return queue_insert(t, V_FS_INSERT_AFTER, path, anchor_ere, line);
}

int txn_queue_fs_bump_success(struct txn *t, const char *path, const char *ere, int delta)
{
    if (!t || !path || !ere) return -1;
    struct action *a = queue_action(t, V_FS_BUMP_SUCCESS);
    a->path = xstrdup(path); a->pattern = xstrdup(ere); a->delta = delta;
    return 0;
}

int txn_queue_fs_strip_token(struct txn *t, const char *path, const char *line_ere, const char *glob)
{
    if (!t || !path || !glob) return -1;
    struct action *a = queue_action(t, V_FS_STRIP_TOKEN);
    a->path = xstrdup(path);
    a->pattern = line_ere ? xstrdup(line_ere) : NULL;
    a->glob = xstrdup(glob);
    return 0;
}

int txn_queue_fs_token_append(struct txn *t, const char *path, const char *line_ere,
                              const char *key_prefix, const char *token)
{
    if (!t || !path || !line_ere || !key_prefix || !token) return -1;
    struct action *a = queue_action(t, V_FS_TOKEN_APPEND);
    a->path = xstrdup(path); a->pattern = xstrdup(line_ere);
    a->key_prefix = xstrdup(key_prefix); a->token = xstrdup(token);
    return 0;
}

/* ---------- 执行类动词排队 ---------- */
/* 前置声明：argv 启发式 helper 定义在后（run_step_snapshot_guard 附近），
 * step_is_irreversible 在前使用。 */
static const char *argv_base(const char *p);
static int argv_skip_wrappers(char **argv);
static int argv_cluster_has(char **argv, int start, char want);
static int argv_has_long(char **argv, int start, const char *name);
static int mv_has_dir_source(char **argv); /* D5-P1-8：定义在后（step_operands 附近） */
static int step_is_irreversible(char **argv);

/* P2-34（deep9）：静态 shell 命令入队接口已删除（txn_queue_run_static/
 * txn_queue_validate_static/queue_static/cmd_static 及 shell 词法切分
 * 执行分支）——生产无调用方却编进发布二进制，是唯一能走到字符串形态
 * eng_shell 的 txn 入口。RUN/RUN_REQ/VALIDATE 一律走 argv 步骤
 * （txn_queue_run_steps / txn_queue_validate_steps），shell 元字符
 * 只会作为字面 argv 传递，永不被 shell 解释。eng_shell 本身保留
 *（custom cmd_empty 双门控路径仍用）。 */

/* RUN 步骤是否不可回滚：快照防线覆盖不了的副作用。单文件操作
 *（rm/mv/cp/chmod/chown/sed -i 等）由 run_step_snapshot_guard 登记
 * 文件快照、可回滚；以下两类不在覆盖内：
 *  1. 账户/进程/服务/包管理/挂载类命令（无文件快照可恢复）；
 *  2. 递归操作（rm -rf、chown/chmod -R）与 find -exec（目录树/动态
 *     副作用超出快照粒度），以及目录源 mv（整树移动，D5-P1-8）。
 * 判定为启发式（argv 形态），宁可多标不可漏标：标为不可回滚只影响
 * dry-run/日志的明示，不改变执行语义。目录源 mv 的判定须 stat 源操作数
 * （见 mv_has_dir_source），排队时源目录尚不存在则不标——执行时快照防线
 * 仍以实际文件系统状态为准。 */
static int step_is_irreversible(char **argv)
{
    if (!argv || !argv[0]) return 0;
    int start = argv_skip_wrappers(argv);
    if (!argv[start]) return 0;
    char **a = argv + start;
    const char *base = argv_base(a[0]);
    static const char *const always[] = {
        "userdel", "usermod", "useradd", "groupdel", "groupadd",
        "pkill", "kill", "killall", "systemctl", "service",
        /* BSD（deep11 C-P2-8）：账户/服务/内核参数/包管理均无
         * 文件快照可回滚，dry-run 必须明示不可回滚。 */
        "pw", "rcctl", "sysrc", "sysctl", "cap_mkdb", "pkg",
        "pkg_admin", "pfctl", "freebsd-update",
        "ufw", "iptables", "nft", "firewall-cmd",
        "apt-get", "apt", "dpkg", "yum", "dnf", "zypper", "pacman",
        "mount", "umount", NULL
    };
    for (int i = 0; always[i]; i++)
        if (strcmp(base, always[i]) == 0) return 1;
    /* D4-P1-4：递归判定用簇展开（与 recursive_op_kind 同口径），
     * find 增加 -execdir/-ok/-okdir/-delete/-fls。 */
    if (strcmp(base, "rm") == 0)
        return argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "recursive");
    if (strcmp(base, "userdel") == 0)
        return argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "remove");
    if (strcmp(base, "chmod") == 0 || strcmp(base, "chown") == 0 ||
        strcmp(base, "chgrp") == 0)
        return argv_cluster_has(a, 1, 'R') || argv_has_long(a, 1, "recursive");
    if (strcmp(base, "cp") == 0)
        return argv_cluster_has(a, 1, 'r') || argv_cluster_has(a, 1, 'R') ||
               argv_has_long(a, 1, "recursive");
    /* D5-P1-8：mv 无 -r 标志，但移目录源即整树移动；源操作数含已存在目录
     * 时标不可回滚（与快照防线的树快照互补：超限等无法快照时仍有标记兜底，
     * dry-run 明示）。文件 mv 不受影响（生产调用点只 mv 文件）。 */
    if (strcmp(base, "mv") == 0)
        return mv_has_dir_source(a);
    if (strcmp(base, "find") == 0) {
        for (int j = 1; a[j]; j++) {
            if (strcmp(a[j], "-exec") == 0 || strcmp(a[j], "-execdir") == 0 ||
                strcmp(a[j], "-ok") == 0 || strcmp(a[j], "-okdir") == 0 ||
                strcmp(a[j], "-delete") == 0 || strcmp(a[j], "-fls") == 0)
                return 1;
        }
    }
    return 0;
}

static int queue_steps(struct txn *t, enum verb v, const struct txn_step *steps, int nsteps)
{
    if (!t || !steps || nsteps <= 0) return -1;
    struct action *a = queue_action(t, v);
    a->steps = xmalloc((size_t)nsteps * sizeof(struct step_store));
    a->nsteps = nsteps;
    for (int i = 0; i < nsteps; i++) {
        struct step_store *s = &a->steps[i];
        memset(s, 0, sizeof(*s));
        int argc = 0;
        while (steps[i].argv && steps[i].argv[argc]) argc++;
        s->argv = xmalloc((size_t)(argc + 1) * sizeof(char *));
        for (int j = 0; j < argc; j++) s->argv[j] = xstrdup(steps[i].argv[j]);
        s->argv[argc] = NULL;
        s->stdin_data = steps[i].stdin_data ? xstrdup(steps[i].stdin_data) : NULL;
        s->onfail = steps[i].onfail;
        s->sensitive = steps[i].sensitive;
        /* txn 深拷贝 argv 字符串：调用方的 argv 数组与字符串在排队后即可
         * 释放（见 checks_v1.c q_step 的注释修正）；此处判定不可回滚。 */
        if (step_is_irreversible(s->argv)) a->irreversible = 1;
    }
    return 0;
}

int txn_queue_run_steps(struct txn *t, const struct txn_step *steps, int nsteps, int required)
{
    return queue_steps(t, required ? V_RUN_REQ : V_RUN, steps, nsteps);
}

int txn_queue_validate_steps(struct txn *t, const struct txn_step *steps, int nsteps)
{
    return queue_steps(t, V_VALIDATE, steps, nsteps);
}

int txn_queue_quarantine(struct txn *t, const char *path)
{
    if (!t || !path) return -1;
    struct action *a = queue_action(t, V_QUARANTINE);
    a->path = xstrdup(path);
    /* 隔离不因后续失败自动恢复（走 undo 还原），按不可回滚明示。 */
    a->irreversible = 1;
    return 0;
}

int txn_queue_pkg_install(struct txn *t, const char *const *pkgs, int npkgs, const char *local_deb_dir)
{
    if (!t || !pkgs || npkgs <= 0) return -1;
    struct action *a = queue_action(t, V_PKG_INSTALL);
    a->pkgs = xmalloc((size_t)npkgs * sizeof(char *));
    a->npkgs = npkgs;
    for (int i = 0; i < npkgs; i++) a->pkgs[i] = xstrdup(pkgs[i]);
    a->local_deb_dir = local_deb_dir ? xstrdup(local_deb_dir) : NULL;
    a->irreversible = 1; /* 包安装无逆操作记录，不可回滚 */
    return 0;
}

int txn_queue_svc(struct txn *t, EngSvcOp op, const char *unit)
{
    if (!t || !unit) return -1;
    struct action *a = queue_action(t, V_SVC);
    a->svc_op = op; a->unit = xstrdup(unit);
    /* 服务状态变更不在文件快照覆盖内；回滚时 txn 会尽力按执行前记录的
     * 原状态逆向恢复（START/ENABLE/UNMASK），但不保证成功，故仍标不可回滚。
     * 纯查询类 op（IS_ACTIVE/IS_ENABLED）不改状态，不标记。 */
    if (op != ENGSVC_IS_ACTIVE && op != ENGSVC_IS_ENABLED &&
        op != ENGSVC_IS_MASKED) a->irreversible = 1;
    return 0;
}

int txn_queue_fw(struct txn *t, EngFwOp op, const char *rule)
{
    if (!t) return -1;
    struct action *a = queue_action(t, V_FW);
    a->fw_op = op; a->rule = rule ? xstrdup(rule) : NULL;
    if (op != ENGFW_STATUS) a->irreversible = 1; /* 规则变更无逆操作记录 */
    return 0;
}

/* ---------- 行缓冲与 FS 变换 ---------- */
struct lines { char **v; size_t n, cap; };

static void lines_push(struct lines *ls, char *line)
{
    if (ls->n == ls->cap) {
        ls->cap = ls->cap ? ls->cap * 2 : 32;
        ls->v = xrealloc(ls->v, ls->cap * sizeof(char *));
    }
    ls->v[ls->n++] = line;
}

static void lines_load(struct lines *ls, const char *content)
{
    memset(ls, 0, sizeof(*ls));
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) { lines_push(ls, xstrdup(p)); break; }
        lines_push(ls, xstrndup(p, (size_t)(nl - p)));
        p = nl + 1;
    }
}

static char *lines_join(const struct lines *ls)
{
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < ls->n; i++) { sb_add(&sb, ls->v[i]); sb_add(&sb, "\n"); }
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}

static void lines_free(struct lines *ls)
{
    for (size_t i = 0; i < ls->n; i++) free(ls->v[i]);
    free(ls->v);
    memset(ls, 0, sizeof(*ls));
}

static void lines_insert(struct lines *ls, size_t idx, const char *line)
{
    lines_push(ls, NULL); /* 扩容占位 */
    memmove(&ls->v[idx + 1], &ls->v[idx], (ls->n - 1 - idx) * sizeof(char *));
    ls->v[idx] = xstrdup(line);
}

static int ere_match(const char *ere, const char *s)
{
    regex_t re;
    if (regcomp(&re, ere, REG_EXTENDED | REG_NOSUB) != 0) return -1;
    int m = regexec(&re, s, 0, NULL, 0) == 0;
    regfree(&re);
    return m;
}

static int ascii_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

/* 行首 key token：跳过前导空白后，取到空白或 '=' 为止的串。
 * key 比较为 ASCII 大小写不敏感（手写 ASCII 折叠，不依赖 locale），
 * 与读侧 kv_find_ci 的判定一致：文件中键的大小写写法不应影响命中——
 * 否则如 sshd_config 的小写键会漏替换、被 FS_SET 追加成重复键。 */
static int line_key_equals(const char *line, const char *key)
{
    while (*line == ' ' || *line == '\t') line++;
    if (*line == '#') return 0; /* 注释行不算 */
    size_t kl = strlen(key);
    for (size_t i = 0; i < kl; i++) {
        if (line[i] == '\0') return 0;
        if (ascii_lower((unsigned char)line[i]) != ascii_lower((unsigned char)key[i]))
            return 0;
    }
    char c = line[kl];
    return c == '\0' || c == ' ' || c == '\t' || c == '=';
}

static int line_is_comment_or_empty(const char *line)
{
    while (*line == ' ' || *line == '\t') line++;
    return *line == '\0' || *line == '#';
}

/* 各 FS 变换：返回 1=有修改，0=无修改（幂等命中），-1=错误 */
static int apply_transform(const struct action *a, struct lines *ls)
{
    switch (a->verb) {
    case V_FS_SET: {
        /* B-P2-3（deep10）：重复键全改。vsftpd/postfix/login.defs/
         * sysctl/auditd.conf 等 last-wins 格式只改首行时守护进程
         * 读末行（写/判/实三方不一致）；first-wins 格式同理。
         * 全部匹配行统一为目标行，两种语义下生效值一致；已全
         * 部等于目标行时幂等返回 0。 */
        int found = 0, changed = 0;
        for (size_t i = 0; i < ls->n; i++) {
            if (!line_key_equals(ls->v[i], a->key)) continue;
            found = 1;
            if (strcmp(ls->v[i], a->line) != 0) {
                free(ls->v[i]);
                ls->v[i] = xstrdup(a->line);
                changed = 1;
            }
        }
        if (found) return changed;
        lines_push(ls, xstrdup(a->line));
        return 1;
    }
    case V_FS_APPEND: {
        for (size_t i = 0; i < ls->n; i++)
            if (strcmp(ls->v[i], a->line) == 0) return 0;
        lines_push(ls, xstrdup(a->line));
        return 1;
    }
    case V_FS_COMMENT: {
        int changed = 0;
        for (size_t i = 0; i < ls->n; i++) {
            if (line_is_comment_or_empty(ls->v[i])) continue;
            int m = ere_match(a->pattern, ls->v[i]);
            if (m < 0) return -1;
            if (m) {
                char *nl = str_fmt("#%s", ls->v[i]);
                free(ls->v[i]);
                ls->v[i] = nl;
                changed = 1;
            }
        }
        return changed;
    }
    case V_FS_INSERT_BEFORE:
    case V_FS_INSERT_AFTER: {
        for (size_t i = 0; i < ls->n; i++)
            if (strcmp(ls->v[i], a->line) == 0) return 0; /* 已存在，幂等 */
        for (size_t i = 0; i < ls->n; i++) {
            int m = ere_match(a->pattern, ls->v[i]);
            if (m < 0) return -1;
            if (m) {
                lines_insert(ls, a->verb == V_FS_INSERT_BEFORE ? i : i + 1, a->line);
                return 1;
            }
        }
        return 0; /* 锚点未命中 → 无操作（bash 语义，禁止追加到文件末尾） */
    }
    case V_FS_BUMP_SUCCESS: {
        /* bash 事故语义（审查定死）：只处理首个锚点行——该行须含
         * [success=1]，且其下一行同时含 pam_faillock 与 authfail 时，
         * 才把 success=1 置为 success=2。已是 2、下一行不匹配、无下一行
         * 一律不动。前视行（下一行）无论命中与否都原样保留在 ls 中
         *（本变换从不改写它，防吞 pam_deny 等行）。delta 不再使用。 */
        (void)a->delta;
        for (size_t i = 0; i < ls->n; i++) {
            int m = ere_match(a->pattern, ls->v[i]);
            if (m < 0) return -1;
            if (!m) continue;
            /* 锚点行形如 "auth [success=1 default=ignore] pam_unix.so"：
             * 定位 "[success=1"（'1' 在偏移 9 处），只改该数字位 */
            char *p = strstr(ls->v[i], "[success=1");
            if (!p) return 0; /* 含 success=2 或无该字段：幂等无操作 */
            if (i + 1 >= ls->n) return 0; /* 无前视行：不动 */
            const char *next = ls->v[i + 1];
            if (!strstr(next, "pam_faillock") || !strstr(next, "authfail"))
                return 0; /* 下一行不是 faillock authfail 行：不动 */
            char *newline = str_fmt("%.*s2%s",
                                    (int)(p - ls->v[i]) + 9, ls->v[i],
                                    p + 10);
            free(ls->v[i]);
            ls->v[i] = newline;
            return 1;
        }
        return 0;
    }
    case V_FS_STRIP_TOKEN: {
        int changed = 0;
        for (size_t i = 0; i < ls->n; i++) {
            if (a->pattern) {
                int m = ere_match(a->pattern, ls->v[i]);
                if (m < 0) return -1;
                if (!m) continue;
            }
            /* 按空白切 token，删 glob 命中者，重组 */
            char *copy = xstrdup(ls->v[i]);
            struct sbuf sb;
            sb_init(&sb);
            int kept = 0, removed = 0;
            char *save = NULL;
            for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
                if (fnmatch(a->glob, tok, 0) == 0) { removed = 1; continue; }
                if (kept) sb_add(&sb, " ");
                sb_add(&sb, tok);
                kept = 1;
            }
            free(copy);
            if (removed) {
                free(ls->v[i]);
                ls->v[i] = sb.buf ? sb.buf : xstrdup("");
                changed = 1;
            } else {
                sb_free(&sb);
            }
        }
        return changed;
    }
    case V_FS_TOKEN_APPEND: {
        for (size_t i = 0; i < ls->n; i++) {
            int m = ere_match(a->pattern, ls->v[i]);
            if (m < 0) return -1;
            if (!m) continue;
            /* 同键前缀判重：任一 token 以 key_prefix 开头即视为已存在 */
            char *copy = xstrdup(ls->v[i]);
            int present = 0;
            char *save = NULL;
            size_t pl = strlen(a->key_prefix);
            for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
                if (strncmp(tok, a->key_prefix, pl) == 0) { present = 1; break; }
            }
            free(copy);
            if (present) return 0;
            char *nl = str_fmt("%s %s", ls->v[i], a->token);
            free(ls->v[i]);
            ls->v[i] = nl;
            return 1;
        }
        return 0; /* 无匹配行：无操作（不盲目追加到未知行） */
    }
    default:
        return -1;
    }
}

/* ---------- 动作描述（dry-run 清单与日志共用；敏感载荷脱敏） ---------- */
static void desc_steps(struct sbuf *sb, const struct action *a)
{
    for (int i = 0; i < a->nsteps; i++) {
        const struct step_store *s = &a->steps[i];
        if (i) sb_add(sb, "  ;  ");
        if (s->sensitive) {
            sb_addf(sb, "%s [stdin: *** 已脱敏]", s->argv && s->argv[0] ? s->argv[0] : "?");
        } else {
            for (int j = 0; s->argv && s->argv[j]; j++) {
                if (j) sb_add(sb, " ");
                sb_add(sb, s->argv[j]);
            }
            if (s->stdin_data) sb_addf(sb, " [stdin: %.40s]", s->stdin_data);
        }
        if (s->onfail == ONFAIL_CONTINUE) sb_add(sb, " (onfail=continue)");
        else if (s->onfail == ONFAIL_TRY_NEXT) sb_add(sb, " (onfail=try-next)");
    }
}

static char *action_desc(const struct action *a)
{
    struct sbuf sb;
    sb_init(&sb);
    switch (a->verb) {
    case V_FS_SET: sb_addf(&sb, "FS_SET %s: %s", a->path, a->line); break;
    case V_FS_APPEND: sb_addf(&sb, "FS_APPEND %s: %s", a->path, a->line); break;
    case V_FS_WRITE: sb_addf(&sb, "FS_WRITE %s（%zu 字节）", a->path, a->text ? strlen(a->text) : 0); break;
    case V_FS_COMMENT: sb_addf(&sb, "FS_COMMENT %s ~ /%s/", a->path, a->pattern); break;
    case V_FS_INSERT_BEFORE: sb_addf(&sb, "FS_INSERT_BEFORE %s ~ /%s/: %s", a->path, a->pattern, a->line); break;
    case V_FS_INSERT_AFTER: sb_addf(&sb, "FS_INSERT_AFTER %s ~ /%s/: %s", a->path, a->pattern, a->line); break;
    case V_FS_BUMP_SUCCESS: sb_addf(&sb, "FS_BUMP_SUCCESS %s ~ /%s/ (success=1→2， faillock 前视守护)", a->path, a->pattern); break;
    case V_FS_STRIP_TOKEN: sb_addf(&sb, "FS_STRIP_TOKEN %s: 删除 token ~ %s", a->path, a->glob); break;
    case V_FS_TOKEN_APPEND: sb_addf(&sb, "FS_TOKEN_APPEND %s: %s", a->path, a->token); break;
    case V_RUN:
    case V_RUN_REQ:
    case V_VALIDATE: {
        const char *vn = a->verb == V_RUN ? "RUN" : a->verb == V_RUN_REQ ? "RUN_REQ" : "VALIDATE";
        sb_addf(&sb, "%s ", vn);
        desc_steps(&sb, a);
        break;
    }
    case V_QUARANTINE: sb_addf(&sb, "QUARANTINE %s", a->path); break;
    case V_PKG_INSTALL: {
        sb_add(&sb, "PKG_INSTALL:");
        for (int i = 0; i < a->npkgs; i++) sb_addf(&sb, " %s", a->pkgs[i]);
        if (a->local_deb_dir) sb_addf(&sb, "（离线目录 %s）", a->local_deb_dir);
        break;
    }
    case V_SVC:
        /* D4-P2-34：Windows 降级在 dry-run 明细里标注（运行时 eng_probe
         * 判定，APE 跨平台正确；非 Windows 平台保持原措辞）。 */
        switch (a->svc_op) {
        case ENGSVC_DISABLE: sb_addf(&sb, "禁用服务 %s", a->unit); break;
        case ENGSVC_MASK:
            if (eng_probe()->os == OS_WINDOWS)
                sb_addf(&sb, "屏蔽服务（mask）%s（Windows 降级：禁用+停止，非原生 mask）", a->unit);
            else sb_addf(&sb, "屏蔽服务（mask）%s", a->unit);
            break;
        case ENGSVC_STOP: sb_addf(&sb, "停止服务 %s", a->unit); break;
        case ENGSVC_KILL:
            if (eng_probe()->os == OS_WINDOWS)
                sb_addf(&sb, "终止服务进程 %s（Windows 降级：sc stop，未强制终止进程）", a->unit);
            else sb_addf(&sb, "终止服务进程 %s", a->unit);
            break;
        case ENGSVC_IS_ACTIVE: sb_addf(&sb, "查询服务运行状态 %s", a->unit); break;
        case ENGSVC_IS_ENABLED: sb_addf(&sb, "查询服务启用状态 %s", a->unit); break;
        case ENGSVC_IS_MASKED: sb_addf(&sb, "查询服务 masked 状态 %s", a->unit); break;
        case ENGSVC_RELOAD:
            if (eng_probe()->os == OS_WINDOWS)
                sb_addf(&sb, "重载服务 %s（Windows 降级：sc stop + sc start）", a->unit);
            else sb_addf(&sb, "重载服务 %s", a->unit);
            break;
        case ENGSVC_START: sb_addf(&sb, "拉起服务 %s", a->unit); break;
        case ENGSVC_ENABLE: sb_addf(&sb, "启用服务 %s", a->unit); break;
        case ENGSVC_UNMASK: sb_addf(&sb, "解除屏蔽服务（unmask）%s", a->unit); break;
        }
        break;
    case V_FW:
        switch (a->fw_op) {
        case ENGFW_ADD: sb_addf(&sb, "防火墙添加规则：%s", a->rule); break;
        case ENGFW_DEL: sb_addf(&sb, "防火墙删除规则：%s", a->rule); break;
        case ENGFW_ENABLE: sb_add(&sb, "启用防火墙"); break;
        case ENGFW_STATUS: sb_add(&sb, "查询防火墙状态"); break;
        }
        break;
    }
    /* 诚实标注：不跟随符号链接 / 不受快照回滚覆盖的动作必须在 dry-run
     * 与修复日志里明示，操作者才知道“失败回滚”承诺的边界。 */
    if (a->no_follow) sb_add(&sb, "（不跟随符号链接）");
    if (a->write_mode) sb_addf(&sb, "（模式 %04o）", (unsigned)a->write_mode);
    if (a->irreversible) sb_add(&sb, "（不可回滚）");
    return sb.buf ? sb.buf : xstrdup("");
}

/* ---------- 动作执行 ---------- */
static int exec_fs(struct txn *t, struct action *a)
{
    /* Medium-1 收紧：用户可控命名空间（家目录、Web 根、$HOME）即使排队
     * 用的是 follow 变体，执行层也强制升级为 nofollow（读 + 原子写）。
     * grep 核实：生产检查里 follow 排队调用的目标全在 /etc 下（白名单），
     * 家目录/Web 根写早已用 nofollow 排队函数；此处是纵深防御，不改动
     * 调用方。/tmp 不在强制集内（见 txn_path_force_nofollow 注释）。 */
    if (!a->no_follow && txn_path_force_nofollow(a->path)) {
        logf_(t, "  [FS] %s 在用户可控命名空间，执行层强制不跟随符号链接\n", a->path);
        a->no_follow = 1;
    }
    if (a->verb == V_FS_WRITE) {
        char *cur = NULL; size_t clen = 0;
        struct stat st;
        if (lstat(a->path, &st) == 0) {
            if (a->no_follow && S_ISLNK(st.st_mode)) {
                logf_(t, "  [FS_WRITE] 拒绝：%s 是符号链接（不跟随写用户可控路径）\n", a->path);
                return -1;
            }
            int rd = a->no_follow ? read_file_nofollow(a->path, &cur, &clen, &st)
                                  : eng_read(a->path, &cur, &clen);
            if (rd != 0) return -1;
            /* C-P2-1：幂等判定按长度比对，含 NUL 的现文件不得在
             * NUL 处截断误判“已是目标内容”。 */
            if (clen == strlen(a->text) &&
                memcmp(cur, a->text, clen) == 0) { free(cur); return 0; }
            free(cur);
        } else if (errno != ENOENT) return -1;
        if (ensure_snapshots(t, a->path) != 0) return -1;
        /* FS_WRITE 是"创建/整文件重写"：目标目录可能尚不存在（如 lightdm.conf.d、
         * dconf gdm.d 这类 drop-in 目录）。缺失的父目录就地创建（0755）；回滚只删除
         * 本动作新建的文件，空目录保留（无害，且避免误删他人后续放入的文件）。 */
        ensure_parent_dir(a->path, 0755);
        return a->no_follow ? atomic_write_nofollow_mode(a->path, a->text, strlen(a->text), a->write_mode)
                            : atomic_write(a->path, a->text, strlen(a->text));
    }
    struct stat st;
    int missing = 0;
    char *content = NULL;
    if (lstat(a->path, &st) != 0) {
        if (errno != ENOENT) return -1;
        missing = 1;
    } else if (a->no_follow && S_ISLNK(st.st_mode)) {
        logf_(t, "  [FS] 拒绝：%s 是符号链接（不跟随写用户可控路径）\n", a->path);
        return -1;
    }
    if (missing) {
        /* bash 语义：编辑类动词作用于不存在的文件 = 返回成功无操作
         *（不再 fail-hard）；FS_SET/FS_APPEND 仍按新建处理。 */
        if (a->verb != V_FS_SET && a->verb != V_FS_APPEND) return 0;
        content = xstrdup("");
    } else {
        size_t clen = 0;
        int rd = a->no_follow ? read_file_nofollow(a->path, &content, &clen, &st)
                              : eng_read(a->path, &content, &clen);
        if (rd != 0) return -1;
        /* C-P2-1（deep10）：含 NUL 的配置文件拒绝行编辑——旧实现
         * 按 C 串切行，写回时 NUL 后内容整体丢失且不报错。 */
        if (memchr(content, '\0', clen) != NULL) {
            logf_(t, "  [FS] 拒绝编辑含 NUL 字节的文件（避免截断丢尾）：%s\n",
                  a->path);
            free(content);
            return -1;
        }
    }
    struct lines ls;
    lines_load(&ls, content);
    free(content);
    int changed = apply_transform(a, &ls);
    if (changed <= 0) { lines_free(&ls); return changed; }
    if (ensure_snapshots(t, a->path) != 0) { lines_free(&ls); return -1; }
    char *joined = lines_join(&ls);
    lines_free(&ls);
    int rc = a->no_follow ? atomic_write_nofollow(a->path, joined, strlen(joined))
                          : atomic_write(a->path, joined, strlen(joined));
    free(joined);
    return rc;
}

/* ---- RUN 步骤文件副作用快照防线（审查 C1 兜底） ----
 * 设计禁止 RUN 直接改文件、一律走 FS_*；浏览器/邮件类修复已迁移。
 * 对仍以 argv 步骤形态出现的已知文件改写命令（mv/cp/install/rm/
 * chmod/chown/chgrp/sed -i），执行前把可识别的文件操作数登记快照，
 * 使其副作用进入本项回滚与整轮 undo 范围。登记失败返回 -2，调用方
 * 拒绝执行该步并回滚本项（防线失效时宁可不做，不裸奔执行）。
 * 边界：动态副作用（find -exec、服务管理间接改文件）无法靠 argv
 * 静态识别，不在本防线覆盖内。 */
static const char *argv_base(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

/* D4-S4：剥掉已知包装前缀（sudo / env / busybox），返回真实命令在 argv
 * 中的下标（无包装时为 0）。sudo/env 的选项（含带值选项）与 env 的
 * NAME=VALUE 赋值一并跳过；busybox 后首个 token 即 applet 名。分类与
 * 防线一律对剥离后的真实命令做，不再被包装前缀绕过。 */
static int argv_skip_wrappers(char **argv)
{
    int i = 0;
    for (;;) {
        if (!argv[i]) return i;
        const char *base = argv_base(argv[i]);
        if (strcmp(base, "sudo") == 0) {
            static const char *const sudo_long_val[] = {
                "user", "group", "host", "prompt", "chdir", "close-from",
                "role", "type", NULL
            };
            i++;
            while (argv[i]) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
                    const char *eq = strchr(a, '=');
                    if (!eq) {
                        size_t nl = strlen(a + 2);
                        for (int k = 0; sudo_long_val[k]; k++)
                            if (strlen(sudo_long_val[k]) == nl &&
                                strncmp(a + 2, sudo_long_val[k], nl) == 0) { i++; break; }
                    }
                    i++;
                    continue;
                }
                if (a[0] == '-' && a[1] != '\0') {
                    int consumed_next = 0;
                    for (int k = 1; a[k]; k++) {
                        char c = a[k];
                        if (c == 'u' || c == 'g' || c == 'h' || c == 'p' ||
                            c == 't' || c == 'C' || c == 'D' || c == 'R' ||
                            c == 'r' || c == 'U') {
                            if (!a[k + 1]) consumed_next = 1;
                            break;
                        }
                    }
                    i++;
                    if (consumed_next) i++;
                    continue;
                }
                break;
            }
            continue;
        }
        if (strcmp(base, "env") == 0) {
            static const char *const env_long_val[] = {
                "unset", "chdir", "split-string", NULL
            };
            i++;
            while (argv[i]) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strchr(a, '=') && a[0] != '-') { i++; continue; }
                if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
                    const char *eq = strchr(a, '=');
                    if (!eq) {
                        size_t nl = strlen(a + 2);
                        for (int k = 0; env_long_val[k]; k++)
                            if (strlen(env_long_val[k]) == nl &&
                                strncmp(a + 2, env_long_val[k], nl) == 0) { i++; break; }
                    }
                    i++;
                    continue;
                }
                if (a[0] == '-' && a[1] != '\0') {
                    int consumed_next = 0;
                    for (int k = 1; a[k]; k++) {
                        if (a[k] == 'u' || a[k] == 'C' || a[k] == 'S') {
                            if (!a[k + 1]) consumed_next = 1;
                            break;
                        }
                    }
                    i++;
                    if (consumed_next) i++;
                    continue;
                }
                break;
            }
            continue;
        }
        if (strcmp(base, "busybox") == 0) { i++; continue; }
        return i;
    }
}

/* D4-P1-4 簇展开扫描：argv[start..] 中任一短选项簇含字符 want 即为真；
 * "--" 之后全是操作数，不扫描。 */
static int argv_cluster_has(char **argv, int start, char want)
{
    int endopt = 0;
    for (int j = start; argv[j]; j++) {
        const char *a = argv[j];
        if (!endopt && strcmp(a, "--") == 0) { endopt = 1; continue; }
        if (endopt) break;
        if (a[0] == '-' && a[1] != '\0' && a[1] != '-') {
            for (int k = 1; a[k]; k++)
                if (a[k] == want) return 1;
        }
    }
    return 0;
}

/* 长选项精确匹配：--name 或 --name=... 任一出现即为真；"--" 之后不扫描。 */
static int argv_has_long(char **argv, int start, const char *name)
{
    size_t nl = strlen(name);
    int endopt = 0;
    for (int j = start; argv[j]; j++) {
        const char *a = argv[j];
        if (!endopt && strcmp(a, "--") == 0) { endopt = 1; continue; }
        if (endopt) break;
        if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
            if (strncmp(a + 2, name, nl) == 0 &&
                (a[2 + nl] == '\0' || a[2 + nl] == '='))
                return 1;
        }
    }
    return 0;
}

/* 登记一个操作数：目录跳过（树级操作超出防线粒度），其余（含不存在，
 * 记 existed=0 以便回滚时删除新建文件）走 ensure_snapshots。 */
static int snap_operand(struct txn *t, const char *path)
{
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) return 0;
        /* 设备/管道/套接字（如 /dev/null）绝不能当文件快照：回滚会 rename 覆盖设备节点 */
        if (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) return 0;
    }
    return ensure_snapshots(t, path);
}

/* D4-P0-1：按命令语义解析带值选项——值不是操作数。
 * 旧 step_operands 只跳过 "-" 开头的 token，于是 install -m 的值 0755、
 * truncate -s 的值、touch -d 的值等都被当成文件操作数，相对路径值经
 * txn_path_safe 直接拒掉整步（sshd 修复在真机恒失败）。
 * 表中只列“独立参数值”形态（--opt value / -o value / 簇内 -ovalue）；
 * --opt=value 附加形态本就是单个 "-" token，本就跳过，不必列。
 * -t/--target-directory 的值是目标目录本身（是操作数），不在此表。 */
static int short_opt_takes_value(const char *base, char c)
{
    if (strcmp(base, "install") == 0)
        return c == 'm' || c == 'o' || c == 'g' || c == 'S';
    if (strcmp(base, "cp") == 0 || strcmp(base, "mv") == 0 ||
        strcmp(base, "ln") == 0)
        return c == 'S';
    if (strcmp(base, "truncate") == 0)
        return c == 's' || c == 'r';
    if (strcmp(base, "touch") == 0)
        return c == 'd' || c == 't' || c == 'r';
    return 0;
}

static int long_opt_takes_value(const char *base, const char *name, size_t namelen)
{
    /* name 为 "--" 之后、"=" 之前的部分；namelen 精确比对。 */
    #define LONG_IS(s) (strlen(s) == namelen && strncmp(name, (s), namelen) == 0)
    if (strcmp(base, "install") == 0)
        return LONG_IS("mode") || LONG_IS("owner") || LONG_IS("group") ||
               LONG_IS("suffix") || LONG_IS("strip-program");
    if (strcmp(base, "cp") == 0 || strcmp(base, "mv") == 0 ||
        strcmp(base, "ln") == 0)
        return LONG_IS("suffix");
    if (strcmp(base, "truncate") == 0)
        return LONG_IS("size") || LONG_IS("reference");
    if (strcmp(base, "touch") == 0)
        return LONG_IS("date") || LONG_IS("time") || LONG_IS("reference");
    if (strcmp(base, "chmod") == 0 || strcmp(base, "chown") == 0 ||
        strcmp(base, "chgrp") == 0)
        return LONG_IS("reference") ||
               (strcmp(base, "chown") == 0 && LONG_IS("from"));
    #undef LONG_IS
    return 0;
}

/* 收集非选项参数（"--" 之后全是操作数）。ops 指向 argv 内部元素。
 * 先剥包装前缀（S4），再按命令的选项语义跳过带值选项的值。 */
static int step_operands(char **argv, const char **ops, int maxops)
{
    if (!argv) return 0;
    int start = argv_skip_wrappers(argv);
    if (!argv[start]) return 0;
    const char *base = argv_base(argv[start]);
    int n = 0, endopt = 0;
    for (int j = start + 1; argv[j]; j++) {
        const char *a = argv[j];
        if (!endopt && strcmp(a, "--") == 0) { endopt = 1; continue; }
        if (!endopt && a[0] == '-' && a[1] == '-' && a[2] != '\0') {
            /* 长选项：--name 或 --name=value；无 "=" 且带值时跳过下一 token。 */
            const char *eq = strchr(a, '=');
            if (!eq && long_opt_takes_value(base, a + 2, strlen(a + 2))) {
                if (argv[j + 1]) j++;
            }
            continue;
        }
        if (!endopt && a[0] == '-' && a[1] != '\0') {
            /* 短选项簇：逐字符；带值选项吃掉簇余部（-m0755）或下一 token。 */
            int skip_next = 0;
            for (int k = 1; a[k]; k++) {
                if (short_opt_takes_value(base, a[k])) {
                    if (!a[k + 1]) skip_next = 1;
                    break;
                }
            }
            if (skip_next) j++;
            continue;
        }
        if (n < maxops) ops[n++] = a;
    }
    return n;
}

/* sed -i 文件操作数解析（复审新发现 3 之 3）：旧启发式把 step_operands
 * 的非选项参数一律当文件登记，-e/-f 的表达式/脚本值也混了进来——
 * 表达式是相对路径，txn_path_safe 拒绝后整步被拒（sed -i -e … 形态
 * 实际不可用），-f 脚本文件只读、从不被 -i 改写，快照它也不精确。
 * 此处按 sed 选项语义精确切分，只收集 -i 真正改写的文件：
 *  -e/--expression 的值是表达式，-f/--file 的值是只读脚本，
 *  无 -e/-f 时首个非选项参数是脚本本身；其余非选项参数才是文件。
 * 仍是启发式（不穷举怪异拼写，如 --expression= 后的空值），但行为由
 * tests/selftest_fix20251205b_minor345.c 的 A 组锁定。 */
static int sed_file_operands(char **argv, const char **ops, int maxops, int *inplace_out)
{
    int n = 0, inplace = 0, has_script_opt = 0, endopt = 0, first = 1;
    for (int j = 1; argv[j]; j++) {
        const char *a = argv[j];
        if (!endopt && strcmp(a, "--") == 0) { endopt = 1; continue; }
        if (!endopt && a[0] == '-' && a[1] == '-' && a[2] != '\0') {
            /* 长选项：只有 --expression/--file 带独立参数值 */
            if (strncmp(a, "--in-place", 10) == 0) inplace = 1;
            else if (strcmp(a, "--expression") == 0 || strcmp(a, "--file") == 0) {
                has_script_opt = 1;
                if (argv[j + 1]) j++; /* 跳过表达式/脚本值 */
            } else if (strncmp(a, "--expression=", 13) == 0 ||
                       strncmp(a, "--file=", 7) == 0) {
                has_script_opt = 1;
            }
            continue;
        }
        if (!endopt && a[0] == '-' && a[1] != '\0') {
            /* 短选项簇：i 置位（余下字符是备份后缀）；e/f 吃掉本簇余部
             * 或下一个参数（表达式/脚本）；其余单字母开关无参数。 */
            int skip_next = 0;
            for (int k = 1; a[k]; k++) {
                if (a[k] == 'i') { inplace = 1; break; }
                if (a[k] == 'e' || a[k] == 'f') {
                    has_script_opt = 1;
                    if (!a[k + 1]) skip_next = 1;
                    break;
                }
            }
            if (skip_next) j++;
            continue;
        }
        /* 非选项参数：无 -e/-f 时首个是脚本本身，其余是文件。 */
        if (first && !has_script_opt) { first = 0; continue; }
        first = 0;
        if (n < maxops) ops[n++] = a;
    }
    if (inplace_out) *inplace_out = inplace;
    return n;
}

/* D5-P1-8：mv 的目标值（-t/--target-directory 的值，或无 -t 时的最后一个
 * 操作数）。返回指向 argv 元素的指针（--target-directory= 附加形态的值
 * 在选项 token 内，step_operands 本就跳过，不在操作数之列，无需排除）；
 * 无 -t 且无操作数时返回 NULL。 */
static const char *mv_target_opt_value(char **argv)
{
    if (!argv) return NULL;
    int start = argv_skip_wrappers(argv);
    for (int j = start + 1; argv[j]; j++) {
        const char *tok = argv[j];
        if (strcmp(tok, "--") == 0) break;
        if (tok[0] == '-' && tok[1] == '-' && tok[2] != '\0') {
            if (strncmp(tok, "--target-directory=", 19) == 0) return tok + 19;
            if (strcmp(tok, "--target-directory") == 0) return argv[j + 1];
            continue;
        }
        if (tok[0] == '-' && tok[1] != '\0') {
            for (int k = 1; tok[k]; k++) {
                if (tok[k] == 't') {
                    if (tok[k + 1]) return tok + k + 1;
                    return argv[j + 1];
                }
                /* 带值选项（如 -S）吃掉簇余部：其后的字符是值，不是 -t。 */
                if (short_opt_takes_value("mv", tok[k])) break;
            }
        }
    }
    return NULL;
}

/* D5-P1-8：mv 的源操作数（除目标外的全部操作数）。无 -t 时目标即最后一
 * 个操作数；有 -t 时目标即 -t 的值，其余操作数全是源（-t 的值以指针比对
 * 排除：独立参数形态下它就是 ops 中的同一元素）。返回源个数，dst_out
 * 写目标（无操作数时为 NULL）。 */
static int mv_source_operands(char **argv, const char **srcs, int maxsrcs,
                              const char **dst_out)
{
    const char *ops[32];
    int n = step_operands(argv, ops, 32);
    const char *dst = mv_target_opt_value(argv);
    if (!dst && n > 0) dst = ops[n - 1];
    if (dst_out) *dst_out = dst;
    int m = 0;
    for (int i = 0; i < n; i++) {
        if (dst && ops[i] == dst) continue;
        if (m < maxsrcs) srcs[m++] = ops[i];
    }
    return m;
}

/* D5-P1-8：mv 的源操作数中是否有已存在的目录（lstat 口径，不跟随链接）。
 * 供 step_is_irreversible（排队时标记）与 txn_recursive_op_guard（执行时
 * 按 ROP_PERM 口径做树快照）共用。 */
static int mv_has_dir_source(char **argv)
{
    const char *srcs[32];
    int n = mv_source_operands(argv, srcs, 32, NULL);
    for (int i = 0; i < n; i++) {
        struct stat st;
        if (lstat(srcs[i], &st) == 0 && S_ISDIR(st.st_mode)) return 1;
    }
    return 0;
}

static int run_step_snapshot_guard(struct txn *t, char **argv)
{
    if (!t->snap_dir || !argv || !argv[0]) return 0;
    int start = argv_skip_wrappers(argv);
    if (!argv[start]) return 0;
    char **a = argv + start;
    const char *base = argv_base(a[0]);
    const char *ops[32];
    int n = step_operands(a, ops, 32);

    if (strcmp(base, "mv") == 0 || strcmp(base, "cp") == 0 ||
        strcmp(base, "install") == 0) {
        if (strcmp(base, "install") == 0 &&
            (argv_cluster_has(a, 1, 'd') || argv_has_long(a, 1, "directory"))) {
            /* D4-P0-1：install -d 的操作数全是要建的目录。已存在目录跳过；
             * 尚不存在的登记目录快照（existed=0），回滚时删空目录，
             * 否则 install -d 建出的目录在失败还原后残留。 */
            for (int i = 0; i < n; i++) {
                struct stat st;
                if (lstat(ops[i], &st) == 0) {
                    if (S_ISDIR(st.st_mode)) continue;
                    if (snap_operand(t, ops[i]) != 0) return -2;
                } else if (errno == ENOENT) {
                    if (ensure_dir_snapshot(t, ops[i]) != 0) return -2;
                } else return -2;
            }
            return 0;
        }
        if (n < 2) return 0;
        /* 源逐个登记；目标：已存在普通文件直接登记，已存在目录则登记
         * 目录/源基名（真正的落点），不存在则登记其本身（existed=0）。 */
        const char *dst = ops[n - 1];
        struct stat dstst;
        int dst_is_dir = (stat(dst, &dstst) == 0 && S_ISDIR(dstst.st_mode));
        for (int i = 0; i < n - 1; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        if (dst_is_dir) {
            for (int i = 0; i < n - 1; i++) {
                char *joined = str_fmt("%s/%s", dst, argv_base(ops[i]));
                int rc = snap_operand(t, joined);
                free(joined);
                if (rc != 0) return -2;
            }
        } else if (snap_operand(t, dst) != 0) return -2;
        return 0;
    }
    if (strcmp(base, "rm") == 0) {
        for (int i = 0; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (strcmp(base, "ln") == 0) {
        /* ln [-sf] 目标 链接名：只有"链接名"（最后一个操作数）会被改写/替换；
         * 目标（如 /dev/null）不是被修改的对象，绝不能快照。 */
        if (n >= 2 && snap_operand(t, ops[n - 1]) != 0) return -2;
        return 0;
    }
    if (strcmp(base, "truncate") == 0) {
        /* D4-P0-1：-s/--size 与 -r/--reference 的值已由 step_operands 按
         * 选项语义跳过，剩余操作数全是真正被截断的文件，逐个登记。 */
        for (int i = 0; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (strcmp(base, "tee") == 0 || strcmp(base, "touch") == 0) {
        for (int i = 0; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (strcmp(base, "chmod") == 0 || strcmp(base, "chown") == 0 ||
        strcmp(base, "chgrp") == 0) {
        /* 首个操作数是 mode/属主规格，不是文件 */
        for (int i = 1; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (strcmp(base, "sed") == 0) {
        int inplace = 0;
        const char *files[32];
        int nf = sed_file_operands(argv, files, 32, &inplace);
        if (!inplace) return 0;
        for (int i = 0; i < nf; i++)
            if (snap_operand(t, files[i]) != 0) return -2;
        return 0;
    }
    return 0;
}

/* ---- 账户删除类修复的家目录真实性校验（复审新发现 3 之 4） ----
 * userdel -r / pw userdel -r 的删除面由 passwd 里的家目录字段决定；
 * 伪造家目录指向系统/共享路径时 -r 会扩大删除面。事务层在执行前
 * 按目标 passwd（与检查层同一 RP 前缀来源，见 checks.c pw_load）
 * 解析该用户家目录并校验：须在 /home/ 之下、非系统/共享路径、非
 * 符号链接（含逐段解析后仍在 /home/ 之下）。查不到用户 / 读不到
 * passwd / 家目录不合规一律拒绝执行（返回 -2，调用方回滚本项），
 * 不裸奔。无 -r 的 userdel（如 -f）不删家目录，不在本校验范围。
 * 残余：校验与执行之间的 TOCTOU（家目录被替换）仍可能发生，本校验
 * 只收紧“静态已伪造”的情形；-R/--root/-P/--prefix chroot 形态因
 * 家目录解析口径不适用而直接拒绝。行为由
 * tests/selftest_fix20251205b_minor345.c 的 B 组锁定。 */

/* 家目录是否在 root 之下（root 为逻辑根，如 "/home"）：字面须以
 * root + "/" 开头且其后非空、不得含 "." / ".." / 空分量；存在时须为
 * 目录、非符号链接，且 realpath 之后仍在 root 之下（逐段 symlink
 * 同样拦截）。不存在时只做字面校验（无删除面，userdel -r 无物可删）。
 * 返回 1=通过，0=拒绝。 */
int txn_home_dir_under_root(const char *home, const char *root)
{
    char rbuf[PATH_MAX], hbuf[PATH_MAX];
    size_t rl, hl;
    struct stat lst;
    char resolved[PATH_MAX];
    if (!home || !*home || !root || !*root) return 0;
    if (strlen(root) >= sizeof(rbuf) || strlen(home) >= sizeof(hbuf)) return 0;
    snprintf(rbuf, sizeof(rbuf), "%s", root);
    snprintf(hbuf, sizeof(hbuf), "%s", home);
    rl = strlen(rbuf);
    while (rl > 1 && rbuf[rl - 1] == '/') rbuf[--rl] = '\0';
    hl = strlen(hbuf);
    while (hl > 1 && hbuf[hl - 1] == '/') hbuf[--hl] = '\0';
    if (strncmp(hbuf, rbuf, rl) != 0) return 0;
    if (hbuf[rl] != '/') return 0; /* 须是 root/xxx，不是 rootxxx */
    if (!hbuf[rl + 1]) return 0;   /* 不能就是 root 本身 */
    /* 字面分量不得含 "." / ".." / 空分量（realpath 也会拦；不存在时
     * 只有字面校验，故此处先行拦截）。 */
    {
        const char *comp = hbuf + 1;
        for (;;) {
            const char *end = comp;
            while (*end && *end != '/') end++;
            size_t len = (size_t)(end - comp);
            if (len == 0) return 0; /* 空分量 "//" */
            if ((len == 1 && comp[0] == '.') ||
                (len == 2 && comp[0] == '.' && comp[1] == '.')) return 0;
            if (!*end) break;
            comp = end + 1;
        }
    }
    if (lstat(hbuf, &lst) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 1; /* 不存在：无删除面 */
        return 0;
    }
    if (!S_ISDIR(lst.st_mode)) return 0; /* 含符号链接（lstat 下链接非目录） */
    if (!realpath(hbuf, resolved)) return 0;
    if (strncmp(resolved, rbuf, rl) != 0) return 0;
    if (resolved[rl] != '/') return 0;
    if (!resolved[rl + 1]) return 0;
    return 1;
}

/* 在目标 passwd（RP 前缀，与检查层同一来源）里找用户的家目录字段。
 * 0=找到并写入 home，-1=读不到/无此用户/字段不合规。 */
static int txn_passwd_home(const char *username, char *home, size_t homesz)
{
    const char *root = ccs_audit_root();
    char *pp = (root && *root) ? str_fmt("%s/etc/passwd", root) : xstrdup("/etc/passwd");
    char *content = NULL;
    char *save = NULL;
    char *line;
    int rc = -1;
    if (eng_read(pp, &content, NULL) != 0) { free(pp); return -1; }
    free(pp);
    /* 每行用 ccs_split_colon 保留空字段，恰好 7 段才采信（与 pw_load 同口径）。 */
    for (line = strtok_r(content, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *fields[7];
        if (line[0] == '#' || line[0] == '\0') continue;
        if (ccs_split_colon(line, fields, 7) != 7) continue;
        if (!fields[0][0] || strcmp(fields[0], username) != 0) continue;
        if (!fields[5] || !fields[5][0]) break; /* 家目录字段缺失：拒绝 */
        if (strlen(fields[5]) >= homesz) break;
        snprintf(home, homesz, "%s", fields[5]);
        rc = 0;
        break;
    }
    free(content);
    return rc;
}

/* 账户删除步骤守卫：仅 userdel -r 与 pw userdel -r 触发；返回 0=放行，
 * -2=拒绝执行（调用方按快照防线同口径回滚本项）。t 可为 NULL（自检直调）。 */
int txn_account_delete_guard(struct txn *t, char **argv)
{
    const char *base;
    int is_userdel, is_pw;
    int remove = 0, chroot = 0, endopt = 0;
    const char *user = NULL;
    char home[PATH_MAX];
    const char *root;
    char *phys_home, *phys_root;
    int ok;
    if (!argv || !argv[0]) return 0;
    int start = argv_skip_wrappers(argv); /* D4-S4：sudo userdel -r 同样守卫 */
    if (!argv[start]) return 0;
    char **a = argv + start;
    argv = a;
    base = argv_base(argv[0]);
    is_userdel = strcmp(base, "userdel") == 0;
    is_pw = strcmp(base, "pw") == 0 && argv[1] && strcmp(argv[1], "userdel") == 0;
    if (!is_userdel && !is_pw) return 0;
    for (int j = is_pw ? 2 : 1; argv[j]; j++) {
        const char *a = argv[j];
        if (!endopt && strcmp(a, "--") == 0) { endopt = 1; continue; }
        if (!endopt && is_pw && strcmp(a, "-n") == 0) {
            if (argv[j + 1]) { if (!user) user = argv[j + 1]; j++; }
            continue;
        }
        if (!endopt && a[0] == '-' && a[1] == '-' && a[2] != '\0') {
            if (strcmp(a, "--remove") == 0) remove = 1;
            else if (strcmp(a, "--root") == 0 || strncmp(a, "--root=", 7) == 0 ||
                     strcmp(a, "--prefix") == 0 || strncmp(a, "--prefix=", 9) == 0)
                chroot = 1;
            continue;
        }
        if (!endopt && a[0] == '-' && a[1] != '\0') {
            for (int k = 1; a[k]; k++) {
                if (a[k] == 'r') remove = 1;
                else if (a[k] == 'R' || a[k] == 'P') chroot = 1;
            }
            continue;
        }
        if (!user) user = a;
    }
    if (!remove) return 0; /* 无 -r：不删家目录，不在本校验范围 */
    if (chroot) {
        logf_(t, "  [account-guard] userdel -r 带 -R/--root/-P/--prefix，家目录解析口径不适用，拒绝执行\n");
        return -2;
    }
    if (!user || !*user) {
        logf_(t, "  [account-guard] userdel -r 缺用户名，拒绝执行\n");
        return -2;
    }
    if (txn_passwd_home(user, home, sizeof(home)) != 0) {
        logf_(t, "  [account-guard] 用户 %s 在目标 passwd 里查不到家目录，拒绝执行 userdel -r\n", user);
        return -2;
    }
    /* 物理路径：RP 前缀下的家目录与家目录根（生产无前缀时即本身）。 */
    root = ccs_audit_root();
    phys_home = (root && *root) ? str_fmt("%s%s", root, home) : xstrdup(home);
    phys_root = (root && *root) ? str_fmt("%s/home", root) : xstrdup("/home");
    ok = txn_home_dir_under_root(phys_home, phys_root);
    free(phys_home);
    free(phys_root);
    if (!ok) {
        logf_(t, "  [account-guard] 用户 %s 的家目录 %s 不在 /home/ 之下或为符号链接/系统路径，拒绝执行 userdel -r\n",
              user, home);
        return -2;
    }
    return 0;
}

/* ---- M2（2026-12-06 深度审查）：递归操作确认门 + 受限目录树快照 ----
 * 背景：文件级快照只登记单个文件（snapshot_into 拒目录、snap_operand
 * 跳过目录），rm -rf 删掉的目录树此前不在本项失败还原与整轮 undo 的
 * 覆盖内；且隔离关闭时递归删除可直接执行，只差一行日志标注。
 *
 * 确认门（双重门，缺任一即拒绝执行，不只做日志标注）：
 *   1. 配置 [core] allow_recursive_delete = true（schema 白名单键，
 *      缺省 false）；
 *   2. 本次运行显式传 --confirm-recursive-delete（main.c 置位，见下）。
 * 门只在隔离关闭（[core] quarantine_enabled=false）时对递归删除起作用：
 * 隔离开启时删除在排队侧已优先走隔离（checks_v1.c queue_recursive_delete）。
 * D4-P1-5：递归权限修改（ROP_PERM）与 find -exec（ROP_FIND_EXEC）没有
 * 隔离等价物，即使隔离开启也做受限目录树快照（失败即拒绝执行），不再
 * 一刀切放行；隔离关闭时它们仍须过双确认门（既有行为）。
 *
 * 目录树快照（双确认通过后才执行递归操作前做；隔离开启时 ROP_PERM /
 * ROP_FIND_EXEC 同样做）：
 *   - 只登记常规文件与符号链接本身（内容/链接目标走既有 snapshot_into，
 *     与单文件快照同一条还原路径：本项失败还原与整轮 undo 共用）；
 *   - 目录自身也登记（D4-P2-26）：mode/uid/gid 进快照（manifest D 记录），
 *     还原时恢复目录元数据，不再只按 0755 重建；
 *   - 不跟随符号链接（lstat 口径）、不跨挂载点（与 find -xdev 同口径）、
 *     递归深度上限 32；
 *   - 上限：512 个文件、总计 32 MiB（链接目标内容计入总账）；任一超限或
 *     遍历/登记失败即整体拒绝执行（返回 -2），不做部分快照后执行，
 *     绝不无界备份用户目录；
 *   - 设备/管道/套接字等节点跳过不登记（内容快照无法还原这类节点）。
 *
 * 覆盖点：exec_chain 是全部 argv 步骤的唯一执行入口（V_RUN/V_RUN_REQ/
 * V_VALIDATE 均走这里），门放在此处即统一覆盖 rm -rf / chmod -R /
 * chown -R / chgrp -R / cp -r / find -exec / userdel -r。
 * D5-P1-8：mv 目录源同样整树移动（无 -r 标志但语义等价），按 ROP_PERM
 * 口径做受限目录树快照；文件 mv 不变（仍走单文件快照防线）。
 * 文案：本门所有面向用户的报错/日志用“文件级快照”“本项失败还原”等准确
 * 表述，不用“事务回滚”旧词。 */

#define TXN_TREE_SNAP_MAX_FILES 512
#define TXN_TREE_SNAP_MAX_DIRS 512 /* C-P2-2：目录本身计数上限 */
#define TXN_TREE_SNAP_MAX_BYTES (32u * 1024u * 1024u)
#define TXN_TREE_SNAP_MAX_DEPTH 32

static int g_recursive_delete_confirmed = 0;

void txn_set_recursive_delete_confirmed(int confirmed)
{
    g_recursive_delete_confirmed = confirmed != 0;
}

int txn_recursive_delete_confirmed(void)
{
    return g_recursive_delete_confirmed;
}

/* 递归操作分类：0=非递归；1=递归删除；2=递归权限修改/递归树复制；
 * 3=find -exec。选项簇展开（D4-P1-4）：短选项逐字符拆（-fr 含 r 即递归，
 * -rfv/-vrf/-Rv/-RH 都认），长选项精确匹配；find 增加 -execdir/-ok/
 * -okdir/-delete/-fls；包装前缀（sudo/env/busybox）先剥掉（D4-S4）。
 * cp -r 归为 ROP_PERM：它不是权限修改，但其目标树与 chmod -R 同样需要
 * 受限目录树快照才有还原覆盖（目录操作数此前被 snap_operand 跳过），
 * 门内按 ROP_PERM 的首操作数口径处理（源不登记、目标树登记）。
 * D5-P1-8：mv 目录源同样整树移动（无 -r 标志但语义等价），按 ROP_PERM
 * 口径做受限目录树快照；recursive_op_kind 是纯 argv 判定、无法 stat，
 * 故不返回 ROP_MV_DIR，由 txn_recursive_op_guard 另行判定（见下）。
 * 与 step_is_irreversible 同一 argv 启发式口径。 */
enum recursive_op_kind { ROP_NONE = 0, ROP_RM = 1, ROP_PERM = 2, ROP_FIND_EXEC = 3, ROP_MV_DIR = 4 };

static int recursive_op_kind(char **argv)
{
    if (!argv) return ROP_NONE;
    int start = argv_skip_wrappers(argv);
    if (!argv[start]) return ROP_NONE;
    char **a = argv + start;
    const char *base = argv_base(a[0]);
    if (strcmp(base, "rm") == 0)
        return (argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "recursive"))
               ? ROP_RM : ROP_NONE;
    if (strcmp(base, "userdel") == 0)
        return (argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "remove"))
               ? ROP_RM : ROP_NONE;
    if (strcmp(base, "chmod") == 0 || strcmp(base, "chown") == 0 ||
        strcmp(base, "chgrp") == 0)
        return (argv_cluster_has(a, 1, 'R') || argv_has_long(a, 1, "recursive"))
               ? ROP_PERM : ROP_NONE;
    if (strcmp(base, "cp") == 0)
        return (argv_cluster_has(a, 1, 'r') || argv_cluster_has(a, 1, 'R') ||
                argv_has_long(a, 1, "recursive"))
               ? ROP_PERM : ROP_NONE;
    if (strcmp(base, "find") == 0) {
        for (int j = 1; a[j]; j++) {
            if (strcmp(a[j], "-exec") == 0 || strcmp(a[j], "-execdir") == 0 ||
                strcmp(a[j], "-ok") == 0 || strcmp(a[j], "-okdir") == 0 ||
                strcmp(a[j], "-delete") == 0 || strcmp(a[j], "-fls") == 0)
                return ROP_FIND_EXEC;
        }
        return ROP_NONE;
    }
    return ROP_NONE;
}

struct tree_snap_acc {
    size_t nfiles;
    size_t ndirs; /* C-P2-2：空目录树同样受限 */
    uint64_t nbytes;
};

static int tree_snap_one(struct txn *t, const char *path, const struct stat *st,
                         struct tree_snap_acc *acc)
{
    if (S_ISLNK(st->st_mode)) {
        if (acc->nfiles + 1 > TXN_TREE_SNAP_MAX_FILES) return -1;
        /* D4-P2-26：链接分支把解析后目标文件大小计入 nbytes（悬空链接计 0），
         * 否则经链接可绕过 32 MiB 总预算。 */
        struct stat tst;
        if (stat(path, &tst) == 0 && S_ISREG(tst.st_mode)) {
            if (acc->nbytes + (uint64_t)tst.st_size > TXN_TREE_SNAP_MAX_BYTES) return -1;
            acc->nbytes += (uint64_t)tst.st_size;
        }
        acc->nfiles++;
        return ensure_snapshots(t, path);
    }
    if (S_ISREG(st->st_mode)) {
        if (acc->nfiles + 1 > TXN_TREE_SNAP_MAX_FILES) return -1;
        if (acc->nbytes + (uint64_t)st->st_size > TXN_TREE_SNAP_MAX_BYTES) return -1;
        acc->nfiles++;
        acc->nbytes += (uint64_t)st->st_size;
        return ensure_snapshots(t, path);
    }
    return 0; /* 设备/管道/套接字等：跳过不登记 */
}

static int txn_dir_tree_snapshot_walk(struct txn *t, const char *dir, dev_t root_dev,
                                      int depth, struct tree_snap_acc *acc)
{
    if (depth > TXN_TREE_SNAP_MAX_DEPTH) return -1;
    if (++acc->ndirs > TXN_TREE_SNAP_MAX_DIRS) return -1; /* C-P2-2 */
    /* D4-P2-26：目录自身 mode/uid/gid 登记进快照（还原时恢复目录元数据），
     * 失败即整体拒绝执行。 */
    if (ensure_dir_snapshot(t, dir) != 0) return -1;
    DIR *d = opendir(dir);
    if (!d) return -1;
    int rc = 0;
    struct dirent *de;
    while (rc == 0 && (de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *child = str_fmt("%s/%s", dir, de->d_name);
        if (!child || strlen(child) >= CCS_TXN_PATH_MAX) { free(child); rc = -1; break; }
        struct stat st;
        if (lstat(child, &st) != 0) { free(child); rc = -1; break; }
        if (st.st_dev != root_dev) { free(child); continue; } /* 不跨挂载点 */
        if (S_ISDIR(st.st_mode))
            rc = txn_dir_tree_snapshot_walk(t, child, root_dev, depth + 1, acc);
        else
            rc = tree_snap_one(t, child, &st, acc);
        free(child);
    }
    closedir(d);
    return rc;
}

/* 对 path（须为目录）做受限目录树快照；非目录/不存在返回 0（单文件操作数
 * 走既有快照防线）。超限/遍历失败返回 -1，调用方拒绝执行。 */
static int txn_dir_tree_snapshot(struct txn *t, const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return 0; /* 不存在：无物可快照 */
    if (!S_ISDIR(st.st_mode)) return 0;
    struct tree_snap_acc acc;
    memset(&acc, 0, sizeof(acc));
    return txn_dir_tree_snapshot_walk(t, path, st.st_dev, 0, &acc);
}

/* D4-S6：find 的全部根。find 语法为 find [前置选项] [根...] [表达式]：
 * 前置选项 -H/-L/-P（开关）、-D（带值）、-Olevel（附加形态）先跳过，
 * 随后连续的非选项参数全是根，直到首个表达式主词（以 '-' 或 '(' 或
 * '!' 开头）。旧实现只取 argv[1]，多根 find 只快照第一个根。 */
static int find_roots(char **argv, const char **roots, int maxroots)
{
    int n = 0, j = 1;
    while (argv[j]) {
        const char *a = argv[j];
        if (strcmp(a, "-H") == 0 || strcmp(a, "-L") == 0 || strcmp(a, "-P") == 0) {
            j++;
            continue;
        }
        if (strcmp(a, "-D") == 0) { j += argv[j + 1] ? 2 : 1; continue; }
        if (a[0] == '-' && a[1] == 'O') { j++; continue; } /* -Olevel 附加形态 */
        if (a[0] == '-' || strcmp(a, "(") == 0 || strcmp(a, "!") == 0) break;
        if (n < maxroots) roots[n++] = a;
        j++;
    }
    return n;
}

/* 对递归操作的目录操作数做受限目录树快照（P1-5/P2-26 的共享尾巴）。
 * kind 决定首操作数口径：ROP_PERM 的首个操作数是模式/属主规格（chmod/
 * chown/chgrp）或源路径（cp -r，源不改、不登记），跳过；ROP_FIND_EXEC
 * 用 find_roots 取全部根；ROP_MV_DIR（D5-P1-8）取 mv 的源操作数（除目标
 * 外，含 -t 形态），目标不登记（它只是落点，run_step_snapshot_guard 另行
 * 登记 N 占位）。任一根快照失败/超限即返回 -2。 */
static int recursive_op_tree_snapshot(struct txn *t, char **argv, int kind)
{
    const char *ops[32];
    const char **op = ops;
    int nops = 0;
    if (kind == ROP_FIND_EXEC) {
        nops = find_roots(argv, ops, 32);
    } else if (kind == ROP_MV_DIR) {
        nops = mv_source_operands(argv, ops, 32, NULL);
    } else {
        nops = step_operands(argv, ops, 32);
        if (kind == ROP_PERM && nops > 0) {
            op++;
            nops--;
        }
    }
    const char *base = argv_base(argv[0]);
    for (int i = 0; i < nops; i++) {
        if (txn_dir_tree_snapshot(t, op[i]) != 0) {
            logf_(t, "  [recursive-guard] 目录树快照失败或超限（上限 %d 个文件、%d 个目录、共 %u MiB），"
                  "拒绝执行递归操作 %s：%s\n",
                  TXN_TREE_SNAP_MAX_FILES, TXN_TREE_SNAP_MAX_DIRS,
                  TXN_TREE_SNAP_MAX_BYTES / (1024u * 1024u),
                  base, op[i]);
            return -2;
        }
    }
    return 0;
}

/* 递归操作确认门：exec_chain 执行任意 argv 步骤前调用。返回 0=放行，
 * -2=拒绝执行（调用方中止本项并按文件级快照还原本项已执行部分）。
 * D5-P1-8：mv 目录源按 ROP_PERM 口径进门（与 cp -r 对齐）。 */
static int txn_recursive_op_guard(struct txn *t, char **argv)
{
    int kind = recursive_op_kind(argv);
    int start = argv_skip_wrappers(argv);
    char **a = argv + start;
    /* 空 argv（只剩包装前缀）时 a[0] 为 NULL：argv_base(NULL) 会解引用，
     * 故先给空串占位；此时 kind 必为 ROP_NONE，下行即早返。 */
    const char *base = a[0] ? argv_base(a[0]) : "";
    if (kind == ROP_NONE && a[0] && strcmp(base, "mv") == 0 && mv_has_dir_source(a))
        kind = ROP_MV_DIR;
    if (kind == ROP_NONE) return 0;
    if (cfg_get_bool("core", "quarantine_enabled", 1)) {
        /* D4-P1-5：隔离开启时排队侧删除走隔离，但直接 argv 递归删除/权限修改
         * 与 find -exec 没有隔离等价物——即使隔离开启也做受限目录树
         * 快照（文件模式/属主 + 目录自身元数据进快照），失败即拒绝执行。
         * D5-P1-8：mv 目录源同样没有隔离等价物，与 ROP_PERM 同口径。 */
        /* P2-34：静态串分支删除后，argv rm -rf 是唯一递归删除入口；
         * 它不经过排队侧隔离改道（queue_recursive_delete），故隔离
         * 开启时同样补受限目录树快照（原静态分支的口径），否则
         * 直接 argv rm -rf 会在无快照、无隔离下真删且不可回滚。 */
        if (recursive_op_tree_snapshot(t, a, kind) != 0) return -2;
        logf_(t, "  [recursive-guard] 隔离开启，为 %s 的目录操作数建立受限文件级快照后执行\n",
              base);
        return 0;
    }
    if (!cfg_get_bool("core", "allow_recursive_delete", 0) ||
        !txn_recursive_delete_confirmed()) {
        logf_(t, "  [recursive-guard] 隔离已关闭，拒绝执行递归操作 %s："
              "须同时满足配置 [core] allow_recursive_delete=true 与本次运行"
              "显式 --confirm-recursive-delete（缺任一即拒绝，未执行，未修改）\n",
              base);
        return -2;
    }
    /* 双确认通过：对目录操作数做受限目录树快照。 */
    if (recursive_op_tree_snapshot(t, a, kind) != 0) return -2;
    logf_(t, "  [recursive-guard] 隔离已关闭但双重确认齐全，为 %s 的目录操作数建立受限文件级快照后执行\n",
          base);
    return 0;
}

/* 自检钩子（仅测试用）：递归操作分类与受限目录树快照的直接入口。 */
int txn_test_recursive_op_kind(char **argv) { return recursive_op_kind(argv); }
int txn_test_dir_tree_snapshot(struct txn *t, const char *path)
{
    return txn_dir_tree_snapshot(t, path);
}
/* 自检钩子（仅测试用）：快照防线与不可回滚判定的直接入口（D4-P0-1/S4）。 */
int txn_test_run_step_guard(struct txn *t, char **argv)
{
    return run_step_snapshot_guard(t, argv);
}
int txn_test_step_irreversible(char **argv) { return step_is_irreversible(argv); }
/* 自检钩子（仅测试用）：递归操作确认门的直接入口（D5-P1-8，mv 目录源）。 */
int txn_test_recursive_op_guard(struct txn *t, char **argv)
{
    return txn_recursive_op_guard(t, argv);
}
/* 自检钩子（仅测试用）：SVC 逆向决策的直接入口（D4-P2-23）。
 * out0/out1 为逆向操作（EngSvcOp 值，无逆向时不写），返回逆向步数。 */
int txn_test_svc_inverse_ops(int op, int prev_active, int prev_enabled,
                             int *out0, int *out1)
{
    EngSvcOp inv[2];
    int n = svc_inverse_ops((EngSvcOp)op, prev_active, prev_enabled,
                            -1, 1, inv);
    if (n > 0 && out0) *out0 = (int)inv[0];
    if (n > 1 && out1) *out1 = (int)inv[1];
    return n;
}

/* B-P2-4 自检钩子：带 prev_masked/mask_native 的逆向决策。 */
int txn_test_svc_inverse_ops_masked(int op, int prev_active, int prev_enabled,
                                    int prev_masked, int mask_native,
                                    int *out0, int *out1)
{
    EngSvcOp inv[2];
    int n = svc_inverse_ops((EngSvcOp)op, prev_active, prev_enabled,
                            prev_masked, mask_native, inv);
    if (n > 0 && out0) *out0 = (int)inv[0];
    if (n > 1 && out1) *out1 = (int)inv[1];
    return n;
}

/* 步骤链求值：TRY_NEXT 的下一步是本步的备选（本步成功则跳过备选）。 */
static int exec_chain(struct txn *t, struct action *a, int i, int *next)
{
    struct step_store *s = &a->steps[i];
    if (txn_recursive_op_guard(t, s->argv) != 0) {
        logf_(t, "  [recursive-guard] %s 的递归操作未通过确认门，拒绝执行并按文件级快照还原本项\n",
              s->argv && s->argv[0] ? s->argv[0] : "?");
        return -2;
    }
    if (run_step_snapshot_guard(t, s->argv) != 0) {
        logf_(t, "  [run-guard] %s 的文件操作数快照登记失败，拒绝执行并还原本项\n",
              s->argv && s->argv[0] ? s->argv[0] : "?");
        return -2;
    }
    if (txn_account_delete_guard(t, s->argv) != 0) {
        logf_(t, "  [account-guard] %s 的账户删除步骤未通过家目录校验，拒绝执行并还原本项\n",
              s->argv && s->argv[0] ? s->argv[0] : "?");
        return -2;
    }
    EngResult r = eng_shell_argv_stdin((const char **)s->argv, s->stdin_data);
    int rc = r.rc;
    if (rc != 0 && r.err && *r.err)
        logf_(t, "  [step] %s 退出码 %d：%s", s->argv && s->argv[0] ? s->argv[0] : "?", rc, r.err);
    eng_result_free(&r);
    if (rc == 0) {
        *next = (s->onfail == ONFAIL_TRY_NEXT && i + 1 < a->nsteps) ? i + 2 : i + 1;
        return 0;
    }
    if (s->onfail == ONFAIL_CONTINUE) { *next = i + 1; return 0; }
    if (s->onfail == ONFAIL_TRY_NEXT && i + 1 < a->nsteps)
        return exec_chain(t, a, i + 1, next);
    return -1;
}

static int exec_steps(struct txn *t, struct action *a)
{
    int i = 0;
    while (i < a->nsteps) {
        int next = i + 1;
        int rc = exec_chain(t, a, i, &next);
        if (rc != 0) return rc; /* -2（快照防线）原样上传，由动词层决定回滚 */
        i = next;
    }
    return 0;
}

static int exec_exec_verb(struct txn *t, struct action *a)
{
    /* P2-34：只有 argv 步骤形态（静态串分支已删）。 */
    return exec_steps(t, a);
}

/* P1-17（deep9）：隔离前登记 manifest Q 记录（整棵树逐节点：
 * 文件内容哈希 / 链接目标+哈希 / 目录与其它类型元数据），undo 时
 * 隔离物必须有 Q 登记且校验通过才还原，未登记默认不还原。
 * 登记失败（超限/读不到/manifest 写失败）即隔离失败，绝不先移
 * 走再补登记。上限：10000 节点、深度 32（fail-closed）。 */
#define TXN_QUARANTINE_MAX_NODES 10000
#define TXN_QUARANTINE_MAX_DEPTH 32

static int quarantine_hash_file(const char *path, char hex[65])
{
#ifndef _WIN32
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = ccs_sha256_fd_hex(fd, hex);
    close(fd);
    return rc;
#else
    if (ccs_win_is_reparse_point(path) == 1) return -1;
    char *data = NULL;
    size_t len = 0;
    if (eng_read(path, &data, &len) != 0) return -1;
    ccs_sha256_hex_mem(data, len, hex);
    free(data);
    return 0;
#endif
}

static int quarantine_register_rec(struct txn *t, const char *path,
                                   int depth, int *nodes);
static int quarantine_register_rec_impl(struct txn *t, const char *path,
                                   int depth, int *nodes)
{
    if (depth > TXN_QUARANTINE_MAX_DEPTH) return -1;
    if (++*nodes > TXN_QUARANTINE_MAX_NODES) return -1;
    if (!txn_path_safe(path)) return -1;
    if (txn_snapset_contains(&t->round->snapset, 1, path))
        return 0; /* 已登记（同轮重复隔离同一路径由 dst 存在检查拦截） */
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    struct snap_entry e;
    memset(&e, 0, sizeof(e));
    e.path = xstrdup(path);
    e.existed = 1;
    e.is_quarantine = 1;
    e.mode = st.st_mode & 07777;
    e.have_owner = 1;
    e.uid = st.st_uid;
    e.gid = st.st_gid;
    e.have_mtime = 1; /* C-P2-4 */
    e.mtime_sec = (long long)st.st_mtime;
#ifndef _WIN32
    e.mtime_nsec = st.st_mtim.tv_nsec;
#endif
    e.nlink = (unsigned long)st.st_nlink;
    if (S_ISLNK(st.st_mode)) {
        e.qkind = 'l';
        e.is_link = 1;
        char lb[CCS_TXN_PATH_MAX];
        ssize_t rd = readlink(path, lb, sizeof(lb) - 1);
        if (rd < 0 || rd == (ssize_t)(sizeof(lb) - 1)) { free(e.path); return -1; }
        lb[rd] = '\0';
        if (link_target_has_ctrl(lb)) { free(e.path); return -1; }
        e.link_target = xstrdup(lb);
        ccs_sha256_hex_mem(lb, strlen(lb), e.sha256);
        e.have_sha = 1;
    } else if (S_ISREG(st.st_mode)) {
        e.qkind = 'f';
        if (quarantine_hash_file(path, e.sha256) != 0) { free(e.path); return -1; }
        e.have_sha = 1;
    } else if (S_ISDIR(st.st_mode)) {
        e.qkind = 'd';
        e.is_dir = 1;
    } else {
        e.qkind = 'o';
    }
    snapvec_push(&t->round->snaps, &t->round->nsnaps,
                 &t->round->capsnaps, &e);
    txn_snapset_add(&t->round->snapset, 1, path); /* C-P2-2 */
    if (round_manifest_append(t->round,
                              &t->round->snaps[t->round->nsnaps - 1]) != 0)
        return -1;
    if (e.qkind == 'd') {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(path, &names, &nn) != 0) return -1;
        int rc = 0;
        for (size_t i = 0; i < nn && rc == 0; i++) {
            char *child = str_fmt("%s/%s", path, names[i]);
            rc = quarantine_register_rec(t, child, depth + 1, nodes);
            free(child);
        }
        eng_listdir_free(names, nn);
        return rc;
    }
    return 0;
}

/* C-P1-1：隔离登记入口规范化（子路径由规范父路径拼接，恒规范）。 */
static int quarantine_register_rec(struct txn *t, const char *path,
                                   int depth, int *nodes)
{
    char *np = path ? normalize_abs_path(path) : NULL;
    if (!np) return -1;
    int rc = quarantine_register_rec_impl(t, np, depth, nodes);
    free(np);
    return rc;
}

static int exec_quarantine(struct txn *t, struct action *a)
{
    if (!t->round || !t->round->backup_dir) return -1;
    {   /* C-P1-1：隔离目标规范化后再校验/移动 */
        char *np = normalize_abs_path(a->path);
        free(a->path);
        a->path = np;
    }
    if (!txn_path_safe(a->path)) return -1;
    char *qdir = str_fmt("%s/quarantine", t->round->backup_dir);
    char *dst = mirror_path(qdir, a->path);
    free(qdir);
    /* 隔离目标已存在即拒绝（不覆盖已有隔离物；同路径二次隔离
     * 须先 undo 或换备份目录）。 */
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0) {
        logf_(t, "  [quarantine] 拒绝：隔离目标已存在 %s\n", dst);
        free(dst);
        return -1;
    }
    /* P1-17：先登记 Q（manifest 校验依据），登记失败不移动。 */
    int nodes = 0;
    if (quarantine_register_rec(t, a->path, 0, &nodes) != 0) {
        logf_(t, "  [quarantine] 拒绝：隔离登记失败（超限/不可读/manifest）%s\n",
              a->path);
        free(dst);
        return -1;
    }
    char *dir = xstrdup(dst);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0700); }
    free(dir);
    int rc = 0;
    if (rename(a->path, dst) != 0) {
        if (move_file_preserving(a->path, dst) != 0) rc = -1;
    }
    free(dst);
    return rc;
}

static int exec_pkg_install(struct txn *t, struct action *a)
{
    if (!(a->local_deb_dir && *a->local_deb_dir))
        return eng_pkg_install((const char *const *)a->pkgs, a->npkgs) == 0 ? 0 : -1;

    /* 设计语义：离线模式不是“安装目录里全部 .deb”，而是
     * FS_WRITE 本地 source → 定向 apt-get update → 只安装请求的 pkgs。 */
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return -1;
    const char *src = "/etc/apt/sources.list.d/ccs-audit-offline.list";
    char *content = str_fmt("deb [trusted=yes] file:%s ./\n", a->local_deb_dir);
    char *dir = xstrdup(src);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    if (ensure_snapshots(t, src) != 0 || atomic_write(src, content, strlen(content)) != 0) {
        free(content);
        return -1;
    }
    free(content);

    char *srcopt = str_fmt("Dir::Etc::sourcelist=%s", src);
    const char *uargv[] = {
        "apt-get", "update", "-o", srcopt,
        "-o", "Dir::Etc::sourceparts=-",
        "-o", "APT::Get::List-Cleanup=0",
        "-o", "DPkg::Lock::Timeout=180", NULL
    };
    EngResult ur = eng_shell_argv((const char **)uargv);
    int ok = ur.rc == 0;
    if (!ok && ur.err && *ur.err) logf_(t, "  [pkg] 定向 update 失败：%s\n", ur.err);
    eng_result_free(&ur);
    free(srcopt);
    if (!ok) return -1;

    const char **iargv = xmalloc((size_t)(a->npkgs + 11) * sizeof(char *));
    size_t ai = 0;
    iargv[ai++] = "apt-get"; iargv[ai++] = "install"; iargv[ai++] = "-y"; iargv[ai++] = "-q";
    iargv[ai++] = "-o"; iargv[ai++] = "DPkg::Lock::Timeout=180";
    iargv[ai++] = "-o"; iargv[ai++] = "Dpkg::Options::=--force-confdef";
    iargv[ai++] = "-o"; iargv[ai++] = "Dpkg::Options::=--force-confold";
    for (int i = 0; i < a->npkgs; i++) iargv[ai++] = a->pkgs[i];
    iargv[ai] = NULL;
    EngResult ir = eng_shell_argv((const char **)iargv);
    ok = ir.rc == 0;
    if (!ok && ir.err && *ir.err) logf_(t, "  [pkg] install 失败：%s\n", ir.err);
    eng_result_free(&ir);
    free(iargv);
    return ok ? 0 : -1;
}

static int exec_action(struct txn *t, struct action *a)
{
    switch (a->verb) {
    case V_FS_SET: case V_FS_APPEND: case V_FS_WRITE: case V_FS_COMMENT:
    case V_FS_INSERT_BEFORE: case V_FS_INSERT_AFTER: case V_FS_BUMP_SUCCESS:
    case V_FS_STRIP_TOKEN: case V_FS_TOKEN_APPEND:
        return exec_fs(t, a);
    case V_RUN: {
        int rc = exec_exec_verb(t, a);
        if (rc == -2) return -1; /* 快照防线失败：中止本项并回滚（见 run_step_snapshot_guard） */
        if (rc != 0) logf_(t, "  [RUN] 失败（非必需动作，继续）\n");
        return 0; /* RUN 失败不中止本项 */
    }
    case V_RUN_REQ:
    case V_VALIDATE:
        return exec_exec_verb(t, a);
    case V_QUARANTINE:
        return exec_quarantine(t, a);
    case V_PKG_INSTALL:
        return exec_pkg_install(t, a);
    case V_SVC: {
        /* 变更类操作执行前记录原状态，供本项失败回滚时逆向恢复。
         * 查询失败（单元不存在等）不阻塞修复本身，记为未知（负值）。
         * D4-P2-23：ENABLE / START / UNMASK 同样记录原状态（此前只记
         * DISABLE / MASK / STOP / KILL / RELOAD，回滚只有半边）。 */
        if (!a->have_svc_prev &&
            (a->svc_op == ENGSVC_DISABLE || a->svc_op == ENGSVC_MASK ||
             a->svc_op == ENGSVC_STOP || a->svc_op == ENGSVC_KILL ||
             a->svc_op == ENGSVC_RELOAD || a->svc_op == ENGSVC_ENABLE ||
             a->svc_op == ENGSVC_START || a->svc_op == ENGSVC_UNMASK)) {
            EngResult d1 = {0, NULL, NULL}, d2 = {0, NULL, NULL},
                      d3 = {0, NULL, NULL};
            a->svc_prev_active = eng_service(ENGSVC_IS_ACTIVE, a->unit, &d1);
            a->svc_prev_enabled = eng_service(ENGSVC_IS_ENABLED, a->unit, &d2);
            a->svc_prev_masked = eng_service(ENGSVC_IS_MASKED, a->unit, &d3);
            eng_result_free(&d1);
            eng_result_free(&d2);
            eng_result_free(&d3);
            a->have_svc_prev = 1;
        }
        EngResult diag = {0, NULL, NULL};
        int rc = eng_service(a->svc_op, a->unit, &diag);
        if (rc < 0) {
            if (diag.err) logf_(t, "  [SVC] %s\n", diag.err);
            eng_result_free(&diag);
            return -1;
        }
        eng_result_free(&diag);
        return 0;
    }
    case V_FW:
        return eng_fw_rule(a->fw_op, a->rule) == 0 ? 0 : -1;
    }
    return -1;
}

int txn_commit(struct txn *t)
{
    if (!t) return 1;
    if (t->dry_run) {
        /* dry-run 只列动作不改系统 */
        for (int i = 0; i < t->nacts; i++) {
            char *d = action_desc(&t->acts[i]);
            logf_(t, "  [dry-run] %s\n", d);
            free(d);
        }
        return 0;
    }
    for (int i = 0; i <= t->nacts; i++) {
        if (eng_interrupted() ||
            txn_fault_at("CCS_TXN_TEST_INTERRUPT_AT", i)) { /* P2-37 */
            logf_(t, "[%s] 收到中断信号，还原本项修改（快照保留可 undo）\n", t->item_id);
            /* A10：中断 + 回滚成功 = 2，中断 + 回滚未完全成功 = 4。 */
            int bad = rollback_item(t);
            finish_rollback(t, bad);
            return bad ? 4 : 2;
        }
        if (i > 0 && txn_fault_at("CCS_TXN_TEST_FAIL_ACTION_AT", i)) {
            logf_(t, "[%s] 动作失败（故障注入），还原本项修改\n", t->item_id);
            int bad = rollback_item(t);
            finish_rollback(t, bad);
            return bad ? 3 : 1;
        }
        if (i == t->nacts) break;
        struct action *a = &t->acts[i];
        char *d = action_desc(a);
        logf_(t, "[%s] %s\n", t->item_id, d);
        free(d);
        if (exec_action(t, a) != 0) {
            /* RUN_REQ 语义：停本项 + 回滚本项（前序项成果不受影响） */
            logf_(t, "[%s] 动作失败，还原本项修改\n", t->item_id);
            /* A10：动作失败 + 回滚成功 = 1，动作失败 + 回滚未完全成功 = 3。 */
            int bad = rollback_item(t);
            finish_rollback(t, bad);
            return bad ? 3 : 1;
        }
    }
    if (t->snap_dir) rm_rf(t->snap_dir);
    return 0;
}

/* ---------- undo ---------- */
struct undo_entry {
    char *path;
    int existed, is_link, is_dir;
    char *link_target;
    mode_t mode;
    int have_owner;
    uid_t uid;
    gid_t gid;
    char sha256[65]; /* S：镜像内容哈希；L：目标内容哈希，悬空链接为 "-" */
    int have_sha;    /* sha256 字段是否有效（"-" 时为 0） */
    int is_quarantine; /* P1-17：Q 隔离登记 */
    char qkind;        /* Q 类型 f/l/d/o */
    int have_mtime;    /* C-P2-4：扩展字段（旧 manifest 无此字段） */
    long long mtime_sec;
    long mtime_nsec;
    unsigned long nlink;
};

/* C-P2-2（deep10）：undo 条目哈希索引（路径+Q标记 -> 条目下标）。
 * undo_find_quarantine 旧实现对每个隔离文件线性扫全部条目
 * （隔离树文件数 x 条目数二次）；txn_undo 解析后建索引，
 * 查询 O(1) 摊还。单线程静态索引，txn_undo 出口释放。 */
struct undo_index_slot { char *key; int idx; };
static struct undo_index_slot *g_undo_index = NULL;
static size_t g_undo_index_cap = 0;
static const struct undo_entry *g_undo_index_ents = NULL;
static unsigned long undo_index_hash(const char *s)
{
    unsigned long h = 5381;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++)
        h = h * 33 + *q;
    return h;
}
static void undo_index_build(const struct undo_entry *ents, int nents)
{
    size_t cap = 64;
    while (cap < (size_t)(nents > 0 ? nents : 1) * 2) cap *= 2;
    g_undo_index = xmalloc(cap * sizeof(*g_undo_index));
    memset(g_undo_index, 0, cap * sizeof(*g_undo_index));
    g_undo_index_cap = cap;
    g_undo_index_ents = ents;
    for (int i = 0; i < nents; i++) {
        char *key = str_fmt("%c\t%s", ents[i].is_quarantine ? 'Q' : 'S',
                            ents[i].path);
        size_t j = undo_index_hash(key) & (cap - 1);
        while (g_undo_index[j].key) j = (j + 1) & (cap - 1);
        g_undo_index[j].key = key;
        g_undo_index[j].idx = i;
    }
}
static void undo_index_clear(void)
{
    for (size_t i = 0; i < g_undo_index_cap; i++)
        free(g_undo_index[i].key);
    free(g_undo_index);
    g_undo_index = NULL;
    g_undo_index_cap = 0;
    g_undo_index_ents = NULL;
}
static const struct undo_entry *undo_index_find(
    const struct undo_entry *ents, int nents, const char *path, int is_q)
{
    if (g_undo_index && g_undo_index_ents == ents) {
        char *key = str_fmt("%c\t%s", is_q ? 'Q' : 'S', path);
        size_t j = undo_index_hash(key) & (g_undo_index_cap - 1);
        const struct undo_entry *hit = NULL;
        while (g_undo_index[j].key) {
            if (strcmp(g_undo_index[j].key, key) == 0) {
                hit = &ents[g_undo_index[j].idx];
                break;
            }
            j = (j + 1) & (g_undo_index_cap - 1);
        }
        free(key);
        return hit;
    }
    for (int i = 0; i < nents; i++)
        if (!!ents[i].is_quarantine == !!is_q &&
            strcmp(ents[i].path, path) == 0)
            return &ents[i];
    return NULL;
}

/* 还原目标 denylist 门：命中且无 --yes 时拒绝该条并报错（返回 -1）。
 * C-P1-1：词法规范化 + 父链 realpath 有效目标双检（与 forensics
 * report 输出口径对齐）。 */
static int undo_deny_check(const char *path, FILE *out)
{
    if (txn_effective_needs_yes(path) && !g_undo_yes) {
        fprintf(out, "undo: 拒绝还原敏感目标 %s（须显式 --yes 才允许还原："
                     "/etc/passwd、/etc/shadow、系统二进制/库路径等）\n", path);
        return -1;
    }
    return 0;
}

static int undo_restore_one(const char *backup_dir, const struct undo_entry *e, FILE *out)
{
    if (undo_deny_check(e->path, out) != 0) return -1;
    /* C-P1-2（deep10）：L 条目实际写盘 dest 同过 denylist 门
     * （悬空链接无内容写盘，不查 dest；dry-run 亦查并打印 dest）。 */
    char *ldest = NULL;
    if (e->is_link && e->have_sha && e->link_target)
        ldest = txn_link_dest(e->path, e->link_target);
    if (g_undo_dry_run) { /* P2-36：预览只列不写盘 */
        /* C-P1-2：dry-run 先打印 dest 再过 denylist 门，被拒条目
         * 的 dest 同样可见（审查复现口径）。 */
        fprintf(out, "undo: [dry-run] 将%s %s%s%s%s\n",
                e->existed ? "还原" : "删除（修复时新建）", e->path,
                ldest ? "（链接目标内容写盘 dest=" : "",
                ldest ? ldest : "",
                ldest ? "）" : "");
        if (e->nlink > 1)
            fprintf(out, "undo: [dry-run] 注意：%s 原有 %lu 个硬链接，"
                         "undo 不重建硬链接关系（另一端内容不变）\n",
                    e->path, e->nlink);
        int denied = ldest && undo_deny_check(ldest, out) != 0;
        free(ldest);
        return denied ? -1 : 0;
    }
    if (ldest && undo_deny_check(ldest, out) != 0) { free(ldest); return -1; }
    free(ldest);
    if (!e->existed) {
        /* D4-P2-24 同款：新建物删除失败计入失败；目录型新建物（install -d /
         * cp -r 落点）unlink 失败时尝试 rmdir 空目录，仍失败才报失败。 */
        if (unlink_path_checked(e->path) != 0 && errno != ENOENT) {
            if (rmdir(e->path) != 0) {
                fprintf(out, "undo: 删除失败 %s\n", e->path);
                return -1;
            }
        }
        fprintf(out, "undo: 删除 %s（修复时新建）\n", e->path);
        return 0;
    }
    struct snap_entry se;
    memset(&se, 0, sizeof(se));
    se.path = e->path;
    se.existed = 1;
    se.is_link = e->is_link;
    se.is_dir = e->is_dir;
    se.link_target = e->link_target;
    se.mode = e->mode;
    se.have_owner = e->have_owner;
    se.uid = e->uid;
    se.gid = e->gid;
    se.have_sha = e->have_sha;
    se.have_mtime = e->have_mtime; /* C-P2-4 */
    se.mtime_sec = e->mtime_sec;
    se.mtime_nsec = e->mtime_nsec;
    se.nlink = e->nlink;
    if (e->have_sha) memcpy(se.sha256, e->sha256, sizeof(se.sha256));
    if (e->is_link) {
        /* v2 manifest 用 sha256 "-" 显式标记悬空链接（无镜像内容文件）。 */
        if (!e->have_sha) se.link_dangling = 1;
    }
    char *dir = xstrdup(e->path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    int rc = restore_entry(backup_dir, &se);
    if (rc == 0 && e->nlink > 1)
        fprintf(out, "undo: 注意：%s 原有 %lu 个硬链接，undo 未重建"
                     "硬链接关系（另一端仍为修改后内容，须人工核对）\n",
                e->path, e->nlink);
    fprintf(out, "undo: %s %s%s\n", rc == 0 ? "已还原" : "还原失败", e->path,
            rc != 0 ? "（manifest/镜像校验未通过或目标不可信，见上）" : "");
    return rc;
}

/* P1-17：查 Q 隔离登记（同路径至多一条 Q）。 */
static const struct undo_entry *undo_find_quarantine(
    const struct undo_entry *ents, int nents, const char *path)
{
    return undo_index_find(ents, nents, path, 1); /* C-P2-2 哈希索引 */
}

/* P1-17 + P2-36：隔离物还原。
 *  - 必须有 manifest Q 登记且类型/哈希/链接目标校验通过；
 *    未登记默认不还原（--undo-allow-unregistered 显式放行，仍受
 *    denylist/不覆盖/父目录须存在约束，无哈希校验的已知降级）；
 *  - 目标已存在不静默覆盖（须 --yes 显式同意覆盖）；
 *  - 父目录不存在不自动 mkdir_p 补建（注册目录节点本身由 walk
 *    单级创建，见 undo_walk_quarantine）；
 *  - dry-run 只列将还原/将拒绝条目，不写盘。 */
static int undo_restore_quarantine_file_impl(const char *backup_dir, const char *qfull,
                                        const struct undo_entry *ents, int nents,
                                        FILE *out)
{
    const char *prefix = "/quarantine";
    size_t bl = strlen(backup_dir), pl = strlen(prefix);
    const char *orig = qfull + bl + pl; /* 形如 /etc/foo */
    if (!txn_path_safe(orig)) {
        fprintf(out, "undo: 拒绝还原隔离物（原路径不规范）：%s\n", orig);
        return -1;
    }
    if (undo_deny_check(orig, out) != 0) return -1;
    const struct undo_entry *q = undo_find_quarantine(ents, nents, orig);
    if (!q && !g_undo_allow_unregistered) {
        fprintf(out, "undo: %s拒绝还原隔离物 %s（manifest 无 Q 登记；"
                     "须 --undo-allow-unregistered 才可还原未登记隔离物）\n",
                g_undo_dry_run ? "[dry-run] 将" : "", orig);
        return -1;
    }
    /* Q 校验：类型与哈希/链接目标须与隔离物一致。 */
    struct stat qst;
    if (lstat(qfull, &qst) != 0) {
        fprintf(out, "undo: 隔离物不存在 %s\n", orig);
        return -1;
    }
    if (q) {
        int kind_ok = (q->qkind == 'f' && S_ISREG(qst.st_mode)) ||
                      (q->qkind == 'l' && S_ISLNK(qst.st_mode)) ||
                      (q->qkind == 'd' && S_ISDIR(qst.st_mode)) ||
                      (q->qkind == 'o' && !S_ISREG(qst.st_mode) &&
                       !S_ISLNK(qst.st_mode) && !S_ISDIR(qst.st_mode));
        if (!kind_ok) {
            fprintf(out, "undo: 拒绝还原隔离物 %s（类型与 manifest Q 登记不符）\n", orig);
            return -1;
        }
        if (q->qkind == 'f' && q->have_sha) {
            char hex[65];
            if (quarantine_hash_file(qfull, hex) != 0 ||
                strcmp(hex, q->sha256) != 0) {
                fprintf(out, "undo: 拒绝还原隔离物 %s（内容哈希与 manifest Q 登记不符）\n", orig);
                return -1;
            }
        }
        if (q->qkind == 'l') {
            char lb[CCS_TXN_PATH_MAX];
            ssize_t rd = readlink(qfull, lb, sizeof(lb) - 1);
            if (rd < 0) {
                fprintf(out, "undo: 拒绝还原隔离物 %s（链接不可读）\n", orig);
                return -1;
            }
            lb[rd] = '\0';
            char hex[65];
            ccs_sha256_hex_mem(lb, strlen(lb), hex);
            if ((q->link_target && strcmp(lb, q->link_target) != 0) ||
                (q->have_sha && strcmp(hex, q->sha256) != 0)) {
                fprintf(out, "undo: 拒绝还原隔离物 %s（链接目标与 manifest Q 登记不符）\n", orig);
                return -1;
            }
        }
    }
    /* 父目录须已存在且为真实目录，不自动补建。 */
    {
        char *dir = xstrdup(orig);
        char *slash = strrchr(dir, '/');
        int parent_ok = 1;
        if (slash && slash != dir) {
            *slash = '\0';
            struct stat pst;
            if (lstat(dir, &pst) != 0 || !S_ISDIR(pst.st_mode) ||
                S_ISLNK(pst.st_mode))
                parent_ok = 0;
        }
        free(dir);
        if (!parent_ok) {
            fprintf(out, "undo: %s拒绝还原隔离物 %s（父目录不存在或不可信，"
                         "不自动补建）\n",
                    g_undo_dry_run ? "[dry-run] 将" : "", orig);
            return -1;
        }
    }
    /* C-P1-1：有效目标用户可控时父链逐段 nofollow 校验
     * （中间分量链接不得把隔离物写进用户可控区外/内任意处）。 */
#ifndef _WIN32
    if (txn_effective_user_controlled(orig)) {
        int dfd = open_parent_dir_nofollow(orig);
        if (dfd < 0) {
            fprintf(out, "undo: %s拒绝还原隔离物 %s（父链含符号链接或不存在）\n",
                    g_undo_dry_run ? "[dry-run] 将" : "", orig);
            return -1;
        }
        close(dfd);
    }
#endif
    /* 不静默覆盖已存在目标（--yes 为显式覆盖同意）。 */
    {
        struct stat ost;
        if (lstat(orig, &ost) == 0 && !g_undo_yes) {
            fprintf(out, "undo: %s拒绝还原隔离物 %s（目标已存在，不静默覆盖；"
                         "确认覆盖须 --yes）\n",
                    g_undo_dry_run ? "[dry-run] 将" : "", orig);
            return -1;
        }
    }
    if (g_undo_dry_run) {
        fprintf(out, "undo: [dry-run] 将还原隔离物 %s%s\n", orig,
                q ? "" : "（未登记，--undo-allow-unregistered 放行）");
        return 0;
    }
    if (!q)
        fprintf(out, "undo: 警告：还原未登记隔离物 %s"
                     "（--undo-allow-unregistered，无哈希校验）\n", orig);
    int rc = 0;
    if (rename(qfull, orig) != 0) {
        if (move_file_preserving(qfull, orig) != 0) rc = -1;
    }
    if (rc == 0 && q) {
        /* 恢复登记的属主/模式（链接用 lchown）。 */
#ifndef _WIN32
        if (q->have_owner && geteuid() == 0) {
            int crc = q->qkind == 'l' ? lchown(orig, q->uid, q->gid)
                                      : chown(orig, q->uid, q->gid);
            if (crc != 0) rc = -1;
        }
#endif
        if (rc == 0 && q->qkind != 'l' && chmod(orig, q->mode) != 0)
            rc = -1;
        if (rc == 0 && q->have_mtime) { /* C-P2-4 */
            struct snap_entry se;
            memset(&se, 0, sizeof(se));
            se.have_mtime = 1;
            se.mtime_sec = q->mtime_sec;
            se.mtime_nsec = q->mtime_nsec;
            if (restore_mtime(&se, orig, q->qkind != 'l') != 0) rc = -1;
        }
        if (rc == 0 && q->nlink > 1)
            fprintf(out, "undo: 注意：隔离物 %s 原有 %lu 个硬链接，"
                         "undo 未重建硬链接关系\n", orig, q->nlink);
    }
    fprintf(out, "undo: %s 隔离物 %s\n", rc == 0 ? "已还原" : "还原失败", orig);
    return rc;
}

/* C-P1-1：隔离物入口规范化——orig 含 "." 分量时重构规范 qfull
 * 再走 impl（/quarantine/./etc/passwd 与 /quarantine/etc/passwd
 * 同判 denylist/Q 登记）。 */
static int undo_restore_quarantine_file(const char *backup_dir, const char *qfull,
                                        const struct undo_entry *ents, int nents,
                                        FILE *out)
{
    const char *orig = qfull + strlen(backup_dir) + strlen("/quarantine");
    char *norm = normalize_abs_path(orig);
    char *nq = str_fmt("%s/quarantine%s", backup_dir, norm);
    free(norm);
    int rc = undo_restore_quarantine_file_impl(backup_dir, nq, ents, nents, out);
    free(nq);
    return rc;
}

/* A4 + P1-17：隔离区遍历。已发现目录列举失败计失败；注册目录
 * 节点（Q kind=d）目标缺失时单级创建（父目录须存在），未注册
 * 目录不补建（其内文件按未登记/父缺失逐条拒绝）。dry-run 不
 * 创建/删除任何目录。 */
static int undo_walk_quarantine(const char *backup_dir, const char *dir,
                                const struct undo_entry *ents, int nents,
                                FILE *out, int *fails)
{
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(dir, &names, &nn) != 0) {
        if (!eng_lexists(dir)) return 0; /* 可选隔离根不存在，无事可做 */
        fprintf(out, "undo: 无法列出隔离目录 %s（其中内容未还原）\n", dir);
        (*fails)++;
        return -1;
    }
    int bad = 0;
    for (size_t i = 0; i < nn; i++) {
        char *child = str_fmt("%s/%s", dir, names[i]);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode) &&
            !S_ISLNK(st.st_mode)) {
            /* 该隔离子目录对应的原路径（隔离根的直接子目录对应
             * /<name> 等路径分量，未必是注册节点）。 */
            char *orig = normalize_abs_path(
                child + strlen(backup_dir) + strlen("/quarantine")); /* C-P1-1 */
            const struct undo_entry *q =
                txn_path_safe(orig) ? undo_find_quarantine(ents, nents, orig)
                                    : NULL;
            int created = 0;
            if (q && q->qkind == 'd' && !g_undo_dry_run) {
                struct stat ost;
                if (lstat(orig, &ost) != 0) {
                    /* 单级创建注册目录（父须存在，mkdir 不递归）。 */
                    if (txn_mkdir(orig, 0755) == 0) created = 1;
                    else if (errno != EEXIST) {
                        fprintf(out, "undo: 无法重建隔离目录 %s\n", orig);
                        (*fails)++;
                        bad = 1;
                    }
                }
            } else if (q && q->qkind == 'd' && g_undo_dry_run) {
                struct stat ost;
                if (lstat(orig, &ost) != 0)
                    fprintf(out, "undo: [dry-run] 将重建隔离目录 %s\n", orig);
            }
            int crc = undo_walk_quarantine(backup_dir, child, ents, nents,
                                           out, fails);
            if (crc != 0) bad = 1;
            if (created && crc == 0) {
#ifndef _WIN32
                if (q->have_owner && geteuid() == 0)
                    (void)!chown(orig, q->uid, q->gid);
#endif
                (void)!chmod(orig, q->mode);
                if (q->have_mtime) { /* C-P2-4 */
                    struct snap_entry se;
                    memset(&se, 0, sizeof(se));
                    se.have_mtime = 1;
                    se.mtime_sec = q->mtime_sec;
                    se.mtime_nsec = q->mtime_nsec;
                    (void)restore_mtime(&se, orig, 1);
                }
            }
            free(orig);
            if (!g_undo_dry_run && rmdir(child) != 0 && crc == 0) {
                fprintf(out, "undo: 无法清理隔离子目录 %s（其中仍有未还原内容）\n", child);
                (*fails)++;
                bad = 1;
            }
        } else {
            if (undo_restore_quarantine_file(backup_dir, child, ents, nents,
                                             out) != 0) {
                (*fails)++;
                bad = 1;
            }
        }
        free(child);
    }
    eng_listdir_free(names, nn);
    return bad ? -1 : 0;
}

/* 读 manifest 全文并算 sha256：文件须通过信任口径，再经 openat 逐段
 * 打开，fstat 与 lstat 比对一致。返回 0 时 *mdata 为 NUL 结尾的全文
 *（调用方 free），hex 为其 sha256。 */
static int undo_read_manifest(const char *backup_dir, char **mdata, size_t *mlen, char hex[65])
{
    char *mp = str_fmt("%s/.manifest", backup_dir);
    struct stat lst;
    int rc = -1;
    *mdata = NULL;
    if (!txn_trusted_file_ok(mp, &lst)) { free(mp); return -1; }
#ifdef _WIN32
    (void)lst;
    if (eng_read(mp, mdata, mlen) == 0) {
        ccs_sha256_hex_mem(*mdata, *mlen, hex); /* C-P2-1：全字节哈希 */
        rc = 0;
    }
#else
    struct stat fst;
    int fd = open_path_nofollow(mp, O_RDONLY, &fst);
    if (fd >= 0) {
        if (fst.st_dev == lst.st_dev && fst.st_ino == lst.st_ino &&
            fst.st_mode == lst.st_mode && fst.st_size == lst.st_size &&
            fst.st_size <= (off_t)CCS_ENG_MAX_READ_BYTES) {
            struct sbuf sb;
            sb_init(&sb);
            char chunk[8192];
            ssize_t rd;
            int bad = 0;
            ccs_sha256_ctx hctx;
            ccs_sha256_init(&hctx);
            while ((rd = read(fd, chunk, sizeof(chunk))) > 0) {
                if (sb.len + (size_t)rd > CCS_ENG_MAX_READ_BYTES) { bad = 1; break; }
                ccs_sha256_update(&hctx, chunk, (size_t)rd);
                sb_addn(&sb, chunk, (size_t)rd);
            }
            if (rd < 0) bad = 1;
            close(fd);
            if (!bad) {
                unsigned char dg[32];
                ccs_sha256_final(&hctx, dg);
                ccs_sha256_to_hex(dg, hex);
                if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
                *mdata = sb.buf;
                *mlen = sb.len; /* C-P2-1：长度随行，解析拒 NUL */
                rc = 0;
            } else sb_free(&sb);
        } else close(fd);
    }
#endif
    free(mp);
    return rc;
}

/* 读 .manifest.sha256 的首个 hex token（小写比较）：先过信任口径，
 * 再 O_NOFOLLOW 打开读。 */
static int undo_read_digest(const char *backup_dir, char hex[65])
{
    char *dp = str_fmt("%s/.manifest.sha256", backup_dir);
    struct stat st;
    int rc = -1;
    if (txn_trusted_file_ok(dp, &st)) {
#ifdef _WIN32
        FILE *f = ccs_win_is_reparse_point(dp) == 1 ? NULL : fopen(dp, "r");
        if (f) {
            char line[128];
            if (fgets(line, sizeof(line), f)) {
                size_t n = 0;
                while (line[n] && line[n] != '\n' && line[n] != '\r' && line[n] != ' ' && line[n] != '\t') n++;
                if (n == 64) {
                    memcpy(hex, line, 64);
                    hex[64] = '\0';
                    rc = 0;
                }
            }
            fclose(f);
        }
#else
        struct stat fst;
        int fd = open_path_nofollow(dp, O_RDONLY, &fst);
        if (fd >= 0) {
            if (fst.st_dev == st.st_dev && fst.st_ino == st.st_ino) {
                char line[128];
                ssize_t rd = read(fd, line, sizeof(line) - 1);
                if (rd > 0) {
                    line[rd] = '\0';
                    size_t n = 0;
                    while (line[n] && line[n] != '\n' && line[n] != '\r' && line[n] != ' ' && line[n] != '\t') n++;
                    if (n == 64) {
                        memcpy(hex, line, 64);
                        hex[64] = '\0';
                        rc = 0;
                    }
                }
            }
            close(fd);
        }
#endif
    }
    free(dp);
    return rc;
}

/* 按 tab 切分一行（保留空字段位置，不用 strtok 的合并语义）。
 * 返回字段数（≤ maxf），字段指向行内原地 NUL 截断处。 */
static int split_tabs(char *line, char **fields, int maxf)
{
    int n = 0;
    char *p = line;
    for (;;) {
        if (n >= maxf) return -1;
        fields[n++] = p;
        char *t = strchr(p, '\t');
        if (!t) break;
        *t = '\0';
        p = t + 1;
    }
    return n;
}

static int is_octal_digits(const char *s)
{
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '7') return 0;
    return 1;
}

static int is_dec_digits(const char *s)
{
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9') return 0;
    return 1;
}

static int is_sha256_hex(const char *s)
{
    if (!s || strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

/* D4-P2-01：严格解析无符号数字段（strtoul 截断可绕过 mode > 07777
 * 检查：八进制 "100000000000" 截断后 mode=0；uid "4294967296" 截断后
 * uid=0）。要求全串数字、errno 无 ERANGE、值 ≤ max 才接受；否则
 * 拒绝（调用方按 manifest 格式错误处理，整轮 undo 拒绝）。 */
static int parse_u_num_strict(const char *s, int base, unsigned long max,
                              unsigned long *out)
{
    char *end = NULL;
    unsigned long v;
    if (!s || !*s) return -1;
    errno = 0;
    v = strtoul(s, &end, base);
    if (errno == ERANGE) return -1;
    if (end == s || *end != '\0') return -1;
    if (v > max) return -1;
    *out = v;
    return 0;
}

/* C-P2-4 扩展字段解析：mtime_sec（可负）/mtime_nsec（0..999999999）/
 * nlink（无符号）。任一畸形返回 -1。 */
static int parse_mtime_fields(char **f, struct undo_entry *e)
{
    char *end = NULL;
    errno = 0;
    long long sec = strtoll(f[0], &end, 10);
    if (errno == ERANGE || end == f[0] || *end != '\0') return -1;
    unsigned long nsec, nlink;
    if (parse_u_num_strict(f[1], 10, 999999999UL, &nsec) != 0) return -1;
    if (parse_u_num_strict(f[2], 10, (unsigned long)UINT_MAX, &nlink) != 0)
        return -1;
    e->have_mtime = 1;
    e->mtime_sec = sec;
    e->mtime_nsec = (long)nsec;
    e->nlink = nlink;
    return 0;
}

/* C-P1-2：link_target 校验——非空、无控制字符、长度有界。目标
 * 本身可以是任意相对/绝对路径（合法链接形态），敏感性由还原时
 * dest denylist 门判定，不在解析期拒绝。 */
static int link_target_valid(const char *s)
{
    if (!s || !*s) return 0;
    if (strlen(s) >= CCS_TXN_PATH_MAX) return 0;
    return !link_target_has_ctrl(s);
}

/* 严格解析 v2 manifest 全文（带长度，C-P2-1：含 NUL 整轮拒绝，
 * 不静默截断后续条目）：首行必须是 V\t2；每条字段数、mode/uid/gid
 * 数字格式、sha256 格式、路径规范性、link_target 全部校验；路径
 * 入口词法规范化（C-P1-1）；任一问题即整个 undo 拒绝。旧字段数
 * （无 mtime 扩展）与新字段数均接受。 */
static int undo_parse_manifest(const char *backup_dir, char *mdata, size_t mlen,
                               struct undo_entry **ents_out, int *nents_out,
                               FILE *out)
{
    struct undo_entry *ents = NULL;
    int nents = 0, capents = 0;
    struct txn_strset ks;
    memset(&ks, 0, sizeof(ks));
    if (memchr(mdata, '\0', mlen) != NULL) {
        fprintf(out, "undo: manifest 含 NUL 字节，拒绝整轮还原：%s\n",
                backup_dir);
        return -1;
    }
    char *p = mdata;
    char *mend = mdata + mlen;
    int first = 1;
    while (p < mend) {
        char *eol = memchr(p, '\n', (size_t)(mend - p));
        size_t linelen = eol ? (size_t)(eol - p) : (size_t)(mend - p);
        size_t adv = eol ? linelen + 1 : linelen;
        if (linelen > 0 && p[linelen - 1] == '\r') linelen--;
        char *line = xstrndup(p, linelen);
        p += adv;
        if (first) {
            first = 0;
            if (strcmp(line, "V\t2") != 0) {
                fprintf(out, "undo: 拒绝旧格式 manifest（无 V\\t2 首行）：本备份由旧版本生成，"
                             "不按旧语义还原；请用生成该备份的版本 undo，或人工核对后重建备份\n");
                free(line);
                goto fail;
            }
            free(line);
            continue;
        }
        if (linelen == 0) { free(line); continue; }
        char *fields[12];
        int nf = split_tabs(line, fields, 12);
        struct undo_entry e;
        memset(&e, 0, sizeof(e));
        int ok = nf > 0;
        /* 通用数字头：mode/uid/gid 在 S/D/L/Q 均为 fields[1..3]。 */
        unsigned long mv = 0, uv = 0, gv = 0;
        if (ok && strcmp(fields[0], "N") == 0) {
            if (nf != 2) ok = 0;
            else { e.existed = 0; e.path = xstrdup(fields[1]); }
        } else if (ok && (strcmp(fields[0], "S") == 0 ||
                          strcmp(fields[0], "D") == 0 ||
                          strcmp(fields[0], "L") == 0 ||
                          strcmp(fields[0], "Q") == 0)) {
            if (nf < 5 || !is_octal_digits(fields[1]) ||
                !is_dec_digits(fields[2]) || !is_dec_digits(fields[3]) ||
                parse_u_num_strict(fields[1], 8, 07777, &mv) != 0 ||
                parse_u_num_strict(fields[2], 10, (unsigned long)UINT_MAX, &uv) != 0 ||
                parse_u_num_strict(fields[3], 10, (unsigned long)UINT_MAX, &gv) != 0)
                ok = 0;
            else {
                e.existed = 1;
                e.mode = (mode_t)mv;
                e.have_owner = 1;
                e.uid = (uid_t)uv;
                e.gid = (gid_t)gv;
                if (fields[0][0] == 'S') {
                    if ((nf != 6 && nf != 9) || !is_sha256_hex(fields[4]))
                        ok = 0;
                    else {
                        memcpy(e.sha256, fields[4], 65);
                        e.have_sha = 1;
                        if (nf == 9 &&
                            parse_mtime_fields(fields + 5, &e) != 0) ok = 0;
                        e.path = xstrdup(fields[nf - 1]);
                    }
                } else if (fields[0][0] == 'D') {
                    if (nf != 5 && nf != 8) ok = 0;
                    else {
                        e.is_dir = 1;
                        if (nf == 8 &&
                            parse_mtime_fields(fields + 4, &e) != 0) ok = 0;
                        e.path = xstrdup(fields[nf - 1]);
                    }
                } else if (fields[0][0] == 'L') {
                    if ((nf != 7 && nf != 10) ||
                        !(is_sha256_hex(fields[4]) ||
                          strcmp(fields[4], "-") == 0) ||
                        !link_target_valid(fields[5]))
                        ok = 0;
                    else {
                        e.is_link = 1;
                        if (strcmp(fields[4], "-") != 0) {
                            memcpy(e.sha256, fields[4], 65);
                            e.have_sha = 1;
                        }
                        e.link_target = xstrdup(fields[5]);
                        if (nf == 10 &&
                            parse_mtime_fields(fields + 6, &e) != 0) ok = 0;
                        e.path = xstrdup(fields[nf - 1]);
                    }
                } else { /* Q */
                    if ((nf != 8 && nf != 11) ||
                        !(is_sha256_hex(fields[4]) ||
                          strcmp(fields[4], "-") == 0) ||
                        strlen(fields[5]) != 1 ||
                        !strchr("fldo", fields[5][0]))
                        ok = 0;
                    else {
                        char kind = fields[5][0];
                        if (((kind == 'f' || kind == 'l') &&
                             !is_sha256_hex(fields[4])) ||
                            (kind == 'l' &&
                             !link_target_valid(fields[6])) ||
                            ((kind == 'd' || kind == 'o') &&
                             (strcmp(fields[4], "-") != 0 ||
                              strcmp(fields[6], "-") != 0)))
                            ok = 0;
                        else {
                            e.is_quarantine = 1;
                            e.qkind = kind;
                            e.is_link = kind == 'l';
                            e.is_dir = kind == 'd';
                            if (strcmp(fields[4], "-") != 0) {
                                memcpy(e.sha256, fields[4], 65);
                                e.have_sha = 1;
                            }
                            if (kind == 'l')
                                e.link_target = xstrdup(fields[6]);
                            if (nf == 11 &&
                                parse_mtime_fields(fields + 7, &e) != 0)
                                ok = 0;
                            e.path = xstrdup(fields[nf - 1]);
                        }
                    }
                }
            }
        } else ok = 0;
        if (ok) {
            /* C-P1-1：路径规范化后校验与存储（/etc/./passwd 归一
             * 为 /etc/passwd，denylist 与去重按规范形判定）。 */
            char *np = normalize_abs_path(e.path);
            free(e.path);
            e.path = np;
            if (!txn_path_safe(e.path)) ok = 0;
        }
        if (ok && e.mode > 07777) ok = 0;
        if (ok) {
            /* P1-17 + C-P2-2：同路径至多一条 Q + 至多一条非 Q，
             * 哈希去重 O(1) 摊还。 */
            char *key = str_fmt("%c\t%s", e.is_quarantine ? 'Q' : 'S',
                                e.path);
            if (txn_strset_add(&ks, key)) ok = 0;
            free(key);
        }
        free(line);
        if (!ok) {
            fprintf(out, "undo: manifest 格式错误（行格式/字段数/hash/路径不合法或重复），"
                         "拒绝整轮还原：%s\n", backup_dir);
            free(e.path);
            free(e.link_target);
            goto fail;
        }
        if (nents == capents) {
            capents = capents ? capents * 2 : 16;
            ents = xrealloc(ents, (size_t)capents * sizeof(struct undo_entry));
        }
        ents[nents++] = e;
    }
    if (first) {
        fprintf(out, "undo: manifest 为空，拒绝还原：%s\n", backup_dir);
        goto fail;
    }
    txn_strset_free(&ks);
    *ents_out = ents;
    *nents_out = nents;
    return 0;
fail:
    txn_strset_free(&ks);
    for (int i = 0; i < nents; i++) { free(ents[i].path); free(ents[i].link_target); }
    free(ents);
    return -1;
}

static int txn_undo_impl(const char *backup_dir, char **paths, int npaths, FILE *out)
{
    if (!out) out = stdout;
    /* High-2：备份目录先过信任口径（输出目录同款）：lstat、非 symlink、
     * 属主=euid、非组/他人可写。任一不满足即整轮拒绝。 */
    if (!txn_trusted_dir_ok(backup_dir)) {
        fprintf(out, "undo: 拒绝使用备份目录 %s：须为属主是当前用户、非符号链接、"
                     "非组/他人可写的目录\n", backup_dir);
        return 1;
    }
    /* 读整轮 manifest 并校验整轮摘要（摘要文件缺失/不符即整轮拒绝；
     * 摘要单独打印给用户核对）。无 manifest 时仅当隔离目录存在才走
     * 隔离物还原，否则不是有效备份目录。 */
    char *mpath = str_fmt("%s/.manifest", backup_dir);
    int have_manifest = eng_lexists(mpath); /* 目录/悬空链接也进可信读取并 fail-closed */
    free(mpath);
    struct undo_entry *ents = NULL;
    int nents = 0;
    char *mdata = NULL;
    size_t mlen = 0;
    char mhex[65] = "";
    int manifest_ok = 0;
    if (have_manifest) {
        char dhex[65] = "";
        if (undo_read_manifest(backup_dir, &mdata, &mlen, mhex) != 0) {
            fprintf(out, "undo: 无法可信读取 manifest（属主/模式/链接不可信或被替换）：%s\n", backup_dir);
            return 1;
        }
        if (undo_read_digest(backup_dir, dhex) != 0 || strcmp(dhex, mhex) != 0) {
            fprintf(out, "undo: manifest 摘要校验失败（.manifest.sha256 缺失或与 manifest 内容不符），"
                         "拒绝还原：%s\n", backup_dir);
            free(mdata);
            return 1;
        }
        if (undo_parse_manifest(backup_dir, mdata, mlen, &ents, &nents, out) != 0) {
            free(mdata);
            return 1;
        }
        manifest_ok = 1;
        undo_index_build(ents, nents); /* C-P2-2 */
        fprintf(out, "undo: manifest sha256: %s（共 %d 条，摘要校验通过）\n", mhex, nents);
        /* C-P2-4 明示还原范围：内容/mode/属主/mtime/xattr(Linux)
         * 还原；硬链接关系与链接自身 mtime 不重建（逐条标注
         * nlink>1）；atime 设为 mtime。旧 manifest 无 mtime
         * 扩展字段时不还原时间。 */
        fprintf(out, "undo: 还原范围：内容/mode/属主/mtime/xattr(Linux)；"
                     "不重建硬链接关系与链接自身 mtime，atime 设为 mtime\n");
        free(mdata);
    }
    int fails = 0;
    if (g_undo_dry_run)
        fprintf(out, "undo: [dry-run] 预览模式：只列将还原/将拒绝条目，不写盘\n");
    if (npaths == 0) {
        if (!manifest_ok) {
            char *qdir0 = str_fmt("%s/quarantine", backup_dir);
            int have_q = eng_lexists(qdir0);
            free(qdir0);
            if (!have_q) {
                fprintf(out, "undo: %s 不是有效的备份目录（无 .manifest）\n", backup_dir);
                return 1;
            }
            fprintf(out, "undo: 无 manifest，隔离物无 Q 登记，默认不还原"
                         "（须 --undo-allow-unregistered）\n");
        }
        /* P1-17 顺序：先删修复新建（N），再还原隔离物（Q 校验），
         * 最后还原快照（S/L/D，同路径 S 覆盖 Q 还原的同内容文件
         * 是 manifest 语义）。Q 记录本身不走 undo_restore_one。 */
        for (int i = nents - 1; i >= 0; i--)
            if (!ents[i].is_quarantine && !ents[i].existed &&
                undo_restore_one(backup_dir, &ents[i], out) != 0)
                fails++;
        {
            char *qdir = str_fmt("%s/quarantine", backup_dir);
            undo_walk_quarantine(backup_dir, qdir, ents, nents, out, &fails);
            free(qdir);
        }
        for (int i = nents - 1; i >= 0; i--)
            if (!ents[i].is_quarantine && ents[i].existed &&
                undo_restore_one(backup_dir, &ents[i], out) != 0)
                fails++;
    } else {
        for (int i = 0; i < npaths; i++) {
            const char *p = paths[i];
            if (!txn_path_safe(p)) {
                fprintf(out, "undo: 拒绝非规范路径：%s\n", p);
                fails++;
                continue;
            }
            if (starts_with(p, "/quarantine/")) {
                char *qfull = str_fmt("%s%s", backup_dir, p);
                struct stat qst;
                if (lstat(qfull, &qst) == 0 && S_ISDIR(qst.st_mode) &&
                    !S_ISLNK(qst.st_mode)) {
                    /* 显式隔离目录：整棵子树走 walk（逐节点 Q 校验）。 */
                    const char *orig = p + strlen("/quarantine");
                    const struct undo_entry *q =
                        undo_find_quarantine(ents, nents, orig);
                    if (q && q->qkind == 'd' && !g_undo_dry_run) {
                        struct stat ost;
                        if (lstat(orig, &ost) != 0)
                            (void)!txn_mkdir(orig, 0755);
                    }
                    undo_walk_quarantine(backup_dir, qfull, ents, nents,
                                         out, &fails);
                } else if (undo_restore_quarantine_file(backup_dir, qfull,
                                                        ents, nents,
                                                        out) != 0) {
                    fails++;
                }
                free(qfull);
                continue;
            }
            const struct undo_entry *found =
                undo_index_find(ents, nents, p, 0); /* C-P2-2 */
            if (found) {
                if (undo_restore_one(backup_dir, found, out) != 0) fails++;
            } else if (undo_find_quarantine(ents, nents, p)) {
                /* 只有 Q 登记：按隔离物还原（原路径形式）。 */
                char *qfull = str_fmt("%s/quarantine%s", backup_dir, p);
                if (undo_restore_quarantine_file(backup_dir, qfull, ents,
                                                 nents, out) != 0)
                    fails++;
                free(qfull);
            } else {
                /* 默认只还原 manifest 明确登记且 hash 匹配的文件。
                 * “manifest 无记录但镜像存在”的宽松 fallback 默认关闭，
                 * 须显式 --undo-allow-unregistered 才启用；启用后仍须
                 * 镜像可信 + denylist 门，且无 hash/属主校验（opt-in
                 * 的已知降级）。 */
                if (!g_undo_allow_unregistered) {
                    fprintf(out, "undo: 备份中无 %s 的快照（manifest 无记录；"
                                 "须 --undo-allow-unregistered 才可按镜像还原）\n", p);
                    fails++;
                    continue;
                }
                if (undo_deny_check(p, out) != 0) { fails++; continue; }
                char *src = mirror_path(backup_dir, p);
                struct undo_entry e;
                memset(&e, 0, sizeof(e));
                e.path = (char *)p; e.existed = 1; e.mode = 0644;
                struct stat sst;
                if (txn_trusted_file_ok(src, &sst)) e.mode = sst.st_mode & 07777;
                if (eng_lexists(src)) { if (undo_restore_one(backup_dir, &e, out) != 0) fails++; }
                else { fprintf(out, "undo: 备份中无 %s 的快照\n", p); fails++; }
                free(src);
            }
        }
    }
    undo_index_clear();
    for (int i = 0; i < nents; i++) { free(ents[i].path); free(ents[i].link_target); }
    free(ents);
    return fails;
}

/* C-P1-1/C-P1-2：undo 入口——CLI 路径统一词法规范化（消 "."
 * 分量，/quarantine/./etc/passwd 与规范形同判），并置
 * g_undo_active 使 restore_entry 的 L dest denylist 门生效。 */
int txn_undo(const char *backup_dir, char **paths, int npaths, FILE *out)
{
    char **norm = NULL;
    if (npaths > 0) {
        norm = xmalloc((size_t)npaths * sizeof(char *));
        for (int i = 0; i < npaths; i++)
            norm[i] = paths[i] ? normalize_abs_path(paths[i]) : NULL;
    }
    g_undo_active = 1;
    int rc = txn_undo_impl(backup_dir, norm ? norm : paths, npaths, out);
    g_undo_active = 0;
    if (norm) {
        for (int i = 0; i < npaths; i++) free(norm[i]);
        free(norm);
    }
    return rc;
}
