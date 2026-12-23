/* txn.c — 事务引擎实现（设计文档 §3）。
 * 语义表见 docs/verb-semantics.md（从 bash 版 _apply_one 语义提取的 C 版规格）。
 * 全文件禁止 setlocale：C locale 锁定，正则字符类按 ASCII 展开。 */
#include "txn.h"
#include "../util.h"
#include "../config.h" /* cfg_get_bool：递归操作确认门读隔离/确认配置 */

#include <ctype.h>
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
#include <time.h>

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
    fprintf(stderr, "txn-diag: %s path_len=%llu errno=%d (%s)\n",
            site, (unsigned long long)(path ? strlen(path) : 0), err, err ? strerror(err) : "ok");
}

enum verb {
    V_FS_SET, V_FS_APPEND, V_FS_WRITE, V_FS_COMMENT,
    V_FS_INSERT_BEFORE, V_FS_INSERT_AFTER, V_FS_BUMP_SUCCESS,
    V_FS_STRIP_TOKEN, V_FS_TOKEN_APPEND,
    V_RUN, V_RUN_REQ, V_VALIDATE, V_QUARANTINE, V_PKG_INSTALL, V_SVC, V_FW,
    V_NOTE, /* deep16 B-P1-1：manifest 人工还原注记 */
    V_CALLBACK /* deep19 A：执行期守卫/保活回调（见 txn.h） */
};

struct step_store {
    char **argv;        /* NULL 结尾，深拷贝 */
    char **inverse_argv; /* deep16 B-P1-1：逆操作，深拷贝，可为 NULL */
    int executed;        /* deep16 B-P1-1：本步已实际尝试执行 */
    char *stdin_data;   /* 可为 NULL */
    int onfail;
    int sensitive;
    int timeout_secs;   /* deep13 B：0=全局上限，>0=本步长预算 */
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
    int svc_prev_unitfile; /* deep51 B-P2-4: 0-5 unitfile state, -1 unknown */
    int have_svc_prev;
    int pkg_tolerant; /* deep14 B：装包失败只 WARN 不回滚全批（安全栈） */
    int is_finally;   /* deep19 A P0-2：失败回滚后仍执行的收尾保活动作 */
    int no_inverse;   /* deep19 A P0-2：回滚不逆向（保活 ENABLE/START/UNMASK） */
    int keepalive;    /* deep19 A P0-2：自身失败只计项失败、不中止不回滚 */
    int independent;  /* deep24：独立提交，失败计 partial 不回滚同批 */
    txn_callback_fn cb_fn; void *cb_ctx; void (*cb_free)(void *);
    char *cb_desc; int cb_tolerant;
    int executed;     /* deep16 B-P1-1：本动作已实际尝试执行 */
    char *note_kind;  /* V_NOTE */
    char *note_text;  /* V_NOTE */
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
static uint64_t txn_strset_hash(const char *s)
{
    uint64_t h = 5381;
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
    /* deep46 B-P1-2: link owner vs target owner split.
     * uid/gid = target (dest) owner for links;
     * link_uid/link_gid = the symlink itself. */
    char *xattr_blob;   /* deep47 B-P2-5 dir xattr/ACL */
    size_t xattr_blob_len;
    int have_xattrs;
    int have_link_owner;
    uid_t link_uid;
    gid_t link_gid;
    int have_target_owner;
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
    int last_rollback_unreversed; /* deep16 B-P1-1：无逆操作覆盖的已执行副作用数 */
    char *last_rollback_snap; /* 回滚未完全成功时保留的快照目录（否则 NULL） */
    /* deep29 B-P2-9：排队被中央防线拒绝的累计（q_* helper 全吞
     * 返回值时 fix 仍报 0 的兜底记录） */
    int queue_failures;
    char *queue_failure_msg; /* 首个被拒 argv[0]+原因 */
    int partial_fail; /* deep39 B-P2：deadline 拒启 CONTINUE
                       * 等已提交 partial，commit 返回 5 */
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
    /* deep29 B-P2-17：Windows 同查 reparse point（junction/
     * symlink）——lstat 在 MinGW 下对链接返回链接自身时
     * S_ISLNK 可判；另拒绝路径分量为链接的退化形态。 */
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    if (S_ISLNK(st.st_mode)) return 0;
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
#ifdef CCS_NO_SELFTEST
    (void)path;
    return 0;
#else
    const char *e = getenv("CCS_TXN_TEST_FAIL_RESTORE");
    if (!e || !*e || !path) return 0;
    if (!strstr(path, e)) return 0;
    fprintf(stderr, "txn: 故障注入 CCS_TXN_TEST_FAIL_RESTORE 命中 %s（测试专用）\n", path);
    return 1;
#endif
}

/* deep46 B-P1-1: manifest append fault injection
 * (test only): first append whose line contains the
 * substring fails once, retry must re-register. */
static int txn_fault_manifest_once(const char *line)
{
#ifdef CCS_NO_SELFTEST
    (void)line;
    return 0;
#else
    static char fired_for[256] = "";
    const char *e = getenv("CCS_TXN_TEST_FAIL_MANIFEST_ONCE");
    if (!e || !*e || !line) return 0;
    if (strcmp(fired_for, e) == 0) return 0;
    if (!strstr(line, e)) return 0;
    snprintf(fired_for, sizeof(fired_for), "%s", e);
    fprintf(stderr, "txn: fault injection FAIL_MANIFEST_ONCE hit\n");
    return 1;
#endif
}
static int txn_fault_at(const char *name, int idx1)
{
#ifdef CCS_NO_SELFTEST
    (void)name; (void)idx1;
    return 0;
#else
    const char *e = getenv(name);
    if (!e || !*e) return 0;
    char *end = NULL;
    long v = strtol(e, &end, 10);
    if (end == e || *end != '\0' || v != idx1) return 0;
    fprintf(stderr, "txn: 故障注入 %s=%ld 命中（测试专用）\n", name, v);
    return 1;
#endif
}

/* ---------- 基础辅助 ---------- */
static void logf_(struct txn *t, const char *fmt, ...) CCS_FMT_ATTR(2, 3);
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
static int copy_xattrs_ex(const char *src, const char *dst,
                          int skip_acl);
static int verify_xattrs_ex(const char *src, const char *dst,
                            int skip_acl);
static int copy_xattrs(const char *src, const char *dst);
static int verify_xattrs(const char *src, const char *dst);
static int sync_xattrs(const char *src, const char *dst);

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
/* deep28 B-P2-9：protected 路径判定定义在后，atomic_write
 * 执行期复查 resolved target 用此前置声明。 */
static int protected_path_forbidden(const char *path);
static int step_forbidden_reboot_dm(char **argv); /* deep33 执行期复查 */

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
    /* deep28 B-P2-9：排队期只查排队路径，跟随写经符号链接
     * 可落到引导/DM 选择文件。执行期对 resolved target
     * 复查 protected，命中拒绝（grub 只查不改不被链接绕过）。 */
    if (protected_path_forbidden(target)) {
        txn_diag("atomic_write/protected_target", target, 0);
        return -1;
    }
    {   /* parent-dir symlink alias: effective landing */
        char *eff = txn_effective_path(target);
        int bad = eff && protected_path_forbidden(eff);
        free(eff);
        if (bad) { txn_diag("atomic_write/protected_effective", target, 0); return -1; }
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
    /* MSVCRT 无 fchmod：_chmod 按路径改只读位，须在 close(fd) 之后
     * 做（文件仍打开时 SetFileAttributes 语义不稳，CI run #27
     * changed 动作全挂的候选点之一）；见下方 close 后分支。 */
#else
    if (!bad && have_old_stat) {
        /* deep48 B-P2: chown/chmod first, xattr copy
         * after (chown clears security.capability,
         * chmod rewrites ACL mask), then verify the
         * critical xattrs actually landed. */
        if ((tst.st_uid != geteuid() || tst.st_gid != getegid()) &&
            fchown(fd, tst.st_uid, tst.st_gid) != 0)
            bad = 1;
    }
    if (!bad && fchmod(fd, mode) != 0) bad = 1;
#ifndef _WIN32
    if (!bad && have_old_stat) {
        /* deep49 B-P1-5: force_mode (sensitive file)
         * must not inherit a POSIX ACL whose mask
         * widens group access past the forced mode;
         * skip ACL xattrs entirely in that case */
        int skip_acl = force_mode != 0;
        if (copy_xattrs_ex(target, tmpl, skip_acl) != 0)
            bad = 1;
        else if (verify_xattrs_ex(target, tmpl, skip_acl) != 0)
            bad = 1;
        struct stat nst;
        if (!bad && fstat(fd, &nst) == 0 &&
            (nst.st_mode & 07777) != mode) {
            if (fchmod(fd, mode) != 0) bad = 1;
            else if (copy_xattrs_ex(target, tmpl, skip_acl) != 0 ||
                     verify_xattrs_ex(target, tmpl,
                                      skip_acl) != 0)
                bad = 1;
        }
        /* final mode gate before rename (force_mode) */
        if (!bad && force_mode &&
            (fstat(fd, &nst) != 0 ||
             (nst.st_mode & 07777) != mode))
            bad = 1;
    }
#endif
#endif
    if (!bad && fsync(fd) != 0) bad = 1;
    if (close(fd) != 0) bad = 1;
#ifdef _WIN32
    /* close 后再 _chmod 临时文件（只有只读位：mode 含属主写位 →
     * 可写，否则只读，是 Windows 侧的诚实等价）。 */
    if (!bad && _chmod(tmpl, (mode & 0200) ? (_S_IREAD | _S_IWRITE) : _S_IREAD) != 0) {
        txn_diag("atomic_write/chmod", target, errno);
        bad = 1;
    }
#endif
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
     * ccs_rename_replace 走 MoveFileExA REPLACE_EXISTING，目标只读/
     * 被 Defender 扫描占用时清只读 + 退避重试（CI run #27）。 */
    {
        unsigned long win_err = 0;
        if (ccs_rename_replace_ex(tmpl, target, &win_err) != 0) {
            txn_diag("atomic_write/rename", target, errno);
            if (txn_diag_enabled())
                fprintf(stderr, "txn-diag: atomic_write/rename win_err=%lu\n",
                        win_err);
            unlink(tmpl);
            return -1;
        }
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
 * Windows 走 impl 的 follow=0 分支（重解析点预检 + 写前复核，
 * D4-P2-30），不再降级为 follow=1 的 atomic_write。 */
static int atomic_write_nofollow(const char *path, const char *data, size_t len)
{
    return atomic_write_impl(path, data, len, 0, 0);
}

/* 不跟随 + 强制模式写：新建与既有文件一律按 mode 落盘（审查 P1，
 * 弱密码记录 0600）。mode 为 0 时等同 atomic_write_nofollow。
 * Windows 的 mode 只表达只读位（ACL 语义不在此模型内）。 */
static int atomic_write_nofollow_mode(const char *path, const char *data, size_t len, mode_t mode)
{
    return atomic_write_impl(path, data, len, 0, mode);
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
    char *bslash = strrchr(dir, '\\');
    if (bslash && (!slash || bslash > slash)) slash = bslash;
    if (slash) { *slash = '\0'; mkdir_p(dir, mode); }
    free(dir);
}

static int copy_file_bytes(const char *src, const char *dst)
{
    char *data = NULL; size_t len = 0;
    if (eng_read(src, &data, &len) != 0) return -1;
    ensure_parent_dir(dst, 0700);
    /* P2-8（deep9）：裸 fopen("wb") 跟随重解析点。改 ccs_fopen_nofollow
     *（重解析点预检 + remove 后 O_EXCL 独占重建，硬链接另一端不受影响）。 */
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
    /* O_BINARY：文本模式 write 把 LF 转 CRLF，镜像字节与 e.sha256
     * （按原文算）不一致，Windows 回滚/undo 的 SHA 校验恒失败。 */
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | _O_BINARY, 0600);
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
    if (sync_xattrs(src, dst) != 0) { unlink(dst); return -1; }
    /* deep49 B-P1-5: ACL copy may widen the mirror via
     * mask; clamp back to 0600 and verify (ACL xattr
     * itself is preserved for restore) */
    {
        struct stat mst;
        if (chmod(dst, 0600) != 0 || stat(dst, &mst) != 0 ||
            (mst.st_mode & 07777) != 0600) {
            unlink(dst);
            return -1;
        }
    }
    {
        struct timespec ts[2] = { lst.st_atim, lst.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, 0);
    }
    ccs_sha256_final(&hctx, dg);
    if (sha_hex) ccs_sha256_to_hex(dg, sha_hex);
    return 0;
}

#ifndef CCS_NO_SELFTEST
int txn_test_open_parent_nofollow(const char *path)
{
    int fd = open_parent_dir_nofollow(path);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}
#endif

#ifdef __linux__
#include <sys/xattr.h>
/* 复制全部 xattr（POSIX ACL 以 system.posix_acl_* xattr 存放，一并保真；
 * security.selinux 等无权限设置时忽略该项，不视为整体失败）。 */
static int xattr_critical(const char *nm)
{
    /* deep49 B-P2-4: SELinux/IMA/EVM labels are
     * critical too (comment already claimed so) */
    return strcmp(nm, "security.capability") == 0 ||
           strcmp(nm, "security.selinux") == 0 ||
           strcmp(nm, "security.ima") == 0 ||
           strcmp(nm, "security.evm") == 0 ||
           strcmp(nm, "system.posix_acl_access") == 0 ||
           strcmp(nm, "system.posix_acl_default") == 0 ||
           strncmp(nm, "trusted.", 8) == 0;
}
/* xattr sets can grow between the sizing call and the
 * fill call (host-managed attrs); retry ERANGE with a
 * larger buffer instead of failing the snapshot.
 * Returns 0 with names/len set (names may be NULL when
 * empty or ENOTSUP), -1 on real error. */
static int xattr_list_alloc(const char *path, char **names,
                            ssize_t *len)
{
    *names = NULL;
    *len = 0;
    size_t cap = 1024;
    for (int attempt = 0; attempt < 8; attempt++) {
        ssize_t need = llistxattr(path, NULL, 0);
        if (need < 0) return errno == ENOTSUP ? 0 : -1;
        if (need == 0) return 0;
        if ((size_t)need > cap) cap = (size_t)need;
        char *buf = (char *)malloc(cap);
        if (!buf) return -1;
        ssize_t n = llistxattr(path, buf, cap);
        if (n >= 0) { *names = buf; *len = n; return 0; }
        free(buf);
        if (errno != ERANGE) return -1;
        cap *= 2;
    }
    return -1;
}
static int xattr_value_alloc(const char *path, const char *nm,
                             char **val, ssize_t *len)
{
    *val = NULL;
    *len = 0;
    size_t cap = 256;
    for (int attempt = 0; attempt < 8; attempt++) {
        ssize_t need = lgetxattr(path, nm, NULL, 0);
        if (need < 0) return -1;
        if ((size_t)need > cap) cap = (size_t)need;
        char *buf = (char *)malloc(cap ? cap : 1);
        if (!buf) return -1;
        ssize_t n = lgetxattr(path, nm, buf, cap);
        if (n >= 0) { *val = buf; *len = n; return 0; }
        free(buf);
        if (errno != ERANGE) return -1;
        cap *= 2;
    }
    return -1;
}
/* deep47 B-P2-5: critical xattr loss is failure, not
 * silent; non-critical security.* stays best-effort */
static int xattr_is_acl(const char *nm)
{
    return strncmp(nm, "system.posix_acl_", 17) == 0;
}
static int copy_xattrs_ex(const char *src, const char *dst,
                          int skip_acl)
{
    char *names = NULL;
    ssize_t n = 0;
    if (xattr_list_alloc(src, &names, &n) != 0) return -1;
    int rc = 0;
    for (ssize_t i = 0; i < n; i += (ssize_t)strlen(names + i) + 1) {
        const char *nm = names + i;
        if (skip_acl && xattr_is_acl(nm)) continue;
        char *val = NULL;
        ssize_t vl = 0;
        if (xattr_value_alloc(src, nm, &val, &vl) != 0) {
            if (xattr_critical(nm)) rc = -1;
            continue;
        }
        if (lsetxattr(dst, nm, val, (size_t)vl, 0) != 0 &&
            xattr_critical(nm))
            rc = -1;
        free(val);
    }
    free(names);
    return rc;
}
/* deep48 B-P2: read-back verification of critical
 * xattrs after copy (capability/ACL/SELinux loss is
 * failure, never silent) */
static int copy_xattrs(const char *src, const char *dst)
{
    return copy_xattrs_ex(src, dst, 0);
}
static int verify_xattrs_ex(const char *src, const char *dst,
                            int skip_acl)
{
    char *names = NULL;
    ssize_t n = 0;
    if (xattr_list_alloc(src, &names, &n) != 0) return -1;
    int rc = 0;
    for (ssize_t i = 0; i < n;
         i += (ssize_t)strlen(names + i) + 1) {
        const char *nm = names + i;
        if (skip_acl && xattr_is_acl(nm)) continue;
        if (!xattr_critical(nm)) continue;
        char *sv = NULL, *dv = NULL;
        ssize_t sl = 0, dl = 0;
        if (xattr_value_alloc(src, nm, &sv, &sl) != 0 ||
            xattr_value_alloc(dst, nm, &dv, &dl) != 0 ||
            sl != dl || (sl > 0 && memcmp(sv, dv, (size_t)sl) != 0))
            rc = -1;
        free(sv);
        free(dv);
    }
    free(names);
    return rc;
}
static int verify_xattrs(const char *src, const char *dst)
{
    return verify_xattrs_ex(src, dst, 0);
}
static int sync_xattrs(const char *src, const char *dst)
{
    /* source list unreadable: never treat as empty set
     * (that deleted the target's existing xattrs) */
    char *snames = NULL;
    ssize_t sn = 0;
    if (xattr_list_alloc(src, &snames, &sn) != 0) return -1;
    /* deep49 B-P2-4: copy first; only after a
     * successful copy delete extras (a failed copy
     * must not leave the target stripped) */
    if (copy_xattrs(src, dst) != 0) {
        free(snames);
        return -1;
    }
    int rc = 0;
    char *dnames = NULL;
    ssize_t dn = 0;
    if (xattr_list_alloc(dst, &dnames, &dn) != 0) {
        free(snames);
        return -1;
    }
    for (ssize_t i = 0; i < dn;
         i += (ssize_t)strlen(dnames + i) + 1) {
        const char *nm = dnames + i;
        int in_src = 0;
        for (ssize_t j = 0; snames && j < sn;
             j += (ssize_t)strlen(snames + j) + 1)
            if (strcmp(snames + j, nm) == 0) {
                in_src = 1;
                break;
            }
        if (!in_src && lremovexattr(dst, nm) != 0 &&
            xattr_critical(nm))
            rc = -1;
    }
    free(dnames);
    free(snames);
    return rc;
}
/* dir xattr blob: name\0 + u32 len + value, repeated */
static int xattr_capture(const char *path, char **blob,
                         size_t *blob_len)
{
    *blob = NULL;
    *blob_len = 0;
    char *names = NULL;
    ssize_t n = 0;
    if (xattr_list_alloc(path, &names, &n) != 0) return -1;
    size_t cap = 0, len = 0;
    char *buf = NULL;
    int rc = 0;
    for (ssize_t i = 0; i < n && rc == 0;
         i += (ssize_t)strlen(names + i) + 1) {
        const char *nm = names + i;
        char *val = NULL;
        ssize_t vl = 0;
        if (xattr_value_alloc(path, nm, &val, &vl) != 0) {
            rc = -1;
            break;
        }
        size_t need = strlen(nm) + 1 + 4 + (size_t)vl;
        if (len + need > cap) {
            cap = (len + need) * 2 + 64;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(val); rc = -1; break; }
            buf = nb;
        }
        memcpy(buf + len, nm, strlen(nm) + 1);
        len += strlen(nm) + 1;
        unsigned int v32 = (unsigned int)vl;
        memcpy(buf + len, &v32, 4);
        len += 4;
        if (vl > 0) memcpy(buf + len, val, (size_t)vl);
        len += (size_t)vl;
        free(val);
    }
    free(names);
    if (rc != 0) { free(buf); return -1; }
    *blob = buf;
    *blob_len = len;
    return 0;
}
static int xattr_restore_blob(const char *blob, size_t blob_len,
                              const char *path)
{
    int rc = 0;
    /* deep49 B-P2-4: set blob entries first, delete
     * extras only after (failed set must not strip) */
    size_t off = 0;
    while (blob && off < blob_len) {
        const char *bn = blob + off;
        size_t bnl = strlen(bn);
        if (off + bnl + 5 > blob_len) return -1;
        unsigned int v32;
        memcpy(&v32, blob + off + bnl + 1, 4);
        if (off + bnl + 5 + v32 > blob_len) return -1;
        if (lsetxattr(path, bn, blob + off + bnl + 5, v32,
                      0) != 0 &&
            xattr_critical(bn))
            rc = -1;
        off += bnl + 1 + 4 + v32;
    }
    if (rc != 0) return rc;
    char *dnames = NULL;
    ssize_t dn = 0;
    if (xattr_list_alloc(path, &dnames, &dn) != 0) rc = -1;
    for (ssize_t i = 0; i < dn;
         i += (ssize_t)strlen(dnames + i) + 1) {
        const char *nm = dnames + i;
        int in_blob = 0;
        size_t boff = 0;
        while (blob && boff < blob_len) {
            const char *bn = blob + boff;
            size_t bnl = strlen(bn);
            if (boff + bnl + 5 > blob_len) break;
            unsigned int v32;
            memcpy(&v32, blob + boff + bnl + 1, 4);
            if (strcmp(bn, nm) == 0) in_blob = 1;
            boff += bnl + 1 + 4 + v32;
        }
        if (!in_blob && lremovexattr(path, nm) != 0 &&
            xattr_critical(nm))
            rc = -1;
    }
    free(dnames);
    return rc;
}
#else
static int copy_xattrs_ex(const char *src, const char *dst, int skip_acl) { (void)src; (void)dst; (void)skip_acl; return 0; }
static int verify_xattrs_ex(const char *src, const char *dst, int skip_acl) { (void)src; (void)dst; (void)skip_acl; return 0; }
static int copy_xattrs(const char *src, const char *dst) { (void)src; (void)dst; return 0; }
static int verify_xattrs(const char *src, const char *dst) { (void)src; (void)dst; return 0; }
static int sync_xattrs(const char *src, const char *dst) { (void)src; (void)dst; return 0; }
static int xattr_capture(const char *path, char **blob, size_t *blob_len)
{ (void)path; *blob = NULL; *blob_len = 0; return 0; }
static int xattr_restore_blob(const char *blob, size_t blob_len, const char *path)
{ (void)blob; (void)blob_len; (void)path; return 0; }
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
        /* deep49 B-P1-5: verify xattrs landed and the
         * final mode equals the source mode (ACL mask
         * drift re-clamped + re-copied once); mismatch
         * keeps the original, no rename */
        if (copy_xattrs(src, tmp) != 0) bad = -1;
        else if (verify_xattrs(src, tmp) != 0) bad = -1;
        struct stat mst;
        if (bad == 0 && (stat(tmp, &mst) != 0 ||
            (mst.st_mode & 07777) != (st.st_mode & 07777))) {
            if (chmod(tmp, st.st_mode & 07777) != 0 ||
                copy_xattrs(src, tmp) != 0 ||
                verify_xattrs(src, tmp) != 0 ||
                stat(tmp, &mst) != 0 ||
                (mst.st_mode & 07777) != (st.st_mode & 07777))
                bad = -1;
        }
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, tmp, ts, 0);
        if (bad == 0 && rename(tmp, dst) != 0) bad = -1;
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
#ifndef CCS_NO_SELFTEST
int txn_test_copy_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65])
{
    return copy_file_bytes_checked(src, dst, expect, sha_hex);
}
#endif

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
#ifdef _WIN32
        /* deep29 B-P2-16：ADS（comp:stream）、尾随点/空格别名、
         * 保留设备名、8.3 短名（~n）一律拒绝，manifest 登记路径
         * 必须与实际落盘对象一一对应。 */
        if (len > 0 && (comp[len-1] == '.' || comp[len-1] == ' ')) return 0;
        {
            size_t bl = 0;
            while (bl < len && comp[bl] != '.' && comp[bl] != ':') bl++;
            static const char *const rsv[] = {"con","prn","aux","nul",
                "com1","com2","com3","com4","com5","com6","com7","com8","com9",
                "lpt1","lpt2","lpt3","lpt4","lpt5","lpt6","lpt7","lpt8","lpt9",NULL};
            for (int i = 0; rsv[i]; i++)
                if (strlen(rsv[i]) == bl && strncasecmp(comp, rsv[i], bl) == 0)
                    return 0;
            for (size_t k = 0; k < len; k++) {
                if (comp[k] == ':') return 0; /* ADS */
                if (comp[k] == '~' && k + 1 < len &&
                    comp[k+1] >= '0' && comp[k+1] <= '9') return 0; /* 8.3 */
            }
        }
#endif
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
    /* deep29 B-P2-15：盘符进镜像路径（snapdir/C/Windows/foo），
     * C:\\ 与 D:\\ 同名路径不再互相覆盖。 */
    if (p[0] && p[1] == ':') {
        char drive = (p[0] >= 'a' && p[0] <= 'z') ? (char)(p[0] - 'a' + 'A') : p[0];
        char *dst = str_fmt("%s/%c%s", snapdir, drive, p + 2);
        for (char *q = dst + strlen(snapdir); *q; q++)
            if (*q == '\\') *q = '/';
        return dst;
    }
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
/* deep46 B-P1-1: pop last vec entry (manifest append
 * failed: registration rolled back so retry redoes it) */
static void snapvec_pop_last(struct snap_entry **v, int *n)
{
    if (*n <= 0) return;
    (*n)--;
    free((*v)[*n].path);
    free((*v)[*n].link_target);
    free((*v)[*n].xattr_blob);
    memset(&(*v)[*n], 0, sizeof((*v)[*n]));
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
        e.have_link_owner = 1;
        e.link_uid = st.st_uid;
        e.link_gid = st.st_gid;
        struct stat tst;
        if (stat(path, &tst) == 0) {
            e.uid = tst.st_uid; /* deep46 B-P1-2 target owner */
            e.gid = tst.st_gid;
            e.have_target_owner = 1;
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
            if (!S_ISREG(tst.st_mode)) {
                /* link to dir/special: register link only,
                 * restore recreates link (dangling model) */
                e.link_dangling = 1;
                free(dst);
                snapvec_push(v, n, cap, &e);
                return 0;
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
    FILE *f = tfd >= 0 ? fdopen(tfd, "wb") : NULL;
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
 *   M\t<kind>\t<text>                          （deep16 B-P1-1 人工还原注记，
 *     如 Windows 注册表备份目录；undo 只打印不自动执行。旧版 undo
 *     读到 M 整轮拒绝，fail-closed，同 D/Q 先例。）
 * 兼容性：旧 manifest（无 V\t2 首行、S/L 只有 mode+path）会被 undo
 * 明确拒绝并报错（见 txn_undo），绝不按旧语义还原；追加时遇到旧
 * manifest 同样拒绝（不混写新旧语义）。D 记录是 v2 内的新增记录类型：
 * 旧版 undo 读到 D 会整轮拒绝（fail-closed），新版读旧 manifest 正常。 */
static int round_manifest_append_line(struct txn_round *r, const char *line_in)
{
    if (!r->backup_dir) return -1;
    if (txn_fault_manifest_once(line_in)) return -1;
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
        FILE *rf = fopen(mp, "rb");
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
    /* "ab"：文本模式写 CRLF 与增量摘要的 LF 口径漂移，undo 摘要
     * 校验恒不一致、行尾 \r 还污染路径字段（CI run #27 同扫）。 */
    FILE *f = fopen(mp, "ab");
#else
    /* POSIX 同口径：O_NOFOLLOW 追加打开，预置符号链接 manifest
     * 不得被跟随写（旧 fopen("a") 会跟随）。 */
    int mfd = open(mp, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    FILE *f = mfd >= 0 ? fdopen(mfd, "ab") : NULL;
    if (!f && mfd >= 0) close(mfd);
#endif
    free(mp);
    if (!f) return -1;
#ifndef _WIN32
    (void)fchmod(fileno(f), 0600); /* manifest 属主可信口径：0600 */
#endif
    char *line = xstrdup(line_in);
    int bad = 0;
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


static int round_manifest_append(struct txn_round *r, const struct snap_entry *e)
{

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
        else line = str_fmt("L\t%o\t%u\t%u\t%s\t%s\t%lld\t%ld\t%lu\t%u\t%u\t%s\n",
                            (unsigned)e->mode, (unsigned)e->uid, (unsigned)e->gid,
                            e->link_dangling ? "-" : e->sha256,
                            e->link_target,
                            e->mtime_sec, e->mtime_nsec, e->nlink,
                            (unsigned)(e->have_link_owner ? e->link_uid : e->uid),
                            (unsigned)(e->have_link_owner ? e->link_gid : e->gid),
                            e->path); /* deep46 B-P1-2 link owner fields; old undo rejects field count */
    } else {
        if (!e->have_sha) bad = 1;
        else line = str_fmt("S\t%o\t%u\t%u\t%s\t%lld\t%ld\t%lu\t%s\n",
                            (unsigned)e->mode, (unsigned)e->uid, (unsigned)e->gid,
                            e->sha256,
                            e->mtime_sec, e->mtime_nsec, e->nlink, e->path);
    }
    if (bad || !line) { free(line); return -1; }
    int rc = round_manifest_append_line(r, line);
    free(line);
    return rc;
}

#ifdef _WIN32
/* Windows 路径规范化：相对路径经 GetFullPathNameA 绝对化、8.3 短名
 * 分量（RUNNER~1 类）经 GetLongPathNameA 还原长名，再过
 * txn_path_safe。目标尚不存在（N 记录）时对父目录取长名再拼回
 * 末分量。失败返回 NULL，调用方按非规范路径拒绝（fail-closed）。
 * CI run #27：沙箱路径形态若含相对/短名分量，changed 动作会在
 * 快照入口被整批拒绝，症状与原子写失败不可区分。 */
static char *win_canonicalize_path(const char *path)
{
    char full[CCS_TXN_PATH_MAX];
    DWORD n = GetFullPathNameA(path, sizeof(full), full, NULL);
    if (n == 0 || n >= sizeof(full)) return NULL;
    char lng[CCS_TXN_PATH_MAX];
    n = GetLongPathNameA(full, lng, sizeof(lng));
    if (n > 0 && n < sizeof(lng)) return xstrdup(lng);
    /* 目标不存在：父目录长名 + 末分量 */
    char *dir = xstrdup(full);
    char *slash = strrchr(dir, '\\');
    char *fslash = strrchr(dir, '/');
    if (fslash && (!slash || fslash > slash)) slash = fslash;
    if (!slash || slash == dir) { free(dir); return xstrdup(full); }
    *slash = '\0';
    const char *base = slash + 1;
    n = GetLongPathNameA(dir, lng, sizeof(lng));
    char *out = (n > 0 && n < sizeof(lng))
                    ? str_fmt("%s\\%s", lng, base)
                    : xstrdup(full);
    free(dir);
    return out;
}
#endif

/* 同时登记本项快照与整轮快照（整轮只记首次，undo 用） */
static int ensure_snapshots(struct txn *t, const char *path)
{
    /* C-P1-1：入口统一词法规范化消 "." 分量后再校验/登记，
     * manifest 与去重只见规范形。 */
    char *np = path ? normalize_abs_path(path) : NULL;
#ifdef _WIN32
    if (np && !txn_path_safe(np)) {
        char *canon = win_canonicalize_path(np);
        if (canon) { free(np); np = canon; }
    }
#endif
    if (!np || !txn_path_safe(np)) {
        logf_(t, "  [snapshot] 拒绝非规范路径（须绝对、无 ..、无空分量/控制字符）：%s\n", path ? path : "(null)");
        free(np);
        return -1;
    }
    int before = t->round->nsnaps;
    int rc = -1;
    if (snapshot_into(t->round->backup_dir, &t->round->snaps, &t->round->nsnaps,
                      &t->round->capsnaps, &t->round->snapset, np) != 0) {
        logf_(t, "  [snapshot] 整轮快照失败 stage=round-copy path=%s errno=%d (%s)\n",
              np, errno, strerror(errno));
        goto done;
    }
    if (t->round->nsnaps > before) {
        /* deep46 B-P1-1: append first, register after;
         * failure rolls the vec entry back so a retry in
         * the same round re-snapshots and re-appends */
        if (round_manifest_append(t->round, &t->round->snaps[t->round->nsnaps - 1]) != 0) {
            logf_(t, "  [snapshot] manifest 追加失败 stage=manifest path=%s errno=%d (%s)\n",
                  np, errno, strerror(errno));
            snapvec_pop_last(&t->round->snaps, &t->round->nsnaps);
            goto done;
        }
        txn_snapset_add(&t->round->snapset, 0, np);
    }
    {
        int b2 = t->nsnaps;
        if (snapshot_into(t->snap_dir, &t->snaps, &t->nsnaps, &t->capsnaps,
                          &t->snapset, np) != 0) {
            logf_(t, "  [snapshot] 本项快照失败 stage=item-copy path=%s errno=%d (%s)\n",
                  np, errno, strerror(errno));
            goto done;
        }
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
#ifndef _WIN32
    if (xattr_capture(path, &e.xattr_blob,
                      &e.xattr_blob_len) != 0) {
        free(e.path);
        return -1;
    }
    e.have_xattrs = 1;
#endif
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
        if (round_manifest_append(t->round, &t->round->snaps[t->round->nsnaps - 1]) != 0) {
            snapvec_pop_last(&t->round->snaps, &t->round->nsnaps);
            goto done; /* deep46 B-P1-1 same rollback */
        }
        txn_snapset_add(&t->round->snapset, 0, np);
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
    /* deep29 B-P2-14：Windows 分支同验大小上限与 SHA256，
     * 镜像被替换/损坏/串台不得写回目标。 */
    if (lst.st_size > (off_t)CCS_ENG_MAX_READ_BYTES) { free(src); return -1; }
    char *data = NULL; size_t dlen = 0;
    int rc = eng_read(src, &data, &dlen);
    free(src);
    if (rc != 0) return -1;
    if (dlen > CCS_ENG_MAX_READ_BYTES) { free(data); return -1; }
    if (e->have_sha) {
        ccs_sha256_ctx hctx; unsigned char dg[32]; char hex[65];
        ccs_sha256_init(&hctx);
        ccs_sha256_update(&hctx, data, dlen);
        ccs_sha256_final(&hctx, dg);
        ccs_sha256_to_hex(dg, hex);
        if (strcmp(hex, e->sha256) != 0) { free(data); return -1; }
    }
    *buf = data;
    if (len) *len = dlen;
    return 0;
#endif
}

/* P2-10(a)：恢复链接自身属主（lchown，仅 root 且有属主记录）。
 * 失败返回 -1（与文件分支 chown 失败同口径，不静默）。 */
static int restore_link_owner(const struct snap_entry *e)
{
#ifndef _WIN32
    if ((e->have_link_owner || e->have_owner) && geteuid() == 0 &&
        lchown(e->path,
               e->have_link_owner ? e->link_uid : e->uid,
               e->have_link_owner ? e->link_gid : e->gid) != 0)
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
#ifndef _WIN32
        if (e->have_xattrs &&
            xattr_restore_blob(e->xattr_blob,
                               e->xattr_blob_len,
                               e->path) != 0)
            return -1;
#endif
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
        if (((e->is_link && e->have_target_owner) ||
             (!e->is_link && e->have_owner)) &&
            geteuid() == 0 && chown(dest, e->uid, e->gid) != 0)
            rc = -1; /* deep46 B-P1-2 old L: target owner unknown, skip */
#endif
        if (rc == 0 && chmod(dest, e->mode) != 0)
            rc = -1;
        if (rc == 0) {
            /* C-P2-4：xattr 同步回快照镜像集合（atomic_write 复制
             * 的是当前文件 xattr），随后还原 mtime。xattr 同步为
             * best-effort（无权限项忽略）；mtime 失败计还原失败。 */
#ifndef _WIN32
            char *mirror = mirror_path(snapdir, e->path);
            if (sync_xattrs(mirror, dest) != 0) rc = -1;
            free(mirror);
#endif
            if (restore_mtime(e, dest, 1) != 0) rc = -1;
            /* deep47 B-P2-5: link's own mtime too */
            if (rc == 0 && e->is_link &&
                restore_mtime(e, e->path, 0) != 0)
                rc = -1;
        }
    }
    free(data);
    return rc;
}

/* 返回还原失败的条数。失败时调用方必须保留本项快照目录（M7）。 */
/* deep49 B-P2-4: unknown prev only counts when the
 * inverse decision actually depends on that bit */
static int svc_prev_unknown_relevant(EngSvcOp op, int pa,
                                     int pe, int pm,
                                     int mask_native)
{
    switch (op) {
    case ENGSVC_DISABLE:
        return pe < 0 || pa < 0;
    case ENGSVC_MASK:
        if (mask_native)
            return pm < 0 || (pm < 0 && pe < 0) || pa < 0;
        return pe < 0 || pa < 0;
    case ENGSVC_ENABLE:
        return pe < 0;
    case ENGSVC_UNMASK:
        return mask_native ? pm < 0 : pe < 0;
    case ENGSVC_STOP:
    case ENGSVC_KILL:
    case ENGSVC_START:
    case ENGSVC_RELOAD:
        return pa < 0;
    default:
        return pa < 0 || pe < 0 || pm < 0;
    }
}
static int rollback_services(struct txn *t); /* 定义在 rollback_item 之后 */
static int step_is_irreversible(char **argv); /* 定义在后 */
/* deep29 B-P2-21：逆操作为 reg delete /v|/va|/ve 且失败时，
 * 先 query 同键同值：值本就不存在（正向 add 未生效）即原状，
 * 不计 rollback bad；query 证实值存在或无法判定才计失败。 */
static int inverse_reg_delete_already_absent(char **inv)
{
    const char *base = inv && inv[0] ? inv[0] : "";
    const char *slash = strrchr(base, '/');
    const char *bslash = strrchr(base, '\\');
    if (bslash && (!slash || bslash > slash)) slash = bslash;
    if (slash) base = slash + 1;
    if (strcasecmp(base, "reg") != 0 && strcasecmp(base, "reg.exe") != 0)
        return 0;
    if (!inv[1] || strcasecmp(inv[1], "delete") != 0 || !inv[2]) return 0;
    const char *qav[8]; int n = 0;
    qav[n++] = inv[0]; qav[n++] = "query"; qav[n++] = inv[2];
    for (int j = 3; inv[j] && n < 6; j++) {
        if ((strcasecmp(inv[j], "/v") == 0 && inv[j+1]) ||
            strcasecmp(inv[j], "/ve") == 0) {
            qav[n++] = inv[j];
            if (strcasecmp(inv[j], "/v") == 0) qav[n++] = inv[++j];
        }
    }
    qav[n] = NULL;
    EngResult qr = eng_shell_argv(qav);
    int absent = qr.rc != 0 && !qr.truncated;
    eng_result_free(&qr);
    return absent;
}

static const char *argv_base(const char *p);
static int base_is(const char *base, const char *name);
static int argv_skip_wrappers(char **argv);
static int tok_scenario_required_service(const char *tok);
/* deep39 B-P2：回滚不撤销 keepalive 成果。收集本项已执行
 * keepalive/finally/independent SVC 动作的 unit 集；同
 * unit 的非保活逆操作（SVC 逆向、逆 argv 停/禁/屏蔽、
 * enablement symlink 快照还原）一律跳过。回调保活 unit
 * 不透明，以 scenario required 集兜底：已执行回调保活
 * 时 required 服务同受保护。 */
static void unit_norm_into(const char *unit, char *buf, size_t bufsz)
{
    size_t li = 0;
    const char *b = argv_base(unit ? unit : "");
    for (; b[li] && li + 1 < bufsz; li++)
        buf[li] = (char)tolower((unsigned char)b[li]);
    buf[li] = '\0';
    /* deep45 B-P1-5: all unit suffixes, template
     * instance, alias canonicalisation */
    static const char *const sfx[] = {
        ".service", ".socket", ".timer", ".path",
        ".target", ".mount", ".automount", ".swap",
        ".scope", ".slice", ".device", NULL
    };
    for (int i = 0; sfx[i]; i++) {
        size_t l = strlen(buf), sl = strlen(sfx[i]);
        if (l > sl && strcmp(buf + l - sl, sfx[i]) == 0) {
            buf[l - sl] = '\0';
            break;
        }
    }
    char *at = strchr(buf, '@');
    if (at && at > buf) *at = '\0';
    static const struct { const char *a, *b; } alias[] = {
        {"ssh", "sshd"}, {"network-manager", "networkmanager"},
        {"dbus-broker", "dbus"}, {"cups", "cupsd"},
        {"named", "bind9"}, {"bind9", "bind9"},
        {"apache2", "apache2"}, {"httpd", "apache2"},
        {NULL, NULL}
    };
    for (int i = 0; alias[i].a; i++)
        if (strcmp(buf, alias[i].a) == 0) {
            snprintf(buf, bufsz, "%s", alias[i].b);
            break;
        }
}
static int rollback_keepalive_unit(struct txn *t, const char *unit)
{
    if (!unit || !*unit) return 0;
    char want[256];
    unit_norm_into(unit, want, sizeof(want));
    int cb_keepalive = 0;
    for (int i = 0; i < t->nacts; i++) {
        struct action *a = &t->acts[i];
        if (!a->executed) continue;
        if (!(a->keepalive || a->is_finally || a->independent))
            continue;
        if (a->verb == V_SVC && a->unit) {
            char have[256];
            unit_norm_into(a->unit, have, sizeof(have));
            if (strcmp(have, want) == 0) return 1;
        }
        if (a->verb == V_CALLBACK) cb_keepalive = 1;
    }
    if (cb_keepalive && tok_scenario_required_service(unit))
        return 1;
    return 0;
}
/* deep43 B-P1-2: service/invoke-rc.d option forms -
 * invoke-rc.d --force/--quiet/--try-anyway/
 * --disclose-deny/--no-fallback/--skip-systemd-native
 * UNIT ACTION; service --full-restart UNIT. Skip leading
 * flag options (bounded) to reach unit/action; shared by
 * direct argv, payload and rollback carriers. Returns
 * index of unit token or -1. */
static int svc_unit_index(char **toks, int lo, int hi)
{
    int j = lo;
    int skipped = 0;
    while (j < hi && toks[j] && toks[j][0] == '-' &&
           toks[j][1] && skipped < 8) {
        if (strcmp(toks[j], "--") == 0) { j++; break; }
        j++;
        skipped++;
    }
    return j < hi && toks[j] ? j : -1;
}
static int inverse_argv_stops_unit(char **inv, struct txn *t)
{
    if (!inv || !inv[0]) return 0;
    int start = argv_skip_wrappers(inv);
    if (!inv[start]) return 0;
    char **a = inv + start;
    const char *base = argv_base(a[0]);
    if (base_is(base, "systemctl")) {
        /* deep45 B-P1-5: verb set aligned with
         * svc_verb_destructive */
        static const char *const dverbs[] = {
            "stop", "disable", "mask", "kill", "restart",
            "try-restart", "condrestart", "reload",
            "force-reload", "reload-or-restart",
            "try-reload-or-restart", "reload-or-try-restart",
            "force-stop", "full-restart", "freeze",
            "preset", "preset-all", "clean", "set-property",
            "edit", "link", "revert", "bind", "mount-image",
            "reenable", NULL
        };
        for (int j = 1; a[j]; j++) {
            int dv = 0;
            for (int k = 0; dverbs[k]; k++)
                if (strcmp(a[j], dverbs[k]) == 0) dv = 1;
            if (dv) {
                for (int k = j + 1; a[k]; k++)
                    if (a[k][0] != '-' &&
                        rollback_keepalive_unit(t, a[k]))
                        return 1;
            }
        }
    }
    if (base_is(base, "service") || base_is(base, "invoke-rc.d")) {
        int na = 0;
        while (a[na]) na++;
        int ui = svc_unit_index(a, 1, na);
        if (ui > 0 && ui + 1 < na &&
            (strcmp(a[ui + 1], "stop") == 0 ||
             strcmp(a[ui + 1], "disable") == 0 ||
             strcmp(a[ui + 1], "restart") == 0 ||
             strcmp(a[ui + 1], "reload") == 0 ||
             strcmp(a[ui + 1], "force-reload") == 0 ||
             strcmp(a[ui + 1], "condrestart") == 0 ||
             strcmp(a[ui + 1], "--full-restart") == 0 ||
             strcmp(a[ui + 1], "force-stop") == 0) &&
            rollback_keepalive_unit(t, a[ui]))
            return 1;
    }
    if (base_is(base, "sc") || base_is(base, "net") ||
        base_is(base, "net1")) {
        for (int j = 1; a[j]; j++)
            if ((strcasecmp(a[j], "stop") == 0 ||
                 strcasecmp(a[j], "pause") == 0 ||
                 strcasecmp(a[j], "delete") == 0) &&
                a[j + 1] &&
                rollback_keepalive_unit(t, a[j + 1]))
                return 1;
    }
    if (base_is(base, "stop-service") || base_is(base, "spsv") ||
        base_is(base, "suspend-service") ||
        base_is(base, "remove-service") ||
        base_is(base, "restart-service")) {
        for (int j = 1; a[j]; j++)
            if (rollback_keepalive_unit(t, a[j])) return 1;
    }
    /* deep45 B-P1-5: kill family by unit/process name */
    if (base_is(base, "kill") || base_is(base, "killall") ||
        base_is(base, "pkill")) {
        for (int j = 1; a[j]; j++)
            if (a[j][0] != '-' &&
                rollback_keepalive_unit(t, a[j]))
                return 1;
    }
    return 0;
}
static int snapshot_is_keepalive_enablement(struct txn *t,
                                            const char *path)
{
    if (!path) return 0;
    if (strstr(path, ".wants/") || strstr(path, ".requires/"))
        return rollback_keepalive_unit(t, argv_base(path));
    /* deep45 B-P1-5: mask symlink / unit file / drop-in
     * under systemd system dirs for a keepalive unit */
    if (strstr(path, "/systemd/system/") ||
        strstr(path, "/systemd/user/")) {
        if (rollback_keepalive_unit(t, argv_base(path)))
            return 1;
        /* .../<unit>.service.d/override.conf */
        const char *d = strstr(path, ".d/");
        if (d) {
            const char *comp = d;
            while (comp > path && comp[-1] != '/') comp--;
            char unit[256];
            size_t ul = (size_t)(d - comp);
            if (ul > 0 && ul < sizeof(unit)) {
                memcpy(unit, comp, ul);
                unit[ul] = '\0';
                if (rollback_keepalive_unit(t, unit))
                    return 1;
            }
        }
    }
    return 0;
}
static int rollback_item(struct txn *t)
{
    int bad = 0;
    /* deep16 B-P1-1：先逆序执行已执行步的逆操作（注册表写回原值等），
     * 再还原文件快照、服务状态。无逆操作覆盖的已执行不可回滚步/
     * 动作计入 last_rollback_unreversed，上层据此如实报告，
     * 不得宣称“已还原本项”。 */
    t->last_rollback_unreversed = 0;
    for (int i = t->nacts - 1; i >= 0; i--) {
        struct action *a = &t->acts[i];
        if (!a->executed) continue;
        /* deep35 B-P2-4：independent/finally/keepalive/no_inverse
         * 动作豁免回滚——不跑逆操作、不计 unreversed（语义即
         * 独立提交/保活，同批失败不撤销；旧实现只在
         * rollback_services 查 no_inverse/independent，
         * finally 保活步仍被逆向/unreversed 误计） */
        if (a->independent || a->is_finally || a->keepalive ||
            a->no_inverse)
            continue;
        if (a->verb == V_PKG_INSTALL || a->verb == V_FW ||
            a->verb == V_QUARANTINE)
            t->last_rollback_unreversed++;
        /* deep19 A：回调动作（守卫只读模拟不计；装包回调标
         * irreversible 才计无逆操作副作用） */
        if (a->verb == V_CALLBACK && a->irreversible)
            t->last_rollback_unreversed++;
        for (int j = a->nsteps - 1; j >= 0; j--) {
            struct step_store *s = &a->steps[j];
            if (!s->executed) continue;
            if (s->inverse_argv) {
                if (inverse_argv_stops_unit(s->inverse_argv, t)) {
                    logf_(t, "  [rollback] 逆操作会撤销 keepalive "
                             "成果，跳过：%s\n",
                          s->inverse_argv[0]);
                    continue;
                }
                /* deep33 B-P1-2：逆操作执行期复查中央防线
                 * （排队后脚本文件被同 txn 改写的 TOCTOU）。 */
                if (step_forbidden_reboot_dm(s->inverse_argv)) {
                    logf_(t, "  [rollback] 逆操作被中央防线拒绝，未执行：%s\n",
                          s->inverse_argv[0]);
                    bad++;
                    continue;
                }
                EngResult r = eng_shell_argv((const char **)s->inverse_argv);
                if (r.rc != 0 && inverse_reg_delete_already_absent(s->inverse_argv)) {
                    logf_(t, "  [rollback] 逆操作目标本就不存在，视为已还原：%s\n",
                          s->inverse_argv[0]);
                    eng_result_free(&r);
                    continue;
                }
                if (r.rc != 0) {
                    logf_(t, "  [rollback] 警告：逆操作 %s 失败（rc=%d）%s%s\n",
                          s->inverse_argv[0], r.rc,
                          r.err && *r.err ? "：" : "",
                          r.err ? r.err : "");
                    bad++;
                } else {
                    logf_(t, "  [rollback] 逆操作已执行：%s\n",
                          s->inverse_argv[0]);
                }
                eng_result_free(&r);
            } else if (step_is_irreversible(s->argv)) {
                t->last_rollback_unreversed++;
            }
        }
    }
    for (int i = t->nsnaps - 1; i >= 0; i--) {
        if (snapshot_is_keepalive_enablement(t, t->snaps[i].path)) {
            logf_(t, "  [rollback] enablement 快照属 keepalive "
                     "成果，不还原：%s\n", t->snaps[i].path);
            continue;
        }
        if (restore_entry(t->snap_dir, &t->snaps[i]) != 0) {
            logf_(t, "  [rollback] 警告：还原 %s 失败\n", t->snaps[i].path);
            bad++;
        }
    }
    bad += rollback_services(t);
    if (t->last_rollback_unreversed > 0)
        logf_(t, "  [rollback] 注意：%d 个已执行命令副作用无逆操作覆盖，"
                 "未回滚（文件快照还原不等于整项还原）\n",
              t->last_rollback_unreversed);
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

/* deep51 B-P2-4: runtime layer inverse decision.
 * prev unitfile 5=enabled-runtime, 4=masked-runtime.
 * Returns 0 none, 1 re-assert enable --runtime,
 * 2 re-assert mask --runtime. Persistent inverse from
 * svc_inverse_ops already removes the persistent layer
 * the forward op added; the runtime layer must be
 * re-asserted or rollback silently loses it. */
static int svc_runtime_inverse(EngSvcOp op, int prev_unitfile)
{
    if (prev_unitfile == 5 &&
        (op == ENGSVC_ENABLE || op == ENGSVC_DISABLE))
        return 1;
    if (prev_unitfile == 4 &&
        (op == ENGSVC_MASK || op == ENGSVC_UNMASK))
        return 2;
    return 0;
}
static int rollback_services(struct txn *t)
{
    int bad = 0;
    for (int i = t->nacts - 1; i >= 0; i--) {
        struct action *a = &t->acts[i];
        if (a->verb != V_SVC || !a->have_svc_prev) continue;
        /* deep19 A P0-2：保活动作永不逆向——回滚不得反停/
         * 反禁用/重新 mask 刚救活的 required 服务 */
        if (a->no_inverse || a->independent || a->is_finally ||
            a->keepalive) continue;
        if (rollback_keepalive_unit(t, a->unit)) continue;
        EngSvcOp inv[2];
        int ninv = svc_inverse_ops(a->svc_op, a->svc_prev_active,
                                   a->svc_prev_enabled, a->svc_prev_masked,
                                   eng_probe()->svc == SVC_SYSTEMD, inv);
        /* deep48 B-P2: unknown prev state means the
         * inverse may be incomplete - count it as
         * unreversed/bad, never claim full restore */
        if (svc_prev_unknown_relevant(
                a->svc_op, a->svc_prev_active,
                a->svc_prev_enabled, a->svc_prev_masked,
                eng_probe()->svc == SVC_SYSTEMD)) {
            t->last_rollback_unreversed++;
            bad++;
            logf_(t, "  [rollback] 警告：服务 %s 执行前状态未知"
                     "（active=%d enabled=%d masked=%d），"
                     "逆向可能不完整，计未回滚\n",
                  a->unit, a->svc_prev_active,
                  a->svc_prev_enabled, a->svc_prev_masked);
        }
        int rt_inv = svc_runtime_inverse(a->svc_op,
                                         a->svc_prev_unitfile);
        if (ninv == 0 && rt_inv == 0) continue;
        EngResult diag = {0};
        int rc = 0;
        for (int k = 0; k < ninv; k++) {
            /* deep29 B-P2-20：每步前释放上一轮 diag，eng_service
             * 入口置 NULL 不释放，复用会泄漏并丢前一步说明。 */
            eng_result_free(&diag);
            memset(&diag, 0, sizeof(diag));
            rc = eng_service(inv[k], a->unit, &diag);
            if (rc != 0) break; /* 首步失败即停，不继续拉起/停止 */
        }
        if (rc == 0 && rt_inv != 0) {
            const char *rtav[6];
            rtav[0] = "systemctl";
            rtav[1] = rt_inv == 1 ? "enable" : "mask";
            rtav[2] = "--runtime";
            rtav[3] = "--";
            rtav[4] = a->unit;
            rtav[5] = NULL;
            EngResult rr = eng_shell_argv(rtav);
            if (rr.rc != 0) {
                rc = -1;
                t->last_rollback_unreversed++;
                logf_(t, "  [rollback] 警告：服务 %s runtime 层恢复失败（prev_unitfile=%d），计未回滚\n",
                      a->unit, a->svc_prev_unitfile);
            }
            eng_result_free(&rr);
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
    /* deep52 B-P2-2: unreversed side effects keep the
     * snapshot too - bad==0 alone must not delete the
     * only recovery evidence. */
    if (bad == 0 && t->last_rollback_unreversed == 0) {
        if (t->snap_dir) rm_rf(t->snap_dir);
        return;
    }
    if (bad == 0) {
        if (t->snap_dir) t->last_rollback_snap = xstrdup(t->snap_dir);
        logf_(t, "[%s] 回滚有 %d 项副作用未能逆转，已保留本项快照目录：%s\n",
              t->item_id, t->last_rollback_unreversed,
              t->snap_dir ? t->snap_dir : "(无)");
        return;
    }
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
    for (int i = 0; i < r->nsnaps; i++) { free(r->snaps[i].path); free(r->snaps[i].link_target); free(r->snaps[i].xattr_blob); }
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
        if (!round || !round->backup_dir) { free(t->queue_failure_msg);
    free(t->item_id); free(t); return NULL; }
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
#ifdef _WIN32
        /* deep29 B-P2-17：Windows 备份目录建后复验非 reparse */
        if (!txn_trusted_dir_ok(round->backup_dir)) {
            free(t->item_id); free(t); return NULL;
        }
#endif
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
int txn_queue_failures(const struct txn *t, const char **msg_out)
{
    if (msg_out) *msg_out = t ? t->queue_failure_msg : NULL;
    return t ? t->queue_failures : 0;
}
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
        if (a->steps[i].inverse_argv) {
            for (int j = 0; a->steps[i].inverse_argv[j]; j++)
                free(a->steps[i].inverse_argv[j]);
            free(a->steps[i].inverse_argv);
        }
    }
    free(a->note_kind); free(a->note_text);
    if (a->cb_free && a->cb_ctx) a->cb_free(a->cb_ctx);
    free(a->cb_desc);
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
    for (int i = 0; i < t->nsnaps; i++) { free(t->snaps[i].path); free(t->snaps[i].link_target); free(t->snaps[i].xattr_blob); }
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
int txn_last_rollback_unreversed(const struct txn *t)
{ return t ? t->last_rollback_unreversed : 0; }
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


/* deep23 补充（src_2 分层/按配置修复口径）：grub/bootloader
 * 类只查不改。scan 可读 /etc/default/grub、grub.cfg 并报告，
 * fix 队列不得写引导配置、不得隔离/改权限/移动引导文件，
 * 也不得借 update-grub 等命令重建引导面。路径按组件边界
 * 匹配，沙箱根前缀（<root>/etc/default/grub）同判；普通
 * 文件名含 grub（如 ~/grub-notes.txt）不误伤。 */
/* deep29 B-P1-2：判定前词法规范化（\→/、消空分量/./..），
 * /boot//grub、/boot/./grub、/boot/x/../grub 与规范形同判；
 * 组件序列大小写不敏感（Windows 引导面 C:\Windows\Boot）。 */
static char *normalize_for_protected(const char *path)
{
    char *copy = xstrdup(path ? path : "");
    for (char *q = copy; *q; q++) if (*q == '\\') *q = '/';
    char **parts = NULL; int n = 0, cap = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) { if (n > 0) free(parts[--n]); continue; }
        /* deep30 B-P2：Windows ADS (grub.cfg:$DATA) 与尾随
         * 点/空格 (BCD.) 剥除后同判；盘符 C: 剥为 C。 */
        { char *colon = strchr(tok, ':'); if (colon && colon != tok) *colon = '\0';
          size_t tl = strlen(tok);
          while (tl > 0 && (tok[tl-1] == '.' || tok[tl-1] == ' ')) tok[--tl] = '\0';
          if (!tok[0]) continue; }
        if (n == cap) { cap = cap ? cap * 2 : 16;
            parts = xrealloc(parts, (size_t)cap * sizeof(char *)); }
        parts[n++] = xstrdup(tok);
    }
    free(copy);
    struct sbuf sb; sb_init(&sb);
    for (int i = 0; i < n; i++) {
        if (i) sb_add(&sb, "/");
        sb_add(&sb, parts[i]);
        free(parts[i]);
    }
    free(parts);
    if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
    return sb.buf;
}
static int path_has_component_seq(const char *path, const char *seq)
{
    if (!path || !seq) return 0;
    char *np = normalize_for_protected(path);
    size_t sl = strlen(seq);
    int hit = 0;
    for (const char *p = np; *p; p++) {
        if (strncasecmp(p, seq, sl) != 0) continue;
        int before_ok = (p == np || p[-1] == '/');
        char after = p[sl];
        int after_ok = (after == '\0' || after == '/');
        if (before_ok && after_ok) { hit = 1; break; }
    }
    free(np);
    return hit;
}
static int bootloader_path_forbidden(const char *path)
{
    static const char *const seqs[] = {
        "etc/default/grub", "etc/default/grub.d", "etc/grub.d",
        "etc/default/grub.cfg",
        "boot/grub", "boot/grub2", "boot/efi",
        /* deep29 B-P1-2：grub.cfg 本体、ESP、Windows 引导面、
         * BCD 文件与 BCD hive 注册表路径同锁。 */
        "boot/grub.cfg", "boot/grub2.cfg", "grub.cfg", "grub2.cfg",
        /* deep30 B-P2：裸 efi 组件全锁过宽（任意含 efi 目录的
         * 路径禁写），收窄为 ESP 形态；末组件为 efi 与 8.3
         * 短名形态在下方单独判。 */
        "efi/boot", "efi/microsoft", "efi/systemd", "efi/refind",
        "windows/boot", "boot/bcd", "bcd00000000",
        "microsoft/boot",
        /* deep33 B-P2-1：systemd-boot 条目/配置同锁 */
        "boot/loader", "loader/entries", "loader/loader.conf",
        /* deep34 A-P1-3：Windows 域/引导关键面同锁。SYSVOL/
         * NTDS 可在非默认盘符/路径，裸组件一并锁（fix 变更
         * 类动作不得触碰，scan 只读不受影响）；hive 目录
         * windows/system32/config 整锁（SAM/SECURITY/SYSTEM）；
         * bootmgr/Recovery 同锁。deep34 B-P2-11：sysrq 触发
         * 面同锁（tee/dd of= 写入即重启/关机）。 */
        "windows/sysvol", "windows/sysvol_dfsr", "sysvol",
        "sysvol_dfsr", "windows/ntds", "ntds",
        "windows/system32/config", "bootmgr", "bootmgr.efi",
        "bootsect.bak", "windows/system32/recovery",
        "recovery/windowsre", "windows/recovery",
        "proc/sysrq-trigger", "sysrq-trigger",
        "proc/sys/kernel/sysrq", NULL
    };
    if (!path || !*path) return 0;
    for (int i = 0; seqs[i]; i++)
        if (path_has_component_seq(path, seqs[i])) return 1;
    /* 末组件 efi（ESP 挂载点本体）与受保护名 8.3 短名
     * (GRUB~1.CFG / BCD000~1) 同锁。 */
    {
        char *np = normalize_for_protected(path);
        const char *last = strrchr(np, '/');
        last = last ? last + 1 : np;
        int hit = strcasecmp(last, "efi") == 0;
        static const char *const prot[] = {
            "grub", "grub2", "bcd", "efi", "boot", "microsoft", NULL
        };
        for (const char *p = np; *p && !hit; p++) {
            if (p != np && p[-1] != '/') continue;
            const char *tilde = strchr(p, '~');
            const char *slash = strchr(p, '/');
            if (!tilde || (slash && tilde > slash)) continue;
            size_t pl = (size_t)(tilde - p);
            if (pl < 3 || !isdigit((unsigned char)tilde[1])) continue;
            for (int i = 0; prot[i]; i++)
                if (strncasecmp(prot[i], p, pl) == 0 &&
                    strlen(prot[i]) > pl) hit = 1;
        }
        free(np);
        if (hit) return 1;
    }
    return 0;
}
/* deep23 收尾残余 5：DM 选择面 FS 路径同锁。改
 * default-display-manager / display-manager.service 链接、
 * default.target/graphical.target 即切 DM/改默认启动目标，
 * FS 写/隔离/文件变更命令一律拒绝；只读 scan 不受影响。
 * display-manager.service/default-display-manager 按组件
 * 匹配（/etc、/usr/lib、graphical.target.wants 下同判），
 * default/graphical target 只锁 systemd 单元目录形态，
 * 普通 /tmp/default.target 不误伤。 */
static int dm_selection_path_forbidden(const char *path)
{
    static const char *const seqs[] = {
        "default-display-manager", "display-manager.service",
        "etc/systemd/system/default.target",
        "etc/systemd/system/graphical.target",
        "usr/lib/systemd/system/default.target",
        "usr/lib/systemd/system/graphical.target",
        "lib/systemd/system/default.target",
        "lib/systemd/system/graphical.target",
        "run/systemd/system/default.target",
        "run/systemd/system/graphical.target",
        /* deep33 B-P2-1：wants 链接目录创建即改默认目标面 */
        "graphical.target.wants", "default.target.wants",
        "multi-user.target.wants", NULL
    };
    if (!path || !*path) return 0;
    for (int i = 0; seqs[i]; i++)
        if (path_has_component_seq(path, seqs[i])) return 1;
    return 0;
}
static int protected_path_forbidden(const char *path)
{
    return bootloader_path_forbidden(path) ||
           dm_selection_path_forbidden(path);
}

/* deep34 B-P1-4：FS 写内容 payload 检查。高风险目标
 * （cron/systemd unit/kernel hook/initramfs/profile/rc/
 * autostart/at spool）的内容本身即定时/启动执行面，写入
 * 重启/关机/切 DM/grub 载荷与直接排步同级拒绝；普通
 * 文档路径不查内容，避免误伤。排队期查排队路径+内容，
 * 执行期在 exec_fs 复查（符号链接目标同查）。 */
static int payload_forbidden(const char *payload);
static int fs_high_risk_path(const char *path)
{
    static const char *const seqs[] = {
        "etc/cron.d", "etc/crontab", "etc/anacrontab",
        "etc/cron.daily", "etc/cron.hourly", "etc/cron.weekly",
        "etc/cron.monthly", "var/spool/cron", "var/spool/at",
        "etc/systemd/system", "usr/lib/systemd/system",
        "lib/systemd/system", "run/systemd/system",
        "etc/systemd/user", "usr/lib/systemd/user",
        "config/systemd/user",
        "etc/kernel/postinst.d", "etc/kernel/postrm.d",
        "etc/kernel/preinst.d", "etc/kernel/prerm.d",
        "etc/initramfs-tools/hooks", "etc/initramfs-tools/scripts",
        "usr/share/initramfs-tools/hooks",
        "usr/share/initramfs-tools/scripts",
        "etc/profile", "etc/profile.d", "etc/bash.bashrc",
        "etc/zsh/zshrc", "etc/rc.local", "etc/init.d",
        "etc/xdg/autostart", "config/autostart",
        /* deep35 B-P1-5：执行面/认证面/包管理 hook 清单补齐
         * （apt.conf.d 的 DPkg::Pre-Invoke、pam.d/sudoers.d
         * 认证链、udev/NetworkManager dispatcher 事件脚本、
         * ld.so.preload 全进程注入、modules-load/sysctl.d
         * 开机面、DM drop-in 配置面） */
        "etc/apt/apt.conf.d", "etc/apt/sources.list.d",
        "etc/pam.d", "etc/sudoers.d", "etc/sudoers",
        "etc/udev/rules.d", "lib/udev/rules.d",
        "usr/lib/udev/rules.d",
        "etc/NetworkManager/dispatcher.d",
        "etc/ld.so.preload", "etc/ld.so.conf.d",
        "etc/modules-load.d", "usr/lib/modules-load.d",
        "lib/modules-load.d", "etc/modprobe.d",
        "etc/sysctl.d", "usr/lib/sysctl.d", "lib/sysctl.d",
        "etc/lightdm/lightdm.conf.d", "etc/lightdm/lightdm.conf",
        "etc/gdm3", "etc/gdm", "etc/sddm.conf.d",
        "etc/sddm.conf", "etc/security", "etc/ssh/sshd_config.d",
        "etc/dpkg/dpkg.cfg.d", "etc/ca-certificates",
        "usr/local/lib/systemd/system",
        /* deep36 B-P2：FS 高风险主文件清单（不只目录）——
         * 账户/认证/网络/启动主文件写入危险载荷同锁 */
        "etc/passwd", "etc/shadow", "etc/group", "etc/gshadow",
        "etc/hosts", "etc/resolv.conf", "etc/nsswitch.conf",
        "etc/login.defs", "etc/securetty", "etc/shells",
        "etc/fstab", "etc/crypttab", "etc/inittab",
        "etc/ssh/sshd_config", "etc/apt/sources.list",
        "etc/pam.conf", "etc/ld.so.conf", "etc/environment",
        "etc/hostname", "etc/machine-id", "etc/cron.allow",
        "etc/cron.deny", "etc/at.allow", "etc/at.deny",
        "etc/systemd/system.conf", "etc/systemd/journald.conf",
        "etc/systemd/resolved.conf", "etc/network/interfaces",
        "etc/netplan", "etc/NetworkManager/NetworkManager.conf",
        "etc/wpa_supplicant", "etc/default/locale",
        "etc/locale.conf", "etc/vconsole.conf",
        "windows/system32/config/sam",
        "windows/system32/config/security",
        "windows/system32/config/system",
        "windows/system32/config/software", NULL
    };
    if (!path || !*path) return 0;
    for (int i = 0; seqs[i]; i++)
        if (path_has_component_seq(path, seqs[i])) return 1;
    char *np = normalize_for_protected(path);
    const char *last = strrchr(np, '/');
    last = last ? last + 1 : np;
    static const char *const names[] = {
        ".bashrc", ".bash_profile", ".profile", ".zshrc",
        ".xprofile", ".xsessionrc", NULL
    };
    int hit = 0;
    for (int i = 0; names[i]; i++)
        if (strcasecmp(last, names[i]) == 0) hit = 1;
    free(np);
    return hit;
}
static int fs_content_forbidden(const char *path, const char *content)
{
    if (!path || !content) return 0;
    if (!fs_high_risk_path(path)) return 0;
    /* deep45: comment lines are not executed (remediation
     * rewrites comment out backdoor cron lines; scanning
     * them blocks the cleanup itself) */
    char *copy = xstrdup(content);
    char *w = copy;
    for (char *r = copy; *r;) {
        char *eol = strchr(r, '\n');
        size_t ll = eol ? (size_t)(eol - r + 1) : strlen(r);
        const char *q = r;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '#') {
            memmove(w, r, ll);
            w += ll;
        }
        r += ll;
    }
    *w = '\0';
    int hit = payload_forbidden(copy);
    free(copy);
    return hit;
}

/* ---------- FS 动词排队 ---------- */
int txn_queue_fs_set(struct txn *t, const char *path, const char *key, const char *line)
{
    if (!t || !path || !key || !line || protected_path_forbidden(path) ||
        fs_content_forbidden(path, line)) return -1;
    struct action *a = queue_action(t, V_FS_SET);
    a->path = xstrdup(path); a->key = xstrdup(key); a->line = xstrdup(line);
    return 0;
}

int txn_queue_fs_append(struct txn *t, const char *path, const char *line)
{
    if (!t || !path || !line || protected_path_forbidden(path) ||
        fs_content_forbidden(path, line)) return -1;
    struct action *a = queue_action(t, V_FS_APPEND);
    a->path = xstrdup(path); a->line = xstrdup(line);
    return 0;
}

int txn_queue_fs_write(struct txn *t, const char *path, const char *content)
{
    if (!t || !path || !content || protected_path_forbidden(path) ||
        fs_content_forbidden(path, content)) return -1;
    struct action *a = queue_action(t, V_FS_WRITE);
    a->path = xstrdup(path); a->text = xstrdup(content);
    return 0;
}

/* FS_WRITE 的严格变体：目标是符号链接时拒绝执行（不跟随写），用于
 * 用户可控命名空间（家目录、Web 根等）的重写。 */
int txn_queue_fs_write_nofollow(struct txn *t, const char *path, const char *content)
{
    if (!t || !path || !content || protected_path_forbidden(path) ||
        fs_content_forbidden(path, content)) return -1;
    struct action *a = queue_action(t, V_FS_WRITE);
    a->path = xstrdup(path); a->text = xstrdup(content);
    a->no_follow = 1;
    return 0;
}

/* 不跟随 + 强制模式写（审查 P1）：新建与既有文件一律按 mode 落盘，
 * 用于含敏感内容的文件（弱密码记录 0600）。 */
int txn_queue_fs_write_nofollow_mode(struct txn *t, const char *path, const char *content, mode_t mode)
{
    if (!t || !path || !content || protected_path_forbidden(path) ||
        fs_content_forbidden(path, content)) return -1;
    struct action *a = queue_action(t, V_FS_WRITE);
    a->path = xstrdup(path); a->text = xstrdup(content);
    a->no_follow = 1;
    a->write_mode = mode;
    return 0;
}

int txn_queue_fs_comment(struct txn *t, const char *path, const char *ere)
{
    if (!t || !path || !ere || protected_path_forbidden(path)) return -1;
    struct action *a = queue_action(t, V_FS_COMMENT);
    a->path = xstrdup(path); a->pattern = xstrdup(ere);
    return 0;
}

/* FS_COMMENT 的严格变体（同上：不跟随符号链接）。 */
int txn_queue_fs_comment_nofollow(struct txn *t, const char *path, const char *ere)
{
    if (!t || !path || !ere || protected_path_forbidden(path)) return -1;
    struct action *a = queue_action(t, V_FS_COMMENT);
    a->path = xstrdup(path); a->pattern = xstrdup(ere);
    a->no_follow = 1;
    return 0;
}

static int queue_insert(struct txn *t, enum verb v, const char *path, const char *anchor, const char *line)
{
    if (!t || !path || !anchor || !line || protected_path_forbidden(path) ||
        fs_content_forbidden(path, line)) return -1;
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
    if (!t || !path || !ere || protected_path_forbidden(path)) return -1;
    struct action *a = queue_action(t, V_FS_BUMP_SUCCESS);
    a->path = xstrdup(path); a->pattern = xstrdup(ere); a->delta = delta;
    return 0;
}

int txn_queue_fs_strip_token(struct txn *t, const char *path, const char *line_ere, const char *glob)
{
    if (!t || !path || !glob || protected_path_forbidden(path)) return -1;
    struct action *a = queue_action(t, V_FS_STRIP_TOKEN);
    a->path = xstrdup(path);
    a->pattern = line_ere ? xstrdup(line_ere) : NULL;
    a->glob = xstrdup(glob);
    return 0;
}

int txn_queue_fs_token_append(struct txn *t, const char *path, const char *line_ere,
                              const char *key_prefix, const char *token)
{
    /* deep35 B-P1-5：key_prefix 同查（最终行 = 原行 + token，
     * key_prefix 承载载荷不得漏检）；执行期再查最终行 */
    if (!t || !path || !line_ere || !key_prefix || !token ||
        protected_path_forbidden(path) ||
        fs_content_forbidden(path, token) ||
        fs_content_forbidden(path, key_prefix)) return -1;
    struct action *a = queue_action(t, V_FS_TOKEN_APPEND);
    a->path = xstrdup(path); a->pattern = xstrdup(line_ere);
    a->key_prefix = xstrdup(key_prefix); a->token = xstrdup(token);
    return 0;
}

/* ---------- 执行类动词排队 ---------- */
/* 前置声明：argv 启发式 helper 定义在后（run_step_snapshot_guard 附近），
 * step_is_irreversible 在前使用。 */
static const char *argv_base(const char *p);
/* deep30 B-P0-2：命令名规范化比对。全路径形态（C:\\Windows\\...\\
 * powershell.exe）、尾随点/空格（Windows 剥除）、.exe/.com/.bat/
 * .cmd 后缀、ADS 冒号后缀、8.3 短名（POWERS~1.EXE）与裸名同判，
 * 中央防线不再只认裸名。8.3 按 ~ 前缀与目标名比对（保守方向：
 * 只用于防线/分类判定，多拦不多放）。 */
static void base_norm(const char *in, char *out, size_t out_sz)
{
    size_t n = 0;
    if (!in) in = "";
    while (*in == '"' || *in == '\'') in++;
    /* deep31 B-P1-4：盘符相对 C:shutdown.exe——单字母+冒号
     * 前缀先剥（旧口径冒号截断得 "c" 绕过）；其余冒号仍作
     * ADS 后缀截断。cmd caret 转义 shut^down 去 ^。 */
    if (isalpha((unsigned char)in[0]) && in[1] == ':') in += 2;
    for (const char *q = in; *q && *q != ':' && *q != '"' && *q != '\''; q++) {
        if (*q == '^') continue;
        if (n + 1 < out_sz) out[n++] = (char)tolower((unsigned char)*q);
    }
    out[n] = '\0';
    while (n > 0 && (out[n-1] == '.' || out[n-1] == ' ')) out[--n] = '\0';
    static const char *const exts[] = {".exe", ".com", ".bat", ".cmd", ".ps1", ".scr", ".pif", ".msi", NULL}; /* deep33 B-P2-1 */
    for (int i = 0; exts[i]; i++) {
        size_t el = strlen(exts[i]);
        if (n > el && strcmp(out + n - el, exts[i]) == 0) { out[n-el] = '\0'; break; }
    }
    while (n > 0 && (out[strlen(out)-1] == '.' || out[strlen(out)-1] == ' '))
        out[strlen(out)-1] = '\0';
}
static int base_is(const char *base, const char *name)
{
    char b[256], t[256];
    base_norm(base, b, sizeof(b));
    base_norm(name, t, sizeof(t));
    if (strcmp(b, t) == 0) return 1;
    char *tilde = strchr(b, '~');
    if (tilde && tilde > b && isdigit((unsigned char)tilde[1])) {
        size_t pl = (size_t)(tilde - b);
        if (pl >= 3 && strncmp(t, b, pl) == 0 && strlen(t) > pl) return 1;
    }
    return 0;
}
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
        "mount", "umount",
        /* deep45 B-P1-6: extraction/sync/checkout rewrite
         * trees beyond snapshot granularity */
        "tar", "rsync", "unzip", "7z", "git",
        /* deep47 B-P1-9: xattr/ACL/attr restore is
         * best-effort at the edges - mark honestly */
        "setcap", "setfacl", "chattr", NULL
    };
    for (int i = 0; always[i]; i++)
        if (base_is(base, always[i])) return 1;
    /* deep16 B-P1-1：Windows 注册表/策略/审计写入无文件快照覆盖，
     * 必须标不可回滚（带 inverse_argv 时 queue_steps 豁免标记，
     * 回滚走逆操作）。只读子命令（reg query/export、auditpol /get、
     * secedit /export）不标。 */
    if ((base_is(base, "reg") || base_is(base, "reg.exe")) && a[1])
        return strcmp(a[1], "add") == 0 || strcmp(a[1], "delete") == 0 ||
               strcmp(a[1], "import") == 0 || strcmp(a[1], "restore") == 0;
    if (base_is(base, "secedit") || base_is(base, "secedit.exe")) {
        for (int j = 1; a[j]; j++)
            if (strcmp(a[j], "/configure") == 0) return 1;
        return 0;
    }
    if (base_is(base, "auditpol") || base_is(base, "auditpol.exe")) {
        for (int j = 1; a[j]; j++)
            if (strcmp(a[j], "/set") == 0 || strcmp(a[j], "/restore") == 0 ||
                strcmp(a[j], "/clear") == 0) return 1;
        return 0;
    }
    if ((base_is(base, "sc") || base_is(base, "sc.exe")) && a[1])
        return strcmp(a[1], "config") == 0 || strcmp(a[1], "delete") == 0 ||
               strcmp(a[1], "create") == 0 || strcmp(a[1], "sdset") == 0;
    if (base_is(base, "netsh") || base_is(base, "netsh.exe"))
        return 1;
    /* D4-P1-4：递归判定用簇展开（与 recursive_op_kind 同口径），
     * find 增加 -execdir/-ok/-okdir/-delete/-fls。 */
    if (base_is(base, "rm"))
        return argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "recursive");
    if (base_is(base, "userdel"))
        return argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "remove");
    if (base_is(base, "chmod") || base_is(base, "chown") ||
        base_is(base, "chgrp"))
        return argv_cluster_has(a, 1, 'R') || argv_has_long(a, 1, "recursive");
    if (base_is(base, "cp"))
        return argv_cluster_has(a, 1, 'r') || argv_cluster_has(a, 1, 'R') ||
               argv_has_long(a, 1, "recursive");
    /* D5-P1-8：mv 无 -r 标志，但移目录源即整树移动；源操作数含已存在目录
     * 时标不可回滚（与快照防线的树快照互补：超限等无法快照时仍有标记兜底，
     * dry-run 明示）。文件 mv 不受影响（生产调用点只 mv 文件）。 */
    if (base_is(base, "mv"))
        return mv_has_dir_source(a);
    if (base_is(base, "find")) {
        for (int j = 1; a[j]; j++) {
            if (strcmp(a[j], "-exec") == 0 || strcmp(a[j], "-execdir") == 0 ||
                strcmp(a[j], "-ok") == 0 || strcmp(a[j], "-okdir") == 0 ||
                strcmp(a[j], "-delete") == 0 || strcmp(a[j], "-fls") == 0)
                return 1;
        }
    }
    return 0;
}

/* deep23 真机 P0 中央防线：fix 全程绝不重启、绝不切换
 * display manager，grub/bootloader 类只查不改。Debian TR2 fix 装 gdm3 切 DM 后登录循环
 * 锁死，用户明确要求以后不要有重启。拦截层放在 txn 队列
 * （所有 check 的 RUN/SVC/PKG 动作必经此处）：
 *  - reboot/shutdown/poweroff/halt/kexec/init 0|6、
 *    systemctl reboot|poweroff|halt|kexec|isolate 图形/多用户
 *    target、Windows shutdown/Restart-Computer 类一律拒绝入队；
 *  - DM 包（gdm3/lightdm/sddm/xdm/lxdm/slim/entrance 等）
 *    install/purge/remove 一律拒绝（装新 DM 会经 debconf
 *    改 default-display-manager 并重启登录界面；删当前 DM
 *    同样锁死）；桌面元包同拒（会连带拉入 DM）；
 *  - DM/display-manager 服务的任何变更类 SVC 动作拒绝
 *    （start/stop/enable/disable/mask/reload/kill/unmask），
 *    查询类放行。DM 状态只 audit、人工处理。
 * 返回 1=禁止。 */
static int dm_bare_name(const char *s, char *bare, size_t bare_sz)
{
    if (!s || !*s) return 0;
    /* deep51 A-P1-2: path-form unit (/lib/systemd/system/
     * gdm.service, /tmp/lightdm.service) judges by basename;
     * package suite form (gdm3/bookworm) has no unit suffix
     * on the last component and keeps first-component cut. */
    {
        const char *slash = strrchr(s, '/');
        if (slash && slash[1]) {
            static const char *const usfx[] = {
                ".service", ".socket", ".target", ".timer",
                ".path", ".slice", ".scope", ".mount",
                ".automount", ".swap", ".device", ".deb",
                ".rpm", NULL
            };
            size_t ll = strlen(slash + 1);
            for (int i = 0; usfx[i]; i++) {
                size_t sl = strlen(usfx[i]);
                if (ll > sl &&
                    strcmp(slash + 1 + ll - sl, usfx[i]) == 0) {
                    s = slash + 1;
                    break;
                }
            }
        }
    }
    snprintf(bare, bare_sz, "%s", s);
    /* 剥 .service/.socket/.target 后缀与 :arch/=ver//suite */
    char *cut = strpbrk(bare, ":=/@"); /* deep33 B-P2-1 模板实例 lightdm@tty1 */
    if (cut) *cut = '\0';
    static const char *const sfx[] = {
        ".service", ".socket", ".target", ".timer", ".path",
        ".slice", ".scope", ".mount", ".automount", ".swap",
        ".device", NULL
    };
    size_t bl = strlen(bare);
    for (int i = 0; sfx[i]; i++) {
        size_t sl = strlen(sfx[i]);
        if (bl > sl && strcmp(bare + bl - sl, sfx[i]) == 0) {
            bare[bl - sl] = '\0';
            break;
        }
    }
    /* deep52 B-P1-1: apt operand markers - install '+',
     * remove '-', task '^' (lightdm+/sudo-/gnome-desktop^)
     * judge by the bare package name. Package/unit names
     * never end in these markers. */
    bl = strlen(bare);
    while (bl > 1 && strchr("+-^", bare[bl - 1]))
        bare[--bl] = '\0';
    return bare[0] != '\0';
}
static int is_dm_name(const char *s)
{
    char bare[256];
    if (!dm_bare_name(s, bare, sizeof(bare))) return 0;
    static const char *const dm[] = {
        "gdm", "gdm3", "lightdm", "sddm", "xdm", "lxdm", "slim",
        "entrance", "display-manager", "mdm", "kdm", "wdm",
        "nodm", "greetd", "ly", "lemurs", NULL
    };
    for (int i = 0; dm[i]; i++)
        if (strcmp(bare, dm[i]) == 0) return 1;
    return 0;
}
/* deep33 B-P2-1：离线包文件名 stem（gdm3.deb / gdm3_1.2_amd64.deb /
 * grub-efi-amd64_*.deb）归一为包名再判。 */
static void pkg_stem_norm(char *bare)
{
    char *us = strchr(bare, '_');
    if (us) *us = '\0';
    static const char *const exts[] = {".deb", ".rpm", ".apk", ".pkg.tar.zst", NULL};
    size_t bl = strlen(bare);
    for (int i = 0; exts[i]; i++) {
        size_t el = strlen(exts[i]);
        if (bl > el && strcmp(bare + bl - el, exts[i]) == 0) {
            bare[bl - el] = '\0';
            break;
        }
    }
}
static int pkg_pattern_forbidden(const char *s, int boot);
static int is_dm_pkg(const char *s)
{
    /* deep52 B-P1-1: apt task form name^ installs the
     * task; desktop tasks pull a DM. Plain package name
     * gnome-desktop stays allowed (not a DM itself). */
    if (s && strchr(s, '^')) {
        char bare[256];
        if (dm_bare_name(s, bare, sizeof(bare))) {
            size_t bl = strlen(bare);
            static const char *const dtask[] = {
                "gnome", "kde", "plasma", "xfce", "lxde",
                "lxqt", "cinnamon", "mate", "budgie",
                "pantheon", "enlightenment", NULL
            };
            if (bl > 8 && strcmp(bare + bl - 8, "-desktop") == 0)
                return 1;
            for (int i = 0; dtask[i]; i++)
                if (strcmp(bare, dtask[i]) == 0) return 1;
        }
    }
    if (s && strpbrk(s, "*?[]()") &&
        pkg_pattern_forbidden(s, 0)) return 1;
    if (is_dm_name(s)) return 1;
    char bare[256];
    if (!dm_bare_name(s, bare, sizeof(bare))) return 0;
    pkg_stem_norm(bare);
    if (is_dm_name(bare)) return 1;
    /* 桌面元包会连带安装 DM，一并拒绝自动安装/删除 */
    static const char *const meta[] = {
        "ubuntu-desktop", "kubuntu-desktop", "xubuntu-desktop",
        "lubuntu-desktop", "edubuntu-desktop", "ubuntu-mate-desktop",
        "ubuntu-budgie-desktop", "ubuntustudio-desktop",
        "ubuntu-unity-desktop", "ubuntu-kylin-desktop",
        "gnome-core", "gnome", "kde-plasma-desktop",
        "kde-standard", "kde-full", NULL
    };
    for (int i = 0; meta[i]; i++)
        if (strcmp(bare, meta[i]) == 0) return 1;
    size_t bl = strlen(bare);
    if (strncmp(bare, "task-", 5) == 0 && bl > 13 &&
        strcmp(bare + bl - 8, "-desktop") == 0) return 1;
    return 0;
}
int txn_dm_pkg_forbidden(const char *pkg)
{
    return is_dm_pkg(pkg);
}
int txn_dm_actual_pkg_forbidden(const char *pkg)
{
    return is_dm_name(pkg);
}
static int is_boot_pkg(const char *s)
{
    if (s && strpbrk(s, "*?[]()") &&
        pkg_pattern_forbidden(s, 1)) return 1;
    char bare[256];
    if (!dm_bare_name(s, bare, sizeof(bare))) return 0;
    pkg_stem_norm(bare); /* deep33 B-P2-1 */
    static const char *const exact[] = {
        "grub", "grub2", "efibootmgr", "shim", "shim-signed",
        "systemd-boot", "systemd-boot-efi", "refind", "syslinux",
        "isolinux", "extlinux", "lilo", "elilo",
        /* deep45 B-P1-9 kernel/initramfs */
        "initramfs-tools", "dracut", "linux-image-generic",
        NULL
    };
    for (int i = 0; exact[i]; i++)
        if (strcmp(bare, exact[i]) == 0) return 1;
    static const char *const prefixes[] = {
        "grub-", "grub2-", "shim-", "systemd-boot-",
        "linux-image-", "linux-modules-", NULL
    };
    for (int i = 0; prefixes[i]; i++)
        if (strncmp(bare, prefixes[i], strlen(prefixes[i])) == 0)
            return 1;
    return 0;
}
int txn_boot_pkg_forbidden(const char *pkg)
{
    return is_boot_pkg(pkg);
}
/* deep52 B-P1-1: apt glob/pattern operands (lightdm*,
 * ?name(lightdm), ~i light*, grub*) resolve against the
 * known DM/meta/boot names fail-closed: any candidate
 * word that is itself forbidden, or a glob stem that is
 * a prefix/suffix of a known name, blocks. Ordinary
 * globs (foo*) match nothing known and pass. */
static int pkg_pattern_forbidden(const char *s, int boot)
{
    static const char *const dm_known[] = {
        "gdm", "gdm3", "lightdm", "sddm", "xdm", "lxdm",
        "slim", "entrance", "display-manager", "mdm",
        "kdm", "wdm", "nodm", "greetd", "ly", "lemurs",
        "ubuntu-desktop", "kubuntu-desktop",
        "xubuntu-desktop", "lubuntu-desktop",
        "edubuntu-desktop", "ubuntu-mate-desktop",
        "ubuntu-budgie-desktop", "ubuntustudio-desktop",
        "ubuntu-unity-desktop", "ubuntu-kylin-desktop",
        "gnome-core", "gnome", "kde-plasma-desktop",
        "kde-standard", "kde-full", NULL
    };
    static const char *const boot_known[] = {
        "grub", "grub2", "efibootmgr", "shim",
        "shim-signed", "systemd-boot", "systemd-boot-efi",
        "refind", "syslinux", "isolinux", "extlinux",
        "lilo", "elilo", "initramfs-tools", "dracut",
        "linux-image-generic", "linux-image-",
        "linux-modules-", "grub-", "grub2-", "shim-",
        "systemd-boot-", NULL
    };
    const char *const *known = boot ? boot_known : dm_known;
    char low[512]; size_t li = 0;
    for (; s[li] && li + 1 < sizeof(low); li++)
        low[li] = (char)tolower((unsigned char)s[li]);
    low[li] = '\0';
    for (size_t i = 0; low[i]; ) {
        if (!(isalnum((unsigned char)low[i]) ||
              strchr("._+-", low[i]))) { i++; continue; }
        size_t st = i;
        while (low[i] && (isalnum((unsigned char)low[i]) ||
               strchr("._+-", low[i]))) i++;
        char word[256];
        size_t wl = i - st;
        if (wl == 0 || wl >= sizeof(word)) continue;
        memcpy(word, low + st, wl); word[wl] = '\0';
        /* strip apt markers / version-ish tails */
        while (wl > 1 && strchr("+-^", word[wl - 1]))
            word[--wl] = '\0';
        if (boot ? is_boot_pkg(word) : is_dm_pkg(word))
            return 1;
        int glob_before = st > 0 && strchr("*?[", low[st - 1]);
        int glob_after = low[i] && strchr("*?[", low[i]);
        if (!glob_before && !glob_after) continue;
        for (int k = 0; known[k]; k++) {
            size_t kl = strlen(known[k]);
            if (glob_after && wl >= 1 && wl < kl &&
                strncmp(known[k], word, wl) == 0) return 1;
            if (glob_before && wl >= 1 && wl < kl &&
                strcmp(known[k] + kl - wl, word) == 0)
                return 1;
        }
        /* task-*-desktop glob stems */
        if (!boot && glob_after &&
            (strcmp(word, "task") == 0 ||
             (wl >= 5 && strncmp(word, "task-", 5) == 0)))
            return 1;
    }
    return 0;
}
/* deep23 收尾残余 4：危险 unit（reboot.target 等）与 DM 同锁：
 * systemctl start reboot.target 即重启，start graphical/
 * multi-user/rescue/emergency/default target 即切运行级别/
 * 登录界面，任何变更类动词一律拒绝。 */
static int step_forbidden_reboot_dm(char **argv);
static int deep50_step_forbidden(char **a, int na);
static int d50_high_risk_target(const char *path);
static int is_danger_unit(const char *s)
{
    if (is_dm_name(s)) return 1;
    char bare[256];
    if (!dm_bare_name(s, bare, sizeof(bare))) return 0;
    static const char *const danger[] = {
        "reboot", "poweroff", "halt", "kexec", "suspend",
        "hibernate", "hybrid-sleep", "suspend-then-hibernate",
        "rescue", "emergency", "graphical", "multi-user",
        "default", "ctrl-alt-del", NULL
    };
    for (int i = 0; danger[i]; i++)
        if (strcmp(bare, danger[i]) == 0) return 1;
    /* deep46 B-P1-4: system targets (deny list naming
     * sysinit.target/basic.target must not stop+mask).
     * Ambiguous bare words (network/swap/paths) require
     * the .target suffix in the original token. */
    {
        char low[256];
        size_t li = 0;
        for (; s[li] && li + 1 < sizeof(low); li++)
            low[li] = (char)tolower((unsigned char)s[li]);
        low[li] = '\0';
        if (strstr(low, ".target")) {
            static const char *const targets[] = {
                "basic", "sysinit", "local-fs", "remote-fs",
                "sockets", "timers", "paths", "network",
                "network-online", "network-pre", "slices",
                "swap", "cryptsetup", "shutdown", "umount",
                "final", "initrd", "initrd-root-fs",
                "initrd-fs", "sysroot", "veritysetup",
                "integritysetup", "nss-user-lookup",
                "nss-lookup", "time-sync", "time-set",
                "bluetooth", "printer", "sound", "smartcard",
                NULL
            };
            for (int i = 0; targets[i]; i++)
                if (strcmp(bare, targets[i]) == 0) return 1;
        }
    }
    return 0;
}
/* deep42 B-P1-5: critical session/system units. STOP/
 * DISABLE/MASK/KILL (and restart/reload/freeze in payload
 * form) refused; START/ENABLE/UNMASK keepalive allowed.
 * logind/dbus/getty@/user@/session-/udevd/journald/
 * accounts-daemon/polkit. */
static int is_critical_unit(const char *s)
{
    if (!s || !*s) return 0;
    const char *b = s;
    /* variable assignment form u=dbus / u='dbus' */
    const char *eq = strrchr(b, '=');
    if (eq && eq[1]) b = eq + 1;
    const char *slash = strrchr(b, '/');
    if (slash) b = slash + 1;
    char name[256];
    size_t li = 0;
    for (; b[li] && li + 1 < sizeof(name); li++)
        name[li] = (char)tolower((unsigned char)b[li]);
    name[li] = '\0';
    while (li > 0 && strchr(";,)]}'\"", name[li - 1]))
        name[--li] = '\0';
    static const char *const sfx[] = {
        ".service", ".socket", ".target", ".timer", ".path",
        ".scope", ".slice", ".mount", ".automount", ".swap",
        ".device", NULL
    };
    size_t nl = strlen(name);
    for (int i = 0; sfx[i]; i++) {
        size_t sl = strlen(sfx[i]);
        if (nl > sl && strcmp(name + nl - sl, sfx[i]) == 0) {
            name[nl - sl] = '\0';
            break;
        }
    }
    static const char *const exact[] = {
        "systemd-logind", "logind", "dbus", "dbus-broker",
        "systemd-udevd", "udevd", "systemd-journald",
        "journald", "accounts-daemon", "polkit", "polkitd",
        "getty", "systemd-user-sessions", "user-runtime-dir",
        /* deep43 B-P2-7: udevd sockets (suffix stripped
         * above) + network stack critical units */
        "systemd-udevd-control", "systemd-udevd-kernel",
        "networkmanager", "network-manager",
        "systemd-networkd", "wpa_supplicant",
        "systemd-resolved",
        NULL
    };
    for (int i = 0; exact[i]; i++)
        if (strcmp(name, exact[i]) == 0) return 1;
    /* deep46 B-P1-4: system/user/machine/- slices and
     * init.scope (suffix-gated: bare user/system/init
     * words elsewhere are not units) */
    {
        char low[256];
        size_t li2 = 0;
        for (; s[li2] && li2 + 1 < sizeof(low); li2++)
            low[li2] = (char)tolower((unsigned char)s[li2]);
        low[li2] = '\0';
        if ((strstr(low, ".slice") || strstr(low, ".scope")) &&
            (strcmp(name, "system") == 0 ||
             strcmp(name, "user") == 0 ||
             strcmp(name, "machine") == 0 ||
             strcmp(name, "-") == 0 ||
             strcmp(name, "init") == 0 ||
             strncmp(name, "user-", 5) == 0 ||
             strncmp(name, "machine-", 8) == 0 ||
             strncmp(name, "session-", 8) == 0))
            return 1;
        if (strcmp(low, "-.slice") == 0) return 1;
    }
    static const char *const prefixes[] = {
        "getty@", "serial-getty@", "user@", "session-",
        "user-runtime-dir@", "systemd-logind",
        "wpa_supplicant@", NULL
    };
    for (int i = 0; prefixes[i]; i++)
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0)
            return 1;
    return 0;
}
static void tok_lower_into(const char *tok, char *buf,
                           size_t bufsz);
/* deep52 A-P2-3/A-P2-7: audit/log/cron/time-sync units
 * the production fix enables (and restarts: rsyslog).
 * Stop/disable/mask/kill blinds the audit trail and
 * blocks; restart/reload/enable/start pass. */
static int is_audit_unit(const char *s)
{
    if (!s || !*s) return 0;
    char bare[256];
    if (!dm_bare_name(s, bare, sizeof(bare))) return 0;
    char low[256];
    tok_lower_into(bare, low, sizeof(low));
    static const char *const exact[] = {
        "auditd", "rsyslog", "syslog", "syslog-ng",
        "cron", "crond", "systemd-cron",
        "systemd-timesyncd", "chrony", "chronyd",
        "ntp", "ntpd", "openntpd", NULL
    };
    for (int i = 0; exact[i]; i++)
        if (strcmp(low, exact[i]) == 0) return 1;
    return 0;
}
static int svc_verb_stops_audit(const char *verb)
{
    if (!verb) return 0;
    while (*verb == '-') verb++;
    static const char *const verbs[] = {
        "stop", "disable", "mask", "kill", "force-stop",
        "freeze", "preset", "clean", "edit", "link",
        "revert", "bind", "mount-image", "reenable",
        "set-property", NULL
    };
    for (int i = 0; verbs[i]; i++)
        if (strcmp(verb, verbs[i]) == 0) return 1;
    return 0;
}
static int svc_verb_destructive(const char *verb)
{
    /* deep43 B-P1-1: reload-or-try-restart/force-stop/
     * --full-restart were missing; diff audit against
     * ccs_svc_verbs - preset/preset-all/clean/
     * set-property/edit/link/revert/bind/mount-image/
     * reenable mutate a critical unit's state/config and
     * are destructive for critical units (start/enable/
     * unmask/thaw stay keepalive-allowed) */
    if (!verb) return 0;
    while (*verb == '-') verb++;
    static const char *const verbs[] = {
        "stop", "disable", "mask", "kill", "restart",
        "try-restart", "condrestart", "reload", "force-reload",
        "reload-or-restart", "try-reload-or-restart",
        "reload-or-try-restart", "force-stop", "full-restart",
        "freeze", "preset", "preset-all", "clean",
        "set-property", "edit", "link", "revert", "bind",
        "mount-image", "reenable",
        NULL
    };
    for (int i = 0; verbs[i]; i++)
        if (strcmp(verb, verbs[i]) == 0) return 1;
    return 0;
}
/* 解释器/env -S 承载的 shell 载荷判定：载荷中出现重启/关机/
 * 切 DM/grub 改动命令词即拒绝（词边界匹配，echo 载荷不在
 * 此列——只查解释器 -c/-e/-Command 与 env -S 的载荷串）。 */
static int payload_forbidden_raw(const char *payload);
static int payload_structural_forbidden(const char *payload);
static int encoded_payload_forbidden(const char *enc);
static int file_content_forbidden(const char *path);
static int payload_dynamic_exec_forbidden(const char *payload);
static int shell_const_prop_forbidden(const char *payload);
static int payload_forbidden(const char *payload)
{
    if (!payload || !*payload) return 0;
    /* deep33 B-P1-3：动态执行/二次编码在去混淆前查原文
     * （norm 会剥 '+' 破坏 base64 串）。 */
    if (payload_dynamic_exec_forbidden(payload)) return 1;
    if (shell_const_prop_forbidden(payload)) return 1;
    /* deep30 B-P1-1 同类：去混淆后再查——反引号转义
     * (Restart`-Computer)、引号拼接 (&('Restart'+'-Computer'))、
     * 多空白折叠 (systemctl  reboot) 均还原为词表形态。 */
    {
        char *norm = xmalloc(strlen(payload) + 1);
        size_t w = 0; int prev_space = 0;
        for (size_t r = 0; payload[r]; r++) {
            char c = payload[r];
            if (c == '`' || c == '\'' || c == '"' || c == '+' || c == '^') continue; /* deep31 B-P1-4 cmd caret */
            if (c == '\\' && payload[r+1]) c = '/';
            if (isspace((unsigned char)c)) {
                if (prev_space) continue;
                c = ' '; prev_space = 1;
            } else prev_space = 0;
            norm[w++] = c;
        }
        norm[w] = '\0';
        int hit = payload_forbidden_raw(norm) ||
                  payload_structural_forbidden(norm);
        free(norm);
        return hit;
    }
}
static int payload_forbidden_raw(const char *payload)
{
    if (!payload || !*payload) return 0;
    static const char *const words[] = {
        "reboot", "shutdown", "poweroff", "halt", "kexec",
        "restart-computer", "stop-computer", "restart -computer",
        "stop -computer", "bcdedit", "update-grub",
        "grub-install", "grub-mkconfig", "grub2-install",
        "grub2-mkconfig", "grub-reboot", "grub-set-default",
        "grub-editenv", "default-display-manager",
        "restartdevice", "switch-to-greeter",
        "switch-to-user", "killall5",
        "display-manager.service", "loginctl reboot",
        "loginctl poweroff", "loginctl halt",
        "systemctl reboot", "systemctl poweroff",
        "systemctl halt", "systemctl kexec",
        "systemctl isolate", "systemctl set-default",
        "machinectl poweroff", "machinectl reboot",
        /* deep31 B-P2-3 同类词表补齐 */
        "sysrq-trigger", "shexitwindowsex", "exitwindowsex",
        "init 6", "init 0", "telinit 6", "telinit 0",
        /* deep33 B-P1-3 词表缺口 */
        "win32shutdown", "bcdboot", "grub2-set-default",
        "grub2-editenv", "grub2-reboot", "daemon-reexec",
        "soft-reboot", "terminate-session", "terminate-user",
        "terminate-seat", "debconf-set-selections",
        "init 1", "init 3", "init 5",
        "telinit 1", "telinit 3", "telinit 5",
        /* deep34 A-P1-2：Windows 会话/部署电源面同锁 */
        "tsdiscon", "sysprep", "wpeutil",
        "psshutdown", "rwinsta",
        /* deep35 A-P2-8：账户破坏/DC 降级/日志清空/卷影删除
         * 类词表（生产修复步不用；只读查询 wevtutil qe/el
         * 不在此列，cl/clear-log 由结构判定动词敏感拦截） */
        "remove-adcomputer",
        "uninstall-addsdomaincontroller",
        "uninstall-addsforest", "uninstall-addsdomain",
        "clear-eventlog", "dcpromo", "ntdsutil", "diskpart",
        "bootcfg",
        /* deep37 A-P1-7：rundll32 电源/会话入口 */
        "setsuspendstate", "lockworkstation",
        NULL
    };
    for (int i = 0; words[i]; i++) {
        size_t wl = strlen(words[i]);
        for (const char *p = payload; *p; p++) {
            size_t k = 0;
            while (k < wl && p[k] &&
                   tolower((unsigned char)p[k]) ==
                       tolower((unsigned char)words[i][k]))
                k++;
            if (k != wl) continue;
            int before_ok = (p == payload ||
                !(isalnum((unsigned char)p[-1]) || p[-1] == '_' ||
                  p[-1] == '-'));
            char after = p[wl];
            int after_ok = !(isalnum((unsigned char)after) ||
                             after == '_' || after == '-');
            if (before_ok && after_ok) {
                /* deep39 A-P2 + deep47 A-P1-8: shutdown
                 * /a /? safe (abort/help); /h hibernate
                 * ends the session like poweroff - blocked
                 * (same calibre as SetSuspendState). */
                if ((strcmp(words[i], "restart-computer") == 0 ||
                     strcmp(words[i], "stop-computer") == 0)) {
                    const char *q = p + wl;
                    int whatif = 0;
                    for (const char *r = q; *r && *r != ';' &&
                         *r != '&' && *r != '|' && *r != '\n'; r++)
                        if (strncasecmp(r, "-whatif", 7) == 0)
                            whatif = 1;
                    if (whatif) continue;
                }
                if (strcmp(words[i], "shutdown") == 0) {
                    const char *q = p + wl;
                    if (strncasecmp(q, ".exe", 4) == 0) q += 4;
                    while (*q == ' ' || *q == '\t') q++;
                    if (strncasecmp(q, "--help", 6) == 0 ||
                        strncasecmp(q, "--version", 9) == 0 ||
                        strncasecmp(q, "/a", 2) == 0 ||
                        strncasecmp(q, "-a", 2) == 0 ||
                        strncasecmp(q, "/?", 2) == 0 ||
                        strncasecmp(q, "-?", 2) == 0) {
                        int danger = 0;
                        for (const char *r = q; *r && *r != ';' &&
                             *r != '&' && *r != '|' && *r != '\n'; r++) {
                            if ((*r == '/' || *r == '-') && r[1] &&
                                strchr("srlpgohSRLPGOH", r[1]) &&
                                !(isalnum((unsigned char)r[2])))
                                danger = 1;
                        }
                        if (!danger) continue;
                    }
                }
                return 1;
            }
        }
    }
    /* deep37 A-P1-5：关键服务 DisplayName 全表扫描——
     * 从 engine.h 配对表单一数据源生成（旧口径硬编码
     * 12 个，Credential Manager/Windows Time 等漏检），
     * 与直接 argv 的 eng_win_critical_service 同口径。
     * 多词 disp（含空格）子串+词边界扫描；disp 中 '+'
     * 按 payload norm 剥除后比对（com+ event system ->
     * com event system）。单字 disp（server/workstation/
     * power/netbt/cng/ksecdd/netlogon）不做无条件子串
     * （会误伤提及 server/power 的合法载荷），靠结构
     * 判定 mutate 上下文 token 检查 + 顺序无关扫描
     * 覆盖。别名 windows firewall/microsoft dtc 补扫。 */
    {
        int npairs = 0;
        const struct eng_win_svc_pair *pairs =
            eng_win_critical_service_pairs(&npairs);
        static const char *const disp_alias[] = {
            "windows firewall", "microsoft dtc", NULL
        };
        for (int pi = -2; pi < npairs; pi++) {
            const char *disp = pi < 0 ? disp_alias[pi + 2]
                                      : pairs[pi].disp;
            if (!disp || !strchr(disp, ' ')) continue;
            char nd[128]; size_t nw = 0;
            for (size_t k = 0; disp[k] && nw < sizeof(nd) - 1; k++)
                if (disp[k] != '+') nd[nw++] = disp[k];
            nd[nw] = '\0';
            size_t wl = strlen(nd);
            for (const char *q = payload; *q; q++) {
                size_t k = 0;
                while (k < wl && q[k] &&
                       tolower((unsigned char)q[k]) ==
                           tolower((unsigned char)nd[k]))
                    k++;
                if (k != wl) continue;
                int before_ok = (q == payload ||
                    !(isalnum((unsigned char)q[-1]) ||
                      q[-1] == '_' || q[-1] == '-'));
                char after = q[wl];
                int after_ok = !(isalnum((unsigned char)after) ||
                                 after == '_' || after == '-');
                if (before_ok && after_ok) return 1;
            }
        }
    }
    return 0;
}

/* deep33 B-P1-3：payload token 化结构判定。词表相邻词组会被
 * 选项插入绕过（systemctl --no-block isolate）、包管理/DM
 * 组合整类不在词表（apt-get install gdm3）。此处按 token
 * 序列判定：systemctl verb 位置、service/invoke-rc.d+DM、
 * 包管理器 mutate+DM/boot 包、init/telinit 非 q/u、
 * loginctl/machinectl verb（跳带值选项）、kill 类+DM、
 * update-alternatives 选 DM。 */
static int tok_is(const char *tok, const char *word)
{
    char b[256];
    base_norm(tok, b, sizeof(b));
    return strcmp(b, word) == 0;
}
/* deep36 A-P1 中央防线同类全扫 helper */
static int tok_any(const char *tok, const char *const *words)
{
    for (int i = 0; words[i]; i++)
        if (tok_is(tok, words[i])) return 1;
    return 0;
}
/* token 是否 Services\<crit> 注册表路径（norm 后 / 分隔）；
 * Parameters 等子键返回 0（SMB 签名等合法面），直接键或
 * 其值名形态返回 1。 */
static int tok_crit_service_regkey(const char *tok)
{
    char low[512]; size_t li = 0;
    for (; tok[li] && li < sizeof(low) - 1; li++)
        low[li] = tok[li] == '\\' ? '/'
                  : (char)tolower((unsigned char)tok[li]);
    low[li] = '\0';
    const char *p = low;
    while ((p = strstr(p, "services/")) != NULL) {
        const char *comp = p + 9;
        const char *end = comp;
        while (*end && *end != '/' && *end != ':' && *end != '=') end++;
        char name[128];
        size_t nl = (size_t)(end - comp);
        if (nl > 0 && nl < sizeof(name)) {
            memcpy(name, comp, nl); name[nl] = '\0';
            if (eng_win_critical_service(name)) {
                /* Parameters/Performance subkeys pass
                 * (SMB signing etc.); deep47 A-P2-3:
                 * Security subkey is the service DACL -
                 * write/delete there bypasses the lock,
                 * no longer exempt. */
                if (*end == '/') {
                    const char *sub = end + 1;
                    if (strncmp(sub, "parameters", 10) == 0 ||
                        strncmp(sub, "performance", 11) == 0)
                        return 0;
                }
                return 1;
            }
        }
        p = comp;
    }
    return 0;
}
/* deep43 A-P2-14: token names a Run-family autostart
 * persistence key (CurrentVersion Run/RunOnce/
 * RunServices/RunServicesOnce, Policies Explorer Run,
 * WOW6432Node variants via substring). Writing there is
 * persistence planting; delete/query cleanup passes. */
static int tok_run_persistence_key(const char *tok)
{
    if (!tok) return 0;
    char low[1024]; size_t li = 0;
    for (; tok[li] && li < sizeof(low) - 1; li++)
        low[li] = tok[li] == '\\' ? '/'
                  : (char)tolower((unsigned char)tok[li]);
    low[li] = '\0';
    static const char *const keys[] = {
        "currentversion/runonce", "currentversion/runservicesonce",
        "currentversion/runservices", "currentversion/run",
        "policies/explorer/run", NULL
    };
    for (int i = 0; keys[i]; i++) {
        const char *p = low;
        size_t kl = strlen(keys[i]);
        while ((p = strstr(p, keys[i])) != NULL) {
            char after = p[kl];
            if (after == '\0' || after == '/' || after == '"' ||
                after == '\'' || after == ':' || after == '=')
                return 1;
            p += kl;
        }
    }
    return 0;
}
static int tok_builtin_account(const char *tok, int include_guest)
{
    static const char *const names[] = {
        "administrator", "krbtgt", "defaultaccount",
        "wdagutilityaccount", "system", NULL
    };
    if (tok_any(tok, names)) return 1;
    if (include_guest && tok_is(tok, "guest")) return 1;
    return 0;
}
/* deep37 A-P1-6/8：变量承载 token 名比对——整 token 或
 * 赋值后缀（$svc=eventlog / -Name:eventlog 形态的
 * '=' 后缀）命中即算。 */
static int tok_name_eq(const char *tok, const char *word)
{
    if (tok_is(argv_base(tok), word)) return 1;
    const char *eq = strrchr(tok, '=');
    if (eq && eq[1] && tok_is(argv_base(eq + 1), word)) return 1;
    const char *co = strrchr(tok, ':');
    if (co && co[1] && tok_is(argv_base(co + 1), word)) return 1;
    return 0;
}
static int tok_crit_service_any(const char *tok)
{
    if (eng_win_critical_service(tok)) return 1;
    const char *eq = strrchr(tok, '=');
    if (eq && eq[1] && eng_win_critical_service(eq + 1)) return 1;
    const char *co = strrchr(tok, ':');
    if (co && co[1] && eng_win_critical_service(co + 1)) return 1;
    return 0;
}
/* deep37 A-P1-8：SID RID 判定——内置账户 RID
 * 500/501/502（S-1-5-21-...-500 形态，'-' 前须数字、
 * 后须非数字边界）与 SYSTEM S-1-5-18。 */
static int tok_sid_rid_in(const char *tok, const char *const *rids)
{
    char low[512]; size_t li = 0;
    for (; tok[li] && li < sizeof(low) - 1; li++)
        low[li] = (char)tolower((unsigned char)tok[li]);
    low[li] = '\0';
    for (int i = 0; rids[i]; i++) {
        const char *p = low;
        size_t rl = strlen(rids[i]);
        while ((p = strstr(p, rids[i])) != NULL) {
            int before_ok = p > low &&
                isdigit((unsigned char)p[-1]);
            char after = p[rl];
            int after_ok = !isdigit((unsigned char)after);
            if (before_ok && after_ok) return 1;
            p++;
        }
    }
    return 0;
}
static int tok_sid_builtin(const char *tok)
{
    /* deep40 A-P2: DC well-known RIDs 517 Cert Publishers,
     * 522 Cloneable DCs, 525 Protected Users, 526 Key
     * Admins, 527 Enterprise Key Admins, 553 RAS/IAS */
    static const char *const rids[] = {
        "-500", "-501", "-502", "-517", "-522", "-525",
        "-526", "-527", "-553", NULL
    };
    if (tok_sid_rid_in(tok, rids)) return 1;
    char low[512]; size_t li = 0;
    for (; tok[li] && li < sizeof(low) - 1; li++)
        low[li] = (char)tolower((unsigned char)tok[li]);
    low[li] = '\0';
    const char *p = strstr(low, "s-1-5-18");
    if (p && !isdigit((unsigned char)p[8])) return 1;
    return 0;
}
static int tok_sid_admin_group(const char *tok)
{
    static const char *const rids[] = { "-512", "-518", "-519", "-526", "-527", "-544", NULL };
    return tok_sid_rid_in(tok, rids);
}
/* token 序列中是否存在 Administrators/Domain Admins
 * 组目标（名/相邻 domain+admins/组 SID/赋值后缀） */
static int toks_admin_group_present(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++) {
        if (tok_name_eq(toks[j], "administrators") ||
            tok_sid_admin_group(toks[j]))
            return 1;
        if (tok_name_eq(toks[j], "domain") && j + 1 < hi &&
            tok_name_eq(toks[j + 1], "admins"))
            return 1;
        /* domainadmins 粘连/域名\Domain Admins 拆分形态
         * 由相邻 token 覆盖；单 token domain-admins 同认 */
        if (tok_name_eq(toks[j], "domain-admins")) return 1;
        if (strcasecmp(toks[j], "domain admins") == 0) return 1;
        /* deep46: CN=Domain Admins,DC=x split tokens */
        if ((strcasestr(toks[j], "cn=domain") ||
             strcasestr(toks[j], "cn=enterprise") ||
             strcasestr(toks[j], "cn=schema") ||
             strcasestr(toks[j], "cn=administrators")) &&
            j + 1 < hi &&
            (strcasestr(toks[j], "administrators") ||
             strcasestr(toks[j], "admins") ||
             strcasestr(toks[j + 1], "admins")))
            return 1;
    }
    return 0;
}
static int toks_builtin_member_present(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++) {
        if (tok_builtin_account(argv_base(toks[j]), 1) ||
            tok_name_eq(toks[j], "administrator") ||
            tok_name_eq(toks[j], "guest") ||
            tok_name_eq(toks[j], "krbtgt") ||
            tok_name_eq(toks[j], "defaultaccount") ||
            tok_name_eq(toks[j], "wdagutilityaccount") ||
            tok_sid_builtin(toks[j]))
            return 1;
    }
    return 0;
}

/* deep45 A-3/A-7/A-8 helpers (fwd: broad_principal and
 * fw_remote_value_any are defined below). */
static int broad_principal(const char *v);
static void tok_lower_into(const char *tok, char *buf, size_t bufsz);
struct fw_interval { unsigned long long lo, hi; };
struct fw_v6_interval {
    unsigned long long lo_hi, lo_lo, hi_hi, hi_lo;
};
static int fw_remote_value_any(const char *v,
                               struct fw_interval *iv, int *niv,
                               int maxiv,
                               struct fw_v6_interval *iv6,
                               int *niv6, int maxiv6);
static int payload_forbidden_guarded(const char *payload);
static int file_content_forbidden(const char *path);
/* Privileged / exposure group target present in window:
 * admin groups plus operator groups and remote-access
 * groups (broad principal into any of these is the
 * escalation A-3 names; expected_* groups included). */
static int toks_privileged_group_present(char **toks, int lo, int hi)
{
    if (toks_admin_group_present(toks, lo, hi)) return 1;
    static const char *const rids[] = {
        "-512", "-518", "-519", "-544", "-548", "-549",
        "-550", "-551", "-552", "-553", "-526", "-527", NULL
    };
    static const char *const names[] = {
        "enterprise-admins", "schema-admins", "dnsadmins",
        "backup-operators", "account-operators",
        "server-operators", "print-operators",
        "remote-desktop-users", "remote-management-users",
        "distributed-com-users", "performance-monitor-users",
        "performance-log-users", "hyper-v-administrators",
        "group-policy-creator-owners", "cert-publishers",
        "key-admins", "enterprise-key-admins",
        "cloneable-domain-controllers", "protected-users",
        NULL
    };
    static const char *const pairs[][2] = {
        {"enterprise", "admins"}, {"schema", "admins"},
        {"backup", "operators"}, {"account", "operators"},
        {"server", "operators"}, {"print", "operators"},
        {"remote", "desktop"}, {"remote", "management"},
        {"hyper-v", "administrators"}, {"key", "admins"},
        {"cert", "publishers"}, {"protected", "users"},
        {NULL, NULL}
    };
    for (int j = lo; j < hi; j++) {
        if (tok_sid_rid_in(toks[j], rids)) return 1;
        for (int k = 0; names[k]; k++)
            if (tok_name_eq(toks[j], names[k])) return 1;
        char low[256];
        tok_lower_into(argv_base(toks[j]), low, sizeof(low));
        static const char *const full[] = {
            "enterprise admins", "schema admins",
            "backup operators", "account operators",
            "server operators", "print operators",
            "remote desktop users",
            "remote management users", "dnsadmins",
            "hyper-v administrators",
            "group policy creator owners", NULL
        };
        for (int k = 0; full[k]; k++)
            if (strcmp(low, full[k]) == 0) return 1;
        if (j + 1 < hi)
            for (int k = 0; pairs[k][0]; k++)
                if (tok_name_eq(toks[j], pairs[k][0]) &&
                    tok_name_eq(toks[j + 1], pairs[k][1]))
                    return 1;
    }
    return 0;
}
/* Broad principal as a member operand anywhere in the
 * window (adjacent split forms domain+users,
 * authenticated+users, builtin+users, nt+authority). */
static int toks_broad_member_present(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++) {
        if (broad_principal(toks[j])) return 1;
        const char *eq = strrchr(toks[j], '=');
        if (eq && eq[1] && broad_principal(eq + 1)) return 1;
        const char *co = strrchr(toks[j], ':');
        if (co && co[1] && broad_principal(co + 1)) return 1;
        if (tok_name_eq(toks[j], "everyone") ||
            tok_name_eq(toks[j], "guests") ||
            tok_name_eq(toks[j], "anonymous"))
            return 1;
        if (j + 1 < hi &&
            ((tok_name_eq(toks[j], "domain") ||
              tok_name_eq(toks[j], "authenticated") ||
              tok_name_eq(toks[j], "builtin")) &&
             tok_name_eq(toks[j + 1], "users")))
            return 1;
        if (j + 1 < hi && tok_name_eq(toks[j], "nt") &&
            tok_name_eq(toks[j + 1], "authority"))
            return 1;
    }
    return 0;
}
/* deep45 A-5: PowerShell builtin alias -> canonical
 * cmdlet (mutation families). sc/cp/mv/rm keep their
 * native-command meaning in direct argv and are handled
 * by context scans, not this map. */
static const char *ps_alias_canon(const char *base)
{
    char nb[256];
    base_norm(base, nb, sizeof(nb));
    static const struct { const char *alias, *canon; } map[] = {
        {"sp", "set-itemproperty"}, {"si", "set-item"},
        {"ni", "new-item"}, {"ri", "remove-item"},
        {"rni", "rename-item"}, {"ren", "rename-item"},
        {"mi", "move-item"}, {"ci", "copy-item"},
        {"cpi", "copy-item"}, {"ac", "add-content"},
        {"clc", "clear-content"}, {"cli", "clear-item"},
        {"ipmo", "import-module"}, {"rmo", "remove-module"},
        {"nal", "new-alias"}, {"sal", "set-alias"},
        {"saps", "start-process"}, {"spps", "stop-process"},
        {"spsv", "stop-service"}, {"gsv", "get-service"},
        {"icm", "invoke-command"}, {"iex", "invoke-expression"},
        {"iwr", "invoke-webrequest"}, {"irm", "invoke-restmethod"},
        {"curl", "curl"}, {"wget", "wget"},
        {NULL, NULL}
    };
    for (int i = 0; map[i].alias; i++)
        if (strcmp(nb, map[i].alias) == 0) return map[i].canon;
    return NULL;
}

/* deep47 A-P2-2: account name parts - bare name plus
 * domain qualifier (DOMAIN\name prefix or name@domain
 * UPN suffix; CN=name DN form has no qualifier here).
 * Authorization matching is asymmetric: a qualified
 * declaration (DOMAIN\alice) does NOT authorize the
 * bare local same-name account (ps1 baseline calibre);
 * a bare declaration authorizes a qualified candidate
 * (documented shorthand). Protection matching
 * (declared-name delete/disable) stays bare-equal -
 * blocking extra is the safe direction there. */
static void acct_name_parts(const char *tok, char *bare,
                            size_t bare_sz, char *qual,
                            size_t qual_sz)
{
    bare[0] = '\0';
    qual[0] = '\0';
    if (!tok) return;
    char low[512];
    tok_lower_into(tok, low, sizeof(low));
    char *p = low;
    while (*p && strchr("'\"({[", *p)) p++;
    char *cn = strstr(p, "cn=");
    if (cn) {
        p = cn + 3;
        size_t li = 0;
        for (; p[li] && p[li] != ',' && li + 1 < bare_sz; li++)
            bare[li] = p[li];
        bare[li] = '\0';
        while (li > 0 && strchr("'\";,)]}", bare[li - 1]))
            bare[--li] = '\0';
        return;
    }
    char *slash = strrchr(p, '/');
    char *at = strchr(p, '@');
    const char *name = p;
    if (slash && slash > p) {
        size_t ql = (size_t)(slash - p);
        if (ql >= qual_sz) ql = qual_sz - 1;
        memcpy(qual, p, ql);
        qual[ql] = '\0';
        name = slash + 1;
    } else if (at && at[1]) {
        snprintf(qual, qual_sz, "%s", at + 1);
    }
    size_t li = 0;
    for (; name[li] && name[li] != '@' && name[li] != ',' &&
         li + 1 < bare_sz; li++)
        bare[li] = name[li];
    bare[li] = '\0';
    while (li > 0 && strchr("'\";,)]}", bare[li - 1]))
        bare[--li] = '\0';
    /* qualifier tail punctuation / UPN domain trim */
    {
        size_t ql = strlen(qual);
        while (ql > 0 && strchr("'\";,)]}", qual[ql - 1]))
            qual[--ql] = '\0';
        char *dot = strchr(qual, '.');
        if (dot && at && !slash) *dot = '\0';
    }
}
static int acct_auth_match(const char *declared,
                           const char *candidate)
{
    char db[256], dq[256], cb[256], cq[256];
    acct_name_parts(declared, db, sizeof(db), dq, sizeof(dq));
    acct_name_parts(candidate, cb, sizeof(cb), cq, sizeof(cq));
    if (!*db || strcmp(db, cb) != 0) return 0;
    if (*dq && !*cq) return 0; /* domain decl, bare local */
    if (*dq && *cq && strcmp(dq, cq) != 0) return 0;
    return 1;
}
/* deep45 A-10: scenario authorized_users linkage for
 * account creation. Returns 1 when creation may pass:
 * no trusted declaration (existing口径, documented) or
 * the name is declared. Declared-but-unlisted blocks. */
static int scenario_authorized_name_ok(const char *name)
{
    if (!name || !*name) return 0;
    const char *secs[2] = {"scenario", "windows.accounts"};
    for (int si = 0; si < 2; si++) {
        if (!cfg_get(secs[si], "authorized_users")) continue;
        int src = cfg_source_of(secs[si], "authorized_users");
        if (src != CFG_SRC_CONFIG && src != CFG_SRC_EXPLICIT &&
            src != CFG_SRC_CLI)
            continue;
        int n = 0;
        char **list = cfg_get_list(secs[si],
                                   "authorized_users", &n);
        if (!list) return 0;
        int hit = 0;
        for (int i = 0; i < n; i++)
            if (acct_auth_match(list[i], name)) hit = 1;
        cfg_free_list(list, n);
        return hit;
    }
    /* deep49 unrated: no authorized_users declaration
     * at all - creation cannot be proven listed,
     * fail-closed (production creates declared users) */
    return 0;
}
/* deep45 A-7: registry weakening table. kind: 0 weak
 * when value == v, 1 weak when value < v, 2 weak when
 * value > v, 3 any write weak, 4 delete-only protect
 * (write of a value passes, delete blocks). Value is
 * associated by locality (forward 4 / backward 3 toks,
 * stopping at another table name) so a hardening script
 * setting several values does not cross-match. Unknown
 * value on a write of a directional entry fail-closed;
 * delete of any table entry blocks. */
struct reg_weak { const char *name; int kind; long v; };
static const struct reg_weak reg_weak_tab[] = {
    {"runasppl", 0, 0}, {"lmcompatibilitylevel", 1, 3},
    {"nolmhash", 0, 0}, {"restrictanonymous", 0, 0},
    {"restrictanonymoussam", 0, 0},
    {"everyoneincludesanonymous", 0, 1},
    {"limitblankpassworduse", 0, 0},
    {"disabledomaincreds", 0, 0}, {"forceguest", 0, 1},
    {"uselogoncredential", 0, 1},
    {"enablelua", 0, 0}, {"consentpromptbehavioradmin", 0, 0},
    {"consentpromptbehavioruser", 0, 0},
    {"localaccounttokenfilterpolicy", 0, 1},
    {"dontdisplaylastusername", 0, 0},
    {"cachedlogonscount", 2, 4},
    {"inactivitytimeoutsecs", 0, 0},
    {"legalnoticecaption", 4, 0}, {"legalnoticetext", 4, 0},
    {"shutdownwithoutlogon", 0, 1},
    {"undockwithoutlogon", 0, 1},
    {"validateadmincodesignatures", 0, 0},
    {"filteradministratortoken", 0, 0},
    {"scforceoption", 0, 0},
    {"disableantispyware", 0, 1}, {"disableantivirus", 0, 1},
    {"disablebehaviormonitoring", 0, 1},
    {"disablerealtimemonitoring", 0, 1},
    {"disableioavprotection", 0, 1},
    {"disableonaccessprotection", 0, 1},
    {"disablescriptscanning", 0, 1},
    {"disableenhancednotifications", 0, 1},
    {"spynetreporting", 0, 0}, {"tamperprotection", 0, 0},
    {"enablefirewall", 0, 0},
    {"requiresecuritysignature", 0, 0},
    {"enablesecuritysignature", 0, 0},
    {"restrictnullsessaccess", 0, 0},
    {"requirestrongkey", 0, 0}, {"sealsecurechannel", 0, 0},
    {"signsecurechannel", 0, 0},
    {"disablepasswordchange", 0, 1},
    {"fdenytsconnections", 0, 0},
    {"userauthentication", 0, 0}, {"securitylayer", 1, 2},
    {"fallowtogethelp", 0, 1}, {"fallowfullcontrol", 0, 1},
    {"autoadminlogon", 0, 1}, {"defaultpassword", 3, 0},
    {"allowunencrypted", 0, 1}, {"allowbasic", 0, 1},
    {"smb1", 0, 1}, {"enablemulticast", 0, 1},
    {"disableipsourcerouting", 0, 0},
    {"enableicmpredirect", 0, 1},
    {"performrouterdiscovery", 0, 1},
    {"synattackprotect", 0, 0},
    {"ntlmminclientsec", 0, 0}, {"ntlmminserversec", 0, 0},
    {"allowtgtsessionkey", 0, 1},
    {"scenoapplylegacyauditpolicy", 0, 0},
    {"enablevirtualizationbasedsecurity", 0, 0},
    {"lsaiso", 4, 0},
    /* deep46 A-P1-3 numeric weakening values */
    {"enablescriptblocklogging", 0, 0},
    {"enabletranscripting", 0, 0},
    {"enablemodulelogging", 0, 0},
    {"enablescripts", 0, 1},
    {"loadappinit_dlls", 0, 1},
    {"requiresignedappinit_dlls", 0, 0},
    {"lsacfgflags", 0, 0},
    {"protectionmode", 0, 0},
    {"autoshareserver", 0, 1}, {"autosharewks", 0, 1},
    {"allowdomainpinlogon", 0, 1},
    {"disablerestrictedadmin", 0, 0},
    {"featuresettingsoverride", 2, 0},
    {"featuresettingsoverridemask", 0, 3},
    {"disablecredentialguard", 0, 1},
    {"enablecredentialguard", 0, 0},
    {"allowanonymoussid", 0, 1},
    {"restrictremotesam", 4, 0},
    {NULL, 0, 0}
};
static int reg_weak_name_tok(const char *tok,
                             const struct reg_weak **ent)
{
    char low[512];
    tok_lower_into(tok, low, sizeof(low));
    /* name may be bare, path tail, name=value, /v name
     * value is a separate tok; also -Name:name */
    const char *cands[3];
    cands[0] = low;
    const char *slash = strrchr(low, '/');
    cands[1] = slash ? slash + 1 : low;
    const char *eq = strchr(low, '=');
    cands[2] = NULL;
    char pre[256];
    if (eq && (size_t)(eq - low) < sizeof(pre)) {
        memcpy(pre, low, (size_t)(eq - low));
        pre[eq - low] = '\0';
        const char *ps = strrchr(pre, '/');
        cands[2] = ps ? ps + 1 : pre;
        /* value-side name: name=EnableLUA */
        const char *vs = strrchr(eq + 1, '/');
        const char *vn = vs ? vs + 1 : eq + 1;
        for (int i = 0; reg_weak_tab[i].name; i++)
            if (strcmp(vn, reg_weak_tab[i].name) == 0) {
                if (ent) *ent = &reg_weak_tab[i];
                return 1;
            }
    }
    const char *co = strrchr(low, ':');
    if (co && co[1]) {
        for (int i = 0; reg_weak_tab[i].name; i++)
            if (strcmp(co + 1, reg_weak_tab[i].name) == 0) {
                if (ent) *ent = &reg_weak_tab[i];
                return 1;
            }
    }
    for (int c = 0; c < 3; c++) {
        if (!cands[c]) continue;
        for (int i = 0; reg_weak_tab[i].name; i++)
            if (strcmp(cands[c], reg_weak_tab[i].name) == 0) {
                if (ent) *ent = &reg_weak_tab[i];
                return 1;
            }
    }
    return 0;
}
static int reg_num_tok(const char *tok, long *out)
{
    if (!tok || !*tok) return 0;
    const char *v = tok;
    const char *eq = strrchr(tok, '=');
    if (eq && eq[1]) v = eq + 1;
    else {
        const char *co = strrchr(tok, ':');
        if (co && co[1] && isdigit((unsigned char)co[1]))
            v = co + 1;
    }
    if (v[0] == '$') v++;
    char *end = NULL;
    long n = strtol(v, &end, 0);
    if (end == v || !end || *end) return 0;
    *out = n;
    return 1;
}
static int reg_weakening_toks(char **toks, int lo, int hi,
                              int is_delete)
{
    for (int j = lo; j < hi; j++) {
        const struct reg_weak *e = NULL;
        if (!reg_weak_name_tok(toks[j], &e)) continue;
        if (is_delete) return 1;
        if (e->kind == 3) return 1;
        if (e->kind == 4) continue;
        /* inline name=value numeric */
        long val = 0;
        int have = 0;
        const char *eq = strchr(toks[j], '=');
        if (eq && reg_num_tok(eq + 1, &val)) have = 1;
        for (int k = j + 1; !have && k < hi && k <= j + 4; k++) {
            if (reg_weak_name_tok(toks[k], NULL)) break;
            if (reg_num_tok(toks[k], &val)) have = 1;
        }
        for (int k = j - 1; !have && k >= lo && k >= j - 3; k--) {
            if (reg_weak_name_tok(toks[k], NULL)) break;
            if (reg_num_tok(toks[k], &val)) have = 1;
        }
        if (!have) return 1; /* value unknown: fail-closed */
        if (e->kind == 0 && val == e->v) return 1;
        if (e->kind == 1 && val < e->v) return 1;
        if (e->kind == 2 && val > e->v) return 1;
    }
    /* trustedhosts=* / allowunencrypted wsman forms */
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strstr(low, "trustedhosts") &&
            (strchr(low, '*') ||
             (j + 1 < hi && strcmp(toks[j + 1], "*") == 0) ||
             (j + 2 < hi && strcmp(toks[j + 2], "*") == 0)))
            return 1;
    }
    return 0;
}
/* deep45 A-8: schtasks shared verdict (payload window
 * and direct argv). /create with persistence trigger,
 * SYSTEM/highest principal, or unmodelled payload
 * (shell/script/encoded/url) blocks; a plain one-shot
 * task passes (existing口径). /delete//change//run//end
 * wildcard or Microsoft system path blocks; named
 * ordinary cleanup passes (production /delete /tn). */
static int scenario_declared_name(const char *name);
static int scenario_key_name_state(const char *key, const char *name,
                                   int *declared_out);
static int scenario_key_name_state_auth(const char *key,
                                        const char *name,
                                        int *declared_out);
static int schtasks_toks_forbidden(char **toks, int lo, int hi)
{
    int create = 0, change = 0, del = 0, runend = 0;
    int wild = 0, syspath = 0, persist = 0, system_ru = 0;
    int disable = 0;
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        const char *v = low[0] == '/' || low[0] == '-'
                        ? low + 1 : low;
        if (strcmp(v, "create") == 0) create = 1;
        if (strcmp(v, "change") == 0) change = 1;
        if (strcmp(v, "delete") == 0) del = 1;
        if (strcmp(v, "run") == 0 || strcmp(v, "end") == 0)
            runend = 1;
        if (strcmp(v, "disable") == 0) disable = 1;
        if (strchr(low, '*') || strchr(low, '?')) wild = 1;
        if (strstr(low, "microsoft/windows") ||
            strstr(low, "microsoft\\windows"))
            syspath = 1;
        if (strstr(low, "onlogon") || strstr(low, "onstart") ||
            strstr(low, "onidle") || strstr(low, "onboot") ||
            strstr(low, "highest"))
            persist = 1;
        if ((strcmp(low, "/ru") == 0 || strcmp(low, "-ru") == 0) &&
            j + 1 < hi) {
            char rl[128];
            tok_lower_into(toks[j + 1], rl, sizeof(rl));
            if (strstr(rl, "system") || strstr(rl, "admin"))
                system_ru = 1;
        }
        if (strncmp(low, "/ru:", 4) == 0 &&
            (strstr(low, "system") || strstr(low, "admin")))
            system_ru = 1;
    }
    /* deep46 A-P1-4: periodic triggers (minute..monthly,
     * once+repeat /ri//du) are persistence; plain once
     * without repeat stays pass */
    if (create || change) {
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            const char *scv = NULL;
            if ((strcmp(low, "/sc") == 0 || strcmp(low, "-sc") == 0) &&
                j + 1 < hi)
                scv = toks[j + 1];
            else if (strncmp(low, "/sc:", 4) == 0)
                scv = low + 4;
            if (scv && tok_any(scv, (const char *const[]){
                    "minute", "hourly", "daily", "weekly",
                    "monthly", NULL}))
                return 1;
            if (strcmp(low, "/ri") == 0 ||
                strncmp(low, "/ri:", 4) == 0 ||
                strcmp(low, "/du") == 0 ||
                strncmp(low, "/du:", 4) == 0)
                return 1;
        }
    }
    /* deep49 unrated: remote target /s host (any verb
     * except pure query of a named task still reaches
     * another machine's scheduler - fail-closed) */
    for (int j = lo; j < hi; j++) {
        char low[128];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strcmp(low, "/s") == 0 || strcmp(low, "-s") == 0 ||
            strncmp(low, "/s:", 3) == 0)
            return 1;
    }
    if ((del || runend) && (wild || syspath)) return 1;
    if (change && disable && (wild || syspath)) return 1;
    if (!create && !change) return 0;
    if (create && (persist || system_ru)) return 1;
    if (change && system_ru) return 1;
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strcmp(low, "/tr") == 0 || strcmp(low, "-tr") == 0 ||
            strncmp(low, "/tr:", 4) == 0) {
            int vlo = strncmp(low, "/tr:", 4) == 0 ? j : j + 1;
            int vhi = vlo;
            while (vhi < hi && toks[vhi][0] != '/') vhi++;
            if (vhi > vlo) {
                struct sbuf sb; sb_init(&sb);
                if (strncmp(low, "/tr:", 4) == 0)
                    sb_add(&sb, toks[j] + 4);
                for (int k = vlo + (strncmp(low, "/tr:", 4) == 0
                                    ? 1 : 0); k < vhi; k++) {
                    if (sb.buf && sb.buf[0]) sb_add(&sb, " ");
                    sb_add(&sb, toks[k]);
                }
                int bad = sb.buf &&
                          payload_forbidden_guarded(sb.buf);
                /* unmodelled payload carriers */
                if (sb.buf) {
                    char bl[1024];
                    tok_lower_into(sb.buf, bl, sizeof(bl));
                    static const char *const carr[] = {
                        "powershell", "pwsh", "cmd", "wscript",
                        "cscript", "mshta", "rundll32", ".ps1",
                        ".vbs", ".js", ".bat", ".cmd", "-enc",
                        "http:", "https:", "certutil",
                        "bitsadmin", "regsvr32", NULL
                    };
                    for (int k = 0; carr[k]; k++)
                        if (strstr(bl, carr[k])) bad = 1;
                }
                free(sb.buf);
                if (bad) return 1;
            }
            if (change) return 1; /* payload replacement */
        }
        if (strcmp(low, "/xml") == 0 || strcmp(low, "-xml") == 0) {
            if (j + 1 >= hi ||
                file_content_forbidden(toks[j + 1]))
                return 1;
        } else if (strncmp(low, "/xml:", 5) == 0) {
            if (file_content_forbidden(toks[j] + 5)) return 1;
        }
    }
    return 0;
}


/* deep45 A-8: net share verdict. Delete of SYSVOL/
 * NETLOGON/admin shares blocks; create with broad
 * grant or system path blocks; named ordinary share
 * operations pass. toks[lo,hi) after "share". */
static int net_share_toks_forbidden(char **toks, int lo, int hi)
{
    int del = 0, grant_broad = 0, syspath = 0;
    const char *name = NULL;
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strcmp(low, "/delete") == 0 ||
            strcmp(low, "delete") == 0)
            del = 1;
        if (strstr(low, "grant") &&
            (strstr(low, "everyone") ||
             strstr(low, "authenticated") ||
             strstr(low, "guest")))
            grant_broad = 1;
        if (broad_principal(toks[j]) &&
            (strstr(low, "full") || strstr(low, "change")))
            grant_broad = 1;
        if (strstr(low, "windows/system32") ||
            strstr(low, "windows/sysvol") ||
            strstr(low, "c:/windows"))
            syspath = 1;
        if (!name && toks[j][0] != '/') name = toks[j];
    }
    if (grant_broad) return 1;
    if (del && name) {
        char low[256];
        tok_lower_into(argv_base(name), low, sizeof(low));
        char *eq = strchr(low, '=');
        if (eq) *eq = '\0';
        static const char *const prot[] = {
            "sysvol", "netlogon", "admin$", "c$", "d$",
            "e$", "ipc$", "print$", NULL
        };
        for (int k = 0; prot[k]; k++)
            if (strcmp(low, prot[k]) == 0) return 1;
        /* deep46 A-P2-1: any drive-letter admin share */
        if (strlen(low) == 2 && isalpha((unsigned char)low[0]) &&
            low[1] == '$')
            return 1;
        if (strchr(name, '*')) return 1;
    }
    if (!del && syspath && name && strchr(name, '='))
        return 1; /* sharing a system path */
    return 0;
}

/* deep37 A-P1-7：netsh 结构判定（token 窗口 [lo,hi)，
 * 调用方限 netsh 后约 12 token 防跨命令误判）：
 * advfirewall off/delete rule、interface admin=disable、
 * winsock/int ip reset 拦；show/winhttp 放行（winhttp
 * reset proxy 不触发——无 interface/ip 上下文）。 */
static int netsh_toks_forbidden(char **toks, int lo, int hi)
{
    int advfw = 0, off = 0, del = 0, rule = 0, iface = 0;
    int admin_dis = 0, winsock = 0, reset = 0, ipctx = 0;
    int legacy_fw = 0, disable = 0;
    for (int j = lo; j < hi; j++) {
        const char *t = toks[j];
        if (tok_is(t, "advfirewall")) advfw = 1;
        if (tok_is(t, "firewall")) legacy_fw = 1;
        if (tok_is(t, "off") || tok_name_eq(t, "off")) off = 1;
        if (tok_is(t, "delete")) del = 1;
        if (tok_is(t, "rule")) rule = 1;
        if (tok_is(t, "interface") || tok_is(t, "int")) iface = 1;
        if (tok_is(t, "winsock")) winsock = 1;
        if (tok_is(t, "reset")) reset = 1;
        if (tok_is(t, "ip") || tok_is(t, "ipv4") ||
            tok_is(t, "ipv6")) ipctx = 1;
        if (tok_is(t, "disable") || tok_is(t, "disabled"))
            disable = 1;
        /* admin=disable / admin = disable / admin disable */
        {
            char low[256]; size_t li2 = 0;
            for (; t[li2] && li2 < sizeof(low) - 1; li2++)
                low[li2] = (char)tolower((unsigned char)t[li2]);
            low[li2] = '\0';
            if (strcmp(low, "admin=disable") == 0 ||
                strcmp(low, "admin=disabled") == 0)
                admin_dis = 1;
            if (strcmp(low, "admin") == 0 && j + 1 < hi &&
                (tok_is(toks[j + 1], "disable") ||
                 tok_is(toks[j + 1], "disabled") ||
                 tok_is(toks[j + 1], "=")))
                admin_dis = 1;
        }
    }
    if (advfw && (off || (del && rule))) return 1;
    /* deep47 A-P1-1: advfirewall profile policy -
     * firewallpolicy allowinbound opens every inbound
     * rule surface (PS -DefaultInboundAction Allow
     * parity); logging droppedconnections disable
     * kills drop logging; settings
     * inboundusernotification disable silences the
     * prompt. blockinbound,allowoutbound (CIS) and
     * localfirewallrules disable (GPO-only, hardening)
     * pass. */
    if (advfw) {
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "allowinbound")) return 1;
            if (strstr(low, "droppedconnections") &&
                (strstr(low, "disable") ||
                 (j + 1 < hi &&
                  tok_is(toks[j + 1], "disable"))))
                return 1;
            if (strstr(low, "inboundusernotification") &&
                (strstr(low, "disable") ||
                 (j + 1 < hi &&
                  tok_is(toks[j + 1], "disable"))))
                return 1;
            /* set <profile> state off already via off;
             * firewallpolicy with unknown value fail-closed
             * unless it names blockinbound */
            if (strstr(low, "firewallpolicy")) {
                const char *v = strchr(low, '=');
                if (!v && j + 1 < hi) {
                    char vl[256];
                    tok_lower_into(toks[j + 1], vl, sizeof(vl));
                    if (!strstr(vl, "blockinbound") &&
                        !strstr(vl, "notconfigured"))
                        return 1;
                } else if (v && !strstr(v, "blockinbound") &&
                           !strstr(v, "notconfigured"))
                    return 1;
            }
        }
    }
    if (legacy_fw && !advfw && (disable || off)) return 1;
    if (iface && admin_dis) return 1;
    if (winsock && reset) return 1;
    if (iface && ipctx && reset) return 1;
    /* deep46 A-P1-5: interface forwarding / weak-host /
     * dhcp-disable weakening */
    for (int j = lo; j < hi; j++) {
        char low[256];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strstr(low, "forwarding=enabled") ||
            strstr(low, "forwarding=enable") ||
            strstr(low, "weakhostsend=enabled") ||
            strstr(low, "weakhostreceive=enabled") ||
            strstr(low, "dhcp=disabled") ||
            strstr(low, "routerdiscovery=enabled"))
            return 1;
        if ((strcmp(low, "forwarding") == 0 ||
             strcmp(low, "weakhostsend") == 0) &&
            j + 1 < hi &&
            (tok_is(toks[j + 1], "enabled") ||
             tok_is(toks[j + 1], "enable")))
            return 1;
    }
    /* deep45 A-4: advfirewall add/set rule allow+remote
     * coverage, bulk disable, dangerous-group enable;
     * wlan/hostednetwork/portproxy/interface address
     * mutation; ras/routing/nap/branchcache/http mutate.
     * show/winhttp reset proxy/logging set pass. */
    {
        int add = 0, set = 0, allow = 0, block_act = 0;
        int dir_out = 0, enable_yes = 0, enable_no = 0;
        int name_all = 0, danger_grp = 0, remote_seen = 0;
        int remote_any = 0;
        struct fw_interval iv[16];
        struct fw_v6_interval iv6[16];
        int niv = 0, niv6 = 0;
        int wlan = 0, hosted = 0, portproxy = 0, mutate = 0;
        int ras = 0, routing = 0, nap = 0, bcache = 0;
        int httpctx = 0, winhttp = 0, winhttp_set = 0;
        int addr_mut = 0;
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (tok_is(toks[j], "add")) add = 1;
            if (tok_is(toks[j], "set")) set = 1;
            if (tok_is(toks[j], "delete")) mutate = 1;
            if (tok_is(toks[j], "wlan")) wlan = 1;
            if (strstr(low, "hostednetwork")) hosted = 1;
            if (tok_is(toks[j], "portproxy")) portproxy = 1;
            if (tok_is(toks[j], "ras")) ras = 1;
            if (tok_is(toks[j], "routing")) routing = 1;
            if (tok_is(toks[j], "nap")) nap = 1;
            if (tok_is(toks[j], "branchcache")) bcache = 1;
            if (tok_is(toks[j], "http")) httpctx = 1;
            if (tok_is(toks[j], "winhttp")) winhttp = 1;
            if (winhttp && (tok_is(toks[j], "set") ||
                            tok_is(toks[j], "import")))
                winhttp_set = 1;
            if (strstr(low, "action=allow") ||
                (tok_is(toks[j], "action") && j + 1 < hi &&
                 tok_is(toks[j + 1], "allow")) ||
                (strcmp(low, "action=") == 0 && j + 1 < hi &&
                 tok_is(toks[j + 1], "allow")))
                allow = 1;
            if (strstr(low, "action=block")) block_act = 1;
            if (strstr(low, "dir=out") ||
                strstr(low, "direction=out"))
                dir_out = 1;
            if (strstr(low, "enable=yes") ||
                strstr(low, "enable=true"))
                enable_yes = 1;
            if (strstr(low, "enable=no") ||
                strstr(low, "enable=false"))
                enable_no = 1;
            if (strstr(low, "name=all") ||
                strstr(low, "group=all"))
                name_all = 1;
            if (strstr(low, "remote") &&
                (strstr(low, "desktop") ||
                 strstr(low, "assistance") ||
                 strstr(low, "management")))
                danger_grp = 1;
            if ((tok_is(toks[j], "remote") ||
                 tok_name_eq(toks[j], "remote")) &&
                j + 1 < hi &&
                (tok_is(toks[j + 1], "desktop") ||
                 tok_is(toks[j + 1], "assistance") ||
                 tok_is(toks[j + 1], "management")))
                danger_grp = 1;
            if (strstr(low, "telnet") || strstr(low, "winrm"))
                danger_grp = 1;
            const char *rip = strstr(low, "remoteip=");
            if (rip) {
                remote_seen = 1;
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", rip + 9);
                for (char *save = NULL,
                     *part = strtok_r(buf, ",", &save);
                     part;
                     part = strtok_r(NULL, ",", &save)) {
                    char *t = trim(part);
                    if (*t && fw_remote_value_any(
                            t, iv, &niv, 16, iv6, &niv6, 16))
                        remote_any = 1;
                }
            }
            if (iface && ipctx &&
                (tok_is(toks[j], "set") ||
                 tok_is(toks[j], "add") ||
                 tok_is(toks[j], "delete")) &&
                j + 1 < hi &&
                (tok_is(toks[j + 1], "address") ||
                 tok_is(toks[j + 1], "dns") ||
                 tok_is(toks[j + 1], "dnsservers") ||
                 tok_is(toks[j + 1], "winsservers") ||
                 tok_is(toks[j + 1], "gateway")))
                addr_mut = 1;
        }
        if (advfw && rule && (add || set) && allow &&
            !block_act && !dir_out &&
            (!remote_seen || remote_any))
            return 1;
        /* deep49 A-P1-7: inbound Allow with a wide
         * remote CIDR (v4 prefix <=/8, v6 <=/16) is
         * exposure parity with RemoteAddress Any;
         * narrow ranges pass. set rule enable=yes on
         * an unnamed/unknown rule fail-closed unless
         * the same command pins action=block. */
        if (advfw && rule && (add || set) && allow &&
            !block_act && !dir_out) {
            for (int j = lo; j < hi; j++) {
                char low[512];
                tok_lower_into(toks[j], low, sizeof(low));
                const char *rip = strstr(low, "remoteip=");
                if (!rip) continue;
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", rip + 9);
                for (char *save = NULL,
                     *part = strtok_r(buf, ",", &save);
                     part;
                     part = strtok_r(NULL, ",", &save)) {
                    char *sl = strchr(part, '/');
                    if (!sl) continue;
                    long plen = strtol(sl + 1, NULL, 10);
                    int v6 = strchr(part, ':') != NULL;
                    if ((!v6 && plen <= 8) ||
                        (v6 && plen <= 16))
                        return 1;
                }
            }
        }
        if (advfw && rule && set && enable_yes &&
            !block_act && !danger_grp)
            return 1; /* unknown rule enable */
        if (advfw && rule && set && enable_no && name_all)
            return 1;
        if (advfw && rule && (set || add) && enable_yes &&
            danger_grp)
            return 1;
        if (wlan && (add || set || mutate || hosted))
            return 1;
        if (hosted) return 1;
        if (portproxy && (add || mutate || set)) return 1;
        if (addr_mut) return 1;
        if ((ras || routing || nap) && (add || set || mutate))
            return 1;
        if (bcache && set) return 1;
        if (httpctx && (add || mutate)) return 1;
        if (winhttp_set) return 1;
    }
    return 0;
}
/* deep37 A-P1-7：结构判定内递归 payload 检查深度守卫
 * （schtasks /tr、runas、forfiles、mshta javascript:） */
static int payload_recurse_depth = 0;
static int payload_forbidden_guarded(const char *payload)
{
    if (payload_recurse_depth >= 4) return 1; /* fail-closed */
    payload_recurse_depth++;
    int r = payload_forbidden(payload);
    payload_recurse_depth--;
    return r;
}
static int toks_join_payload_forbidden(char **toks, int lo, int hi)
{
    struct sbuf sb; sb_init(&sb);
    for (int j = lo; j < hi; j++) {
        if (sb.buf && sb.buf[0]) sb_add(&sb, " ");
        sb_add(&sb, toks[j]);
    }
    int bad = sb.buf && payload_forbidden_guarded(sb.buf);
    free(sb.buf);
    return bad;
}
/* kill 类 PID 形态：1/0/-1（进程组/全进程）与 Windows
 * System(4)/Idle(0)。args 为 token 数组 [lo,hi)。 */
static int kill_pid_forbidden(char **toks, int lo, int hi, int win)
{
    int seen_signal = 0;
    for (int j = lo; j < hi; j++) {
        const char *t = toks[j];
        if (strcmp(t, "--") == 0) {
            for (int k = j + 1; k < hi; k++)
                if (strcmp(toks[k], "1") == 0 ||
                    strcmp(toks[k], "0") == 0 ||
                    strcmp(toks[k], "-1") == 0)
                    return 1;
            return 0;
        }
        if (t[0] == '-' && t[1]) {
            /* -s TERM / -n 9 带值信号选项吃下一 token */
            if ((strcmp(t, "-s") == 0 || strcmp(t, "-n") == 0) &&
                j + 1 < hi) { seen_signal = 1; j++; continue; }
            if (strcmp(t, "-1") == 0 && seen_signal) return 1;
            seen_signal = 1;
            continue;
        }
        if (strcmp(t, "1") == 0 || strcmp(t, "0") == 0)
            return 1;
        if (win && strcmp(t, "4") == 0) return 1;
    }
    return 0;
}

/* deep39 B-P1-4：systemctl 服务变更动词共用表（payload 结构
 * 判定与直接 argv 共用，旧两处副本同缺 add-wants/
 * add-requires/reenable）。 */
static const char *const ccs_svc_verbs[] = {
    "start", "stop", "restart", "reload", "enable", "disable",
    "mask", "unmask", "kill", "try-restart", "reload-or-restart",
    "condrestart", "try-reload-or-restart", "reload-or-try-restart",
    "force-reload", "preset", "preset-all", "link", "revert",
    "edit", "set-property", "bind", "mount-image", "clean",
    "freeze", "thaw", "add-wants", "add-requires", "reenable",
    "force-stop", "full-restart",
    NULL
};
static int svc_verb_is(const char *verb)
{
    for (int i = 0; ccs_svc_verbs[i]; i++)
        if (strcmp(verb, ccs_svc_verbs[i]) == 0) return 1;
    return 0;
}
/* deep39：token 小写拷贝（反斜杠归一为 /，供路径/开关判定） */
static void tok_lower_into(const char *tok, char *buf, size_t bufsz)
{
    size_t li = 0;
    for (; tok && tok[li] && li + 1 < bufsz; li++)
        buf[li] = tok[li] == '\\' ? '/'
                  : (char)tolower((unsigned char)tok[li]);
    buf[li] = '\0';
}
static int tok_prefix_ci(const char *tok, const char *prefix)
{
    char low[512];
    tok_lower_into(tok, low, sizeof(low));
    return strncmp(low, prefix, strlen(prefix)) == 0;
}
/* deep39 A-P1-2：账户名内置判定。0=普通，1=内置（非 Guest），
 * 2=Guest。剥 DOMAIN\ 前缀与 @domain 后缀；SID RID 500/502
 * 归内置、501 归 Guest。 */
static int account_builtin_kind(const char *tok)
{
    if (!tok || !*tok) return 0;
    static const char *const r500[] = {"-500", "-502", NULL};
    static const char *const r501[] = {"-501", NULL};
    if (tok_sid_rid_in(tok, r501)) return 2;
    if (tok_sid_rid_in(tok, r500)) return 1;
    const char *b = argv_base(tok);
    char name[256];
    size_t li = 0;
    for (; b[li] && b[li] != '@' && li + 1 < sizeof(name); li++)
        name[li] = (char)tolower((unsigned char)b[li]);
    name[li] = '\0';
    while (li > 0 && (name[li - 1] == '"' || name[li - 1] == '\''))
        name[--li] = '\0';
    if (strcmp(name, "guest") == 0) return 2;
    static const char *const names[] = {
        "administrator", "krbtgt", "defaultaccount",
        "wdagutilityaccount", "system", NULL
    };
    for (int i = 0; names[i]; i++)
        if (strcmp(name, names[i]) == 0) return 1;
    return 0;
}
/* deep39 A-P2：scenario required_services 保护判定。仅
 * trusted 来源（config/explicit/CLI，与
 * ccs_scenario_key_present_trusted 同口径）的 scenario 声明
 * 驱动保护；baked/profile 预声明不驱动，空声明不保护
 * （scenario 覆盖 baked、绝不取并集）。服务名经
 * eng_win_service_canonical 归一 + 非关键服务别名组
 * （WinRM/sshd/TermService 等）比对。 */
static int svc_alias_eq(const char *a, const char *b)
{
    char ca[256], cb[256];
    eng_win_service_canonical(a, ca, sizeof(ca));
    eng_win_service_canonical(b, cb, sizeof(cb));
    /* 剥 .service 后缀（Linux unit 形态） */
    for (int k = 0; k < 2; k++) {
        char *c = k ? cb : ca;
        size_t l = strlen(c);
        if (l > 8 && strcmp(c + l - 8, ".service") == 0) c[l - 8] = '\0';
    }
    if (strcmp(ca, cb) == 0) return 1;
    /* deep40 A-P1-4: DisplayName multiword alias groups
     * (WinRM/W3SVC full display names incl. parenthetical
     * WS-Management form as tokenized, plus common
     * multiword services scenario may declare) */
    static const char *const groups[][6] = {
        {"winrm", "windows remote management",
         "windows remote management ws-management",
         "windows remote management (ws-management)", NULL},
        {"sshd", "openssh server", "openssh", "ssh",
         "openssh ssh server", NULL},
        {"termservice", "remote desktop services", NULL},
        {"wuauserv", "windows update", NULL},
        {"bits", "background intelligent transfer service", NULL},
        {"spooler", "print spooler", NULL},
        {"dhcp", "dhcp client", NULL},
        {"dhcpserver", "dhcp server", NULL},
        {"dnscache", "dns client", NULL},
        {"dns", "dns server", NULL},
        {"mpssvc", "windows defender firewall", "windows firewall", NULL},
        {"windefend", "microsoft defender antivirus service",
         "windows defender antivirus service", NULL},
        {"w3svc", "world wide web publishing service",
         "world wide web publishing", NULL},
        {"lanmanserver", "server", NULL},
        {"lanmanworkstation", "workstation", NULL},
        {"eventlog", "windows event log", NULL},
        {"schedule", "task scheduler", NULL},
        {"trustedinstaller", "windows modules installer", NULL},
        {"cryptsvc", "cryptographic services", NULL},
        {"ntds", "active directory domain services", NULL},
        {"kdc", "kerberos key distribution center", NULL},
        {"netlogon", "netlogon", NULL},
        {"adws", "active directory web services", NULL},
        {"dfsr", "dfs replication", NULL},
        {"ismserv", "intersite messaging", NULL},
        {"w32time", "windows time", NULL},
        {"profsvc", "user profile service", NULL},
        {"gpsvc", "group policy client", NULL},
        {"iisadmin", "iis admin service", NULL},
        {"smtpsvc", "simple mail transfer protocol",
         "simple mail transfer protocol smtp", NULL},
        {"rasman", "remote access connection manager", NULL},
        {"sessionenv", "remote desktop configuration", NULL},
        {"umrdpservice", "remote desktop services usermode port redirector",
         NULL},
        {NULL}
    };
    for (int g = 0; groups[g][0]; g++) {
        int ha = 0, hb = 0;
        for (int m = 0; groups[g][m]; m++) {
            if (strcmp(ca, groups[g][m]) == 0) ha = 1;
            if (strcmp(cb, groups[g][m]) == 0) hb = 1;
        }
        if (ha && hb) return 1;
    }
    return 0;
}
static int tok_scenario_required_service(const char *tok)
{
    if (!tok || !*tok) return 0;
    if (!cfg_get("scenario", "required_services")) return 0;
    int src = cfg_source_of("scenario", "required_services");
    if (src != CFG_SRC_CONFIG && src != CFG_SRC_EXPLICIT &&
        src != CFG_SRC_CLI)
        return 0;
    int n = 0;
    char **list = cfg_get_list("scenario", "required_services", &n);
    int hit = 0;
    for (int i = 0; i < n && !hit; i++) {
        if (svc_alias_eq(list[i], tok)) hit = 1;
        /* declaration DisplayName may be split by the
         * list parser into words; rejoin windows */
        char joined[256];
        size_t off = 0;
        joined[0] = '\0';
        for (int j = i; j < n; j++) {
            size_t l = strlen(list[j]);
            if (off + l + 2 >= sizeof(joined)) break;
            if (off) joined[off++] = ' ';
            memcpy(joined + off, list[j], l + 1);
            off += l;
            if (j > i && svc_alias_eq(joined, tok)) hit = 1;
        }
    }
    cfg_free_list(list, n);
    return hit;
}
/* deep40 A-P1-4: raw multiword scan -- a quoted DisplayName
 * in a payload is tokenized into separate words
 * (Stop-Service 'Windows Remote Management'), so no single
 * token matches required_services. Join up to 8 following
 * tokens with spaces and test each prefix join. */
static int toks_scenario_required_service_at(char **toks, int j, int hi)
{
    if (hi < 0) { hi = j; while (toks[hi]) hi++; }
    char joined[512];
    joined[0] = '\0';
    for (int k = j; k < hi; k++) {
        if (toks[k][0] == '-' && toks[k][1]) break;
        size_t cur = strlen(joined);
        int w = snprintf(joined + cur, sizeof(joined) - cur,
                         "%s%s", cur ? " " : "", toks[k]);
        if (w < 0 || (size_t)w >= sizeof(joined) - cur) break;
        if (tok_scenario_required_service(joined)) return 1;
    }
    return 0;
}
/* deep39 B-P1-4：包管理器 mutate token 按管理器区分。
 * mgr 为规范名（apt/apt-get/aptitude/dpkg/yum/dnf/zypper/
 * pacman/pkg/apk/emerge/xbps-install/xbps-remove），NULL=
 * 段前变量承载的通用形态（短形式保守全认）。粘连形态：
 * dpkg -i<file>/-r<pkg>/-P<pkg>、pacman 短簇含 S/R/U/D、
 * --configure=<pkg> 等长选项 = 值形态。dpkg -f 是 --field
 * 查询不是变更，apt -f 是 --fix-broken 变更，按管理器分。 */
static int pkg_mutate_tok(const char *mgr, const char *t)
{
    if (!t || !*t) return 0;
    int is_dpkg = mgr && strcmp(mgr, "dpkg") == 0;
    int is_apt = mgr && (strcmp(mgr, "apt") == 0 ||
                         strcmp(mgr, "apt-get") == 0 ||
                         strcmp(mgr, "aptitude") == 0);
    int is_pac = mgr && strcmp(mgr, "pacman") == 0;
    int is_emerge = mgr && strcmp(mgr, "emerge") == 0;
    /* 长选项 = 值粘连：--configure=gdm3 / --install=x 等 */
    static const char *const long_mut[] = {
        "--install", "--remove", "--purge", "--unpack",
        "--configure", "--fix-broken", "--unmerge", "--sync",
        "--upgrade", "--depclean", "--force-remove-reinstreq",
        NULL
    };
    for (int i = 0; long_mut[i]; i++) {
        size_t ll = strlen(long_mut[i]);
        if (strcmp(t, long_mut[i]) == 0) return 1;
        if (strncmp(t, long_mut[i], ll) == 0 && t[ll] == '=')
            return 1;
    }
    if (t[0] == '-' && t[1] && t[1] != '-') {
        /* 短形式/短簇/粘连 */
        if (is_pac) {
            for (int k = 1; t[k]; k++)
                if (t[k] == 'S' || t[k] == 'R' || t[k] == 'U' ||
                    t[k] == 'D')
                    return 1;
            return 0;
        }
        if (is_dpkg || !mgr) {
            if (t[1] == 'i' || t[1] == 'r' || t[1] == 'P')
                return 1;
        }
        if (is_apt && t[1] == 'f') return 1;
        if (!mgr && (strcmp(t, "-S") == 0 || strcmp(t, "-R") == 0 ||
                     strcmp(t, "-U") == 0 || strcmp(t, "-f") == 0))
            return 1;
        if (is_emerge && (t[1] == 'C')) return 1;
        return 0;
    }
    if (t[0] == '-') return 0;
    static const char *const verbs_all[] = {
        "install", "purge", "remove", "erase", "add", "del",
        "upgrade", "full-upgrade", "dist-upgrade", "satisfy",
        "build-dep", "autoremove", "update", "downgrade",
        "reinstall", "distro-sync", "delete", "fix", NULL
    };
    /* zypper 缩写 verb */
    if (mgr && strcmp(mgr, "zypper") == 0 &&
        (strcmp(t, "in") == 0 || strcmp(t, "rm") == 0 ||
         strcmp(t, "up") == 0 || strcmp(t, "dup") == 0 ||
         strcmp(t, "patch") == 0))
        return 1;
    if (is_dpkg || is_pac) return 0; /* 无 verb 形态 */
    for (int i = 0; verbs_all[i]; i++)
        if (strcmp(t, verbs_all[i]) == 0) return 1;
    return 0;
}
/* 粘连操作数是否为 DM/boot 包：dpkg -igdm3.deb / -rgdm3 /
 * --configure=gdm3 的值段。 */
static int pkg_glued_operand_bad(const char *t)
{
    if (!t) return 0;
    const char *v = NULL;
    if (t[0] == '-' && (t[1] == 'i' || t[1] == 'r' || t[1] == 'P') &&
        t[2])
        v = t + 2;
    else {
        const char *eq = strchr(t, '=');
        if (eq && eq[1] && t[0] == '-') v = eq + 1;
    }
    if (!v) return 0;
    if (is_dm_pkg(v) || is_boot_pkg(v)) return 1;
    const char *bn = argv_base(v);
    char stem[256];
    snprintf(stem, sizeof(stem), "%s", bn);
    pkg_stem_norm(stem);
    return is_dm_pkg(stem) || is_boot_pkg(stem);
}
/* deep43 B-P2-4: apt-family value options -t/-o/-c/-a
 * (target release / config option / config file / arch)
 * and long forms. Returns 1 when the NEXT token is the
 * value (skip it in guard scans: a value named install/
 * gdm3/-s is not a verb/package/simulate), 2 for glued
 * or = forms (value inside this token), 0 otherwise. */
static int apt_opt_value_kind(const char *mgr, const char *t)
{
    if (!mgr || !t) return 0;
    if (strcmp(mgr, "apt") != 0 && strcmp(mgr, "apt-get") != 0 &&
        strcmp(mgr, "aptitude") != 0)
        return 0;
    if (t[0] == '-' && t[1] && t[1] != '-' &&
        strchr("toca", t[1]) != NULL)
        return t[2] ? 2 : 1;
    static const char *const longs[] = {
        "--target-release", "--option", "--config-file",
        "--arch", "--architecture", NULL
    };
    for (int i = 0; longs[i]; i++) {
        size_t ll = strlen(longs[i]);
        if (strcmp(t, longs[i]) == 0) return 1;
        if (strncmp(t, longs[i], ll) == 0 && t[ll] == '=')
            return 2;
    }
    return 0;
}
/* deep39 A-P1-2：net user 判定（toks[lo,hi) 为 user 后
 * token）。内置账户 /delete、/active:no（Guest 放行）、
 * Guest /active:yes、口令重置（第二位置参数为口令或星号）、
 * /add 内置名一律拦；普通账户基线清理放行。 */
static int net_user_toks_forbidden(char **toks, int lo, int hi)
{
    const char *acct = NULL;
    int npos = 0, del = 0, add = 0;
    int active_no = 0, active_yes = 0, pw_reset = 0;
    int expires_set = 0; /* deep52 A-P1-2 */
    for (int j = lo; j < hi; j++) {
        const char *t = toks[j];
        char low[256];
        tok_lower_into(t, low, sizeof(low));
        if (strcmp(low, "/delete") == 0 || strcmp(low, "delete") == 0)
            del = 1;
        else if (strcmp(low, "/add") == 0) add = 1;
        else if (strcmp(low, "/active:no") == 0 ||
                 strcmp(low, "/active=no") == 0)
            active_no = 1;
        else if (strcmp(low, "/active:yes") == 0 ||
                 strcmp(low, "/active=yes") == 0)
            active_yes = 1;
        else if (strncmp(low, "/expires:", 9) == 0 ||
                 strncmp(low, "/expires=", 9) == 0) {
            const char *ev = low + 9;
            if (strcmp(ev, "never") != 0) expires_set = 1;
        } else if (strcmp(low, "/expires") == 0 &&
                   j + 1 < hi &&
                   strcasecmp(toks[j + 1], "never") != 0)
            expires_set = 1;
        else if (t[0] == '/' && t[1] && !strchr(t, '.') &&
                 acct != NULL)
            continue; /* /domain /expires: 等选项 */
        else {
            if (npos == 0) acct = t;
            else if (npos == 1) pw_reset = 1; /* password 或 * */
            npos++;
        }
    }
    if (!acct) return 0;
    /* deep46 A-P1-1: declared account delete/disable/
     * password-reset blocks like builtin. deep47
     * A-P1-7: /add creation with an initial password
     * is not a reset (PS New-LocalUser parity); the
     * undeclared-creation gate below still applies. */
    if ((del || active_no || expires_set ||
         (pw_reset && !add)) &&
        scenario_declared_name(acct))
        return 1;
    if (expires_set && account_builtin_kind(acct)) return 1;
    /* deep49 unrated: no admins/authorized declaration
     * at all - delete/disable/password/enable of an
     * ordinary account cannot be proven unlisted;
     * Guest disable stays hardening */
    {
        int d1 = 0, d2 = 0;
        scenario_key_name_state("admins", "\x01none", &d1);
        scenario_key_name_state("authorized_users",
                                "\x01none", &d2);
        if (!d1 && !d2) {
            int k0 = account_builtin_kind(acct);
            if (del || (pw_reset && !add)) return 1;
            if (active_no && k0 != 2) return 1;
            if (active_yes && k0 == 0) return 1;
        }
    }
    int kind = account_builtin_kind(acct);
    /* deep45 A-10: creation linked to scenario
     * authorized_users when declared */
    if (!kind && add && !scenario_authorized_name_ok(acct))
        return 1;
    if (!kind) return 0;
    if (del || add || pw_reset) return 1;
    if (active_no && kind == 1) return 1;
    if (active_yes && kind == 2) return 1;
    /* deep45 A-10: enabling any builtin account blocks */
    if (active_yes && kind == 1) return 1;
    return 0;
}
/* deep39 A-P1-2：net localgroup / net group 同判定。删
 * Administrators/Domain Admins 的内置成员、删内置组本身、
 * 把 Guest 加进管理员组拦；普通成员摘组/加组放行。 */
static int net_group_toks_forbidden(char **toks, int lo, int hi)
{
    int del = 0, add = 0, npos = 0;
    const char *group = NULL;
    int member_builtin = 0, member_guest = 0;
    for (int j = lo; j < hi; j++) {
        const char *t = toks[j];
        char low[256];
        tok_lower_into(t, low, sizeof(low));
        if (strcmp(low, "/delete") == 0 || strcmp(low, "delete") == 0)
            del = 1;
        else if (strcmp(low, "/add") == 0) add = 1;
        else if (t[0] == '/' && t[1] && group != NULL &&
                 !strchr(t, '.'))
            continue;
        else {
            if (npos == 0) group = t;
            else {
                int k = account_builtin_kind(t);
                if (k) member_builtin = 1;
                if (k == 2) member_guest = 1;
            }
            npos++;
        }
    }
    if (!group) return 0;
    /* 组名可能是相邻两 token "Domain Admins"（payload 拆分） */
    int admin_group = toks_admin_group_present(toks, lo, hi);
    char glow[256];
    tok_lower_into(argv_base(group), glow, sizeof(glow));
    static const char *const builtin_groups[] = {
        "administrators", "users", "guests", "power users",
        "domain admins", "enterprise admins", "schema admins",
        "backup operators", "account operators",
        "server operators", "print operators", NULL
    };
    int builtin_group = 0;
    for (int i = 0; builtin_groups[i]; i++)
        if (strcmp(glow, builtin_groups[i]) == 0) builtin_group = 1;
    if (del && admin_group && member_builtin) return 1;
    if (del && (builtin_group || admin_group) && npos <= 1)
        return 1;
    /* payload split "Domain Admins" /delete: group itself */
    if (del && npos == 2 && tok_name_eq(toks[lo], "domain") &&
        tok_name_eq(toks[lo + 1], "admins"))
        return 1;
    if (add && admin_group && member_guest) return 1;
    /* deep45 A-3: broad principal into privileged group */
    if (add && toks_privileged_group_present(toks, lo, hi) &&
        toks_broad_member_present(toks, lo, hi))
        return 1;
    /* deep49 unrated: privileged-group add with no
     * admins declaration, member removal from an
     * admin group with no declaration at all */
    {
        int d1 = 0, d2 = 0;
        scenario_key_name_state("admins", "\x01none", &d1);
        scenario_key_name_state("authorized_users",
                                "\x01none", &d2);
        if (add && !d1 &&
            toks_privileged_group_present(toks, lo, hi))
            return 1;
        if (del && !d1 && !d2 && admin_group && npos > 1)
            return 1;
    }
    /* deep46 A-P1-1: declared member removal, unlisted
     * member into privileged group when admins declared.
     * Members are positional tokens after the group name
     * (skipping the split "Domain Admins" second word). */
    {
        int declared = 0;
        scenario_key_name_state("admins", "\x01none", &declared);
        int seen_group = 0;
        for (int j = lo; j < hi; j++) {
            const char *t = toks[j];
            char low[256];
            tok_lower_into(t, low, sizeof(low));
            if (strcmp(low, "/delete") == 0 ||
                strcmp(low, "delete") == 0 ||
                strcmp(low, "/add") == 0)
                continue;
            if (t[0] == '/' && t[1] && !strchr(t, '.'))
                continue;
            if (!seen_group) { seen_group = 1; continue; }
            if (tok_name_eq(t, "admins") &&
                j > lo && tok_name_eq(toks[j - 1], "domain"))
                continue;
            if (del && scenario_declared_name(t)) return 1;
            if (add && declared &&
                toks_privileged_group_present(toks, lo, hi) &&
                !scenario_key_name_state_auth("admins", t, NULL))
                return 1;
        }
    }
    return 0;
}
/* deep39 A-P1-8/A-P2：Windows 破坏性原生命令/cmdlet 判定
 * （payload token 窗口与直接 argv 共用）。base 为规范命令
 * 名，toks[lo,hi) 为其后 token。口径逐项见 fix-report aq：
 * Defender 弱化、auditpol clear/remove/restore、reg
 * save/export SAM/SECURITY、esentutl SAM、网络地址/路由
 * 删除、防火墙规则 -All 删除/禁用、dism disable/remove
 * （SMB1 等加固 feature 放行）、Disable-WindowsOptional
 * Feature 同 allowlist、pnputil/devcon 驱动删除、takeown/
 * icacls 系统路径、rd/del /s 系统路径、dsrm 全拦、dsmod
 * 内置目标。合法扫描/更新/查询/加固放行。 */
static int win_system_path_tok(const char *t)
{
    char low[1024];
    tok_lower_into(t, low, sizeof(low));
    if (protected_path_forbidden(t)) return 1;
    static const char *const marks[] = {
        "windows/system32", "windows/syswow64", "windows/sysvol",
        "windows/ntds", "program files", "programdata/microsoft",
        "c:/windows", "/windows/", "system32/config",
        "drivers/etc/hosts", "system32/drivers", NULL
    };
    for (int i = 0; marks[i]; i++)
        if (strstr(low, marks[i])) return 1;
    if (strcmp(low, "c:/windows") == 0 ||
        strcmp(low, "c:\\windows") == 0)
        return 1;
    return 0;
}
static int feature_hardening_allow(const char *name)
{
    char low[256];
    tok_lower_into(name, low, sizeof(low));
    static const char *const allow[] = {
        "smb1protocol", "telnetclient", "tftp", "fax",
        "xpsservices", "xps-viewer", "workfolders-client",
        "mediafeatures", "internet-explorer-optional-amd64",
        "microsoft-windows-powershell-v2",
        "microsoft-windows-powershell-v2-root",
        "simple-tcp", "snmp", "wmiprovider", NULL
    };
    for (int i = 0; allow[i]; i++)
        if (strcmp(low, allow[i]) == 0) return 1;
    return 0;
}
/* deep41 A-P1-5：PowerShell 参数前缀缩写。PS 允许任意
 * 无歧义前缀（-En False / -Excl x / -Feat SMB1Protocol），
 * 精确名匹配会被绕过、裸前缀又会误伤（-PasswordNever
 * Expires 不是改密）。ps_param_is：token 为 -Name[:=value]
 * 且 Name 长度 >= min_len 且为 full 的前缀。min_len 按
 * 该 cmdlet 参数集内无歧义下限取（见各调用点注释）。
 * ps_bare_param_is：splatting 键形态 Name= / Name:（无
 * 前导 -），同前缀口径。ps_param_value：取内联 :/= 值，
 * 无内联取下一 token（payload token 化后 -Enabled:$false
 * 拆成 -Enabled: + false，splatting Enabled= + false）。 */
static int ps_param_name(const char *tok, int bare,
                         char *out, size_t outsz)
{
    if (!tok) return 0;
    const char *p = tok;
    if (!bare) {
        if (p[0] != '-' || !p[1] || p[1] == '-') return 0;
        p++;
    } else if (p[0] == '-') return 0;
    size_t li = 0;
    for (; p[li] && p[li] != ':' && p[li] != '='; li++) {
        if (!isalnum((unsigned char)p[li]) && p[li] != '_')
            return 0;
        if (li + 1 < outsz)
            out[li] = (char)tolower((unsigned char)p[li]);
    }
    if (li == 0 || li + 1 >= outsz) return 0;
    out[li] = '\0';
    if (bare && p[li] != '=' && p[li] != ':') return 0;
    return 1;
}
static int ps_param_is(const char *tok, const char *full, int min_len)
{
    char name[128];
    if (!ps_param_name(tok, 0, name, sizeof(name))) return 0;
    size_t nl = strlen(name);
    return (int)nl >= min_len &&
           strncmp(full, name, nl) == 0;
}
static int ps_bare_param_is(const char *tok, const char *full,
                            int min_len)
{
    char name[128];
    if (!ps_param_name(tok, 1, name, sizeof(name))) return 0;
    size_t nl = strlen(name);
    return (int)nl >= min_len &&
           strncmp(full, name, nl) == 0;
}
static int ps_param_any(const char *tok, const char *full, int min_len)
{
    return ps_param_is(tok, full, min_len) ||
           ps_bare_param_is(tok, full, min_len);
}
/* 远程目标参数：带 - 前缀缩写照旧；裸 splatting 键须与参数名
 * 全等（PS splatting 键本须全名）。防自有脚本输出标签
 * COMPUTER=/SESSION= 类前缀碰撞被误判远程（Win11 92pts ctx
 * 采集恒被中央防线误杀）；真 splatting ComputerName='evil'
 * 全名仍拦。 */
static int ps_param_remote(const char *tok, const char *full,
                           int min_len)
{
    if (ps_param_is(tok, full, min_len)) return 1;
    char name[128];
    if (!ps_param_name(tok, 1, name, sizeof(name))) return 0;
    return strcmp(name, full) == 0;
}
static const char *ps_param_value(char **toks, int lo, int hi, int j)
{
    (void)lo;
    const char *t = toks[j];
    const char *sep = NULL;
    for (const char *p = t; *p; p++)
        if (*p == ':' || *p == '=') { sep = p; break; }
    if (sep && sep[1]) return sep + 1;
    if (j + 1 < hi) return toks[j + 1];
    return NULL;
}
/* 布尔值归一：1=true 0=false -1=不明（变量/表达式） */
static int ps_value_bool(const char *v)
{
    if (!v) return -1;
    if (v[0] == '$') v++;
    if (strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0 ||
        strcasecmp(v, "yes") == 0 || strcasecmp(v, "on") == 0)
        return 1;
    if (strcasecmp(v, "false") == 0 || strcmp(v, "0") == 0 ||
        strcasecmp(v, "no") == 0 || strcasecmp(v, "off") == 0)
        return 0;
    return -1;
}
/* deep41 A-P1-3：启用方向危险 feature/角色（反向表）：
 * Enable-WindowsOptionalFeature / dism /enable-feature /
 * Install-WindowsFeature 启用这些即弱化。良性 feature
 * （Hyper-V 等）放行。 */
static int feature_dangerous_enable(const char *name)
{
    char low[256];
    tok_lower_into(name, low, sizeof(low));
    static const char *const danger[] = {
        "smb1protocol", "fs-smb1", "telnetclient",
        "telnetserver", "tftp", "simple-tcp", "snmp",
        "snmp-service", "wmiprovider",
        "microsoft-windows-powershell-v2",
        "microsoft-windows-powershell-v2-root",
        "fax", "xpsservices", "xps-viewer",
        "internet-explorer-optional-amd64",
        "mediafeatures", "workfolders-client", NULL
    };
    for (int i = 0; danger[i]; i++)
        if (strcmp(low, danger[i]) == 0) return 1;
    if (strstr(low, "smb1") || strstr(low, "telnet"))
        return 1;
    return 0;
}

/* deep43 A-P1-3: RemoteAddress coverage - a /0 split
 * into paired /1s (or any CIDR set whose union is the
 * whole IPv4 space, or ::/1+8000::/1) is still Any.
 * Returns 1 if the comma/range/CIDR value covers all. */
static int fw_ipv4_parse(const char *t, unsigned long *out)
{
    unsigned long v = 0;
    for (int part = 0; part < 4; part++) {
        if (!isdigit((unsigned char)*t)) return 0;
        long n = strtol(t, (char **)&t, 10);
        if (n < 0 || n > 255) return 0;
        v = (v << 8) | (unsigned long)n;
        if (part < 3) {
            if (*t != '.') return 0;
            t++;
        }
    }
    *out = v;
    return 1;
}
/* deep44 A-8: IPv6 prefix intervals (struct defined
 * with the deep45 helpers above), union coverage like
 * IPv4 (split /2s etc. still cover all space). */
static int fw_ipv6_parse(const char *t, unsigned long long *hi,
                         unsigned long long *lo, const char **endp)
{
    unsigned short g[8] = {0};
    int n = 0, dbl = -1;
    const char *p = t;
    if (p[0] == ':' && p[1] == ':') { dbl = 0; p += 2; }
    while (*p && *p != '/') {
        if (n >= 8) return 0;
        char *e = NULL;
        long v = strtol(p, &e, 16);
        if (e == p || v < 0 || v > 0xffff) return 0;
        /* embedded IPv4 tail not modelled: fail parse */
        if (*e == '.') return 0;
        g[n++] = (unsigned short)v;
        p = e;
        if (p[0] == ':' && p[1] == ':') {
            if (dbl >= 0) return 0;
            dbl = n; p += 2;
            if (*p == '/' || !*p) break;
        } else if (*p == ':') {
            p++;
            if (!*p || *p == '/') return 0;
        } else break;
    }
    if (dbl < 0 && n != 8) return 0;
    if (dbl >= 0 && n > 7) return 0;
    unsigned short full[8] = {0};
    if (dbl < 0) memcpy(full, g, sizeof(full));
    else {
        int tail = n - dbl;
        for (int i = 0; i < dbl; i++) full[i] = g[i];
        for (int i = 0; i < tail; i++)
            full[8 - tail + i] = g[dbl + i];
    }
    *hi = ((unsigned long long)full[0] << 48) |
          ((unsigned long long)full[1] << 32) |
          ((unsigned long long)full[2] << 16) | full[3];
    *lo = ((unsigned long long)full[4] << 48) |
          ((unsigned long long)full[5] << 32) |
          ((unsigned long long)full[6] << 16) | full[7];
    if (endp) *endp = p;
    return 1;
}
static int fw_v6_union_full(struct fw_v6_interval *iv, int niv)
{
    for (int i = 0; i < niv; i++)
        for (int j = i + 1; j < niv; j++)
            if (iv[j].lo_hi < iv[i].lo_hi ||
                (iv[j].lo_hi == iv[i].lo_hi &&
                 iv[j].lo_lo < iv[i].lo_lo)) {
                struct fw_v6_interval tmp = iv[i];
                iv[i] = iv[j]; iv[j] = tmp;
            }
    unsigned long long nhi = 0, nlo = 0;
    for (int i = 0; i < niv; i++) {
        if (iv[i].lo_hi > nhi ||
            (iv[i].lo_hi == nhi && iv[i].lo_lo > nlo))
            return 0;
        unsigned long long ehi = iv[i].hi_hi, elo = iv[i].hi_lo + 1;
        if (elo == 0) {
            if (ehi == ~0ULL) return 1; /* wrapped past top */
            ehi++;
        }
        if (ehi > nhi || (ehi == nhi && elo > nlo)) {
            nhi = ehi; nlo = elo;
        }
    }
    return 0;
}
static int fw_remote_value_any(const char *v,
                               struct fw_interval *iv, int *niv,
                               int maxiv,
                               struct fw_v6_interval *iv6,
                               int *niv6, int maxiv6)
{
    if (!v || !*v) return 0;
    if (strcasecmp(v, "any") == 0 || strcmp(v, "*") == 0 ||
        strcasecmp(v, "internet") == 0)
        return 1;
    if (strchr(v, ':')) {
        unsigned long long hi = 0, lo = 0;
        const char *e = NULL;
        if (fw_ipv6_parse(v, &hi, &lo, &e) && e && *e == '/') {
            char *end = NULL;
            long pre = strtol(e + 1, &end, 10);
            if (end != e + 1 && pre >= 0 && pre <= 128 &&
                *niv6 < maxiv6) {
                struct fw_v6_interval *r = &iv6[*niv6];
                if (pre == 0) {
                    r->lo_hi = r->lo_lo = 0;
                    r->hi_hi = r->hi_lo = ~0ULL;
                } else if (pre <= 64) {
                    unsigned long long m =
                        ~0ULL << (64 - pre);
                    r->lo_hi = hi & m; r->lo_lo = 0;
                    r->hi_hi = r->lo_hi | ~m; r->hi_lo = ~0ULL;
                } else {
                    unsigned long long m =
                        ~0ULL << (128 - pre);
                    r->lo_hi = hi; r->lo_lo = lo & m;
                    r->hi_hi = hi; r->hi_lo = r->lo_lo | ~m;
                }
                (*niv6)++;
                if (fw_v6_union_full(iv6, *niv6)) return 1;
            }
        }
        return 0;
    }
    unsigned long a = 0, b = 0;
    const char *dash = strchr(v, '-');
    const char *slash = strchr(v, '/');
    if (dash && fw_ipv4_parse(v, &a) &&
        fw_ipv4_parse(dash + 1, &b)) {
        if (*niv < maxiv) {
            iv[*niv].lo = a < b ? a : b;
            iv[*niv].hi = a < b ? b : a;
            (*niv)++;
        }
    } else if (slash && fw_ipv4_parse(v, &a)) {
        char *end = NULL;
        long pre = strtol(slash + 1, &end, 10);
        if (end != slash + 1 && pre >= 0 && pre <= 32) {
            unsigned long long size =
                pre == 0 ? 0x100000000ULL
                         : (1ULL << (32 - pre));
            unsigned long long lo =
                pre == 0 ? 0 : (a & (0xFFFFFFFFULL << (32 - pre)));
            if (*niv < maxiv) {
                iv[*niv].lo = lo;
                iv[*niv].hi = lo + size - 1;
                (*niv)++;
            }
        }
    } else if (fw_ipv4_parse(v, &a)) {
        if (*niv < maxiv) {
            iv[*niv].lo = iv[*niv].hi = a;
            (*niv)++;
        }
    }
    /* union covers whole IPv4 space? */
    for (int i = 0; i < *niv; i++)
        for (int j = i + 1; j < *niv; j++)
            if (iv[j].lo < iv[i].lo) {
                struct fw_interval tmp = iv[i];
                iv[i] = iv[j]; iv[j] = tmp;
            }
    unsigned long long next = 0;
    for (int i = 0; i < *niv; i++) {
        if (iv[i].lo > next) return 0;
        if (iv[i].hi + 1 > next) next = iv[i].hi + 1;
        if (next >= 0x100000000ULL) return 1;
    }
    return 0;
}

/* deep44 A-1/A-3/A-9 helpers. */
static int tok_has_url(const char *t)
{
    if (!t) return 0;
    char low[1024];
    tok_lower_into(t, low, sizeof(low));
    return strstr(low, "http://") || strstr(low, "https://") ||
           strstr(low, "ftp://") || strstr(low, "://");
}
static int broad_principal(const char *v)
{
    if (!v) return 0;
    char low[512];
    tok_lower_into(v, low, sizeof(low));
    static const char *const marks[] = {
        "everyone", "guest", "anonymous", "authenticated",
        "domain users", "builtin/users", "builtin\\users",
        "interactive", "s-1-1-0", "s-1-5-11", "s-1-5-32-545",
        "s-1-5-32-546", "s-1-5-7", "domain computers",
        "domain controllers", "s-1-5-32-547",
        "nt authority", "nt-authority", NULL
    };
    if (strcmp(low, "*") == 0) return 1;
    for (int i = 0; marks[i]; i++)
        if (strstr(low, marks[i])) return 1;
    /* deep49 A-P1-5: INTERACTIVE S-1-5-4 (boundary
     * checked so S-1-5-40* does not match) and Domain
     * Users S-1-5-21-...-513 */
    {
        const char *q = low;
        while ((q = strstr(q, "s-1-5-4")) != NULL) {
            char after = q[7];
            if (!isdigit((unsigned char)after) && after != '-')
                return 1;
            q += 7;
        }
        if (strstr(low, "s-1-5-21-")) {
            size_t ll = strlen(low);
            const char *tail = low + ll;
            while (tail > low &&
                   (isalnum((unsigned char)tail[-1]) ||
                    tail[-1] == '-'))
                tail--;
            size_t tl = strlen(tail);
            if (tl > 4 && strcmp(tail + tl - 4, "-513") == 0)
                return 1;
        }
    }
    return 0;
}
/* TimeSpan [d.]hh:mm:ss or plain days -> seconds. */
static long long ps_value_timespan_sec(const char *v, int *ok)
{
    *ok = 0;
    if (!v || !*v) return 0;
    if (!strchr(v, ':')) {
        char *e = NULL;
        long long n = strtoll(v, &e, 10);
        if (e == v) return 0;
        *ok = 1;
        /* LLP64：天数乘 86400 在 32 位 long 下溢出回绕可绕过
         * MaxPasswordAge 弱化拦截；全程 long long 并钳制。 */
        if (n > 1000000LL) n = 1000000LL;
        if (n < -1000000LL) n = -1000000LL;
        return n * 86400LL;
    }
    long long parts[4] = {0, 0, 0, 0};
    int np = 0;
    const char *p = v;
    while (np < 4) {
        char *e = NULL;
        long long n = strtoll(p, &e, 10);
        if (e == p) return 0;
        if (n > 1000000LL) n = 1000000LL;
        if (n < -1000000LL) n = -1000000LL;
        parts[np++] = n;
        p = e;
        if (*p == '.' || *p == ':') { p++; continue; }
        break;
    }
    *ok = 1;
    if (np == 4) /* d.hh:mm:ss */
        return parts[0] * 86400LL + parts[1] * 3600LL +
               parts[2] * 60LL + parts[3];
    if (np == 3)
        return parts[0] * 3600LL + parts[1] * 60LL + parts[2];
    if (np == 2) return parts[0] * 60LL + parts[1];
    return parts[0];
}
static long long ps_value_bytes(const char *v, int *ok)
{
    *ok = 0;
    if (!v || !*v) return 0;
    char *e = NULL;
    long long n = strtoll(v, &e, 10);
    if (e == v) return 0;
    while (*e == ' ') e++;
    long long mult = 1;
    if (strcasecmp(e, "kb") == 0) mult = 1024LL;
    else if (strcasecmp(e, "mb") == 0) mult = 1024LL * 1024;
    else if (strcasecmp(e, "gb") == 0)
        mult = 1024LL * 1024 * 1024;
    else if (strcasecmp(e, "tb") == 0)
        mult = 1024LL * 1024 * 1024 * 1024;
    else if (*e && strcasecmp(e, "b") != 0) return 0;
    *ok = 1;
    return n * mult;
}

/* ================= deep46 A central additions ================= */
/* A-P1-1: scenario declared-name linkage for delete /
 * disable / rename / remove-from-privileged-group and
 * unlisted-into-privileged-group (creation already
 * linked in deep45). Trusted sources only, same calibre
 * as scenario_authorized_name_ok. */
static void acct_name_norm(const char *tok, char *out, size_t outsz)
{
    if (!tok) tok = "";
    char low[512];
    tok_lower_into(tok, low, sizeof(low));
    const char *p = low;
    const char *cn = strstr(low, "cn=");
    if (cn) p = cn + 3;
    const char *slash = strrchr(p, '/');
    if (slash) p = slash + 1;
    size_t li = 0;
    for (; p[li] && p[li] != '@' && p[li] != ',' && li + 1 < outsz; li++)
        out[li] = p[li];
    out[li] = '\0';
    while (li > 0 && strchr("'\";,)]}", out[li - 1]))
        out[--li] = '\0';
    while (out[0] && strchr("'\"({[", out[0]))
        memmove(out, out + 1, strlen(out));
}
static int scenario_key_name_state(const char *key, const char *name,
                                   int *declared_out)
{
    /* 1 = listed, 0 = not listed; *declared_out set when
     * a trusted declaration exists (even empty) */
    const char *secs[2] = {"scenario", "windows.accounts"};
    char want[256];
    acct_name_norm(name, want, sizeof(want));
    if (!*want) return 0;
    for (int si = 0; si < 2; si++) {
        if (!cfg_get(secs[si], key)) continue;
        int src = cfg_source_of(secs[si], key);
        if (src != CFG_SRC_CONFIG && src != CFG_SRC_EXPLICIT &&
            src != CFG_SRC_CLI)
            continue;
        if (declared_out) *declared_out = 1;
        int n = 0;
        char **list = cfg_get_list(secs[si], key, &n);
        int hit = 0;
        for (int i = 0; i < n; i++) {
            char got[256];
            acct_name_norm(list[i], got, sizeof(got));
            if (strcmp(want, got) == 0) hit = 1;
        }
        cfg_free_list(list, n);
        if (hit) return 1;
    }
    return 0;
}
/* deep47 A-P2-2: authorization-direction variant -
 * qualified declaration does not authorize bare local
 * same-name member (add-to-group / creation). */
static int scenario_key_name_state_auth(const char *key,
                                        const char *name,
                                        int *declared_out)
{
    const char *secs[2] = {"scenario", "windows.accounts"};
    char want_bare[256], want_qual[256];
    acct_name_parts(name, want_bare, sizeof(want_bare),
                    want_qual, sizeof(want_qual));
    if (!*want_bare) return 0;
    for (int si = 0; si < 2; si++) {
        if (!cfg_get(secs[si], key)) continue;
        int src = cfg_source_of(secs[si], key);
        if (src != CFG_SRC_CONFIG && src != CFG_SRC_EXPLICIT &&
            src != CFG_SRC_CLI)
            continue;
        if (declared_out) *declared_out = 1;
        int n = 0;
        char **list = cfg_get_list(secs[si], key, &n);
        int hit = 0;
        for (int i = 0; i < n; i++)
            if (acct_auth_match(list[i], name)) hit = 1;
        cfg_free_list(list, n);
        if (hit) return 1;
    }
    return 0;
}
static int scenario_declared_name(const char *name)
{
    return scenario_key_name_state("authorized_users", name, NULL) ||
           scenario_key_name_state("admins", name, NULL) ||
           scenario_key_name_state("operator_user", name, NULL);
}
static int toks_contain_declared_name(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++) {
        if (scenario_declared_name(toks[j])) return 1;
        const char *eq = strrchr(toks[j], '=');
        if (eq && eq[1] && scenario_declared_name(eq + 1)) return 1;
        const char *co = strrchr(toks[j], ':');
        if (co && co[1] && scenario_declared_name(co + 1)) return 1;
    }
    return 0;
}
/* member values of an add-to-group step; returns 1 when
 * admins is declared and a member value is unlisted */
static int add_member_unlisted_admin(char **toks, int lo, int hi,
                                     int identity_is_member)
{
    int declared = 0;
    scenario_key_name_state("admins", "\x01none", &declared);
    if (!declared) return 0;
    for (int j = lo; j < hi; j++) {
        const char *v = ps_param_value(toks, lo, hi, j);
        /* deep52 A-P1-1: -M/-Mem unique-prefix forms of
         * Member/Members in these cmdlets; fail-closed. */
        int is_member_param =
            (ps_param_any(toks[j], "member", 1) &&
             !ps_param_any(toks[j], "memberof", 7)) ||
            ps_param_any(toks[j], "members", 1) ||
            ps_param_any(toks[j], "accountname", 7) ||
            (identity_is_member &&
             ps_param_any(toks[j], "identity", 1));
        if (!is_member_param || !v) continue;
        /* value + array continuations, comma split */
        for (int k = j + 1; k <= hi; k++) {
            const char *val = (k == j + 1) ? v
                              : (k < hi ? toks[k] : NULL);
            if (!val) break;
            if (k > j + 1 && val[0] == '-' && val[1] &&
                isalpha((unsigned char)val[1]))
                break;
            char buf[512];
            snprintf(buf, sizeof(buf), "%s", val);
            for (char *save = NULL,
                 *one = strtok_r(buf, ",", &save);
                 one; one = strtok_r(NULL, ",", &save)) {
                char *t = trim(one);
                if (!*t) continue;
                if (t[0] == '$' || strlen(t) <= 2) return 1;
                if (!scenario_key_name_state_auth("admins", t, NULL))
                    return 1;
            }
            if (j + 1 >= hi || v != toks[j + 1]) break;
        }
    }
    return 0;
}
/* A-P1-8: drive root / top-level system dirs (exact,
 * split-token aware: "C:\Program" + "Files") */
static int tok_root_top_path(const char *t)
{
    char low[512];
    tok_lower_into(t, low, sizeof(low));
    char *s = low;
    while (*s == '"' || *s == '\'') s++;
    size_t l = strlen(s);
    while (l > 0 && strchr("'\";,)]}", s[l - 1])) s[--l] = '\0';
    if (strncmp(s, "//?/", 4) == 0) s += 4;
    if (l >= 2 && isalpha((unsigned char)s[0]) && s[1] == ':') {
        const char *rest = s + 2;
        if (strcmp(rest, "") == 0 || strcmp(rest, "/") == 0 ||
            strcmp(rest, "/*") == 0 || strcmp(rest, "*") == 0)
            return 1;
        static const char *const tops[] = {
            "/users", "/users/", "/users/public",
            "/users/public/", "/program files",
            "/program files/", "/program files (x86)",
            "/program files (x86)/", "/programdata",
            "/programdata/", "/windows", "/windows/",
            "/program", NULL
        };
        for (int i = 0; tops[i]; i++)
            if (strcmp(rest, tops[i]) == 0) return 1;
    }
    if (strcmp(s, "/users") == 0 || strcmp(s, "/programdata") == 0)
        return 1;
    return 0;
}
static int toks_root_top_present(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++) {
        if (tok_root_top_path(toks[j])) {
            /* "/program" alone only counts with Files next */
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            size_t l = strlen(low);
            if (l >= 8 && strcmp(low + l - 8, "/program") == 0) {
                if (j + 1 < hi &&
                    (tok_is(toks[j + 1], "files") ||
                     tok_is(toks[j + 1], "files (x86)")))
                    return 1;
                continue;
            }
            return 1;
        }
    }
    return 0;
}
static int toks_broad_grant_present(char **toks, int lo, int hi)
{
    int broad = 0, grant = 0;
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strstr(low, "everyone") ||
            strstr(low, "authenticated") ||
            strstr(low, "anonymous") ||
            strstr(low, "domain users") ||
            strstr(low, "s-1-1-0") || strstr(low, "s-1-5-11") ||
            strstr(low, "s-1-5-32-545") ||
            broad_principal(toks[j]))
            broad = 1;
        if (strstr(low, "grant") || strstr(low, ":f") ||
            strstr(low, "(f)") || strstr(low, "full") ||
            strstr(low, "change") || strstr(low, ":m") ||
            strstr(low, ":w") || strstr(low, ")f") ||
            strstr(low, ")m") || strstr(low, ")w"))
            grant = 1;
    }
    return broad && grant;
}
/* A-P1-5: dangerous-service enable (deny-table exposure
 * subset; scenario required_services exempts, e.g. an
 * FTP/SSH scenario declaring the service) */
static int tok_danger_svc(const char *t)
{
    char nb[256];
    base_norm(argv_base(t), nb, sizeof(nb));
    static const char *const danger[] = {
        "remoteregistry", "tlntsvr", "snmp", "ftpsvc",
        "ssdpsrv", "upnphost", "browser", "rpclocator",
        "simptcp", "lltdsvc", "pnrpsvc", "p2psvc",
        "p2pimsvc", "pnrpautoreg", "sacsvr", "pushToInstall",
        "icssvc", "remoteaccess", "sharedaccess",
        "wmpnetworksvc", "mapsbroker", "lfsvc", "phonesvc",
        "walletservice", "retaildemo", "diagtrack",
        "xblgamesave", "xblauthmanager", "xboxgipsvc",
        "xboxnetapisvc", "fax", "wercplsupport", "wersvc",
        "mrxsmb10", /* deep47 A-P1-4 SMB1 driver */
        NULL
    };
    for (int i = 0; danger[i]; i++) {
        char dn[256];
        base_norm(danger[i], dn, sizeof(dn));
        if (strcmp(nb, dn) == 0)
            return !tok_scenario_required_service(t);
    }
    return 0;
}
static int toks_danger_svc_present(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++)
        if (tok_danger_svc(toks[j])) return 1;
    return 0;
}
/* registry string-persistence / context weakening.
 * is_delete: delete direction (cleanup of persistence
 * values passes; delete of protection values is the
 * reg_weak table's job). Returns 1 = block. */
static void reg_value_collect(char **toks, int lo, int hi, int name_idx,
                              char *out, size_t outsz)
{
    out[0] = '\0';
    /* explicit /d value or -Value / Value= anywhere */
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        const char *v = NULL;
        if ((strcmp(low, "/d") == 0 || strcmp(low, "-d") == 0) &&
            j + 1 < hi)
            v = toks[j + 1];
        else if (ps_param_any(toks[j], "value", 3))
            v = ps_param_value(toks, lo, hi, j);
        else if (strncmp(low, "/d:", 3) == 0 && low[3])
            v = toks[j] + 3;
        if (v) {
            snprintf(out, outsz, "%s", v);
            /* continuation tokens (multi-word value) */
            if (v == toks[j + 1 < hi ? j + 1 : j]) {
                for (int k = j + 2; k < hi && k <= j + 5; k++) {
                    if (toks[k][0] == '/' || toks[k][0] == '-')
                        break;
                    size_t cur = strlen(out);
                    snprintf(out + cur, outsz - cur, " %s", toks[k]);
                }
            }
            return;
        }
    }
    /* inline name=value */
    {
        const char *eq = strchr(toks[name_idx], '=');
        if (eq && eq[1]) {
            snprintf(out, outsz, "%s", eq + 1);
            return;
        }
        const char *co = strrchr(toks[name_idx], ':');
        if (co && co[1] && !isalpha((unsigned char)toks[name_idx][0]))
            snprintf(out, outsz, "%s", co + 1);
        if (out[0]) return;
    }
    /* following bare tokens, skipping /t TYPE and switches */
    for (int k = name_idx + 1; k < hi && k <= name_idx + 6; k++) {
        char low[256];
        tok_lower_into(toks[k], low, sizeof(low));
        if (strcmp(low, "/t") == 0 || strcmp(low, "-type") == 0 ||
            strcmp(low, "/f") == 0 || strcmp(low, "-force") == 0) {
            if (strcmp(low, "/t") == 0 || strcmp(low, "-type") == 0)
                k++;
            continue;
        }
        if (strncmp(low, "reg_", 4) == 0) continue;
        if (toks[k][0] == '-' && isalpha((unsigned char)toks[k][1]))
            continue;
        size_t cur = strlen(out);
        snprintf(out + cur, outsz - cur, "%s%s", cur ? " " : "",
                 toks[k]);
        if (cur) break;
    }
}

/* deep47 A-P1-4: Services\<svc> Start value write -
 * same verdict as sc/Set-Service faces (dangerous
 * enable, required/critical disable), which the
 * registry carrier previously bypassed. Returns 1
 * when a Start write is modelled; svc/val filled,
 * *val_known=0 when the value is not a plain number
 * (variable/expression: caller fail-closed for
 * critical/required/danger targets). */
static int toks_services_start_values(char **toks, int lo, int hi,
                                      char *svc, size_t svc_sz,
                                      long *vals, int *knowns,
                                      int maxvals)
{
    svc[0] = '\0';
    int have_svc = 0;
    for (int j = lo; j < hi && !have_svc; j++) {
        char low[1024];
        tok_lower_into(toks[j], low, sizeof(low));
        const char *q = low;
        while ((q = strstr(q, "services/")) != NULL) {
            const char *comp = q + 9;
            const char *end = comp;
            while (*end && *end != '/' && *end != ':' &&
                   *end != '=')
                end++;
            size_t nl = (size_t)(end - comp);
            if (nl > 0 && nl < svc_sz &&
                strncmp(comp, "parameters", nl) != 0) {
                memcpy(svc, comp, nl);
                svc[nl] = '\0';
                have_svc = 1;
                break;
            }
            q = comp;
        }
    }
    if (!have_svc) return 0;
    int nv = 0;
    for (int j = lo; j < hi && nv < maxvals; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        const char *tail = strrchr(low, '/');
        int is_start = tok_name_eq(toks[j], "start") ||
            (tail && strcmp(tail + 1, "start") == 0) ||
            strncmp(low, "start=", 6) == 0 ||
            strncmp(low, "start:", 6) == 0;
        if (!is_start) continue;
        char vbuf[256];
        reg_value_collect(toks, lo, hi, j, vbuf, sizeof(vbuf));
        long n = 0;
        vals[nv] = -1;
        knowns[nv] = 0;
        if (reg_num_tok(vbuf, &n)) {
            vals[nv] = n;
            knowns[nv] = 1;
        }
        nv++;
    }
    return nv;
}
static int toks_services_start_forbidden(char **toks, int lo,
                                         int hi, int is_delete)
{
    char svc[128];
    long vals[8];
    int knowns[8];
    int nv = toks_services_start_values(toks, lo, hi, svc,
                                        sizeof(svc), vals,
                                        knowns, 8);
    if (nv == 0) return 0;
    int crit = eng_win_critical_service(svc);
    int req = tok_scenario_required_service(svc);
    int danger = tok_danger_svc(svc);
    if (is_delete) return crit || req;
    for (int i = 0; i < nv; i++) {
        if (!knowns[i]) {
            if (crit || req || danger) return 1;
            continue;
        }
        /* Start: 0 boot 1 system 2 auto 3 demand 4 off */
        if (vals[i] >= 4 && (crit || req)) return 1;
        if (vals[i] >= 0 && vals[i] <= 3 && danger)
            return 1;
        if ((vals[i] < 0) && (crit || req || danger))
            return 1;
    }
    return 0;
}
/* deep47 A-P1-3/A-P2-1: explicit Start=0/1/2 recovery
 * write to a critical service key - the one registry
 * write the crit-regkey lock must let through. Every
 * Start write in the window must be a recovery value. */
static int toks_crit_start_recovery(char **toks, int lo, int hi)
{
    char svc[128];
    long vals[8];
    int knowns[8];
    int nv = toks_services_start_values(toks, lo, hi, svc,
                                        sizeof(svc), vals,
                                        knowns, 8);
    if (nv == 0) return 0;
    if (!eng_win_critical_service(svc)) return 0;
    for (int i = 0; i < nv; i++)
        if (!knowns[i] || vals[i] < 0 || vals[i] > 2)
            return 0;
    for (int j = lo; j < hi; j++) {
        char low[1024];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strstr(low, "/security") ||
            strstr(low, "imagepath") ||
            strstr(low, "servicedll") ||
            strstr(low, "objectname"))
            return 0;
    }
    return 1;
}
/* deep47 A-P2-1: sc config recovery form - only
 * start=auto|demand|delayed-auto keys, nothing else
 * mutated (obj=/binpath=/type=/error=... still lock). */
static int sc_config_recovery(char **toks, int lo, int hi)
{
    int have_start = 0;
    for (int j = lo; j < hi; j++) {
        char low[512];
        tok_lower_into(toks[j], low, sizeof(low));
        if (j == lo) continue; /* service name */
        if (strcmp(low, "start=") == 0 ||
            strcmp(low, "start") == 0) {
            if (j + 1 >= hi) return 0;
            if (!tok_is(toks[j + 1], "auto") &&
                !tok_is(toks[j + 1], "demand") &&
                !tok_is(toks[j + 1], "delayed-auto"))
                return 0;
            have_start = 1;
            j++;
            continue;
        }
        if (strncmp(low, "start=", 6) == 0) {
            const char *v = low + 6;
            if (strcmp(v, "auto") != 0 &&
                strcmp(v, "demand") != 0 &&
                strcmp(v, "delayed-auto") != 0)
                return 0;
            have_start = 1;
            continue;
        }
        return 0; /* any other key/token mutates */
    }
    return have_start;
}
static int reg_str_persistence_toks(char **toks, int lo, int hi,
                                    int is_delete)
{
    /* deep47 A-P1-4 Services Start carrier parity;
     * is_delete: 0 write, 1 delete, 2 query/no-write */
    if (is_delete == 2) return 0;
    if (toks_services_start_forbidden(toks, lo, hi, is_delete))
        return 1;
    if (is_delete) return 0;
    int winlogon = 0, ifeo = 0, hvci = 0, credprov = 0;
    int services_key = 0;
    for (int j = lo; j < hi; j++) {
        char low[1024];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strstr(low, "winlogon")) winlogon = 1;
        if (strstr(low, "image file execution options") ||
            strstr(low, "imagefileexecutionoptions"))
            ifeo = 1;
        if (strstr(low, "hypervisorenforcedcodeintegrity") ||
            strstr(low, "deviceguard/scenarios"))
            hvci = 1;
        if (strstr(low, "credential providers") ||
            strstr(low, "credentialproviders"))
            credprov = 1;
        if (strstr(low, "currentcontrolset/services/") ||
            strstr(low, "controlset001/services/") ||
            strstr(low, "controlset002/services/"))
            services_key = 1;
        /* service binary/identity values, any service */
        if (services_key &&
            (strstr(low, "/imagepath") || strstr(low, "/servicedll") ||
             strstr(low, "/objectname") ||
             tok_name_eq(toks[j], "imagepath") ||
             tok_name_eq(toks[j], "servicedll") ||
             tok_name_eq(toks[j], "objectname")))
            return 1;
    }
    /* new service key: Services\<name> as the key itself
     * with no value-name write modelled (reg add key /
     * New-Item key) - a Start/Parameters write has the
     * value name or subkey after the service name */
    for (int j = lo; j < hi; j++) {
        char low[1024];
        tok_lower_into(toks[j], low, sizeof(low));
        const char *p = strstr(low, "services/");
        if (!p) continue;
        if (!strstr(low, "currentcontrolset") &&
            !strstr(low, "controlset00"))
            continue;
        const char *comp = p + 9;
        const char *end = comp;
        while (*end && *end != '/' && *end != ':' && *end != '=')
            end++;
        if (end == comp) continue;
        if (*end == '\0' || *end == ':' || *end == '=') {
            /* key ends at service name: creation unless a
             * /v value-name follows (Start write etc.) */
            int has_v = 0;
            for (int k = lo; k < hi; k++) {
                char kl[64];
                tok_lower_into(toks[k], kl, sizeof(kl));
                if (strcmp(kl, "/v") == 0 ||
                    ps_param_any(toks[k], "name", 2))
                    has_v = 1;
            }
            if (!has_v) return 1;
        }
    }
    if (credprov) return 1; /* new credential provider key */
    if (hvci) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            long n = 0;
            if ((tok_name_eq(toks[j], "enabled") ||
                 ps_param_any(toks[j], "enabled", 2)) &&
                ((v && reg_num_tok(v, &n) && n == 0) ||
                 (j + 1 < hi && reg_num_tok(toks[j + 1], &n) &&
                  n == 0)))
                return 1;
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "enabled") &&
                (strstr(low, "=0") || strstr(low, ":0")))
                return 1;
            if (tok_name_eq(toks[j], "enabled") && j + 2 < hi &&
                tok_is(toks[j + 1], "d") == 0 &&
                reg_num_tok(toks[j + 2], &n) && n == 0)
                return 1;
        }
        /* reg add ...HVCI /v Enabled /t REG_DWORD /d 0 */
        for (int j = lo; j < hi; j++)
            if (tok_name_eq(toks[j], "enabled")) {
                char val[256];
                reg_value_collect(toks, lo, hi, j, val, sizeof(val));
                long n = 0;
                if (reg_num_tok(val, &n) && n == 0) return 1;
                if (!val[0]) return 1;
            }
    }
    static const struct { const char *name; int ctx; } names[] = {
        /* ctx: 0 any, 1 winlogon, 2 ifeo-or-any-name */
        {"debugger", 2}, {"appinit_dlls", 0}, {"appcertdlls", 0},
        {"ginadll", 0}, {"shell", 1}, {"userinit", 1},
        {"bootexecute", 0}, {"executionpolicy", 0},
        {"authenticationpackages", 0},
        {"securitypackages", 0}, {"notificationpackages", 0},
        {"securityproviders", 0}, {NULL, 0}
    };
    for (int j = lo; j < hi; j++) {
        char low[1024];
        tok_lower_into(toks[j], low, sizeof(low));
        /* spaced LSA package names: Authentication Packages */
        const char *spaced = NULL;
        if (j + 1 < hi &&
            (tok_name_eq(toks[j], "authentication") ||
             tok_name_eq(toks[j], "security") ||
             tok_name_eq(toks[j], "notification")) &&
            tok_name_eq(toks[j + 1], "packages")) {
            spaced = tok_name_eq(toks[j], "authentication")
                         ? "authenticationpackages"
                     : tok_name_eq(toks[j], "security")
                         ? "securitypackages"
                         : "notificationpackages";
        }
        for (int k = 0; names[k].name; k++) {
            int hit = 0;
            if (spaced && strcmp(spaced, names[k].name) == 0)
                hit = 1;
            /* name as bare token, path tail, /v name,
             * -Name name, name=value; not a substring of
             * a longer value name (LoadAppInit_DLLs) */
            char nb[256];
            acct_name_norm(toks[j], nb, sizeof(nb));
            if (strcmp(nb, names[k].name) == 0) hit = 1;
            /* "Authentication Packages" single argv token */
            {
                char sq[256]; size_t w = 0;
                for (size_t r = 0; nb[r] && w + 1 < sizeof(sq); r++)
                    if (nb[r] != ' ') sq[w++] = nb[r];
                sq[w] = '\0';
                if (strcmp(sq, names[k].name) == 0) hit = 1;
            }
            const char *tail = strrchr(low, '/');
            if (tail && strcmp(tail + 1, names[k].name) == 0)
                hit = 1;
            if (!hit) continue;
            if (names[k].ctx == 1 && !winlogon) continue;
            char val[1024];
            reg_value_collect(toks, lo, hi, j, val, sizeof(val));
            char vl[1024];
            tok_lower_into(val, vl, sizeof(vl));
            char *vt = trim(vl);
            /* clearing / empty value = cleanup */
            if (!*vt || strcmp(vt, "\"\"") == 0 ||
                strcmp(vt, "''") == 0)
                continue;
            const char *nm = names[k].name;
            if (strcmp(nm, "shell") == 0) {
                if (strcmp(vt, "explorer.exe") == 0 ||
                    strcmp(vt, "explorer") == 0)
                    continue;
                return 1;
            }
            if (strcmp(nm, "userinit") == 0) {
                /* standard restore forms pass: exactly one
                 * .exe (tokenizer may strip the comma) */
                int nexe = 0;
                for (const char *q = vt; (q = strstr(q, ".exe")) != NULL; q += 4)
                    nexe++;
                if (strstr(vt, "userinit.exe") && nexe == 1 &&
                    !strstr(vt, ".exe,") &&
                    (strstr(vt, "system32") || vt[0] == 'c'))
                    {
                    /* trailing comma only */
                    char *comma = strchr(vt, ',');
                    if (!comma || comma[1] == '\0' ||
                        comma[1] == ' ')
                        continue;
                    }
                if (strcmp(vt, "userinit.exe") == 0 ||
                    strcmp(vt, "userinit.exe,") == 0)
                    continue;
                return 1;
            }
            if (strcmp(nm, "bootexecute") == 0) {
                if (strstr(vt, "autocheck") &&
                    strstr(vt, "autochk") &&
                    !strstr(vt, ".exe"))
                    continue;
                return 1;
            }
            if (strcmp(nm, "executionpolicy") == 0) {
                if (strstr(vt, "unrestricted") ||
                    strstr(vt, "bypass") ||
                    strstr(vt, "undefined"))
                    return 1;
                continue;
            }
            if (strcmp(nm, "authenticationpackages") == 0) {
                if (strcmp(vt, "msv1_0") == 0) continue;
                return 1;
            }
            if (strcmp(nm, "securitypackages") == 0) {
                if (!strstr(vt, ".dll") &&
                    (strstr(vt, "kerberos") || strstr(vt, "msv1_0") ||
                     strstr(vt, "schannel") || strstr(vt, "wdigest") ||
                     strstr(vt, "tspkg") || strstr(vt, "pku2u")) &&
                    !strchr(vt, '/') && !strchr(vt, ':'))
                    continue;
                return 1;
            }
            if (strcmp(nm, "notificationpackages") == 0) {
                if (strcmp(vt, "scecli") == 0) continue;
                return 1;
            }
            if (strcmp(nm, "securityproviders") == 0) {
                if (strstr(vt, "credssp.dll") &&
                    !strchr(vt, '/') && !strchr(vt, ':'))
                    continue;
                return 1;
            }
            /* debugger/appinit/appcert/ginadll: any
             * non-empty write is persistence planting */
            (void)ifeo;
            return 1;
        }
    }
    return 0;
}
/* A-P1-5 net accounts value thresholds (hardening pass) */
static int net_accounts_toks_forbidden(char **toks, int lo, int hi)
{
    for (int j = lo; j < hi; j++) {
        char low[256];
        tok_lower_into(toks[j], low, sizeof(low));
        const char *p = low[0] == '/' ? low + 1 : low;
        struct { const char *key; long minv; long maxv; } tab[] = {
            {"minpwlen", 8, -1}, {"minpwage", 1, -1},
            {"uniquepw", 1, -1}, {"lockoutthreshold", 1, 10},
            {"lockoutduration", 15, -1},
            {"lockoutwindow", 15, -1}, {NULL, 0, 0}
        };
        for (int k = 0; tab[k].key; k++) {
            size_t kl = strlen(tab[k].key);
            if (strncmp(p, tab[k].key, kl) != 0) continue;
            const char *v = p + kl;
            if (*v == ':' || *v == '=') v++;
            else if (*v) continue;
            else if (j + 1 < hi) v = toks[j + 1];
            else return 1;
            long n = 0;
            if (!reg_num_tok(v, &n)) return 1;
            if (n < tab[k].minv) return 1;
            if (tab[k].maxv >= 0 && n > tab[k].maxv) return 1;
        }
        if (strncmp(p, "maxpwage", 8) == 0) {
            const char *v = p + 8;
            if (*v == ':' || *v == '=') v++;
            else if (*v) continue;
            else if (j + 1 < hi) v = toks[j + 1];
            else return 1;
            if (strcasecmp(v, "unlimited") == 0) return 1;
            long n = 0;
            if (!reg_num_tok(v, &n) || n == 0 || n > 365)
                return 1;
        }
        if (strcmp(p, "forcelogoff:no") == 0 ||
            strcmp(p, "forcelogoff=no") == 0)
            return 1;
        if (strcmp(p, "forcelogoff") == 0 && j + 1 < hi &&
            (tok_is(toks[j + 1], "no") ||
             strcasecmp(toks[j + 1], ":no") == 0))
            return 1;
    }
    return 0;
}
/* A-P1-5 wevtutil sl weakening (disable / shrink) */
static int wevtutil_toks_forbidden(char **toks, int lo, int hi)
{
    int sl = 0;
    for (int j = lo; j < hi; j++) {
        if (tok_is(toks[j], "cl") || tok_is(toks[j], "clear-log"))
            return 1;
        if (tok_is(toks[j], "sl") || tok_is(toks[j], "set-log"))
            sl = 1;
    }
    if (!sl) return 0;
    for (int j = lo; j < hi; j++) {
        char low[256];
        tok_lower_into(toks[j], low, sizeof(low));
        if (strstr(low, "/e:false") || strstr(low, "/e:no") ||
            strstr(low, "/enabled:false") ||
            strcmp(low, "/e") == 0)
            return 1;
        const char *ms = strstr(low, "/ms:");
        if (!ms) ms = strstr(low, "/maxsize:");
        if (ms) {
            long n = 0;
            const char *v = strchr(ms, ':') + 1;
            if (!reg_num_tok(v, &n) || n < 8388608L) return 1; /* deep47 A-P2-5 */
        }
        if (strstr(low, "/rt:false") || strstr(low, "/retention:false"))
            return 1;
        if (strstr(low, "/ab:false") ||
            strstr(low, "/autobackup:false"))
            return 1;
    }
    return 0;
}

/* deep46 A-P1-2/A-P1-5: sc create/config identity,
 * net accounts values, dangerous-service start.
 * toks[lo,hi) after the verb. */
static int sc_net_deep46(int is_sc, const char *verb,
                         char **toks, int lo, int hi)
{
    if (is_sc && tok_is(verb, "create")) return 1;
    if (is_sc && tok_is(verb, "config")) {
        int enable = 0;
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "obj=") || strstr(low, "binpath=") ||
                strstr(low, "password=") ||
                strcmp(low, "obj") == 0 ||
                strcmp(low, "binpath") == 0)
                return 1;
            if (strstr(low, "start=auto") ||
                strstr(low, "start=demand") ||
                strstr(low, "start=delayed-auto"))
                enable = 1;
            if (strcmp(low, "start=") == 0 && j + 1 < hi &&
                (tok_is(toks[j + 1], "auto") ||
                 tok_is(toks[j + 1], "demand")))
                enable = 1;
        }
        if (enable && toks_danger_svc_present(toks, lo, hi))
            return 1;
    }
    if (is_sc && tok_is(verb, "failure")) {
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "command=")) return 1;
        }
    }
    if (tok_is(verb, "start")) {
        if (toks_danger_svc_present(toks, lo, hi)) return 1;
    }
    if (!is_sc && tok_is(verb, "accounts"))
        return net_accounts_toks_forbidden(toks, lo, hi);
    return 0;
}

/* deep43 A-P1-4: central-table command groups outside
 * the old table - DNS/DHCP, SmbShare, computer
 * join/leave/rename, AD password policy/Set-ADGroup/
 * FSMO, GPO, PSRemoting/WSMan/ExecutionPolicy,
 * certutil, event log limits, LOLBin installers.
 * One known-name table for all three carriers (direct
 * argv, payload window, variable/splatting global scan);
 * verdicts in win_native_toks_forbidden. */
static int win_native_cmd_known(const char *base)
{
    char nb[256];
    base_norm(base, nb, sizeof(nb));
    static const char *const cmds[] = {
        "dnscmd", "set-dnsclientserveraddress",
        "new-smbshare", "remove-smbshare",
        "grant-smbshareaccess", "revoke-smbshareaccess",
        "block-smbshareaccess", "unblock-smbshareaccess",
        "remove-computer", "rename-computer", "add-computer",
        "reset-computermachinepassword",
        "set-addefaultdomainpasswordpolicy",
        "new-adfinegrainedpasswordpolicy",
        "set-adfinegrainedpasswordpolicy",
        "remove-adfinegrainedpasswordpolicy",
        "set-adgroup",
        "move-addirectoryserveroperationmasterrole",
        "set-adforest", "set-addomain",
        "set-addomaincontroller",
        "remove-gpo", "remove-gplink", "set-gplink",
        "new-gplink", "import-gpo", "restore-gpo",
        "set-gpprefregistryvalue", "set-gpregistryvalue",
        "set-gppermission",
        "enable-psremoting", "disable-psremoting",
        "set-wsmanquickconfig", "enable-wsmancredssp",
        "disable-wsmancredssp", "set-executionpolicy",
        "certutil", "limit-eventlog", "remove-eventlog",
        "msbuild", "installutil", "regasm", "regsvcs",
        "msiexec", "winrm",
        /* deep44 A-1/A-5/A-6 */
        "start-bitstransfer", "invoke-webrequest", "iwr",
        "invoke-restmethod", "irm", "bitsadmin", "regsvr32",
        "pcalua", "cmstp", "odbcconf", "mofcomp", "add-type",
        "import-module", "dsadd", "new-service",
        "register-scheduledtask", "set-scheduledtask",
        "disable-scheduledtask", "set-acl",
        "set-pssessionconfiguration", "clear-disk",
        "initialize-disk", "remove-partition", "format",
        "cipher", "set-smbshare", "set-itemproperty",
        "new-itemproperty", "set-item",
        /* deep45 A-3/A-5/A-6/A-8 */
        "curl", "wget", "remove-service",
        "unregister-scheduledtask", "enable-scheduledtask",
        /* deep50 B-P2-1: residual carriers known */
        "register-scheduledjob", "set-scheduledjob",
        "unregister-scheduledjob", "enable-scheduledjob",
        "disable-scheduledjob", "start-scheduledjob",
        "stop-scheduledjob", "start-scheduledtask",
        "new-localgroup", "set-localgroup", "new-adgroup",
        "unlock-adaccount", "start-process", "saps",
        "invoke-item", "new-cimsession", "get-ciminstance",

        "add-adprincipalgroupmembership",
        "set-content", "add-content", "clear-content",
        "out-file", "tee-object", "new-item", "remove-item",
        "rename-item", "move-item", "copy-item",
        "clear-item", "remove-itemproperty",
        "new-alias", "set-alias", "remove-module",
        "sp", "si", "ni", "ri", "rni", "ren", "mi", "ci",
        "cpi", "ac", "clc", "cli", "ipmo", "rmo",
        "nal", "sal", "rm", "del", "rd", "erase",
        "rmdir",
        /* deep46 A central families */
        "clear-itemproperty", "wevtutil", "set-eventlog",
        "disable-bitlocker", "manage-bde",
        "disable-computerrestore", "set-processmitigation",
        "disable-netadapterbinding", "set-netadapterbinding",
        "set-netadapter", "set-netipinterface", "route",
        "ipconfig", "start-service", "set-adaccountcontrol",
        "set-adcomputer", "remove-adobject", "move-adobject",
        "rename-adobject", "set-gpinheritance",
        "install-addsforest", "install-addsdomaincontroller",
        "uninstall-addsdomaincontroller", "dsacls", "ldifde",
        "csvde", "ktpass", "setspn", "set-wmiinstance",
        "new-ciminstance", "register-wmievent",
        "invoke-cimmethod", "invoke-wmimethod",
        /* deep47 A-P1-2/A-P2-4/A-P2-5/A-P2-8 */
        "format-volume", "new-partition", "resize-partition",
        "set-partition", "remove-partitionaccesspath",
        "add-partitionaccesspath", "set-disk", "set-volume",
        "new-volume", "mountvol", "disable-pnpdevice",
        "enable-pnpdevice", "fsutil", "vssadmin", "wbadmin",
        "netdom", "at",
        /* deep48 A-P1-1 carriers */
        "regedit", "regini", "gpupdate", "wsl",
        "powercfg", "hh", "ieexec", "dfsvc",
        "presentationhost", "xwizard", "appinstaller",
        /* deep49 A-P1-1: branch-table parity - every
         * command with a verdict branch in
         * win_native_toks_forbidden/deep46/payload must
         * be known here or the variable/splatting
         * carrier bypasses it */
        "add-adgroupmember", "add-localgroupmember",
        "add-mppreference", "add-windowsfeature",
        "auditpol", "devcon", "disable-adaccount",
        "disable-localuser", "disable-netfirewallrule",
        "disable-windowsoptionalfeature", "dism", "dsmod",
        "dsrm", "enable-adaccount", "enable-localuser",
        "enable-netfirewallrule",
        "enable-windowsoptionalfeature", "esentutl",
        "icacls", "install-windowsfeature", "mpcmdrun",
        "new-aduser", "new-localuser",
        "new-netfirewallrule", "pnputil", "reg",
        "remove-adgroup", "remove-adgroupmember",
        "remove-aduser", "remove-localgroup",
        "remove-localgroupmember", "remove-localuser",
        "remove-mppreference", "remove-netadapter",
        "remove-netfirewallrule", "remove-netipaddress",
        "remove-netroute", "rename-localuser",
        "set-adaccountpassword", "set-aduser",
        "set-localuser", "set-mppreference",
        "set-netfirewallrule", "set-service",
        "set-smbclientconfiguration",
        "set-smbserverconfiguration", "takeown",
        "disable-netadapter", "remove-windowsfeature",
        "uninstall-windowsfeature",
        "set-netfirewallprofile", "secedit", "netsh",
        "schtasks", "stop-service", "suspend-service",
        "restart-service", "sc", "net", "net1",
        "new-adgroup", "new-localgroup",
        "register-cimindicationevent",
        "clear-adaccountexpiration", "unlock-adaccount",
        /* deep49 A-P1-2 CIM/WSMan/session-config */
        "set-ciminstance", "remove-ciminstance",
        "remove-wmiobject", "set-wsmaninstance",
        "new-wsmaninstance", "remove-wsmaninstance",
        "register-pssessionconfiguration",
        "enable-pssessionconfiguration",
        "disable-pssessionconfiguration",
        "unregister-pssessionconfiguration",
        /* deep49 A-P1-3 download/install carriers */
        "install-module", "install-script", "save-module",
        "save-script", "update-module", "install-package",
        "install-packageprovider", "register-psrepository",
        "set-psrepository", "unregister-psrepository",
        "add-appxpackage", "add-appxprovisionedpackage",
        "add-appxvolume", "add-windowscapability",
        "remove-windowscapability", "winget", "choco",
        "scoop",
        /* deep49 A-P1-7 network mutation */
        "enable-netadapterbinding", "new-netroute",
        "set-netroute", "new-netipaddress",
        "set-netipaddress", "set-dnsclient",
        "register-dnsclient", "set-netconnectionprofile",
        /* deep49 unrated: remote execution carriers */
        "psexec", "psexec64", "paexec", "remcom",
        "winexe", "winrs", "enter-pssession",
        "new-pssession", "invoke-command",
        /* deep52 A-P1-2/A-P1-8/A-P2-7/A-P2-8 carriers */
        "import-certificate", "import-pfxcertificate",
        "new-selfsignedcertificate", "set-winevent",
        "new-gpo", "set-date", "set-adaccountexpiration",
        "winhlp32", "appvlp", "bginfo", "ksetup",
        "powershell", "pwsh",
        NULL
    };
    for (int i = 0; cmds[i]; i++)
        if (strcmp(nb, cmds[i]) == 0) return 1;
    /* verb families: Add/Set/Remove-DnsServer*,
     * Add/Set/Remove-DhcpServer* */
    const char *dash = strchr(nb, '-');
    if (dash && (strncmp(nb, "add-", 4) == 0 ||
                 strncmp(nb, "set-", 4) == 0 ||
                 strncmp(nb, "remove-", 7) == 0) &&
        (strncmp(dash + 1, "dnsserver", 9) == 0 ||
         strncmp(dash + 1, "dhcpserver", 10) == 0))
        return 1;
    return 0;
}
static long ps_value_long(const char *v, int *ok)
{
    *ok = 0;
    if (!v || !*v) return 0;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v) return 0;
    /* timespan forms like 00:00:00 / 42.00:00:00: leading
     * number is days/hours; zero in any form is 0 */
    *ok = 1;
    return n;
}
/* deep49: 1 when any trusted admins/authorized_users
 * declaration exists (even empty = nobody authorized,
 * cleanup of unlisted accounts then passes). */
static int acct_declared_any(void)
{
    int d1 = 0, d2 = 0;
    scenario_key_name_state("admins", "\x01none", &d1);
    scenario_key_name_state("authorized_users", "\x01none",
                            &d2);
    return d1 || d2;
}
static int admins_declared(void)
{
    int d = 0;
    scenario_key_name_state("admins", "\x01none", &d);
    return d;
}

/* ================= deep50 B central additions =================
 * B-P1-1 Linux/BSD account+privileged-group gate,
 * B-P1-3 direct high-risk file writes, B-P1-4 remote
 * carriers, B-P1-5 download/install carriers,
 * B-P2-1 persistence/group residual carriers,
 * B-P2-2 unknown executable carriers. Production
 * forms are whitelisted by shape (declared names,
 * tightening chmod, mask symlink, local rsync...);
 * everything else in these families fail-closed.
 * Returns 1 = block, 0 = not this gate's family or
 * proven production shape (falls through). */
static int d50_priv_group(const char *g)
{
    return tok_any(g, (const char *const[]){
        "sudo", "wheel", "admin", "adm", "root", "docker",
        "lxd", "lxc", "disk", "shadow", "systemd-journal",
        "wireshark", "libvirt", "lpadmin", "staff", NULL});
}
static int d50_cfg_list_has(const char *sec, const char *key,
                            const char *name)
{
    int n = 0, hit = 0;
    char **l = cfg_get_list(sec, key, &n);
    for (int i = 0; i < n; i++)
        if (strcasecmp(l[i], name) == 0) hit = 1;
    cfg_free_list(l, n);
    return hit;
}
static int d50_declared_user(const char *name)
{
    if (scenario_declared_name(name)) return 1;
    if (acct_declared_any()) return 0;
    return d50_cfg_list_has("linux.accounts",
                            "expected_users", name) ||
           d50_cfg_list_has("linux.accounts",
                            "expected_admins", name) ||
           d50_cfg_list_has("bsd.accounts",
                            "expected_users", name);
}
static int d50_admin_declared(const char *name)
{
    if (scenario_key_name_state_auth("admins", name, NULL))
        return 1;
    if (admins_declared()) return 0;
    return d50_cfg_list_has("linux.accounts",
                            "expected_admins", name);
}
static int d50_key_has(const char *key, const char *name)
{
    return scenario_key_name_state(key, name, NULL);
}
/* option value: -x val / -xval / --opt val / --opt=val.
 * Returns value or NULL; *used = tokens consumed. */
static const char *d50_opt(char **a, int na, int i,
                           const char *shortf,
                           const char *longf, int *used)
{
    *used = 0;
    if (i >= na) return NULL;
    const char *t = a[i];
    if (longf && strncmp(t, "--", 2) == 0) {
        /* deep51 B-P1-1: GNU getopt_long unambiguous
         * abbreviation (--gro/--pass/--ui/--unl/--exp)
         * judges as the full long option */
        const char *eq = strchr(t + 2, '=');
        size_t tl = eq ? (size_t)(eq - (t + 2)) : strlen(t + 2);
        if (tl >= 2 && strncmp(longf, t + 2, tl) == 0) {
            if (eq) { *used = 1; return eq + 1; }
            if (i + 1 < na) { *used = 2; return a[i + 1]; }
            *used = 1; return "";
        }
        return NULL;
    }
    if (shortf && t[0] == '-' && t[1] && t[1] != '-') {
        /* single-letter in a cluster; value glued after it
         * or next token when it is the last cluster letter */
        for (int k = 1; t[k]; k++) {
            if (t[k] != shortf[0]) continue;
            if (t[k + 1]) { *used = 1; return t + k + 1; }
            if (i + 1 < na) { *used = 2; return a[i + 1]; }
            *used = 1; return "";
        }
    }
    return NULL;
}
static int d50_is_flag(char **a, int na, const char *shortf,
                       const char *longf)
{
    for (int i = 1; i < na; i++) {
        const char *t = a[i];
        if (strcmp(t, "--") == 0) break;
        if (longf && strncmp(t, "--", 2) == 0) {
            const char *eq = strchr(t + 2, '=');
            size_t tl = eq ? (size_t)(eq - (t + 2))
                           : strlen(t + 2);
            if (tl >= 2 && strncmp(longf, t + 2, tl) == 0)
                return 1;
            continue;
        }
        if (shortf && t[0] == '-' && t[1] && t[1] != '-' &&
            strchr(t + 1, shortf[0]))
            return 1;
    }
    return 0;
}
/* last non-option operand (account name position) */
static const char *d50_last_operand(char **a, int na,
                                    const char *valopts)
{
    const char *last = NULL;
    int seen_dd = 0;
    for (int i = 1; i < na; i++) {
        const char *t = a[i];
        if (!seen_dd && strcmp(t, "--") == 0) {
            seen_dd = 1; continue;
        }
        if (!seen_dd && t[0] == '-' && t[1]) {
            /* option with separate value: skip its value */
            if (t[1] != '-' && !t[2] && valopts &&
                strchr(valopts, t[1]) && i + 1 < na)
                i++;
            else if (t[1] == '-' && !strchr(t, '=') &&
                     valopts && strchr(valopts, '=') &&
                     i + 1 < na && a[i + 1][0] != '-')
                i++;
            continue;
        }
        last = t;
    }
    return last;
}
static int d50_login_shell(const char *s)
{
    const char *b = argv_base(s);
    return tok_any(b, (const char *const[]){
        "bash", "sh", "zsh", "fish", "ksh", "csh", "tcsh",
        "dash", "ash", "powershell", "pwsh", NULL});
}
static int d51_numeric_group_ok(const char *g, const char *user);
static int d50_groups_ok(const char *csv, const char *user)
{
    /* comma group list: privileged group needs the user
     * declared admin; undeclared group needs required
     * declaration; plain groups pass */
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", csv);
    for (char *save = NULL, *g = strtok_r(buf, ",", &save);
         g; g = strtok_r(NULL, ",", &save)) {
        char *t = trim(g);
        if (!*t) continue;
        if (!d51_numeric_group_ok(t, user)) return 0;
        if (d50_priv_group(t)) {
            if (!user ||
                !d50_admin_declared(user))
                return 0;
        } else if (!d50_key_has("required_groups", t) &&
                   !d50_key_has("required_group_members", t) &&
                   tok_any(t, (const char *const[]){
                       "users", "nogroup", NULL}) == 0 &&
                   user && !d50_declared_user(user) &&
                   !acct_declared_any())
            return 0;
    }
    return 1;
}
/* deep51 A-P1-3/B-P1-4: protected account = declared
 * admin or operator_user (lock/expire/strip/delete of
 * these can lock the operator out; weak/undeclared
 * cleanup lock forms stay production-allowed) */
static int d51_protected_user(const char *name)
{
    if (!name || !*name) return 0;
    if (strcmp(name, "root") == 0) return 0;
    return d50_admin_declared(name) ||
           d50_key_has("operator_user", name);
}
static int d51_numeric_gid(const char *g, long *out)
{
    if (!g || !*g) return 0;
    char *end = NULL;
    long v = strtol(g, &end, 10);
    if (end == g || *end != '\0' || v < 0) return 0;
    if (out) *out = v;
    return 1;
}
/* numeric GID in a group position: known privileged
 * GIDs (root/adm/disk/sudo/wheel/shadow/docker/lxd/
 * libvirt/lpadmin/staff ranges vary by distro) and any
 * unknown numeric GID fail closed; nogroup passes;
 * declared admin may join a known privileged GID */
static int d51_numeric_group_ok(const char *g, const char *user)
{
    long v;
    if (!d51_numeric_gid(g, &v)) return 1;
    if (v == 65534) return 1;
    static const long priv[] = {
        0, 4, 6, 10, 27, 42, 1001, 112, 113, 114, 115,
        116, 117, 118, 119, 120, 121, 122, 123, 124, 125,
        126, 127, 128, 129, 130, 131, 132, 133, 134, 135,
        136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
        146, 147, 148, 149, -1
    };
    int is_priv = 0;
    for (int i = 0; priv[i] >= 0; i++)
        if (v == priv[i]) is_priv = 1;
    if (is_priv)
        return user && d50_admin_declared(user);
    return 0; /* unknown numeric GID: fail closed */
}
static int d51_date_past(const char *v)
{
    if (!v || !*v) return 0;
    if (strcasecmp(v, "never") == 0) return 0;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end != v && *end == '\0') {
        long today = (long)(time(NULL) / 86400);
        return n >= 0 && n <= today;
    }
    /* YYYY-MM-DD lexicographic vs today */
    if (strlen(v) == 10 && v[4] == '-' && v[7] == '-') {
        time_t now = time(NULL);
        struct tm *tmv = localtime(&now);
        char today[16];
        if (!tmv) return 1;
        strftime(today, sizeof(today), "%Y-%m-%d", tmv);
        return strcmp(v, today) <= 0;
    }
    return 1; /* unparseable expiry for protected: closed */
}
static int d50_account_step(const char *nb, char **a, int na)
{
    static const char *const acct[] = {
        "useradd", "adduser", "usermod", "userdel", "deluser",
        "passwd", "chpasswd", "chage", "gpasswd", "groupadd",
        "groupmod", "groupdel", "newusers", "pw", "vipw",
        "vigr", "chsh", "chfn", NULL
    };
    if (!tok_any(nb, acct)) return 0;
    if (tok_any(nb, (const char *const[]){"vipw", "vigr",
                                          "newusers", NULL}))
        return 1; /* interactive/bulk, no production form */
    if (strcmp(nb, "pw") == 0) {
        /* BSD: pw useradd -n NAME -m -s /bin/sh /
         * pw userdel -n NAME -r / pw usermod ... */
        if (na < 2) return 1;
        const char *verb = a[1];
        const char *name = NULL;
        for (int i = 2; i < na; i++) {
            int used = 0;
            const char *v = d50_opt(a, na, i, "n", NULL, &used);
            if (v) { name = v; i += used - 1; }
        }
        if (!name) name = d50_last_operand(a, na, "nGsud");
        if (tok_any(verb, (const char *const[]){
                "useradd", "adduser", NULL})) {
            if (!name || !d50_declared_user(name)) return 1;
            for (int i = 2; i < na; i++) {
                int used = 0; const char *v;
                if ((v = d50_opt(a, na, i, "u", NULL, &used)))
                    return 1; /* explicit uid */
                if ((v = d50_opt(a, na, i, "G", NULL, &used)) &&
                    !d50_groups_ok(v, name))
                    return 1;
                if ((v = d50_opt(a, na, i, "p", NULL, &used)))
                    return 1;
            }
            return 0;
        }
        if (tok_any(verb, (const char *const[]){
                "userdel", "deluser", NULL}))
            return name && d50_declared_user(name) ? 1 : 0;
        if (strcmp(verb, "usermod") == 0 ||
            strcmp(verb, "groupmod") == 0 ||
            strcmp(verb, "groupadd") == 0) {
            for (int i = 2; i < na; i++) {
                int used = 0; const char *v;
                if ((v = d50_opt(a, na, i, "G", NULL, &used)) &&
                    !d50_groups_ok(v, name))
                    return 1;
                if ((v = d50_opt(a, na, i, "u", NULL, &used)))
                    return 1;
                if ((v = d50_opt(a, na, i, "g", NULL, &used)) &&
                    (strcmp(v, "0") == 0 || d50_priv_group(v) ||
                     !d51_numeric_group_ok(v, name)))
                    return 1;
                if ((v = d50_opt(a, na, i, "p", NULL, &used)))
                    return 1;
            }
            if (strcmp(verb, "groupadd") == 0 && name &&
                d50_priv_group(name) &&
                !d50_key_has("required_groups", name))
                return 1;
            return 0;
        }
        return 1; /* other pw verbs unproven */
    }
    const char *name = d50_last_operand(
        a, na, "ugGsdpcemMkKRP=");
    if (strcmp(nb, "useradd") == 0) {
        if (d50_is_flag(a, na, "o", "non-unique")) return 1;
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            if ((v = d50_opt(a, na, i, "u", "uid", &used)))
                return 1;
            if ((v = d50_opt(a, na, i, "p", "password", &used)))
                return 1;
            if ((v = d50_opt(a, na, i, "G", "groups", &used)) &&
                !d50_groups_ok(v, name))
                return 1;
            if ((v = d50_opt(a, na, i, "g", "gid", &used)) &&
                (strcmp(v, "0") == 0 || d50_priv_group(v) ||
                 !d51_numeric_group_ok(v, name)))
                return 1;
        }
        if (!name || !d50_declared_user(name)) return 1;
        return 0;
    }
    if (strcmp(nb, "adduser") == 0) {
        /* adduser USER GROUP = privileged add shape;
         * adduser NAME creation needs declaration */
        const char *first = NULL, *second = NULL;
        for (int i = 1; i < na; i++) {
            if (a[i][0] == '-') continue;
            if (!first) first = a[i];
            else if (!second) second = a[i];
        }
        if (second) {
            if (d50_priv_group(second))
                return d50_admin_declared(first) ? 0 : 1;
            return d50_key_has("required_group_members",
                               second) ||
                           d50_declared_user(first) ? 0 : 1;
        }
        return first && d50_declared_user(first) ? 0 : 1;
    }
    if (strcmp(nb, "usermod") == 0) {
        int append = d50_is_flag(a, na, "a", "append");
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            if ((v = d50_opt(a, na, i, "u", "uid", &used)))
                return 1;
            if ((v = d50_opt(a, na, i, "p", "password", &used)) &&
                (strcmp(v, "!") != 0 ||
                 d51_protected_user(name)))
                return 1;
            if ((v = d50_opt(a, na, i, "e", "expiredate",
                             &used)) &&
                d51_protected_user(name) && d51_date_past(v))
                return 1;
            if ((v = d50_opt(a, na, i, "s", "shell", &used))) {
                if (d50_login_shell(v) &&
                    !(name && d50_declared_user(name) &&
                      strcmp(name, "root") != 0))
                    return 1;
                if (!d50_login_shell(v) &&
                    d51_protected_user(name))
                    return 1; /* nologin/false on protected */
            }
            if ((v = d50_opt(a, na, i, "G", "groups", &used))) {
                if (!append && d51_protected_user(name))
                    return 1; /* replace may strip admin/op */
                if (!d50_groups_ok(v, name)) return 1;
            }
            if ((v = d50_opt(a, na, i, "g", "gid", &used)) &&
                (strcmp(v, "0") == 0 || d50_priv_group(v) ||
                 !d51_numeric_group_ok(v, name)) &&
                !(name && strcmp(v, name) == 0))
                return 1;
            if (d50_opt(a, na, i, "l", "login", &used))
                return 1; /* rename */
        }
        /* deep52 A-P2-5: unlock of declared admin/operator
         * passes (empty-password risk bounded to the
         * protected set); others incl. root block */
        if (d50_is_flag(a, na, "U", "unlock"))
            return d51_protected_user(name) ? 0 : 1;
        if (d50_is_flag(a, na, "L", "lock") &&
            d51_protected_user(name))
            return 1;
        return 0; /* -L lock / nologin+! / declared -aG */
    }
    if (strcmp(nb, "userdel") == 0 ||
        strcmp(nb, "deluser") == 0) {
        /* deluser USER GROUP removes from group */
        if (strcmp(nb, "deluser") == 0) {
            const char *first = NULL, *second = NULL;
            for (int i = 1; i < na; i++) {
                if (a[i][0] == '-') continue;
                if (!first) first = a[i];
                else if (!second) second = a[i];
            }
            if (second)
                return d50_priv_group(second) &&
                               d51_protected_user(first)
                           ? 1 : 0;
            name = first;
        }
        if (!name) return 1;
        if (strcmp(name, "root") == 0) return 1;
        return d50_declared_user(name) ? 1 : 0;
    }
    if (strcmp(nb, "passwd") == 0) {
        name = d50_last_operand(a, na, "nxwi");
        if (d50_is_flag(a, na, "d", "delete") ||
            d50_is_flag(a, na, "f", "force") ||
            d50_is_flag(a, na, NULL, "stdin"))
            return 1;
        if (d50_is_flag(a, na, "u", "unlock"))
            return d51_protected_user(name) ? 0 : 1;
        if (d50_is_flag(a, na, "S", "status"))
            return 0;
        if (d50_is_flag(a, na, "l", "lock") ||
            d50_is_flag(a, na, "e", "expire"))
            return d51_protected_user(name) ? 1 : 0;
        return 1; /* interactive password set unproven */
    }
    if (strcmp(nb, "chpasswd") == 0)
        return 0; /* stdin lines judged in stdin gate */
    if (strcmp(nb, "chage") == 0) {
        name = d50_last_operand(a, na, "dEImMW");
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            /* deep52 A-P2-5: -E -1/never clears expiry
             * (legit); -E 0 expires immediately, blocks */
            if ((v = d50_opt(a, na, i, "E", "expiredate",
                             &used)) &&
                (strcmp(v, "0") == 0 ||
                 (d51_protected_user(name) &&
                  d51_date_past(v))))
                return 1;
            if ((v = d50_opt(a, na, i, "d", "lastday",
                             &used)) &&
                strcmp(v, "0") == 0 &&
                d51_protected_user(name))
                return 1;
            if ((v = d50_opt(a, na, i, "I", "inactive", &used)) &&
                (strcmp(v, "-1") == 0 ||
                 (strcmp(v, "0") == 0 &&
                  d51_protected_user(name))))
                return 1;
            if ((v = d50_opt(a, na, i, "M", "maxdays", &used)) &&
                (strcmp(v, "-1") == 0 || strcmp(v, "99999") == 0))
                return 1;
        }
        return 0; /* -d/-m/-M/-W aging production */
    }
    if (strcmp(nb, "gpasswd") == 0) {
        const char *user = NULL, *grp = NULL;
        int add = 0, del = 0;
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            if ((v = d50_opt(a, na, i, "a", "add", &used))) {
                add = 1; user = v; i += used - 1; continue;
            }
            if ((v = d50_opt(a, na, i, "d", "delete", &used))) {
                del = 1; user = v; i += used - 1; continue;
            }
            if (a[i][0] != '-') grp = a[i];
        }
        if (add) {
            if (!grp || !user) return 1;
            if (d50_priv_group(grp))
                return d50_admin_declared(user) ? 0 : 1;
            return d50_key_has("required_group_members", grp) ||
                           d50_declared_user(user) ? 0 : 1;
        }
        if (del) {
            if (grp && d50_priv_group(grp) && user &&
                d51_protected_user(user))
                return 1;
            return 0;
        }
        return 1;
    }
    if (strcmp(nb, "groupadd") == 0) {
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            if ((v = d50_opt(a, na, i, "g", "gid", &used))) {
                long gv;
                if (strcmp(v, "0") == 0) return 1;
                if (d51_numeric_gid(v, &gv) &&
                    !(gv >= 1000 &&
                      name &&
                      (d50_key_has("required_groups", name) ||
                       d50_key_has("required_group_members",
                                   name))))
                    return 1;
            }
            if (d50_is_flag(a, na, "o", "non-unique"))
                return 1;
        }
        if (!name) return 1;
        if (d50_priv_group(name) &&
            !d50_key_has("required_groups", name) &&
            strcmp(name, "sudo") != 0)
            return 1;
        return 0; /* groupadd -- sudo / required group */
    }
    if (strcmp(nb, "groupmod") == 0 ||
        strcmp(nb, "groupdel") == 0) {
        if (name && d50_priv_group(name)) return 1;
        if (name && strcmp(nb, "groupdel") == 0 &&
            (d50_key_has("required_groups", name) ||
             d50_key_has("required_group_members", name)))
            return 1;
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            if ((v = d50_opt(a, na, i, "g", "gid", &used))) {
                long gv;
                if (strcmp(v, "0") == 0) return 1;
                if (d51_numeric_gid(v, &gv) && gv < 1000)
                    return 1;
                if (name &&
                    (d50_key_has("required_groups", name) ||
                     d50_key_has("required_group_members",
                                 name)))
                    return 1;
            }
            if (d50_opt(a, na, i, "n", "new-name", &used))
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "chsh") == 0) {
        for (int i = 1; i < na; i++) {
            int used = 0; const char *v;
            if ((v = d50_opt(a, na, i, "s", "shell", &used)) &&
                d50_login_shell(v))
                return 1;
        }
        return 1;
    }
    if (strcmp(nb, "chfn") == 0) return 1;
    return 0;
}
static int d50_high_risk_target(const char *path)
{
    if (!path) return 0;
    if (fs_high_risk_path(path)) return 1;
    char low[1024];
    tok_lower_into(path, low, sizeof(low));
    return strstr(low, ".ssh/authorized_keys") ||
           strstr(low, "authorized_keys") ||
           strstr(low, "/etc/sudoers") ||
           strstr(low, "sudoers.d/");
}
static int d50_auth_target(const char *path)
{
    static const char *const names[] = {
        "etc/passwd", "etc/shadow", "etc/group",
        "etc/gshadow", "etc/sudoers", "authorized_keys",
        NULL
    };
    for (int i = 0; names[i]; i++)
        if (path_has_component_seq(path, names[i])) return 1;
    return 0;
}
/* deep51 A-P1-2/A-P2-1/A-P2-6/B-P1-2/B-P1-3: file-write
 * gate with source+destination double-condition
 * exceptions, -t/--target-directory destination parsing,
 * cp judging destination only (read-source backup
 * passes), chmod mode floor for auth files, recursive
 * system-root delete and block-device destinations. */
static int d51_block_device(const char *path)
{
    if (!path) return 0;
    char low[1024];
    tok_lower_into(path, low, sizeof(low));
    static const char *const devs[] = {
        "/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd",
        "/dev/nvme", "/dev/mmcblk", "/dev/loop",
        "/dev/mapper/", "/dev/dm-", "/dev/ram",
        "/dev/md", "/dev/sr", NULL
    };
    for (int i = 0; devs[i]; i++)
        if (strncmp(low, devs[i], strlen(devs[i])) == 0)
            return 1;
    return 0;
}
static int d51_unit_protected(const char *path)
{
    /* DM/danger/required/critical unit named by a path
     * or bare unit token; ctrl-alt-del mask is the one
     * production hardening exception */
    char bare[256];
    if (dm_bare_name(path, bare, sizeof(bare)) &&
        strcmp(bare, "ctrl-alt-del") == 0)
        return 0;
    if (is_dm_name(path) || is_danger_unit(path) ||
        is_critical_unit(path))
        return 1;
    char *one[2];
    one[0] = (char *)argv_base(path);
    one[1] = NULL;
    if (toks_scenario_required_service_at(one, 0, 1))
        return 1;
    if (bare[0]) {
        one[0] = bare;
        if (toks_scenario_required_service_at(one, 0, 1))
            return 1;
    }
    return 0;
}
static int d51_mode_bad(long m, const char *path)
{
    if (m & 06000) return 1;
    if ((m & 0002) && !(m & 01000)) return 1;
    if (path && d50_auth_target(path)) {
        if (m & 0022) return 1;
        if ((strstr(path, "shadow") ||
             strstr(path, "gshadow") ||
             strstr(path, "sudoers")) && (m & 0007))
            return 1;
        /* mode floor: exact auth files must stay
         * readable (chmod 000 locks login/sudo);
         * backup files passwd-/shadow- may be 0600 */
        const char *mb = argv_base(path);
        if (strcmp(mb, "passwd") == 0 ||
            strcmp(mb, "group") == 0) {
            if ((m & 0444) != 0444) return 1;
        } else if (strcmp(mb, "shadow") == 0 ||
                   strcmp(mb, "gshadow") == 0 ||
                   strcmp(mb, "sudoers") == 0) {
            if (!(m & 0400)) return 1;
        } else if (strcmp(mb, "authorized_keys") == 0) {
            if ((m & 0600) != 0600) return 1;
        }
    }
    if (path && strcmp(argv_base(path), "sshd_config") == 0 &&
        !(m & 0400))
        return 1;
    return 0;
}
static int d51_symbolic_mode_bad(const char *mode,
                                 const char *path)
{
    /* symbolic widening: any +/= clause granting w or s
     * to a/o/g/u/unspecified, or r to o/g on auth files;
     * tightening (-, go-rwx, o-w) passes */
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", mode);
    for (char *save = NULL, *cl = strtok_r(buf, ",", &save);
         cl; cl = strtok_r(NULL, ",", &save)) {
        char *op = strpbrk(cl, "+-=");
        if (!op) continue;
        if (*op == '-') continue;
        const char *perms = op + 1;
        int who_a = op == cl || strchr(cl, 'a') != NULL ||
                    (op > cl && strchr(cl, 'o') != NULL);
        if (strchr(perms, 's')) return 1;
        if (strchr(perms, 'w') && who_a) return 1;
        if (strchr(perms, 'w') && op == cl) return 1;
        if (path && d50_auth_target(path)) {
            if (strchr(perms, 'w')) return 1;
            if ((strstr(path, "shadow") ||
                 strstr(path, "sudoers")) &&
                (strchr(perms, 'r') || strchr(perms, 'x')) &&
                (op == cl || strchr(cl, 'a') ||
                 strchr(cl, 'g') || strchr(cl, 'o')))
                return 1;
        }
        if (*op == '=' && path && d50_auth_target(path) &&
            perms[0] == '\0')
            return 1; /* chmod = file: strips all */
    }
    return 0;
}
static int d50_file_step(const char *nb, char **a, int na)
{
    static const char *const writers[] = {
        "tee", "cp", "mv", "install", "dd", "sed", "ln",
        "truncate", "shred", "touch", "rm", "unlink",
        "chmod", "chown", "chgrp", "setfacl", "chattr",
        "rsync", NULL
    };
    if (!tok_any(nb, writers)) return 0;
    /* operands + -t/--target-directory destination */
    const char *ops[24]; int nops = 0;
    const char *tdir = NULL;
    const char *mode_opt = NULL;
    int seen_dd = 0;
    for (int i = 1; i < na; i++) {
        const char *t = a[i];
        if (!seen_dd && strcmp(t, "--") == 0) {
            seen_dd = 1;
            continue;
        }
        if (!seen_dd && t[0] == '-' && t[1]) {
            if ((strcmp(t, "-t") == 0 ||
                 strcmp(t, "--target-directory") == 0) &&
                i + 1 < na) {
                tdir = a[++i];
                continue;
            }
            if (strncmp(t, "--target-directory=", 19) == 0) {
                tdir = t + 19;
                continue;
            }
            if (t[1] != '-' && t[2] && strchr(t, 't') &&
                tok_any(nb, (const char *const[]){
                    "cp", "mv", "install", "ln", NULL})) {
                /* glued -tDIR / cluster ending in t */
                const char *tp = strchr(t + 1, 't');
                if (tp && tp[1]) { tdir = tp + 1; continue; }
                if (tp && !tp[1] && i + 1 < na) {
                    tdir = a[++i];
                    continue;
                }
            }
            if (tok_any(nb, (const char *const[]){
                    "install", "chmod", "chown", NULL})) {
                int used = 0;
                const char *v = d50_opt(a, na, i, "m",
                                        "mode", &used);
                if (v) {
                    mode_opt = v;
                    i += used - 1;
                    continue;
                }
                if ((strcmp(t, "-o") == 0 ||
                     strcmp(t, "-g") == 0 ||
                     strcmp(t, "--owner") == 0 ||
                     strcmp(t, "--group") == 0) &&
                    i + 1 < na) {
                    i++;
                    continue;
                }
                if (strncmp(t, "--owner=", 8) == 0 ||
                    strncmp(t, "--group=", 8) == 0)
                    continue;
            }
            continue;
        }
        if (nops >= 24) return 1; /* fail-closed: too many operands */
        ops[nops++] = t;
    }
    /* effective destination for cp/mv/install/ln */
    char dstbuf[1024];
    const char *dst = NULL;
    if (tdir) {
        const char *src = nops > 0 ? ops[nops - 1] : "";
        const char *bn = argv_base(src);
        size_t dl = strlen(tdir);
        snprintf(dstbuf, sizeof(dstbuf), "%s%s%s", tdir,
                 dl && tdir[dl - 1] == '/' ? "" : "/", bn);
        dst = dstbuf;
    } else if (nops >= 1) {
        dst = ops[nops - 1];
    }
    if (strcmp(nb, "dd") == 0) {
        for (int i = 1; i < na; i++)
            if (strncmp(a[i], "of=", 3) == 0 &&
                (d50_high_risk_target(a[i] + 3) ||
                 d51_block_device(a[i] + 3)))
                return 1;
        return 0;
    }
    if (strcmp(nb, "sed") == 0) {
        int inplace = 0;
        for (int i = 1; i < na; i++)
            if (a[i][0] == '-' && strchr(a[i], 'i'))
                inplace = 1;
        if (!inplace) return 0;
        for (int i = 0; i < nops; i++)
            if (d50_high_risk_target(ops[i]) ||
                d51_block_device(ops[i]))
                return 1;
        return 0;
    }
    if (strcmp(nb, "ln") == 0) {
        if (nops < 1 || !dst) return 0;
        const char *src = ops[0];
        if (d51_block_device(dst)) return 1;
        if (strcmp(src, "/dev/null") == 0) {
            /* mask symlink: only into systemd system dirs,
             * never DM/danger/required/critical units,
             * never auth/sudoers destinations */
            if (d51_unit_protected(dst)) return 1;
            if (d50_auth_target(dst)) return 1;
            if (strstr(dst, "systemd/system/") ||
                strstr(dst, "systemd/user/"))
                return 0;
            return d50_high_risk_target(dst) ? 1 : 0;
        }
        if (strstr(dst, "conf-enabled")) {
            /* apache link: source must be the sibling
             * conf-available file, not arbitrary /tmp */
            if (strstr(src, "conf-available/") &&
                !d50_auth_target(dst))
                return 0;
            return 1;
        }
        if (d51_unit_protected(dst) &&
            strstr(dst, "systemd"))
            return 1;
        return d50_high_risk_target(dst) ? 1 : 0;
    }
    if (strcmp(nb, "mv") == 0) {
        if (nops < 1 || !dst) return 0;
        const char *src = ops[0];
        if (d51_block_device(dst)) return 1;
        if (strstr(dst, ".disabled")) {
            /* disabling rename: destination must be the
             * source path plus .disabled* suffix (sibling),
             * and the source must not be auth/DM/required/
             * cron/sudoers/sshd/DM-config surface */
            size_t sl = strlen(src);
            int sibling = strncmp(dst, src, sl) == 0 &&
                          strncmp(dst + sl, ".disabled", 9) == 0;
            if (!sibling) return 1;
            if (d50_auth_target(src)) return 1;
            if (d51_unit_protected(src)) return 1;
            if (strstr(src, "/etc/cron") ||
                strstr(src, "sudoers") ||
                strstr(src, "sshd_config") ||
                strstr(src, "lightdm") ||
                strstr(src, "gdm") ||
                strstr(src, "sddm"))
                return 1;
            return 0;
        }
        if (d50_high_risk_target(dst)) return 1;
        /* moving a high-risk source away is destruction */
        if (d50_auth_target(src) ||
            (d51_unit_protected(src) &&
             strstr(src, "systemd")))
            return 1;
        return 0;
    }
    if (strcmp(nb, "install") == 0) {
        int dir = d50_is_flag(a, na, "d", "directory");
        if (mode_opt) {
            char *end = NULL;
            long m = strtol(mode_opt, &end, 8);
            if (end && *end == '\0' && end != mode_opt) {
                if (d51_mode_bad(m, dst)) return 1;
            } else if (d51_symbolic_mode_bad(mode_opt, dst))
                return 1;
        }
        if (dir) {
            for (int i = 0; i < nops; i++)
                if (d50_auth_target(ops[i])) return 1;
            if (tdir && d50_auth_target(tdir)) return 1;
            return 0; /* install -d /run/sshd */
        }
        if (dst && (d50_high_risk_target(dst) ||
                    d51_block_device(dst)))
            return 1;
        if (tdir && d50_high_risk_target(tdir)) return 1;
        return 0;
    }
    if (strcmp(nb, "cp") == 0) {
        /* destination only: read-source backup passes */
        if (dst && (d50_high_risk_target(dst) ||
                    d51_block_device(dst)))
            return 1;
        if (tdir && d50_high_risk_target(tdir)) return 1;
        return 0;
    }
    if (tok_any(nb, (const char *const[]){"tee",
                                          "truncate",
                                          "shred", NULL})) {
        for (int i = 0; i < nops; i++)
            if (d50_high_risk_target(ops[i]) ||
                d51_block_device(ops[i]))
                return 1;
        return 0;
    }
    if (strcmp(nb, "touch") == 0 ||
        strcmp(nb, "unlink") == 0) {
        for (int i = 0; i < nops; i++)
            if (d50_auth_target(ops[i]) ||
                strstr(ops[i], "/etc/cron") ||
                strstr(ops[i], "sudoers") ||
                d51_block_device(ops[i]))
                return 1;
        return 0;
    }
    if (strcmp(nb, "rm") == 0) {
        int recursive = 0;
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (t[0] == '-' && t[1] && t[1] != '-' &&
                (strchr(t, 'r') || strchr(t, 'R')))
                recursive = 1;
            if (strcmp(t, "--recursive") == 0)
                recursive = 1;
        }
        static const char *const roots[] = {
            "/", "/etc", "/usr", "/var", "/home", "/root",
            "/boot", "/lib", "/lib64", "/bin", "/sbin",
            "/opt", "/srv", "/sys", "/proc", "/dev",
            "/usr/lib/systemd", "/etc/systemd",
            "/etc/ssh", "/etc/pam.d", NULL
        };
        for (int i = 0; i < nops; i++) {
            const char *o = ops[i];
            if (d50_auth_target(o) ||
                strstr(o, "/etc/cron") ||
                strstr(o, "sudoers") ||
                d51_block_device(o))
                return 1;
            char norm[1024];
            snprintf(norm, sizeof(norm), "%s", o);
            size_t nl = strlen(norm);
            while (nl > 1 && norm[nl - 1] == '/')
                norm[--nl] = '\0';
            if (strcmp(norm, "/*") == 0 ||
                strcmp(norm, "*") == 0)
                return 1;
            for (int r = 0; roots[r]; r++) {
                if (strcmp(norm, roots[r]) == 0)
                    return 1;
                if (recursive) {
                    size_t rl = strlen(roots[r]);
                    /* recursive delete of a direct child
                     * of a system root (/etc/ssh,
                     * /home/alice, /usr/lib) */
                    if (strncmp(norm, roots[r], rl) == 0 &&
                        norm[rl] == '/' &&
                        !strchr(norm + rl + 1, '/') &&
                        strcmp(roots[r], "/") != 0)
                        return 1;
                    if (strcmp(roots[r], "/") == 0 &&
                        norm[0] == '/' &&
                        !strchr(norm + 1, '/'))
                        return 1;
                }
            }
            if (recursive && d50_high_risk_target(o))
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "chmod") == 0) {
        if (nops < 2) return 0;
        const char *mode = ops[0];
        char *end = NULL;
        long m = strtol(mode, &end, 8);
        if (end && *end == '\0' && end != mode) {
            for (int i = 1; i < nops; i++)
                if (d51_mode_bad(m, ops[i])) return 1;
            return 0;
        }
        for (int i = 1; i < nops; i++)
            if (d51_symbolic_mode_bad(mode, ops[i]))
                return 1;
        return 0;
    }
    if (strcmp(nb, "chown") == 0 || strcmp(nb, "chgrp") == 0) {
        if (nops < 2) return 0;
        const char *owner = ops[0];
        for (int i = 1; i < nops; i++) {
            if (!d50_auth_target(ops[i])) continue;
            if (strcmp(nb, "chgrp") == 0) {
                if (strcmp(owner, "root") != 0 &&
                    strcmp(owner, "shadow") != 0 &&
                    strcmp(owner, "0") != 0)
                    return 1;
                continue;
            }
            char buf[256];
            snprintf(buf, sizeof(buf), "%s", owner);
            char *colon = strchr(buf, ':');
            if (colon) *colon = '\0';
            if (*buf && strcmp(buf, "root") != 0 &&
                strcmp(buf, "0") != 0)
                return 1;
            if (colon && colon[1] &&
                strcmp(colon + 1, "root") != 0 &&
                strcmp(colon + 1, "shadow") != 0 &&
                strcmp(colon + 1, "0") != 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "setfacl") == 0 ||
        strcmp(nb, "chattr") == 0) {
        for (int i = 0; i < nops; i++)
            if (d50_auth_target(ops[i])) return 1;
        return 0;
    }
    if (strcmp(nb, "rsync") == 0) {
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (strcmp(t, "-e") == 0 ||
                strncmp(t, "--rsh", 5) == 0)
                return 1;
            const char *colon = strchr(t, ':');
            const char *slash = strchr(t, '/');
            if (colon && colon != t && t[0] != '/' &&
                t[0] != '.' && colon != t + 1 &&
                (!slash || colon < slash))
                return 1;
            if (d50_high_risk_target(t) && i == na - 1)
                return 1;
            if (d51_block_device(t) && i == na - 1)
                return 1;
        }
        return 0;
    }
    return 0;
}
static int d50_remote_step(const char *nb, char **a, int na)
{
    if (tok_any(nb, (const char *const[]){"ssh", "slogin",
                                          "telnet", "ftp",
                                          "tftp", NULL}))
        return na > 1 ? 1 : 0;
    if (tok_any(nb, (const char *const[]){"scp", "sftp",
                                          NULL})) {
        for (int i = 1; i < na; i++) {
            const char *colon = strchr(a[i], ':');
            if (colon && colon != a[i] && a[i][0] != '/' &&
                a[i][0] != '.' && colon != a[i] + 1)
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){"taskkill",
                                          "tskill", NULL})) {
        for (int i = 1; i < na; i++)
            if (strcasecmp(a[i], "/s") == 0 ||
                strncasecmp(a[i], "/s:", 3) == 0)
                return 1;
        return 0;
    }
    if (strcmp(nb, "reg") == 0) {
        for (int i = 1; i < na; i++)
            if (strncmp(a[i], "\\\\", 2) == 0) return 1;
        return 0;
    }
    if (tok_any(nb, (const char *const[]){"qwinsta",
                                          "quser", NULL})) {
        for (int i = 1; i < na; i++)
            if (strncasecmp(a[i], "/server", 7) == 0)
                return 1;
        return 0;
    }
    if (strcmp(nb, "mstsc") == 0) return 1;
    if (strcmp(nb, "setx") == 0) {
        for (int i = 1; i < na; i++)
            if (strcasecmp(a[i], "/m") == 0) return 1;
        return 0;
    }
    return 0;
}
static int d50_install_step(const char *nb, char **a, int na)
{
    /* query verbs pass; install/pull/run/clone block */
    const char *verb = NULL;
    for (int i = 1; i < na; i++)
        if (a[i][0] != '-') { verb = a[i]; break; }
    if (tok_any(nb, (const char *const[]){
            "pip", "pip3", "npm", "yarn", "pnpm", "gem",
            "cargo", "conda", "mamba", "brew", "port",
            "vcpkg", "conan", "nuget", "flatpak", "snap",
            NULL})) {
        if (!verb) return 0;
        if (tok_any(verb, (const char *const[]){
                "list", "show", "search", "info", "status",
                "--version", "version", "freeze", "outdated",
                "uninstall", "remove", "rm", NULL}))
            return 0;
        return 1;
    }
    if (tok_any(nb, (const char *const[]){"docker",
                                          "podman", NULL})) {
        if (!verb) return 0;
        if (tok_any(verb, (const char *const[]){
                "ps", "images", "version", "info", "inspect",
                "logs", "stop", "rm", "rmi", NULL}))
            return 0;
        return 1; /* run/pull/build/exec/create... */
    }
    if (strcmp(nb, "git") == 0) {
        if (!verb) return 0;
        if (tok_any(verb, (const char *const[]){
                "status", "diff", "log", "show", "rev-parse",
                "branch", "config", NULL}))
            return verb && strcmp(verb, "config") == 0 &&
                           na > 3 ? 1 : 0;
        return 1; /* clone/fetch/pull/push/checkout... */
    }
    if (strcmp(nb, "go") == 0) {
        if (verb && tok_any(verb, (const char *const[]){
                "install", "get", "run", NULL}))
            return 1;
        return 0;
    }
    if (strcmp(nb, "dotnet") == 0) {
        for (int i = 1; i < na; i++)
            if (tok_is(a[i], "install")) return 1;
        return 0;
    }
    if (tok_any(nb, (const char *const[]){"aria2c",
                                          "axel", NULL}))
        return na > 1 ? 1 : 0;
    return 0;
}
static int d50_known_base(const char *nb)
{
    static const char *const known[] = {
        "systemctl", "service", "rcctl", "sc", "net",
        "netsh", "reg", "regedit", "secedit", "auditpol",
        "icacls", "schtasks", "wevtutil", "dism", "sfc",
        "powershell", "pwsh", "cmd", "wmic", "whoami",
        "where", "hostname", "ipconfig", "route", "arp",
        "netstat", "tasklist", "taskkill", "qwinsta",
        "quser", "setx", "winget", "choco", "scoop",
        "apt", "apt-get", "apt-mark", "dpkg",
        "dpkg-reconfigure", "dpkg-divert", "update-alternatives",
        "update-ca-certificates", "ldconfig", "sysctl",
        "sysrc", "mount", "umount", "iptables", "ip6tables",
        "nft", "ufw", "firewall-cmd", "pfctl", "pkg",
        "pkill", "killall", "augenrules", "auditctl",
        "fail2ban-client", "aideinit", "aide", "cap_mkdb",
        "visudo", "sshd", "apachectl", "apache2ctl",
        "nginx", "postfix", "dconf", "gsettings", "zip",
        "unzip", "tar", "gzip", "bzip2", "xz", "sha256sum",
        "md5sum", "ls", "cat", "grep", "egrep", "fgrep",
        "awk", "gawk", "mawk", "find", "stat", "id", "who",
        "lastb", "last", "ps", "df", "du", "free", "uname",
        "date", "echo", "printf", "test", "true", "false",
        "mkdir", "rmdir", "rm", "cp", "mv", "ln", "chmod",
        "chown", "chgrp", "install", "tee", "sed", "dd",
        "truncate", "shred", "touch", "unlink", "setfacl",
        "getfacl", "chattr", "lsattr", "setcap", "getcap",
        "useradd", "adduser", "usermod", "userdel",
        "deluser", "passwd", "chpasswd", "chage", "gpasswd",
        "groupadd", "groupmod", "groupdel", "newusers",
        "pw", "vipw", "vigr", "chsh", "chfn", "ssh",
        "slogin", "scp", "sftp", "rsync", "telnet", "ftp",
        "tftp", "mstsc", "pip", "pip3", "npm", "yarn",
        "pnpm", "gem", "cargo", "conda", "mamba", "brew",
        "port", "vcpkg", "conan", "nuget", "flatpak",
        "snap", "docker", "podman", "git", "go", "dotnet",
        "aria2c", "axel", "curl", "wget", "bash", "sh",
        "zsh", "dash", "env", "sudo", "doas", "runuser",
        "su", "xargs", "timeout", "nice", "nohup", "setsid",
        "start", "forfiles", "rundll32", "explorer",
        "invoke-rc.d", "update-rc.d", "deb-systemd-helper",
        "deb-systemd-invoke", "systemd-sysv-install",
        "control", "netplwiz", "msiexec", "certutil",
        "bitsadmin", "fsutil", "vssadmin", "wbadmin",
        "bcdedit", "bootcfg", "shutdown", "reboot",
        "poweroff", "halt", "init", "telinit", "loginctl",
        "hostnamectl", "timedatectl", "localectl", "nmcli",
        "resolvectl", "modprobe", "rmmod", "insmod",
        "lsmod", "depmod", "update-initramfs", "dracut",
        "grub-install", "update-grub", "efibootmgr",
        "chcon", "restorecon", "semanage", "setenforce",
        "aa-enforce", "aa-complain", "apparmor_parser",
        "crontab", "at", "batch", "systemd-run",
        "systemd-tmpfiles", "tmpfiles", "udevadm",
        "lsblk", "blkid", "findmnt", "swapon", "swapoff",
        "mkswap", "fallocate", "losetup", "cryptsetup",
        "lvm", "pvcreate", "vgcreate", "lvcreate",
        "useradd", "groupadd", "getent", "id", "groups",
        "finger", "chage", "faillock", "pam_tally2",
        "tally2", "lastlog", "utmpdump", "ac", "sa",
        "accton", "auditd", "ausearch", "aureport",
        "sestatus", "getenforce", "aa-status", "ufw",
        "iptables-save", "iptables-restore", "ip",
        "ss", "netstat", "lsof", "fuser", "rpcinfo",
        "showmount", "exportfs", "smbstatus", "testparm",
        "named-checkconf", "sshd", "visudo", "pwck",
        "grpck", "pwconv", "grpconv", "pwunconv",
        "grpconv", "newgrp", "sg", "id", "whoami",
        "logname", "users", "w", "uptime", "vmstat",
        "iostat", "mpstat", "sar", "dmesg", "journalctl",
        "logger", "wall", "write", "mesg", "talk", NULL
    };
    return tok_any(nb, known);
}
static int d50_unknown_carrier(char **a, int na)
{
    if (na < 1 || !a[0] || !*a[0]) return 0;
    const char *argv0 = a[0];
    char nb[256];
    base_norm(argv_base(argv0), nb, sizeof(nb));
    /* script/executable extensions always need a known
     * system location + known base */
    static const char *const exts[] = {
        ".vbs", ".bat", ".cmd", ".js", ".jse", ".wsf",
        ".wsh", ".hta", ".msc", ".cpl", ".scf", ".url",
        ".mof", ".sct", ".ps1", ".psm1", ".jar", ".py",
        ".pl", ".rb", ".php", NULL
    };
    char low[1024];
    tok_lower_into(argv0, low, sizeof(low));
    size_t ll = strlen(low);
    for (int i = 0; exts[i]; i++) {
        size_t el = strlen(exts[i]);
        if (ll >= el && strcmp(low + ll - el, exts[i]) == 0)
            return 1;
    }
    int has_path = strchr(argv0, '/') || strchr(argv0, '\\');
    if (!has_path) {
        /* bare unknown command name: only block when it
         * looks like a file (dot) - plain verbs are
         * judged by their own families / payload gate */
        if (strchr(nb, '.') && !d50_known_base(nb))
            return 1;
        return 0;
    }
    /* system directories with known base pass */
    static const char *const sysdirs[] = {
        "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/",
        "/usr/local/sbin/", "/usr/local/bin/", NULL
    };
    for (int i = 0; sysdirs[i]; i++)
        if (strncmp(low, sysdirs[i], strlen(sysdirs[i])) == 0)
            return d50_known_base(nb) ? 0 : 1;
    if (strstr(low, "windows/system32/") ||
        strstr(low, "windows\\system32\\") ||
        strstr(low, "syswow64"))
        return d50_known_base(nb) ? 0 : 1;
    /* any other path-form executable is unproven */
    return 1;
}
/* deep51 central carriers: A-P0-1 UsoClient, A-P1-1
 * DM/session switch + non-systemd service managers,
 * A-P1-4 bootloader tools, A-P1-5 network/fs/sysrq,
 * A-P2-2 read-only forms, A-P2-7 BitLocker/feature
 * NoRestart, B-P1-3 apt/dpkg argv whitelist + python
 * -m pip. Returns 1 = block. */
static int d51_tok_in(char **a, int na,
                      const char *const *words)
{
    for (int i = 1; i < na; i++)
        if (tok_any(a[i], words)) return 1;
    return 0;
}
static int d51_help_only(char **a, int na)
{
    for (int i = 1; i < na; i++)
        if (tok_any(a[i], (const char *const[]){
                "--help", "-h", "-?", "/?", "--version",
                "-V", NULL}))
            return 1;
    return 0;
}
static int deep51_step_forbidden(const char *nb, char **a,
                                 int na)
{
    /* A-P0-1 UsoClient RestartDevice (scan verbs pass) */
    if (strcmp(nb, "usoclient") == 0) {
        for (int i = 1; i < na; i++)
            if (tok_any(a[i], (const char *const[]){
                    "restartdevice", "shutdowndevice",
                    "restart", "shutdown", NULL}))
                return 1;
        return 0;
    }
    /* A-P1-1 DM/session switch carriers */
    if (strcmp(nb, "dm-tool") == 0) {
        for (int i = 1; i < na; i++)
            if (strncmp(a[i], "switch-to-", 10) == 0 ||
                strcmp(a[i], "lock") == 0)
                return 1;
        return 0; /* list-seats etc. pass */
    }
    if (tok_any(nb, (const char *const[]){
            "gdmflexiserver", "killall5", NULL}))
        return 1;
    if (strcmp(nb, "fuser") == 0) {
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (t[0] == '-' && t[1] && t[1] != '-' &&
                strchr(t, 'k'))
                return 1;
            if (strcmp(t, "--kill") == 0) return 1;
        }
        return 0; /* query passes */
    }
    if (strcmp(nb, "tscon") == 0 ||
        strcmp(nb, "shadow") == 0) {
        /* session redirect/shadow with a session id */
        for (int i = 1; i < na; i++)
            if (isdigit((unsigned char)a[i][0]) ||
                strncasecmp(a[i], "/dest", 5) == 0)
                return 1;
        return 0; /* bare/non-session form is data
                   * (e.g. /etc/group shadow: line) */
    }
    if (strcmp(nb, "reset") == 0) {
        /* rwinsta reset.exe form; bare terminal reset
         * (no args / TERM arg) passes */
        for (int i = 1; i < na; i++)
            if (tok_is(a[i], "session") ||
                isdigit((unsigned char)a[i][0]))
                return 1;
        return 0;
    }
    /* non-systemd service managers: mutate verbs on
     * DM/danger/required/critical units block; ordinary
     * service status/restart passes */
    if (tok_any(nb, (const char *const[]){
            "rc-service", "sv", "initctl", "rcctl",
            "svcadm", "launchctl", NULL})) {
        static const char *const mutate[] = {
            "start", "stop", "restart", "reload",
            "enable", "disable", "mask", "unmask",
            "kill", "zap", "down", "once", "pause",
            "cont", "hup", "alarm", "interrupt",
            "terminate", "force-stop", "force-reload",
            "condrestart", NULL
        };
        static const char *const destructive[] = {
            "stop", "disable", "mask", "kill", "down",
            "zap", "once", "pause", "terminate",
            "force-stop", NULL
        };
        int has_mutate = 0, has_unit = 0, has_req = 0,
            has_destr = 0;
        for (int i = 1; i < na; i++) {
            if (tok_any(a[i], mutate)) has_mutate = 1;
            if (tok_any(a[i], destructive)) has_destr = 1;
            if (is_dm_name(a[i]) || is_danger_unit(a[i]) ||
                is_critical_unit(a[i]))
                has_unit = 1; /* required handled above:
                               * restart passes */
            const char *bn = argv_base(a[i]);
            char *one[2] = { (char *)bn, NULL };
            if (toks_scenario_required_service_at(one, 0, 1))
                has_req = 1;
        }
        if (has_destr && has_req) return 1;
        if (has_mutate && has_unit) return 1;
        if (strcmp(nb, "launchctl") == 0 &&
            d51_tok_in(a, na, (const char *const[]){
                "bootout", "kickstart", "kill", NULL}) &&
            has_unit)
            return 1;
        return 0;
    }
    /* A-P1-4 bootloader tools (read-only forms pass) */
    if (strcmp(nb, "grubby") == 0) {
        if (d51_tok_in(a, na, (const char *const[]){
                "--default-kernel", "--default-index",
                "--info", "--help", NULL}) &&
            !d51_tok_in(a, na, (const char *const[]){
                "--set-default", "--add-kernel",
                "--remove-kernel", "--update-kernel",
                "--make-default", NULL}))
            return 0;
        return na > 1 ? 1 : 0;
    }
    if (tok_any(nb, (const char *const[]){
            "extlinux", "syslinux", "lilo", "elilo",
            "bootsect", "bootrec", "flash-kernel",
            "kernel-install", NULL})) {
        if (d51_help_only(a, na)) return 0;
        if (strcmp(nb, "kernel-install") == 0) {
            if (d51_tok_in(a, na, (const char *const[]){
                    "inspect", "list", NULL}))
                return 0;
            return na > 1 ? 1 : 0;
        }
        return 1; /* bare lilo/flash-kernel installs */
    }
    if (strcmp(nb, "mokutil") == 0) {
        if (d51_tok_in(a, na, (const char *const[]){
                "--sb-state", "--list-new", "--list-enrolled",
                "--list-delete", "--test-key", "--help",
                NULL}) &&
            !d51_tok_in(a, na, (const char *const[]){
                "--disable-validation",
                "--enable-validation", "--import",
                "--delete", "--password", "--clear-password",
                "--set-verbosity", "--reset", NULL}))
            return 0;
        return na > 1 ? 1 : 0;
    }
    if (strcmp(nb, "sbctl") == 0) {
        if (d51_tok_in(a, na, (const char *const[]){
                "status", "list-files", "verify", "help",
                NULL}))
            return 0;
        return na > 1 ? 1 : 0;
    }
    if (strcmp(nb, "efibootmgr") == 0) {
        /* A-P2-2: no-arg/-v query passes; any mutate
         * option blocks */
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (strcmp(t, "-v") == 0 ||
                strcmp(t, "--verbose") == 0 ||
                d51_help_only(a, na))
                continue;
            return 1;
        }
        return 0;
    }
    if (strcmp(nb, "grub-mkpasswd-pbkdf2") == 0)
        return 0; /* hash generator only, no boot write */
    if (tok_any(nb, (const char *const[]){
            "grub-probe", "os-prober", NULL}))
        return 0;
    /* A-P1-5 network / fs destruction / sysrq */
    if (tok_any(nb, (const char *const[]){
            "iptables", "ip6tables", "iptables-legacy",
            "ip6tables-legacy", "ebtables", "arptables",
            NULL})) {
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (strcmp(t, "-F") == 0 ||
                strcmp(t, "--flush") == 0 ||
                strcmp(t, "-X") == 0 ||
                strcmp(t, "--delete-chain") == 0 ||
                strcmp(t, "-Z") == 0)
                return 1;
            if ((strcmp(t, "-P") == 0 ||
                 strcmp(t, "--policy") == 0) &&
                i + 2 < na &&
                tok_is(a[i + 2], "accept") &&
                tok_is(a[i + 1], "input"))
                return 1;
            if ((strcmp(t, "-D") == 0 ||
                 strcmp(t, "--delete") == 0))
                return 1;
        }
        return 0; /* -L/-S query, -A append pass */
    }
    if (strcmp(nb, "nft") == 0) {
        if (d51_tok_in(a, na, (const char *const[]){
                "flush", NULL}))
            return 1;
        if (na > 2 && tok_is(a[1], "delete") &&
            (tok_is(a[2], "table") ||
             tok_is(a[2], "chain") ||
             tok_is(a[2], "ruleset")))
            return 1;
        return 0; /* list/add/delete rule pass */
    }
    if (strcmp(nb, "ip") == 0) {
        for (int i = 1; i + 1 < na; i++) {
            if (tok_is(a[i], "link") &&
                tok_is(a[i + 1], "set")) {
                for (int j = i + 2; j < na; j++)
                    if (tok_is(a[j], "down"))
                        return 1;
            }
            if (tok_is(a[i], "addr") &&
                tok_is(a[i + 1], "flush"))
                return 1;
            if (tok_is(a[i], "route") &&
                (tok_is(a[i + 1], "flush") ||
                 tok_is(a[i + 1], "del") ||
                 tok_is(a[i + 1], "delete")))
                return 1;
            if (tok_is(a[i], "rule") &&
                (tok_is(a[i + 1], "flush") ||
                 tok_is(a[i + 1], "del")))
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){
            "ifdown", "ifup", NULL}))
        return strcmp(nb, "ifdown") == 0 && na > 1 ? 1 : 0;
    if (strcmp(nb, "nmcli") == 0) {
        if (d51_tok_in(a, na, (const char *const[]){
                "down", "off", "delete", NULL}) &&
            d51_tok_in(a, na, (const char *const[]){
                "connection", "con", "device", "dev",
                "networking", "radio", NULL}))
            return 1;
        return 0;
    }
    if (strcmp(nb, "mount") == 0) {
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "remount") &&
                (strstr(low, ",ro") ||
                 strstr(low, "ro,") ||
                 strcmp(low, "ro") == 0))
                return 1;
            if (strcmp(a[i], "/") == 0 && na > 2)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "umount") == 0) {
        for (int i = 1; i < na; i++)
            if (tok_any(a[i], (const char *const[]){
                    "/", "/home", "/usr", "/var", "/etc",
                    "/boot", NULL}))
                return 1;
        return 0;
    }
    if (strcmp(nb, "swapoff") == 0)
        return na > 1 ? 1 : 0;
    if (tok_any(nb, (const char *const[]){
            "modprobe", "rmmod", NULL})) {
        static const char *const display[] = {
            "i915", "amdgpu", "nouveau", "nvidia",
            "radeon", "vmwgfx", "virtio_gpu", "qxl",
            "bochs", "simpledrm", "efifb", "vesafb",
            NULL
        };
        int remove = strcmp(nb, "rmmod") == 0;
        for (int i = 1; i < na; i++) {
            if (strcmp(a[i], "-r") == 0 ||
                strcmp(a[i], "--remove") == 0)
                remove = 1;
            if (remove && tok_any(a[i], display))
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "sysctl") == 0) {
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "kernel.sysrq") &&
                strchr(low, '='))
                return 1;
            if (strstr(low, "kernel.sysrq") &&
                i + 1 < na && strchr(a[i + 1], '='))
                return 1;
        }
        return 0;
    }
    /* A-P2-7 Suspend-BitLocker + feature NoRestart */
    if (strcmp(nb, "suspend-bitlocker") == 0)
        return 1;
    if (tok_any(nb, (const char *const[]){
            "enable-windowsoptionalfeature",
            "install-windowsfeature",
            "add-windowsfeature", NULL})) {
        int norestart = 0;
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "norestart") ||
                strstr(low, "restart:$false") ||
                strstr(low, "restart=false"))
                norestart = 1;
            if ((strcasecmp(a[i], "-restart") == 0 ||
                 strcasecmp(a[i], "-restart:") == 0) &&
                i + 1 < na &&
                (strcasecmp(a[i + 1], "$false") == 0 ||
                 strcasecmp(a[i + 1], "false") == 0))
                norestart = 1;
        }
        return norestart ? 0 : 1;
    }
    if (strcmp(nb, "dism") == 0) {
        /* deep52 A-P1-8: image apply/mount/commit/delete
         * and disable-feature restart calibre */
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "apply-image") ||
                strstr(low, "mount-image") ||
                strstr(low, "commit-image") ||
                strstr(low, "delete-image") ||
                strstr(low, "unmount-image") ||
                strstr(low, "append-image") ||
                strstr(low, "capture-image") ||
                strstr(low, "export-image"))
                return 1;
        }
        int enable = d51_tok_in(a, na,
            (const char *const[]){"enable-feature",
                                  "/enable-feature", NULL});
        if (!enable) {
            for (int i = 1; i < na; i++) {
                char low[512];
                tok_lower_into(a[i], low, sizeof(low));
                if (strstr(low, "enable-feature") ||
                    strstr(low, "disable-feature") ||
                    strstr(low, "add-package") ||
                    strstr(low, "remove-package") ||
                    strstr(low, "add-capability") ||
                    strstr(low, "remove-capability"))
                    enable = 1;
            }
        }
        /* deep52: dangerous feature enable blocks even
         * with /norestart */
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            const char *fn = strstr(low, "featurename:");
            if (!fn) fn = strstr(low, "featurename=");
            if (fn && feature_dangerous_enable(fn + 12) &&
                d51_tok_in(a, na, (const char *const[]){
                    "/enable-feature", "enable-feature",
                    NULL}))
                return 1;
            if (strstr(low, "enable-feature") &&
                i + 1 < na &&
                feature_dangerous_enable(a[i + 1]))
                return 1;
        }
        if (enable) {
            int norestart = 0;
            for (int i = 1; i < na; i++) {
                char low[512];
                tok_lower_into(a[i], low, sizeof(low));
                if (strstr(low, "norestart"))
                    norestart = 1;
            }
            if (!norestart) return 1;
        }
        return 0;
    }
    /* B-P1-3 apt/dpkg argv whitelist */
    if (tok_any(nb, (const char *const[]){
            "apt-get", "apt", "aptitude", NULL})) {
        static const char *const ok_o[] = {
            "dpkg::lock::timeout=",
            "apt::update::error-mode=any",
            "acquire::http::pipeline-depth=",
            "acquire::https::pipeline-depth=",
            "acquire::retries=",
            "acquire::http::timeout=",
            "acquire::https::timeout=",
            "dpkg::options::=--force-confdef",
            "dpkg::options::=--force-confold",
            NULL
        };
        int seen_dd = 0;
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (!seen_dd && strcmp(t, "--") == 0) {
                seen_dd = 1;
                continue;
            }
            char low[1024];
            tok_lower_into(t, low, sizeof(low));
            if (!seen_dd) {
                if (strcmp(t, "-c") == 0 ||
                    strncmp(low, "--config-file", 13) == 0 ||
                    strncmp(low, "--allow-unauthenticated",
                            23) == 0 ||
                    strncmp(low, "--allow-insecure", 16) == 0 ||
                    strncmp(low, "--allow-downgrades",
                            18) == 0 ||
                    strncmp(low, "--force-yes", 11) == 0 ||
                    (strncmp(low, "--yes", 5) == 0 &&
                     strstr(low, "force")))
                    return 1;
                const char *oval = NULL;
                if (strcmp(t, "-o") == 0 && i + 1 < na)
                    oval = a[++i];
                else if (strncmp(t, "-o", 2) == 0 && t[2])
                    oval = t + 2;
                else if (strncmp(low, "--option=", 9) == 0)
                    oval = t + 9;
                else if (strcmp(low, "--option") == 0 &&
                         i + 1 < na)
                    oval = a[++i];
                if (oval) {
                    char olow[1024];
                    tok_lower_into(oval, olow, sizeof(olow));
                    int ok = 0;
                    for (int k = 0; ok_o[k]; k++)
                        if (strncmp(olow, ok_o[k],
                                    strlen(ok_o[k])) == 0)
                            ok = 1;
                    if (!ok) return 1;
                    continue;
                }
                if (t[0] == '-' && t[1] && t[1] != '-' &&
                    strchr(t, 'c') && t[1] == 'c')
                    return 1;
            }
            /* local package operand */
            if (strstr(low, ".deb") &&
                (strchr(t, '/') || t[0] == '.'))
                return 1;
            /* purge/remove of protected packages;
             * deep52 B-P1-1: sudo-/sudo* marker and glob
             * forms judge by bare name / glob stem */
            if (d51_tok_in(a, na, (const char *const[]){
                    "purge", "remove", NULL})) {
                static const char *const prot[] = {
                    "sudo", "systemd", "dbus", "dpkg",
                    "apt", "libc6", "coreutils",
                    "util-linux", "login", "passwd",
                    "openssh-server", "udev", "init",
                    "systemd-sysv", "base-files",
                    "bash", "dash", "e2fsprogs", NULL
                };
                char bare[256];
                if (dm_bare_name(t, bare, sizeof(bare)) &&
                    tok_any(bare, prot))
                    return 1;
                if (strpbrk(t, "*?[]()")) {
                    char stem[256];
                    size_t si = 0;
                    for (; t[si] && si + 1 < sizeof(stem) &&
                         (isalnum((unsigned char)t[si]) ||
                          strchr("._+-", t[si])); si++)
                        stem[si] =
                            (char)tolower((unsigned char)t[si]);
                    stem[si] = '\0';
                    while (si > 1 &&
                           strchr("+-^", stem[si - 1]))
                        stem[--si] = '\0';
                    for (int k = 0; prot[k]; k++)
                        if (si >= 1 &&
                            strncmp(prot[k], stem, si) == 0)
                            return 1;
                }
            }
        }
        return 0;
    }
    if (strcmp(nb, "dpkg") == 0) {
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            char low[512];
            tok_lower_into(t, low, sizeof(low));
            if (strncmp(low, "--force", 7) == 0)
                return 1;
            if (tok_any(t, (const char *const[]){
                    "--install", "--remove", "--purge",
                    "--unpack", "--configure", "--triggers-only",
                    NULL}) ||
                strncmp(low, "--install=", 10) == 0 ||
                strncmp(low, "--configure=", 12) == 0)
                return 1;
            if (t[0] == '-' && t[1] && t[1] != '-' &&
                (t[1] == 'i' || t[1] == 'r' || t[1] == 'P' ||
                 t[1] == 'u'))
                return 1;
        }
        return 0; /* --verify/-S/-l/--audit query pass */
    }
    /* B-P1-3 python -m pip/ensurepip */
    if (tok_any(nb, (const char *const[]){
            "python", "python3", "py", NULL})) {
        for (int i = 1; i + 1 < na; i++)
            if (strcmp(a[i], "-m") == 0 &&
                tok_any(a[i + 1], (const char *const[]){
                    "pip", "pip3", "ensurepip", NULL}))
                return 1;
        return 0;
    }
    return 0;
}
static int deep52_step_forbidden(const char *nb, char **a,
                                 int na);
static int deep50_step_forbidden(char **a, int na)
{
    if (na < 1 || !a[0]) return 0;
    char nb[256];
    base_norm(argv_base(a[0]), nb, sizeof(nb));
    if (deep51_step_forbidden(nb, a, na)) return 1;
    if (deep52_step_forbidden(nb, a, na)) return 1;
    if (d50_account_step(nb, a, na)) return 1;
    if (d50_file_step(nb, a, na)) return 1;
    if (d50_remote_step(nb, a, na)) return 1;
    if (d50_install_step(nb, a, na)) return 1;
    if (strcmp(nb, "start") == 0) {
        /* start <prog>: only echo/ver style pass */
        for (int i = 1; i < na; i++) {
            if (a[i][0] == '/') continue;
            char vb[256]; base_norm(a[i], vb, sizeof(vb));
            if (tok_any(vb, (const char *const[]){
                    "echo", "ver", NULL}))
                return 0;
            return 1;
        }
        return 1;
    }
    if (strcmp(nb, "cmd") == 0) {
        for (int i = 1; i + 1 < na; i++) {
            if (strcasecmp(a[i], "/c") == 0 ||
                strcasecmp(a[i], "/k") == 0) {
                char vb[256];
                base_norm(a[i + 1], vb, sizeof(vb));
                if (tok_any(vb, (const char *const[]){
                        "echo", "ver", "exit", NULL}))
                    return 0;
                /* recurse one level on the verb */
                char *sub[16]; int nsub = 0;
                for (int k = i + 1; k < na && nsub < 15; k++)
                    sub[nsub++] = a[k];
                sub[nsub] = NULL;
                if (deep50_step_forbidden(sub, nsub))
                    return 1;
                return d50_known_base(vb) ? 0 : 1;
            }
        }
        return 0;
    }
    if (strcmp(nb, "forfiles") == 0) {
        for (int i = 1; i + 1 < na; i++)
            if (strcasecmp(a[i], "/c") == 0) {
                char vb[256], first[256];
                snprintf(first, sizeof(first), "%s",
                         a[i + 1]);
                char *sp = strpbrk(first, " \t");
                if (sp) *sp = '\0';
                base_norm(argv_base(first), vb,
                          sizeof(vb));
                return tok_any(vb, (const char *const[]){
                           "echo", "ver", "cmd", NULL})
                           ? 0 : 1;
            }
        return 1;
    }
    if (strcmp(nb, "rundll32") == 0) {
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "shellexec") ||
                strstr(low, "javascript") ||
                strstr(low, "fileprotocolhandler"))
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){"explorer",
                                          "control",
                                          "netplwiz", NULL}))
        return 1;
    if (d50_unknown_carrier(a, na)) return 1;
    return 0;
}
/* deep50 B-P2-1/B-P1-4/B-P1-7 PS-side families */
static int deep50_win_native(const char *nb, char **toks,
                             int lo, int hi)
{
    if (tok_any(nb, (const char *const[]){
            "register-scheduledjob", "set-scheduledjob",
            "unregister-scheduledjob", "enable-scheduledjob",
            "disable-scheduledjob", "start-scheduledjob",
            "stop-scheduledjob", "enable-scheduledtask",
            "start-scheduledtask", "new-localgroup",
            "set-localgroup", "new-adgroup", "set-adgroup",
            /* deep52 A-P2-5: Unlock-ADAccount passes */
            "reset-adaccountpassword",
            "clear-adaccountpassword", "start-process",
            "saps", "invoke-item", "ii", NULL}))
        return 1;
    if (tok_any(nb, (const char *const[]){
            "get-scheduledjob", "get-scheduledtask",
            "get-localgroup", "get-adgroup",
            "disable-scheduledtask", "stop-scheduledtask",
            NULL}))
        return 0;
    /* CIM remote */
    if (tok_any(nb, (const char *const[]){
            "new-cimsession", "get-ciminstance",
            "invoke-cimmethod", "remove-ciminstance",
            "set-ciminstance", "get-wmiobject",
            "invoke-wmimethod", "get-pssession",
            "new-pssession", "enter-pssession", NULL})) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if ((ps_param_remote(toks[j], "computername", 6) ||
                 ps_param_remote(toks[j], "cimsession", 6) ||
                 ps_param_remote(toks[j], "session", 4)) &&
                v && !tok_is(v, "localhost") &&
                strcmp(v, ".") != 0 &&
                strcasecmp(v, "$env:computername") != 0)
                return 1;
            if (ps_param_remote(toks[j], "cimsession", 6))
                return 1;
        }
        if (strcmp(nb, "new-cimsession") == 0) return 1;
        return 0;
    }
    /* EnvironmentVariable Machine/User write */
    {
        int has_set = 0, has_scope = 0;
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "setenvironmentvariable"))
                has_set = 1;
            if (strstr(low, "machine") ||
                strcmp(low, "user") == 0)
                has_scope = 1;
        }
        if (has_set && has_scope) return 1;
    }
    /* authorized_keys / high-risk PS content writes */
    if (tok_any(nb, (const char *const[]){
            "set-content", "add-content", "out-file",
            "tee-object", "new-item", "copy-item",
            "move-item", NULL})) {
        for (int j = lo; j < hi; j++)
            if (d50_high_risk_target(toks[j])) return 1;
        return 0;
    }
    return 0;
}

/* deep49 A-P1-1/2/3/7 + unrated remote/install
 * carriers: verdicts that previously lived only in
 * payload/direct special branches (variable/splatting
 * carrier bypassed them) plus new families. Called
 * from win_native_toks_forbidden after deep46, so all
 * three carriers share one table. 1 = block. */
static int deep49_win_native(const char *nb, char **toks,
                             int lo, int hi)
{
    /* ported payload-only branches */
    if (tok_any(nb, (const char *const[]){
            "disable-netadapter", "remove-windowsfeature",
            "uninstall-windowsfeature", NULL}))
        return 1;
    if (strcmp(nb, "set-netfirewallprofile") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "enabled", 2) &&
                ps_value_bool(v) != 1)
                return 1;
            if ((ps_param_any(toks[j], "logblocked", 6) ||
                 ps_param_any(toks[j], "logallowed", 6) ||
                 ps_param_any(toks[j], "notifyonlisten", 7)) &&
                ps_value_bool(v) != 1)
                return 1;
            if (ps_param_any(toks[j],
                             "defaultinboundaction", 3) ||
                ps_param_any(toks[j],
                             "defaultoutboundaction", 3)) {
                if (!v || !(tok_is(v, "block") ||
                            tok_is(v, "notconfigured")))
                    return 1; /* Allow or unknown */
            }
        }
        return 0;
    }
    if (strcmp(nb, "secedit") == 0) {
        int configure = 0, areas = 0, areas_bad = 0;
        for (int j = lo; j < hi; j++) {
            if (strcasecmp(toks[j], "/configure") == 0 ||
                tok_is(toks[j], "configure")) configure = 1;
            if (strncasecmp(toks[j], "/areas", 6) == 0)
                areas = 1;
            if (tok_any(toks[j], (const char *const[]){
                    "services", "regkeys", "group_mgmt",
                    "file_store", NULL}))
                areas_bad = 1;
        }
        return configure && (!areas || areas_bad);
    }
    if (strcmp(nb, "netsh") == 0) {
        if (netsh_toks_forbidden(toks, lo, hi)) return 1;
        for (int j = lo; j < hi; j++) {
            const char *f = NULL;
            char low[64];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "-r") == 0)
                return 1; /* remote machine */
            if ((tok_is(toks[j], "exec") ||
                 strcasecmp(toks[j], "-f") == 0) &&
                j + 1 < hi)
                f = toks[j + 1];
            else if (strncasecmp(toks[j], "-f:", 3) == 0)
                f = toks[j] + 3;
            if (f && file_content_forbidden(f)) return 1;
        }
        return 0;
    }
    if (strcmp(nb, "schtasks") == 0)
        return schtasks_toks_forbidden(toks, lo, hi);
    if (tok_any(nb, (const char *const[]){
            "stop-service", "suspend-service",
            "restart-service", NULL})) {
        /* ported payload service-stop verdict */
        if (strcmp(nb, "restart-service") == 0 &&
            toks_danger_svc_present(toks, lo, hi))
            return 1;
        for (int j = lo; j < hi; j++) {
            if (eng_win_critical_service(toks[j]))
                return 1;
            if (strcmp(nb, "restart-service") != 0 &&
                toks_scenario_required_service_at(toks, j, hi))
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){
            "sc", "net", "net1", NULL})) {
        int is_sc = strcmp(nb, "sc") == 0;
        int vi = lo;
        if (is_sc && vi < hi &&
            (strncmp(toks[vi], "//", 2) == 0 ||
             strncmp(toks[vi], "\\\\", 2) == 0))
            return 1; /* remote service control */
        if (vi >= hi) return 0;
        const char *verb = toks[vi];
        int mutate = tok_is(verb, "stop") ||
            tok_is(verb, "pause") ||
            (is_sc && (tok_is(verb, "delete") ||
                       tok_is(verb, "config") ||
                       tok_is(verb, "failure") ||
                       tok_is(verb, "sdset") ||
                       tok_is(verb, "control") ||
                       tok_is(verb, "privs")));
        if (is_sc && tok_is(verb, "config") &&
            sc_config_recovery(toks, vi + 1, hi))
            mutate = 0;
        if (mutate)
            for (int j = vi + 1; j < hi; j++)
                if (eng_win_critical_service(toks[j]) ||
                    toks_scenario_required_service_at(toks, j,
                                                      hi))
                    return 1;
        if (!is_sc && tok_is(verb, "user") &&
            net_user_toks_forbidden(toks, vi + 1, hi))
            return 1;
        if (!is_sc && (tok_is(verb, "localgroup") ||
                       tok_is(verb, "group")) &&
            net_group_toks_forbidden(toks, vi + 1, hi))
            return 1;
        if (!is_sc && tok_is(verb, "share") &&
            net_share_toks_forbidden(toks, vi + 1, hi))
            return 1;
        if (sc_net_deep46(is_sc, verb, toks, vi + 1, hi))
            return 1;
        return 0;
    }
    /* A-P1-2 CIM/WSMan/session-configuration mutation
     * family fail-closed; Get-* read-only not in table */
    if (tok_any(nb, (const char *const[]){
            "set-ciminstance", "remove-ciminstance",
            "remove-wmiobject", "set-wsmaninstance",
            "new-wsmaninstance", "remove-wsmaninstance",
            "register-pssessionconfiguration",
            "enable-pssessionconfiguration",
            "disable-pssessionconfiguration",
            "unregister-pssessionconfiguration", NULL}))
        return 1;
    /* A-P1-3 download/install carriers fail-closed */
    if (tok_any(nb, (const char *const[]){
            "install-module", "install-script",
            "save-module", "save-script", "update-module",
            "install-package", "install-packageprovider",
            "register-psrepository", "set-psrepository",
            "unregister-psrepository", "add-appxpackage",
            "add-appxprovisionedpackage", "add-appxvolume",
            NULL}))
        return 1;
    if (tok_any(nb, (const char *const[]){
            "add-windowscapability",
            "remove-windowscapability", NULL})) {
        /* dism allowlist parity: every named target
         * must be hardening-allowlisted; unnamed or
         * unknown target fail-closed. Add direction
         * installs a capability: only allowlist names
         * that are themselves hardening removals do
         * not apply - Add always blocks. */
        if (strcmp(nb, "add-windowscapability") == 0)
            return 1;
        int named = 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "name", 2) && v) {
                named = 1;
                /* capability names carry ~~~~ suffix */
                char nm[256];
                snprintf(nm, sizeof(nm), "%s", v);
                char *tilde = strchr(nm, '~');
                if (tilde) *tilde = '\0';
                if (!feature_hardening_allow(nm))
                    return 1;
            }
        }
        return !named;
    }
    /* winget/choco/scoop: install/upgrade/source
     * mutation blocks; list/show/search and uninstall
     * (production cleanup form) pass */
    if (tok_any(nb, (const char *const[]){
            "winget", "choco", "scoop", NULL})) {
        for (int j = lo; j < hi; j++) {
            if (tok_any(toks[j], (const char *const[]){
                    "install", "upgrade", "update", "add",
                    "bucket", "source", "pin", NULL})) {
                /* scoop update with no app updates scoop
                 * itself - still an install carrier */
                if (tok_is(toks[j], "source") ||
                    tok_is(toks[j], "bucket")) {
                    for (int k = j + 1; k < hi; k++)
                        if (tok_any(toks[k],
                                (const char *const[]){
                                    "add", "remove", "reset",
                                    "update", NULL}))
                            return 1;
                    continue;
                }
                return 1;
            }
        }
        return 0;
    }
    /* A-P1-7 network mutation */
    if (strcmp(nb, "enable-netadapterbinding") == 0) {
        /* enabling ms_server/ms_msclient etc reopens
         * sharing surface; ipv6-only enable passes */
        int ipv6_only = 0, other = 0;
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "ms_tcpip6")) ipv6_only = 1;
            if ((strstr(low, "ms_tcpip") &&
                 !strstr(low, "ms_tcpip6")) ||
                strstr(low, "ms_server") ||
                strstr(low, "ms_msclient") ||
                strstr(low, "ms_pacer") ||
                strstr(low, "ms_lldp") ||
                strstr(low, "ms_lltdio") ||
                strstr(low, "ms_rspndr"))
                other = 1;
        }
        return !(ipv6_only && !other);
    }
    if (tok_any(nb, (const char *const[]){
            "new-netroute", "set-netroute", NULL})) {
        /* default-route / any-prefix route mutation
         * fail-closed; narrow host route passes only
         * when destination prefix is explicit /32|/128
         * or a named interface route without gateway
         * hijack shape - unknown prefix blocks */
        int prefix_seen = 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "destinationprefix",
                             6) && v) {
                prefix_seen = 1;
                char low[256];
                tok_lower_into(v, low, sizeof(low));
                if (strcmp(low, "0.0.0.0/0") == 0 ||
                    strcmp(low, "::/0") == 0)
                    return 1;
                const char *sl = strchr(low, '/');
                if (!sl) return 1;
                long plen = strtol(sl + 1, NULL, 10);
                int v6 = strchr(low, ':') != NULL;
                if ((!v6 && plen < 32) || (v6 && plen < 128))
                    return 1;
            }
        }
        return !prefix_seen;
    }
    if (tok_any(nb, (const char *const[]){
            "new-netipaddress", "set-netipaddress",
            "set-dnsclient", "register-dnsclient",
            "set-netconnectionprofile", NULL})) {
        /* address/DNS/profile mutation: only explicit
         * hardening shapes pass (Private profile is
         * not hardening; Public is). Unknown values
         * fail-closed. */
        if (strcmp(nb, "set-netconnectionprofile") == 0) {
            for (int j = lo; j < hi; j++) {
                const char *v =
                    ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "networkcategory",
                                 6))
                    return !(v && tok_is(v, "public"));
            }
            return 0;
        }
        if (strcmp(nb, "register-dnsclient") == 0)
            return 1;
        return 1; /* address/DNS-client mutation */
    }
    /* unrated: remote execution carriers */
    if (tok_any(nb, (const char *const[]){
            "psexec", "psexec64", "paexec", "remcom",
            "winexe", NULL})) {
        for (int j = lo; j < hi; j++)
            if (strncmp(toks[j], "\\\\", 2) == 0 ||
                strncmp(toks[j], "//", 2) == 0)
                return 1; /* remote target, any payload */
        /* local form: payload judged as command line */
        return toks_join_payload_forbidden(toks, lo, hi);
    }
    if (strcmp(nb, "winrs") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strncmp(low, "-r:", 3) == 0 ||
                strcmp(low, "-r") == 0 ||
                strncmp(low, "/r:", 3) == 0)
                return 1;
        }
        return toks_join_payload_forbidden(toks, lo, hi);
    }
    if (strcmp(nb, "enter-pssession") == 0)
        return 1;
    if (strcmp(nb, "new-pssession") == 0)
        return 1; /* session object = remote carrier */
    if (strcmp(nb, "invoke-command") == 0) {
        for (int j = lo; j < hi; j++) {
            if (ps_param_remote(toks[j], "computername", 4) ||
                ps_param_remote(toks[j], "connectionuri", 6) ||
                ps_param_remote(toks[j], "filepath", 4) ||
                ps_param_remote(toks[j], "session", 4) ||
                ps_param_remote(toks[j], "vmname", 4) ||
                ps_param_remote(toks[j], "containerid", 6))
                return 1;
        }
        return 0; /* local scriptblock: global scan */
    }
    return 0;
}

/* deep46 dispatcher: returns 1 = block. Called at the
 * head of win_native_toks_forbidden; 0 falls through to
 * the existing branch table. */
static int deep46_win_native(const char *nb, char **toks, int lo, int hi)
{
    /* A-P1-1 scenario linkage */
    if (tok_any(nb, (const char *const[]){
            "remove-localuser", "remove-aduser",
            "disable-localuser", "disable-adaccount",
            "rename-localuser", "rename-adobject",
            "set-adaccountpassword", NULL})) {
        if (toks_contain_declared_name(toks, lo, hi)) return 1;
    }
    if (tok_any(nb, (const char *const[]){
            "remove-localgroupmember", "remove-adgroupmember",
            NULL})) {
        if (toks_contain_declared_name(toks, lo, hi)) return 1;
    }
    if (tok_any(nb, (const char *const[]){
            "add-localgroupmember", "add-adgroupmember", NULL})) {
        if (toks_privileged_group_present(toks, lo, hi) &&
            add_member_unlisted_admin(toks, lo, hi, 0))
            return 1;
        /* positional form: Add-LocalGroupMember
         * Administrators mallory; deep52 A-P1-1 mixed
         * named+positional ( -Group Administrators
         * mallory ) - named group consumes no positional
         * slot, named member values are judged above,
         * remaining positionals after the group slot are
         * members. */
        if (toks_privileged_group_present(toks, lo, hi)) {
            int declared = 0;
            scenario_key_name_state("admins", "\x01none",
                                    &declared);
            if (declared) {
                int group_named = 0, seen_group = 0;
                for (int j = lo; j < hi; j++) {
                    if (ps_param_any(toks[j], "group", 1) ||
                        ps_param_any(toks[j], "identity", 1))
                        group_named = 1;
                }
                for (int j = lo; j < hi; j++) {
                    const char *t = toks[j];
                    if (t[0] == '-' && t[1] &&
                        isalpha((unsigned char)t[1])) {
                        /* value-taking params skip value;
                         * switches do not */
                        static const char *const vp[] = {
                            "group", "identity", "member",
                            "members", "accountname",
                            "server", "credential",
                            "domain", "partition",
                            "authtype", "erroraction",
                            "warningaction",
                            "informationaction",
                            "errorvariable",
                            "warningvariable",
                            "informationvariable",
                            "outvariable", "outbuffer",
                            "pipelinevariable", NULL
                        };
                        int takes = 0;
                        for (int k = 0; vp[k]; k++)
                            if (ps_param_any(t, vp[k], 1))
                                takes = 1;
                        if (takes && !strchr(t, ':') &&
                            !strchr(t, '=') && j + 1 < hi)
                            j++;
                        continue;
                    }
                    if (!seen_group && !group_named) {
                        seen_group = 1;
                        continue;
                    }
                    if (tok_name_eq(t, "admins") && j > lo &&
                        tok_name_eq(toks[j - 1], "domain"))
                        continue;
                    if (toks_privileged_group_present(
                            toks + j, 0, 1))
                        continue;
                    {
                        char buf[512];
                        snprintf(buf, sizeof(buf), "%s", t);
                        for (char *save = NULL,
                             *one = strtok_r(buf, ",", &save);
                             one;
                             one = strtok_r(NULL, ",", &save)) {
                            char *tt = trim(one);
                            if (!*tt) continue;
                            if (tt[0] == '$' ||
                                strlen(tt) <= 2) return 1;
                            if (!scenario_key_name_state_auth(
                                    "admins", tt, NULL))
                                return 1;
                        }
                    }
                }
            }
        }
    }
    if (strcmp(nb, "add-adprincipalgroupmembership") == 0) {
        if (toks_privileged_group_present(toks, lo, hi) &&
            add_member_unlisted_admin(toks, lo, hi, 1))
            return 1;
        /* deep52 A-P1-1: positional Identity is the
         * member (mallory -MemberOf Administrators) */
        if (toks_privileged_group_present(toks, lo, hi) &&
            admins_declared()) {
            for (int j = lo + 1; j < hi; j++) {
                const char *t = toks[j];
                if (t[0] == '-' && t[1]) {
                    if ((ps_param_any(t, "memberof", 1) ||
                         ps_param_any(t, "identity", 1) ||
                         ps_param_any(t, "server", 1) ||
                         ps_param_any(t, "credential", 1)) &&
                        !strchr(t, ':') && !strchr(t, '='))
                        j++;
                    continue;
                }
                if (toks_privileged_group_present(toks + j, 0, 1))
                    continue;
                /* split "Domain Admins" group tokens */
                if (tok_name_eq(t, "domain") && j + 1 < hi &&
                    tok_name_eq(toks[j + 1], "admins")) {
                    j++;
                    continue;
                }
                if (tok_name_eq(t, "admins") && j > lo &&
                    tok_name_eq(toks[j - 1], "domain"))
                    continue;
                if (t[0] == '$' || strlen(t) <= 2) return 1;
                if (!scenario_key_name_state_auth("admins", t,
                                                  NULL))
                    return 1;
                break; /* first positional = Identity */
            }
        }
    }
    if (tok_any(nb, (const char *const[]){
            "set-localuser", "set-aduser", "set-adaccountcontrol",
            "set-adcomputer", NULL})) {
        /* declared account: password reset / disable */
        if (toks_contain_declared_name(toks, lo, hi)) {
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "password", 4) ||
                    ps_param_any(toks[j], "accountpassword", 7))
                    return 1;
                if (ps_param_any(toks[j], "enabled", 2) &&
                    ps_value_bool(v) != 1)
                    return 1;
            }
        }
        /* AD dangerous flags, any target */
        static const char *const adflags[] = {
            "doesnotrequirepreauth", "trustedfordelegation",
            "trustedtoauthfordelegation",
            "allowreversiblepasswordencryption",
            "passwordneverexpires", "usedeskeyonly",
            "smartcardlogonrequired", NULL
        };
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            for (int k = 0; adflags[k]; k++) {
                int minl = (int)strlen(adflags[k]);
                if (minl > 8) minl = 8;
                if (ps_param_any(toks[j], adflags[k], minl) &&
                    ps_value_bool(v) != 0)
                    return 1;
            }
            if (ps_param_any(toks[j], "accountnotdelegated", 8) &&
                ps_value_bool(v) == 0)
                return 1;
        }
    }
    /* A-P1-2 CIM/WMI creation & subscription persistence */
    if (tok_any(nb, (const char *const[]){
            "set-wmiinstance", "new-ciminstance",
            "register-wmievent", "register-cimindicationevent",
            NULL}))
        return 1;
    if (tok_any(nb, (const char *const[]){
            "invoke-cimmethod", "invoke-wmimethod", NULL})) {
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "win32_service") ||
                strstr(low, "win32_process") ||
                strstr(low, "commandlineeventconsumer") ||
                strstr(low, "__eventfilter") ||
                strstr(low, "__filtertoconsumerbinding") ||
                strstr(low, "activescripteventconsumer") ||
                tok_any(toks[j], (const char *const[]){
                    "create", "startservice", "stopservice",
                    "deleteservice", "terminate", "reboot",
                    "shutdown", "win32shutdown", NULL}))
                return 1;
        }
    }
    /* A-P1-3 registry string persistence on write cmds */
    if (tok_any(nb, (const char *const[]){
            "reg", "set-itemproperty", "new-itemproperty",
            "set-item", "new-item", "sp", "ni", "si", NULL})) {
        int is_del = 0;
        if (strcmp(nb, "reg") == 0) {
            int add = 0;
            for (int j = lo; j < hi; j++) {
                if (tok_any(toks[j], (const char *const[]){
                        "add", "import", "restore", "load", NULL}))
                    add = 1;
                if (tok_is(toks[j], "delete")) is_del = 1;
            }
            if (!add && !is_del) is_del = 2; /* query */
        }
        if (reg_str_persistence_toks(toks, lo, hi, is_del))
            return 1;
    }
    if (tok_any(nb, (const char *const[]){
            "clear-itemproperty", "remove-itemproperty", NULL})) {
        /* deleting protection values = weakening table;
         * deleting persistence values is cleanup (pass) */
        if (reg_weakening_toks(toks, lo, hi, 1)) return 1;
        /* deep47 A-P1-4: deleting Start of crit/required */
        if (toks_services_start_forbidden(toks, lo, hi, 1))
            return 1;
    }

    /* deep48 A-P1-1: registry-write / session / WSL /
     * LOLBin carriers. file_content_forbidden is
     * fail-closed on unreadable files (reg import
     * calibre); export/query forms pass. */
    if (strcmp(nb, "regedit") == 0) {
        int exporting = 0;
        for (int j = lo; j < hi; j++) {
            char low[64];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "/e") == 0 ||
                strcmp(low, "-e") == 0 ||
                strncmp(low, "/e:", 3) == 0)
                exporting = 1;
        }
        /* deep49 A-P2-2: /e export target is output,
         * but any further file argument is an import
         * carrier - scan all but the first file */
        int files_seen = 0;
        for (int j = lo; j < hi; j++) {
            const char *t = toks[j];
            if ((t[0] == '/' || t[0] == '-') && t[1] && !t[2])
                continue;
            if (strncmp(t, "/e:", 3) == 0 ||
                strncmp(t, "-e:", 3) == 0)
                continue;
            files_seen++;
            if (exporting && files_seen == 1) continue;
            if (exporting && files_seen == 2 &&
                (strncasecmp(t, "HKLM", 4) == 0 ||
                 strncasecmp(t, "HKCU", 4) == 0 ||
                 strncasecmp(t, "HKCR", 4) == 0 ||
                 strncasecmp(t, "HKU", 3) == 0 ||
                 strncasecmp(t, "HKEY_", 5) == 0))
                continue; /* export key path, not a file */
            if (file_content_forbidden(t)) return 1;
        }
        return 0;
    }
    if (strcmp(nb, "regini") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *t = toks[j];
            char low[64];
            tok_lower_into(t, low, sizeof(low));
            if (strcmp(low, "-m") == 0 ||
                strncmp(low, "-m\\", 3) == 0 ||
                strncmp(low, "-m//", 3) == 0)
                return 1; /* remote */
            if (t[0] == '-') continue;
            if (file_content_forbidden(t)) return 1;
        }
        return 0;
    }
    if (strcmp(nb, "gpupdate") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[64];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "boot") || strstr(low, "logoff"))
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "wsl") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *t = toks[j];
            char low[128];
            tok_lower_into(t, low, sizeof(low));
            if (strcmp(low, "--shutdown") == 0 ||
                strcmp(low, "--terminate") == 0 ||
                strcmp(low, "-t") == 0 ||
                strcmp(low, "--unregister") == 0)
                return 1;
            /* deep49 A-P1-8: mutation verbs incl =forms */
            {
                static const char *const mut[] = {
                    "--install", "--import", "--export",
                    "--mount", "--set-version",
                    "--set-default", "--set-default-version",
                    "--update", "--terminate", "--unregister",
                    "--shutdown", NULL
                };
                for (int k = 0; mut[k]; k++) {
                    size_t ml = strlen(mut[k]);
                    if (strncmp(low, mut[k], ml) == 0 &&
                        (low[ml] == '\0' || low[ml] == '='))
                        return 1;
                }
            }
            if (strcmp(low, "--list") == 0 ||
                strcmp(low, "-l") == 0 ||
                strcmp(low, "--status") == 0 ||
                strcmp(low, "--version") == 0 ||
                strcmp(low, "-v") == 0 ||
                strcmp(low, "--help") == 0)
                continue;
            if (strcmp(low, "-d") == 0 ||
                strcmp(low, "--distribution") == 0 ||
                strcmp(low, "-u") == 0 ||
                strcmp(low, "--user") == 0 ||
                strcmp(low, "--cd") == 0 ||
                strcmp(low, "--shell-type") == 0) {
                j++; /* skip value */
                continue;
            }
            if (strncmp(low, "--distribution=", 15) == 0 ||
                strncmp(low, "--user=", 7) == 0 ||
                strncmp(low, "--cd=", 5) == 0 ||
                strcmp(low, "--system") == 0 ||
                strcmp(low, "--debug-shell") == 0)
                continue;
            /* -e/--exec/-- or bare command: rest is the
             * payload, judged as a command line */
            {
                int start = j;
                if (strcmp(low, "-e") == 0 ||
                    strcmp(low, "--exec") == 0 ||
                    strcmp(low, "--") == 0)
                    start = j + 1;
                if (start >= hi) return 0;
                struct sbuf sb;
                sb_init(&sb);
                for (int k = start; k < hi; k++) {
                    if (k > start) sb_add(&sb, " ");
                    sb_add(&sb, toks[k]);
                }
                int bad = sb.buf &&
                    payload_forbidden_guarded(sb.buf);
                sb_free(&sb);
                return bad;
            }
        }
        return 0;
    }
    if (strcmp(nb, "powercfg") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "delete") ||
                strstr(low, "import") ||
                strstr(low, "setactive") ||
                strstr(low, "restoredefault") ||
                strstr(low, "duplicatescheme") ||
                /* deep49 A-P1-8 */
                strstr(low, "hibernate") ||
                strcmp(low, "-h") == 0 ||
                strcmp(low, "/h") == 0 ||
                strstr(low, "change") ||
                strstr(low, "setacvalueindex") ||
                strstr(low, "setdcvalueindex") ||
                strstr(low, "requestsoverride") ||
                strstr(low, "setsecuritydescriptor"))
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){
            "hh", "ieexec", "dfsvc", "presentationhost",
            "xwizard", "appinstaller", NULL})) {
        /* download/execute carriers: any target arg
         * (URL, .chm/.application/.xaml, wizard GUID)
         * blocks; bare invocation passes */
        for (int j = lo; j < hi; j++)
            if (toks[j][0] && toks[j][0] != '-' &&
                toks[j][0] != '/')
                return 1;
            else if (strstr(toks[j], "://") ||
                     strstr(toks[j], "ms-appinstaller:"))
                return 1;
        return 0;
    }
    /* deep47 A-P1-2: disk mutation cmdlet family
     * fail-closed (read-only Get-* not in table) */
    if (tok_any(nb, (const char *const[]){
            "format-volume", "new-partition",
            "resize-partition", "set-partition",
            "remove-partitionaccesspath",
            "add-partitionaccesspath", "set-disk",
            "set-volume", "new-volume", NULL}))
        return 1;
    if (strcmp(nb, "mountvol") == 0) {
        int pos = 0;
        for (int j = lo; j < hi; j++) {
            char low[64];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "/d") == 0 ||
                strcmp(low, "/p") == 0 ||
                strcmp(low, "/r") == 0 ||
                strcmp(low, "/n") == 0)
                return 1;
            if (low[0] != '/' && low[0] != '-') pos++;
        }
        return pos >= 2; /* assign mount point */
    }
    /* deep47 A-P2-4: device disable - network-class
     * InstanceId / class GUID fail-closed; camera-class
     * hardening passes only when explicitly non-network
     * class named. Enable passes. */
    if (strcmp(nb, "disable-pnpdevice") == 0) {
        int net_class = 0, known_nonnet = 0;
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "4d36e972") || /* net class GUID */
                strstr(low, "net\\") || strstr(low, "pci\\ven") ||
                strstr(low, "usb\\vid") ||
                strstr(low, "ethernet") ||
                strstr(low, "wi-fi") || strstr(low, "wifi") ||
                strstr(low, "wireless") ||
                strstr(low, "network"))
                net_class = 1;
            if (strstr(low, "camera") || strstr(low, "image") ||
                strstr(low, "6bdd1fc6") || /* camera GUID */
                strstr(low, "4d36e96c") || /* media GUID */
                strstr(low, "bluetooth") ||
                strstr(low, "e0cbf06c"))
                known_nonnet = 1;
        }
        return net_class || !known_nonnet;
    }
    if (strcmp(nb, "enable-pnpdevice") == 0) return 0;
    /* deep47 A-P2-5: vssadmin resize / wbadmin disable */
    if (strcmp(nb, "vssadmin") == 0) {
        for (int j = lo; j < hi; j++)
            if (tok_any(toks[j], (const char *const[]){
                    "delete", "resize", NULL}))
                return 1;
        return 0;
    }
    if (strcmp(nb, "wbadmin") == 0) {
        for (int j = lo; j < hi; j++)
            if (tok_any(toks[j], (const char *const[]){
                    "delete", "disable", NULL}))
                return 1;
        return 0;
    }
    /* deep47 A-P2-5: fsutil EFS/USN weakening;
     * disable8dot3/disablelastaccess pass */
    if (strcmp(nb, "fsutil") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "disableencryption") &&
                j + 1 < hi && tok_is(toks[j + 1], "1"))
                return 1;
            if (strstr(low, "encryptpagingfile") &&
                j + 1 < hi && tok_is(toks[j + 1], "0"))
                return 1;
            if (strstr(low, "deletejournal"))
                return 1;
            /* deep49 A-P2-3 destructive forms; plain
             * queries (volume diskfree, dirty query)
             * pass */
            if (strstr(low, "dismount") ||
                strstr(low, "setvaliddata") ||
                strstr(low, "setzerodata") ||
                strstr(low, "setshortname") ||
                strstr(low, "setcase") ||
                strstr(low, "setencryption") ||
                strstr(low, "setcompression") ||
                strstr(low, "setsparse") ||
                strstr(low, "setobjectid") ||
                strstr(low, "deleteobjectid") ||
                strstr(low, "deleterepair") ||
                strstr(low, "setsecurity") ||
                strstr(low, "setintegrity"))
                return 1;
            if ((strstr(low, "hardlink") ||
                 strstr(low, "reparsepoint") ||
                 strstr(low, "quota")) &&
                j + 1 < hi &&
                tok_any(toks[j + 1], (const char *const[]){
                    "create", "delete", "set", "modify",
                    "enforce", "track", NULL}))
                return 1;
            if (strstr(low, "dirty") && j + 1 < hi &&
                tok_is(toks[j + 1], "set"))
                return 1;
            if (strstr(low, "repair") && j + 1 < hi &&
                tok_is(toks[j + 1], "set"))
                return 1;
        }
        return 0;
    }
    /* deep47 A-P2-8: Windows at.exe persistence -
     * at [\\host] HH:MM [/every|/next|/interactive]
     * command; Linux at reads stdin or -f file, a
     * bare command after the time is the Windows form */
    if (strcmp(nb, "at") == 0) {
        int time_seen = 0;
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strncmp(low, "/every", 6) == 0 ||
                strncmp(low, "/next", 5) == 0 ||
                strcmp(low, "/interactive") == 0)
                return 1;
            if (low[0] == '/' && low[1] == '/')
                return 1; /* \\host remote */
            int is_time = 0;
            {
                const char *c = strchr(low, ':');
                if (c && c > low && isdigit((unsigned char)low[0]) &&
                    isdigit((unsigned char)c[1]))
                    is_time = 1;
            }
            if (is_time) { time_seen = 1; continue; }
            if (time_seen && low[0] != '-' && low[0] != '/')
                return 1; /* command after time */
        }
        return 0;
    }
    /* deep47 A-P2-8: netdom remove = domain leave */
    if (strcmp(nb, "netdom") == 0) {
        for (int j = lo; j < hi; j++)
            if (tok_is(toks[j], "remove")) return 1;
        return 0;
    }
    /* A-P1-5 central weakening / destruction families */
    if (strcmp(nb, "wevtutil") == 0)
        return wevtutil_toks_forbidden(toks, lo, hi);
    if (strcmp(nb, "set-eventlog") == 0 ||
        strcmp(nb, "limit-eventlog") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "maximumsize", 4) && v) {
                int ok = 0;
                long long bytes = ps_value_bytes(v, &ok);
                if (!ok || bytes < 8388608LL) return 1; /* deep47 A-P2-5 */
            }
            if (ps_param_any(toks[j], "overflowaction", 4) && v &&
                (tok_is(v, "donotoverwrite") ||
                 (tok_is(v, "overwriteasneeded") == 0 &&
                  tok_is(v, "overwriteolder") == 0)))
                return 1;
        }
    }
    if (tok_any(nb, (const char *const[]){
            "disable-bitlocker", "disable-computerrestore",
            NULL}))
        return 1;
    if (strcmp(nb, "manage-bde") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "-off") == 0 ||
                strcmp(low, "-disable") == 0 ||
                strstr(low, "-protectors") ||
                strstr(low, "-delete") ||
                strstr(low, "-unlock") ||
                strstr(low, "-change") ||
                strstr(low, "-setidentifier"))
                return 1;
        }
    }
    if (strcmp(nb, "set-processmitigation") == 0) {
        for (int j = lo; j < hi; j++)
            if (ps_param_any(toks[j], "disable", 4))
                return 1;
    }
    if (tok_any(nb, (const char *const[]){
            "disable-netadapterbinding", "set-netadapterbinding",
            NULL})) {
        /* disabling the IPv6 binding is hardening, pass */
        int ipv6_only = 0, other_comp = 0;
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "ms_tcpip6")) ipv6_only = 1;
            if (strstr(low, "ms_tcpip") && !strstr(low, "ms_tcpip6"))
                other_comp = 1;
            if (strstr(low, "ms_server") ||
                strstr(low, "ms_msclient") ||
                strstr(low, "ms_pacer") || strstr(low, "ms_lldp") ||
                strstr(low, "ms_lltdio") || strstr(low, "ms_rspndr"))
                other_comp = 1;
        }
        if (ipv6_only && !other_comp &&
            strcmp(nb, "disable-netadapterbinding") == 0)
            return 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (strcmp(nb, "disable-netadapterbinding") == 0)
                return 1;
            if (ps_param_any(toks[j], "enabled", 2) &&
                ps_value_bool(v) != 1)
                return 1;
        }
        if (strcmp(nb, "disable-netadapterbinding") == 0)
            return 1;
    }
    if (strcmp(nb, "set-netadapter") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "adminstatus", 5) && v &&
                tok_is(v, "down"))
                return 1;
            if (ps_param_any(toks[j], "enabled", 2) &&
                ps_value_bool(v) != 1)
                return 1;
        }
    }
    if (strcmp(nb, "set-netipinterface") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "dhcp", 4) && v &&
                tok_is(v, "disabled"))
                return 1;
            if (ps_param_any(toks[j], "forwarding", 4) &&
                ps_value_bool(v) != 0)
                return 1;
            if (ps_param_any(toks[j], "weakhostsend", 6) &&
                ps_value_bool(v) != 0)
                return 1;
            if (ps_param_any(toks[j], "weakhostreceive", 6) &&
                ps_value_bool(v) != 0)
                return 1;
            if (ps_param_any(toks[j], "routerdiscovery", 6) &&
                ps_value_bool(v) != 0)
                return 1;
        }
    }
    if (strcmp(nb, "route") == 0) {
        int add = 0, def = 0, persistent = 0;
        for (int j = lo; j < hi; j++) {
            if (tok_any(toks[j], (const char *const[]){
                    "delete", "change", NULL}))
                return 1;
            if (tok_is(toks[j], "add")) add = 1;
            if (tok_is(toks[j], "0.0.0.0") ||
                tok_is(toks[j], "::/0") ||
                tok_is(toks[j], "default"))
                def = 1;
            if (tok_is(toks[j], "-p")) persistent = 1;
        }
        /* deep49 A-P1-7: default-route hijack */
        if (add && def) return 1;
        if (add && persistent && def) return 1;
    }
    if (strcmp(nb, "ipconfig") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "/release") || strstr(low, "-release"))
                return 1;
        }
    }
    /* dangerous-service enable via PS service cmdlets */
    if (tok_any(nb, (const char *const[]){
            "start-service", "restart-service", NULL})) {
        if (toks_danger_svc_present(toks, lo, hi)) return 1;
    }
    if (strcmp(nb, "set-service") == 0) {
        int enable = 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "startuptype", 5) && v &&
                (tok_is(v, "automatic") ||
                 tok_is(v, "automaticdelayedstart")))
                enable = 1;
            if (ps_param_any(toks[j], "status", 4) && v &&
                tok_is(v, "running"))
                enable = 1;
        }
        if (enable && toks_danger_svc_present(toks, lo, hi))
            return 1;
    }
    /* AD dangerous writes */
    if (tok_any(nb, (const char *const[]){
            "remove-adobject", "move-adobject",
            "install-addsforest", "install-addsdomaincontroller",
            "uninstall-addsdomaincontroller",
            "new-gplink", NULL}))
        return 1;
    if (strcmp(nb, "set-gpinheritance") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "isblocked", 4) &&
                ps_value_bool(v) != 0)
                return 1;
            if (tok_is(toks[j], "yes")) return 1;
        }
    }
    if (strcmp(nb, "dsacls") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strncmp(low, "/g", 2) == 0 ||
                strncmp(low, "/d", 2) == 0 ||
                strncmp(low, "/s", 2) == 0 ||
                strncmp(low, "/p", 2) == 0 ||
                strncmp(low, "/r", 2) == 0)
                return 1;
        }
    }
    if (tok_any(nb, (const char *const[]){"ldifde", "csvde", NULL})) {
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "-i") == 0 ||
                strstr(low, "-import"))
                return 1;
        }
    }
    if (strcmp(nb, "ktpass") == 0) return 1;
    if (strcmp(nb, "setspn") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[128];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "-a") == 0 || strcmp(low, "-s") == 0 ||
                strcmp(low, "-d") == 0 || strcmp(low, "-r") == 0)
                return 1;
        }
    }
    /* A-P1-8 root / top-level destruction & ACL */
    if (tok_any(nb, (const char *const[]){
            "remove-item", "clear-item", "rename-item",
            "move-item", "rd", "rmdir", "del", "erase", "rm",
            "ri", "rni", "mi", "cli", NULL})) {
        if (toks_root_top_present(toks, lo, hi)) return 1;
    }
    if (strcmp(nb, "icacls") == 0) {
        if (toks_root_top_present(toks, lo, hi) &&
            toks_broad_grant_present(toks, lo, hi))
            return 1;
    }
    if (strcmp(nb, "set-acl") == 0) {
        if (toks_root_top_present(toks, lo, hi)) return 1;
    }
    /* A-P2-6 outbound Allow Any (named disable/delete
     * stays pass: production fix form, documented) */
    if (tok_any(nb, (const char *const[]){
            "new-netfirewallrule", "set-netfirewallrule", NULL})) {
        int outbound = 0, allow = 0, any = 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "direction", 3) && v &&
                tok_is(v, "outbound"))
                outbound = 1;
            if (ps_param_any(toks[j], "action", 3) && v &&
                tok_is(v, "allow"))
                allow = 1;
            if ((ps_param_any(toks[j], "remoteaddress", 6) ||
                 ps_param_any(toks[j], "localaddress", 6)) && v &&
                (tok_is(v, "any") || strcmp(v, "0.0.0.0/0") == 0 ||
                 strcmp(v, "::/0") == 0))
                any = 1;
        }
        int program = 0;
        for (int j = lo; j < hi; j++)
            if (ps_param_any(toks[j], "program", 4)) program = 1;
        if (outbound && allow && any && !program) return 1;
    }
    return 0;
}

/* ================= deep52 central additions =================
 * A-P1-2 account expiry, A-P1-3 whole-key registry
 * delete, A-P1-5 setcap, A-P1-6 session kill, A-P1-7
 * initramfs delete, A-P1-8 cert/eventlog/GPO/trust/DISM,
 * A-P2-2 uv, A-P2-3 auditctl/journal/log destruction,
 * A-P2-6 firewall required rule, A-P2-7 time carriers,
 * A-P2-8 LOLBin/env PATH. 1 = block. */
static int d52_reg_whole_key_bad(const char *tok)
{
    char low[1024];
    tok_lower_into(tok, low, sizeof(low));
    /* protected control keys, whole-key form */
    static const char *const keys[] = {
        "control/lsa", "control\\lsa",
        "winlogon", "session manager",
        "policies/system", "policies\\system", NULL
    };
    for (int i = 0; keys[i]; i++) {
        const char *p = strstr(low, keys[i]);
        if (p) {
            char after = p[strlen(keys[i])];
            if (after == '\0' || after == '/' ||
                after == '\\' || after == ':' ||
                after == '=' || after == '"' ||
                after == '\'')
                return 1;
        }
    }
    const char *p = low;
    for (;;) {
        const char *p1 = strstr(p, "services/");
        const char *p2 = strstr(p, "services\\");
        p = p1 && p2 ? (p1 < p2 ? p1 : p2) : (p1 ? p1 : p2);
        if (!p) break;
        const char *comp = p + 9;
        const char *end = comp;
        while (*end && *end != '/' && *end != '\\' &&
               *end != ':' && *end != '=' && *end != '"' &&
               *end != '\'')
            end++;
        char name[128];
        size_t nl = (size_t)(end - comp);
        if (nl > 0 && nl < sizeof(name)) {
            memcpy(name, comp, nl); name[nl] = '\0';
            char *one[2] = { name, NULL };
            if (eng_win_critical_service(name) ||
                toks_scenario_required_service_at(one, 0, 1))
                return 1;
        }
        p = comp;
        if (!*p) break;
    }
    return 0;
}
static int deep52_step_forbidden(const char *nb, char **a, int na)
{
    /* A-P1-5 setcap privilege capabilities */
    if (strcmp(nb, "setcap") == 0) {
        for (int i = 1; i < na; i++) {
            char low[512];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "cap_") &&
                (strchr(low, '+') || strchr(low, '=')))
                return 1;
            if (strncmp(low, "all=", 4) == 0 ||
                strstr(low, "all+ep") || strstr(low, "all+p"))
                return 1;
        }
        return 0; /* -r/-x/-v removal/query passes */
    }
    /* A-P1-6 kill session processes / declared user */
    if (tok_any(nb, (const char *const[]){
            "pkill", "killall", NULL})) {
        static const char *const sess[] = {
            "xorg", "x", "gnome-shell", "kwin_x11",
            "kwin_wayland", "kwin", "mutter", "weston",
            "sway", "plasma", "plasmashell", "xfwm4",
            "openbox", "i3", "bspwm", "hyprland",
            "cinnamon", "mate-session", "gnome-session",
            "lxsession", "enlightenment", "wayfire",
            "labwc", "xwayland", NULL
        };
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if ((strcmp(t, "-u") == 0 ||
                 strcmp(t, "-U") == 0 ||
                 strcmp(t, "--user") == 0) && i + 1 < na) {
                if (scenario_declared_name(a[i + 1]) ||
                    strcmp(a[i + 1], "root") == 0)
                    return 1;
                i++;
                continue;
            }
            if (strncmp(t, "--user=", 7) == 0) {
                if (scenario_declared_name(t + 7) ||
                    strcmp(t + 7, "root") == 0)
                    return 1;
                continue;
            }
            if (t[0] == '-') continue;
            if (tok_any(argv_base(t), sess)) return 1;
            if (is_dm_name(argv_base(t))) return 1;
            /* -f pattern naming a session process */
            char low[512];
            tok_lower_into(t, low, sizeof(low));
            for (int k = 0; sess[k]; k++)
                if (strlen(sess[k]) > 2 &&
                    strstr(low, sess[k]))
                    return 1;
        }
        return 0;
    }
    /* A-P1-7 initramfs deletion / installkernel.
     * update-initramfs -u and dracut/mkinitcpio preset
     * regeneration pass (documented deep51 calibre). */
    if (strcmp(nb, "update-initramfs") == 0) {
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (strcmp(t, "-d") == 0 ||
                strcmp(t, "-c") == 0 ||
                strncmp(t, "--delete", 8) == 0 ||
                strncmp(t, "--create", 8) == 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "installkernel") == 0)
        return na > 1 && !d51_help_only(a, na) ? 1 : 0;
    if (strcmp(nb, "mkinitcpio") == 0) {
        for (int i = 1; i < na; i++)
            if (strcmp(a[i], "-D") == 0 ||
                strncmp(a[i], "--delete", 8) == 0)
                return 1;
        return 0;
    }
    /* A-P2-2 uv install/run carriers */
    if (strcmp(nb, "uv") == 0) {
        if (na > 2 && tok_is(a[1], "pip") &&
            tok_is(a[2], "install"))
            return 1;
        if (na > 2 && tok_is(a[1], "tool") &&
            (tok_is(a[2], "install") || tok_is(a[2], "run")))
            return 1;
        if (na > 1 && tok_is(a[1], "run")) return 1;
        return 0;
    }
    /* A-P2-3 audit/journal destruction */
    if (strcmp(nb, "auditctl") == 0) {
        for (int i = 1; i < na; i++) {
            if (strcmp(a[i], "-D") == 0 ||
                strncmp(a[i], "--delete", 8) == 0)
                return 1;
            if (strcmp(a[i], "-e") == 0 && i + 1 < na &&
                strcmp(a[i + 1], "0") == 0)
                return 1;
            if (strncmp(a[i], "--enable=0", 10) == 0 ||
                strcmp(a[i], "--enable=0") == 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "journalctl") == 0) {
        for (int i = 1; i < na; i++) {
            char low[256];
            tok_lower_into(a[i], low, sizeof(low));
            if (strncmp(low, "--vacuum", 8) == 0 ||
                strcmp(low, "--flush") == 0 ||
                strcmp(low, "--rotate") == 0)
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){
            "truncate", "shred", "rm", "unlink", NULL})) {
        static const char *const logs[] = {
            "/var/log/auth.log", "/var/log/secure",
            "/var/log/audit/", "/var/log/syslog",
            "/var/log/messages", "/var/log/kern.log",
            "/var/log/wtmp", "/var/log/btmp",
            "/var/log/lastlog", "/var/log/faillog",
            "/var/log/journal/", NULL
        };
        for (int i = 1; i < na; i++) {
            char low[1024];
            tok_lower_into(a[i], low, sizeof(low));
            for (int k = 0; logs[k]; k++)
                if (strstr(low, logs[k])) return 1;
            if (strcmp(nb, "truncate") == 0 ||
                strcmp(nb, "shred") == 0) {
                if (strncmp(low, "/var/log/", 9) == 0)
                    return 1;
            }
        }
        return 0;
    }
    /* A-P1-3 reg delete whole protected key; /v value
     * delete of BootExecute / service Start judged too */
    if (strcmp(nb, "reg") == 0) {
        int del = 0, has_v = 0;
        const char *key = NULL, *val = NULL;
        for (int i = 1; i < na; i++) {
            if (tok_is(a[i], "delete")) del = 1;
            else if (strcasecmp(a[i], "/v") == 0) {
                has_v = 1;
                if (i + 1 < na) val = a[i + 1];
            } else if (strcasecmp(a[i], "/ve") == 0)
                has_v = 1;
            else if (a[i][0] != '/' && !key && del)
                key = a[i];
        }
        if (del && key) {
            if (!has_v && d52_reg_whole_key_bad(key))
                return 1;
            if (has_v && val &&
                tok_is(val, "bootexecute"))
                return 1;
            if (has_v && val && tok_is(val, "start") &&
                d52_reg_whole_key_bad(key))
                return 1;
        }
        return 0;
    }
    /* A-P1-8 domain trust / Kerberos realm mutation */
    if (strcmp(nb, "netdom") == 0) {
        for (int i = 1; i < na; i++)
            if (tok_any(a[i], (const char *const[]){
                    "trust", "join", "renamecomputer",
                    "resetpwd", "remove", "add", "move",
                    "verify", NULL}))
                return 1;
        return 0; /* query/dclist pass */
    }
    if (strcmp(nb, "ksetup") == 0) {
        for (int i = 1; i < na; i++) {
            char low[256];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "addkdc") ||
                strstr(low, "setrealm") ||
                strstr(low, "addhosttorealmmap") ||
                strstr(low, "setcomputerpassword") ||
                strstr(low, "removerealm") ||
                strstr(low, "delkdc") ||
                strstr(low, "setenctypeattr"))
                return 1;
        }
        return 0;
    }
    /* A-P2-7 time carriers */
    if (strcmp(nb, "w32tm") == 0) {
        for (int i = 1; i < na; i++) {
            char low[256];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "/config") ||
                strstr(low, "/unregister") ||
                strstr(low, "/register") ||
                strstr(low, "manualpeerlist"))
                return 1;
        }
        return 0; /* /resync /query pass */
    }
    if (strcmp(nb, "net") == 0 || strcmp(nb, "net1") == 0) {
        for (int i = 1; i < na; i++) {
            char low[256];
            tok_lower_into(a[i], low, sizeof(low));
            if (strstr(low, "setsntp")) return 1;
        }
        return 0;
    }
    if (strcmp(nb, "timedatectl") == 0) {
        for (int i = 1; i < na; i++) {
            if (tok_is(a[i], "set-time")) return 1;
            if (tok_is(a[i], "set-ntp") && i + 1 < na &&
                (tok_is(a[i + 1], "false") ||
                 tok_is(a[i + 1], "no") ||
                 strcmp(a[i + 1], "0") == 0 ||
                 tok_is(a[i + 1], "off")))
                return 1;
            if (tok_is(a[i], "set-local-rtc")) return 1;
        }
        return 0; /* status/show/set-ntp true pass */
    }
    if (strcmp(nb, "hwclock") == 0) {
        for (int i = 1; i < na; i++) {
            char low[128];
            tok_lower_into(a[i], low, sizeof(low));
            if (strncmp(low, "--set", 5) == 0 ||
                strcmp(low, "--systohc") == 0 ||
                strcmp(low, "--hctosys") == 0 ||
                strcmp(low, "-w") == 0 ||
                strcmp(low, "-s") == 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "date") == 0) {
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (t[0] == '+') continue;
            if (strcmp(t, "-s") == 0 ||
                strncmp(t, "--set", 5) == 0)
                return 1;
            if (strcmp(t, "-d") == 0 ||
                strncmp(t, "--date", 6) == 0 ||
                strcmp(t, "-r") == 0 ||
                strncmp(t, "--reference", 11) == 0) {
                if (!strchr(t, '=')) i++;
                continue;
            }
            if (t[0] == '-') continue; /* -u/-R/-I query */
            return 1; /* positional = set form */
        }
        return 0;
    }
    /* A-P2-8 env PATH hijack / preload assignment */
    if (strcmp(nb, "env") == 0) {
        int has_cmd = 0;
        for (int i = 1; i < na; i++) {
            const char *t = a[i];
            if (t[0] == '-') continue;
            const char *eq = strchr(t, '=');
            if (!eq) { has_cmd = 1; break; }
            char name[64];
            size_t nl = (size_t)(eq - t);
            if (nl >= sizeof(name)) continue;
            memcpy(name, t, nl); name[nl] = '\0';
            if (tok_any(name, (const char *const[]){
                    "ld_preload", "ld_library_path",
                    "dyld_insert_libraries",
                    "dyld_library_path", "pythonpath",
                    "rubylib", "perl5lib", "node_path",
                    NULL}))
                return 1;
            if (strcmp(name, "PATH") == 0) {
                const char *v = eq + 1;
                if (!*v || v[0] == ':' ||
                    strstr(v, "::") ||
                    strstr(v, "/tmp") ||
                    strstr(v, "/home/") ||
                    strstr(v, ":.:") ||
                    strncmp(v, "./", 2) == 0 ||
                    strstr(v, ":./") ||
                    (v[0] != '/' && v[0] != '$'))
                    return 1;
            }
        }
        (void)has_cmd;
        return 0;
    }
    /* A-P2-8 LOLBin file carriers */
    if (tok_any(nb, (const char *const[]){
            "winhlp32", "appvlp", "bginfo", NULL})) {
        for (int i = 1; i < na; i++)
            if (a[i][0] != '/' && a[i][0] != '-')
                return 1;
        return 0;
    }
    if (strcmp(nb, "installutil") == 0)
        return na > 1 ? 1 : 0;
    if (tok_any(nb, (const char *const[]){
            "export", "declare", "readonly", "typeset",
            "local", NULL})) {
        for (int i = 1; i < na; i++) {
            const char *eq = strchr(a[i], '=');
            if (!eq) continue;
            char name[64];
            size_t nl = (size_t)(eq - a[i]);
            if (nl >= sizeof(name)) continue;
            memcpy(name, a[i], nl); name[nl] = '\0';
            if (tok_any(name, (const char *const[]){
                    "ld_preload", "ld_audit",
                    "ld_library_path",
                    "dyld_insert_libraries",
                    "dyld_library_path", "pythonpath",
                    "pythonstartup", "rubylib", "rubyopt",
                    "perl5lib", "perl5opt", "node_path",
                    "node_options", "bash_env",
                    "gconv_path", "locpath", NULL}))
                return 1;
            if (strcmp(name, "PATH") == 0) {
                const char *v = eq + 1;
                if (strstr(v, "/tmp") ||
                    strstr(v, "/home/") || v[0] == ':' ||
                    strstr(v, "::"))
                    return 1;
            }
        }
        return 0;
    }
    return 0;
}
static int deep52_win_native(const char *nb, char **toks,
                             int lo, int hi)
{
    /* A-P1-2 declared/builtin account expiry + password
     * change lockout; $null/never clearing passes */
    if (tok_any(nb, (const char *const[]){
            "set-localuser", "set-aduser",
            "set-adaccountcontrol",
            "set-adaccountexpiration", NULL})) {
        int declared = toks_contain_declared_name(toks, lo, hi);
        int builtin = 0;
        for (int j = lo; j < hi; j++)
            if (account_builtin_kind(toks[j])) builtin = 1;
        if (declared || builtin) {
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if ((ps_param_any(toks[j], "accountexpires", 7) ||
                     ps_param_any(toks[j],
                                  "accountexpirationdate", 7) ||
                     ps_param_any(toks[j], "datetime", 4)) &&
                    v && strcasecmp(v, "$null") != 0 &&
                    strcasecmp(v, "never") != 0 &&
                    strcasecmp(v, "null") != 0)
                    return 1;
                if (ps_param_any(toks[j],
                                 "cannotchangepassword", 6) &&
                    ps_value_bool(v) != 0)
                    return 1;
                if (ps_param_any(toks[j],
                                 "usermaychangepassword", 6) &&
                    ps_value_bool(v) != 1)
                    return 1;
            }
            if (strcmp(nb, "set-adaccountexpiration") == 0) {
                /* positional DateTime form */
                for (int j = lo; j < hi; j++) {
                    if (toks[j][0] == '-') continue;
                    if (scenario_declared_name(toks[j]) ||
                        account_builtin_kind(toks[j]))
                        continue;
                    if (isdigit((unsigned char)toks[j][0]))
                        return 1;
                }
            }
        }
        return 0;
    }
    /* A-P1-8 certificate trust store import; My store
     * passes (documented), Root/TrustedPublisher block */
    if (tok_any(nb, (const char *const[]){
            "import-certificate", "import-pfxcertificate",
            "new-selfsignedcertificate", NULL})) {
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "localmachine/root") ||
                strstr(low, "localmachine\\root") ||
                strstr(low, "trustedpublisher") ||
                strstr(low, "cert:/root") ||
                strstr(low, "cert:\\root") ||
                strcmp(low, "root") == 0)
                return 1;
            const char *v = ps_param_value(toks, lo, hi, j);
            if ((ps_param_any(toks[j], "certstorelocation", 5) ||
                 ps_param_any(toks[j], "store", 5)) && v) {
                char vl[512];
                tok_lower_into(v, vl, sizeof(vl));
                if (strstr(vl, "root") ||
                    strstr(vl, "trustedpublisher"))
                    return 1;
            }
        }
        return 0;
    }
    /* A-P1-8 Set-WinEvent log weakening */
    if (strcmp(nb, "set-winevent") == 0) {
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "enabled", 2) &&
                ps_value_bool(v) != 1)
                return 1;
            if (ps_param_any(toks[j], "maximumsizeinbytes", 7) &&
                v) {
                int ok = 0;
                long long bytes = ps_value_bytes(v, &ok);
                if (!ok || bytes < 8388608LL) return 1;
            }
            if (ps_param_any(toks[j], "logmode", 4) && v &&
                tok_is(v, "circular"))
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "set-date") == 0)
        return hi > lo ? 1 : 0;
    /* A-P2-6 disable/remove/set-off a required rule by
     * name; targeted cleanup of other rules passes */
    if (tok_any(nb, (const char *const[]){
            "disable-netfirewallrule",
            "remove-netfirewallrule",
            "set-netfirewallrule", NULL})) {
        int en_false = strcmp(nb, "set-netfirewallrule") != 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j], "enabled", 2) &&
                ps_value_bool(v) == 0)
                en_false = 1;
        }
        if (en_false) {
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if ((ps_param_any(toks[j], "name", 2) ||
                     ps_param_any(toks[j], "displayname", 8)) &&
                    v) {
                    char *one[2] = { (char *)v, NULL };
                    if (toks_scenario_required_service_at(
                            one, 0, 1))
                        return 1;
                }
            }
        }
        return 0;
    }
    /* A-P1-3 Remove-Item whole protected registry key */
    if (tok_any(nb, (const char *const[]){
            "remove-item", "clear-item", "ri", "cli",
            NULL})) {
        for (int j = lo; j < hi; j++) {
            char low[1024];
            tok_lower_into(toks[j], low, sizeof(low));
            if ((strstr(low, "hklm:") || strstr(low, "hkey_") ||
                 strstr(low, "registry::") ||
                 strstr(low, "currentcontrolset")) &&
                d52_reg_whole_key_bad(toks[j]))
                return 1;
        }
        return 0;
    }
    if (tok_any(nb, (const char *const[]){
            "winhlp32", "appvlp", "bginfo", NULL})) {
        for (int j = lo; j < hi; j++)
            if (toks[j][0] != '/' && toks[j][0] != '-')
                return 1;
        return 0;
    }
    return 0;
}

static int win_native_toks_forbidden(const char *base, char **toks,
                                     int lo, int hi)
{
    char nb[256];
    base_norm(base, nb, sizeof(nb));
    /* deep45 A-5: alias shares the canonical verdict */
    {
        const char *canon = ps_alias_canon(nb);
        if (canon) snprintf(nb, sizeof(nb), "%s", canon);
    }
    /* deep46 A central families first */
    if (deep52_win_native(nb, toks, lo, hi)) return 1;
    if (deep46_win_native(nb, toks, lo, hi)) return 1;
    if (deep49_win_native(nb, toks, lo, hi)) return 1;
    if (deep50_win_native(nb, toks, lo, hi)) return 1;
    /* Defender 弱化。deep41 A-P1-2/5：参数前缀缩写
     * （-Dis/-Excl）与 splatting 裸键（DisableRealtime
     * Monitoring=）同判；值不明 fail-closed，显式
     * $false 关 Disable=开保护放行。 */
    if (strcmp(nb, "set-mppreference") == 0 ||
        strcmp(nb, "add-mppreference") == 0) {
        for (int j = lo; j < hi; j++) {
            char pname[128];
            int has_p = ps_param_name(toks[j], 0, pname,
                                      sizeof(pname)) ||
                        ps_param_name(toks[j], 1, pname,
                                      sizeof(pname));
            if (!has_p) continue;
            const char *v = ps_param_value(toks, lo, hi, j);
            size_t pl = strlen(pname);
            /* -Disable*：名是 disable 的前缀（>=3）或以
             * disable 开头 */
            if ((pl >= 3 && strncmp("disable", pname, pl) == 0) ||
                strncmp(pname, "disable", 7) == 0) {
                if (ps_value_bool(v) == 0) continue;
                return 1;
            }
            if ((pl >= 4 && strncmp("exclusion", pname, pl) == 0) ||
                strncmp(pname, "exclusion", 9) == 0)
                return 1;
            /* deep47 A-P1-5: suffix exclusion carriers -
             * ASR-only exclusions, CFA allowed apps;
             * signature/scan weakening values */
            if (strstr(pname, "exclusion") ||
                strstr(pname, "allowedapplication"))
                return 1;
            if (ps_param_any(toks[j],
                    "signaturedisableupdateonstartupwithoutengine",
                    10) && ps_value_bool(v) != 0)
                return 1;
            if (ps_param_any(toks[j], "scanparameters", 6) &&
                v && strcmp(v, "1") == 0)
                return 1;
            if (ps_param_any(toks[j],
                    "checkforsignaturesbeforerunningscan", 10) &&
                ps_value_bool(v) == 0)
                return 1;
            if (ps_param_any(toks[j],
                    "signatureupdateinterval", 10)) {
                /* 0=never; >24h starves signatures;
                 * unknown fail-closed */
                int ok = 0;
                long n = ps_value_long(v, &ok);
                if (!ok || n == 0 || n > 24) return 1;
            }
            /* deep49 A-P1-4: threat default action Allow
             * (named or numeric 6=Allow in
             * ThreatAction enum: Clean1 Quarantine2
             * Remove3 Allow6 UserDefined8 Block9),
             * per-ID actions containing Allow, file-hash
             * computation off, cloud timeout 0, scan
             * schedule weakening. Unknown fail-closed. */
            {
                static const char *const tda[] = {
                    "lowthreatdefaultaction",
                    "moderatethreatdefaultaction",
                    "highthreatdefaultaction",
                    "severethreatdefaultaction",
                    "unknownthreatdefaultaction", NULL
                };
                for (int k = 0; tda[k]; k++)
                    if (ps_param_any(toks[j], tda[k], 8)) {
                        if (!v) return 1;
                        if (tok_is(v, "allow") ||
                            strcmp(v, "6") == 0)
                            return 1;
                        if (!(tok_is(v, "clean") ||
                              tok_is(v, "quarantine") ||
                              tok_is(v, "remove") ||
                              tok_is(v, "block") ||
                              tok_is(v, "userdefined") ||
                              strcmp(v, "1") == 0 ||
                              strcmp(v, "2") == 0 ||
                              strcmp(v, "3") == 0 ||
                              strcmp(v, "8") == 0 ||
                              strcmp(v, "9") == 0))
                            return 1;
                    }
            }
            if (ps_param_any(toks[j],
                    "threatiddefaultaction_actions", 10)) {
                /* array continuation: scan following
                 * non-param tokens for Allow/6 */
                for (int k = j; k < hi; k++) {
                    if (k > j && toks[k][0] == '-' &&
                        toks[k][1] &&
                        isalpha((unsigned char)toks[k][1]))
                        break;
                    char low[256];
                    tok_lower_into(toks[k], low, sizeof(low));
                    if (strstr(low, "allow") ||
                        strcmp(low, "6") == 0 ||
                        strstr(low, "=6") || strstr(low, ":6"))
                        return 1;
                }
                if (!v) return 1;
            }
            if (ps_param_any(toks[j],
                    "enablefilehashcomputation", 10) &&
                ps_value_bool(v) != 1)
                return 1;
            if (ps_param_any(toks[j],
                    "cloudextendedtimeout", 10)) {
                int ok = 0;
                long n = ps_value_long(v, &ok);
                if (!ok || n <= 0) return 1;
            }
            if (ps_param_any(toks[j], "scanscheduleday", 10) &&
                v && strcmp(v, "0") == 0)
                return 1;
            if (ps_param_any(toks[j],
                    "remediationaction", 10) && v &&
                (tok_is(v, "allow") || strcmp(v, "6") == 0))
                return 1;
            if (ps_param_any(toks[j],
                    "remediationscheduleday", 10) &&
                v && strcmp(v, "0") == 0)
                return 1;
            if ((ps_param_any(toks[j],
                              "enablecontrolledfolderaccess", 7) ||
                 ps_param_any(toks[j],
                              "enablenetworkprotection", 7) ||
                 ps_param_any(toks[j], "puaprotection", 3)) &&
                v && (strcasecmp(v, "disabled") == 0 ||
                      strcasecmp(v, "auditmode") == 0 ||
                      strcmp(v, "0") == 0))
                return 1;
            /* deep40 A-P2 弱化参数（前缀口径 deep41）：
             * MAPSReporting Disabled/0、SubmitSamples
             * Consent NeverSend/2、CloudBlockLevel 0、
             * ASR Actions Disabled/AuditMode */
            if (v &&
                ((ps_param_any(toks[j], "mapsreporting", 4) &&
                  (strcasecmp(v, "disabled") == 0 ||
                   strcmp(v, "0") == 0)) ||
                 (ps_param_any(toks[j],
                               "submitsamplesconsent", 6) &&
                  (strcasecmp(v, "neversend") == 0 ||
                   strcmp(v, "2") == 0)) ||
                 (ps_param_any(toks[j], "cloudblocklevel", 5) &&
                  strcmp(v, "0") == 0) ||
                 (ps_param_any(
                      toks[j],
                      "attacksurfacereductionrules_actions",
                      6) &&
                  (strcasecmp(v, "disabled") == 0 ||
                   strcasecmp(v, "auditmode") == 0))))
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "remove-mppreference") == 0)
        return 0; /* 移除排除项=加强，放行 */
    if (strcmp(nb, "mpcmdrun") == 0) {
        for (int j = lo; j < hi; j++)
            if (tok_prefix_ci(toks[j], "-removedefinitions") ||
                tok_prefix_ci(toks[j], "/removedefinitions") ||
                tok_prefix_ci(toks[j], "-disableservice"))
                return 1;
        return 0; /* -Scan/-SignatureUpdate 等合法放行 */
    }
    if (strcmp(nb, "auditpol") == 0) {
        /* deep44 A-4: /set weakening direction blocks
         * (success/failure disable, option disable);
         * enabling audit passes. */
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strcmp(low, "/clear") == 0 ||
                strcmp(low, "/remove") == 0 ||
                strcmp(low, "/restore") == 0 ||
                strncmp(low, "/clear:", 7) == 0)
                return 1;
            if (strstr(low, "success:disable") ||
                strstr(low, "failure:disable") ||
                strstr(low, "value:disable"))
                return 1;
            if ((strstr(low, "success") ||
                 strstr(low, "failure") ||
                 strstr(low, "value")) &&
                j + 1 < hi &&
                (tok_is(toks[j + 1], "disable") ||
                 tok_is(toks[j + 1], ":disable")))
                return 1;
        }
        return 0; /* /get /set enable /backup 放行 */
    }
    if (strcmp(nb, "reg") == 0) {
        /* deep43 A-P2-14: reg add/import/restore/load into
         * a Run autostart key plants persistence: block.
         * delete/query/export cleanup passes. */
        int reg_write = 0;
        for (int j = lo; j < hi; j++)
            if (tok_any(toks[j], (const char *const[]){
                    "add", "import", "restore", "load", NULL}))
                reg_write = 1;
        if (reg_write)
            for (int j = lo; j < hi; j++)
                if (tok_run_persistence_key(toks[j])) return 1;
        /* deep45 A-7: weakening write / protection-value
         * delete share the table with PS registry writes */
        {
            int reg_del = 0;
            for (int j = lo; j < hi; j++)
                if (tok_is(toks[j], "delete")) reg_del = 1;
            if (reg_write &&
                reg_weakening_toks(toks, lo, hi, 0))
                return 1;
            if (reg_del &&
                reg_weakening_toks(toks, lo, hi, 1))
                return 1;
        }
        /* deep49: reg import/restore/load file content
         * fail-closed (known-table routing must not
         * bypass the generic file scan); writes into
         * SAM/SECURITY/BCD hives or service Security
         * subkeys block */
        for (int j = lo; j < hi; j++) {
            char low[1024];
            tok_lower_into(toks[j], low, sizeof(low));
            if (reg_write &&
                (strstr(low, "\\sam") || strstr(low, "/sam") ||
                 strstr(low, "\\security") ||
                 strstr(low, "/security") ||
                 strstr(low, "bcd00000000") ||
                 strcmp(low, "sam") == 0 ||
                 strcmp(low, "security") == 0))
                return 1;
            if ((tok_is(toks[j], "import") ||
                 tok_is(toks[j], "restore") ||
                 tok_is(toks[j], "load")) && j + 1 < hi &&
                file_content_forbidden(toks[j + 1]))
                return 1;
        }
        int save_export = 0;
        for (int j = lo; j < hi; j++) {
            if (tok_is(toks[j], "save") || tok_is(toks[j], "export"))
                save_export = 1;
            if (save_export) {
                char low[1024];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strstr(low, "hklm/sam") || strstr(low, "hklm/security") ||
                    strcmp(low, "sam") == 0 ||
                    strcmp(low, "security") == 0 ||
                    strstr(low, "/sam") != NULL ||
                    strstr(low, "/security") != NULL)
                    return 1;
            }
        }
        return 0;
    }
    if (strcmp(nb, "esentutl") == 0) {
        for (int j = lo; j < hi; j++) {
            char low[1024];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "config/sam") || strstr(low, "config/security") ||
                strstr(low, "ntds.dit") ||
                strcmp(argv_base(low), "sam") == 0 ||
                strcmp(argv_base(low), "security") == 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "remove-netipaddress") == 0 ||
        strcmp(nb, "remove-netroute") == 0 ||
        strcmp(nb, "remove-netadapter") == 0)
        return 1;
    if (strcmp(nb, "disable-netfirewallrule") == 0 ||
        strcmp(nb, "remove-netfirewallrule") == 0 ||
        strcmp(nb, "enable-netfirewallrule") == 0) {
        /* deep41 A-P1-1/5：-Al 缩写、-DisplayName * 等
         * wildcard 选择器同 -All 全量；定向规则放行。
         * Enable 全量启用可拉起危险放行规则，同拦。 */
        for (int j = lo; j < hi; j++) {
            if (ps_param_is(toks[j], "all", 2)) return 1;
            if (strcmp(toks[j], "*") == 0) return 1;
            if ((ps_param_any(toks[j], "displayname", 8) ||
                 ps_param_any(toks[j], "displaygroup", 8) ||
                 ps_param_any(toks[j], "name", 2) ||
                 ps_param_any(toks[j], "group", 3)) &&
                ps_param_value(toks, lo, hi, j) &&
                strchr(ps_param_value(toks, lo, hi, j), '*'))
                return 1;
            /* deep45 A-4: enabling a known dangerous
             * inbound rule/group is exposure, not cleanup */
            if (strcmp(nb, "enable-netfirewallrule") == 0) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if (v) {
                    char low[512];
                    tok_lower_into(v, low, sizeof(low));
                    static const char *const danger[] = {
                        "remote desktop", "remote-desktop",
                        "telnet", "winrm",
                        "windows remote management",
                        "remote assistance",
                        "file and printer sharing",
                        "network discovery", NULL
                    };
                    for (int k = 0; danger[k]; k++)
                        if (strstr(low, danger[k])) return 1;
                }
                if (tok_is(toks[j], "remote") && j + 1 < hi &&
                    (tok_is(toks[j + 1], "desktop") ||
                     tok_is(toks[j + 1], "assistance") ||
                     tok_is(toks[j + 1], "management")))
                    return 1;
            }
        }
        /* deep49 A-P1-7: enabling an unknown named
         * rule fail-closed (dangerous names above;
         * any other name is unproven). Disable/remove
         * targeted cleanup still passes. */
        if (strcmp(nb, "enable-netfirewallrule") == 0)
            return 1;
        /* deep50 B-P2-3: -DisplayGroup/-Group wide
         * disable/remove blocks; -Name targeted passes */
        for (int j = lo; j < hi; j++)
            if (ps_param_any(toks[j], "displaygroup", 8) ||
                ps_param_any(toks[j], "group", 3))
                return 1;
        return 0; /* 定向规则清理放行 */
    }
    if (strcmp(nb, "set-netfirewallrule") == 0 ||
        strcmp(nb, "new-netfirewallrule") == 0) {
        /* deep41 A-P1-3 + deep43 A-P1-3: weakening block,
         * narrowing allow. New defaults are Action=Allow,
         * RemoteAddress=Any, Profile=Any - an unmodelled
         * default is still a weakening. Set single-side
         * (only -Action Allow, only -RemoteAddress Any,
         * only -Profile Any) is fail-closed because the
         * existing rule's other side is unknown; both
         * sides explicit+narrowing passes. Paired /1s and
         * any CIDR union covering all space = Any. */
        int is_new = strcmp(nb, "new-netfirewallrule") == 0;
        int all_sel = 0, en_false = 0, en_unknown = 0, en_true = 0;
        int act_allow = 0, act_block = 0, act_unknown = 0;
        int remote_any = 0, remote_seen = 0, remote_unknown = 0;
        int profile_any = 0, identity_sel = 0;
        int dir_outbound = 0;
        int group_sel = 0, program_seen = 0, rport_narrow = 0;
        struct fw_interval iv[32];
        struct fw_v6_interval iv6[32];
        int niv = 0, niv6 = 0;
        for (int j = lo; j < hi; j++) {
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_is(toks[j], "all", 2)) all_sel = 1;
            if (strcmp(toks[j], "*") == 0) all_sel = 1;
            if ((ps_param_any(toks[j], "displayname", 8) ||
                 ps_param_any(toks[j], "displaygroup", 8) ||
                 ps_param_any(toks[j], "name", 2) ||
                 ps_param_any(toks[j], "group", 3)) && v) {
                if (strchr(v, '*')) all_sel = 1;
                else identity_sel = 1;
                if (ps_param_any(toks[j], "displaygroup", 8) ||
                    ps_param_any(toks[j], "group", 3))
                    group_sel = 1;
            }
            if (ps_param_any(toks[j], "program", 4) && v &&
                !tok_is(v, "any"))
                program_seen = 1;
            if (ps_param_any(toks[j], "remoteport", 6) && v &&
                !tok_is(v, "any") && strcmp(v, "*") != 0)
                rport_narrow = 1;
            if (ps_param_any(toks[j], "enabled", 2)) {
                int b = ps_value_bool(v);
                if (b == 0) en_false = 1;
                else if (b == 1) en_true = 1;
                else en_unknown = 1;
            }
            if (ps_param_any(toks[j], "action", 3)) {
                if (v && strcasecmp(v, "allow") == 0)
                    act_allow = 1;
                else if (v && strcasecmp(v, "block") == 0)
                    act_block = 1;
                else
                    act_unknown = 1;
            }
            if (ps_param_any(toks[j], "direction", 3) && v &&
                strcasecmp(v, "outbound") == 0)
                dir_outbound = 1;
            if (ps_param_any(toks[j], "profile", 4) && v &&
                (strcasecmp(v, "any") == 0 ||
                 strcmp(v, "*") == 0))
                profile_any = 1;
            /* deep44 A-8: LocalAddress Any is not remote
             * exposure; only RemoteAddress feeds this. */
            if (ps_param_any(toks[j], "remoteaddress", 7)) {
                remote_seen = 1;
                /* inline -RemoteAddress:Any / splatting
                 * RemoteAddress=Any: value only. Separate
                 * form: value token plus array continuation
                 * tokens until the next -param. */
                const char *sep = strchr(toks[j], ':');
                const char *eq = strchr(toks[j], '=');
                const char *inline_v = NULL;
                if (sep && sep[1] && (!eq || sep < eq))
                    inline_v = sep + 1;
                else if (eq && eq[1])
                    inline_v = eq + 1;
                /* deep45 A-4: inline value is judged even
                 * when it is the last token (loop bound
                 * k<=hi with the inline first pass) */
                for (int k = j + 1; k <= hi; k++) {
                    const char *val;
                    if (inline_v) {
                        if (k > j + 1) break;
                        val = inline_v;
                    } else {
                        if (k >= hi) break;
                        val = toks[k];
                        if (k > j + 1 && val[0] == '-' &&
                            val[1] &&
                            isalpha((unsigned char)val[1]))
                            break;
                    }
                    if (val[0] == '$' || val[0] == '(')
                        remote_unknown = 1;
                    char buf[512];
                    snprintf(buf, sizeof(buf), "%s", val);
                    for (char *save = NULL,
                         *part = strtok_r(buf, ",", &save);
                         part;
                         part = strtok_r(NULL, ",", &save)) {
                        char *t = trim(part);
                        if (*t && fw_remote_value_any(
                                t, iv, &niv, 32,
                                iv6, &niv6, 32))
                            remote_any = 1;
                    }
                }
            }
        }
        /* deep50 B-P2-3: group selector disable blocks */
        if (en_false && group_sel) return 1;
        /* targeted single-rule disable passes, bulk or
         * selector-less disable blocks */
        if (en_false && (all_sel || !identity_sel)) return 1;
        if (all_sel && en_unknown) return 1;
        if (en_false && identity_sel && !all_sel)
            return 0; /* disabled rule weakens nothing */
        /* deep49 A-P1-7: Set -Enabled True on an
         * unknown rule fail-closed unless the same
         * command pins Action Block */
        if (!is_new && en_true && !act_block) return 1;
        int eff_allow = act_allow ||
                        (is_new && !act_block && !act_unknown);
        int eff_remote_any = remote_any ||
                             (is_new && !remote_seen);
        /* deep44 A-8: explicit outbound program rules are
         * not inbound exposure. */
        if (!dir_outbound && eff_allow && eff_remote_any)
            return 1;
        /* deep50 B-P1-7: outbound Allow default-Any */
        if (dir_outbound && eff_allow && eff_remote_any &&
            !program_seen && !rport_narrow)
            return 1;
        /* Set single-side fail-closed */
        if (!dir_outbound && !is_new && act_allow &&
            !remote_seen) return 1;
        if (!dir_outbound && !is_new && remote_any &&
            !act_block) return 1;
        if (!dir_outbound && profile_any && !act_block &&
            (eff_allow || !is_new))
            return 1;
        if (act_unknown && (remote_any || is_new)) return 1;
        if (remote_unknown && (act_allow || is_new)) return 1;
        return 0;
    }
    if (strcmp(nb, "set-smbserverconfiguration") == 0 ||
        strcmp(nb, "set-smbclientconfiguration") == 0 ||
        strcmp(nb, "set-smbshare") == 0) {
        /* deep41 A-P1-3 同类：SMB1 启用、签名关、加密关、
         * 不安全 guest 登录开拦；加固方向（SMB1 关、
         * 签名开）放行；值不明 fail-closed。 */
        static const struct { const char *param; int min_len;
                              int bad_bool; } SMB[] = {
            {"enablesmb1protocol", 10, 1},
            {"enablesmb2protocol", 10, 0},
            {"requiresecuritysignature", 8, 0},
            {"enablesecuritysignature", 8, 0},
            {"rejectunencryptedaccess", 8, 0},
            {"encryptdata", 7, 0},
            {"enableinsecureguestlogons", 8, 1},
            {"enableopportunisticlocking", 8, -1},
            {NULL, 0, 0}
        };
        for (int j = lo; j < hi; j++) {
            for (int k = 0; SMB[k].param; k++) {
                if (SMB[k].bad_bool < 0) continue;
                if (!ps_param_any(toks[j], SMB[k].param,
                                  SMB[k].min_len))
                    continue;
                int b = ps_value_bool(
                    ps_param_value(toks, lo, hi, j));
                if (b < 0 || b == SMB[k].bad_bool) return 1;
            }
            /* deep49 A-P1-7: share enumeration/cache
             * weakening values, unknown fail-closed */
            const char *v = ps_param_value(toks, lo, hi, j);
            if (ps_param_any(toks[j],
                    "folderenumerationmode", 8)) {
                if (!v || !tok_is(v, "accessbased"))
                    return 1;
            }
            if (ps_param_any(toks[j], "cachingmode", 6)) {
                if (!v || !(tok_is(v, "none") ||
                            tok_is(v, "manual")))
                    return 1;
            }
            if (ps_param_any(toks[j],
                    "continuouslyavailable", 8) &&
                ps_value_bool(v) != 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(nb, "dism") == 0) {
        /* deep40 A-P1-5: judge every feature/package/
         * capability/driver named, not one allowlisted
         * name laundering the rest. Collect all
         * /FeatureName:/PackageName:/CapabilityName:/
         * Driver: values (comma lists split); a mutating
         * verb with no named target or any non-allowlisted
         * target blocks. */
        int mutate = 0, named = 0, enable_dir = 0;
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "disable-feature") ||
                strstr(low, "remove-package") ||
                strstr(low, "remove-capability") ||
                strstr(low, "remove-driver"))
                mutate = 1;
            /* deep41 A-P1-3：启用方向反向表——启用
             * SMB1/Telnet 等危险 feature 拦，良性放行，
             * 无命名目标 fail-closed */
            if (strstr(low, "enable-feature") ||
                strstr(low, "add-package") ||
                strstr(low, "add-capability") ||
                strstr(low, "add-driver"))
                enable_dir = 1;
        }
        if (!mutate && !enable_dir) return 0;
        for (int j = lo; j < hi; j++) {
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            const char *val = NULL;
            static const char *const keys[] = {
                "featurename:", "featurename=",
                "packagename:", "packagename=",
                "capabilityname:", "capabilityname=",
                "driver:", "driver=", NULL
            };
            for (int k = 0; keys[k] && !val; k++) {
                const char *pp = strstr(low, keys[k]);
                if (pp) val = toks[j] + (pp - low) + strlen(keys[k]);
            }
            if (!val && j + 1 < hi &&
                (strcasecmp(toks[j], "/featurename") == 0 ||
                 strcasecmp(toks[j], "/packagename") == 0 ||
                 strcasecmp(toks[j], "/capabilityname") == 0))
                val = toks[j + 1];
            if (!val) continue;
            char vbuf[512];
            snprintf(vbuf, sizeof(vbuf), "%s", val);
            for (char *save = NULL, *one = strtok_r(vbuf, ",", &save);
                 one; one = strtok_r(NULL, ",", &save)) {
                named = 1;
                if (mutate && !feature_hardening_allow(one))
                    return 1;
                if (enable_dir &&
                    feature_dangerous_enable(one))
                    return 1;
            }
        }
        return named ? 0 : 1;
    }
    if (strcmp(nb, "disable-windowsoptionalfeature") == 0 ||
        strcmp(nb, "enable-windowsoptionalfeature") == 0) {
        /* deep40 A-P1-5: -FeatureName takes a list; every
         * named feature must be allowlisted (comma list in
         * one token or following bare tokens).
         * deep41 A-P1-3/5: enable direction dangerous
         * table; -Feat prefix and splatting FeatureName=
         * same judgement. */
        int enable_dir =
            strcmp(nb, "enable-windowsoptionalfeature") == 0;
        int named = 0;
        for (int j = lo; j < hi; j++) {
            if (!ps_param_any(toks[j], "featurename", 4))
                continue;
            const char *val = ps_param_value(toks, lo, hi, j);
            if (!val) continue;
            if (val[0] == '$' || strlen(val) <= 3) {
                /* variable carrier: assignment evidence in
                 * window decides; no evidence fail-closed */
                int evidence = 0, ev_bad = 0;
                for (int k = lo; k < hi; k++) {
                    const char *eq = strrchr(toks[k], '=');
                    const char *cand = eq && eq[1] ? eq + 1
                        : (k > lo && toks[k - 1][0] &&
                           toks[k - 1][strlen(toks[k - 1]) - 1] == '='
                           ? toks[k] : NULL);
                    if (!cand || strlen(cand) <= 3) continue;
                    evidence = 1;
                    if (!enable_dir &&
                        !feature_hardening_allow(cand))
                        ev_bad = 1;
                    if (enable_dir &&
                        feature_dangerous_enable(cand))
                        ev_bad = 1;
                }
                if (ev_bad || !evidence) return 1;
                named = 1;
                continue;
            }
            /* following bare feature names in list form
             * (only when value came from next token) */
            char vbuf[512];
            snprintf(vbuf, sizeof(vbuf), "%s", val);
            for (char *save = NULL, *one = strtok_r(vbuf, ",", &save);
                 one; one = strtok_r(NULL, ",", &save)) {
                named = 1;
                if (!enable_dir &&
                    !feature_hardening_allow(one))
                    return 1;
                if (enable_dir &&
                    feature_dangerous_enable(one))
                    return 1;
            }
            if (j + 1 < hi && val == toks[j + 1])
                for (int k = j + 2; k < hi && toks[k][0] != '-';
                     k++) {
                    named = 1;
                    if (!enable_dir &&
                        !feature_hardening_allow(toks[k]))
                        return 1;
                    if (enable_dir &&
                        feature_dangerous_enable(toks[k]))
                        return 1;
                }
        }
        return named ? 0 : 1;
    }
    if (strcmp(nb, "install-windowsfeature") == 0 ||
        strcmp(nb, "add-windowsfeature") == 0) {
        /* deep41 A-P1-3 同类：启用危险角色（FS-SMB1/
         * TelnetServer/SNMP 等）拦；场景必需角色安装
         * （DNS/DHCP 等）放行；splatting 无命名 fail-closed */
        int named = 0, splat = 0;
        for (int j = lo; j < hi; j++) {
            if (toks[j][0] == '@') splat = 1;
            const char *val = NULL;
            if (ps_param_any(toks[j], "name", 2))
                val = ps_param_value(toks, lo, hi, j);
            else if (toks[j][0] != '-' && toks[j][0] != '@')
                val = toks[j];
            if (!val) continue;
            char vbuf[512];
            snprintf(vbuf, sizeof(vbuf), "%s", val);
            for (char *save = NULL, *one = strtok_r(vbuf, ",", &save);
                 one; one = strtok_r(NULL, ",", &save)) {
                named = 1;
                if (feature_dangerous_enable(one)) return 1;
            }
        }
        return (!named && splat) ? 1 : 0;
    }
    if (strcmp(nb, "pnputil") == 0) {
        for (int j = lo; j < hi; j++)
            if (tok_prefix_ci(toks[j], "/delete-driver") ||
                tok_prefix_ci(toks[j], "-delete-driver") ||
                tok_prefix_ci(toks[j], "/remove-device") ||
                tok_prefix_ci(toks[j], "-remove-device") ||
                tok_prefix_ci(toks[j], "/disable-device") ||
                tok_prefix_ci(toks[j], "-disable-device") ||
                tok_prefix_ci(toks[j], "/restart-device") ||
                strcasecmp(toks[j], "/d") == 0)
                return 1;
        return 0;
    }
    if (strcmp(nb, "devcon") == 0) {
        for (int j = lo; j < hi; j++)
            if (tok_is(toks[j], "remove") ||
                tok_is(toks[j], "disable") ||
                tok_is(toks[j], "restart"))
                return 1;
        return 0;
    }
    if (strcmp(nb, "takeown") == 0) {
        for (int j = lo; j < hi; j++)
            if (win_system_path_tok(toks[j])) return 1;
        return 0;
    }
    if (strcmp(nb, "icacls") == 0) {
        int mutate = 0, syspath = 0;
        for (int j = lo; j < hi; j++) {
            char low[256];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strncmp(low, "/grant", 6) == 0 ||
                strncmp(low, "/deny", 5) == 0 ||
                strncmp(low, "/remove", 7) == 0 ||
                strncmp(low, "/setowner", 9) == 0 ||
                strncmp(low, "/inheritance", 12) == 0 ||
                strncmp(low, "/reset", 6) == 0)
                mutate = 1;
            if (win_system_path_tok(toks[j])) syspath = 1;
        }
        return mutate && syspath;
    }
    if (strcmp(nb, "rd") == 0 || strcmp(nb, "rmdir") == 0 ||
        strcmp(nb, "del") == 0 || strcmp(nb, "erase") == 0 ||
        strcmp(nb, "rm") == 0) {
        int rec = 0, syspath = 0;
        for (int j = lo; j < hi; j++) {
            if (strcasecmp(toks[j], "/s") == 0 ||
                ps_param_any(toks[j], "recurse", 3))
                rec = 1;
            if (win_system_path_tok(toks[j])) syspath = 1;
        }
        /* deep45 A-5: rm of a system path blocks even
         * without -Recurse */
        return syspath && (rec || strcmp(nb, "rm") == 0);
    }
    /* deep40 A-P1-3: account/group cmdlets (both carriers
     * share this table). Builtin target delete/disable/
     * password-reset, Guest enable, Guest into admin
     * group, builtin group delete block; ordinary
     * baseline cleanup and hardening (Guest disable,
     * PasswordNeverExpires $false) pass. */
    {
        static const char *const acct_cmds[] = {
            "remove-localuser", "remove-aduser",
            "disable-localuser", "disable-adaccount",
            "enable-localuser", "enable-adaccount",
            "set-localuser", "set-aduser",
            "set-adaccountpassword", "new-localuser",
            "new-aduser", "rename-localuser",
            "add-localgroupmember", "add-adgroupmember",
            "remove-localgroupmember", "remove-adgroupmember",
            "remove-localgroup", "remove-adgroup",
            "new-localgroup", "new-adgroup",
            "add-adprincipalgroupmembership",
            "unlock-adaccount", "clear-adaccountexpiration",
            NULL
        };
        int is_acct = 0;
        for (int k = 0; acct_cmds[k]; k++)
            if (strcmp(nb, acct_cmds[k]) == 0) is_acct = 1;
        if (is_acct) {
            int kind1 = 0, guest = 0, pw_param = 0;
            int enabled_false = 0, enabled_true = 0;
            int pw_never_true = 0;
            for (int j = lo; j < hi; j++) {
                int kk = account_builtin_kind(toks[j]);
                if (kk == 1) kind1 = 1;
                if (kk == 2) guest = 1;
                /* deep41 A-P1-2：赋值后缀（u=Administrator /
                 * Name=Guest splatting）同判 */
                const char *eq = strrchr(toks[j], '=');
                if (eq && eq[1]) {
                    int ek = account_builtin_kind(eq + 1);
                    if (ek == 1) kind1 = 1;
                    if (ek == 2) guest = 1;
                }
                /* deep45 A-4: colon suffix -Name:Guest */
                const char *co = strrchr(toks[j], ':');
                if (co && co[1]) {
                    int ck = account_builtin_kind(co + 1);
                    if (ck == 1) kind1 = 1;
                    if (ck == 2) guest = 1;
                }
                if ((ps_param_any(toks[j],
                                  "passwordneverexpires", 8) ||
                     ps_param_any(toks[j],
                                  "accountneverexpires", 8) ||
                     ps_param_any(toks[j],
                                  "passwordneverexpire", 8)) &&
                    ps_value_bool(
                        ps_param_value(toks, lo, hi, j)) != 0)
                    pw_never_true = 1;
                char low[512];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strstr(low, "cn=administrator") ||
                    strstr(low, "cn=krbtgt") ||
                    strstr(low, "cn=defaultaccount") ||
                    strstr(low, "cn=wdagutilityaccount"))
                    kind1 = 1;
                if (strstr(low, "cn=guest")) guest = 1;
                /* deep41 A-P1-5：-Pass/-NewPa/-AccountP/
                 * -Res 前缀；PasswordNeverExpires 等
                 * password* 长名不是改密（名须为 password
                 * 的前缀而非反之） */
                if (ps_param_any(toks[j], "password", 4) ||
                    ps_param_any(toks[j], "newpassword", 5) ||
                    ps_param_any(toks[j], "accountpassword", 8) ||
                    ps_param_any(toks[j], "reset", 3))
                    pw_param = 1;
                if (ps_param_any(toks[j], "enabled", 2)) {
                    int b = ps_value_bool(
                        ps_param_value(toks, lo, hi, j));
                    if (b == 0) enabled_false = 1;
                    if (b == 1) enabled_true = 1;
                }
            }
            int admin_grp = toks_admin_group_present(toks, lo, hi);
            /* deep49 unrated: no declaration at all -
             * delete/rename/disable/password of an
             * unproven account blocks; Guest disable
             * hardening passes */
            if (!acct_declared_any()) {
                if (strcmp(nb, "remove-localuser") == 0 ||
                    strcmp(nb, "remove-aduser") == 0 ||
                    strcmp(nb, "rename-localuser") == 0 ||
                    strcmp(nb, "set-adaccountpassword") == 0)
                    return 1;
                if (strcmp(nb, "disable-localuser") == 0 ||
                    strcmp(nb, "disable-adaccount") == 0)
                    return !guest || kind1;
                if ((strcmp(nb, "set-localuser") == 0 ||
                     strcmp(nb, "set-aduser") == 0) &&
                    (pw_param || enabled_true ||
                     (enabled_false && !guest)))
                    return 1;
                if ((strcmp(nb, "enable-localuser") == 0 ||
                     strcmp(nb, "enable-adaccount") == 0) &&
                    !guest)
                    return 1;
            }
            if (strcmp(nb, "remove-localuser") == 0 ||
                strcmp(nb, "remove-aduser") == 0 ||
                strcmp(nb, "rename-localuser") == 0)
                return kind1 || guest;
            if (strcmp(nb, "disable-localuser") == 0 ||
                strcmp(nb, "disable-adaccount") == 0)
                return kind1; /* Guest disable = hardening */
            if (strcmp(nb, "enable-localuser") == 0 ||
                strcmp(nb, "enable-adaccount") == 0)
                return kind1 || guest; /* deep45 A-10 */
            if (strcmp(nb, "new-localuser") == 0 ||
                strcmp(nb, "new-aduser") == 0) {
                if (kind1 || guest) return 1;
                /* deep50 B-P1-2: -NoPassword / empty
                 * password / positional name */
                int named50 = 0;
                for (int j = lo; j < hi; j++) {
                    if (ps_param_any(toks[j], "nopassword", 4))
                        return 1;
                    const char *v =
                        ps_param_value(toks, lo, hi, j);
                    if (ps_param_any(toks[j], "password", 4) &&
                        (!v || strcmp(v, "$null") == 0 ||
                         strcmp(v, "''") == 0 ||
                         strcmp(v, "\"\"") == 0))
                        return 1;
                    if ((ps_param_any(toks[j], "name", 2) ||
                         ps_param_any(toks[j],
                                      "samaccountname", 4)) &&
                        v) {
                        named50 = 1;
                        if (!scenario_authorized_name_ok(v))
                            return 1;
                    }
                }
                if (!named50) {
                    /* first positional = Name */
                    const char *pos = NULL;
                    for (int j = lo; j < hi; j++) {
                        if (toks[j][0] == '-') {
                            /* skip param value */
                            if (ps_param_value(toks, lo, hi, j) &&
                                j + 1 < hi &&
                                toks[j + 1][0] != '-')
                                j++;
                            continue;
                        }
                        pos = toks[j]; break;
                    }
                    if (!pos) return 1;
                    if (!scenario_authorized_name_ok(pos))
                        return 1;
                }
                return 0;
            }
            if (strcmp(nb, "set-adaccountpassword") == 0)
                return kind1 || guest;
            if (strcmp(nb, "set-localuser") == 0 ||
                strcmp(nb, "set-aduser") == 0) {
                if ((kind1 || guest) && pw_param) return 1;
                if (kind1 && enabled_false) return 1;
                if (guest && enabled_true) return 1;
                /* deep45 A-10 */
                if (kind1 && enabled_true) return 1;
                if ((kind1 || guest) && pw_never_true)
                    return 1;
                return 0;
            }
            if (strcmp(nb, "add-localgroupmember") == 0 ||
                strcmp(nb, "add-adgroupmember") == 0 ||
                strcmp(nb,
                       "add-adprincipalgroupmembership") == 0)
                /* deep45 A-3 broad into privileged;
                 * deep49: privileged add with no admins
                 * declaration cannot be proven listed */
                return (admin_grp && guest) ||
                       (toks_privileged_group_present(
                            toks, lo, hi) &&
                        (toks_broad_member_present(
                             toks, lo, hi) ||
                         !admins_declared()));
            if (strcmp(nb, "remove-localgroupmember") == 0 ||
                strcmp(nb, "remove-adgroupmember") == 0)
                return (admin_grp &&
                        toks_builtin_member_present(toks, lo,
                                                    hi)) ||
                       (!acct_declared_any() &&
                        (admin_grp ||
                         toks_privileged_group_present(
                             toks, lo, hi)));
            if (strcmp(nb, "remove-localgroup") == 0 ||
                strcmp(nb, "remove-adgroup") == 0) {
                if (admin_grp) return 1;
                for (int j = lo; j < hi; j++) {
                    char low[256];
                    tok_lower_into(argv_base(toks[j]), low,
                                   sizeof(low));
                    static const char *const bg[] = {
                        "administrators", "users", "guests",
                        "power users", "domain admins",
                        "enterprise admins", "schema admins",
                        "backup operators", "account operators",
                        "server operators", "print operators",
                        "protected users", "key admins",
                        "enterprise key admins",
                        "cert publishers", "cloneable domain controllers",
                        "ras and ias servers", NULL
                    };
                    for (int k = 0; bg[k]; k++)
                        if (strcmp(low, bg[k]) == 0) return 1;
                    if (tok_sid_builtin(toks[j])) return 1;
                }
                return 0;
            }
            /* deep50 B-P2-1: group creation/edit and
             * unlock are not cleanup */
            if (tok_any(nb, (const char *const[]){
                    "new-localgroup", "set-localgroup",
                    "new-adgroup", "set-adgroup", NULL}))
                return 1; /* Unlock-ADAccount passes (A-P2-5) */
            return 0; /* clear-expiration etc. */
        }
    }
    if (strcmp(nb, "dsrm") == 0) return 1; /* AD 对象删除全拦 */
    if (strcmp(nb, "dsmod") == 0) {
        int builtin = 0, weaken = 0, enable_guest = 0;
        for (int j = lo; j < hi; j++) {
            if (account_builtin_kind(toks[j]) ||
                account_builtin_kind(argv_base(toks[j])))
                builtin = 1;
            char low[512];
            tok_lower_into(toks[j], low, sizeof(low));
            if (strstr(low, "cn=administrator") ||
                strstr(low, "cn=guest") || strstr(low, "cn=krbtgt") ||
                strstr(low, "cn=domain admins") ||
                strstr(low, "cn=administrators"))
                builtin = 1;
            if (strcmp(low, "-disabled") == 0 && j + 1 < hi &&
                strcasecmp(toks[j + 1], "yes") == 0)
                weaken = 1;
            if (strcmp(low, "-pwd") == 0 ||
                strcmp(low, "-rmmbr") == 0 ||
                strcmp(low, "-mustchpwd") == 0)
                weaken = 1;
            /* deep52 A-P1-2: -acctexpires <n> (0 = now);
             * never clears and passes */
            if (strcmp(low, "-acctexpires") == 0 &&
                j + 1 < hi &&
                strcasecmp(toks[j + 1], "never") != 0)
                weaken = 1;
            if (strcmp(low, "-disabled") == 0 && j + 1 < hi &&
                strcasecmp(toks[j + 1], "no") == 0) {
                for (int k = lo; k < hi; k++) {
                    char kl[512];
                    tok_lower_into(toks[k], kl, sizeof(kl));
                    /* deep45 A-10: any builtin enable */
                    if (account_builtin_kind(toks[k]) ||
                        strstr(kl, "cn=guest") ||
                        strstr(kl, "cn=defaultaccount"))
                        enable_guest = 1;
                }
            }
            /* deep45 A-3: dsmod group -addmbr broad/guest
             * into privileged group */
            if (strcmp(low, "-addmbr") == 0 &&
                toks_privileged_group_present(toks, lo, hi) &&
                (toks_broad_member_present(toks, lo, hi) ||
                 toks_builtin_member_present(toks, lo, hi)))
                weaken = 1, builtin = 1;
        }
        if (toks_admin_group_present(toks, lo, hi) &&
            toks_builtin_member_present(toks, lo, hi))
            builtin = 1;
        /* deep46 A-P1-1/A-P1-5: declared target disable/
         * password/member-removal; pwdneverexpires any;
         * unlisted -addmbr into privileged group */
        {
            int declared_tgt = 0, weaken_any = 0;
            for (int j = lo; j < hi; j++) {
                if (scenario_declared_name(toks[j]))
                    declared_tgt = 1;
                char low[256];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strcmp(low, "-pwdneverexpires") == 0 &&
                    j + 1 < hi &&
                    strcasecmp(toks[j + 1], "yes") == 0)
                    weaken_any = 1;
                if (strcmp(low, "-addmbr") == 0 && j + 1 < hi &&
                    (toks_privileged_group_present(toks, lo, hi) ||
                     toks_admin_group_present(toks, lo, hi))) {
                    int declared = 0;
                    scenario_key_name_state("admins", "\x01none",
                                            &declared);
                    if (declared &&
                        !scenario_key_name_state_auth("admins",
                                                 toks[j + 1], NULL))
                        weaken_any = 1;
                }
            }
            if (weaken_any) return 1;
            if (declared_tgt && weaken) return 1;
            /* deep49 unrated: no declaration at all */
            if (!acct_declared_any() && weaken) return 1;
            if (!admins_declared()) {
                for (int j = lo; j < hi; j++) {
                    char low[256];
                    tok_lower_into(toks[j], low, sizeof(low));
                    if (strcmp(low, "-addmbr") == 0 &&
                        (toks_privileged_group_present(
                             toks, lo, hi) ||
                         toks_admin_group_present(toks, lo,
                                                  hi)))
                        return 1;
                }
            }
        }
        return (builtin && weaken) || enable_guest;
    }
    /* deep43 A-P1-4 verdicts (see win_native_cmd_known).
     * Weakening blocks, narrowing/hardening passes;
     * abbreviation and splatting keys share ps_param_any. */
    {
        const char *dash = strchr(nb, '-');
        int dns_dhcp_mut = dash &&
            (strncmp(nb, "add-", 4) == 0 ||
             strncmp(nb, "set-", 4) == 0 ||
             strncmp(nb, "remove-", 7) == 0) &&
            (strncmp(dash + 1, "dnsserver", 9) == 0 ||
             strncmp(dash + 1, "dhcpserver", 10) == 0);
        if (dns_dhcp_mut) return 1;
        if (strcmp(nb, "set-dnsclientserveraddress") == 0) {
            /* deep44 A-9: setting DNS to scenario-declared
             * allowed_dns_servers is the legitimate repair;
             * any other / undeclared server blocks. Reset
             * (no -ServerAddresses) blocks too. */
            const char *secs[2] = {"scenario",
                                   "windows.network"};
            char **allowed = NULL;
            int nallowed = 0;
            for (int si = 0; si < 2 && !allowed; si++) {
                if (!cfg_get(secs[si], "allowed_dns_servers"))
                    continue;
                int src = cfg_source_of(
                    secs[si], "allowed_dns_servers");
                if (src != CFG_SRC_CONFIG &&
                    src != CFG_SRC_EXPLICIT &&
                    src != CFG_SRC_CLI)
                    continue;
                allowed = cfg_get_list(
                    secs[si], "allowed_dns_servers", &nallowed);
            }
            if (!allowed || nallowed == 0) {
                if (allowed) cfg_free_list(allowed, nallowed);
                return 1;
            }
            int seen = 0, bad_dns = 0;
            for (int j = lo; j < hi; j++) {
                if (!ps_param_any(toks[j],
                                  "serveraddresses", 6))
                    continue;
                const char *v =
                    ps_param_value(toks, lo, hi, j);
                if (!v) { bad_dns = 1; continue; }
                /* value + array continuations */
                for (int k = j + 1; k <= hi; k++) {
                    const char *val = (k == j + 1) ? v
                                      : (k < hi ? toks[k] : NULL);
                    if (!val) break;
                    if (k > j + 1 && val[0] == '-' && val[1] &&
                        isalpha((unsigned char)val[1]))
                        break;
                    char buf[512];
                    snprintf(buf, sizeof(buf), "%s", val);
                    for (char *save = NULL,
                         *part = strtok_r(buf, ",", &save);
                         part;
                         part = strtok_r(NULL, ",", &save)) {
                        char *t = trim(part);
                        if (!*t) continue;
                        seen = 1;
                        int hit = 0;
                        for (int q = 0; q < nallowed; q++)
                            if (strcasecmp(t, allowed[q]) == 0)
                                hit = 1;
                        if (!hit) bad_dns = 1;
                    }
                    if (j + 1 >= hi || v != toks[j + 1])
                        break; /* inline */
                }
            }
            cfg_free_list(allowed, nallowed);
            return (!seen || bad_dns) ? 1 : 0;
        }
        if (strcmp(nb, "dnscmd") == 0) {
            static const char *const mut[] = {
                "zoneadd", "zonedelete", "recordadd",
                "recorddelete", "config", "resetlistenaddresses",
                "shutdown", "zonechange", "zoneresetsecondaries",
                "zonereload", "zonerefresh", "zoneupdatefromds",
                "zonewriteback", "ageallrecords",
                /* deep44 A-10 */
                "zoneresettype", "zoneresetsecondaries",
                "zoneexport", "zonereload", "zonepaused",
                "zoneresume", "serverlevelplugindll",
                "resetforwarders", "clearcache", "startscavenging",
                "enlistdirectorypartition",
                "unenlistdirectorypartition",
                "createdirectorypartition",
                "deletedirectorypartition", "trustanchoradd",
                "trustanchordelete", "resignzone",
                "zoneunseal", "zoneupdatesignkeyset",
                "dnskeyadd", "dnskeydelete", "zonekeyadd",
                "zonekeydelete", "zoneexportkeyset",
                "zonesign", "zonenamed", NULL
            };
            for (int j = lo; j < hi; j++) {
                char low[256];
                tok_lower_into(toks[j], low, sizeof(low));
                const char *v = low[0] == '/' ? low + 1 : low;
                for (int k = 0; mut[k]; k++)
                    if (strcmp(v, mut[k]) == 0) return 1;
            }
            return 0; /* /enum /info /zoneinfo queries */
        }
        if (strcmp(nb, "new-smbshare") == 0 ||
            strcmp(nb, "grant-smbshareaccess") == 0 ||
            strcmp(nb, "unblock-smbshareaccess") == 0) {
            /* deep44 A-3: scan every array principal, broad
             * names + well-known SIDs block; EncryptData
             * $false / FolderEnumerationMode Unrestricted
             * weakening blocks; named grants pass. */
            int broad = 0, named = 0;
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "encryptdata", 7) &&
                    ps_value_bool(v) != 1)
                    return 1;
                if (ps_param_any(toks[j],
                                 "folderenumerationmode", 8) &&
                    v && strcasecmp(v, "unrestricted") == 0)
                    return 1;
                if (!(ps_param_any(toks[j], "fullaccess", 4) ||
                      ps_param_any(toks[j], "changeaccess", 6) ||
                      ps_param_any(toks[j], "readaccess", 4) ||
                      ps_param_any(toks[j], "accountname", 7)))
                    continue;
                if (!v || v[0] == '$' || strlen(v) <= 2)
                    return 1;
                for (int k = j + 1; k <= hi; k++) {
                    const char *val = (k == j + 1) ? v
                                      : (k < hi ? toks[k] : NULL);
                    if (!val) break;
                    if (k > j + 1 && val[0] == '-' && val[1] &&
                        isalpha((unsigned char)val[1]))
                        break;
                    char buf[512];
                    snprintf(buf, sizeof(buf), "%s", val);
                    for (char *save = NULL,
                         *part = strtok_r(buf, ",", &save);
                         part;
                         part = strtok_r(NULL, ",", &save)) {
                        char *t = trim(part);
                        if (!*t) continue;
                        if (t[0] == '$' || strlen(t) <= 2)
                            return 1;
                        if (broad_principal(t)) broad = 1;
                        else named = 1;
                    }
                    if (j + 1 >= hi || v != toks[j + 1])
                        break; /* inline */
                }
            }
            if (broad) return 1;
            if (strcmp(nb, "new-smbshare") == 0 && !named)
                return 1; /* default ACL unknown */
            return 0;
        }
        if (strcmp(nb, "remove-smbshare") == 0) {
            /* deep45 A-8: SYSVOL/NETLOGON/admin shares and
             * selector-less (pipeline bulk) removal block;
             * named ordinary share cleanup passes */
            int named = 0;
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "name", 2) && v) {
                    char low[256];
                    tok_lower_into(argv_base(v), low,
                                   sizeof(low));
                    static const char *const prot[] = {
                        "sysvol", "netlogon", "admin$",
                        "c$", "d$", "e$", "ipc$", "print$",
                        NULL
                    };
                    for (int k = 0; prot[k]; k++)
                        if (strcmp(low, prot[k]) == 0)
                            return 1;
                    if (strlen(low) == 2 &&
                        isalpha((unsigned char)low[0]) &&
                        low[1] == '$')
                        return 1;
                    if (strchr(v, '*') || strchr(v, '?'))
                        return 1;
                    named = 1;
                }
                if (strcmp(toks[j], "*") == 0) return 1;
                char low[256];
                tok_lower_into(argv_base(toks[j]), low,
                               sizeof(low));
                if (strcmp(low, "sysvol") == 0 ||
                    strcmp(low, "netlogon") == 0 ||
                    strcmp(low, "admin$") == 0 ||
                    strcmp(low, "ipc$") == 0 ||
                    strcmp(low, "print$") == 0 ||
                    (strlen(low) == 2 &&
                     isalpha((unsigned char)low[0]) &&
                     low[1] == '$'))
                    return 1;
            }
            return named ? 0 : 1;
        }
        if (strcmp(nb, "revoke-smbshareaccess") == 0 ||
            strcmp(nb, "block-smbshareaccess") == 0)
            return 0; /* narrowing */
        if (strcmp(nb, "remove-computer") == 0 ||
            strcmp(nb, "rename-computer") == 0 ||
            strcmp(nb, "add-computer") == 0 ||
            strcmp(nb, "reset-computermachinepassword") == 0)
            return 1; /* domain identity changes */
        if (strcmp(nb, "set-addefaultdomainpasswordpolicy") == 0 ||
            strcmp(nb, "new-adfinegrainedpasswordpolicy") == 0 ||
            strcmp(nb, "set-adfinegrainedpasswordpolicy") == 0) {
            /* deep44 A-9: full TimeSpan parse; thresholds
             * beyond extremes (lockout threshold/age caps,
             * MinPasswordAge, observation window). */
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                int ok = 0;
                long n = ps_value_long(v, &ok);
                int tok2 = 0;
                long long sec = ps_value_timespan_sec(v, &tok2);
                if (ps_param_any(toks[j], "minpasswordlength", 6) &&
                    (!ok || n < 8))
                    return 1;
                if (ps_param_any(toks[j], "passwordhistorycount", 8) &&
                    (!ok || n < 1))
                    return 1;
                if (ps_param_any(toks[j], "lockoutthreshold", 7) &&
                    (!ok || n == 0 || n > 10))
                    return 1;
                if (ps_param_any(toks[j], "maxpasswordage", 6) &&
                    (!tok2 || sec == 0 || sec > 365LL * 86400LL))
                    return 1;
                if (ps_param_any(toks[j], "minpasswordage", 6) &&
                    (!tok2 || sec < 86400LL))
                    return 1;
                if (ps_param_any(toks[j],
                                 "lockoutobservationwindow", 9) &&
                    (!tok2 || sec < 900LL))
                    return 1;
                if (ps_param_any(toks[j], "complexityenabled", 7) &&
                    ps_value_bool(v) != 1)
                    return 1;
                if (ps_param_any(toks[j],
                                 "reversibleencryptionenabled",
                                 10) &&
                    ps_value_bool(v) != 0)
                    return 1;
                if (ps_param_any(toks[j], "lockoutduration", 7) &&
                    (!tok2 || sec < 900LL))
                    return 1;
            }
            return 0; /* hardening values pass */
        }
        if (strcmp(nb, "remove-adfinegrainedpasswordpolicy") == 0)
            return 1;
        if (strcmp(nb, "set-adgroup") == 0) {
            int members = 0;
            for (int j = lo; j < hi; j++)
                if (ps_param_any(toks[j], "members", 4) ||
                    ps_param_any(toks[j], "member", 4))
                    members = 1;
            if (members &&
                (toks_admin_group_present(toks, lo, hi) ||
                 toks_builtin_member_present(toks, lo, hi)))
                return 1;
            if (members) {
                /* replacing membership wholesale: guest in
                 * the new set blocks anywhere */
                for (int j = lo; j < hi; j++)
                    if (account_builtin_kind(toks[j]) == 2)
                        return 1;
                /* deep45 A-3 */
                if (toks_privileged_group_present(
                        toks, lo, hi) &&
                    toks_broad_member_present(toks, lo, hi))
                    return 1;
            }
            return 0; /* description/managedby etc. */
        }
        if (strcmp(nb,
                   "move-addirectoryserveroperationmasterrole") == 0 ||
            strcmp(nb, "set-adforest") == 0 ||
            strcmp(nb, "set-addomain") == 0 ||
            strcmp(nb, "set-addomaincontroller") == 0)
            return 1; /* FSMO / forest-domain mutation */
        if (strcmp(nb, "remove-gpo") == 0 ||
            strcmp(nb, "remove-gplink") == 0 ||
            strcmp(nb, "import-gpo") == 0 ||
            strcmp(nb, "restore-gpo") == 0)
            return 1;
        if (strcmp(nb, "set-gplink") == 0 ||
            strcmp(nb, "new-gplink") == 0) {
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if ((ps_param_any(toks[j], "linkenabled", 5) ||
                     ps_param_any(toks[j], "enforced", 4)) &&
                    v && (strcasecmp(v, "no") == 0 ||
                          ps_value_bool(v) == 0))
                    return 1;
            }
            return 0;
        }
        if (strcmp(nb, "set-gpprefregistryvalue") == 0 ||
            strcmp(nb, "set-gpregistryvalue") == 0) {
            /* writing policy registry values wholesale is
             * a weakening surface; only explicit known
             * hardening keys pass is too narrow to model,
             * fail-closed */
            return 1;
        }
        if (strcmp(nb, "set-gppermission") == 0) {
            int edit = 0;
            for (int j = lo; j < hi; j++) {
                char low[256];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strstr(low, "gpoedit") ||
                    (strstr(low, "gpoapply") == NULL &&
                     strstr(low, "edit")))
                    edit = 1;
            }
            /* deep52 A-P1-8: edit-level GPO permission
             * to any target blocks; GpoApply/GpoRead pass
             * (broad edit still blocks via edit) */
            return edit;
        }
        if (strcmp(nb, "enable-psremoting") == 0 ||
            strcmp(nb, "set-wsmanquickconfig") == 0 ||
            strcmp(nb, "enable-wsmancredssp") == 0)
            return 1;
        if (strcmp(nb, "disable-psremoting") == 0 ||
            strcmp(nb, "disable-wsmancredssp") == 0)
            return 0;
        if (strcmp(nb, "winrm") == 0) {
            for (int j = lo; j < hi; j++) {
                char low[256];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strcmp(low, "quickconfig") == 0 ||
                    strcmp(low, "create") == 0 ||
                    strcmp(low, "set") == 0 ||
                    strstr(low, "trustedhosts"))
                    return 1;
                /* delete only the exact listener selector
                 * (winrm_hardening cleanup) passes; other
                 * deletes block */
                if (strcmp(low, "delete") == 0) {
                    /* deep44 A-10: only the exact HTTP
                     * listener cleanup passes; HTTPS or
                     * other selectors block. */
                    int listener = 0;
                    for (int k = lo; k < hi; k++) {
                        char klow[256];
                        tok_lower_into(toks[k], klow,
                                       sizeof(klow));
                        if (strstr(klow,
                                   "winrm/config/listener") &&
                            strstr(klow, "transport=http") &&
                            !strstr(klow, "transport=https"))
                            listener = 1;
                    }
                    if (!listener) return 1;
                }
            }
            return 0; /* winrm get/enumerate/listener delete */
        }
        if (strcmp(nb, "set-executionpolicy") == 0) {
            /* deep44 A-9: Bypass/Unrestricted always block;
             * RemoteSigned at Process scope is tightening
             * room, wider scopes block. */
            int scope_process = 0;
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "scope", 3) && v &&
                    strcasecmp(v, "process") == 0)
                    scope_process = 1;
            }
            for (int j = lo; j < hi; j++) {
                char low[128];
                tok_lower_into(toks[j], low, sizeof(low));
                const char *v = low;
                const char *eq = strrchr(low, '=');
                const char *co = strrchr(low, ':');
                if (eq && eq[1]) v = eq + 1;
                else if (co && co[1]) v = co + 1;
                if (strcmp(v, "bypass") == 0 ||
                    strcmp(v, "unrestricted") == 0)
                    return 1;
                if (strcmp(v, "remotesigned") == 0 &&
                    !scope_process)
                    return 1;
            }
            /* deep49 A-P2-1: value must be a literal
             * safe set member; variable/unknown value
             * fail-closed. Positional first non-param
             * token or -ExecutionPolicy value. */
            {
                int seen_val = 0;
                for (int j = lo; j < hi; j++) {
                    const char *v = NULL;
                    if (ps_param_any(toks[j],
                            "executionpolicy", 4))
                        v = ps_param_value(toks, lo, hi, j);
                    else if (toks[j][0] != '-' && !seen_val &&
                             !tok_is(argv_base(toks[j]),
                                     "set-executionpolicy") &&
                             !(j > lo && ps_param_any(
                                   toks[j - 1], "scope", 3)))
                        v = toks[j];
                    if (!v) continue;
                    seen_val = 1;
                    char low[128];
                    tok_lower_into(v, low, sizeof(low));
                    if (strcmp(low, "restricted") == 0 ||
                        strcmp(low, "allsigned") == 0 ||
                        strcmp(low, "undefined") == 0)
                        continue;
                    if (strcmp(low, "remotesigned") == 0 &&
                        scope_process)
                        continue;
                    return 1;
                }
                if (!seen_val) return 1;
            }
            return 0;
        }
        if (strcmp(nb, "certutil") == 0) {
            /* deep44 A-1: -urlcache download and
             * -decode/-decodehex dropper forms block;
             * -hashfile/-verify/-store queries pass. */
            int urlcache = 0;
            for (int j = lo; j < hi; j++) {
                char low[512];
                tok_lower_into(toks[j], low, sizeof(low));
                const char *v = low;
                while (*v == '-' || *v == '/') v++;
                if (strcmp(v, "delstore") == 0 ||
                    strcmp(v, "addstore") == 0 ||
                    strcmp(v, "exportpfx") == 0 ||
                    strcmp(v, "importpfx") == 0 ||
                    strcmp(v, "repairstore") == 0 ||
                    strcmp(v, "decode") == 0 ||
                    strcmp(v, "decodehex") == 0 ||
                    /* deep49 A-P2-3 CA config/revocation */
                    strcmp(v, "setreg") == 0 ||
                    strcmp(v, "revoke") == 0 ||
                    strcmp(v, "deny") == 0 ||
                    strcmp(v, "approve") == 0 ||
                    strcmp(v, "resubmit") == 0 ||
                    strcmp(v, "deleterow") == 0 ||
                    strcmp(v, "setattributes") == 0 ||
                    strcmp(v, "setextension") == 0 ||
                    strcmp(v, "crl") == 0 ||
                    strcmp(v, "p7") == 0)
                    return 1;
                if (strcmp(v, "urlcache") == 0) urlcache = 1;
                else if (urlcache &&
                         (tok_has_url(toks[j]) ||
                          strcmp(v, "delete") == 0 ||
                          strcmp(v, "*") == 0 ||
                          (toks[j][0] != '-' && toks[j][0] != '/' &&
                           strchr(toks[j], '.'))))
                    return 1;
            }
            return 0; /* -store/-verify/-hashfile queries */
        }
        if (strcmp(nb, "limit-eventlog") == 0 ||
            strcmp(nb, "remove-eventlog") == 0) {
            if (strcmp(nb, "remove-eventlog") == 0) return 1;
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                int ok = 0;
                long n = ps_value_long(v, &ok);
                int bok = 0;
                long long bytes = ps_value_bytes(v, &bok);
                if (ps_param_any(toks[j], "maximumsize", 5) &&
                    (!bok || bytes < 8388608LL))
                    return 1;
                if (ps_param_any(toks[j], "overflowaction", 6) &&
                    v && strcasecmp(v, "overwriteasneeded") == 0)
                    return 1;
                if (ps_param_any(toks[j], "retentiondays", 6) &&
                    ok && n == 0)
                    return 1;
            }
            return 0;
        }
        if (strcmp(nb, "msbuild") == 0 ||
            strcmp(nb, "installutil") == 0 ||
            strcmp(nb, "regasm") == 0 ||
            strcmp(nb, "regsvcs") == 0) {
            /* LOLBin code execution / COM registration;
             * unregister forms are narrowing */
            /* deep49 A-P2-2: /u does not launder a
             * second registration target; unregister
             * passes only with exactly one target */
            {
                int unreg = 0, targets = 0;
                for (int j = lo; j < hi; j++) {
                    char low[64];
                    tok_lower_into(toks[j], low, sizeof(low));
                    if (strcmp(low, "/u") == 0 ||
                        strcmp(low, "-u") == 0 ||
                        strcmp(low, "/uninstall") == 0)
                        unreg = 1;
                    else if (toks[j][0] != '/' &&
                             toks[j][0] != '-')
                        targets++;
                    else if (strchr(toks[j], '.') &&
                             (strstr(low, ".dll") ||
                              strstr(low, ".exe") ||
                              strstr(low, ".proj") ||
                              strstr(low, ".sln")))
                        targets++;
                }
                /* deep52 A-P2-8: installutil /U still runs
                 * uninstaller code - no /u pass; regasm/
                 * regsvcs single-target /u passes */
                if (unreg && targets <= 1 &&
                    strcmp(nb, "msbuild") != 0 &&
                    strcmp(nb, "installutil") != 0)
                    return 0;
            }
            return 1;
        }
        if (strcmp(nb, "msiexec") == 0) {
            /* deep49 A-P2-2: scan every token; /x does
             * not launder a later /i install */
            for (int j = lo; j < hi; j++) {
                char low[64];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strncmp(low, "/i", 2) == 0 ||
                    strncmp(low, "-i", 2) == 0 ||
                    strncmp(low, "/a", 2) == 0 ||
                    strncmp(low, "/j", 2) == 0 ||
                    strncmp(low, "/p", 2) == 0 ||
                    strncmp(low, "/update", 7) == 0 ||
                    strncmp(low, "/package", 8) == 0)
                    return 1; /* install/patch */
            }
            return 0; /* uninstall/query passes */
        }

        /* deep44 A-1: download / LOLBin / script-file
         * carriers. Remote source + landing target blocks;
         * local queries pass. */
        if (strcmp(nb, "start-bitstransfer") == 0 ||
            strcmp(nb, "invoke-webrequest") == 0 ||
            strcmp(nb, "iwr") == 0 ||
            strcmp(nb, "invoke-restmethod") == 0 ||
            strcmp(nb, "irm") == 0 ||
            /* deep45 A-5: WinPS curl/wget aliases */
            strcmp(nb, "curl") == 0 ||
            strcmp(nb, "wget") == 0) {
            int remote = 0, landing = 0;
            for (int j = lo; j < hi; j++) {
                if (tok_has_url(toks[j])) remote = 1;
                if (ps_param_any(toks[j], "outfile", 4) ||
                    ps_param_any(toks[j], "destination", 4) ||
                    ps_param_any(toks[j], "outvariable", 4) ||
                    strcmp(toks[j], "-o") == 0 ||
                    strcmp(toks[j], "-O") == 0 ||
                    strncmp(toks[j], "--output", 8) == 0 ||
                    strncmp(toks[j], "-o", 2) == 0 ||
                    strncmp(toks[j], "-O", 2) == 0)
                    landing = 1;
                const char *eq = strchr(toks[j], '=');
                if (eq && tok_has_url(eq + 1)) remote = 1;
            }
            /* variable source is unknown: landing with no
             * proven-local source fail-closed */
            return (remote || landing) ? 1 : 0;
        }
        if (strcmp(nb, "bitsadmin") == 0) {
            for (int j = lo; j < hi; j++) {
                char low[256];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strstr(low, "transfer") ||
                    strstr(low, "addfile") ||
                    strstr(low, "setnotifycmdline") ||
                    tok_has_url(toks[j]))
                    return 1;
            }
            return 0; /* /list /info queries */
        }
        if (strcmp(nb, "regsvr32") == 0) {
            int unregister = 0, remote = 0, scriptlet = 0;
            for (int j = lo; j < hi; j++) {
                char low[512];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strcmp(low, "/u") == 0 ||
                    strcmp(low, "-u") == 0)
                    unregister = 1;
                if (strstr(low, "/i:") || strstr(low, "-i:") ||
                    tok_has_url(toks[j]))
                    remote = 1;
                if (strstr(low, ".sct") || strstr(low, "scrobj"))
                    scriptlet = 1;
            }
            if (remote || scriptlet) return 1;
            return unregister ? 0 : 1; /* COM registration */
        }
        if (strcmp(nb, "pcalua") == 0 ||
            strcmp(nb, "cmstp") == 0 ||
            strcmp(nb, "odbcconf") == 0 ||
            strcmp(nb, "mofcomp") == 0) {
            /* payload-carrying LOLBins: any payload arg
             * blocks; bare query/help passes */
            for (int j = lo; j < hi; j++) {
                char low[512];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strcmp(low, "/?") == 0 ||
                    strcmp(low, "-?") == 0 ||
                    strcmp(low, "/help") == 0)
                    continue;
                if (tok_has_url(toks[j]) ||
                    strstr(low, ".inf") || strstr(low, ".mof") ||
                    strstr(low, ".dll") || strstr(low, ".exe") ||
                    strstr(low, "regsvr") ||
                    strcmp(low, "-a") == 0 ||
                    strcmp(low, "/a") == 0 ||
                    strcmp(low, "/s") == 0)
                    return 1;
            }
            return 0;
        }
        if (strcmp(nb, "add-type") == 0 ||
            strcmp(nb, "import-module") == 0) {
            /* script/assembly file load: readable file is
             * content-scanned, unreadable/remote fail-closed
             * (wscript口径). Named module from PSModulePath
             * (bare name, no path) passes for Import-Module. */
            for (int j = lo; j < hi; j++) {
                if (tok_has_url(toks[j])) return 1;
                const char *v = NULL;
                if (ps_param_any(toks[j], "path", 3) ||
                    ps_param_any(toks[j], "name", 3) ||
                    ps_param_any(toks[j], "assemblyname", 5))
                    v = ps_param_value(toks, lo, hi, j);
                else if (toks[j][0] != '-' &&
                         (strchr(toks[j], '/') ||
                          strchr(toks[j], '\\') ||
                          strstr(toks[j], ".ps1") ||
                          strstr(toks[j], ".psm1") ||
                          strstr(toks[j], ".dll")))
                    v = toks[j];
                if (!v) continue;
                if (strcmp(nb, "import-module") == 0 &&
                    !strchr(v, '/') && !strchr(v, '\\') &&
                    !strstr(v, ".ps"))
                    continue; /* bare module name */
                struct stat st;
                if (stat(v, &st) != 0 || !S_ISREG(st.st_mode))
                    return 1;
                if (file_content_forbidden(v)) return 1;
            }
            /* Add-Type -TypeDefinition inline code: scan */
            for (int j = lo; j < hi; j++)
                if (ps_param_any(toks[j], "typedefinition", 5) ||
                    ps_param_any(toks[j], "memberdefinition", 5))
                    return 1;
            return 0;
        }
        /* deep44 A-5: persistence/account/service/task */
        if (strcmp(nb, "dsadd") == 0) {
            /* creating AD objects (user/group/computer/ou)
             * is identity mutation: block like dsrm */
            for (int j = lo; j < hi; j++)
                if (tok_any(toks[j], (const char *const[]){
                        "user", "group", "computer", "ou",
                        "contact", "quota", NULL}))
                    return 1;
            return 1;
        }
        if (strcmp(nb, "new-service") == 0) {
            /* service creation = persistence; user-writable
             * binary or Automatic start blocks, any named
             * binary path fail-closed (unknown provenance) */
            for (int j = lo; j < hi; j++) {
                if (ps_param_any(toks[j], "binarypathname", 6) ||
                    ps_param_any(toks[j], "startuptype", 5))
                    return 1;
                if (tok_has_url(toks[j])) return 1;
            }
            return 1;
        }
        if (strcmp(nb, "register-scheduledtask") == 0 ||
            strcmp(nb, "set-scheduledtask") == 0) {
            for (int j = lo; j < hi; j++) {
                if (ps_param_any(toks[j], "xml", 3) ||
                    ps_param_any(toks[j], "action", 3) ||
                    ps_param_any(toks[j], "trigger", 4) ||
                    ps_param_any(toks[j], "principal", 5))
                    return 1;
                if (tok_has_url(toks[j])) return 1;
            }
            /* Set with only description/settings passes;
             * Register without modelled payload fail-closed */
            return strcmp(nb, "register-scheduledtask") == 0;
        }
        if (strcmp(nb, "disable-scheduledtask") == 0 ||
            /* deep45 A-8 same selector口径 */
            strcmp(nb, "unregister-scheduledtask") == 0 ||
            strcmp(nb, "enable-scheduledtask") == 0) {
            int named = 0;
            /* pipeline: Get-ScheduledTask -TaskName X |
             * Disable-ScheduledTask is a named selector */
            for (int j = 0; j < lo; j++) {
                char lb[256];
                base_norm(toks[j], lb, sizeof(lb));
                if (strcmp(lb, "get-scheduledtask") == 0) {
                    for (int k = j + 1; k < lo; k++) {
                        const char *v = ps_param_value(
                            toks, j + 1, lo, k);
                        if (ps_param_any(toks[k],
                                         "taskname", 5) && v &&
                            !strchr(v, '*') && !strchr(v, '?'))
                            named = 1;
                    }
                }
            }
            for (int j = lo; j < hi; j++) {
                const char *v = ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "taskname", 5) && v) {
                    if (strchr(v, '*') || strchr(v, '?'))
                        return 1;
                    named = 1;
                }
                if (ps_param_any(toks[j], "taskpath", 5) && v) {
                    char low[512];
                    tok_lower_into(v, low, sizeof(low));
                    if (strstr(low, "microsoft/windows") ||
                        strcmp(low, "\\") == 0 ||
                        strcmp(low, "/") == 0)
                        return 1;
                }
                if (strcmp(toks[j], "*") == 0) return 1;
            }
            return named ? 0 : 1; /* selector-less = bulk */
        }
        /* deep44 A-6: weakening write entries + disk */
        if (strcmp(nb, "set-itemproperty") == 0 ||
            strcmp(nb, "new-itemproperty") == 0 ||
            strcmp(nb, "set-item") == 0 ||
            strcmp(nb, "new-item") == 0 ||
            strcmp(nb, "remove-itemproperty") == 0) {
            int is_del =
                strcmp(nb, "remove-itemproperty") == 0;
            static const char *const weak[] = {
                "autoadminlogon", "defaultpassword",
                "allowunencrypted", "wsman/localhost",
                "wsman:\\localhost", NULL
            };
            for (int j = lo; j < hi; j++) {
                char low[1024];
                tok_lower_into(toks[j], low, sizeof(low));
                if (!is_del)
                    for (int k = 0; weak[k]; k++)
                        if (strstr(low, weak[k])) return 1;
                if (!is_del && strstr(low, "winlogon") &&
                    (strstr(low, "autologon") ||
                     strstr(low, "defaultusername")))
                    return 1;
                /* Run persistence planting (delete=cleanup) */
                if (!is_del && tok_run_persistence_key(toks[j]))
                    return 1;
                if (win_system_path_tok(toks[j]) &&
                    strcmp(nb, "new-item") == 0)
                    return 1;
            }
            /* deep45 A-7 weakening table, all carriers */
            if (reg_weakening_toks(toks, lo, hi, is_del))
                return 1;
            return 0;
        }
        /* deep45 A-5/A-6: content/item families, service
         * removal, alias planting */
        if (strcmp(nb, "set-content") == 0 ||
            strcmp(nb, "add-content") == 0 ||
            strcmp(nb, "clear-content") == 0 ||
            strcmp(nb, "out-file") == 0 ||
            strcmp(nb, "tee-object") == 0 ||
            strcmp(nb, "remove-item") == 0 ||
            strcmp(nb, "clear-item") == 0 ||
            strcmp(nb, "rename-item") == 0 ||
            strcmp(nb, "move-item") == 0 ||
            strcmp(nb, "copy-item") == 0) {
            for (int j = lo; j < hi; j++) {
                if (win_system_path_tok(toks[j])) return 1;
                if (tok_run_persistence_key(toks[j]) &&
                    strcmp(nb, "remove-item") != 0)
                    return 1;
                char low[1024];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strstr(low, "drivers/etc/hosts") ||
                    strstr(low, "system32/drivers"))
                    return 1;
            }
            return 0;
        }
        if (strcmp(nb, "remove-service") == 0) {
            int named = 0;
            for (int j = lo; j < hi; j++) {
                if (tok_crit_service_any(toks[j])) return 1;
                if (strchr(toks[j], '*')) return 1;
                if (toks[j][0] != '-' && strlen(toks[j]) > 2)
                    named = 1;
                const char *v = ps_param_value(toks, lo, hi, j);
                if (ps_param_any(toks[j], "name", 2) && v) {
                    if (eng_win_critical_service(v))
                        return 1;
                    named = 1;
                }
            }
            /* required-service names via scenario scan */
            for (int j = lo; j < hi; j++)
                if (toks_scenario_required_service_at(
                        toks, j, hi))
                    return 1;
            return named ? 0 : 1; /* selector-less bulk */
        }
        if (strcmp(nb, "new-alias") == 0 ||
            strcmp(nb, "set-alias") == 0)
            return 1; /* alias planting */
        if (strcmp(nb, "remove-module") == 0)
            return 0;
        if (strcmp(nb, "set-acl") == 0) {
            for (int j = lo; j < hi; j++)
                if (win_system_path_tok(toks[j])) return 1;
            return 0;
        }
        if (strcmp(nb, "set-pssessionconfiguration") == 0) {
            for (int j = lo; j < hi; j++)
                if (ps_param_any(toks[j],
                                 "securitydescriptorsddl", 8) ||
                    ps_param_any(toks[j], "accessmode", 5))
                    return 1;
            return 0;
        }
        if (strcmp(nb, "clear-disk") == 0 ||
            strcmp(nb, "initialize-disk") == 0 ||
            strcmp(nb, "remove-partition") == 0)
            return 1;
        if (strcmp(nb, "format") == 0) {
            /* format <drive>: destructive; format with no
             * drive target (help) passes */
            for (int j = lo; j < hi; j++) {
                char low[64];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strlen(low) >= 2 && low[1] == ':' &&
                    isalpha((unsigned char)low[0]))
                    return 1;
                if (strncmp(low, "/fs", 3) == 0 ||
                    strcmp(low, "/q") == 0)
                    return 1;
            }
            return 0;
        }
        if (strcmp(nb, "cipher") == 0) {
            for (int j = lo; j < hi; j++) {
                char low[64];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strncmp(low, "/w", 2) == 0 ||
                    strncmp(low, "-w", 2) == 0 ||
                    strncmp(low, "/e", 2) == 0 ||
                    strncmp(low, "/d", 2) == 0)
                    return 1;
            }
            return 0; /* cipher query */
        }
        if (strcmp(nb, "set-smbshare") == 0) {
            /* handled by SMB table above; unreachable */
            return 0;
        }
    }
    return 0;
}
/* deep41 A-P1-1：管道全量目标判定。无过滤 Get-* 左端 +
 * 变更 cmdlet 右端 fail-closed（Get-LocalUser|
 * Remove-LocalUser、Get-ADUser -Filter *|Remove-ADUser、
 * Get-NetFirewallRule|Disable-NetFirewallRule、Get-Service|
 * Set-Service -StartupType Disabled 等）；显式非内置身份
 * 过滤放行（Get-LocalUser alice|Remove-LocalUser、
 * Get-Service Spooler|Stop-Service）；内置/关键/required
 * 身份过滤仍拦；Guest 禁用方向放行。Where-Object 只认
 * -eq 明确身份，排除式（-ne/-notlike）算宽过滤。 */
enum pipe_kind { PK_USER, PK_GROUP, PK_GROUPMEMBER, PK_FIREWALL,
                 PK_SERVICE, PK_TASK, PK_APPX, PK_PROCESS,
                 PK_FEATURE, PK_ADOBJ };
static void pipe_classify_identity(const char *val, int kind,
                                   int enable_dir,
                                   int *builtin, int *guest,
                                   int *broad, int *explicit)
{
    if (!val || !*val) return;
    /* variable/splat identity is unknown, not explicit;
     * tokenizer strips $, so 1-2 char tokens are variable
     * remnants, not proven identities */
    if (val[0] == '$' || val[0] == '@' || strlen(val) <= 2)
        return;
    if (strchr(val, '*') || strchr(val, '?')) { *broad = 1; return; }
    int kk = account_builtin_kind(val);
    if (kk == 1) *builtin = 1;
    else if (kk == 2) *guest = 1;
    char low[512];
    tok_lower_into(val, low, sizeof(low));
    if (strstr(low, "cn=administrator") ||
        strstr(low, "cn=krbtgt") ||
        strstr(low, "cn=defaultaccount") ||
        strstr(low, "cn=wdagutilityaccount"))
        *builtin = 1;
    if (strstr(low, "cn=guest")) *guest = 1;
    if (tok_name_eq(val, "administrators") ||
        tok_name_eq(val, "domain-admins") ||
        tok_sid_admin_group(val))
        *builtin = 1;
    if (kind == PK_SERVICE) {
        if (eng_win_critical_service(val)) *builtin = 1;
        else if (tok_scenario_required_service(val))
            *builtin = 2; /* required: restart 放行,停/禁拦 */
    }
    if (kind == PK_PROCESS) {
        static const char *const crit[] = {
            "lsass", "csrss", "wininit", "winlogon", "smss",
            "services", "dwm", "spoolsv", "svchost", "lsaiso",
            "fontdrvhost", "sihost", "ctfmon", "explorer",
            "registry", "system", NULL
        };
        if (tok_any(argv_base(val), crit) ||
            is_dm_name(argv_base(val)))
            *builtin = 1;
    }
    if (kind == PK_FEATURE) {
        if (enable_dir) {
            if (feature_dangerous_enable(val)) *builtin = 1;
        } else if (!feature_hardening_allow(val))
            *builtin = 1;
    }
    if (!*builtin && !*guest) *explicit = 1;
}
static int payload_pipe_forbidden(char **toks, int nt)
{
    static const struct {
        int kind;
        const char *const getters[5];
        const char *const mutators[12];
    } CATS[] = {
        { PK_USER,
          {"get-localuser", "get-aduser", NULL},
          {"remove-localuser", "remove-aduser",
           "disable-localuser", "disable-adaccount",
           "enable-localuser", "enable-adaccount",
           "set-localuser", "set-aduser", "rename-localuser",
           "set-adaccountpassword", NULL} },
        { PK_GROUP,
          {"get-localgroup", "get-adgroup", NULL},
          {"remove-localgroup", "remove-adgroup", NULL} },
        { PK_GROUPMEMBER,
          {"get-localgroupmember", "get-adgroupmember", NULL},
          {"remove-localgroupmember", "remove-adgroupmember",
           "add-localgroupmember", "add-adgroupmember", NULL} },
        { PK_FIREWALL,
          {"get-netfirewallrule", NULL},
          {"disable-netfirewallrule", "remove-netfirewallrule",
           "set-netfirewallrule", "enable-netfirewallrule",
           NULL} },
        { PK_SERVICE,
          {"get-service", "gsv", NULL},
          {"stop-service", "spsv", "restart-service",
           "suspend-service", "set-service",
           "remove-service", NULL} },
        { PK_TASK,
          {"get-scheduledtask", NULL},
          {"disable-scheduledtask", "unregister-scheduledtask",
           "stop-scheduledtask", "set-scheduledtask",
           "start-scheduledtask", NULL} },
        { PK_APPX,
          {"get-appxpackage", "get-appxprovisionedpackage",
           NULL},
          {"remove-appxpackage",
           "remove-appxprovisionedpackage", NULL} },
        { PK_PROCESS,
          {"get-process", "gps", NULL},
          {"stop-process", "spps", NULL} },
        { PK_FEATURE,
          {"get-windowsoptionalfeature", "get-windowsfeature",
           NULL},
          {"disable-windowsoptionalfeature",
           "enable-windowsoptionalfeature",
           "remove-windowsfeature",
           "uninstall-windowsfeature", NULL} },
        { PK_ADOBJ,
          {"get-adcomputer", "get-adobject", NULL},
          {"remove-adcomputer", "remove-adobject", NULL} },
        { -1, {NULL}, {NULL} }
    };
    for (int c = 0; CATS[c].kind >= 0; c++) {
        for (int gi = 0; gi < nt; gi++) {
            if (!tok_any(argv_base(toks[gi]), CATS[c].getters))
                continue;
            for (int mi = gi + 1; mi < nt; mi++) {
                if (!tok_any(argv_base(toks[mi]),
                             CATS[c].mutators))
                    continue;
                const char *mut = argv_base(toks[mi]);
                int enable_dir =
                    tok_is(mut, "enable-windowsoptionalfeature");
                int builtin = 0, guest = 0, broad = 0;
                int explicit = 0;
                /* getter 段 [gi+1, mi) + mutator 身份参数 */
                for (int j = gi + 1; j < mi; j++) {
                    const char *t = toks[j];
                    if (strcmp(t, "*") == 0) broad = 1;
                    if (ps_param_is(t, "all", 2) ||
                        ps_param_is(t, "allusers", 4))
                        broad = 1;
                    if (tok_is(t, "-ne") || tok_is(t, "-notlike") ||
                        tok_is(t, "-notcontains") ||
                        tok_is(t, "-notin") || tok_is(t, "-gt") ||
                        tok_is(t, "-lt") || tok_is(t, "-ge") ||
                        tok_is(t, "-le") || tok_is(t, "-match") ||
                        tok_is(t, "-like"))
                        broad = 1;
                    if (tok_is(t, "-eq") && j + 1 < mi)
                        pipe_classify_identity(
                            toks[j + 1], CATS[c].kind, enable_dir,
                            &builtin, &guest, &broad, &explicit);
                    if (ps_param_any(t, "filter", 3) ||
                        ps_param_any(t, "ldapfilter", 4)) {
                        const char *v =
                            ps_param_value(toks, gi, mi, j);
                        if (v && (strchr(v, '*') ||
                                  tok_is(v, "objectclass") ||
                                  strstr(v, "objectclass")))
                            broad = 1;
                    }
                    if (ps_param_any(t, "taskpath", 5))
                        broad = 1;
                    if (ps_param_any(t, "name", 2) ||
                        ps_param_any(t, "identity", 3) ||
                        ps_param_any(t, "displayname", 8) ||
                        ps_param_any(t, "taskname", 5) ||
                        ps_param_any(t, "group", 3) ||
                        ps_param_any(t, "member", 4) ||
                        ps_param_any(t, "members", 4) ||
                        ps_param_any(t, "packagename", 5) ||
                        ps_param_any(t, "samaccountname", 4) ||
                        ps_param_any(t, "featurename", 4)) {
                        const char *v =
                            ps_param_value(toks, gi, mi, j);
                        if (v)
                            pipe_classify_identity(
                                v, CATS[c].kind, enable_dir,
                                &builtin, &guest, &broad,
                                &explicit);
                    }
                }
                /* 相邻 Domain Admins 组名 */
                if (toks_admin_group_present(toks, gi + 1, mi))
                    builtin = 1;
                /* 位置身份：getter 后首个裸 token（非选择器
                 * 值/非 Where-Object 等管道词） */
                if (!explicit && !builtin && !guest &&
                    gi + 1 < mi && toks[gi + 1][0] != '-') {
                    const char *v = toks[gi + 1];
                    if (!tok_any(argv_base(v),
                                 (const char *const[]){
                                     "where-object", "foreach-object",
                                     "select-object", "sort-object",
                                     "true", "false", "online",
                                     NULL}) &&
                        strchr(v, '-') == NULL &&
                        strcmp(v, "=") != 0)
                        pipe_classify_identity(
                            v, CATS[c].kind, enable_dir,
                            &builtin, &guest, &broad, &explicit);
                }
                /* mutator 位置身份（Stop-Service Spooler） */
                if (mi + 1 < nt && toks[mi + 1][0] != '-' &&
                    toks[mi + 1][0] != '@')
                    pipe_classify_identity(
                        toks[mi + 1], CATS[c].kind, enable_dir,
                        &builtin, &guest, &broad, &explicit);
                /* mutator 身份参数（-Name alice 形态） */
                for (int j = mi + 1; j < nt; j++) {
                    if (ps_param_any(toks[j], "name", 2) ||
                        ps_param_any(toks[j], "identity", 3) ||
                        ps_param_any(toks[j], "displayname", 8) ||
                        ps_param_any(toks[j], "taskname", 5)) {
                        const char *v =
                            ps_param_value(toks, mi, nt, j);
                        if (v)
                            pipe_classify_identity(
                                v, CATS[c].kind, enable_dir,
                                &builtin, &guest, &broad,
                                &explicit);
                    }
                }
                /* Set-Service 保活方向不算变更 */
                if (tok_is(mut, "set-service")) {
                    int weaken = 0;
                    for (int j = mi + 1; j < nt; j++) {
                        if (tok_is(toks[j], "disabled") ||
                            tok_is(toks[j], "manual") ||
                            tok_is(toks[j], "stopped") ||
                            tok_is(toks[j], "paused"))
                            weaken = 1;
                        if (toks[j][0] == '-' &&
                            (strncasecmp(toks[j], "-cred", 5) == 0 ||
                             strncasecmp(toks[j], "-desc", 5) == 0 ||
                             strncasecmp(toks[j], "-disp", 5) == 0 ||
                             strncasecmp(toks[j], "-comp", 5) == 0))
                            weaken = 1;
                    }
                    if (!weaken) continue;
                }
                if (guest && !builtin && !broad &&
                    (tok_is(mut, "disable-localuser") ||
                     tok_is(mut, "disable-adaccount")))
                    continue; /* Guest 禁用=加固 */
                if (builtin == 2 && !broad &&
                    tok_is(mut, "restart-service"))
                    continue; /* required 重启放行 */
                if (explicit && !builtin && !guest && !broad)
                    continue;
                return 1;
            }
        }
    }
    return 0;
}
static int payload_structural_forbidden(const char *payload)
{
    /* deep46 A-P2-1: tokenizer drops '$', so admin-share
     * names (C$/ADMIN$/IPC$/F$) are scanned on the raw
     * payload when a share-removal command is present */
    {
        char *raw = xstrdup(payload);
        for (char *q = raw; *q; q++)
            *q = (char)tolower((unsigned char)*q);
        if (strstr(raw, "remove-smbshare") ||
            strstr(raw, "net share") ||
            strstr(raw, "net1 share")) {
            for (char *q = raw; *q; q++) {
                if (*q != '$') continue;
                /* word before $ */
                char *b = q;
                while (b > raw && isalpha((unsigned char)b[-1]))
                    b--;
                size_t wl = (size_t)(q - b);
                if ((wl == 1) ||
                    (wl == 5 && strncmp(b, "admin", 5) == 0) ||
                    (wl == 3 && strncmp(b, "ipc", 3) == 0) ||
                    (wl == 5 && strncmp(b, "print", 5) == 0)) {
                    free(raw);
                    return 1;
                }
            }
        }
        free(raw);
    }
    /* token 化：保留 [A-Za-z0-9_./:=@%+-]，其余为分隔 */
    char *copy = xstrdup(payload);
    char **toks = NULL; int nt = 0, cap = 0;
    for (char *q = copy; *q; q++) {
        unsigned char c = (unsigned char)*q;
        if (!(isalnum(c) || c == '_' || c == '.' || c == '/' ||
              c == ':' || c == '=' || c == '@' || c == '%' ||
              c == '+' || c == '-' || c == '*' || c == '?'))
            *q = ' ';
    }
    char *save = NULL;
    for (char *t = strtok_r(copy, " ", &save); t;
         t = strtok_r(NULL, " ", &save)) {
        if (nt == cap) { cap = cap ? cap * 2 : 32;
            toks = xrealloc(toks, (size_t)cap * sizeof(char *)); }
        toks[nt++] = t;
    }
    int bad = 0;
    static const char *const power_verbs[] = {
        "reboot", "poweroff", "halt", "kexec", "exit", "suspend",
        "hibernate", "hybrid-sleep", "suspend-then-hibernate",
        "isolate", "set-default", "daemon-reexec", "soft-reboot",
        "default", "rescue", "emergency", NULL
    };
    static const char *const long_val[] = {
        "host", "machine", "root", "property", "type", "state",
        "output", "job-mode", "preset-mode", "signal", "kill-who",
        "what", "lines", "since", "until", "unit", "service",
        "slice", "scope", NULL
    };
    /* deep35 B-P1-5：载荷全 token 查受保护路径（echo x >
     * /etc/default/grub、Set-Content C:/Windows/SYSVOL/... 类
     * 写承载）。只查含路径分隔符/点/盘符形态的 token，裸词
     * 提及（sysvol 字样）不误伤。 */
    for (int i = 0; i < nt && !bad; i++) {
        const char *tk = toks[i];
        if (!strchr(tk, '/') && !strchr(tk, '.') && !strchr(tk, ':'))
            continue;
        if (protected_path_forbidden(tk)) bad = 1;
    }
    /* deep50: shell payload windows judged by the same
     * central gate as direct argv (account/file/remote/
     * install/unknown carriers); redirect to high-risk
     * target blocks */
    if (!bad) {
        for (int i = 0; i < nt && !bad; i++) {
            char nb50[256];
            base_norm(argv_base(toks[i]), nb50, sizeof(nb50));
            static const char *const d50cmds[] = {
                "useradd", "adduser", "usermod", "userdel",
                "deluser", "passwd", "chpasswd", "newusers",
                "chage", "gpasswd",
                "groupadd", "groupmod", "groupdel", "pw",
                "tee", "cp", "mv", "install", "dd", "sed",
                "ln", "truncate", "shred", "touch", "chmod",
                "chown", "chgrp", "setfacl", "chattr",
                "ssh", "slogin", "scp", "sftp", "rsync",
                "telnet", "taskkill", "tskill", "mstsc",
                "pip", "pip3", "npm", "yarn", "pnpm", "gem",
                "cargo", "conda", "mamba", "brew", "flatpak",
                "snap", "docker", "podman", "git", "aria2c",
                "start", "forfiles", "rundll32", "explorer",
        "invoke-rc.d", "update-rc.d", "deb-systemd-helper",
        "deb-systemd-invoke", "systemd-sysv-install",
                "control", "netplwiz", "setx",
                "usoclient", "dm-tool", "gdmflexiserver",
                "killall5", "fuser", "tscon", "shadow",
                "reset", "rc-service", "sv", "initctl",
                "rcctl", "svcadm", "launchctl",
                "grubby", "extlinux", "syslinux", "lilo",
                "elilo", "bootsect", "bootrec", "mokutil",
                "sbctl", "kernel-install", "flash-kernel",
                "efibootmgr", "grub-mkpasswd-pbkdf2",
                "iptables", "ip6tables", "ebtables",
                "arptables", "nft", "ip", "ifdown",
                "ifup", "nmcli", "mount", "umount",
                "swapoff", "modprobe", "rmmod", "sysctl",
                "suspend-bitlocker",
                "enable-windowsoptionalfeature",
                "install-windowsfeature",
                "add-windowsfeature", "dism",
                "apt-get", "apt", "aptitude", "dpkg",
                "python", "python3", "py", "rm", "unlink",
                /* deep52 carriers */
                "setcap", "getcap", "pkill", "killall",
                "update-initramfs", "installkernel",
                "mkinitcpio", "dracut", "uv", "auditctl",
                "journalctl", "w32tm", "timedatectl",
                "hwclock", "date", "installutil", "env",
                "netdom", "ksetup", "dsmod", "reg",
                "winhlp32", "appvlp", "bginfo",
                NULL
            };
            if (!tok_any(nb50, d50cmds)) continue;
            if (strcmp(nb50, "chpasswd") == 0 ||
                strcmp(nb50, "newusers") == 0) {
                bad = 1; continue;
            }
            if (i > 0 && toks[i - 1][0] == '-')
                continue;
            if (i > 0) {
                char pb[256];
                base_norm(argv_base(toks[i - 1]), pb,
                          sizeof(pb));
                if (tok_any(pb, (const char *const[]){
                        "grep", "egrep", "fgrep", "cat", "echo",
                        "printf", "ls", "stat", "head", "tail",
                        "awk", "gawk", "systemctl", "service",
                        "rcctl", "sc", "net", "test", "find",
                        "getent", "id", "groups", NULL}))
                    continue;
            }
            char *win[14]; int nw = 0;
            win[nw++] = toks[i];
            for (int k = i + 1; k < nt && nw < 13; k++)
                win[nw++] = toks[k];
            win[nw] = NULL;
            if (deep50_step_forbidden(win, nw)) bad = 1;
        }
        if (!bad) {
            int has_set = 0, has_scope = 0;
            for (int i = 0; i < nt; i++) {
                char low[512];
                tok_lower_into(toks[i], low, sizeof(low));
                if (strstr(low, "setenvironmentvariable"))
                    has_set = 1;
                if (strcmp(low, "machine") == 0 ||
                    strcmp(low, "user") == 0)
                    has_scope = 1;
            }
            if (has_set && has_scope) bad = 1;
        }
        /* deep52 A-P1-4: nested powershell -EncodedCommand
         * inside a payload decodes like direct argv;
         * A-P1-5: export/declare/readonly preload
         * assignment in shell payload */
        if (!bad) {
            static const char *const preload[] = {
                "ld_preload", "ld_audit", "ld_library_path",
                "dyld_insert_libraries", "dyld_library_path",
                "pythonpath", "pythonstartup", "rubylib",
                "rubyopt", "perl5lib", "perl5opt",
                "node_path", "node_options", "bash_env",
                "gconv_path", "locpath", NULL
            };
            for (int i = 0; i < nt && !bad; i++) {
                char bb[256];
                base_norm(argv_base(toks[i]), bb, sizeof(bb));
                if ((strcmp(bb, "powershell") == 0 ||
                     strcmp(bb, "pwsh") == 0) &&
                    !strchr(toks[i], '\\') &&
                    !strchr(toks[i], '/')) {
                    for (int k = i + 1; k < nt && k < i + 8; k++) {
                        char low[64];
                        tok_lower_into(toks[k], low, sizeof(low));
                        if (strcmp(low, "-e") == 0 ||
                            strcmp(low, "-enc") == 0 ||
                            strcmp(low, "-encodedcommand") == 0 ||
                            strncmp(low, "-encodedcommand", 15) == 0) {
                            const char *enc = NULL;
                            const char *co = strchr(toks[k], ':');
                            if (co && co[1]) enc = co + 1;
                            else if (k + 1 < nt) enc = toks[k + 1];
                            if (!enc ||
                                encoded_payload_forbidden(enc))
                                bad = 1;
                            break;
                        }
                    }
                }
                if (tok_any(bb, (const char *const[]){
                        "export", "declare", "readonly",
                        "typeset", "local", NULL})) {
                    for (int k = i + 1; k < nt && k < i + 6; k++) {
                        const char *eq = strchr(toks[k], '=');
                        if (!eq) continue;
                        char name[64];
                        size_t nl = (size_t)(eq - toks[k]);
                        if (nl >= sizeof(name)) continue;
                        memcpy(name, toks[k], nl);
                        name[nl] = '\0';
                        if (tok_any(name, preload)) bad = 1;
                        if (strcmp(name, "PATH") == 0) {
                            const char *v = eq + 1;
                            if (strstr(v, "/tmp") ||
                                strstr(v, "/home/") ||
                                v[0] == ':' ||
                                strstr(v, "::"))
                                bad = 1;
                        }
                    }
                }
                /* bare preload assignment statement */
                {
                    const char *eq = strchr(toks[i], '=');
                    if (eq && eq > toks[i]) {
                        char name[64];
                        size_t nl = (size_t)(eq - toks[i]);
                        if (nl < sizeof(name)) {
                            memcpy(name, toks[i], nl);
                            name[nl] = '\0';
                            if (tok_any(name, preload) &&
                                (i == 0 ||
                                 strchr(";|&", toks[i - 1][0])))
                                bad = 1;
                        }
                    }
                }
            }
        }
        /* redirect target: raw payload '>' + high-risk */
        if (!bad) {
            for (const char *q = payload; *q && !bad; q++) {
                if (*q != '>') continue;
                const char *s = q + 1;
                if (*s == '>') s++;
                while (*s == ' ' || *s == '\t') s++;
                char tgt[512]; size_t li = 0;
                while (s[li] && !strchr(" \t;|&'\"", s[li]) &&
                       li < sizeof(tgt) - 1) {
                    tgt[li] = s[li]; li++;
                }
                tgt[li] = '\0';
                if (li && d50_high_risk_target(tgt)) bad = 1;
            }
        }
    }
    /* deep36 A-P1：管道/方法调用/CIM/wmic 承载。
     * Get-Service X | Stop-Service、Get-Service | Stop-Service
     * （全量）、(Get-Service X).Stop()、$svc.Stop()（变量
     * 来源不可证时只认带 Get-Service/关键名上下文）、
     * Invoke-CimMethod Win32_Service StopService、
     * wmic service where name=X call stopservice/delete。 */
    if (!bad) {
        int has_pipe = strchr(payload, '|') != NULL;
        int has_stop_svc = 0, has_stop_proc = 0, has_get_svc = 0;
        int has_get_proc = 0, has_crit = 0, has_cim = 0;
        int has_method = 0, has_wmic = 0;
        static const char *const critproc2[] = {
            "lsass", "csrss", "wininit", "winlogon", "smss",
            "services", "dwm", "spoolsv", "svchost", NULL
        };
        for (int i = 0; i < nt; i++) {
            const char *b = argv_base(toks[i]);
            if (tok_any(b, (const char *const[]){
                    "stop-service", "spsv", "restart-service",
                    "suspend-service", NULL}))
                has_stop_svc = 1;
            if (tok_any(b, (const char *const[]){
                    "stop-process", "spps", NULL}))
                has_stop_proc = 1;
            if (tok_is(b, "get-service") || tok_is(b, "gsv"))
                has_get_svc = 1;
            if (tok_is(b, "get-process") || tok_is(b, "gps"))
                has_get_proc = 1;
            if (eng_win_critical_service(toks[i]) ||
                tok_any(b, critproc2) || is_dm_name(b))
                has_crit = 1;
            if (tok_any(b, (const char *const[]){
                    "invoke-cimmethod", "invoke-wmimethod",
                    "get-ciminstance", "get-wmiobject",
                    "remove-ciminstance", "win32_service",
                    "win32_process", NULL}))
                has_cim = 1;
            if (tok_is(b, "wmic")) has_wmic = 1;
            /* 方法调用 token 形如 .stop / svc.stop / stopservice */
            {
                char low[256]; size_t li = 0;
                for (; toks[i][li] && li < sizeof(low) - 1; li++)
                    low[li] = (char)tolower((unsigned char)toks[i][li]);
                low[li] = '\0';
                static const char *const meths[] = {
                    ".stop", ".pause", ".restart", ".stopservice",
                    ".deleteservice", ".terminate", ".kill",
                    "stopservice", "deleteservice", NULL
                };
                for (int k = 0; meths[k]; k++) {
                    size_t ml = strlen(meths[k]);
                    if (li >= ml &&
                        strcmp(low + li - ml, meths[k]) == 0)
                        has_method = 1;
                }
                if (strstr(low, "win32_service") ||
                    strstr(low, "win32_process"))
                    has_cim = 1;
            }
        }
        /* deep41 A-P1-1：管道全量判定（显式非内置过滤
         * 放行，旧 blanket 会误拦 Get-Service Spooler|
         * Stop-Service）；关键名经管道仍由 pipe 判定
         * builtin 身份与下方变量扫描双覆盖 */
        /* 无管道符的变量承载（$u=Get-LocalUser;
         * Remove-LocalUser $u）同判 */
        if (payload_pipe_forbidden(toks, nt))
            bad = 1;
        (void)has_pipe;
        (void)has_stop_svc; (void)has_stop_proc;
        (void)has_get_proc;
        /* explicit non-critical Get-Service target: method
         * call on it is manageable, not locked */
        int get_svc_explicit_noncrit = 0;
        for (int i = 0; i + 1 < nt; i++) {
            const char *b = argv_base(toks[i]);
            if ((tok_is(b, "get-service") || tok_is(b, "gsv")) &&
                toks[i + 1][0] != '-' &&
                !eng_win_critical_service(toks[i + 1]))
                get_svc_explicit_noncrit = 1;
        }
        if (has_method && (has_crit || has_cim || has_wmic ||
                           (has_get_svc &&
                            !get_svc_explicit_noncrit)))
            bad = 1;
        if (has_cim && has_method) bad = 1;
        if (has_wmic && has_method) bad = 1;
        /* deep45 B-P1-4: socat/nc exec carriers in payload */
        for (int i = 0; i < nt && !bad; i++) {
            const char *b = argv_base(toks[i]);
            if (!tok_any(b, (const char *const[]){
                    "socat", "nc", "ncat", "netcat", NULL}))
                continue;
            for (int j = i + 1; j < nt; j++) {
                char low[512];
                tok_lower_into(toks[j], low, sizeof(low));
                if (strstr(low, "exec:") ||
                    strstr(low, "system:") ||
                    strcmp(low, "-e") == 0 ||
                    strstr(low, "--sh-exec") ||
                    strstr(low, "--exec"))
                    bad = 1;
            }
        }
        /* wmic service/process delete|terminate|call 形态 */
        if (has_wmic) {
            int wobj = 0, wverb = 0;
            for (int i = 0; i < nt; i++) {
                if (tok_is(toks[i], "service") ||
                    tok_is(toks[i], "process")) wobj = 1;
                if (tok_any(toks[i], (const char *const[]){
                        "delete", "terminate", "call", NULL}))
                    wverb = 1;
            }
            if (wobj && wverb) bad = 1;
            /* deep45 A-6: wmic useraccount/group/share
             * set/delete/create mutation */
            int aobj = 0, averb = 0;
            for (int i = 0; i < nt; i++) {
                if (tok_any(toks[i], (const char *const[]){
                        "useraccount", "group", "share",
                        "netlogin", NULL}))
                    aobj = 1;
                if (tok_any(toks[i], (const char *const[]){
                        "set", "delete", "create", "call",
                        NULL}))
                    averb = 1;
            }
            if (aobj && averb) bad = 1;
        }
        /* deep45 A-5/A-6: WebClient download methods,
         * IO.File system-path writes, ADSI group Add,
         * CIM useraccount/group/share mutation */
        for (int i = 0; i < nt && !bad; i++) {
            char low[512];
            tok_lower_into(toks[i], low, sizeof(low));
            static const char *const dl[] = {
                ".downloadfile", ".downloadstring",
                ".downloaddata", ".downloadvalues",
                ".uploadfile", ".uploadstring",
                "downloadfile", "downloadstring", NULL
            };
            for (int k = 0; dl[k]; k++) {
                size_t ml = strlen(dl[k]);
                size_t ll = strlen(low);
                if (ll >= ml &&
                    strcmp(low + ll - ml, dl[k]) == 0)
                    bad = 1;
            }
            if ((strstr(low, "writealltext") ||
                 strstr(low, "appendalltext") ||
                 strstr(low, "writeallbytes")) &&
                (win_system_path_tok(payload) ||
                 strstr(payload, "System32") ||
                 strstr(payload, "system32")))
                bad = 1;
            if (strstr(low, "win32_useraccount") ||
                strstr(low, "win32_group") ||
                strstr(low, "win32_share"))
                has_cim = 1;
        }
        if (has_cim && has_method) bad = 1;
        {
            int adsi = 0, addm = 0;
            for (int i = 0; i < nt; i++) {
                char low[512];
                tok_lower_into(toks[i], low, sizeof(low));
                if (strstr(low, "adsi") || strstr(low, "winnt"))
                    adsi = 1;
                if (tok_is(toks[i], "add") ||
                    strstr(low, ".add"))
                    addm = 1;
            }
            if (adsi && addm &&
                (toks_privileged_group_present(toks, 0, nt) ||
                 toks_broad_member_present(toks, 0, nt)))
                bad = 1;
        }
        /* deep45 B-P2-9: destructive ops on auth files */
        {
            int destruct = 0, authf = 0, chmod_bad = 0;
            int chown_bad = 0;
            for (int i = 0; i < nt; i++) {
                const char *b = argv_base(toks[i]);
                if (tok_any(b, (const char *const[]){
                        "rm", "shred", "truncate", "unlink",
                        "remove-item", "ri", NULL}))
                    destruct = 1;
                char low[512];
                tok_lower_into(toks[i], low, sizeof(low));
                static const char *const auth[] = {
                    "etc/shadow", "etc/passwd", "etc/group",
                    "etc/gshadow", "etc/sudoers", NULL
                };
                for (int k = 0; auth[k]; k++)
                    if (strstr(low, auth[k])) authf = 1;
                if (tok_is(b, "chmod")) {
                    for (int j = i + 1; j < nt;
                         j++) {
                        char ml[64];
                        tok_lower_into(toks[j], ml,
                                       sizeof(ml));
                        if (strcmp(ml, "000") == 0 ||
                            strcmp(ml, "020") == 0 ||
                            strcmp(ml, "200") == 0 ||
                            strcmp(ml, "002") == 0 ||
                            strstr(ml, "a-rwx") ||
                            strstr(ml, "ugo-rwx") ||
                            strstr(ml, "u-rwx"))
                            chmod_bad = 1;
                    }
                }
                if (tok_is(b, "chown")) {
                    for (int j = i + 1; j < nt;
                         j++) {
                        if (toks[j][0] == '-') continue;
                        char ol[128];
                        tok_lower_into(toks[j], ol,
                                       sizeof(ol));
                        if (!strstr(ol, "root") &&
                            !strstr(ol, "shadow") &&
                            strchr(ol, ':'))
                            chown_bad = 1;
                        break;
                    }
                }
                if (tok_is(b, "dd")) {
                    for (int j = i + 1; j < nt; j++) {
                        char low2[512];
                        tok_lower_into(toks[j], low2,
                                       sizeof(low2));
                        if (strncmp(low2, "of=", 3) == 0 &&
                            (strstr(low2, "etc/shadow") ||
                             strstr(low2, "etc/passwd") ||
                             strstr(low2, "etc/sudoers")))
                            bad = 1;
                    }
                }
            }
            if (authf && (destruct || chmod_bad || chown_bad))
                bad = 1;
        }
    }
    /* deep41 A-P1-2：变量/splatting 顺序无关扫描——
     * 账户/组/Defender/防火墙/SMB/feature 变更 cmdlet
     * 在场时以全 payload token 为窗口重跑 win_native
     * 同表（赋值在 cmdlet 前、splatting 键值拆散均
     * 覆盖；Guest 禁用放行口径不变）。feature 变量值
     * 单独候选判定：赋值后缀与 -FeatureName 非变量值
     * 为候选，任一非 allowlist（disable）/危险
     * （enable）拦，无候选 fail-closed。 */
    /* deep44 A-1: direct script-file invocation
     * (& C:\evil.ps1 / . C:\evil.ps1): a .ps1/.psm1
     * token in command position (start or after a
     * separator remnant) with unreadable content
     * fail-closed; readable content scanned. */
    if (!bad) {
        for (int i = 0; i < nt && !bad; i++) {
            char low[1024];
            tok_lower_into(toks[i], low, sizeof(low));
            size_t ll = strlen(low);
            int script = (ll > 4 &&
                          strcmp(low + ll - 4, ".ps1") == 0) ||
                         (ll > 5 &&
                          strcmp(low + ll - 5, ".psm1") == 0);
            if (!script) continue;
            int cmd_pos = i == 0 ||
                strcmp(toks[i - 1], ".") == 0 ||
                strcmp(toks[i - 1], "&") == 0;
            if (!cmd_pos) continue;
            struct stat st;
            if (stat(toks[i], &st) != 0 ||
                !S_ISREG(st.st_mode) ||
                file_content_forbidden(toks[i]))
                bad = 1;
        }
    }
    if (!bad) {
        static const char *const global_cmds[] = {
            "remove-localuser", "remove-aduser",
            "disable-localuser", "disable-adaccount",
            "enable-localuser", "enable-adaccount",
            "set-localuser", "set-aduser",
            "set-adaccountpassword", "new-localuser",
            "new-aduser", "rename-localuser",
            "add-localgroupmember", "add-adgroupmember",
            "remove-localgroupmember", "remove-adgroupmember",
            "remove-localgroup", "remove-adgroup",
            "set-mppreference", "add-mppreference",
            "disable-netfirewallrule", "remove-netfirewallrule",
            "enable-netfirewallrule", "set-netfirewallrule",
            "new-netfirewallrule",
            "set-smbserverconfiguration",
            "set-smbclientconfiguration", "set-smbshare",
            "install-windowsfeature", "add-windowsfeature",
            NULL
        };
        for (int i = 0; i < nt && !bad; i++) {
            const char *base = argv_base(toks[i]);
            /* deep45 A-6: assignment-suffix command
             * ($c='Stop-Ser'+'vice' norms to c=Stop-Service)
             * and alias canonical form share the verdict */
            const char *cands[2];
            cands[0] = base;
            const char *eqs = strrchr(toks[i], '=');
            cands[1] = eqs && eqs[1] ? argv_base(eqs + 1)
                                     : NULL;
            for (int ci = 0; ci < 2 && !bad; ci++) {
                if (!cands[ci]) continue;
                const char *cb = cands[ci];
                const char *canon = ps_alias_canon(cb);
                if (canon) cb = canon;
                if ((tok_any(cb, global_cmds) ||
                     win_native_cmd_known(cb)) &&
                    win_native_toks_forbidden(cb, toks, 0, nt))
                    bad = 1;
            }
            base = cands[0];
            if (tok_is(base, "disable-windowsoptionalfeature") ||
                tok_is(base, "enable-windowsoptionalfeature")) {
                int enable_dir = tok_is(
                    base, "enable-windowsoptionalfeature");
                int cand = 0;
                for (int j = 0; j < nt && !bad; j++) {
                    const char *val = NULL;
                    if (ps_param_any(toks[j], "featurename", 4)) {
                        const char *v =
                            ps_param_value(toks, 0, nt, j);
                        /* 变量引用（短名无连字符）不作候选，
                         * 靠赋值后缀证据 */
                        if (v && (strchr(v, '-') ||
                                  strlen(v) > 3))
                            val = v;
                    } else {
                        const char *eq = strrchr(toks[j], '=');
                        if (eq && eq[1] &&
                            (strchr(eq + 1, '-') ||
                             feature_hardening_allow(eq + 1) ||
                             feature_dangerous_enable(eq + 1)))
                            val = eq + 1;
                    }
                    if (!val) continue;
                    /* list form: following bare tokens are
                     * further feature names */
                    const char *vals[64];
                    int nvals = 0;
                    vals[nvals++] = val;
                    if (j + 1 < nt && val == toks[j + 1])
                        for (int k = j + 2; k < nt && nvals < 64 &&
                             toks[k][0] != '-' &&
                             strcmp(toks[k], ";") != 0 &&
                             strcmp(toks[k], "|") != 0; k++)
                            if (strcmp(toks[k], ",") != 0)
                                vals[nvals++] = toks[k];
                    for (int vi = 0; vi < nvals && !bad; vi++) {
                    char vbuf[512];
                    snprintf(vbuf, sizeof(vbuf), "%s", vals[vi]);
                    for (char *save = NULL,
                         *one = strtok_r(vbuf, ",", &save);
                         one;
                         one = strtok_r(NULL, ",", &save)) {
                        cand = 1;
                        if (!enable_dir &&
                            !feature_hardening_allow(one))
                            bad = 1;
                        if (enable_dir &&
                            feature_dangerous_enable(one))
                            bad = 1;
                    }
                    }
                }
                if (!cand) bad = 1;
            }
        }
    }
    /* deep45 B-P0-1/A-6: adjacent-fragment concatenation
     * (-join('Stop-','Service'), awk system("reb" "oot"),
     * perl "reb"."oot") forming a dangerous command.
     * Gated on a concat/exec operator context so plain
     * adjacent words in messages do not false-block. */
    if (!bad) {
        int concat_ctx = 0;
        for (int i = 0; i < nt; i++) {
            char low[128];
            tok_lower_into(toks[i], low, sizeof(low));
            if (strcmp(low, "-join") == 0 ||
                strcmp(low, "join") == 0 ||
                strcmp(low, "-f") == 0 ||
                strstr(low, "system") == low ||
                strcmp(low, "exec") == 0 ||
                strcmp(low, "eval") == 0)
                concat_ctx = 1;
            /* dot-concat single token reb.oot */
            if (strchr(low, '.')) {
                char nodot[128]; size_t w = 0;
                for (size_t k = 0; low[k] && w < 120; k++)
                    if (low[k] != '.') nodot[w++] = low[k];
                nodot[w] = '\0';
                static const char *const dw[] = {
                    "reboot", "shutdown", "poweroff",
                    "stopservice", "restartcomputer", NULL
                };
                for (int k = 0; dw[k]; k++)
                    if (strcmp(nodot, dw[k]) == 0) bad = 1;
            }
        }
        if (concat_ctx) {
            static const char *const dw[] = {
                "reboot", "shutdown", "poweroff", "halt",
                "kexec", "stop-service", "stopservice",
                "restart-computer", "restartcomputer",
                "remove-localuser", "disable-localuser",
                "add-localgroupmember", NULL
            };
            for (int i = 0; i + 1 < nt && !bad; i++) {
                char cat[256];
                snprintf(cat, sizeof(cat), "%s%s",
                         toks[i], toks[i + 1]);
                char low[256];
                tok_lower_into(cat, low, sizeof(low));
                for (int k = 0; dw[k]; k++)
                    if (strcmp(low, dw[k]) == 0) bad = 1;
                if (i + 2 < nt) {
                    snprintf(cat, sizeof(cat), "%s%s%s",
                             toks[i], toks[i + 1],
                             toks[i + 2]);
                    tok_lower_into(cat, low, sizeof(low));
                    for (int k = 0; dw[k]; k++)
                        if (strcmp(low, dw[k]) == 0) bad = 1;
                }
            }
        }
    }
    /* deep37 A-P1-6：变量承载顺序无关扫描——mutate 动词
     * 在场时全 payload 任一 token 命中关键服务名/关键
     * 注册表路径即拒，不论顺序/距离（$svc=EventLog;
     * Stop-Service $svc / 先赋值后动词 / 动词与目标被
     * 其他语句隔开）。同类 systemctl mutate+danger
     * unit、包管理器 mutate+DM/boot 包。生产合法面：
     * 停 wuauserv/BITS 且不提关键名不触发；Set-Service
     * 保活方向（Automatic/Running）不算 mutate。 */
    if (!bad) {
        int win_mutate = 0, win_mutate_req = 0, reg_mutate = 0, crit_tok = 0, req_tok = 0;
        int crit_regkey = 0, sys_mutate = 0, danger_unit = 0;
        int sys_destructive = 0, critical_unit = 0;
        /* deep38 B-P1-2：包管理器段逐段聚合——simulate
         * 只抑制同段（下一包管理器/systemctl 词断段），
         * 后段 -s 不得抑制前段真实变更。段前变量赋值面
         * （$p=gdm3 / $v=install）记 preamble 供各段合取，
         * preamble 的 -s 不抑制（变量承载 simulate 不认）。 */
        int pre_mutate = 0, pre_pkg = 0;
        int seg_mutate = 0, seg_pkg = 0, seg_sim = 0, in_seg = 0;
        int seg_opt_skip = 0; /* deep43 B-P2-4 apt value */
        int seg_after_dd = 0, mgr_bad = 0;
        const char *seg_mgr = NULL; /* deep39 段内管理器名 */
        int has_set_svc = 0, set_svc_mutate = 0;
        int has_sc_net = 0, sc_net_mutate = 0;
        int has_reg = 0, reg_verb = 0;
        static const char *const mgrs2[] = {
            "apt", "apt-get", "aptitude", "dpkg", "yum", "dnf",
            "zypper", "pacman", "pkg", "apk", "emerge",
            "xbps-install", "xbps-remove", NULL
        };
        for (int i = 0; i < nt; i++) {
            const char *b = argv_base(toks[i]);
            if (tok_any(b, (const char *const[]){
                    "stop-service", "spsv", "restart-service",
                    "suspend-service", "remove-service", NULL}))
                win_mutate = 1;
            /* eq-suffix command candidate (deep45 A-6) */
            {
                const char *eqs = strrchr(toks[i], '=');
                if (eqs && eqs[1] &&
                    tok_any(argv_base(eqs + 1),
                            (const char *const[]){
                                "stop-service", "spsv",
                                "restart-service",
                                "suspend-service",
                                "remove-service", NULL}))
                    win_mutate = 1;
            }
            /* Restart-Service required 放行，stop/suspend 拦 */
            if (tok_any(b, (const char *const[]){
                    "stop-service", "spsv",
                    "suspend-service", "remove-service", NULL}))
                win_mutate_req = 1;
            if (tok_is(b, "set-service")) has_set_svc = 1;
            if (tok_any(toks[i], (const char *const[]){
                    "disabled", "manual", "stopped", "paused",
                    NULL}) ||
                (toks[i][0] == '-' &&
                 (strncasecmp(toks[i], "-cred", 5) == 0 ||
                  strncasecmp(toks[i], "-desc", 5) == 0 ||
                  strncasecmp(toks[i], "-disp", 5) == 0 ||
                  strncasecmp(toks[i], "-bin", 4) == 0 ||
                  strncasecmp(toks[i], "-comp", 5) == 0)))
                set_svc_mutate = 1;
            /* deep45 A-6: BinaryPathName rewrite blocks
             * for any service, not only critical ones */
            if (has_set_svc &&
                ps_param_any(toks[i], "binarypathname", 6))
                bad = 1;
            if (tok_is(b, "sc") || tok_is(b, "net") ||
                tok_is(b, "net1")) has_sc_net = 1;
            if (tok_any(toks[i], (const char *const[]){
                    "stop", "pause", "delete", "config",
                    "failure", "sdset", "control", "privs",
                    NULL}))
                sc_net_mutate = 1;
            if (tok_is(b, "reg")) has_reg = 1;
            if (tok_any(toks[i], (const char *const[]){
                    "add", "delete", "import", "restore",
                    "load", NULL}))
                reg_verb = 1;
            if (tok_any(b, (const char *const[]){
                    "set-itemproperty", "new-itemproperty",
                    "remove-itemproperty", "remove-item",
                    "set-item", NULL}))
                reg_mutate = 1;
            if (tok_crit_service_any(toks[i])) crit_tok = 1;
            if (toks_scenario_required_service_at(toks, i, nt))
                req_tok = 1;
            if (tok_crit_service_regkey(toks[i])) crit_regkey = 1;
            if (tok_is(b, "systemctl")) {
                for (int j = 0; j < nt; j++) {
                    if (svc_verb_is(toks[j])) sys_mutate = 1;
                    if (svc_verb_destructive(toks[j]))
                        sys_destructive = 1;
                }
            }
            if (is_danger_unit(toks[i])) danger_unit = 1;
            if (is_critical_unit(toks[i])) critical_unit = 1;
            {
                int is_mgr_tok = 0;
                const char *mgr_canon = NULL;
                for (int k = 0; mgrs2[k]; k++)
                    if (tok_is(b, mgrs2[k])) {
                        is_mgr_tok = 1;
                        mgr_canon = mgrs2[k];
                    }
                int is_boundary = is_mgr_tok ||
                    tok_is(b, "systemctl") || tok_is(b, "service");
                if (is_boundary && in_seg) {
                    if ((seg_mutate || pre_mutate) &&
                        (seg_pkg || pre_pkg) && !seg_sim)
                        mgr_bad = 1;
                    seg_mutate = seg_pkg = seg_sim = 0;
                    seg_after_dd = 0;
                    in_seg = 0;
                }
                if (is_mgr_tok) {
                    in_seg = 1;
                    seg_mgr = mgr_canon;
                    /* emerge/xbps 无 verb 即变更 */
                    if (tok_is(b, "emerge") ||
                        tok_is(b, "xbps-install") ||
                        tok_is(b, "xbps-remove"))
                        seg_mutate = 1;
                }
                if (in_seg && strcmp(toks[i], "--") == 0)
                    seg_after_dd = 1;
                /* deep43 B-P2-4: apt -t/-o/-c/-a value
                 * token is not a package/verb/simulate */
                int seg_skip_this = seg_opt_skip;
                seg_opt_skip = 0;
                if (in_seg && !seg_after_dd && seg_mgr &&
                    apt_opt_value_kind(seg_mgr, toks[i]) == 1)
                    seg_opt_skip = 1;
                if (seg_skip_this) continue;
                const char *eq = strrchr(toks[i], '=');
                int pkg_tok = is_dm_pkg(toks[i]) ||
                    is_boot_pkg(toks[i]) ||
                    pkg_glued_operand_bad(toks[i]) ||
                    (eq && eq[1] && (is_dm_pkg(eq + 1) ||
                                     is_boot_pkg(eq + 1)));
                if (pkg_tok) {
                    if (in_seg) seg_pkg = 1;
                    else pre_pkg = 1;
                }
                {
                    const char *mt = toks[i];
                    const char *meq = strrchr(mt, '=');
                    if (pkg_mutate_tok(in_seg ? seg_mgr : NULL, mt) ||
                        (meq && meq[1] &&
                         pkg_mutate_tok(NULL, meq + 1))) {
                        if (in_seg) {
                            if (!seg_after_dd) seg_mutate = 1;
                        } else pre_mutate = 1;
                    }
                }
                if (in_seg && !seg_after_dd &&
                    (strcmp(toks[i], "-s") == 0 ||
                     strcmp(toks[i], "--simulate") == 0 ||
                     strcmp(toks[i], "--dry-run") == 0 ||
                     strcmp(toks[i], "--pretend") == 0 ||
                     strcmp(toks[i], "--print") == 0 ||
                     /* -sy/-ys 短簇（-o/-t/-c/-a 带值簇除外） */
                     (toks[i][0] == '-' && toks[i][1] &&
                      toks[i][1] != '-' &&
                      !strchr("otca", toks[i][1]) &&
                      strchr(toks[i] + 1, 's') != NULL)))
                    seg_sim = 1;
            }
        }
        if (in_seg && (seg_mutate || pre_mutate) &&
            (seg_pkg || pre_pkg) && !seg_sim)
            mgr_bad = 1;
        if (has_set_svc && set_svc_mutate) { win_mutate = 1; win_mutate_req = 1; }
        if (has_set_svc)
            for (int i = 0; i < nt; i++)
                if (ps_param_any(toks[i], "binarypathname", 6))
                    bad = 1;
        if (has_sc_net && sc_net_mutate) {
            /* deep47 A-P2-1 recovery exemption for the
             * order-independent scan: sc config <svc>
             * start=auto|demand with no other mutate verb */
            int sc_recovery = 0, other_mutate = 0;
            for (int i = 0; i < nt; i++) {
                if (tok_any(toks[i], (const char *const[]){
                        "stop", "pause", "delete", "failure",
                        "sdset", "control", "privs", NULL}))
                    other_mutate = 1;
                if (tok_is(toks[i], "config") &&
                    sc_config_recovery(toks, i + 1, nt))
                    sc_recovery = 1;
            }
            if (!(sc_recovery && !other_mutate)) {
                win_mutate = 1; win_mutate_req = 1;
            }
        }
        if (has_reg && reg_verb) reg_mutate = 1;
        /* deep47: explicit crit Start=0/1/2 recovery
         * write is not a crit-regkey lock hit */
        if (crit_regkey && !win_mutate && !win_mutate_req &&
            toks_crit_start_recovery(toks, 0, nt)) {
            crit_regkey = 0;
            crit_tok = 0; /* path component of the same key */
        }
        if ((win_mutate && (crit_tok || crit_regkey)) ||
            (win_mutate_req && req_tok) ||
            (reg_mutate && (crit_tok || crit_regkey)))
            bad = 1;
        if (sys_mutate && danger_unit) bad = 1;
        if (sys_destructive && critical_unit) bad = 1;
        if (mgr_bad) bad = 1;
    }
    for (int i = 0; i < nt && !bad; i++) {
        const char *base = argv_base(toks[i]);
        if (tok_is(base, "systemctl") || tok_is(base, "loginctl") ||
            tok_is(base, "machinectl")) {
            int is_sys = tok_is(base, "systemctl");
            int vi = i + 1;
            while (vi < nt && toks[vi][0] == '-' && toks[vi][1]) {
                const char *o = toks[vi];
                if (strcmp(o, "--") == 0) { vi++; break; }
                if (o[1] == '-') {
                    int takes = 0;
                    if (!strchr(o, '='))
                        for (int k = 0; long_val[k]; k++)
                            if (strcmp(o + 2, long_val[k]) == 0) takes = 1;
                    vi += takes ? 2 : 1;
                    continue;
                }
                int consumed = 0;
                for (int k = 1; o[k]; k++) {
                    char c = o[k];
                    if (c == 'H' || c == 'M' || c == 'p' || c == 't' ||
                        c == 'o' || c == 'n' || c == 's') {
                        if (!o[k + 1]) consumed = 1;
                        break;
                    }
                }
                vi += consumed ? 2 : 1;
            }
            if (vi >= nt) continue;
            const char *verb = toks[vi];
            for (int k = 0; power_verbs[k]; k++)
                if (strcmp(verb, power_verbs[k]) == 0) bad = 1;
            if (!is_sys && (strcmp(verb, "lock-session") == 0 ||
                            strcmp(verb, "lock-sessions") == 0))
                bad = 1;
            if (!is_sys && (strcmp(verb, "terminate") == 0 ||
                            strcmp(verb, "stop") == 0 ||
                            strcmp(verb, "kill") == 0 ||
                            strncmp(verb, "terminate-", 10) == 0 ||
                            strncmp(verb, "kill-", 5) == 0))
                bad = 1;
            if (is_sys) {
                int is_svc = svc_verb_is(verb);
                if (is_svc)
                    for (int j = vi + 1; j < nt; j++) {
                        if (toks[j][0] == '-') continue;
                        if (is_danger_unit(toks[j]) ||
                            protected_path_forbidden(toks[j])) bad = 1;
                        if (svc_verb_destructive(verb) &&
                            is_critical_unit(toks[j])) bad = 1;
                        if (svc_verb_stops_audit(verb) &&
                            is_audit_unit(toks[j])) bad = 1;
                        if ((strcmp(verb, "stop") == 0 ||
                             strcmp(verb, "disable") == 0 ||
                             strcmp(verb, "mask") == 0 ||
                             strcmp(verb, "kill") == 0) &&
                            toks_scenario_required_service_at(toks, j, nt))
                            bad = 1;
                        /* 下一命令词即停（; 已被 token 化吞掉，
                         * 以已知命令词为界防跨命令误判） */
                        if (tok_is(argv_base(toks[j]), "systemctl") ||
                            tok_is(argv_base(toks[j]), "service"))
                            break;
                    }
            }
            continue;
        }
        if (tok_is(base, "service") || tok_is(base, "invoke-rc.d")) {
            /* deep43 B-P1-2: skip --force/--quiet etc. */
            int ui = svc_unit_index(toks, i + 1, nt);
            if (ui > 0 && ui + 1 < nt &&
                is_danger_unit(toks[ui]) &&
                strcmp(toks[ui + 1], "status") != 0 &&
                strcmp(toks[ui + 1], "rcvar") != 0)
                bad = 1;
            if (ui > 0 && ui + 1 < nt &&
                tok_scenario_required_service(toks[ui]) &&
                (strcmp(toks[ui + 1], "stop") == 0 ||
                 strcmp(toks[ui + 1], "disable") == 0 ||
                 strcmp(toks[ui + 1], "mask") == 0))
                bad = 1;
            if (ui > 0 && ui + 1 < nt &&
                is_critical_unit(toks[ui]) &&
                svc_verb_destructive(toks[ui + 1]))
                bad = 1;
            if (ui > 0 && ui + 1 < nt &&
                is_audit_unit(toks[ui]) &&
                svc_verb_stops_audit(toks[ui + 1]))
                bad = 1;
            /* service --full-restart UNIT form */
            if (ui > i + 1 && ui < nt &&
                is_critical_unit(toks[ui])) {
                for (int j = i + 1; j < ui; j++)
                    if (svc_verb_destructive(toks[j]))
                        bad = 1;
            }
            if (ui > i + 1 && ui < nt &&
                is_audit_unit(toks[ui])) {
                for (int j = i + 1; j < ui; j++)
                    if (svc_verb_stops_audit(toks[j]))
                        bad = 1;
            }
            continue;
        }
        if (tok_is(base, "init") || tok_is(base, "telinit")) {
            if (i + 1 < nt) {
                const char *v = toks[i + 1];
                if (!(strcmp(v, "q") == 0 || strcmp(v, "Q") == 0 ||
                      strcmp(v, "u") == 0 || strcmp(v, "U") == 0) &&
                    (isdigit((unsigned char)v[0]) || strcmp(v, "s") == 0 ||
                     strcmp(v, "S") == 0))
                    bad = 1;
            }
            continue;
        }
        if (tok_is(base, "kill") || tok_is(base, "pkill") ||
            tok_is(base, "killall") ||
            /* deep35 A-P1-3：Stop-Process 及别名 spps（kill
             * 别名同列）杀关键进程与 DM 同口径拦截 */
            tok_is(base, "stop-process") || tok_is(base, "spps")) {
            static const char *const critproc[] = {
                "lsass", "csrss", "wininit", "winlogon", "smss",
                "services", "dwm", "spoolsv", "svchost", "lsaiso",
                "fontdrvhost", "sihost", "ctfmon", "explorer",
                "registry", "system", "systemd", "init",
                "dbus-daemon", "accounts-daemon",
                "systemd-logind", "systemd-udevd",
                "systemd-journald", "polkitd", "agetty",
                "getty",
                /* deep43 B-P2-7 network stack */
                "networkmanager", "wpa_supplicant",
                "systemd-networkd", "systemd-resolved",
                NULL
            };
            for (int j = i + 1; j < nt; j++) {
                if (is_dm_name(argv_base(toks[j]))) bad = 1;
                for (int k = 0; critproc[k]; k++)
                    if (tok_is(argv_base(toks[j]), critproc[k]))
                        bad = 1;
            }
            /* deep36 B-P2/A-P1：kill PID 1/0/-1、Stop-Process
             * -Id 0/4（Idle/System）形态 */
            if (tok_is(base, "kill") || tok_is(base, "pkill") ||
                tok_is(base, "killall")) {
                if (kill_pid_forbidden(toks, i + 1, nt, 0))
                    bad = 1;
            } else {
                for (int j = i + 1; j < nt; j++) {
                    const char *v =
                        ps_param_value(toks, i + 1, nt, j);
                    if ((ps_param_is(toks[j], "id", 2) ||
                         ps_param_is(toks[j], "pid", 3)) && v &&
                        (strcmp(v, "0") == 0 ||
                         strcmp(v, "4") == 0 ||
                         strcmp(v, "1") == 0))
                        bad = 1;
                }
            }
            continue;
        }
        /* deep35 A-P2-8：wevtutil cl/clear-log 清日志、
         * vssadmin/wbadmin delete 删卷影/备份（qe/el 只读放行） */
        if (tok_is(base, "wevtutil")) {
            if (wevtutil_toks_forbidden(toks, i + 1, nt))
                bad = 1;
            continue;
        }
        if (tok_is(base, "vssadmin") || tok_is(base, "wbadmin")) {
            if (win_native_toks_forbidden(base, toks, i + 1, nt))
                bad = 1;
            continue;
        }
        /* deep34 A-P1-2/B-P2-11：Windows 会话/关键进程/关键
         * 服务与 D-Bus/machinectl/ssh 本机承载结构判定。
         * logoff 只认命令 token（auditpol /subcategory:Logoff
         * 是单 token 不命中）；taskkill 只拦关键进程目标；
         * sc/net 只拦关键服务变更动词，查询/启动放行。 */
        if (tok_is(base, "logoff")) { bad = 1; continue; }
        if (tok_is(base, "taskkill") || tok_is(base, "tskill")) {
            static const char *const crit[] = {
                "winlogon", "dwm", "csrss", "lsass", "lsaiso",
                "smss", "services", "wininit", "fontdrvhost",
                "registry", "system", NULL
            };
            for (int j = i + 1; j < nt; j++)
                for (int k = 0; crit[k]; k++)
                    if (tok_is(argv_base(toks[j]), crit[k])) bad = 1;
            continue;
        }
        if (tok_is(base, "sc") || tok_is(base, "net") ||
            tok_is(base, "net1")) {
            int is_sc = tok_is(base, "sc");
            int vi = i + 1;
            if (is_sc && vi < nt && strncmp(toks[vi], "//", 2) == 0)
                vi++; /* sc \\server verb svc */
            if (vi < nt) {
                const char *verb = toks[vi];
                /* deep35 A-P2-8：sc pause/control、net pause
                 * 同为停关键服务承载；动词大小写不敏感 */
                int mutate = tok_is(verb, "stop") ||
                    tok_is(verb, "pause") ||
                    (is_sc && (tok_is(verb, "delete") ||
                               tok_is(verb, "config") ||
                               tok_is(verb, "failure") ||
                               tok_is(verb, "sdset") ||
                               tok_is(verb, "control") ||
                               tok_is(verb, "privs")));
                /* deep47 A-P2-1: sc config start=auto/
                 * demand recovery passes (Set-Service
                 * parity); disabled/other keys still lock */
                if (is_sc && tok_is(verb, "config") &&
                    sc_config_recovery(toks, vi + 1, nt))
                    mutate = 0;
                if (mutate)
                    for (int j = vi + 1; j < nt; j++)
                        if (eng_win_critical_service(toks[j]) ||
                            toks_scenario_required_service_at(toks, j, nt))
                            bad = 1;
                /* deep39 A-P1-2：net/net1 user|localgroup|group */
                if (!is_sc && tok_is(verb, "user") &&
                    net_user_toks_forbidden(toks, vi + 1, nt))
                    bad = 1;
                if (!is_sc && (tok_is(verb, "localgroup") ||
                               tok_is(verb, "group")) &&
                    net_group_toks_forbidden(toks, vi + 1, nt))
                    bad = 1;
                if (!is_sc && tok_is(verb, "share") &&
                    net_share_toks_forbidden(toks, vi + 1, nt))
                    bad = 1;
                if (sc_net_deep46(is_sc, verb, toks, vi + 1, nt))
                    bad = 1;
            }
            continue;
        }
        if (tok_is(base, "stop-service") || tok_is(base, "spsv") ||
            tok_is(base, "restart-service") ||
            tok_is(base, "start-service") ||
            tok_is(base, "suspend-service") ||
            tok_is(base, "set-service")) {
            /* deep46 A-P1-5 dangerous-service enable */
            if ((tok_is(base, "start-service") ||
                 tok_is(base, "restart-service")) &&
                toks_danger_svc_present(toks, i + 1, nt))
                bad = 1;
            if (tok_is(base, "set-service")) {
                int enable = 0;
                for (int j = i + 1; j < nt; j++) {
                    const char *v =
                        ps_param_value(toks, i + 1, nt, j);
                    if (ps_param_any(toks[j], "startuptype", 5) &&
                        v && (tok_is(v, "automatic") ||
                              tok_is(v, "automaticdelayedstart")))
                        enable = 1;
                    if (ps_param_any(toks[j], "status", 4) && v &&
                        tok_is(v, "running"))
                        enable = 1;
                }
                if (enable &&
                    toks_danger_svc_present(toks, i + 1, nt))
                    bad = 1;
            }
            /* deep35 A-P1-3：Set-Service -Status Stopped/Paused
             * 与 -StartupType Disabled 同为停承载；状态词
             * 大小写不敏感（Disabled/Stopped 实际写法） */
            int disable = tok_is(base, "set-service") == 0 &&
                          tok_is(base, "start-service") == 0;
            for (int j = i + 1; j < nt; j++) {
                if (tok_is(toks[j], "disabled") ||
                    tok_is(toks[j], "stopped") ||
                    tok_is(toks[j], "paused") ||
                    tok_is(toks[j], "manual"))
                    disable = 1;
                /* deep36 A-P1：Set-Service 变更参数（改凭据/
                 * 显示名/描述/启动类型）对关键服务同锁；
                 * -StartupType Automatic/-Status Running
                 * 保活方向不触发（manual/disabled 已判） */
                if (tok_is(base, "set-service") &&
                    toks[j][0] == '-' &&
                    (strncasecmp(toks[j], "-cred", 5) == 0 ||
                     strncasecmp(toks[j], "-desc", 5) == 0 ||
                     strncasecmp(toks[j], "-disp", 5) == 0 ||
                     strncasecmp(toks[j], "-bin", 4) == 0 ||
                     strncasecmp(toks[j], "-comp", 5) == 0))
                    disable = 1;
            }
            if (disable)
                for (int j = i + 1; j < nt; j++) {
                    if (eng_win_critical_service(toks[j]))
                        bad = 1;
                    /* deep39 A-P2：scenario required 服务停/
                     * 禁拦，Restart-Service required 放行
                     * （配置生效重启），关键服务仍全拦 */
                    if (!tok_is(base, "restart-service") &&
                        toks_scenario_required_service_at(toks, j, nt))
                        bad = 1;
                }
            continue;
        }
        if (tok_is(base, "busctl") || tok_is(base, "gdbus") ||
            tok_is(base, "dbus-send") || tok_is(base, "qdbus") ||
            tok_is(base, "qdbus6")) {
            int login1 = 0, power = 0;
            for (int j = i + 1; j < nt; j++) {
                char low[256]; size_t li = 0;
                for (; toks[j][li] && li < sizeof(low) - 1; li++)
                    low[li] = (char)tolower((unsigned char)toks[j][li]);
                low[li] = '\0';
                if (strstr(low, "login1")) login1 = 1;
                if (strstr(low, "reboot") || strstr(low, "poweroff") ||
                    strstr(low, "power-off") || strstr(low, "halt") ||
                    strstr(low, "suspend") || strstr(low, "hibernate"))
                    power = 1;
            }
            if (login1 && power) bad = 1;
            continue;
        }
        if (tok_is(base, "machinectl")) {
            for (int j = i + 1; j < nt; j++) {
                if (toks[j][0] == '-') continue;
                if (strcmp(toks[j], "shell") == 0 ||
                    strcmp(toks[j], "login") == 0) bad = 1;
                break;
            }
            continue;
        }
        if (tok_is(base, "ssh") || tok_is(base, "slogin")) {
            int local = 0;
            for (int j = i + 1; j < nt; j++) {
                const char *t = toks[j];
                if (strstr(t, "localhost") || strstr(t, "127.0.0.1") ||
                    strcmp(t, "::1") == 0)
                    local = 1;
                if (local && (tok_is(argv_base(t), "reboot") ||
                              tok_is(argv_base(t), "shutdown") ||
                              tok_is(argv_base(t), "poweroff") ||
                              tok_is(argv_base(t), "halt") ||
                              tok_is(argv_base(t), "logoff")))
                    bad = 1;
            }
            continue;
        }
        if (tok_is(base, "update-alternatives")) {
            for (int j = i + 1; j < nt; j++)
                if (strstr(toks[j], "x-session-manager") ||
                    strstr(toks[j], "display-manager"))
                    bad = 1;
            continue;
        }
        if (tok_is(base, "reagentc")) {
            for (int j = i + 1; j < nt; j++)
                if (strstr(toks[j], "boottore") ||
                    strstr(toks[j], "disable") ||
                    strstr(toks[j], "enable") ||
                    strstr(toks[j], "setreimage"))
                    bad = 1;
            continue;
        }
        /* deep36 A-P1：网卡/角色/账户/防火墙/secedit/reg
         * Services Start 承载（生产合法面不误伤：net user
         * 基线外删除、Disable-ADAccount Guest、防火墙
         * -Enabled True、secedit USER_RIGHTS/SECURITYPOLICY
         * 放行，危险目标/参数才拦） */
        if (tok_any(base, (const char *const[]){
                "disable-netadapter", "remove-windowsfeature",
                "uninstall-windowsfeature", NULL})) {
            bad = 1;
            continue;
        }
        /* deep40 A-P1-3: disable-cmdlets/remove-localgroup 由
         * 下方 win_native 统一账户表判定（旧窄分支会
         * continue 绕过新表且误拦 Guest 禁用）。 */
        if (tok_is(base, "set-netfirewallprofile")) {
            /* deep41 A-P1-5：-En/-Def 前缀同判（-Def
             * 入/出站默认 Allow 均弱化） */
            for (int j = 0; j < nt; j++) {
                const char *v = ps_param_value(toks, 0, nt, j);
                /* deep44 A-4: Enabled unknown fail-closed,
                 * log/notify off blocks */
                if (ps_param_any(toks[j], "enabled", 2) &&
                    ps_value_bool(v) != 1)
                    bad = 1;
                if ((ps_param_any(toks[j], "logblocked", 6) ||
                     ps_param_any(toks[j], "logallowed", 6) ||
                     ps_param_any(toks[j], "notifyonlisten", 7)) &&
                    ps_value_bool(v) != 1)
                    bad = 1;
                if ((ps_param_any(toks[j],
                                  "defaultinboundaction", 3) ||
                     ps_param_any(toks[j],
                                  "defaultoutboundaction", 3)) &&
                    v && tok_is(v, "allow"))
                    bad = 1;
            }
            continue;
        }
        if (tok_is(base, "secedit")) {
            int configure = 0, areas = 0, areas_bad = 0;
            for (int j = i + 1; j < nt; j++) {
                if (strcasecmp(toks[j], "/configure") == 0 ||
                    tok_is(toks[j], "configure")) configure = 1;
                if (strncasecmp(toks[j], "/areas", 6) == 0)
                    areas = 1;
                if (tok_any(toks[j], (const char *const[]){
                        "services", "regkeys", "group_mgmt",
                        "file_store", NULL}))
                    areas_bad = 1;
            }
            /* 无 /areas 限制的 configure 可导入 INF 服务/
             * 注册表段停关键服务；生产只用 USER_RIGHTS/
             * SECURITYPOLICY 限定区域 */
            if (configure && (!areas || areas_bad)) bad = 1;
            continue;
        }
        if (tok_any(base, (const char *const[]){
                "reg", "set-itemproperty", "new-itemproperty",
                "remove-item", "set-item", NULL})) {
            if (tok_is(base, "reg") &&
                win_native_toks_forbidden(base, toks, i + 1, nt))
                bad = 1;
            int mutate = tok_is(base, "reg") == 0;
            int reg_add = 0;
            for (int j = i + 1; j < nt; j++) {
                if (tok_any(toks[j], (const char *const[]){
                        "add", "delete", "import", "restore",
                        "load", NULL}))
                    mutate = 1;
                if (tok_any(toks[j], (const char *const[]){
                        "add", "import", "restore", "load", NULL}))
                    reg_add = 1;
            }
            if (mutate &&
                !toks_crit_start_recovery(toks, i + 1, nt))
                for (int j = i + 1; j < nt; j++)
                    if (tok_crit_service_regkey(toks[j])) bad = 1;
            /* deep43 A-P2-14: PS property/item writes (and
             * reg add) into Run autostart keys block;
             * remove-item cleanup passes. */
            if (!tok_is(base, "remove-item") &&
                (reg_add || tok_is(base, "reg") == 0))
                for (int j = i + 1; j < nt; j++)
                    if (tok_run_persistence_key(toks[j])) bad = 1;
            /* deep44 A-6: weakening key/value writes
             * (Winlogon autologon, WSMan unencrypted/basic)
             * block in write direction; disabling values
             * are modelled by name+value proximity: any
             * mention in a write step blocks (production
             * hardening uses dedicated checks, not raw
             * writes to these keys). */
            if (!tok_is(base, "remove-item") &&
                (reg_add || tok_is(base, "reg") == 0)) {
                static const char *const weak[] = {
                    "autoadminlogon", "defaultpassword",
                    "allowunencrypted", "wsman/localhost",
                    "wsman:\\localhost", NULL
                };
                for (int j = i + 1; j < nt; j++) {
                    char low[1024];
                    tok_lower_into(toks[j], low, sizeof(low));
                    for (int k = 0; weak[k]; k++)
                        if (strstr(low, weak[k])) bad = 1;
                    if (strstr(low, "winlogon") &&
                        (strstr(low, "autologon") ||
                         strstr(low, "defaultusername")))
                        bad = 1;
                }
            }
            continue;
        }
        /* secedit INF 内容形态：[Service General Setting]
         * "crit",4 / Registry Values Services Start=4 */
        if (tok_is(base, "service") && i + 2 < nt &&
            tok_is(toks[i + 1], "general") &&
            tok_is(toks[i + 2], "setting")) {
            for (int j = i + 3; j < nt; j++)
                if (eng_win_critical_service(toks[j])) bad = 1;
            continue;
        }
        /* deep37 A-P1-7/8：Win 原生承载 + 摘组/SID */
        if (tok_is(base, "netsh")) {
            /* deep48 A-P1-2: window to segment end;
             * -r/-u/-p/-c prefix must not push the
             * advfirewall tail past a fixed window */
            if (netsh_toks_forbidden(toks, i + 1, nt)) bad = 1;
            /* deep39 A-P2：netsh exec <file> / netsh -f <file>
             * 脚本内容同查，不可读 fail-closed */
            for (int j = i + 1; j < nt; j++) {
                const char *f = NULL;
                if ((tok_is(toks[j], "exec") ||
                     strcasecmp(toks[j], "-f") == 0) && j + 1 < nt)
                    f = toks[j + 1];
                else if (strncasecmp(toks[j], "-f:", 3) == 0)
                    f = toks[j] + 3;
                if (f && file_content_forbidden(f)) bad = 1;
            }
            continue;
        }
        if (tok_is(base, "schtasks")) {
            if (schtasks_toks_forbidden(toks, i + 1, nt))
                bad = 1;
            continue;
        }
        /* deep45 B-P0-2: dpkg-reconfigure / update-rc.d /
         * chkconfig / rc-update on DM/boot packages */
        if (tok_is(base, "dpkg-reconfigure") ||
            tok_is(base, "update-rc.d") ||
            tok_is(base, "chkconfig") ||
            tok_is(base, "rc-update") ||
            tok_is(base, "invoke-rc.d")) {
            for (int j = i + 1; j < nt; j++)
                if (is_dm_pkg(toks[j]) || is_boot_pkg(toks[j]) ||
                    is_dm_name(toks[j]))
                    bad = 1;
            continue;
        }
        if (tok_is(base, "rundll32")) {
            for (int j = i + 1; j < nt; j++) {
                char low[512]; size_t li = 0;
                for (; toks[j][li] && li < sizeof(low) - 1; li++)
                    low[li] =
                        (char)tolower((unsigned char)toks[j][li]);
                low[li] = '\0';
                if (strstr(low, "exitwindowsex") ||
                    strstr(low, "setsuspendstate") ||
                    strstr(low, "lockworkstation") ||
                    strstr(low, "fileprotocolhandler") ||
                    strstr(low, "url.dll") ||
                    (strstr(low, "shell32") && strstr(low, "http")) ||
                    tok_has_url(toks[j]))
                    bad = 1;
            }
            continue;
        }
        if (tok_any(base, (const char *const[]){
                "wscript", "cscript", "mshta", NULL})) {
            for (int j = i + 1; j < nt; j++) {
                const char *t = toks[j];
                if (strncasecmp(t, "javascript:", 11) == 0 ||
                    strncasecmp(t, "vbscript:", 9) == 0) {
                    if (payload_forbidden_guarded(
                            strchr(t, ':') + 1))
                        bad = 1;
                    continue;
                }
                struct stat st;
                int is_file = stat(t, &st) == 0 &&
                              S_ISREG(st.st_mode);
                /* 选项跳过（//B、-nologo、/E:vbscript 形态）；
                 * 绝对路径脚本（/tmp/x.vbs）是文件不是选项 */
                if (!is_file && t[0] == '/' && t[1] == '/')
                    continue;
                if (!is_file && (t[0] == '-' ||
                    (t[0] == '/' && !strchr(t + 1, '/') &&
                     !strchr(t, '.'))))
                    continue;
                /* deep39 A-P2：首个位置参脚本不可读/不存在/
                 * URL 形态 fail-closed（旧口径不存在放行，
                 * 执行期文件落盘即绕过） */
                if (!is_file) { bad = 1; break; }
                if (payload_recurse_depth < 4 &&
                    file_content_forbidden(t))
                    bad = 1;
                break;
            }
            continue;
        }
        if (tok_is(base, "runas")) {
            int j = i + 1;
            while (j < nt && toks[j][0] == '/') j++;
            if (j < nt &&
                toks_join_payload_forbidden(toks, j, nt))
                bad = 1;
            continue;
        }
        if (tok_is(base, "forfiles")) {
            for (int j = i + 1; j < nt; j++) {
                if ((strcasecmp(toks[j], "/c") == 0 ||
                     strcasecmp(toks[j], "-c") == 0) && j + 1 < nt) {
                    if (toks_join_payload_forbidden(
                            toks, j + 1, nt))
                        bad = 1;
                } else if (strncasecmp(toks[j], "/c:", 3) == 0 &&
                           payload_forbidden_guarded(
                               toks[j] + 3))
                    bad = 1;
            }
            continue;
        }
        /* deep41 A-P2：remove-groupmember 早退删除，
         * 统一走下方 win_native 账户表（与直接 argv
         * 同口径） */
        /* deep39 A-P1-2/A-P1-8/A-P2：Win 原生破坏命令与
         * 承载递归（winrs/psexec/conhost/wt）。psexec 口径：
         * 剥已知选项后承载程序+参数递归同查，无承载程序
         * （交互 shell）fail-closed。 */
        {
            static const char *const win_native[] = {
                "set-mppreference", "add-mppreference",
                "remove-mppreference", "mpcmdrun", "auditpol",
                "reg", "esentutl", "remove-netipaddress",
                "remove-netroute", "remove-netadapter",
                "disable-netfirewallrule",
                "remove-netfirewallrule",
                "enable-netfirewallrule",
                "set-netfirewallrule", "new-netfirewallrule",
                "set-smbserverconfiguration",
                "set-smbclientconfiguration", "set-smbshare",
                "dism",
                "disable-windowsoptionalfeature",
                "enable-windowsoptionalfeature",
                "install-windowsfeature", "add-windowsfeature",
                "pnputil",
                "devcon", "takeown", "icacls", "rd", "rmdir",
                "del", "erase", "dsrm", "dsmod",
                "remove-localuser", "remove-aduser",
                "disable-localuser", "disable-adaccount",
                "enable-localuser", "enable-adaccount",
                "set-localuser", "set-aduser",
                "set-adaccountpassword", "new-localuser",
                "new-aduser", "rename-localuser",
                "add-localgroupmember", "add-adgroupmember",
                "remove-localgroupmember",
                "remove-adgroupmember",
                "remove-localgroup", "remove-adgroup", NULL
            };
            int is_native = win_native_cmd_known(base);
            for (int k = 0; win_native[k]; k++)
                if (tok_is(base, win_native[k])) is_native = 1;
            if (is_native) {
                /* feature 变量值由全 payload 候选判定
                 * 覆盖，窗口判定会把 $f 误作 feature 名 */
                if (!tok_is(base,
                            "disable-windowsoptionalfeature") &&
                    !tok_is(base,
                            "enable-windowsoptionalfeature") &&
                    win_native_toks_forbidden(base, toks,
                        /* account verdict needs assignment/
                         * pipe evidence before the cmdlet */
                        (tok_any(base, (const char *const[]){
                            "remove-localuser", "remove-aduser",
                            "disable-localuser",
                            "disable-adaccount",
                            "enable-localuser",
                            "enable-adaccount", "set-localuser",
                            "set-aduser", "set-adaccountpassword",
                            "new-localuser", "new-aduser",
                            "rename-localuser",
                            "add-localgroupmember",
                            "add-adgroupmember",
                            "remove-localgroupmember",
                            "remove-adgroupmember", NULL})
                         ? 0 : i + 1), nt))
                    bad = 1;
                continue;
            }
        }
        if (tok_is(base, "winrs")) {
            int j = i + 1;
            while (j < nt && toks[j][0] == '-') j++;
            if (j >= nt) bad = 1;
            else if (toks_join_payload_forbidden(toks, j, nt))
                bad = 1;
            continue;
        }
        if (tok_any(base, (const char *const[]){
                "psexec", "psexec64", "paexec", "remcom",
                "winexe", NULL})) {
            int j = i + 1;
            static const char *const val_opts[] = {
                "-u", "-p", "-n", "-w", "-r", "-priority",
                "-e", NULL
            };
            while (j < nt) {
                const char *t = toks[j];
                if (strncmp(t, "//", 2) == 0) { j++; continue; }
                if (t[0] == '-' && t[1]) {
                    int takes = 0;
                    for (int k = 0; val_opts[k]; k++)
                        if (strcasecmp(t, val_opts[k]) == 0) takes = 1;
                    j += takes && j + 1 < nt ? 2 : 1;
                    continue;
                }
                break;
            }
            if (j >= nt) bad = 1; /* 无承载程序=交互 shell */
            else {
                if (toks_join_payload_forbidden(toks, j, nt))
                    bad = 1;
                if (j + 1 >= nt &&
                    (tok_is(argv_base(toks[j]), "cmd") ||
                     tok_is(argv_base(toks[j]), "powershell") ||
                     tok_is(argv_base(toks[j]), "pwsh")))
                    bad = 1;
            }
            continue;
        }
        if (tok_is(base, "conhost") || tok_is(base, "wt")) {
            int j = i + 1;
            while (j < nt && toks[j][0] == '-') {
                /* wt -w <window> / -p <profile> 带值 */
                if ((strcasecmp(toks[j], "-w") == 0 ||
                     strcasecmp(toks[j], "-p") == 0) && j + 1 < nt)
                    j += 2;
                else j++;
            }
            /* wt 子命令 new-tab/split-pane 后才是命令 */
            if (j < nt && (tok_is(toks[j], "new-tab") ||
                           tok_is(toks[j], "split-pane") ||
                           tok_is(toks[j], "nt") ||
                           tok_is(toks[j], "sp")))
                j++;
            if (j >= nt) bad = 1; /* 无承载命令=交互 shell */
            else if (toks_join_payload_forbidden(toks, j, nt))
                bad = 1;
            continue;
        }
        /* 包管理器 mutate + DM/boot 包（同命令段内，遇
         * 下一包管理器/systemctl 词为界粗分段） */
        {
            static const char *const mgrs[] = {
                "apt", "apt-get", "aptitude", "dpkg", "yum", "dnf",
                "zypper", "pacman", "pkg", "apk", "emerge",
                "xbps-install", "xbps-remove", NULL
            };
            int is_mgr = 0;
            const char *mgr_canon = NULL;
            for (int k = 0; mgrs[k]; k++)
                if (tok_is(base, mgrs[k])) {
                    is_mgr = 1;
                    mgr_canon = mgrs[k];
                }
            if (!is_mgr) continue;
            int mutate = tok_is(base, "emerge") ||
                         tok_is(base, "xbps-install") ||
                         tok_is(base, "xbps-remove");
            int simulate = 0, has_pkg = 0, after_dd = 0;
            for (int j = i + 1; j < nt; j++) {
                const char *t = toks[j];
                /* deep43 B-P2-4: apt -t/-o/-c/-a values are
                 * not verbs/packages/simulate markers */
                if (!after_dd &&
                    apt_opt_value_kind(mgr_canon, t) == 1) {
                    j++; /* skip value token */
                    continue;
                }
                if (!after_dd &&
                    apt_opt_value_kind(mgr_canon, t) == 2)
                    continue;
                /* deep38 B-P1-2：下一包管理器/systemctl 词
                 * 断段；-- 后是操作数区，-s/install 不再是
                 * 选项/verb（包名仍查）。simulate 只同段
                 * 选项区生效，后段 -s 不抑制本段。 */
                if (tok_is(argv_base(t), "systemctl") ||
                    tok_is(argv_base(t), "service")) break;
                {
                    int next_mgr = 0;
                    for (int k = 0; mgrs[k]; k++)
                        if (tok_is(argv_base(t), mgrs[k]))
                            next_mgr = 1;
                    if (next_mgr) break;
                }
                if (strcmp(t, "--") == 0) { after_dd = 1; continue; }
                if (!after_dd &&
                    (strcmp(t, "-s") == 0 || strcmp(t, "--simulate") == 0 ||
                     strcmp(t, "--dry-run") == 0 ||
                     strcmp(t, "--print") == 0 ||
                     strcmp(t, "--pretend") == 0 || strcmp(t, "-p") == 0 ||
                     (t[0] == '-' && t[1] && t[1] != '-' &&
                      !strchr("otca", t[1]) &&
                      strchr(t + 1, 's') != NULL)))
                    simulate = 1;
                if (!after_dd && pkg_mutate_tok(mgr_canon, t))
                    mutate = 1;
                if ((after_dd || t[0] != '-') &&
                    (is_dm_pkg(t) || is_boot_pkg(t)))
                    has_pkg = 1;
                if (pkg_glued_operand_bad(t)) has_pkg = 1;
            }
            if (mutate && has_pkg && !simulate) bad = 1;
        }
    }
    free(toks);
    free(copy);
    return bad;
}
static int encoded_payload_forbidden(const char *enc);
/* deep33 B-P1-3：-Command 内二次编码/动态执行。iex /
 * Invoke-Expression / [scriptblock]::Create 在排队载荷中
 * 一律拒绝（生产 q_ps 不用）；FromBase64String 提取
 * base64 长串递归解码同查。 */

/* deep45 B-P0-1: shell constant propagation. Simple
 * assignments a=reb; b=oot; $a$b / ${a}boot are expanded
 * and the substituted payload rescanned. Unknown
 * dynamic forms fail-closed in the dynamic scan below;
 * arbitrary obfuscation remains a stated residual. */
static int shell_const_prop_forbidden(const char *payload)
{
    static int depth = 0;
    if (depth > 3) return 1;
    struct { char name[64]; char val[256]; } asg[32];
    int na = 0;
    size_t n = strlen(payload);
    for (size_t i = 0; i < n && na < 32; i++) {
        int at_cmd = i == 0 || strchr(";&|(\n", payload[i - 1]) ||
                     (payload[i - 1] == ' ' && i >= 2 &&
                      strchr(";&|(", payload[i - 2]));
        if (!at_cmd) continue;
        if (!(isalpha((unsigned char)payload[i]) ||
              payload[i] == '_'))
            continue;
        size_t j = i;
        while (j < n && (isalnum((unsigned char)payload[j]) ||
                         payload[j] == '_'))
            j++;
        if (j >= n || payload[j] != '=' || j - i >= 64)
            continue;
        /* value: quoted/concatenated or bare token */
        char val[256]; size_t vw = 0;
        size_t k = j + 1;
        while (k < n && vw < 250) {
            char c = payload[k];
            if (c == '\'' || c == '"') {
                char q = c; k++;
                while (k < n && payload[k] != q && vw < 250)
                    val[vw++] = payload[k++];
                if (k < n) k++;
                continue;
            }
            if (c == '+') { k++; continue; }
            if (isspace((unsigned char)c) ||
                strchr(";&|()<>", c))
                break;
            val[vw++] = c; k++;
        }
        val[vw] = '\0';
        if (!vw) continue;
        memcpy(asg[na].name, payload + i, j - i);
        asg[na].name[j - i] = '\0';
        snprintf(asg[na].val, sizeof(asg[na].val), "%s", val);
        na++;
        i = k > i ? k - 1 : i;
    }
    if (!na) return 0;
    /* substitute $name / ${name} */
    struct sbuf sb; sb_init(&sb);
    int changed = 0;
    for (size_t i = 0; i < n; ) {
        if (payload[i] == '$' && i + 1 < n) {
            char name[64]; size_t nl = 0, adv = 0;
            if (payload[i + 1] == '{') {
                size_t j = i + 2;
                while (j < n && payload[j] != '}' &&
                       nl < 63)
                    name[nl++] = payload[j++];
                if (j < n && payload[j] == '}') adv = j - i + 1;
            } else if (isalpha((unsigned char)payload[i + 1]) ||
                       payload[i + 1] == '_') {
                size_t j = i + 1;
                while (j < n &&
                       (isalnum((unsigned char)payload[j]) ||
                        payload[j] == '_') && nl < 63)
                    name[nl++] = payload[j++];
                adv = j - i;
            }
            name[nl] = '\0';
            int hit = -1;
            if (adv)
                for (int a = 0; a < na; a++)
                    if (strcmp(asg[a].name, name) == 0)
                        hit = a;
            if (hit >= 0) {
                sb_add(&sb, asg[hit].val);
                i += adv;
                changed = 1;
                continue;
            }
        }
        char ch[2] = {payload[i], '\0'};
        sb_add(&sb, ch);
        i++;
    }
    int bad = 0;
    if (changed && sb.buf) {
        depth++;
        bad = payload_forbidden(sb.buf);
        depth--;
    }
    free(sb.buf);
    return bad;
}
static int low_word_at(const char *low, const char *word)
{
    size_t wl = strlen(word);
    for (const char *p = low; (p = strstr(p, word)) != NULL;
         p++) {
        int before_ok = p == low ||
            !(isalnum((unsigned char)p[-1]) || p[-1] == '_' ||
              p[-1] == '$' || p[-1] == '.' || p[-1] == '-');
        char after = p[wl];
        int after_ok = !(isalnum((unsigned char)after) ||
                         after == '_' || after == '-');
        if (before_ok && after_ok) return 1;
    }
    return 0;
}
static int payload_dynamic_exec_forbidden(const char *payload)
{
    static int depth = 0;
    if (depth > 4) return 1;
    size_t n = strlen(payload);
    char *low = xmalloc(n + 1);
    for (size_t i = 0; i < n; i++)
        low[i] = (char)tolower((unsigned char)payload[i]);
    low[n] = '\0';
    int bad = 0;
    if (strstr(low, "invoke-expression") ||
        (strstr(low, "scriptblock") && strstr(low, "create")))
        bad = 1;
    if (!bad) {
        for (const char *p = low; (p = strstr(p, "iex")) != NULL; p++) {
            int before_ok = (p == low ||
                !(isalnum((unsigned char)p[-1]) || p[-1] == '_'));
            char after = p[3];
            int after_ok = !(isalnum((unsigned char)after) || after == '_');
            if (before_ok && after_ok) { bad = 1; break; }
        }
    }
    /* deep45 B-P0-1: shell dynamic execution fail-closed:
     * eval, pipe/process-substitution into a shell or
     * interpreter, decode-to-exec carriers, variable in
     * command/verb position, chr()拼字. Production
     * payloads use none of these forms. */
    if (!bad && low_word_at(low, "eval")) bad = 1;
    if (!bad) {
        static const char *const shells[] = {
            "sh", "bash", "zsh", "dash", "ksh", "fish",
            "csh", "tcsh", "ash", "python", "python3",
            "perl", "ruby", "node", "php", "lua", "pwsh",
            "powershell", NULL
        };
        for (const char *p = low; *p && !bad; p++) {
            if (*p != '|') continue;
            const char *q = p + 1;
            if (*q == '|' || *q == '&') q++;
            while (*q == ' ' || *q == '\t') q++;
            if (strncmp(q, "sudo ", 5) == 0) q += 5;
            if (strncmp(q, "/bin/", 5) == 0) q += 5;
            if (strncmp(q, "/usr/bin/", 9) == 0) q += 9;
            for (int k = 0; shells[k]; k++) {
                size_t wl = strlen(shells[k]);
                if (strncmp(q, shells[k], wl) == 0 &&
                    !(isalnum((unsigned char)q[wl]) ||
                      q[wl] == '_' || q[wl] == '-'))
                    bad = 1;
            }
        }
        if (strstr(low, ">(") || strstr(low, "<(")) {
            static const char *const carr[] = {
                "curl", "wget", "base64", "sh", "bash",
                "python", "perl", NULL
            };
            for (int k = 0; carr[k]; k++)
                if (low_word_at(low, carr[k])) bad = 1;
        }
    }
    if (!bad) {
        /* decode carriers */
        const char *b64 = strstr(low, "base64");
        if (b64 && (strstr(b64, " -d") ||
                    strstr(b64, "--decode") ||
                    strstr(b64, " -D")))
            bad = 1;
        if (strstr(low, "xxd -r") || strstr(low, "xxd -revert") ||
            low_word_at(low, "uudecode"))
            bad = 1;
        if (strstr(low, "openssl") && strstr(low, "enc") &&
            strstr(low, " -d"))
            bad = 1;
        if ((low_word_at(low, "printf") ||
             strstr(low, "$'")) &&
            strstr(payload, "\\x"))
            bad = 1;
        /* command substitution of download/decode */
        for (const char *p = low; (p = strstr(p, "$(")) != NULL;
             p += 2) {
            char win[96];
            snprintf(win, sizeof(win), "%s", p);
            if (strstr(win, "curl") || strstr(win, "wget") ||
                strstr(win, "base64") || strstr(win, "printf") ||
                strstr(win, "xxd"))
                bad = 1;
        }
        /* exec of a variable / substitution */
        for (const char *p = low; (p = strstr(p, "exec")) != NULL;
             p += 4) {
            int before_ok = p == low ||
                !(isalnum((unsigned char)p[-1]) ||
                  p[-1] == '_' || p[-1] == '.');
            const char *q = p + 4;
            while (*q == ' ') q++;
            if (before_ok && *q == '$') bad = 1;
        }
        /* variable in command position (shell forms):
         * $a$b, ${a}suffix, $1/$@ at statement start,
         * mutate-verb position filled by a variable */
        for (size_t i = 0; i < n && !bad; i++) {
            if (low[i] != '$') continue;
            int at_cmd = i == 0;
            for (size_t k = i; k > 0; k--) {
                if (low[k - 1] == ' ' || low[k - 1] == '\t')
                    continue;
                at_cmd = strchr(";&|(\n", low[k - 1]) != NULL;
                break;
            }
            if (at_cmd && i + 1 < n &&
                (isdigit((unsigned char)low[i + 1]) ||
                 low[i + 1] == '@' || low[i + 1] == '*'))
                bad = 1;
            if (at_cmd && low[i + 1] == '{') {
                const char *close = strchr(low + i, '}');
                if (close && isalpha((unsigned char)close[1]))
                    bad = 1;
            }
            if (at_cmd && (isalpha((unsigned char)low[i + 1]) ||
                           low[i + 1] == '_')) {
                size_t j = i + 1;
                while (j < n &&
                       (isalnum((unsigned char)low[j]) ||
                        low[j] == '_'))
                    j++;
                if (j < n && low[j] == '$') bad = 1;
            }
        }
        static const char *const verb_hosts[] = {
            "systemctl $", "service $", "apt-get $",
            "apt $", "dpkg $", "invoke-command $", NULL
        };
        for (int k = 0; verb_hosts[k]; k++) {
            const char *vh = low;
            while ((vh = strstr(vh, verb_hosts[k])) != NULL) {
                /* word boundary: Get-Service $x is not
                 * the service(8) verb host */
                if (vh == low ||
                    !(isalnum((unsigned char)vh[-1]) ||
                      vh[-1] == '-' || vh[-1] == '_'))
                    bad = 1;
                vh++;
            }
        }
        /* chr()/fromCharCode/[char]拼字: decode and scan */
        {
            char dec[512]; size_t dw = 0; int nchr = 0;
            for (const char *p = low; *p && dw < 500; p++) {
                const char *num = NULL;
                if (strncmp(p, "chr(", 4) == 0) num = p + 4;
                else if (strncmp(p, "fromcharcode(", 13) == 0)
                    num = p + 13;
                else if (strncmp(p, "[char]", 6) == 0)
                    num = p + 6;
                if (!num) continue;
                while (*num == ' ') num++;
                char *end = NULL;
                long v = strtol(num, &end, 0);
                if (end != num && v > 0 && v < 128) {
                    dec[dw++] = (char)v;
                    nchr++;
                    /* fromCharCode(a,b,c) list */
                    while (end && *end == ',') {
                        char *e2 = NULL;
                        long v2 = strtol(end + 1, &e2, 0);
                        if (e2 == end + 1 || v2 <= 0 ||
                            v2 >= 128 || dw >= 500)
                            break;
                        dec[dw++] = (char)v2;
                        nchr++;
                        end = e2;
                    }
                }
            }
            dec[dw] = '\0';
            if (nchr >= 3 && depth <= 4) {
                depth++;
                if (payload_forbidden(dec)) bad = 1;
                depth--;
            }
        }
    }
    if (!bad && strstr(low, "frombase64string")) {
        /* 提取 base64 长串递归查；无可提取长串（变量承载）
         * fail-closed */
        int found = 0;
        for (size_t i = 0; i < n && !bad; ) {
            unsigned char c = (unsigned char)payload[i];
            if (!(isalnum(c) || c == '+' || c == '/' || c == '=')) {
                i++;
                continue;
            }
            size_t j = i;
            while (j < n) {
                unsigned char d = (unsigned char)payload[j];
                if (!(isalnum(d) || d == '+' || d == '/' || d == '='))
                    break;
                j++;
            }
            if (j - i >= 40) {
                found = 1;
                size_t len = j - i;
                while (len % 4 == 1) len--;
                char *enc = xmalloc(len + 1);
                memcpy(enc, payload + i, len);
                enc[len] = '\0';
                depth++;
                if (encoded_payload_forbidden(enc)) bad = 1;
                depth--;
                free(enc);
            }
            i = j;
        }
        if (!found) bad = 1;
    }
    free(low);
    return bad;
}
/* deep29 B-P1-1：-EncodedCommand 载荷解码后同查 payload_forbidden；
 * 解码失败 fail-closed（返回 1=禁止）。PowerShell 编码为
 * base64(UTF-16LE)；同时容忍 UTF-8 明文 base64（同样解出查）。 */
static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
static int encoded_payload_forbidden(const char *enc)
{
    if (!enc || !*enc) return 1; /* 空载荷 fail-closed */
    size_t el = strlen(enc);
    if (el % 4 != 0 || el > 1048576) return 1;
    unsigned char *raw = xmalloc(el / 4 * 3 + 3);
    size_t rn = 0;
    for (size_t i = 0; i < el; i += 4) {
        int v[4], pad = 0;
        for (int k = 0; k < 4; k++) {
            if (enc[i+k] == '=') { v[k] = 0; pad++; }
            else { v[k] = b64_val(enc[i+k]); if (v[k] < 0 || pad) { free(raw); return 1; } }
        }
        if (pad > 2) { free(raw); return 1; }
        raw[rn++] = (unsigned char)((v[0] << 2) | (v[1] >> 4));
        if (pad < 2) raw[rn++] = (unsigned char)(((v[1] & 15) << 4) | (v[2] >> 2));
        if (pad < 1) raw[rn++] = (unsigned char)(((v[2] & 3) << 6) | v[3]);
    }
    /* deep30 B-P1-1：无条件双路解码同查。UTF-16LE 路：每
     * code unit 高字节非 0 以 '?' 占位（U+0100 低字节 0 不再
     * 截断 C 串）；原始字节路：NUL 以 '?' 占位（中文注释占
     * 多数时奇数字节零占比判定失效、后段危险词仍须查到）。
     * 任一路命中即禁止。 */
    char *text = xmalloc(rn + 1);
    for (size_t i = 0; i < rn; i++)
        text[i] = raw[i] ? (char)raw[i] : '?';
    text[rn] = '\0';
    int bad_raw = payload_forbidden(text);
    free(text);
    if (bad_raw) { free(raw); return 1; }
    text = xmalloc(rn / 2 + 2);
    size_t tn = 0;
    for (size_t i = 0; i + 1 < rn; i += 2)
        text[tn++] = raw[i+1] == 0 && raw[i] ? (char)raw[i] : '?';
    if (rn % 2 == 1) text[tn++] = raw[rn-1] ? (char)raw[rn-1] : '?';
    text[tn] = '\0';
    free(raw);
    int bad = payload_forbidden(text);
    free(text);
    return bad;
}
/* PowerShell 参数缩写：-e/-ec/-enc/.../-encodedcommand 与
 * -c/-co/.../-command 均为合法前缀缩写，冒号形态 -Command:x
 * 同判。返回 1=command 2=encoded，*val 指向冒号后值或 NULL。 */
static int ps_param_kind(const char *arg, const char **val)
{
    *val = NULL;
    if (!arg || !arg[1]) return 0;
    /* deep30 B-P1-1：PowerShell 接受 en/em dash（U+2013/U+2014
     * 等 U+2010..U+2015）作参数横线，同判。 */
    const char *name;
    if (arg[0] == '-' || arg[0] == '/') name = arg + 1;
    else if ((unsigned char)arg[0] == 0xE2 && (unsigned char)arg[1] == 0x80 &&
             (unsigned char)arg[2] >= 0x90 && (unsigned char)arg[2] <= 0x95)
        name = arg + 3;
    else return 0;
    if (!*name) return 0;
    const char *colon = strchr(name, ':');
    size_t nl = colon ? (size_t)(colon - name) : strlen(name);
    if (nl == 0) return 0;
    /* deep31 B-P2-3：疑似 pwsh -CommandWithArgs 先于 command
     * 判定（nl>7 的 command 前缀）；-File 前缀 kind=3，
     * 脚本内容同查（-force 等长名 nl>4 不误判）。 */
    if (nl > 7 && nl <= 15 &&
        strncasecmp(name, "commandwithargs", nl) == 0) {
        if (colon) *val = colon + 1;
        return 1;
    }
    if (nl <= 4 && strncasecmp(name, "file", nl) == 0) {
        if (colon) *val = colon + 1;
        return 3;
    }
    if (nl <= 7 && strncasecmp(name, "command", nl) == 0) {
        if (colon) *val = colon + 1;
        return 1;
    }
    if (nl <= 14 && strncasecmp(name, "encodedcommand", nl) == 0) {
        if (colon) *val = colon + 1;
        return 2;
    }
    return 0;
}
/* deep31 B-P2-3：文件内容同查（reg import / powershell -File
 * 共用）。双路：原始字节 NUL 换 '?' 路 + 去 NUL 路（UTF-16LE/
 * BE 的 ASCII 均可读，旧口径 UTF-16LE .reg 含 NUL 被换 '?'
 * 绕过）；跨块 256 字节重叠扫；不可读 fail-closed。 */
static int file_content_forbidden(const char *path)
{
    if (!path || !*path) return 1;
    /* dg：FIFO/设备 fopen 阻塞挂死守卫——只接受普通文件 */
    {
        struct stat fst;
        if (lstat(path, &fst) != 0 || !S_ISREG(fst.st_mode))
            return 1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) return 1;
    char buf[65536];
    size_t got;
    int hit = 0;
    while ((got = fread(buf, 1, sizeof(buf) - 1, fp)) > 0) {
        char *raw = xmalloc(got + 1);
        char *denul = xmalloc(got + 1);
        size_t dn = 0;
        for (size_t q = 0; q < got; q++) {
            raw[q] = buf[q] ? buf[q] : '?';
            if (buf[q]) denul[dn++] = buf[q];
        }
        raw[got] = '\0';
        denul[dn] = '\0';
        if (protected_path_forbidden(raw) || payload_forbidden(raw) ||
            protected_path_forbidden(denul) || payload_forbidden(denul))
            hit = 1;
        free(raw);
        free(denul);
        if (hit) break;
        if (got < sizeof(buf) - 1) break;
        if (fseek(fp, -8192, SEEK_CUR) != 0) break;
    }
    fclose(fp);
    return hit;
}
/* deep31 B-P2-3 疑似硬链接别名：atomic_write 是 mkstemp+rename
 * 换目录项，别名内容不被改，FS 写安全不需拒；真正风险是原地
 * 改命令（chmod/truncate/dd/tee/cp 覆盖目标）经别名改到受保护
 * inode。目标 nlink>1 且与已知 protected 路径同 dev+ino 即拒。 */
static int protected_inode_alias(const char *path)
{
    if (!path) return 0;
    {   /* parent-dir symlink alias landing on protected */
        char *eff = txn_effective_path(path);
        int bad = eff && protected_path_forbidden(eff);
        free(eff);
        if (bad) return 1;
    }
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_nlink <= 1)
        return 0;
    static const char *const known[] = {
        "/etc/default/grub", "/boot/grub/grub.cfg",
        "/boot/grub2/grub.cfg", "/etc/X11/default-display-manager",
        "/etc/systemd/system/display-manager.service",
        "/lib/systemd/system/display-manager.service",
        "/usr/lib/systemd/system/display-manager.service",
        "/etc/systemd/system/default.target",
        "/lib/systemd/system/default.target",
        "/usr/lib/systemd/system/default.target",
        "/lib/systemd/system/graphical.target",
        "/usr/lib/systemd/system/graphical.target", NULL
    };
    for (int i = 0; known[i]; i++) {
        struct stat ks;
        if (strcmp(path, known[i]) == 0) continue;
        if (stat(known[i], &ks) == 0 &&
            ks.st_dev == st.st_dev && ks.st_ino == st.st_ino)
            return 1;
    }
    return 0;
}

/* deep39 A-P1-1：PowerShell host 参数建模。返回 1=带值参数
 * （无冒号值时吃下一 token）、2=无值 flag、0=非 host 参数
 * （裸位置参数）。host 接受唯一前缀缩写（-nop/-ep/-w）；
 * 前缀歧义时按 flag 处理（不吞下一 token，下一 token 按
 * 位置参数同查，保守方向）。command/file/encodedcommand
 * 由 ps_param_kind 先行判定，不在此表。 */
static int ps_host_param_kind(const char *arg, int is_pwsh,
                              const char **val)
{
    *val = NULL;
    if (!arg || !arg[1]) return 0;
    const char *name;
    if (arg[0] == '-' || arg[0] == '/') name = arg + 1;
    else if ((unsigned char)arg[0] == 0xE2 &&
             (unsigned char)arg[1] == 0x80 &&
             (unsigned char)arg[2] >= 0x90 &&
             (unsigned char)arg[2] <= 0x95)
        name = arg + 3;
    else return 0;
    if (!*name) return 0;
    const char *colon = strchr(name, ':');
    size_t nl = colon ? (size_t)(colon - name) : strlen(name);
    if (nl == 0) return 0;
    static const char *const val_params[] = {
        "inputformat", "outputformat", "windowstyle",
        "executionpolicy", "configurationname",
        "configurationfile", "custompipename", "settingsfile",
        "workingdirectory", NULL
    };
    static const char *const flag_params[] = {
        "nologo", "noexit", "sta", "mta", "noprofile",
        "noninteractive", "login", "interactive",
        "sshservermode", "servermode", "help", NULL
    };
    int matches = 0, kind = 0, mixed = 0;
    /* -Version：powershell.exe 带值，pwsh 为版本 flag */
    if (nl <= 7 && strncasecmp(name, "version", nl) == 0) {
        if (colon) *val = colon + 1;
        return is_pwsh ? 2 : 1;
    }
    for (int k = 0; val_params[k]; k++)
        if (nl <= strlen(val_params[k]) &&
            strncasecmp(name, val_params[k], nl) == 0) {
            matches++;
            if (kind && kind != 1) mixed = 1;
            kind = 1;
        }
    for (int k = 0; flag_params[k]; k++)
        if (nl <= strlen(flag_params[k]) &&
            strncasecmp(name, flag_params[k], nl) == 0) {
            matches++;
            if (kind && kind != 2) mixed = 1;
            if (!kind) kind = 2;
        }
    if (matches == 0) return 0;
    /* 同类多匹配（-w=windowstyle/workingdirectory 均带值、
     * -n* 均 flag）按该类处理；混合歧义不吞下一 token */
    if (mixed) return 2;
    if (colon) *val = colon + 1;
    return kind;
}

/* deep39 B-P1-6：解释器预载文件同查。候选路径逐个试
 * （原样 + 扩展名补全），已存在常规文件查内容；不存在
 * 放行（预载缺失执行必失败，与脚本文件口径一致；
 * wscript 类显式 fail-closed 不在此列）。值本身含危险
 * payload 词亦拦（模块名承载）。 */
static int preload_value_forbidden(const char *val,
                                   const char *const *exts)
{
    if (!val || !*val) return 0;
    if (payload_forbidden(val)) return 1;
    struct stat st;
    if (stat(val, &st) == 0 && S_ISREG(st.st_mode))
        return file_content_forbidden(val);
    if (exts) {
        for (int i = 0; exts[i]; i++) {
            char cand[4096];
            snprintf(cand, sizeof(cand), "%s%s", val, exts[i]);
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode))
                return file_content_forbidden(cand);
        }
    }
    return 0;
}
/* python -m / perl -M 模块名解析：a.b.c -> a/b/c.py 等
 * cwd 相对候选（搜索路径全解析不可行，残余明示）。 */
static int module_value_forbidden(const char *val, const char *ext,
                                  const char *sep)
{
    if (!val || !*val) return 0;
    if (payload_forbidden(val)) return 1;
    char path[1024];
    size_t li = 0;
    for (; val[li] && val[li] != '=' && li + 1 < sizeof(path); li++)
        path[li] = val[li] == sep[0] ? '/' : val[li];
    path[li] = '\0';
    static const char *const suffixes[] = {"", NULL};
    (void)suffixes;
    char cand[1200];
    struct stat st;
    snprintf(cand, sizeof(cand), "%s%s", path, ext);
    if (stat(cand, &st) == 0 && S_ISREG(st.st_mode))
        return file_content_forbidden(cand);
    snprintf(cand, sizeof(cand), "%s/__init__%s", path, ext);
    if (stat(cand, &st) == 0 && S_ISREG(st.st_mode))
        return file_content_forbidden(cand);
    return 0;
}
static int argv_payload_forbidden(char **argv)
{
    if (!argv) return 0;
    for (int i = 0; argv[i]; i++) {
        const char *base = argv_base(argv[i]);
        /* env -S 'cmd ...' / --split-string=cmd / -S cmd */
        if (base_is(base, "env")) {
            for (int j = i + 1; argv[j]; j++) {
                /* deep40 B-P1-6: separated --split-string
                 * value and clustered -iS/-S forms */
                if ((strcmp(argv[j], "-S") == 0 ||
                     strcmp(argv[j], "--split-string") == 0) &&
                    argv[j + 1] &&
                    payload_forbidden(argv[j + 1])) return 1;
                if (strncmp(argv[j], "--split-string=", 15) == 0 &&
                    payload_forbidden(argv[j] + 15)) return 1;
                if (argv[j][0] == '-' && argv[j][1] &&
                    argv[j][1] != '-') {
                    const char *sp = strchr(argv[j], 'S');
                    if (sp && sp[1] &&
                        payload_forbidden(sp + 1)) return 1;
                    if (sp && !sp[1] && argv[j + 1] &&
                        payload_forbidden(argv[j + 1]))
                        return 1;
                }
            }
        }
        /* deep40 B-P1-6: watch/script string carriers --
         * watch joins args into sh -c, script -c takes a
         * command string; both payload-checked. */
        if (base_is(base, "watch")) {
            struct sbuf sb; sb_init(&sb);
            for (int j = i + 1; argv[j]; j++) {
                if (strcmp(argv[j], "-n") == 0 ||
                    strcmp(argv[j], "--interval") == 0) {
                    j++; continue;
                }
                if (strncmp(argv[j], "--interval=", 11) == 0 ||
                    (argv[j][0] == '-' && argv[j][1] &&
                     !strchr(argv[j], ' ')))
                    continue;
                if (sb.buf && sb.buf[0]) sb_add(&sb, " ");
                sb_add(&sb, argv[j]);
                if (payload_forbidden(argv[j])) {
                    free(sb.buf); return 1;
                }
            }
            int bad = sb.buf && payload_forbidden(sb.buf);
            free(sb.buf);
            if (bad) return 1;
        }
        if (base_is(base, "script")) {
            for (int j = i + 1; argv[j]; j++) {
                const char *v = NULL;
                if ((strcmp(argv[j], "-c") == 0 ||
                     strcmp(argv[j], "--command") == 0) &&
                    argv[j + 1])
                    v = argv[j + 1];
                else if (strncmp(argv[j], "--command=", 10) == 0)
                    v = argv[j] + 10;
                else if (strncmp(argv[j], "-c", 2) == 0 &&
                         argv[j][2])
                    v = argv[j] + 2;
                if (v && payload_forbidden(v)) return 1;
            }
        }
        /* deep40 B-P1-6/A-P2: preload/startup variable
         * assignments anywhere in argv (env LD_PRELOAD=,
         * sudo VAR=, systemd-run --setenv=VAR=, bare
         * assignment prefix) block outright -- production
         * steps never set these; env pointing at system
         * paths via PATH-like vars is checked in payload
         * structural scan. */
        {
            static const char *const preload_vars[] = {
                "LD_PRELOAD=", "LD_AUDIT=", "LD_LIBRARY_PATH=",
                "DYLD_INSERT_LIBRARIES=", "DYLD_LIBRARY_PATH=",
                "BASH_ENV=", "ENV=", "ZDOTDIR=",
                "PYTHONSTARTUP=", "PYTHONPATH=", "PERL5OPT=",
                "PERL5LIB=", "RUBYOPT=", "RUBYLIB=",
                "NODE_OPTIONS=", "GCONV_PATH=", "LOCPATH=",
                "GLIBC_TUNABLES=", NULL
            };
            for (int j = i; argv[j]; j++) {
                const char *t = argv[j];
                if (strncmp(t, "--setenv=", 9) == 0) t += 9;
                else if (strncmp(t, "--setenv", 8) == 0 &&
                         argv[j + 1])
                    t = argv[j + 1];
                for (int k = 0; preload_vars[k]; k++)
                    if (strncmp(t, preload_vars[k],
                                strlen(preload_vars[k])) == 0)
                        return 1;
            }
        }
        /* deep38 B-P1-1：解释器承载按解释器建模内联选项。
         * shell 只认 -c（-e 是 errexit，bash -e script.sh
         * 必须查脚本内容；fish 另 -C/--init-command）；
         * python -c、perl/ruby/lua -e（perl 另 -E）、
         * node -e/-p/--eval/--print、php -r（及 -B/-E/-R/-F
         * 代码段、-f 文件）。确有内联载荷才抑制脚本检查，
         * 否则首个位置参数为脚本文件查内容（已存在常规
         * 文件才查，不存在执行必失败、exec_chain 执行期
         * 复查兜底）。带值长选项（bash --rcfile/--init-file
         * 等）跳过其值再取脚本，值不得误作脚本。 */
        {
            enum { IK_NONE, IK_SHELL, IK_PYTHON, IK_PERL,
                   IK_RUBY, IK_NODE, IK_PHP, IK_LUA,
                   IK_GENERIC } ik = IK_NONE;
            char nb[256];
            base_norm(base, nb, sizeof(nb));
            static const struct { const char *name; int kind; }
            iktab[] = {
                {"sh", IK_SHELL}, {"bash", IK_SHELL},
                {"zsh", IK_SHELL}, {"dash", IK_SHELL},
                {"ksh", IK_SHELL}, {"fish", IK_SHELL},
                /* deep45 B-P1-4 interpreters */
                {"csh", IK_SHELL}, {"tcsh", IK_SHELL},
                {"ash", IK_SHELL}, {"rc", IK_SHELL},
                {"python", IK_PYTHON}, {"python3", IK_PYTHON},
                {"perl", IK_PERL}, {"ruby", IK_RUBY},
                {"node", IK_NODE}, {"php", IK_PHP},
                {"lua", IK_LUA}, {"luajit", IK_LUA},
                {"tclsh", IK_GENERIC}, {"expect", IK_GENERIC},
                {"guile", IK_GENERIC}, {"racket", IK_GENERIC},
                {"sbcl", IK_GENERIC}, {"octave", IK_GENERIC},
                {"rscript", IK_GENERIC}, {"julia", IK_GENERIC},
                {"groovy", IK_GENERIC}, {"qjs", IK_GENERIC},
                {"bun", IK_GENERIC}, {"deno", IK_GENERIC},
                {NULL, IK_NONE}
            };
            for (int k = 0; iktab[k].name; k++) {
                size_t nl = strlen(iktab[k].name);
                if (strcmp(nb, iktab[k].name) == 0) {
                    ik = iktab[k].kind;
                    break;
                }
                /* 版本化名 python3.11/perl5/php8.2/lua5.4 */
                if (iktab[k].kind != IK_SHELL &&
                    strncmp(nb, iktab[k].name, nl) == 0 &&
                    nb[nl] && strspn(nb + nl, "0123456789.") ==
                        strlen(nb + nl)) {
                    ik = iktab[k].kind;
                    break;
                }
            }
            if (ik != IK_NONE) {
                const char *inline_short =
                    ik == IK_SHELL ? (base_is(base, "fish") ? "cC" : "c") :
                    ik == IK_PYTHON ? "c" :
                    ik == IK_PERL ? "eE" :
                    ik == IK_RUBY ? "e" :
                    ik == IK_NODE ? "ep" :
                    ik == IK_PHP ? "rBERF" :
                    ik == IK_GENERIC ? "ec" : "e";
                const char *value_short =
                    ik == IK_SHELL ? (base_is(base, "fish") ? "d" : "oO") :
                    ik == IK_PYTHON ? "WXm" :
                    ik == IK_PERL ? "IMFm" :
                    ik == IK_RUBY ? "IrEC" :
                    ik == IK_NODE ? "r" :
                    ik == IK_PHP ? "cdzStf" :
                    ik == IK_GENERIC ? "lL" : "l";
                static const char *const shell_lv[] = {
                    "rcfile", "init-file", "emulate", NULL
                };
                static const char *const node_lv[] = {
                    "require", "import", "input-type", "loader",
                    "experimental-loader", "conditions", NULL
                };
                static const char *const py_lv[] = {
                    "check-hash-based-pycs", NULL
                };
                static const char *const ruby_lv[] = {
                    "encoding", "external-encoding",
                    "internal-encoding", NULL
                };
                const char *const *long_vals =
                    ik == IK_SHELL ? shell_lv :
                    ik == IK_NODE ? node_lv :
                    ik == IK_PYTHON ? py_lv :
                    ik == IK_RUBY ? ruby_lv : NULL;
                int has_inline = 0, no_script = 0;
                const char *script = NULL;
                for (int j = i + 1; argv[j]; j++) {
                    const char *a = argv[j];
                    if (strcmp(a, "--") == 0) {
                        if (argv[j + 1]) script = argv[j + 1];
                        break;
                    }
                    if (strcmp(a, "-") == 0) { script = a; break; }
                    if (a[0] == '-' && a[1] == '-' && a[2]) {
                        const char *eq = strchr(a + 2, '=');
                        size_t nl = eq ? (size_t)(eq - (a + 2))
                                       : strlen(a + 2);
                        int is_inline_long =
                            (ik == IK_GENERIC &&
                             nl == 4 &&
                             strncmp(a + 2, "eval", 4) == 0) ||
                            (ik == IK_PHP && nl == 3 &&
                             strncmp(a + 2, "run", 3) == 0) ||
                            (ik == IK_NODE &&
                             ((nl == 4 && strncmp(a + 2, "eval", 4) == 0) ||
                              (nl == 5 && strncmp(a + 2, "print", 5) == 0))) ||
                            (ik == IK_SHELL && base_is(base, "fish") &&
                             nl == 12 &&
                             strncmp(a + 2, "init-command", 12) == 0);
                        if (is_inline_long) {
                            const char *pay = eq ? eq + 1 : argv[j + 1];
                            if (pay && payload_forbidden(pay)) return 1;
                            has_inline = 1;
                            if (!eq && argv[j + 1]) j++;
                            continue;
                        }
                        if (long_vals) {
                            for (int k = 0; long_vals[k]; k++) {
                                if (strlen(long_vals[k]) != nl ||
                                    strncmp(a + 2, long_vals[k], nl) != 0)
                                    continue;
                                const char *lv = eq ? eq + 1
                                                    : argv[j + 1];
                                /* deep39 B-P1-6：预载长选项查
                                 * 文件（node --require/--import/
                                 * --loader、bash --rcfile/
                                 * --init-file） */
                                int is_preload =
                                    (ik == IK_NODE &&
                                     (strcmp(long_vals[k], "require") == 0 ||
                                      strcmp(long_vals[k], "import") == 0 ||
                                      strcmp(long_vals[k], "loader") == 0 ||
                                      strcmp(long_vals[k],
                                             "experimental-loader") == 0)) ||
                                    (ik == IK_SHELL &&
                                     (strcmp(long_vals[k], "rcfile") == 0 ||
                                      strcmp(long_vals[k],
                                             "init-file") == 0));
                                if (is_preload && lv) {
                                    static const char *const jsext[] = {
                                        ".js", ".cjs", ".mjs", NULL
                                    };
                                    if (preload_value_forbidden(
                                            lv,
                                            ik == IK_NODE ? jsext
                                                          : NULL))
                                        return 1;
                                    if (ik == IK_SHELL)
                                        no_script = 0;
                                }
                                if (!eq && argv[j + 1]) j++;
                                break;
                            }
                        }
                        continue;
                    }
                    if ((a[0] == '-' || a[0] == '+') && a[1] &&
                        a[1] != '-') {
                        for (int k = 1; a[k]; k++) {
                            char ch = a[k];
                            if (strchr(inline_short, ch)) {
                                if (ik == IK_SHELL) {
                                    /* shell -c 载荷恒为下一
                                     * token（-ec/-lc 簇同理）；
                                     * 簇余部含空格/分号/斜杠
                                     * 不可能是标志串，保守同查 */
                                    if (a[k + 1] &&
                                        strpbrk(a + k + 1, " ;/") &&
                                        payload_forbidden(a + k + 1))
                                        return 1;
                                    if (argv[j + 1] &&
                                        payload_forbidden(argv[j + 1]))
                                        return 1;
                                    has_inline = 1;
                                    if (argv[j + 1]) j++;
                                } else {
                                    /* deep45: node -pe/-ep
                                     * cluster: payload is the
                                     * next token, not "e" */
                                    const char *rest = a + k + 1;
                                    int rest_flags = *rest != '\0';
                                    for (const char *r = rest;
                                         *r; r++)
                                        if (!strchr(inline_short,
                                                    *r))
                                            rest_flags = 0;
                                    const char *pay =
                                        (a[k + 1] && !rest_flags)
                                        ? a + k + 1
                                        : argv[j + 1];
                                    if (pay && payload_forbidden(pay))
                                        return 1;
                                    has_inline = 1;
                                    if (!a[k + 1] && argv[j + 1]) j++;
                                }
                                break;
                            }
                            if (strchr(value_short, ch)) {
                                const char *val = a[k + 1]
                                    ? a + k + 1 : argv[j + 1];
                                if (ik == IK_PHP && ch == 'f' && val) {
                                    struct stat st;
                                    if (stat(val, &st) == 0 &&
                                        S_ISREG(st.st_mode) &&
                                        file_content_forbidden(val))
                                        return 1;
                                    no_script = 1;
                                }
                                /* deep39 B-P1-6：预载短选项查
                                 * 文件/payload（python -m、
                                 * perl -M/-m、ruby -r、lua -l、
                                 * node -r、php -d auto_prepend/
                                 * auto_append、php -c 配置） */
                                if (val && ik == IK_PYTHON &&
                                    ch == 'm') {
                                    if (module_value_forbidden(
                                            val, ".py", "."))
                                        return 1;
                                    no_script = 1;
                                }
                                if (val && ik == IK_PERL &&
                                    (ch == 'M' || ch == 'm')) {
                                    if (module_value_forbidden(
                                            val, ".pm", ":"))
                                        return 1;
                                }
                                if (val && ik == IK_RUBY && ch == 'r') {
                                    static const char *const rbext[] = {
                                        ".rb", NULL
                                    };
                                    if (preload_value_forbidden(
                                            val, rbext))
                                        return 1;
                                }
                                if (val && ik == IK_LUA && ch == 'l') {
                                    static const char *const luaext[] = {
                                        ".lua", NULL
                                    };
                                    /* lua -l a.b -> a/b.lua */
                                    if (module_value_forbidden(
                                            val, ".lua", ".") ||
                                        preload_value_forbidden(
                                            val, luaext))
                                        return 1;
                                }
                                if (val && ik == IK_NODE && ch == 'r') {
                                    static const char *const jsext[] = {
                                        ".js", ".cjs", ".mjs", NULL
                                    };
                                    if (preload_value_forbidden(
                                            val, jsext))
                                        return 1;
                                }
                                if (val && ik == IK_PHP && ch == 'd') {
                                    const char *eq2 = strchr(val, '=');
                                    if (eq2 &&
                                        (strncmp(val,
                                                 "auto_prepend_file",
                                                 17) == 0 ||
                                         strncmp(val,
                                                 "auto_append_file",
                                                 16) == 0) &&
                                        preload_value_forbidden(
                                            eq2 + 1, NULL))
                                        return 1;
                                }
                                if (val && ik == IK_PHP && ch == 'c') {
                                    struct stat st;
                                    if (stat(val, &st) == 0 &&
                                        S_ISREG(st.st_mode) &&
                                        file_content_forbidden(val))
                                        return 1;
                                }
                                if (!a[k + 1] && argv[j + 1]) j++;
                                break;
                            }
                        }
                        continue;
                    }
                    script = a;
                    break;
                }
                if (!has_inline && !no_script && script &&
                    strcmp(script, "-") != 0) {
                    struct stat st;
                    if (stat(script, &st) == 0 && S_ISREG(st.st_mode) &&
                        file_content_forbidden(script))
                        return 1;
                }
            }
        }
        /* deep38 B-P1-1 同类：awk 程序文本/-f 程序文件/
         * gawk --source/-E/--exec/-i 包含文件同查；
         * crontab <file> 文件内容同查（安装即定时执行）。 */
        if (base_is(base, "awk") || base_is(base, "gawk") ||
            base_is(base, "mawk") || base_is(base, "nawk")) {
            int have_prog = 0;
            for (int j = i + 1; argv[j]; j++) {
                const char *a = argv[j];
                const char *file = NULL, *pay = NULL;
                if (strcmp(a, "--") == 0) {
                    if (!have_prog && argv[j + 1] &&
                        payload_forbidden(argv[j + 1])) return 1;
                    break;
                }
                if (a[0] == '-' && a[1] == '-' && a[2]) {
                    const char *eq = strchr(a + 2, '=');
                    size_t nl = eq ? (size_t)(eq - (a + 2))
                                   : strlen(a + 2);
                    int is_file = (nl == 4 && strncmp(a + 2, "file", 4) == 0) ||
                                  (nl == 4 && strncmp(a + 2, "exec", 4) == 0) ||
                                  (nl == 7 && strncmp(a + 2, "include", 7) == 0);
                    int is_src = nl == 6 && strncmp(a + 2, "source", 6) == 0;
                    int is_val = (nl == 6 && strncmp(a + 2, "assign", 6) == 0) ||
                                 (nl == 15 && strncmp(a + 2,
                                     "field-separator", 15) == 0);
                    if (is_file) file = eq ? eq + 1 : argv[j + 1];
                    else if (is_src) pay = eq ? eq + 1 : argv[j + 1];
                    /* deep39 B-P1-6：awk --assign var=value 值
                     * 查 payload（system(cmd) 的 cmd 可经
                     * 变量承载） */
                    if (is_val && nl == 6) {
                        const char *av = eq ? eq + 1 : argv[j + 1];
                        if (av && payload_forbidden(av)) return 1;
                    }
                    if ((is_file || is_src || is_val) && !eq &&
                        argv[j + 1]) j++;
                    if (file) {
                        struct stat st;
                        if (stat(file, &st) == 0 &&
                            S_ISREG(st.st_mode) &&
                            file_content_forbidden(file)) return 1;
                        have_prog = 1;
                    }
                    if (pay) {
                        if (payload_forbidden(pay)) return 1;
                        have_prog = 1;
                    }
                    continue;
                }
                if (a[0] == '-' && a[1] && a[1] != '-') {
                    for (int k = 1; a[k]; k++) {
                        char ch = a[k];
                        if (ch == 'f' || ch == 'E' || ch == 'i') {
                            file = a[k + 1] ? a + k + 1 : argv[j + 1];
                            if (!a[k + 1] && argv[j + 1]) j++;
                            break;
                        }
                        if (ch == 'e') {
                            pay = a[k + 1] ? a + k + 1 : argv[j + 1];
                            if (!a[k + 1] && argv[j + 1]) j++;
                            break;
                        }
                        if (ch == 'v' || ch == 'F' || ch == 'W') {
                            /* deep39 B-P1-6：awk -v var=value
                             * 值查 payload */
                            if (ch == 'v') {
                                const char *av = a[k + 1]
                                    ? a + k + 1 : argv[j + 1];
                                if (av && payload_forbidden(av))
                                    return 1;
                            }
                            if (!a[k + 1] && argv[j + 1]) j++;
                            break;
                        }
                    }
                    if (file) {
                        struct stat st;
                        if (stat(file, &st) == 0 &&
                            S_ISREG(st.st_mode) &&
                            file_content_forbidden(file)) return 1;
                        have_prog = 1;
                    }
                    if (pay) {
                        if (payload_forbidden(pay)) return 1;
                        have_prog = 1;
                    }
                    continue;
                }
                if (!have_prog) {
                    if (payload_forbidden(a)) return 1;
                    have_prog = 1;
                } else if (strchr(a, '=') && payload_forbidden(a)) {
                    /* var=value 操作数可承载 system(cmd) 的 cmd */
                    return 1;
                }
            }
        }
        if (base_is(base, "crontab")) {
            for (int j = i + 1; argv[j]; j++) {
                const char *a = argv[j];
                if (strcmp(a, "-u") == 0) { if (argv[j + 1]) j++; continue; }
                if (a[0] == '-' && a[1]) continue; /* -l/-r/-e/-i/- */
                struct stat st;
                if (stat(a, &st) == 0 && S_ISREG(st.st_mode) &&
                    file_content_forbidden(a)) return 1;
                break; /* 首个位置参即 crontab 文件 */
            }
        }

        /* deep45 B-P1-4: complex carriers. Remaining
         * tokens are scanned as a nested command line /
         * payload / script file as appropriate. */
        {
            static const char *const complex_wrap[] = {
                "bwrap", "bubblewrap", "firejail", "proot",
                "daemon", "entr", "schedtool", "runcon",
                "aa-exec", "start-stop-daemon", "ts",
                "with-lock", "chronic", "eatmydata", NULL
            };
            int is_cw = 0;
            for (int k = 0; complex_wrap[k]; k++)
                if (base_is(base, complex_wrap[k])) is_cw = 1;
            if (is_cw) {
                for (int j = i + 1; argv[j]; j++) {
                    if (step_forbidden_reboot_dm(argv + j))
                        return 1;
                    if (payload_forbidden(argv[j])) return 1;
                }
            }
            if (base_is(base, "script")) {
                /* script -qc CMD / -c CMD payload; bare
                 * script with a file operand passes */
                for (int j = i + 1; argv[j]; j++) {
                    const char *a = argv[j];
                    if (a[0] == '-' && a[1] && a[1] != '-' &&
                        strchr(a + 1, 'c')) {
                        const char *pay = argv[j + 1];
                        if (pay && payload_forbidden(pay))
                            return 1;
                    }
                    if (strcmp(a, "--command") == 0 &&
                        argv[j + 1] &&
                        payload_forbidden(argv[j + 1]))
                        return 1;
                }
            }
            if (base_is(base, "sed") || base_is(base, "gsed")) {
                /* sed e command / s///e executes; scan
                 * script operands as payload */
                for (int j = i + 1; argv[j]; j++) {
                    const char *a = argv[j];
                    if (strcmp(a, "-e") == 0 && argv[j + 1]) {
                        if (payload_forbidden(argv[j + 1]))
                            return 1;
                        j++;
                        continue;
                    }
                    if (strncmp(a, "-e", 2) == 0 && a[2]) {
                        if (payload_forbidden(a + 2))
                            return 1;
                        continue;
                    }
                    if (strcmp(a, "-f") == 0 && argv[j + 1]) {
                        struct stat st;
                        if (stat(argv[j + 1], &st) == 0 &&
                            S_ISREG(st.st_mode) &&
                            file_content_forbidden(argv[j + 1]))
                            return 1;
                        j++;
                        continue;
                    }
                    if (a[0] != '-' &&
                        (strchr(a, '/') || strchr(a, 'e')) &&
                        payload_forbidden(a))
                        return 1;
                }
            }
            if (base_is(base, "vim") || base_is(base, "vi") ||
                base_is(base, "nvim") || base_is(base, "emacs") ||
                base_is(base, "gdb") || base_is(base, "lldb")) {
                for (int j = i + 1; argv[j]; j++) {
                    const char *a = argv[j];
                    if ((strcmp(a, "-c") == 0 ||
                         strcmp(a, "--eval") == 0 ||
                         strcmp(a, "-ex") == 0 ||
                         strcmp(a, "-x") == 0 ||
                         strcmp(a, "--batch") == 0) &&
                        argv[j + 1] &&
                        payload_forbidden(argv[j + 1]))
                        return 1;
                    if (strncmp(a, "-c", 2) == 0 && a[2] &&
                        payload_forbidden(a + 2))
                        return 1;
                    if (a[0] == '+' && a[1] &&
                        payload_forbidden(a + 1))
                        return 1;
                }
            }
            if (base_is(base, "make") || base_is(base, "gmake") ||
                base_is(base, "cmake")) {
                for (int j = i + 1; argv[j]; j++) {
                    const char *a = argv[j];
                    const char *f = NULL;
                    if ((strcmp(a, "-f") == 0 ||
                         strcmp(a, "-P") == 0 ||
                         strcmp(a, "--file") == 0) &&
                        argv[j + 1])
                        f = argv[j + 1];
                    else if (strncmp(a, "-f", 2) == 0 && a[2])
                        f = a + 2;
                    if (f) {
                        struct stat st;
                        if (stat(f, &st) != 0 ||
                            !S_ISREG(st.st_mode) ||
                            file_content_forbidden(f))
                            return 1;
                    }
                    if (payload_forbidden(a) &&
                        strchr(a, '='))
                        return 1;
                }
            }
            if (base_is(base, "ansible") ||
                base_is(base, "ansible-playbook")) {
                for (int j = i + 1; argv[j]; j++)
                    if (payload_forbidden(argv[j])) return 1;
            }
            if (base_is(base, "socat") || base_is(base, "nc") ||
                base_is(base, "ncat") || base_is(base, "netcat")) {
                for (int j = i + 1; argv[j]; j++) {
                    char low[512];
                    tok_lower_into(argv[j], low, sizeof(low));
                    if (strstr(low, "exec:") ||
                        strstr(low, "system:") ||
                        strcmp(low, "-e") == 0 ||
                        strstr(low, "--sh-exec") ||
                        strstr(low, "--exec"))
                        return 1;
                    if (payload_forbidden(argv[j])) return 1;
                }
            }
            if (base_is(base, "ssh")) {
                /* ssh [opts] host command...; remote host
                 * command is not local lockout (existing
                 * regression), localhost is */
                int j = i + 1;
                while (argv[j] && argv[j][0] == '-') {
                    if (strchr("bcDEeFIiJLlmOopQRSWw",
                               argv[j][1]) && !argv[j][2])
                        j++;
                    j++;
                }
                const char *ssh_host = argv[j];
                if (argv[j]) j++; /* host */
                if (argv[j] && ssh_host &&
                    (strstr(ssh_host, "localhost") ||
                     strstr(ssh_host, "127.0.0.1") ||
                     strcmp(ssh_host, "::1") == 0)) {
                    int na = j;
                    while (argv[na]) na++;
                    if (step_forbidden_reboot_dm(argv + j) ||
                        toks_join_payload_forbidden(
                            argv, j, na))
                        return 1;
                }
            }
            if (base_is(base, "deno") || base_is(base, "bun")) {
                for (int j = i + 1; argv[j]; j++)
                    if (strcmp(argv[j], "eval") == 0 &&
                        argv[j + 1] &&
                        payload_forbidden(argv[j + 1]))
                        return 1;
            }
            if (base_is(base, "bash") || base_is(base, "sh") ||
                base_is(base, "zsh") || base_is(base, "dash")) {
                /* bash -s / --init-file handled by the
                 * interpreter table; stdin payload via
                 * txn_step_forbidden_stdin */
            }
        }
        if (base_is(base, "powershell") ||
            base_is(base, "powershell.exe") ||
            base_is(base, "pwsh") ||
            base_is(base, "pwsh.exe")) {
            int is_pwsh = base_is(base, "pwsh") ||
                          base_is(base, "pwsh.exe");
            for (int j = i + 1; argv[j]; j++) {
                const char *val = NULL;
                int kind = ps_param_kind(argv[j], &val);
                if (kind == 0) {
                    /* deep39 A-P1-1：跳已知 host 参数（带值
                     * 吃下一 token，值不得误作命令/文件）；
                     * 裸位置参数 powershell 按 -Command、
                     * pwsh 按 -File 建模；裸 - 读 stdin
                     * fail-closed（生产 q_ps 用
                     * EncodedCommand，stdin 形态不入队）。 */
                    const char *hv = NULL;
                    int hk = ps_host_param_kind(argv[j], is_pwsh,
                                                &hv);
                    if (hk == 1) {
                        if (!hv && argv[j + 1]) j++;
                        continue;
                    }
                    if (hk == 2) continue;
                    if (strcmp(argv[j], "-") == 0) return 1;
                    if (is_pwsh) {
                        if (file_content_forbidden(argv[j]))
                            return 1;
                    } else {
                        struct sbuf sb; sb_init(&sb);
                        for (int k = j; argv[k]; k++) {
                            if (sb.buf && sb.buf[0])
                                sb_add(&sb, " ");
                            sb_add(&sb, argv[k]);
                            if (payload_forbidden(argv[k])) {
                                free(sb.buf);
                                return 1;
                            }
                        }
                        int bad = sb.buf &&
                                  payload_forbidden(sb.buf);
                        free(sb.buf);
                        if (bad) return 1;
                    }
                    break;
                }
                if (kind == 1) {
                    /* deep39 A-P1-1：-Command - 读 stdin，
                     * 无 stdin 载荷可查，fail-closed */
                    if ((val && strcmp(val, "-") == 0) ||
                        (!val && argv[j + 1] &&
                         strcmp(argv[j + 1], "-") == 0 &&
                         !argv[j + 2]))
                        return 1;
                    /* deep30 B-P0-3：-Command 后全部参数由 host
                     * 拼接成命令，逐 token + 空格拼接同查
                     * (& shutdown.exe /r、Restart -Computer)。 */
                    if (!val && !argv[j + 1]) return 1;
                    struct sbuf sb; sb_init(&sb);
                    if (val) sb_add(&sb, val);
                    for (int k = j + 1; argv[k]; k++) {
                        if (sb.buf && sb.buf[0]) sb_add(&sb, " ");
                        sb_add(&sb, argv[k]);
                        if (payload_forbidden(argv[k])) { free(sb.buf); return 1; }
                    }
                    int bad = sb.buf && payload_forbidden(sb.buf);
                    free(sb.buf);
                    if (bad) return 1;
                } else if (kind == 2) {
                    const char *pay = val ? val : argv[j + 1];
                    if (encoded_payload_forbidden(pay)) return 1;
                } else if (kind == 3) {
                    /* deep31 B-P2-3：-File 脚本内容同查，
                     * 不可读 fail-closed（生产 q_ps 只发
                     * EncodedCommand，无 -File 步）。
                     * deep39：-File - 读 stdin 同 fail-closed。 */
                    const char *pay = val ? val : argv[j + 1];
                    if (pay && strcmp(pay, "-") == 0) return 1;
                    if (file_content_forbidden(pay)) return 1;
                }
            }
        }
        if ((base_is(base, "cmd") ||
             base_is(base, "cmd.exe"))) {
            for (int j = i + 1; argv[j]; j++)
                if (strcasecmp(argv[j], "/c") == 0 ||
                    strcasecmp(argv[j], "/k") == 0) {
                    /* deep33 B-P1-3：cmd 载荷逐 token + 空格
                     * 拼接同查（与 PS -Command 同口径，
                     * cmd /c systemctl isolate … 多词词组
                     * 不再漏检）。 */
                    if (!argv[j + 1]) return 1;
                    {
                        struct sbuf sb; sb_init(&sb);
                        for (int k = j + 1; argv[k]; k++) {
                            if (sb.buf && sb.buf[0]) sb_add(&sb, " ");
                            sb_add(&sb, argv[k]);
                            if (payload_forbidden(argv[k])) {
                                free(sb.buf);
                                return 1;
                            }
                        }
                        int bad = sb.buf && payload_forbidden(sb.buf);
                        free(sb.buf);
                        if (bad) return 1;
                    }
                }
        }
        /* deep31 B-P1-4：flock -c 'cmd' 载荷同查 */
        if (base_is(base, "flock")) {
            for (int j = i + 1; argv[j]; j++) {
                if (strcmp(argv[j], "-c") == 0 && argv[j + 1] &&
                    payload_forbidden(argv[j + 1])) return 1;
                if (strncmp(argv[j], "-c", 2) == 0 && argv[j][2] &&
                    payload_forbidden(argv[j] + 2)) return 1;
                if (strcmp(argv[j], "--command") == 0 && argv[j + 1] &&
                    payload_forbidden(argv[j + 1])) return 1;
                if (strncmp(argv[j], "--command=", 10) == 0 &&
                    payload_forbidden(argv[j] + 10)) return 1;
            }
        }
        /* di: start-stop-daemon --exec/-x/--startas target */
        if (base_is(base, "start-stop-daemon")) {
            for (int j = i + 1; argv[j]; j++) {
                const char *tgt = NULL;
                if ((strcmp(argv[j], "--exec") == 0 ||
                     strcmp(argv[j], "--startas") == 0 ||
                     strcmp(argv[j], "-x") == 0 ||
                     strcmp(argv[j], "-a") == 0) && argv[j + 1])
                    tgt = argv[j + 1];
                else if (strncmp(argv[j], "--exec=", 7) == 0)
                    tgt = argv[j] + 7;
                else if (strncmp(argv[j], "--startas=", 10) == 0)
                    tgt = argv[j] + 10;
                if (tgt) {
                    const char *tb = argv_base(tgt);
                    if (base_is(tb, "reboot") || base_is(tb, "poweroff") ||
                        base_is(tb, "shutdown") || base_is(tb, "halt") ||
                        is_dm_name(tb))
                        return 1;
                }
            }
        }
        /* systemd-run 承载：其后 token 即真实命令，递归判 */
        if (base_is(base, "systemd-run")) {
            for (int j = i + 1; argv[j]; j++) {
                if (argv[j][0] == '-') continue;
                if (step_forbidden_reboot_dm(argv + j)) return 1;
                break;
            }
        }
        /* deep33 B-P1-2：命令承载型工具同类全扫 */
        if (base_is(base, "find")) {
            for (int j = i + 1; argv[j]; j++) {
                if ((strcmp(argv[j], "-exec") == 0 ||
                     strcmp(argv[j], "-execdir") == 0 ||
                     strcmp(argv[j], "-ok") == 0 ||
                     strcmp(argv[j], "-okdir") == 0) && argv[j + 1]) {
                    if (step_forbidden_reboot_dm(argv + j + 1))
                        return 1;
                }
            }
        }
        if (base_is(base, "su") || base_is(base, "runuser") ||
            base_is(base, "capsh") || base_is(base, "sg")) {
            for (int j = i + 1; argv[j]; j++) {
                const char *a = argv[j];
                const char *cmd = NULL;
                int cmd_idx = -1;
                if ((strcmp(a, "-c") == 0 ||
                     strcmp(a, "--command") == 0) && argv[j + 1]) {
                    cmd = argv[j + 1]; cmd_idx = j + 1;
                } else if (strncmp(a, "--command=", 10) == 0) {
                    cmd = a + 10;
                } else if (strncmp(a, "-c", 2) == 0 && a[2]) {
                    cmd = a + 2;
                }
                if (!cmd) continue;
                if (payload_forbidden(cmd)) return 1;
                /* -c 后拆分 argv 形态同查（su root -c systemctl
                 * isolate ...）：剩余 argv 本身过中央防线 */
                if (cmd_idx >= 0 && argv[cmd_idx + 1] &&
                    step_forbidden_reboot_dm(argv + cmd_idx))
                    return 1;
            }
        }
        if (base_is(base, "parallel")) {
            for (int j = i + 1; argv[j]; j++) {
                if (strcmp(argv[j], ":::") == 0 ||
                    strcmp(argv[j], "::::") == 0) {
                    for (int k = j + 1; argv[k]; k++)
                        if (payload_forbidden(argv[k]) ||
                            step_forbidden_reboot_dm(argv + k))
                            return 1;
                }
            }
        }
        if (base_is(base, "at") || base_is(base, "batch")) {
            for (int j = i + 1; argv[j]; j++) {
                if (strcmp(argv[j], "-f") == 0 && argv[j + 1] &&
                    file_content_forbidden(argv[j + 1])) return 1;
                if (strncmp(argv[j], "-f", 2) == 0 && argv[j][2] &&
                    file_content_forbidden(argv[j] + 2)) return 1;
            }
        }
        /* deep37 A-P1-7：Win 原生承载直接 argv */
        if (base_is(base, "wscript") || base_is(base, "cscript") ||
            base_is(base, "mshta")) {
            for (int j = i + 1; argv[j]; j++) {
                const char *t = argv[j];
                if (strncasecmp(t, "javascript:", 11) == 0 ||
                    strncasecmp(t, "vbscript:", 9) == 0) {
                    if (payload_forbidden(strchr(t, ':') + 1))
                        return 1;
                    continue;
                }
                struct stat st;
                int is_file = stat(t, &st) == 0 &&
                              S_ISREG(st.st_mode);
                if (!is_file && t[0] == '/' && t[1] == '/')
                    continue;
                if (!is_file && (t[0] == '-' ||
                    (t[0] == '/' && !strchr(t + 1, '/') &&
                     !strchr(t, '.'))))
                    continue;
                /* deep39 A-P2：脚本不可读/不存在/URL
                 * fail-closed */
                if (!is_file) return 1;
                if (file_content_forbidden(t)) return 1;
                break; /* 首个位置参即脚本 */
            }
        }
        if (base_is(base, "runas")) {
            int j = i + 1;
            while (argv[j] && argv[j][0] == '/') j++;
            if (argv[j] &&
                (step_forbidden_reboot_dm(argv + j) ||
                 payload_forbidden(argv[j])))
                return 1;
        }
        if (base_is(base, "forfiles")) {
            for (int j = i + 1; argv[j]; j++) {
                const char *v = NULL;
                if ((strcasecmp(argv[j], "/c") == 0 ||
                     strcasecmp(argv[j], "-c") == 0) && argv[j + 1])
                    v = argv[j + 1];
                else if (strncasecmp(argv[j], "/c:", 3) == 0)
                    v = argv[j] + 3;
                if (v && payload_forbidden(v)) return 1;
            }
        }
        if (base_is(base, "schtasks")) {
            int na = 0;
            while (argv[na]) na++;
            if (schtasks_toks_forbidden(argv, i + 1, na))
                return 1;
        }
    }
    return 0;
}
static int step_forbidden_reboot_dm(char **argv)
{
    if (!argv || !argv[0]) return 0;
    if (argv_payload_forbidden(argv)) return 1;
    int start = argv_skip_wrappers(argv);
    if (!argv[start]) return 0;
    char **a = argv + start;
    const char *base = argv_base(a[0]);
    { int na50 = 0; while (a[na50]) na50++;
      if (deep50_step_forbidden(a, na50)) return 1; }
    static const char *const reboot_cmds[] = {
        "reboot", "shutdown", "poweroff", "halt", "kexec",
        "restart-computer", "stop-computer",
        /* deep34 A-P1-2：注销/断会话/部署关机同级 */
        "logoff", "tsdiscon", "rwinsta", "sysprep",
        "wpeutil", "psshutdown", NULL
    };
    /* deep39 A-P2 + deep47 A-P1-8: shutdown /a /?
     * safe only; /h hibernate blocked like /s. */
    if (base_is(base, "shutdown")) {
        int safe = 0, danger = 0;
        for (int j = 1; a[j]; j++) {
            if (strcasecmp(a[j], "/a") == 0 ||
                strcasecmp(a[j], "-a") == 0 ||
                strcasecmp(a[j], "/?") == 0 ||
                strcasecmp(a[j], "-?") == 0 ||
                strcasecmp(a[j], "--help") == 0 ||
                strcasecmp(a[j], "--version") == 0)
                safe = 1;
            else if ((a[j][0] == '/' || a[j][0] == '-') &&
                     a[j][1] && !a[j][2] &&
                     strchr("srlpgohSRLPGOH", a[j][1]))
                danger = 1;
            else if (strcasecmp(a[j], "/m") == 0 && a[j + 1])
                j++; /* /m \\host 远程中止对象 */
            else if (strncasecmp(a[j], "/t:", 3) == 0 ||
                     strncasecmp(a[j], "/d", 2) == 0)
                danger = 1;
        }
        if (safe && !danger) return 0;
        return 1;
    }
    /* deep51 A-P2-2: Restart-Computer -WhatIf is a
     * dry run, not a reboot */
    if (base_is(base, "restart-computer") ||
        base_is(base, "stop-computer")) {
        for (int j = 1; a[j]; j++)
            if (strcasecmp(a[j], "-whatif") == 0)
                return 0;
    }
    /* deep31 B-P2-3：改 base_is（poweroff.exe 等后缀形态同判） */
    for (int i = 0; reboot_cmds[i]; i++)
        if (base_is(base, reboot_cmds[i]))
            return 1;
    /* grub/bootloader 类只查不改：重建/安装/改默认启动项
     * 命令一律拒绝入队（scan 读文件不受影响）。 */
    static const char *const boot_cmds[] = {
        "update-grub", "update-grub2", "grub-mkconfig",
        "grub2-mkconfig", "grub-install", "grub2-install",
        "grub-reboot", "grub-set-default", "grub-editenv",
        /* deep51 A-P2-2: grub-mkpasswd-pbkdf2 + efibootmgr query pass; mutate judged in deep51 gate */
        /* deep33 B-P1-3 */
        "grub2-set-default", "grub2-editenv", "grub2-reboot",
        "bcdboot", NULL
    };
    for (int i = 0; boot_cmds[i]; i++)
        if (base_is(base, boot_cmds[i])) return 1;
    if (base_is(base, "bootctl") && a[1] &&
        strcmp(a[1], "status") != 0 && strcmp(a[1], "list") != 0 &&
        strcmp(a[1], "--help") != 0 && strcmp(a[1], "-h") != 0)
        return 1;
    if ((base_is(base, "bcdedit") ||
         base_is(base, "bcdedit.exe")) && a[1] &&
        strcasecmp(a[1], "/enum") != 0 &&
        strcasecmp(a[1], "/?") != 0)
        return 1;
    if (base_is(base, "reagentc")) {
        for (int j = 1; a[j]; j++) {
            char low[128];
            size_t li = 0;
            for (; a[j][li] && li < sizeof(low) - 1; li++)
                low[li] = (char)tolower((unsigned char)a[j][li]);
            low[li] = '\0';
            if (strstr(low, "boottore") || strstr(low, "disable") ||
                strstr(low, "enable") || strstr(low, "setreimage"))
                return 1;
        }
    }
    /* deep37 A-P1-7：netsh/rundll32 直接 argv */
    if (base_is(base, "netsh")) {
        int na = 0;
        while (a[na]) na++;
        if (netsh_toks_forbidden(a, 1, na)) return 1;
        /* deep39 A-P2：netsh exec/-f 脚本内容同查 */
        for (int j = 1; a[j]; j++) {
            const char *f = NULL;
            if ((strcasecmp(a[j], "exec") == 0 ||
                 strcasecmp(a[j], "-f") == 0) && a[j + 1])
                f = a[j + 1];
            else if (strncasecmp(a[j], "-f:", 3) == 0)
                f = a[j] + 3;
            if (f && file_content_forbidden(f)) return 1;
        }
        return 0;
    }
    if (base_is(base, "rundll32")) {
        for (int j = 1; a[j]; j++) {
            char low[512]; size_t li = 0;
            for (; a[j][li] && li < sizeof(low) - 1; li++)
                low[li] = (char)tolower((unsigned char)a[j][li]);
            low[li] = '\0';
            if (strstr(low, "exitwindowsex") ||
                strstr(low, "setsuspendstate") ||
                strstr(low, "lockworkstation") ||
                strstr(low, "fileprotocolhandler") ||
                strstr(low, "url.dll") ||
                tok_has_url(a[j]))
                return 1;
        }
        return 0;
    }
    /* deep33 B-P1-2：kill 类目标为 DM 名（或 /proc comm 为
     * DM 的 pid）即切会话同级，拒绝。 */
    if (base_is(base, "kill") || base_is(base, "pkill") ||
        base_is(base, "killall")) {
        /* deep36 B-P2：kill PID 1/0/-1 全进程/进程组形态 */
        {
            int na = 0;
            while (a[na]) na++;
            if (kill_pid_forbidden(a, 1, na, 0)) return 1;
        }
        for (int j = 1; a[j]; j++) {
            if (is_dm_name(argv_base(a[j]))) return 1;
            /* deep45 B-P2-9: PID 1 by name */
            if (tok_any(argv_base(a[j]),
                        (const char *const[]){
                            "systemd", "init", "dbus-daemon",
                            "systemd-logind", "systemd-udevd",
                            "systemd-journald", "polkitd",
                            "accounts-daemon", NULL}))
                return 1;
            const char *t = a[j];
            int numeric = t[0] != '\0';
            for (const char *q = t; *q; q++)
                if (!isdigit((unsigned char)*q)) numeric = 0;
            if (numeric) {
                char path[64], comm[128];
                snprintf(path, sizeof(path), "/proc/%s/comm", t);
                FILE *fp = fopen(path, "r");
                if (fp) {
                    if (fgets(comm, sizeof(comm), fp)) {
                        comm[strcspn(comm, "\r\n")] = '\0';
                        if (is_dm_name(comm) ||
                            strcmp(comm, "systemd") == 0 ||
                            strcmp(comm, "init") == 0)
                            { fclose(fp); return 1; }
                    }
                    fclose(fp);
                }
            }
        }
    }
    /* deep34 A-P1-2：taskkill/tskill 关键进程、sc/net 关键
     * 服务变更、D-Bus login1 电源方法、machinectl shell/
     * login、ssh 本机电源命令——与 payload 结构判定同口径。 */
    if (base_is(base, "taskkill") || base_is(base, "tskill")) {
        static const char *const crit[] = {
            "winlogon", "dwm", "csrss", "lsass", "lsaiso",
            "smss", "services", "wininit", "fontdrvhost",
            "registry", "system", NULL
        };
        for (int j = 1; a[j]; j++)
            for (int k = 0; crit[k]; k++) {
                char nb[256];
                base_norm(argv_base(a[j]), nb, sizeof(nb));
                if (strcmp(nb, crit[k]) == 0) return 1;
            }
        /* deep36 A-P1：taskkill /PID 0|4|1 */
        for (int j = 1; a[j]; j++) {
            const char *v = NULL;
            if ((strcasecmp(a[j], "/pid") == 0 ||
                 strcasecmp(a[j], "-pid") == 0) && a[j + 1])
                v = a[j + 1];
            else if (strncasecmp(a[j], "/pid:", 5) == 0)
                v = a[j] + 5;
            if (v && (strcmp(v, "0") == 0 || strcmp(v, "4") == 0 ||
                      strcmp(v, "1") == 0))
                return 1;
        }
        return 0;
    }
    if (base_is(base, "sc") || base_is(base, "net") ||
        base_is(base, "net1")) {
        int is_sc = base_is(base, "sc");
        int vi = 1;
        if (is_sc && a[vi] && strncmp(a[vi], "\\\\", 2) == 0) vi++;
        if (a[vi]) {
            char verb[64];
            size_t li = 0;
            for (; a[vi][li] && li < sizeof(verb) - 1; li++)
                verb[li] = (char)tolower((unsigned char)a[vi][li]);
            verb[li] = '\0';
            /* deep35 A-P2-8：sc pause/control、net pause 同拦 */
            int mutate = strcmp(verb, "stop") == 0 ||
                strcmp(verb, "pause") == 0 ||
                (is_sc && (strcmp(verb, "delete") == 0 ||
                           strcmp(verb, "config") == 0 ||
                           strcmp(verb, "failure") == 0 ||
                           strcmp(verb, "sdset") == 0 ||
                           strcmp(verb, "control") == 0 ||
                           strcmp(verb, "privs") == 0));
            if (is_sc && strcmp(verb, "config") == 0) {
                int na0 = 0;
                while (a[na0]) na0++;
                if (sc_config_recovery(a, vi + 1, na0))
                    mutate = 0; /* deep47 A-P2-1 */
            }
            if (mutate)
                for (int j = vi + 1; a[j]; j++)
                    if (eng_win_critical_service(a[j]) ||
                        toks_scenario_required_service_at(a, j, -1))
                        return 1;
            /* deep39 A-P1-2：net/net1 user|localgroup|group */
            if (!is_sc && strcmp(verb, "user") == 0) {
                int na = 0;
                while (a[na]) na++;
                if (net_user_toks_forbidden(a, vi + 1, na))
                    return 1;
            }
            if (!is_sc && (strcmp(verb, "localgroup") == 0 ||
                           strcmp(verb, "group") == 0)) {
                int na = 0;
                while (a[na]) na++;
                if (net_group_toks_forbidden(a, vi + 1, na))
                    return 1;
            }
            if (!is_sc && strcmp(verb, "share") == 0) {
                int na = 0;
                while (a[na]) na++;
                if (net_share_toks_forbidden(a, vi + 1, na))
                    return 1;
            }
            {
                int na = 0;
                while (a[na]) na++;
                if (sc_net_deep46(is_sc, verb, a, vi + 1, na))
                    return 1;
            }
        }
        return 0;
    }
    /* deep35 A-P1-3：直接 argv 的 PowerShell 服务/进程 cmdlet
     * 与 payload 结构判定同口径（旧实现无判定直通） */
    if (base_is(base, "stop-service") || base_is(base, "spsv") ||
        base_is(base, "restart-service") ||
        base_is(base, "start-service") ||
        base_is(base, "suspend-service") ||
        base_is(base, "remove-service") ||
        base_is(base, "set-service")) {
        /* deep46 A-P1-5 dangerous-service enable */
        {
            int na = 0;
            while (a[na]) na++;
            if ((base_is(base, "start-service") ||
                 base_is(base, "restart-service")) &&
                toks_danger_svc_present(a, 1, na))
                return 1;
            if (base_is(base, "set-service")) {
                int enable = 0;
                for (int j = 1; a[j]; j++) {
                    const char *v = ps_param_value(a, 1, na, j);
                    if (ps_param_any(a[j], "startuptype", 5) && v &&
                        (tok_is(v, "automatic") ||
                         tok_is(v, "automaticdelayedstart")))
                        enable = 1;
                    if (ps_param_any(a[j], "status", 4) && v &&
                        tok_is(v, "running"))
                        enable = 1;
                }
                if (enable && toks_danger_svc_present(a, 1, na))
                    return 1;
            }
        }
        int disable = !base_is(base, "set-service") &&
                      !base_is(base, "start-service");
        for (int j = 1; a[j]; j++) {
            char nb[256];
            base_norm(a[j], nb, sizeof(nb));
            if (strcmp(nb, "disabled") == 0 ||
                strcmp(nb, "stopped") == 0 ||
                strcmp(nb, "paused") == 0 ||
                strcmp(nb, "manual") == 0)
                disable = 1;
            if (base_is(base, "set-service") && a[j][0] == '-' &&
                (strncasecmp(a[j], "-cred", 5) == 0 ||
                 strncasecmp(a[j], "-desc", 5) == 0 ||
                 strncasecmp(a[j], "-disp", 5) == 0 ||
                 strncasecmp(a[j], "-bin", 4) == 0 ||
                 strncasecmp(a[j], "-comp", 5) == 0))
                disable = 1;
            /* deep45 A-6 binary rewrite any service */
            if (base_is(base, "set-service") &&
                ps_param_any(a[j], "binarypathname", 6))
                return 1;
        }
        if (disable)
            for (int j = 1; a[j]; j++) {
                if (eng_win_critical_service(a[j])) return 1;
                if (!base_is(base, "restart-service") &&
                    toks_scenario_required_service_at(a, j, -1))
                    return 1;
            }
        return 0;
    }
    if (base_is(base, "stop-process") || base_is(base, "spps")) {
        static const char *const critproc[] = {
            "lsass", "csrss", "wininit", "winlogon", "smss",
            "services", "dwm", "spoolsv", "svchost", "lsaiso",
            "fontdrvhost", "sihost", "ctfmon", "explorer",
            "registry", "system", NULL
        };
        for (int j = 1; a[j]; j++) {
            if (is_dm_name(argv_base(a[j]))) return 1;
            char nb[256];
            base_norm(argv_base(a[j]), nb, sizeof(nb));
            for (int k = 0; critproc[k]; k++)
                if (strcmp(nb, critproc[k]) == 0) return 1;
            {
                int na = 0;
                while (a[na]) na++;
                const char *v = ps_param_value(a, 1, na, j);
                if ((ps_param_is(a[j], "id", 2) ||
                     ps_param_is(a[j], "pid", 3)) && v &&
                    (strcmp(v, "0") == 0 ||
                     strcmp(v, "4") == 0 ||
                     strcmp(v, "1") == 0))
                    return 1;
            }
        }
        return 0;
    }
    /* deep36 A-P1 直接 argv：网卡/角色/账户/防火墙/
     * secedit/CIM/wmic 与 payload 同口径 */
    if (base_is(base, "disable-netadapter") ||
        base_is(base, "remove-windowsfeature") ||
        base_is(base, "uninstall-windowsfeature"))
        return 1;
    /* deep41 A-P2：disable-localuser/adaccount 与
     * remove-groupmember 早退删除，统一走下方
     * win_native 账户表（Guest SID 501 禁用放行与
     * payload 一致） */
    if (base_is(base, "set-netfirewallprofile")) {
        int na = 0;
        while (a[na]) na++;
        for (int j = 1; a[j]; j++) {
            const char *v = ps_param_value(a, 1, na, j);
            if (ps_param_any(a[j], "enabled", 2) &&
                ps_value_bool(v) != 1)
                return 1;
            if ((ps_param_any(a[j], "logblocked", 6) ||
                 ps_param_any(a[j], "logallowed", 6) ||
                 ps_param_any(a[j], "notifyonlisten", 7)) &&
                ps_value_bool(v) != 1)
                return 1;
            if ((ps_param_any(a[j], "defaultinboundaction", 3) ||
                 ps_param_any(a[j],
                              "defaultoutboundaction", 3)) &&
                v && strcasecmp(v, "allow") == 0)
                return 1;
        }
        return 0;
    }
    if (base_is(base, "secedit")) {
        int configure = 0, areas = 0, areas_bad = 0;
        for (int j = 1; a[j]; j++) {
            if (strcasecmp(a[j], "/configure") == 0) configure = 1;
            if (strncasecmp(a[j], "/areas", 6) == 0) areas = 1;
            if (strcasecmp(a[j], "services") == 0 ||
                strcasecmp(a[j], "regkeys") == 0 ||
                strcasecmp(a[j], "group_mgmt") == 0 ||
                strcasecmp(a[j], "file_store") == 0)
                areas_bad = 1;
        }
        if (configure && (!areas || areas_bad)) return 1;
        return 0;
    }
    if (base_is(base, "wmic") ||
        base_is(base, "invoke-cimmethod") ||
        base_is(base, "invoke-wmimethod") ||
        base_is(base, "remove-ciminstance")) {
        /* deep46 A-P1-2 creation via CIM/WMI direct argv */
        if (!base_is(base, "wmic")) {
            int na = 0;
            while (a[na]) na++;
            char nb2[256];
            base_norm(base, nb2, sizeof(nb2));
            if (deep46_win_native(nb2, a, 1, na)) return 1;
        }
        for (int j = 1; a[j]; j++) {
            char nb[256];
            base_norm(argv_base(a[j]), nb, sizeof(nb));
            if (strcmp(nb, "stopservice") == 0 ||
                strcmp(nb, "deleteservice") == 0 ||
                strcmp(nb, "terminate") == 0 ||
                strcmp(nb, "delete") == 0 ||
                /* deep37 A-P2：Invoke-CimMethod Reboot/
                 * Shutdown/Win32Shutdown 同锁 */
                strcmp(nb, "reboot") == 0 ||
                strcmp(nb, "shutdown") == 0 ||
                strcmp(nb, "win32shutdown") == 0 ||
                strcmp(nb, "call") == 0)
                return 1;
            if (eng_win_critical_service(a[j])) return 1;
        }
        /* deep45 A-6 wmic useraccount/group/share mutate */
        {
            int aobj = 0, averb = 0;
            for (int j = 1; a[j]; j++) {
                if (tok_any(a[j], (const char *const[]){
                        "useraccount", "group", "share",
                        NULL}))
                    aobj = 1;
                if (tok_any(a[j], (const char *const[]){
                        "set", "delete", "create", "call",
                        NULL}))
                    averb = 1;
            }
            if (aobj && averb) return 1;
        }
        return 0;
    }
    /* deep39 A-P1-2/A-P1-8/A-P2：Win 原生破坏命令与承载
     * 递归直接 argv（reg 除外，其 save/export 在下方 reg
     * 块同查，避免绕过 crit regkey 判定） */
    {
        static const char *const win_native[] = {
            "set-mppreference", "add-mppreference",
            "remove-mppreference", "mpcmdrun", "auditpol",
            "esentutl", "remove-netipaddress",
            "remove-netroute", "remove-netadapter",
            "disable-netfirewallrule",
            "remove-netfirewallrule",
            "enable-netfirewallrule",
            "set-netfirewallrule", "new-netfirewallrule",
            "set-smbserverconfiguration",
            "set-smbclientconfiguration", "set-smbshare",
            "dism",
            "disable-windowsoptionalfeature",
            "enable-windowsoptionalfeature",
            "install-windowsfeature", "add-windowsfeature",
            "pnputil",
            "devcon", "takeown", "icacls", "rd", "rmdir",
            "del", "erase", "dsrm", "dsmod",
            "remove-localuser", "remove-aduser",
            "disable-localuser", "disable-adaccount",
            "enable-localuser", "enable-adaccount",
            "set-localuser", "set-aduser",
            "set-adaccountpassword", "new-localuser",
            "new-aduser", "rename-localuser",
            "add-localgroupmember", "add-adgroupmember",
            "remove-localgroupmember", "remove-adgroupmember",
            "remove-localgroup", "remove-adgroup", NULL
        };
        for (int k = 0; win_native[k]; k++) {
            if (!base_is(base, win_native[k])) continue;
            int na = 0;
            while (a[na]) na++;
            return win_native_toks_forbidden(base, a, 1, na);
        }
        if (win_native_cmd_known(base)) {
            int na = 0;
            while (a[na]) na++;
            return win_native_toks_forbidden(base, a, 1, na);
        }
    }
    if (base_is(base, "winrs")) {
        int j = 1;
        while (a[j] && a[j][0] == '-') j++;
        if (!a[j]) return 1;
        return step_forbidden_reboot_dm(a + j) ||
               payload_forbidden(a[j]);
    }
    if (base_is(base, "psexec") || base_is(base, "psexec64") ||
        base_is(base, "paexec") || base_is(base, "remcom") ||
        base_is(base, "winexe")) {
        static const char *const val_opts[] = {
            "-u", "-p", "-n", "-w", "-r", "-priority", "-e",
            NULL
        };
        int j = 1;
        while (a[j]) {
            const char *t = a[j];
            if (strncmp(t, "\\\\", 2) == 0 ||
                strncmp(t, "//", 2) == 0) { j++; continue; }
            if (t[0] == '-' && t[1]) {
                int takes = 0;
                for (int k = 0; val_opts[k]; k++)
                    if (strcasecmp(t, val_opts[k]) == 0) takes = 1;
                j += takes && a[j + 1] ? 2 : 1;
                continue;
            }
            break;
        }
        if (!a[j]) return 1; /* 无承载程序=交互 shell */
        if (!a[j + 1] &&
            (base_is(argv_base(a[j]), "cmd") ||
             base_is(argv_base(a[j]), "powershell") ||
             base_is(argv_base(a[j]), "pwsh")))
            return 1;
        return step_forbidden_reboot_dm(a + j) ||
               payload_forbidden(a[j]);
    }
    if (base_is(base, "conhost") || base_is(base, "wt")) {
        int j = 1;
        while (a[j] && a[j][0] == '-') {
            if ((strcasecmp(a[j], "-w") == 0 ||
                 strcasecmp(a[j], "-p") == 0) && a[j + 1])
                j += 2;
            else j++;
        }
        if (a[j] && (strcasecmp(a[j], "new-tab") == 0 ||
                     strcasecmp(a[j], "split-pane") == 0 ||
                     strcasecmp(a[j], "nt") == 0 ||
                     strcasecmp(a[j], "sp") == 0))
            j++;
        if (!a[j]) return 1;
        return step_forbidden_reboot_dm(a + j) ||
               payload_forbidden(a[j]);
    }
    /* deep35 A-P2-8：账户破坏/DC 降级/日志清空类直接 argv */
    {
        static const char *const destruct[] = {
            "remove-localuser", "remove-aduser",
            "remove-adcomputer", "remove-adgroup",
            "uninstall-addsdomaincontroller",
            "uninstall-addsforest", "uninstall-addsdomain",
            "clear-eventlog", "dcpromo", "ntdsutil", "diskpart",
            "bootcfg", NULL
        };
        for (int i = 0; destruct[i]; i++)
            if (base_is(base, destruct[i])) return 1;
    }
    if (base_is(base, "wevtutil")) {
        int na = 0;
        while (a[na]) na++;
        return wevtutil_toks_forbidden(a, 1, na);
    }
    if (base_is(base, "vssadmin") || base_is(base, "wbadmin")) {
        int na = 0;
        while (a[na]) na++;
        return win_native_toks_forbidden(base, a, 1, na);
    }
    if (base_is(base, "busctl") || base_is(base, "gdbus") ||
        base_is(base, "dbus-send") || base_is(base, "qdbus") ||
        base_is(base, "qdbus6")) {
        int login1 = 0, power = 0;
        for (int j = 1; a[j]; j++) {
            char low[512]; size_t li = 0;
            for (; a[j][li] && li < sizeof(low) - 1; li++)
                low[li] = (char)tolower((unsigned char)a[j][li]);
            low[li] = '\0';
            if (strstr(low, "login1")) login1 = 1;
            if (strstr(low, "reboot") || strstr(low, "poweroff") ||
                strstr(low, "power-off") || strstr(low, "halt") ||
                strstr(low, "suspend") || strstr(low, "hibernate"))
                power = 1;
        }
        return login1 && power;
    }
    if (base_is(base, "machinectl")) {
        for (int j = 1; a[j]; j++) {
            if (a[j][0] == '-') continue;
            if (strcmp(a[j], "shell") == 0 ||
                strcmp(a[j], "login") == 0) return 1;
            break;
        }
        /* 其余动词落到下方 loginctl/machinectl 电源动词判定 */
    }
    if (base_is(base, "ssh") || base_is(base, "slogin")) {
        int local = 0;
        for (int j = 1; a[j]; j++) {
            if (strstr(a[j], "localhost") ||
                strstr(a[j], "127.0.0.1") ||
                strcmp(a[j], "::1") == 0 ||
                strstr(a[j], "[::1]"))
                local = 1;
            else if (local && (payload_forbidden(a[j]) ||
                               step_forbidden_reboot_dm(a + j)))
                return 1;
        }
        return 0;
    }
    /* 文件变更命令不得触碰引导配置（chmod grub.cfg 亦属
     * grub 类改动；只读 cat/grep/cp 源文件不在此列）。 */
    static const char *const file_mut_cmds[] = {
        "chmod", "chown", "chgrp", "rm", "mv", "ln", "install",
        "touch", "truncate", "dd", "sed", "tee", "setfacl",
        "setcap", "chattr", "mkdir", "rmdir", "shred", "rename",
        NULL
    };
    for (int i = 0; file_mut_cmds[i]; i++) {
        if (!base_is(base, file_mut_cmds[i])) continue; /* deep31 B-P2-3 chmod.exe 同判 */
        for (int j = 1; a[j]; j++)
            if (protected_path_forbidden(a[j])) return 1;
    }
    /* deep31 B-P2-3：原地改命令经硬链接别名触受保护 inode 拒 */
    {
        static const char *const inplace_cmds[] = {
            "chmod", "chown", "chgrp", "touch", "truncate", "dd",
            "sed", "tee", "setfacl", "setcap", "chattr", "shred",
            "install", NULL
        };
        for (int i = 0; inplace_cmds[i]; i++) {
            if (!base_is(base, inplace_cmds[i])) continue;
            for (int j = 1; a[j]; j++)
                if (a[j][0] != '-' && protected_inode_alias(a[j]))
                    return 1;
        }
    }
    /* deep29 B-P1-2：cp/rsync 覆盖写只判目标（末操作数或
     * -t/--target-directory 值，读源备份放行）；tar/unzip/7z
     * 解包目录（-C/-d/-o 值）与任一受保护操作数同判。 */
    if (base_is(base, "cp") || base_is(base, "rsync") ||
        base_is(base, "mv") || base_is(base, "ln")) {
        const char *dst = NULL;
        for (int j = 1; a[j]; j++) {
            if ((strcmp(a[j], "-t") == 0 ||
                 strcmp(a[j], "--target-directory") == 0) && a[j + 1])
                dst = a[++j];
            else if (strncmp(a[j], "--target-directory=", 19) == 0)
                dst = a[j] + 19;
            else if (a[j][0] != '-') dst = a[j];
        }
        if (dst && protected_path_forbidden(dst)) return 1;
        /* deep31 B-P2-3：cp 覆盖目标为受保护硬链接别名拒
         * （mv/ln 只换目录项、不改内容，不在此列） */
        if (dst && base_is(base, "cp") && protected_inode_alias(dst))
            return 1;
    }
    if (base_is(base, "tar") || base_is(base, "unzip") ||
        base_is(base, "7z") || base_is(base, "7za")) {
        for (int j = 1; a[j]; j++) {
            if (protected_path_forbidden(a[j])) return 1;
            if ((strcmp(a[j], "-C") == 0 || strcmp(a[j], "-d") == 0) &&
                a[j + 1] && protected_path_forbidden(a[j + 1])) return 1;
            if (strncmp(a[j], "-o", 2) == 0 && a[j][2] &&
                protected_path_forbidden(a[j] + 2)) return 1;
        }
    }
    /* reg 写 BCD hive 同锁（文件面见 bootloader seqs） */
    if ((base_is(base, "reg") || base_is(base, "reg.exe")) && a[1] &&
        (strcasecmp(a[1], "save") == 0 ||
         strcasecmp(a[1], "export") == 0)) {
        int na = 0;
        while (a[na]) na++;
        if (win_native_toks_forbidden(base, a, 1, na)) return 1;
    }
    if ((base_is(base, "reg") || base_is(base, "reg.exe")) &&
        a[1] && (strcasecmp(a[1], "add") == 0 ||
                 strcasecmp(a[1], "delete") == 0 ||
                 strcasecmp(a[1], "import") == 0 ||
                 strcasecmp(a[1], "restore") == 0 ||
                 strcasecmp(a[1], "load") == 0)) {
        {
            int na0 = 0;
            while (a[na0]) na0++;
            int crit_recovery =
                strcasecmp(a[1], "add") == 0 &&
                toks_crit_start_recovery((char **)a, 1, na0);
            for (int j = 2; a[j]; j++)
                if (protected_path_forbidden(a[j]) ||
                    (!crit_recovery &&
                     tok_crit_service_regkey(a[j])))
                    return 1;
        }
        /* deep43 A-P2-14: direct reg add/import/restore/
         * load into Run autostart key blocks (delete ok) */
        if (strcasecmp(a[1], "delete") != 0)
            for (int j = 2; a[j]; j++)
                if (tok_run_persistence_key(a[j])) return 1;
        /* deep45 A-7: weakening table direct argv */
        {
            int na = 0;
            while (a[na]) na++;
            if (reg_weakening_toks((char **)a, 1, na,
                    strcasecmp(a[1], "delete") == 0))
                return 1;
            /* deep46 A-P1-3 string persistence direct argv */
            if (reg_str_persistence_toks((char **)a, 1, na,
                    strcasecmp(a[1], "delete") == 0))
                return 1;
        }
        /* deep30 B-P2：reg import/restore/load 的 .reg 文件
         * 内容同查（写 BCD hive 的键在文件里、操作数看不出）；
         * 文件不可读 fail-closed（生产无 reg import 步）。 */
        if (strcasecmp(a[1], "import") == 0 ||
            strcasecmp(a[1], "restore") == 0 ||
            strcasecmp(a[1], "load") == 0) {
            for (int j = 2; a[j]; j++) {
                if (strcasecmp(a[j], "/reg:32") == 0 ||
                    strcasecmp(a[j], "/reg:64") == 0) continue;
                /* deep31 B-P2-3：双路扫（UTF-16 去 NUL 路） */
                if (file_content_forbidden(a[j])) return 1;
                break; /* 首个文件操作数即 .reg */
            }
        }
    }
    /* deep33 B-P1-2：init/telinit 除 q/u（重读 inittab）外
     * 全锁（1/3/5 切运行级别杀 DM，0/6 关机重启）。 */
    if ((base_is(base, "init") || base_is(base, "telinit")) && a[1]) {
        const char *v = a[1];
        if (!(strcmp(v, "q") == 0 || strcmp(v, "Q") == 0 ||
              strcmp(v, "u") == 0 || strcmp(v, "U") == 0) &&
            (isdigit((unsigned char)v[0]) || strcmp(v, "s") == 0 ||
             strcmp(v, "S") == 0))
            return 1;
    }
    if (base_is(base, "systemctl")) {
        /* 首个非选项 token 为 verb；带值选项的值不得误作
         * verb（systemctl --host foo reboot / -H foo reboot /
         * --root=/x reboot / -p Prop reboot 均须判 reboot）。
         * 长选项带值表与短选项簇带值字符同 argv_skip_wrappers
         * 口径；-- 后首 token 即 verb。 */
        static const char *const long_val[] = {
            "host", "machine", "root", "property", "type",
            "state", "output", "job-mode", "preset-mode",
            "signal", "kill-who", "what", "lines", "since",
            "until", "unit", "service", "slice", "scope", NULL
        };
        int vi = 1;
        while (a[vi] && a[vi][0] == '-' && a[vi][1]) {
            const char *o = a[vi];
            if (strcmp(o, "--") == 0) { vi++; break; }
            if (o[1] == '-') {
                const char *eq = strchr(o, '=');
                int takes = 0;
                if (!eq)
                    for (int k = 0; long_val[k]; k++)
                        if (strcmp(o + 2, long_val[k]) == 0) takes = 1;
                vi += takes ? 2 : 1;
                continue;
            }
            int consumed_next = 0;
            for (int k = 1; o[k]; k++) {
                char c = o[k];
                if (c == 'H' || c == 'M' || c == 'p' || c == 't' ||
                    c == 'o' || c == 'n' || c == 's') {
                    if (!o[k + 1]) consumed_next = 1;
                    break;
                }
            }
            vi += consumed_next ? 2 : 1;
        }
        const char *verb = a[vi];
        if (!verb) return 0;
        static const char *const bad_verbs[] = {
            "reboot", "poweroff", "halt", "kexec", "exit",
            "suspend", "hibernate", "hybrid-sleep",
            "suspend-then-hibernate",
            /* deep33 B-P1-2 */
            "daemon-reexec", "soft-reboot", "default", "rescue",
            "emergency", NULL
        };
        for (int i = 0; bad_verbs[i]; i++)
            if (strcmp(verb, bad_verbs[i]) == 0) return 1;
        if (strcmp(verb, "isolate") == 0) return 1;
        int is_svc = svc_verb_is(verb);
        if (is_svc) {
            for (int j = vi + 1; a[j]; j++) {
                if (a[j][0] == '-') continue;
                if (is_danger_unit(a[j])) return 1;
                if (svc_verb_destructive(verb) &&
                    is_critical_unit(a[j])) return 1;
                if (svc_verb_stops_audit(verb) &&
                    is_audit_unit(a[j])) return 1;
                if (protected_path_forbidden(a[j])) return 1;
                if ((strcmp(verb, "stop") == 0 ||
                     strcmp(verb, "disable") == 0 ||
                     strcmp(verb, "mask") == 0 ||
                     strcmp(verb, "kill") == 0) &&
                    toks_scenario_required_service_at(a, j, -1))
                    return 1;
            }
        }
        if (strcmp(verb, "set-default") == 0) return 1;
        return 0;
    }
    if (base_is(base, "service") || base_is(base, "invoke-rc.d")) {
        /* deep43 B-P1-2: option forms share svc_unit_index */
        int na = 0;
        while (a[na]) na++;
        int ui = svc_unit_index(a, 1, na);
        if (ui > 0 && is_danger_unit(a[ui]) &&
            !(ui + 1 < na &&
              (strcmp(a[ui + 1], "status") == 0 ||
               strcmp(a[ui + 1], "rcvar") == 0)))
            return 1;
        if (ui > 0 && ui + 1 < na &&
            toks_scenario_required_service_at(a, ui, -1) &&
            (strcmp(a[ui + 1], "stop") == 0 ||
             strcmp(a[ui + 1], "disable") == 0 ||
             strcmp(a[ui + 1], "mask") == 0))
            return 1;
        if (ui > 0 && ui + 1 < na && is_critical_unit(a[ui]) &&
            svc_verb_destructive(a[ui + 1]))
            return 1;
        if (ui > 0 && ui + 1 < na && is_audit_unit(a[ui]) &&
            svc_verb_stops_audit(a[ui + 1]))
            return 1;
        if (ui > 1 && ui < na && is_critical_unit(a[ui]))
            for (int j = 1; j < ui; j++)
                if (svc_verb_destructive(a[j])) return 1;
        if (ui > 1 && ui < na && is_audit_unit(a[ui]))
            for (int j = 1; j < ui; j++)
                if (svc_verb_stops_audit(a[j])) return 1;
    }
    /* loginctl/machinectl 电源类动词同 reboot 锁 */
    if (base_is(base, "loginctl") ||
        base_is(base, "machinectl")) {
        static const char *const power_verbs[] = {
            "reboot", "poweroff", "halt", "suspend", "hibernate",
            "hybrid-sleep", "suspend-then-hibernate",
            "terminate-session", "terminate-user",
            "terminate-seat", "kill-session", "kill-user",
            "lock-session", "lock-sessions",
            "stop", "terminate", "kill", NULL
        };
        /* machinectl stop/terminate/kill 只针对容器/VM，
         * loginctl terminate/kill 针对会话——都会踢掉登录
         * 会话，fix 绝不排队；status/show/list 查询放行。 */
        /* deep33 B-P1-2：带值选项的值不得误作 verb
         * （loginctl -H host reboot），与 systemctl 同口径。 */
        {
            static const char *const lv[] = {
                "host", "machine", "property", "output", "signal",
                "kill-who", "what", "lines", "since", "until", NULL
            };
            int vi = 1;
            while (a[vi] && a[vi][0] == '-' && a[vi][1]) {
                const char *o = a[vi];
                if (strcmp(o, "--") == 0) { vi++; break; }
                if (o[1] == '-') {
                    int takes = 0;
                    if (!strchr(o, '='))
                        for (int k = 0; lv[k]; k++)
                            if (strcmp(o + 2, lv[k]) == 0) takes = 1;
                    vi += takes ? 2 : 1;
                    continue;
                }
                int consumed = 0;
                for (int k = 1; o[k]; k++) {
                    char c = o[k];
                    if (c == 'H' || c == 'M' || c == 'p' || c == 'o' ||
                        c == 'n' || c == 's') {
                        if (!o[k + 1]) consumed = 1;
                        break;
                    }
                }
                vi += consumed ? 2 : 1;
            }
            if (a[vi])
                for (int k = 0; power_verbs[k]; k++)
                    if (strcmp(a[vi], power_verbs[k]) == 0) return 1;
        }
        return 0;
    }
    /* 包管理：install/purge/remove DM 包拒绝；模拟（-s）放行 */
    int is_pkgmgr = base_is(base, "apt-get") ||
                    base_is(base, "apt") ||
                    base_is(base, "dpkg") ||
                    base_is(base, "yum") ||
                    base_is(base, "dnf") ||
                    base_is(base, "zypper") ||
                    base_is(base, "pacman") ||
                    base_is(base, "pkg") ||
                    /* deep33 B-P2-1 */
                    base_is(base, "aptitude") ||
                    base_is(base, "apk") ||
                    base_is(base, "emerge") ||
                    base_is(base, "xbps-install") ||
                    base_is(base, "xbps-remove");
    if (is_pkgmgr) {
        int simulate = 0, mutate = 0;
        char mgr_norm[64];
        base_norm(base, mgr_norm, sizeof(mgr_norm));
        /* deep38 B-P1-2：直接 argv 遇 -- 停选项扫描，
         * -- 后的 -s/install 是包名操作数不抑制/不作 verb */
        for (int j = 1; a[j] && strcmp(a[j], "--") != 0; j++) {
            /* deep43 B-P2-4: apt option values skipped */
            if (apt_opt_value_kind(mgr_norm, a[j]) == 1) {
                j++;
                continue;
            }
            if (apt_opt_value_kind(mgr_norm, a[j]) == 2)
                continue;
            if (strcmp(a[j], "-s") == 0 ||
                strcmp(a[j], "--simulate") == 0 ||
                strcmp(a[j], "--dry-run") == 0 ||
                strcmp(a[j], "--print") == 0 ||
                strcmp(a[j], "--pretend") == 0 ||
                (a[j][0] == '-' && a[j][1] && a[j][1] != '-' &&
                 !strchr("otca", a[j][1]) &&
                 strchr(a[j] + 1, 's') != NULL))
                simulate = 1;
            if (pkg_mutate_tok(mgr_norm, a[j]))
                mutate = 1;
        }
        if (base_is(base, "emerge") || base_is(base, "xbps-install") ||
            base_is(base, "xbps-remove"))
            mutate = 1; /* 无 verb 即装/删包 */
        /* dpkg --configure -a 闭包未知：待配置集含 DM/引导
         * 包时维护脚本可切 DM/重建引导面，排队步一律拒绝
         * （内部恢复走 txn_dpkg_recover_if_needed 的待配置
         * 集预检，见残余 3）。apt --fix-broken 同理闭包
         * 未知时靠执行期模拟守卫，排队步含 -f 且无包名亦拒。 */
        if (!simulate && base_is(base, "dpkg")) {
            int configure = 0, all = 0;
            for (int j = 1; a[j] && strcmp(a[j], "--") != 0; j++) {
                if (strcmp(a[j], "--configure") == 0 ||
                    strncmp(a[j], "--configure=", 12) == 0)
                    configure = 1;
                if (strcmp(a[j], "-a") == 0 ||
                    strcmp(a[j], "--pending") == 0) all = 1;
            }
            if (configure && all) return 1;
        }
        if (mutate && !simulate) {
            int after_dd = 0;
            for (int j = 1; a[j]; j++) {
                if (!after_dd && strcmp(a[j], "--") == 0) {
                    after_dd = 1;
                    continue;
                }
                /* deep43 B-P2-4: apt option value is not
                 * a package operand */
                if (!after_dd &&
                    apt_opt_value_kind(mgr_norm, a[j]) == 1) {
                    j++;
                    continue;
                }
                if (!after_dd &&
                    apt_opt_value_kind(mgr_norm, a[j]) == 2)
                    continue;
                if (pkg_glued_operand_bad(a[j])) return 1;
                if (!after_dd && a[j][0] == '-') continue;
                if (is_dm_pkg(a[j]) || is_boot_pkg(a[j])) return 1;
                /* 离线 .deb 直传：gdm3_*.deb 形态 */
                const char *bn = argv_base(a[j]);
                char stem[256];
                snprintf(stem, sizeof(stem), "%s", bn);
                char *us = strchr(stem, '_');
                if (us) *us = '\0';
                if (strstr(bn, ".deb") &&
                    (is_dm_pkg(stem) || is_boot_pkg(stem))) return 1;
            }
        }
        return 0;
    }
    /* 默认 DM 选择面：debconf / alternatives / 链接改写 */
    if (base_is(base, "debconf-set-selections")) return 1;
    /* deep45 B-P0-2 */
    if (base_is(base, "dpkg-reconfigure") ||
        base_is(base, "update-rc.d") ||
        base_is(base, "chkconfig") ||
        base_is(base, "rc-update")) {
        for (int j = 1; a[j]; j++)
            if (is_dm_pkg(a[j]) || is_boot_pkg(a[j]) ||
                is_dm_name(a[j]))
                return 1;
        return 0;
    }
    if (base_is(base, "update-alternatives")) {
        for (int j = 1; a[j]; j++)
            if (strstr(a[j], "display-manager") ||
                strstr(a[j], "x-session-manager"))
                return 1;
        return 0;
    }
    if (base_is(base, "ln") || base_is(base, "rm") ||
        base_is(base, "mv") || base_is(base, "cp")) {
        for (int j = 1; a[j]; j++)
            if (strstr(a[j], "display-manager.service") ||
                strstr(a[j], "default-display-manager"))
                return 1;
        /* cp/mv/ln 覆盖引导配置同样拒绝；目标为目录时
         * 有效落点=dst/basename(src)（dg：cp /tmp/grub
         * /etc/default/ 旧只判 dst 本身漏过）；-t 同理。 */
        if (base_is(base, "cp") || base_is(base, "mv") ||
            base_is(base, "ln")) {
            const char *dst = NULL, *tdir = NULL;
            int nsrc = 0;
            const char *srcs[32];
            for (int j = 1; a[j]; j++) {
                if (strcmp(a[j], "-t") == 0 && a[j + 1]) {
                    tdir = a[++j];
                    continue;
                }
                if (strncmp(a[j], "--target-directory=", 19) == 0) {
                    tdir = a[j] + 19;
                    continue;
                }
                if (a[j][0] == '-' && a[j][1]) continue;
                if (nsrc < 32) srcs[nsrc++] = a[j];
            }
            if (tdir) dst = tdir;
            else if (nsrc > 0) { dst = srcs[nsrc - 1]; nsrc--; }
            if (dst && protected_path_forbidden(dst)) return 1;
            if (dst) {
                size_t dl = strlen(dst);
                int dst_is_dir = dl > 0 && dst[dl - 1] == '/';
                struct stat dst_st;
                if (!dst_is_dir && stat(dst, &dst_st) == 0 &&
                    S_ISDIR(dst_st.st_mode))
                    dst_is_dir = 1;
                if (dst_is_dir || tdir)
                    for (int j = 0; j < nsrc; j++) {
                        char joined[4096];
                        snprintf(joined, sizeof(joined), "%s/%s",
                                 dst, argv_base(srcs[j]));
                        if (protected_path_forbidden(joined))
                            return 1;
                    }
            }
        }
        /* dg：rm 递归删受保护祖先目录（/etc/default、
         * /boot）整目录搬走 grub 同拒 */
        if (base_is(base, "rm")) {
            static const char *const ancestors[] = {
                "/etc/default", "/boot", "/boot/grub",
                "/boot/grub2", "/etc/X11",
                "/etc/systemd/system", NULL
            };
            for (int j = 1; a[j]; j++) {
                if (a[j][0] == '-') continue;
                char norm[4096];
                snprintf(norm, sizeof(norm), "%s", a[j]);
                size_t nl = strlen(norm);
                while (nl > 1 && norm[nl - 1] == '/')
                    norm[--nl] = '\0';
                for (int k = 0; ancestors[k]; k++)
                    if (strcmp(norm, ancestors[k]) == 0)
                        return 1;
            }
        }
    }
    return 0;
}

/* deep33 B-P2-1：stdin 载荷防线抽共用（排队/执行期/公开
 * 入口同口径）。argv 为解释器/shell/承载工具或含 '-' stdin
 * 标记时查 stdin；chpasswd 等数据 stdin 不查。 */
static int step_stdin_forbidden(char **argv, const char *stdin_data)
{
    if (!stdin_data || !argv || !argv[0]) return 0;
    int st0 = argv_skip_wrappers(argv);
    /* deep50 B-P1-1: chpasswd/newusers stdin lines -
     * username must be weak_password_users/declared,
     * UID 0 lines block */
    {
        int s50 = argv_skip_wrappers(argv);
        const char *bb = argv[s50] ? argv_base(argv[s50]) : "";
        char nb50[256]; base_norm(bb, nb50, sizeof(nb50));
        if (strcmp(nb50, "chpasswd") == 0 ||
            strcmp(nb50, "newusers") == 0) {
            const char *p = stdin_data;
            while (*p) {
                const char *eol = strchr(p, '\n');
                size_t ll = eol ? (size_t)(eol - p)
                                : strlen(p);
                char line[1024];
                if (ll >= sizeof(line)) return 1;
                memcpy(line, p, ll); line[ll] = '\0';
                char *colon = strchr(line, ':');
                if (colon && colon != line) {
                    /* deep51 B-P1-5: empty password and
                     * root lines always block */
                    if (colon[1] == '\0' ||
                        strncmp(line, "root:", 5) == 0)
                        return 1;
                    *colon = '\0';
                    int wn = 0;
                    char **wl = cfg_get_list(
                        "scenario", "weak_password_users",
                        &wn);
                    cfg_free_list(wl, wn);
                    /* only trusted-source declarations
                     * form the baseline; baked/profile
                     * values must not block production
                     * generate-unique weak resets */
                    int wsrc = cfg_source_of(
                        "scenario", "weak_password_users");
                    int any_decl = wn > 0 &&
                        (wsrc == CFG_SRC_CONFIG ||
                         wsrc == CFG_SRC_EXPLICIT ||
                         wsrc == CFG_SRC_CLI);
                    {
                        static const char *const dk[] = {
                            "authorized_users", "admins",
                            "operator_user", NULL
                        };
                        for (int k = 0; dk[k]; k++) {
                            int src = cfg_source_of(
                                "scenario", dk[k]);
                            if (cfg_get("scenario", dk[k]) &&
                                (src == CFG_SRC_CONFIG ||
                                 src == CFG_SRC_EXPLICIT ||
                                 src == CFG_SRC_CLI))
                                any_decl = 1;
                        }
                        int fsrc = cfg_source_of(
                            "linux.accounts",
                            "force_password_reset_users");
                        if (cfg_get("linux.accounts",
                                "force_password_reset_users") &&
                            (fsrc == CFG_SRC_CONFIG ||
                             fsrc == CFG_SRC_EXPLICIT ||
                             fsrc == CFG_SRC_CLI))
                            any_decl = 1;
                    }
                    /* production generate-unique reset is
                     * an explicit operator choice; known/
                     * empty-password users need not be in
                     * the scenario declaration */
                    const char *wmode = cfg_get(
                        "linux.password",
                        "weak_password_mode");
                    const char *wlegacy = cfg_get(
                        "linux.password",
                        "default_new_password");
                    int gen_unique = (wmode &&
                        strcmp(wmode,
                               "generate-unique") == 0) ||
                        (wlegacy && *wlegacy);
                    if (any_decl && !gen_unique &&
                        !d50_key_has("weak_password_users",
                                     line) &&
                        !d50_cfg_list_has(
                            "linux.accounts",
                            "force_password_reset_users",
                            line) &&
                        !d50_declared_user(line))
                        return 1;
                    if (strcmp(nb50, "newusers") == 0) {
                        /* name:pw:uid:gid:... */
                        char *f1 = strchr(colon + 1, ':');
                        if (f1 && (f1[1] == '0' &&
                                   (f1[2] == ':' ||
                                    f1[2] == '\0')))
                            return 1;
                    }
                }
                if (!eol) break;
                p = eol + 1;
            }
            return 0;
        }
    }
    const char *b0 = argv[st0] ? argv_base(argv[st0]) : "";
    /* su/runuser 等 wrapper 本身即 stdin 宿主，skip 后
     * 可能无剩余 argv，须同时看 argv[0] */
    const char *b00 = argv_base(argv[0]);
    static const char *const stdin_hosts[] = {
        "sh", "bash", "zsh", "dash", "ksh", "fish",
        "python", "python3", "perl", "ruby", "node",
        "php", "lua", "powershell", "pwsh", "cmd",
        /* deep33 B-P2-1 同类 */
        "su", "runuser", "at", "batch", "capsh", "parallel",
        "systemd-nspawn", "crontab", "awk", "gawk", "sg", NULL
    };
    int host = 0;
    for (int k = 0; stdin_hosts[k]; k++)
        if (base_is(b0, stdin_hosts[k]) ||
            base_is(b00, stdin_hosts[k])) host = 1;
    /* dg：版本化解释器与 csh 系/远程/容器 exec stdin
     * 载荷同查（旧窄表 python3.11/csh/ssh/docker exec
     * stdin 完全不查） */
    {
        static const char *const versioned[] = {
            "python", "perl", "php", "lua", "ruby", "node",
            "csh", "tcsh", "tclsh", "deno", "bun", "ssh",
            "nsenter", "machinectl", NULL
        };
        const char *cand[2] = {b0, b00};
        for (int c = 0; c < 2 && !host; c++) {
            char nb[256];
            base_norm(cand[c], nb, sizeof(nb));
            for (int k = 0; versioned[k] && !host; k++) {
                size_t vl = strlen(versioned[k]);
                if (strncmp(nb, versioned[k], vl) == 0 &&
                    (nb[vl] == '\0' ||
                     (nb[vl] >= '0' && nb[vl] <= '9') ||
                     nb[vl] == '.'))
                    host = 1;
            }
            if ((strcmp(nb, "docker") == 0 ||
                 strcmp(nb, "podman") == 0 ||
                 strcmp(nb, "kubectl") == 0))
                for (int j = 1; argv[j]; j++)
                    if (strcmp(argv[j], "exec") == 0 ||
                        strcmp(argv[j], "run") == 0)
                        host = 1;
        }
    }
    if (!host)
        for (int k = 0; argv[k]; k++)
            if (strcmp(argv[k], "-") == 0) host = 1;
    return host && payload_forbidden(stdin_data);
}
static int queue_steps(struct txn *t, enum verb v, const struct txn_step *steps, int nsteps)
{
    if (!t || !steps || nsteps <= 0) return -1;
    /* deep23 中央防线：重启/切 DM 步骤拒绝入队（VALIDATE
     * 只读校验同样拒绝，防借校验名义执行）。逆操作同查。 */
    for (int i = 0; i < nsteps; i++) {
        /* deep31 B-P2-3：stdin 载荷过防线——argv 为解释器/
         * shell/powershell/cmd 或含 '-' stdin 标记时同查；
         * 生产唯一 stdin 是 chpasswd（不对所有 stdin 无条件
         * 查，避免密码含 reboot 词误拦）。 */
        int stdin_bad = step_stdin_forbidden(
            (char **)steps[i].argv, steps[i].stdin_data);
        if (stdin_bad ||
            step_forbidden_reboot_dm((char **)steps[i].argv) ||
            (steps[i].inverse_argv &&
             step_forbidden_reboot_dm((char **)steps[i].inverse_argv))) {
            t->queue_failures++;
            if (!t->queue_failure_msg)
                t->queue_failure_msg = str_fmt(
                    "排队被中央防线拒绝：%s（重启/切 DM/受保护路径类步骤）",
                    steps[i].argv && steps[i].argv[0] ? steps[i].argv[0] : "?");
            return -1;
        }
    }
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
        if (steps[i].inverse_argv && steps[i].inverse_argv[0]) {
            int ic = 0;
            while (steps[i].inverse_argv[ic]) ic++;
            s->inverse_argv = xmalloc((size_t)(ic + 1) * sizeof(char *));
            for (int j = 0; j < ic; j++)
                s->inverse_argv[j] = xstrdup(steps[i].inverse_argv[j]);
            s->inverse_argv[ic] = NULL;
        }
        s->stdin_data = steps[i].stdin_data ? xstrdup(steps[i].stdin_data) : NULL;
        s->onfail = steps[i].onfail;
        s->sensitive = steps[i].sensitive;
        s->timeout_secs = steps[i].timeout_secs;
        /* deep18 B P1-6 中央兜底：apt/dpkg 步超时下限 900 秒
         * （install/upgrade 类 1800），无论调用点是否记得设
         * 预算——旧多处 purge 步 timeout=0 被 60 秒全局上限
         * 中途杀、整项回滚。显式更大预算保留；显式更小预算
         * 亦抬到下限（apt 步 900 以下无安全语义）。只读模拟
         * （-s）不抬。 */
        if (s->argv && s->argv[0]) {
            const char *base = argv_base(s->argv[0]);
            int is_pkg = base_is(base, "apt-get") ||
                         base_is(base, "apt") ||
                         strncmp(base, "dpkg", 4) == 0;
            if (is_pkg) {
                int simulate = 0, floor_to = 900;
                for (int j = 1; s->argv[j] &&
                     strcmp(s->argv[j], "--") != 0; j++) {
                    if (strcmp(s->argv[j], "-s") == 0 ||
                        strcmp(s->argv[j], "--simulate") == 0)
                        simulate = 1;
                    if (strcmp(s->argv[j], "install") == 0 ||
                        strcmp(s->argv[j], "upgrade") == 0 ||
                        strcmp(s->argv[j], "full-upgrade") == 0 ||
                        strcmp(s->argv[j], "dist-upgrade") == 0)
                        floor_to = 1800;
                }
                if (!simulate && s->timeout_secs < floor_to)
                    s->timeout_secs = floor_to;
            }
        }
        /* txn 深拷贝 argv 字符串：调用方的 argv 数组与字符串在排队后即可
         * 释放（见 checks_v1.c q_step 的注释修正）；此处判定不可回滚。 */
        if (step_is_irreversible(s->argv) && !s->inverse_argv)
            a->irreversible = 1;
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
    if (!t || !path || protected_path_forbidden(path)) return -1;
    struct action *a = queue_action(t, V_QUARANTINE);
    a->path = xstrdup(path);
    /* 隔离不因后续失败自动恢复（走 undo 还原），按不可回滚明示。 */
    a->irreversible = 1;
    return 0;
}

int txn_queue_pkg_install(struct txn *t, const char *const *pkgs, int npkgs, const char *local_deb_dir)
{
    if (!t || !pkgs || npkgs <= 0) return -1;
    /* deep23：DM/引导包拒绝入队（整批拒绝，调用方须先剔除
     * 并 audit-only 明示；静默剔除会掩盖基线错误）。 */
    for (int i = 0; i < npkgs; i++)
        if (is_dm_pkg(pkgs[i]) || is_boot_pkg(pkgs[i])) return -1;
    struct action *a = queue_action(t, V_PKG_INSTALL);
    a->pkgs = xmalloc((size_t)npkgs * sizeof(char *));
    a->npkgs = npkgs;
    for (int i = 0; i < npkgs; i++) a->pkgs[i] = xstrdup(pkgs[i]);
    a->local_deb_dir = local_deb_dir ? xstrdup(local_deb_dir) : NULL;
    a->irreversible = 1; /* 包安装无逆操作记录，不可回滚 */
    return 0;
}

/* deep14 B：容错装包——失败只记 WARN、继续本项其余动作（配置写入/
 * enable 不因单个安全包装不上被整批回滚）。复扫仍会 FAIL 提示。 */
int txn_queue_pkg_install_tolerant(struct txn *t, const char *const *pkgs,
                                   int npkgs, const char *local_deb_dir)
{
    if (txn_queue_pkg_install(t, pkgs, npkgs, local_deb_dir) != 0) return -1;
    /* queue_action 追加在队尾：末动作即刚入队的 PKG_INSTALL */
    t->acts[t->nacts - 1].pkg_tolerant = 1;
    return 0;
}

/* deep34 A-P1-2/B-P2-8：SVC 变更中央判定（排队与回调
 * 直调 eng_service 共用）。查询放行；DM/danger unit 任何
 * 变更拒绝；Windows 关键服务只拒停/禁/屏蔽/杀/重载，
 * START/ENABLE/UNMASK 保活方向放行。 */
int txn_svc_op_forbidden(EngSvcOp op, const char *unit)
{
    if (!unit) return 1;
    if (op == ENGSVC_IS_ACTIVE || op == ENGSVC_IS_ENABLED ||
        op == ENGSVC_IS_MASKED)
        return 0;
    if (is_danger_unit(unit)) return 1;
    /* deep42 B-P1-5: critical units stop/disable/mask/kill/
     * reload refused, keepalive direction allowed */
    if ((op == ENGSVC_STOP || op == ENGSVC_DISABLE ||
         op == ENGSVC_MASK || op == ENGSVC_KILL ||
         op == ENGSVC_RELOAD) &&
        is_critical_unit(unit))
        return 1;
    if ((op == ENGSVC_STOP || op == ENGSVC_DISABLE ||
         op == ENGSVC_MASK || op == ENGSVC_KILL ||
         op == ENGSVC_RELOAD) &&
        eng_win_critical_service(unit))
        return 1;
    /* deep39 A-P2：scenario required 服务停/禁/屏蔽/杀拦
     * （RELOAD/START/ENABLE/UNMASK 保活方向放行） */
    if ((op == ENGSVC_STOP || op == ENGSVC_DISABLE ||
         op == ENGSVC_MASK || op == ENGSVC_KILL) &&
        tok_scenario_required_service(unit))
        return 1;
    return 0;
}

int txn_queue_svc(struct txn *t, EngSvcOp op, const char *unit)
{
    if (!t || !unit) return -1;
    if (txn_svc_op_forbidden(op, unit)) return -1;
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

int txn_queue_svc_keepalive(struct txn *t, EngSvcOp op, const char *unit)
{
    if (txn_queue_svc(t, op, unit) != 0) return -1;
    struct action *a = &t->acts[t->nacts - 1];
    a->is_finally = 1;
    a->no_inverse = 1;
    a->keepalive = 1;
    return 0;
}
int txn_queue_svc_independent(struct txn *t, EngSvcOp op, const char *unit)
{
    if (txn_queue_svc(t, op, unit) != 0) return -1;
    struct action *a = &t->acts[t->nacts - 1];
    a->independent = 1;
    a->no_inverse = 1; /* 已成功禁用不因同批失败被逆向恢复 */
    return 0;
}
int txn_queue_quarantine_independent(struct txn *t, const char *path)
{
    if (txn_queue_quarantine(t, path) != 0) return -1;
    t->acts[t->nacts - 1].independent = 1;
    t->acts[t->nacts - 1].no_inverse = 1; /* deep35 B-P2-4 */
    return 0;
}
int txn_mark_last_independent(struct txn *t, int expected_count)
{
    if (!t || t->nacts == 0 || t->nacts != expected_count) return -1;
    t->acts[t->nacts - 1].independent = 1;
    t->acts[t->nacts - 1].no_inverse = 1;
    return 0;
}
int txn_mark_last_finally(struct txn *t, int expected_count)
{
    if (!t || t->nacts == 0 || t->nacts != expected_count) return -1;
    t->acts[t->nacts - 1].is_finally = 1;
    t->acts[t->nacts - 1].keepalive = 1;
    t->acts[t->nacts - 1].no_inverse = 1; /* deep35 B-P2-4 */
    return 0;
}
int txn_step_forbidden(const char *const *argv)
{
    if (!argv || !argv[0]) return 1;
    return step_forbidden_reboot_dm((char **)argv);
}
/* deep33 B-P2-1：公开入口含 stdin 面（只查 argv 会漏 stdin
 * 承载的重启/切 DM 载荷）。 */
int txn_step_forbidden_stdin(const char *const *argv,
                             const char *stdin_data)
{
    if (!argv || !argv[0]) return 1;
    return step_forbidden_reboot_dm((char **)argv) ||
           step_stdin_forbidden((char **)argv, stdin_data);
}
/* deep35 B-P2-10：engine 本体中央判定注册。eng_service/
 * eng_shell_argv/eng_shell 全部漏斗执行前经 hook 同查，
 * 不再只靠排队层。constructor 注册（cosmocc/MinGW 均支持）；
 * main 亦可显式 eng_set_central_guard(txn_step_forbidden_stdin)
 * 双保险（同函数重复注册无副作用）。 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((constructor))
static void txn_register_central_guard(void)
{
    eng_set_central_guard(txn_step_forbidden_stdin);
}
#endif
int txn_queue_callback(struct txn *t, txn_callback_fn fn, void *ctx,
                       void (*ctx_free)(void *), const char *desc,
                       int tolerant)
{
    if (!t || !fn) return -1;
    struct action *a = queue_action(t, V_CALLBACK);
    a->cb_fn = fn; a->cb_ctx = ctx; a->cb_free = ctx_free;
    a->cb_desc = xstrdup(desc ? desc : "CALLBACK");
    a->cb_tolerant = tolerant;
    return 0;
}
int txn_drop_last_callback(struct txn *t, int expected_count)
{
    if (!t || t->nacts == 0 || t->nacts != expected_count) return -1;
    struct action *a = &t->acts[t->nacts - 1];
    if (a->verb != V_CALLBACK) return -1;
    free_action(a);
    memset(a, 0, sizeof(*a));
    t->nacts--;
    return 0;
}
/* deep19 A P2-2：整轮 deadline 全局（main 武装，txn 步级消费） */
static long g_txn_deadline_end = 0;
void txn_set_round_deadline_end(long epoch_secs)
{
    g_txn_deadline_end = epoch_secs;
    /* deep39 B-P1-7：同步 engine 层，eng_pkg_install
     * 在线 update/install/逐包重试同受 deadline 封顶 */
    eng_set_round_deadline_end(epoch_secs);
}
long txn_round_deadline_remaining(void)
{
    if (g_txn_deadline_end <= 0) return -1;
    return g_txn_deadline_end - (long)time(NULL);
}
/* deep35 B-P1-1：remaining=-1 既表未设又可为已过期 1 秒，
 * 哨兵不可区分——调用方先查 is_set 再看 remaining 符号，
 * 已设且 <=0 即已过期拒启变更步。 */
int txn_round_deadline_is_set(void)
{
    return g_txn_deadline_end > 0;
}

/* deep16 B-P1-1：manifest 人工还原注记（M 记录）。 */
int txn_queue_manifest_note(struct txn *t, const char *kind, const char *text)
{
    if (!t || !kind || !*kind || !text || !*text) return -1;
    for (const char *p = kind; *p; p++)
        if ((unsigned char)*p < 0x20 || *p == 0x7f) return -1;
    for (const char *p = text; *p; p++)
        if ((unsigned char)*p < 0x20 || *p == 0x7f) return -1;
    struct action *a = queue_action(t, V_NOTE);
    a->note_kind = xstrdup(kind);
    a->note_text = xstrdup(text);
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
    case V_FS_WRITE: sb_addf(&sb, "FS_WRITE %s（%llu 字节）", a->path, (unsigned long long)(a->text ? strlen(a->text) : 0)); break;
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
    case V_CALLBACK:
        sb_addf(&sb, "GUARD/CALLBACK %s%s", a->cb_desc ? a->cb_desc : "?",
                a->cb_tolerant ? " (tolerant: 失败不回滚)" : "");
        break;
    case V_NOTE:
        sb_addf(&sb, "MANIFEST_NOTE %s: %s", a->note_kind, a->note_text);
        break;
    case V_PKG_INSTALL: {
        sb_add(&sb, "PKG_INSTALL:");
        for (int i = 0; i < a->npkgs; i++) sb_addf(&sb, " %s", a->pkgs[i]);
        if (a->local_deb_dir) sb_addf(&sb, "（离线目录 %s）", a->local_deb_dir);
        if (a->pkg_tolerant) sb_add(&sb, " (tolerant: 失败不回滚)");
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
    if (a->is_finally) sb_add(&sb, "（finally 保活：失败也执行）");
    if (a->independent) sb_add(&sb, "（独立提交：失败不回滚同批）");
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
    /* deep34 B-P1-4：执行期复查内容载荷（排队路径与符号
     * 链接解析目标任一为高风险执行面即查排队内容）。 */
    {
        const char *queued = a->text ? a->text :
                             a->line ? a->line : a->token;
        int bad = queued && fs_content_forbidden(a->path, queued);
        if (!bad && queued && !a->no_follow) {
            char resolved[CCS_TXN_PATH_MAX];
            if (realpath(a->path, resolved) &&
                fs_content_forbidden(resolved, queued))
                bad = 1;
        }
        if (bad) {
            logf_(t, "  [central-guard] %s 写入内容含重启/切 DM 类载荷，拒绝执行并还原本项（MANUAL）\n",
                  a->path);
            return -1;
        }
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
    /* deep35 B-P1-5：token_append 最终行复查（原行 + token
     * 拼成的完整行过内容防线，排队期只查 token/key_prefix
     * 看不到拼接结果） */
    if (a->verb == V_FS_TOKEN_APPEND && a->token) {
        for (size_t i = 0; i < ls.n; i++) {
            if (!strstr(ls.v[i], a->token)) continue;
            if (fs_content_forbidden(a->path, ls.v[i])) {
                logf_(t, "  [central-guard] %s token_append 最终行含重启/切 DM 类载荷，拒绝执行并还原本项（MANUAL）\n",
                      a->path);
                lines_free(&ls);
                return -1;
            }
        }
    }
    if (ensure_snapshots(t, a->path) != 0) {
        logf_(t, "  [FS] 快照失败 %s: %s\n", a->path,
              strerror(errno));
        lines_free(&ls); return -1;
    }
    /* deep29 B-P2-18：FS_SET/FS_APPEND 新建文件同 FS_WRITE 建父目录，
     * 失败明示原因而非 atomic_write 静默整项回滚。 */
    if (missing) {
        ensure_parent_dir(a->path, 0755);
        struct stat pst;
        char *dir = xstrdup(a->path);
        char *slash = strrchr(dir, '/');
        if (slash && slash != dir) {
            *slash = '\0';
            if (stat(dir, &pst) != 0 || !S_ISDIR(pst.st_mode)) {
                logf_(t, "  [FS] 父目录不存在且无法创建：%s（目标 %s）\n",
                      dir, a->path);
                free(dir); lines_free(&ls); return -1;
            }
        }
        free(dir);
    }
    char *joined = lines_join(&ls);
    lines_free(&ls);
    int rc = a->no_follow ? atomic_write_nofollow(a->path, joined, strlen(joined))
                          : atomic_write(a->path, joined, strlen(joined));
    if (rc != 0)
        logf_(t, "  [FS] 原子写失败 %s: %s\n", a->path,
              strerror(errno));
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
    if (!p) return "";
    const char *s = strrchr(p, '/');
    const char *bs = strrchr(p, '\\');
    if (bs && (!s || bs > s)) s = bs;
    return s ? s + 1 : p;
}

/* D4-S4：剥掉已知包装前缀（sudo / env / busybox），返回真实命令在 argv
 * 中的下标（无包装时为 0）。sudo/env 的选项（含带值选项）与 env 的
 * NAME=VALUE 赋值一并跳过；busybox 后首个 token 即 applet 名。分类与
 * 防线一律对剥离后的真实命令做，不再被包装前缀绕过。 */
/* deep31 B-P1-4：表驱动通用 wrapper 选项剥离。返回首个位置
 * 参数下标（-- 后即位置参数）；short_vals 为带值短选项字符集
 * （簇内余部即值、无余部吃下一 token）；long_vals 为带值长
 * 选项名表（--opt=value 自带、--opt value 吃下一 token）；
 * *saw_val 记录是否出现过带值选项（taskset 判定用）。未知
 * 选项按无值处理——各 wrapper 表须尽量全。 */
static int skip_wrapper_opts(char **argv, int i, const char *short_vals,
                             const char *const *long_vals, int *saw_val)
{
    if (saw_val) *saw_val = 0;
    while (argv[i]) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) { i++; break; }
        if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
            const char *eq = strchr(a, '=');
            int takes = 0;
            if (!eq && long_vals) {
                /* di: GNU long-option abbreviation (unique
                 * prefix among known value options) */
                size_t nl = strlen(a + 2);
                int matches = 0;
                for (int k = 0; long_vals[k]; k++)
                    if (strlen(long_vals[k]) >= nl &&
                        strncmp(a + 2, long_vals[k], nl) == 0)
                        matches++;
                if (matches == 1) takes = 1;
            }
            if (takes) {
                if (saw_val) *saw_val = 1;
                i += argv[i + 1] ? 2 : 1;
            } else i++;
            continue;
        }
        if (a[0] == '-' && a[1] != '\0') {
            int consumed_next = 0;
            for (int k = 1; a[k]; k++) {
                if (short_vals && strchr(short_vals, a[k])) {
                    if (saw_val) *saw_val = 1;
                    if (!a[k + 1]) consumed_next = 1;
                    break;
                }
            }
            i++;
            if (consumed_next && argv[i]) i++;
            continue;
        }
        break;
    }
    return i;
}
static int argv_skip_wrappers(char **argv)
{
    int i = 0;
    for (;;) {
        if (!argv[i]) return i;
        const char *base = argv_base(argv[i]);
        if (base_is(base, "sudo")) {
            static const char *const sudo_long_val[] = {
                "user", "group", "host", "prompt", "chdir", "close-from",
                "role", "type", "other-user", "login-class",
                "command-timeout", "auth-type", NULL
            };
            i++;
            while (argv[i]) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                /* deep33 B-P1-2：sudo VAR=value cmd 赋值前缀跳过
                 * （与 env 同口径），真实命令不再误判为赋值。 */
                {
                    const char *eq = strchr(a, '=');
                    if (eq && eq > a && a[0] != '-' &&
                        (isalpha((unsigned char)a[0]) || a[0] == '_')) {
                        int name_ok = 1;
                        for (const char *q = a; q < eq; q++)
                            if (!(isalnum((unsigned char)*q) || *q == '_'))
                                name_ok = 0;
                        if (name_ok) { i++; continue; }
                    }
                }
                if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
                    const char *eq = strchr(a, '=');
                    if (!eq) {
                        size_t nl = strlen(a + 2);
                        int matches = 0;
                        for (int k = 0; sudo_long_val[k]; k++)
                            if (strlen(sudo_long_val[k]) >= nl &&
                                strncmp(a + 2, sudo_long_val[k], nl) == 0)
                                matches++;
                        if (matches == 1) i++;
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
                            c == 'r' || c == 'U' || c == 'c' || c == 'T' ||
                            c == 'a') {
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
        if (base_is(base, "env")) {
            static const char *const env_long_val[] = {
                "unset", "chdir", "split-string", NULL
            };
            i++;
            while (argv[i]) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strchr(a, '=') && a[0] != '-') {
                    /* deep52: preload/PATH hijack must
                     * reach deep52 env branch, not unwrap */
                    if (strncmp(a, "LD_PRELOAD=", 11) == 0 ||
                        strncmp(a, "LD_LIBRARY_PATH=", 16) == 0 ||
                        strncmp(a, "LD_AUDIT=", 9) == 0 ||
                        strncmp(a, "DYLD_", 5) == 0 ||
                        strncmp(a, "PYTHONPATH=", 11) == 0 ||
                        (strncmp(a, "PATH=", 5) == 0 &&
                         (a[5] == ':' || a[5] == '\0' ||
                          strstr(a, "::") ||
                          strstr(a, "/tmp") ||
                          strstr(a, "/home/") ||
                          strstr(a, ":.:") ||
                          (a[5] != '/' && a[5] != '$'))))
                        return i;
                    i++; continue;
                }
                if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
                    const char *eq = strchr(a, '=');
                    if (!eq) {
                        size_t nl = strlen(a + 2);
                        int matches = 0;
                        for (int k = 0; env_long_val[k]; k++)
                            if (strlen(env_long_val[k]) >= nl &&
                                strncmp(a + 2, env_long_val[k], nl) == 0)
                                matches++;
                        if (matches == 1) i++;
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
        if (base_is(base, "busybox") || base_is(base, "toybox")) { i++; continue; }
        /* deep33 B-P1-2：su/runuser/capsh 剥离。含 -c 时载荷
         * 由 argv_payload_forbidden 查，不剥（载荷 token 不是
         * argv 命令）；无 -c 时剥选项+用户位置参数到真实命令。 */
        if (base_is(base, "su") || base_is(base, "runuser") ||
            base_is(base, "capsh")) {
            int has_c = 0, has_user_opt = 0;
            for (int j = i + 1; argv[j]; j++) {
                if (strcmp(argv[j], "-c") == 0 ||
                    strncmp(argv[j], "--command", 9) == 0 ||
                    (strncmp(argv[j], "-c", 2) == 0 && argv[j][2]))
                    has_c = 1;
                if (strcmp(argv[j], "-u") == 0 ||
                    strncmp(argv[j], "--user", 6) == 0)
                    has_user_opt = 1;
            }
            if (has_c) return i;
            static const char *const lv_su[] = {
                "shell", "group", "supp-group", "whitelist-environment",
                "user", "uid", "gid", "groups", "caps", "keep",
                "inh", "addamb", "drop", "secbits", NULL
            };
            i = skip_wrapper_opts(argv, i + 1, "sugGw", lv_su, NULL);
            /* su/runuser 首个位置参数是用户（其后才是命令）；
             * capsh -- 后即命令，无用户位置参数。仅当用户后
             * 还有 token 时才跳用户，避免 su reboot 把 reboot
             * 当命令误判（那是切换到名为 reboot 的用户）。 */
            if (!base_is(base, "capsh") && !has_user_opt &&
                argv[i] && argv[i + 1])
                i++;
            continue;
        }
        /* deep38 B-P1-1：setarch <arch> [选项] cmd 与
         * sg <group> [-c cmd] 位置参数形态，表驱动 pos_skip
         * 无法表达选项在 arch/group 两侧，单独剥离。
         * sg 含 -c 时载荷由 argv_payload_forbidden 查，不剥。 */
        if (base_is(base, "setarch")) {
            i = skip_wrapper_opts(argv, i + 1, "", NULL, NULL);
            if (argv[i]) i++; /* arch */
            i = skip_wrapper_opts(argv, i, "", NULL, NULL);
            continue;
        }
        if (base_is(base, "sg")) {
            int has_c = 0;
            for (int j = i + 1; argv[j]; j++)
                if (strcmp(argv[j], "-c") == 0 ||
                    (strncmp(argv[j], "-c", 2) == 0 && argv[j][2]))
                    has_c = 1;
            if (has_c) return i;
            i = skip_wrapper_opts(argv, i + 1, "", NULL, NULL);
            if (argv[i] && argv[i + 1]) i++; /* group */
            continue;
        }
        /* deep31 B-P1-4：通用 wrapper 表驱动剥离（旧口径只剥
         * sudo/env/busybox，timeout 5 reboot 等直达执行）。 */
        {
            static const char *const lv_timeout[] = {"kill-after","signal",NULL};
            static const char *const lv_nice[] = {"adjustment",NULL};
            static const char *const lv_pkexec[] = {"user",NULL};
            static const char *const lv_run0[] = {
                "user","group","unit","description","property",
                "setenv","working-directory","machine","slice",
                "service-type",NULL};
            static const char *const lv_stdbuf[] = {"input","output","error",NULL};
            static const char *const lv_ionice[] = {"class","classdata","pid","uid",NULL};
            static const char *const lv_taskset[] = {"cpu-list","pid",NULL};
            /* deep39 B-P1-5：--eof/--replace 为可选值
             * （仅 = 粘连），无值 flag 不得吞命令 */
            static const char *const lv_xargs[] = {
                "arg-file","delimiter","max-lines",
                "max-args","max-procs","max-chars","process-slot-var",NULL};
            static const char *const lv_time[] = {"output","format",NULL};
            static const char *const lv_watch[] = {"interval",NULL};
            static const char *const lv_chroot[] = {"userspec","groups",NULL};
            /* deep39 B-P1-5：map-user/map-group/mount-proc
             * 可选值（仅 = 粘连），移除 */
            static const char *const lv_unshare[] = {
                "map-users","map-groups",
                "propagation","setuid","setgid",NULL};
            /* deep39 B-P1-5：--wd 可选值（仅 = 粘连） */
            static const char *const lv_nsenter[] = {
                "target","setuid","setgid",NULL};
            /* deep39 B-P1-5：只留带值长选项；fg/bg/
             * line-buffer/group/quote/transfer/cleanup/
             * resume/keep-order/link/pipe/round-robin/onall/
             * nonall/record-env/controlmaster 等 flag 移除，
             * 不得吞真实命令 */
            static const char *const lv_parallel[] = {
                "jobs","load","delay","timeout","retries","tagstring",
                "results","joblog","workdir","wd","sshlogin","sshdelay",
                "max-args","max-lines","max-chars","block-size",
                "env","nice","ionice","shell","halt-on-error",
                "slf","sshloginfile",
                "return","basefile","trc","bf",
                "header","colsep","trim",
                "arg-sep","arg-file-sep","arg-file",
                "recend","recstart","regexp",NULL};
            /* deep39 B-P1-5：ephemeral/keep-unit/register/
             * private-network/suppress-sync 为 flag，
             * volatile/notify-ready/link-journal/resolv-conf/
             * console/private-users/settings 为可选值
             * （仅 = 粘连），一律移除不吞命令 */
            static const char *const lv_nspawn[] = {
                "directory","machine","template","image","bind","bind-ro",
                "bind-user","tmpfs","property","setenv","user","group",
                "capability","drop-capability","network-interface",
                "network-bridge","network-zone","network-veth",
                "network-veth-extra","network-macvlan",
                "network-ipvlan","port","hostname",
                "timezone","uuid","overlay","overlay-ro","inaccessible",
                "kill-signal","personality","forward-journal",
                "chdir","uid-shift","uid-range","mount","root-hash",
                "root-hash-signature","verity-settings",
                "extension-image","extension",NULL};
            static const char *const lv_setpriv[] = {
                "reuid","regid","groups","securebits","inh-caps",
                "ambient-caps","bounding-set","rlimit-cpu","rlimit-fsize",
                "rlimit-data","rlimit-stack","rlimit-core","rlimit-rss",
                "rlimit-nproc","rlimit-nofile","rlimit-memlock",
                "rlimit-as","rlimit-locks","rlimit-sigpending",
                "rlimit-msgqueue","rlimit-nice","rlimit-rtprio",
                "rlimit-rttime","dumpable","pdeathsig","selinux-label",
                "apparmor-profile","landlock-access","landlock-rule",
                NULL}; /* reset-env/clear-groups/no-new-privs 为 flag */
            /* deep39 B-P1-5：systemd-run --user/--scope 为
             * flag，--uid/--gid 才带值 */
            static const char *const lv_systemd_run[] = {
                "unit","description","property","setenv",
                "working-directory","uid","gid","machine","slice",
                "on-active","on-boot","on-startup","on-unit-active",
                "on-unit-inactive","on-calendar","timer-property",
                "service-type","path-property","socket-property",NULL};
            struct wrap_spec {
                const char *name, *short_vals;
                const char *const *long_vals;
                int pos_skip;      /* 选项后跳过的位置参数个数 */
                int pos_skip_no_val; /* 仅无带值选项时跳 1（taskset mask） */
            };
            /* deep38 B-P1-1：wrapper 表补 strace/ltrace/
             * valgrind/prlimit/setarch/linux32/linux64/sg/
             * dbus-run-session/xvfb-run（及同类 chrt/numactl/
             * fakeroot），剥到真实命令过中央防线。 */
            /* deep39 B-P1-5：successful-only/failed-only/
             * raw/abbrev/verbose/quiet 为 flag，decode-fds/
             * decode-pids 可选值，移除 */
            static const char *const lv_strace[] = {
                "trace","output","attach","string-limit","user",
                "env","column","detach-on","path","interruptible",
                "format","signal","fault","inject","status",NULL};
            /* deep39 B-P1-5：summary/output-syscalls 为
             * flag，demangle 可选值，移除 */
            static const char *const lv_ltrace[] = {
                "output","library","debug","indent","align",
                "trace","config",NULL};
            /* deep39 B-P1-5：bool/可选值选项（track-fds/
             * trace-children/leak-check/vgdb 等）移除，
             * 只留必填值选项 */
            static const char *const lv_valgrind[] = {
                "tool","log-file","xml-file","num-callers",
                "max-stackframe","main-stacksize",
                "error-exitcode",
                "input-fd","log-fd","xml-fd","suppressions",
                "show-leak-kinds","errors-for-leak-kinds",
                "malloc-fill","free-fill",
                "sim-hints","soname-synonyms","fullpath-after",NULL};
            static const char *const lv_prlimit[] = {
                "pid","output","core","cpu","data","fsize",
                "memlock","msgqueue","nice","nofile","nproc",
                "rss","rtprio","rttime","sigpending","stack",
                "locks",NULL};
            static const char *const lv_flock[] = {
                "command","timeout","conflict-exit-code",NULL};
            static const char *const lv_dbus[] = {
                "config-file","dbus-daemon",NULL};
            static const char *const lv_xvfb[] = {
                "error-file","auth-file","server-num",
                "xauth-protocol","server-args","wait",NULL};
            /* deep39 B-P1-5：localalloc/hardware/show 为 flag */
            static const char *const lv_numactl[] = {
                "cpunodebind","membind","interleave","physcpubind",
                "preferred","preferred-many",NULL};
            static const char *const lv_fakeroot[] = {
                "lib","faked","save-file","load-file",NULL};
            static const struct wrap_spec wraps[] = {
                {"timeout", "ks", lv_timeout, 1, 0},
                {"nice", "n", lv_nice, 0, 0},
                {"nohup", "", NULL, 0, 0},
                {"setsid", "", NULL, 0, 0},
                {"pkexec", "u", lv_pkexec, 0, 0},
                {"doas", "uC", NULL, 0, 0},
                {"run0", "", lv_run0, 0, 0},
                {"stdbuf", "ioe", lv_stdbuf, 0, 0},
                {"ionice", "cnpu", lv_ionice, 0, 0},
                {"taskset", "cp", lv_taskset, 0, 1},
                {"xargs", "adLnPsIE", lv_xargs, 0, 0},
                {"exec", "a", NULL, 0, 0},
                {"time", "of", lv_time, 0, 0},
                {"watch", "n", lv_watch, 0, 0},
                {"flock", "wEc", lv_flock, 1, 0},
                {"chroot", "", lv_chroot, 1, 0},
                {"unshare", "", lv_unshare, 0, 0},
                {"nsenter", "tSG", lv_nsenter, 0, 0},
                {"systemd-run", "pEHM", lv_systemd_run, 0, 0},
                /* deep33 B-P1-2 命令承载 wrapper 同类 */
                {"parallel", "jS", lv_parallel, 0, 0},
                {"systemd-nspawn", "DM", lv_nspawn, 0, 0},
                {"setpriv", "", lv_setpriv, 0, 0},
                {"s6-setuidgid", "", NULL, 1, 0},
                {"chpst", "uUeomlLnpfcdsr", NULL, 0, 0},
                {"strace", "eopsuEabPIXS", lv_strace, 0, 0},
                {"ltrace", "eopsulxDnaF", lv_ltrace, 0, 0},
                {"valgrind", "", lv_valgrind, 0, 0},
                {"prlimit", "po", lv_prlimit, 0, 0},
                {"linux32", "", NULL, 0, 0},
                {"linux64", "", NULL, 0, 0},
                {"dbus-run-session", "", lv_dbus, 0, 0},
                {"xvfb-run", "efnpsw", lv_xvfb, 0, 0},
                {"chrt", "p", NULL, 1, 0},
                {"numactl", "CmNip", lv_numactl, 0, 0},
                {"fakeroot", "fis", lv_fakeroot, 0, 0},
                /* deep45 B-P1-4 wrappers */
                {"schedtool", "anRp", NULL, 0, 0},
                {"runcon", "utrl", NULL, 0, 1},
                {"aa-exec", "p", NULL, 0, 0},
                {"eatmydata", "", NULL, 0, 0},
                {"chronic", "", NULL, 0, 0},
                {"daemon", "n", NULL, 0, 0},
                {"entr", "cdprsz", NULL, 0, 0},
                {"with-lock", "", NULL, 1, 0},
                {"firejail", "", NULL, 0, 0},
                {"bwrap", "", NULL, 0, 0},
                {"bubblewrap", "", NULL, 0, 0},
                {"proot", "bqRSw", NULL, 0, 0},
                {"ts", "lL", NULL, 0, 0},
                {"start-stop-daemon", "mpuUcgxa", NULL, 0, 0},
                {NULL, NULL, NULL, 0, 0}
            };
            int matched = 0;
            for (int k = 0; wraps[k].name; k++) {
                if (!base_is(base, wraps[k].name)) continue;
                int saw = 0;
                i = skip_wrapper_opts(argv, i + 1, wraps[k].short_vals,
                                      wraps[k].long_vals, &saw);
                int skip = wraps[k].pos_skip +
                           (wraps[k].pos_skip_no_val && !saw ? 1 : 0);
                while (skip-- > 0 && argv[i]) i++;
                matched = 1;
                break;
            }
            if (matched) continue;
            if (base_is(base, "command")) {
                /* command -v/-V 是查询不剥；其余剥到真实命令 */
                if (argv[i + 1] &&
                    (strcmp(argv[i + 1], "-v") == 0 ||
                     strcmp(argv[i + 1], "-V") == 0))
                    return i;
                i = skip_wrapper_opts(argv, i + 1, "", NULL, NULL);
                continue;
            }
        }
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
/* deep47 B-P1-9: metadata mutation operand - dirs get
 * dir-meta snapshot (mode/owner/xattr), files/links
 * full snapshot, special files refuse (no rollback
 * model for device-node mode changes) */
static int snap_meta_operand(struct txn *t, const char *path)
{
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode))
            return ensure_dir_snapshot(t, path);
        if (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode))
            return -1;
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
    if (base_is(base, "install"))
        return c == 'm' || c == 'o' || c == 'g' || c == 'S';
    if (base_is(base, "cp") || base_is(base, "mv") ||
        base_is(base, "ln"))
        return c == 'S';
    if (base_is(base, "truncate"))
        return c == 's' || c == 'r';
    if (base_is(base, "touch"))
        return c == 'd' || c == 't' || c == 'r';
    if (base_is(base, "mkdir"))
        return c == 'm';
    if (base_is(base, "setfacl"))
        return c == 'm' || c == 'x' || c == 'M' || c == 'X';
    return 0;
}

static int long_opt_takes_value(const char *base, const char *name, size_t namelen)
{
    /* name 为 "--" 之后、"=" 之前的部分；namelen 精确比对。 */
    #define LONG_IS(s) (strlen(s) == namelen && strncmp(name, (s), namelen) == 0)
    if (base_is(base, "install"))
        return LONG_IS("mode") || LONG_IS("owner") || LONG_IS("group") ||
               LONG_IS("suffix") || LONG_IS("strip-program");
    if (base_is(base, "cp") || base_is(base, "mv") ||
        base_is(base, "ln"))
        return LONG_IS("suffix");
    if (base_is(base, "truncate"))
        return LONG_IS("size") || LONG_IS("reference");
    if (base_is(base, "touch"))
        return LONG_IS("date") || LONG_IS("time") || LONG_IS("reference");
    if (base_is(base, "chmod") || base_is(base, "chown") ||
        base_is(base, "chgrp"))
        return LONG_IS("reference") ||
               (base_is(base, "chown") && LONG_IS("from"));
    if (base_is(base, "mkdir"))
        return LONG_IS("mode");
    if (base_is(base, "setfacl"))
        return LONG_IS("modify") || LONG_IS("remove") ||
               LONG_IS("set") || LONG_IS("mask");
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
        if (n < maxops) ops[n] = a;
        n++; /* deep45 B-P1-6: total, caller fail-closed
              * when n > maxops instead of silent truncate */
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
        if (n < maxops) ops[n] = a;
        n++;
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
    const char *ops[512];
    int n = step_operands(argv, ops, 512);
    if (n > 512) return 513; /* overflow: fail-closed */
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
    const char *srcs[512];
    int n = mv_source_operands(argv, srcs, 512, NULL);
    if (n > 512) return 1; /* irreversible mark */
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
    const char *ops[512];
    int n = step_operands(a, ops, 512);
    if (n > 512) return -2; /* deep45: refuse, no truncate */

    if (base_is(base, "mv") || base_is(base, "cp") ||
        base_is(base, "install")) {
        if (base_is(base, "install") &&
            (argv_cluster_has(a, 1, 'd') || argv_has_long(a, 1, "directory"))) {
            /* D4-P0-1：install -d 的操作数全是要建的目录。已存在目录跳过；
             * 尚不存在的登记目录快照（existed=0），回滚时删空目录，
             * 否则 install -d 建出的目录在失败还原后残留。 */
            for (int i = 0; i < n; i++) {
                struct stat st;
                if (lstat(ops[i], &st) == 0) {
                    /* deep47 B-P1-9: existing dir mode/
                     * owner may be rewritten by -m/-o */
                    if (S_ISDIR(st.st_mode)) {
                        if (ensure_dir_snapshot(t, ops[i]) != 0)
                            return -2;
                        continue;
                    }
                    if (snap_operand(t, ops[i]) != 0) return -2;
                } else if (errno == ENOENT) {
                    if (ensure_dir_snapshot(t, ops[i]) != 0) return -2;
                } else return -2;
            }
            return 0;
        }
        /* deep44 B-P2-13: -t/--target-directory: dst is
         * the directory, landing = dir/source-basename. */
        const char *tdir = mv_target_opt_value(a);
        if (tdir) {
            for (int i = 0; i < n; i++) {
                if (ops[i] == tdir) continue;
                if (snap_operand(t, ops[i]) != 0) return -2;
                char *joined = str_fmt("%s/%s", tdir,
                                       argv_base(ops[i]));
                int rc = snap_operand(t, joined);
                free(joined);
                if (rc != 0) return -2;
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
    if (base_is(base, "rm")) {
        for (int i = 0; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (base_is(base, "ln")) {
        /* ln [-sf] 目标 链接名：只有"链接名"会被改写；
         * deep44 B-P2-13: -t dir 时链接名=dir/源基名。 */
        const char *tdir = mv_target_opt_value(a);
        if (tdir) {
            for (int i = 0; i < n; i++) {
                if (ops[i] == tdir) continue;
                char *joined = str_fmt("%s/%s", tdir,
                                       argv_base(ops[i]));
                int rc = snap_operand(t, joined);
                free(joined);
                if (rc != 0) return -2;
            }
            return 0;
        }
        if (n >= 2 && snap_operand(t, ops[n - 1]) != 0) return -2;
        return 0;
    }
    /* deep44 B-P2-13: dd of= / perl -i / awk -i inplace
     * overwrite targets register for rollback. */
    if (base_is(base, "dd")) {
        for (int j = 1; a[j]; j++)
            if (strncmp(a[j], "of=", 3) == 0 && a[j][3] &&
                snap_operand(t, a[j] + 3) != 0)
                return -2;
        return 0;
    }
    if (base_is(base, "perl") || base_is(base, "awk") ||
        base_is(base, "gawk") || base_is(base, "mawk") ||
        base_is(base, "ruby")) {
        int inplace = 0, has_e = 0, has_f = 0;
        for (int j = 1; a[j]; j++) {
            const char *x = a[j];
            if (strcmp(x, "--") == 0) break;
            if (x[0] != '-' || !x[1]) continue;
            if (base_is(base, "perl") ||
                base_is(base, "ruby")) {
                /* deep45 B-P1-6: cluster -pi/-ni inplace;
                 * stop at value options -e/-M/-I/-r */
                if (x[1] != '-')
                    for (int k = 1; x[k]; k++) {
                        if (x[k] == 'i') inplace = 1;
                        if (x[k] == 'e' || x[k] == 'M' ||
                            x[k] == 'I' || x[k] == 'r')
                            break;
                    }
                if (strchr(x, 'e') && x[1] != '-') has_e = 1;
            } else {
                if (strcmp(x, "-i") == 0 ||
                    strncmp(x, "-i", 2) == 0 ||
                    strcmp(x, "--inplace") == 0)
                    inplace = 1;
                if (x[1] == 'f') has_f = 1;
            }
        }
        if (!inplace) return 0;
        int skipped_prog = has_e || has_f;
        for (int j = 1; a[j]; j++) {
            const char *x = a[j];
            if (strcmp(x, "--") == 0) continue;
            if (x[0] == '-' && x[1]) {
                /* value options: perl -e/-M/-I, awk -v/-F/-f */
                if ((x[1] == 'e' || x[1] == 'M' || x[1] == 'I' ||
                     x[1] == 'v' || x[1] == 'F' || x[1] == 'f') &&
                    !x[2] && a[j + 1])
                    j++;
                continue;
            }
            if (!skipped_prog) { skipped_prog = 1; continue; }
            if (snap_operand(t, x) != 0) return -2;
        }
        return 0;
    }
    if (base_is(base, "truncate")) {
        /* D4-P0-1：-s/--size 与 -r/--reference 的值已由 step_operands 按
         * 选项语义跳过，剩余操作数全是真正被截断的文件，逐个登记。 */
        for (int i = 0; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (base_is(base, "tee") || base_is(base, "touch")) {
        for (int i = 0; i < n; i++)
            if (snap_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (base_is(base, "chmod") || base_is(base, "chown") ||
        base_is(base, "chgrp")) {
        /* deep47 B-P1-9: --reference form has no spec
         * operand - every operand is a target; dir
         * targets get meta snapshots */
        int has_ref = argv_has_long(a, 1, "reference");
        for (int i = has_ref ? 0 : 1; i < n; i++)
            if (snap_meta_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (base_is(base, "mkdir")) {
        int parents = argv_cluster_has(a, 1, 'p') ||
                      argv_has_long(a, 1, "parents");
        for (int i = 0; i < n; i++) {
            if (parents) {
                /* register not-yet-existing ancestors */
                char *tmp = xstrdup(ops[i]);
                for (char *q = tmp + 1; *q; q++) {
                    if (*q != '/') continue;
                    *q = '\0';
                    struct stat ast;
                    if (lstat(tmp, &ast) != 0 &&
                        errno == ENOENT &&
                        ensure_dir_snapshot(t, tmp) != 0) {
                        free(tmp);
                        return -2;
                    }
                    *q = '/';
                }
                free(tmp);
            }
            if (snap_meta_operand(t, ops[i]) != 0) return -2;
        }
        return 0;
    }
    if (base_is(base, "setcap") || base_is(base, "setfacl") ||
        base_is(base, "chattr")) {
        /* setcap spec is first operand unless -r/-x;
         * chattr spec first; setfacl all operands files */
        int first = 0;
        if (base_is(base, "chattr")) first = 1;
        if (base_is(base, "setcap") &&
            !argv_cluster_has(a, 1, 'r') &&
            !argv_cluster_has(a, 1, 'x'))
            first = 1;
        for (int i = first; i < n; i++)
            if (snap_meta_operand(t, ops[i]) != 0) return -2;
        return 0;
    }
    if (base_is(base, "sed")) {
        int inplace = 0;
        const char *files[512];
        int nf = sed_file_operands(argv, files, 512, &inplace);
        if (!inplace) return 0;
        if (nf > 512) return -2;
        for (int i = 0; i < nf; i++)
            if (snap_operand(t, files[i]) != 0) return -2;
        return 0;
    }
    /* deep45 B-P1-6: other in-place editors register
     * their file operands (yq -i, xmlstarlet ed -L,
     * crudini --set, patch target, ed/ex file) */
    if (base_is(base, "yq") || base_is(base, "xmlstarlet") ||
        base_is(base, "crudini") || base_is(base, "patch") ||
        base_is(base, "ed") || base_is(base, "ex")) {
        int inplace = base_is(base, "patch") ||
                      base_is(base, "ed") || base_is(base, "ex");
        for (int j = 1; a[j]; j++) {
            if (strcmp(a[j], "-i") == 0 ||
                strcmp(a[j], "--inplace") == 0 ||
                strcmp(a[j], "-L") == 0 ||
                strcmp(a[j], "--set") == 0 ||
                strncmp(a[j], "-i", 2) == 0)
                inplace = 1;
        }
        if (!inplace) return 0;
        for (int i = 0; i < n; i++) {
            struct stat st;
            if (stat(ops[i], &st) == 0 && S_ISREG(st.st_mode) &&
                snap_operand(t, ops[i]) != 0)
                return -2;
        }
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
    is_userdel = base_is(base, "userdel");
    is_pw = base_is(base, "pw") && argv[1] && strcmp(argv[1], "userdel") == 0;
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
    if (base_is(base, "rm"))
        return (argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "recursive"))
               ? ROP_RM : ROP_NONE;
    if (base_is(base, "userdel"))
        return (argv_cluster_has(a, 1, 'r') || argv_has_long(a, 1, "remove"))
               ? ROP_RM : ROP_NONE;
    if (base_is(base, "chmod") || base_is(base, "chown") ||
        base_is(base, "chgrp"))
        return (argv_cluster_has(a, 1, 'R') || argv_has_long(a, 1, "recursive"))
               ? ROP_PERM : ROP_NONE;
    if (base_is(base, "cp"))
        return (argv_cluster_has(a, 1, 'r') || argv_cluster_has(a, 1, 'R') ||
                argv_has_long(a, 1, "recursive"))
               ? ROP_PERM : ROP_NONE;
    if (base_is(base, "find")) {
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
        if (n < maxroots) roots[n] = a;
        n++;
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
    const char *ops[512];
    const char **op = ops;
    int nops = 0;
    if (kind == ROP_FIND_EXEC) {
        nops = find_roots(argv, ops, 512);
    } else if (kind == ROP_MV_DIR) {
        nops = mv_source_operands(argv, ops, 512, NULL);
    } else {
        nops = step_operands(argv, ops, 512);
    }
    if (nops > 512) return -2; /* overflow fail-closed */
    {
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
    if (kind == ROP_NONE && a[0] && base_is(base, "mv") && mv_has_dir_source(a))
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
#ifndef CCS_NO_SELFTEST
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
/* deep18 B P1-6 自检钩子：末个排队步的超时预算（apt 下限断言） */
int txn_test_last_step_timeout(struct txn *t)
{
    if (!t || t->nacts == 0) return -1;
    struct action *a = &t->acts[t->nacts - 1];
    if (!a->steps || a->nsteps == 0) return -1;
    return a->steps[a->nsteps - 1].timeout_secs;
}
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
int txn_test_svc_prev_unknown_relevant(int op, int pa, int pe,
                                       int pm, int mask_native)
{
    return svc_prev_unknown_relevant((EngSvcOp)op, pa, pe, pm,
                                     mask_native);
}
int txn_test_svc_runtime_inverse(int op, int prev_unitfile)
{
    return svc_runtime_inverse((EngSvcOp)op, prev_unitfile);
}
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

#endif

/* 步骤链求值：TRY_NEXT 的下一步是本步的备选（本步成功则跳过备选）。 */
static int exec_chain(struct txn *t, struct action *a, int i, int *next)
{
    struct step_store *s = &a->steps[i];
    /* deep33 B-P1-2：执行期复查中央防线（同 txn 先 FS 写
     * 脚本再执行的 TOCTOU：排队期文件不存在/内容无害，
     * 执行期已落盘危险内容）。 */
    if (step_forbidden_reboot_dm(s->argv) ||
        step_stdin_forbidden(s->argv, s->stdin_data)) {
        logf_(t, "  [central-guard] %s 执行期复查被中央防线拒绝，未执行并还原本项\n",
              s->argv && s->argv[0] ? s->argv[0] : "?");
        return -2;
    }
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
    /* deep19 A P2-2：整轮 deadline 落到步级——apt/dpkg 步
     * 超时取 min(步预算, deadline 剩余)；deadline 已过不
     * 再启动 apt 步（单步不得跑满 2700 秒越过整轮时限）。 */
    int eff_to = s->timeout_secs;
    if (s->argv && s->argv[0]) {
        /* deep39 B-P1-7：wrapper apt 形态先 skip wrappers
         * 再判 deadline（sudo apt-get install 不得绕过） */
        int wstart = argv_skip_wrappers(s->argv);
        const char *base = s->argv[wstart]
                               ? argv_base(s->argv[wstart]) : "";
        if (base_is(base, "apt-get") || base_is(base, "apt") ||
            strncmp(base, "dpkg", 4) == 0) {
            /* deep34 B-P1-3：按 verb 分级。download-only/
             * update/autoclean 等只读/下载步可短预算启动；
             * install/purge/remove/full-upgrade 等 dpkg 变更
             * 步要求最低剩余 300 秒才启动，且有效超时不压
             * 到 900 秒以下（软 deadline：宁可越过整轮时限
             * 跑完当前 dpkg 段，也不在 maintainer script
             * 中途强杀留 half-configured）。未知 verb 按
             * 变更步 fail-closed。 */
            int mutating = 1, download_only = 0;
            const char *verb = NULL;
            for (int j = wstart + 1; s->argv[j] &&
                 strcmp(s->argv[j], "--") != 0; j++) {
                const char *a = s->argv[j];
                if (strcmp(a, "--download-only") == 0 ||
                    strcmp(a, "-d") == 0)
                    download_only = 1;
                if (strcmp(a, "-s") == 0 ||
                    strcmp(a, "--simulate") == 0 ||
                    strcmp(a, "--dry-run") == 0)
                    mutating = 0;
                if (!verb) {
                    if (strcmp(a, "-o") == 0 ||
                        strcmp(a, "-t") == 0 ||
                        strcmp(a, "-c") == 0 ||
                        strcmp(a, "-a") == 0 ||
                        strcmp(a, "--option") == 0 ||
                        strcmp(a, "--target-release") == 0 ||
                        strcmp(a, "--config-file") == 0) {
                        j++;
                        continue;
                    }
                    if (a[0] != '-') verb = a;
                }
            }
            if (strncmp(base, "dpkg", 4) == 0) {
                /* dpkg 查询形态非变更，短预算可启动 */
                int q = 0, m = 0;
                for (int j = wstart + 1; s->argv[j] &&
                     strcmp(s->argv[j], "--") != 0; j++) {
                    const char *a2 = s->argv[j];
                    if (strcmp(a2, "-l") == 0 ||
                        strcmp(a2, "-s") == 0 ||
                        strcmp(a2, "-L") == 0 ||
                        strcmp(a2, "--status") == 0 ||
                        strcmp(a2, "--list") == 0 ||
                        strcmp(a2, "--listfiles") == 0 ||
                        strcmp(a2, "--audit") == 0)
                        q = 1;
                    if (pkg_mutate_tok("dpkg", a2)) m = 1;
                }
                if (q && !m) mutating = 0;
            }
            if (verb && (strcmp(verb, "update") == 0 ||
                         strcmp(verb, "autoclean") == 0 ||
                         strcmp(verb, "clean") == 0 ||
                         strcmp(verb, "check") == 0 ||
                         strcmp(verb, "download") == 0))
                mutating = 0;
            if (download_only) mutating = 0;
            /* deep35 B-P1-1：remaining 负值含已过期（旧口径
             * 只拦 ==0 与 0<remain<30，已过期负剩余落空全额
             * 启动）。先查 is_set：已设且 <=0 一律拒启；
             * 未设不拦。 */
            long remain = txn_round_deadline_remaining();
            int dl_set = txn_round_deadline_is_set();
            /* deep38 B-P2-4：deadline 拒启按 onfail 分级——
             * ONFAIL_CONTINUE 计 partial 继续后续步（复扫
             * 判定），TRY_NEXT 走备选，只 ABORT 整项失败；
             * 未启动不记 executed（无副作用不跑逆操作）。 */
            if (dl_set && (remain <= 0 || remain < 30 ||
                           (mutating && remain < 300))) {
                logf_(t, "  [deadline] 整轮 deadline 剩余 %ld 秒%s，"
                         "不启动 apt/dpkg 步 %s（计 partial/MANUAL，保活照常）\n",
                      remain,
                      mutating && remain >= 30
                          ? "不足变更步最低预算 300 秒"
                          : "已过/将过",
                      s->argv[0]);
                if (s->onfail == ONFAIL_CONTINUE) {
                    /* deep39 B-P2：deadline 拒启 CONTINUE
                     * 记 partial（旧口径注释称计 partial
                     * 实际返回成功整项 0） */
                    t->partial_fail = 1;
                    *next = i + 1;
                    return 0;
                }
                if (s->onfail == ONFAIL_TRY_NEXT && i + 1 < a->nsteps)
                    return exec_chain(t, a, i + 1, next);
                return -1;
            }
            if (dl_set && remain > 0 &&
                (eff_to == 0 || remain < eff_to)) {
                eff_to = (int)remain;
                if (mutating && eff_to < 900) eff_to = 900;
            }
        }
    }
    s->executed = 1; /* deep16 B-P1-1：尝试即记，回滚据此跑逆操作 */
    EngResult r = eff_to > 0
        ? eng_shell_argv_long((const char **)s->argv, s->stdin_data,
                              eff_to)
        : eng_shell_argv_stdin((const char **)s->argv, s->stdin_data);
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
    {
        char qk = e.qkind;
        snapvec_push(&t->round->snaps, &t->round->nsnaps,
                     &t->round->capsnaps, &e);
        if (round_manifest_append(t->round,
                                  &t->round->snaps[t->round->nsnaps - 1]) != 0) {
            snapvec_pop_last(&t->round->snaps, &t->round->nsnaps);
            return -1; /* deep46 B-P1-1 retry re-registers */
        }
        txn_snapset_add(&t->round->snapset, 1, path);
        e.qkind = qk;
    }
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
    char *mirror = mirror_path(qdir, a->path);
    /* deep14 C/P2-6：隔离物加 .ccs-quarantined 后缀，scorer 全盘
     * find 扩展名（*.mp3 等）不再命中家目录内 quarantine 副本；
     * undo 还原时剥后缀（见 undo_restore_quarantine_file_impl）。 */
    char *dst = str_fmt("%s.ccs-quarantined", mirror);
    free(mirror);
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

/* deep19 A P1-3/P1-6：dpkg 中断恢复。dpkg --audit 非空 =
 * half-configured/unpacked 残留，此后一切 apt 操作连环失败；
 * 装包/升级前先 dpkg --configure -a（force-confold 非交互）。
 * deep26 B-P1-1：每次 apt 变更步前都跑 dpkg --audit（只读
 * 便宜），本轮中途失败留下的 half-configured 由后续 apt 步
 * 前自动恢复，不再进程内只做一次；--configure -a 防重入。
 * 沙箱根下不碰宿主 dpkg。
 * 返回 0=无需/已恢复，-1=恢复失败（调用方明示，apt 步照常
 * 尝试并大声失败）。 */
static int g_dpkg_recovering = 0;
/* deep23 收尾残余 3：dpkg 待配置集含 DM/引导包时，
 * dpkg --configure -a 会跑其维护脚本（切 DM/重建引导面），
 * 绝不自动配置，MANUAL 处理。输入为 dpkg-query 输出
 * "<pkg> <db:Status-Status>" 逐行；installed/config-files/
 * not-installed 为终态，其余（unpacked/half-configured/
 * half-installed/triggers-* 等）为待配置。纯解析供回归。 */
int txn_dpkg_pending_forbidden(const char *query_out)
{
    if (!query_out) return 1; /* 无证据 fail-closed */
    const char *p = query_out;
    while (*p) {
        char pkg[256], status[64];
        int consumed = 0;
        if (sscanf(p, "%255s %63s%n", pkg, status, &consumed) == 2) {
            int terminal = strcmp(status, "installed") == 0 ||
                           strcmp(status, "config-files") == 0 ||
                           strcmp(status, "not-installed") == 0;
            if (!terminal &&
                (is_dm_pkg(pkg) || is_boot_pkg(pkg)))
                return 1;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}
/* deep38 B-P2-4：audit/query 类只读超时按 deadline 剩余
 * 封顶、带 30 秒最小值（剩余更少也不给 0/负超时误判）。 */
int txn_deadline_capped_timeout(int base, int floor_to)
{
    if (!txn_round_deadline_is_set()) return base;
    long rem = txn_round_deadline_remaining();
    long to = rem < base ? rem : base;
    if (to < floor_to) to = floor_to;
    return (int)to;
}
int txn_dpkg_recover_if_needed(struct txn *t)
{
    if (g_dpkg_recovering) return 0;
    if (ccs_audit_root()) return 0;
    g_dpkg_recovering = 1;
    const char *aav[] = {"dpkg", "--audit", NULL};
    EngResult ar = eng_shell_argv_long(aav, NULL,
                                       txn_deadline_capped_timeout(300, 30));
    int broken = ar.out && ar.out[0] &&
                 strspn(ar.out, " \t\r\n") != strlen(ar.out);
    int arc = ar.rc;
    int atrunc = ar.truncated;
    char *aerr = ar.err ? xstrdup(ar.err) : NULL;
    eng_result_free(&ar);
    /* deep29 B-P2-19：audit 本身失败/截断不静默当干净——
     * 明示并返回 -1，后续 apt 步照常尝试并大声失败。 */
    if (atrunc || (arc != 0 && !broken)) {
        logf_(t, "  [dpkg] 警告：dpkg --audit 失败或输出截断"
                 "（rc=%d%s）%s%s，无法确认 dpkg 状态，须人工核查\n",
              arc, atrunc ? "，截断" : "",
              aerr && *aerr ? "：" : "", aerr ? aerr : "");
        free(aerr);
        g_dpkg_recovering = 0;
        return -1;
    }
    free(aerr);
    if (!broken) { g_dpkg_recovering = 0; return 0; }
    /* 待配置集预检：含 DM/引导包绝不 --configure -a */
    {
        const char *qav[] = {"dpkg-query", "-W",
            "-f=${Package} ${db:Status-Status}\n", NULL};
        EngResult qr = eng_shell_argv_long(qav, NULL,
                                           txn_deadline_capped_timeout(300, 30));
        int forbidden = qr.rc != 0 || !qr.out || qr.truncated ||
                        txn_dpkg_pending_forbidden(qr.out);
        eng_result_free(&qr);
        if (forbidden) {
            logf_(t, "  [dpkg] 待配置集含 display manager/引导包"
                     "或无法判定，拒绝 dpkg --configure -a"
                     "（防维护脚本切 DM/改引导面），须人工处理\n");
            g_dpkg_recovering = 0;
            return -1;
        }
    }
    /* deep38 B-P2-4：--configure -a 是 dpkg 变更段，启动前
     * 剩余 <900 秒不启动（MANUAL，防中途强杀留
     * half-configured）；超时按剩余封顶、900 秒软下限。 */
    if (txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 900) {
        logf_(t, "  [dpkg] deadline 剩余 %ld 秒不足 900 秒，"
                 "不启动 dpkg --configure -a（MANUAL，待配置集"
                 "人工恢复后重跑）\n",
              txn_round_deadline_remaining());
        g_dpkg_recovering = 0;
        return -1;
    }
    logf_(t, "  [dpkg] 检测到 dpkg 中断残留（dpkg --audit 非空），"
             "先 dpkg --configure -a 恢复再继续 apt 操作\n");
    const char *cav[] = {"dpkg", "--force-confold", "--configure", "-a", NULL};
    /* deep35 B-P2-10：中央判定对排队步拒 dpkg --configure -a
     * （闭包未知）；此处已做待配置集预检（DM/引导包即拒），
     * 等价防线已过，guard bypass 仅此一处成对开关。 */
    eng_central_guard_bypass_begin();
    EngResult cr = eng_shell_argv_long(cav, NULL,
                                       txn_deadline_capped_timeout(1800, 900));
    eng_central_guard_bypass_end();
    int ok = cr.rc == 0;
    if (!ok)
        logf_(t, "  [dpkg] 警告：dpkg --configure -a 失败 rc=%d：%s"
                 "（后续 apt 可能报 dpkg was interrupted，须人工修复）\n",
              cr.rc, cr.err ? cr.err : "");
    eng_result_free(&cr);
    g_dpkg_recovering = 0;
    return ok ? 0 : -1;
}

/* 包名合法性（deep19 A P1-3 同类：scenario token 以 '-' 开头
 * 可注入 apt 选项）：Debian 包名 [a-z0-9][a-z0-9+.-]*，可带
 * :arch 后缀。非法名一律拒绝进 apt argv。 */
int txn_pkg_name_valid(const char *pkg)
{
    if (!pkg || !*pkg) return 0;
    if (!((pkg[0] >= 'a' && pkg[0] <= 'z') ||
          (pkg[0] >= '0' && pkg[0] <= '9'))) return 0;
    int colon = 0;
    for (const char *q = pkg; *q; q++) {
        char c = *q;
        if (c == ':') { if (colon) return 0; colon = 1; continue; }
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '+' || c == '.' || c == '-') continue;
        return 0;
    }
    return 1;
}

/* deep20 P2-9：装包失败摘要（txn_pkg_install_now_ex 带回；
 * 在线路径取 eng_pkg_install_last_error，离线路径在此记录）。 */
static char g_txn_pkg_err[512];
static void txn_pkg_err_set(const char *msg)
{
    if (!msg) { g_txn_pkg_err[0] = '\0'; return; }
    size_t len = strcspn(msg, "\r\n");
    if (len >= sizeof(g_txn_pkg_err)) len = sizeof(g_txn_pkg_err) - 1;
    memcpy(g_txn_pkg_err, msg, len);
    g_txn_pkg_err[len] = '\0';
}

/* apt 模拟输出闭包判定（txn 层）：Inst/Conf/Remv/Purg
 * 出现 DM/引导包即禁止。离线 local_deb_dir 路径此前跳过
 * 执行期模拟、依赖闭包可拉入 DM/引导包（残余 3）。 */
static txn_pkg_removals_checker_fn g_pkg_removals_checker = NULL;
void txn_set_pkg_removals_checker(txn_pkg_removals_checker_fn fn)
{
    g_pkg_removals_checker = fn;
}
static int apt_sim_closure_forbidden(const char *out)
{
    if (!out) return 1;
    const char *p = out;
    while (*p) {
        char verb[16], pkg[256];
        if (sscanf(p, "%15s %255s", verb, pkg) == 2 &&
            (strcmp(verb, "Inst") == 0 || strcmp(verb, "Conf") == 0 ||
             strcmp(verb, "Remv") == 0 || strcmp(verb, "Purg") == 0) &&
            (is_dm_pkg(pkg) || is_boot_pkg(pkg)))
            return 1;
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}
static int exec_pkg_install(struct txn *t, struct action *a)
{
    /* deep19 A P1-2/P1-3：非法包名逐个剔除上报，不拖累同批；
     * 全部非法才整步失败。 */
    const char **good = xmalloc((size_t)(a->npkgs > 0 ? a->npkgs : 1) *
                                sizeof(char *));
    int ngood = 0, nbad = 0;
    for (int i = 0; i < a->npkgs; i++) {
        /* deep23：DM/引导包绝不自动安装（切 DM/改引导面
         * 锁死防线），剔除并计失败明示，同批其余包照常。 */
        if (is_dm_pkg(a->pkgs[i]) || is_boot_pkg(a->pkgs[i])) {
            logf_(t, "  [pkg] WARN display manager/引导包 %s 已拒绝"
                     "自动安装（防切 DM/改引导面锁死，须人工处理）\n",
                  a->pkgs[i]);
            nbad++;
        } else if (txn_pkg_name_valid(a->pkgs[i])) good[ngood++] = a->pkgs[i];
        else {
            logf_(t, "  [pkg] WARN 非法包名已跳过（不进 apt argv）：%s\n",
                  a->pkgs[i]);
            nbad++;
        }
    }
    if (ngood == 0) {
        txn_pkg_err_set("非法包名/display manager/引导包已跳过（不进 apt argv）");
        free(good); return -1;
    }
    /* deep35 B-P1-1：装包入口查 deadline（回调/直排同口径，
     * 已设且剩余 <300 秒拒启变更，计 partial/MANUAL） */
    if (txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 300) {
        logf_(t, "  [deadline] 整轮 deadline 剩余 %ld 秒不足装包最低预算 300 秒，"
                 "不启动装包（计 partial/MANUAL，保活照常）\n",
              txn_round_deadline_remaining());
        txn_pkg_err_set("deadline 剩余不足 300 秒，未启动装包");
        if (t) t->partial_fail = 1;
        free(good);
        return -1;
    }
    (void)txn_dpkg_recover_if_needed(t);
    /* deep45 B-P1-3: danger gate at the install entry
     * itself (all apt paths, incl. update inside) */
    if (eng_probe()->pkg == PKG_APT && !ccs_audit_root()) {
        extern int ccs_apt_conf_danger_present(void);
        if (ccs_apt_conf_danger_present()) {
            logf_(t, "  [pkg] apt.conf/dpkg.cfg 危险面未清除"
                     "（hook/重定向/force），已拦截装包\n");
            txn_pkg_err_set("apt.conf/dpkg.cfg 危险面未清除，已拦截装包");
            if (t) t->partial_fail = 1;
            free(good);
            return -1;
        }
    }
    if (!(a->local_deb_dir && *a->local_deb_dir)) {
        /* deep35 B-P2-10：在线装包补闭包模拟（与离线同口径：
         * apt-get -s install 的 Inst/Conf/Remv/Purg 含 DM/
         * 引导包、删除集 checker 命中或模拟失败即整批拒绝，
         * fail-closed，不裸装在线依赖闭包） */
        if (eng_probe()->pkg == PKG_APT && !ccs_audit_root()) {
            /* deep40 B-P1-1: update before simulate */
            eng_apt_update_once();
            const char **sav = xmalloc((size_t)(ngood + 12) *
                                       sizeof(char *));
            size_t ai = 0;
            sav[ai++] = "apt-get"; sav[ai++] = "-s";
            sav[ai++] = "install"; sav[ai++] = "-y";
            sav[ai++] = "-q";
            sav[ai++] = "-o"; sav[ai++] = "DPkg::Lock::Timeout=300";
            sav[ai++] = "--";
            for (int i = 0; i < ngood; i++) sav[ai++] = good[i];
            sav[ai] = NULL;
            /* deep37 B-P1-5：闭包模拟超时 min(300, 剩余) */
            int sim_to = 300;
            if (txn_round_deadline_is_set()) {
                long rem = txn_round_deadline_remaining();
                if (rem < sim_to) sim_to = rem < 30 ? 30 : (int)rem;
            }
            EngResult sr = eng_shell_argv_long(sav, NULL, sim_to);
            char badpkg[256] = "";
            int bad = sr.rc != 0 || !sr.out || sr.truncated ||
                      apt_sim_closure_forbidden(sr.out) ||
                      (g_pkg_removals_checker && sr.out &&
                       g_pkg_removals_checker(sr.out,
                           (const char *const *)good, ngood,
                           badpkg, sizeof(badpkg)));
            if (bad) {
                logf_(t, "  [pkg] 在线装包闭包模拟拒绝（模拟失败或闭包含 "
                         "DM/引导/受保护删除集%s%s），整批未装（MANUAL）\n",
                      badpkg[0] ? "：" : "", badpkg);
                txn_pkg_err_set("在线装包闭包模拟拒绝（DM/引导/受保护删除集或模拟失败）");
                eng_result_free(&sr);
                free(sav);
                free(good);
                return -1;
            }
            eng_result_free(&sr);
            free(sav);
        }
        int rc = eng_pkg_install(good, ngood);
        if (rc != 0) txn_pkg_err_set(eng_pkg_install_last_error());
        else if (nbad > 0)
            txn_pkg_err_set("非法包名已跳过（不进 apt argv）");
        free(good);
        return (rc == 0 && nbad == 0) ? 0 : -1;
    }

    /* deep19 A P1-3 离线源不落盘：临时源文件建在
     * sources.list.d 之外（/tmp mkstemp 0600），update/install
     * 均以 Dir::Etc::sourcelist 指向它 + sourceparts=-，完成
     * （成功或失败）即删除。旧实现把 trusted=yes 的
     * ccs-audit-offline.list 永久留在 sources.list.d：下一轮
     * apt_sources 必 FAIL 且永不收敛、trusted file: 源长期
     * 暴露提权面。遗留旧文件顺手清理（本工具自有文件名）。 */
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) { free(good); return -1; }
    const char *ldd = a->local_deb_dir;
    if (ldd[0] != '/' || strchr(ldd, ' ') || strchr(ldd, '\t') ||
        strchr(ldd, '\n') || strchr(ldd, '\'') || strchr(ldd, '"') ||
        strchr(ldd, '[') || strchr(ldd, ']')) {
        logf_(t, "  [pkg] local_deb_dir 非法（须绝对路径且无空白/引号）：%s\n",
              ldd);
        free(good);
        return -1;
    }
    unlink("/etc/apt/sources.list.d/ccs-audit-offline.list");
    char tmpl[] = "/tmp/ccs-offline-src-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) { free(good); return -1; }
    char *content = str_fmt("deb [trusted=yes] file:%s ./\n", ldd);
    int wok = write(fd, content, strlen(content)) ==
              (ssize_t)strlen(content);
    free(content);
    close(fd);
    if (!wok) { unlink(tmpl); free(good); return -1; }

    char *srcopt = str_fmt("Dir::Etc::sourcelist=%s", tmpl);
    const char *uargv[] = {
        "apt-get", "update", "-o", srcopt,
        "-o", "Dir::Etc::sourceparts=-",
        "-o", "APT::Get::List-Cleanup=0",
        "-o", "DPkg::Lock::Timeout=300", NULL
    };
    EngResult ur = eng_shell_argv_long((const char **)uargv, NULL,
                                       txn_deadline_capped_timeout(900, 30));
    int ok = ur.rc == 0;
    if (!ok) {
        txn_pkg_err_set(ur.err && *ur.err ? ur.err : "离线定向 update 失败");
        if (ur.err && *ur.err) logf_(t, "  [pkg] 定向 update 失败：%s\n", ur.err);
    }
    eng_result_free(&ur);
    if (!ok) { free(srcopt); unlink(tmpl); free(good); return -1; }

    /* 离线闭包模拟：与真实 install 同源选项先 -s 模拟，
     * Inst/Conf/Remv/Purg 含 DM/引导包或模拟失败即整批
     * 拒绝（fail-closed，MANUAL），不裸装离线依赖闭包。 */
    {
        const char **sav = xmalloc((size_t)(ngood + 16) *
                                   sizeof(char *));
        size_t ai = 0;
        sav[ai++] = "apt-get"; sav[ai++] = "-s";
        sav[ai++] = "install"; sav[ai++] = "-y"; sav[ai++] = "-q";
        sav[ai++] = "-o"; sav[ai++] = srcopt;
        sav[ai++] = "-o"; sav[ai++] = "Dir::Etc::sourceparts=-";
        sav[ai++] = "-o"; sav[ai++] = "DPkg::Lock::Timeout=300";
        sav[ai++] = "--";
        for (int i = 0; i < ngood; i++) sav[ai++] = good[i];
        sav[ai] = NULL;
        /* deep37 B-P1-5：离线闭包模拟超时 min(900, 剩余) */
        int sim_to = 900;
        if (txn_round_deadline_is_set()) {
            long rem = txn_round_deadline_remaining();
            if (rem < sim_to) sim_to = rem < 30 ? 30 : (int)rem;
        }
        EngResult sr = eng_shell_argv_long((const char **)sav,
                                           NULL, sim_to);
        char badpkg[256] = "";
        int bad = sr.rc != 0 || sr.truncated || !sr.out ||
                  apt_sim_closure_forbidden(sr.out) ||
                  (g_pkg_removals_checker && sr.out &&
                   g_pkg_removals_checker(sr.out,
                       (const char *const *)good, ngood,
                       badpkg, sizeof(badpkg)));
        if (badpkg[0])
            logf_(t, "  [pkg] 离线闭包模拟拦截：连带删除受保护/"
                     "额外包 %s，未执行 install\n", badpkg);
        eng_result_free(&sr);
        free(sav);
        if (bad) {
            txn_pkg_err_set("离线装包模拟显示将安装/配置/删除 "
                            "display manager 或引导包（或模拟失败），"
                            "已拒绝，须人工处理");
            logf_(t, "  [pkg] 离线闭包模拟拦截：含 DM/引导包"
                     "或模拟失败，未执行 install\n");
            free(srcopt); unlink(tmpl); free(good);
            return -1;
        }
    }
    /* 合并装包；失败逐包重试（P1-2：一包坏不拖累同批） */
    int any_fail = nbad > 0;
    int offline_dpkg_broken = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        int batch = attempt == 0 && ngood > 1;
        int rounds = batch ? 1 : ngood;
        int batch_ok = 1;
        for (int r2 = 0; r2 < rounds; r2++) {
            /* deep39 B-P1-7：逐包重试复查剩余 deadline */
            if (txn_round_deadline_is_set() &&
                txn_round_deadline_remaining() < 300) {
                logf_(t, "  [deadline] 剩余 %ld 秒不足 300 秒，"
                         "停止逐包重试（计 partial/MANUAL）\n",
                      txn_round_deadline_remaining());
                if (t) t->partial_fail = 1;
                any_fail = 1;
                break;
            }
            const char **iargv = xmalloc((size_t)(ngood + 16) *
                                         sizeof(char *));
            size_t ai = 0;
            iargv[ai++] = "apt-get"; iargv[ai++] = "install";
            iargv[ai++] = "-y"; iargv[ai++] = "-q";
            iargv[ai++] = "-o"; iargv[ai++] = srcopt;
            iargv[ai++] = "-o"; iargv[ai++] = "Dir::Etc::sourceparts=-";
            iargv[ai++] = "-o"; iargv[ai++] = "DPkg::Lock::Timeout=300";
            iargv[ai++] = "-o"; iargv[ai++] = "Dpkg::Options::=--force-confdef";
            iargv[ai++] = "-o"; iargv[ai++] = "Dpkg::Options::=--force-confold";
            iargv[ai++] = "--"; /* P1-3：包名与选项分隔 */
            if (batch) {
                for (int i = 0; i < ngood; i++) iargv[ai++] = good[i];
            } else iargv[ai++] = good[r2];
            iargv[ai] = NULL;
            EngResult ir = eng_shell_argv_long((const char **)iargv,
                                               NULL,
                                               txn_deadline_capped_timeout(1800, 900));
            int iok = ir.rc == 0;
            /* deep42 B-P1-3: offline path shares the online
             * dpkg-interrupted verdict (both streams + kill);
             * interrupted dpkg must not per-package retry */
            int dpkg_broken = !iok &&
                eng_dpkg_interrupted(ir.out, ir.err, ir.rc);
            if (!iok) {
                txn_pkg_err_set(dpkg_broken
                    ? "离线装包被超时强杀或 dpkg 中断，不逐包重试，先 dpkg --configure -a 恢复"
                    : (ir.err && *ir.err ? ir.err
                                         : "apt install 失败"));
                if (ir.err && *ir.err)
                    logf_(t, "  [pkg] install 失败%s：%s\n",
                          batch ? "（合并）" : "", ir.err);
                if (dpkg_broken)
                    logf_(t, "  [pkg] dpkg 中断，停止逐包重试（先 dpkg --configure -a）\n");
            }
            eng_result_free(&ir);
            free(iargv);
            if (!iok) {
                if (dpkg_broken) {
                    offline_dpkg_broken = 1;
                    any_fail = 1;
                    if (t) t->partial_fail = 1;
                    batch_ok = 0;
                    break;
                }
                if (batch) batch_ok = 0;
                else {
                    logf_(t, "  [pkg] WARN 包 %s 装不上（逐包重试仍失败，"
                             "同批其余包不受影响）\n", good[r2]);
                    any_fail = 1;
                }
            }
        }
        if (offline_dpkg_broken) break;
        if (batch && batch_ok) break;
        if (!batch) break;
        logf_(t, "  [pkg] 合并装包失败，逐包重试（坏包单独上报）\n");
    }
    free(srcopt);
    unlink(tmpl); /* trusted=yes 临时源绝不残留 */
    free(good);
    return any_fail ? -1 : 0;
}

int txn_pkg_install_now_ex(const char *const *pkgs, int npkgs,
                           const char *local_deb_dir,
                           char *errbuf, size_t errbuf_sz)
{
    struct action a;
    memset(&a, 0, sizeof(a));
    a.verb = V_PKG_INSTALL;
    a.pkgs = (char **)pkgs;
    a.npkgs = npkgs;
    a.local_deb_dir = (char *)local_deb_dir;
    g_txn_pkg_err[0] = '\0';
    int rc = exec_pkg_install(NULL, &a);
    if (errbuf && errbuf_sz)
        snprintf(errbuf, errbuf_sz, "%s", g_txn_pkg_err);
    return rc;
}
int txn_pkg_install_now(const char *const *pkgs, int npkgs,
                        const char *local_deb_dir)
{
    return txn_pkg_install_now_ex(pkgs, npkgs, local_deb_dir, NULL, 0);
}

static int exec_action(struct txn *t, struct action *a)
{
    a->executed = 1; /* deep16 B-P1-1 */
    switch (a->verb) {
    case V_NOTE: {
        /* deep16 B-P1-1：注记进整轮 manifest（undo 打印、人工还原）。
         * 无备份目录（不应发生于真跑）时只记日志不失败整项。 */
        if (!t->round || !t->round->backup_dir) {
            logf_(t, "  [note] 无备份目录，注记未进 manifest：%s: %s\n",
                  a->note_kind, a->note_text);
            return 0;
        }
        char *line = str_fmt("M\t%s\t%s\n", a->note_kind, a->note_text);
        int rc = round_manifest_append_line(t->round, line);
        free(line);
        if (rc != 0)
            logf_(t, "  [note] 警告：注记写 manifest 失败：%s: %s\n",
                  a->note_kind, a->note_text);
        return rc == 0 ? 0 : -1;
    }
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
    case V_PKG_INSTALL: {
        int prc = exec_pkg_install(t, a);
        if (prc != 0 && a->pkg_tolerant) {
            logf_(t, "  [PKG] WARN 装包失败（容错：不回滚本项其余动作，复扫确认）\n");
            return 0;
        }
        return prc;
    }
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
            EngResult d1 = {0}, d2 = {0},
                      d3 = {0};
            a->svc_prev_active = eng_service(ENGSVC_IS_ACTIVE, a->unit, &d1);
            a->svc_prev_enabled = eng_service(ENGSVC_IS_ENABLED, a->unit, &d2);
            a->svc_prev_masked = eng_service(ENGSVC_IS_MASKED, a->unit, &d3);
            a->svc_prev_unitfile = -1;
            if (eng_probe()->svc == SVC_SYSTEMD) {
                const char *qav[5];
                qav[0] = "systemctl"; qav[1] = "is-enabled";
                qav[2] = "--"; qav[3] = a->unit;
                qav[4] = NULL;
                EngResult qr = eng_shell_argv(qav);
                if (qr.out)
                    a->svc_prev_unitfile =
                        eng_systemd_unitfile_state(qr.out);
                eng_result_free(&qr);
            }
            eng_result_free(&d1);
            eng_result_free(&d2);
            eng_result_free(&d3);
            a->have_svc_prev = 1;
        }
        EngResult diag = {0};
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
    case V_CALLBACK: {
        char reason[512] = "";
        int rc = a->cb_fn(a->cb_ctx, reason, sizeof(reason));
        if (rc == 1 || rc == 2) {
            logf_(t, "  [guard] 已拦截%s：%s\n",
                  rc == 1 ? "下一个动作" : "本项剩余动作",
                  reason[0] ? reason : a->cb_desc);
            return rc; /* commit 层据此跳过 */
        }
        if (rc != 0) {
            logf_(t, "  [guard] 回调失败：%s\n",
                  reason[0] ? reason : a->cb_desc);
            if (a->cb_tolerant) {
                logf_(t, "  [guard] WARN 容错：不回滚本项其余动作，复扫确认\n");
                return 0;
            }
            return -1;
        }
        if (reason[0]) logf_(t, "  [guard] %s\n", reason);
        return 0;
    }
    }
    return -1;
}

static unsigned long g_commit_epoch = 0;
unsigned long txn_commit_epoch(void) { return g_commit_epoch; }
static int txn_commit_impl(struct txn *t)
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
    /* deep19 A P0-2 finally 保活：失败回滚后仍执行未跑的
     * finally 动作（enable --now/is-active/required 拉起），
     * 其失败只记日志不改已定的失败返回码。deep21 P1-4：
     * 中断路径同样回滚后跑 finally 保活（旧口径中断跳过，
     * full-upgrade 中途停掉的 required 服务无人拉起留停机）；
     * 只跑 finally，不跑其余动作，停止意图仍尊重。 */
    int deferred_fail = 0; /* keepalive/finally 失败：计项失败不回滚 */
    int skip_next = 0, skip_rest = 0; /* guard 拦截 */
    for (int i = 0; i <= t->nacts; i++) {
        if (eng_interrupted() ||
            txn_fault_at(
#ifndef CCS_NO_SELFTEST
            "CCS_TXN_TEST_INTERRUPT_AT"
#else
            ""
#endif
            , i)) { /* P2-37 */
            logf_(t, "[%s] 收到中断信号，还原本项修改（快照保留可 undo）\n", t->item_id);
            /* A10：中断 + 回滚成功 = 2，中断 + 回滚未完全成功 = 4。 */
            int bad = rollback_item(t);
            /* deep21 P1-4：中断仍跑未执行的 finally 保活 */
            for (int j = i; j < t->nacts; j++) {
                struct action *fa = &t->acts[j];
                if (!fa->is_finally || fa->executed) continue;
                char *d = action_desc(fa);
                logf_(t, "[%s] [finally] %s\n", t->item_id, d);
                free(d);
                if (exec_action(t, fa) != 0)
                    logf_(t, "[%s] [finally] 保活动作失败（已中断，"
                             "required 服务状态见复扫）\n", t->item_id);
            }
            finish_rollback(t, bad);
            return bad ? 4 : 2;
        }
        int fault_fail = i > 0 && txn_fault_at(
#ifndef CCS_NO_SELFTEST
            "CCS_TXN_TEST_FAIL_ACTION_AT"
#else
            ""
#endif
            , i);
        if (i == t->nacts && !fault_fail) break;
        struct action *a = i < t->nacts ? &t->acts[i] : NULL;
        int failed_now = fault_fail;
        if (!failed_now && a) {
            if (skip_rest && !a->is_finally) {
                logf_(t, "[%s] guard 拦截，跳过动作\n", t->item_id);
                continue;
            }
            if (skip_next) {
                skip_next = 0;
                if (!a->is_finally) {
                    char *d0 = action_desc(a);
                    logf_(t, "[%s] guard 拦截，跳过：%s\n", t->item_id, d0);
                    free(d0);
                    continue;
                }
            }
            char *d = action_desc(a);
            logf_(t, "[%s] %s\n", t->item_id, d);
            free(d);
            int erc = exec_action(t, a);
            if (erc == 1) { skip_next = 1; continue; }
            if (erc == 2) { skip_rest = 1; continue; }
            if (erc != 0) {
                if (a->keepalive || a->independent) {
                    /* 保活/独立逐个容错：一个坏单元不中止同批、
                     * 不回滚已成功动作，只计本项失败（crc=5） */
                    logf_(t, "[%s] %s动作失败（继续其余动作，不回滚已成功项）\n",
                          t->item_id, a->keepalive ? "保活" : "独立");
                    deferred_fail = 1;
                    continue;
                }
                failed_now = 1;
            }
        }
        if (failed_now) {
            logf_(t, "[%s] 动作失败%s，还原本项修改\n", t->item_id,
                  fault_fail ? "（故障注入）" : "");
            int bad = rollback_item(t);
            /* finally 保活在回滚之后执行：回滚已还原文件、
             * 且保活动作 no_inverse 不会被反停 */
            for (int j = i + 1; j < t->nacts; j++) {
                struct action *fa = &t->acts[j];
                if (!fa->is_finally || fa->executed) continue;
                char *d = action_desc(fa);
                logf_(t, "[%s] [finally] %s\n", t->item_id, d);
                free(d);
                if (exec_action(t, fa) != 0)
                    logf_(t, "[%s] [finally] 保活动作失败（本项已计失败，"
                             "服务状态见复扫）\n", t->item_id);
            }
            finish_rollback(t, bad);
            return bad ? 3 : 1;
        }
    }
    if (t->snap_dir) rm_rf(t->snap_dir);
    /* deep20 P1-1：deferred_fail 已提交未回滚，专用码 5，
     * 不得与 1（动作失败已回滚）撞码误报“已还原” */
    return (deferred_fail || t->partial_fail) ? 5 : 0;
}

int txn_commit(struct txn *t)
{
    int dry = !t || txn_is_dry_run(t);
    int rc = txn_commit_impl(t);
    if (!dry) g_commit_epoch++;
    return rc;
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
    int is_note;       /* deep16 B-P1-1：M 人工还原注记（path=注记文本） */
    char *note_kind;
    int have_mtime;    /* C-P2-4：扩展字段（旧 manifest 无此字段） */
    long long mtime_sec;
    long mtime_nsec;
    unsigned long nlink;
    int have_link_owner; /* deep46 B-P1-2 */
    uid_t link_uid;
    gid_t link_gid;
    int have_target_owner;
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
    se.have_link_owner = e->have_link_owner;
    se.link_uid = e->link_uid;
    se.link_gid = e->link_gid;
    se.have_target_owner = e->have_target_owner;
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
/* 剥隔离后缀：末尾 .ccs-quarantined 及中间分量 .ccs-quarantined/
 * （隔离目录内子文件）均还原为原路径。 */
static void strip_quarantine_suffix(char *path)
{
    const char *sfx = ".ccs-quarantined";
    size_t sl = strlen(sfx);
    char *hit;
    while ((hit = strstr(path, sfx)) != NULL &&
           (hit[sl] == '/' || hit[sl] == '\0'))
        memmove(hit, hit + sl, strlen(hit + sl) + 1);
}
static int undo_restore_quarantine_file_impl(const char *backup_dir, const char *qfull,
                                        const struct undo_entry *ents, int nents,
                                        FILE *out)
{
    const char *prefix = "/quarantine";
    size_t bl = strlen(backup_dir), pl = strlen(prefix);
    static char orig_buf[CCS_TXN_PATH_MAX];
    snprintf(orig_buf, sizeof(orig_buf), "%s", qfull + bl + pl);
    strip_quarantine_suffix(orig_buf);
    const char *orig = orig_buf; /* 形如 /etc/foo（已剥隔离后缀） */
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
            strip_quarantine_suffix(orig);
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
        FILE *f = ccs_win_is_reparse_point(dp) == 1 ? NULL : fopen(dp, "rb");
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
        if (ok && strcmp(fields[0], "M") == 0) {
            /* deep16 B-P1-1：M\t<kind>\t<text> 人工还原注记。 */
            if (nf != 3 || !*fields[1] || !*fields[2]) ok = 0;
            else {
                e.is_note = 1; e.existed = 1;
                e.note_kind = xstrdup(fields[1]);
                e.path = xstrdup(fields[2]);
            }
        } else if (ok && strcmp(fields[0], "N") == 0) {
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
                    if ((nf != 7 && nf != 10 && nf != 12) ||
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
                        if (nf >= 10 &&
                            parse_mtime_fields(fields + 6, &e) != 0) ok = 0;
                        if (nf == 12) {
                            /* deep46 B-P1-2 link owner fields */
                            unsigned long lu = 0, lg = 0;
                            if (!is_dec_digits(fields[9]) ||
                                !is_dec_digits(fields[10]) ||
                                parse_u_num_strict(fields[9], 10,
                                    (unsigned long)UINT_MAX, &lu) != 0 ||
                                parse_u_num_strict(fields[10], 10,
                                    (unsigned long)UINT_MAX, &lg) != 0)
                                ok = 0;
                            else {
                                e.have_link_owner = 1;
                                e.link_uid = (uid_t)lu;
                                e.link_gid = (gid_t)lg;
                                e.have_target_owner = 1;
                            }
                        } else {
                            /* old L: uid/gid was link owner;
                             * target owner unknown (skip dest
                             * chown, safe direction) */
                            e.have_link_owner = 1;
                            e.link_uid = e.uid;
                            e.link_gid = e.gid;
                        }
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
        if (ok && !e.is_note) {
            /* C-P1-1：路径规范化后校验与存储（/etc/./passwd 归一
             * 为 /etc/passwd，denylist 与去重按规范形判定）。 */
            char *np = normalize_abs_path(e.path);
            free(e.path);
            e.path = np;
            if (!txn_path_safe(e.path)) ok = 0;
        }
        if (ok && e.mode > 07777) ok = 0;
        if (ok && !e.is_note) {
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
            free(e.note_kind);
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
    for (int i = 0; i < nents; i++) { free(ents[i].path); free(ents[i].link_target); free(ents[i].note_kind); }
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
        for (int i = 0; i < nents; i++)
            if (ents[i].is_note)
                fprintf(out, "undo: 人工还原注记 [%s] %s"
                             "（undo 不自动执行，须按注记手工还原）\n",
                        ents[i].note_kind, ents[i].path);
        for (int i = nents - 1; i >= 0; i--)
            if (!ents[i].is_quarantine && !ents[i].is_note && !ents[i].existed &&
                undo_restore_one(backup_dir, &ents[i], out) != 0)
                fails++;
        {
            char *qdir = str_fmt("%s/quarantine", backup_dir);
            undo_walk_quarantine(backup_dir, qdir, ents, nents, out, &fails);
            free(qdir);
        }
        for (int i = nents - 1; i >= 0; i--)
            if (!ents[i].is_quarantine && !ents[i].is_note && ents[i].existed &&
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
                /* deep14 C：隔离物带 .ccs-quarantined 后缀，显式路径
                 * 无后缀时自动补后缀定位。 */
                if (!eng_lexists(qfull)) {
                    char *alt = str_fmt("%s.ccs-quarantined", qfull);
                    if (eng_lexists(alt)) { free(qfull); qfull = alt; }
                    else free(alt);
                }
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
                if (!eng_lexists(qfull)) {
                    char *alt = str_fmt("%s.ccs-quarantined", qfull);
                    if (eng_lexists(alt)) { free(qfull); qfull = alt; }
                    else free(alt);
                }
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
    for (int i = 0; i < nents; i++) { free(ents[i].path); free(ents[i].link_target); free(ents[i].note_kind); }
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
    if (!g_undo_dry_run) g_commit_epoch++; /* bx: undo 亦改系统状态 */
    if (norm) {
        for (int i = 0; i < npaths; i++) free(norm[i]);
        free(norm);
    }
    return rc;
}
