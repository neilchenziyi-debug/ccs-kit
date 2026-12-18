/* compat.h — POSIX 兼容层（仅补平台缺失件，不改变任何平台既有行为）。
 *
 * 启用条件按 __has_include 逐项判定：有系统头文件的平台（Linux / BSD /
 * cosmopolitan APE）一律走系统实现，本层不启用；当前已知缺失者只有
 * MinGW 原生构建（无 <fnmatch.h> / <regex.h>，且 CRT 未声明一批 POSIX
 * 函数）。各消费文件在 #else 分支包含本头并使用 ccs_* 等价实现：
 *
 * - ccs_fnmatch：POSIX fnmatch（flags=0 语义：* ? [...] 与反斜杠转义；
 *   未闭合的 [...] 按字面回退，唯模式以「元素 + 悬空 '-'」结尾时整
 *   模式不可匹配——均与 glibc 实测一致，见 tests/selftest_compat.c）。
 * - ccs_regcomp/regexec/regfree：POSIX ERE 引擎（Thompson NFA），
 *   语义按 glibc 差分语料对齐（tests/selftest_compat.c，高-6）：
 *   字面、. * + ? {m,n}、[...]（含 [:class:]）、|、()、REG_ICASE、
 *   REG_NEWLINE（按行锚定且 . 与 [^...] 不匹配换行）；^ $ 在任何位置
 *   恒为行首/行尾锚点；未配平的 ')' 当字面字符；无前置原子的量词与
 *   '{' 为编译错误；畸形 {...}（未闭合/m>n/空）为编译错误，{,} 例外
 *   等价 {0,}；{m,n} 上限为 glibc 的 RE_DUP_MAX=32767，展开后的指令
 *   数另有 1M 条安全熔断（病态嵌套模式防内存爆炸，glibc 对同类模式
 *   同样以资源耗尽失败）；另支持 glibc 风格 GNU 扩展断言/类
 *   \b \B \< \> \w \W \s \S。
 *   与 glibc 仍存在的已知差异：不支持反向引用 \1..\9（按字面数字
 *   处理；Thompson NFA 原理外，仓库现成模式均不使用）；大范围计数
 *   （{m,n} 的计数范围达数万量级，如 a{2,32767}）不一致：glibc 在
 *   编译期即资源耗尽（regcomp 进程被 OOM 杀、从不返回），compat
 *   在 1M 指令熔断内可编译通过（此方向 compat 更有界，但仍属
 *   差异）；regexec 仅
 *   回填 pmatch[0]（整体匹配区间，左most-longest），子表达式区间不
 *   回填（现有调用点均以 nmatch=0 使用）。
 * - ccs_strcasestr：GNU strcasestr 等价（MinGW string.h 未声明，
 *   CI run #12 windows job 在 txn.c:4801 隐式声明被 -Werror 拦下；
 *   ASCII 大小写不敏感子串查找，空 needle 返回 haystack）。
 * - ccs_getline：POSIX getline 等价（MinGW stdio.h 未声明）。
 * - ccs_setenv/unsetenv/mkdtemp：真实实现（_putenv_s / _mktemp_s+_mkdir）。
 * - ccs_getuid/ccs_geteuid：Windows 口径——uid 取用户 SID 的 RID，
 *   euid 在进程已提权（管理员）时为 0、否则同 uid（与各调用点的
 *   「==0 即特权」判定对齐）。
 * - ccs_chown/ccs_symlink/ccs_readlink：Windows 无对应语义，恒返回 -1
 *   （诚实失败）。仅供平台外检查代码（Linux/BSD 检查表在 Windows 宿主
 *   上由注册表选表隔离、永不执行）与平台专属自检组通过编译/链接；
 *   它们在 Windows 上没有可达的运行时调用路径。
 */
#ifndef CCS_COMPAT_H
#define CCS_COMPAT_H

#include <stddef.h>
#include <stdio.h>

#if defined(__has_include)
#  if !__has_include(<fnmatch.h>)
#    define CCS_COMPAT_FNMATCH 1
#  endif
#  if !__has_include(<regex.h>)
#    define CCS_COMPAT_REGEX 1
#  endif
#elif defined(_WIN32)
#  define CCS_COMPAT_FNMATCH 1
#  define CCS_COMPAT_REGEX 1
#endif

#ifdef CCS_COMPAT_FNMATCH
int ccs_fnmatch(const char *pattern, const char *string, int flags);
#endif

#if defined(_WIN32) || defined(CCS_COMPAT_STRCASESTR)
char *ccs_strcasestr(const char *haystack, const char *needle);
#endif

#ifdef CCS_COMPAT_REGEX
#define REG_EXTENDED 0x01
#define REG_ICASE    0x02
#define REG_NEWLINE  0x04
#define REG_NOSUB    0x08
#define REG_NOTBOL   0x10
#define REG_NOTEOL   0x20
#define REG_BADPAT   2
#define REG_NOMATCH  1
typedef struct {
    void *prog;     /* 编译后的 NFA 程序（struct ccs_regprog *） */
    size_t re_nsub; /* 捕获组个数（仅计数，区间不回填） */
} ccs_regex_t;
typedef struct { long rm_so; long rm_eo; } ccs_regmatch_t;
int ccs_regcomp(ccs_regex_t *preg, const char *pattern, int cflags);
int ccs_regexec(const ccs_regex_t *preg, const char *string,
                size_t nmatch, ccs_regmatch_t *pmatch, int eflags);
void ccs_regfree(ccs_regex_t *preg);
#ifdef CCS_COMPAT_TEST_HOOK
/* 自检故障注入预算（低-13）：定义在 compat.c。>=0 时 frag outs
 * 扩容的 realloc 在预算耗尽后模拟失败；-1（默认）不干预。仅自检
 * 构建经 Makefile 定义 CCS_COMPAT_TEST_HOOK，产品路径从不写它。 */
extern int ccs_compat_frag_budget;
#endif
#endif

/* Windows 盘符/UNC 绝对路径判定（纯函数，全平台可测）：MSYS2 shell
 * 可能把 TEMP/TMP 设成 POSIX 形态 /tmp，原生进程拿到字面 /tmp 后
 * _mkdir 落到当前盘 \tmp\... 而失败（CI run #26 selftest 同秒 exit 1
 * 疑似此因）。相对路径、/tmp、\tmp 均判否；C:\、C:/、\\srv\share 判是。 */
static inline int ccs_win_drive_abs_path(const char *p)
{
    if (!p) return 0;
    if (p[0] == '\\' && p[1] == '\\' && p[2]) return 1; /* UNC */
    return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
           p[1] == ':' && (p[2] == '\\' || p[2] == '/');
}

#ifdef _WIN32
long ccs_getline(char **lineptr, size_t *n, FILE *stream);
/* 可用临时目录（无尾斜杠，盘根 C:\ 除外）：依次验 TMP/TEMP env、
 * GetTempPathA、%USERPROFILE%\AppData\Local\Temp、%SystemRoot%\Temp，
 * 每候选须盘符/UNC 绝对且目录真实存在（MSYS2 /c/... 形先译盘符）；
 * 全败返回 -1（不回落 "."，相对路径会毒化快照登记）。GetTempPathA
 * 本身只回读 env 不验存在，故不能单独用。0=成功，-1=无可用目录。 */
int ccs_win_temp_dir(char *buf, size_t cap);
/* open_memstream 等价实现（selftest 捕获输出用）：以临时文件为背板，
 * ccs_fclose 时把内容读入 *bufp（malloc，NUL 结尾）并置 *sizep，
 * 与 POSIX open_memstream + fclose 的可观察语义一致；对未登记的
 * 普通 FILE* ，ccs_fclose 直接转发 fclose。 */
FILE *ccs_open_memstream(char **bufp, size_t *sizep);
int ccs_fclose(FILE *f);
int ccs_setenv(const char *name, const char *value, int overwrite);
int ccs_unsetenv(const char *name);
char *ccs_mkdtemp(char *tpl);
int ccs_getuid(void);
int ccs_geteuid(void);
int ccs_getgid(void);
int ccs_getegid(void);
int ccs_chown(const char *path, int uid, int gid);
int ccs_symlink(const char *target, const char *linkpath);
long ccs_readlink(const char *path, char *buf, size_t bufsz);
/* D4-P1-7 / D4-P2-30：Windows 密码学随机字节（CryptGenRandom，
 * advapi32——compat.c 本文件已用同库的 Token API，链接无新增依赖）
 * 与重解析点判定（GetFileAttributes，不跟随末级链接）。
 * ccs_win_random_bytes：0=成功，-1=失败；ccs_win_is_reparse_point：
 * 1=是重解析点，0=不是，-1=无法判定。均未在真机验证。 */
int ccs_win_random_bytes(unsigned char *buf, size_t n);
int ccs_win_is_reparse_point(const char *path);
#endif

#endif /* CCS_COMPAT_H */
