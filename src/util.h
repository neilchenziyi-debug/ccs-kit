/* util.h — 内部小工具：内存、字符串缓冲、字符串向量、路径辅助。
 * 纯 C11 + POSIX，不依赖任何平台私有 API。 */
#ifndef CCS_UTIL_H
#define CCS_UTIL_H

#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/types.h>

#ifdef _WIN32
/* —— Windows 兼容映射（compat.h/compat.c 提供实现）——
 * 本工程在 Windows 上由 MinGW 构建，MSVCRT/UCRT 缺少若干 POSIX 入口，
 * 这里把调用点重定向到 compat 层的等价实现。说明：
 *  - setenv/unsetenv/mkdtemp/getline 类是语义等价实现；
 *  - getuid/geteuid 返回当前用户 RID / 提权判定，调用点只做
 *    「==0 即特权」「拼进锁文件名」两类判断，语义对齐；getgid
 *    返回同一 RID 数值（Windows 无 gid 概念，仅供 Linux 测试夹具
 *    在 Windows 构建下编译/链接，该组测试在 Windows 上不执行）；
 *  - chown/symlink/readlink/lstat/S_ISLNK 的替身只服务于
 *    「非 Windows 平台的检查代码」——这些翻译单元在所有平台都参与
 *    编译（注册表统一链接），但其检查项在 Windows 宿主上永远不会被
 *    eng_probe/注册表选中执行。替身因此诚实地失败（-1）/ 恒假，
 *    不伪造成功；Windows 原生的符号链接/所有者语义不在 v1 模型内。
 *    例外（D4-P2-30）：txn 的 nofollow 防线在 Windows 上不再是空实现——
 *    atomic_write_impl 的 follow=0 分支在 _WIN32 下改走
 *    ccs_path_is_reparse_point（GetFileAttributes 重解析点检查）；
 *    本处的 lstat→stat 替身本身不动（follow=1 分支跟随链接是既定语义）。 */
#include "compat.h"
/* strcasestr 是 GNU 扩展，MinGW string.h 未声明（CI run #12 windows
 * job txn.c:4801 隐式声明 -Werror）；映射到 compat 等价实现。放在
 * CCS_WIN32STUB 守卫之外：桩头检查同样走此映射，声明经 compat.h，
 * 不再靠 glibc 的 strcasestr 蒙混过关。调用点（txn/checks_mint/
 * checks_server）均先 include 本头再 include <string.h>，宏展开后
 * glibc 的同名声明变为 ccs_strcasestr 的同签名声明，无冲突。 */
#define strcasestr ccs_strcasestr
/* B1（deep8）：桩头构建（tests/win32-syntax-check.sh 定义
 * CCS_WIN32STUB）下关闭这组重命名：桩头用 Linux 系统头冒充 MinGW
 * 环境，glibc 已声明 getuid/chown（返回 uid_t）并定义 S_ISLNK，
 * 与 compat.h 的 int 返回声明及此处的 (0) 定义冲突；真实 MinGW
 * 没有这些声明/定义（MinGW 的 sys/stat.h 不定义 S_ISLNK，见
 * GCC libstdc++ 的 "#ifdef S_ISLNK // not present in mingw"），
 * 重命名只在真实 Windows 构建生效。CCS_WIN32STUB 只由桩头检查
 * 定义，生产构建（MinGW/Linux/cosmo/BSD）永不定义，本守卫对
 * 它们零影响；桩头构建里调用点直接绑定宿主 libc 同名入口，只做
 * 语法/类型检查，不链接、不运行。 */
#ifndef CCS_WIN32STUB
#define setenv ccs_setenv
#define unsetenv ccs_unsetenv
#define mkdtemp ccs_mkdtemp
#define getuid ccs_getuid
#define geteuid ccs_geteuid
#define getgid ccs_getgid
#define getegid ccs_getegid
#define chown ccs_chown
#define symlink ccs_symlink
#define readlink ccs_readlink
#define lstat(p, st) stat(p, st)
#define S_ISLNK(m) (0)
#endif /* CCS_WIN32STUB */
#endif

void *xmalloc(size_t n);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
/* fix/auto --dry-run 全局标记（B-P2-1）：置位后 scan 侧的已知例外写
 *（users 影子指纹 .shadowfp）只比对不写回，预览不刷新指纹。 */
void ccs_dry_run_set(int on);
int ccs_dry_run_active(void);
char *xstrndup(const char *s, size_t n);
/* 弱符号：ELF/cosmo 下 weak 定义/声明；PE/MinGW 的 weak 定义生成
 * .weak.<name> 别名、跨 TU 引用链接不上（CI run #21 本地 MinGW
 * 复现：ccs_walk 系列/ccs_pkg_installed undefined reference），故
 * 真实 Windows 构建用强符号（全树每符号仅一处定义，无重名风险；
 * 桩头检查在 Linux 宿主上仍走 weak 原口径）。 */
#if defined(_WIN32) && !defined(CCS_WIN32STUB)
#define CCS_WEAK
#define CCS_HAVE_WEAK 0
#else
#define CCS_WEAK __attribute__((weak))
#define CCS_HAVE_WEAK 1
#endif
#if defined(__GNUC__)
#define CCS_FMT_ATTR(a, b) __attribute__((format(printf, a, b)))
#else
#define CCS_FMT_ATTR(a, b)
#endif
char *str_fmt(const char *fmt, ...) CCS_FMT_ATTR(1, 2); /* malloc'd, caller free */

/* 动态字符串缓冲 */
struct sbuf { char *buf; size_t len, cap; };
/* 单缓冲容量上限（Medium-2 纵深防御）：sb_reserve 在算术溢出或
 * need 超上限时失败（返回 -1）而不是 wrap；sb_addn/sb_add/sb_addf
 * 同样返回 -1（0=成功）。调用方可忽略返回值：失败时缓冲保持追加前
 * 内容（仍 NUL 终止），不再增长。合法用途上限为 eng_read 的 64 MiB
 *（另见 forensics IFEO 的 ≤32 次 reg 输出累积，理论最坏约 128 MiB）；
 * 256 MiB 留足余量，正常报告/取证文本（KB～数 MiB）远达不到。 */
#define CCS_SBUF_MAX_CAP (256u * 1024u * 1024u)
void sb_init(struct sbuf *sb);
int sb_addn(struct sbuf *sb, const char *s, size_t n);
int sb_add(struct sbuf *sb, const char *s);
int sb_addf(struct sbuf *sb, const char *fmt, ...) CCS_FMT_ATTR(2, 3);
void sb_free(struct sbuf *sb);

/* 字符串向量（push 接管所有权） */
struct strvec { char **v; size_t n, cap; };
void sv_push(struct strvec *sv, char *s);
void sv_push_dup(struct strvec *sv, const char *s);
void sv_free(struct strvec *sv);

char *trim(char *s); /* 原地 trim 两端空白，返回 s 内部指针 */

/* 共享布尔解析（2026-12-12m V2：此前 checks_debian/checks_mint 各有一份
 * parse_bool_val 拷贝且取值不全，Enabled: off 被当启用造成 false PASS）。
 * 取值集与 apt 一致（大小写不敏感，容忍首尾空白/CR）：
 *   真：true yes on 1 with enable
 *   假：false no off 0 without disable
 * 识别成功返回 1 并写 *out（0/1）；无法识别（含 NULL/空串）返回 0 且
 * 不写 *out——调用方决定 fail-closed 口径（如 deb822 Enabled 无法识别
 * 按停用处理、Trusted 无法识别按 trusted 处理），不得默认当真。 */
int ccs_parse_bool(const char *v, int *out);

/* 后缀仿冒域名判定（2026-12-12m V5）：host 把官方域名 domain 作为完整
 * 标签序列嵌在非后缀位置时返回 1，如 security.debian.org.evil.example
 * 对 domain=debian.org。host == domain 或以 .domain 结尾是真官方
 * （子）域名，返回 0；含官方字样但非完整标签序列（如
 * debian-mirror.example.com、mydebian.org.evil.example 对 debian.org）
 * 返回 0，不误伤合法自定义镜像。大小写不敏感；host 尾点容忍。 */
int ccs_host_lookalike_domain(const char *host, const char *domain);
int starts_with(const char *s, const char *pfx);
int ends_with(const char *s, const char *sfx);
int mkdir_p(const char *path, mode_t mode); /* mkdir -p 语义，0=成功 */
/* 单实例锁：对 /tmp/ccs-audit-<uid>.lock 做 open + flock(LOCK_EX|LOCK_NB)。
 * 成功返回 fd（调用方持有至进程退出，不要 close、不要 unlink——
 * unlink 会与后来者的 open 竞态）；已被占用或 open/flock 失败返回 -1。 */
int ccs_instance_lock(void);   /* fd>=0 成功；-1 已有实例；-2 锁位置不可信/无法创建 */
/* 口令脱敏：返回 malloc'd 副本，把 password=xxx / passwd:xxx /
 * chpasswd 载荷（user:secret 行）/ known_passwords 值等口令类模式的值
 * 替换为 ***。NULL 输入返回 NULL。报告与修复日志输出前必须过此函数。 */
char *mask_secrets(const char *text);
/* 就地把 mask_secrets 结果写回定长缓冲（报告 detail 固定缓冲场景） */
void mask_secrets_buf(char *buf, size_t bufsz);
/* 递归删除目录（仅用于事务快照临时目录与 selftest 沙箱） */
int rm_rf(const char *path);

/* selftest 根前缀闸门：CCS_AUDIT_ROOT 只在 selftest 子命令显式启用后生效；
 * 生产 scan/fix 即使意外继承该环境变量也不会进入半沙箱半真机模式。 */
void ccs_enable_test_root_hooks(void);
void ccs_set_test_root_hooks(int on);        /* 自检用：临时开/关闸门（验证生产行为） */
int ccs_test_root_hooks_enabled(void);       /* 当前是否处于 selftest 模式 */
const char *ccs_audit_root(void);
/* P2-17：fix 返回 2（跳过）/partial 时的原因通道。fix 调用
 * ccs_fix_skip_reason_set 说明门控（如 destructive 未开启）或
 * partial 剩余；main 在调用 fix 前 clear、返回后读取并写入
 * 计划/汇总。deep17：多原因累积去重（不再单槽覆盖），调用方可
 * 传栈上拼的串（内部拷贝）。「已达标/无需修复」不得走此通道
 * （会被 main 计 partial），无动作直接 return 2 不设原因。
 * 未设置时 getter 返回 NULL。 */
void ccs_fix_skip_reason_clear(void);
void ccs_fix_skip_reason_set(const char *reason);
const char *ccs_fix_skip_reason(void);
int ccs_audit_root_active(void);

/* MD5 摘要（按 RFC 1321 参考算法实现的公有领域风格代码，无第三方
 * 版权代码）：out 写入 32 位小写十六进制摘要 + NUL。用量场景为
 * users 影子指纹（与 bash 版 md5sum 对齐），非密码学用途。 */
void ccs_md5_hex(const void *data, size_t len, char out[33]);

/* 密码学随机十六进制串（D4-P1-7）：out 写入 hexchars 个小写十六进制
 * 字符 + NUL（hexchars 须为偶数且 <= 128）。POSIX 用 /dev/urandom；
 * Windows 用 CryptGenRandom（compat.c）。失败返回 -1（调用方
 * fail-closed，不得回落到时间/pid/counter 可预测名——可预测临时名
 * 正是本函数要消除的缺口）。未在真机验证（Windows 分支未编译）。 */
int ccs_random_hex(char *out, size_t hexchars);

/* 路径末级是否为重解析点/符号链接（D4-P2-30，供 Windows nofollow
 * 等价实现与临时文件写后校验共用）：1=是，0=不是，-1=无法判定
 * （不存在或 stat 失败；调用方按“无法判定”fail-closed）。
 * POSIX 用 lstat + S_ISLNK；Windows 用 GetFileAttributes
 * （FILE_ATTRIBUTE_REPARSE_POINT，不跟随末级链接）。 */
int ccs_path_is_reparse_point(const char *path);

/* 按 ':' 切分并保留空字段（strtok_r 会吞掉 "::" 空段导致字段错位，
 * 真实 passwd/group 常见空 gecos）。最多 maxf 段，末段含剩余全部内容；
 * 返回实际段数。调用方须自行校验段数与每段合法性（如 passwd 要求恰好
 * 7 段且末段不含 ':'）。line 会被原地改写（':' 置 '\0'）。 */
int ccs_split_colon(char *line, char **fields, int maxf);

/* 终端输出净化：返回 malloc'd 副本，剥离 ANSI 转义序列（CSI/OSC/DCS 等）
 * 与除 '\n' '\t' 外的控制字符（含 DEL），防止 findings 中的攻击者可控
 * 文本（文件名、key 注释、命令输出）在终端上注入转义序列。
 * NULL 输入返回 NULL。用于终端打印与报告文件内容（txt 报告同样可能
 * 被 cat 到终端）；JSON 机读输出另有 json_escape 做上下文转义。 */
char *sanitize_terminal(const char *text);

/* UTF-8 序列校验（deep6 N4：三处 JSON 转义共用）：p 起始的 avail 字节内
 * 若为一条合法 UTF-8 序列，返回其长度 1–4；否则返回 0。非法包括：
 * 孤立 continuation byte（0x80–0xBF 作首字节）、overlong 编码
 * （0xC0/0xC1 首字节、0xE0 次字节 <0xA0、0xF0 次字节 <0x90）、
 * 代理区 U+D800–U+DFFF（0xED 次字节 >0x9F）、超出 U+10FFFF
 * （0xF4 次字节 >0x8F、0xF5–0xFF 作首字节）、截断序列（avail 不足
 * 或后续字节非 continuation）。只读 p[0..avail) 内的字节。
 * NULL 或 avail==0 返回 0。 */
size_t utf8_valid_seq_len(const unsigned char *p, size_t avail);

/* 单行语义净化（D4-P1-3）：在 sanitize_terminal 基础上再把行内 '\n'
 * 转义为字面 "\\n"（两字符），使一行输出永不被文件名等攻击者可控文本
 * 断行伪造后续行（如伪造 "[PASS] ..." 行）。仅保留字符串末尾至多一个
 * 真实 '\n'（行终止符）。用于 finding/detail 行、修复日志（logf_）
 * 等“一次调用即一行”的输出；多行结构化输出（报告章节、usage 等）
 * 仍用 sanitize_terminal，保留真实换行。
 * NULL 输入返回 NULL。 */
char *sanitize_terminal_line(const char *text);

/* URL 查询串整体脱敏（D4-P2-29）：文本中 http(s):// URL 的 '?' 之后、
 * 至 URL 词尾（空白/引号/<>为止）的查询串整体替换为 "***"，只保留
 * scheme + host + path；未知参数名同样被遮（mask_secrets 只认已知
 * 键名）。NULL 输入返回 NULL。 */
char *mask_url_query(const char *text);

/* 终端安全打印统一出口（复审新发现 1：终端转义注入）：
 * vfprintf_term / fprintf_term / fputs_term：forensics / guesser / ops /
 * report 的 stdout（及报告文件）打印路径统一走这里——先格式化，再过
 * sanitize_terminal 剥离 ANSI 转义与控制字符，最后写出。工具自身的
 * ANSI 颜色码只在 ui.c 产生（ui_print_findings 的 color_of），不走本
 * 出口，故整体净化不会误伤合法颜色输出；findings 的脱敏仍在调用侧先
 * 做（mask_secrets → sanitize_terminal 顺序不变，见 ui.c）。
 * fprintf_term / vfprintf_term 返回写出的字节数（净化后），出错返回
 * 负值；fputs_term 返回非负值表示成功，EOF 表示出错。
 * *_term_line 变体（D4-P1-3）：同一出口，但以 sanitize_terminal_line
 * 净化——行内 '\n' 转义为字面 "\\n"，一行输出永不断行；用于
 * finding/detail 行等单行语义输出。 */
int vfprintf_term(FILE *out, const char *fmt, va_list ap);
int fprintf_term(FILE *out, const char *fmt, ...) CCS_FMT_ATTR(2, 3);
int fputs_term(FILE *out, const char *s);
int vfprintf_term_line(FILE *out, const char *fmt, va_list ap);
int fprintf_term_line(FILE *out, const char *fmt, ...) CCS_FMT_ATTR(2, 3);
int fputs_term_line(FILE *out, const char *s);

/* D4-P2-16：只写文件打开（nofollow；report_write_text 与 fix 日志共用）。
 * 详见 util.c 实现注释：符号链接/硬链接/非常规文件一律拒绝；excl=1 时
 * 已存在即失败；excl=0 时 unlink 后 O_EXCL 重建（绝不 O_TRUNC 原地截断）；
 * 新文件 0600。返回 FILE* 或 NULL（errno：EEXIST=已存在，ELOOP=符号链接）。 */
FILE *ccs_fopen_nofollow(const char *path, int excl);

/* 原子替换 rename：POSIX rename(2) 本就覆盖已存在目标；Windows CRT
 * rename 在目标已存在时失败（EEXIST），须走 MoveFileExA
 * REPLACE_EXISTING 才是等价语义（CI run #27：changed 的 FS 动作在
 * 真 Windows 全挂、Wine 靠 Unix rename 全过）。Windows 侧对
 * ERROR_ACCESS_DENIED / SHARING_VIOLATION / LOCK_VIOLATION（目标只读
 * 或被 Defender 实时扫描短暂占用）清只读属性后短退避重试；最终失败
 * errno 按 Win32 错误映射，*win_err_out（可 NULL）带原始
 * GetLastError 供诊断。成功 0，失败 -1。 */
int ccs_rename_replace_ex(const char *src, const char *dst,
                          unsigned long *win_err_out);
int ccs_rename_replace(const char *src, const char *dst);

/* SSH authorized_keys 行解析与白名单判定（key 指纹匹配，替代子串匹配）：
 * 行格式为 [options] keytype base64 [comment]，options 可含带空格的
 * 引号值；白名单只匹配完整 key blob 或其 MD5 指纹，注释永不参与判定。
 * ccs_ssh_key_blob 返回 malloc'd blob（无有效 key 行返回 NULL）；
 * ccs_ssh_key_md5_fp 把 blob 解码后算 MD5，写入 ssh-keygen -l 风格的
 * 冒号分隔小写十六进制指纹（47 字符 + NUL，需 out[48]），失败返回 -1；
 * ccs_ssh_key_authorized 在 blob 全等或指纹（条目可带 "MD5:" 前缀）
 * 相等时返回 1，否则 0。 */
int ccs_ssh_key_blob(const char *line, char **blob_out);
int ccs_ssh_key_md5_fp(const char *blob, char out[48]);
int ccs_ssh_key_authorized(const char *line, char **wl, int nwl);

#endif /* CCS_UTIL_H */
