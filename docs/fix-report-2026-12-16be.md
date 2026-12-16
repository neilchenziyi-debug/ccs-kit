# fix-report 2026-12-16be — CI windows job MinGW 编译失败修复

## 背景
CI run #12 windows job（MSYS2/MinGW64，`-Werror`）在
`src/core/txn.c:4801` 停住：`strcasestr` 隐式声明。strcasestr 是
GNU 扩展，MinGW 的 string.h 未声明（与 _GNU_SOURCE 无关，MinGW
CRT 无此函数）。此前 win32 桩头检查用 glibc 头冒充 MinGW，
glibc 声明了 strcasestr，故未暴露。

## 同类全扫（SRC 生产文件集，39 个 .c）
实际用到的 GNU/POSIX 扩展逐项核对 MinGW 可用性：
- 已有 compat 覆盖：fnmatch、regcomp/regexec/regfree、getline、
  setenv/unsetenv、mkdtemp、getuid/geteuid/getgid、chown/symlink/
  readlink（诚实失败）、lstat/S_ISLNK 替身、realpath（txn 本地
  win_realpath）、fsync→_commit、O_NOFOLLOW/O_CLOEXEC/O_DIRECTORY
  等常量（各文件 #ifndef 退化或 _WIN32 分支）、openat/fstatat/
  unlinkat/utimensat（_WIN32 分支隔离）、flock（util.c _WIN32
  分支）、fork/pipe/dup2/kill/setpgid/waitpid/poll（posix.c，
  CI 已编过）、sigaction（main.c #ifndef _WIN32）、inet_ntop
  （forensics/ops #ifndef _WIN32）、crypt（__has_include 降级）、
  strptime（forensics 本地 ccs_strptime）、gethostname
  （checks_v1/report 本地 GetComputerNameA）。
- MinGW CRT 提供、CI 已编过或声明在 strings.h/unistd.h/time.h/
  stdlib.h：strcasecmp、strncasecmp、strtok_r、strdup、mkstemp、
  clock_gettime、nanosleep、localtime_r、getpid、realpath
  （profile/forensics 调用点）。
- 未使用：asprintf/vasprintf、getdelim、strndup（只有自有
  xstrndup）、memmem、strchrnul、strsep、explicit_bzero、
  reallocarray、basename/dirname 函数、glob/scandir、getopt。
- 本轮新发现两处缺口：
  1. `strcasestr` 三处调用（txn.c、checks_mint.c、
     checks_server.c）无 compat 覆盖——本轮修复。
  2. `checks.c` 的 gethostname 未映射（checks_v1/report 已映射，
     本文件漏）——会依赖 MinGW unistd.h 声明并拖入 ws2_32 链接，
     本轮按同口径补 GetComputerNameA 本地映射。

## 修复
- compat 层新增 `ccs_strcasestr`（ASCII 大小写不敏感，C locale
  口径与 glibc 一致；空 needle 返回 haystack；NULL 防御返回 NULL）。
  声明/实现条件 `_WIN32 || CCS_COMPAT_STRCASESTR`。
- util.h 在 _WIN32 下 `#define strcasestr ccs_strcasestr`，放在
  CCS_WIN32STUB 守卫之外，桩头检查同样走映射、不再靠 glibc 声明。
  三处调用点均先 include util.h 再 include <string.h>。
- checks.c _WIN32 块补 gethostname→GetComputerNameA 本地映射。
- Makefile compat 强制启用副本（selftest_compat.o /
  compat_engine.o / fuzz compat_engine.o）加
  `-DCCS_COMPAT_STRCASESTR`，Linux 自检真跑实现。
- 回归：tests/selftest_compat.c 新增 11 条 ccs_strcasestr 用例
  （命中偏移/未命中/空 needle/needle 长于 haystack/NULL）。

## 门禁（本地）
- gcc 全树重建（CI 同款 CFLAGS 含 -Werror）：rc=0，0 警告。
- 串行 selftest：rc=0，PASS 行 59292，FAIL 0，SKIP 20，
  SKIP-GROUP 0 组；compat 组 208/208 PASS（含新 11 条）。
- win32 桩头定向编译 txn/checks_mint/checks_server/checks/
  compat 五文件 -Werror 全 PASS。
- 真实 MinGW 编译仍以 CI windows job 为准；本轮推送后触发。

## 铁律
不重启/不关机/不切 DM、scenario 覆盖 baked 不并集、grub 只查
不改——本轮未触碰相关路径；判据未删、未放宽。
