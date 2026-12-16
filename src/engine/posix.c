/* posix.c — engine 的 POSIX 实现（Linux / BSD）。
 * Linux 用 bash（缺失回退 sh），BSD 用 /bin/sh。
 *
 * 最易写错的一段：双 pipe 同时捕获 out/err 时必须 poll 轮询两个读端
 * （并同时喂 stdin），否则子进程写满未读管道缓冲区会死锁。本文件
 * run_argv() 即按 poll 三路（stdin 写 / stdout 读 / stderr 读）实现。
 */
#include "engine.h"
#include "../util.h"

#if !defined(_WIN32) /* Windows 构建用 engine/windows.c；本文件整体不编译 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>
#if defined(__FreeBSD__) || defined(__NetBSD__)
#include <sys/sysctl.h> /* sysctlbyname：eng_self_dir 的 kern.proc_pathname 路线 */
#endif
#ifdef __OpenBSD__
extern const char *getprogname(void); /* OpenBSD libc 已有此声明；重声明保证桩头编译时可见 */
#endif
#ifdef __COSMOPOLITAN__
const char *GetProgramExecutableName(void); /* cosmo libc：返回 APE 文件自身路径 */
#define _COSMO_SOURCE
#include "libc/dce.h" /* IsWindows()：APE 运行时宿主探测（A5，deep8） */
#endif

void eng_result_free(EngResult *r)
{
    if (!r) return;
    free(r->out);
    free(r->err);
    r->out = r->err = NULL;
    /* 注意：本函数会把 rc 清零——调用方须在调用 free 之前先保存退出码 */
    r->rc = 0;
    r->truncated = 0;
}

static EngResult result_error(const char *msg)
{
    EngResult r;
    r.rc = -1;
    r.out = xstrdup("");
    r.err = xstrdup(msg ? msg : "engine error");
    r.truncated = 0;
    return r;
}

/* 子进程执行超时（秒）：默认 60；main 在读配置后经 eng_set_cmd_timeout
 * 注入 [core] cmd_timeout_secs。<=0 一律回落 60——不允许无上限（高-2）。 */
static long g_cmd_timeout_secs = 60;

static volatile sig_atomic_t g_interrupted = 0;
int eng_interrupted(void) { return g_interrupted != 0; }
void eng_interrupt_reset(void) { g_interrupted = 0; }
void eng_interrupt_raise(void) { g_interrupted = 1; }

void eng_set_cmd_timeout(long secs)
{
    g_cmd_timeout_secs = secs > 0 ? secs : 60;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
}

/* ---- 核心执行：fork + 三路 poll 捕获 ----
 * argv 以 execve 直传（自研 PATH 查找，等价 execvp 的查找语义）；
 * stdin_data 为 NULL 时子进程 stdin 接 /dev/null。
 * exec 失败经 CLOEXEC 管道回传 errno，父进程据此返回 rc=-1（与退出码 127 区分）。 */
/* D5-P1-2：子进程环境白名单（execve + 固定环境）——根治逐项 unset 清单
 * 的漏项问题。D4-P2-18 只补了动态链接器/调试器/区域设置/分配器变量，
 * 漏了整整一族解释器启动变量（PYTHONPATH/PYTHONHOME/PYTHONSTARTUP/
 * PERL5LIB/PERL5OPT/RUBYLIB/RUBYOPT/NODE_OPTIONS/NODE_PATH/PHPRC/
 * PHP_INI_SCAN_DIR/_JAVA_OPTIONS/JAVA_TOOL_OPTIONS/JDK_JAVA_OPTIONS/
 * GLIBC_TUNABLES/LD_TRACE_LOADED_OBJECTS）：scan_runtimes 逐项跑
 * <解释器> --version，CPython 启动即自动导入 PYTHONPATH 上的
 * sitecustomize，PYTHONHOME 更重定向整个标准库——一次常规 scan 即可
 * 以 root 执行任意代码（deep5 动态证实）。unset 清单每漏一个新解释器
 * 或新工具 env 钮（如 D5-P2-45 的 ZIPOPT）就是一个新缺口，故不再补
 * 清单：子进程只带两项白名单环境——
 *  - PATH：生产为固定系统目录（与旧 child_env_sanitize 同值）；扫描器
 *    常以 root 运行，继承来的 PATH 若含用户可写目录或被污染（sudo 保留
 *    环境、运维习惯），靠前的同名恶意程序会以 root 执行。selftest 需要
 *    PATH 注入桩，仅在 selftest 模式保留原 PATH（与 tool_exists 的闸门
 *    同口径）。
 *  - LC_ALL=C：scan 判定要解析工具输出（英文字段/状态词），本地化输出
 *    会让判定漂移。
 *  - DEBIAN_FRONTEND=noninteractive（deep7 F3，固定纳入）：eng_pkg_install
 *    走 apt-get 时须非交互（debconf 配置如 tzdata 否则阻塞等 stdin）；
 *    该变量是 apt/debconf 的行为开关、非注入类变量，固定值纳入白名单
 *    安全性可接受；且子进程环境恒由此白名单构造，父进程的值不会透传。
 * 其余一切变量（HOME/TZ/TMPDIR、解释器族、工具 env 钮等）一律不带：
 * 各检查只解析工具 stdout，不依赖它们；HOME/TMPDIR 缺失时各工具按
 * 自身缺省走系统默认（/tmp 等）。附带效果：D5-P2-45 的 ZIPOPT 等工具
 * 专属 env 钮同样到不了子进程——本轮范围外，仅作附带效果记录，不宣
 * 称修了 P2-45（zip 调用点仍经 eng_shell_argv，环境已白名单）。
 * 自检模式例外（与 PATH 桩同口径，闸门只在自检子命令下开启，生产命
 * 令下恒关）：fake systemctl/sc 桩靠 CCS_FAKE_SYSTEMCTL_STATE /
 * CCS_FAKE_SC_STATE 这两个环境变量把状态文件路径传给子进程桩脚本
 * （tests/selftest_m2_shared.c、tests/selftest_m3s_roles.c），白名单
 * 若一律掐断，桩读不到状态、m2_shared/m3s_roles 回归即失效；故仅在
 * 闸门开启时把这两个变量（存在时）追加进白名单。生产模式下它们与
 * 其余变量一样到不了子进程。 */
#define CCS_CHILD_FIXED_PATH "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

static const char *child_whitelist_path(void)
{
    if (ccs_test_root_hooks_enabled()) {
        const char *p = getenv("PATH");
        if (p && *p) {
            /* 疑似2（deep9）：自检模式继承操作者 PATH 时过滤空分量
             * 与相对分量——空分量/相对目录会把 CWD 当搜索目录，
             * root 自检可能执行 CWD 里的同名程序。只保留绝对分量；
             * 过滤后为空则回落固定 PATH。结果缓存（PATH 在自检
             * 期间可被用例改写，故按原串比对失效）。 */
            static char *filtered = NULL;
            static char *filtered_src = NULL;
            if (filtered_src && strcmp(filtered_src, p) == 0)
                return filtered ? filtered : CCS_CHILD_FIXED_PATH;
            free(filtered);
            free(filtered_src);
            filtered = NULL;
            filtered_src = xstrdup(p);
            struct sbuf sb;
            sb_init(&sb);
            const char *cur = p;
            for (;;) {
                const char *colon = strchr(cur, ':');
                size_t len = colon ? (size_t)(colon - cur) : strlen(cur);
                if (len > 0 && cur[0] == '/') {
                    if (sb.len > 0) sb_add(&sb, ":");
                    sb_addn(&sb, cur, len);
                }
                if (!colon) break;
                cur = colon + 1;
            }
            filtered = sb.buf; /* 可为 NULL（无绝对分量） */
            return filtered ? filtered : CCS_CHILD_FIXED_PATH;
        }
    }
    return CCS_CHILD_FIXED_PATH;
}

/* 白名单环境 + PATH 查找执行（fork 后的子进程内调用）。
 * 成功不返回；失败返回 errno（execvp 口径：查找中遇到过 EACCES 则报
 * EACCES，否则报最后一次 errno）。 */
static int child_exec_whitelisted(const char *const *argv)
{
    const char *path = child_whitelist_path();
    char *path_env = str_fmt("PATH=%s", path);
    /* 白名单环境：PATH + LC_ALL=C + DEBIAN_FRONTEND=noninteractive（deep7
     * F3，固定值），另加自检模式的两个桩变量（见上注）。
     * envp 槽位：4 固定 + 2 桩变量 + NULL。 */
    char *envp[7];
    int nenv = 0;
    envp[nenv++] = path_env;
    envp[nenv++] = (char *)"LC_ALL=C";
    envp[nenv++] = (char *)"DEBIAN_FRONTEND=noninteractive";
    /* deep18 B P1-5：needrestart 只列不重启——apt/dpkg 升级
     * 中自动重启 sshd/Postfix/Apache 可能断连接/断服务且
     * 时机不可控；固定 list 模式，升级后由 updates 项统一
     * enable+is-active 验证恢复、required_services 补轮保活。
     * 固定值行为开关（同 DEBIAN_FRONTEND 口径），父进程值
     * 不透传。 */
    envp[nenv++] = (char *)"NEEDRESTART_MODE=l";
    char *stub_vars[2] = { NULL, NULL };
    if (ccs_test_root_hooks_enabled()) {
        static const char *const k_stub_names[2] = {
            "CCS_FAKE_SYSTEMCTL_STATE", "CCS_FAKE_SC_STATE"
        };
        for (int i = 0; i < 2; i++) {
            const char *v = getenv(k_stub_names[i]);
            if (v) {
                stub_vars[i] = str_fmt("%s=%s", k_stub_names[i], v);
                envp[nenv++] = stub_vars[i];
            }
        }
    }
    envp[nenv] = NULL;
    if (strchr(argv[0], '/')) {
        execve(argv[0], (char *const *)argv, envp);
        int e = errno;
        free(path_env);
        for (int i = 0; i < 2; i++) free(stub_vars[i]);
        return e;
    }
    /* 不含 '/'：按白名单 PATH 逐目录查找可执行文件（execvp 口径；
     * 疑似2 后 PATH 已无空/相对分量，空分量分支仅作纵深防御：
     * 跳过而非视为当前目录）。 */
    int eacces = 0, last = ENOENT;
    const char *p = path;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        char dir[4096];
        if (len == 0 || p[0] != '/') {
            if (!colon) break;
            p = colon + 1;
            continue;
        } else if (len >= sizeof(dir)) {
            /* 超长分量不可能含可执行文件：跳过。 */
            if (!colon) break;
            p = colon + 1;
            continue;
        } else {
            memcpy(dir, p, len);
            dir[len] = '\0';
        }
        char *full = str_fmt("%s/%s", dir, argv[0]);
        execve(full, (char *const *)argv, envp);
        last = errno;
        if (last == EACCES) eacces = 1;
        free(full);
        if (!colon) break;
        p = colon + 1;
    }
    free(path_env);
    for (int i = 0; i < 2; i++) free(stub_vars[i]);
    return eacces ? EACCES : last;
}

/* 子进程 stdout/stderr 单流捕获硬上限（Medium-2）：4 MiB/流。
 * 定值理由：调用方实际输出都很小——systemctl 列表、ufw status、
 * dpkg-query 单包查询、journalctl -n 200 等均 < 100 KiB；最大的整表
 * 输出是 ops 的 dpkg-query -W / rpm -qa 全量包列表与 forensics 的
 * tasklist/netstat，忙系统上可达数百 KiB～1 MiB；4 MiB 留 4 倍以上余量，
 * 同时远低于 eng_read 的 64 MiB 文件上限，单次调用最多占 8 MiB。
 * 超限只保留前 4 MiB，继续排空管道（子进程不因写满而阻塞），截断事实
 * 以标记行追加到 err（见 append_trunc_note）；out 本身不掺标记行——
 * 调用方常逐行解析 out，标记行会污染判定。
 * 上限约束的是保留的子进程输出字节；引擎自身追加的诊断行（截断标记、
 * 超时注记，各 < 200 字节）可使缓冲略高于上限，总量仍有硬界。 */
#define CCS_ENG_MAX_CAPTURE_BYTES (4u * 1024u * 1024u)

/* 有界捕获追加：超限后只保留到上限，继续排空丢弃，不再分配。
 * *truncated 置 1 后后续追加均为 no-op（读动作本身仍由调用方继续，
 * 保证子进程不阻塞）。sb_addn 失败（sbuf 256 MiB 上限兜底，正常不
 * 可能触发）同样记截断。 */
static void capture_add(struct sbuf *sb, const char *data, size_t n, int *truncated)
{
    if (*truncated) return;
    if (sb->len >= CCS_ENG_MAX_CAPTURE_BYTES) { *truncated = 1; return; }
    if (n > CCS_ENG_MAX_CAPTURE_BYTES - sb->len) {
        size_t keep = CCS_ENG_MAX_CAPTURE_BYTES - sb->len;
        if (keep > 0 && sb_addn(sb, data, keep) != 0) { *truncated = 1; return; }
        *truncated = 1;
        return;
    }
    if (sb_addn(sb, data, n) != 0) *truncated = 1;
}

/* 截断标记：追加到 err（诊断通道）。标记为定值 token
 * "ccs-audit: output truncated"，调用方可 strstr(r.err, token) 查询；
 * 放在超时注记之前，两行并存时互不覆盖。 */
static void append_trunc_note(struct sbuf *errb, int out_trunc, int err_trunc)
{
    if (!out_trunc && !err_trunc) return;
    if (errb->len) sb_add(errb, "\n");
    sb_addf(errb, "ccs-audit: output truncated: %s%s%s exceeded %u bytes; retained first %u bytes of each truncated stream",
            out_trunc ? "stdout" : "",
            (out_trunc && err_trunc) ? " and " : "",
            err_trunc ? "stderr" : "",
            CCS_ENG_MAX_CAPTURE_BYTES, CCS_ENG_MAX_CAPTURE_BYTES);
}

/* 复审新发现 3-1：pipe()/fork() 失败路径须关闭已打开的全部 pipe fd，
 * 否则短路求值下先成功的 pipe 泄漏（每对 2 个 fd）；数组初值 -1，
 * 未成功打开的对不关闭。 */
static void close_pipe_pair(int p[2])
{
    if (p[0] >= 0) close(p[0]);
    if (p[1] >= 0) close(p[1]);
}


/* deep14 B：apt/dpkg 长命令进度可见——输出在捕获的同时透传 stderr，
 * 不再整段吞掉等命令结束（真机 apt 慢时操作员看不到进度误判卡死）。
 * 仅 allow_raise 的长预算 apt-get/apt/dpkg 步；CCS_NO_PROGRESS=1 可关。 */
static int progress_tee_wanted(const char *const *argv, int allow_raise)
{
    if (!allow_raise || !argv || !argv[0]) return 0;
    const char *off = getenv("CCS_NO_PROGRESS");
    if (off && strcmp(off, "1") == 0) return 0;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    return strcmp(base, "apt-get") == 0 || strcmp(base, "apt") == 0 ||
           strcmp(base, "dpkg") == 0;
}


/* deep35 B-P2-10：中央防线 guard hook（txn 注册）。全部
 * eng_shell_argv/eng_shell/eng_service 漏斗执行前同查，
 * 本体不再裸奔。bypass 深度计数仅供已预检的内部恢复。 */
static eng_central_guard_fn g_central_guard = NULL;
static int g_central_guard_bypass = 0;
void eng_set_central_guard(eng_central_guard_fn fn)
{ g_central_guard = fn; }
void eng_central_guard_bypass_begin(void) { g_central_guard_bypass++; }
void eng_central_guard_bypass_end(void)
{ if (g_central_guard_bypass > 0) g_central_guard_bypass--; }
static int central_guard_forbidden(const char *const *argv,
                                   const char *stdin_data)
{
    if (!g_central_guard || g_central_guard_bypass > 0) return 0;
    if (!argv || !argv[0]) return 0;
    return g_central_guard(argv, stdin_data);
}

static EngResult run_argv_timeout_ex(const char *const *argv, const char *stdin_data,
                                     long timeout_ms, int allow_raise)
{
    if (central_guard_forbidden(argv, stdin_data))
        return result_error("central-guard: 拒绝执行重启/关机/切 DM/"
                            "关键服务类命令（MANUAL）");
    /* D11-P1-1：单次超时 = min(调用方预算, 全局上限)，毫秒精度。
     * deep13 B allow_raise：已知长耗时操作显式预算可高于全局上限，
     * 硬顶 3600 秒（仍不允许无上限）。 */
    long eff_timeout_ms = g_cmd_timeout_secs * 1000L;
    if (timeout_ms > 0 && timeout_ms < eff_timeout_ms)
        eff_timeout_ms = timeout_ms;
    else if (allow_raise && timeout_ms > eff_timeout_ms) {
        long cap_ms = 3600L * 1000L;
        eff_timeout_ms = timeout_ms < cap_ms ? timeout_ms : cap_ms;
    }
    int outp[2] = {-1, -1}, errp[2] = {-1, -1}, inp[2] = {-1, -1}, xpipe[2] = {-1, -1};
    if (pipe(outp) != 0 || pipe(errp) != 0 || pipe(inp) != 0 || pipe(xpipe) != 0) {
        close_pipe_pair(outp);
        close_pipe_pair(errp);
        close_pipe_pair(inp);
        close_pipe_pair(xpipe);
        return result_error("pipe() failed");
    }
    fcntl(xpipe[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        close_pipe_pair(outp);
        close_pipe_pair(errp);
        close_pipe_pair(inp);
        close_pipe_pair(xpipe);
        return result_error("fork() failed");
    }
    if (pid == 0) {
        /* 子进程 */
        setpgid(0, 0); /* 自成进程组：超时后父进程按组终止（高-2） */
        close(xpipe[0]);
        dup2(inp[0], STDIN_FILENO);
        dup2(outp[1], STDOUT_FILENO);
        dup2(errp[1], STDERR_FILENO);
        close(inp[0]); close(inp[1]);
        close(outp[0]); close(outp[1]);
        close(errp[0]); close(errp[1]);
        int e = child_exec_whitelisted(argv);
        (void)!write(xpipe[1], &e, sizeof(e));
        _exit(127);
    }
    /* 父进程 */
    setpgid(pid, pid); /* 与子进程的 setpgid 竞争同一结果，防 kill(-pid) 竞态；失败忽略 */
    close(xpipe[1]);
    close(inp[0]);
    close(outp[1]);
    close(errp[1]);

    /* 先读 exec 状态：CLOEXEC 写端在 exec 成功后自动关闭 → 读到 EOF 即成功。
     * deep46 B-P2-1: poll with the same deadline/interrupt
     * checks (child stuck pre-exec must not block forever);
     * t_start starts here so exec phase counts. */
    long t_start = now_ms();
    int exec_errno = 0;
    ssize_t xr = -2;
    {
        int xflags = fcntl(xpipe[0], F_GETFL);
        if (xflags >= 0) fcntl(xpipe[0], F_SETFL, xflags | O_NONBLOCK);
        for (;;) {
            xr = read(xpipe[0], &exec_errno, sizeof(exec_errno));
            if (xr >= 0) break;
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) break;
            long remain = eff_timeout_ms - (now_ms() - t_start);
            if (remain <= 0 || eng_interrupted()) { xr = -2; break; }
            struct pollfd xpf = { .fd = xpipe[0], .events = POLLIN };
            int slice = remain > 200L ? 200 : (int)remain;
            if (poll(&xpf, 1, slice) < 0 && errno != EINTR) { xr = -2; break; }
        }
    }
    close(xpipe[0]);
    if (xr == -2) {
        /* pre-exec hang past deadline/interrupt: kill group */
        if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);
        int st2;
        while (waitpid(pid, &st2, 0) < 0 && errno == EINTR) { }
        close(inp[1]); close(outp[0]); close(errp[0]);
        return result_error(eng_interrupted()
            ? "ccs-audit: interrupted: termination requested; process group killed"
            : "ccs-audit: timeout: command exceeded deadline before exec; process group killed");
    }
    if (xr == (ssize_t)sizeof(exec_errno)) {
        /* exec 失败 */
        close(inp[1]); close(outp[0]); close(errp[0]);
        int st;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
        char msg[256];
        snprintf(msg, sizeof(msg), "execve(%s): %s", argv[0], strerror(exec_errno));
        return result_error(msg);
    }

    struct sbuf outb, errb;
    sb_init(&outb); sb_init(&errb);
    size_t in_off = 0;
    size_t in_len = stdin_data ? strlen(stdin_data) : 0;
    int in_open = 1, out_open = 1, err_open = 1;
    if (in_len == 0) { close(inp[1]); in_open = 0; }
    /* 读端设非阻塞，统一 poll 驱动 */
    fcntl(outp[0], F_SETFL, O_NONBLOCK);
    fcntl(errp[0], F_SETFL, O_NONBLOCK);
    if (in_open) fcntl(inp[1], F_SETFL, O_NONBLOCK);
    signal(SIGPIPE, SIG_IGN);

    /* 执行超时（高-2）：poll 以距截止的剩余时间为超时（单次 ≤60 秒
     * 分片，循环内复查），过期置 timed_out 并跳出去终止子进程。 */
    int timed_out = 0, interrupted = 0;
    int tee = progress_tee_wanted(argv, allow_raise);
    /* Medium-2：每流截断旗标（capture_add 置位，收尾时写入 err 标记行）。 */
    int out_trunc = 0, err_trunc = 0;

    while (out_open || err_open || in_open) {
        if (eng_interrupted()) { interrupted = 1; break; }
        struct pollfd pf[3];
        int nf = 0, ii = -1, oi = -1, ei = -1;
        if (in_open)  { ii = nf; pf[nf].fd = inp[1];  pf[nf].events = POLLOUT; pf[nf].revents = 0; nf++; }
        if (out_open) { oi = nf; pf[nf].fd = outp[0]; pf[nf].events = POLLIN;  pf[nf].revents = 0; nf++; }
        if (err_open) { ei = nf; pf[nf].fd = errp[0]; pf[nf].events = POLLIN;  pf[nf].revents = 0; nf++; }
        long remain = eff_timeout_ms - (now_ms() - t_start);
        if (remain <= 0) { timed_out = 1; break; }
        int pr = poll(pf, (nfds_t)nf, remain > 60000L ? 60000 : (int)remain);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char chunk[4096];
        if (oi >= 0 && (pf[oi].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t rd = read(outp[0], chunk, sizeof(chunk));
            if (rd > 0) {
                capture_add(&outb, chunk, (size_t)rd, &out_trunc);
                if (tee) { fwrite(chunk, 1, (size_t)rd, stderr); fflush(stderr); }
            }
            else if (rd == 0 || (rd < 0 && errno != EAGAIN)) { close(outp[0]); out_open = 0; }
        }
        if (ei >= 0 && (pf[ei].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t rd = read(errp[0], chunk, sizeof(chunk));
            if (rd > 0) {
                capture_add(&errb, chunk, (size_t)rd, &err_trunc);
                if (tee) { fwrite(chunk, 1, (size_t)rd, stderr); fflush(stderr); }
            }
            else if (rd == 0 || (rd < 0 && errno != EAGAIN)) { close(errp[0]); err_open = 0; }
        }
        if (ii >= 0 && (pf[ii].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (pf[ii].revents & POLLOUT) {
                ssize_t wr = write(inp[1], stdin_data + in_off, in_len - in_off);
                if (wr > 0) in_off += (size_t)wr;
                if (wr < 0 && errno != EAGAIN) { close(inp[1]); in_open = 0; }
                else if (in_off >= in_len) { close(inp[1]); in_open = 0; }
            } else { close(inp[1]); in_open = 0; }
        }
    }
    /* H1：三路管道都关闭 ≠ 子进程已结束（子进程可 exec 1>&- 2>&- 后继续运行）。
     * 此时不能直接阻塞 waitpid：改为带截止/中断检查的 WNOHANG 轮询，超时或中断
     * 落入下面统一的终止分支（SIGTERM 进程组 → 宽限 → SIGKILL）。 */
    int st = 0, reaped_early = 0;
    if (!timed_out && !interrupted) {
        for (;;) {
            pid_t w = waitpid(pid, &st, WNOHANG);
            if (w == pid) { reaped_early = 1; break; }
            if (w < 0 && errno != EINTR) { reaped_early = 2; break; } /* 子进程已丢失 */
            if (eng_interrupted()) { interrupted = 1; break; }
            if (eff_timeout_ms - (now_ms() - t_start) <= 0) { timed_out = 1; break; }
            struct timespec sl = {0, 20L * 1000L * 1000L};
            nanosleep(&sl, NULL);
        }
    }
    if (timed_out || interrupted) {
        /* 超时/中断终止（高-2 + v2 信号收口）：SIGTERM 整个进程组 → 宽限 2 秒（期间继续
         * 排空管道，已产出的输出不丢）→ 仍不退出则 SIGKILL。
         * 返回 rc=-1，err 注明 timeout，与普通非零退出区分。 */
        if (kill(-pid, SIGTERM) != 0) kill(pid, SIGTERM);
        int gst = 0, reaped = 0;
        /* deep19 A P1-6：apt/dpkg 类超时宽限 30 秒（dpkg
         * maintainer script 收尾中被 SIGKILL 即 half-configured，
         * 给它把当前包配完的机会）；其余命令 2 秒不变 */
        long grace_ms = 2000L;
        {
            const char *b = argv && argv[0] ? strrchr(argv[0], '/') : NULL;
            b = b ? b + 1 : (argv ? argv[0] : NULL);
            if (b && (strcmp(b, "apt-get") == 0 || strcmp(b, "apt") == 0 ||
                      strncmp(b, "dpkg", 4) == 0))
                grace_ms = 30000L;
        }
        long grace_end = now_ms() + grace_ms;
        while (!reaped && now_ms() < grace_end) {
            pid_t w = waitpid(pid, &gst, WNOHANG);
            if (w == pid) { reaped = 1; break; }
            struct pollfd df[2];
            int dn = 0, doi = -1, dei = -1;
            if (out_open) { doi = dn; df[dn].fd = outp[0]; df[dn].events = POLLIN; df[dn].revents = 0; dn++; }
            if (err_open) { dei = dn; df[dn].fd = errp[0]; df[dn].events = POLLIN; df[dn].revents = 0; dn++; }
            if (dn == 0) {
                struct timespec sl = {0, 50L * 1000L * 1000L};
                nanosleep(&sl, NULL);
                continue;
            }
            if (poll(df, (nfds_t)dn, 50) <= 0) continue;
            char chunk[4096];
            if (doi >= 0 && (df[doi].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t rd = read(outp[0], chunk, sizeof(chunk));
                if (rd > 0) capture_add(&outb, chunk, (size_t)rd, &out_trunc);
            }
            if (dei >= 0 && (df[dei].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t rd = read(errp[0], chunk, sizeof(chunk));
                if (rd > 0) capture_add(&errb, chunk, (size_t)rd, &err_trunc);
            }
        }
        if (!reaped) {
            if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);
            while (waitpid(pid, &gst, 0) < 0 && errno == EINTR) { }
        }
        /* deep46 B-P1-3: leader exiting in grace does not
         * prove the group is gone - SIGTERM-ignoring
         * grandchildren (maintainer scripts) must not
         * survive into rollback/next apt step. Probe and
         * SIGKILL the group, bounded wait for it to vanish. */
        if (kill(-pid, 0) == 0) {
            kill(-pid, SIGKILL);
            long kill_end = now_ms() + 2000L;
            while (now_ms() < kill_end && kill(-pid, 0) == 0) {
                struct timespec sl = {0, 20L * 1000L * 1000L};
                nanosleep(&sl, NULL);
            }
        }
        if (in_open) close(inp[1]);
        if (out_open) close(outp[0]);
        if (err_open) close(errp[0]);
        /* Medium-2：截断标记先于超时注记写入 err（超时排空同样受上限约束）。 */
        append_trunc_note(&errb, out_trunc, err_trunc);
        if (errb.len) sb_add(&errb, "\n");
        char note[320];
        if (interrupted) snprintf(note, sizeof(note), "ccs-audit: interrupted: termination requested; process group killed");
        else snprintf(note, sizeof(note), "ccs-audit: timeout: command exceeded %ld ms; process group killed", eff_timeout_ms);
        /* P1-6：apt/dpkg 被杀明示 half-configured 恢复路径 */
        {
            const char *b = argv && argv[0] ? strrchr(argv[0], '/') : NULL;
            b = b ? b + 1 : (argv ? argv[0] : NULL);
            if (b && (strcmp(b, "apt-get") == 0 || strcmp(b, "apt") == 0 ||
                      strncmp(b, "dpkg", 4) == 0))
                strncat(note, "; dpkg may be half-configured, next fix "
                              "apt step will auto dpkg --configure -a before continuing",
                        sizeof(note) - strlen(note) - 1);
        }
        sb_add(&errb, note);
        EngResult r;
        r.rc = -1;
        r.out = outb.buf ? outb.buf : xstrdup("");
        r.err = errb.buf ? errb.buf : xstrdup("");
        r.truncated = out_trunc || err_trunc;
        return r;
    }
    if (in_open) close(inp[1]);
    if (out_open) close(outp[0]);
    if (err_open) close(errp[0]);

    /* Medium-2：截断标记写入 err（正常返回路径；无截断时为 no-op）。 */
    append_trunc_note(&errb, out_trunc, err_trunc);
    EngResult r;
    if (reaped_early == 2) r.rc = -1;
    else if (WIFEXITED(st)) r.rc = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) r.rc = 128 + WTERMSIG(st);
    else r.rc = -1;
    r.out = outb.buf ? outb.buf : xstrdup("");
    r.err = errb.buf ? errb.buf : xstrdup("");
    r.truncated = out_trunc || err_trunc;
    return r;
}

static EngResult run_argv(const char *const *argv, const char *stdin_data)
{
    return run_argv_timeout_ex(argv, stdin_data, 0, 0);
}

EngResult eng_shell_argv_stdin(const char *argv[], const char *stdin_data)
{
    if (!argv || !argv[0]) return result_error("eng_shell_argv: empty argv");
    return run_argv((const char *const *)argv, stdin_data);
}

EngResult eng_shell_argv_timeout_ms(const char *argv[], long timeout_ms)
{
    if (!argv || !argv[0]) return result_error("eng_shell_argv: empty argv");
    return run_argv_timeout_ex((const char *const *)argv, NULL, timeout_ms, 0);
}

EngResult eng_shell_argv_long(const char *argv[], const char *stdin_data,
                              long timeout_secs)
{
    if (!argv || !argv[0]) return result_error("eng_shell_argv: empty argv");
    long ms = timeout_secs > 0 ? timeout_secs * 1000L : 0;
    return run_argv_timeout_ex((const char *const *)argv, stdin_data, ms, 1);
}

EngResult eng_shell_argv(const char *argv[])
{
    return eng_shell_argv_stdin(argv, NULL);
}

EngResult eng_shell(const char *cmd)
{
    if (!cmd) return result_error("eng_shell: NULL cmd");
    /* D5-P1-3：命令串含换行即多命令（shell 以换行为分隔符）；eng_shell 只
     * 接受全静态单命令载荷，含换行一律拒绝执行。txn 层 static_payload_check
     * 已在入队时拒，此处是执行入口的最后一道防线（custom cmd_empty 的值来
     * 自按行解析的数据文件，本就不含换行，不受影响）。 */
    if (strchr(cmd, '\n') || strchr(cmd, '\r'))
        return result_error("eng_shell: 拒绝含换行符的命令串");
    const struct eng_platform *p = eng_probe();
    const char *argv[4];
    argv[0] = p->shell;
    argv[1] = "-c";
    argv[2] = cmd;
    argv[3] = NULL;
    return run_argv(argv, NULL);
}

/* ---- 文件原语 ---- */
int eng_read(const char *path, char **buf, size_t *len)
{
    if (!path || !buf) return -1;
    /* C-P1-3（deep10）：O_NONBLOCK 打开使 FIFO 不在 open 阻塞，
     * fstat 校验常规文件后清除 NONBLOCK 再读（常规文件 read 不
     * 阻塞）；/proc/、/sys/ 例外通道允许非常规伪文件，但同样
     * 非阻塞打开、读时以 poll 守卫防内核伪文件异常阻塞。 */
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return -1; }
    int pseudo = strncmp(path, "/proc/", 6) == 0 ||
                 strncmp(path, "/sys/", 5) == 0;
    if (!S_ISREG(st.st_mode) && !pseudo) { close(fd); return -1; }
    if (S_ISREG(st.st_mode) && st.st_size > (off_t)CCS_ENG_MAX_READ_BYTES &&
        !pseudo) { close(fd); return -1; }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct sbuf sb;
    sb_init(&sb);
    char chunk[8192];
    int bad = 0;
    for (;;) {
        ssize_t rd = read(fd, chunk, sizeof(chunk));
        if (rd < 0) {
            if (errno == EINTR) continue;
            bad = 1;
            break;
        }
        if (rd == 0) break;
        /* 资源上限：累计超过 CCS_ENG_MAX_READ_BYTES 即失败，不把超大文件
         * 整个读入内存（M6）。 */
        if (sb.len + (size_t)rd > CCS_ENG_MAX_READ_BYTES) { bad = 1; break; }
        if (sb_addn(&sb, chunk, (size_t)rd) != 0) { bad = 1; break; }
    }
    close(fd);
    /* deep17 P2-11：文本调用方（len=NULL）遇内嵌 NUL 失败关闭，
     * 不得只解析 NUL 前缀假 PASS；二进制调用方传 len 显式取长。 */
    if (!bad && !len && sb.buf && memchr(sb.buf, '\0', sb.len)) bad = 1;
    if (bad) { sb_free(&sb); return -1; }
    if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
    *buf = sb.buf;
    if (len) *len = sb.len;
    return 0;
}

int eng_write(const char *path, const char *buf, size_t len)
{
    /* D4-S8：旧实现是 stat + access + fopen 的 check-then-open 且跟随
     * 链接；改走 O_NOFOLLOW 打开 + fstat 复验 + ftruncate：符号链接
     * （ELOOP）与硬链接（nlink!=1）一律拒绝；只读目标（无任何写位）
     * 仍明确失败——root 也不得穿透 0444（检查在 ftruncate 之前，拒绝
     * 时原文件内容不受影响）。新文件 0600。O_NONBLOCK 防 FIFO 打开时
     * 阻塞（fstat 随后仍会拒非常规文件）。 */
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        (st.st_mode & 0222) == 0) {
        close(fd);
        return -1;
    }
    if (ftruncate(fd, 0) != 0) { close(fd); return -1; }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (w == 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

int eng_realpath(const char *p, char *out, size_t n)
{
    char tmp[PATH_MAX];
    if (!realpath(p, tmp)) return -1; /* 循环链接 ELOOP 在此失败 */
    if (strlen(tmp) + 1 > n) return -1;
    strcpy(out, tmp);
    return 0;
}

int eng_exists(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0;
}

int eng_is_regular_file(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

int eng_is_executable_file(const char *path)
{
    return eng_is_regular_file(path) && access(path, X_OK) == 0;
}

int eng_is_directory(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int eng_lexists(const char *path)
{
    struct stat st;
    return path && lstat(path, &st) == 0;
}

static int cmp_str(const void *a, const void *b)
{
    const char *const *sa = a, *const *sb = b;
    return strcmp(*sa, *sb);
}

int eng_listdir(const char *path, char ***names, size_t *n)
{
    DIR *d = opendir(path);
    if (!d) return -1;
    struct strvec sv = {0};
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        sv_push_dup(&sv, de->d_name);
    }
    closedir(d);
    if (sv.n > 1) qsort(sv.v, sv.n, sizeof(char *), cmp_str);
    /* 空目录也返回非 NULL 数组：调用方常直接 qsort(names, n)，NULL 基址
     * 会触发 UBSan nonnull 检查（M2 合入实测，见 forensics timeline）。 */
    if (!sv.v) sv.v = xmalloc(sizeof(char *));
    *names = sv.v;
    *n = sv.n;
    return 0;
}

void eng_listdir_free(char **names, size_t n)
{
    if (!names) return;
    for (size_t i = 0; i < n; i++) free(names[i]);
    free(names);
}

/* argv[0] 保存点：OpenBSD 无 kern.proc_pathname，eng_self_dir 只能靠
 * argv[0]+PATH 搜索回退；main 启动时经 eng_set_argv0 存入（仅存指针，
 * argv 字符串在进程生命周期内有效）。未设置时回退 getprogname()。 */
static const char *g_argv0 = NULL;
void eng_set_argv0(const char *a0) { g_argv0 = a0; }

#if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__COSMOPOLITAN__)
/* 从完整路径提取目录写入 out（路径须含 '/'）；0=成功 */
static int dir_of_path(const char *path, char *out, size_t n)
{
    const char *slash = strrchr(path, '/');
    if (!slash) return -1;
    size_t len = (size_t)(slash - path);
    if (len == 0) len = 1; /* 根目录下的文件：目录为 "/" */
    if (len + 1 > n) return -1;
    memcpy(out, path, len);
    out[len] = '\0';
    return 0;
}
#endif

int eng_self_dir(char *out, size_t n)
{
#if defined(__linux__)
    ssize_t rd = readlink("/proc/self/exe", out, n - 1);
    if (rd < 0) return -1;
    out[rd] = '\0';
    char *slash = strrchr(out, '/');
    if (!slash) return -1;
    *slash = '\0';
    return 0;
#elif defined(__COSMOPOLITAN__)
    /* APE 构建：__linux__ 未定义；/proc/self/exe 指向 APE loader 提取物
     *（~/.ape-*），不是 .com 本身——必须用 GetProgramExecutableName()；
     * 失败再回退 argv[0]+PATH 搜索（同 OpenBSD 路线）。 */
    {
        const char *self = GetProgramExecutableName();
        if (self && *self) return dir_of_path(self, out, n);
    }
    {
        const char *a0 = g_argv0;
        if (!a0 || !*a0) return -1;
        char resolved[PATH_MAX];
        if (strchr(a0, '/')) {
            if (!realpath(a0, resolved)) return -1;
            return dir_of_path(resolved, out, n);
        }
        const char *penv = getenv("PATH");
        if (!penv || !*penv) penv = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin";
        char *copy = xstrdup(penv);
        int rc = -1;
        char *save = NULL;
        for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
            if (!*tok) tok = (char *)".";
            char cand[PATH_MAX];
            if (snprintf(cand, sizeof(cand), "%s/%s", tok, a0) >= (int)sizeof(cand)) continue;
            if (!eng_is_executable_file(cand)) continue;
            if (!realpath(cand, resolved)) continue;
            rc = dir_of_path(resolved, out, n);
            break;
        }
        free(copy);
        return rc;
    }
#elif defined(__FreeBSD__) || defined(__NetBSD__)
    /* FreeBSD/NetBSD 路线：sysctl kern.proc_pathname（NetBSD 真机未验证） */
    char path[PATH_MAX];
    size_t len = sizeof(path);
    if (sysctlbyname("kern.proc_pathname", path, &len, NULL, 0) != 0) return -1;
    if (len == 0 || len >= sizeof(path)) return -1;
    path[len] = '\0'; /* len 为返回字节数（不含 NUL 时在此补齐） */
    return dir_of_path(path, out, n);
#elif defined(__OpenBSD__)
    /* OpenBSD 无该 sysctl：argv[0]+PATH 搜索回退（设计 §5 写死）。
     * argv[0] 含 '/' 时直接 realpath；否则逐 PATH 目录找可执行文件。 */
    const char *a0 = g_argv0;
    if (!a0 || !*a0) a0 = getprogname();
    if (!a0 || !*a0) return -1;
    char resolved[PATH_MAX];
    if (strchr(a0, '/')) {
        if (!realpath(a0, resolved)) return -1;
        return dir_of_path(resolved, out, n);
    }
    const char *penv = getenv("PATH");
    if (!penv || !*penv) penv = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin";
    char *copy = xstrdup(penv);
    int rc = -1;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
        if (!*tok) tok = (char *)".";
        char cand[PATH_MAX];
        if (snprintf(cand, sizeof(cand), "%s/%s", tok, a0) >= (int)sizeof(cand)) continue;
        if (access(cand, X_OK) != 0) continue;
        if (!realpath(cand, resolved)) continue;
        rc = dir_of_path(resolved, out, n);
        break;
    }
    free(copy);
    return rc;
#else
    (void)out; (void)n;
    return -1;
#endif
}

/* ---- 平台探测 ---- */
static struct eng_platform g_platform;
static int g_probed = 0;

static int tool_exists(const char *name)
{
    if (strchr(name, '/')) return eng_is_executable_file(name);
    /* D4-P2-15：父进程 PATH 污染可改变平台探测（靠前的同名恶意程序被
     * 当作系统工具）；生产行为一律用固定系统 PATH（与子进程环境白名单
     * 同款）。自检模式保留父 PATH——test_engine_fw 等用 PATH 桩探测防火
     * 墙/包管理器；闸门只在自检子命令下开启，生产命令下恒关。 */
    const char *path;
    if (ccs_test_root_hooks_enabled()) {
        path = getenv("PATH");
        if (!path) path = "/usr/bin:/bin:/usr/sbin:/sbin";
    } else {
        path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    }
    char *copy = xstrdup(path);
    int found = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
        char *full = str_fmt("%s/%s", tok, name);
        if (eng_is_executable_file(full)) found = 1;
        free(full);
        if (found) break;
    }
    free(copy);
    return found;
}

void eng_probe_refresh(void) { g_probed = 0; }

const char *eng_os_name(OsKind os)
{
    switch (os) {
    case OS_LINUX: return "Linux";
    case OS_WINDOWS: return "Windows";
    case OS_FREEBSD: return "FreeBSD";
    case OS_OPENBSD: return "OpenBSD";
    case OS_NETBSD: return "NetBSD";
    default: return "Other";
    }
}

/* P0-4：仅 Linux/Windows/BSD 有对应 vendor 表；OS_OTHER 不支持。 */
int eng_platform_supported(void)
{
    return eng_probe()->os != OS_OTHER;
}

/* A5（deep8）：POSIX/APE 构建恒无原生 Windows 引擎（windows.c 只在
 * _WIN32 下编译）；见 engine.h。 */
int eng_has_windows_engine(void)
{
    return 0;
}

#ifdef CCS_SELFTEST_BUILD
/* 仅测试构建可见的平台注入点（见 engine.h 注释）：进程内覆盖平台判断，
 * 自检模拟非 Linux 平台用；生产 CLI 无任何入口调用它。 */
static int g_probe_override_os = -1; /* -1=无覆盖，否则为 OsKind */
static int g_probe_override_win_noeng = 0; /* A5：模拟 APE 在 Windows 宿主上 */
static int g_probe_override_svc = -1; /* P1-18：-1=无覆盖，否则为 ServiceMgrKind */
void eng_probe_inject_os(OsKind os) { g_probe_override_os = (int)os; g_probe_override_win_noeng = 0; g_probed = 0; }
void eng_probe_inject_windows_host_no_engine(void) { g_probe_override_os = (int)OS_OTHER; g_probe_override_win_noeng = 1; g_probed = 0; }
void eng_probe_inject_svc(ServiceMgrKind svc) { g_probe_override_svc = (int)svc; g_probed = 0; }
void eng_probe_inject_clear(void) { g_probe_override_os = -1; g_probe_override_win_noeng = 0; g_probe_override_svc = -1; g_probed = 0; }
#endif

const struct eng_platform *eng_probe(void)
{
#ifdef CCS_SELFTEST_BUILD
    /* 注入覆盖优先于缓存（缓存可能已是真实 Linux 探测结果）：自检模拟
     * 非 Linux 平台时必须走这条分支，否则注入不生效。 */
    if (g_probe_override_os >= 0) {
        memset(&g_platform, 0, sizeof(g_platform));
        g_platform.os = (OsKind)g_probe_override_os;
        g_platform.host_windows_no_engine = g_probe_override_win_noeng;
        snprintf(g_platform.shell, sizeof(g_platform.shell), "/bin/sh");
        g_platform.pkg = PKG_NONE;
        g_platform.fw = FW_NONE;
        g_platform.svc = g_probe_override_svc >= 0
                             ? (ServiceMgrKind)g_probe_override_svc : SVC_NONE;
        g_probed = 1;
        return &g_platform;
    }
#endif
    if (g_probed) return &g_platform;
    memset(&g_platform, 0, sizeof(g_platform));
#ifdef __COSMOPOLITAN__
    /* A5（deep8）：APE 在 Windows 宿主上运行时 IsWindows() 为真，但本
     * 构建不含原生 Windows 引擎（windows.c 只在 _WIN32 下编译，见
     * engine.h 的 eng_has_windows_engine）：os 仍为 OS_OTHER（scan 与
     * list-checks 拒绝，绝不静默按 Linux 扫描），另置
     * host_windows_no_engine=1，让拒绝信息说清是“Windows 宿主 + 无
     * Windows 引擎”。uname 的 sysname 字符串不作判断依据（IsWindows()
     * 才是 Cosmopolitan 的权威运行时探测）。 */
    if (IsWindows()) {
        g_platform.os = OS_OTHER;
        g_platform.host_windows_no_engine = 1;
        g_probed = 1;
        return &g_platform;
    }
#endif
    struct utsname un;
    if (uname(&un) == 0) {
        if (strcmp(un.sysname, "Linux") == 0) g_platform.os = OS_LINUX;
        else if (strcmp(un.sysname, "FreeBSD") == 0) g_platform.os = OS_FREEBSD;
        else if (strcmp(un.sysname, "OpenBSD") == 0) g_platform.os = OS_OPENBSD;
        else if (strcmp(un.sysname, "NetBSD") == 0) g_platform.os = OS_NETBSD;
        else g_platform.os = OS_OTHER;
    } else {
        g_platform.os = OS_OTHER;
    }

    if (g_platform.os == OS_LINUX) {
        char *osrel = NULL;
        if (eng_read("/etc/os-release", &osrel, NULL) == 0) {
            for (char *line = strtok(osrel, "\n"); line; line = strtok(NULL, "\n")) {
                if (strncmp(line, "ID=", 3) == 0) {
                    const char *v = line + 3;
                    if (*v == '"') v++;
                    snprintf(g_platform.distro, sizeof(g_platform.distro), "%s", v);
                    char *q = strchr(g_platform.distro, '"');
                    if (q) *q = '\0';
                } else if (strncmp(line, "VERSION_ID=", 11) == 0) {
                    const char *v = line + 11;
                    if (*v == '"') v++;
                    snprintf(g_platform.version, sizeof(g_platform.version), "%s", v);
                    char *q = strchr(g_platform.version, '"');
                    if (q) *q = '\0';
                }
            }
            free(osrel);
        }
        if (tool_exists("apt-get")) g_platform.pkg = PKG_APT;
        else if (tool_exists("dnf")) g_platform.pkg = PKG_DNF;
        else if (tool_exists("pacman")) g_platform.pkg = PKG_PACMAN;
        else if (tool_exists("zypper")) g_platform.pkg = PKG_ZYPPER;
        else if (tool_exists("apk")) g_platform.pkg = PKG_APK;
        else g_platform.pkg = PKG_NONE;

        if (tool_exists("ufw")) g_platform.fw = FW_UFW;
        else if (tool_exists("firewall-cmd")) g_platform.fw = FW_FIREWALLD;
        else if (tool_exists("nft")) g_platform.fw = FW_NFT;
        else g_platform.fw = FW_NONE;

        /* systemd 判定：工具存在且系统由 systemd 引导（sd_booted 惯例路径） */
        if (tool_exists("systemctl") && eng_is_directory("/run/systemd/system")) g_platform.svc = SVC_SYSTEMD;
        else if (tool_exists("rc-service")) g_platform.svc = SVC_OPENRC;
        else g_platform.svc = SVC_NONE;

        if (access("/bin/bash", X_OK) == 0) snprintf(g_platform.shell, sizeof(g_platform.shell), "/bin/bash");
        else snprintf(g_platform.shell, sizeof(g_platform.shell), "/bin/sh");
    } else {
        snprintf(g_platform.shell, sizeof(g_platform.shell), "/bin/sh");
        g_platform.pkg = PKG_NONE;
        g_platform.fw = FW_NONE;
        g_platform.svc = SVC_NONE;
    }
#ifdef CCS_SELFTEST_BUILD
    /* P1-18：svc 注入覆盖真实探测（fake systemctl 桩组专用，见
     * engine.h）；未注入时与生产探测逐字一致。 */
    if (g_probe_override_svc >= 0)
        g_platform.svc = (ServiceMgrKind)g_probe_override_svc;
#endif
    g_probed = 1;
    return &g_platform;
}

/* ---- 服务语义（Linux/systemd 实现，argv 直传） ---- */
static void fill_diag(EngResult *diag, EngResult *r)
{
    if (!diag) { eng_result_free(r); return; }
    diag->rc = r->rc;
    diag->out = r->out;
    diag->err = r->err;
    r->out = r->err = NULL;
}

/* BSD 服务分派（deep11 C-P1-6）：函数恒编译、按 eng_probe()->os
 * 运行时分派，APE（无 BSD 编译宏）与原生构建同路；Linux 宿主上
 * 仅当注入/探测为 BSD 时才走此路。 */
/* BSD 服务名清洗：剥 ".service" 后缀（容忍 Linux 风格 unit 名） */
static void bsd_clean_unit(const char *unit, char *buf, size_t n)
{
    snprintf(buf, n, "%s", unit);
    char *dot = strstr(buf, ".service");
    if (dot && dot[strlen(".service")] == '\0') *dot = '\0';
}

/* FreeBSD 分派（设计 §5）：rc.conf/sysrc + service(8)，全部 argv 直传。
 * DISABLE = sysrc <unit>_enable=NO + service stop 的组合步骤；
 * IS_ENABLED 查 sysrc；IS_ACTIVE 用 service status 的 rc；
 * MASK 无原生语义：定死降级为 DISABLE 组合，并在 diag 注明降级；
 * KILL 无 cgroup 等价语义：返回负值注明，不 pkill 全机。 */
/* FreeBSD rcvar 求真（C-P1-4，建议 8）：优先 `service <unit> rcvar`
 *（nfsd→nfs_server_enable 等错位由此消除）；查询失败且 rc.d 脚本
 * 存在时回退例外表/<unit>_enable；脚本不存在返回 -1（服务不存在，
 * 与已禁用区分）。返回变量个数（≤max）。 */
static int fb_rcvars(const char *clean, char vars[][128], int max)
{
    const char *a[] = {"service", clean, "rcvar", NULL};
    EngResult r = eng_shell_argv(a);
    int n = 0;
    if (r.rc == 0 && r.out) {
        char *copy = xstrdup(r.out);
        char *save = NULL;
        for (char *tok = strtok_r(copy, " \t\r\n", &save); tok && n < max;
             tok = strtok_r(NULL, " \t\r\n", &save)) {
            int ok = *tok != '\0';
            for (const char *c = tok; *c && ok; c++)
                if (!isalnum((unsigned char)*c) && *c != '_') ok = 0;
            if (ok) snprintf(vars[n++], 128, "%s", tok);
        }
        free(copy);
    }
    eng_result_free(&r);
    if (n > 0) return n;
    char p1[PATH_MAX], p2[PATH_MAX];
    snprintf(p1, sizeof(p1), "/etc/rc.d/%s", clean);
    snprintf(p2, sizeof(p2), "/usr/local/etc/rc.d/%s", clean);
    if (!eng_exists(p1) && !eng_exists(p2)) return -1;
    static const struct { const char *svc, *var; } tab[] = {
        {"nfsd", "nfs_server_enable"}, {"nfsclient", "nfs_client_enable"},
        {"lockd", "rpc_lockd_enable"}, {"statd", "rpc_statd_enable"},
        {"nfsv4", "nfsv4_server_enable"}, {NULL, NULL}
    };
    for (int i = 0; tab[i].svc; i++)
        if (strcmp(clean, tab[i].svc) == 0) {
            snprintf(vars[0], 128, "%s", tab[i].var);
            return 1;
        }
    char base[96];
    size_t j = 0;
    for (; clean[j] && j + 1 < sizeof(base); j++)
        base[j] = isalnum((unsigned char)clean[j]) ? clean[j] : '_';
    base[j] = '\0';
    snprintf(vars[0], 128, "%s_enable", base);
    return 1;
}

static int fb_step(const char *const *argv, EngResult *diag, int tolerate_rc)
{
    EngResult r = eng_shell_argv((const char **)argv);
    if (r.rc < 0) { fill_diag(diag, &r); return -1; }
    if (r.rc == 0 || tolerate_rc) { eng_result_free(&r); return 0; }
    fill_diag(diag, &r);
    return -1;
}

static int fb_disable_steps(const char *clean, EngResult *diag)
{
    char vars[8][128];
    int nv = fb_rcvars(clean, vars, 8);
    if (nv < 0) {
        EngResult e = result_error("eng_service: FreeBSD 服务不存在（service rcvar 失败且无 rc.d 脚本）");
        fill_diag(diag, &e);
        return -1;
    }
    for (int i = 0; i < nv; i++) {
        char kv[192];
        snprintf(kv, sizeof(kv), "%.120s=NO", vars[i]);
        const char *a1[] = {"sysrc", kv, NULL};
        if (fb_step(a1, diag, 0) != 0) return -1;
    }
    /* 服务可能未运行：stop 的非零 rc 可容忍，仅 exec 层错误算失败 */
    const char *a2[] = {"service", clean, "stop", NULL};
    return fb_step(a2, diag, 1);
}

static int eng_service_freebsd(EngSvcOp op, const char *unit, EngResult *diag)
{
    if (!unit || !*unit) {
        EngResult e = result_error("eng_service: empty unit");
        fill_diag(diag, &e);
        return -1;
    }
    char clean[128];
    bsd_clean_unit(unit, clean, sizeof(clean));
    switch (op) {
    case ENGSVC_DISABLE:
        return fb_disable_steps(clean, diag);
    case ENGSVC_MASK: {
        if (fb_disable_steps(clean, diag) != 0) return -1;
        if (diag) { /* 成功置空的常规约定在此让位：降级必须留痕 */
            diag->rc = 0;
            diag->out = xstrdup("");
            diag->err = xstrdup("MASK 降级：FreeBSD 无 mask 语义，已按 sysrc 禁用 + service stop 执行");
        }
        return 0;
    }
    case ENGSVC_STOP: {
        const char *a1[] = {"service", clean, "stop", NULL};
        EngResult r = eng_shell_argv(a1);
        if (r.rc == 0) { eng_result_free(&r); return 0; }
        if (r.rc < 0) { fill_diag(diag, &r); return -1; }
        /* 未启用服务 stop 会失败：onestop 强制停一次 */
        const char *a2[] = {"service", clean, "onestop", NULL};
        EngResult r2 = eng_shell_argv(a2);
        if (r2.rc == 0) { eng_result_free(&r); eng_result_free(&r2); return 0; }
        eng_result_free(&r2);
        fill_diag(diag, &r);
        return -1;
    }
    case ENGSVC_START: { /* 仅供失败后逆向恢复服务状态 */
        const char *a1[] = {"service", clean, "start", NULL};
        return fb_step(a1, diag, 0);
    }
    case ENGSVC_ENABLE: { /* 仅供失败后逆向恢复服务状态 */
        char vars[8][128], kv[192];
        if (fb_rcvars(clean, vars, 8) < 0) {
            EngResult e = result_error("eng_service: FreeBSD 服务不存在");
            fill_diag(diag, &e);
            return -1;
        }
        snprintf(kv, sizeof(kv), "%.120s=YES", vars[0]);
        const char *a1[] = {"sysrc", kv, NULL};
        return fb_step(a1, diag, 0);
    }
    case ENGSVC_UNMASK: { /* 仅供失败后逆向恢复服务状态：MASK 降级为 disable+stop，
                             * 其逆向 UNMASK 对应降级为 enable（不拉起服务）。 */
        char vars[8][128], kv[192];
        if (fb_rcvars(clean, vars, 8) < 0) {
            EngResult e = result_error("eng_service: FreeBSD 服务不存在");
            fill_diag(diag, &e);
            return -1;
        }
        snprintf(kv, sizeof(kv), "%.120s=YES", vars[0]);
        const char *a1[] = {"sysrc", kv, NULL};
        if (fb_step(a1, diag, 0) != 0) return -1;
        if (diag) {
            diag->rc = 0;
            diag->out = xstrdup("");
            diag->err = xstrdup("UNMASK 降级：FreeBSD 无 mask 语义，已按 sysrc 启用执行（未拉起服务）");
        }
        return 0;
    }
    case ENGSVC_RELOAD: {
        /* deep17 P2-5：未运行不拉起；运行中只 reload 不 restart。 */
        const char *ast[] = {"service", clean, "status", NULL};
        if (fb_step(ast, NULL, 0) != 0) {
            if (diag) {
                diag->rc = 0; diag->out = xstrdup("");
                diag->err = xstrdup("RELOAD：服务未运行，未 reload/未拉起（配置已落盘）");
            }
            return 0;
        }
        const char *a1[] = {"service", clean, "reload", NULL};
        return fb_step(a1, diag, 0);
    }
    case ENGSVC_KILL: {
        EngResult e = result_error("eng_service: FreeBSD 无 cgroup 范围 kill 语义，KILL 不支持（请用 STOP）");
        fill_diag(diag, &e);
        return -1;
    }
    case ENGSVC_IS_ENABLED: {
        char vars[8][128];
        int nv = fb_rcvars(clean, vars, 8);
        if (nv < 0) {
            EngResult e = result_error("eng_service: FreeBSD 服务不存在（service rcvar 失败且无 rc.d 脚本）");
            fill_diag(diag, &e);
            return -1;
        }
        for (int i = 0; i < nv; i++) {
            const char *a[] = {"sysrc", "-n", vars[i], NULL};
            EngResult r = eng_shell_argv(a);
            if (r.rc < 0) { fill_diag(diag, &r); return -1; }
            int enabled = 0;
            if (r.rc == 0 && r.out) {
                int b;
                enabled = ccs_parse_bool(trim(r.out), &b) && b == 1;
            }
            eng_result_free(&r);
            if (enabled) return 0;
        }
        return 1;
    }
    case ENGSVC_IS_MASKED:
        return 1; /* FreeBSD 无 mask 语义：恒未 masked */
    case ENGSVC_IS_ACTIVE: {
        const char *a[] = {"service", clean, "status", NULL};
        EngResult r = eng_shell_argv(a);
        if (r.rc < 0) { fill_diag(diag, &r); return -1; }
        int active = r.rc == 0;
        eng_result_free(&r);
        if (active) return 0;
        char vars[8][128];
        if (fb_rcvars(clean, vars, 8) < 0) {
            EngResult e = result_error("eng_service: FreeBSD 服务不存在");
            fill_diag(diag, &e);
            return -1;
        }
        return 1;
    }
    default: {
        EngResult e = result_error("eng_service: unknown op");
        fill_diag(diag, &e);
        return -1;
    }
    }
}


/* OpenBSD 分派（设计 §5）：rcctl(8)，全部 argv 直传。
 * IS_ENABLED 用 rcctl get <unit> status（on/off）；IS_ACTIVE 用
 * rcctl check 的 rc；MASK 同 FreeBSD 定死降级（disable+stop+diag 注明）；
 * KILL 无等价语义，返回负值注明。 */
/* OpenBSD 服务存在性（C-P1-4）：rcctl ls all 精确匹配，失败回退
 * /etc/rc.d 脚本存在性。不存在与已禁用必须区分。 */
static int ob_exists(const char *clean)
{
    const char *a[] = {"rcctl", "ls", "all", NULL};
    EngResult r = eng_shell_argv(a);
    int found = 0, listed = 0;
    if (r.rc == 0 && r.out) {
        listed = 1;
        char *copy = xstrdup(r.out);
        char *save = NULL;
        for (char *tok = strtok_r(copy, " \t\r\n", &save); tok;
             tok = strtok_r(NULL, " \t\r\n", &save))
            if (strcmp(tok, clean) == 0) found = 1;
        free(copy);
    }
    eng_result_free(&r);
    if (listed) return found;
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "/etc/rc.d/%s", clean);
    return eng_exists(p);
}

static int ob_step(const char *verb, const char *clean, EngResult *diag, int tolerate_rc)
{
    const char *a[] = {"rcctl", verb, clean, NULL};
    EngResult r = eng_shell_argv(a);
    if (r.rc < 0) { fill_diag(diag, &r); return -1; }
    if (r.rc == 0 || tolerate_rc) { eng_result_free(&r); return 0; }
    fill_diag(diag, &r);
    return -1;
}

static int eng_service_openbsd(EngSvcOp op, const char *unit, EngResult *diag)
{
    if (!unit || !*unit) {
        EngResult e = result_error("eng_service: empty unit");
        fill_diag(diag, &e);
        return -1;
    }
    char clean[128];
    bsd_clean_unit(unit, clean, sizeof(clean));
    switch (op) {
    case ENGSVC_DISABLE:
        return ob_step("disable", clean, diag, 0);
    case ENGSVC_STOP:
        return ob_step("stop", clean, diag, 0);
    case ENGSVC_START: /* 仅供失败后逆向恢复服务状态 */
        return ob_step("start", clean, diag, 0);
    case ENGSVC_ENABLE: /* 仅供失败后逆向恢复服务状态 */
        return ob_step("enable", clean, diag, 0);
    case ENGSVC_UNMASK: { /* 仅供失败后逆向恢复服务状态：MASK 降级为 disable+stop，
                             * 其逆向 UNMASK 对应降级为 enable（不拉起服务）。 */
        if (ob_step("enable", clean, diag, 0) != 0) return -1;
        if (diag) {
            diag->rc = 0;
            diag->out = xstrdup("");
            diag->err = xstrdup("UNMASK 降级：OpenBSD 无 mask 语义，已按 rcctl enable 执行（未拉起服务）");
        }
        return 0;
    }
    case ENGSVC_MASK: {
        if (ob_step("disable", clean, diag, 0) != 0) return -1;
        (void)ob_step("stop", clean, NULL, 1); /* 未运行可容忍 */
        if (diag) {
            diag->rc = 0;
            diag->out = xstrdup("");
            diag->err = xstrdup("MASK 降级：OpenBSD 无 mask 语义，已按 rcctl disable + stop 执行");
        }
        return 0;
    }
    case ENGSVC_RELOAD: {
        /* deep17 P2-5：未运行不拉起；运行中只 reload 不 restart。 */
        if (ob_step("check", clean, NULL, 0) != 0) {
            if (diag) {
                diag->rc = 0; diag->out = xstrdup("");
                diag->err = xstrdup("RELOAD：服务未运行，未 reload/未拉起（配置已落盘）");
            }
            return 0;
        }
        return ob_step("reload", clean, diag, 0);
    }
    case ENGSVC_KILL: {
        EngResult e = result_error("eng_service: OpenBSD 无 cgroup 范围 kill 语义，KILL 不支持（请用 STOP）");
        fill_diag(diag, &e);
        return -1;
    }
    case ENGSVC_IS_ENABLED: {
        if (!ob_exists(clean)) {
            EngResult e = result_error("eng_service: OpenBSD 服务不存在（rcctl ls all 无此服务）");
            fill_diag(diag, &e);
            return -1;
        }
        const char *a[] = {"rcctl", "get", clean, "status", NULL};
        EngResult r = eng_shell_argv(a);
        if (r.rc < 0) { fill_diag(diag, &r); return -1; }
        int enabled = 0;
        if (r.rc == 0 && r.out) { int b; enabled = ccs_parse_bool(trim(r.out), &b) && b == 1; }
        eng_result_free(&r);
        return enabled ? 0 : 1;
    }
    case ENGSVC_IS_MASKED:
        return 1; /* OpenBSD 无 mask 语义：恒未 masked */
    case ENGSVC_IS_ACTIVE: {
        if (!ob_exists(clean)) {
            EngResult e = result_error("eng_service: OpenBSD 服务不存在（rcctl ls all 无此服务）");
            fill_diag(diag, &e);
            return -1;
        }
        const char *a[] = {"rcctl", "check", clean, NULL};
        EngResult r = eng_shell_argv(a);
        if (r.rc < 0) { fill_diag(diag, &r); return -1; }
        int active = r.rc == 0;
        eng_result_free(&r);
        return active ? 0 : 1;
    }
    default: {
        EngResult e = result_error("eng_service: unknown op");
        fill_diag(diag, &e);
        return -1;
    }
    }
}

/* v2 §3.2：systemctl is-enabled 按 stdout 状态词白名单判定。
 * 启用词元：enabled/enabled-runtime/alias/generated/transient；
 * 禁用/非启用词元：disabled/static/indirect/not-found 与 masked* 前缀族。
 * 返回 0=启用，1=非启用/不存在，-1=白名单外（调用方按错误/不可判定处理）。 */
int eng_systemd_unitfile_state(const char *word)
{
    if (!word) return -1;
    while (*word == ' ' || *word == '\t' || *word == '\r' ||
           *word == '\n') word++;
    size_t n = strlen(word);
    while (n > 0 && (word[n - 1] == ' ' || word[n - 1] == '\t' ||
                     word[n - 1] == '\r' || word[n - 1] == '\n'))
        n--;
    if (n == 0 || n >= 64) return -1;
    char tok[64];
    memcpy(tok, word, n); tok[n] = '\0';
    /* deep40 B-P1-2: runtime-only enablement/masking is
     * NOT persistent convergence (vanishes at reboot);
     * masked-runtime is not persistent masking */
    static const char *const en1[] = {
        "enabled", "alias", "generated", "linked", NULL};
    static const char *const en2[] = {"static", "indirect", NULL};
    static const char *const en0[] = {
        "disabled", "transient", NULL};
    /* deep50 A-P1-2: enabled-runtime/linked-runtime
     * distinct state 5 - runtime-only enablement is
     * neither persistent enabled (1) nor disabled (0);
     * deny-side must fail it, required-side must not
     * pass it as persistent */
    if (strcasecmp(tok, "enabled-runtime") == 0 ||
        strcasecmp(tok, "linked-runtime") == 0) return 5;
    /* deep48 B-P2: masked-runtime distinct state 4 -
     * keepalive must unmask --runtime or MANUAL, and
     * deny-side must not treat it as persistent mask */
    if (strcasecmp(tok, "masked-runtime") == 0) return 4;
    for (int i = 0; en1[i]; i++)
        if (strcasecmp(tok, en1[i]) == 0) return 1;
    for (int i = 0; en2[i]; i++)
        if (strcasecmp(tok, en2[i]) == 0) return 2;
    if (strcasecmp(tok, "masked") == 0) return 3;
    for (int i = 0; en0[i]; i++)
        if (strcasecmp(tok, en0[i]) == 0) return 0;
    return -1;
}
int eng_systemd_active_state(const char *word)
{
    if (!word) return -1;
    while (*word == ' ' || *word == '\t' || *word == '\r' ||
           *word == '\n') word++;
    size_t n = strlen(word);
    while (n > 0 && (word[n - 1] == ' ' || word[n - 1] == '\t' ||
                     word[n - 1] == '\r' || word[n - 1] == '\n'))
        n--;
    if (n == 0 || n >= 64) return -1;
    char tok[64];
    memcpy(tok, word, n); tok[n] = '\0';
    if (strcasecmp(tok, "active") == 0) return 1;
    static const char *const no[] = {
        "inactive", "failed", "activating", "deactivating",
        "reloading", NULL};
    for (int i = 0; no[i]; i++)
        if (strcasecmp(tok, no[i]) == 0) return 0;
    return -1;
}
static int systemd_enabled_classify(const char *out)
{
    int st = eng_systemd_unitfile_state(out);
    if (st == 1) return 0;
    if (st >= 0) return 1;
    /* not-found/bad: unit missing/broken, not enabled */
    while (*out == ' ' || *out == '\t' || *out == '\r' ||
           *out == '\n') out++;
    if (strncasecmp(out, "not-found", 9) == 0 ||
        strncasecmp(out, "bad", 3) == 0)
        return 1;
    return -1;
}

/* B-P2-4：is-enabled 状态词是否 masked 族：1=masked，0=已知非
 * masked，-1=白名单外不可判定。 */
static int systemd_masked_classify(const char *out)
{
    int st = eng_systemd_unitfile_state(out);
    if (st == 3) return 1;
    if (st >= 0) return 0;
    return systemd_enabled_classify(out) >= 0 ? 0 : -1;
}

int eng_service(EngSvcOp op, const char *unit, EngResult *diag)
{
    if (diag) { diag->rc = 0; diag->out = NULL; diag->err = NULL; }
    const struct eng_platform *p = eng_probe();
    /* 运行时 OS 分派（C-P1-6）：APE 无 BSD 编译宏也走 BSD 路；
     * NetBSD 无 engine 服务分派，明确返回负值由 vendor 回退解析
     * rc.conf（fix 落盘禁用），不冒充 systemd 语义。 */
    if (p->os == OS_FREEBSD) return eng_service_freebsd(op, unit, diag);
    if (p->os == OS_OPENBSD) return eng_service_openbsd(op, unit, diag);
    if (p->os == OS_NETBSD) {
        EngResult e = result_error("eng_service: NetBSD 无 engine 服务分派（vendor 回退 rc.conf 解析）");
        fill_diag(diag, &e);
        return -1;
    }
    if (p->svc != SVC_SYSTEMD) {
        EngResult e = result_error("eng_service: 当前环境无 systemd（SVC_NONE），不支持服务操作");
        fill_diag(diag, &e);
        return -1;
    }
    if (op == ENGSVC_RELOAD) {
        /* deep17 P2-5：只 reload。未运行无操作成功（旧
         * reload-or-restart 语义会把已停 sshd 拉起）；不支持
         * reload 的单元失败返回，不静默 restart。 */
        const char *iav[] = {"systemctl", "is-active", "--quiet", "--", unit, NULL};
        EngResult ia = eng_shell_argv_long(iav, NULL, 15);
        int active = ia.rc == 0;
        eng_result_free(&ia);
        if (!active) {
            if (diag) {
                diag->rc = 0; diag->out = xstrdup("");
                diag->err = xstrdup("RELOAD：服务未运行，未 reload/未拉起（配置已落盘）");
            }
            return 0;
        }
        const char *rav[] = {"systemctl", "reload", "--", unit, NULL};
        /* deep13 B + deep18 B 超时分级：start/stop/reload 180
         * 秒（squid stop 可达一分钟），enable/disable/mask 60，
         * 查询 15——旧全部变更 300 秒，deny 清单逐个卡死可拖
         * 整轮数十分钟。 */
        EngResult rr = eng_shell_argv_long(rav, NULL, 180);
        if (rr.rc == 0) { eng_result_free(&rr); return 0; }
        fill_diag(diag, &rr);
        return -1;
    }
    const char *verb = NULL;
    int query = 0;
    switch (op) {
    case ENGSVC_DISABLE:   verb = "disable"; break;
    case ENGSVC_MASK:      verb = "mask"; break;
    case ENGSVC_STOP:      verb = "stop"; break;
    case ENGSVC_KILL:      verb = "kill"; break; /* cgroup 范围语义，不 pkill 全机（P1-5） */
    case ENGSVC_START:     verb = "start"; break;  /* 仅供失败后逆向恢复服务状态 */
    case ENGSVC_ENABLE:    verb = "enable"; break; /* 仅供失败后逆向恢复服务状态 */
    case ENGSVC_UNMASK:    verb = "unmask"; break; /* 仅供失败后逆向恢复服务状态 */
    case ENGSVC_IS_ACTIVE: verb = "is-active"; query = 1; break;
    case ENGSVC_IS_ENABLED: verb = "is-enabled"; query = 1; break;
    case ENGSVC_IS_MASKED: verb = "is-enabled"; query = 1; break;
    default: {
        EngResult e = result_error("eng_service: unknown op");
        fill_diag(diag, &e);
        return -1;
    }
    }
    const char *argv[5];
    argv[0] = "systemctl";
    argv[1] = verb;
    argv[2] = "--";
    argv[3] = unit;
    argv[4] = NULL;
    int svc_to = query ? 15
                 : (op == ENGSVC_START || op == ENGSVC_STOP ||
                    op == ENGSVC_KILL) ? 180 : 60;
    EngResult r = eng_shell_argv_long(argv, NULL, svc_to);
    if (r.rc < 0) { fill_diag(diag, &r); return -1; }
    if (query) {
        if (op == ENGSVC_IS_ENABLED && r.out && *trim(r.out)) {
            int cls = systemd_enabled_classify(r.out);
            if (cls >= 0) { eng_result_free(&r); return cls; }
            fill_diag(diag, &r);
            return -1;
        }
        if (op == ENGSVC_IS_MASKED) {
            /* deep38 B-P2-1：真实 is-enabled 恒打印状态词；
             * 空输出 rc=0 不是 masked 证据（桩/异常输出），
             * 不得误判 masked 使 deny fix 只 stop 不 disable */
            if (!r.out || !*trim(r.out)) {
                eng_result_free(&r);
                return 1;
            }
            int m = systemd_masked_classify(r.out);
            if (m >= 0) { eng_result_free(&r); return m ? 0 : 1; }
            fill_diag(diag, &r);
            return -1;
        }
        if (r.rc == 0) { eng_result_free(&r); return 0; }
        /* is-active 未运行 rc=3 / is-enabled disabled rc=1：为"假"；
         * v253+ 不存在单元 rc=4 不再粗判为假，按错误/不可判定上报。 */
        if (r.rc == 3 || r.rc == 1) { eng_result_free(&r); return 1; }
        fill_diag(diag, &r);
        return -1;
    }
    if (r.rc == 0) { eng_result_free(&r); return 0; }
    fill_diag(diag, &r);
    return -1;
}

/* ---- 防火墙语义（ufw / firewalld / nft 按 eng_probe 分派） ---- */
static int fw_run_argv(const char **argv)
{
    EngResult r = eng_shell_argv((const char **)argv);
    int ok = r.rc == 0;
    eng_result_free(&r);
    return ok ? 0 : -1;
}

/* 把 rule 按空白切分为 token 向量（返回的 copy 由调用方 free） */
static char *fw_split_tokens(const char *rule, struct strvec *toks)
{
    char *copy = xstrdup(rule);
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save))
        sv_push_dup(toks, tok);
    return copy;
}

static int fw_ufw(EngFwOp op, const char *rule)
{
    if (op == ENGFW_STATUS) {
        const char *argv[] = {"ufw", "status", NULL};
        EngResult r = eng_shell_argv(argv);
        if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
        /* 行首锚定 Status: active，子串/本地化不误判（A-P2-10） */
        int active = 0, has_status = 0;
        for (const char *p = r.out; *p; ) {
            if (strncmp(p, "Status:", 7) == 0) {
                has_status = 1;
                const char *v = p + 7;
                while (*v == ' ' || *v == '\t') v++;
                if (strncmp(v, "active", 6) == 0 &&
                    (v[6] == '\0' || v[6] == '\n' || v[6] == '\r' ||
                     v[6] == ' ' || v[6] == '\t')) active = 1;
            }
            const char *nl = strchr(p, '\n');
            if (!nl) break;
            p = nl + 1;
        }
        eng_result_free(&r);
        if (!has_status) return -1;
        return active ? 0 : 1;
    }
    if (op == ENGFW_ENABLE) {
        const char *argv[] = {"ufw", "--force", "enable", NULL};
        EngResult r = eng_shell_argv(argv);
        int ok = r.rc == 0;
        eng_result_free(&r);
        return ok ? 0 : -1;
    }
    /* ADD / DEL：rule 为 ufw 原生规则串（如 "allow 22/tcp"），按空白切分为 argv */
    if (!rule || !*rule) return -1;
    char *copy = xstrdup(rule);
    struct strvec toks = {0};
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save))
        sv_push_dup(&toks, tok);
    free(copy);
    if (toks.n == 0) { sv_free(&toks); return -1; }
    const char **argv = xmalloc((toks.n + 3) * sizeof(char *));
    size_t ai = 0;
    argv[ai++] = "ufw";
    if (op == ENGFW_DEL) argv[ai++] = "delete";
    for (size_t i = 0; i < toks.n; i++) argv[ai++] = toks.v[i];
    argv[ai] = NULL;
    EngResult r = eng_shell_argv(argv);
    int ok = r.rc == 0;
    eng_result_free(&r);
    free(argv);
    sv_free(&toks);
    return ok ? 0 : -1;
}

/* firewalld：firewall-cmd argv 直传，最小语义映射（--permanent 持久化，
 * 生效由后续 --reload/重启保证，本函数只做单条永久规则变更）：
 *   "allow 22/tcp"        → --add-port=22/tcp（DEL → --remove-port）
 *   "allow ssh"           → --add-service=ssh（DEL → --remove-service）
 *   "allow service ssh"   → 同上
 *   "deny 22/tcp"         → rich rule drop（--add-rich-rule=rule ... drop）
 *   "rich rule ..." / "rule ..." → --add-rich-rule=<rule ... 原文>（单 argv 元素）
 * 无法映射的 rule 返回负值并在 stderr 注明原因，绝不猜测执行。 */
static int fw_valid_port_proto(const char *target, char *port, size_t psz,
                               char *proto, size_t tsz)
{
    const char *slash = strchr(target, '/');
    if (!slash || slash == target || !slash[1]) return 0;
    size_t pl = (size_t)(slash - target);
    if (pl >= psz) return 0;
    for (size_t i = 0; i < pl; i++)
        if (!isdigit((unsigned char)target[i]) && target[i] != '-') return 0;
    memcpy(port, target, pl);
    port[pl] = '\0';
    snprintf(proto, tsz, "%s", slash + 1);
    return strcmp(proto, "tcp") == 0 || strcmp(proto, "udp") == 0 ||
           strcmp(proto, "sctp") == 0 || strcmp(proto, "dccp") == 0;
}

static int fw_valid_service_name(const char *s)
{
    if (!*s) return 0;
    for (const char *p = s; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.') return 0;
    return 1;
}

static int fw_firewalld(EngFwOp op, const char *rule)
{
    if (op == ENGFW_STATUS) {
        const char *argv[] = {"firewall-cmd", "--state", NULL};
        EngResult r = eng_shell_argv(argv);
        if (r.rc < 0) { eng_result_free(&r); return -1; }
        int running = r.rc == 0;
        eng_result_free(&r);
        return running ? 0 : 1;
    }
    if (op == ENGFW_ENABLE) {
        const char *argv[] = {"systemctl", "enable", "--now", "firewalld.service", NULL};
        return fw_run_argv(argv);
    }
    if (!rule || !*rule) return -1;
    const char *verb = op == ENGFW_ADD ? "--add" : op == ENGFW_DEL ? "--remove" : NULL;
    if (!verb) return -1;

    struct strvec toks = {0};
    char *copy = fw_split_tokens(rule, &toks);
    int rc = -1;
    char *arg = NULL;
    if (toks.n == 0) goto out;
    /* rich rule 原生串：首 token 为 rich/rule 时，其余原文作单个 rich-rule 参数 */
    if (strcmp(toks.v[0], "rich") == 0 || strcmp(toks.v[0], "rule") == 0) {
        const char *rest = rule;
        while (*rest == ' ' || *rest == '\t') rest++;
        if (strncmp(rest, "rich", 4) == 0 && (rest[4] == ' ' || rest[4] == '\t')) {
            rest += 4;
            while (*rest == ' ' || *rest == '\t') rest++;
        }
        if (strncmp(rest, "rule", 4) != 0) {
            fprintf(stderr, "eng_fw_rule: firewalld 无法映射规则（rich 串须以 rule 开头）：%s\n", rule);
            goto out;
        }
        arg = str_fmt("%s-rich-rule=%s", verb, rest);
    } else {
        size_t idx = 0;
        int is_deny = 0;
        if (strcmp(toks.v[0], "allow") == 0 || strcmp(toks.v[0], "deny") == 0) {
            is_deny = strcmp(toks.v[0], "deny") == 0;
            idx = 1;
        }
        const char *target = NULL;
        int is_service_kw = 0;
        if (toks.n - idx == 1) {
            target = toks.v[idx];
        } else if (toks.n - idx == 2 && strcmp(toks.v[idx], "service") == 0) {
            target = toks.v[idx + 1];
            is_service_kw = 1;
        }
        if (!target) {
            fprintf(stderr, "eng_fw_rule: firewalld 无法映射规则（形态不支持）：%s\n", rule);
            goto out;
        }
        if (!is_service_kw && strchr(target, '/')) {
            char port[32], proto[16];
            if (!fw_valid_port_proto(target, port, sizeof(port), proto, sizeof(proto))) {
                fprintf(stderr, "eng_fw_rule: firewalld 无法映射规则（端口/协议非法）：%s\n", rule);
                goto out;
            }
            if (is_deny)
                arg = str_fmt("%s-rich-rule=rule family=\"ipv4\" port port=\"%s\" protocol=\"%s\" drop",
                              verb, port, proto);
            else
                arg = str_fmt("%s-port=%s", verb, target);
        } else if (fw_valid_service_name(target)) {
            if (is_deny)
                arg = str_fmt("%s-rich-rule=rule family=\"ipv4\" service name=\"%s\" drop",
                              verb, target);
            else
                arg = str_fmt("%s-service=%s", verb, target);
        } else {
            fprintf(stderr, "eng_fw_rule: firewalld 无法映射规则（目标非法）：%s\n", rule);
            goto out;
        }
    }
    {
        const char *argv[4];
        argv[0] = "firewall-cmd";
        argv[1] = "--permanent";
        argv[2] = arg;
        argv[3] = NULL;
        rc = fw_run_argv(argv);
    }
out:
    free(arg);
    sv_free(&toks);
    free(copy);
    return rc;
}

/* nft：rule 为 nft 原生片段（如 "inet filter input tcp dport 22 accept"），
 * 透传切分为 argv：nft add|delete rule <片段 tokens...>。
 * 片段首 token 若已是 "rule" 则不再重复添加。nft 无守护进程，
 * ENGFW_ENABLE 无意义返回负值；STATUS 以 list ruleset 可执行为准。 */
static int fw_nft(EngFwOp op, const char *rule)
{
    if (op == ENGFW_STATUS) {
        const char *argv[] = {"nft", "list", "ruleset", NULL};
        EngResult r = eng_shell_argv(argv);
        if (r.rc < 0) { eng_result_free(&r); return -1; }
        int ok = r.rc == 0;
        eng_result_free(&r);
        return ok ? 0 : 1;
    }
    if (op == ENGFW_ENABLE) {
        fprintf(stderr, "eng_fw_rule: nft 无启用概念（规则即时生效），ENGFW_ENABLE 不支持\n");
        return -1;
    }
    if (!rule || !*rule) return -1;
    if (op != ENGFW_ADD && op != ENGFW_DEL) return -1;
    struct strvec toks = {0};
    char *copy = fw_split_tokens(rule, &toks);
    size_t start = (toks.n > 0 && strcmp(toks.v[0], "rule") == 0) ? 1 : 0;
    int rc = -1;
    if (toks.n > start) {
        const char **argv = xmalloc((toks.n - start + 4) * sizeof(char *));
        size_t ai = 0;
        argv[ai++] = "nft";
        argv[ai++] = op == ENGFW_ADD ? "add" : "delete";
        argv[ai++] = "rule";
        for (size_t i = start; i < toks.n; i++) argv[ai++] = toks.v[i];
        argv[ai] = NULL;
        rc = fw_run_argv(argv);
        free(argv);
    }
    sv_free(&toks);
    free(copy);
    return rc;
}

int eng_fw_rule(EngFwOp op, const char *rule)
{
    if (eng_probe()->os == OS_FREEBSD || eng_probe()->os == OS_OPENBSD) {
    /* pf 分派（M3 定死）：仅 STATUS/ENABLE 经 pfctl 实现；
     * ADD/DEL 的规则载荷抽象（统一格式 vs 平台原生串）尚未定案，
     * 返回负值如实降级，绝不把 pf 原生串当 ufw 串透传。见 docs/bsd.md。 */
    (void)rule;
    switch (op) {
    case ENGFW_STATUS: {
        const char *argv[] = {"pfctl", "-s", "info", NULL};
        EngResult r = eng_shell_argv(argv);
        if (r.rc < 0) { eng_result_free(&r); return -1; }
        int enabled = r.out && strstr(r.out, "Status: Enabled") != NULL;
        eng_result_free(&r);
        return enabled ? 0 : 1;
    }
    case ENGFW_ENABLE: {
        const char *argv[] = {"pfctl", "-e", NULL};
        EngResult r = eng_shell_argv(argv);
        if (r.rc < 0) { eng_result_free(&r); return -1; }
        int ok = r.rc == 0 ||
                 (r.err && strstr(r.err, "already enabled") != NULL) ||
                 (r.out && strstr(r.out, "already enabled") != NULL);
        eng_result_free(&r);
        return ok ? 0 : -1;
    }
    case ENGFW_ADD:
    case ENGFW_DEL:
        return -1; /* pf 规则载荷抽象未定：M3 仅支持状态/启用 */
    default:
        return -1;
    }
    }
    const struct eng_platform *p = eng_probe();
    switch (p->fw) {
    case FW_UFW:       return fw_ufw(op, rule);
    case FW_FIREWALLD: return fw_firewalld(op, rule);
    case FW_NFT:       return fw_nft(op, rule);
    case FW_NONE:
    case FW_PF:
    default:
        return -1; /* 无防火墙工具（或 pf 未实现）：不支持，绝不盲目执行 */
    }
}

/* ---- 包安装 ---- */
/* deep20 P2-9：装包失败 stderr 摘要（守卫回调 reason 带回，
 * 旧版 EngResult 直接 free，现场定位只能靠复扫+手工复现）。 */
static char g_pkg_install_err[512];
const char *eng_pkg_install_last_error(void) { return g_pkg_install_err; }
/* deep39 B-P1-7：engine 层整轮 deadline（txn 转发武装） */
static long g_eng_deadline_end = 0;
void eng_set_round_deadline_end(long epoch_secs)
{ g_eng_deadline_end = epoch_secs; }
int eng_round_deadline_is_set(void) { return g_eng_deadline_end > 0; }
long eng_round_deadline_remaining(void)
{
    if (g_eng_deadline_end <= 0) return -1;
    return g_eng_deadline_end - (long)time(NULL);
}
/* 超时按剩余封顶：update 类软下限 30 秒，install 变更段
 * 软下限 900 秒（不在 maintainer script 中途强杀）。 */
static int eng_deadline_capped(int base, int floor_to)
{
    if (!eng_round_deadline_is_set()) return base;
    long rem = eng_round_deadline_remaining();
    long to = rem < base ? rem : base;
    if (to < floor_to) to = floor_to;
    return (int)to;
}
static void pkg_install_err_capture(const char *err)
{
    g_pkg_install_err[0] = '\0';
    if (!err || !*err) return;
    /* 优先末个 E: 行（apt 的结论行），否则首个非空行 */
    const char *pick = NULL;
    for (const char *p = err; *p; p++) {
        if ((p == err || p[-1] == '\n') && p[0] == 'E' && p[1] == ':')
            pick = p;
    }
    if (!pick) {
        pick = err;
        while (*pick == '\n' || *pick == '\r') pick++;
    }
    size_t len = strcspn(pick, "\r\n");
    if (len >= sizeof(g_pkg_install_err))
        len = sizeof(g_pkg_install_err) - 1;
    memcpy(g_pkg_install_err, pick, len);
    g_pkg_install_err[len] = '\0';
}

/* deep41 B-P2: shared apt lists freshness. Per-source:
 * every parsed source host needs a lists file for that
 * host <1h old; config newer than lists (sources,
 * preferences, apt.conf.d) makes lists dirty. Sandbox
 * root prefix honoured. No parseable source falls back
 * to global newest. */
static void apt_root_path(char *out, size_t outsz,
                          const char *abs)
{
    const char *root = ccs_audit_root();
    snprintf(out, outsz, "%s%s", root ? root : "", abs);
}
/* deep42 B-P1-4: host must match at a filename boundary
 * (start or '_' before, '_' or end after); substring match
 * let evil-deb.debian.org / deb.debian.org.evil lists fake
 * freshness for deb.debian.org. */
static int apt_name_host_match(const char *name,
                               const char *host)
{
    size_t hl = strlen(host);
    for (const char *p = name; (p = strstr(p, host)) != NULL;
         p++) {
        int before_ok = p == name || p[-1] == '_';
        int after_ok = p[hl] == '\0' || p[hl] == '_' ||
                       p[hl] == ':';
        if (before_ok && after_ok) return 1;
    }
    return 0;
}
static long apt_dir_newest_suite(const char *absdir,
                                 const char *host_substr,
                                 const char *suite,
                                 const char *comp,
                                 const char *arch);
static long apt_dir_newest(const char *absdir,
                           const char *host_substr)
{
    return apt_dir_newest_suite(absdir, host_substr, NULL,
                                NULL, NULL);
}
static long apt_dir_newest_suite(const char *absdir,
                                 const char *host_substr,
                                 const char *suite,
                                 const char *comp,
                                 const char *arch)
{
    char dir[PATH_MAX];
    apt_root_path(dir, sizeof(dir), absdir);
    DIR *d = opendir(dir);
    if (!d) return 0;
    long newest = 0, now = (long)time(NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        /* deep48 B-P1-2: freshness requires _Packages;
         * InRelease/Release alone never proves lists
         * usable nor clears a booked failure */
        if (!strstr(de->d_name, "_Packages"))
            continue;
        if (host_substr &&
            !apt_name_host_match(de->d_name, host_substr))
            continue;
        if (suite && *suite) {
            /* deep47 B-P2-2: _dists_<suite>_ boundary -
             * bookworm must not match bookworm-updates */
            char pat[192];
            if (comp && *comp)
                snprintf(pat, sizeof(pat),
                         "_dists_%s_%s_binary-", suite, comp);
            else
                snprintf(pat, sizeof(pat), "_dists_%s_",
                         suite);
            if (!strstr(de->d_name, pat)) continue;
            /* deep49 B-P2-1: component/arch dimension -
             * main fresh must not mask contrib missing */
            if (arch && *arch) {
                char apat[96];
                snprintf(apat, sizeof(apat),
                         "_binary-%s_Packages", arch);
                if (!strstr(de->d_name, apat)) continue;
            }
        }
        char lp[PATH_MAX];
        snprintf(lp, sizeof(lp), "%.3800s/%.200s", dir, de->d_name);
        struct stat lst;
        if (stat(lp, &lst) == 0 &&
            (long)lst.st_mtime <= now &&
            (long)lst.st_mtime > newest)
            newest = (long)lst.st_mtime;
    }
    closedir(d);
    return newest;
}
static long apt_config_newest(void)
{
    static const char *const files[] = {
        "/etc/apt/sources.list", "/etc/apt/preferences",
        "/etc/apt/apt.conf", NULL
    };
    static const char *const dirs[] = {
        "/etc/apt/sources.list.d", "/etc/apt/preferences.d",
        "/etc/apt/apt.conf.d", NULL
    };
    long newest = 0;
    for (int i = 0; files[i]; i++) {
        char p[PATH_MAX];
        apt_root_path(p, sizeof(p), files[i]);
        struct stat st;
        if (stat(p, &st) == 0 && (long)st.st_mtime > newest)
            newest = (long)st.st_mtime;
    }
    for (int i = 0; dirs[i]; i++) {
        char dir[PATH_MAX];
        apt_root_path(dir, sizeof(dir), dirs[i]);
        DIR *d = opendir(dir);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%.3800s/%.200s", dir, de->d_name);
            struct stat st;
            if (stat(p, &st) == 0 &&
                (long)st.st_mtime > newest)
                newest = (long)st.st_mtime;
        }
        closedir(d);
    }
    return newest;
}
/* deep47 B-P2-2: freshness per (host, suite, source
 * file): one fresh suite must not mask a stale/missing
 * sibling, and a source edit must invalidate only via
 * its own lists. file:/cdrom: entries never prove
 * fresh (content can change without config mtime). */
struct apt_src_entry {
    char host[256];
    char suite[128];
    char comp[64];  /* deep49 B-P2-1, "" = any */
    char arch[32];  /* deep49 B-P2-1, "" = any */
    long src_mtime;
    int local;
    int flat;
};
static int apt_entry_add(struct apt_src_entry *ents, int *ne,
                         int maxe, const char *host,
                         const char *suite, const char *comp,
                         const char *arch, long mtime,
                         int local)
{
    if (strlen(host) >= 256 || strlen(suite) >= 128 ||
        strlen(comp) >= 64 || strlen(arch) >= 32)
        return 1; /* overflow fail-closed */
    for (int i = 0; i < *ne; i++)
        if (strcmp(ents[i].host, host) == 0 &&
            strcmp(ents[i].suite, suite) == 0 &&
            strcmp(ents[i].comp, comp) == 0 &&
            strcmp(ents[i].arch, arch) == 0 &&
            ents[i].local == local) {
            if (mtime > ents[i].src_mtime)
                ents[i].src_mtime = mtime;
            return 0;
        }
    if (*ne >= maxe) return 1;
    snprintf(ents[*ne].host, 256, "%s", host);
    snprintf(ents[*ne].suite, 128, "%s", suite);
    snprintf(ents[*ne].comp, 64, "%s", comp);
    snprintf(ents[*ne].arch, 32, "%s", arch);
    ents[*ne].src_mtime = mtime;
    ents[*ne].local = local;
    size_t sl = strlen(suite);
    ents[*ne].flat = sl > 0 && suite[sl - 1] == '/';
    (*ne)++;
    return 0;
}
static int apt_uri_host(const char *uri, char *host, size_t hsz,
                        int *local)
{
    *local = 0;
    const char *sch = strstr(uri, "://");
    if (!sch) {
        if (strncmp(uri, "file:", 5) == 0 ||
            strncmp(uri, "cdrom:", 6) == 0) {
            *local = 1;
            snprintf(host, hsz, "local");
            return 1;
        }
        return 0;
    }
    size_t scheme_len = (size_t)(sch - uri);
    if ((scheme_len == 4 && strncmp(uri, "file", 4) == 0) ||
        (scheme_len == 5 && strncmp(uri, "cdrom", 5) == 0)) {
        *local = 1;
        snprintf(host, hsz, "local");
        return 1;
    }
    const char *h = sch + 3;
    const char *at = strchr(h, '@');
    const char *slash = strchr(h, '/');
    if (at && (!slash || at < slash)) h = at + 1;
    /* deep49 B-P2-1: keep host:port (lists filenames
     * carry it); IPv6 literal in brackets keeps the
     * address plus optional :port, no colon truncation */
    if (h[0] == '[') {
        const char *rb = strchr(h, ']');
        if (!rb || rb == h + 1) return -1;
        size_t hl = (size_t)(rb - h - 1);
        size_t pl = 0;
        if (rb[1] == ':')
            pl = strcspn(rb + 1, "/ \t\r\n");
        if (hl + pl >= hsz) return -1;
        memcpy(host, h + 1, hl);
        if (pl) memcpy(host + hl, rb + 1, pl);
        host[hl + pl] = '\0';
        return 1;
    }
    size_t hl = strcspn(h, "/ \t\r\n");
    if (hl == 0 || hl >= hsz) return -1;
    memcpy(host, h, hl);
    host[hl] = '\0';
    return 1;
}
static int apt_collect_entries_file(const char *abs,
                                    struct apt_src_entry *ents,
                                    int *ne, int maxe)
{
    char p[PATH_MAX];
    apt_root_path(p, sizeof(p), abs);
    struct stat st;
    long mtime = stat(p, &st) == 0 ? (long)st.st_mtime : 0;
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    int overflow = 0;
    /* deb822 stanza accumulation (deep49 B-P2-1:
     * Types/Components/Architectures dimensions,
     * field names case-insensitive, Enabled value
     * token case-insensitive) */
    char uris[16][512];
    char suites[16][128];
    char comps[16][64];
    char archs[8][32];
    int nuri = 0, nsuite = 0, ncomp = 0, narch = 0;
    int stanza = 0, enabled = 1, types_seen = 0;
    int types_deb = 0;
    int field = 0; /* 1 URIs 2 Suites 3 Comp 4 Arch 5 Types */
    char line[4096];
    for (;;) {
        char *got = fgets(line, sizeof(line), f);
        if (got && !strchr(line, '\n') && !feof(f))
            overflow = 1; /* overlong line fail-closed */
        int flush = !got;
        char *q = got ? line : (char *)"";
        while (*q == ' ' || *q == '\t') q++;
        int indented = got && (line[0] == ' ' || line[0] == '\t');
        if (got && (*q == '\0' || *q == '\n' || *q == '\r'))
            flush = 1;
        if (flush && stanza) {
            /* Types absent defaults to deb; deb-src-only
             * stanzas never register (no _Packages) */
            if (enabled && (!types_seen || types_deb))
                for (int a = 0; a < nuri; a++)
                    for (int b = 0; b < nsuite; b++)
                        for (int c = 0; c < (ncomp ? ncomp : 1); c++)
                            for (int d = 0;
                                 d < (narch ? narch : 1); d++) {
                                char host[256];
                                int local = 0;
                                int r = apt_uri_host(
                                    uris[a], host,
                                    sizeof(host), &local);
                                if (r < 0) overflow = 1;
                                else if (r > 0 && apt_entry_add(
                                             ents, ne, maxe,
                                             host, suites[b],
                                             ncomp ? comps[c] : "",
                                             narch ? archs[d] : "",
                                             mtime, local))
                                    overflow = 1;
                            }
            nuri = nsuite = ncomp = narch = 0;
            stanza = 0;
            enabled = 1;
            types_seen = types_deb = 0;
            field = 0;
        }
        if (!got) break;
        if (flush) continue;
        if (*q == '#') continue;
        if (indented && field) {
            char *save = NULL;
            for (char *t = strtok_r(q, " \t\r\n", &save); t;
                 t = strtok_r(NULL, " \t\r\n", &save)) {
                if (field == 1 && nuri < 16)
                    snprintf(uris[nuri++], 512, "%s", t);
                else if (field == 2 && nsuite < 16)
                    snprintf(suites[nsuite++], 128, "%s", t);
                else if (field == 3 && ncomp < 16)
                    snprintf(comps[ncomp++], 64, "%s", t);
                else if (field == 4 && narch < 8)
                    snprintf(archs[narch++], 32, "%s", t);
                else if (field == 5) {
                    if (strcasecmp(t, "deb") == 0)
                        types_deb = 1;
                } else overflow = 1;
            }
            continue;
        }
        field = 0;
        /* deb822 field dispatch, case-insensitive */
        {
            static const struct { const char *name; int f; }
                fields[] = {
                {"URIs:", 1}, {"URI:", 1}, {"Suites:", 2},
                {"Suite:", 2}, {"Components:", 3},
                {"Architectures:", 4}, {"Types:", 5},
                {"Enabled:", 6}, {"Signed-By:", 7},
                {NULL, 0}
            };
            int matched = 0;
            for (int fi = 0; fields[fi].name; fi++) {
                size_t fl = strlen(fields[fi].name);
                if (strncasecmp(q, fields[fi].name, fl) != 0)
                    continue;
                matched = 1;
                stanza = 1;
                char *rest = q + fl;
                if (fields[fi].f == 6) {
                    char *save = NULL;
                    char *t = strtok_r(rest, " \t\r\n",
                                       &save);
                    if (t && (strcasecmp(t, "no") == 0 ||
                              strcasecmp(t, "false") == 0 ||
                              strcmp(t, "0") == 0))
                        enabled = 0;
                    break;
                }
                if (fields[fi].f == 7) break;
                field = fields[fi].f;
                if (field == 5) types_seen = 1;
                char *save = NULL;
                for (char *t = strtok_r(rest, " \t\r\n",
                                        &save); t;
                     t = strtok_r(NULL, " \t\r\n", &save)) {
                    if (field == 1 && nuri < 16)
                        snprintf(uris[nuri++], 512, "%s", t);
                    else if (field == 2 && nsuite < 16)
                        snprintf(suites[nsuite++], 128,
                                 "%s", t);
                    else if (field == 3 && ncomp < 16)
                        snprintf(comps[ncomp++], 64, "%s", t);
                    else if (field == 4 && narch < 8)
                        snprintf(archs[narch++], 32, "%s", t);
                    else if (field == 5) {
                        if (strcasecmp(t, "deb") == 0)
                            types_deb = 1;
                    } else overflow = 1;
                }
                break;
            }
            if (matched) continue;
        }
        /* legacy: deb [opts] URI suite comps...;
         * deb-src never registers */
        if (strncmp(q, "deb-src ", 8) == 0 ||
            strncmp(q, "deb-src\t", 8) == 0)
            continue;
        if (strncmp(q, "deb ", 4) == 0 ||
            strncmp(q, "deb\t", 4) == 0) {
            char *save = NULL;
            char *t = strtok_r(q, " \t\r\n", &save); /* deb */
            t = strtok_r(NULL, " \t\r\n", &save);
            char arch_opt[32] = "";
            if (t && t[0] == '[') {
                while (t) {
                    char *ao = strstr(t, "arch=");
                    if (ao) {
                        ao += 5;
                        size_t al = strcspn(ao, ",] \t");
                        if (al >= sizeof(arch_opt))
                            overflow = 1;
                        else {
                            memcpy(arch_opt, ao, al);
                            arch_opt[al] = '\0';
                        }
                    }
                    if (strchr(t, ']')) break;
                    t = strtok_r(NULL, " \t\r\n", &save);
                }
                t = strtok_r(NULL, " \t\r\n", &save);
            }
            char *uri = t;
            char *suite = uri ? strtok_r(NULL, " \t\r\n",
                                         &save) : NULL;
            if (uri && suite) {
                char host[256];
                int local = 0;
                int r = apt_uri_host(uri, host, sizeof(host),
                                     &local);
                if (r < 0) overflow = 1;
                else if (r > 0) {
                    int any_comp = 0;
                    char *comp;
                    while ((comp = strtok_r(NULL, " \t\r\n",
                                            &save)) != NULL) {
                        any_comp = 1;
                        if (apt_entry_add(ents, ne, maxe,
                                          host, suite, comp,
                                          arch_opt, mtime,
                                          local))
                            overflow = 1;
                    }
                    if (!any_comp &&
                        apt_entry_add(ents, ne, maxe, host,
                                      suite, "", arch_opt,
                                      mtime, local))
                        overflow = 1;
                }
            } else overflow = 1;
        }
    }
    fclose(f);
    return overflow;
}
static long apt_nonsource_config_newest(void)
{
    static const char *const files[] = {
        "/etc/apt/preferences", "/etc/apt/apt.conf", NULL
    };
    static const char *const dirs[] = {
        "/etc/apt/preferences.d", "/etc/apt/apt.conf.d", NULL
    };
    long newest = 0;
    for (int i = 0; files[i]; i++) {
        char p[PATH_MAX];
        apt_root_path(p, sizeof(p), files[i]);
        struct stat st;
        if (stat(p, &st) == 0 && (long)st.st_mtime > newest)
            newest = (long)st.st_mtime;
    }
    for (int i = 0; dirs[i]; i++) {
        char dir[PATH_MAX];
        apt_root_path(dir, sizeof(dir), dirs[i]);
        DIR *d = opendir(dir);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%.3800s/%.200s", dir,
                     de->d_name);
            struct stat st;
            if (stat(p, &st) == 0 &&
                (long)st.st_mtime > newest)
                newest = (long)st.st_mtime;
        }
        closedir(d);
    }
    return newest;
}
int eng_apt_lists_fresh(void)
{
    long now = (long)time(NULL);
    long global_newest = apt_dir_newest("/var/lib/apt/lists",
                                        NULL);
    if (global_newest == 0) return 0;
    static struct apt_src_entry ents[256];
    int ne = 0;
    int overflow = apt_collect_entries_file(
        "/etc/apt/sources.list", ents, &ne, 256);
    {
        char dir[PATH_MAX];
        apt_root_path(dir, sizeof(dir),
                      "/etc/apt/sources.list.d");
        DIR *d = opendir(dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                size_t ln = strlen(de->d_name);
                if (!((ln > 5 &&
                       strcmp(de->d_name + ln - 5,
                              ".list") == 0) ||
                      (ln > 8 &&
                       strcmp(de->d_name + ln - 8,
                              ".sources") == 0)))
                    continue;
                char abs[PATH_MAX];
                snprintf(abs, sizeof(abs),
                         "/etc/apt/sources.list.d/%s",
                         de->d_name);
                if (apt_collect_entries_file(abs, ents, &ne,
                                             256))
                    overflow = 1;
            }
            closedir(d);
        }
    }
    if (overflow) return 0;
    if (ne == 0) {
        if (apt_config_newest() > global_newest) return 0;
        return now - global_newest < 3600;
    }
    long nonsrc = apt_nonsource_config_newest();
    for (int i = 0; i < ne; i++) {
        if (ents[i].local) return 0;
        long hn = apt_dir_newest_suite(
            "/var/lib/apt/lists", ents[i].host,
            ents[i].flat ? NULL : ents[i].suite,
            ents[i].flat ? NULL : ents[i].comp,
            ents[i].flat ? NULL : ents[i].arch);
        if (hn == 0 || now - hn >= 3600) return 0;
        if (ents[i].src_mtime > hn) return 0;
        if (nonsrc > hn) return 0;
    }
    return 1;
}

/* deep40 B-P1-1: apt update once, shared so callers can
 * update BEFORE closure simulation. Fresh lists skip.
 * deep41 B-P1-5: failure booked once per round with
 * reason; later callers return -1 immediately. */
static char g_apt_update_err[512];
const char *eng_apt_update_last_error(void)
{ return g_apt_update_err; }
/* deep42 B-P2-3: fingerprint apt config content; a source
 * fix after a failed update (or config change after a
 * successful one) invalidates the booked state. */

/* deep47 B-P2-3: one file's order-independent hash
 * (path+stat incl nsec+content capped 1MiB) */
static unsigned long apt_file_hash(const char *path)
{
    unsigned long h = 1469598103934665603UL;
    for (const char *q = path; *q; q++)
        h = (h ^ (unsigned char)*q) * 1099511628211UL;
    struct stat st;
    if (lstat(path, &st) == 0) {
        h = (h ^ (unsigned long)st.st_mode) * 1099511628211UL;
        h = (h ^ (unsigned long)st.st_size) * 1099511628211UL;
        h = (h ^ (unsigned long)st.st_mtime) * 1099511628211UL;
#if defined(__linux__) || defined(__COSMOPOLITAN__)
        h = (h ^ (unsigned long)st.st_mtim.tv_nsec) *
            1099511628211UL;
#endif
    } else {
        h = (h ^ 0x51abUL) * 1099511628211UL;
    }
    FILE *f = fopen(path, "rb");
    if (!f) return (h ^ 0x9e37UL) * 1099511628211UL;
    unsigned char buf[8192];
    size_t total = 0, rd;
    while (total < 1048576 &&
           (rd = fread(buf, 1, sizeof(buf), f)) > 0) {
        for (size_t i = 0; i < rd; i++)
            h = (h ^ buf[i]) * 1099511628211UL;
        total += rd;
    }
    fclose(f);
    return h;
}
static int apt_path_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}
static unsigned long apt_config_fingerprint(void)
{
    static const char *const files[] = {
        "/etc/apt/sources.list", "/etc/apt/preferences",
        "/etc/apt/apt.conf", NULL
    };
    static const char *const dirs[] = {
        "/etc/apt/sources.list.d", "/etc/apt/preferences.d",
        "/etc/apt/apt.conf.d", NULL
    };
    unsigned long h = 1469598103934665603UL;
    /* deep46 B-P2-4: collect ALL candidate paths first,
     * sort, then cap - which 128 enter the content hash
     * and the overflow name hash must not depend on
     * readdir order (unchanged config, changed order
     * must keep the fingerprint). */
    static char all_paths[1024][PATH_MAX];
    int nall = 0;
    /* deep43 B-P2-3: count every entry even past the
     * 128-path table; overflow count enters the hash so
     * changes beyond the cap still invalidate, instead
     * of a nondeterministic readdir subset silently
     * freezing the fingerprint */
    long total_entries = 0;
    for (int i = 0; files[i]; i++) {
        total_entries++;
        if (nall < 1024)
            apt_root_path(all_paths[nall++], PATH_MAX, files[i]);
    }
    for (int i = 0; dirs[i]; i++) {
        char dir[PATH_MAX];
        apt_root_path(dir, sizeof(dir), dirs[i]);
        DIR *d = opendir(dir);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            total_entries++;
            if (nall < 1024) {
                snprintf(all_paths[nall], PATH_MAX,
                         "%.3800s/%.200s", dir, de->d_name);
                nall++;
            } else {
                /* deep47 B-P2-3: beyond collect cap still
                 * hashes content+stat, order-independent */
                char fp2[PATH_MAX];
                snprintf(fp2, sizeof(fp2), "%.3800s/%.200s",
                         dir, de->d_name);
                h += apt_file_hash(fp2);
            }
        }
        closedir(d);
    }
    h = (h ^ (unsigned long)total_entries) * 1099511628211UL;
    /* deep47 B-P2-3: qsort, hash every collected file
     * (no 128 cap where content changes went unseen) */
    qsort(all_paths, (size_t)nall, PATH_MAX, apt_path_cmp);
    for (int i = 0; i < nall; i++)
        h = (h ^ apt_file_hash(all_paths[i])) *
            1099511628211UL;
    return h;
}
int eng_apt_update_once(void)
{
    static int apt_update_state = 0; /* 0 untried 1 ok -1 failed */
    static unsigned long apt_update_fp = 0;
    static long apt_update_ok_at = 0;
    unsigned long fp = apt_config_fingerprint();
    if (apt_update_state != 0 && fp != apt_update_fp) {
        apt_update_state = 0; /* source fixed/changed: retry */
        g_apt_update_err[0] = '\0';
    }
    /* deep47 B-P2-3: booked success expires with the
     * lists; booked time prevents file-repo loops */
    if (apt_update_state > 0 && apt_update_ok_at &&
        (long)time(NULL) - apt_update_ok_at >= 3600 &&
        !eng_apt_lists_fresh())
        apt_update_state = 0;
    if (apt_update_state != 0) {
        /* lists refreshed externally clear a booked failure */
        if (apt_update_state < 0 && eng_apt_lists_fresh()) {
            apt_update_state = 1;
            apt_update_fp = fp;
            apt_update_ok_at = (long)time(NULL);
            return 0;
        }
        return apt_update_state > 0 ? 0 : -1;
    }
    apt_update_fp = fp;
    if (eng_apt_lists_fresh()) {
        apt_update_state = 1;
        apt_update_ok_at = (long)time(NULL);
        return 0;
    }
    if (eng_round_deadline_is_set() &&
        eng_round_deadline_remaining() < 30) {
        apt_update_state = -1;
        snprintf(g_apt_update_err, sizeof(g_apt_update_err),
                 "deadline 剩余 %ld 秒不足 apt-get update，"
                 "本轮不再重试",
                 eng_round_deadline_remaining());
        return -1;
    }
    /* deep48 B-P1-2: Error-Mode=any + partial-failure
     * output scan - W: Failed to fetch with rc=0 is
     * NOT a successful update */
    const char *uargv[] = {"apt-get", "update",
                           "-o", "DPkg::Lock::Timeout=300",
                           "-o", "APT::Update::Error-Mode=any",
                           NULL};
    EngResult ur = eng_shell_argv_long(
        uargv, NULL, eng_deadline_capped(900, 30));
    int partial = 0;
    {
        static const char *const pmarks[] = {
            "Failed to fetch", "Some index files failed",
            "W: Failed", "E: Failed", NULL
        };
        for (int i = 0; pmarks[i]; i++)
            if ((ur.out && strstr(ur.out, pmarks[i])) ||
                (ur.err && strstr(ur.err, pmarks[i])))
                partial = 1;
    }
    if (ur.rc == 0 && !partial) {
        apt_update_state = 1;
        apt_update_ok_at = (long)time(NULL);
        eng_result_free(&ur);
        return 0;
    }
    apt_update_state = -1;
    {
        const char *src = ur.err && *ur.err ? ur.err : ur.out;
        char summary[256] = "";
        if (src) {
            /* last E: line or first line */
            const char *pick = src;
            for (const char *q = src; *q; q++)
                if ((q == src || q[-1] == '\n') &&
                    q[0] == 'E' && q[1] == ':')
                    pick = q;
            size_t len = strcspn(pick, "\r\n");
            if (len >= sizeof(summary))
                len = sizeof(summary) - 1;
            memcpy(summary, pick, len);
            summary[len] = '\0';
        }
        snprintf(g_apt_update_err, sizeof(g_apt_update_err),
                 "apt-get update %s rc=%d%s%s（本轮只试一次，"
                 "后续以现有 lists 继续）",
                 partial ? "部分失败（partial，个别源未更新）"
                         : "失败",
                 ur.rc, summary[0] ? ": " : "", summary);
    }
    eng_result_free(&ur);
    return -1;
}

int eng_dpkg_interrupted(const char *out, const char *err,
                         int rc)
{
    if (rc < 0) return 1; /* engine timeout/kill */
    static const char *const marks[] = {
        "dpkg was interrupted", "dpkg --configure -a",
        "dpkg: error", "Sub-process /usr/bin/dpkg",
        NULL
    };
    for (int i = 0; marks[i]; i++) {
        if (out && strstr(out, marks[i])) return 1;
        if (err && strstr(err, marks[i])) return 1;
    }
    return 0;
}

int eng_pkg_install(const char *const *pkgs, int npkgs)
{
    /* deep21 P2-9：入口清摘要缓冲（旧口径无包管理器/早期失败
     * 残留上一次 E: 摘要串话到本次 reason，误导现场定位） */
    g_pkg_install_err[0] = '\0';
    /* deep39 B-P1-7：入口复查剩余，<300 秒不启动在线
     * update/install（逐包重试递归同口径） */
    if (eng_round_deadline_is_set() &&
        eng_round_deadline_remaining() < 300) {
        snprintf(g_pkg_install_err, sizeof(g_pkg_install_err),
                 "deadline 剩余 %ld 秒不足装包最低预算 300 秒，未启动装包",
                 eng_round_deadline_remaining());
        return -1;
    }
    const struct eng_platform *p = eng_probe();
    const char *mgr = NULL;
    const char *install_verb = NULL;
    switch (p->pkg) {
    case PKG_APT:    mgr = "apt-get"; install_verb = "install"; break;
    case PKG_DNF:    mgr = "dnf";     install_verb = "install"; break;
    case PKG_PACMAN: mgr = "pacman";  install_verb = "-S"; break;
    case PKG_ZYPPER: mgr = "zypper";  install_verb = "install"; break;
    case PKG_APK:    mgr = "apk";     install_verb = "add"; break;
    default:
        snprintf(g_pkg_install_err, sizeof(g_pkg_install_err),
                 "无可用包管理器（平台包管理类型未知），未装包");
        return -1;
    }
    int apt_update_failed = 0;
    if (p->pkg == PKG_APT &&
        eng_apt_update_once() != 0)
        apt_update_failed = 1;
    const char **argv = xmalloc(((size_t)npkgs + 12) * sizeof(char *));
    size_t ai = 0;
    argv[ai++] = mgr;
    argv[ai++] = install_verb;
    if (p->pkg == PKG_PACMAN) argv[ai++] = "--noconfirm";
    else if (p->pkg != PKG_APK) argv[ai++] = "-y";
    if (p->pkg == PKG_APT) {
        argv[ai++] = "-o"; argv[ai++] = "DPkg::Lock::Timeout=300";
        argv[ai++] = "-o"; argv[ai++] = "Dpkg::Options::=--force-confdef";
        argv[ai++] = "-o"; argv[ai++] = "Dpkg::Options::=--force-confold";
    }
    argv[ai++] = "--";
    for (int i = 0; i < npkgs; i++) argv[ai++] = pkgs[i];
    argv[ai] = NULL;
    /* deep7 F3：此处原先的 setenv("DEBIAN_FRONTEND", ...) 是死代码——
     * 子进程环境恒由 child_exec_whitelisted 的白名单构造，父进程设置
     * 的变量到不了 apt-get；该变量现已固定纳入白名单（见上），故删掉。 */
    /* deep13 B：装包长预算（下载+解包常超 60 秒全局上限）。 */
    EngResult r = eng_shell_argv_long(
        argv, NULL, eng_deadline_capped(1800, 900));
    int ok = r.rc == 0;
    /* deep41 B-P1-5: timeout-killed dpkg / interrupted
     * dpkg state must not per-package retry without
     * recovery (dpkg --configure -a first, txn layer) */
    int dpkg_broken = 0;
    if (!ok) {
        const char *both = r.err && *r.err ? r.err : r.out;
        /* deep42 B-P2-4: scan out AND err (marker may be on
         * either stream; err-only scan missed stdout form) */
        dpkg_broken = eng_dpkg_interrupted(r.out, r.err, r.rc);
        pkg_install_err_capture(both);
        if (dpkg_broken) {
            char tmp[512];
            snprintf(tmp, sizeof(tmp),
                     "装包被超时强杀或 dpkg 中断（%s），"
                     "不逐包重试，先 dpkg --configure -a 恢复",
                     g_pkg_install_err[0] ? g_pkg_install_err
                                          : "无摘要");
            memcpy(g_pkg_install_err, tmp,
                   sizeof(g_pkg_install_err));
        } else if (apt_update_failed &&
                   g_pkg_install_err[0]) {
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "%.200s；且 %.200s",
                     g_pkg_install_err,
                     eng_apt_update_last_error());
            memcpy(g_pkg_install_err, tmp,
                   sizeof(g_pkg_install_err));
        }
    }
    eng_result_free(&r);
    free(argv);
    if (!ok && npkgs > 1 && !dpkg_broken) {
        /* deep19 A P1-2：合并装包一包坏整批失败时逐包重试，
         * 坏包单独失败、同批其余照常装上 */
        int any_fail = 0;
        char last_fail[512] = "";
        for (int i = 0; i < npkgs; i++) {
            /* deep39 B-P1-7：逐包重试前复查剩余 */
            if (eng_round_deadline_is_set() &&
                eng_round_deadline_remaining() < 300) {
                any_fail = 1;
                snprintf(last_fail, sizeof(last_fail),
                         "deadline 剩余 %ld 秒不足 300 秒，"
                         "停止逐包重试",
                         eng_round_deadline_remaining());
                break;
            }
            const char *one[1] = {pkgs[i]};
            if (eng_pkg_install(one, 1) != 0) {
                any_fail = 1;
                /* deep21 P2-9：只保留最后一个失败包摘要并带
                 * 包名（先失败后成功的包序不再串话） */
                snprintf(last_fail, sizeof(last_fail), "%.100s: %.400s",
                         pkgs[i],
                         g_pkg_install_err[0] ? g_pkg_install_err
                                              : "装包失败");
            }
        }
        if (any_fail)
            memcpy(g_pkg_install_err, last_fail,
                   sizeof(g_pkg_install_err));
        else
            g_pkg_install_err[0] = '\0';
        return any_fail ? -1 : 0;
    }
    return ok ? 0 : -1;
}

#else
typedef int ccs_posix_engine_disabled_tu;
#endif /* !_WIN32 */
