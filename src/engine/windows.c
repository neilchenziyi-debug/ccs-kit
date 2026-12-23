/* windows.c — engine 的 Windows 实现（设计文档 §5）。
 *
 * 整个文件以 #ifdef _WIN32 包裹：非 Windows 平台编译为空 TU
 * （只有一条 typedef，不定义任何 eng_* 符号，避免与 posix.c 冲突），
 * Windows 构建（MSVC/mingw/cosmocc APE）时才提供 engine 实现。
 *
 * 实现要点（§5）：
 * - eng_shell 走 powershell.exe -NoProfile -Command，前置
 *   [Console]::OutputEncoding UTF-8 统一输出编码；
 * - eng_shell_argv 经 CreateProcess 执行：argv → lpCommandLine 的
 *   引号/转义责任收归本层（winutil.c 的 win_build_cmdline），
 *   out/err 双管道分离捕获（PeekNamedPipe 轮询双管，避免写满死锁，
 *   与 posix.c 的 poll 三路同一纪律）；
 * - eng 层不暴露 PID：PROCESS_INFORMATION 的进程/线程句柄与 ID
 *   全部封死在本文件内，等待/回收在本层完成；
 * - 注入防护：Windows 无 execve，检查项优先 argv 直传原生 exe；
 *   确需 PowerShell 脚本语义且含动态值时走 -EncodedCommand
 *   （win_ps_encoded_command），不拼 -Command 字符串（见 eng_service
 *   的 DISABLE 实现）。
 * - P1-6（2026-12-05）：子进程 stdout/stderr 各 4 MiB 硬上限（与
 *   posix.c 的 CCS_ENG_MAX_CAPTURE_BYTES 同口径），超限截断并在 err
 *   追加 "ccs-audit: output truncated" 标记；eng_read 另有 64 MiB
 *   文件上限（CCS_ENG_MAX_READ_BYTES，与 posix.c 相同）。
 *
 * 未做真机验证（本机无 Windows）：CreateProcess/PowerShell 的实际
 * 行为与编码是设计文档验证项 5，留待 M2 Windows VM 验收。
 * P1-6 的 Windows 改动（捕获上限、config.c 的 handle-based 信任检查）
 * 同样未验证：无 MinGW 工具链、未编译、未真机验证；不要解除
 * --experimental-windows-fix 门。
 * D4（2026-12-06 deep4 审查，本文件改动均未在真机验证）：
 * - P1-8：子进程不再继承完整父环境——run_process 传显式净化环境块
 *   （固定 PATH、清 PSModulePath 等），见 win_build_sanitized_env；
 * - P1-9：超时杀进程树——Job Object（KILL_ON_JOB_CLOSE），
 *   CREATE_SUSPENDED 起进程后 AssignProcessToJobObject 再恢复；
 * - P2-30：eng_realpath 改 GetFinalPathNameByHandleA 真实解析重解析点；
 * - P2-31：Ctrl-C/Ctrl-Break 经 SetConsoleCtrlHandler（main.c）置
 *   eng_interrupted，run_process 轮询中杀子进程、fix 在动作边界回滚；
 * - P2-32：含非 ASCII 字节或 >= MAX_PATH 的路径直接拒绝（-1），
 *   不走 ANSI API 静默 mangling（W 版迁移是后续工作）；
 * - P2-34：eng_listdir 拒绝含通配符（[ ] * ?）的路径；
 *   ENGSVC_KILL 成功时 diag 注明降级（与 MASK/RELOAD 同口径）；
 * - P2-36：裸 exe 名在 run_process 内解析为经校验的系统根
 *   \System32 全路径（D5-P1-7：系统根不再取自进程环境变量），
 *   powershell.exe 例外：...\WindowsPowerShell\v1.0\ 下，
 *   并调 SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)；
 * - P2-37：不再 TerminateThread——stdin 写线程靠 broken pipe 自行
 *   退出，Join 超时只关句柄、不释放其 job（防 use-after-free）。
 */
#ifdef _WIN32

#include <windows.h>

#include "engine.h"
#include "winutil.h"
#include "../util.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* PowerShell 命令统一前置（输出编码 UTF-8，设计 §5） */
#define PS_UTF8_PREFIX "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "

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
 * 注入 [core] cmd_timeout_secs。<=0 一律回落 60——不允许无上限（高-2）。
 * 与 posix.c 对称实现；未做真机验证，留待 M2 Windows VM 验收。 */
static long g_cmd_timeout_secs = 60;

static volatile int g_interrupted = 0;
int eng_interrupted(void) { return g_interrupted != 0; }
void eng_interrupt_reset(void) { g_interrupted = 0; }
void eng_interrupt_raise(void) { g_interrupted = 1; }

void eng_set_cmd_timeout(long secs)
{
    g_cmd_timeout_secs = secs > 0 ? secs : 60;
}

/* 子进程 stdout/stderr 单流捕获硬上限（P1-6，2026-12-05 Devin 审查）：
 * 与 posix.c 的 CCS_ENG_MAX_CAPTURE_BYTES（4 MiB/流）同口径对齐——
 * 此前 Windows 侧 run_process 经 sb_addn 无界追加，只靠 sbuf 自身
 * 256 MiB 总上限兜底（Medium-2 曾记此为纵深防御而非硬上限）。
 * 超限只保留前 4 MiB，继续排空管道（子进程不因写满而阻塞），截断事实
 * 以定值 token "ccs-audit: output truncated" 追加到 err（与 posix.c
 * 同一 token、同一措辞，调用方 strstr 查询口径一致）；out 本身不掺
 * 标记行（调用方常逐行解析 out）。
 * 未验证：本机无 MinGW、无真实 Windows 11 靶机，本段未编译、未真机
 * 验证（见文件头与分片汇报）；--experimental-windows-fix 门不动。 */
#define CCS_WIN_MAX_CAPTURE_BYTES (4u * 1024u * 1024u)

static void win_capture_add(struct sbuf *sb, const char *data, size_t n, int *truncated)
{
    if (*truncated) return;
    if (sb->len >= CCS_WIN_MAX_CAPTURE_BYTES) { *truncated = 1; return; }
    if (n > CCS_WIN_MAX_CAPTURE_BYTES - sb->len) {
        size_t keep = CCS_WIN_MAX_CAPTURE_BYTES - sb->len;
        if (keep > 0 && sb_addn(sb, data, keep) != 0) { *truncated = 1; return; }
        *truncated = 1;
        return;
    }
    if (sb_addn(sb, data, n) != 0) *truncated = 1;
}

static void win_append_trunc_note(struct sbuf *errb, int out_trunc, int err_trunc)
{
    if (!out_trunc && !err_trunc) return;
    if (errb->len) sb_add(errb, "\n");
    sb_addf(errb, "ccs-audit: output truncated: %s%s%s exceeded %u bytes; retained first %u bytes of each truncated stream",
            out_trunc ? "stdout" : "",
            (out_trunc && err_trunc) ? " and " : "",
            err_trunc ? "stderr" : "",
            CCS_WIN_MAX_CAPTURE_BYTES, CCS_WIN_MAX_CAPTURE_BYTES);
}
struct stdin_job { HANDLE h; const char *p; size_t left; };

/* ---- D4-P2-32：ANSI API + MAX_PATH 260 守卫 ----
 * A 版 API 按系统代码页解释路径：非 ASCII 字节会被 mangling，超 260
 * 字符路径直接失败。W 版迁移（全树 UTF-8↔UTF-16）是后续工作；本轮
 * 诚实 fail-closed：含非 ASCII 字节（>=0x80，含 UTF-8 多字节）或
 * 长度 >= MAX_PATH 的路径直接拒绝，调用方按 -1/不存在处理，不静默
 * 读写错误文件。未在真机验证。 */
static int win_path_usable(const char *path)
{
    size_t n, i;
    if (!path || !*path) return 0;
    n = strlen(path);
    if (n >= MAX_PATH) return 0;
    for (i = 0; i < n; i++)
        if ((unsigned char)path[i] >= 0x80) return 0;
    return 1;
}

/* ASCII 大小写不敏感比较（不依赖 strcasecmp：-std=c11 下 MinGW 的
 * string.h 可能不声明它；exe 名比较只含 ASCII，用本地实现最稳）。 */
static int win_streq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

/* ---- D5-P1-7：经校验的系统根目录（读系统配置，非进程环境变量） ----
 * 旧实现直接取 GetEnvironmentVariableA("SystemRoot")，失败才回落
 * C:\Windows：攻击者只要能影响启动环境（如以非提权进程/脚本/计划任务
 * 拉起本工具，set SystemRoot=D:\evil 后运行）即可把全部 13 个白名单
 * exe、固定 PATH、COMSPEC 一并重定向到自控目录；提权运行后即以管理员
 * 身份执行攻击者 exe。D4-P1-8 的净化环境块与 D4-P2-36 的白名单全路径
 * 均由此派生，一并被釜底抽薪。
 * 新实现以 GetWindowsDirectoryW（读系统配置，非进程 env）为准，并做
 * 三重校验，任一失败即返回 -1（调用方全部 fail-closed，不回落、不猜）：
 *  1. 形式校验：非空、长度 < MAX_PATH、全 ASCII（与本文件 D4-P2-32
 *     的 ANSI 口径一致，非 ASCII 直接拒绝，不走代码页 mangling）、
 *     盘符绝对路径 X:\... 形、去尾部反斜杠；
 *  2. 系统目录交叉校验：GetSystemDirectoryW 的父目录须与 Windows 目录
 *     一致（32 位进程在 64 位系统上返回 SysWOW64，同样通过父目录比对；
 *     只比父目录，不硬编码 System32）；
 *  3. 环境交叉校验：进程环境里的 SystemRoot 若存在且与系统值大小写不
 *     敏感不一致，说明启动环境已被污染，拒绝；环境缺失不视为失败
 *     （系统值本身权威）。
 * 本函数同时以 win_verified_system_root 之名导出（engine.h），供 vendor
 * 的 Windows 检查（如 checks_server.c 的服务路径/ACL 面）取经校验的
 * 系统根，不再各自 getenv("SystemRoot")。
 * 未在真机/MinGW 下验证，仅代码层与 _WIN32 语法检查。 */

/* WCHAR → UTF-8（本文件只处理 ASCII 系统路径；转换失败或含非 ASCII
 * 字节时返回 -1，调用方 fail-closed）。 */
static int win_wide_to_ascii(const WCHAR *w, char *out, size_t n)
{
    int got;
    size_t i;
    if (!w || !*w || !out || n == 0 || n > (size_t)INT_MAX) return -1;
    got = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)n, NULL, NULL);
    if (got <= 0) return -1;
    for (i = 0; out[i]; i++)
        if ((unsigned char)out[i] >= 0x80) return -1;
    return 0;
}

int win_verified_system_root(char *out, size_t n)
{
    WCHAR wdir[MAX_PATH];
    WCHAR wsdir[MAX_PATH];
    char sysdir[MAX_PATH];
    char envb[MAX_PATH];
    DWORD got;
    size_t len, i;
    UINT wlen;

    if (!out || n == 0 || n > (size_t)INT_MAX) return -1;
    wlen = GetWindowsDirectoryW(wdir, MAX_PATH);
    if (wlen == 0 || wlen >= MAX_PATH) return -1;
    if (win_wide_to_ascii(wdir, out, n) != 0) return -1;
    len = strlen(out);
    if (len < 3 || len >= MAX_PATH) return -1;
    if (!((out[0] >= 'A' && out[0] <= 'Z') || (out[0] >= 'a' && out[0] <= 'z')) ||
        out[1] != ':' || out[2] != '\\')
        return -1;
    while (len > 3 && out[len - 1] == '\\') out[--len] = '\0';

    /* 系统目录交叉校验：其父目录须等于 Windows 目录。 */
    if (GetSystemDirectoryW(wsdir, MAX_PATH) == 0) return -1;
    if (win_wide_to_ascii(wsdir, sysdir, sizeof(sysdir)) != 0) return -1;
    for (i = strlen(sysdir); i > 0; i--) {
        if (sysdir[i - 1] == '\\') { sysdir[i - 1] = '\0'; break; }
    }
    if (i == 0 || !win_streq_ci(sysdir, out)) return -1;

    /* 环境交叉校验：环境里的 SystemRoot 若存在且与系统值不一致，拒绝。 */
    got = GetEnvironmentVariableA("SystemRoot", envb, (DWORD)sizeof(envb));
    if (got != 0) {
        size_t elen;
        if (got >= (DWORD)sizeof(envb)) return -1;
        elen = strlen(envb);
        while (elen > 3 && envb[elen - 1] == '\\') envb[--elen] = '\0';
        if (!win_streq_ci(envb, out)) return -1;
    }
    return 0;
}

/* ---- D4-P2-36 + deep9 P1-3：裸 exe 名 → 经校验的系统全路径 ----
 * 白名单本体在 winutil.c（win_system_exe_relpath，纯函数可自检）：
 * powershell.exe 在 System32\WindowsPowerShell\v1.0\ 下，winrm 是
 * System32\winrm.cmd，其余拼 System32\<exe>。deep9 P1-3 前：白名单
 * 外裸名（winget/winrm/zip/zipinfo/cp）原样进 CreateProcessA(NULL,
 * cmdline)，其搜索顺序把 CWD 放在 PATH 之前，CWD 预置的同名
 * .exe/.bat/.cmd（PATHEXT 含 .BAT/.CMD）会以提权身份先被执行。
 * 现 run_process fail-closed：裸名不在白名单、或相对路径 argv[0]
 * 一律拒绝执行；winget 等非系统工具须由调用方先解析为经校验的
 * 绝对路径（如 where.exe 输出过 win_winget_path_is_trusted）再传入。
 * .cmd/.bat 目标 CreateProcess 不能直启，run_process 经系统
 * cmd.exe /c 包装（cmd.exe 本身走白名单全路径）。未真机验证。 */
static char *win_resolve_system_exe(const char *name)
{
    char sysroot[MAX_PATH];
    const char *rel = win_system_exe_relpath(name);
    if (!rel) return NULL;
    if (win_verified_system_root(sysroot, sizeof(sysroot)) != 0) return NULL;
    return str_fmt("%s\\%s", sysroot, rel);
}

static int win_argv0_is_absolute(const char *name)
{
    if (!name || !name[0]) return 0;
    if (((name[0] >= 'A' && name[0] <= 'Z') ||
         (name[0] >= 'a' && name[0] <= 'z')) &&
        name[1] == ':' && (name[2] == '\\' || name[2] == '/'))
        return 1;
    if (name[0] == '\\' && name[1] == '\\') return 1; /* UNC */
    return 0;
}

static int win_path_has_batch_ext(const char *path)
{
    size_t n = path ? strlen(path) : 0;
    if (n < 4) return 0;
    return win_streq_ci(path + n - 4, ".cmd") ||
           win_streq_ci(path + n - 4, ".bat");
}

/* ---- D4-P1-8：净化环境块（CreateProcess lpEnvironment） ----
 * 只传以下变量（双 NUL 结尾 ANSI 块；失败返回 NULL，调用方 fail-closed，
 * 不以完整父环境回落执行）：
 * - SystemRoot/windir：经校验的系统根（D5-P1-7，见 win_verified_system_root；
 *   校验失败则整块构建失败，不回落 C:\Windows）；
 * - PATH（固定值）：%SystemRoot%\System32;%SystemRoot%;%SystemRoot%\System32\Wbem；
 * - PATHEXT/COMSPEC（固定值）；
 * - TEMP/TMP：由校验过的 USERPROFILE 派生
 *   %USERPROFILE%\AppData\Local\Temp（deep49 A-P1-6：
 *   C 侧备份路径同口径派生 + 96 位随机名 + 存在即
 *   throw；USERPROFILE 不合格时省略，不继承父 TEMP）；
 * - USERPROFILE/COMPUTERNAME：父进程原值透传（身份类变量，非代码执行
 *   向量；vendor PS 脚本用 $env:USERPROFILE/$env:COMPUTERNAME 定位用户
 *   目录与本机名，缺失会坏现有检查）。
 * - SystemDrive/PUBLIC/ProgramData/ProgramFiles/ProgramFiles(x86)/
 *   CommonProgramFiles/APPDATA/LOCALAPPDATA（deep12 B-P1-1）：
 *   vendor 脚本定位公共目录/程序目录所必需，父值形态校验后透传
 *   或由 sysroot 盘符派生（见 win_build_sanitized_env）。
 * deep46 A-P2-3: PSModulePath explicitly pinned to system
 * module dirs only (default fallback starts with the
 * user-writable Documents modules dir; -NoProfile does
 * not stop module autoload shadowing). RSAT/AD modules
 * live under Program Files\WindowsPowerShell\Modules.
 * Child CWD pinned to verified sysroot\System32.
 * 未在真机验证。 */
static int win_env_put(struct sbuf *b, const char *name, const char *value)
{
    if (!name || !value) return -1;
    if (sb_addn(b, name, strlen(name)) != 0) return -1;
    if (sb_addn(b, "=", 1) != 0) return -1;
    if (sb_addn(b, value, strlen(value)) != 0) return -1;
    if (sb_addn(b, "\0", 1) != 0) return -1;
    return 0;
}

/* deep44 A-15: directory vars from registry (actual
 * ProfilesDirectory/ProgramData/ProgramFiles locations,
 * ps1 same calibre), not just system-drive derivation.
 * Expands %SystemDrive%/%SystemRoot%; ASCII/shape checked,
 * caller falls back to derivation on failure. */
static int win_reg_sz(const char *key, const char *name,
                      const char *sysroot, char *out, size_t n)
{
    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0,
                      KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS)
        return -1;
    char buf[MAX_PATH];
    DWORD type = 0, sz = sizeof(buf);
    LONG rc = RegQueryValueExA(hk, name, NULL, &type,
                               (LPBYTE)buf, &sz);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || !buf[0])
        return -1;
    buf[sizeof(buf) - 1] = '\0';
    char drive[3] = { sysroot[0], ':', '\0' };
    const char *vars[2][2] = {
        {"%SystemDrive%", drive}, {"%SystemRoot%", sysroot}
    };
    char exp[MAX_PATH];
    snprintf(exp, sizeof(exp), "%s", buf);
    for (int i = 0; i < 2; i++) {
        char *hit;
        while ((hit = strstr(exp, vars[i][0])) != NULL) {
            char tmp[MAX_PATH];
            size_t pre = (size_t)(hit - exp);
            if (snprintf(tmp, sizeof(tmp), "%.*s%s%s",
                         (int)pre, exp, vars[i][1],
                         hit + strlen(vars[i][0])) >=
                (int)sizeof(tmp))
                return -1;
            snprintf(exp, sizeof(exp), "%s", tmp);
        }
    }
    if (!isalpha((unsigned char)exp[0]) || exp[1] != ':' ||
        exp[2] != '\\' || strpbrk(exp, ";\"\r\n\t"))
        return -1;
    for (size_t i = 0; exp[i]; i++)
        if ((unsigned char)exp[i] >= 0x80) return -1;
    snprintf(out, n, "%s", exp);
    return 0;
}

static char *win_build_sanitized_env(void)
{
    char sysroot[MAX_PATH];
    char tmpdir[MAX_PATH];
    char buf[MAX_PATH];
    char *pathv;
    struct sbuf b;
    sb_init(&b);
    if (win_verified_system_root(sysroot, sizeof(sysroot)) != 0) goto fail;
    if (win_env_put(&b, "SystemRoot", sysroot) != 0) goto fail;
    if (win_env_put(&b, "windir", sysroot) != 0) goto fail;
    pathv = str_fmt("%s\\System32;%s;%s\\System32\\Wbem", sysroot, sysroot, sysroot);
    if (!pathv) goto fail;
    if (win_env_put(&b, "PATH", pathv) != 0) { free(pathv); goto fail; }
    free(pathv);
    if (win_env_put(&b, "PATHEXT", ".COM;.EXE;.CMD") /* deep9 P1-3：去掉 .BAT/.VBS/.JS 等脚本扩展，缩小 CWD 同名劫持面 */ != 0) goto fail;
    pathv = str_fmt("%s\\System32\\WindowsPowerShell\\v1.0\\Modules;"
                    "%c:\\Program Files\\WindowsPowerShell\\Modules",
                    sysroot, sysroot[0]);
    if (!pathv) goto fail;
    if (win_env_put(&b, "PSModulePath", pathv) != 0) { free(pathv); goto fail; }
    free(pathv);
    pathv = str_fmt("%s\\System32\\cmd.exe", sysroot);
    if (!pathv) goto fail;
    if (win_env_put(&b, "COMSPEC", pathv) != 0) { free(pathv); goto fail; }
    free(pathv);
    (void)tmpdir;
    char userprofile[MAX_PATH] = "";
    /* deep30 B-P2：USERPROFILE 形态校验后透传（盘符绝对路径、
     * 无 ;/引号/控制字符），与目录变量同口径；不合格省略
     * （APPDATA 派生同省略），不透传污染值。 */
    if (GetEnvironmentVariableA("USERPROFILE", buf, (DWORD)sizeof(buf)) != 0 &&
        isalpha((unsigned char)buf[0]) && buf[1] == ':' &&
        buf[2] == '\\' && !strpbrk(buf, ";\"\r\n\t")) {
        /* deep48 A-P2: non-ASCII profile path - ANSI
         * bytes mangle APPDATA/TEMP derivation. Try
         * the 8.3 short path; if still non-ASCII,
         * omit and mark the degradation explicitly
         * (stderr + env marker), never silent. */
        int nonascii = 0;
        for (size_t i = 0; buf[i]; i++)
            if ((unsigned char)buf[i] >= 0x80) nonascii = 1;
        if (nonascii) {
            char sp[MAX_PATH];
            DWORD sn = GetShortPathNameA(buf, sp, sizeof(sp));
            int sp_ok = sn > 0 && sn < sizeof(sp);
            if (sp_ok)
                for (size_t i = 0; sp[i]; i++)
                    if ((unsigned char)sp[i] >= 0x80) sp_ok = 0;
            if (sp_ok) snprintf(buf, sizeof(buf), "%s", sp);
            else {
                fprintf(stderr, "ccs-audit: USERPROFILE "
                        "contains non-ASCII and no ASCII "
                        "short path; USERPROFILE/APPDATA/"
                        "TEMP omitted for child processes "
                        "(degraded)\n");
                if (win_env_put(&b, "CCS_USERPROFILE_DEGRADED",
                                "1") != 0) goto fail;
                buf[0] = '\0';
            }
        }
        if (buf[0]) {
            if (win_env_put(&b, "USERPROFILE", buf) != 0) goto fail;
            snprintf(userprofile, sizeof(userprofile), "%s", buf);
        }
    }
    /* deep48 A-P2: fixed system variables child
     * scripts rely on, from system APIs/constants,
     * never parent-env passthrough */
    if (win_env_put(&b, "OS", "Windows_NT") != 0) goto fail;
    {
        SYSTEM_INFO si;
        GetNativeSystemInfo(&si);
        const char *arch =
            si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64
                ? "AMD64"
            : si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64
                ? "ARM64"
            : si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL
                ? "x86" : NULL;
        if (arch &&
            win_env_put(&b, "PROCESSOR_ARCHITECTURE", arch) != 0)
            goto fail;
        char nbuf[32];
        snprintf(nbuf, sizeof(nbuf), "%lu",
                 (unsigned long)si.dwNumberOfProcessors);
        if (win_env_put(&b, "NUMBER_OF_PROCESSORS", nbuf) != 0)
            goto fail;
    }
    /* deep12 B-P1-1：vendor 脚本依赖的目录变量必须显式传——旧净化
     * 环境不传 PUBLIC/ProgramData/SystemDrive 等，$env:PUBLIC 为
     * null 使媒体扫描漏 C:\\Users\\Public（AK #27 false PASS），
     * 公共 Startup/ACL 根/Apache 路径同盲。取值：父环境值经形态
     * 校验（盘符绝对路径、无 ;/引号/控制字符）后透传，否则由已
     * 校验 sysroot 盘符派生系统默认位置。 */
    {
        char drive[3] = { sysroot[0], ':', '\0' };
        if (win_env_put(&b, "SystemDrive", drive) != 0) goto fail;
        static const struct { const char *name, *suffix; } DIRS[] = {
            { "PUBLIC", "\\Users\\Public" },
            { "ProgramData", "\\ProgramData" },
            { "ProgramFiles", "\\Program Files" },
            { "ProgramFiles(x86)", "\\Program Files (x86)" },
            { "CommonProgramFiles", "\\Program Files\\Common Files" },
            { NULL, NULL }
        };
        /* deep33 B-P2-4 + deep44 A-15: registry actual
         * locations first (ProfilesDirectory may be off
         * system drive), derivation fallback; never
         * parent env. */
        {
            char profdir[MAX_PATH] = "", progdata[MAX_PATH] = "",
                 progfiles[MAX_PATH] = "", progfiles86[MAX_PATH] = "",
                 common[MAX_PATH] = "";
            const char *PL =
                "SOFTWARE\\Microsoft\\Windows NT\\"
                "CurrentVersion\\ProfileList";
            const char *CV =
                "SOFTWARE\\Microsoft\\Windows\\"
                "CurrentVersion";
            win_reg_sz(PL, "ProfilesDirectory", sysroot,
                       profdir, sizeof(profdir));
            win_reg_sz(PL, "ProgramData", sysroot,
                       progdata, sizeof(progdata));
            win_reg_sz(CV, "ProgramFilesDir", sysroot,
                       progfiles, sizeof(progfiles));
            win_reg_sz(CV, "ProgramFilesDir (x86)", sysroot,
                       progfiles86, sizeof(progfiles86));
            win_reg_sz(CV, "CommonFilesDir", sysroot,
                       common, sizeof(common));
            for (int i = 0; DIRS[i].name; i++) {
                char val[MAX_PATH];
                const char *reg = NULL;
                if (strcmp(DIRS[i].name, "ProgramData") == 0 &&
                    progdata[0]) reg = progdata;
                else if (strcmp(DIRS[i].name, "ProgramFiles") == 0 &&
                         progfiles[0]) reg = progfiles;
                else if (strcmp(DIRS[i].name,
                                "ProgramFiles(x86)") == 0 &&
                         progfiles86[0]) reg = progfiles86;
                else if (strcmp(DIRS[i].name,
                                "CommonProgramFiles") == 0 &&
                         common[0]) reg = common;
                if (strcmp(DIRS[i].name, "PUBLIC") == 0 &&
                    profdir[0])
                    snprintf(val, sizeof(val), "%s\\Public",
                             profdir);
                else if (reg)
                    snprintf(val, sizeof(val), "%s", reg);
                else
                    snprintf(val, sizeof(val), "%s%s", drive,
                             DIRS[i].suffix);
                if (win_env_put(&b, DIRS[i].name, val) != 0)
                    goto fail;
            }
            if (profdir[0] &&
                win_env_put(&b, "ProfilesDirectory", profdir) != 0)
                goto fail;
        }
        if (userprofile[0]) {
            /* deep33 B-P2-4：TEMP/TMP 由 USERPROFILE 派生，
             * 不取受父 env 影响的 GetTempPathA。 */
            char *tempd = str_fmt("%s\\AppData\\Local\\Temp",
                                  userprofile);
            if (!tempd) goto fail;
            int tbad = win_env_put(&b, "TEMP", tempd) != 0 ||
                       win_env_put(&b, "TMP", tempd) != 0;
            free(tempd);
            if (tbad) goto fail;
            char *appdata = str_fmt("%s\\AppData\\Roaming", userprofile);
            char *local = str_fmt("%s\\AppData\\Local", userprofile);
            if (!appdata || !local) { free(appdata); free(local); goto fail; }
            int bad = win_env_put(&b, "APPDATA", appdata) != 0 ||
                      win_env_put(&b, "LOCALAPPDATA", local) != 0;
            free(appdata);
            free(local);
            if (bad) goto fail;
        }
    }
    /* deep33 B-P2-4：COMPUTERNAME 取系统 API，不透传父 env */
    {
        DWORD csz = (DWORD)sizeof(buf);
        if (GetComputerNameA(buf, &csz) && buf[0] &&
            !strpbrk(buf, ";=\" \r\n\t\\/"))
            if (win_env_put(&b, "COMPUTERNAME", buf) != 0) goto fail;
    }
    /* deep29 B-P2-1 + deep30 B-P2：USERNAME/USERDOMAIN 经形态
     * 校验后透传（Server PS 脚本 CURRENT= 依赖；缺失时域保护
     * 失效）。旧口径只许 ASCII 标识符字符，域账户含空格/UPN
     * (@)/非 ASCII 时 CURRENT 面静默缺失；现只拒注入字符
     * (; = " 控制字符与反斜杠)，空格/@/非 ASCII 字节放行。 */
    {
        /* deep33 B-P2-4：USERNAME 取系统 API（令牌用户），
         * USERDOMAIN 无等价轻量 API 仍形态校验透传。 */
        DWORD usz = (DWORD)sizeof(buf);
        if (GetUserNameA(buf, &usz) && buf[0] &&
            !strpbrk(buf, ";=\"\r\n\\"))
            if (win_env_put(&b, "USERNAME", buf) != 0) goto fail;
        static const char *const idvars[] = {"USERDOMAIN", NULL};
        for (int i = 0; idvars[i]; i++) {
            if (GetEnvironmentVariableA(idvars[i], buf,
                                        (DWORD)sizeof(buf)) == 0)
                continue;
            int ok = buf[0] != '\0';
            for (const char *q = buf; *q && ok; q++) {
                unsigned char c = (unsigned char)*q;
                ok = c >= 0x20 && c != 0x7f && c != ';' && c != '=' &&
                     c != '"' && c != '\\';
            }
            if (ok && win_env_put(&b, idvars[i], buf) != 0) goto fail;
        }
    }
    if (sb_addn(&b, "\0", 1) != 0) goto fail; /* 双 NUL 终止 */
    return b.buf ? b.buf : xstrdup("");
fail:
    sb_free(&b);
    return NULL;
}

static DWORD WINAPI stdin_writer(LPVOID arg)
{
    struct stdin_job *j = (struct stdin_job *)arg;
    while (j->left > 0) {
        DWORD chunk = j->left > 65536 ? 65536 : (DWORD)j->left;
        DWORD wrote = 0;
        if (!WriteFile(j->h, j->p, chunk, &wrote, NULL) || wrote == 0) break;
        j->p += wrote;
        j->left -= wrote;
    }
    CloseHandle(j->h); /* 关闭写端 → 子进程读到 EOF */
    return 0;
}


/* deep35 B-P2-10：中央防线 guard hook（txn 注册），与 posix.c
 * 对称。run_process_timeout_ex 为唯一子进程漏斗，执行前同查。 */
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

static EngResult run_process_timeout_ex(const char *const *argv,
                                        const char *stdin_data, long timeout_ms,
                                        int allow_raise)
{
    if (central_guard_forbidden(argv, stdin_data))
        return result_error("central-guard: 拒绝执行重启/关机/切 DM/"
                            "关键服务类命令（MANUAL）");
    /* D4-P2-36：argv[0] 裸系统 exe 名解析为全路径（run_process 是唯一
     * 子进程入口，engine/vendor/forensics/facts 的全部 argv 调用都经此
     * 收敛；解析失败保持原名，不编造）。 */
    size_t argc = 0;
    const char **rargv;
    char *resolved0;
    char *cmd_exe = NULL;
    char *cmdline;
    char *envblock;
    while (argv[argc]) argc++;
    /* deep44 A-15: CreateProcessA mangles non-ASCII argv
     * by codepage; reject explicitly (EncodedCommand is
     * ASCII base64 and unaffected). */
    for (size_t i = 0; i < argc; i++)
        for (const unsigned char *q =
                 (const unsigned char *)argv[i]; *q; q++)
            if (*q >= 0x80)
                return result_error(
                    "refusing non-ASCII argv for ANSI "
                    "CreateProcessA (use EncodedCommand)");
    /* deep9 P1-3 fail-closed：裸名必须命中系统白名单并解析为全
     * 路径；相对路径 argv[0] 同样拒绝（CWD 相对执行即劫持面）。
     * 绝对路径由调用方负责校验来源（如 winget 的
     * win_winget_path_is_trusted），此处只放行形式。 */
    resolved0 = win_resolve_system_exe(argv[0]);
    if (!resolved0 && !win_argv0_is_absolute(argv[0]))
        return result_error("refusing bare/relative command name not in "
                            "system exe whitelist (deep9 P1-3)");
    /* deep33 B-P2-4：绝对路径 argv[0] 引擎层收紧——拒 UNC、
     * 拒用户可写目录（Users/AppData/Temp/ProgramData）、
     * 拒非系统盘（生产绝对路径仅 winget 可信根）。 */
    if (!resolved0) {
        const char *a0 = argv[0];
        char sysroot[MAX_PATH];
        int bad_abs = 0;
        if (a0[0] == '\\' && a0[1] == '\\') bad_abs = 1; /* UNC */
        if (win_verified_system_root(sysroot, sizeof(sysroot)) == 0 &&
            tolower((unsigned char)a0[0]) !=
                tolower((unsigned char)sysroot[0]))
            bad_abs = 1;
        static const char *const user_dirs[] = {
            "\\Users\\", "\\AppData\\", "\\Temp\\",
            "\\ProgramData\\", NULL
        };
        for (int i = 0; user_dirs[i]; i++) {
            /* 大小写不敏感子串 */
            size_t nl = strlen(user_dirs[i]);
            for (const char *q = a0; *q; q++) {
                size_t k = 0;
                while (k < nl && q[k] &&
                       tolower((unsigned char)q[k]) ==
                           tolower((unsigned char)user_dirs[i][k]))
                    k++;
                if (k == nl) bad_abs = 1;
            }
        }
        if (bad_abs)
            return result_error("refusing absolute command path in "
                                "UNC/user-writable/non-system location");
    }
    if (win_path_has_batch_ext(resolved0 ? resolved0 : argv[0])) {
        /* .cmd/.bat 须经系统 cmd.exe /c 启动（winrm.cmd）：argv 变为
         * [cmd.exe 全路径, /c, 目标全路径, 原参数...]，各元素仍经
         * win_build_cmdline 逐个引号转义，不拼 shell 字符串。 */
        /* deep29 B-P2-5：cmd.exe /c 不理解 CRT 转义，参数含
         * cmd 元字符一律拒绝（winrm 地址已有字符集校验，
         * 此为引擎层纵深） */
        for (size_t i = 1; i < argc; i++) {
            /* deep30 B-P2：补 () ; , = 与延迟展开 !VAR!、反引号 */
            if (strpbrk(argv[i], "\"&|^%<>\r\n();,=!`")) {
                free(resolved0);
                return result_error("refusing batch argument with cmd metacharacters");
            }
        }
        /* deep33 B-P2-4：cmd /c 引号剥除规则在目标路径含
         * 空格（sysroot 含空格）时可致启动失败/错位，
         * 明确拒绝不误启动。 */
        if (strchr(resolved0 ? resolved0 : argv[0], ' ')) {
            free(resolved0);
            return result_error("refusing batch target path with spaces "
                                "(cmd /c quoting)");
        }
        cmd_exe = win_resolve_system_exe("cmd.exe");
        if (!cmd_exe) {
            free(resolved0);
            return result_error("cannot resolve system cmd.exe for batch target");
        }
        rargv = xmalloc((argc + 3) * sizeof(char *));
        rargv[0] = cmd_exe;
        rargv[1] = "/c";
        rargv[2] = resolved0 ? resolved0 : argv[0];
        for (size_t i = 1; i < argc; i++) rargv[i + 2] = argv[i];
        rargv[argc + 2] = NULL;
    } else {
        rargv = xmalloc((argc + 1) * sizeof(char *));
        for (size_t i = 0; i < argc; i++) rargv[i] = argv[i];
        rargv[argc] = NULL;
        if (resolved0) rargv[0] = resolved0;
    }
    cmdline = win_build_cmdline(rargv);
    free(rargv);
    if (!cmdline) { free(resolved0); free(cmd_exe); return result_error("win_build_cmdline: out of memory"); }
    /* D4-P1-8：净化环境块；构建失败 fail-closed，不以完整父环境执行。 */
    envblock = win_build_sanitized_env();
    if (!envblock) {
        free(cmdline);
        free(resolved0);
        free(cmd_exe);
        return result_error("sanitized environment: out of memory");
    }
    /* D4-P2-36：DLL 搜索限定 System32（进程级，只影响本进程后续
     * LoadLibrary；失败忽略，不阻塞执行）。未在真机验证。 */
    {
        static int dll_dirs_set = 0;
        if (!dll_dirs_set) {
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
            dll_dirs_set = 1;
        }
    }

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    HANDLE in_r = NULL, in_w = NULL;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) ||
        !CreatePipe(&err_r, &err_w, &sa, 0) ||
        !CreatePipe(&in_r, &in_w, &sa, 0)) {
        /* deep29 B-P2-4：失败路径释放全部资源与已建句柄 */
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        free(cmdline);
        free(resolved0);
        free(cmd_exe);
        free(envblock);
        return result_error("CreatePipe failed");
    }
    /* 父进程持有端不可被子进程继承 */
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    /* D4-P1-9：Job Object 杀进程树。建 job（KILL_ON_JOB_CLOSE）→
     * CREATE_SUSPENDED 起子进程 → AssignProcessToJobObject → ResumeThread。
     * job 建立失败降级为无 job 运行（超时仍只杀直接子进程，行为与修前
     * 一致）；assign 失败（如本进程已在 job 内、嵌套 job 不被允许）同样
     * 降级。未在真机验证。 */
    HANDLE hjob = CreateJobObjectA(NULL, NULL);
    if (hjob) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
        memset(&li, 0, sizeof(li));
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(hjob, JobObjectExtendedLimitInformation,
                                     &li, sizeof(li))) {
            CloseHandle(hjob);
            hjob = NULL;
        }
    }
    DWORD cflags = CREATE_NO_WINDOW | (hjob ? CREATE_SUSPENDED : 0);
    /* deep46 A-P2-3: pin child CWD to verified System32
     * (inherited user-writable CWD is a DLL planting dir) */
    char child_cwd[MAX_PATH] = "";
    {
        char sr[MAX_PATH];
        if (win_verified_system_root(sr, sizeof(sr)) == 0 &&
            strlen(sr) + 9 < sizeof(child_cwd)) {
            strcpy(child_cwd, sr);
            strcat(child_cwd, "\\System32");
        }
    }
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE,
                             cflags, envblock,
                             child_cwd[0] ? child_cwd : NULL,
                             &si, &pi);
    free(cmdline);
    free(resolved0);
    free(cmd_exe);
    free(envblock);
    CloseHandle(out_w);
    CloseHandle(err_w);
    CloseHandle(in_r);
    if (!ok) {
        if (hjob) CloseHandle(hjob);
        CloseHandle(out_r);
        CloseHandle(err_r);
        CloseHandle(in_w);
        return result_error("CreateProcess failed");
    }
    int job_degraded = 0;
    if (hjob && !AssignProcessToJobObject(hjob, pi.hProcess)) {
        CloseHandle(hjob);
        hjob = NULL; /* 降级为无 job 运行（见上注释） */
        job_degraded = 1; /* deep44 A-16: explicit note */
    }
    if (!hjob) job_degraded = 1;
    if (cflags & CREATE_SUSPENDED) {
        /* deep29 B-P2-3：ResumeThread 失败子进程保持挂起，
         * 立即终止并报明确 engine error，不等超时 */
        if (ResumeThread(pi.hThread) == (DWORD)-1) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            if (hjob) CloseHandle(hjob);
            CloseHandle(out_r);
            CloseHandle(err_r);
            CloseHandle(in_w);
            return result_error("ResumeThread failed");
        }
    }
    /* pi.dwProcessId 等 PID 语义封死在本层（§5），不外泄 */

    /* stdin 由独立线程并发写入：若子进程一边大量输出、一边等 stdin 读完，
     * 同步先写会让父子互相等管道（父写满 stdin 管道阻塞、子写满 stdout 管道阻塞）。
     * 与 posix.c 的三路 poll 纪律等价：写 stdin 与排空 out/err 同时进行。 */
    HANDLE stdin_thread = NULL;
    struct stdin_job *job = NULL;
    if (stdin_data && *stdin_data) {
        job = (struct stdin_job *)xmalloc(sizeof(*job));
        job->h = in_w;
        job->p = stdin_data;
        job->left = strlen(stdin_data);
        stdin_thread = CreateThread(NULL, 0, stdin_writer, job, 0, NULL);
        if (!stdin_thread) {
            /* deep33 B-P2-4：大 stdin 同步写与子进程大量输出
             * 可死锁至超时——线程创建失败且载荷大时终止
             * 子进程明确报错；小载荷退回同步写。 */
            if (job->left > 8192) {
                TerminateProcess(pi.hProcess, 1);
                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(in_w);
                CloseHandle(out_r);
                CloseHandle(err_r);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                if (hjob) CloseHandle(hjob);
                free(job);
                return result_error("stdin writer thread creation "
                                    "failed for large stdin");
            }
            stdin_writer(job);
            free(job);
            job = NULL;
        }
    } else {
        CloseHandle(in_w);            /* 无 stdin：子进程立即读到 EOF */
    }

    /* 轮询排空 out/err 双管，直到进程退出且双管读尽 */
    struct sbuf outb, errb;
    sb_init(&outb);
    sb_init(&errb);
    int out_open = 1, err_open = 1, exited = 0;
    /* P1-6：每流截断旗标（win_capture_add 置位，收尾时写入 err 标记行）。 */
    int trunc[2] = {0, 0};
    /* 执行超时（高-2）：轮询中复查截止，过期 TerminateProcess 并置
     * exited，让双管排空至 EOF 后按 timeout 收尾（rc=-1）。 */
    ULONGLONG t_start = GetTickCount64();
    /* D11-P1-1：单次超时 = min(调用方预算, 全局上限)，毫秒精度
     *（代码级，未真机验证）。 */
    ULONGLONG eff_timeout_ms = (ULONGLONG)g_cmd_timeout_secs * 1000ULL;
    if (timeout_ms > 0 && (ULONGLONG)timeout_ms < eff_timeout_ms)
        eff_timeout_ms = (ULONGLONG)timeout_ms;
    else if (allow_raise && timeout_ms > 0 &&
             (ULONGLONG)timeout_ms > eff_timeout_ms) {
        /* deep13 B：与 posix.c 对称，长耗时显式预算硬顶 3600 秒。 */
        ULONGLONG cap_ms = 3600ULL * 1000ULL;
        eff_timeout_ms = (ULONGLONG)timeout_ms < cap_ms
                             ? (ULONGLONG)timeout_ms : cap_ms;
    }
    int timed_out = 0;
    int drain_timed_out = 0;
    ULONGLONG t_exited = 0;
    int interrupted = 0; /* D4-P2-31：Ctrl-C/Ctrl-Break 置 eng_interrupted */
    while (out_open || err_open || !exited) {
        int progressed = 0;
        HANDLE pipes[2];
        struct sbuf *bufs[2];
        int *opens[2];
        pipes[0] = out_r; bufs[0] = &outb; opens[0] = &out_open;
        pipes[1] = err_r; bufs[1] = &errb; opens[1] = &err_open;
        for (int k = 0; k < 2; k++) {
            if (!*opens[k]) continue;
            DWORD avail = 0;
            if (!PeekNamedPipe(pipes[k], NULL, 0, NULL, &avail, NULL)) {
                *opens[k] = 0; /* 对端已关闭/管道破裂 → EOF */
                continue;
            }
            if (avail == 0) {
                if (exited) *opens[k] = 0;
                continue;
            }
            char chunk[4096];
            DWORD want = avail < (DWORD)sizeof(chunk) ? avail : (DWORD)sizeof(chunk);
            DWORD got = 0;
            if (ReadFile(pipes[k], chunk, want, &got, NULL) && got > 0) {
                win_capture_add(bufs[k], chunk, got, &trunc[k]);
                progressed = 1;
            } else {
                *opens[k] = 0;
            }
        }
        if (!exited &&
            WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
            exited = 1;
            t_exited = GetTickCount64();
        }
        /* deep44 A-16: grandchild holding pipes and
         * outputting forever must not hang the drain;
         * total drain deadline after child exit. */
        if (exited && !timed_out && (out_open || err_open) &&
            t_exited &&
            GetTickCount64() - t_exited > 30000ULL) {
            if (hjob) { CloseHandle(hjob); hjob = NULL; }
            drain_timed_out = 1;
            break;
        }
        if (!exited && !timed_out &&
            GetTickCount64() - t_start >= eff_timeout_ms) {
            TerminateProcess(pi.hProcess, 1);
            timed_out = 1;
            exited = 1;
            /* D4-P1-9：关 job 句柄即由 KILL_ON_JOB_CLOSE 杀净孙进程 */
            if (hjob) { CloseHandle(hjob); hjob = NULL; }
        }
        if (!exited && !interrupted && eng_interrupted()) {
            /* D4-P2-31：中断不悬挂等子进程自然结束——杀直接子进程 +
             * 关 job 杀净进程树，fix 在动作边界消费中断旗标做回滚 */
            TerminateProcess(pi.hProcess, 1);
            interrupted = 1;
            exited = 1;
            if (hjob) { CloseHandle(hjob); hjob = NULL; }
        }
        if (!progressed && (out_open || err_open || !exited)) Sleep(10);
    }
    CloseHandle(out_r);
    CloseHandle(err_r);
    if (stdin_thread) {
        /* D4-P2-37：不再 TerminateThread（线程可能在持有堆锁/关键段时被
         * 杀，导致后续分配死锁）。进程已退出/被终止 → 写端必然 broken
         * pipe，写线程自行退出；限时 Join 等它。超时仍未退出时只关线程
         * 句柄、不释放 job（线程仍持有它，释放是 use-after-free），
         * 句柄与 job 泄漏给进程退出时回收——线程终会因 broken pipe
         * 自行退出，不悬挂。未在真机验证。 */
        if (WaitForSingleObject(stdin_thread, 10000) != WAIT_OBJECT_0) {
            CloseHandle(stdin_thread);
            /* job 泄漏：stdin_writer 仍可能访问它，此处不 free(job) */
        } else {
            CloseHandle(stdin_thread);
            free(job);
        }
    }
    /* 正常退出也关 job 句柄：KILL_ON_JOB_CLOSE 杀净残留孙进程 */
    if (hjob) CloseHandle(hjob);

    DWORD code = 0;
    if (!GetExitCodeProcess(pi.hProcess, &code)) code = 0xFFFFFFFFUL;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    EngResult r;
    if (interrupted) {
        /* D4-P2-31：中断收尾与超时同顺序（截断标记在前），rc=-1；
         * fix 在动作边界消费 eng_interrupted() 做回滚。 */
        win_append_trunc_note(&errb, trunc[0], trunc[1]);
        if (errb.len) sb_add(&errb, "\n");
        sb_add(&errb, "ccs-audit: interrupted: Ctrl-C/Ctrl-Break received; child process terminated");
        r.rc = -1;
        r.out = outb.buf ? outb.buf : xstrdup("");
        r.err = errb.buf ? errb.buf : xstrdup("");
        r.truncated = trunc[0] || trunc[1];
        return r;
    }
    if (timed_out) {
        /* P1-6：截断标记在超时注记之前（与 posix.c 同顺序），两行并存互不覆盖。 */
        win_append_trunc_note(&errb, trunc[0], trunc[1]);
        if (errb.len) sb_add(&errb, "\n");
        char note[128];
        snprintf(note, sizeof(note),
                 "ccs-audit: timeout: command exceeded %llu ms; process terminated",
                 (unsigned long long)eff_timeout_ms);
        sb_add(&errb, note);
        r.rc = -1;
        r.out = outb.buf ? outb.buf : xstrdup("");
        r.err = errb.buf ? errb.buf : xstrdup("");
        r.truncated = trunc[0] || trunc[1];
        return r;
    }
    /* P1-6：正常退出也须带截断标记（否则超限输出被静默截断、无从察觉）。 */
    win_append_trunc_note(&errb, trunc[0], trunc[1]);
    if (job_degraded) {
        if (errb.len) sb_add(&errb, "\n");
        sb_add(&errb, "ccs-audit: job object unavailable; "
                      "timeout kills direct child only");
    }
    if (drain_timed_out) {
        if (errb.len) sb_add(&errb, "\n");
        sb_add(&errb, "ccs-audit: pipe drain deadline exceeded "
                      "after child exit; grandchildren killed");
        r.rc = -1;
        r.out = outb.buf ? outb.buf : xstrdup("");
        r.err = errb.buf ? errb.buf : xstrdup("");
        r.truncated = 1;
        return r;
    }
    /* deep44 A-16: exit code 259 is a real code
     * (ERROR_NO_MORE_ITEMS), not STILL_ACTIVE, once the
     * wait has completed. */
    r.rc = exited ? (int)code : -1;
    r.out = outb.buf ? outb.buf : xstrdup("");
    r.err = errb.buf ? errb.buf : xstrdup("");
    r.truncated = trunc[0] || trunc[1];
    return r;
}

static EngResult run_process(const char *const *argv, const char *stdin_data)
{
    return run_process_timeout_ex(argv, stdin_data, 0, 0);
}

EngResult eng_shell_argv_stdin(const char *argv[], const char *stdin_data)
{
    if (!argv || !argv[0]) return result_error("eng_shell_argv: empty argv");
    return run_process((const char *const *)argv, stdin_data);
}

EngResult eng_shell_argv_timeout_ms(const char *argv[], long timeout_ms)
{
    if (!argv || !argv[0]) return result_error("eng_shell_argv: empty argv");
    return run_process_timeout_ex((const char *const *)argv, NULL, timeout_ms, 0);
}

EngResult eng_shell_argv_long(const char *argv[], const char *stdin_data,
                              long timeout_secs)
{
    if (!argv || !argv[0]) return result_error("eng_shell_argv: empty argv");
    long ms = timeout_secs > 0 ? timeout_secs * 1000L : 0;
    return run_process_timeout_ex((const char *const *)argv, stdin_data, ms, 1);
}

EngResult eng_shell_argv(const char *argv[])
{
    return eng_shell_argv_stdin(argv, NULL);
}

EngResult eng_shell(const char *cmd)
{
    if (!cmd) return result_error("eng_shell: NULL cmd");
    /* D5-P1-3：与 posix.c 同口径——PowerShell -Command 同样以换行分隔语句，
     * 含换行的命令串一律拒绝执行（txn 层 static_payload_check 已在入队时
     * 拒，此处是执行入口的最后一道防线）。未在 Windows 真机验证。 */
    if (strchr(cmd, '\n') || strchr(cmd, '\r'))
        return result_error("eng_shell: 拒绝含换行符的命令串");
    /* 仅限全静态载荷（§3 纪律）；-Command 是字符串入口，动态值禁止走此路 */
    char *full = str_fmt(PS_UTF8_PREFIX "%s", cmd);
    const char *argv[6];
    argv[0] = "powershell.exe";
    argv[1] = "-NoProfile";
    argv[2] = "-NonInteractive";
    argv[3] = "-Command";
    argv[4] = full;
    argv[5] = NULL;
    EngResult r = eng_shell_argv(argv);
    free(full);
    return r;
}

/* ---- 文件原语（C stdio 实现，与 posix.c 同语义） ---- */
int eng_read(const char *path, char **buf, size_t *len)
{
    /* D4-P2-32：不可用路径（非 ASCII / 超 MAX_PATH）直接拒绝 */
    if (!win_path_usable(path)) return -1;
    /* C-P1-3（deep10，代码级）：目录/设备类目标拒绝（Windows 无
     * FIFO open 阻塞语义；与 posix 常规文件校验同口径）。 */
    {
        DWORD attr = GetFileAttributesA(path);
        if (attr != INVALID_FILE_ATTRIBUTES &&
            (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)))
            return -1;
    }
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    struct sbuf sb;
    sb_init(&sb);
    char chunk[8192];
    size_t rd;
    int bad = 0;
    while ((rd = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        /* 资源上限：与 posix.c 同口径（M6）。 */
        if (sb.len + rd > CCS_ENG_MAX_READ_BYTES) { bad = 1; break; }
        if (sb_addn(&sb, chunk, rd) != 0) { bad = 1; break; }
    }
    if (ferror(f)) bad = 1;
    fclose(f);
    if (bad) { sb_free(&sb); return -1; }
    if (!len && sb.buf && memchr(sb.buf, '\0', sb.len)) {
        sb_free(&sb); return -1; /* embedded NUL: text fail-closed */
    }
    if (!sb.buf) { sb.buf = xstrdup(""); sb.cap = 1; }
    *buf = sb.buf;
    if (len) *len = sb.len;
    return 0;
}

int eng_write(const char *path, const char *buf, size_t len)
{
    /* D4-S8（Windows best-effort）：重解析点（符号链接/junction）拒绝
     * 跟随写；只读目标明确失败（与 posix.c 的无写位语义对齐）。残余：
     * 仍是 check-then-open（Windows 无 O_NOFOLLOW 等价物），检查与
     * fopen 之间存在换链窗口；生产代码零调用点（仅自检调用）。 */
    /* D4-P2-32：不可用路径（非 ASCII / 超 MAX_PATH）直接拒绝 */
    if (!win_path_usable(path)) return -1;
    DWORD attr = GetFileAttributesA(path);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) return -1;
        if (attr & FILE_ATTRIBUTE_READONLY) return -1;
    }
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int bad = 0;
    if (len > 0 && fwrite(buf, 1, len, f) != len) bad = 1;
    if (fclose(f) != 0) bad = 1;
    return bad ? -1 : 0;
}

int eng_realpath(const char *p, char *out, size_t n)
{
    /* D4-P2-30/D4-P2-32：GetFinalPathNameByHandleA 真实解析重解析点
     * （符号链接/联接 junction），不再是纯词法规范化；句柄打开失败
     * 回落 GetFullPathNameA（词法，行为与修前一致）。返回路径去
     * "\\?\" 前缀（调用方比较路径时不希望带前缀）。不可用路径
     * （非 ASCII / 超 MAX_PATH）直接 -1。未在真机验证。 */
    HANDLE h;
    DWORD need;
    if (!win_path_usable(p) || !out || n == 0) return -1;
    h = CreateFileA(p, 0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        need = GetFinalPathNameByHandleA(h, out, (DWORD)n, FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (need != 0 && need < (DWORD)n) {
            if (strncmp(out, "\\\\?\\", 4) == 0) {
                size_t rest = strlen(out + 4);
                memmove(out, out + 4, rest + 1);
            }
            return 0;
        }
        /* 句柄解析失败：回落词法规范化 */
    }
    need = GetFullPathNameA(p, (DWORD)n, out, NULL);
    if (need == 0 || need >= (DWORD)n) return -1;
    return 0;
}

int eng_exists(const char *path)
{
    if (!path) return 0;
    /* D4-P2-32：不可用路径报“不存在”（ANSI mangling 可能把路径
     * 指向另一个文件，报存在是更坏的假阳性）。 */
    if (!win_path_usable(path)) return 0;
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

int eng_is_regular_file(const char *path)
{
    if (!path || !win_path_usable(path)) return 0;
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

int eng_is_executable_file(const char *path)
{
    /* Windows 无 X 位语义：普通文件即视为可执行体候选（扩展名由调用方语境决定）。 */
    return eng_is_regular_file(path);
}

int eng_is_directory(const char *path)
{
    if (!path || !win_path_usable(path)) return 0;
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

int eng_lexists(const char *path)
{
    return eng_exists(path); /* Windows 无 lstat 等价物，属性存在即算 */
}

static int cmp_str(const void *a, const void *b)
{
    const char *const *sa = a, *const *sb = b;
    return strcmp(*sa, *sb);
}

int eng_listdir(const char *path, char ***names, size_t *n)
{
    /* D4-P2-32：不可用路径直接拒绝。D4-P2-34：FindFirstFileA 把路径
     * 中的 [ ] 当通配符字符类解析（含 [ ] * ? 的目录名会被误展开），
     * 且无转义机制，诚实拒绝（-1），不静默枚举错误集合。 */
    if (!win_path_usable(path)) return -1;
    if (strpbrk(path, "*?[]")) return -1;
    size_t plen = strlen(path);
    int has_sep = plen > 0 && (path[plen - 1] == '\\' || path[plen - 1] == '/');
    char *pattern = str_fmt("%s%s*", path, has_sep ? "" : "\\");
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) return -1;
    struct strvec sv = {0};
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
            continue;
        sv_push_dup(&sv, fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    if (sv.n > 1) qsort(sv.v, sv.n, sizeof(char *), cmp_str);
    /* 空目录也返回非 NULL 数组：调用方常直接 qsort(names, n)，NULL 基址
     * 会触发 UBSan nonnull 检查（与 POSIX 侧同款加固）。 */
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

void eng_set_argv0(const char *a0)
{
    (void)a0; /* Windows eng_self_dir 走 GetModuleFileNameA，无需 argv[0]+PATH 回退 */
}

int eng_self_dir(char *out, size_t n)
{
    char tmp[MAX_PATH];
    DWORD got = GetModuleFileNameA(NULL, tmp, (DWORD)sizeof(tmp));
    if (got == 0 || got >= (DWORD)sizeof(tmp)) return -1;
    char *slash = strrchr(tmp, '\\');
    char *slash2 = strrchr(tmp, '/');
    if (slash2 && (!slash || slash2 > slash)) slash = slash2;
    if (!slash) return -1;
    *slash = '\0';
    if (strlen(tmp) + 1 > n) return -1;
    strcpy(out, tmp);
    return 0;
}

/* ---- 平台探测 ---- */
static struct eng_platform g_platform;
static int g_probed = 0;

void eng_probe_refresh(void) { g_probed = 0; }

#ifdef CCS_SELFTEST_BUILD
/* 仅测试构建可见的平台注入点（见 engine.h 注释；与 posix.c 同口径）。
 * Windows 构建此前缺这组定义，platform 自检组调用即链接失败；
 * deep9 P1-18 补齐（svc 注入供 fake systemctl 桩组使用）。 */
static int g_probe_override_os = -1;
static int g_probe_override_win_noeng = 0;
static int g_probe_override_svc = -1;
void eng_probe_inject_os(OsKind os) { g_probe_override_os = (int)os; g_probe_override_win_noeng = 0; g_probed = 0; }
void eng_probe_inject_windows_host_no_engine(void) { g_probe_override_os = (int)OS_OTHER; g_probe_override_win_noeng = 1; g_probed = 0; }
void eng_probe_inject_svc(ServiceMgrKind svc) { g_probe_override_svc = (int)svc; g_probed = 0; }
void eng_probe_inject_clear(void) { g_probe_override_os = -1; g_probe_override_win_noeng = 0; g_probe_override_svc = -1; g_probed = 0; }
#endif

const struct eng_platform *eng_probe(void)
{
#ifdef CCS_SELFTEST_BUILD
    if (g_probe_override_os >= 0) {
        memset(&g_platform, 0, sizeof(g_platform));
        g_platform.os = (OsKind)g_probe_override_os;
        g_platform.host_windows_no_engine = g_probe_override_win_noeng;
        snprintf(g_platform.shell, sizeof(g_platform.shell), "powershell.exe");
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
    g_platform.os = OS_WINDOWS;
    /* distro/version 在 Windows 无对应语义，留空；
     * pkg 无统一包管理器（见 eng_pkg_install），fw/svc 恒 NONE：
     * 防火墙由 vendor 直调 netsh（§5），服务经 eng_service 的
     * sc.exe 语义实现而不依赖 SVC_* 探测分派——
     * SVC_NONE 在此表示「无 posix 式服务管理器」，eng_service 的
     * Windows 实现不以 svc 字段为前置条件，与 posix.c 语义自洽。 */
    g_platform.pkg = PKG_NONE;
    g_platform.fw = FW_NONE;
    g_platform.svc = SVC_NONE;
#ifdef CCS_SELFTEST_BUILD
    if (g_probe_override_svc >= 0)
        g_platform.svc = (ServiceMgrKind)g_probe_override_svc;
#endif
    snprintf(g_platform.shell, sizeof(g_platform.shell), "powershell.exe");
    g_probed = 1;
    return &g_platform;
}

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

/* P0-4：Windows 构建恒为支持平台（eng_probe 恒返 OS_WINDOWS）。 */
int eng_platform_supported(void)
{
    return eng_probe()->os != OS_OTHER;
}

/* A5（deep8）：_WIN32 原生构建含 Windows 引擎；见 engine.h。 */
int eng_has_windows_engine(void)
{
    return 1;
}

/* ---- 服务语义（sc.exe 查询/停止/改启动类型） ----
 * deep10 D-12：禁用/启用一律 sc.exe config，不再 Set-Service——
 * Get/Set-Service 不枚举驱动服务（mrxsmb10 等），对驱动服务必报
 * 找不到服务并可能 abort 整批 txn；sc.exe config 对普通服务与
 * 驱动服务同样有效（写 Services\<name>\Start）。同类全扫：
 * DISABLE/MASK/ENABLE/UNMASK 四条路径共用 svc_startup_type。
 * deep10 D-14：IS_ENABLED 语义 = "未被禁用"——START_TYPE
 * 0/1/2/3（BOOT/SYSTEM/AUTO/DEMAND-Manual）均已启用，只有
 * 4 DISABLED（或服务不存在）为未启用。Manual+触发启动是
 * wuauserv/WAS 等系统服务的默认形态，不是禁用；危险服务面
 * "必须 Disabled" 的更严判定由 vendor 用 win_sc_start_type
 * 单独做（checks.c），不借用本语义。 */
static void fill_diag(EngResult *diag, EngResult *r)
{
    if (!diag) { eng_result_free(r); return; }
    diag->rc = r->rc;
    diag->out = r->out;
    diag->err = r->err;
    diag->truncated = r->truncated; /* deep29 B-P2-2 */
    r->out = r->err = NULL;
}

/* sc.exe 错误码判定（1060=未安装，1062=未启动，1056=已运行）：
 * 按 "FAILED <code>" 词界匹配（winutil），不再裸子串。 */
static int sc_output_has_code(const EngResult *r, int code)
{
    return (r->out && win_sc_error_is(r->out, code)) ||
           (r->err && win_sc_error_is(r->err, code));
}

/* 改启动类型：sc.exe config <name> start= <type>（注意 sc.exe
 * 语法要求 "start=" 后跟空格分隔的值）。type 为 "disabled"/"auto"。
 * 服务名是独立 argv 元素，无 shell 注入面；驱动服务同样适用。 */
static EngResult svc_startup_type(const char *unit, const char *type)
{
    const char *argv[7];
    argv[0] = "sc.exe";
    argv[1] = "config";
    argv[2] = unit;
    argv[3] = "start=";
    argv[4] = type;
    argv[5] = NULL;
    return eng_shell_argv(argv);
}

static EngResult svc_disable(const char *unit)
{
    return svc_startup_type(unit, "disabled");
}

static EngResult svc_sc(const char *verb, const char *unit)
{
    const char *argv[4];
    argv[0] = "sc.exe";
    argv[1] = verb;
    argv[2] = unit;
    argv[3] = NULL;
    return eng_shell_argv(argv);
}

/* deep12 B-P2-5：sc stop/start 异步——命令返回时服务常仍在
 * STOP_PENDING/START_PENDING，紧随的复扫竞态误判（危险服务
 * "未运行"假 PASS、必需服务"未运行"假 FAIL）。轮询 sc query
 * 至终态（1=STOPPED / 4=RUNNING），上限约 30 秒；服务不存在
 * （1060）视为已停止终态。返回 0=达终态，-1=超时/查询失败。 */
static int svc_wait_state(const char *unit, int target)
{
    /* deep33 B-P2-4：总期限 30 秒（旧口径 120 次×单次
     * 最长 60 秒超时理论远超注释）；单次 query 超时取
     * min(5 秒, 剩余)。 */
    ULONGLONG deadline = GetTickCount64() + 30000ULL;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) return -1;
        long qto = (long)(deadline - now);
        if (qto > 5000) qto = 5000;
        const char *qargv[4];
        qargv[0] = "sc.exe"; qargv[1] = "query"; qargv[2] = unit;
        qargv[3] = NULL;
        EngResult r = eng_shell_argv_timeout_ms(qargv, qto);
        if (r.truncated) { eng_result_free(&r); return -1; }
        if (r.rc == 0 && r.out && win_sc_state(r.out) == target) {
            eng_result_free(&r);
            return 0;
        }
        if (sc_output_has_code(&r, 1060)) {
            eng_result_free(&r);
            return target == 1 ? 0 : -1;
        }
        eng_result_free(&r);
        Sleep(250);
    }
    return -1;
}

int eng_service(EngSvcOp op, const char *unit, EngResult *diag)
{
    if (diag) { diag->rc = 0; diag->out = NULL; diag->err = NULL; diag->truncated = 0; }
    if (!unit || !*unit) {
        EngResult e = result_error("eng_service: empty unit");
        fill_diag(diag, &e);
        return -1;
    }
    /* deep34 A-P1-2：关键服务停/禁/屏蔽/杀/重载在引擎层
     * 同锁（绕过 txn 排队的直调亦拒）；保活方向与查询放行。 */
    if ((op == ENGSVC_STOP || op == ENGSVC_DISABLE ||
         op == ENGSVC_MASK || op == ENGSVC_KILL ||
         op == ENGSVC_RELOAD) &&
        eng_win_critical_service(unit)) {
        EngResult e = result_error(
            "eng_service: Windows critical service change refused");
        fill_diag(diag, &e);
        return -1;
    }
    switch (op) {
    case ENGSVC_IS_MASKED:
        return 1; /* Windows 无 mask 语义：恒未 masked（B-P2-4） */
    case ENGSVC_IS_ACTIVE: {
        EngResult r = svc_sc("query", unit);
        if (r.rc < 0 || r.truncated) { fill_diag(diag, &r); return -1; }
        if (r.rc == 0 && r.out && win_sc_state(r.out) == 4) { /* STATE 4=RUNNING */
            eng_result_free(&r);
            return 0;
        }
        if (r.rc == 0 && r.out) {
            int st = win_sc_state(r.out);
            if (st == 1) { /* STOPPED */
                eng_result_free(&r);
                return 1;
            }
            /* deep12 B-P2-5：pending 态（2 START_PENDING /
             * 3 STOP_PENDING 等）返回未知 -1，不计未运行——
             * 调用方走 WARN 而非假 PASS/假 FAIL。 */
            fill_diag(diag, &r);
            return -1;
        }
        if (sc_output_has_code(&r, 1060)) {
            /* 服务根本不存在（不可能处于运行状态）→ "假" */
            eng_result_free(&r);
            return 1;
        }
        fill_diag(diag, &r);
        return -1;
    }
    case ENGSVC_IS_ENABLED: {
        EngResult r = svc_sc("qc", unit);
        if (r.rc < 0 || r.truncated) { fill_diag(diag, &r); return -1; }
        if (r.rc != 0) {
            int missing = sc_output_has_code(&r, 1060);
            eng_result_free(&r);
            return missing ? 1 : -1;
        }
        /* sc qc 输出形如 "START_TYPE         : 3   DEMAND_START"。
         * D-14：0 BOOT / 1 SYSTEM / 2 AUTO / 3 DEMAND(Manual) 均
         * 已启用（Manual+触发是 wuauserv 等默认形态，非禁用）；
         * 只有 4 DISABLED 为未启用。 */
        int st = r.out ? win_sc_start_type(r.out) : -1;
        if (st < 0) { fill_diag(diag, &r); return -1; }
        eng_result_free(&r);
        if (st >= 0 && st <= 3) return 0;
        if (st == 4) return 1;
        return -1;
    }
    case ENGSVC_STOP: {
        EngResult r = svc_sc("stop", unit);
        if (r.rc == 0 || sc_output_has_code(&r, 1062)) {
            eng_result_free(&r);
            /* 等终态 STOPPED（B-P2-5）；超时按失败报，不假成功 */
            if (svc_wait_state(unit, 1) != 0) {
                EngResult e = result_error("eng_service STOP: 服务未在 30 秒内停止");
                fill_diag(diag, &e);
                return -1;
            }
            return 0;
        }
        fill_diag(diag, &r);
        return -1;
    }
    case ENGSVC_DISABLE: {
        EngResult r = svc_disable(unit);
        if (r.rc == 0) { eng_result_free(&r); return 0; }
        fill_diag(diag, &r);
        return -1;
    }
    case ENGSVC_MASK: {
        /* 定死语义（M2）：Windows 无 mask 概念（无「禁用且不可被依赖
         * 拉起」的等价开关），MASK 降级映射为「禁用 + 停止」，并在
         * diag 中注明降级——注意此处成功时也填 diag（err 为说明文本），
         * 与 posix.c「成功置空」的约定不同，调用方以返回值为准判成败。 */
        EngResult r = svc_disable(unit);
        if (r.rc != 0) { fill_diag(diag, &r); return -1; }
        eng_result_free(&r);
        r = svc_sc("stop", unit);
        if (r.rc != 0 && !sc_output_has_code(&r, 1062)) {
            fill_diag(diag, &r);
            return -1;
        }
        eng_result_free(&r);
        if (svc_wait_state(unit, 1) != 0) {
            EngResult e = result_error("eng_service MASK: 服务未在 30 秒内停止");
            fill_diag(diag, &e);
            return -1;
        }
        if (diag) {
            diag->rc = 0;
            diag->out = NULL;
            diag->err = xstrdup("ENGSVC_MASK: Windows 无 mask 语义，"
                                "已降级为禁用+停止（sc.exe config start= disabled + sc stop）");
        }
        return 0;
    }
    case ENGSVC_RELOAD: {
        /* Windows 无 reload 概念：降级为 sc stop + sc start。
         * do: already-stopped service stays stopped (1062 =
         * not started -> no-op success, never start it). */
        EngResult r = svc_sc("stop", unit);
        if (r.rc != 0 && sc_output_has_code(&r, 1062)) {
            eng_result_free(&r);
            if (diag) {
                diag->rc = 0;
                diag->out = NULL;
                diag->err = xstrdup("ENGSVC_RELOAD: 服务未运行，未 reload/未拉起（配置已落盘）");
            }
            return 0;
        }
        if (r.rc != 0) {
            fill_diag(diag, &r);
            return -1;
        }
        eng_result_free(&r);
        if (svc_wait_state(unit, 1) != 0) {
            EngResult e = result_error("eng_service RELOAD: 服务未在 30 秒内停止");
            fill_diag(diag, &e);
            return -1;
        }
        r = svc_sc("start", unit);
        if (r.rc != 0) { fill_diag(diag, &r); return -1; }
        eng_result_free(&r);
        if (svc_wait_state(unit, 4) != 0) {
            EngResult e = result_error("eng_service RELOAD: 服务未在 30 秒内启动");
            fill_diag(diag, &e);
            return -1;
        }
        if (diag) {
            diag->rc = 0;
            diag->out = NULL;
            diag->err = xstrdup("ENGSVC_RELOAD: Windows 无 reload 语义，已降级为 sc stop + sc start");
        }
        return 0;
    }
    case ENGSVC_KILL: {
        /* Windows 服务无 cgroup 范围 kill 语义：降级为 sc stop
         * （强制终止服务进程会丢未保存状态且可能触发恢复策略）。
         * D4-P2-34：成功时同样在 diag 注明降级（与 MASK/RELOAD 同口径，
         * dry-run 明细另见 txn.c action_desc 的 Windows 降级标注）。 */
        EngResult r = svc_sc("stop", unit);
        if (r.rc == 0 || sc_output_has_code(&r, 1062)) {
            eng_result_free(&r);
            if (svc_wait_state(unit, 1) != 0) {
                EngResult e = result_error("eng_service KILL: 服务未在 30 秒内停止");
                fill_diag(diag, &e);
                return -1;
            }
            if (diag) {
                diag->rc = 0;
                diag->out = NULL;
                diag->err = xstrdup("ENGSVC_KILL: Windows 无服务进程 kill 语义，"
                                    "已降级为 sc stop（未强制终止进程）");
            }
            return 0;
        }
        fill_diag(diag, &r);
        return -1;
    }
    case ENGSVC_START: { /* 仅供失败后逆向恢复服务状态 */
        EngResult r = svc_sc("start", unit);
        if (r.rc == 0 || sc_output_has_code(&r, 1056)) {
            eng_result_free(&r);
            if (svc_wait_state(unit, 4) != 0) {
                EngResult e = result_error("eng_service START: 服务未在 30 秒内启动");
                fill_diag(diag, &e);
                return -1;
            }
            return 0;
        }
        fill_diag(diag, &r);
        return -1;
    }
    case ENGSVC_ENABLE: /* 仅供失败后逆向恢复服务状态 */
    case ENGSVC_UNMASK: { /* 仅供失败后逆向恢复服务状态：MASK 降级为禁用+停止，
                             * 其逆向 UNMASK 对应降级为启用（不拉起服务）。 */
        EngResult r = svc_startup_type(unit, "auto");
        if (r.rc != 0) { fill_diag(diag, &r); return -1; }
        eng_result_free(&r);
        if (diag) {
            diag->rc = 0;
            diag->out = NULL;
            diag->err = xstrdup(op == ENGSVC_UNMASK
                ? "ENGSVC_UNMASK: Windows 无 mask 语义，已按启用（Automatic）执行（未拉起服务；原始启动类型未记录）"
                : "ENGSVC_ENABLE: 已按 Automatic 恢复（原始启动类型未记录，可能是 Manual）");
        }
        return 0;
    }
    default: {
        EngResult e = result_error("eng_service: unknown op");
        fill_diag(diag, &e);
        return -1;
    }
    }
}

/* ---- 防火墙语义：Windows 不走本函数（设计 §5 定死） ----
 * Windows 防火墙无平台分叉需求，vendor 直调 netsh advfirewall 的
 * argv（见 vendor/windows/checks.c 的 win_firewall_profiles）；
 * 本函数按 eng_probe 分派在 Windows 下恒无意义，恒返回负值。 */
int eng_fw_rule(EngFwOp op, const char *rule)
{
    (void)op;
    (void)rule;
    return -1;
}

/* ---- 包安装：Windows 无统一包管理器路径，M2 不实现 ----
 * winget/Chocolatey 均非系统必备组件，探测与分派留待后续批次；
 * PKG_INSTALL 动词在 Windows 上会得到本函数的负值并按 RUN_REQ
 * 语义中止本项（不盲目执行），与 FAIL-with-reason 纪律一致。 */
int eng_pkg_install(const char *const *pkgs, int npkgs)
{
    (void)pkgs;
    (void)npkgs;
    return -1;
}
const char *eng_pkg_install_last_error(void) { return ""; }
int eng_apt_update_once(void) { return 0; } /* Windows 无 apt */
const char *eng_apt_update_last_error(void) { return ""; }
int eng_apt_lists_fresh(void) { return 1; }
int eng_dpkg_interrupted(const char *out, const char *err,
                         int rc)
{
    (void)out; (void)err;
    return rc < 0;
}
/* deep39 B-P1-7：deadline 状态 stub（Windows 无装包路径，
 * 状态仍记录供判定一致性；未真机验证） */
static long g_eng_deadline_end = 0;
void eng_set_round_deadline_end(long epoch_secs)
{ g_eng_deadline_end = epoch_secs; }
int eng_round_deadline_is_set(void) { return g_eng_deadline_end > 0; }
long eng_round_deadline_remaining(void)
{
    if (g_eng_deadline_end <= 0) return -1;
    return g_eng_deadline_end - (long)time(NULL);
}

#else /* !_WIN32 */

/* 非 Windows 构建：本文件为空 TU（不定义任何 eng_* 符号，
 * engine 实现由 posix.c 提供）。保留一条 typedef 避免空 TU 警告。 */
typedef int ccs_windows_engine_disabled_tu;

#endif /* _WIN32 */
