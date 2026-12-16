/* engine.h — 平台执行底座接口（设计文档 §5）。
 * 平台差异（shell、服务管理、包管理、路径）全部收敛在本层；
 * vendor 只调语义函数与 argv 原语，不拼平台命令字符串。 */
#ifndef CCS_ENGINE_H
#define CCS_ENGINE_H

#include <stddef.h>

/* deep16 B-P1-8：truncated=任一流超捕获上限被截断。解析型调用方
 * （dpkg 表/auditpol/secedit/服务列表等）必须查此字段：截断即
 * UNSUPPORTED/WARN，绝不以“条目缺失”判 PASS。err 中另有
 * "ccs-audit: output truncated" 标记行（诊断用）。 */
typedef struct { int rc; char *out; char *err; int truncated; } EngResult;
/* rc 是审计信号而非诊断信息（systemctl is-active 非零=未运行），
 * scan 判定必须消费 rc；out/err 分离捕获，不做 2>&1 合并。
 * rc 约定：>=0 为子进程退出码（信号退出为 128+signo）；<0 为引擎层错误
 * （fork/exec 失败等），诊断在 err 中。out/err 所有权归 caller，
 * 用完必须调 eng_result_free。 */

void eng_result_free(EngResult *r);            /* 释放 out/err */
EngResult eng_shell(const char *cmd);          /* 平台默认 shell 执行命令串（仅限全静态载荷） */
EngResult eng_shell_argv(const char *argv[]);  /* 参数数组直传（execvp），杜绝 shell 注入 */
/* 带 stdin 载荷的 argv 执行：stdin_data 喂子进程 stdin（凭据通道，不进 argv/ps） */
EngResult eng_shell_argv_stdin(const char *argv[], const char *stdin_data);
/* D11-P1-1：带单次超时（毫秒）的 argv 执行。timeout_ms>0 时本次
 * 子进程超时取 min(timeout_ms, 全局 cmd_timeout)；<=0 用全局值。
 * forensics 把剩余时间预算传进来，畸形输入（递归视图 sqlite 等）
 * 拖住的子进程在预算内被终止，不再固定等满 60 秒。 */
EngResult eng_shell_argv_timeout_ms(const char *argv[], long timeout_ms);
/* deep13 B：已知长耗时操作（apt update/full-upgrade/install/purge、
 * 服务 stop 等）的显式单次预算。timeout_secs>0 时本次超时取
 * max(全局 cmd_timeout, min(timeout_secs, 3600))——60 秒全局上限会把
 * 真机 apt 升级/装包中途杀掉（Debian 真机 UFW/自动更新/安全更新
 * 全灭的共同根因之一）；硬顶 3600 仍不允许无上限。<=0 用全局值。
 * stdin_data 同 eng_shell_argv_stdin。 */
EngResult eng_shell_argv_long(const char *argv[], const char *stdin_data,
                              long timeout_secs);

/* 0=成功，buf malloc'd（多补 1 字节 NUL）。
 * C-P1-3（deep10）：原语层防阻塞/防特殊文件——POSIX 以
 * O_RDONLY|O_NONBLOCK 打开 + fstat 校验常规文件（FIFO/设备/套接字
 * 一律拒绝，绝不在 open/read 上无限阻塞）；符号链接仍跟随（/etc
 * 配置链接是合法形态），但链接指向 FIFO/设备同样被 fstat 拒绝。
 * 例外通道：/proc/ 与 /sys/ 下的内核伪文件允许非常规（其 stat
 * 本就多为常规，此为纵深保留）；其余特殊文件须调用方另行处理，
 * 不得借 eng_read 读取。Windows 无 FIFO 阻塞语义，以属性拒绝
 * 目录/设备类目标（代码级，未真机验证）。 */
/* len=NULL 为文本口径：内嵌 NUL 或超上限返回 -1（调用方不得把
 * 读取失败当文件不存在假 PASS，安全相关判定须 WARN/UNSUPPORTED）；
 * 二进制内容须传 len 取真实长度。 */
int  eng_read(const char *path, char **buf, size_t *len);
/* 单次文件读取上限（M6 资源预算）：eng_read 读入超过上限时失败，
 * 防止攻击者用超大 authorized_keys/rc/Web 文件让 root 扫描耗尽内存。
 * 64 MiB 远高于任何配置/密钥类文件；超过上限的文件在扫描端被跳过
 * （调用方按读取失败处理），属已知限制。 */
#define CCS_ENG_MAX_READ_BYTES (64u * 1024u * 1024u)
int  eng_write(const char *path, const char *buf, size_t len); /* 0=成功；目标只读（无写位）返回 -1 */
int  eng_realpath(const char *p, char *out, size_t n);      /* 符号链接快照用；循环链接返回 -1 */
int  eng_exists(const char *path);
/* U4（deep9 修复轮）：存在性不等于可用性。eng_is_regular_file：stat
 * 跟随符号链接后为普通文件；eng_is_executable_file：普通文件且
 * access(X_OK)（目录的 X 位是搜索权限，必须先排除目录）；
 * eng_is_directory：跟随链接后为目录。判定"已安装/可用"一律用后三者，
 * eng_exists 只用于"有无此路径"语义（如应不存在、目录遍历起点）。 */
int  eng_is_regular_file(const char *path);
int  eng_is_executable_file(const char *path);
int  eng_is_directory(const char *path);
int  eng_lexists(const char *path); /* lstat 语义：悬空符号链接也算存在（应不存在/还原快照判定） */
int  eng_listdir(const char *path, char ***names, size_t *n); /* 目录枚举（已排序），不解析 find 输出 */
void eng_listdir_free(char **names, size_t n);
int  eng_self_dir(char *out, size_t n);        /* exe 自身所在目录 */
void eng_set_argv0(const char *a0);            /* 保存 argv[0]：OpenBSD 无 proc_pathname sysctl，eng_self_dir 靠它+PATH 搜索回退；main 启动时调用一次 */
void eng_set_cmd_timeout(long secs);           /* 子进程执行超时（秒）：main 读 [core] cmd_timeout_secs 后注入；引擎默认 60，<=0 回落 60（不允许无上限，高-2）。超时返回 rc=-1 且 err 注明 timeout */
#ifdef _WIN32
/* D5-P1-7：经校验的系统根目录（读系统配置，非进程环境变量）。
 * 0=成功并写入 out（去尾部反斜杠的 X:\... 形）；-1=无法确定或环境值
 * 与系统值不一致（调用方 fail-closed，不回落、不猜）。仅 Windows 构建
 * 提供（定义见 src/engine/windows.c）；vendor 的 Windows 检查取系统
 * 根一律走它，不再各自 getenv("SystemRoot")。未在真机/MinGW 下验证。 */
int win_verified_system_root(char *out, size_t n);
#endif
int  eng_interrupted(void);              /* 1=收到 SIGINT/SIGTERM 中断（fix 面收口） */
void eng_interrupt_reset(void);          /* 清零中断旗标（测试隔离用） */
void eng_interrupt_raise(void);          /* 仅置 volatile 旗标，信号 handler 内 async-signal-safe */           /* 子进程执行超时（秒）：main 读 [core] cmd_timeout_secs 后注入；引擎默认 60，<=0 回落 60（不允许无上限，高-2）。超时返回 rc=-1 且 err 注明 timeout */

typedef enum { PKG_NONE, PKG_APT, PKG_DNF, PKG_PACMAN, PKG_ZYPPER, PKG_APK,
               PKG_PKG, PKG_PKG_ADD, PKG_PKGSRC } PkgMgr;

typedef enum { OS_LINUX, OS_WINDOWS, OS_FREEBSD, OS_OPENBSD, OS_NETBSD, OS_OTHER } OsKind;
typedef enum { FW_NONE, FW_UFW, FW_FIREWALLD, FW_NFT, FW_PF } FirewallKind;
typedef enum { SVC_NONE, SVC_SYSTEMD, SVC_OPENRC, SVC_RCD } ServiceMgrKind;

struct eng_platform {
    OsKind       os;
    char         distro[32];   /* Linux: /etc/os-release 的 ID */
    char         version[32];  /* 发行版版本 */
    PkgMgr       pkg;
    FirewallKind fw;
    ServiceMgrKind svc;
    char         shell[256];   /* 探测到的执行 shell 实路径 */
    /* A5（deep8）：APE 在 Windows 宿主上运行时置 1——宿主是 Windows，
     * 但本构建不含原生 Windows 引擎（windows.c 只在 _WIN32 下编译），
     * scan/list-checks 仍按 OS_OTHER 拒绝，但拒绝信息须说清是
     * “Windows 宿主 + 无 Windows 引擎”而非含糊的 Other。原生
     * _WIN32 构建恒为 0；注入点可模拟（见
     * eng_probe_inject_windows_host_no_engine）。 */
    int          host_windows_no_engine;
};
const struct eng_platform *eng_probe(void);    /* 启动时一次探测并缓存 */
void eng_probe_refresh(void);                  /* 失效缓存重探（selftest 调整 PATH 后使用） */

/* 平台支持判定（P0-4，Devin 审查 §P0-4）：Linux / Windows / BSD 为支持
 * 平台（有对应 vendor 表）；OS_OTHER（如 macOS/Darwin）无表，scan 与
 * list-checks（默认路径）必须 fail-closed，绝不静默跑 Linux 表。 */
int eng_platform_supported(void);              /* 1=支持，0=不支持（OS_OTHER） */
/* A5（deep8）：本构建是否含原生 Windows 引擎。_WIN32 原生构建为 1；
 * POSIX/APE 构建恒为 0——APE 在 Windows 宿主上运行时 IsWindows() 为
 * 真，但引擎仍是 POSIX，不得冒充 Windows 引擎（scan 仍拒绝）。 */
int eng_has_windows_engine(void);
const char *eng_os_name(OsKind os);            /* "Linux"/"Windows"/"FreeBSD"/"OpenBSD"/"NetBSD"/"Other" */

#ifdef CCS_SELFTEST_BUILD
/* ---- 仅测试构建可见的平台注入点（P0-4/P1-4 回归用） ----
 * 用途：自检进程内模拟非 Linux 平台，验证 fail-closed 分支与 selftest
 * 平台分桶（本机是 Linux，无法用真实 uname 复现 macOS/Darwin）。
 * 生效范围（写清）：
 *  - 仅当编译时定义 CCS_SELFTEST_BUILD 才存在（Makefile 给
 *    src/engine/posix.o 的显式规则注入该宏，与 txn.o 的先例一致；
 *    cosmo/bsd-native 构建全局带该宏；未定义该宏的构建里符号根本不存在）。
 *  - 生产路径绝不受环境变量/配置文件/命令行改写平台判断：注入点是
 *    进程内函数调用，无 CLI 标志、无环境变量、无配置项读取它；唯一
 *    调用方是 tests/ 内的自检代码。eng_probe() 的真实路径仍是 uname。
 *  - eng_probe_inject_os() 覆盖随后 eng_probe() 返回的 os（并失效缓存）；
 *    eng_probe_inject_clear() 清除覆盖并失效缓存，恢复真实 uname 探测。
 *    调用方（自检）必须在用例结束时 clear + eng_probe_refresh()，不得
 *    把注入态泄漏给后续自检组。
 *  - eng_probe_inject_windows_host_no_engine()（A5，deep8）模拟“APE 在
 *    Windows 宿主上运行”：随后 eng_probe() 返回 os=OS_OTHER 且
 *    host_windows_no_engine=1（与真实 APE 在 Windows 上的探测结果
 *    一致）；eng_probe_inject_os() 会清掉该旗标（注入 plain os 即按
 *    该平台原生构建解释），eng_probe_inject_clear() 同样清除它。
 *  - eng_probe_inject_svc()（deep9 P1-18）只覆盖 svc 字段，其余
 *    字段仍走真实探测。fake systemctl 桩组（m2_shared/m3s_roles）
 *    在桩在 PATH 期间注入 SVC_SYSTEMD：无 systemd 的容器/CI 里
 *    /run/systemd/system 不存在，真实探测恒为 SVC_NONE，服务类
 *    断言会假 FAIL（夹具缺陷）；注入后桩的状态文件驱动断言，与
 *    有 systemd 宿主同口径。桩移除时必须 clear（eng_probe_inject_
 *    clear() 一并清 svc 覆盖）。生产探测不变：仍要求 systemctl
 *    存在且 /run/systemd/system 存在才认 SVC_SYSTEMD。 */
void eng_probe_inject_os(OsKind os);
void eng_probe_inject_clear(void);
void eng_probe_inject_windows_host_no_engine(void);
void eng_probe_inject_svc(ServiceMgrKind svc);
#endif

/* deep35 B-P2-10：中央防线 guard hook。engine 本体（eng_service/
 * eng_shell_argv/eng_shell 全部漏斗）执行前经此回调做与排队层
 * 同口径的中央判定（txn 注册 txn_step_forbidden_stdin 适配器）；
 * 回调返回非 0 即拒绝执行（rc=-1）。未注册（纯 engine 单元
 * 场景）不判定。bypass 仅供已做等价预检的内部恢复路径
 * （dpkg --configure -a 待配置集预检后）成对开关，禁止他用。 */
typedef int (*eng_central_guard_fn)(const char *const *argv,
                                    const char *stdin_data);
void eng_set_central_guard(eng_central_guard_fn fn);
void eng_central_guard_bypass_begin(void);
void eng_central_guard_bypass_end(void);

/* deep34 A-P1-2 + deep36 A-P1：Windows 关键服务名单（域/
 * 登录/网络身份面）。STOP/DISABLE/MASK/KILL/RELOAD 一律
 * 拒绝（txn 排队、sc/net argv、eng_service Windows 实现
 * 三处同查）；START/ENABLE/UNMASK 保活放行；查询放行。
 * name 与 DisplayName 同表配对（单一数据源，同集由
 * construction 保证，selftest 逐对断言唯一/非空）；
 * 合法可管理服务（wuauserv/bits/msiserver/RemoteAccess/
 * SharedAccess/iphlpsvc）不在表内，避免误伤 CIS 合法停用。 */
struct eng_win_svc_pair { const char *name; const char *disp; };
static inline const struct eng_win_svc_pair *
eng_win_critical_service_pairs(int *count_out)
{
    static const struct eng_win_svc_pair pairs[] = {
        { "ntds", "active directory domain services" },
        { "netlogon", "netlogon" },
        { "kdc", "kerberos key distribution center" },
        { "dfsr", "dfs replication" },
        { "dfs", "dfs namespace" },
        { "ntfrs", "file replication" },
        { "ismserv", "intersite messaging" },
        { "adws", "active directory web services" },
        { "certsvc", "certificate services" },
        { "dns", "dns server" },
        { "dhcpserver", "dhcp server" },
        { "termservice", "remote desktop services" },
        { "lanmanserver", "server" },
        { "lanmanworkstation", "workstation" },
        { "gpsvc", "group policy client" },
        { "profsvc", "user profile service" },
        { "eventlog", "windows event log" },
        { "rpcss", "remote procedure call (rpc)" },
        { "winmgmt", "windows management instrumentation" },
        { "samss", "security accounts manager" },
        { "cryptsvc", "cryptographic services" },
        { "dnscache", "dns client" },
        { "dhcp", "dhcp client" },
        { "nlasvc", "network location awareness" },
        { "netprofm", "network list service" },
        { "bfe", "base filtering engine" },
        { "mpssvc", "windows defender firewall" },
        { "windefend", "windows defender antivirus service" },
        { "securityhealthservice", "windows security service" },
        { "w32time", "windows time" },
        { "schedule", "task scheduler" },
        { "trustedinstaller", "windows modules installer" },
        { "sppsvc", "software protection" },
        { "lsm", "local session manager" },
        { "plugplay", "plug and play" },
        { "power", "power" },
        { "umrdpservice", "remote desktop services usermode port redirector" },
        { "sessionenv", "remote desktop configuration" },
        { "dcomlaunch", "dcom server process launcher" },
        { "rpceptmapper", "rpc endpoint mapper" },
        { "brokerinfrastructure", "background tasks infrastructure service" },
        { "systemeventsbroker", "system events broker" },
        { "umpnpmgr", "user mode driver framework" },
        { "nsi", "network store interface service" },
        { "netbt", "netbt" },
        { "afd", "ancillary function driver for winsock" },
        { "tcpip", "tcp/ip protocol driver" },
        { "ksecdd", "ksecdd" },
        { "cng", "cng" },
        { "keyiso", "cng key isolation" },
        { "fvevol", "bitlocker drive encryption driver" },
        { "volmgr", "volume manager" },
        { "partmgr", "partition manager" },
        { "appinfo", "application information" },
        { "sense", "windows defender advanced threat protection service" },
        { "vaultsvc", "credential manager" },
        { "swprv", "microsoft software shadow copy provider" },
        { "wcmsvc", "windows connection manager" },
        { "dps", "diagnostic policy service" },
        { "eventsystem", "com+ event system" },
        { "comsysapp", "com+ system application" },
        { "msdtc", "distributed transaction coordinator" },
        { "lmhosts", "tcp/ip netbios helper" },
        { "netman", "network connections" },
        { "rasman", "remote access connection manager" },
        { "sstpsvc", "secure socket tunneling protocol service" },
        { "wscsvc", "security center" },
        /* deep43 A-P2-10: role-critical services */
        { "kdssvc", "microsoft key distribution service" },
        { "clussvc", "cluster service" },
        { "vmms", "hyper-v virtual machine management" },
        { "vmcompute", "hyper-v host compute service" },
        /* deep45 A-P2 B-1 */
        { "sens", "system event notification service" },
        { "wdnissvc", "microsoft defender antivirus network inspection service" },
        { "ikeext", "ike and authip ipsec keying modules" },
        { "policyagent", "ipsec policy agent" },
        /* deep46 A-P2-2: wifi/802.1x, backup, hello,
         * smartcard/biometric, applocker execution */
        { "wlansvc", "wlan autoconfig" },
        { "dot3svc", "wired autoconfig" },
        { "eaphost", "extensible authentication protocol" },
        { "vss", "volume shadow copy" },
        { "wbengine", "block level backup engine service" },
        { "sdrsvc", "windows backup" },
        { "ngcsvc", "microsoft passport" },
        { "ngcctnrsvc", "microsoft passport container" },
        { "scardsvr", "smart card" },
        { "wbiosrvc", "windows biometric service" },
        { "appidsvc", "application identity" },
        /* deep47 A-P1-3: driver/session-level services -
         * disabling FltMgr/Ntfs/disk/storport/mountmgr/
         * volsnap breaks boot at next manual restart;
         * HTTP/seclogon/UserManager/StateRepository/
         * AppXSvc/ClipSVC/UsoSvc/WaaSMedicSvc break
         * WinRM/IIS, logon/session, app deployment and
         * update remediation. wuauserv/BITS/msiserver/
         * DiagTrack/Spooler/WSearch/SysMain stay
         * manageable (CIS legitimate disable). */
        { "fltmgr", "fltmgr" },
        { "ntfs", "ntfs" },
        { "disk", "disk" },
        { "storport", "storport" },
        { "mountmgr", "mountmgr" },
        { "volsnap", "volsnap" },
        { "http", "http" },
        { "seclogon", "secondary logon" },
        { "usermanager", "user manager" },
        { "staterepository", "state repository service" },
        { "appxsvc", "appx deployment service (appxsvc)" },
        { "clipsvc", "client license service (clipsvc)" },
        { "usosvc", "update orchestrator service" },
        { "waasmedicsvc", "windows update medic service" },
        { NULL, NULL }
    };
    if (count_out) {
        int n = 0;
        while (pairs[n].name) n++;
        *count_out = n;
    }
    return pairs;
}
static inline int eng_win_ci_eq_n(const char *a, size_t alen,
                                  const char *b)
{
    size_t bl = 0;
    while (b[bl]) bl++;
    if (alen != bl) return 0;
    for (size_t k = 0; k < alen; k++) {
        int c = (unsigned char)a[k];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != (unsigned char)b[k]) return 0;
    }
    return 1;
}
/* deep36 A-P1 通配：pattern 含 * / ? 时按通配匹配（大小写
 * 不敏感）；Stop-Service -Name 'Win*'/'*' 类通配停服务
 * 只要可能命中任一关键 name/disp 即判关键。 */
static inline int eng_win_wild_match(const char *pat, size_t plen,
                                     const char *str)
{
    size_t pi = 0, si = 0, star_pi = (size_t)-1, star_si = 0;
    while (str[si]) {
        if (pi < plen && (pat[pi] == '?' ||
            ((pat[pi] >= 'A' && pat[pi] <= 'Z'
                  ? pat[pi] + 32 : pat[pi]) == str[si]))) {
            pi++; si++;
        } else if (pi < plen && pat[pi] == '*') {
            star_pi = pi++; star_si = si;
        } else if (star_pi != (size_t)-1) {
            pi = star_pi + 1; si = ++star_si;
        } else return 0;
    }
    while (pi < plen && pat[pi] == '*') pi++;
    return pi == plen;
}
static inline int eng_win_critical_service(const char *unit)
{
    if (!unit) return 0;
    int npairs = 0;
    const struct eng_win_svc_pair *pairs =
        eng_win_critical_service_pairs(&npairs);
    /* DisplayName 整串（去首尾空白引号）比对 + 通配 */
    {
        const char *p = unit;
        while (*p == ' ' || *p == '\t' || *p == '"' || *p == '\'') p++;
        const char *e = p;
        while (*e) e++;
        while (e > p && (e[-1] == ' ' || e[-1] == '\t' ||
                         e[-1] == '"' || e[-1] == '\'')) e--;
        size_t dl = (size_t)(e - p);
        int wild = 0;
        for (size_t k = 0; k < dl; k++)
            if (p[k] == '*' || p[k] == '?') wild = 1;
        for (int i = 0; i < npairs; i++) {
            if (eng_win_ci_eq_n(p, dl, pairs[i].disp)) return 1;
            if (wild && (eng_win_wild_match(p, dl, pairs[i].disp) ||
                         eng_win_wild_match(p, dl, pairs[i].name)))
                return 1;
        }
        /* 别名显示名（同服务旧称） */
        static const char *const alias_disp[] = {
            "windows firewall", "microsoft dtc", NULL
        };
        for (int i = 0; alias_disp[i]; i++) {
            if (eng_win_ci_eq_n(p, dl, alias_disp[i])) return 1;
            if (wild && eng_win_wild_match(p, dl, alias_disp[i]))
                return 1;
        }
    }
    /* 剥引号与 .service 后缀、取末组件后比对 name */
    const char *b = unit;
    for (const char *q = unit; *q; q++)
        if (*q == '/' || *q == '\\') b = q + 1;
    while (*b == '"' || *b == '\'') b++;
    size_t n = 0;
    while (b[n] && b[n] != '"' && b[n] != '\'' && b[n] != ' ' &&
           b[n] != '\t')
        n++;
    if (n > 8) {
        const char *suf = ".service";
        size_t k = 0;
        while (k < 8 && b[n - 8 + k] &&
               (b[n - 8 + k] | 32) == suf[k]) k++;
        if (k == 8) n -= 8;
    }
    for (int i = 0; i < npairs; i++)
        if (eng_win_ci_eq_n(b, n, pairs[i].name)) return 1;
    /* deep47 A-P1-3: per-user template instances
     * (CDPUserSvc_1a2b3, WpnUserService_*, OneSyncSvc_*)
     * - the template name with a _<suffix> instance tail
     * is the same session service. */
    {
        static const char *const tmpl[] = {
            "cdpusersvc", "wpnuserservice", "onesyncsvc",
            "pimindexmaintenancesvc", "unistacksvcgroup",
            "messagingservice", "bcastdvruserservice",
            "consentuxusersvc", "credentialenrollmentmanagerusersvc",
            "devicesflowusersvc", "printworkflowusersvc",
            "penworkspacesvc", NULL
        };
        for (int i = 0; tmpl[i]; i++) {
            size_t tl = 0;
            while (tmpl[i][tl]) tl++;
            if (n > tl + 1 && b[tl] == '_' &&
                eng_win_ci_eq_n(b, tl, tmpl[i]))
                return 1;
        }
    }
    return 0;
}
/* deep36 A-P2：required_services 显示名归一——声明写
 * DisplayName 时映射回服务 Name（大小写不敏感整串）；
 * 已是 Name 或未知原样小写拷贝。返回 1=命中配对表。 */
static inline int eng_win_service_canonical(const char *unit,
                                            char *buf, size_t bufsz)
{
    if (!unit || !buf || bufsz == 0) return 0;
    int npairs = 0;
    const struct eng_win_svc_pair *pairs =
        eng_win_critical_service_pairs(&npairs);
    const char *p = unit;
    while (*p == ' ' || *p == '\t' || *p == '"' || *p == '\'') p++;
    const char *e = p;
    while (*e) e++;
    while (e > p && (e[-1] == ' ' || e[-1] == '\t' ||
                     e[-1] == '"' || e[-1] == '\'')) e--;
    size_t dl = (size_t)(e - p);
    for (int i = 0; i < npairs; i++) {
        if (eng_win_ci_eq_n(p, dl, pairs[i].disp) ||
            eng_win_ci_eq_n(p, dl, pairs[i].name)) {
            size_t k = 0;
            while (pairs[i].name[k] && k + 1 < bufsz) {
                buf[k] = pairs[i].name[k];
                k++;
            }
            buf[k] = '\0';
            return 1;
        }
    }
    size_t k = 0;
    while (k < dl && k + 1 < bufsz) {
        int c = (unsigned char)p[k];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        buf[k++] = (char)c;
    }
    buf[k] = '\0';
    return 0;
}

typedef enum { ENGSVC_DISABLE, ENGSVC_MASK, ENGSVC_STOP, ENGSVC_KILL,
               ENGSVC_IS_ACTIVE, ENGSVC_IS_ENABLED, ENGSVC_RELOAD,
               /* 逆向操作：供失败后把服务恢复到修复前状态（START=拉起，
                * ENABLE=恢复启用，UNMASK=解除 mask）；deep11 E-P1-6 起
                * vendor fix 对 masked 的必需服务也直接排 UNMASK+ENABLE。
                * MASK 在无 mask 语义的平台降级为 disable+stop，其逆向 UNMASK
                * 对应降级为 enable（不拉起服务，与 systemd unmask 语义一致）。 */
               ENGSVC_START, ENGSVC_ENABLE, ENGSVC_UNMASK,
               /* B-P2-4（deep10）：查询是否处于 masked 状态（0=masked，
                * 1=未 masked，负值=不可判定）。IS_ENABLED 把 masked 与
                * disabled/static 一并归为非启用，回滚无法区分二者：
                * 原 disabled 被 MASK 后须 UNMASK 还原，原已 masked 则
                * 不得 UNMASK。无 mask 语义平台恒返回 1（未 masked）。 */
               ENGSVC_IS_MASKED } EngSvcOp;
/* 返回协议：变更类 op 0=成功/负值=错误；查询类 op 0=active(enabled)/
 * 1=inactive(disabled)/负值=错误——"假"与"错"必须可区分。
 * diag 非空且失败时填充诊断（caller 用 eng_result_free 释放），成功置空。
 *
 * ENGSVC_MASK 跨平台语义（定死，详见 docs/verb-semantics.md 同名节）：
 * systemd 平台为原生 mask（systemctl mask）；无 mask 概念的平台
 * （Windows 服务、BSD rc）必须映射为「禁用 + 停止」组合动作，且该平台的
 * findings 与 dry-run 描述中须注明「mask 降级为禁用+停止」，
 * 不得静默冒充原生 mask。
 *
 * ENGSVC_RELOAD 语义（deep17 P2-5）：只 reload、绝不 restart、
 * 绝不拉起已停服务——单元未运行时无操作成功（配置已落盘，
 * 下次启动生效，diag 注明）；运行中用 `systemctl reload` /
 * `service <unit> reload` / `rcctl reload`，不支持 reload 的
 * 单元返回失败由调用方处置，不静默 restart 中断关键服务。
 * Windows 无 reload 概念，降级为 sc stop + sc start 并在 diag
 * 注明（Windows 侧口径由其维护方同步）。详见 docs/verb-semantics.md。 */
int eng_service(EngSvcOp op, const char *unit, EngResult *diag);
/* deep41 B-P1-1: shared exact systemd state-word mapping
 * (prefetch UnitFileState and is-enabled classify must not
 * diverge; prefix matching made enabled-runtime read as
 * persistent). unitfile: 1=persistent enabled
 * (enabled/alias/generated/linked), 2=static/indirect,
 * 3=masked, 0=known not-persistent (disabled/
 * enabled-runtime/linked-runtime/transient/masked-runtime),
 * -1=unknown (empty/not-found/bad/other).
 * active: 1=active, 0=inactive/failed/activating/
 * deactivating/reloading, -1=unknown. */
int eng_systemd_unitfile_state(const char *word);
int eng_systemd_active_state(const char *word);

typedef enum { ENGFW_ADD, ENGFW_DEL, ENGFW_ENABLE, ENGFW_STATUS } EngFwOp;
/* 按 eng_probe 的 fw 字段分派：ufw 透传、firewalld 最小语义映射、
 * nft 原生片段透传；FW_NONE/pf 返回负值（不支持）。
 * ADD/DEL/ENABLE：0=成功，负值=错误。STATUS：0=已启用，1=未启用，负值=错误。 */
int eng_fw_rule(EngFwOp op, const char *rule);

/* PKG_INSTALL 动词执行体：按 eng_probe 的包管理器 argv 直传安装。
 * 0=成功，负值=错误（无包管理器/安装失败），失败语义由 txn 层按 RUN_REQ 处理。 */
int eng_pkg_install(const char *const *pkgs, int npkgs);
/* deep40 B-P1-1: apt-get update once (fresh lists skip);
 * call before online closure simulation.
 * deep41 B-P1-5: failure is booked for the round (one
 * attempt, reason kept) instead of re-burning deadline
 * on every caller. Returns 0 fresh/updated, -1 failed. */
int eng_apt_update_once(void);
const char *eng_apt_update_last_error(void);
/* deep41 B-P2: shared apt lists freshness (per-source
 * host, config-dirty incl preferences/apt.conf.d). */
int eng_apt_lists_fresh(void);
/* deep42 B-P1-3/P2-4: shared dpkg-interrupted verdict for
 * online (posix) and offline (txn) install paths; scans
 * BOTH stdout and stderr, rc<0 (timeout kill) counts. */
int eng_dpkg_interrupted(const char *out, const char *err,
                         int rc);
/* deep39 B-P1-7：整轮 deadline（epoch 秒，0=关）同步到
 * engine 层，eng_pkg_install 在线 update/install 超时按
 * 剩余封顶、逐包重试复查剩余。txn_set_round_deadline_end
 * 转发调用。 */
void eng_set_round_deadline_end(long epoch_secs);
long eng_round_deadline_remaining(void); /* -1=未设，<=0=已过 */
int eng_round_deadline_is_set(void);
/* deep20 P2-9：上次 eng_pkg_install 失败的 stderr 摘要（末个
 * E: 行或首行，进程内静态缓冲，无失败时空串）。 */
const char *eng_pkg_install_last_error(void);

#endif /* CCS_ENGINE_H */
