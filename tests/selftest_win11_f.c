/* selftest_win11_f.c — v3 cp-win11 全补 F 片自检（新立 2 项，forensics D1/D2 转正）。
 * 暴露 void run_win11_f_selftests(void)（由 tests/selftest.c 的
 * run_selftests 接入，协调员接线）与 int win11_f_selftest_failures(void)。
 *
 * 覆盖 src/vendor/windows/checks_win_f.c 的 2 项新立检查：
 *   win_wmi_persistence / win_ifeo_hijack
 *
 *   1. 元数据：本片注册表 windows_win_f_checks 恰 2 项（id/group/risk/
 *      scan/fix 指针齐全）。注意：本文件不测 registry_platform_all
 *      总数与模板启用数——注册表/模板接线由协调员中央完成，那些计数
 *      断言在接线后由协调员的测试更新；本片测试不得把总数写死为常量。
 *   2. WMI 解析器正/反用例（fake 文本）：夹具式 Filter:/Consumer:/
 *      Binding: 行、Format-List Name :/Query :/CommandLineTemplate :/
 *      ScriptText :/Filter :/Consumer : 行、孤儿 Filter/Consumer、
 *      Binding 引用缺失部件、空模板 consumer、空/NULL 文本。
 *   3. WMI 系统白名单谓词：BVTFilter/BVTConsumer、SCM Event Log
 *      Consumer、空模板 NTEventLogEventConsumer 为系统；攻击者三元组
 *      为可疑；孤儿与空模板完整订阅不可疑（scan 中另行 WARN）。
 *   4. IFEO 解析器正/反用例：reg query /s 多子键形、紧凑单行形、
 *      无 Debugger 值的子键不产生条目、空/NULL 文本。
 *   5. IFEO 判定谓词：System32/SysWOW64/%SystemRoot%/裸系统调试器名
 *      不可疑；Temp/AppData/ProgramData 调试器可疑；EV 白名单（全命令/
 *      首 token/basename 三种匹配）放行；空 Debugger 不可疑；假
 *      System32 分量（C:\Users\evil\system32\fake.exe）仍可疑。
 *   6. AppInit 解析器：Load=1/0/未读到、空 DLL 列表、REG_EXPAND_SZ、
 *      LoadAppInit_DLLs 行不被误读为 AppInit_DLLs 行。
 *   7. AppInit 判定谓词：非白名单 DLL 计数、引号内空格路径、白名单
 *      全路径/basename 匹配、空/NULL 列表为 0。注意：AppInit DLL 没有
 *      “系统目录豁免”（任务指定判定），系统目录 DLL 同样须进白名单。
 *   8. Linux 宿主 scan/fix 门控：2 项 scan 返回 F_UNSUPPORTED、fix
 *      返回 2（直接调用验证；非 Linux 宿主时本组计 SKIP）。
 *   9. 干运行行为（dry-run txn 动词形状）：fix 会排队的 reg.exe
 *      export/delete/add 动词形状逐项锁定（dry-run 提交不改系统）。
 *  10. 源码级守卫锁：fix 体内备份先于删除、WMI fix 体内无排队调用、
 *      IFEO fix 含 destructive 门；仅当源码在工作树内可读时执行，
 *      否则 SKIP。M7 须在真实 Windows 11 镜像上把这些锁复核为行为。
 *  11. 变异自证（§5.5，第 12 组，M-F1/M-F2/M-F3）：三处翻红锚点——
 *      系统白名单守卫、System32 豁免守卫、白名单守卫被删除时，对应
 *      断言必须转红；/tmp 变异实测见 F 片汇报（变异体逐一跑通转红）。
 *
 * 已知限制（须 M7 真实 Windows 11 镜像复核）：
 *   - 各 scan/fix 的 Windows 真机语义在 Linux 宿主上无法执行——本组
 *     断言的是门控行为、纯解析器决定的判定语义与 txn 动词语义；
 *     双开后的实际排队内容、Get-CimInstance/Format-List 真机输出形态、
 *     reg export/delete 的真机行为均须 M7 复核。
 *   - WMI 系统自带订阅白名单为内置小表（BVT、SCM Event Log Consumer、
 *     空模板 NTEventLogEventConsumer），M7 真机复核扩充。
 *   - Format-List 长值截断已用 Out-String -Width 4096 缓解，真机仍须
 *     复核超长 WQL/命令行是否完整。
 *
 * 仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与 tests/selftest.c 的
 * _WIN32 守卫）；运行目录为工作树根（与既有 selftest 相同假设）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/windows/checks_win_f.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int win11_f_selftest_failures(void) { return g_fail; }
int win11_f_selftest_skips(void) { return g_skip; }

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

/* 本片表内按 id 取项（注册表/模板接线由协调员中央完成，接线前
 * registry_platform_all("windows") 不含本片 id，故直接查本片表）。 */
static const struct check_item *win_f_item(const char *id)
{
    for (int i = 0; i < windows_win_f_checks_count; i++)
        if (strcmp(windows_win_f_checks[i].id, id) == 0)
            return &windows_win_f_checks[i];
    return NULL;
}

static struct txn *mk_dry_txn(const char *item, struct txn_round **round_out)
{
    char *bd = spath("bk");
    FILE *devnull = fopen("/dev/null", "w");
    struct txn_round *r = txn_round_begin(bd, devnull ? devnull : stderr);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

static struct txn *mk_dry_txn_log(const char *item, struct txn_round **round_out,
                                  FILE *log)
{
    char *bd = spath("bk");
    struct txn_round *r = txn_round_begin(bd, log);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

/* 读回整份日志文件（malloc'd，调用方 free）。 */
static char *read_log_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = xmalloc((size_t)sz + 1);
    size_t got = fread(buf, 1, (size_t)sz, f);
    buf[got] = '\0';
    fclose(f);
    return buf;
}

/* ---- 源码级守卫锁辅助（第 10 组）：读整份 checks_win_f.c ---- */

static char *g_win_f_src = NULL;

static int src_load(void)
{
    if (g_win_f_src) return 1;
    FILE *f = fopen("src/vendor/windows/checks_win_f.c", "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    g_win_f_src = xmalloc((size_t)sz + 1);
    size_t got = fread(g_win_f_src, 1, (size_t)sz, f);
    g_win_f_src[got] = '\0';
    fclose(f);
    return 1;
}

/* 函数体区间：从 func 标记起，到下一个顶层 "\nstatic " 为止（无则到文件尾）。 */
static int src_body_range(const char *func, const char **begin, const char **end)
{
    if (!g_win_f_src || !func) return 0;
    const char *b = strstr(g_win_f_src, func);
    if (!b) return 0;
    const char *e = strstr(b + 1, "\nstatic ");
    if (!e) e = g_win_f_src + strlen(g_win_f_src);
    if (begin) *begin = b;
    if (end) *end = e;
    return 1;
}

static int src_body_has(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return 0;
    const char *p = strstr(b, needle);
    return p != NULL && p < e;
}

static int src_body_count(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle || !*needle) return 0;
    int n = 0;
    const char *p = b;
    while (p < e && (p = strstr(p, needle)) != NULL && p < e) {
        n++;
        p += strlen(needle);
    }
    return n;
}

/* 函数体内 needle 首次出现的偏移（相对源码起始）；缺失返回 -1。 */
static long src_body_index(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return -1;
    const char *p = strstr(b, needle);
    if (!p || p >= e) return -1;
    return (long)(p - g_win_f_src);
}

/* ---- 1. 元数据 ---- */

static void test_metadata(void)
{
    CHECK(windows_win_f_checks_count == 2);
    const struct check_item *wmi = win_f_item("win_wmi_persistence");
    const struct check_item *ifeo = win_f_item("win_ifeo_hijack");
    CHECK(wmi != NULL);
    CHECK(ifeo != NULL);
    if (wmi) {
        CHECK(wmi->name && wmi->name[0]);
        CHECK(strcmp(wmi->group, "persistence") == 0);
        CHECK(wmi->risk == RISK_HIGH);
        CHECK(wmi->scan != NULL);
        CHECK(wmi->fix != NULL);
    }
    if (ifeo) {
        CHECK(ifeo->name && ifeo->name[0]);
        CHECK(strcmp(ifeo->group, "persistence") == 0);
        CHECK(ifeo->risk == RISK_HIGH);
        CHECK(ifeo->scan != NULL);
        CHECK(ifeo->fix != NULL);
    }
    CHECK(wmi != ifeo);
}

/* ---- 2. WMI 解析器：夹具式 ---- */

static const char *const WIN_F_WMI_FIXTURE =
    "Filter: Name=EvilFilter Query=SELECT * FROM __InstanceModificationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Service'\n"
    "Consumer: Name=EvilConsumer Class=CommandLineEventConsumer CommandLine=powershell.exe -enc SQBFAFgA\n"
    "Binding: Filter=EvilFilter Consumer=EvilConsumer\n"
    "Filter: Name=BVTFilter Query=SELECT * FROM __InstanceCreationEvent\n"
    "Consumer: Name=BVTConsumer Class=CommandLineEventConsumer CommandLine=C:\\Windows\\System32\\wbem\\wmiprvse.exe\n"
    "Binding: Filter=BVTFilter Consumer=BVTConsumer\n"
    "Filter: Name=OrphanFilter Query=SELECT * FROM __InstanceDeletionEvent\n"
    "Consumer: Name=LonelyConsumer Class=NTEventLogEventConsumer CommandLine=\n"
    "Binding: Filter=GhostFilter Consumer=EvilConsumer\n";

static void test_parser_wmi_fixture(void)
{
    struct win_f_wmi_sub *subs = NULL;
    int n = 0;
    CHECK(win_f_parse_wmi(WIN_F_WMI_FIXTURE, &subs, &n) == 5 && n == 5);
    /* 3 条 Binding + 2 条孤儿 */
    int ncomplete = 0, norphan = 0;
    const struct win_f_wmi_sub *evil = NULL, *bvt = NULL, *ghost = NULL;
    for (int i = 0; i < n; i++) {
        if (subs[i].complete) ncomplete++;
        else norphan++;
        if (subs[i].filter && strcmp(subs[i].filter, "EvilFilter") == 0 &&
            subs[i].consumer && strcmp(subs[i].consumer, "EvilConsumer") == 0)
            evil = &subs[i];
        if (subs[i].filter && strcmp(subs[i].filter, "BVTFilter") == 0)
            bvt = &subs[i];
        if (subs[i].filter && strcmp(subs[i].filter, "GhostFilter") == 0)
            ghost = &subs[i];
    }
    CHECK(ncomplete == 2);
    CHECK(norphan == 3);
    CHECK(evil != NULL);
    if (evil) {
        CHECK(evil->complete == 1);
        CHECK(contains(evil->query, "__InstanceModificationEvent"));
        CHECK(contains(evil->cmd, "powershell.exe -enc"));
        CHECK(strcmp(evil->consumer_class, "CommandLineEventConsumer") == 0);
        CHECK(win_f_wmi_sub_is_suspicious(evil) == 1);
    }
    CHECK(bvt != NULL);
    if (bvt) {
        CHECK(bvt->complete == 1);
        CHECK(win_f_wmi_is_system_sub(bvt->filter, bvt->consumer,
                                      bvt->consumer_class, bvt->cmd) == 1);
        CHECK(win_f_wmi_sub_is_suspicious(bvt) == 0);
    }
    CHECK(ghost != NULL);
    if (ghost) {
        /* Binding 引用了不存在的 Filter 记录：不完整，只 WARN */
        CHECK(ghost->complete == 0);
        CHECK(ghost->query[0] == '\0');
        CHECK(win_f_wmi_sub_is_suspicious(ghost) == 0);
    }
    /* 孤儿：只有一侧有值 */
    int orphan_filter = 0, orphan_consumer = 0;
    for (int i = 0; i < n; i++) {
        if (!subs[i].complete && subs[i].filter &&
            strcmp(subs[i].filter, "OrphanFilter") == 0 && subs[i].consumer == NULL)
            orphan_filter = 1;
        if (!subs[i].complete && subs[i].consumer &&
            strcmp(subs[i].consumer, "LonelyConsumer") == 0 && subs[i].filter == NULL)
            orphan_consumer = 1;
    }
    CHECK(orphan_filter == 1);
    CHECK(orphan_consumer == 1);
    win_f_free_wmi_subs(subs, n);

    /* 空/NULL 文本 */
    CHECK(win_f_parse_wmi("", &subs, &n) == 0 && n == 0);
    CHECK(win_f_parse_wmi(NULL, &subs, &n) == 0 && n == 0);
    win_f_free_wmi_subs(NULL, 0);
}

/* ---- 3. WMI 解析器：Format-List 式 ---- */

static const char *const WIN_F_WMI_FORMATLIST =
    "Name : EvilFilter\n"
    "Query : SELECT * FROM __InstanceModificationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Service'\n"
    "\n"
    "Name : EvilConsumer\n"
    "Class : CommandLineEventConsumer\n"
    "CommandLineTemplate : C:\\Users\\Public\\evil.exe\n"
    "\n"
    "Filter : \\\\HOST\\root\\subscription:__EventFilter.Name=\"EvilFilter\"\n"
    "Consumer : \\\\HOST\\root\\subscription:__EventConsumer.Name=\"EvilConsumer\"\n"
    "\n"
    "Name : ScriptConsumer\n"
    "Class : ActiveScriptEventConsumer\n"
    "ScriptText : malicious.vbs code here\n"
    "\n"
    "Filter : \\\\HOST\\root\\subscription:__EventFilter.Name=\"EvilFilter\"\n"
    "Consumer : \\\\HOST\\root\\subscription:__EventConsumer.Name=\"ScriptConsumer\"\n";

static void test_parser_wmi_formatlist(void)
{
    struct win_f_wmi_sub *subs = NULL;
    int n = 0;
    CHECK(win_f_parse_wmi(WIN_F_WMI_FORMATLIST, &subs, &n) == 2 && n == 2);
    const struct win_f_wmi_sub *cmd = NULL, *script = NULL;
    for (int i = 0; i < n; i++) {
        if (subs[i].consumer && strcmp(subs[i].consumer, "EvilConsumer") == 0)
            cmd = &subs[i];
        if (subs[i].consumer && strcmp(subs[i].consumer, "ScriptConsumer") == 0)
            script = &subs[i];
    }
    CHECK(cmd != NULL);
    if (cmd) {
        CHECK(cmd->complete == 1);
        CHECK(strcmp(cmd->filter, "EvilFilter") == 0);
        CHECK(strcmp(cmd->cmd, "C:\\Users\\Public\\evil.exe") == 0);
        CHECK(strcmp(cmd->consumer_class, "CommandLineEventConsumer") == 0);
        CHECK(contains(cmd->query, "__InstanceModificationEvent"));
        CHECK(win_f_wmi_sub_is_suspicious(cmd) == 1);
    }
    CHECK(script != NULL);
    if (script) {
        /* ActiveScript 消费：ScriptText 即执行载荷，同样可疑 */
        CHECK(script->complete == 1);
        CHECK(strcmp(script->cmd, "malicious.vbs code here") == 0);
        CHECK(strcmp(script->consumer_class, "ActiveScriptEventConsumer") == 0);
        CHECK(win_f_wmi_sub_is_suspicious(script) == 1);
    }
    win_f_free_wmi_subs(subs, n);

    /* 空模板 consumer（deep12 B-P2-1）：载荷全空也入表为孤儿
     * consumer（binding 可完整、走空载荷 WARN），不再消失。 */
    const char *empty_tpl =
        "Name : EmptyConsumer\n"
        "Class : CommandLineEventConsumer\n"
        "CommandLineTemplate : \n";
    CHECK(win_f_parse_wmi(empty_tpl, &subs, &n) == 1 && n == 1);
    CHECK(n == 1 && subs[0].consumer &&
          strcmp(subs[0].consumer, "EmptyConsumer") == 0 &&
          subs[0].complete == 0);
    win_f_free_wmi_subs(subs, n);
}

/* ---- 4. WMI 系统白名单谓词 ---- */

static void test_wmi_system_predicate(void)
{
    /* 系统自带：BVT 对、SCM、空模板 NTEventLog */
    CHECK(win_f_wmi_is_system_sub("BVTFilter", "BVTConsumer",
                                  "CommandLineEventConsumer",
                                  "C:\\Windows\\System32\\wbem\\wmiprvse.exe") == 1);
    /* deep12 B-P2-1：按名豁免删除——BVT 名对但 class/cmd 不符不豁免 */
    CHECK(win_f_wmi_is_system_sub("bvtfilter", "bvtconsumer", "", "") == 0);
    CHECK(win_f_wmi_is_system_sub("SCMFilter", "SCM Event Log Consumer",
                                  "NTEventLogEventConsumer", "") == 1);
    CHECK(win_f_wmi_is_system_sub("AnyFilter", "AnyConsumer",
                                  "NTEventLogEventConsumer", "") == 1);
    CHECK(win_f_wmi_is_system_sub(NULL, NULL, NULL, NULL) == 0);
    /* 非系统：名字近似但不对、NTEventLog 带命令模板 */
    CHECK(win_f_wmi_is_system_sub("BVTFilter", "EvilConsumer", "", "evil.exe") == 0);
    CHECK(win_f_wmi_is_system_sub("MyFilter", "SCM Event Log Consumer2", "", "") == 0);
    CHECK(win_f_wmi_is_system_sub("AnyFilter", "AnyConsumer",
                                  "NTEventLogEventConsumer", "cmd.exe /c evil") == 0);
    CHECK(win_f_wmi_is_system_sub("AnyFilter", "AnyConsumer",
                                  "CommandLineEventConsumer", "") == 0);

    /* 可疑判定矩阵（complete/命令/系统三要素） */
    struct win_f_wmi_sub s;
    memset(&s, 0, sizeof(s));
    s.filter = "F"; s.consumer = "C"; s.query = "Q";
    s.cmd = "powershell.exe -enc AAA"; s.consumer_class = "CommandLineEventConsumer";
    s.complete = 1;
    CHECK(win_f_wmi_sub_is_suspicious(&s) == 1);
    s.complete = 0;
    CHECK(win_f_wmi_sub_is_suspicious(&s) == 0); /* 孤儿不可疑 */
    s.complete = 1;
    s.cmd = "";
    CHECK(win_f_wmi_sub_is_suspicious(&s) == 0); /* 空模板不可疑（scan 另行 WARN） */
    s.cmd = "powershell.exe -enc AAA";
    s.filter = "BVTFilter"; s.consumer = "BVTConsumer";
    /* deep12 B-P2-1：冒名 BVT + powershell 载荷可疑（验身份） */
    CHECK(win_f_wmi_sub_is_suspicious(&s) == 1);
    s.cmd = "C:\\Windows\\System32\\wbem\\wmiprvse.exe";
    CHECK(win_f_wmi_sub_is_suspicious(&s) == 0); /* 真 BVT 不可疑 */
    s.filter = "F"; s.consumer = "C";
    CHECK(win_f_wmi_sub_is_suspicious(NULL) == 0);
}

/* ---- 5. IFEO 解析器 ---- */

static const char *const WIN_F_IFEO_REG =
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe\n"
    "    Debugger    REG_SZ    C:\\Users\\Public\\evil.exe\n"
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\calc.exe\n"
    "    Debugger    REG_SZ    C:\\Windows\\System32\\vsjitdebugger.exe\n"
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\regedit.exe\n"
    "    Debugger    REG_SZ    \"C:\\Tools\\MyDebugger.exe\" \"%1\"\n"
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\clean.exe\n"
    "    GlobalFlag    REG_DWORD    0x200\n";

static const char *const WIN_F_IFEO_COMPACT =
    "ImageFileExecutionOptions\\word.exe\\Debugger    REG_SZ    C:\\Temp\\dbg.exe\n"
    "ImageFileExecutionOptions\\excel.exe\\Debugger    REG_SZ    C:\\Windows\\SysWOW64\\cdb.exe\n";

static void test_parser_ifeo(void)
{
    struct win_f_ifeo *ents = NULL;
    int n = 0;
    /* deep10 D-17：GlobalFlag-only 子键（clean.exe）也产生条目 */
    CHECK(win_f_parse_ifeo(WIN_F_IFEO_REG, &ents, &n) == 4 && n == 4);
    const struct win_f_ifeo *notepad = NULL, *calc = NULL, *regedit = NULL;
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].image, "notepad.exe") == 0) notepad = &ents[i];
        if (strcmp(ents[i].image, "calc.exe") == 0) calc = &ents[i];
        if (strcmp(ents[i].image, "regedit.exe") == 0) regedit = &ents[i];
    }
    CHECK(notepad != NULL);
    if (notepad) {
        CHECK(strcmp(notepad->debugger, "C:\\Users\\Public\\evil.exe") == 0);
        CHECK(win_f_ifeo_is_suspicious(notepad, NULL) == 1);
    }
    CHECK(calc != NULL);
    if (calc) {
        CHECK(win_f_debugger_is_system(calc->debugger) == 1);
        CHECK(win_f_ifeo_is_suspicious(calc, NULL) == 0);
    }
    CHECK(regedit != NULL);
    if (regedit) {
        /* 无白名单时第三方路径调试器可疑；进白名单后放行 */
        CHECK(win_f_ifeo_is_suspicious(regedit, NULL) == 1);
        CHECK(win_f_ifeo_is_suspicious(regedit, "C:\\Tools\\MyDebugger.exe") == 0);
        CHECK(win_f_ifeo_is_suspicious(regedit, "MyDebugger.exe") == 0);
    }
    win_f_free_ifeo(ents, n);

    /* 紧凑单行形 */
    CHECK(win_f_parse_ifeo(WIN_F_IFEO_COMPACT, &ents, &n) == 2 && n == 2);
    int word_susp = -1, excel_susp = -1;
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].image, "word.exe") == 0)
            word_susp = win_f_ifeo_is_suspicious(&ents[i], NULL);
        if (strcmp(ents[i].image, "excel.exe") == 0)
            excel_susp = win_f_ifeo_is_suspicious(&ents[i], NULL);
    }
    CHECK(word_susp == 1);
    CHECK(excel_susp == 0); /* SysWOW64 系统调试器 */
    win_f_free_ifeo(ents, n);

    /* 空/NULL 文本；同一映像去重（留首条） */
    CHECK(win_f_parse_ifeo("", &ents, &n) == 0 && n == 0);
    CHECK(win_f_parse_ifeo(NULL, &ents, &n) == 0 && n == 0);
    const char *dup_text =
        "ImageFileExecutionOptions\\dup.exe\\Debugger    REG_SZ    C:\\Temp\\a.exe\n"
        "ImageFileExecutionOptions\\dup.exe\\Debugger    REG_SZ    C:\\Temp\\b.exe\n";
    CHECK(win_f_parse_ifeo(dup_text, &ents, &n) == 1 && n == 1);
    if (n == 1) CHECK(strcmp(ents[0].debugger, "C:\\Temp\\a.exe") == 0);
    win_f_free_ifeo(ents, n);
    win_f_free_ifeo(NULL, 0);
}

/* ---- 6. IFEO 判定谓词 ---- */

static void test_ifeo_predicates(void)
{
    /* 系统调试器：System32/SysWOW64/%SystemRoot%/相对系统路径/裸名 */
    CHECK(win_f_debugger_is_system("C:\\Windows\\System32\\vsjitdebugger.exe") == 1);
    CHECK(win_f_debugger_is_system("c:\\windows\\syswow64\\ntsd.exe -p %1") == 1);
    CHECK(win_f_debugger_is_system("%SystemRoot%\\System32\\windbg.exe") == 1);
    /* deep12 B-P1-5：相对 system32\\ 不豁免（解析目录不确定） */
    CHECK(win_f_debugger_is_system("System32\\cdb.exe") == 0);
    CHECK(win_f_debugger_is_system("vsjitdebugger.exe") == 0);
    CHECK(win_f_debugger_is_system("windbg.exe -p %ld -e %ld") == 0);
    CHECK(win_f_debugger_is_system(NULL) == 1);
    CHECK(win_f_debugger_is_system("") == 1);
    /* 非系统：用户可写目录、ProgramData、假 System32 分量、第三方裸名 */
    CHECK(win_f_debugger_is_system("C:\\Users\\Public\\evil.exe") == 0);
    CHECK(win_f_debugger_is_system("C:\\Temp\\dbg.exe") == 0);
    CHECK(win_f_debugger_is_system("C:\\ProgramData\\tool.exe") == 0);
    CHECK(win_f_debugger_is_system("C:\\Users\\evil\\system32\\fake.exe") == 0);
    CHECK(win_f_debugger_is_system("mydebugger.exe") == 0);
    CHECK(win_f_debugger_is_system("\"C:\\Tools\\dbg.exe\" \"%1\"") == 0);

    /* 白名单：全命令/首 token/basename 三种匹配，大小写不敏感 */
    CHECK(win_f_debugger_is_allowed("\"C:\\Tools\\MyDebugger.exe\" \"%1\"",
                                    "C:\\Tools\\MyDebugger.exe") == 1);
    CHECK(win_f_debugger_is_allowed("C:\\Tools\\MyDebugger.exe -p %1",
                                    "mydebugger.exe") == 1);
    CHECK(win_f_debugger_is_allowed("C:\\Tools\\MyDebugger.exe",
                                    "C:\\Tools\\MyDebugger.exe") == 1);
    CHECK(win_f_debugger_is_allowed("C:\\Tools\\Other.exe",
                                    "C:\\Tools\\MyDebugger.exe") == 0);
    CHECK(win_f_debugger_is_allowed("C:\\Tools\\Other.exe", NULL) == 0);
    CHECK(win_f_debugger_is_allowed("C:\\Tools\\Other.exe", "") == 0);
    CHECK(win_f_debugger_is_allowed(NULL, "x.exe") == 0);
    CHECK(win_f_debugger_is_allowed("", "x.exe") == 0);

    /* 可疑判定矩阵 */
    struct win_f_ifeo e;
    e.image = "x.exe"; e.debugger = "C:\\Temp\\dbg.exe";
    CHECK(win_f_ifeo_is_suspicious(&e, NULL) == 1);
    e.debugger = "C:\\Windows\\System32\\vsjitdebugger.exe";
    CHECK(win_f_ifeo_is_suspicious(&e, NULL) == 0);
    e.debugger = "C:\\Temp\\dbg.exe";
    CHECK(win_f_ifeo_is_suspicious(&e, "dbg.exe") == 0);
    e.debugger = "";
    CHECK(win_f_ifeo_is_suspicious(&e, NULL) == 0);
    CHECK(win_f_ifeo_is_suspicious(NULL, NULL) == 0);
}

/* ---- 7. AppInit 解析器 ---- */

static void test_parser_appinit(void)
{
    struct win_f_appinit ai;
    const char *on =
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\n"
        "    AppInit_DLLs    REG_SZ    C:\\Evil\\bad.dll C:\\Windows\\System32\\legit.dll\n"
        "    LoadAppInit_DLLs    REG_DWORD    0x1\n";
    CHECK(win_f_parse_appinit(on, &ai) == 0);
    CHECK(ai.have_dlls == 1 && ai.have_load == 1 && ai.load == 1);
    CHECK(ai.dlls && strcmp(ai.dlls, "C:\\Evil\\bad.dll C:\\Windows\\System32\\legit.dll") == 0);
    CHECK(win_f_count_suspicious_appinit_dlls(ai.dlls, NULL) == 2);
    CHECK(win_f_count_suspicious_appinit_dlls(ai.dlls, "C:\\Windows\\System32\\legit.dll") == 1);
    CHECK(win_f_count_suspicious_appinit_dlls(ai.dlls, "legit.dll") == 1);
    win_f_free_appinit(&ai);

    /* Load=0：条目残留，解析仍记 DLLs 与 load=0（scan 按任务判定 FAIL） */
    const char *off =
        "    AppInit_DLLs    REG_SZ    C:\\Evil\\bad.dll\n"
        "    LoadAppInit_DLLs    REG_DWORD    0x0\n";
    CHECK(win_f_parse_appinit(off, &ai) == 0);
    CHECK(ai.have_dlls == 1 && ai.have_load == 1 && ai.load == 0);
    CHECK(win_f_count_suspicious_appinit_dlls(ai.dlls, NULL) == 1);
    win_f_free_appinit(&ai);

    /* 空 DLL 列表 */
    const char *empty =
        "    AppInit_DLLs    REG_SZ    \n"
        "    LoadAppInit_DLLs    REG_DWORD    0x1\n";
    CHECK(win_f_parse_appinit(empty, &ai) == 0);
    CHECK(ai.have_dlls == 1 && ai.load == 1);
    CHECK(ai.dlls && ai.dlls[0] == '\0');
    CHECK(win_f_count_suspicious_appinit_dlls(ai.dlls, NULL) == 0);
    win_f_free_appinit(&ai);

    /* 缺 Load 行；REG_EXPAND_SZ 变体；Load 行不被误读为 DLLs 行 */
    const char *noload =
        "    AppInit_DLLs    REG_EXPAND_SZ    %SystemRoot%\\System32\\foo.dll\n";
    CHECK(win_f_parse_appinit(noload, &ai) == 0);
    CHECK(ai.have_dlls == 1 && ai.have_load == 0 && ai.load == -1);
    CHECK(ai.dlls && strcmp(ai.dlls, "%SystemRoot%\\System32\\foo.dll") == 0);
    win_f_free_appinit(&ai);

    /* 空/NULL 文本 */
    CHECK(win_f_parse_appinit("", &ai) == 0);
    CHECK(ai.have_dlls == 0 && ai.have_load == 0 && ai.load == -1);
    win_f_free_appinit(&ai);
    CHECK(win_f_parse_appinit(NULL, &ai) == -1);
    CHECK(ai.dlls && ai.dlls[0] == '\0');
    win_f_free_appinit(&ai);
    win_f_free_appinit(NULL);
}

/* ---- 8. AppInit 判定谓词 ---- */

static void test_appinit_predicates(void)
{
    CHECK(win_f_count_suspicious_appinit_dlls(NULL, NULL) == 0);
    CHECK(win_f_count_suspicious_appinit_dlls("", NULL) == 0);
    CHECK(win_f_count_suspicious_appinit_dlls("   ", NULL) == 0);
    /* 无白名单：非空即全部可疑（任务指定判定；系统目录 DLL 亦然） */
    CHECK(win_f_count_suspicious_appinit_dlls("C:\\Windows\\System32\\foo.dll", NULL) == 1);
    CHECK(win_f_count_suspicious_appinit_dlls("a.dll b.dll c.dll", NULL) == 3);
    /* 白名单：全路径/basename 匹配；逗号/分号分隔 */
    CHECK(win_f_count_suspicious_appinit_dlls("C:\\Windows\\System32\\foo.dll",
                                              "foo.dll") == 0);
    CHECK(win_f_count_suspicious_appinit_dlls("C:\\Windows\\System32\\foo.dll",
                                              "C:\\WINDOWS\\SYSTEM32\\FOO.DLL") == 0);
    CHECK(win_f_count_suspicious_appinit_dlls("a.dll,b.dll;c.dll", "a.dll, c.dll") == 1);
    /* 引号内空格路径：不被空格切散 */
    CHECK(win_f_count_suspicious_appinit_dlls(
              "\"C:\\Program Files\\Tool\\x.dll\" C:\\Evil\\bad.dll", NULL) == 2);
    CHECK(win_f_count_suspicious_appinit_dlls(
              "\"C:\\Program Files\\Tool\\x.dll\" C:\\Evil\\bad.dll",
              "x.dll") == 1);
    /* 白名单只放行列明的 DLL，不放行同目录其他 DLL */
    CHECK(win_f_count_suspicious_appinit_dlls(
              "C:\\Windows\\System32\\good.dll C:\\Windows\\System32\\bad.dll",
              "good.dll") == 1);
}

/* ---- 9. Linux 宿主 scan/fix 门控 ---- */

static void test_linux_gate(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，门控断言不适用");
        return;
    }
    static const char *const ids[2] = { "win_wmi_persistence", "win_ifeo_hijack" };
    for (int i = 0; i < 2; i++) {
        const struct check_item *it = win_f_item(ids[i]);
        CHECK(it != NULL);
        if (!it) continue;
        /* scan：恰一条 F_UNSUPPORTED，不伪造 PASS/FAIL。 */
        struct findings f = {0};
        CHECK(it->scan(&f) == 0);
        CHECK(findings_status(&f) == F_UNSUPPORTED);
        CHECK(f.n == 1);
        if (i == 0 && f.n == 1)
            CHECK(contains(f.v[0].detail, "非 Windows 宿主"));
        findings_free(&f);
        /* fix：dry-run txn 下返回 2（跳过），零动作排队。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(ids[i], &r);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
}

/* ---- 10. 干运行行为（dry-run txn 动词形状） ---- */

static void test_dry_run_verbs(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，dry-run 动词断言不适用");
        return;
    }
    /* IFEO fix 动词形状：先 reg export 备份，再 reg delete /v Debugger /f。 */
    {
        char *lp = spath("dry-ifeo.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_ifeo_hijack", &r, log);
        CHECK(t != NULL);
        const char *av_export[6];
        av_export[0] = "reg.exe"; av_export[1] = "export";
        av_export[2] = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe";
        av_export[3] = "%TEMP%\\ccs-ifeo-0.reg";
        av_export[4] = "/y"; av_export[5] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av_export; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        const char *av_delete[7];
        av_delete[0] = "reg.exe"; av_delete[1] = "delete";
        av_delete[2] = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe";
        av_delete[3] = "/v"; av_delete[4] = "Debugger";
        av_delete[5] = "/f"; av_delete[6] = NULL;
        memset(&st, 0, sizeof(st));
        st.argv = av_delete; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 2);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "reg.exe export"));
        CHECK(content != NULL && contains(content, "ccs-ifeo-0.reg"));
        CHECK(content != NULL && contains(content, "reg.exe delete"));
        CHECK(content != NULL && contains(content, "/v Debugger"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* AppInit fix 动词形状：先 reg export 备份，再 reg add 清空 AppInit_DLLs。 */
    {
        char *lp = spath("dry-appinit.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_ifeo_hijack", &r, log);
        CHECK(t != NULL);
        const char *av_add[11];
        av_add[0] = "reg.exe"; av_add[1] = "add";
        av_add[2] = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
        av_add[3] = "/v"; av_add[4] = "AppInit_DLLs";
        av_add[5] = "/t"; av_add[6] = "REG_SZ";
        av_add[7] = "/d"; av_add[8] = "";
        av_add[9] = "/f"; av_add[10] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av_add; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "reg.exe add"));
        CHECK(content != NULL && contains(content, "/v AppInit_DLLs"));
        CHECK(content != NULL && contains(content, "REG_SZ"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
}

/* ---- 11. 源码级守卫锁 ---- */

static void test_source_locks(void)
{
    if (!src_load()) {
        SKIP("工作树内读不到 src/vendor/windows/checks_win_f.c，源码锁不适用");
        return;
    }
    /* IFEO fix：先备份（reg export）后删除（reg delete），顺序锁死；
     * 且含 Debugger 值名、AppInit_DLLs 清空与 destructive 门。 */
    long exp_idx = src_body_index("static int fix_win_ifeo_hijack", "reg.exe export");
    long del_idx = src_body_index("static int fix_win_ifeo_hijack", "reg.exe delete");
    CHECK(exp_idx >= 0);
    CHECK(del_idx >= 0);
    CHECK(exp_idx < del_idx);
    CHECK(src_body_has("static int fix_win_ifeo_hijack", "reg.exe delete") == 1);
    CHECK(src_body_has("static int fix_win_ifeo_hijack", "/v Debugger") == 1);
    CHECK(src_body_has("static int fix_win_ifeo_hijack", "AppInit_DLLs") == 1);
    CHECK(src_body_has("static int fix_win_ifeo_hijack", "destructive") == 1);
    CHECK(src_body_has("static int fix_win_ifeo_hijack", "win_f_ifeo_is_suspicious") == 1);
    /* WMI fix：audit-only，体内无任何排队调用（不删订阅）。 */
    CHECK(src_body_count("static int fix_win_wmi_persistence", "txn_queue") == 0);
    CHECK(src_body_has("static int fix_win_wmi_persistence", "return 2") == 1);
    /* scan 通道锁：WMI 读 root/subscription，IFEO 读 /s 全树。 */
    CHECK(src_body_has("static int scan_win_wmi_persistence", "root/subscription") == 1);
    CHECK(src_body_has("static int scan_win_ifeo_hijack", "WIN_F_IFEO_KEY_WOW") == 1);
    CHECK(src_body_has("static int scan_win_ifeo_hijack", "AppInit_DLLs") == 1);
}

/* ---- 12. 变异自证（§5.5）：三处翻红锚点 ----
 * 每个锚点对应一次 /tmp 变异实测（见 F 片汇报）：把括号内的变异施加到
 * checks_win_f.c 的副本上重编重跑，对应断言必须转红；未变异的原版
 * 本组全部通过。锚点断言同时在第 4/6/8 组出现过，此处集中复述，
 * 使“变异能抓住”这一性质本身成为回归锁。 */
static void test_mutation_proof(void)
{
    /* M-F1：win_f_wmi_is_system_sub 被改为恒返 0（系统白名单守卫删除）
     * → BVT 系统订阅被判可疑，本断言转红。 */
    struct win_f_wmi_sub bvt;
    memset(&bvt, 0, sizeof(bvt));
    bvt.filter = "BVTFilter"; bvt.consumer = "BVTConsumer";
    bvt.query = "SELECT * FROM __InstanceCreationEvent";
    bvt.cmd = "C:\\Windows\\System32\\wbem\\wmiprvse.exe";
    bvt.consumer_class = "CommandLineEventConsumer";
    bvt.complete = 1;
    CHECK(win_f_wmi_sub_is_suspicious(&bvt) == 0); /* M-F1 翻红锚点 */

    /* M-F2：win_f_debugger_is_system 被改为恒返 0（System32 豁免删除）
     * → 系统调试器被判劫持，本断言转红。 */
    struct win_f_ifeo sysdbg;
    sysdbg.image = "calc.exe";
    sysdbg.debugger = "C:\\Windows\\System32\\vsjitdebugger.exe";
    CHECK(win_f_ifeo_is_suspicious(&sysdbg, NULL) == 0); /* M-F2 翻红锚点 */

    /* M-F3：win_f_count_suspicious_appinit_dlls 忽略 allowed_csv
     * （白名单守卫删除）→ 白名单 DLL 被计数，本断言转红。 */
    CHECK(win_f_count_suspicious_appinit_dlls(
              "C:\\Windows\\System32\\legit.dll", "legit.dll") == 0); /* M-F3 翻红锚点 */
}

void run_win11_f_selftests(void)
{
    char tmpl[] = "/tmp/win11-f-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_win11_f: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_metadata();
    test_parser_wmi_fixture();
    test_parser_wmi_formatlist();
    test_wmi_system_predicate();
    test_parser_ifeo();
    test_ifeo_predicates();
    test_parser_appinit();
    test_appinit_predicates();
    test_linux_gate();
    test_dry_run_verbs();
    test_source_locks();
    test_mutation_proof();

    cfg_reset();
    free(g_win_f_src);
    g_win_f_src = NULL;
    printf("selftest_win11_f: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
