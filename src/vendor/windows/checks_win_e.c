/* checks_win_e.c — Windows 宽度批 D 检查 8 项（v3 cp-win11 全补 D 片，设计 §3.6/§3.7）。
 *
 *   smb_signing       SMB 签名（Access control / deep / audit-only 默认）
 *   lsass_ppl         LSA 保护 / RunAsPPL（Access control / deep / audit-only 默认）
 *   vbs_credguard     VBS / Credential Guard（Access control / deep / audit-only 默认）
 *   asr_rules         Defender ASR 规则（Antivirus / deep / audit-only 默认）
 *   bitlocker_status  BitLocker 状态（Miscellaneous / deep / audit-only，永不自动加密）
 *   user_rights       secedit 用户权限分配（Access control / deep / audit-only 默认）
 *   winrm_hardening   WinRM 加固（Access control / deep / audit-only 默认）
 *   defender_hardening Defender hardening 面（Antivirus / deep / audit-only 默认）
 *
 * 通则（与 vendor/windows/checks_win_b.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn/facts 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（reg.exe / secedit.exe /
 *   winrm.exe），PowerShell 只走 -EncodedCommand 静态脚本（动态值不进
 *   -Command 字符串；路径/名等动态值进脚本前经单引号转义，且脚本以
 *   -EncodedCommand 编码传输）；fix 只向 txn 排队动作，destructive
 *   动作一律走 txn/确认/隔离，绝不直接删除任何东西。
 * - 事实：本批 8 项的语义全部由 reg.exe / secedit.exe / PowerShell 静态
 *   脚本直探决定，不消费 windows.* 事实键，故不调用 facts_collect。
 * - 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 *   各 fix 返回 2，不伪造 PASS/FAIL（Linux 宿主上不尝试执行任何
 *   Windows 工具）。
 * - PowerShell 输出考虑非英文系统：枚举一律按 SID/枚举名等语言无关
 *   标识取值（ASR GUID、BitLocker VolumeType/ProtectionStatus、
 *   WinRM Transport、Defender MAPSReporting 等均为文化无关枚举或
 *   GUID）；脚本首行统一置 $OutputEncoding 与 [Console]::OutputEncoding
 *   为 UTF-8；另加 -ExecutionPolicy Bypass。
 * - 判定通则（fail-closed）：未显式配置 → WARN，不判 PASS 亦不判 FAIL；
 *   显式不安全值 → FAIL；显式安全值 → PASS。例外二则：user_rights 中
 *   某权限在 secedit 导出里不存在＝无人持有 → 该权限 PASS；asr_rules
 *   中期望规则缺席 → WARN（期望集是本工具的推荐集，非逐规则强制令）。
 * - 场景基线缺失时一律 INFO/TIP、不误判 FAIL（仿照 checks_win_a.c）：
 *   期望清单一律 EV（checks.<id>.expected_values.<key>）优先、其次
 *   [scenario] 同名键；[scenario] 键只按逗号切分。
 * - deep 项（本批 8 项全部）首次落地默认 audit-only（§5.5）：fix 须
 *   [core] destructive 与对应 [windows.*] 确认键双开，否则返回 2；
 *   bitlocker_status 无任何 fix 路径（fix 恒返回 2，绝不自动加密）。
 * - 每项都有明确降级路径：通道不可用时 F_UNSUPPORTED/WARN + 降级
 *   说明，不假阴性（见各 scan 的通道失败分支）。
 * - secedit 导出须写临时文件：scan 与 fix 均用 %TEMP% 下 96 位随机后缀名
 *   （ccs_random_hex；D4-P1-7），写前以 O_CREAT|O_EXCL 占位（占位失败
 *   即 fail-closed 降级为 F_UNSUPPORTED），导出后做重解析点校验，读后
 *   立即删除；TEMP/TMP 未设置时 fail-closed，不再回落共享目录
 *   C:\Windows\Temp；fix 脚本内写前判存在（已存在即 throw，不无条件
 *   覆盖）、写后判重解析点。残余窗口（写前检查到提权工具打开之间，
 *   毫秒级）因名不可预测而基本消除，须 M7 在真实 Windows 11 镜像上复核。
 *   全部 Windows 改动未在真机验证。
 *
 * 本批消费的配置/期望值：
 *   EV asr_rules.expected_block_rules（逗号 GUID 串，空=默认 3 条
 *     Standard protection 规则）/ .exempt_rules（逗号 GUID 串，空=无）
 *   EV bitlocker_status.exempt_volumes（逗号挂载点串，如 "D:,E:"，
 *     空=无豁免；豁免卷只 WARN 不 FAIL）
 *   EV user_rights.expected_holders.<Privilege>（逗号持有者串，逐权限
 *     覆盖内置默认允许持有者表；空=用默认表）/
 *     .exempt_holders（逗号持有者串，全局豁免，空=无）
 *   EV winrm_hardening.exempt_listeners（逗号 "地址" 或 "地址:端口" 串，
 *     空=无豁免）
 *   EV defender_hardening.expected_maps（整数，缺省 1：MAPSReporting
 *     至少为 Basic；设为 2 则要求 Advanced）
 *   [windows.smb] require_signing（bool，缺省 0：SMB 签名强制确认门）
 *   [windows.lsa] enable_ppl（bool，缺省 0：LSA 保护启用确认门）
 *   [windows.deviceguard] enable_credguard（bool，缺省 0：Credential
 *     Guard 启用确认门）
 *   [windows.defender] enforce_asr_rules（bool，缺省 0：ASR 规则
 *     强制确认门）/ harden_defender（bool，缺省 0：Defender hardening
 *     确认门）
 *   [windows.userrights] revoke_rights（bool，缺省 0：用户权限收回
 *     确认门）
 *   [windows.winrm] harden（bool，缺省 0：WinRM 加固确认门）
 *   [core] destructive（bool，上述各动作级 gate，与
 *     win_group_membership / win_optional_features 的移除门同语义）
 */
#include "checks_win_e.h"
#include "../../config.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../engine/winutil.h"
#include "../../util.h"
#include "checks_win_a.h"
#include "checks_server.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------- 通用辅助（与 vendor/windows/checks_win_b.c 同口径的小副本） ---------- */

/* deep49 A-P1-6: backup temp dir derived from a
 * validated absolute USERPROFILE, never parent TEMP,
 * never C:\Windows\Temp fallback. NULL = fail-closed. */
static char *win_backup_temp_dir49(void)
{
    const char *up = getenv("USERPROFILE");
    if (!up || !isalpha((unsigned char)up[0]) ||
        up[1] != ':' || up[2] != '\\' ||
        strpbrk(up, ";\"'\r\n\t") || strstr(up, ".."))
        return NULL;
    return str_fmt("%s\\AppData\\Local\\Temp", up);
}
static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) { sv_push_dup(&sv, p); break; }
        size_t len = (size_t)(nl - p);
        while (len > 0 && p[len - 1] == '\r') len--;
        sv_push(&sv, xstrndup(p, len));
        p = nl + 1;
    }
    *n_out = (int)sv.n;
    return sv.v;
}

static void free_lines(char **v, int n)
{
    for (int i = 0; i < n; i++) free(v[i]);
    free(v);
}

static const char *find_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return NULL;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return p;
    }
    return NULL;
}

/* 逗号分隔的清单：拆成 trim 后的 token（空 token 跳过；条目本身可含空格）。 */
static void csv_tokens(const char *csv, struct strvec *out)
{
    /* deep44 A-11 unified grammar (schema/ps1 same):
     * quoted item = one token (commas/spaces kept);
     * closing quote must be followed by comma/space/end
     * (apostrophe in O'Brien kept); junk after closing
     * quote until comma discarded; unclosed quote takes
     * the rest; unquoted items split on commas only. */
    if (!csv) return;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            const char *e = p;
            while (*e) {
                if (*e == q &&
                    (q == '"' || e[1] == '\0' || e[1] == ',' ||
                     e[1] == ' ' || e[1] == '\t'))
                    break;
                e++;
            }
            if (e > p) sv_push(out, xstrndup(p, (size_t)(e - p)));
            p = *e ? e + 1 : e;
            while (*p && *p != ',') p++; /* discard junk */
            continue;
        }
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        if (len > 0) sv_push(out, xstrndup(p, len));
        p = e ? e + 1 : p + len;
    }
}

/* 逗号清单是否含某项（大小写不敏感，精确匹配；持有者比对时调用方先
 * 去 '*' 前缀并做 well-known 名→SID 规范化，见 holder_equal）。
 * 导出供自检（BitLocker 豁免清单等 EV 语义的判定谓词）。 */
int win_e_csv_has(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], name) == 0) found = 1;
    sv_free(&tv);
    return found;
}

static EngResult run_av(const char *const *argv)
{
    return eng_shell_argv((const char **)argv);
}

/* deep28 B-P1-3：双开门关时点名缺哪个键（旧口径静默
 * return 2，main 只报「前置条件不适用」）。返回 1=双开。 */
static int win_e_gate_open(const char *section, const char *key,
                           const char *label)
{
    int confirm = cfg_get_bool(section, key, 0);
    int destructive = cfg_get_bool("core", "destructive", 0);
    if (confirm && destructive) return 1;
    char msg[768];
    snprintf(msg, sizeof(msg),
             "%s 未修复：须 [%s] %s=true 与 [core] destructive=true "
             "双开（当前 %s=%s，destructive=%s）；现场对照 ReadMe "
             "确认后再开，工具不自动开门",
             label, section, key, key, confirm ? "true" : "false/未设置",
             destructive ? "true" : "false/未设置");
    ccs_fix_skip_reason_set(msg);
    return 0;
}

/* 运行静态 PowerShell 脚本（-EncodedCommand + -ExecutionPolicy Bypass，
 * 无 profile；动态值不得直接拼进 script，须先经 ps_sq_escape 转义）。 */
static EngResult run_ps_static(const char *script)
{
    /* deep12 B-P2-2：注入 ccsE 转义函数供 pipe 字段拼接使用 */
    /* deep44 A-7: non-terminating errors must not
     * become empty-set fake PASS */
    char *full = str_fmt("$ErrorActionPreference='Stop';%s%s",
                         WIN_PS_PIPE_ESCAPE_FN, script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) {
        EngResult r;
        r.rc = -1; r.out = xstrdup(""); r.err = xstrdup("encoded command failed"); r.truncated = 0;
        return r;
    }
    const char *av[8];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-ExecutionPolicy";
    av[4] = "Bypass";
    av[5] = "-EncodedCommand";
    av[6] = enc;
    av[7] = NULL;
    EngResult r = eng_shell_argv(av);
    free(enc);
    return r;
}

/* ---- fix 排队辅助（txn_queue_run_steps 深拷贝 argv，排队后可释放） ---- */
static void q_argv(struct txn *t, const char *const *argv, int required, int onfail)
{
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)argv;
    st.onfail = (unsigned char)onfail;
    txn_queue_run_steps(t, &st, 1, required);
}

static void q_ps(struct txn *t, const char *script, int required)
{
    /* deep45 A-9: non-terminating cmdlet errors must
     * fail the step, not exit 0 as fake success */
    char *full = str_fmt("$ErrorActionPreference='Stop';%s",
                         script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) return;
    const char *av[8];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-ExecutionPolicy";
    av[4] = "Bypass";
    av[5] = "-EncodedCommand";
    av[6] = enc;
    av[7] = NULL;
    q_argv(t, av, required, ONFAIL_ABORT);
    free(enc);
}

/* 排队 reg.exe add 写 DWORD（键/值名/数据均为独立 argv 元素） */
static void q_reg_dword(struct txn *t, const char *key, const char *name, long data)
{
    char *dstr = str_fmt("%lu", (unsigned long)data); /* DWORD 无符号写回 */
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = dstr;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
    free(dstr);
}

/* 排队 reg.exe add 写 REG_SZ（键/值名/数据均为独立 argv 元素） */
static void q_reg_sz(struct txn *t, const char *key, const char *name,
                     const char *data)
{
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_SZ"; av[7] = "/d"; av[8] = data;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
}

/* PowerShell 单引号字符串转义（' → ''），返回 malloc'd */
static char *ps_sq_escape(const char *s)
{
    struct sbuf sb;
    sb_init(&sb);
    for (const char *p = s; *p; p++) {
        if (*p == '\'') sb_add(&sb, "''");
        else sb_addn(&sb, p, 1);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* ---- scan 探测辅助 ---- */
/* 非 Windows 宿主诚实降级：本批各 scan 首行调用，fix 首行返回 2。 */
static int win_e_is_windows(void)
{
    return eng_probe()->os == OS_WINDOWS;
}

static void win_e_unsupported(struct findings *out, const char *what)
{
    findings_add(out, F_UNSUPPORTED,
                 "非 Windows 宿主（%s 只在 Windows 上采集），本项不适用", what);
}

/* "K=V" 字段取值：seg 为 "A=1|B=2" 形式的行内段，key 不含 '='。 */
static int field_value(const char *seg, const char *key, char *out, size_t sz)
{
    /* deep12 B-P2-2：末次命中 + ccsE 解码（winutil 共享实现） */
    int rc = win_pipe_field_value(seg, key, out, sz);
    if (rc == -2)
        win_reg_error_note("PS 结构化输出", key, "字段超长截断，未判定");
    return rc;
}

static int field_bool(const char *seg, const char *key)
{
    char buf[16];
    if (field_value(seg, key, buf, sizeof(buf)) != 0) return -1;
    if (strcasecmp(buf, "True") == 0) return 1;
    if (strcasecmp(buf, "False") == 0) return 0;
    return -1;
}

static long field_long(const char *seg, const char *key, long def)
{
    char buf[32];
    if (field_value(seg, key, buf, sizeof(buf)) != 0) return def;
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (end == buf) return def;
    return v;
}

/* 行内段首字段取值：seg 为 "首值|K=V|..." 形式，取 '|' 之前整段。 */
static void first_field(const char *seg, char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!seg) return;
    const char *bar = strchr(seg, '|');
    size_t len = bar ? (size_t)(bar - seg) : strlen(seg);
    while (len > 0 && (seg[len - 1] == ' ' || seg[len - 1] == '\t')) len--;
    if (len >= sz) len = sz - 1;
    if (out && sz) {
        memcpy(out, seg, len);
        out[len] = '\0';
        win_pipe_unescape(out); /* deep12 B-P2-2 */
    }
}

/* 期望整数：EV checks.<check_id>.expected_values.<key> 优先，
 * 其次 cfg_get_int(section, cfg_key, def)。EV 非数值时回落 cfg。
 * （与 checks_win_b.c 的 win_b_expected_int 同语义，静态副本。） */
static long win_e_expected_int(const char *check_id, const char *key,
                               const char *section, const char *cfg_key,
                               long def)
{
    const char *ev = profile_expected_value(check_id, key);
    if (ev && *ev) {
        char *end = NULL;
        long v = strtol(ev, &end, 10);
        if (end != ev) return v;
    }
    return cfg_get_int(section, cfg_key, def);
}

/* PowerShell 脚本公共首行：统一 UTF-8 输出编码，缓解非英文系统
 * 重定向后控制台编码导致的非 ASCII 路径/用户名乱码。 */
#define WIN_E_PS_PREAMBLE \
    "$OutputEncoding=[System.Text.Encoding]::UTF8;" \
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"

/* reg.exe query 单值读 DWORD：成功返回 0 并填 *out；键/值缺失、
 * 类型非 REG_DWORD 或解析失败返回 -1（调用方按“缺失”处理）。 */
static int win_e_reg_dword(const char *key, const char *name, long *out)
{
    const char *av[7];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) {
        int cls = r.truncated ? -2
                              : win_reg_query_classify_key(r.rc, r.out, r.err, key);
        if (cls == -2)
            win_reg_error_note(key, name, r.truncated ? "输出截断" : "ACL/超时/采集失败");
        eng_result_free(&r);
        return cls == 0 ? -2 : cls;
    }
    int rc = win_a_parse_reg_dword(r.out, name, out);
    if (rc == -2) win_reg_error_note(key, name, "值超长/类型不符");
    eng_result_free(&r);
    return rc;
}

/* reg.exe query 整键：返回 malloc'd 全文（调用方释放）；键不存在
 * 或查询失败返回 NULL。 */
static char *win_e_reg_key_text(const char *key)
{
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) {
        if (r.truncated ||
            win_reg_query_classify_key(r.rc, r.out, r.err, key) == -2)
            win_reg_error_note(key, NULL, "整键枚举采集失败/截断");
        eng_result_free(&r);
        return NULL;
    }
    char *out = xstrdup(r.out);
    eng_result_free(&r);
    return out;
}

/* ---------- 纯判定谓词（无系统接触；返回值 0=PASS / 1=FAIL / 2=WARN） ---------- */

int win_e_smb_signing_verdict(int srv_req, int srv_en, int cli_req, int cli_en)
{
    /* deep10 D-41：新版 Win11 客户端签名默认已强制，值缺失（-1）
     * 不等于未签名 → WARN；显式 0 才是 FAIL。 */
    if (srv_req == 0 || cli_req == 0) return 1;
    if (srv_req != 1 || cli_req != 1) return 2;
    if (srv_en == 0 || cli_en == 0) return 2;
    if (srv_en != 1 || cli_en != 1) return 2;
    return 0;
}

long win_e_lsa_ppl_combine(long a, long b)
{
    /* a=注册表值，b=组策略值。deep10 D-41（疑似）：组策略显式 0
     * 应优先于注册表 1/2（策略面关闭即关闭）；其余任一处启用即启用。 */
    if (b == 0) return 0;
    if (a == 2 || b == 2) return 2;
    if (a == 1 || b == 1) return 1;
    if (a == 0) return 0;
    return -1;
}

int win_e_lsa_ppl_verdict(long runasppl)
{
    if (runasppl == 1 || runasppl == 2) return 0;
    if (runasppl == 0) return 1;
    return 2; /* 缺失（-1）或其他未知值：未显式配置 → WARN */
}

int win_e_credguard_verdict(int vbs, long rpsf, long lsa)
{
    (void)rpsf; /* RPSF 只作报告用，不入判定（固件面）。 */
    if (vbs == 1 && (lsa == 1 || lsa == 2)) return 0;
    if (vbs == 0) return 1;              /* VBS 显式关闭，CG 不可能启用 */
    if (vbs == 1 && lsa == 0) return 1;  /* VBS 开但 CG 显式关闭 */
    return 2; /* 任一关键值缺失（vbs==-1 或 lsa==-1）→ WARN */
}

/* ---------- ASR 规则目录（Microsoft 公开 ASR 规则参考，19 条） ---------- */

struct win_e_asr_catalog_entry {
    const char *guid;   /* 小写 */
    const char *name;
    int standard;       /* 1=Standard protection 规则（Microsoft 建议人人启用） */
};

static const struct win_e_asr_catalog_entry WIN_E_ASR_CATALOG[] = {
    { "56a863a9-875e-4185-98a7-b882c64b5ce5",
      "Block abuse of exploited vulnerable signed drivers", 1 },
    { "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
      "Block credential stealing from the Windows local security authority subsystem", 1 },
    { "e6db77e5-3df2-4cf1-b95a-636979351e5b",
      "Block persistence through WMI event subscription", 1 },
    { "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
      "Block Adobe Reader from creating child processes", 0 },
    { "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
      "Block all Office applications from creating child processes", 0 },
    { "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
      "Block executable content from email client and webmail", 0 },
    { "01443614-cd74-433a-b99e-2ecdc07bfc25",
      "Block executable files from running unless they meet a prevalence, age, or trusted list criterion", 0 },
    { "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
      "Block execution of potentially obfuscated scripts", 0 },
    { "d3e037e1-3eb8-44c8-a917-57927947596d",
      "Block JavaScript or VBScript from launching downloaded executable content", 0 },
    { "3b576869-a4ec-4529-8536-b80a7769e899",
      "Block Office applications from creating executable content", 0 },
    { "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
      "Block Office applications from injecting code into other processes", 0 },
    { "26190899-1602-49e8-8b27-eb1d0a1ce869",
      "Block Office communication application from creating child processes", 0 },
    { "d1e49aac-8f56-4280-b9ba-993a6d77406c",
      "Block process creations originating from PSExec and WMI commands", 0 },
    { "33ddedf1-c6e0-47cb-833e-de6133960387",
      "Block rebooting machine in Safe Mode", 0 },
    { "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
      "Block untrusted and unsigned processes that run from USB", 0 },
    { "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb",
      "Block use of copied or impersonated system tools", 0 },
    { "a8f5898e-1dc8-49a9-9878-85004b8a61e6",
      "Block Webshell creation for Servers", 0 },
    { "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b",
      "Block Win32 API calls from Office macros", 0 },
    { "c1db55ab-c21a-4637-bb3f-a12568109d35",
      "Use advanced protection against ransomware", 0 },
    { NULL, NULL, 0 }
};

/* 默认期望拦截集：3 条 Standard protection 规则（Microsoft 部署指南：
 * 其余 16 条须先以 Audit 模式测试再进 Block，故不列入默认期望；
 * 队伍可用 EV expected_block_rules 扩展/替换）。 */
static const char *const WIN_E_ASR_DEFAULT_BLOCK[3] = {
    "56a863a9-875e-4185-98a7-b882c64b5ce5",
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b",
};

int win_e_asr_guid_known(const char *guid)
{
    if (!guid || !*guid) return 0;
    for (int i = 0; WIN_E_ASR_CATALOG[i].guid; i++)
        if (strcasecmp(guid, WIN_E_ASR_CATALOG[i].guid) == 0) return 1;
    return 0;
}

int win_e_asr_guid_standard(const char *guid)
{
    if (!guid || !*guid) return 0;
    for (int i = 0; WIN_E_ASR_CATALOG[i].guid; i++)
        if (WIN_E_ASR_CATALOG[i].standard &&
            strcasecmp(guid, WIN_E_ASR_CATALOG[i].guid) == 0) return 1;
    return 0;
}

const char *win_e_asr_rule_name(const char *guid)
{
    if (!guid || !*guid) return NULL;
    for (int i = 0; WIN_E_ASR_CATALOG[i].guid; i++)
        if (strcasecmp(guid, WIN_E_ASR_CATALOG[i].guid) == 0)
            return WIN_E_ASR_CATALOG[i].name;
    return NULL;
}

int win_e_asr_state_verdict(long state)
{
    if (state == 1) return 0; /* 拦截 */
    if (state == 0) return 1; /* 显式禁用 */
    return 2;                 /* 2=审核，6=警告，其他未知值 → WARN */
}

int win_e_asr_missing_verdict(void)
{
    return 2; /* 期望规则缺席：从未配置 → WARN，不判 FAIL */
}

/* GUID 形状校验：36 字符，8/13/18/23 位为 '-'，其余为十六进制。 */
static int guid_shape(const char *s)
{
    if (!s || strlen(s) != 36) return 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return 0;
        } else if (!isxdigit((unsigned char)s[i])) {
            return 0;
        }
    }
    return 1;
}

static void guid_lower(char *dst, const char *src, size_t sz)
{
    if (!dst || sz == 0) return;
    size_t i = 0;
    for (; src[i] && i < sz - 1; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

int win_e_parse_asr_rules(const char *text, struct win_e_asr_rule **rules_out,
                          int *n_out)
{
    if (rules_out) *rules_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_e_asr_rule *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (strncasecmp(t, "HKEY", 4) == 0) continue; /* reg query 键头行 */
        /* 值行：<值名> <类型> <数据>；值名含空格时取首 token。 */
        char name[64], type[32];
        const char *q = t;
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(name) - 1)
            name[tl++] = *q++;
        name[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(type) - 1)
            type[tl++] = *q++;
        type[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (!*q) continue; /* 无数据 */
        if (!guid_shape(name)) continue; /* 非 GUID 值名：跳过 */
        long state = -1;
        if (strcasecmp(type, "REG_SZ") == 0) {
            char *end = NULL;
            long v = strtol(q, &end, 10);
            if (end == q) continue;
            state = v;
        } else if (strcasecmp(type, "REG_DWORD") == 0) {
            char *end = NULL;
            long v = strtol(q, &end, 0); /* 0x 十六进制 */
            if (end == q) continue;
            state = v;
        } else {
            continue; /* 未知类型：跳过，不误判 */
        }
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_e_asr_rule));
        }
        char low[64];
        guid_lower(low, name, sizeof(low));
        arr[n].guid = xstrdup(low);
        arr[n].state = state;
        n++;
    }
    free_lines(lines, nl);
    if (rules_out) *rules_out = arr;
    else win_e_free_asr_rules(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_e_free_asr_rules(struct win_e_asr_rule *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) free(v[i].guid);
    free(v);
}

/* ---------- BitLocker（结构化行解析 + 按卷判定） ---------- */

int win_e_parse_bitlocker(const char *text, struct win_e_bitlocker_vol **vols_out,
                          int *n_out)
{
    if (vols_out) *vols_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_e_bitlocker_vol *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "VOL=", 4) != 0) continue;
        const char *seg = t + 4;
        char mount[64], type[64], prot[32], lock[32], method[64];
        first_field(seg, mount, sizeof(mount));
        if (!mount[0]) continue;
        field_value(seg, "TYPE", type, sizeof(type));
        field_value(seg, "PROT", prot, sizeof(prot));
        field_value(seg, "LOCK", lock, sizeof(lock));
        field_value(seg, "METHOD", method, sizeof(method));
        long pct = field_long(seg, "PCT", -1);
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_e_bitlocker_vol));
        }
        arr[n].mount = xstrdup(mount);
        arr[n].type = xstrdup(type);
        arr[n].prot = xstrdup(prot);
        arr[n].lock = xstrdup(lock);
        arr[n].pct = pct;
        arr[n].method = xstrdup(method);
        n++;
    }
    free_lines(lines, nl);
    if (vols_out) *vols_out = arr;
    else win_e_free_bitlocker(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_e_free_bitlocker(struct win_e_bitlocker_vol *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].mount); free(v[i].type); free(v[i].prot);
        free(v[i].lock); free(v[i].method);
    }
    free(v);
}

int win_e_bitlocker_is_fixed_type(const char *type)
{
    if (!type || !*type) return 0;
    return strcasecmp(type, "OperatingSystem") == 0 ||
           strcasecmp(type, "FixedData") == 0;
}

int win_e_bitlocker_vol_verdict(const struct win_e_bitlocker_vol *v, int exempt)
{
    if (!v) return 2;
    /* ds: exempt only downgrades FAIL; encrypted = PASS */
    if (exempt && strcasecmp(v->prot, "On") == 0 &&
        !(v->pct >= 0 && v->pct < 100))
        return 0;
    if (exempt) return 2;
    if (strcasecmp(v->prot, "On") == 0) {
        /* deep10 D-41：保护开但加密未完成（pct<100）不算已加密达标 */
        if (v->pct >= 0 && v->pct < 100) return 2;
        return 0;
    }
    if (strcasecmp(v->prot, "Off") == 0) {
        if (win_e_bitlocker_is_fixed_type(v->type)) return 1;
        return 2; /* 可移动卷未加密 → WARN（只报告） */
    }
    return 2; /* Unknown 或其他：状态未知 → WARN */
}

/* ---------- 用户权限分配（secedit 导出解析 + 持有者判定） ---------- */

/* 审计集：10 项高风险权限。默认允许持有者取自 Windows 默认安全基线
 *（域/场景可经 EV expected_holders.<Privilege> 逐权限覆盖）：
 *   SeDebugPrivilege            管理员（调试程序）
 *   SeTakeOwnershipPrivilege    管理员（取得文件所有权）
 *   SeLoadDriverPrivilege       管理员（加载/卸载驱动）
 *   SeRestorePrivilege          管理员、Backup Operators（还原文件）
 *   SeBackupPrivilege           管理员、Backup Operators（备份文件）
 *   SeTcbPrivilege              SYSTEM（作为操作系统的一部分）
 *   SeCreateTokenPrivilege      SYSTEM（创建令牌对象）
 *   SeSecurityPrivilege         管理员（管理审核/安全日志）
 *   SeSystemEnvironmentPrivilege 管理员（修改固件环境值）
 *   SeImpersonatePrivilege      管理员、LOCAL SERVICE、NETWORK SERVICE、
 *                               SERVICE（客户端模拟）
 * 注意：SeImpersonatePrivilege 的默认持有者含服务账户，误报面在此；
 * 场景服务账户须经 EV expected_holders.SeImpersonatePrivilege 或
 * 全局 exempt_holders 声明，不得直接放宽默认表。 */
static const struct {
    const char *priv;
    const char *holders; /* 逗号串，SID 形（'*' 前缀） */
} WIN_E_PRIV_DEFAULTS[] = {
    { "SeDebugPrivilege", "*S-1-5-32-544" },
    { "SeTakeOwnershipPrivilege", "*S-1-5-32-544" },
    /* deep12 B-P2-7：DC 默认组 Server Operators (549) 默认持有
     * SeBackup/SeRestore、Print Operators (550) 默认持有
     * SeLoadDriver；两组仅存在于 DC，无条件列入对成员机无影响。
     * 旧表按成员机口径，DC 上判违规且 fix 可剥离。 */
    { "SeLoadDriverPrivilege", "*S-1-5-32-544,*S-1-5-32-550" },
    { "SeRestorePrivilege", "*S-1-5-32-544,*S-1-5-32-551,*S-1-5-32-549" },
    { "SeBackupPrivilege", "*S-1-5-32-544,*S-1-5-32-551,*S-1-5-32-549" },
    { "SeTcbPrivilege", "*S-1-5-18" },
    { "SeCreateTokenPrivilege", "*S-1-5-18" },
    { "SeSecurityPrivilege", "*S-1-5-32-544" },
    { "SeSystemEnvironmentPrivilege", "*S-1-5-32-544" },
    { "SeImpersonatePrivilege", "*S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6" },
    { NULL, NULL }
};

/* well-known 名 → SID 规范化（secedit 可能输出名而非 SID；名比对会因
 * 本地化/域前缀漏判，故先规范化为 SID 再比对）。 */
static const char *holder_name_to_sid(const char *holder)
{
    static const struct { const char *name; const char *sid; } MAP[] = {
        { "Administrators", "S-1-5-32-544" },
        { "Backup Operators", "S-1-5-32-551" },
        { "Server Operators", "S-1-5-32-549" },
        { "Print Operators", "S-1-5-32-550" },
        { "SYSTEM", "S-1-5-18" },
        { "NT AUTHORITY\\SYSTEM", "S-1-5-18" },
        { "LOCAL SERVICE", "S-1-5-19" },
        { "NT AUTHORITY\\LOCAL SERVICE", "S-1-5-19" },
        { "NETWORK SERVICE", "S-1-5-20" },
        { "NT AUTHORITY\\NETWORK SERVICE", "S-1-5-20" },
        { "SERVICE", "S-1-5-6" },
        { "NT AUTHORITY\\SERVICE", "S-1-5-6" },
        { NULL, NULL }
    };
    if (!holder) return NULL;
    for (int i = 0; MAP[i].name; i++)
        if (strcasecmp(holder, MAP[i].name) == 0) return MAP[i].sid;
    return NULL;
}

/* 持有者相等：去 '*' 前缀，well-known 名先规范化为 SID，大小写不敏感。 */
static int holder_equal(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a == '*') a++;
    while (*b == '*') b++;
    const char *sa = holder_name_to_sid(a);
    const char *sb = holder_name_to_sid(b);
    if (sa) a = sa;
    if (sb) b = sb;
    return strcasecmp(a, b) == 0;
}

int win_e_privilege_audited(const char *name)
{
    if (!name || !*name) return 0;
    for (int i = 0; WIN_E_PRIV_DEFAULTS[i].priv; i++)
        if (strcasecmp(name, WIN_E_PRIV_DEFAULTS[i].priv) == 0) return 1;
    return 0;
}

int win_e_holder_allowed(const char *privilege, const char *holder)
{
    if (!privilege || !holder) return 0;
    for (int i = 0; WIN_E_PRIV_DEFAULTS[i].priv; i++) {
        if (strcasecmp(privilege, WIN_E_PRIV_DEFAULTS[i].priv) != 0) continue;
        struct strvec tv = {0};
        csv_tokens(WIN_E_PRIV_DEFAULTS[i].holders, &tv);
        int found = 0;
        for (size_t j = 0; j < tv.n; j++)
            if (holder_equal(tv.v[j], holder)) found = 1;
        sv_free(&tv);
        return found;
    }
    return 0; /* 审计集外权限：不属默认允许 */
}

char *win_e_expected_holders(const char *privilege)
{
    if (!privilege || !*privilege) return NULL;
    if (!win_e_privilege_audited(privilege)) return NULL;
    char *key = str_fmt("expected_holders.%s", privilege);
    char *ev = win_a_scenario_list("user_rights", key);
    free(key);
    if (ev) return ev; /* deep43 A-P1-2: ""=explicit empty zero baseline, no default holders */
    for (int i = 0; WIN_E_PRIV_DEFAULTS[i].priv; i++)
        if (strcasecmp(privilege, WIN_E_PRIV_DEFAULTS[i].priv) == 0)
            return xstrdup(WIN_E_PRIV_DEFAULTS[i].holders);
    return NULL;
}

int win_e_holder_exempt(const char *holder)
{
    if (!holder || !*holder) return 0;
    char *ex = win_a_scenario_list("user_rights", "exempt_holders");
    /* Server 面 exempt 槽位（win_server_cis_user_rights）：仅当
     * user_rights 面未声明且无 EV（NULL）时才读 server EV；
     * scenario 显式空声明返回 "" 不回落（铁律面，单判一次）。 */
    if (!ex) ex = win_a_scenario_list("win_server_cis_user_rights",
                                      "exempt_holders");
    if (!ex) return 0;
    struct strvec tv = {0};
    csv_tokens(ex, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (holder_equal(tv.v[i], holder)) found = 1;
    sv_free(&tv);
    free(ex);
    return found;
}

char *win_e_filter_holders(char **holders, int n_holders,
                           const char *allowed_csv,
                           const char *exempt_csv)
{
    if (!holders || n_holders <= 0) return NULL;
    struct sbuf sb;
    sb_init(&sb);
    int bad = 0, kept = 0;
    for (int i = 0; i < n_holders; i++) {
        const char *h = holders[i];
        int ok = 0;
        const char *lists[2] = { allowed_csv, exempt_csv };
        for (int li = 0; li < 2 && !ok; li++) {
            if (!lists[li]) continue;
            struct strvec tv = {0};
            csv_tokens(lists[li], &tv);
            for (size_t j = 0; j < tv.n; j++)
                if (holder_equal(tv.v[j], h)) ok = 1;
            sv_free(&tv);
        }
        if (!ok) { bad = 1; continue; }
        if (kept) sb_add(&sb, ",");
        sb_add(&sb, h);
        kept++;
    }
    if (!bad) { sb_free(&sb); return NULL; }
    return sb.buf ? sb.buf : xstrdup("");
}


/* ---- 基线外持有者自动收回分类（Win11 89pts 残余） ----
 * cp 画像 EV auto_revoke_nonadmin=1 时，只自动收回「已解析为本地
 * 普通用户」的基线外持有者（真机 wyatt/SeSecurityPrivilege、
 * darius/SeTakeOwnershipPrivilege 此类计分项）。管理员（含嵌套组
 * 无法证明非管理员时全员）、组、服务账户（Win32_Service StartName）、
 * SYSTEM/虚拟/内置 SID、域账户（本地用户表无此 SID）、operator、
 * 未知主体一律不自动摘，仍 MANUAL/双门。scenario exempt_holders 与
 * expected_holders 在调用方先行放行，不进本分类。 */
extern const char *ccs_scenario_operator_user(void);

int win_e_auto_revoke_enabled(const char *check_id)
{
    const char *ev = check_id
        ? profile_expected_value(check_id, "auto_revoke_nonadmin") : NULL;
    if (ev && *ev)
        return strcasecmp(ev, "1") == 0 || strcasecmp(ev, "true") == 0 ||
               strcasecmp(ev, "yes") == 0 || strcasecmp(ev, "on") == 0;
    return cfg_get_bool("windows.userrights", "auto_revoke_nonadmin", 0);
}

void win_e_free_holder_ctx(struct win_e_holder_ctx *ctx)
{
    if (!ctx) return;
    free(ctx->admins); free(ctx->users); free(ctx->groups);
    free(ctx->services); free(ctx->computer);
    memset(ctx, 0, sizeof(*ctx));
}

static void ctx_append(struct sbuf *sb, const char *entry)
{
    if (sb->len) sb_add(sb, ";");
    sb_add(sb, entry);
}

/* 采集持有者上下文：Administrators 成员（名|类|SID）、本地用户
 * （名|SID）、本地组（名|SID）、服务登录账户名、本机名。任一关键
 * 面（admin/user/service）采集失败返回 -1，调用方 fail-closed
 * 不自动摘（组面失败可容忍：组 SID 不会命中本地用户表）。 */
/* 进程内缓存：scan/fix/复扫共用同一 ctx，省 PowerShell 全量采集。
 * bx: 以 txn_commit_epoch 为键——同进程任一项 commit（摘组/禁用
 * 账户/改服务登录面等）后失效重采，失败缓存亦然（提交后环境
 * 可能已变，不再整进程撞同一失败）；同一纪元内仍只采一次。 */
static struct win_e_holder_ctx g_holder_ctx_cache;
static int g_holder_ctx_cached;
static int g_holder_ctx_failed;
static unsigned long g_holder_ctx_epoch = 0;
const char *win_e_holder_ctx_error(void);
static char g_holder_ctx_err[160] = "";
const char *win_e_holder_ctx_error(void) { return g_holder_ctx_err; }

int win_e_collect_holder_ctx(struct win_e_holder_ctx *ctx)
{
    if (!ctx) return -1;
    memset(ctx, 0, sizeof(*ctx));
    if (g_holder_ctx_epoch != txn_commit_epoch()) {
        win_e_free_holder_ctx(&g_holder_ctx_cache);
        g_holder_ctx_cached = 0;
        g_holder_ctx_failed = 0;
        g_holder_ctx_err[0] = '\0';
        g_holder_ctx_epoch = txn_commit_epoch();
    }
    if (g_holder_ctx_failed) return -1; /* 同纪元失败缓存：免重复撞 */
    if (g_holder_ctx_cached) {
        ctx->admins = xstrdup(g_holder_ctx_cache.admins);
        ctx->users = xstrdup(g_holder_ctx_cache.users);
        ctx->groups = xstrdup(g_holder_ctx_cache.groups);
        ctx->services = xstrdup(g_holder_ctx_cache.services);
        ctx->computer = xstrdup(g_holder_ctx_cache.computer);
        return 0;
    }
    EngResult r = run_ps_static(
        WIN_E_PS_PREAMBLE
        "'HOST='+(ccsE $env:COMPUTERNAME);"
        /* ADMIN：SID 形失败（不可解析成员 SID 整组抛错）时按名重试，
         * 再退 ADSI 逐成员；嵌套组展开一层成员并入 ADMIN 面，
         * 展开失败保留 Group 标记由分类器 fail-closed。 */
        "try{$ms=@(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop)}"
        "catch{try{$ms=@(Get-LocalGroupMember -Name Administrators -ErrorAction Stop)}catch{$ms=$null}};"
        "if($null -ne $ms){foreach($m in $ms){"
        "'ADMIN='+(ccsE $m.Name)+'|'+$m.ObjectClass+'|'+$m.SID.Value;"
        "if($m.ObjectClass -eq 'Group'){try{Get-LocalGroupMember -SID $m.SID.Value -ErrorAction Stop|"
        "ForEach-Object{'ADMIN='+(ccsE $_.Name)+'|'+$_.ObjectClass+'|'+$_.SID.Value}}catch{}}};"
        "'ADMIN_OK=1'}else{'ADMIN_ERR=1'};"
        "try{Get-LocalUser -ErrorAction Stop|"
        "ForEach-Object{'USER='+(ccsE $_.Name)+'|'+$_.SID.Value};"
        "'USER_OK=1'}catch{'USER_ERR=1'};"
        "try{Get-LocalGroup -ErrorAction Stop|"
        "ForEach-Object{'GROUP='+(ccsE $_.Name)+'|'+$_.SID.Value}}catch{};"
        /* SVC：只采非系统登录账户并去重，防全量服务枚举截断/超时
         * 拖垮整个 ctx（真机 89pts 残余失效嫌疑面）。 */
        "try{Get-CimInstance Win32_Service -ErrorAction Stop|"
        "ForEach-Object{$_.StartName}|Where-Object{$_ -and $_ -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\|LocalService|NetworkService)$'}|"
        "Sort-Object -Unique|ForEach-Object{'SVC='+(ccsE $_)};"
        "'SVC_OK=1'}catch{'SVC_ERR=1'}");
    if (r.rc != 0 || !r.out || r.truncated ||
        !strstr(r.out, "ADMIN_OK=1") || !strstr(r.out, "USER_OK=1")) {
        const char *cat = (r.err && strstr(r.err, "central-guard"))
            ? "central-guard"
            : (r.err && (strstr(r.err, "timeout") ||
                         strstr(r.err, "超时"))) ? "timeout"
            : r.truncated ? "truncated" : "parse-or-exec";
        snprintf(g_holder_ctx_err, sizeof(g_holder_ctx_err),
                 "category=%s rc=%d truncated=%d admin_ok=%d user_ok=%d svc_ok=%d",
                 cat, r.rc, r.truncated,
                 !!(r.out && strstr(r.out, "ADMIN_OK=1")),
                 !!(r.out && strstr(r.out, "USER_OK=1")),
                 !!(r.out && strstr(r.out, "SVC_OK=1")));
        eng_result_free(&r);
        g_holder_ctx_failed = 1;
        return -1;
    }
    if (!strstr(r.out, "SVC_OK=1"))
        snprintf(g_holder_ctx_err, sizeof(g_holder_ctx_err),
                 "svc 面采集失败，服务账户面未知");
    struct sbuf admins, users, groups, services;
    sb_init(&admins); sb_init(&users); sb_init(&groups); sb_init(&services);
    int nl = 0;
    char **lines = split_lines(r.out, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        struct sbuf *dst = NULL;
        const char *val = NULL;
        if (strncmp(t, "ADMIN=", 6) == 0) { dst = &admins; val = t + 6; }
        else if (strncmp(t, "USER=", 5) == 0) { dst = &users; val = t + 5; }
        else if (strncmp(t, "GROUP=", 6) == 0) { dst = &groups; val = t + 6; }
        else if (strncmp(t, "SVC=", 4) == 0) { dst = &services; val = t + 4; }
        else if (strncmp(t, "HOST=", 5) == 0) {
            free(ctx->computer);
            ctx->computer = xstrdup(t + 5);
            win_pipe_unescape(ctx->computer);
            continue;
        } else continue;
        char *entry = xstrdup(val);
        /* 名段 ccsE 解码（'|' 分隔符本身不被转义） */
        char *bar = strchr(entry, '|');
        if (bar) {
            *bar = '\0';
            win_pipe_unescape(entry);
            char *joined = str_fmt("%s|%s", entry, bar + 1);
            free(entry);
            entry = joined;
        } else {
            win_pipe_unescape(entry);
        }
        ctx_append(dst, entry);
        free(entry);
    }
    free_lines(lines, nl);
    eng_result_free(&r);
    ctx->admins = admins.buf ? admins.buf : xstrdup("");
    ctx->users = users.buf ? users.buf : xstrdup("");
    ctx->groups = groups.buf ? groups.buf : xstrdup("");
    ctx->services = services.buf ? services.buf : xstrdup("");
    if (!ctx->computer) ctx->computer = xstrdup("");
    if (*g_holder_ctx_err) {
        /* SVC 面失败：标记未知，分类器 fail-closed 不摘 */
        free(ctx->services);
        ctx->services = xstrdup("__SVC_UNKNOWN__");
    }
    g_holder_ctx_cache.admins = xstrdup(ctx->admins);
    g_holder_ctx_cache.users = xstrdup(ctx->users);
    g_holder_ctx_cache.groups = xstrdup(ctx->groups);
    g_holder_ctx_cache.services = xstrdup(ctx->services);
    g_holder_ctx_cache.computer = xstrdup(ctx->computer);
    g_holder_ctx_cached = 1;
    return 0;
}

/* ctx 清单（';' 分隔、'|' 分字段）中找名/SID 命中。want_name/
 * want_sid 任一非 NULL 即比对该字段（名比对取裸名，忽略域前缀）。 */
static const char *bare_name(const char *name)
{
    const char *bs = name ? strrchr(name, '\\') : NULL;
    return bs ? bs + 1 : (name ? name : "");
}
static int ctx_list_has(const char *list, const char *want_name,
                        const char *want_sid, int sid_field)
{
    if (!list || !*list) return 0;
    const char *p = list;
    while (*p) {
        const char *semi = strchr(p, ';');
        size_t elen = semi ? (size_t)(semi - p) : strlen(p);
        char *e = xstrndup(p, elen);
        char *fields[4] = { NULL, NULL, NULL, NULL };
        int nf = 0;
        char *cur = e;
        while (cur && nf < 4) {
            fields[nf++] = cur;
            char *bar = strchr(cur, '|');
            if (!bar) break;
            *bar = '\0';
            cur = bar + 1;
        }
        int found = 0;
        if (want_name && nf > 0 &&
            strcasecmp(bare_name(fields[0]), bare_name(want_name)) == 0)
            found = 1;
        if (want_sid && sid_field < nf && fields[sid_field] &&
            strcasecmp(fields[sid_field], want_sid) == 0)
            found = 1;
        free(e);
        if (found) return 1;
        if (!semi) break;
        p = semi + 1;
    }
    return 0;
}
/* 本地用户表中按 SID 或名找用户，命中填名/SID。返回 1 命中。 */
static int ctx_find_user(const struct win_e_holder_ctx *ctx,
                         const char *want_name, const char *want_sid,
                         char *name_out, size_t nsz,
                         char *sid_out, size_t ssz)
{
    if (!ctx || !ctx->users) return 0;
    const char *p = ctx->users;
    while (*p) {
        const char *semi = strchr(p, ';');
        size_t elen = semi ? (size_t)(semi - p) : strlen(p);
        char *e = xstrndup(p, elen);
        char *bar = strchr(e, '|');
        int found = 0;
        if (bar) {
            *bar = '\0';
            const char *nm = e, *sid = bar + 1;
            if ((want_sid && strcasecmp(sid, want_sid) == 0) ||
                (want_name && strcasecmp(nm, want_name) == 0)) {
                if (name_out && nsz) snprintf(name_out, nsz, "%s", nm);
                if (sid_out && ssz) snprintf(sid_out, ssz, "%s", sid);
                found = 1;
            }
        }
        free(e);
        if (found) return 1;
        if (!semi) break;
        p = semi + 1;
    }
    return 0;
}

/* scenario 兜底：ctx 采集失败/分类拒绝时，持有者为 scenario
 * authorized_users 内、且不在 admins、非 operator 的裸名普通
 * 用户，仍可自动收回（真机 wyatt/darius 类计分项；名单由
 * ReadMe 现场声明，非硬编码）。SID 形/带域前缀不走兜底。 */
static int csv_has_name(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], name) == 0) found = 1;
    sv_free(&tv);
    return found;
}
int win_e_holder_scenario_revocable(const char *holder)
{
    if (!holder) return 0;
    while (*holder == '*' || *holder == ' ' || *holder == '\t') holder++;
    if (!*holder || strchr(holder, '\\') || strncasecmp(holder, "S-1-", 4) == 0)
        return 0;
    const char *op = ccs_scenario_operator_user();
    if (op && strcasecmp(op, holder) == 0) return 0;
    if (!csv_has_name(cfg_get("scenario", "authorized_users"), holder))
        return 0;
    if (csv_has_name(cfg_get("scenario", "admins"), holder)) return 0;
    return 1;
}

int win_e_holder_auto_revocable(const char *holder,
                                const struct win_e_holder_ctx *ctx,
                                const char *operator_name)
{
    if (!holder || !ctx || !ctx->users || !ctx->admins) return 0;
    if (ctx->services && strcmp(ctx->services, "__SVC_UNKNOWN__") == 0)
        return 0;
    while (*holder == '*' || *holder == ' ' || *holder == '\t') holder++;
    if (!*holder) return 0;
    /* Administrators 含嵌套组时无法证明某用户不在组内：全员不摘。 */
    if (ctx->admins && strstr(ctx->admins, "|Group|")) return 0;
    char name[256] = "", sid[128] = "";
    if (strncasecmp(holder, "S-1-", 4) == 0) {
        /* 只认本地/域主体 SID 形 S-1-5-21-…-RID；内置组
         * (S-1-5-32-*)、SYSTEM/服务/虚拟 SID 一律不摘。域用户
         * SID 不在本地用户表 → 下方 find 失败 → 不摘。 */
        if (strncasecmp(holder, "S-1-5-21-", 9) != 0) return 0;
        const char *rid = strrchr(holder, '-');
        long ridv = rid ? strtol(rid + 1, NULL, 10) : -1;
        if (ridv >= 500 && ridv <= 504) return 0; /* 内置账户 */
        if (!ctx_find_user(ctx, NULL, holder, name, sizeof(name),
                           sid, sizeof(sid)))
            return 0;
    } else {
        const char *bs = strrchr(holder, '\\');
        if (bs) {
            size_t plen = (size_t)(bs - holder);
            char prefix[128];
            if (plen >= sizeof(prefix)) return 0;
            memcpy(prefix, holder, plen);
            prefix[plen] = '\0';
            /* NT AUTHORITY/NT SERVICE/BUILTIN 等系统主体不摘；
             * 域前缀不摘（同名本地用户冒认风险）；只认裸名、
             * .\名、本机名\名。 */
            if (strcmp(prefix, ".") != 0 &&
                !(ctx->computer && *ctx->computer &&
                  strcasecmp(prefix, ctx->computer) == 0))
                return 0;
        }
        if (!ctx_find_user(ctx, bare_name(holder), NULL,
                           name, sizeof(name), sid, sizeof(sid)))
            return 0;
    }
    if (operator_name && *operator_name &&
        strcasecmp(bare_name(operator_name), name) == 0)
        return 0;
    if (ctx_list_has(ctx->admins, name, sid, 2)) return 0;
    if (ctx_list_has(ctx->groups, name, sid, 1)) return 0;
    /* 服务登录账户（StartName 裸名比对）不摘，防断服务。 */
    if (ctx_list_has(ctx->services, name, NULL, 0)) return 0;
    return 1;
}

int win_e_parse_secedit_privileges(const char *text,
                                   struct win_e_privilege **privs_out,
                                   int *n_out)
{
    if (privs_out) *privs_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_e_privilege *arr = NULL;
    int n = 0, cap = 0;
    int in_priv = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (*t == ';') continue; /* secedit .inf 注释行 */
        if (*t == '[') {
            /* 段头：只有 [Privilege Rights] 进入，其余退出 */
            in_priv = (strncasecmp(t, "[Privilege Rights]", 18) == 0);
            continue;
        }
        if (!in_priv) continue;
        const char *eq = strchr(t, '=');
        if (!eq) continue;
        /* 权限名：'=' 之前整段 trim，去两侧引号（容错） */
        size_t nlen = (size_t)(eq - t);
        while (nlen > 0 && (t[nlen - 1] == ' ' || t[nlen - 1] == '\t')) nlen--;
        while (nlen > 0 && (*t == ' ' || *t == '\t')) { t++; nlen--; }
        if (nlen >= 2 && t[0] == '"' && t[nlen - 1] == '"') { t++; nlen -= 2; }
        if (nlen == 0) continue;
        char *name = xstrndup(t, nlen);
        /* 持有者：'=' 之后按逗号切分，逐项 trim，空项跳过 */
        struct strvec hv = {0};
        csv_tokens(eq + 1, &hv);
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_e_privilege));
        }
        arr[n].name = name;
        arr[n].holders = hv.v;
        arr[n].n_holders = (int)hv.n;
        n++;
    }
    free_lines(lines, nl);
    if (privs_out) *privs_out = arr;
    else win_e_free_privileges(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_e_free_privileges(struct win_e_privilege *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].name);
        for (int j = 0; j < v[i].n_holders; j++) free(v[i].holders[j]);
        free(v[i].holders);
    }
    free(v);
}

/* ---------- WinRM（结构化行解析 + 策略/监听器判定） ---------- */

int win_e_parse_winrm_listeners(const char *text,
                                struct win_e_winrm_listener **ls_out,
                                int *n_out)
{
    if (ls_out) *ls_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_e_winrm_listener *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "LISTENER=", 9) != 0) continue;
        const char *seg = t + 9;
        char addr[256], trans[32];
        first_field(seg, addr, sizeof(addr));
        if (!addr[0]) continue;
        field_value(seg, "TRANSPORT", trans, sizeof(trans));
        long port = field_long(seg, "PORT", -1);
        int en = field_bool(seg, "ENABLED");
        /* ENABLED 读不到时按启用处理（fail-closed：已枚举的监听器不
         * 因标志缺失而漏报，scan 文本会注明该标志未知）。 */
        if (en < 0) en = 1;
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_e_winrm_listener));
        }
        arr[n].address = xstrdup(addr);
        arr[n].transport = xstrdup(trans);
        arr[n].port = port;
        arr[n].enabled = en;
        n++;
    }
    free_lines(lines, nl);
    if (ls_out) *ls_out = arr;
    else win_e_free_winrm_listeners(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_e_free_winrm_listeners(struct win_e_winrm_listener *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) { free(v[i].address); free(v[i].transport); }
    free(v);
}

int win_e_winrm_policy_verdict(long value, int present)
{
    if (!present) return 2; /* 策略键缺失：取系统默认，未显式配置 → WARN */
    if (value == 0) return 0;
    return 1; /* 非 0 即显式放开（1 或其他未知值）→ FAIL */
}

int win_e_winrm_listener_verdict(const struct win_e_winrm_listener *l)
{
    if (!l) return 2;
    if (!l->enabled) return 0;
    if (strcasecmp(l->transport, "HTTP") == 0) return 1;
    if (strcasecmp(l->transport, "HTTPS") == 0) return 0;
    return 2; /* 启用但传输未知 → WARN */
}

/* ---------- Defender hardening（结构化行解析 + 逐维判定） ---------- */

int win_e_parse_defender(const char *text, struct win_e_defender *out)
{
    if (out) {
        out->maps = -1;
        out->block_at_first_seen_disabled = -1;
        out->netprot = -1;
        out->pua = -1;
        out->script_disabled = -1;
        out->tamper = -1;
    }
    if (!text) return -1;
    int nl = 0, found = -1;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl && found != 0; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "DEF=", 4) != 0) continue;
        const char *seg = t + 4;
        if (out) {
            out->maps = field_long(seg, "MAPS", -1);
            int b = field_bool(seg, "BATFS");
            out->block_at_first_seen_disabled = b;
            out->netprot = field_long(seg, "NETPROT", -1);
            out->pua = field_long(seg, "PUA", -1);
            int s = field_bool(seg, "SCRIPT");
            out->script_disabled = s;
            out->tamper = field_long(seg, "TAMPER", -1);
        }
        found = 0;
    }
    free_lines(lines, nl);
    return found;
}

int win_e_def_tamper_verdict(long v)
{
    /* deep10 D-11：真实值域 5=开、4/0=关（个别机器见 1=开）。 */
    if (v == 1 || v == 5) return 0;
    if (v == 0 || v == 4) return 1;
    return 2;
}

int win_e_def_maps_verdict(long v)
{
    if (v == 1 || v == 2) return 0;
    if (v == 0) return 1;
    return 2;
}

int win_e_def_block_first_verdict(int disabled)
{
    if (disabled == 0) return 0;
    if (disabled == 1) return 1;
    return 2;
}

int win_e_def_netprot_verdict(long v)
{
    if (v == 1) return 0;
    if (v == 0) return 1;
    return 2; /* 2=审核，-1/其他未知 → WARN */
}

int win_e_def_pua_verdict(long v)
{
    if (v == 1) return 0;
    if (v == 0) return 1;
    return 2; /* 2=审核，-1/其他未知 → WARN */
}

int win_e_def_script_verdict(int disabled)
{
    if (disabled == 0) return 0;
    if (disabled == 1) return 1;
    return 2;
}

/* ---------- scan/fix 采集辅助 ---------- */

/* DWORD 值或“缺失”的报告串：present=1 时为十进制值，否则为“缺失”。 */
static void num_or_missing(char *buf, size_t sz, long v, int present)
{
    if (present) snprintf(buf, sz, "%ld", v);
    else snprintf(buf, sz, "缺失");
}

/* ================= 1. smb_signing SMB 签名 =================
 * 设计 §3.6/§3.2.1（共享与远程 deep #3 协议降级）：服务端与客户端
 * 两面的 RequireSecuritySignature / EnableSecuritySignature 四值。
 * 与 win_smbv1_lanman 不重叠：后者只查 SMBv1 + LmCompatibilityLevel，
 * 本项只查签名四值。
 * 判定：任一端 Require != 1 → FAIL；两端 Require 均为 1 但任一端
 * Enable != 1 → WARN（要求签名却未启用协商）；四值全 1 → PASS。
 * 误报面：legacy 设备/旧 NAS 要求签名可能中断访问；fix 须重启
 * Server/Workstation 服务或重启生效，见 fix 注释。
 * deep 项，audit-only 默认：fix 须 [windows.smb] require_signing 与
 * [core] destructive 双开。 */
#define WIN_E_SMB_SRV "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters"
#define WIN_E_SMB_CLI "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters"

static int scan_smb_signing(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "SMB 签名策略读取");
        return 0;
    }
    long srv_req = -1, srv_en = -1, cli_req = -1, cli_en = -1;
    int p_srv_req = win_e_reg_dword(WIN_E_SMB_SRV, "RequireSecuritySignature", &srv_req) == 0;
    int p_srv_en = win_e_reg_dword(WIN_E_SMB_SRV, "EnableSecuritySignature", &srv_en) == 0;
    int p_cli_req = win_e_reg_dword(WIN_E_SMB_CLI, "RequireSecuritySignature", &cli_req) == 0;
    int p_cli_en = win_e_reg_dword(WIN_E_SMB_CLI, "EnableSecuritySignature", &cli_en) == 0;
    int v = win_e_smb_signing_verdict(p_srv_req ? srv_req : -1,
                                      p_srv_en ? srv_en : -1,
                                      p_cli_req ? cli_req : -1,
                                      p_cli_en ? cli_en : -1);
    char b1[32], b2[32];
    if (v == 0) {
        findings_add(out, F_PASS,
                     "SMB 签名已强制（服务端/客户端 RequireSecuritySignature=1，"
                     "EnableSecuritySignature=1）");
    } else if (v == 1) {
        if (srv_req == 0) {
            findings_add(out, F_FAIL,
                         "服务端 SMB 签名未强制（LanmanServer "
                         "RequireSecuritySignature=0，应为 1；未签名 SMB 会话可被中继/篡改）");
        }
        if (cli_req == 0) {
            findings_add(out, F_FAIL,
                         "客户端 SMB 签名未强制（LanmanWorkstation "
                         "RequireSecuritySignature=0，应为 1）");
        }
    } else {
        if (srv_req != 1) {
            num_or_missing(b1, sizeof(b1), srv_req, p_srv_req);
            findings_add(out, F_WARN,
                         "服务端 SMB 签名未显式强制（RequireSecuritySignature=%s；"
                         "新版 Win11 默认可能已强制，请人工确认）", b1);
        }
        if (cli_req != 1) {
            num_or_missing(b1, sizeof(b1), cli_req, p_cli_req);
            findings_add(out, F_WARN,
                         "客户端 SMB 签名未显式强制（RequireSecuritySignature=%s；"
                         "新版 Win11 默认可能已强制，请人工确认）", b1);
        }
        if (srv_en != 1) {
            num_or_missing(b1, sizeof(b1), srv_en, p_srv_en);
            findings_add(out, F_WARN,
                         "服务端要求签名但协商未启用（LanmanServer "
                         "EnableSecuritySignature=%s，应为 1），配置自相矛盾", b1);
        }
        if (cli_en != 1) {
            num_or_missing(b2, sizeof(b2), cli_en, p_cli_en);
            findings_add(out, F_WARN,
                         "客户端要求签名但协商未启用（LanmanWorkstation "
                         "EnableSecuritySignature=%s，应为 1），配置自相矛盾", b2);
        }
    }
    findings_add(out, F_PASS,
                 "INFO：本项只查签名四值，与 win_smbv1_lanman（SMBv1 + "
                 "LmCompatibilityLevel）不重叠");
    return 0;
}

static int fix_smb_signing(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.smb] require_signing 与 [core]
     * destructive 双开。只写当前 != 1 的值；生效须重启 Server/
     * Workstation 服务或重启系统（本 fix 不排队重启）。 */
    if (!win_e_gate_open("windows.smb", "require_signing", "SMB 签名"))
        return 2;
    long v = -1;
    int queued = 0;
    if (win_e_reg_dword(WIN_E_SMB_SRV, "RequireSecuritySignature", &v) != 0 || v != 1) {
        q_reg_dword(t, WIN_E_SMB_SRV, "RequireSecuritySignature", 1);
        queued = 1;
    }
    if (win_e_reg_dword(WIN_E_SMB_SRV, "EnableSecuritySignature", &v) != 0 || v != 1) {
        q_reg_dword(t, WIN_E_SMB_SRV, "EnableSecuritySignature", 1);
        queued = 1;
    }
    if (win_e_reg_dword(WIN_E_SMB_CLI, "RequireSecuritySignature", &v) != 0 || v != 1) {
        q_reg_dword(t, WIN_E_SMB_CLI, "RequireSecuritySignature", 1);
        queued = 1;
    }
    if (win_e_reg_dword(WIN_E_SMB_CLI, "EnableSecuritySignature", &v) != 0 || v != 1) {
        q_reg_dword(t, WIN_E_SMB_CLI, "EnableSecuritySignature", 1);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 2. lsass_ppl LSA 保护 / RunAsPPL =================
 * 设计 §3.6/§3.2.1（弱密码 deep #2 凭据保护被定向关闭）：LSASS 以
 * Protected Process Light 运行，非受保护进程无法读取其内存或注入代码。
 * 判定须精确（高误报面）：读两处来源——注册表法
 * HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL 与组策略法
 * HKLM\SOFTWARE\Policies\Microsoft\Windows\System\RunAsPPL，
 * 任一处为 1 或 2 即启用；1=带 UEFI 锁启用，2=不带锁启用（仅 Win11
 * 22H2+ 生效），0=显式关闭 → FAIL，两处均缺失 → WARN（Win11 22H2+
 * 域加入全新安装可能自动启用而无注册表值，须以 Windows 安全中心为准）。
 * 误报面：未签名的 LSA 插件/智能卡驱动/密码过滤器在启用后停止加载；
 * 旧驱动与企业代理是主要误报来源。
 * deep 项，audit-only 默认：fix 只写 RunAsPPL=2（不带 UEFI 锁、可逆），
 * 绝不写 1（UEFI 锁一经写入即无法经注册表/策略删除，须逐台用
 * LsaPplConfig.efi 清除）与 RunAsPPLBoot（启动时强制保护，不兼容
 * 驱动可致启动失败）；22H2 之前版本值 2 不生效，须人工确认是否用 1。
 * fix 须 [windows.lsa] enable_ppl 与 [core] destructive 双开。 */
#define WIN_E_LSA_KEY "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"
#define WIN_E_LSA_POLICY_KEY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System"

static int scan_lsass_ppl(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "LSA 保护状态读取");
        return 0;
    }
    long reg_v = -1, pol_v = -1, boot_v = -1;
    int p_reg = win_e_reg_dword(WIN_E_LSA_KEY, "RunAsPPL", &reg_v) == 0;
    int p_pol = win_e_reg_dword(WIN_E_LSA_POLICY_KEY, "RunAsPPL", &pol_v) == 0;
    int p_boot = win_e_reg_dword(WIN_E_LSA_KEY, "RunAsPPLBoot", &boot_v) == 0;
    long combined = win_e_lsa_ppl_combine(p_reg ? reg_v : -1,
                                          p_pol ? pol_v : -1);
    int v = win_e_lsa_ppl_verdict(combined);
    char b1[32], b2[32];
    if (v == 0) {
        num_or_missing(b1, sizeof(b1), reg_v, p_reg);
        num_or_missing(b2, sizeof(b2), pol_v, p_pol);
        findings_add(out, F_PASS,
                     "LSA 保护已启用（RunAsPPL=%ld：1=带 UEFI 锁，2=不带锁；"
                     "注册表值 %s，组策略值 %s）", combined, b1, b2);
    } else if (v == 1) {
        findings_add(out, F_FAIL,
                     "LSA 保护已显式关闭（RunAsPPL=0），LSASS 内存可被非受保护"
                     "进程读取/注入（凭据窃取面）；误报面：旧驱动/企业代理，"
                     "启用前请确认 LSA 插件均经 Microsoft 签名");
    } else {
        findings_add(out, F_WARN,
                     "LSA 保护未显式配置（注册表与组策略两处 RunAsPPL 均缺失），"
                     "请以 Windows 安全中心 → 设备安全性 → 内核隔离核查；"
                     "Win11 22H2+ 域加入全新安装可能已自动启用");
    }
    if (p_boot)
        findings_add(out, F_PASS, "INFO：RunAsPPLBoot=%ld（启动时保护，"
                     "本工具只报告、不修改）", boot_v);
    return 0;
}

static int fix_lsass_ppl(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.lsa] enable_ppl 与 [core]
     * destructive 双开。只写 RunAsPPL=2（不带 UEFI 锁、可逆）；绝不写
     * 1（UEFI 锁不可逆）与 RunAsPPLBoot（启动时强制，不兼容驱动可致
     * 启动失败）。生效须重启；值 2 仅 Win11 22H2+ 生效，旧版本须人工
     * 确认是否改用 1。 */
    if (!win_e_gate_open("windows.lsa", "enable_ppl", "LSA 保护"))
        return 2;
    long reg_v = -1, pol_v = -1;
    int p_reg = win_e_reg_dword(WIN_E_LSA_KEY, "RunAsPPL", &reg_v) == 0;
    int p_pol = win_e_reg_dword(WIN_E_LSA_POLICY_KEY, "RunAsPPL", &pol_v) == 0;
    long combined = win_e_lsa_ppl_combine(p_reg ? reg_v : -1,
                                          p_pol ? pol_v : -1);
    if (combined == 1 || combined == 2) return 2; /* 已启用 */
    q_reg_dword(t, WIN_E_LSA_KEY, "RunAsPPL", 2);
    /* deep28 B-P1-4：Policies 面显式 0 时只写本地键永不收敛
     * （scan 策略面优先）。同写本地 Policies 键（本地 GPO
     * 面，与 screen_lock 同口径）；域 GPO 下发值仍会覆盖，
     * 明示以胜出 GPO 为准。 */
    if (p_pol && pol_v == 0) {
        q_reg_dword(t, WIN_E_LSA_POLICY_KEY, "RunAsPPL", 2);
        ccs_fix_skip_reason_set(
            "partial: LSA Policies RunAsPPL=0 已同写本地 Policies 键=2；"
            "域环境以胜出 GPO 为准，gpupdate /force 后复扫确认");
    }
    return 0;
}

/* ================= 3. vbs_credguard VBS / Credential Guard =================
 * 设计 §3.6/§3.2.1（弱密码 deep #2 凭据保护被定向关闭）：基于虚拟化
 * 的安全性（EnableVirtualizationBasedSecurity）+ Credential Guard
 * 开关（LsaCfgFlags，0=关闭，1=带 UEFI 锁启用，2=不带锁启用）+
 * 平台安全要求（RequirePlatformSecurityFeatures，仅报告：1=Secure
 * Boot，3=Secure Boot + DMA 保护）。
 * 判定：PASS 当且仅当 VBS=1 且 LsaCfgFlags∈{1,2}；VBS=0 或（VBS=1
 * 且 LsaCfgFlags=0）→ FAIL；任一关键值缺失 → WARN。
 * 误报面：旧驱动/企业代理/不支持虚拟化的硬件（无 Hyper-V/固件未开
 * 虚拟化时 VBS 永远无法启用）；HVCI 不在本项判定内。
 * deep 项，audit-only 默认：fix 只写 EnableVirtualizationBasedSecurity=1
 * 与 LsaCfgFlags=2（不带 UEFI 锁、可逆），绝不写
 * RequirePlatformSecurityFeatures（固件面：Secure Boot/DMA 要求须
 * 固件支持，写错可致无法启动）；生效须重启，且须 CPU 虚拟化与
 * Secure Boot 支持。fix 须 [windows.deviceguard] enable_credguard
 * 与 [core] destructive 双开。 */
#define WIN_E_DEVICEGUARD_KEY "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
#define WIN_E_DEVICEGUARD_POLICY_KEY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard"

static int scan_vbs_credguard(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "VBS / Credential Guard 状态读取");
        return 0;
    }
    long vbs = -1, rpsf = -1, lsa = -1;
    int p_vbs = win_e_reg_dword(WIN_E_DEVICEGUARD_KEY,
                                "EnableVirtualizationBasedSecurity", &vbs) == 0;
    int p_rpsf = win_e_reg_dword(WIN_E_DEVICEGUARD_KEY,
                                 "RequirePlatformSecurityFeatures", &rpsf) == 0;
    int p_lsa = win_e_reg_dword(WIN_E_LSA_KEY, "LsaCfgFlags", &lsa) == 0;
    /* deep10 D-41：组策略面 Policies\\...\\DeviceGuard 同名值优先
     * （GPO 配置的 CG 只写策略面，只查 Control 键会假 WARN）。 */
    {
        long pv;
        if (win_e_reg_dword(WIN_E_DEVICEGUARD_POLICY_KEY,
                            "EnableVirtualizationBasedSecurity", &pv) == 0) {
            vbs = pv; p_vbs = 1;
        }
        if (win_e_reg_dword(WIN_E_DEVICEGUARD_POLICY_KEY,
                            "LsaCfgFlags", &pv) == 0) {
            lsa = pv; p_lsa = 1;
        }
        if (win_e_reg_dword(WIN_E_DEVICEGUARD_POLICY_KEY,
                            "RequirePlatformSecurityFeatures", &pv) == 0) {
            rpsf = pv; p_rpsf = 1;
        }
    }
    /* deep19 P1-4：CIS Server 2022 原文裁决——18.9.5.5 MS Only
     * 启用、18.9.5.6 DC Only 禁用（DC 上 CG 不受支持可致崩溃）。
     * DC 上目标翻转：LsaCfgFlags=0 才 PASS，启用报 FAIL/MANUAL；
     * 身份未知时不猜（WARN）。工作站/成员机维持启用目标。 */
    int is_dc = win_server_host_is_dc();
    int cg_target = win_server_credguard_target(is_dc);
    if (cg_target == 0) {
        if (p_lsa && lsa == 0)
            findings_add(out, F_PASS,
                         "Credential Guard 在 DC 上已禁用（LsaCfgFlags=0，"
                         "CIS 18.9.5.6 DC Only；DC 上启用 CG 不受支持）");
        else if (p_lsa && (lsa == 1 || lsa == 2))
            findings_add(out, F_FAIL,
                         "DC 上 Credential Guard 已启用（LsaCfgFlags=%ld），"
                         "CIS 18.9.5.6 要求 DC 禁用（CG 与 DC 认证服务冲突"
                         "可致崩溃）；MANUAL：组策略 计算机配置→管理模板→"
                         "系统→Device Guard→打开基于虚拟化的安全 中 "
                         "Credential Guard 配置设为禁用，重启后复扫", lsa);
        else
            findings_add(out, F_WARN,
                         "DC 上 Credential Guard 未显式禁用（LsaCfgFlags 未设置，"
                         "默认禁用但 CIS 18.9.5.6 要求显式 Disabled）；"
                         "MANUAL：经组策略 Device Guard 显式设为禁用");
        return 0;
    }
    if (cg_target < 0)
        findings_add(out, F_WARN,
                     "无法判定本机 DC/成员身份，Credential Guard 目标"
                     "（DC 禁用/成员机启用）不猜测，请人工核对角色");
    int v = win_e_credguard_verdict(p_vbs ? (int)vbs : -1, rpsf, lsa);
    char b1[32], b2[32];
    if (v == 0) {
        findings_add(out, F_PASS,
                     "Credential Guard 已启用（EnableVirtualizationBasedSecurity=1，"
                     "LsaCfgFlags=%ld：1=带 UEFI 锁，2=不带锁）", lsa);
    } else if (v == 1) {
        if (p_vbs && vbs == 0)
            findings_add(out, F_FAIL,
                         "基于虚拟化的安全性已显式关闭（"
                         "EnableVirtualizationBasedSecurity=0），Credential "
                         "Guard 无法启用；fix 写入后须重启才生效（pending-reboot）");
        else
            findings_add(out, F_FAIL,
                         "Credential Guard 已显式关闭（LsaCfgFlags=0），VBS "
                         "开启但凭据保护未启用；误报面：旧驱动/企业代理，"
                         "启用前请确认智能卡/自定义 LSA 插件兼容；"
                         "fix 写入后须重启才生效（pending-reboot）");
    } else {
        num_or_missing(b1, sizeof(b1), vbs, p_vbs);
        num_or_missing(b2, sizeof(b2), lsa, p_lsa);
        findings_add(out, F_WARN,
                     "Credential Guard 未显式配置（"
                     "EnableVirtualizationBasedSecurity=%s，LsaCfgFlags=%s），"
                     "请以 Windows 安全中心 → 设备安全性 → 内核隔离核查；"
                     "无虚拟化支持的硬件上 VBS 无法启用", b1, b2);
    }
    if (p_rpsf)
        findings_add(out, F_PASS,
                     "INFO：RequirePlatformSecurityFeatures=%ld（0=未要求，"
                     "1=Secure Boot，3=Secure Boot + DMA 保护；仅报告，不入判定）",
                     rpsf);
    return 0;
}

static int fix_vbs_credguard(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.deviceguard] enable_credguard
     * 与 [core] destructive 双开。只写 EnableVirtualizationBasedSecurity=1
     * 与 LsaCfgFlags=2（不带 UEFI 锁、可逆）；绝不写
     * RequirePlatformSecurityFeatures（固件面）。生效须重启，且须 CPU
     * 虚拟化与 Secure Boot 支持；不支持的硬件上写值无效。 */
    if (!win_e_gate_open("windows.deviceguard", "enable_credguard", "Credential Guard"))
        return 2;
    /* deep19 P1-4：DC 上绝不写启用值（目标为禁用，MANUAL）；
     * 身份未知不猜、不写。 */
    if (win_server_credguard_target(win_server_host_is_dc()) != 1) {
        ccs_fix_skip_reason_set(
            "Credential Guard: DC target is Disabled / role unknown (MANUAL)");
        return 2;
    }
    long vbs = -1, lsa = -1, pol_vbs = -1, pol_lsa = -1;
    int p_vbs = win_e_reg_dword(WIN_E_DEVICEGUARD_KEY,
                                "EnableVirtualizationBasedSecurity", &vbs) == 0;
    int p_lsa = win_e_reg_dword(WIN_E_LSA_KEY, "LsaCfgFlags", &lsa) == 0;
    /* deep28 B-P1-4：Policies 面优先（与 scan 同口径），
     * 策略面为禁用值时同写 Policies 键，否则只写本地键
     * 复扫仍 FAIL 永不收敛。 */
    int p_pol_vbs = win_e_reg_dword(WIN_E_DEVICEGUARD_POLICY_KEY,
                        "EnableVirtualizationBasedSecurity", &pol_vbs) == 0;
    int p_pol_lsa = win_e_reg_dword(WIN_E_DEVICEGUARD_POLICY_KEY,
                        "LsaCfgFlags", &pol_lsa) == 0;
    long eff_vbs = p_pol_vbs ? pol_vbs : vbs;
    long eff_lsa = p_pol_lsa ? pol_lsa : lsa;
    int p_eff_vbs = p_pol_vbs || p_vbs;
    int p_eff_lsa = p_pol_lsa || p_lsa;
    int v = win_e_credguard_verdict(p_eff_vbs ? (int)eff_vbs : -1, -1,
                                    p_eff_lsa ? eff_lsa : -1);
    if (v == 0) return 2; /* 已启用 */
    int queued = 0;
    if (!p_vbs || vbs != 1) {
        q_reg_dword(t, WIN_E_DEVICEGUARD_KEY,
                    "EnableVirtualizationBasedSecurity", 1);
        queued = 1;
    }
    if (p_pol_vbs && pol_vbs != 1) {
        q_reg_dword(t, WIN_E_DEVICEGUARD_POLICY_KEY,
                    "EnableVirtualizationBasedSecurity", 1);
        queued = 1;
    }
    if (!p_lsa || (lsa != 1 && lsa != 2)) {
        q_reg_dword(t, WIN_E_LSA_KEY, "LsaCfgFlags", 2);
        queued = 1;
    }
    if (p_pol_lsa && pol_lsa != 1 && pol_lsa != 2) {
        q_reg_dword(t, WIN_E_DEVICEGUARD_POLICY_KEY, "LsaCfgFlags", 2);
        queued = 1;
    }
    if ((p_pol_vbs && pol_vbs != 1) ||
        (p_pol_lsa && pol_lsa != 1 && pol_lsa != 2))
        ccs_fix_skip_reason_set(
            "partial: DeviceGuard Policies 面禁用值已同写本地 Policies "
            "键；域环境以胜出 GPO 为准，gpupdate /force 后复扫确认");
    return queued ? 0 : 2;
}

/* ================= 4. asr_rules Defender ASR 规则 =================
 * 设计 §3.6/§3.2.1（Antivirus 规则集比对，类比防火墙 deep #1 规则
 * 影子/顺序失效）：按规则 GUID 逐条比对状态（0=禁用，1=拦截，2=审核，
 * 6=警告），期望集默认 3 条 Standard protection 规则（Microsoft 部署
 * 指南：其余 16 条须先以 Audit 模式测试再进 Block，故不列入默认期望；
 * 队伍可用 EV expected_block_rules 扩展/替换，exempt_rules 豁免）。
 * 判定：期望规则 state=1 → PASS；state=0 → FAIL（显式禁用）；state=2/6
 * → WARN（仅审核/警告，未拦截）；期望规则缺席 → WARN（从未配置，
 * 不判 FAIL）；Rules 键缺失 → WARN（ASR 未配置）。
 * 注意：LSASS 凭据窃取规则（9e6c4e1f…）在 LSA 保护/Credential Guard
 * 启用时按 Microsoft 文档为不适用（不提供额外保护），但写入拦截值
 * 无害，故仍列入默认期望集。
 * 误报面：合法应用被规则拦截（Office 宏、脚本、USB 进程等）；Block
 * 前须经 Audit 模式测试。
 * deep 项，audit-only 默认：fix 只对期望集内非拦截规则写 REG_SZ "1"，
 * 须 [windows.defender] enforce_asr_rules 与 [core] destructive 双开。 */
#define WIN_E_ASR_KEY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules"

/* 在已解析规则数组中按 GUID 查找（大小写不敏感），无则返回 NULL。 */
static const struct win_e_asr_rule *find_asr_rule(
    const struct win_e_asr_rule *rules, int n, const char *guid)
{
    if (!rules || !guid) return NULL;
    for (int i = 0; i < n; i++)
        if (strcasecmp(rules[i].guid, guid) == 0) return &rules[i];
    return NULL;
}

static int scan_asr_rules(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "Defender ASR 规则读取");
        return 0;
    }
    char *text = win_e_reg_key_text(WIN_E_ASR_KEY);
    struct win_e_asr_rule *rules = NULL;
    int n = 0;
    if (text) {
        win_e_parse_asr_rules(text, &rules, &n);
        free(text);
    } else {
        /* deep10 D-41：策略键缺失时读 MpPreference 面
         * （AttackSurfaceReductionRules_Ids/Actions，Standard 规则
         * 默认启用只体现在此面），不再直接 WARN 未配置。 */
        EngResult mr = run_ps_static(
            WIN_E_PS_PREAMBLE
            "try{$p=Get-MpPreference -ErrorAction Stop}catch{'ASR_ERR=1';return};"
            "$ids=@($p.AttackSurfaceReductionRules_Ids);"
            "$acts=@($p.AttackSurfaceReductionRules_Actions);"
            "for($i=0;$i -lt $ids.Count;$i++){"
            "'ASR='+$ids[$i]+'|STATE='+$acts[$i]}");
        if (mr.rc == 0 && mr.out && !mr.truncated && !find_ci(mr.out, "ASR_ERR=1")) {
            /* 转成 reg 形文本复用解析器：GUID REG_SZ state */
            struct sbuf sb;
            sb_init(&sb);
            int nl = 0;
            char **lines = split_lines(mr.out, &nl);
            for (int i = 0; i < nl; i++) {
                char *t = trim(lines[i]);
                if (strncasecmp(t, "ASR=", 4) != 0) continue;
                char guid[64], st[32];
                first_field(t + 4, guid, sizeof(guid));
                field_value(t + 4, "STATE", st, sizeof(st));
                if (guid[0])
                    sb_addf(&sb, "    %s    REG_SZ    %s\n", guid, st);
            }
            free_lines(lines, nl);
            if (sb.buf) win_e_parse_asr_rules(sb.buf, &rules, &n);
            sb_free(&sb);
        }
        eng_result_free(&mr);
        if (n == 0) {
            findings_add(out, F_WARN,
                         "ASR 规则未配置（无策略键 %s 且 MpPreference 无规则），"
                         "请人工确认 Defender Exploit Guard ASR 是否按场景启用",
                         WIN_E_ASR_KEY);
            return 0;
        }
        findings_add(out, F_PASS,
                     "INFO：ASR 策略键缺失，按 MpPreference 面判定（%d 条）", n);
    }
    char *expected = win_a_scenario_list("asr_rules", "expected_block_rules");
    char *exempt = win_a_scenario_list("asr_rules", "exempt_rules");
    if (!expected)
        findings_add(out, F_PASS,
                     "INFO：未声明 expected_block_rules，使用默认 3 条 "
                     "Standard protection 规则（Microsoft 建议人人启用）");
    else if (!*expected)
        findings_add(out, F_PASS,
                     "INFO：expected_block_rules 显式空声明，零基线"
                     "（不使用默认 3 条）");
    struct strvec ev = {0};
    if (expected) {
        csv_tokens(expected, &ev);
    } else {
        for (int i = 0; i < 3; i++)
            sv_push_dup(&ev, WIN_E_ASR_DEFAULT_BLOCK[i]);
    }
    int nfail = 0, nwarn = 0, npass = 0;
    for (size_t i = 0; i < ev.n; i++) {
        const char *guid = ev.v[i];
        if (exempt && win_e_csv_has(exempt, guid)) {
            findings_add(out, F_PASS, "ASR 规则已列入豁免：%s", guid);
            continue;
        }
        const char *name = win_e_asr_rule_name(guid);
        const struct win_e_asr_rule *r = find_asr_rule(rules, n, guid);
        if (!r) {
            findings_add(out, F_WARN,
                         "期望拦截的 ASR 规则未配置：%s（%s）",
                         name ? name : "(未知规则)", guid);
            nwarn++;
            continue;
        }
        int v = win_e_asr_state_verdict(r->state);
        if (v == 0) {
            findings_add(out, F_PASS, "ASR 规则已拦截：%s（%s）",
                         name ? name : "(未知规则)", guid);
            npass++;
        } else if (v == 1) {
            findings_add(out, F_FAIL,
                         "ASR 规则已显式禁用：%s（%s，state=0）",
                         name ? name : "(未知规则)", guid);
            nfail++;
        } else {
            findings_add(out, F_WARN,
                         "ASR 规则未拦截（state=%ld，仅审核/警告）：%s（%s）",
                         r->state, name ? name : "(未知规则)", guid);
            nwarn++;
        }
    }
    /* 非期望集的已配置规则：拦截者只提示，未知 GUID 只提示，不判 FAIL。 */
    for (int i = 0; i < n; i++) {
        int is_expected = 0;
        for (size_t j = 0; j < ev.n; j++)
            if (strcasecmp(rules[i].guid, ev.v[j]) == 0) is_expected = 1;
        if (is_expected) continue;
        const char *name = win_e_asr_rule_name(rules[i].guid);
        if (!name)
            findings_add(out, F_PASS,
                         "INFO：未知 ASR 规则 GUID（不在 Microsoft 公开目录内）："
                         "%s（state=%ld），请人工确认", rules[i].guid, rules[i].state);
        else if (rules[i].state == 1)
            findings_add(out, F_PASS, "ASR 规则已拦截（非期望集，仅提示）：%s",
                         name);
    }
    findings_add(out, F_PASS,
                 "ASR 规则比对：期望 %d 条，拦截 %d 条，显式禁用 %d 条，"
                 "未拦截/未配置 %d 条", (int)ev.n, npass, nfail, nwarn);
    sv_free(&ev);
    free(expected);
    free(exempt);
    win_e_free_asr_rules(rules, n);
    return 0;
}

static int fix_asr_rules(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.defender] enforce_asr_rules 与
     * [core] destructive 双开。只对期望集内当前非拦截的规则写 REG_SZ
     * "1"；豁免规则不写。 */
    if (!win_e_gate_open("windows.defender", "enforce_asr_rules", "ASR 规则"))
        return 2;
    char *text = win_e_reg_key_text(WIN_E_ASR_KEY);
    struct win_e_asr_rule *rules = NULL;
    int n = 0;
    if (text) {
        win_e_parse_asr_rules(text, &rules, &n);
        free(text);
    }
    char *expected = win_a_scenario_list("asr_rules", "expected_block_rules");
    char *exempt = win_a_scenario_list("asr_rules", "exempt_rules");
    struct strvec ev = {0};
    if (expected) {
        csv_tokens(expected, &ev);
    } else {
        for (int i = 0; i < 3; i++)
            sv_push_dup(&ev, WIN_E_ASR_DEFAULT_BLOCK[i]);
    }
    int queued = 0;
    for (size_t i = 0; i < ev.n; i++) {
        const char *guid = ev.v[i];
        if (!win_e_asr_guid_known(guid)) continue; /* 非法 GUID 不写 */
        if (exempt && win_e_csv_has(exempt, guid)) continue;
        const struct win_e_asr_rule *r = find_asr_rule(rules, n, guid);
        if (r && r->state == 1) continue; /* 已拦截 */
        q_reg_sz(t, WIN_E_ASR_KEY, guid, "1");
        queued = 1;
    }
    sv_free(&ev);
    free(expected);
    free(exempt);
    win_e_free_asr_rules(rules, n);
    return queued ? 0 : 2;
}

/* ================= 5. bitlocker_status BitLocker 状态 =================
 * 设计 §3.6（Miscellaneous）：按卷判定加密状态（manage-bde -status
 * 的本地化输出不可靠，改用 Get-BitLockerVolume 结构化枚举，
 * VolumeType/ProtectionStatus/LockStatus 均为文化无关枚举）。
 * 判定：操作系统卷/固定数据卷未加密（ProtectionStatus != On）→ FAIL；
 * 可移动卷未加密 → WARN（只报告）；已豁免卷（EV exempt_volumes）
 * → WARN（只提示，不判 FAIL）；状态未知 → WARN。
 * fix 不做自动加密（只报告，写明原因）：整卷加密是破坏性操作——
 * 须 TPM/恢复密钥托管、耗时数小时、密钥丢失即锁死；fix 恒返回 2，
 * 人工执行 manage-bde -on 并备份恢复密钥。
 * deep 项，audit-only（永久：无任何 fix 路径，不进 cp-core）。 */
static const char *const WIN_E_BITLOCKER_PS =
    WIN_E_PS_PREAMBLE
    "try{$vols=Get-BitLockerVolume -ErrorAction Stop}"
    "catch{'BITLOCKER_ERR=1';return};"
    "foreach($v in $vols){"
    "'VOL='+(ccsE $v.MountPoint)+'|TYPE='+(ccsE $v.VolumeType)+'|PROT='+(ccsE $v.ProtectionStatus)+"
    "'|LOCK='+$v.LockStatus+'|PCT='+$v.EncryptionPercentage+'|METHOD='+$v.EncryptionMethod}";

static int scan_bitlocker_status(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "BitLocker 状态查询");
        return 0;
    }
    EngResult r = run_ps_static(WIN_E_BITLOCKER_PS);
    if (r.rc != 0 || !r.out || r.truncated || find_ci(r.out, "BITLOCKER_ERR=1")) {
        findings_add(out, F_UNSUPPORTED,
                     "无法查询 BitLocker 状态（Get-BitLockerVolume 不可用："
                     "BitLocker 功能未安装、权限不足或 PowerShell 异常），"
                     "请人工执行 manage-bde -status 核查");
        eng_result_free(&r);
        return 0;
    }
    struct win_e_bitlocker_vol *vols = NULL;
    int n = 0;
    win_e_parse_bitlocker(r.out, &vols, &n);
    eng_result_free(&r);
    if (n == 0) {
        findings_add(out, F_WARN,
                     "未枚举到任何 BitLocker 卷（Get-BitLockerVolume 返回空），"
                     "请人工执行 manage-bde -status 核查");
        return 0;
    }
    char *exempt = win_a_scenario_list("bitlocker_status", "exempt_volumes");
    if (!exempt)
        findings_add(out, F_PASS,
                     "INFO：未声明豁免卷（exempt_volumes，逗号挂载点串），"
                     "仅按默认规则判定");
    int nprot = 0, nfail = 0, nwarn = 0;
    for (int i = 0; i < n; i++) {
        int ex = exempt && win_e_csv_has(exempt, vols[i].mount);
        int v = win_e_bitlocker_vol_verdict(&vols[i], ex);
        if (v == 0) {
            nprot++;
            findings_add(out, F_PASS,
                         "卷 %s 已加密（ProtectionStatus=On，加密 %ld%%，方法 %s，%s）",
                         vols[i].mount, vols[i].pct,
                         vols[i].method[0] ? vols[i].method : "未知",
                         vols[i].lock[0] ? vols[i].lock : "锁定状态未知");
        } else if (v == 1) {
            nfail++;
            findings_add(out, F_FAIL,
                         "固定卷未加密：%s（类型 %s，ProtectionStatus=%s）——"
                         "须人工执行 manage-bde -on 并备份恢复密钥，工具绝不自动加密",
                         vols[i].mount, vols[i].type, vols[i].prot);
        } else if (strcasecmp(vols[i].prot, "On") == 0 &&
                   vols[i].pct >= 0 && vols[i].pct < 100) {
            nwarn++;
            findings_add(out, F_WARN,
                         "卷 %s 加密未完成（ProtectionStatus=On，加密 %ld%%），"
                         "待加密完成后再复核", vols[i].mount, vols[i].pct);
        } else if (ex) {
            nwarn++;
            findings_add(out, F_WARN, "卷 %s 未加密但已列入场景豁免（仅提示）",
                         vols[i].mount);
        } else if (strcasecmp(vols[i].prot, "Off") == 0 &&
                   !win_e_bitlocker_is_fixed_type(vols[i].type)) {
            nwarn++;
            findings_add(out, F_WARN, "可移动卷未加密：%s（只报告，不判 FAIL）",
                         vols[i].mount);
        } else {
            nwarn++;
            findings_add(out, F_WARN, "卷 %s 加密状态未知（ProtectionStatus=%s），"
                         "请人工执行 manage-bde -status 核查", vols[i].mount,
                         vols[i].prot);
        }
    }
    findings_add(out, F_PASS,
                 "BitLocker：共 %d 个卷，已加密 %d 个，未加密固定卷 %d 个，"
                 "可移动/豁免/未知 %d 个", n, nprot, nfail, nwarn);
    free(exempt);
    win_e_free_bitlocker(vols, n);
    return 0;
}

static int fix_bitlocker_status(struct txn *t)
{
    (void)t;
    if (!win_e_is_windows()) return 2;
    /* 无任何 fix 路径，恒返回 2：自动加密是破坏性操作——须 TPM/恢复
     * 密钥托管、耗时数小时、密钥丢失即锁死；须人工执行 manage-bde -on
     * 并备份恢复密钥。本项永久 audit-only，不进任何 fix 档位。 */
    return 2;
}

/* ================= 6. user_rights secedit 用户权限分配 =================
 * 设计 §3.6（Access control）：解析 secedit /export 的 [Privilege
 * Rights] 段，10 项高风险权限授给非预期主体即 FAIL。
 * 判定：权限在导出中不存在＝无人持有 → 该权限 PASS；持有者逐项比对
 * 允许清单（内置默认表，EV expected_holders.<Privilege> 逐权限覆盖，
 * 全局 exempt_holders 豁免）；well-known 名先规范化为 SID 再比对
 * （secedit 可能输出名而非 SID）。
 * secedit 导出为 UTF-16LE（含 BOM），须经 win_e_utf16le_to_utf8 转换
 * 后解析；导出写 %TEMP%\ccs-secedit-<pid>.inf，写前 O_EXCL 占位防
 * 符号链接预埋，读后立即删除（残余 TOCTOU 窗口见文件头注释与 D 片汇报）。
 * 误报面：服务账户合法持权（尤以 SeImpersonatePrivilege 为甚），
 * 场景例外须经 EV 声明，不得直接放宽默认表。
 * deep 项，audit-only 默认：fix 为导出→备份→逐权限改写为允许持有者
 * →secedit /configure（仅 USER_RIGHTS 区），须 [windows.userrights]
 * revoke_rights 与 [core] destructive 双开；回滚为用备份 .inf 重新
 * configure（备份路径 %TEMP%\ccs-secedit-backup.inf，见 fix 注释）。 */

/* UTF-16LE（含 BOM）→ UTF-8：secedit 导出文件为 UTF-16LE；无 BOM 时
 * 前 128 字节内含 NUL 即视为无 BOM 的 UTF-16LE，否则按 ANSI 原样。
 * UTF-16BE 不产生于 secedit，fail-closed 返回空串。代理对正确配对，
 * 孤代理/奇数尾字节记为 '?'。返回 malloc'd 串，调用方释放。 */
char *win_e_utf16le_to_utf8(const unsigned char *buf, size_t len)
{
    if (!buf || len == 0) return xstrdup("");
    int le = 0;
    size_t i = 0;
    if (len >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) { le = 1; i = 2; }
    else if (len >= 2 && buf[0] == 0xFE && buf[1] == 0xFF) {
        return xstrdup(""); /* UTF-16BE：secedit 不产生，fail-closed 返回空 */
    } else {
        size_t probe = len < 128 ? len : 128;
        for (size_t j = 0; j < probe; j++)
            if (buf[j] == 0) { le = 1; break; }
    }
    if (!le) {
        char *out = xmalloc(len + 1);
        memcpy(out, buf, len);
        out[len] = '\0';
        return out;
    }
    struct sbuf sb;
    sb_init(&sb);
    while (i + 1 < len) {
        unsigned cu = (unsigned)buf[i] | ((unsigned)buf[i + 1] << 8);
        i += 2;
        unsigned cp = cu;
        int bad = 0;
        if (cu >= 0xD800 && cu <= 0xDBFF) {
            if (i + 1 < len) {
                unsigned lo = (unsigned)buf[i] | ((unsigned)buf[i + 1] << 8);
                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00);
                    i += 2;
                } else {
                    bad = 1;
                }
            } else {
                bad = 1;
            }
        } else if (cu >= 0xDC00 && cu <= 0xDFFF) {
            bad = 1;
        }
        if (bad) { sb_addn(&sb, "?", 1); continue; }
        char enc[4];
        int el = 0;
        if (cp < 0x80) { enc[0] = (char)cp; el = 1; }
        else if (cp < 0x800) {
            enc[0] = (char)(0xC0 | (cp >> 6));
            enc[1] = (char)(0x80 | (cp & 0x3F));
            el = 2;
        } else if (cp < 0x10000) {
            enc[0] = (char)(0xE0 | (cp >> 12));
            enc[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
            enc[2] = (char)(0x80 | (cp & 0x3F));
            el = 3;
        } else {
            enc[0] = (char)(0xF0 | (cp >> 18));
            enc[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
            enc[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
            enc[3] = (char)(0x80 | (cp & 0x3F));
            el = 4;
        }
        sb_addn(&sb, enc, (size_t)el);
    }
    if (i < len) sb_addn(&sb, "?", 1); /* 奇数尾字节 */
    return sb.buf ? sb.buf : xstrdup("");
}

/* 导出 secedit USER_RIGHTS 并解析：成功返回 0 并填 privs（调用方调
 * win_e_free_privileges 释放）；导出失败返回 -1。临时文件写后立即删除。
 * D4-P1-7：临时名改 96 位随机后缀（ccs_random_hex），不再是可预测的
 * -<pid>；TEMP/TMP 未设置时 fail-closed，不再回落共享目录
 * C:\Windows\Temp；O_EXCL 占位仍保留；导出后做重解析点校验（命中即
 * 丢弃并失败）——占位关闭到 secedit 打开之间的残余 TOCTOU 窗口因名
 * 不可预测而基本消除。未在真机验证。 */
static int collect_privileges(struct win_e_privilege **privs_out, int *n_out)
{
    if (privs_out) *privs_out = NULL;
    if (n_out) *n_out = 0;
    char *tmpdir = win_backup_temp_dir49();
    if (!tmpdir) return -1;
    char rnd[25];
    if (ccs_random_hex(rnd, 24) != 0) {
        free(tmpdir);
        return -1;
    }
    char *path = str_fmt("%s\\ccs-secedit-%s.inf", tmpdir, rnd);
    free(tmpdir);
    /* O_EXCL 占位验证随机名未被预埋（符号链接预埋即失败）；
     * 随后删除占位再让 secedit 直接创建导出文件（deep12 建议3：
     * 旧实现把已存在的空占位文件作 /cfg 目标，secedit 对已存在
     * 目标的行为未真机验证，可能拒绝或追加，与 deep11 保守口径
     * 不一致）。删除与 secedit 打开之间的窗口由 96 位随机名 +
     * 写后重解析校验兜底。 */
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) { free(path); return -1; }
    close(fd);
    if (remove(path) != 0) { free(path); return -1; }
    const char *av[7];
    av[0] = "secedit.exe"; av[1] = "/export"; av[2] = "/cfg"; av[3] = path;
    av[4] = "/areas"; av[5] = "USER_RIGHTS"; av[6] = NULL;
    EngResult r = run_av(av);
    int ok = (r.rc == 0 && !r.truncated);
    eng_result_free(&r);
    if (!ok) { remove(path); free(path); return -1; }
    /* 写后校验：导出文件不得是重解析点（占位关闭后被换链的残余窗口）；
     * 无法判定（-1）同样 fail-closed。 */
    if (ccs_path_is_reparse_point(path) != 0) { remove(path); free(path); return -1; }
    FILE *f = fopen(path, "rb");
    if (!f) { remove(path); free(path); return -1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); remove(path); free(path); return -1; }
    unsigned char *raw = xmalloc((size_t)sz + 1);
    size_t got = fread(raw, 1, (size_t)sz, f);
    fclose(f);
    remove(path);
    free(path);
    char *text = win_e_utf16le_to_utf8(raw, got);
    free(raw);
    int n = win_e_parse_secedit_privileges(text, privs_out, n_out);
    free(text);
    return n >= 0 ? 0 : -1;
}

/* 持有者是否在允许清单内（逗号串；去 '*' 前缀 + well-known 名规范化）。 */
static int holder_in_list(const char *list, const char *holder)
{
    if (!list || !holder) return 0;
    struct strvec tv = {0};
    csv_tokens(list, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (holder_equal(tv.v[i], holder)) found = 1;
    sv_free(&tv);
    return found;
}

/* 持有者是否违规（非允许且非豁免）。 */
static int holder_is_violation(const char *allowed, const char *h)
{
    if (win_e_holder_exempt(h)) return 0;
    return !(allowed && holder_in_list(allowed, h));
}
/* 违规持有者是否可自动收回：双门显式开 = 全部可摘（旧口径）；
 * 画像 auto_revoke 开 = 仅本地普通用户（分类器把关）；否则不可。 */
static int holder_removable(const char *h, int revoke_double,
                            int auto_gate,
                            const struct win_e_holder_ctx *ctx,
                            int ctx_ok)
{
    if (revoke_double) return 1;
    if (!auto_gate) return 0;
    if (ctx_ok && win_e_holder_auto_revocable(
            h, ctx, ccs_scenario_operator_user()))
        return 1;
    return win_e_holder_scenario_revocable(h);
}

/* deep16: Deny rights must include Guests (append-only auto-fix). */
static const char *const WIN_E_DENY_PRIVS[] = {
    "SeDenyNetworkLogonRight", "SeDenyBatchLogonRight",
    "SeDenyServiceLogonRight", "SeDenyInteractiveLogonRight",
    "SeDenyRemoteInteractiveLogonRight", NULL
};
static int win_e_deny_missing_guests(const struct win_e_privilege *privs,
                                     int n, const char *priv)
{
    for (int i = 0; i < n; i++) {
        if (strcasecmp(privs[i].name, priv) != 0) continue;
        for (int j = 0; j < privs[i].n_holders; j++)
            if (holder_equal(privs[i].holders[j], "*S-1-5-32-546") ||
                holder_equal(privs[i].holders[j], "S-1-5-32-546") ||
                strcasecmp(privs[i].holders[j], "Guests") == 0 ||
                strcasecmp(privs[i].holders[j], "BUILTIN\\Guests") == 0)
                return 0;
        return 1;
    }
    return 1; /* absent line = Guests not granted */
}

static int scan_user_rights(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "用户权限分配读取");
        return 0;
    }
    struct win_e_privilege *privs = NULL;
    int n = 0;
    if (collect_privileges(&privs, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法导出用户权限分配（secedit /export 失败：权限不足或 "
                     "secedit 不可用），请人工执行 secedit /export /cfg <文件> "
                     "/areas USER_RIGHTS 核查");
        return 0;
    }
    if (n == 0) {
        findings_add(out, F_WARN,
                     "未解析到任何权限条目（[Privilege Rights] 段为空或导出异常），"
                     "请人工核查 secedit 导出文件");
        win_e_free_privileges(privs, n);
        return 0;
    }
    int auto_gate = win_e_auto_revoke_enabled("user_rights");
    int dc = win_server_host_is_dc();
    struct win_e_holder_ctx hctx;
    memset(&hctx, 0, sizeof(hctx));
    /* DC/身份未知 fix 不本地写（fix_user_rights 同门）：scan 不承诺
     * 自动收回、不白采 holder ctx，违规面降 MANUAL 经 GPO。 */
    int ctx_ok = dc == 0 && auto_gate && win_e_collect_holder_ctx(&hctx) == 0;
    if (dc != 0)
        findings_add(out, F_WARN,
                     "DC/身份未知：用户权限 fix 不本地写，违规面 MANUAL 经 GPO");
    else if (!auto_gate)
        findings_add(out, F_WARN,
                     "auto_revoke_nonadmin 未开：基线外持有者不自动收回");
    else if (!ctx_ok)
        findings_add(out, F_WARN,
                     "持有者上下文采集失败（%s）：基线外持有者不自动收回",
                     win_e_holder_ctx_error());
    int nfail = 0, nok = 0, nabsent = 0;
    struct strvec absent = {0};
    int n_nonaudited = 0;
    for (int i = 0; i < n; i++)
        if (!win_e_privilege_audited(privs[i].name)) n_nonaudited++;
    for (int i = 0; WIN_E_PRIV_DEFAULTS[i].priv; i++) {
        const char *priv = WIN_E_PRIV_DEFAULTS[i].priv;
        const struct win_e_privilege *rec = NULL;
        for (int j = 0; j < n; j++)
            if (strcasecmp(privs[j].name, priv) == 0) rec = &privs[j];
        if (!rec) {
            sv_push_dup(&absent, priv);
            nabsent++;
            continue;
        }
        char *allowed = win_e_expected_holders(priv);
        int bad = 0;
        struct sbuf hb;
        sb_init(&hb);
        for (int j = 0; j < rec->n_holders; j++) {
            const char *h = rec->holders[j];
            if (j) sb_add(&hb, ",");
            sb_add(&hb, h);
            if (win_e_holder_exempt(h)) {
                findings_add(out, F_PASS, "权限持有者已列入豁免：%s → %s",
                             priv, h);
                continue;
            }
            if (allowed && holder_in_list(allowed, h)) continue;
            if (holder_removable(h, 0, auto_gate, &hctx, ctx_ok))
                findings_add(out, F_FAIL,
                             "高风险权限授予基线外本地普通用户：%s → %s（允许：%s；"
                             "画像 auto_revoke_nonadmin 已开，fix 备份后自动收回；"
                             "场景例外请以 EV expected_holders.%s 或 "
                             "exempt_holders 声明）",
                             priv, h, allowed ? allowed : "(默认表缺失)", priv);
            else
                findings_add(out, F_MANUAL,
                             "高风险权限授予非预期主体：%s → %s（允许：%s；MANUAL，"
                             "管理员/组/服务账户/域账户/未知主体不自动摘，移除须 "
                             "revoke 双开；误报面：服务账户合法持权，请以 EV "
                             "expected_holders.%s 或 exempt_holders 声明场景例外）",
                             priv, h, allowed ? allowed : "(默认表缺失)", priv);
            bad = 1;
        }
        if (bad) {
            nfail++;
        } else {
            nok++;
            findings_add(out, F_PASS, "权限持有者符合基线：%s（%s）",
                         priv, hb.buf ? hb.buf : "");
        }
        sb_free(&hb);
        free(allowed);
    }
    if (absent.n > 0) {
        struct sbuf ab;
        sb_init(&ab);
        for (size_t i = 0; i < absent.n; i++) {
            if (i) sb_add(&ab, ", ");
            sb_add(&ab, absent.v[i]);
        }
        findings_add(out, F_PASS, "未授予任何人的审计权限（共 %d 项）：%s",
                     nabsent, ab.buf ? ab.buf : "");
        sb_free(&ab);
    }
    if (n_nonaudited > 0)
        findings_add(out, F_PASS,
                     "INFO：导出中另有 %d 项非审计权限，未纳入判定", n_nonaudited);
    int deny_bad = 0;
    for (int i = 0; WIN_E_DENY_PRIVS[i]; i++) {
        if (win_e_deny_missing_guests(privs, n, WIN_E_DENY_PRIVS[i])) {
            deny_bad++;
            findings_add(out, dc != 0 ? F_MANUAL : F_FAIL,
                         dc != 0
                         ? "Deny 权限未授予 Guests：%s"
                           "（MANUAL：DC/身份未知 fix 不本地写，经 GPO 追加后 gpupdate 复扫）"
                         : "Deny 权限未授予 Guests：%s"
                           "（fix 备份后追加 *S-1-5-32-546，不移除）",
                         WIN_E_DENY_PRIVS[i]);
        } else
            findings_add(out, F_PASS, "Deny 权限已含 Guests：%s",
                         WIN_E_DENY_PRIVS[i]);
    }
    findings_add(out, deny_bad ? F_WARN : F_PASS,
                 "用户权限分配：审计 10 项权限，合规 %d 项，违规 %d 项"
                 "（本地普通用户自动收回、其余 MANUAL），"
                 "未授予 %d 项，Deny 缺 Guests %d 项",
                 nok, nfail, nabsent, deny_bad);
    sv_free(&absent);
    win_e_free_holder_ctx(&hctx);
    win_e_free_privileges(privs, n);
    return 0;
}

static int fix_user_rights(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.userrights] revoke_rights 与
     * [core] destructive 双开。fix 时重新导出、逐权限改写为允许持有者
     * （EV 覆盖生效），再 secedit /configure（仅 USER_RIGHTS 区，
     * 其余区与未审计权限原样保留）；改写前把原导出备份到
     * %TEMP%\ccs-secedit-<随机>.bak.inf，回滚为用该备份重新 configure。
     * 注意：导出文件为 Unicode，脚本内用 Set-Content -Encoding unicode
     * 写回；$ErrorActionPreference='Stop' 使任一步失败即中止。
     * D4-P1-7：三文件共用同一 96 位随机后缀（ccs_random_hex），不再是
     * 固定名；脚本内写前判存在（已存在即 throw，不无条件覆盖；
     * Copy-Item 去掉 -Force）、写后判重解析点（命中即 throw）。
     * 随机名可从修复日志的 base64 步骤解码找回。未在真机验证。 */
    int revoke_double =
        cfg_get_bool("windows.userrights", "revoke_rights", 0) &&
        cfg_get_bool("core", "destructive", 0);
    int auto_gate = win_e_auto_revoke_enabled("user_rights");
    struct win_e_privilege *privs = NULL;
    int n = 0;
    if (collect_privileges(&privs, &n) != 0) {
        ccs_fix_skip_reason_set(
            "partial: secedit USER_RIGHTS unreadable; no blind write (MANUAL)");
        return 2;
    }
    struct win_e_holder_ctx hctx;
    memset(&hctx, 0, sizeof(hctx));
    /* dt: no holder ctx collection on DC/unknown */
    int ctx_ok = auto_gate && !revoke_double &&
                 win_server_host_is_dc() == 0 &&
                 win_e_collect_holder_ctx(&hctx) == 0;
    int removable = 0, manual_bad = 0;
    for (int i = 0; WIN_E_PRIV_DEFAULTS[i].priv; i++) {
        const struct win_e_privilege *rec = NULL;
        for (int j = 0; j < n; j++)
            if (strcasecmp(privs[j].name, WIN_E_PRIV_DEFAULTS[i].priv) == 0)
                rec = &privs[j];
        if (!rec) continue;
        char *allowed = win_e_expected_holders(WIN_E_PRIV_DEFAULTS[i].priv);
        for (int j = 0; j < rec->n_holders; j++) {
            if (!holder_is_violation(allowed, rec->holders[j])) continue;
            if (holder_removable(rec->holders[j], revoke_double,
                                 auto_gate, &hctx, ctx_ok))
                removable++;
            else
                manual_bad++;
        }
        free(allowed);
    }
    int deny_bad = 0;
    for (int i = 0; WIN_E_DENY_PRIVS[i]; i++)
        if (win_e_deny_missing_guests(privs, n, WIN_E_DENY_PRIVS[i]))
            deny_bad++;
    if (manual_bad)
        ccs_fix_skip_reason_set(
            "partial: some rights holders MANUAL (admin/group/service/"
            "domain/unknown not auto-revoked; needs revoke_rights+"
            "destructive or expected_holders/exempt_holders declaration)");
    if (!deny_bad && !removable) {
        win_e_free_holder_ctx(&hctx);
        win_e_free_privileges(privs, n);
        return 2;
    }
    /* deep43 A-P2-12: on a DC (or unknown identity) local
     * secedit /configure USER_RIGHTS is overwritten by
     * domain GPO: MANUAL via GPO, never queue configure. */
    if (win_server_host_is_dc() != 0) {
        win_e_free_holder_ctx(&hctx);
        win_e_free_privileges(privs, n);
        ccs_fix_skip_reason_set(
            "MANUAL: DC/unknown identity, user rights not "
            "configured via local secedit; set via Default "
            "Domain Controllers Policy/GPO then gpupdate "
            "and rescan");
        return 2;
    }
    char rnd[25];
    if (ccs_random_hex(rnd, 24) != 0) {
        win_e_free_holder_ctx(&hctx);
        win_e_free_privileges(privs, n);
        return 1;
    }
    /* 92pts fix5: switch 子句无分隔拼接在真机 PowerShell 解析
     * 失败（整步未执行，Deny Guests 亦未追加）；改 server 已用
     * 的 hashtable 模式：$revoke 赋值逐条 ';' 分隔，Unicode
     * 字节读写，secedit.exe /quiet。 */
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, "$ErrorActionPreference='Stop';");
    sb_addf(&sb, "$cfg=\"$env:TEMP\\ccs-secedit-%s.inf\";$bak=\"$env:TEMP\\ccs-secedit-%s.bak.inf\";$db=\"$env:TEMP\\ccs-secedit-%s.sdb\";", rnd, rnd, rnd);
    sb_add(&sb, "if((Test-Path $cfg) -or (Test-Path $bak) -or (Test-Path $db)){throw 'secedit cfg/bak/db path already exists'};");
    sb_add(&sb, "secedit.exe /export /cfg $bak /areas USER_RIGHTS /quiet|Out-Null;if($LASTEXITCODE -ne 0){throw 'secedit export failed'};");
    sb_add(&sb, "if(([System.IO.File]::GetAttributes($bak) -band [System.IO.FileAttributes]::ReparsePoint)){throw 'secedit backup is a reparse point: '+$bak};");
    sb_add(&sb, "$b=[IO.File]::ReadAllBytes($bak);$t=[Text.Encoding]::Unicode.GetString($b);");
    sb_add(&sb, "if($t -notmatch 'Privilege Rights'){throw 'secedit backup unparseable'};");
    sb_add(&sb, "$revoke=@{};");
    /* deep10 D-32 + 89pts：只改写有可摘持有者的权限，保留
     * 合法/豁免/不可自动摘（管理员/组/服务/域/未知）持有者。 */
    for (int i = 0; WIN_E_PRIV_DEFAULTS[i].priv; i++) {
        const struct win_e_privilege *rec = NULL;
        for (int j = 0; j < n; j++)
            if (strcasecmp(privs[j].name, WIN_E_PRIV_DEFAULTS[i].priv) == 0)
                rec = &privs[j];
        if (!rec) continue;
        char *allowed = win_e_expected_holders(WIN_E_PRIV_DEFAULTS[i].priv);
        struct sbuf kept;
        sb_init(&kept);
        int removed = 0, kept_n = 0;
        for (int j = 0; j < rec->n_holders; j++) {
            const char *h = rec->holders[j];
            if (holder_is_violation(allowed, h) &&
                holder_removable(h, revoke_double, auto_gate,
                                 &hctx, ctx_ok)) {
                removed++;
                continue;
            }
            if (kept_n) sb_add(&kept, ",");
            sb_add(&kept, h);
            kept_n++;
        }
        free(allowed);
        if (!removed) { sb_free(&kept); continue; }
        char *esc = ps_sq_escape(kept.buf ? kept.buf : "");
        sb_addf(&sb, "$revoke['%s']='%s';",
                WIN_E_PRIV_DEFAULTS[i].priv, esc);
        free(esc);
        sb_free(&kept);
    }
    win_e_free_holder_ctx(&hctx);
    win_e_free_privileges(privs, n);
    sb_add(&sb,
        "$deny=@('SeDenyNetworkLogonRight','SeDenyBatchLogonRight',"
        "'SeDenyServiceLogonRight','SeDenyInteractiveLogonRight',"
        "'SeDenyRemoteInteractiveLogonRight');"
        "$lines=$t -split '`r?`n';$in=$false;$out=@();$seen=@{};"
        "foreach($l in $lines){"
        "if($l -match '^\\[Privilege Rights\\]'){$in=$true;$out+=$l;continue};"
        "if($l -match '^\\['){if($in){foreach($d in $deny){"
        "if(-not $seen[$d]){$out+=($d+' = *S-1-5-32-546')}}};"
        "$in=$false;$out+=$l;continue};"
        "if($in -and $l -match '^\\s*(Se\\w+)\\s*=\\s*(.*)$'){"
        "$n=$Matches[1];$cur=$Matches[2].Trim();"
        "if($revoke.ContainsKey($n)){$out+=($n+' = '+$revoke[$n]);continue};"
        "if($deny -contains $n){$seen[$n]=$true;"
        "if($cur -notmatch 'S-1-5-32-546'){"
        "if($cur){$cur=$cur+',*S-1-5-32-546'}else{$cur='*S-1-5-32-546'}};"
        "$out+=($n+' = '+$cur);continue}};"
        "$out+=$l};"
        "if($in){foreach($d in $deny){"
        "if(-not $seen[$d]){$out+=($d+' = *S-1-5-32-546')}}};"
        "[IO.File]::WriteAllText($cfg,($out -join '`r`n'),[Text.Encoding]::Unicode);"
        "secedit.exe /configure /db $db /cfg $cfg /areas USER_RIGHTS /quiet|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'secedit configure failed'};");
    q_ps(t, sb.buf, 1);
    sb_free(&sb);
    {
        char *tmp = win_backup_temp_dir49();
        char *note = str_fmt("secedit USER_RIGHTS backup: %s\\ccs-secedit-%s.bak.inf "
                             "(secedit /configure /cfg <backup> to restore)",
                             tmp ? tmp : "%USERPROFILE%\\AppData\\Local\\Temp", rnd);
        free(tmp);
        txn_queue_manifest_note(t, "win-secedit-backup", note);
        free(note);
    }
    return 0;
}

/* ================= 7. winrm_hardening WinRM 加固 =================
 * 设计 §3.6（Access control）：WinRM 服务端/客户端策略键
 * AllowUnencryptedTraffic / AllowBasic（各 1=显式放开 → FAIL，
 * 0=显式关闭 → PASS，缺失 → WARN）+ 监听器枚举（启用且 HTTP → FAIL，
 * HTTPS/禁用 → PASS，传输未知 → WARN；EV exempt_listeners 豁免）。
 * 注意：src/main.c 修复后验证列表（k_scenario_verify_ids）引用了
 * winrm_hardening，本项注册后 registry_find 即能找到，该引用由
 * “静默跳过”变为生效（见 D 片汇报）。
 * 误报面：场景要求远程管理（WinRM 是合法远管通道）；HTTP 监听器
 * 在域内 Kerberos 加密下仍可能有场景用途，须经 EV 豁免。
 * deep 项，audit-only 默认：fix 只写 4 个策略键为 0 并删除已启用的
 * HTTP 监听器（winrm delete，逐监听器精确 selector），须
 * [windows.winrm] harden 与 [core] destructive 双开。 */
#define WIN_E_WINRM_SVC "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service"
#define WIN_E_WINRM_CLI "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Client"

static const char *const WIN_E_WINRM_PS =
    WIN_E_PS_PREAMBLE
    "try{$ls=Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate -ErrorAction Stop}"
    "catch{'WINRM_ERR=1';return};"
    "foreach($l in $ls){"
    "'LISTENER='+(ccsE $l.Address)+'|TRANSPORT='+(ccsE $l.Transport)+'|PORT='+$l.Port+"
    "'|ENABLED='+$(if($null -eq $l.Enabled){'Unknown'}elseif($l.Enabled){'True'}else{'False'})}";

/* 监听器是否豁免：EV 条目为 "地址" 或 "地址:端口"（大小写不敏感）。 */
static int winrm_listener_exempt(const char *address, long port,
                                 const char *exempt_csv)
{
    if (!exempt_csv || !address) return 0;
    struct strvec tv = {0};
    csv_tokens(exempt_csv, &tv);
    char ap[300];
    snprintf(ap, sizeof(ap), "%s:%ld", address, port);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], address) == 0 || strcasecmp(tv.v[i], ap) == 0)
            found = 1;
    sv_free(&tv);
    return found;
}

/* 采集监听器：成功返回 0 并填 ls；PS 失败返回 -1，枚举失败返回 -2。 */
static int collect_winrm_listeners(struct win_e_winrm_listener **ls_out,
                                   int *n_out)
{
    if (ls_out) *ls_out = NULL;
    if (n_out) *n_out = 0;
    EngResult r = run_ps_static(WIN_E_WINRM_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    if (find_ci(r.out, "WINRM_ERR=1")) { eng_result_free(&r); return -2; }
    int n = win_e_parse_winrm_listeners(r.out, ls_out, n_out);
    eng_result_free(&r);
    return n >= 0 ? 0 : -1;
}

static int scan_winrm_hardening(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "WinRM 加固状态读取");
        return 0;
    }
    static const struct {
        const char *key;
        const char *name;
        const char *label;
    } POLICIES[4] = {
        { WIN_E_WINRM_SVC, "AllowUnencryptedTraffic", "服务端允许明文流量" },
        { WIN_E_WINRM_SVC, "AllowBasic", "服务端允许 Basic 认证" },
        { WIN_E_WINRM_CLI, "AllowUnencryptedTraffic", "客户端允许明文流量" },
        { WIN_E_WINRM_CLI, "AllowBasic", "客户端允许 Basic 认证" },
    };
    for (int i = 0; i < 4; i++) {
        long v = -1;
        int present = win_e_reg_dword(POLICIES[i].key, POLICIES[i].name, &v) == 0;
        int vd = win_e_winrm_policy_verdict(v, present);
        if (vd == 0)
            findings_add(out, F_PASS, "%s已显式关闭（%s=%ld）",
                         POLICIES[i].label, POLICIES[i].name, v);
        else if (vd == 1)
            findings_add(out, F_FAIL,
                         "%s（%s=%ld）：凭据/流量可被窃听或中继",
                         POLICIES[i].label, POLICIES[i].name, v);
        else
            findings_add(out, F_WARN,
                         "%s未显式配置（%s 缺失，取系统默认），请人工确认",
                         POLICIES[i].label, POLICIES[i].name);
    }
    struct win_e_winrm_listener *ls = NULL;
    int n = 0;
    int rc = collect_winrm_listeners(&ls, &n);
    if (rc == -1) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举 WinRM 监听器（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工执行 winrm enumerate "
                     "winrm/config/listener 核查");
        return 0;
    }
    if (rc == -2) {
        findings_add(out, F_WARN,
                     "无法枚举 WinRM 监听器（WinRM 服务未运行或 WSMan 不可用），"
                     "请人工执行 winrm enumerate winrm/config/listener 核查；"
                     "策略键判定见上");
        return 0;
    }
    if (n == 0) {
        findings_add(out, F_PASS, "INFO：无 WinRM 监听器（服务未配置监听）");
        return 0;
    }
    char *exempt = win_a_scenario_list("winrm_hardening", "exempt_listeners");
    for (int i = 0; i < n; i++) {
        if (exempt && winrm_listener_exempt(ls[i].address, ls[i].port, exempt)) {
            findings_add(out, F_PASS, "WinRM 监听器已列入豁免：%s:%ld（%s）",
                         ls[i].address, ls[i].port, ls[i].transport);
            continue;
        }
        int v = win_e_winrm_listener_verdict(&ls[i]);
        if (v == 0)
            findings_add(out, F_PASS, "WinRM 监听器安全：%s:%ld（%s，%s）",
                         ls[i].address, ls[i].port, ls[i].transport,
                         ls[i].enabled ? "已启用" : "已禁用");
        else if (v == 1)
            findings_add(out, F_FAIL,
                         "WinRM 明文监听器已启用：%s:%ld（HTTP）——流量与凭据"
                         "无加密保护，场景远管如必需请以 EV exempt_listeners 豁免",
                         ls[i].address, ls[i].port);
        else
            findings_add(out, F_WARN,
                         "WinRM 监听器传输未知：%s:%ld（%s），请人工核查",
                         ls[i].address, ls[i].port, ls[i].transport);
    }
    free(exempt);
    win_e_free_winrm_listeners(ls, n);
    return 0;
}

static int fix_winrm_hardening(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.winrm] harden 与 [core]
     * destructive 双开。只把当前 != 0 的策略键写 0，并删除已启用的
     * HTTP 监听器（逐监听器精确 selector）；HTTPS 监听器与豁免监听器
     * 不动。 */
    if (!win_e_gate_open("windows.winrm", "harden", "WinRM 加固"))
        return 2;
    static const struct {
        const char *key;
        const char *name;
    } POLICIES[4] = {
        { WIN_E_WINRM_SVC, "AllowUnencryptedTraffic" },
        { WIN_E_WINRM_SVC, "AllowBasic" },
        { WIN_E_WINRM_CLI, "AllowUnencryptedTraffic" },
        { WIN_E_WINRM_CLI, "AllowBasic" },
    };
    int queued = 0;
    for (int i = 0; i < 4; i++) {
        long v = -1;
        /* deep10 D-33：缺失也写 0，否则永远达不到 PASS */
        if (win_e_reg_dword(POLICIES[i].key, POLICIES[i].name, &v) != 0 || v != 0) {
            q_reg_dword(t, POLICIES[i].key, POLICIES[i].name, 0);
            queued = 1;
        }
    }
    struct win_e_winrm_listener *ls = NULL;
    int n = 0;
    if (collect_winrm_listeners(&ls, &n) != 0) return queued ? 0 : 2;
    char *exempt = win_a_scenario_list("winrm_hardening", "exempt_listeners");
    for (int i = 0; i < n; i++) {
        if (!ls[i].enabled) continue;
        if (strcasecmp(ls[i].transport, "HTTP") != 0) continue;
        if (exempt && winrm_listener_exempt(ls[i].address, ls[i].port, exempt))
            continue;
        /* 疑似1：地址拼进 selector 前字符集校验，含 '+'/'?'/'=' 等
         * 可改写查询语义的地址绝不排队，留人工删除。 */
        if (!win_winrm_address_is_valid(ls[i].address)) continue;
        char *sel = str_fmt("winrm/config/Listener?Address=%s+Transport=HTTP",
                            ls[i].address);
        const char *av[4];
        av[0] = "winrm"; av[1] = "delete"; av[2] = sel; av[3] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        free(sel);
        queued = 1;
    }
    free(exempt);
    win_e_free_winrm_listeners(ls, n);
    return queued ? 0 : 2;
}

/* ================= 8. defender_hardening Defender hardening 面 =================
 * 设计 §3.6（Antivirus）：篡改防护、云防护、网络防护等 hardening 面。
 * 与 win_defender_status 不重叠：后者只查 AntivirusEnabled/实时防护/
 * 行为监视/IOAV 四个状态字段，本项查以下六维（Get-MpPreference +
 * TamperProtection 注册表值）：
 *   TamperProtection（1=开）、MAPSReporting（1=基本，2=高级）、
 *   DisableBlockAtFirstSeen（False=云端首次发现拦截开）、
 *   EnableNetworkProtection（1=拦截，2=审核）、PUAProtection（1=拦截，
 *   2=审核）、DisableScriptScanning（False=脚本扫描开）。
 * 判定：显式安全值 → PASS；显式不安全值 → FAIL；缺失/审核态 → WARN；
 * MAPSReporting 另受 EV expected_maps（缺省 1=至少 Basic；设 2 则要求
 * Advanced，Basic 只给 WARN）。
 * 误报面：企业 Defender 策略托管/第三方 AV 接管（此时 Get-MpPreference
 * 可能失败或返回托管值）；Tamper Protection 开启时会锁定设置（见 fix
 * 注释）。
 * deep 项，audit-only 默认：fix 只对 FAIL/未配置维写安全值（审核态
 * 2 为显式选择，不动），Tamper Protection 最后写；须 [windows.defender]
 * harden_defender 与 [core] destructive 双开。 */
static const char *const WIN_E_DEFENDER_PS =
    WIN_E_PS_PREAMBLE
    "try{$p=Get-MpPreference -ErrorAction Stop}catch{'DEF_ERR=1';return};"
    "$t=-1; try{$t=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Features' -Name TamperProtection -ErrorAction Stop).TamperProtection}catch{};"
    "'DEF=MAPS='+$p.MAPSReporting+'|BATFS='+$p.DisableBlockAtFirstSeen+'|NETPROT='+$p.EnableNetworkProtection+'|PUA='+$p.PUAProtection+'|SCRIPT='+$p.DisableScriptScanning+'|TAMPER='+$t";

/* 采集 Defender hardening 状态：成功返回 0 并填 *out；失败返回 -1。 */
static int collect_defender(struct win_e_defender *out)
{
    EngResult r = run_ps_static(WIN_E_DEFENDER_PS);
    if (r.rc != 0 || !r.out || r.truncated || find_ci(r.out, "DEF_ERR=1")) {
        eng_result_free(&r);
        return -1;
    }
    int rc = win_e_parse_defender(r.out, out);
    eng_result_free(&r);
    return rc;
}

static int scan_defender_hardening(struct findings *out)
{
    if (!win_e_is_windows()) {
        win_e_unsupported(out, "Defender hardening 状态读取");
        return 0;
    }
    struct win_e_defender d;
    if (collect_defender(&d) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法读取 Defender 首选项（Get-MpPreference 失败："
                     "Defender 未安装、第三方 AV 接管或权限不足），请人工打开 "
                     "Windows 安全中心核查");
        return 0;
    }
    long expected_maps = win_e_expected_int("defender_hardening", "expected_maps",
                                            "windows.defender", "expected_maps", 1);
    int v;
    v = win_e_def_tamper_verdict(d.tamper);
    if (v == 0)
        findings_add(out, F_PASS, "篡改防护已启用（TamperProtection=%ld）",
                     d.tamper);
    else if (v == 1)
        findings_add(out, F_FAIL,
                     "篡改防护已关闭（TamperProtection=%ld），Defender 设置可被"
                     "本地管理员/恶意软件修改", d.tamper);
    else
        findings_add(out, F_WARN, "篡改防护未显式配置（TamperProtection 缺失），"
                     "请人工确认");
    v = win_e_def_maps_verdict(d.maps);
    if (v == 0 && expected_maps == 2 && d.maps == 1)
        findings_add(out, F_WARN,
                     "云防护为 Basic（MAPSReporting=1），未达场景期望 Advanced（2）");
    else if (v == 0)
        findings_add(out, F_PASS, "云防护已启用（MAPSReporting=%ld：1=基本，2=高级）",
                     d.maps);
    else if (v == 1)
        findings_add(out, F_FAIL, "云防护已关闭（MAPSReporting=0）");
    else
        findings_add(out, F_WARN, "云防护未显式配置（MAPSReporting 缺失），请人工确认");
    v = win_e_def_block_first_verdict(d.block_at_first_seen_disabled);
    if (v == 0)
        findings_add(out, F_PASS, "云端首次发现拦截已启用（DisableBlockAtFirstSeen=False）");
    else if (v == 1)
        findings_add(out, F_FAIL, "云端首次发现拦截已关闭（DisableBlockAtFirstSeen=True）");
    else
        findings_add(out, F_WARN, "云端首次发现拦截状态未知，请人工确认");
    v = win_e_def_netprot_verdict(d.netprot);
    if (v == 0)
        findings_add(out, F_PASS, "网络防护已拦截（EnableNetworkProtection=1）");
    else if (v == 1)
        findings_add(out, F_FAIL, "网络防护已关闭（EnableNetworkProtection=0）");
    else if (d.netprot == 2)
        findings_add(out, F_WARN, "网络防护仅审核（EnableNetworkProtection=2），未拦截");
    else
        findings_add(out, F_WARN, "网络防护未显式配置（EnableNetworkProtection 缺失），"
                     "请人工确认");
    v = win_e_def_pua_verdict(d.pua);
    if (v == 0)
        findings_add(out, F_PASS, "PUA 防护已拦截（PUAProtection=1）");
    else if (v == 1)
        findings_add(out, F_FAIL, "PUA 防护已关闭（PUAProtection=0）");
    else if (d.pua == 2)
        findings_add(out, F_WARN, "PUA 防护仅审核（PUAProtection=2），未拦截");
    else
        findings_add(out, F_WARN, "PUA 防护未显式配置（PUAProtection 缺失），请人工确认");
    v = win_e_def_script_verdict(d.script_disabled);
    if (v == 0)
        findings_add(out, F_PASS, "脚本扫描已启用（DisableScriptScanning=False）");
    else if (v == 1)
        findings_add(out, F_FAIL, "脚本扫描已关闭（DisableScriptScanning=True）");
    else
        findings_add(out, F_WARN, "脚本扫描状态未知，请人工确认");
    findings_add(out, F_PASS,
                 "INFO：本项不查 win_defender_status 的 4 个状态字段"
                 "（AntivirusEnabled/实时防护/行为监视/IOAV），无重叠");
    return 0;
}

static int fix_defender_hardening(struct txn *t)
{
    if (!win_e_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.defender] harden_defender 与
     * [core] destructive 双开。只对 FAIL/未配置维写安全值；审核态（2）
     * 为显式选择，不动。Tamper Protection 最后写：Tamper 开启时会锁定
     * 设置，非托管通道的 Set-MpPreference 可能被挡回（事件 5013），
     * 此时 prefs 写在前、$ErrorActionPreference='Stop' 使失败即中止，
     * 不会静默跳过；Tamper 开启且其余维已安全时本 fix 无动作。 */
    if (!win_e_gate_open("windows.defender", "harden_defender", "Defender 加固"))
        return 2;
    struct win_e_defender d;
    if (collect_defender(&d) != 0) return 1;
    long expected_maps = win_e_expected_int("defender_hardening", "expected_maps",
                                            "windows.defender", "expected_maps", 1);
    if (expected_maps != 1 && expected_maps != 2) expected_maps = 1;
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, "$ErrorActionPreference='Stop';");
    int queued = 0;
    if (d.maps < expected_maps) {
        sb_addf(&sb, "Set-MpPreference -MAPSReporting %ld;", expected_maps);
        queued = 1;
    }
    if (d.block_at_first_seen_disabled != 0) {
        sb_add(&sb, "Set-MpPreference -DisableBlockAtFirstSeen $false;");
        queued = 1;
    }
    if (d.netprot == 0 || d.netprot == -1) {
        sb_add(&sb, "Set-MpPreference -EnableNetworkProtection 1;");
        queued = 1;
    }
    if (d.pua == 0 || d.pua == -1) {
        sb_add(&sb, "Set-MpPreference -PUAProtection 1;");
        queued = 1;
    }
    if (d.script_disabled != 0) {
        sb_add(&sb, "Set-MpPreference -DisableScriptScanning $false;");
        queued = 1;
    }
    if (win_e_def_tamper_verdict(d.tamper) != 0) {
        sb_add(&sb, "Set-MpPreference -DisableTamperProtection $false;");
        queued = 1;
    }
    if (!queued) { sb_free(&sb); return 2; }
    q_ps(t, sb.buf, 1);
    sb_free(&sb);
    return 0;
}

/* ================= 注册表 ================= */
const struct check_item windows_win_e_checks[] = {
    {"smb_signing",       "SMB 签名",                "network",  RISK_HIGH, scan_smb_signing,       fix_smb_signing},
    {"lsass_ppl",         "LSA 保护",               "security", RISK_HIGH, scan_lsass_ppl,         fix_lsass_ppl},
    {"vbs_credguard",     "VBS / Credential Guard", "security", RISK_HIGH, scan_vbs_credguard,     fix_vbs_credguard},
    {"asr_rules",         "Defender ASR 规则",      "security", RISK_HIGH, scan_asr_rules,         fix_asr_rules},
    {"bitlocker_status",  "BitLocker 状态",         "system",   RISK_HIGH, scan_bitlocker_status,  fix_bitlocker_status},
    {"user_rights",       "用户权限分配",           "accounts", RISK_HIGH, scan_user_rights,       fix_user_rights},
    {"winrm_hardening",   "WinRM 加固",             "network",  RISK_HIGH, scan_winrm_hardening,   fix_winrm_hardening},
    {"defender_hardening", "Defender hardening",    "security", RISK_HIGH, scan_defender_hardening, fix_defender_hardening},
};
const int windows_win_e_checks_count = (int)(sizeof(windows_win_e_checks) / sizeof(windows_win_e_checks[0]));
