/* main.c — 子命令路由与 scan/fix/auto/undo 主流程（设计文档 §2/§6）。
 * M4 集成：auto / pack / diff-scan / custom_checks / 运维小工具
 *（ff/recent/listen/who/user/pkgs）全部实装。
 * 全程序不调用 setlocale（§3 locale 锁定）。 */
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <fcntl.h>
#endif
#ifdef _WIN32
#include <fcntl.h> /* O_EXCL 独占创建 */
#include <io.h> /* _O_BINARY */
#include <windows.h>
#endif
#ifndef _WIN32
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#endif

#include "util.h"
#include "pathutil.h"
#include "config.h"
#include "ui.h"
#include "report.h"
#include "custom.h"
#include "ops.h"
#include "diff.h"
#include "core/registry.h"
#include "checks_win_a.h" /* deep29 reg 采集失败记录 */
#include "core/txn.h"
#include "core/profile.h"
#include "core/fix_tier.h"
#include "core/facts.h"
#include "vendor/linux/checks.h" /* deep14 C 遍历缓存 epoch */
#include "core/schema.h"
#include "core/forensics.h"
#include "core/guesser.h"
#include "engine/engine.h"
#ifndef CCS_NO_SELFTEST
#include "../tests/selftest.h"
#include "../tests/selftest_linux2.h"
#include "../tests/selftest_win.h"
#else
#define CCS_ST_MODE_RUNTIME 1
#define CCS_ST_MODE_SOURCE 2
#endif

/* schema_validate_profiles_only（src/core/schema.c，M6-C）：链上父模板
 * profiles-only 强制校验。原型只在此处 extern 声明，不改 schema.h，
 * 以保持本次最小改动面（任务一仅 main.c + schema.c）。 */
extern int schema_validate_profiles_only(const char *path);

/* undo 选项注入（src/core/txn.c；txn.h 未动，故在此 extern 声明）：
 * txn_undo_set_yes：--yes，允许还原 denylist 敏感目标；
 * txn_undo_set_allow_unregistered：--undo-allow-unregistered，允许还原
 * manifest 无记录但镜像存在的路径（默认关闭）。 */
extern void txn_undo_set_yes(int yes);
extern void txn_undo_set_allow_unregistered(int v);
extern void txn_undo_set_dry_run(int v); /* P2-36：undo 预览 */

#define CCS_VERSION "1.0.0"
#ifndef CCS_BUILD_ID
#define CCS_BUILD_ID "unknown"
#endif

/* 选项出现位图（P1-2/P2-1/P2-2 deep9）：通用解析接受全部选项，
 * 分派前按子命令校验“给了但本子命令不用”的选项并报用法错误，
 * 不再静默吞掉。位图记录“出现过”（值为空串/空列表也算出现，
 * 如 --only ""），校验不依赖字段值是否非零。 */
enum opt_bit {
    OB_CONFIG, OB_PROFILE, OB_SHOW_CONFIG, OB_EXP_WIN, OB_ALLOW_CMD_EMPTY,
    OB_CONFIRM_RECURSIVE, OB_JSON, OB_QUIET, OB_NO_COLOR, OB_YES,
    OB_DRY_RUN, OB_ALL_SAFE, OB_ALL, OB_ONLY, OB_SKIP, OB_OVERRIDE,
    OB_EXCLUDE, OB_DISABLE, OB_UNDISMISS, OB_CUSTOM_CHECKS, OB_PLATFORM,
    OB_PACK_OUT, OB_VALIDATE_ONLY, OB_BAKE_MARKER, OB_ALLOW_INCOMPLETE,
    OB_UNDO_ALLOW_UNREGISTERED, OB_SCENARIO, OB_COUNT
};
#define OB(bit) (1u << (bit))

struct options {
    unsigned seen;             /* OB_* 位图：选项是否出现过 */
    const char *config_path;
    const char *profile;       /* --profile <name>：显式选择 profile，跳过 detect */
    int show_config;           /* --show-config：scan 前打印 show-config（scan 子命令） */
    int exp_win_fix;           /* --experimental-windows-fix */
    int allow_cmd_empty_shell; /* --allow-cmd-empty-shell：P1-5 二次确认 */
    int confirm_recursive_delete; /* --confirm-recursive-delete：M2 二次确认 */
    int json, quiet, no_color, yes, dry_run, all_safe, all_flag;
    char **only; int nonly;
    char **skip; int nskip;
    char **overridden; int noverridden; /* --override id,id：人工裁决（仍扫描，fix 跳过） */
    char **excluded; int nexcluded;     /* --exclude id,id：人工裁决（仍扫描，fix 跳过） */
    char **disable; int ndisable;       /* --disable id,id：--skip 的别名（不扫描，checklist 计数） */
    char **undismiss; int nundismiss;   /* --undismiss id,id：本次运行内解除 dismissed 显示态 */
    const char *custom_checks; /* --custom-checks <file> */
    const char *scenario_path; /* --scenario <file>：只含 [scenario] 段的场景声明 */
    const char *platform;      /* list-checks --platform */
    const char *pack_out;      /* pack -o */
    int pack_validate_only;    /* pack --validate-only：只做 schema 校验，不产出 artifact */
    int pack_bake_marker;      /* pack --bake-marker：同时写入安全分诊标记 ccs-audit.cp */
    int pack_allow_incomplete_artifact; /* pack --allow-incomplete-artifact：显式允许产出缺关键嵌入件的不完整 artifact（M1，默认拒绝） */
    int undo_allow_unregistered; /* undo --undo-allow-unregistered：允许还原 manifest 无记录但镜像存在的路径（默认关闭） */
    char **pos; int npos;      /* 位置参数（pack/diff-scan/ff/recent/user/pkgs） */
};

static void usage(FILE *out)
{
    fprintf(out,
        "ccs-audit %s — 跨平台审计加固工具\n"
        "用法：ccs-audit <子命令> [选项]\n"
        "  （无参数）  零参数安全分诊：只读扫描 + checklist + 风险提示；\n"
        "              stdin 是 TTY 时询问一次是否进入交互式修复（仅整串 y/yes 进入，\n"
        "              沿用 fix 的确认流程）；非 TTY 时只扫描、不提示、不修复；\n"
        "              --json 配零参数时只做 JSON 扫描，不提示。绝不自动修复。\n"
        "子命令：\n"
        "  scan          只读扫描并生成报告（./ccs-audit-out/report-<时间戳>.txt），\n"
        "                文本模式结束时打印 CP checklist\n"
        "  show-config   加载配置后打印生效配置（selected_profile、候选命中、\n"
        "                fix_tier、逐项 fix_enabled/fix_tier_source、来源标注）\n"
        "  fix           扫描后按依赖序逐项修复（文件级快照保护，可 undo；\n"
        "                服务/账户/包管理等变更仅部分可逆）\n"
        "  auto          全量扫描 → 对 FAIL 项按依赖序自动修复 → 终扫并打印差异汇总\n"
        "  list-checks [--platform <linux|windows|bsd|all>]  列出检查项\n"
        "  init-config [路径]  生成带注释的默认配置（默认 ./ccs-audit.conf）\n"
#ifndef CCS_NO_SELFTEST
        "  selftest      运行内置自检（全部在临时沙箱内）\n"
        "  selftest-runtime  只跑不依赖源码树的自检组（artifact 内可用；\n"
        "                依赖源码树的组逐组打印 SKIP-GROUP 跳过）\n"
        "  selftest-source   只跑依赖完整源码树的自检组（其余组逐组打印\n"
        "                SKIP-GROUP 跳过；源码树缺失或 baked artifact 内\n"
        "                source 组亦整组跳过）\n"
#endif
        "  undo <备份目录> [绝对路径...]  按备份快照还原（支持 /quarantine/ 前缀）；\n"
        "                备份目录与 manifest 须可信（属主/模式/摘要校验），敏感目标\n"
        "                （/etc/passwd、/etc/shadow、系统二进制路径等）须 --yes，\n"
        "                manifest 无记录的镜像/隔离物默认不还原（须\n"
        "                --undo-allow-unregistered）；隔离物须 Q 登记+哈希校验，\n"
        "                目标已存在不覆盖（须 --yes），父目录不自动补建；\n"
        "                --dry-run 只列将还原/将拒绝条目，不写盘\n",
        CCS_VERSION);
    fprintf(out,
        "  diff-scan <旧.json> <新.json>  比对两次 scan --json（一致退出 0，差异 1，用法错误 2）\n"
        "  pack <配置路径> [-o 输出] [--validate-only] [--bake-marker] [--allow-incomplete-artifact]  配置嵌入 APE 副本；嵌入前必做 schema 校验，\n"
        "                失败不产出 artifact；--validate-only 只校验不打包；\n"
        "                缺 fix_tier_defaults.conf 或回落画像 generic.conf 时默认拒绝 bake，--allow-incomplete-artifact 才显式放行不完整 artifact\n"
        "                （validate-only 对缺件仍判 INCOMPLETE、返回非零）；输出路径若为符号链接一律拒绝（无 --force 选项），\n"
        "                输出父目录须可信（属主当前用户、非符号链接、非组/他人可写）；\n"
        "                --bake-marker 同时写入安全分诊标记 ccs-audit.cp：零参数运行即安全分诊\n"
        "                （扫描 + checklist + forensics-first 提示 + 交互式修复入口），绝不自动修复；\n"
        "                一键修复（auto）须由 baked config 显式授权（[core] auto_fix_authorized=true）。\n"
        "  ff <模式> [目录]  按文件名递归查找（只读；模式为子串匹配，非 glob）\n"
        "  recent [小时] [目录]  最近修改文件（只读；小时须 1..876000，纯数字目录写 ./24）\n"
        "  listen        列出监听端口（只读）\n"
        "  who           列出登录会话（只读）\n"
        "  user <名>     显示用户与组信息（只读）\n"
        "  pkgs [模式]   列出已安装软件包（只读；模式为子串匹配，非 glob）\n"
        "  forensics <子命令>  取证辅助（只读候选底稿；report 只写显式 --output）：\n"
        "                timeline/users/find-media/search/startup/procs/browser/\n"
        "                logs/decode/report；详见 forensics --help\n"
        "  guesser [选项]  自动 Guesser：7 个 pattern 的候选排序（只读，只到 stdout）：\n"
        "                recent_modified_file/planted_files_cluster/unauthorized_user/\n"
        "                malicious_media/backdoor_persistence/decoded_message/\n"
        "                browser_download；详见 guesser --help\n");
    fprintf(out,
        "选项：\n"
        "  --config <路径>  --json  --quiet  --no-color\n"
        "  --scenario <路径>  场景声明文件（只允许 [scenario] 段：authorized_users/\n"
        "                admins/required_group_members/required_groups/\n"
        "                weak_password_users 等，对照 ReadMe 填写）；声明后未授权\n"
        "                用户删除、非管理员摘 sudo、建组加成员才可执行（高危项\n"
        "                仍逐项确认/须 --yes），无声明绝不盲删。scan/fix/auto/\n"
        "                show-config/零参数分诊可用，可与 --config 同给\n");
    fprintf(out,
        "  --profile <名>  显式选择 profile，跳过 detect；不存在的名字报错退出 1\n"
        "  --show-config  scan/fix/auto：先打印 show-config 再执行（scan --json 时走 stderr，保 stdout 纯净）\n"
        "  --only id,id  --skip id,id  --custom-checks <文件>\n"
        "  --override id,id  人工裁决：该项仍扫描、checklist 显示 overridden，fix/auto 跳过\n"
        "  --exclude id,id   人工裁决：该项仍扫描、checklist 显示 excluded，fix/auto 跳过\n"
        "  --disable id,id   --skip 的别名：该项不参与扫描，但在 checklist 中计数与列明细\n"
        "  --undismiss id,id  本次运行内解除 dismissed 显示态；持久解除请编辑配置\n"
        "                    [overrides] dismissed 入口（M1 不重写配置文件）\n"
        "  --all       全选：全部检查项参与扫描（忽略 only/profile enabled/disabled 过滤）；\n"
        "              显式 --skip/--disable/--override/--exclude 仍是人工裁决，fix/auto 仍跳过\n"
        "  --experimental-windows-fix  允许 Windows 真实修复（注册表/策略类修改不可回滚）\n  --allow-cmd-empty-shell  二次确认：允许本次运行执行 custom cmd_empty 的 shell 命令（P1-5）；\n                仅配置 [core] custom_allow_cmd_empty=true 时有效，未给时 cmd_empty 项在 scan 中拒绝执行\n                （记 F_UNSUPPORTED，明细带 [executes shell]）；baked artifact 钉死 custom_allow_cmd_empty=false，\n                本旗标在 baked 下无效果\n  --confirm-recursive-delete  二次确认：允许本次运行执行递归删除/递归权限修改（M2）；\n                仅配置 [core] allow_recursive_delete=true 时有效；隔离开启时（默认 baked）无效果，\n                隔离关闭且缺任一确认时递归操作被拒绝执行\n  --yes       免确认：跳过交互确认并允许高危项（与 --all 分工：--all 管选谁，--yes 管确认）；\n"
        "                undo 时 --yes 允许还原 /etc/passwd、/etc/shadow、系统二进制路径等敏感目标\n"
        "  --undo-allow-unregistered  undo：允许还原 manifest 无记录的镜像/隔离物（默认关闭；启用后该条无 hash/属主校验）\n"
        "  --dry-run   只列将执行的修复动作（fix/auto）：不改系统、不建输出目录、不写修复日志、\n"
        "              不更新 users 影子指纹（仍取单实例锁、仍初扫；fix 候选含 WARN/UNSUPPORTED，\n"
        "              auto 只修 FAIL；高危项与真跑同门：非 TTY 无 --yes 时预览也跳过并计未完成）；\n"
        "              undo 时只列将还原/将拒绝条目，不写盘\n"
        "  --quiet     抑制 findings 明细/提示/计划动作行；保留 profile 头、checklist、\n"
        "              被跳过 FAIL 清单与一行汇总（安全可见性，scan/fix/auto 同口径）\n"
        "  --all-safe  fix/auto：仅低风险项\n"
        "  --version  --help\n"
        "说明：选项只在适用子命令上生效，给错子命令（如 scan --platform、\n"
        "scan --dry-run、fix --json）报用法错误退出 2，不静默忽略。\n"
        "选项语法：--opt value 与 --opt=value 均可；-- 结束选项（其后为位置参数，\n"
        "以 '-' 开头的路径/模式由此表达）；不做选项缩写。列表选项（--only 等）\n"
        "重复出现取并集；标量选项重复警告、后值覆盖。空值/空列表报用法错误\n"
        "（防脚本变量为空时作用域静默放大为全量）。\n"
        "--override/--exclude/--disable/--undismiss 的 id 与 --only/--skip 一样做\n"
        "存在性校验，未知 id 报错退出 1。生效 profile 的 enabled_checks 在无显式 --only\n"
        "时作为 only 集（显式 --only 优先）。fix/auto 跳过 fix_enabled=0 的项\n"
        "（audit-only 永不修复；档位未开放的项注明所属档位）。\n");
    fprintf(out,
        "退出码：0 完成且无未处理 FAIL/WARN/MANUAL；1 执行/写失败（配置加载失败、\n"
        "  输出写失败、权限/锁拒绝等）；2 用法错误（未知子命令/选项、缺值、空值、\n"
        "  不适用选项、多余参数）或未完成（scan 有 FAIL/UNSUPPORTED、fix/auto 有\n"
        "  FAIL 被跳过/失败/终扫仍 FAIL/UNSUPPORTED、undo 有条目还原失败）；3 完成但仍有\n"
        "  WARN/partial/MANUAL 剩余（deep17：WARN 不再冒充复扫通过，汇总列剩余 id）。\n"
        "  dry-run 同口径（0 动作 FAIL/UNSUPPORTED 计未完成 2、WARN/MANUAL 被跳过计 3）；\n"
        "  fix/auto 被中断（Ctrl-C/SIGTERM）汇总单列中断、退出 2，finally 保活仍跑；\n"
        "  fix/auto 日志写失败退出至少 1（已有 2/3 时保留更具体码并明示）；\n"
        "  scan 报告写失败优先级 FAIL/UNSUPPORTED(2) > 写失败(1) > WARN/MANUAL(3)\n"
        "  （只有 WARN 且报告写失败时退出 1，写失败比警告更具体）。\n"
        "  例外：diff-scan 差异退出 1、\n"
        "  一致 0、用法错误 2（与 diff 同惯例）；forensics/guesser/ff/recent/who 是\n"
        "  候选/查询工具，完成即 0（发现多少不影响）、执行失败 1、用法错误 2；\n"
        "  pkgs 模式无匹配退出 1、空模式退出 2"
#ifndef CCS_NO_SELFTEST
        "；selftest 返回失败断言数（封顶 100，防 256 回绕为 0）"
#endif
        "。\n");
    fprintf(out,
        "bake-in 优先级（设计 §4.3 第 2 条）：出厂模板 < ambient（exe 目录//etc，仅当 baked\n"
        "config 显式写 [core] allow_ambient_config=true 时参与，否则 baked 加载时清除）\n"
        "< bake-in < 显式 --config < CLI；ambient 不得静默覆盖 baked 值。show-config 末尾\n"
        "另有 bake_marker / baked_config / ambient_suppressed_keys / auto_fix_authorized 标注。\n");
}

static char **split_csv(const char *s, int *n)
{
    *n = 0;
    if (!s || !*s) return NULL;
    char *copy = xstrdup(s);
    struct strvec sv = {0};
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        /* B-P1-1：空 token（",,"、"a, ,b"、纯空格）丢弃；整表
         * 解析出 0 个时由解析层报用法错误，不再静默变全量。 */
        char *t = trim(tok);
        if (*t) sv_push_dup(&sv, t);
    }
    free(copy);
    *n = (int)sv.n;
    return sv.v;
}

/* 时间戳：YYYYMMDD-HHMMSS-PID（返工 #4：带 PID 防同秒覆盖） */
static void timestamp(char *buf, size_t n)
{
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    char base[32];
    strftime(base, sizeof(base), "%Y%m%d-%H%M%S", &tmv);
    snprintf(buf, n, "%s-%d", base, (int)getpid());
}

static int cmp_fix_order(const void *a, const void *b)
{
    const struct check_item *ia = *(const struct check_item *const *)a;
    const struct check_item *ib = *(const struct check_item *const *)b;
    int d = registry_fix_order_index(ia->id) -
            registry_fix_order_index(ib->id);
    /* deep50 unrated: deterministic tie-breaker */
    return d ? d : strcmp(ia->id, ib->id);
}

static int g_all_flag = 0; /* --all：全选，绕过 only/skip/disabled 过滤 */

/* ---- M1 CLI 接线：以下静态表由 ccs_cli_load_config 填充，
 * registry 持有引用至进程结束（与 v2 的 dis 惯例一致，故意不释放；
 * 同一进程内重复调用时由该函数先释放上一轮，见函数内注释）。 ---- */
static char **g_eff_only = NULL; static int g_n_eff_only = 0; /* profile enabled_checks 折成的 only 集 */
static char **g_merged_skip = NULL; static int g_n_merged_skip = 0; /* --skip 与 --disable 合并后的 CLI skip 集 */
static char **g_core_dis = NULL; static int g_n_core_dis = 0; /* [core] disabled_checks */
static char **g_all_dis = NULL; static int g_n_all_dis = 0; /* registry 过滤用的 disabled 并集（与 registry g_dis 同一份） */

/* v2“未找到配置文件”提示的查找集：显式 --config / exe 目录 / /etc / /zip。
 * 出厂模板目录（profiles/）不计入——它是出厂数据，不是用户配置。 */
static int config_file_found(const char *explicit_path)
{
    if (explicit_path && *explicit_path) return 1;
    char dir[1024];
    if (eng_self_dir(dir, sizeof(dir)) == 0) {
        char *p = str_fmt("%s/ccs-audit.conf", dir);
        int ok = eng_exists(p);
        free(p);
        if (ok) return 1;
    }
    if (eng_exists("/etc/ccs-audit.conf")) return 1;
    if (eng_exists("/zip/ccs-audit.conf")) return 1;
    return 0;
}

/* 列表成员判定（NULL/空表视为不含）。 */
static int cli_list_has(char **list, int n, const char *id)
{
    for (int i = 0; i < n; i++)
        if (list[i] && strcmp(list[i], id) == 0) return 1;
    return 0;
}

/* 某检查项是否在“实际起过滤作用”的 disabled 并集里：--skip/--disable/
 * [core] disabled_checks / [profile.effective] disabled_checks（后者由
 * ccs_cli_load_config 并入 registry 过滤，见该函数）。 */
static int id_in_disabled_union(const struct options *opt, const char *id)
{
    if (cli_list_has(opt->skip, opt->nskip, id)) return 1;
    if (cli_list_has(opt->disable, opt->ndisable, id)) return 1;
    int n = 0;
    char **dis = cfg_get_list("core", "disabled_checks", &n);
    int hit = cli_list_has(dis, n, id);
    cfg_free_list(dis, n);
    if (hit) return 1;
    int n2 = 0;
    char **eff = cfg_get_list("profile.effective", "disabled_checks", &n2);
    int hit2 = cli_list_has(eff, n2, id);
    cfg_free_list(eff, n2);
    return hit2;
}

/* ---- 供自检调用的非静态 CLI 辅助（tests/selftest_m1_cli.c 经 extern 调用；
 * cmd_scan/cmd_fix/cmd_auto 走同一批函数，自检测的是真实接线不是副本）。 ---- */

/* id 存在性：内置各平台表或已加载 custom 项。 */
int ccs_cli_id_known(const char *id)
{
    if (!id || !*id) return 0;
    if (registry_builtin_id_exists(id)) return 1;
    int cn = 0;
    const struct check_item *cust = custom_checks_items(&cn);
    for (int k = 0; k < cn; k++)
        if (strcmp(cust[k].id, id) == 0) return 1;
    return 0;
}

/* A6（deep8）：id 的归属平台名（供自检调用；cmd_scan 的“不适用”合成共用）。
 * 判定口径：registry_platform_all 指名平台表（不含 custom）。返回
 * "linux"/"windows"/"bsd" 之一；custom 项或未知 id 返回 NULL。
 * 注意：同一 id 不会跨平台重复（registry_check_unique_ids 守卫），
 * 故按 linux→windows→bsd 的顺序查到即返回是确定的。 */
const char *ccs_cli_id_platform(const char *id)
{
    if (!id || !*id) return NULL;
    int n = 0;
    const struct check_item *t;
    t = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(t[i].id, id) == 0) return "linux";
    t = registry_platform_all("windows", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(t[i].id, id) == 0) return "windows";
    t = registry_platform_all("bsd", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(t[i].id, id) == 0) return "bsd";
    return NULL;
}

/* 合并 --skip 与 --disable 为一份去重的 CLI skip 集（调用方持有至进程结束；
 * registry 与 cp_set_cli_disabled 各持引用/深拷贝）。空输入返回 NULL（*n_out=0）。 */
char **ccs_cli_merge_skip(char **skip, int nskip, char **disable, int ndisable, int *n_out)
{
    int n = 0;
    char **out = NULL;
    for (int pass = 0; pass < 2; pass++) {
        char **src = pass == 0 ? skip : disable;
        int nsrc = pass == 0 ? nskip : ndisable;
        for (int i = 0; i < nsrc; i++) {
            if (!src[i] || cli_list_has(out, n, src[i])) continue;
            out = xrealloc(out, (size_t)(n + 1) * sizeof(char *));
            out[n++] = xstrdup(src[i]);
        }
    }
    if (n_out) *n_out = n;
    return out;
}

/* C-P1-7：显式 --only 与 --skip/--disable 交集判定（纯函数，
 * 供自检 extern）。矛盾项仍须判定状态：FAIL/UNSUPPORTED 计
 * 未完成（rc=2），与 --override/--exclude 交集口径一致；
 * 无 --only 的单纯 --skip 保持 rc=0 契约。 */
int ccs_cli_only_skip_contradiction(char **only, int nonly,
                                    char **skip, int nskip,
                                    char **disable, int ndisable,
                                    const char *id)
{
    if (!id || nonly <= 0) return 0;
    if (!cli_list_has(only, nonly, id)) return 0;
    return cli_list_has(skip, nskip, id) ||
           cli_list_has(disable, ndisable, id);
}
/* fix/auto 跳过判定：返回 1=跳过（原因写入 reason，总以 NUL 结尾），0=可修复。
 * 顺序：已禁用（CP_DISABLED——显式 --disable/[core] disabled_checks/
 * profile disabled 均跳过，即使 --all 也不修复）→ 人工裁决
 * （overridden/excluded/dismissed——dismissed 是人工已裁决搁置，修复会推翻
 * 该裁决；用 --undismiss 解除后再修）→ fix_enabled=0（audit-only 永不修复；
 * 档位未开放注明所属档位与当前档位）。dismissed 跳过是 M1 协调员裁定
 * （见 docs/v3-m1-report.md）。fix_enabled 缺失时缺省 1（v2 行为）。 */
int ccs_cli_fix_skip(const char *check_id, int findings_status, char *reason, size_t reason_n)
{
    if (!reason || reason_n == 0) return 0;
    reason[0] = '\0';
    if (!check_id || !*check_id) return 0;
    int ds = cp_display_status(check_id, findings_status);
    if (ds == CP_DISABLED) {
        snprintf(reason, reason_n, "已禁用：本次不修复");
        return 1;
    }
    if (ds == CP_OVERRIDDEN) {
        snprintf(reason, reason_n, "overridden：人工裁决，本次不修复");
        return 1;
    }
    if (ds == CP_EXCLUDED) {
        snprintf(reason, reason_n, "excluded：人工裁决，本次不修复");
        return 1;
    }
    if (ds == CP_DISMISSED) {
        snprintf(reason, reason_n, "dismissed：人工裁决，本次不修复");
        return 1;
    }
    char *sec = str_fmt("checks.%s", check_id);
    long fe = cfg_get_int(sec, "fix_enabled", 1);
    free(sec);
    if (fe != 0) return 0;
    int tier = fix_tier_check_tier(check_id);
    if (tier == FIX_TIER_AUDIT_ONLY) {
        snprintf(reason, reason_n, "audit-only：永不修复");
    } else if (tier >= 0) {
        const char *cur = cfg_get("core", "fix_tier");
        int cur_tier = fix_tier_parse(cur ? cur : "");
        if (cur_tier >= 0 && cur_tier >= tier) {
            /* 当前档位已达/超过归属档位仍未启用：该项在任何档位都
             * 未声明启用，实为只审计——不是“档位未开放”（审查 B P1：
             * Q21 在 generic 下曾报“所属档位 base 未开放”，提档也
             * 无用，易误导用户以为提档即可修复）。 */
            snprintf(reason, reason_n, "audit-only：无任何档位启用，只审计");
        } else if (!cur) {
            /* deep29 B-P2-8：fix_tier 未设置缺省即 base，base 项
             * 未启用语义为 audit-only，不误导提档 */
            snprintf(reason, reason_n,
                     "audit-only：fix_tier 未设置（缺省 base），所属档位 %s 未开放",
                     fix_tier_name(tier));
        } else {
            snprintf(reason, reason_n, "所属档位 %s 未开放（当前 fix_tier=%s）",
                     fix_tier_name(tier), cur);
        }
    } else {
        snprintf(reason, reason_n, "fix_enabled=0（档位未知）");
    }
    return 1;
}

/* 零参数分诊判定（纯函数）：--json → 只扫描；stdin 非 TTY → 只扫描；
 * 否则仅当 answer 整串为 y/yes（大小写不敏感、容忍两端空白）时
 * 进入修复（建议 4 deep11："yolo" 不再算同意）。NULL 视为未回答。 */
int ccs_zero_arg_should_fix(int json, int stdin_is_tty, const char *answer)
{
    if (json) return 0;
    if (!stdin_is_tty) return 0;
    if (!answer) return 0;
    char buf[16];
    size_t n = 0;
    const char *p = answer;
    while (*p == ' ' || *p == '\t') p++;
    while (p[n] && p[n] != '\n' && p[n] != '\r' && p[n] != ' ' && p[n] != '\t') {
        if (n >= sizeof(buf) - 1) return 0;
        buf[n] = p[n];
        n++;
    }
    buf[n] = '\0';
    /* 尾随非空白垃圾（如 "y please"）不算确认 */
    const char *q = p + n;
    while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
    if (*q) return 0;
    return strcmp(buf, "y") == 0 || strcmp(buf, "Y") == 0 ||
           strcmp(buf, "yes") == 0 || strcmp(buf, "YES") == 0 ||
           strcmp(buf, "Yes") == 0;
}

/* 配置加载 + profile 生效 + registry 过滤 + CLI 裁决集接线（真实入口，
 * load_config_or_die 只是薄封装；自检直接调本函数测 CLI 语义）。
 * 0=成功，-1=失败（已向 stderr 说明：未知 profile / 未知 id / 配置解析失败等）。 */
int ccs_cli_load_config(const char *config_path, const char *profile,
                        char **only, int nonly, char **skip, int nskip,
                        char **overridden, int n_over, char **excluded, int n_exc,
                        char **disable, int n_dis, char **undismiss, int n_und,
                        const char *custom_checks, int quiet, int json)
{
    /* “未找到配置文件”提示沿用 v2 语义（见 config_file_found）。 */
    if (!config_file_found(config_path) && !quiet && !json)
        fprintf_term(stderr, "（未找到配置文件，使用内置默认）\n");
    /* profile 二阶段加载替代 v2 的 cfg_load_default_search：显式 --profile
     * 不存在时 profile_load_all 返回 -1（已打印原因）；零匹配回落 generic、
     * 无 generic 则“无 profile”，与 v2 一致。 */
    if (profile_load_all(config_path, profile) != 0) {
        fprintf_term(stderr, "配置加载失败\n");
        return -1;
    }
    /* 子进程执行超时（高-2）：[core] cmd_timeout_secs，默认 60 秒。
     * <=0 不是「不限时」——必须有上限，回落 60 并警告。 */
    long cto = cfg_get_int("core", "cmd_timeout_secs", 60);
    if (cto <= 0) {
        fprintf_term(stderr, "config: [core] cmd_timeout_secs=%ld 无效（须为正整数），回落默认 60 秒\n", cto);
        cto = 60;
    }
    eng_set_cmd_timeout(cto);
    /* 生效 profile 的 enabled_checks → only 集：显式 --only 优先；无显式
     * --only 且 enabled_checks 非空时用它；为空则不设 only（v2 全集行为）。
     * --all 时 registry_is_selected 被绕过，过滤本身无意义，但仍按同一规则传。
     * 重复调用（自检多次调本函数）时先释放上一轮持有的过滤集；单次
     * 进程调用时这些集持有至进程结束（v2 惯例）。registry 的 g_only/
     * g_skip/g_dis 与下述指针同一份，只释放一次；调用方传来的
     * only/skip/disable 等数组不归本函数所有，绝不释放。 */
    cfg_free_list(g_eff_only, g_n_eff_only);
    g_eff_only = NULL; g_n_eff_only = 0;
    cfg_free_list(g_merged_skip, g_n_merged_skip);
    g_merged_skip = NULL; g_n_merged_skip = 0;
    cfg_free_list(g_core_dis, g_n_core_dis);
    g_core_dis = NULL; g_n_core_dis = 0;
    cfg_free_list(g_all_dis, g_n_all_dis);
    g_all_dis = NULL; g_n_all_dis = 0;
    int nen = 0;
    char **en = NULL;
    if (nonly == 0) en = cfg_get_list("profile.effective", "enabled_checks", &nen);
    char **use_only = nonly > 0 ? only : en;
    int use_nonly = nonly > 0 ? nonly : nen;
    if (nonly == 0) { g_eff_only = en; g_n_eff_only = nen; }
    int nmerged = 0;
    char **merged = ccs_cli_merge_skip(skip, nskip, disable, n_dis, &nmerged);
    g_merged_skip = merged; g_n_merged_skip = nmerged;
    int ndis = 0;
    char **dis = cfg_get_list("core", "disabled_checks", &ndis);
    g_core_dis = dis; g_n_core_dis = ndis;
    /* profile 生效 disabled_checks 与 [core] disabled_checks 取并集后
     * 再进 registry 过滤（M1 协调员补接：否则模板 disabled 只在
     * show-config 可见、scan 不停用）。并集另作显示侧全集，见下文。 */
    int neffdis = 0;
    char **effdis = cfg_get_list("profile.effective", "disabled_checks", &neffdis);
    int nalldis = 0;
    char **alldis = ccs_cli_merge_skip(dis, ndis, effdis, neffdis, &nalldis);
    cfg_free_list(effdis, neffdis);
    /* alldis 持有至进程结束（registry 持有引用；与 v2 的 dis 惯例一致）。 */
    g_all_dis = alldis; g_n_all_dis = nalldis;
    registry_set_filters(use_only, use_nonly, merged, nmerged, alldis, nalldis);
    /* dis 故意不释放：registry 持有引用至进程结束（v2 惯例；g_eff_only/
     * g_merged_skip/g_core_dis 同理）。 */
    (void)g_eff_only; (void)g_n_eff_only; (void)g_merged_skip; (void)g_n_merged_skip;
    (void)g_core_dis; (void)g_n_core_dis;
    /* 自定义检查项：--custom-checks 优先于 [core] custom_checks_file */
    const char *cf = custom_checks;
    if (!cf) cf = cfg_get("core", "custom_checks_file");
    if (cf && *cf) {
        if (!cfg_privileged_file_trust_ok(cf)) {
            fprintf_term_line(stderr, "自定义检查项文件不满足信任边界，拒绝加载：%s\n", cf);
            return -1;
        }
        custom_set_cmd_empty_allowed(cfg_get_bool("core", "custom_allow_cmd_empty", 0));
        /* P1-5：二次确认在 main() 分派前经 custom_set_cmd_empty_confirmed 置
         * 位（本函数是自检也可直调的薄入口，不收 CLI 旗标，故不在此置位）。
         * 配置开了、但本次运行未二次确认时，加载照常、scan 拒绝执行（见
         * custom.c CT_CMD_EMPTY），此处先明示，避免操作者误以为会执行。 */
        if (cfg_get_bool("core", "custom_allow_cmd_empty", 0) &&
            !custom_cmd_empty_confirmed())
            fprintf_term(stderr, "注意：cmd_empty 已在配置中启用，但本次运行未给 --allow-cmd-empty-shell，scan 时将拒绝执行 shell（[executes shell] 项记为 unsupported）。\n");
        fprintf_term_line(stderr, "警告：自定义检查项可修改系统；cmd_empty 会以当前权限执行 shell 命令。加载前请确认 %s 来源可信。\n", cf);
        if (custom_load_file(cf) != 0) {
            fprintf_term_line(stderr, "自定义检查项加载失败：%s\n", cf);
            return -1;
        }
        if (!quiet && !json)
            fprintf_term(stderr, "（已加载 %d 个自定义检查项）\n", custom_checks_count());
    }
    /* --only/--skip/--override/--exclude/--disable/--undismiss 里的 id 必须存在：
     * 拼错一个字母会让 scan 空跑并以 0 退出，无人值守时等于"全部通过"的假象。
     * 内置各平台表与 custom 项都算已知 id。 */
    {
        int unknown = 0;
        struct { char **ids; int n; const char *label; } groups[6] = {
            { only, nonly, "--only" },
            { skip, nskip, "--skip" },
            { overridden, n_over, "--override" },
            { excluded, n_exc, "--exclude" },
            { disable, n_dis, "--disable" },
            { undismiss, n_und, "--undismiss" },
        };
        for (int g = 0; g < 6; g++) {
            for (int i = 0; i < groups[g].n; i++) {
                if (!ccs_cli_id_known(groups[g].ids[i])) {
                    fprintf_term_line(stderr, "ccs-audit：%s 中的检查项 id 不存在：%s（可用 list-checks 查看）\n",
                            groups[g].label, groups[g].ids[i]);
                    unknown++;
                }
            }
        }
        if (unknown) return -1;
    }
    /* B-P2-11（deep11）：矛盾组合明示，不静默。--only 与
     * --skip/--disable/--override/--exclude 交集：该项被裁决挡住
     *（scan 列 DISABLED/裁决态、fix 跳过）；--all 与 only/裁决集
     * 同给：only 被忽略、裁决集对 fix 仍生效（见 --help）。 */
    {
        struct { char **ids; int n; const char *label; } contra[4] = {
            { skip, nskip, "--skip" }, { disable, n_dis, "--disable" },
            { overridden, n_over, "--override" }, { excluded, n_exc, "--exclude" },
        };
        for (int g = 0; g < 4; g++)
            for (int i = 0; i < nonly; i++)
                if (cli_list_has(contra[g].ids, contra[g].n, only[i]))
                    fprintf_term_line(stderr, "警告：%s 同时出现在 --only 与 %s 中，"
                                              "人工裁决优先，本次不修复该项\n",
                                      only[i], contra[g].label);
        if (g_all_flag && nonly > 0)
            fprintf_term(stderr, "警告：--all 与 --only 同给，--only 被忽略（全部检查项参与扫描）\n");
        if (g_all_flag && (nskip > 0 || n_dis > 0 || n_over > 0 || n_exc > 0))
            fprintf_term(stderr, "警告：--all 下显式 --skip/--disable/--override/--exclude 仍为人工裁决，"
                                 "scan 照常列出、fix/auto 仍跳过（被跳过的 FAIL 计未完成）\n");
    }
    /* CLI 裁决集交给报告层（显示侧）：overridden/excluded 与 disabled 分别传入；
     * undismissed 只影响本次运行的 dismissed 显示态。显示侧 disabled 全集为
     * CLI skip ∪ [core] disabled ∪ profile.effective disabled（alldis 已含
     * 后两者）；cp_set_cli_disabled 深拷贝，disp 用后释放。 */
    cp_set_cli_sets(overridden, n_over, excluded, n_exc);
    int ndisp = 0;
    char **disp = ccs_cli_merge_skip(merged, nmerged, alldis, nalldis, &ndisp);
    cp_set_cli_disabled(disp, ndisp);
    for (int i = 0; i < ndisp; i++) free(disp[i]);
    free(disp);
    cp_set_cli_undismissed(undismiss, n_und);
    return 0;
}

static int load_config_or_die(const struct options *opt)
{
    int rc = ccs_cli_load_config(opt->config_path, opt->profile,
        opt->only, opt->nonly, opt->skip, opt->nskip,
        opt->overridden, opt->noverridden, opt->excluded, opt->nexcluded,
        opt->disable, opt->ndisable, opt->undismiss, opt->nundismiss,
        opt->custom_checks, opt->quiet, opt->json);
    if (rc != 0 || !opt->scenario_path) return rc;
    /* deep13 A：--scenario 在 baked/explicit 配置之后加载（explicit
     * 来源，覆盖同名 scenario 键）；文件只允许 [scenario] 段。
     * deep22 P2-2：加载前快照已有 [scenario] 键，覆盖已有非空
     * 声明时逐键警告（旧口径空值覆盖把基线静默截断成未声明、
     * 换名单时旧名单静默消失）。 */
    struct scen_snap { char *key; char *value; int n; };
    struct scen_snap *snap = NULL;
    int nsnap = 0, capsnap = 0;
    for (int i = 0; i < cfg_entry_count(); i++) {
        if (strcmp(cfg_entry_section(i), "scenario") != 0) continue;
        if (nsnap == capsnap) {
            capsnap = capsnap ? capsnap * 2 : 16;
            snap = xrealloc(snap, (size_t)capsnap * sizeof(*snap));
        }
        int nn = 0;
        char **ll = cfg_get_list("scenario", cfg_entry_key(i), &nn);
        cfg_free_list(ll, nn);
        snap[nsnap].key = xstrdup(cfg_entry_key(i));
        snap[nsnap].value = xstrdup(cfg_entry_value(i));
        snap[nsnap].n = nn;
        nsnap++;
    }
    int errs_before = schema_last_errors();
    int warns_before = schema_last_warnings();
    if (cfg_load_scenario_file(opt->scenario_path) != 0) {
        for (int i = 0; i < nsnap; i++) { free(snap[i].key); free(snap[i].value); }
        free(snap);
        return -1;
    }
    for (int i = 0; i < nsnap; i++) {
        const char *now = cfg_get("scenario", snap[i].key);
        if (snap[i].n > 0 && (!now || strcmp(now, snap[i].value) != 0)) {
            int nn = 0;
            char **ll = cfg_get_list("scenario", snap[i].key, &nn);
            cfg_free_list(ll, nn);
            fprintf_term_line(stderr,
                "警告：--scenario 覆盖已有声明 [scenario] %s"
                "（旧 %d 项 -> 新 %d 项%s），旧名单不再生效，"
                "请确认不是误覆盖/空值截断\n",
                snap[i].key, snap[i].n, nn,
                nn == 0 ? "，基线变未声明" : "");
        }
        free(snap[i].key);
        free(snap[i].value);
    }
    free(snap);
    {
        /* deep22 P2-2：复验尊重 schema_validation=warn（与
         * profile.c 同判定：explicit/baked 来源 + 非 baked
         * artifact）；先静默计数避免同一批错误重复打印，
         * strict 拒绝时再 loud 重跑打印明细。 */
        int nerr = 0, nent = 0;
        int vrc = schema_validate_runtime_ex(opt->scenario_path,
                                             &nerr, &nent, 1);
        /* 新增警告/错误须打印明细（纯逗号占位警告等）；无新增
         * 时静默，避免同一批问题重复两遍。 */
        if (schema_last_warnings() > warns_before ||
            (vrc != 0 && nerr > errs_before))
            schema_validate_runtime(opt->scenario_path, &nerr, &nent);
        if (vrc != 0) {
            const char *sv = cfg_get("core", "schema_validation");
            int sv_src = cfg_source_of("core", "schema_validation");
            int warn_mode = sv && strcmp(sv, "warn") == 0 &&
                            (sv_src == CFG_SRC_EXPLICIT ||
                             sv_src == CFG_SRC_BAKED) &&
                            !eng_exists("/zip/ccs-audit.conf");
            if (warn_mode) {
                fprintf_term_line(stderr,
                    "schema: 警告：合并校验发现 %d 个错误"
                    "（加载 --scenario 前 %d 个），schema_validation=warn"
                    "（开发模式）仅告警不拒绝；strict 模式下将被拒绝\n",
                    nerr, errs_before);
            } else {
                if (nerr <= errs_before &&
                    schema_last_warnings() <= warns_before)
                    schema_validate_runtime(opt->scenario_path, &nerr, &nent);
                fprintf_term(stderr,
                    "scenario 文件 schema 校验失败（%d 个错误），拒绝加载\n",
                    nerr);
                return -1;
            }
        }
    }
    if (!opt->quiet && !opt->json)
        fprintf_term_line(stderr, "scenario: 已加载场景声明 %s\n", opt->scenario_path);
    return 0;
}

/* 收集被选中的检查项（注册顺序），返回个数 */
static int collect_selected(const struct check_item ***out)
{
    int n = 0;
    const struct check_item *all = registry_all(&n);
    const struct check_item **sel = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(void *));
    int m = 0;
    for (int i = 0; i < n; i++)
        if (g_all_flag || registry_is_selected(&all[i])) sel[m++] = &all[i];
    *out = sel;
    return m;
}


/* P1-1（deep9）：显式 scope（--only，或无显式 --only 时 profile
 * enabled_checks 折成的生效 only 集）里全局已知、但本机平台表
 * 没有的 id 计数并逐条报告。scan 已合成 F_UNSUPPORTED 条目
 * （A6），fix/auto 旧行为是 collect_selected 选不到任何项后
 * “没有需要修复的项”/终扫全 0、退出 0——静默空跑冒充成功。
 * 新口径：fix/auto 先报每条不适用 id 与归属平台；scope 全部
 * 不适用时直接退出 2 不空跑；混合 scope 照常处理本机项，
 * 但整轮退出码为 2。已禁用（disabled 并集）的 id 不计：
 * 禁用优先，与 scan 合成口径一致。--all 时 scope 被绕过，不计。
 * 返回不适用条数。须在 load_config_or_die 之后调用
 * （g_eff_only 与 disabled 并集已就绪）。 */
static int report_na_scope(const struct options *opt, const char *action)
{
    if (g_all_flag) return 0;
    char **scope = NULL;
    int nscope = 0;
    if (opt->nonly > 0) { scope = opt->only; nscope = opt->nonly; }
    else if (g_n_eff_only > 0) { scope = g_eff_only; nscope = g_n_eff_only; }
    if (!scope || nscope <= 0) return 0;
    int na = 0;
    for (int i = 0; i < nscope; i++) {
        const char *id = scope[i];
        if (!id || !*id) continue;
        if (registry_find(id)) continue;      /* 本机可执行 */
        if (!ccs_cli_id_known(id)) continue;  /* 未知 id 已在 load 报错 */
        if (id_in_disabled_union(opt, id)) continue;
        const char *home = ccs_cli_id_platform(id);
        fprintf_term_line(stderr, "[%s] 本平台不适用：%s 检查项，当前平台 %s，未%s\n",
                id, home ? home : "其他平台",
                eng_os_name(eng_probe()->os), action);
        na++;
    }
    return na;
}

/* C-P1-7：矛盾交集项实际 scan 判定，FAIL/UNSUPPORTED 计数
 * 并逐条明示。只查本机项；--all 时 only 被忽略不计。 */
static int g_contra_warn = 0;
static int report_only_skip_contradiction(const struct options *opt,
                                          const char *action)
{
    g_contra_warn = 0;
    if (g_all_flag || opt->nonly <= 0) return 0;
    int bad = 0;
    int nall = 0;
    const struct check_item *all = registry_all(&nall);
    for (int i = 0; i < nall; i++) {
        if (!ccs_cli_only_skip_contradiction(opt->only, opt->nonly,
                                             opt->skip, opt->nskip,
                                             opt->disable, opt->ndisable,
                                             all[i].id))
            continue;
        struct findings f = {0};
        ccs_scan_item(&all[i], &f); /* deep30 B-P2 中央包装 */
        int st = findings_status(&f);
        findings_free(&f);
        if (st == F_FAIL || st == F_UNSUPPORTED) {
            fprintf_term_line(stderr,
                "[%s] --only 与 --skip/--disable 矛盾：该项判定为 %s，"
                "本次未%s，计未完成\n",
                all[i].id, st == F_FAIL ? "FAIL" : "UNSUPPORTED", action);
            bad++;
        } else if (st == F_WARN || st == F_MANUAL) {
            fprintf_term_line(stderr,
                "[%s] --only 与 --skip/--disable 矛盾：该项判定为 %s，"
                "本次未%s，计剩余\n",
                all[i].id, st == F_WARN ? "WARN" : "MANUAL", action);
            g_contra_warn++;
        }
    }
    return bad;
}
/* scope 是否全部不适用（无本机可执行项）：fix/auto 据此决定
 * 直接退出 2 还是混合处理。na>0 且 collect_selected 为 0 时
 * 全部不适用（collect 为 0 也可能因全部被 skip/disable，此时
 * na==0 不误伤）。 */
static int na_scope_all(const struct options *opt, int na)
{
    if (na <= 0) return 0;
    const struct check_item **sel = NULL;
    int n = collect_selected(&sel);
    free(sel);
    (void)opt;
    return n == 0;
}

#ifndef _WIN32
/* fix/auto 中断收口：handler 只置 engine 旗标；txn/engine 在动作边界与
 * 子进程 poll 循环消费，滚回当前项并保留整轮快照供 undo。 */
static void fix_on_signal(int sig) { (void)sig; eng_interrupt_raise(); }
static int fix_signals_install(struct sigaction *old_int, struct sigaction *old_term,
                               struct sigaction *old_hup)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fix_on_signal;
    sigemptyset(&sa.sa_mask); /* 不设 SA_RESTART：poll 能立即 EINTR 苏醒 */
    if (sigaction(SIGINT, &sa, old_int) != 0) return 0;
    if (sigaction(SIGTERM, &sa, old_term) != 0) {
        sigaction(SIGINT, old_int, NULL);
        return 0;
    }
    /* deep19 A P1-6：SIGHUP 同收口（终端关闭时 apt 子进程
     * 自成进程组不受 SIGHUP，主进程默认动作直接死、dpkg
     * half-configured 无人收口） */
    if (sigaction(SIGHUP, &sa, old_hup) != 0) {
        sigaction(SIGINT, old_int, NULL);
        sigaction(SIGTERM, old_term, NULL);
        return 0;
    }
    return 1;
}
static void fix_signals_restore(struct sigaction *old_int, struct sigaction *old_term,
                                struct sigaction *old_hup)
{
    sigaction(SIGINT, old_int, NULL);
    sigaction(SIGTERM, old_term, NULL);
    sigaction(SIGHUP, old_hup, NULL);
}
#endif

#ifdef _WIN32
/* D4-P2-31：Windows 中断收口——SetConsoleCtrlHandler 接 CTRL_C_EVENT /
 * CTRL_BREAK_EVENT，只置 engine 旗标并返回 TRUE（吞掉该事件，进程不
 * 直接退出）；engine 的 run_process 轮询中杀子进程（含 Job Object 杀
 * 进程树）、fix 在动作边界消费旗标做回滚。注意：CTRL_CLOSE_EVENT /
 * CTRL_LOGOFF_EVENT 等不由本 handler 拦截（返回 FALSE），控制台关闭
 * 仍直接终止进程、无回滚，见 docs/verb-semantics.md。未在真机验证。 */
static BOOL WINAPI fix_on_ctrl(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        eng_interrupt_raise();
        return TRUE;
    }
    return FALSE;
}
static int fix_signals_install_win(void)
{
    return SetConsoleCtrlHandler(fix_on_ctrl, TRUE) ? 1 : 0;
}
static void fix_signals_restore_win(void)
{
    SetConsoleCtrlHandler(fix_on_ctrl, FALSE);
}
#endif

/* 单实例锁：scan/fix 真正执行前获取，fd 持有至进程退出（不 close）。
 * 获取失败打印明确错误并让调用方以非零码退出。
 * 同一进程内重复获取直接成功（零参数分诊 scan 后再 fix 走同一进程；
 * flock 在同进程第二次 open 时也会冲突，故须以已持有 fd 为准）。 */
static int g_instance_lock_fd = -1;
static int acquire_instance_lock(void)
{
    if (g_instance_lock_fd >= 0) return 0; /* 本进程已持有 */
    int fd = ccs_instance_lock();
    if (fd == -1) {
        fprintf_term(stderr, "ccs-audit：已有另一个 ccs-audit 实例正在运行（单实例锁被持有），请等其结束后再试。\n");
        return -1;
    }
    if (fd < 0) {
        fprintf_term(stderr, "ccs-audit：无法建立可信的单实例锁（锁目录/文件属主或权限不可信，或无法创建）。"
                        "root 用 /run/ccs-audit，非 root 用 $XDG_RUNTIME_DIR 或 /tmp/ccs-audit-<uid>；"
                        "请检查是否被他人预置同名目录/链接。\n");
        return -1;
    }
    g_instance_lock_fd = fd;
    return 0;
}

/* users 影子指纹（vendor/linux/checks.c）要求输出目录在扫描开始前
 * 就存在（bash 在跑检查前 mkdir -p OUT_DIR；指纹门是目录存在性）。
 * 解析序与 checks.c 一致：[core] output_dir > ./ccs-audit-out
 * （D4-P2-14 已删除 CCS_AUDIT_OUT_DIR 环境钩子）。 */
static const char *report_output_dir(void)
{
    const char *od = cfg_get("core", "output_dir");
    return (od && *od) ? od : "./ccs-audit-out";
}

/* 输出目录必须可信：真目录（非符号链接）、属主为当前用户、非组/他人可写。
 * 否则 root 在不可信 cwd 里写报告/日志/备份，会被预置的符号链接劫持去覆盖任意文件。
 * 新建权限 0700。返回 0=可用，-1=拒绝使用（已向 stderr 说明）。 */
static int ensure_out_dir(void)
{
    const char *d = report_output_dir();
    mkdir_p(d, 0700);
    /* D4-P2-12：只验末级会漏中间分量的预置符号链接（linkdir/out → 写进
     * 他处）；建目录后逐段 openat 复验整条路径。 */
    if (!path_components_nofollow_ok(d)) {
        fprintf_term_line(stderr, "ccs-audit：拒绝使用输出目录 %s：路径中间分量存在符号链接、"
                        "不存在或不是目录\n", d);
        return -1;
    }
#ifndef _WIN32
    struct stat st;
    if (lstat(d, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 022)) {
        fprintf_term_line(stderr, "ccs-audit：拒绝使用输出目录 %s：须为属主是当前用户、非符号链接、"
                        "非组/他人可写的目录（可用 [core] output_dir 另行指定）\n", d);
        return -1;
    }
#else
    /* Windows：输出目录不得是重解析点（符号链接/junction），否则报告/日志/备份会被重定向。
     * ACL 级校验（他人可写）需随 Windows 真机验收补充，见终修报告。 */
    DWORD attr = GetFileAttributesA(d);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY) ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fprintf_term_line(stderr, "ccs-audit：拒绝使用输出目录 %s：不是目录或是符号链接/junction\n", d);
        return -1;
    }
#endif
    return 0;
}

static int cmd_fix(const struct options *opt); /* 前置声明：cmd_triage 在其前定义 */
static int cmd_forensics(int argc, char **argv); /* forensics 分发（定义见 cmd_scan 后） */
static int cmd_guesser(int argc, char **argv); /* guesser 分发（定义见 cmd_forensics 后） */

/* 不支持平台的拒绝信息（P0-4 门禁共用：cmd_scan 与 cmd_list_checks
 * 默认路径）。action 为动作描述（“扫描”/“列出默认检查项”），hint
 * 为可选的补充提示（NULL=无）；返回 1（调用方直接 return 它）。
 * A5（deep8）：APE 在 Windows 宿主上运行时 host_windows_no_engine=1——
 * 此时 os 仍为 OS_OTHER（拒绝），但信息必须说清是“Windows 宿主 +
 * 本构建无 Windows 引擎”，而不是含糊的“不支持的平台（Other）”；
 * 真正的 Windows 画像须用 MinGW 原生构建（本机未验证，见发布清单）。 */
static int unsupported_platform_error(const char *action, const char *hint)
{
    const struct eng_platform *p = eng_probe();
    if (p->host_windows_no_engine) {
        fprintf_term(stderr, "ccs-audit：检测到 Windows 宿主，但本构建不含原生 Windows 引擎：\n"
                "本文件是 POSIX-only 的 Cosmopolitan APE（Windows 引擎只在 MinGW 原生构建中提供），\n"
                "无法执行 Windows 检查，拒绝%s。\n"
                "请改用 MinGW 原生构建的 ccs-audit（目标平台：Windows Server 2022 / Mint 21 / Debian 12；\n"
                "MinGW 原生构建与 Windows 真机运行均未在本机验证，见发布清单）。\n",
                action);
    } else {
        fprintf_term(stderr, "ccs-audit：不支持的平台（%s）：本工具仅支持 Linux / Windows / BSD，\n"
                "当前平台无对应检查表，拒绝%s（避免在不支持平台上输出误导性结果）。\n"
                "如需支持该平台，应建立独立 vendor 表，而非复用 Linux 表。\n",
                eng_os_name(p->os), action);
    }
    if (hint) fprintf_term_line(stderr, "%s\n", hint);
    return 1;
}

static int cmd_scan(const struct options *opt)
{
    /* P0-4（Devin 审查 §P0-4）：不支持的平台 fail-closed。OS_OTHER
     *（如 macOS/Darwin）无对应 vendor 表：registry_all 已返空表，此处
     * 再显式拒绝并给出醒目错误，绝不静默跑 Linux 表产出误导性 PASS。
     * 门禁在取锁/读配置之前：不支持平台上不建锁、不建报告目录。
     * --json 时错误走 stderr，stdout 不输出 JSON（无扫描结果可言）。 */
    if (!registry_platform_supported())
        return unsupported_platform_error("扫描", NULL);
    if (acquire_instance_lock() != 0) return 1;
    if (load_config_or_die(opt) != 0) return 1;
    /* 新发现 2 (b)：scan 输出头部始终显示选中画像及其来源（与
     * show-config 同一口径，见 profile_print_selected_header）——
     * 画像被替换时操作者第一眼即见。--json 时走 stderr，保 stdout
     * 为单一 JSON 数组（v2 契约：元素仅 {id,sev,msg} 三字段，diff-scan
     * 直接解析，头部行不得混入）；--quiet 亦不抑制（安全可见性）。 */
    profile_print_selected_header(opt->json ? stderr : stdout);
    /* scan --show-config：先打印 show-config 再扫描。--json 时走 stderr，
     * 保持 stdout 只有一个 JSON 文档。 */
    if (opt->show_config) profile_show_config(opt->json ? stderr : stdout);
    /* deep27 B-P2-5：--json 时输出目录不可写只警告，判定结果
     * 照常输出 stdout（旧口径退出 1、JSON 全丢） */
    int out_dir_failed = ensure_out_dir() != 0;
    if (out_dir_failed && !opt->json) return 1;
    if (out_dir_failed)
        fprintf_term_line(stderr, "警告：输出目录不可写，文本报告将跳过，JSON 照常输出\n");
    if (!opt->json) ui_tip_scan();
    const struct check_item **sel = NULL;
    struct check_item *na_items = NULL; /* A6：不适用合成条目，report_free 后释放 */
    int n = collect_selected(&sel);
    struct report *rep = report_new();
    int any_fail = 0, any_warn = 0; /* deep17 P1-3：WARN/MANUAL 退出 3 */
    ccs_walk_cache_begin(); /* deep14 C：初扫共享遍历缓存 */
    for (int i = 0; i < n; i++) {
        struct findings f = {0};
        ccs_scan_item(sel[i], &f);
        /* deep27 B-P2-7：scan 无产出不得静默 PASS */
        if (f.n == 0)
            findings_add(&f, F_UNSUPPORTED,
                         "scan 无产出（检查项未给出任何判定），不得计通过");
        report_add(rep, sel[i], &f);
        if (!opt->json) ui_print_findings(sel[i], &f);
        int st = findings_status(&f);
        if (st == F_FAIL || st == F_UNSUPPORTED) any_fail = 1;
        else if (st == F_WARN || st == F_MANUAL) any_warn = 1;
        findings_free(&f);
    }
    ccs_walk_cache_end();
    /* disabled 的项不参与扫描，但要在 checklist 中计数与列明细：此处为其
     * 补一条“已禁用，未扫描”的报告条目（状态 F_DISABLED：文本汇总与 JSON
     * 均单列 DISABLED，不计入 PASS；checklist 计入 disabled）。
     * 只补“在 only scope 内却被 disabled 挡住”的项——scope 为显式 --only，
     * 否则为 profile enabled_checks 折成的生效 only 集（g_eff_only），
     * 两者皆无则不限；被 scope 排除的项不列。
     * --all 时全部项已被扫描，无需补。 */
    if (!g_all_flag) {
        int nall = 0;
        const struct check_item *all = registry_all(&nall);
        for (int i = 0; i < nall; i++) {
            if (registry_is_selected(&all[i])) continue;
            if (!id_in_disabled_union(opt, all[i].id)) continue;
            if (opt->nonly > 0) {
                if (!cli_list_has(opt->only, opt->nonly, all[i].id)) continue;
            } else if (g_n_eff_only > 0 && !cli_list_has(g_eff_only, g_n_eff_only, all[i].id)) {
                continue;
            }
            struct findings df = {0};
            findings_add(&df, F_DISABLED, "已禁用，未扫描");
            report_add(rep, &all[i], &df);
            findings_free(&df);
            /* C-P1-7：矛盾交集项实际判定，FAIL 计 any_fail。 */
            if (ccs_cli_only_skip_contradiction(opt->only, opt->nonly,
                                                opt->skip, opt->nskip,
                                                opt->disable, opt->ndisable,
                                                all[i].id)) {
                struct findings cf = {0};
                ccs_scan_item(&all[i], &cf);
                int cst = findings_status(&cf);
                findings_free(&cf);
                if (cst == F_FAIL || cst == F_UNSUPPORTED) any_fail = 1;
                else if (cst == F_WARN || cst == F_MANUAL) any_warn = 1;
            }
        }
    }
    /* A6（deep8）：显式请求（--only，或无显式 --only 时 profile
     * enabled_checks 折成的生效 only 集）里全局已知、但本机平台表
     * 中没有的 id：不是“无结果”，而是“本平台不适用”——逐条合成
     * F_UNSUPPORTED 报告条目（带 id 与归属平台），绝不输出空数组
     * 冒充全部通过；F_UNSUPPORTED 使本轮退出 2。已禁用（disabled
     * 并集）的 id 不合成：禁用优先。--all 时全部本机项已被扫描，
     * 无需合成。合成条目用堆上数组承载：report_add 只存指针，
     * 栈上临时项会在下次循环被覆写（见 report.c report_add）；
     * 数组与 rep 同寿命，本函数末尾 report_free 之后释放。 */
    if (!g_all_flag) {
        char **scope = NULL;
        int nscope = 0;
        if (opt->nonly > 0) { scope = opt->only; nscope = opt->nonly; }
        else if (g_n_eff_only > 0) { scope = g_eff_only; nscope = g_n_eff_only; }
        if (scope && nscope > 0) {
            na_items = xmalloc((size_t)nscope * sizeof(struct check_item));
            int nna = 0;
            for (int i = 0; i < nscope; i++) {
                const char *id = scope[i];
                if (!id || !*id) continue;
                if (registry_find(id)) continue; /* 本机可执行：已扫描或被 skip */
                if (!ccs_cli_id_known(id)) continue; /* 未知 id 已在 load_config 报错 */
                if (id_in_disabled_union(opt, id)) continue; /* 禁用优先 */
                const char *home = ccs_cli_id_platform(id);
                memset(&na_items[nna], 0, sizeof(struct check_item));
                na_items[nna].id = id;
                na_items[nna].name = "（其他平台检查项）";
                na_items[nna].group = "platform";
                na_items[nna].risk = RISK_LOW;
                struct findings nf = {0};
                findings_add(&nf, F_UNSUPPORTED,
                    "本平台不适用：%s 检查项，当前平台 %s，未执行",
                    home ? home : "其他平台",
                    eng_os_name(eng_probe()->os));
                report_add(rep, &na_items[nna], &nf);
                findings_free(&nf);
                nna++;
                any_fail = 1;
            }
            if (nna == 0) { free(na_items); na_items = NULL; }
        }
    }
    /* 文本报告恒落盘；--json 时报告路径走 stderr，保持 stdout 纯净 */
    char ts[64];
    timestamp(ts, sizeof(ts));
    if (ensure_out_dir() != 0) out_dir_failed = 1;
    if (out_dir_failed && !opt->json) return 1;
    char *rpath = str_fmt("%s/report-%s.txt", report_output_dir(), ts);
    int report_failed = out_dir_failed;
    if (!out_dir_failed && report_write_text(rep, rpath) == 0) {
        if (opt->json) fprintf_term_line(stderr, "报告：%s\n", rpath);
        else if (!opt->quiet) fprintf_term_line(stdout, "报告：%s\n", rpath);
    } else {
        /* B-P2-13：报告写失败反映到退出码（无 FAIL 时 rc=1；
         * 有 FAIL 时保留 2）。 */
        fprintf_term_line(stderr, "警告：报告写入失败：%s\n", rpath);
        report_failed = 1;
    }
    free(rpath);
    if (opt->json) report_print_json(rep, stdout);
    else report_print_checklist(stdout, rep);
    report_free(rep);
    free(na_items); /* A6：合成条目数组（report_add 只存指针） */
    free(sel);
    facts_cached_release(); eng_probe_refresh(); /* M6-B B4：生产扫描结束释放 facts 缓存 */
    if (any_fail) return 2;
    if (report_failed) return 1;
    return any_warn ? 3 : 0;
}

/* forensics 子命令族：与 scan 相同的单实例锁（先取锁再执行）；
 * 只读子命令不改系统；report 只写显式 --output/--json-output/--ndjson-output。 */
static int cmd_forensics(int argc, char **argv)
{
    if (acquire_instance_lock() != 0) return 1;
    return forensics_cmd(argc, argv, stdout);
}

/* guesser：与 forensics 相同的单实例锁；只读候选排序，不写文件。 */
static int cmd_guesser(int argc, char **argv)
{
    if (acquire_instance_lock() != 0) return 1;
    return guesser_cmd(argc, argv, stdout);
}

/* show-config 子命令：加载配置（含 profile 生效）后打印生效配置。 */
#ifdef __COSMOPOLITAN__
/* baked artifact 内的 /zip 条目存在性（zipos；原生构建上 /zip 不存在，恒为 0）。 */
static int zip_entry_present(const char *name)
{
    char *p = str_fmt("/zip/%s", name);
    int ok = eng_exists(p);
    free(p);
    return ok;
}
#else
static int zip_entry_present(const char *name)
{
    (void)name;
    return 0;
}
#endif

static int baked_marker_present(void) { return zip_entry_present("ccs-audit.cp"); }
static int baked_config_present(void) { return zip_entry_present("ccs-audit.conf"); }

static int cmd_show_config(const struct options *opt)
{
    if (load_config_or_die(opt) != 0) return 1;
    profile_show_config(stdout);
    /* M6-B B3：profile_show_config 已覆盖 fix_tier/逐项来源/selected_profile/
     * detect/三类裁决集/schema 版本与秘密脱敏；此处只补它不覆盖的 bake-in
     * 层标注（标记存在性、ambient 清除计数、一键修复授权），不重构原输出。 */
    fprintf_term_line(stdout, "bake_marker: %s\n",
           baked_marker_present() ? "present (/zip/ccs-audit.cp)" : "absent");
    fprintf_term_line(stdout, "baked_config: %s\n",
           baked_config_present() ? "present (/zip/ccs-audit.conf)" : "absent");
    if (cfg_baked_loaded()) {
        int asrc = cfg_source_of("core", "allow_ambient_config");
        fprintf_term_line(stdout, "allow_ambient_config: %s (source: %s)\n",
               cfg_get_bool("core", "allow_ambient_config", 0) ? "true" : "false",
               asrc >= 0 ? cfg_source_name(asrc) : "-");
        fprintf_term_line(stdout, "ambient_allowed_by_baked: %s\n",
               cfg_ambient_allowed_by_baked() ? "yes" : "no");
        printf("ambient_suppressed_keys: %d\n", cfg_ambient_suppressed_count());
    } else {
        printf("allow_ambient_config: (no baked config)\n");
        printf("ambient_allowed_by_baked: n/a (no baked config)\n");
        printf("ambient_suppressed_keys: 0\n");
    }
    {
        int asrc = cfg_source_of("core", "auto_fix_authorized");
        fprintf_term_line(stdout, "auto_fix_authorized: %s (source: %s)\n",
               cfg_get_bool("core", "auto_fix_authorized", 0) ? "true" : "false",
               asrc >= 0 ? cfg_source_name(asrc) : "-");
    }
    return 0;
}

/* cmd_fix 在本轮实际提交（txn_commit 成功、非 dry-run）的修复项数；
 * 零参数分诊据此决定修复后是否做场景验证（0=用户取消/无可修项，不验证）。 */
static int g_fix_committed = 0;

/* 修复后场景验证（M6-B B1，设计 §3.1 第 4 点/§4.4）：
 * 复扫场景关键项——必需账户/组、必需服务正向验证、网络/共享/远程访问，
 * 形成“修复后仍满足场景”的验证段。复用既有 scan/findings 机制，不另造
 * 流程（终扫/差异汇总是 auto 的机制，此处是分诊 fix 后的定向复扫；
 * auto 自身已有终扫+diff，不重复做）。只列当前平台存在的项；--only
 * 只限制“修谁”，不限制“验谁”（场景验证须覆盖全部关键项）；仅 --skip /
 * --disable / [core] 与 profile 的 disabled 才排除（人工已裁决不参评）。 */
static const char *const k_scenario_verify_ids[] = {
    "users", "admins", "group_members",           /* 必需账户/组 */
    "required_services", "services_deny",         /* 必需服务正向验证/危险服务 */
    "sshd", "firewall", "firewall_rules",         /* 网络/远程访问 */
    "samba_shares", "nfs_exports", "shares",      /* 共享 */
    "win_required_services", "win_group_membership",
    "firewall_profiles", "rdp_nla", "rdp_hardening", "winrm_hardening",
    NULL
};

static int triage_post_fix_verify(const struct options *opt)
{
    int n_ok = 0, n_bad = 0, n_skip = 0, sev = 0;
    printf("修复后场景验证（关键服务/必需账户/网络/共享/远程访问仍满足场景）：\n");
    for (int i = 0; k_scenario_verify_ids[i]; i++) {
        const struct check_item *it = registry_find(k_scenario_verify_ids[i]);
        struct findings f;
        int st;
        if (!it) { n_skip++; continue; }
        if (id_in_disabled_union(opt, it->id)) { n_skip++; continue; }
        memset(&f, 0, sizeof(f));
        ccs_scan_item(it, &f);
        st = findings_status(&f);
        fprintf_term_line(stdout, "  %-22s %s\n", it->id, st == F_PASS ? "PASS" : status_name(st));
        if (st == F_PASS) n_ok++;
        else {
            n_bad++;
            if (st == F_FAIL || st == F_UNSUPPORTED) sev = 2;
            else if (sev == 0) sev = 3;
        }
        findings_free(&f);
    }
    printf("修复后场景验证：通过 %d 项，未通过 %d 项（未参评/已禁用 %d 项）\n",
           n_ok, n_bad, n_skip);
    if (n_bad > 0)
        printf("注意：有 %d 项关键场景检查未通过，请先处理再离场（勿把场景必需服务/账户/共享留在损坏状态）。\n",
               n_bad);
    facts_cached_release(); eng_probe_refresh();
    /* dp: return severity 2 FAIL/UNSUP, 3 WARN/MANUAL */
    return sev;
}

/* 零参数安全分诊：扫描 + 简洁 checklist + forensics/README 风险提示 +
 * 交互式修复入口。绝不自动修复：非 TTY 或 --json 时只扫描；TTY 下仅
 * 输入 y/Y 才走正常 fix 路径（沿用 cmd_fix 的既有确认流程）。 */
static int cmd_triage(const struct options *opt)
{
    int rc = cmd_scan(opt);
    if (opt->json) return rc; /* --json 配零参数：只做 JSON 扫描，不提示 */
    /* deep34 A-P1-1：平台不支持时 scan 已 fail-closed，分诊
     * 不得继续提示交互修复（答 y 会进 cmd_fix 假成功面）。 */
    if (!registry_platform_supported()) return rc ? rc : 1;
    if (baked_marker_present())
        printf("安全分诊标记 ccs-audit.cp 已确认：零参数只做扫描 + checklist，绝不自动修复；\n"
               "一键修复须由 baked config 显式授权（[core] auto_fix_authorized=true），且仍受\n"
               "destructive/quarantine/保留白名单约束。\n");
    printf("风险提示（零参数只做扫描，绝不自动修复）：\n"
           "  1. 请先读桌面 README / 场景说明，确认本次靶机任务要求再动手。\n"
           "  2. forensics（取证）类问题须人工处理，不要直接修复覆盖证据。\n"
           "  3. 修复前先做取证底稿（备份/快照关键文件），再进入交互式修复。\n"
           "  持久解除 dismissed 请编辑配置 [overrides] dismissed 入口；\n"
           "  --undismiss 仅对本次运行生效。\n");
    if (!isatty(STDIN_FILENO)) return rc; /* 管道/重定向/CI：只扫描，不提示 */
    printf("是否进入交互式修复？[y/N] ");
    fflush(stdout);
    char line[64];
    if (!fgets(line, sizeof(line), stdin)) return rc;
    if (!ccs_zero_arg_should_fix(0, 1, line)) return rc;
    {
        int fix_rc = cmd_fix(opt);
        /* 修复后场景验证：仅当本轮确实提交了修复时做（用户取消/无可修项不做）。 */
        if (g_fix_committed > 0) {
            int sev = triage_post_fix_verify(opt);
            if (sev == 2 || fix_rc == 2) return 2;
            if (sev == 3 || fix_rc == 3) return 3;
            if (fix_rc != 0) return fix_rc;
            return sev;
        }
        return fix_rc;
    }
}

struct fix_candidate {
    const struct check_item *it;
    struct findings f;
    int status;
};

/* 备份根：POSIX root 用 /var/backups/ccs-audit，非 root 回退输出目录；
 * Windows 用 %PROGRAMDATA%\ccs-audit\backups（缺失回退 C:\ProgramData）。 */
static char *default_backup_dir(const char *ts)
{
#ifdef _WIN32
    const char *pd = getenv("PROGRAMDATA");
    if (!pd || !*pd) pd = "C:\\ProgramData";
    return str_fmt("%s\\ccs-audit\\backups\\%s", pd, ts);
#else
    if (geteuid() == 0) return str_fmt("/var/backups/ccs-audit/%s", ts);
    return str_fmt("%s/backups/%s", report_output_dir(), ts);
#endif
}

/* H5：Windows 的注册表/安全策略/防火墙修改走 RUN 步骤，没有快照、还原或 undo，
 * 与“失败还原、可 undo”的文件级快照承诺不一致。动词（REG_SET/POLICY_SET）完成并经真机
 * 验证前，Windows 真实 fix/auto 默认拒绝；--dry-run 预览不受影响。
 * 显式 --experimental-windows-fix 表示操作者知悉“修改不可还原”并接受。 */
static int windows_fix_guard(const struct options *opt)
{
    if (opt->dry_run) return 0;
    if (eng_probe()->os != OS_WINDOWS) return 0;
    if (opt->exp_win_fix) {
        fprintf_term(stderr, "警告：Windows 修复为 experimental——注册表/策略/防火墙类修改不可还原、不可 undo。\n");
        return 0;
    }
    fprintf_term(stderr, "ccs-audit：Windows 真实修复默认禁用：注册表/策略类修改尚无文件级快照，失败无法还原、undo 无法还原。\n"
                    "只读预览用 --dry-run；确认接受不可还原的风险后加 --experimental-windows-fix。\n");
    return -1;
}

/* P2-17：被跳过的 FAIL 项清单（计划/汇总单列，不再静默跳过）。 */
struct skipped_fail { char *id; char *reason; };
static void skipped_fail_add(struct skipped_fail **arr, int *n, int *cap,
                             const char *id, const char *reason)
{
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *arr = xrealloc(*arr, (size_t)*cap * sizeof(struct skipped_fail));
    }
    (*arr)[*n].id = xstrdup(id);
    (*arr)[*n].reason = xstrdup(reason ? reason : "前置条件不适用");
    (*n)++;
}
static void skipped_fail_print_free(struct skipped_fail *arr, int n)
{
    if (n > 0) {
        printf("注意：以下 %d 个 FAIL/UNSUPPORTED 项被跳过、未修复（本轮计未完成，退出 2）：\n", n);
        for (int i = 0; i < n; i++)
            fprintf_term_line(stdout, "  [%s] %s\n", arr[i].id, arr[i].reason);
    }
    for (int i = 0; i < n; i++) { free(arr[i].id); free(arr[i].reason); }
    free(arr);
}

/* deep17 P1-3：WARN/partial/MANUAL 剩余清单（与 skip_fails 分开：
 * 前者退出 3，后者退出 2）。 */
static void remain_print_free(struct skipped_fail *arr, int n)
{
    if (n > 0) {
        printf("注意：以下 %d 项完成但仍有 WARN/partial/MANUAL 剩余（本轮退出 3，"
               "不等于全 PASS；看 scan 明细决定是否再跑一轮/人工处理）：\n", n);
        for (int i = 0; i < n; i++)
            fprintf_term_line(stdout, "  [%s] %s\n", arr[i].id, arr[i].reason);
    }
    for (int i = 0; i < n; i++) { free(arr[i].id); free(arr[i].reason); }
    free(arr);
}
static int reason_is_noop(const char *r)
{
    return r && (strstr(r, "无需修复") || strstr(r, "无需动作") ||
                 strstr(r, "已达标"));
}

/* deep20 P2-4：commit 后采纳 guard 拦截原因。skip_reason 缓冲
 * 是追加式（排队期原因 + commit 期 guard 原因都在全量串里），
 * 旧口径只在无 partial 时采纳，排队期已有 partial 时 guard
 * 原因被吞。现一律重读全量替换（noop 串不采纳）。 */
static void adopt_commit_skip_reason(char **partial_reason)
{
    const char *pr = ccs_fix_skip_reason();
    if (!pr || !*pr) return;
    if (!*partial_reason && reason_is_noop(pr)) return;
    if (*partial_reason && strcmp(*partial_reason, pr) == 0) return;
    free(*partial_reason);
    *partial_reason = xstrdup(pr);
}
/* deep20 P1-1：保活失败（crc=5）原因并入 partial（已有原因
 * 拼接不覆盖），复扫 PASS 也计 partial、FAIL 计 failed。 */
/* deep29 B-P2-9/B-P2-12：排队被拒/reg 采集失败并入 partial，
 * fix 返回 0 也不假装全修。 */
static void merge_queue_reg_reasons(struct txn *t, char **partial_reason)
{
    const char *qmsg = NULL;
    int qf = txn_queue_failures(t, &qmsg);
    char rbuf[1200];
    int rf = win_reg_error_take(rbuf, sizeof(rbuf));
    if (!qf && !rf) return;
    char *msg = str_fmt("%s%s%s%s",
        qf ? (qmsg ? qmsg : "排队被中央防线拒绝") : "",
        qf && rf ? "；" : "",
        rf ? "注册表采集失败（ACL/超时/截断/类型不符）：" : "",
        rf ? rbuf : "");
    if (!*partial_reason) { *partial_reason = msg; return; }
    if (strstr(*partial_reason, "排队被中央防线") ||
        strstr(*partial_reason, "注册表采集失败")) { free(msg); return; }
    char *merged = str_fmt("%s；%s", *partial_reason, msg);
    free(*partial_reason); free(msg);
    *partial_reason = merged;
}
static void merge_deferred_reason(char **partial_reason)
{
    const char *msg = "已提交，保活失败，未回滚，见复扫";
    if (!*partial_reason) { *partial_reason = xstrdup(msg); return; }
    if (strstr(*partial_reason, msg)) return;
    char *merged = str_fmt("%s；%s", *partial_reason, msg);
    free(*partial_reason);
    *partial_reason = merged;
}

/* deep18 B P1-4 补轮 + 整轮 deadline。
 * 初扫候选制无第二轮：修复副作用打坏初扫 PASS 项（admins 摘组
 * 后 group_members、新建用户后 user_password_age chage 同步、
 * apt full-upgrade 后 PAM 回退、updates 后 required 服务被停）
 * 旧流程终扫才发现、无人补修。主轮后全量复扫一遍，资格见
 * ccs_second_round_eligible，只补一轮防 ping-pong 无限循环；
 * 门禁与主轮同口径（cli skip/all-safe/高危 --yes/交互未选
 * 不自动修并上报）。dry-run 不补（无副作用、无回归）。 */
struct round2_result {
    int done, failed, skipped, partial, warned, rollback_incomplete;
    int interrupted; /* deep21 P1-4 */
    struct skipped_fail *remain; int nremain, capremain;
    struct skipped_fail *skip_fails; int nskip_fails, capskip_fails;
};
static long g_round_deadline_end = 0; /* epoch 秒，0=关 */
static void round_deadline_arm(void)
{
    long dl = cfg_get_int("core", "round_deadline_secs", 0);
    g_round_deadline_end = dl > 0 ? (long)time(NULL) + dl : 0;
    /* deep19 A P2-2：deadline 下发 txn 步级（apt 步超时取
     * min(步预算, 剩余)，单步不越整轮时限） */
    txn_set_round_deadline_end(g_round_deadline_end);
}
static int round_deadline_exceeded(void)
{
    return g_round_deadline_end > 0 &&
           (long)time(NULL) > g_round_deadline_end;
}
static void second_round_repair(const struct options *opt,
                                const struct check_item **sel, int n,
                                const int *init_status,
                                const int *attempted,
                                struct txn_round *round, FILE *logf,
                                int is_tty, int interactive,
                                struct round2_result *res)
{
    if (opt->dry_run || !sel || n <= 0) return;
    if (eng_interrupted()) { res->interrupted = 1; return; }
    /* dq: supplement (keep-alive) not bound by round
     * deadline - disarm txn/engine deadline for it */
    txn_set_round_deadline_end(0);
    const struct check_item **cands =
        xmalloc((size_t)n * sizeof(void *));
    int ncand = 0;
    ccs_walk_cache_begin();
    for (int i = 0; i < n; i++) {
        struct findings f = {0};
        ccs_scan_item(sel[i], &f);
        int st = findings_status(&f);
        findings_free(&f);
        if (ccs_second_round_eligible(sel[i]->id, init_status[i], st,
                                      attempted ? attempted[i] : 0))
            cands[ncand++] = sel[i];
    }
    ccs_walk_cache_end();
    if (ncand == 0) { free(cands); return; }
    qsort(cands, (size_t)ncand, sizeof(void *), cmp_fix_order);
    if (!opt->quiet)
        printf("补轮：终扫发现 %d 项初扫通过/保活类被修复副作用打坏，"
               "补修一轮（防无限循环仅一轮）\n", ncand);
    for (int i = 0; i < ncand; i++) {
        if (eng_interrupted()) { res->interrupted = 1; break; }
        const struct check_item *it = cands[i];
        char reason[256];
        if (ccs_cli_fix_skip(it->id, F_FAIL, reason, sizeof(reason))) {
            skipped_fail_add(&res->skip_fails, &res->nskip_fails,
                             &res->capskip_fails, it->id, reason);
            res->skipped++;
            continue;
        }
        if (opt->all_safe && it->risk != RISK_LOW) {
            skipped_fail_add(&res->skip_fails, &res->nskip_fails,
                             &res->capskip_fails, it->id,
                             "补轮项 --all-safe 仅低风险，未修复");
            res->skipped++;
            continue;
        }
        if (it->risk == RISK_HIGH && !opt->yes) {
            skipped_fail_add(&res->skip_fails, &res->nskip_fails,
                             &res->capskip_fails, it->id,
                             "补轮高危项无 --yes，未修复");
            res->skipped++;
            continue;
        }
        if (interactive) {
            /* 交互选择模式：补轮项不在用户已选清单内，不自动
             * 修，上报未完成由用户重跑确认 */
            if (!opt->quiet)
                fprintf_term_line(stdout,
                    "[%s] 补轮项：交互模式未自动修复——出现补轮提示 = 需再跑一遍 fix（collector --fix）确认\n",
                    it->id);
            skipped_fail_add(&res->skip_fails, &res->nskip_fails,
                             &res->capskip_fails, it->id,
                             "补轮项交互模式未确认，未修复（需再跑一遍 fix/collector --fix）");
            res->skipped++;
            continue;
        }
        (void)is_tty;
        struct txn *t = txn_new(round, it->id, 0);
        if (!t) { res->failed++; continue; }
        ccs_fix_skip_reason_clear();
        ccs_walk_cache_begin();
        win_reg_error_clear();
        int fr = it->fix(t);
        ccs_walk_cache_end();
        /* deep27 A-P1-3 同类中央兜底：fix 已排动作却返回 2 时
         * 不得整项丢弃（排动作后 continue 漏更新 queued 的
         * 87 处同类面），按 partial 提交已排动作。 */
        if (fr == 2 && txn_action_count(t) > 0) fr = 0;
        const char *pr0 = ccs_fix_skip_reason();
        char *partial_reason =
            (fr == 0 && pr0 && !reason_is_noop(pr0)) ? xstrdup(pr0) : NULL;
        merge_queue_reg_reasons(t, &partial_reason); /* deep30 B-P2 fr!=0 亦点名 */
        if (fr == 2) {
            skipped_fail_add(&res->skip_fails, &res->nskip_fails,
                             &res->capskip_fails, it->id,
                             partial_reason ? partial_reason
                                            : ccs_fix_skip_reason());
            res->skipped++;
            free(partial_reason);
            txn_free(t);
            continue;
        }
        if (fr != 0) {
            res->failed++;
            free(partial_reason);
            txn_free(t);
            continue;
        }
        if (txn_action_count(t) == 0) {
            struct findings rf0 = {0};
            ccs_scan_item(it, &rf0);
            int rst0 = findings_status(&rf0);
            findings_free(&rf0);
            if (rst0 == F_FAIL || rst0 == F_UNSUPPORTED) res->failed++;
            else if (rst0 == F_MANUAL || partial_reason) {
                res->partial++;
                skipped_fail_add(&res->remain, &res->nremain,
                                 &res->capremain, it->id,
                                 partial_reason ? partial_reason
                                                : "MANUAL 剩余");
            } else if (rst0 == F_WARN) {
                res->warned++;
                skipped_fail_add(&res->remain, &res->nremain,
                                 &res->capremain, it->id,
                                 "补轮复扫仍 WARN");
            } else res->done++;
            free(partial_reason);
            txn_free(t);
            continue;
        }
        int crc = txn_commit(t);
        facts_cached_release(); eng_probe_refresh();
        int rb_bad = txn_last_rollback_bad(t);
        int rb_unrev = txn_last_rollback_unreversed(t);
        txn_free(t);
        if (crc != 0 && crc != 5) {
            if (rb_bad > 0 || rb_unrev > 0) res->rollback_incomplete++;
            fprintf_term_line(stderr, "[%s] 补轮修复失败\n", it->id);
            res->failed++;
            free(partial_reason);
            /* deep21 P1-4：中断后不再逐项排队补轮 */
            if (crc == 2 || crc == 4) { res->interrupted = 1; break; }
            continue;
        }
        g_fix_committed++;
        /* deep20 P2-4：guard 原因全量采纳（与排队期 partial 拼接
         * 在 skip_reason 缓冲内，不吞）；P1-1：crc=5 已提交保活
         * 失败未回滚，单独文案并计 partial/failed（复扫判定）。 */
        adopt_commit_skip_reason(&partial_reason);
        if (crc == 5) {
            fprintf_term_line(stderr,
                "[%s] 补轮已提交，保活失败，未回滚，见复扫\n", it->id);
            merge_deferred_reason(&partial_reason);
        }
        struct findings rf = {0};
        ccs_scan_item(it, &rf);
        int rst = findings_status(&rf);
        findings_free(&rf);
        if (rst == F_FAIL || rst == F_UNSUPPORTED) {
            fprintf_term_line(stderr, "[%s] 补轮复扫仍未通过，计失败\n",
                              it->id);
            res->failed++;
        } else if (rst == F_MANUAL || partial_reason) {
            res->partial++;
            skipped_fail_add(&res->remain, &res->nremain,
                             &res->capremain, it->id,
                             partial_reason ? partial_reason
                                            : "MANUAL 剩余");
        } else if (rst == F_WARN) {
            res->warned++;
            skipped_fail_add(&res->remain, &res->nremain,
                             &res->capremain, it->id, "补轮复扫仍 WARN");
        } else {
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 补轮修复完成并复扫通过\n",
                                  it->id);
            res->done++;
        }
        free(partial_reason);
    }
    free(cands);
    (void)logf;
}

static int cmd_fix(const struct options *opt)
{
    /* deep34 A-P1-1：fix 与 scan 同平台门（dry-run 同拦）。
     * APE 在 Windows 宿主上 os=OS_OTHER、注册表空表，旧口径
     * fix --all 可“没有需要修复的项”退出 0 假成功。 */
    if (!registry_platform_supported())
        return unsupported_platform_error("修复", NULL);
    setenv("CCS_FIX_MODE", "1", 1); /* deep29 A-P2-20 画像矛盾 fix 门 */
    if (windows_fix_guard(opt) != 0) return 1;
    if (acquire_instance_lock() != 0) return 1;
    if (load_config_or_die(opt) != 0) return 1;
    /* P2-1：fix --show-config 先打印生效配置再修复（与 scan 同口径）。 */
    if (opt->show_config) profile_show_config(stdout);
    /* P1-1：跨平台 scope 不适用项逐条报告；全部不适用直接退出 2，
     * 不再“没有需要修复的项”空跑退出 0。混合 scope 继续处理
     * 本机项，整轮退出码带 na_scope 计 2。 */
    int na_scope = report_na_scope(opt, "修复");
    int contra_bad = report_only_skip_contradiction(opt, "修复");
    if (na_scope_all(opt, na_scope)) return 2;
    g_fix_committed = 0; /* 本轮提交计数清零（零参数分诊的修复后验证据此判断） */
    /* B-P2-1（deep11）：dry-run 不建输出目录、不更新影子指纹，
     * 也不依赖输出目录可写（旧实现先 ensure 忽略结果、扫完后
     * ensure 致命 rc=1 无计划）。真跑在门禁后、初扫前 ensure，
     * 失败早退不空扫。 */
    if (opt->dry_run) ccs_dry_run_set(1);
    int is_tty = isatty(STDIN_FILENO);
    if (!opt->dry_run && !opt->yes && !opt->all_safe && opt->nonly == 0 && !is_tty) {
        fprintf_term(stderr, "fix：非 TTY 且未给 --yes/--all-safe/--only，拒绝进入修复（防误操作）\n");
        return 1;
    }
    if (!opt->dry_run && geteuid() != 0) {
#ifdef _WIN32
        /* D4-P2-35：提权预检——Windows 上 geteuid() 即 ccs_geteuid()，
         * 已提权时为 0（TokenElevation，见 compat.c win_elevated），
         * 非提权到此即拒绝（不逐项部分成功/部分失败）。 */
        fprintf_term(stderr, "fix：需要以管理员身份（提权）运行，当前未提权。请右键“以管理员身份运行”后重跑。只读预览可用 --dry-run。\n");
#else
        fprintf_term(stderr, "fix：需要 root 权限执行修复（当前 euid=%d）。只读预览可用 --dry-run。\n", (int)geteuid());
#endif
        return 1;
    }
    if (!opt->dry_run && ensure_out_dir() != 0) return 1;
    ui_tip_fix_gate();
    round_deadline_arm(); /* deep18 B 整轮 deadline（0=关） */
    /* dq: handler before initial scan */
#ifdef _WIN32
    int sig_installed = !opt->dry_run ? fix_signals_install_win() : 0;
#else
    struct sigaction old_int, old_term, old_hup;
    int sig_installed = !opt->dry_run ? fix_signals_install(&old_int, &old_term, &old_hup) : 0;
#endif
    eng_interrupt_reset();
    const struct check_item **sel = NULL;
    int n = collect_selected(&sel);
    /* deep18 B P1-4：初扫状态/已尝试标记供补轮判定，sel
     * 保留到补轮后释放 */
    int *init_status = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(int));
    int *attempted = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(int));
    for (int i = 0; i < n; i++) { init_status[i] = F_PASS; attempted[i] = 0; }
    /* 先全量扫描，候选 = FAIL/WARN/UNSUPPORTED 的项（auto 只修
     * FAIL——口径差异已在 --help/dry-run 头注明，B-P2-2） */
    struct fix_candidate *cands = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(struct fix_candidate));
    int ncand = 0;
    ccs_walk_cache_begin();
    for (int i = 0; i < n; i++) {
        struct findings f = {0};
        ccs_scan_item(sel[i], &f);
        if (f.n == 0) /* deep27 B-P2-7 同类：fix 初扫无产出 */
            findings_add(&f, F_UNSUPPORTED,
                         "scan 无产出（检查项未给出任何判定），不得计通过");
        ui_print_findings(sel[i], &f);
        int st = findings_status(&f);
        init_status[i] = st;
        if (st == F_PASS) { findings_free(&f); continue; }
        cands[ncand].it = sel[i];
        cands[ncand].f = f;
        cands[ncand].status = st;
        ncand++;
    }
    ccs_walk_cache_end();
    if (ncand == 0) {
        if (!opt->quiet) printf("没有需要修复的项。\n");
        free(cands); free(sel); free(init_status); free(attempted);
        facts_cached_release(); eng_probe_refresh(); /* 初扫已跑，释放在此补上 */
        if (na_scope || contra_bad || eng_interrupted()) return 2;
        return g_contra_warn > 0 ? 3 : 0;
    }
    /* 依赖序排序 */
    {
        const struct check_item **ord = xmalloc((size_t)ncand * sizeof(void *));
        for (int i = 0; i < ncand; i++) ord[i] = cands[i].it;
        qsort(ord, (size_t)ncand, sizeof(void *), cmp_fix_order);
        struct fix_candidate *sorted = xmalloc((size_t)ncand * sizeof(struct fix_candidate));
        for (int i = 0; i < ncand; i++)
            for (int j = 0; j < ncand; j++)
                if (cands[j].it == ord[i]) { sorted[i] = cands[j]; break; }
        free(ord);
        free(cands);
        cands = sorted;
    }
    /* 选择：--all-safe 只认 low；交互 TTY 选号；其余（--yes/--only/dry-run）全选 */
    int *chosen = xmalloc((size_t)ncand * sizeof(int));
    int nchosen = 0;
    if (opt->all_safe) {
        for (int i = 0; i < ncand; i++)
            if (cands[i].it->risk == RISK_LOW) chosen[nchosen++] = i;
    } else if (is_tty && !opt->yes && !opt->dry_run) {
        /* stdout 重定向到文件时选号清单改走 stderr，否则用户
         * 看不见清单与提示（Win11 真机：fix > fix.txt 静默等输入）。 */
        FILE *sel_out = isatty(STDOUT_FILENO) ? stdout : stderr;
        if (!opt->quiet) {
            fprintf(sel_out, "可修复项（deep28 A-P1-2：每项附风险与首条判定明细；"
                   "包级 purge/install/服务动作全清单见 collector 的 "
                   "21b-fix-dry-run.txt 或先跑 fix --dry-run --yes 预览）：\n");
            for (int i = 0; i < ncand; i++) {
                const char *det = "";
                for (int j = 0; j < cands[i].f.n; j++)
                    if (cands[i].f.v[j].status != F_PASS) {
                        det = cands[i].f.v[j].detail;
                        break;
                    }
                fprintf_term_line(sel_out, "  %d. %s（%s）[%s/风险 %s] %s\n",
                       i + 1, cands[i].it->name, cands[i].it->id,
                       status_name(cands[i].status),
                       risk_name(cands[i].it->risk), det);
            }
            /* deep28 A-P1-2/A-P2-3：确认屏明示 scenario 关键声明
             * 原文与 baked 豁免，操作员对照 ReadMe 逐字核对。 */
            {
                static const char *const skeys[] = {
                    "authorized_users", "admins", "required_services",
                    "weak_password_users", "prohibited_items", NULL };
                for (int k = 0; skeys[k]; k++) {
                    const char *v = cfg_get("scenario", skeys[k]);
                    if (v && *v)
                        fprintf_term_line(sel_out, "  scenario %s = %s\n",
                                          skeys[k], v);
                }
                fprintf(sel_out, "  注意：baked 豁免（wireshark/apache/SSH 端口等）"
                       "靠省略关不掉，禁用须写 prohibited_items；"
                       "services_deny 可 purge cups/bluetooth/openvpn/"
                       "rsync/avahi/squid/ModemManager，ReadMe 关键服务"
                       "须已写进 required_services。\n");
            }
        }
        int *idx = xmalloc((size_t)ncand * sizeof(int));
        int got = -2;
        /* 建议 4：无效输入重问（最多 3 次），不再静默忽略。 */
        for (int attempt = 0; attempt < 3 && got == -2; attempt++)
            got = ui_prompt_selection("输入要修复的序号（逗号分隔，all=全部，回车=取消）：",
                                      ncand, idx, ncand);
        if (got == -2) {
            printf("选择无效次数过多，已取消。\n");
            free(idx);
            for (int i = 0; i < ncand; i++) findings_free(&cands[i].f);
            free(cands); free(chosen);
            free(sel); free(init_status); free(attempted);
            facts_cached_release(); eng_probe_refresh();
            /* deep27 A-P1-7：有可修候选时取消不得返回 0 冒充成功 */
            return (na_scope || contra_bad) ? 2 : 3;
        }
        if (got <= 0) {
            free(idx);
            printf("已取消。\n");
            for (int i = 0; i < ncand; i++) findings_free(&cands[i].f);
            free(cands); free(chosen);
            free(sel); free(init_status); free(attempted);
            facts_cached_release(); eng_probe_refresh(); /* 初扫已跑，释放在此补上 */
            return (na_scope || contra_bad) ? 2 : 3; /* deep27 A-P1-7 取消≠成功 */
        }
        for (int i = 0; i < got; i++) chosen[nchosen++] = idx[i];
        free(idx);
        if (got < ncand && !opt->quiet)
            printf("注意：未选中的 %d 项本次不修复。\n", ncand - got);
    } else {
        for (int i = 0; i < ncand; i++) chosen[nchosen++] = i;
    }

    /* 备份目录与修复日志（dry-run 不建输出目录/日志，B-P2-1） */
    char ts[64];
    timestamp(ts, sizeof(ts));
    char *logpath = str_fmt("%s/fix-%s.log", report_output_dir(), ts);
    /* D4-P2-16：裸 fopen("w") 会跟随符号链接/截断硬链接目标；改走
     * ccs_fopen_nofollow（nofollow + unlink 后 O_EXCL 重建）；失败则
     * 回落 stderr 并告警（日志名含 PID 时间戳，正常不应已存在）。 */
    /* P2-47（deep9）：dry-run 计划打到 stdout，不再建一个 0 字节
     * 空日志文件冒充修复日志；汇总明示 dry-run 不写日志。 */
    /* B-P2-12：--quiet 时 dry-run 计划动作行不打（log 丢弃）。 */
    FILE *quiet_sink = NULL;
    if (opt->dry_run && opt->quiet) quiet_sink = tmpfile();
    FILE *logf = opt->dry_run ? (quiet_sink ? quiet_sink : stdout)
                              : ccs_fopen_nofollow(logpath, 0);
    int log_failed = 0; /* deep21 P2-11 日志写失败进退出码 */
    if (!logf) {
        fprintf_term_line(stderr, "fix：警告：无法写入修复日志 %s（已回落到 stderr）\n", logpath);
        logf = stderr;
        log_failed = 1;
    }
    char *backup_dir = NULL;
    if (!opt->dry_run) {
        backup_dir = default_backup_dir(ts);
    }
    struct txn_round *round = txn_round_begin(backup_dir, logf);

    int failed = 0, done = 0, skipped = 0, rollback_incomplete = 0; /* A10：回滚未完全成功的项数 */
    int partial = 0; /* deep16 B-P1-2：自动面完成、MANUAL/skip_reason 剩余 */
    int warned = 0; /* deep17 P1-3：复扫仍 WARN 单列，不计成功 */
    struct skipped_fail *remain = NULL;
    int nremain = 0, capremain = 0;
    int planned = 0; /* B-P1-3：dry-run 计划数，不称“成功” */
    int noaction = 0; /* C-P2-5：dry-run 0 动作项数 */
    int interrupted = 0; /* deep21 P1-4 */
    struct skipped_fail *skip_fails = NULL;
    int nskip_fails = 0, capskip_fails = 0;
    /* B-P1-3：--all-safe 未选中的 FAIL/UNSUPPORTED 计被跳过
     *（旧行为静默不选、汇总不提、rc=0）。交互未选中是用户
     * 明确选择，不在此计（上方已明示）。 */
    if (opt->all_safe) {
        for (int i = 0; i < ncand; i++) {
            int picked = 0;
            for (int j = 0; j < nchosen; j++) if (chosen[j] == i) picked = 1;
            if (!picked && (cands[i].status == F_FAIL ||
                            cands[i].status == F_UNSUPPORTED)) {
                skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                                 cands[i].it->id, "--all-safe 仅低风险项，本项未修复");
                skipped++;
            } else if (!picked && (cands[i].status == F_WARN ||
                                    cands[i].status == F_MANUAL)) {
                /* deep21 P2-1：WARN/MANUAL 被跳过统一入 remain（rc=3，
                 * 与 scan 同状态一致；旧口径 rc=0） */
                skipped_fail_add(&remain, &nremain, &capremain,
                                 cands[i].it->id,
                                 "--all-safe 仅低风险项，本项未修复（WARN/MANUAL 剩余）");
                skipped++;
            }
        }
    }
    if (opt->dry_run && !opt->quiet)
        printf("fix --dry-run：将修复项与动作清单（不改系统、不建输出目录、不更新影子指纹；"
               "候选含 WARN/UNSUPPORTED，auto 只修 FAIL；逐项以 [id] 标注归属，"
               "不同检查项可能排队相同幂等动作，重复出现属预期）：\n");
    for (int ci = 0; ci < nchosen; ci++) {
        const struct check_item *it = cands[chosen[ci]].it;
        /* deep21 P1-4：中断后 break 主循环，不再逐项排队 */
        if (!opt->dry_run && eng_interrupted()) { interrupted = 1; break; }
        /* deep18 B 整轮 deadline：超限剩余项跳过上报（保活
         * 补轮不受限，见 second_round_repair） */
        if (!opt->dry_run && round_deadline_exceeded()) {
            if (cands[chosen[ci]].status == F_FAIL ||
                cands[chosen[ci]].status == F_UNSUPPORTED)
                skipped_fail_add(&skip_fails, &nskip_fails,
                                 &capskip_fails, it->id,
                                 "整轮 deadline 超限，本项未修复");
            else if (cands[chosen[ci]].status == F_WARN ||
                     cands[chosen[ci]].status == F_MANUAL)
                skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                 "整轮 deadline 超限，本项未修复（WARN/MANUAL 剩余）");
            skipped++;
            continue;
        }
        for (int si = 0; si < n; si++)
            if (sel[si] == it) attempted[si] = 1;
        /* M1 门禁：人工裁决（overridden/excluded）与 fix_enabled=0 的项
         * 跳过修复并注明原因（audit-only 永不修复；档位未开放注明档位）。
         * 置于高危确认之前——注定跳过的项不必再问用户。 */
        {
            char reason[256];
            if (ccs_cli_fix_skip(it->id, cands[chosen[ci]].status, reason, sizeof(reason))) {
                if (!opt->quiet) fprintf_term_line(stdout, "[%s] 跳过修复（%s）\n", it->id, reason);
                if (cands[chosen[ci]].status == F_FAIL ||
                    cands[chosen[ci]].status == F_UNSUPPORTED)
                    skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails, it->id, reason);
                else if (cands[chosen[ci]].status == F_WARN ||
                         cands[chosen[ci]].status == F_MANUAL)
                    skipped_fail_add(&remain, &nremain, &capremain, it->id, reason);
                skipped++;
                continue;
            }
        }
        /* 高危二次确认在 main/ui 层执行（不在 fix 内） */
        /* H2：--only 只表示"选谁"，不隐含"确认高危"。高危项必须有 --yes，或在 TTY 下
         * 逐项人工确认；非 TTY 且无 --yes → 一律跳过（与 help 中 --yes 的语义一致）。 */
        /* B-P2-2：dry-run 预览与真跑同门——非 TTY 无 --yes 时
         * 预览也跳过高危项（想看计划加 --yes --dry-run）；TTY
         * 预览出计划并注明真跑须确认。B-P1-3：被跳过的
         * FAIL/UNSUPPORTED 进清单并使整轮退出 2。 */
        if (it->risk == RISK_HIGH && !opt->yes) {
            if (!is_tty) {
                fprintf_term_line(stderr, "[%s] 高危项：非 TTY 且未给 --yes，跳过（需 --yes 才允许高危修复）\n", it->id);
                if (cands[chosen[ci]].status == F_FAIL ||
                    cands[chosen[ci]].status == F_UNSUPPORTED)
                    skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                                     it->id, "高危项非 TTY 且未给 --yes");
                else if (cands[chosen[ci]].status == F_WARN ||
                         cands[chosen[ci]].status == F_MANUAL)
                    skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                     "高危项非 TTY 且未给 --yes（WARN/MANUAL 剩余）");
                skipped++;
                continue;
            }
            if (opt->dry_run) {
                if (!opt->quiet)
                    fprintf_term_line(stdout, "[%s] 高危项：真跑时须逐项确认（或 --yes）\n", it->id);
            } else {
                /* deep28 A-P1-2/A-P2-1：高危确认附判定明细；
                 * updates 明示 full-upgrade 内核钩子例外。 */
                for (int j = 0; j < cands[chosen[ci]].f.n && j < 6; j++)
                    if (cands[chosen[ci]].f.v[j].status != F_PASS)
                        fprintf_term_line(stdout, "[%s] %s\n", it->id,
                            cands[chosen[ci]].f.v[j].detail);
                if (strcmp(it->id, "updates") == 0)
                    printf("注意：full-upgrade 可能安装新内核，内核 "
                           "postinst 钩子会重写 grub.cfg（工具不直发 "
                           "update-grub、不重启、不切 DM；DM/boot 包"
                           "本身被 hold/拦截）；新内核须人工择时重启"
                           "才生效，不要在测试中途手动重启。\n");
                char *q = str_fmt("高危项 %s（%s），确认修复？", it->name, it->id);
                int ok = ui_confirm(q);
                free(q);
                if (!ok) {
                    if (cands[chosen[ci]].status == F_FAIL ||
                        cands[chosen[ci]].status == F_UNSUPPORTED)
                        skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                                         it->id, "高危项未获确认");
                    else if (cands[chosen[ci]].status == F_WARN ||
                             cands[chosen[ci]].status == F_MANUAL)
                        skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                         "高危项未获确认（WARN/MANUAL 剩余）");
                    skipped++;
                    continue;
                }
            }
        }
        /* P2-47：可执行项计划段补 [id] 归属标题（旧输出只有动作行，
         * 无法机械核对 FAIL 项与动作的一一对应）。 */
        if (opt->dry_run && !opt->quiet) {
            char *safe_name = sanitize_terminal_line(it->name);
            fprintf_term_line(stdout, "[%s] dry-run 计划（%s）：\n", it->id, safe_name ? safe_name : "");
            free(safe_name);
        }
        struct txn *t = txn_new(round, it->id, opt->dry_run);
        if (!t) {
            fprintf_term_line(stderr, "[%s] 文件级快照目录创建失败（fail-hard），本项计失败\n", it->id);
            if (logf != stderr) fprintf_term_line(logf, "[%s] txn_new fail-hard\n", it->id);
            failed++;
            continue;
        }
        if (opt->dry_run) txn_set_log(t, logf);
        ccs_fix_skip_reason_clear();
        /* deep16 速度：fix 排队期共享遍历缓存（commit 前结束，
         * 复扫不读陈旧缓存）。 */
        ccs_walk_cache_begin();
        win_reg_error_clear();
        int fr = it->fix(t);
        ccs_walk_cache_end();
        if (fr == 2 && txn_action_count(t) > 0) fr = 0; /* deep27 A-P1-3 中央兜底 */
        const char *preason0 = ccs_fix_skip_reason();
        char *partial_reason = (fr == 0 && preason0 && !reason_is_noop(preason0)) ? xstrdup(preason0) : NULL;
        merge_queue_reg_reasons(t, &partial_reason); /* deep30 B-P2 fr!=0 亦点名 */
        if (fr == 2) {
            const char *reason = partial_reason ? partial_reason
                                                : ccs_fix_skip_reason();
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 跳过（%s）\n", it->id,
                       reason ? reason : "前置条件不适用");
            if (cands[chosen[ci]].status == F_FAIL ||
                cands[chosen[ci]].status == F_UNSUPPORTED)
                skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails, it->id, reason);
            else if (cands[chosen[ci]].status == F_WARN ||
                     cands[chosen[ci]].status == F_MANUAL)
                skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                 reason ? reason : "WARN/MANUAL 项被跳过");
            skipped++;
            free(partial_reason);
            txn_free(t);
            continue;
        }
        if (fr != 0) {
            fprintf_term_line(stderr, "[%s] fix 排队失败%s%s\n", it->id,
                              partial_reason ? "：" : "",
                              partial_reason ? partial_reason : "");
            failed++;
            free(partial_reason);
            txn_free(t);
            continue;
        }
        if (txn_action_count(t) == 0) {
            /* C-P2-5：0 动作不等于成功，复扫判定（dry-run 单列
             * 无动作计数，汇总明示）。 */
            if (opt->dry_run) {
                noaction++;
                if (!opt->quiet)
                    fprintf_term_line(stdout, "[%s] 无动作（fix 未排队任何动作）\n", it->id);
                /* deep21 P2-1：dry-run 0 动作 FAIL/UNSUPPORTED 计
                 * 未完成（rc=2）、WARN/MANUAL 入 remain（rc=3）；
                 * 旧口径整轮 rc=0 误判计划完整 */
                if (cands[chosen[ci]].status == F_FAIL ||
                    cands[chosen[ci]].status == F_UNSUPPORTED)
                    skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                                     it->id,
                                     "dry-run 无动作（fix 未排队任何动作），FAIL/UNSUPPORTED 未完成");
                else if (cands[chosen[ci]].status == F_WARN ||
                         cands[chosen[ci]].status == F_MANUAL)
                    skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                     "dry-run 无动作（WARN/MANUAL 剩余）");
            } else {
                struct findings rf0 = {0};
                ccs_scan_item(it, &rf0);
                int rst0 = findings_status(&rf0);
                findings_free(&rf0);
                if (rst0 == F_FAIL || rst0 == F_UNSUPPORTED) {
                    fprintf_term_line(stderr, "[%s] fix 无动作且复扫仍未通过，计失败\n", it->id);
                    failed++;
                } else if (rst0 == F_MANUAL || partial_reason) {
                    if (!opt->quiet)
                        fprintf_term_line(stdout, "[%s] 自动面无动作，剩余需人工（partial）%s%s\n",
                               it->id, partial_reason ? "：" : "",
                               partial_reason ? partial_reason : "");
                    partial++;
                    skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                     partial_reason ? partial_reason : "MANUAL 剩余");
                } else if (rst0 == F_WARN) {
                    if (!opt->quiet)
                        fprintf_term_line(stdout, "[%s] 无动作，复扫仍有警告（WARN，未计成功）\n", it->id);
                    warned++;
                    skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                     "复扫仍 WARN（见 scan 明细）");
                } else {
                    if (!opt->quiet) fprintf_term_line(stdout, "[%s] 无需动作\n", it->id);
                    done++;
                }
            }
            free(partial_reason);
            txn_free(t);
            continue;
        }
        int crc = txn_commit(t);
        facts_cached_release(); eng_probe_refresh(); /* deep14 C/P1-5：fix 后 facts 缓存失效，复扫不读 stale roles */
        /* A10：回滚结果须在 txn_free 前取回（快照路径指针归 txn 所有）。 */
        int rb_bad = txn_last_rollback_bad(t);
        int rb_unrev = txn_last_rollback_unreversed(t);
        const char *rb_snap = txn_last_rollback_snap_dir(t);
        char *rb_snap_copy = rb_snap ? xstrdup(rb_snap) : NULL;
        txn_free(t);
        if (opt->dry_run) {
            planned++;
            /* dp: dry-run partial reason counts like real run */
            if (partial_reason) {
                partial++;
                skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                 partial_reason);
            }
            free(rb_snap_copy); free(partial_reason); continue;
        }
        if (crc != 0 && crc != 5) {
            if (rb_bad > 0) {
                /* 回滚未完全成功：不得宣称“已按文件级快照还原本项”。 */
                fprintf_term_line(stderr, "[%s] 修复失败，回滚未完全成功（%d 个文件还原失败），快照已保留：%s，请用 undo 手工还原\n",
                        it->id, rb_bad, rb_snap_copy ? rb_snap_copy : "(无)");
                rollback_incomplete++;
            } else if (rb_unrev > 0) {
                /* deep16 B-P1-1：文件快照已还原不等于整项还原。 */
                fprintf_term_line(stderr, "[%s] 修复失败，文件快照已还原，但 %d 个命令副作用无逆操作覆盖、未回滚\n",
                        it->id, rb_unrev);
                rollback_incomplete++;
            } else {
                fprintf_term_line(stderr, "[%s] 修复失败，已按文件级快照还原本项\n", it->id);
            }
            failed++;
            free(rb_snap_copy);
            free(partial_reason);
            /* deep21 P1-4：crc 2/4=中断，break 主循环跳补轮；
             * dp: rollback incomplete also aborts the round
             * (unknown intermediate state) */
            if (crc == 2 || crc == 4 || rb_bad > 0 || rb_unrev > 0) {
                if (rb_bad > 0 || rb_unrev > 0)
                    fprintf_term_line(stderr, "回滚未完全成功，中止本轮剩余修复（未知中间态，保活补轮亦跳过）\n");
                interrupted = 1; break;
            }
            continue;
        }
        free(rb_snap_copy);
        g_fix_committed++; /* 真实提交（含 crc=5 保活失败）：零参数分诊据此做修复后场景验证 */
        adopt_commit_skip_reason(&partial_reason); /* deep20 P2-4 */
        if (crc == 5) {
            fprintf_term_line(stderr,
                "[%s] 已提交，保活失败，未回滚，见复扫\n", it->id);
            merge_deferred_reason(&partial_reason);
        }
        /* 复扫验证：复扫仍 FAIL 不算成功 */
        struct findings rf = {0};
        ccs_scan_item(it, &rf);
        int rst = findings_status(&rf);
        findings_free(&rf);
        if (rst == F_FAIL || rst == F_UNSUPPORTED) {
            fprintf_term_line(stderr, "[%s] 复扫仍未通过，计失败\n", it->id);
            failed++;
        } else if (rst == F_MANUAL || partial_reason) {
            /* deep16 B-P1-2：自动面完成、MANUAL 剩余 = partial。 */
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 自动修复完成，剩余需人工（partial/MANUAL）%s%s\n",
                       it->id, partial_reason ? "：" : "",
                       partial_reason ? partial_reason : "");
            partial++;
            skipped_fail_add(&remain, &nremain, &capremain, it->id,
                             partial_reason ? partial_reason : "MANUAL 剩余");
        } else if (rst == F_WARN) {
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 修复完成但复扫仍有警告（WARN，未计成功）\n", it->id);
            warned++;
            skipped_fail_add(&remain, &nremain, &capremain, it->id,
                             "复扫仍 WARN（见 scan 明细）");
        } else {
            if (!opt->quiet) fprintf_term_line(stdout, "[%s] 修复完成并复扫通过\n", it->id);
            done++;
        }
        free(partial_reason);
    }
    /* deep18 B P1-4 补轮（信号恢复/round 结束前，同一备份轮） */
    {
        struct round2_result r2 = {0};
        r2.remain = remain; r2.nremain = nremain; r2.capremain = capremain;
        r2.skip_fails = skip_fails; r2.nskip_fails = nskip_fails;
        r2.capskip_fails = capskip_fails;
        if (!interrupted)
            second_round_repair(opt, sel, n, init_status, attempted, round,
                                logf, is_tty,
                                is_tty && !opt->yes && !opt->all_safe,
                                &r2);
        if (r2.interrupted) interrupted = 1;
        done += r2.done; failed += r2.failed; skipped += r2.skipped;
        partial += r2.partial; warned += r2.warned;
        rollback_incomplete += r2.rollback_incomplete;
        remain = r2.remain; nremain = r2.nremain; capremain = r2.capremain;
        skip_fails = r2.skip_fails; nskip_fails = r2.nskip_fails;
        capskip_fails = r2.capskip_fails;
    }
    free(sel); free(init_status); free(attempted);
#ifdef _WIN32
    if (sig_installed) fix_signals_restore_win();
#else
    if (sig_installed) fix_signals_restore(&old_int, &old_term, &old_hup);
#endif
    txn_round_end(round);
    if (!opt->dry_run && logf != stderr && fclose(logf) != 0)
        log_failed = 1; /* deep21 P2-11 */
    if (quiet_sink) fclose(quiet_sink);
    /* B-P2-12：汇总一行与被跳过清单在 --quiet 下也保留。 */
    if (opt->dry_run)
        printf("修复汇总（dry-run，未执行）：将修复 %d，无动作 %d，跳过 %d，失败 %d\n",
               planned, noaction, skipped, failed);
    else
        printf("修复汇总：成功 %d，完成但有警告 %d，partial %d，跳过 %d，失败 %d\n",
               done, warned, partial, skipped, failed);
    if (interrupted)
        printf("注意：本轮被中断（Ctrl-C/SIGTERM），剩余项未修复、补轮已跳过；"
               "finally 保活已跑，required 服务状态见复扫；整轮退出 2"
               "（中断单列，不等于普通 FAIL 剩余）。\n");
    if (log_failed)
        printf("注意：修复日志写失败（见上文回落/关闭失败），日志不完整；"
               "整轮退出至少 1（已有 2/3 时保留更具体码）。\n");
    skipped_fail_print_free(skip_fails, nskip_fails);
    remain_print_free(remain, nremain); /* deep21 P2-1 dry-run 同样列 remain */
    skip_fails = NULL;
    if (!opt->quiet) {
        if (rollback_incomplete > 0)
            printf("注意：%d 项回滚未完全成功，快照已保留（见上文），须用 undo 手工还原\n", rollback_incomplete);
        if (opt->dry_run)
            printf("修复日志：（dry-run 不写日志，逐项计划见上方 [id] 段）\n");
        else
            fprintf_term_line(stdout, "修复日志：%s\n", logpath);
        if (backup_dir) fprintf_term_line(stdout, "备份目录：%s（可用 undo 还原）\n", backup_dir);
    }
    for (int i = 0; i < ncand; i++) findings_free(&cands[i].f);
    free(cands);
    free(chosen);
    free(logpath);
    free(backup_dir);
    facts_cached_release(); eng_probe_refresh(); /* M6-B B4：生产修复结束释放 facts 缓存 */
    /* B-P1-3：有 FAIL/UNSUPPORTED 被跳过 = 未完成，退出 2。
     * deep17 P1-3 + deep21 P2-1：WARN/partial/MANUAL 剩余退出 3
     * （dry-run 同口径）；P2-11 日志写失败至少 1。 */
    if (failed || na_scope || contra_bad || nskip_fails > 0 || interrupted)
        return 2;
    if (nremain > 0 || g_contra_warn > 0) return 3;
    if (log_failed) return 1;
    return 0;
}


/* ---- auto（§6）：全量 scan → FAIL 项按依赖序逐项 fix（逐项 txn+复扫）
 * → 终扫 → 打印初扫/终扫差异汇总（内存 diff 复用 diff-scan 逻辑）。
 * 非 TTY 且无 --yes 时拒绝真实 fix；高危项无 --yes 跳过并注明。 ---- */
static int cmd_auto(const struct options *opt)
{
    /* deep34 A-P1-1：auto 与 scan/fix 同平台门（dry-run 同拦）。 */
    if (!registry_platform_supported())
        return unsupported_platform_error("自动修复", NULL);
    setenv("CCS_FIX_MODE", "1", 1);
    if (opt->dry_run) ccs_dry_run_set(1);
    if (windows_fix_guard(opt) != 0) return 1;
    if (acquire_instance_lock() != 0) return 1;
    if (load_config_or_die(opt) != 0) return 1;
    /* P2-1：auto --show-config 先打印生效配置（与 scan/fix 同口径）。 */
    if (opt->show_config) profile_show_config(stdout);
    /* P1-1：跨平台 scope 同 cmd_fix 口径（全部不适用退出 2 不空跑，
     * 混合 scope 整轮退出 2）。 */
    int na_scope = report_na_scope(opt, "修复");
    int contra_bad = report_only_skip_contradiction(opt, "修复");
    if (na_scope_all(opt, na_scope)) return 2;
    /* M6-B B1：一键修复只能由 baked config 显式授权（设计 §4.3 第 5 条）。
     * 仅当运行的是 baked artifact（本次加载含 /zip 内嵌配置）时设门；
     * 原生/未 bake 的构建不受此门约束（仍走既有的 --yes/TTY/root 门）。
     * 授权键 [core] auto_fix_authorized=true，来源须为 baked 或 explicit
     *（ambient 不得授权）；--dry-run 预览不受影响。 */
    if (!opt->dry_run && cfg_baked_loaded()) {
        int asrc = cfg_source_of("core", "auto_fix_authorized");
        int ok = cfg_get_bool("core", "auto_fix_authorized", 0) &&
                 (asrc == CFG_SRC_BAKED || asrc == CFG_SRC_EXPLICIT);
        if (!ok) {
            fprintf_term_line(stderr, "auto：baked artifact 未显式授权一键修复：须在 baked config"
                            "（或显式 --config）中写 [core] auto_fix_authorized = true；"
                            "当前值来源：%s。只读预览可用 auto --dry-run；"
                            "交互式修复请用零参数分诊或 fix。\n",
                    asrc >= 0 ? cfg_source_name(asrc) : "(未设置)");
            return 1;
        }
        fprintf_term_line(stderr, "auto：一键修复已由 baked config 显式授权（来源：%s），"
                        "仍受 destructive/quarantine/保留白名单约束。\n",
                cfg_source_name(asrc));
    }
    /* B-P2-1：dry-run 不建输出目录/不更新影子指纹（同 cmd_fix）。 */
    if (opt->dry_run) ccs_dry_run_set(1);
    int is_tty = isatty(STDIN_FILENO);
    if (!opt->dry_run && !opt->yes && !is_tty) {
        fprintf_term(stderr, "auto：非 TTY 且未给 --yes，拒绝真实修复（可用 --dry-run 预览）\n");
        return 1;
    }
    if (!opt->dry_run && geteuid() != 0) {
#ifdef _WIN32
        /* D4-P2-35：提权预检（与 cmd_fix 同口径，见该处注释）。 */
        fprintf_term(stderr, "auto：需要以管理员身份（提权）运行，当前未提权。请右键“以管理员身份运行”后重跑。只读预览可用 --dry-run。\n");
#else
        fprintf_term(stderr, "auto：需要 root 权限执行修复（当前 euid=%d）。只读预览可用 --dry-run。\n", (int)geteuid());
#endif
        return 1;
    }
    if (!opt->dry_run && ensure_out_dir() != 0) return 1;
    round_deadline_arm();
    /* dq: handler before initial scan */
#ifdef _WIN32
    int sig_installed = !opt->dry_run ? fix_signals_install_win() : 0;
#else
    struct sigaction old_int, old_term, old_hup;
    int sig_installed = !opt->dry_run ? fix_signals_install(&old_int, &old_term, &old_hup) : 0;
#endif
    eng_interrupt_reset();
    const struct check_item **sel = NULL;
    int n = collect_selected(&sel);
    int *init_status = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(int));
    int *attempted = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(int));
    for (int i = 0; i < n; i++) { init_status[i] = F_PASS; attempted[i] = 0; }
    /* 初扫 */
    struct report *before = report_new();
    const struct check_item **fails = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(void *));
    int nfail = 0;
    /* deep22 P2-1：auto 初扫 WARN/MANUAL/UNSUPPORTED 项（候选
     * 只含 FAIL，旧口径 dry-run 整轮 rc=0 与 scan/fix 不一致） */
    const struct check_item **init_warn = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(void *));
    int ninit_warn = 0;
    const struct check_item **init_unsup = xmalloc((size_t)(n > 0 ? n : 1) * sizeof(void *));
    int ninit_unsup = 0;
    ccs_walk_cache_begin();
    for (int i = 0; i < n; i++) {
        struct findings f = {0};
        ccs_scan_item(sel[i], &f);
        report_add(before, sel[i], &f);
        if (!opt->quiet) ui_print_findings(sel[i], &f);
        init_status[i] = findings_status(&f);
        if (init_status[i] == F_FAIL) fails[nfail++] = sel[i];
        else if (init_status[i] == F_WARN || init_status[i] == F_MANUAL)
            init_warn[ninit_warn++] = sel[i];
        else if (init_status[i] == F_UNSUPPORTED)
            init_unsup[ninit_unsup++] = sel[i];
        findings_free(&f);
    }
    ccs_walk_cache_end();
    if (!opt->quiet)
        printf("auto：初扫完成，共 %d 项，其中 FAIL %d 项\n", n, nfail);
    /* 依赖序 */
    qsort(fails, (size_t)nfail, sizeof(void *), cmp_fix_order);
    char ts[64];
    timestamp(ts, sizeof(ts));
    char *logpath = str_fmt("%s/fix-%s.log", report_output_dir(), ts);
    /* D4-P2-16：同 cmd_fix，裸 fopen("w") 改走 ccs_fopen_nofollow。
     * B-P2-12：--quiet 时 dry-run 计划动作行丢弃。 */
    FILE *quiet_sink = NULL;
    if (opt->dry_run && opt->quiet) quiet_sink = tmpfile();
    FILE *logf = opt->dry_run ? (quiet_sink ? quiet_sink : stdout)
                              : ccs_fopen_nofollow(logpath, 0);
    int log_failed = 0; /* deep21 P2-11 */
    if (!logf) {
        fprintf_term_line(stderr, "auto：警告：无法写入修复日志 %s（已回落到 stderr）\n", logpath);
        logf = stderr;
        log_failed = 1;
    }
    char *backup_dir = NULL;
    if (!opt->dry_run)
        backup_dir = default_backup_dir(ts);
    struct txn_round *round = txn_round_begin(backup_dir, logf);
    int done = 0, skipped = 0, failed = 0, rollback_incomplete = 0; /* A10：回滚未完全成功的项数 */
    int partial = 0; /* deep16 B-P1-2 */
    int warned = 0; /* deep17 P1-3 */
    struct skipped_fail *remain = NULL;
    int nremain = 0, capremain = 0;
    int planned = 0; /* B-P1-3：dry-run 计划数 */
    int noaction = 0; /* C-P2-5：dry-run 0 动作项数 */
    int interrupted = 0; /* deep21 P1-4 */
    struct skipped_fail *skip_fails = NULL;
    int nskip_fails = 0, capskip_fails = 0;
    if (opt->dry_run) {
        /* deep22 P2-1：dry-run 用初扫 WARN/MANUAL 计 remain
         * （rc=3）、UNSUPPORTED 计未完成（rc=2），与 scan/fix
         * dry-run 同口径；真跑由终扫计数，不重复计。 */
        for (int i = 0; i < ninit_warn; i++)
            skipped_fail_add(&remain, &nremain, &capremain,
                             init_warn[i]->id,
                             "auto 只修 FAIL，本项初扫 WARN/MANUAL 剩余");
        for (int i = 0; i < ninit_unsup; i++)
            skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                             init_unsup[i]->id,
                             "auto 初扫 UNSUPPORTED，未完成");
    }
    free(init_warn);
    free(init_unsup);
    if (opt->dry_run && !opt->quiet)
        printf("auto --dry-run：将修复项与动作清单（不改系统、不建输出目录、不更新影子指纹；"
               "auto 只修 FAIL，fix 候选另含 WARN/UNSUPPORTED；逐项以 [id] 标注归属，"
               "不同检查项可能排队相同幂等动作，重复出现属预期；dry-run 不写修复日志）：\n");
    for (int i = 0; i < nfail; i++) {
        const struct check_item *it = fails[i];
        if (!opt->dry_run && eng_interrupted()) { interrupted = 1; break; }
        if (!opt->dry_run && round_deadline_exceeded()) {
            skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                             it->id, "整轮 deadline 超限，本项未修复");
            skipped++;
            continue;
        }
        for (int si = 0; si < n; si++)
            if (sel[si] == it) attempted[si] = 1;
        /* M1 门禁：与 cmd_fix 同规则（人工裁决 / fix_enabled=0 跳过并注明）。 */
        {
            char reason[256];
            if (ccs_cli_fix_skip(it->id, F_FAIL, reason, sizeof(reason))) {
                if (!opt->quiet) fprintf_term_line(stdout, "[%s] 跳过修复（%s）\n", it->id, reason);
                skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails, it->id, reason);
                skipped++;
                continue;
            }
        }
        /* P2-2：auto --all-safe 与 fix 对齐——仅低风险项，其余跳过
         * 并注明（旧行为静默忽略 --all-safe 全量修）。 */
        if (opt->all_safe && it->risk != RISK_LOW) {
            if (!opt->quiet) {
                char *safe_name = sanitize_terminal_line(it->name);
                fprintf_term_line(stdout, "[%s] 跳过（--all-safe 仅低风险项，本项风险 %s）：%s\n",
                       it->id, risk_name(it->risk), safe_name ? safe_name : "");
                free(safe_name);
            }
            /* B-P1-3：all-safe 跳过的 FAIL 计未完成。 */
            skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails,
                             it->id, "--all-safe 仅低风险项，本项未修复");
            skipped++;
            continue;
        }
        if (it->risk == RISK_HIGH && !opt->yes) {
            if (!opt->quiet) {
                char *safe_name = sanitize_terminal_line(it->name);
                fprintf_term_line(stdout, "[%s] 跳过高危项（无 --yes）：%s\n", it->id,
                       safe_name ? safe_name : "");
                free(safe_name);
            }
            skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails, it->id,
                             "高危项无 --yes 确认");
            skipped++;
            continue;
        }
        if (opt->dry_run && !opt->quiet) {
            char *safe_name = sanitize_terminal_line(it->name);
            fprintf_term_line(stdout, "[%s] dry-run 计划（%s）：\n", it->id, safe_name ? safe_name : "");
            free(safe_name);
        }
        struct txn *t = txn_new(round, it->id, opt->dry_run);
        if (!t) { fprintf_term_line(stderr, "[%s] 本项快照创建失败，计失败\n", it->id); failed++; continue; }
        if (opt->dry_run) txn_set_log(t, logf);
        ccs_fix_skip_reason_clear();
        ccs_walk_cache_begin(); /* deep16 速度：排队期缓存，commit 前结束 */
        win_reg_error_clear();
        int fr = it->fix(t);
        ccs_walk_cache_end();
        if (fr == 2 && txn_action_count(t) > 0) fr = 0; /* deep27 A-P1-3 中央兜底 */
        const char *preason0 = ccs_fix_skip_reason();
        char *partial_reason = (fr == 0 && preason0 && !reason_is_noop(preason0)) ? xstrdup(preason0) : NULL;
        merge_queue_reg_reasons(t, &partial_reason); /* deep30 B-P2 fr!=0 亦点名 */
        if (fr == 2) {
            const char *reason = partial_reason ? partial_reason
                                                : ccs_fix_skip_reason();
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 跳过（%s）\n", it->id, reason ? reason : "前置条件不适用");
            skipped_fail_add(&skip_fails, &nskip_fails, &capskip_fails, it->id, reason);
            skipped++;
            free(partial_reason);
            txn_free(t);
            continue;
        }
        if (fr != 0) { fprintf_term_line(stderr, "[%s] fix 排队失败%s%s\n", it->id, partial_reason ? "：" : "", partial_reason ? partial_reason : ""); failed++; free(partial_reason); txn_free(t); continue; }
        if (txn_action_count(t) == 0) {
            /* C-P2-5：0 动作不等于成功，复扫判定（dry-run 单列
             * 无动作计数，汇总明示）。 */
            if (opt->dry_run) {
                noaction++;
                if (!opt->quiet)
                    fprintf_term_line(stdout, "[%s] 无动作（fix 未排队任何动作）\n", it->id);
                /* deep21 P2-1：auto 候选均为 FAIL，0 动作计未完成 rc=2 */
                skipped_fail_add(&skip_fails, &nskip_fails,
                                 &capskip_fails, it->id,
                                 "dry-run 无动作（fix 未排队任何动作），FAIL 未完成");
            } else {
                struct findings rf0 = {0};
                ccs_scan_item(it, &rf0);
                int rst0 = findings_status(&rf0);
                findings_free(&rf0);
                if (rst0 == F_FAIL || rst0 == F_UNSUPPORTED) {
                    fprintf_term_line(stderr, "[%s] fix 无动作且复扫仍未通过，计失败\n", it->id);
                    failed++;
                } else if (rst0 == F_MANUAL || partial_reason) {
                    if (!opt->quiet)
                        fprintf_term_line(stdout, "[%s] 自动面无动作，剩余需人工（partial）%s%s\n",
                               it->id, partial_reason ? "：" : "",
                               partial_reason ? partial_reason : "");
                    partial++;
                    skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                     partial_reason ? partial_reason : "MANUAL 剩余");
                } else if (rst0 == F_WARN) {
                    if (!opt->quiet)
                        fprintf_term_line(stdout, "[%s] 无动作，复扫仍有警告（WARN，未计成功）\n", it->id);
                    warned++;
                    skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                     "复扫仍 WARN（见 scan 明细）");
                } else {
                    if (!opt->quiet) fprintf_term_line(stdout, "[%s] 无需动作\n", it->id);
                    done++;
                }
            }
            free(partial_reason);
            txn_free(t);
            continue;
        }
        int crc = txn_commit(t);
        facts_cached_release(); eng_probe_refresh(); /* deep14 C/P1-5：fix 后 facts 缓存失效，复扫不读 stale roles */
        /* A10：回滚结果须在 txn_free 前取回（快照路径指针归 txn 所有）。 */
        int rb_bad = txn_last_rollback_bad(t);
        int rb_unrev = txn_last_rollback_unreversed(t);
        const char *rb_snap = txn_last_rollback_snap_dir(t);
        char *rb_snap_copy = rb_snap ? xstrdup(rb_snap) : NULL;
        txn_free(t);
        if (opt->dry_run) {
            planned++;
            /* dp: dry-run partial reason counts like real run */
            if (partial_reason) {
                partial++;
                skipped_fail_add(&remain, &nremain, &capremain, it->id,
                                 partial_reason);
            }
            free(rb_snap_copy); free(partial_reason); continue;
        }
        if (crc != 0 && crc != 5) { /* deep20 P1-1 */
            if (rb_bad > 0) {
                /* 回滚未完全成功：不得宣称“已按文件级快照还原本项”。 */
                fprintf_term_line(stderr, "[%s] 修复失败，回滚未完全成功（%d 个文件还原失败），快照已保留：%s，请用 undo 手工还原\n",
                        it->id, rb_bad, rb_snap_copy ? rb_snap_copy : "(无)");
                rollback_incomplete++;
            } else if (rb_unrev > 0) {
                fprintf_term_line(stderr, "[%s] 修复失败，文件快照已还原，但 %d 个命令副作用无逆操作覆盖、未回滚\n",
                        it->id, rb_unrev);
                rollback_incomplete++;
            } else {
                fprintf_term_line(stderr, "[%s] 修复失败，已按文件级快照还原本项\n", it->id);
            }
            failed++;
            free(rb_snap_copy);
            free(partial_reason);
            if (crc == 2 || crc == 4 || rb_bad > 0 || rb_unrev > 0) { interrupted = 1; break; }
            continue;
        }
        free(rb_snap_copy);
        adopt_commit_skip_reason(&partial_reason); /* deep20 P2-4 */
        if (crc == 5) {
            fprintf_term_line(stderr,
                "[%s] 已提交，保活失败，未回滚，见复扫\n", it->id);
            merge_deferred_reason(&partial_reason);
        }
        struct findings rf = {0};
        ccs_scan_item(it, &rf);
        int rst = findings_status(&rf);
        findings_free(&rf);
        if (rst == F_FAIL || rst == F_UNSUPPORTED) {
            fprintf_term_line(stderr, "[%s] 复扫仍未通过，计失败\n", it->id);
            failed++;
        } else if (rst == F_MANUAL || partial_reason) {
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 自动修复完成，剩余需人工（partial/MANUAL）%s%s\n",
                       it->id, partial_reason ? "：" : "",
                       partial_reason ? partial_reason : "");
            partial++;
            skipped_fail_add(&remain, &nremain, &capremain, it->id,
                             partial_reason ? partial_reason : "MANUAL 剩余");
        } else if (rst == F_WARN) {
            if (!opt->quiet)
                fprintf_term_line(stdout, "[%s] 修复完成但复扫仍有警告（WARN，未计成功）\n", it->id);
            warned++;
            skipped_fail_add(&remain, &nremain, &capremain, it->id,
                             "复扫仍 WARN（见 scan 明细）");
        } else {
            if (!opt->quiet) fprintf_term_line(stdout, "[%s] 修复完成并复扫通过\n", it->id);
            done++;
        }
        free(partial_reason);
    }
    /* deep18 B P1-4 补轮：终扫前补修被副作用打坏项，终扫
     * 反映补轮结果 */
    {
        struct round2_result r2 = {0};
        r2.remain = remain; r2.nremain = nremain; r2.capremain = capremain;
        r2.skip_fails = skip_fails; r2.nskip_fails = nskip_fails;
        r2.capskip_fails = capskip_fails;
        if (!interrupted)
            second_round_repair(opt, sel, n, init_status, attempted, round,
                                logf, is_tty, 0, &r2);
        if (r2.interrupted) interrupted = 1;
        done += r2.done; failed += r2.failed; skipped += r2.skipped;
        partial += r2.partial; warned += r2.warned;
        rollback_incomplete += r2.rollback_incomplete;
        remain = r2.remain; nremain = r2.nremain; capremain = r2.capremain;
        skip_fails = r2.skip_fails; nskip_fails = r2.nskip_fails;
        capskip_fails = r2.capskip_fails;
    }
    free(init_status); free(attempted);
#ifdef _WIN32
    if (sig_installed) fix_signals_restore_win();
#else
    if (sig_installed) fix_signals_restore(&old_int, &old_term, &old_hup);
#endif
    txn_round_end(round);
    if (!opt->dry_run && logf != stderr && fclose(logf) != 0)
        log_failed = 1; /* deep21 P2-11 */
    if (quiet_sink) fclose(quiet_sink);
    /* 终扫 + 差异汇总。B-P1-3：终扫仍 FAIL 计数，
     * 参与退出码（旧行为终扫结果从不计数）。dry-run 终扫即初扫
     * 状态，不据此判未完成（计划/跳过已另行计数）。 */
    struct report *after = report_new();
    int final_bad = 0, final_warn = 0, final_manual = 0, final_unsup = 0;
    /* dr: dry-run changed nothing - skip final full scan */
    if (!opt->dry_run) {
    ccs_walk_cache_begin(); /* deep16 速度：终扫只读，共享遍历缓存 */
    for (int i = 0; i < n; i++) {
        struct findings f = {0};
        ccs_scan_item(sel[i], &f);
        report_add(after, sel[i], &f);
        int st = findings_status(&f);
        if (st == F_FAIL) final_bad++;
        else if (st == F_WARN) final_warn++;
        else if (st == F_MANUAL) final_manual++;
        else if (st == F_UNSUPPORTED) final_unsup++;
        findings_free(&f);
    }
    ccs_walk_cache_end();
    }
    if (opt->dry_run)
        printf("auto：修复汇总（dry-run，未执行）：将修复 %d，无动作 %d，跳过 %d，失败 %d\n",
               planned, noaction, skipped, failed);
    else
        printf("auto：修复汇总：成功 %d，完成但有警告 %d，partial %d，跳过 %d，失败 %d，"
               "终扫仍 FAIL %d、WARN %d、MANUAL %d、UNSUPPORTED %d\n",
               done, warned, partial, skipped, failed, final_bad,
               final_warn, final_manual, final_unsup);
    if (interrupted)
        printf("auto：注意：本轮被中断（Ctrl-C/SIGTERM），剩余项未修复、补轮已跳过；"
               "finally 保活已跑，required 服务状态见终扫；整轮退出 2"
               "（中断单列，不等于普通 FAIL 剩余）。\n");
    if (log_failed)
        printf("auto：注意：修复日志写失败，日志不完整；整轮退出至少 1"
               "（已有 2/3 时保留更具体码）。\n");
    skipped_fail_print_free(skip_fails, nskip_fails);
    remain_print_free(remain, nremain);
    if (!opt->quiet) {
        if (rollback_incomplete > 0)
            printf("auto：注意：%d 项回滚未完全成功，快照已保留（见上文），须用 undo 手工还原\n", rollback_incomplete);
        if (backup_dir) fprintf_term_line(stdout, "备份目录：%s（可用 undo 还原）\n", backup_dir);
        if (opt->dry_run)
            printf("auto：dry-run 未执行，跳过终扫（差异为空）\n");
        else {
            printf("auto：初扫/终扫差异：\n");
            diff_reports(before, after, stdout);
        }
    }
    report_free(before);
    report_free(after);
    free(fails);
    free(sel);
    free(logpath);
    free(backup_dir);
    facts_cached_release(); eng_probe_refresh(); /* M6-B B4：生产 auto 结束释放 facts 缓存 */
    /* B-P1-3：跳过 FAIL/失败/终扫仍 FAIL 均未完成，退出 2。
     * deep17 P1-3：终扫 WARN/MANUAL 剩余退出 3。
     * deep20 P2-1：终扫 UNSUPPORTED 与 scan/fix 同口径退出 2
     * （旧版计入 3，脚本按“只剩 WARN/MANUAL”误判完成度）。 */
    if (failed || na_scope || contra_bad || nskip_fails > 0 || interrupted)
        return 2;
    if (!opt->dry_run && (final_bad > 0 || final_unsup > 0)) return 2;
    if (nremain > 0 || g_contra_warn > 0) return 3;
    if (!opt->dry_run && (final_warn > 0 || final_manual > 0)) return 3;
    if (log_failed) return 1; /* deep21 P2-11 */
    return 0;
}

/* ---- pack（§8，真实实现）：把配置嵌入当前 APE 副本的 /zip。
 * 拷贝自身 → 已有 ccs-audit.conf 条目先 zip -d（幂等）→ zip -j 加入
 * → unzip -l 校验恰好一条。zip 工具经 eng_shell_argv 直传。
 * M6-A：嵌入前必做 schema 校验（schema_validate_file），失败时不触碰
 * 输出、不产出 artifact；--validate-only 只校验不打包（原生构建也可跑）。
 * 拷贝自身之后任一步失败都删掉输出，避免留下半成品 artifact。
 * M6-B2：同时嵌入 baked conf 沿 inherits 链的全部父模板
 * （/zip/profiles/<basename>.conf）与 fix_tier_defaults.conf
 * （/zip/fix_tier_defaults.conf），链上每个文件同样跑 schema 校验，
 * 任一失败即拒绝 bake；加载器在磁盘无对应文件时回落到 /zip 内嵌条目。 ---- */

/* M6-B2 pack 自包含：继承链 + 默认表嵌入集解析（validate-only 与
 * pack 共用；只用 cfg/schema/eng 接口，原生构建也可跑校验）。 */

struct pack_profile_def {
    char *name;
    char *inherits; /* NULL=无父（未写或 none） */
};

/* 去重字符串表。 */
static void pack_strlist_add(char ***listp, int *np, const char *s)
{
    for (int i = 0; i < *np; i++)
        if (strcmp((*listp)[i], s) == 0) return;
    *listp = xrealloc(*listp, (size_t)(*np + 1) * sizeof(char *));
    (*listp)[*np] = xstrdup(s);
    (*np)++;
}

static void pack_strlist_free(char **list, int n)
{
    if (!list) return;
    for (int i = 0; i < n; i++) free(list[i]);
    free(list);
}

static int pack_strlist_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], s) == 0) return 1;
    return 0;
}

/* 取 path 的目录部分（无 '/' 时为 "."），malloc'd。 */
static char *pack_dirname(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (!slash) return xstrdup(".");
    if (slash == path) return xstrdup("/");
    return xstrndup(path, (size_t)(slash - path));
}

/* 取 path 的 basename（最后一个 '/' 之后），指向 path 内部（不 malloc）。 */
static const char *pack_basename(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* 从当前 cfg store（刚经 schema_validate_file/cfg_load 载入的单个文件）
 * 收集 [profiles.<name>] 定义：名 + inherits（NULL=无父）。 */
static void pack_collect_defs(struct pack_profile_def **defs_out, int *n_out)
{
    struct pack_profile_def *defs = NULL;
    int n = 0;
    int nent = cfg_entry_count();
    for (int i = 0; i < nent; i++) {
        const char *section = cfg_entry_section(i);
        const char *key = cfg_entry_key(i);
        if (strncmp(section, "profiles.", 9) != 0) continue;
        const char *name = section + 9;
        if (!*name || strchr(name, '.')) continue;
        int idx = -1;
        for (int j = 0; j < n; j++)
            if (strcmp(defs[j].name, name) == 0) { idx = j; break; }
        if (idx < 0) {
            defs = xrealloc(defs, (size_t)(n + 1) * sizeof(struct pack_profile_def));
            idx = n++;
            defs[idx].name = xstrdup(name);
            defs[idx].inherits = NULL;
        }
        if (strcmp(key, "inherits") == 0) {
            const char *v = cfg_entry_value(i);
            if (v && strcmp(v, "none") != 0) {
                free(defs[idx].inherits);
                defs[idx].inherits = xstrdup(v);
            }
        }
    }
    *defs_out = defs;
    *n_out = n;
}

static void pack_free_defs(struct pack_profile_def *defs, int n)
{
    if (!defs) return;
    for (int i = 0; i < n; i++) { free(defs[i].name); free(defs[i].inherits); }
    free(defs);
}

static const char *pack_def_inherits(struct pack_profile_def *defs, int n, const char *name)
{
    for (int i = 0; i < n; i++)
        if (strcmp(defs[i].name, name) == 0) return defs[i].inherits;
    return NULL;
}

/* 在候选目录里找 <name>.conf（deep11 A-P1-3：删除 ./configs CWD
 * 回退——不可信目录 pack 时链模板曾可被 CWD 版本替换并烘焙抬升
 * 信任）：baked conf 所在目录的 profiles/ 子目录 → baked conf
 * 所在目录 → CCS_AUDIT_PROFILES_DIR（显式意图）。 */
static char *pack_find_profile_file(const char *name, const char *conf_dir)
{
    const char *env = getenv("CCS_AUDIT_PROFILES_DIR");
    char *cands[3];
    cands[0] = str_fmt("%s/profiles/%s.conf", conf_dir, name);
    cands[1] = str_fmt("%s/%s.conf", conf_dir, name);
    cands[2] = env && *env ? str_fmt("%s/%s.conf", env, name) : NULL;
    char *found = NULL;
    for (int i = 0; i < 3; i++) {
        if (!cands[i]) continue;
        if (eng_exists(cands[i])) { found = cands[i]; cands[i] = NULL; break; }
    }
    for (int i = 0; i < 3; i++) free(cands[i]);
    return found;
}

/* 找 fix_tier_defaults.conf：baked conf 所在目录 → 其父级 → env
 * 模板目录的父级（deep11 A-P1-3：无 CWD 回退）。 */
static char *pack_find_defaults_file(const char *conf_dir)
{
    const char *env = getenv("CCS_AUDIT_PROFILES_DIR");
    char *cands[3];
    cands[0] = str_fmt("%s/fix_tier_defaults.conf", conf_dir);
    cands[1] = str_fmt("%s/../fix_tier_defaults.conf", conf_dir);
    cands[2] = env && *env ? str_fmt("%s/../fix_tier_defaults.conf", env) : NULL;
    char *found = NULL;
    for (int i = 0; i < 3; i++) {
        if (!cands[i]) continue;
        if (eng_exists(cands[i])) { found = cands[i]; cands[i] = NULL; break; }
    }
    for (int i = 0; i < 3; i++) free(cands[i]);
    return found;
}

/* deep11 A-P2-9：文件内容指纹（FNV-1a 64 + 大小）。resolve 校验
 * 通过时记录，embed 拷贝后回读 staged 副本比对，校验-拷贝之间
 * 文件被替换（或符号链接指向变化）即拒绝。 */
static int pack_file_fingerprint(const char *path, unsigned long long *hash_out,
                                 long long *size_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    unsigned long long h = 1469598103934665603ULL;
    long long size = 0;
    unsigned char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        for (size_t i = 0; i < n; i++) { h ^= buf[i]; h *= 1099511628211ULL; }
        size += (long long)n;
    }
    int bad = ferror(f);
    fclose(f);
    if (bad) return -1;
    *hash_out = h;
    *size_out = size;
    return 0;
}

/* 零匹配回落画像名（与 profile.c 选择器回落目标同名，见
 * profile.c:1426 profile_find("generic")）：pack 嵌入集显式包含它，
 * 不只嵌 inherits 链父模板（P1-1，2026-12-05）。 */
#define PACK_FALLBACK_PROFILE "generic"

struct pack_embed_set {
    char **chain_files;   /* 链上父模板磁盘路径（不含 baked conf 本身） */
    int n_chain;
    char **chain_entries; /* 与 chain_files 一一对应的 zip 条目名（profiles/<basename>） */
    char *defaults_path;  /* 磁盘路径，NULL=未找到（M1：默认拒绝 bake，见 defaults_missing） */
    char *fallback_path;  /* 回落画像 generic.conf 的磁盘路径，NULL=未单独嵌入 */
    char *fallback_entry; /* 对应 zip 条目名（profiles/generic.conf），NULL=无回落 */
    int fallback_provided; /* generic 已由 baked conf 或某链上文件定义，无需单独嵌入 */
    /* M1（审查 §M1，2026-12-06 分片 D）：关键嵌入件缺失标记。缺任一
     * 即 fail-closed（除非 --allow-incomplete-artifact 显式放行）；
     * resolve 失败时仍保留，供调用方区分 INCOMPLETE 与 schema 失败。 */
    int defaults_missing; /* fix_tier_defaults.conf 未找到 */
    int fallback_missing; /* generic 未由 baked/链提供且磁盘上无 generic.conf */
    /* deep11 A-P2-9 内容指纹（resolve 成功时填，embed 时回读比对）。 */
    unsigned long long conf_fnv;
    long long conf_size;
    unsigned long long defaults_fnv;
    long long defaults_size;
    unsigned long long fallback_fnv;
    long long fallback_size;
    unsigned long long *chain_fnv;
    long long *chain_size;
};

static void pack_free_embed_set(struct pack_embed_set *set);

/* 解析并校验 pack 的完整嵌入集（M6-B2）：baked conf + 沿 inherits 链的
 * 全部父模板 + fix_tier_defaults.conf + 零匹配回落画像 generic.conf
 *（P1-1，2026-12-05：回落画像显式进嵌入集，不只嵌继承链父模板；
 * baked conf 或链上文件已定义 generic 时不重复嵌）。另校验
 * allowed_profiles 白名单与嵌入集一致（白名单声称的画像必须在嵌入
 * 集里有定义，否则拒绝 bake）。三段式：
 *  1. 发现：只解析（cfg_load）不做语义校验，沿 inherits 走完链，缺失
 *     父模板文件或成环即拒绝；
 *  2. 逐文件 schema 校验（未知键/未知 check id/类型/占位符/危险组合），
 *     任一失败进第 3 段；
 *  3. 合并复核：单文件校验看不到跨文件继承（链上父模板继承非出厂名
 *     的自定义父模板时，单文件校验会误判“父未知”），此时把默认表、
 *     链上文件、baked conf 按运行时层序一次读入同一 store 再校验；
 *     合并通过说明第 2 段失败纯属跨文件可见性问题，继续 bake；合并
 *     仍失败则拒绝。成功时填 set（调用方以 pack_free_embed_set 释放）。
 *  allow_incomplete：--allow-incomplete-artifact。缺默认表/回落画像时，
 *  为 0 即 fail-closed（rc=-1，set 上 defaults_missing/fallback_missing
 *  置位）；为 1 则警告后继续，标记同样置位供 validate-only 判 INCOMPLETE。 */
static int pack_resolve_embed_set(const char *conf, struct pack_embed_set *set,
                                  int allow_incomplete)
{
    memset(set, 0, sizeof(*set));
    char *conf_dir = pack_dirname(conf);
    struct pack_profile_def *defs = NULL;
    int ndefs = 0;
    char **queue = NULL;
    int nqueue = 0;
    char **allow = NULL; /* baked conf [core] allowed_profiles 的复制（P1-1 一致性校验用） */
    int nallow = 0;
    char *fb_file = NULL; /* 磁盘上找到的回落画像 generic.conf，移交 set 后置 NULL */
    int baked_has_generic = 0; /* baked conf 自身定义了 [profiles.generic] */
    int chain_has_generic = 0; /* 某链上文件定义了 [profiles.generic] */
    int rc = -1;
    /* ---- 第 1 段：发现链（纯解析） ---- */
    cfg_reset();
    if (cfg_load(conf) != 0) {
        fprintf_term_line(stderr, "pack：配置文件解析失败：%s\n", conf);
        goto out;
    }
    pack_collect_defs(&defs, &ndefs);
    /* P1-1：记下 baked conf 的 allowed_profiles（[core] 白名单），稍后
     * 校验“白名单声称的画像全部在嵌入集里”。必须在第一次 cfg_reset
     * 之前复制出来——后续链解析会反复 reset store。 */
    {
        int na = 0;
        char **al = cfg_get_list("core", "allowed_profiles", &na);
        if (al) {
            for (int i = 0; i < na; i++) pack_strlist_add(&allow, &nallow, al[i]);
            cfg_free_list(al, na);
        }
    }
    for (int i = 0; i < ndefs; i++)
        if (strcmp(defs[i].name, PACK_FALLBACK_PROFILE) == 0) { baked_has_generic = 1; break; }
    /* P1-1：回落画像 generic.conf。先于队列展开把它读入 defs：generic
     * 是继承树的根之一（inherits = none），链上画像把它当父名时视为
     * 已知，不再重复找文件；文件本身稍后经 fallback_path 单独嵌入。
     * baked conf 已定义 generic 时跳过本步（不重复提供）。 */
    if (!baked_has_generic) {
        fb_file = pack_find_profile_file(PACK_FALLBACK_PROFILE, conf_dir);
        if (fb_file) {
            cfg_reset();
            if (cfg_load(fb_file) != 0) {
                fprintf_term_line(stderr, "pack：回落画像解析失败：%s\n", fb_file);
                goto out;
            }
            struct pack_profile_def *fdefs = NULL;
            int nfdefs = 0;
            pack_collect_defs(&fdefs, &nfdefs);
            /* deep11 A-P1-2：回落文件只许定义 generic 本身。 */
            if (nfdefs != 1 || strcmp(fdefs[0].name, PACK_FALLBACK_PROFILE) != 0) {
                fprintf(stderr, "pack：回落画像文件 %s 须恰定义 [profiles.%s]，拒绝 bake\n",
                        fb_file, PACK_FALLBACK_PROFILE);
                pack_free_defs(fdefs, nfdefs);
                goto out;
            }
            for (int j = 0; j < nfdefs; j++) {
                int dup = 0;
                for (int k = 0; k < ndefs; k++)
                    if (strcmp(defs[k].name, fdefs[j].name) == 0) { dup = 1; break; }
                if (dup) continue;
                defs = xrealloc(defs, (size_t)(ndefs + 1) * sizeof(struct pack_profile_def));
                defs[ndefs].name = xstrdup(fdefs[j].name);
                defs[ndefs].inherits = fdefs[j].inherits ? xstrdup(fdefs[j].inherits) : NULL;
                ndefs++;
            }
            pack_free_defs(fdefs, nfdefs);
        }
    }
    /* 待解析队列：baked conf 内定义的全部 profile 名；沿 inherits 展开，
     * 未在已收集定义中出现的父名须在磁盘上找到对应模板文件（否则拒绝）。
     * 链上文件内定义的其他 profile（如同文件多画像）也入队一并展开，
     * 以免运行时加载整文件时遇未知父。 */
    for (int i = 0; i < ndefs; i++) pack_strlist_add(&queue, &nqueue, defs[i].name);
    for (int qi = 0; qi < nqueue; qi++) {
        /* 从 queue[qi] 沿单继承链走到根；seen 防环。defs 数组重分配只
         * 移动结构体本身，name/inherits 串指针不受影响，cur/parent 在
         * 本轮内持续有效。 */
        char **seen = NULL;
        int nseen = 0;
        const char *cur = queue[qi];
        pack_strlist_add(&seen, &nseen, cur);
        while (1) {
            const char *parent = pack_def_inherits(defs, ndefs, cur);
            if (!parent) break;
            if (pack_strlist_has(seen, nseen, parent)) {
                fprintf_term_line(stderr, "pack：继承成环：%s -> %s，拒绝 bake\n", cur, parent);
                pack_strlist_free(seen, nseen);
                goto out;
            }
            pack_strlist_add(&seen, &nseen, parent);
            int known = 0;
            for (int j = 0; j < ndefs; j++)
                if (strcmp(defs[j].name, parent) == 0) { known = 1; break; }
            if (known) { cur = parent; continue; }
            char *file = pack_find_profile_file(parent, conf_dir);
            if (!file) {
                fprintf_term_line(stderr, "pack：父 profile %s 未找到对应的模板文件"
                                "（%s/profiles/%s.conf 与 %s/%s.conf 均不存在），"
                                "拒绝 bake\n", parent, conf_dir, parent, conf_dir, parent);
                pack_strlist_free(seen, nseen);
                goto out;
            }
            if (set->n_chain >= 32) {
                fprintf_term(stderr, "pack：继承链父模板过多（>32），拒绝 bake\n");
                free(file);
                pack_strlist_free(seen, nseen);
                goto out;
            }
            cfg_reset();
            if (cfg_load(file) != 0) {
                fprintf_term_line(stderr, "pack：链上父模板解析失败：%s\n", file);
                free(file);
                pack_strlist_free(seen, nseen);
                goto out;
            }
            /* 解析后 cfg store 即该文件：收集其定义并入全集。 */
            struct pack_profile_def *fdefs = NULL;
            int nfdefs = 0;
            pack_collect_defs(&fdefs, &nfdefs);
            /* deep11 A-P1-2：链上文件只许定义其文件名对应的父画像；
             * 另定义子画像段曾可在运行时 zip 回落时覆盖 baked 定义。 */
            if (nfdefs != 1 || strcmp(fdefs[0].name, parent) != 0) {
                fprintf(stderr, "pack：链上父模板 %s 须恰定义 [profiles.%s]"
                                "（一文件一画像），拒绝 bake\n", file, parent);
                pack_free_defs(fdefs, nfdefs);
                free(file);
                pack_strlist_free(seen, nseen);
                goto out;
            }
            for (int j = 0; j < nfdefs; j++) {
                /* P1-1：链上文件若定义了 generic，回落画像已有提供者，
                 * 不再单独嵌入 generic.conf（避免同一画像两份定义）。 */
                if (strcmp(fdefs[j].name, PACK_FALLBACK_PROFILE) == 0) chain_has_generic = 1;
                int dup = 0;
                for (int k = 0; k < ndefs; k++)
                    if (strcmp(defs[k].name, fdefs[j].name) == 0) { dup = 1; break; }
                if (dup) continue;
                defs = xrealloc(defs, (size_t)(ndefs + 1) * sizeof(struct pack_profile_def));
                defs[ndefs].name = xstrdup(fdefs[j].name);
                defs[ndefs].inherits = fdefs[j].inherits ? xstrdup(fdefs[j].inherits) : NULL;
                ndefs++;
                pack_strlist_add(&queue, &nqueue, fdefs[j].name);
            }
            pack_free_defs(fdefs, nfdefs);
            set->chain_files = xrealloc(set->chain_files, (size_t)(set->n_chain + 1) * sizeof(char *));
            set->chain_entries = xrealloc(set->chain_entries, (size_t)(set->n_chain + 1) * sizeof(char *));
            set->chain_files[set->n_chain] = file;
            set->chain_entries[set->n_chain] = str_fmt("profiles/%s", pack_basename(file));
            set->n_chain++;
            cur = parent;
        }
        pack_strlist_free(seen, nseen);
    }
    pack_strlist_free(queue, nqueue);
    queue = NULL;
    nqueue = 0;
    /* M1（审查 §M1，2026-12-06 分片 D）：默认表缺失即 fail-closed，
     * 不再只警告。--allow-incomplete-artifact 显式放行时才继续，
     * 仍打印警告（产物不完整，靶机行为与完整 artifact 不同）。
     * 此处只记标记、不直接拒绝：真正的拒绝在下面的 allowed 一致性
     * 校验之后统一做——白名单声称 generic 但文件缺失时，P1-1 的
     * allowed 报错更具体，应优先；且两件同缺时应一次列全。 */
    {
        char *dflt = pack_find_defaults_file(conf_dir);
        if (dflt) set->defaults_path = dflt;
        else {
            set->defaults_missing = 1;
            if (!allow_incomplete) {
                fprintf_term(stderr, "pack：未找到 fix_tier_defaults.conf（关键嵌入件，缺省拒绝 bake）\n");
            } else {
                fprintf_term(stderr, "pack：警告：未找到 fix_tier_defaults.conf，未嵌入默认表；"
                                "已用 --allow-incomplete-artifact 显式放行不完整 artifact，"
                                "靶机上无档位表时 fix_tier_evaluate 按 fail-closed 缺省求值"
                                "（未声明项 fix_enabled=0）\n");
            }
        }
    }
    /* P1-1：回落画像落盘。generic 未由 baked conf/链上文件提供、且磁盘
     * 上找到了 generic.conf 时，单独嵌入为 profiles/generic.conf；
     * M1：找不到即 fail-closed（默认拒绝 bake），--allow-incomplete-artifact
     * 显式放行时才继续并警告——真正卡住的除了下面的 allowed 一致
     * 性校验（白名单声称包含 generic 时缺文件即拒绝 bake，保留），
     * 还有本处的“白名单没声称、文件也不存在”的默认缺件路径。 */
    if (!baked_has_generic && !chain_has_generic) {
        if (fb_file) {
            set->fallback_path = fb_file;
            set->fallback_entry = str_fmt("profiles/%s", pack_basename(fb_file));
            fb_file = NULL;
        } else {
            set->fallback_missing = 1;
            if (!allow_incomplete) {
                fprintf_term_line(stderr, "pack：未找到零匹配回落画像 %s.conf（关键嵌入件，缺省拒绝 bake）\n",
                        PACK_FALLBACK_PROFILE);
            } else {
                fprintf_term_line(stderr, "pack：警告：未找到零匹配回落画像 %s.conf，未嵌入；"
                                "已用 --allow-incomplete-artifact 显式放行不完整 artifact，"
                                "零匹配时将回落为“无 profile”\n", PACK_FALLBACK_PROFILE);
            }
        }
    } else {
        set->fallback_provided = 1;
    }
    /* P1-1：allowed_profiles 与实际嵌入集一致性。白名单是 baked conf
     * 对外声称的可选画像集；任一白名单名在嵌入集（baked conf 定义 +
     * 链上文件定义 + 回落画像定义）里找不到，即“声称包含、实际没
     * 有”，拒绝 bake。白名单为空/未写时不校验（不限制）。 */
    for (int i = 0; i < nallow; i++) {
        int found = 0;
        for (int j = 0; j < ndefs; j++)
            if (strcmp(defs[j].name, allow[i]) == 0) { found = 1; break; }
        if (!found) {
            /* M1：--allow-incomplete-artifact 下，因关键嵌入件缺失
             *（回落画像 generic.conf 不存在）导致的白名单缺口不拒绝——
             * 缺件本身已由 M1 统一口径处理（警告 + INCOMPLETE 标记），
             * 此处再拒会让放行旗标在白名单声称 generic 时永远无法产出
             *  artifact；只对“从未存在过”的画像（如 ghost）保持拒绝。 */
            if (allow_incomplete && set->fallback_missing &&
                strcmp(allow[i], PACK_FALLBACK_PROFILE) == 0) {
                fprintf_term_line(stderr, "pack：警告：allowed_profiles 声称包含画像 %s，"
                                "但回落画像文件缺失；已用 --allow-incomplete-artifact "
                                "显式放行不完整 artifact（零匹配时无该画像）\n", allow[i]);
                continue;
            }
            fprintf_term_line(stderr, "pack：allowed_profiles 声称包含画像 %s，但嵌入集里"
                            "没有它的定义（baked 配置/继承链/回落画像均未提供），拒绝 bake\n",
                    allow[i]);
            goto out;
        }
    }
    /* M1：缺关键嵌入件且无显式放行时 fail-closed（统一拒绝点）。
     * 放在 allowed 一致性校验之后：白名单声称 generic 但文件缺失时
     * P1-1 的 allowed 报错已优先；此处一次列出全部缺件。 */
    if ((set->defaults_missing || set->fallback_missing) && !allow_incomplete) {
        fprintf_term_line(stderr, "pack：缺关键嵌入件（%s%s%s），拒绝 bake："
                        "缺省 fail-closed，如确需不完整 artifact，请显式加 --allow-incomplete-artifact\n",
                set->defaults_missing ? "fix_tier_defaults.conf" : "",
                (set->defaults_missing && set->fallback_missing) ? "、" : "",
                set->fallback_missing ? "profiles/generic.conf" : "");
        goto out;
    }
    /* M6-C：链上父模板 profiles-only 强制校验（见 schema_validate_profiles_only）。
     * 落在第 2 段之前：逐文件/合并复核都不能绕过——合并校验只复核 schema
     * 语义，不管段归属；且 /zip 回落加载发生在 baked 层之后，父模板内
     * 的非 profiles 段会覆盖 baked 同名键。任一链文件失败即整体拒绝。 */
    for (int i = 0; i < set->n_chain; i++)
        if (schema_validate_profiles_only(set->chain_files[i]) != 0) {
            fprintf_term_line(stderr, "pack：链上父模板含非 profiles 段：%s，拒绝 bake\n",
                    set->chain_files[i]);
            goto out;
        }
    /* P1-1：回落画像同样强制 profiles-only（与链上父模板同口径；
     * /zip 回落加载在 baked 层之后，非 profiles 段会覆盖 baked 键）。 */
    if (set->fallback_path && schema_validate_profiles_only(set->fallback_path) != 0) {
        fprintf_term_line(stderr, "pack：回落画像含非 profiles 段：%s，拒绝 bake\n",
                set->fallback_path);
        goto out;
    }
    /* ---- 第 2 段：逐文件 schema 校验 ---- */
    {
        int bad = 0;
        if (schema_validate_file(conf) != 0) bad = 1;
        for (int i = 0; i < set->n_chain && !bad; i++)
            if (schema_validate_file(set->chain_files[i]) != 0) {
                fprintf_term_line(stderr, "pack：链上父模板 schema 校验失败：%s\n", set->chain_files[i]);
                bad = 1;
            }
        if (!bad && set->fallback_path && schema_validate_file(set->fallback_path) != 0) {
            fprintf_term_line(stderr, "pack：回落画像 schema 校验失败：%s\n", set->fallback_path);
            bad = 1;
        }
        if (!bad && set->defaults_path && schema_validate_file(set->defaults_path) != 0) {
            fprintf_term_line(stderr, "pack：fix_tier_defaults.conf schema 校验失败：%s\n", set->defaults_path);
            bad = 1;
        }
        if (!bad) { rc = 0; goto out; }
        /* ---- 第 3 段：合并复核（仅当逐文件校验失败时） ---- */
        fprintf_term(stderr, "pack：逐文件校验未通过，改用合并校验复核（跨文件继承可见性）\n");
        /* 疑似 8（deep9，动态确认）：合并复核此前忽略全部 cfg_load
         * 返回值——畸形 fix_tier_defaults.conf（有效前缀 + 坏行）的
         * 部分条目进 store 后合并校验照样通过，截断配置被烘焙。
         * 任一文件解析失败即拒绝，合并校验只处理跨文件可见性，
         * 不赦免语法错误。 */
        cfg_reset();
        /* P2-24：合并校验必须检查 cfg_load 返回值——任一文件解析
         * 失败即拒绝，不得用截断配置通过 schema 校验后 bake。 */
        int load_bad = 0;
        /* deep11 A-P1-2：合并复核按运行时真实层序——默认表（最低）
         * → baked conf → zip 回落链/回落画像（后写胜）。旧序 baked
         * 最后，链上坏值被 baked 同名键掩盖过检、运行时却生效。 */
        if (set->defaults_path && cfg_load(set->defaults_path) != 0) load_bad = 1;
        if (!load_bad && cfg_load(conf) != 0) load_bad = 1;
        for (int i = 0; i < set->n_chain && !load_bad; i++)
            if (cfg_load(set->chain_files[i]) != 0) load_bad = 1;
        if (!load_bad && set->fallback_path && cfg_load(set->fallback_path) != 0) load_bad = 1;
        if (load_bad) {
            fprintf_term(stderr, "pack：合并校验时配置文件解析失败，拒绝 bake\n");
            goto out;
        }
        char *label = str_fmt("pack-merged:%s", conf);
        int mrc = schema_validate_loaded(label);
        free(label);
        if (mrc == 0) {
            printf("pack：合并校验通过（逐文件失败属跨文件继承可见性问题），继续 bake\n");
            rc = 0;
        } else {
            fprintf_term(stderr, "pack：合并校验仍失败，拒绝 bake\n");
        }
    }
out:
    if (rc == 0) {
        /* deep11 A-P2-9：记录校验时内容指纹，embed 回读比对。 */
        int fp_bad = pack_file_fingerprint(conf, &set->conf_fnv, &set->conf_size) != 0;
        if (!fp_bad && set->defaults_path)
            fp_bad = pack_file_fingerprint(set->defaults_path,
                                           &set->defaults_fnv, &set->defaults_size) != 0;
        if (!fp_bad && set->fallback_path)
            fp_bad = pack_file_fingerprint(set->fallback_path,
                                           &set->fallback_fnv, &set->fallback_size) != 0;
        if (!fp_bad && set->n_chain > 0) {
            set->chain_fnv = xmalloc((size_t)set->n_chain * sizeof(unsigned long long));
            set->chain_size = xmalloc((size_t)set->n_chain * sizeof(long long));
            for (int i = 0; i < set->n_chain && !fp_bad; i++)
                fp_bad = pack_file_fingerprint(set->chain_files[i],
                                               &set->chain_fnv[i], &set->chain_size[i]) != 0;
        }
        if (fp_bad) {
            fprintf(stderr, "pack：读取嵌入集文件失败（指纹），拒绝 bake\n");
            rc = -1;
        }
    }
    pack_strlist_free(queue, nqueue);
    pack_strlist_free(allow, nallow);
    free(fb_file);
    pack_free_defs(defs, ndefs);
    free(conf_dir);
    if (rc != 0) {
        /* M1：失败时仍保留缺件标记，供调用方区分“缺关键嵌入件”
         *（INCOMPLETE）与 schema 校验失败。 */
        int dm = set->defaults_missing;
        int fm = set->fallback_missing;
        pack_free_embed_set(set);
        set->defaults_missing = dm;
        set->fallback_missing = fm;
    }
    return rc;
}

static void pack_free_embed_set(struct pack_embed_set *set)
{
    if (!set) return;
    pack_strlist_free(set->chain_files, set->n_chain);
    pack_strlist_free(set->chain_entries, set->n_chain);
    free(set->defaults_path);
    free(set->fallback_path);
    free(set->fallback_entry);
    free(set->chain_fnv);
    free(set->chain_size);
    memset(set, 0, sizeof(*set));
}

/* zip 条目精确计数（Medium-3 修复）：zipinfo -1 逐行列出完整条目名，
 * 与 needle 做整行精确比较；不再解析人类可读的 unzip -l 表格文本
 *（旧实现用 strstr 计数，会把 profiles/ccs-audit.conf、xccs-audit.conf、
 * backup/ccs-audit.conf 都算进 ccs-audit.conf）。
 * 返回条目数；zipinfo 不可用/失败时返回 -1（fail-closed，调用方按失败
 * 处理，绝不静默退回 substring 方案）。非 static，供自检直接断言；
 * 定义在 __COSMOPOLITAN__ guard 之外，原生构建也可链接调用。 */
/* C-P2-6：zip 条目名归一化（./x、x/../y 别名路径）。按 / 切分
 * 处理 . 与 ..；.. 逃逸根时保留 ../ 前缀（不与内嵌类混同）。
 * 返回 malloc 串。非 static 供自检断言。 */
char *ccs_zip_entry_normalize(const char *name)
{
    if (!name) return xstrdup("");
    char *copy = xstrdup(name);
    /* deep39 B-P2: backslash entries normalize like slash
     * (sub\scenario.txt cannot evade unknown detection) */
    for (char *q = copy; *q; q++)
        if (*q == '\\') *q = '/';
    char **parts = NULL;
    int np = 0, cap = 0, escape = 0;
    char *save = NULL;
    for (char *tk = strtok_r(copy, "/", &save); tk;
         tk = strtok_r(NULL, "/", &save)) {
        if (strcmp(tk, ".") == 0) continue;
        if (strcmp(tk, "..") == 0) {
            if (np > 0) { free(parts[--np]); }
            else escape++;
            continue;
        }
        if (np == cap) {
            cap = cap ? cap * 2 : 8;
            parts = xrealloc(parts, (size_t)cap * sizeof(char *));
        }
        parts[np++] = xstrdup(tk);
    }
    free(copy);
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < escape; i++) sb_add(&sb, "../");
    for (int i = 0; i < np; i++) {
        if (i) sb_add(&sb, "/");
        sb_add(&sb, parts[i]);
        free(parts[i]);
    }
    free(parts);
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}
int count_zip_entries(const char *zip_path, const char *needle)
{
    if (!zip_path || !needle || !*needle) return -1;
    const char *av[] = { "zipinfo", "-1", zip_path, NULL };
    EngResult r = eng_shell_argv(av);
    if (r.rc != 0 || r.truncated || !r.out) { eng_result_free(&r); return -1; }
    int cnt = 0;
    char *needle_n = ccs_zip_entry_normalize(needle);
    const char *p = r.out;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len && p[len - 1] == '\r') len--;
        char *entry = xstrndup(p, len);
        char *entry_n = ccs_zip_entry_normalize(entry);
        if (strcmp(entry_n, needle_n) == 0) cnt++;
        free(entry);
        free(entry_n);
        if (!eol) break;
        p = eol + 1;
    }
    free(needle_n);
    eng_result_free(&r);
    return cnt;
}

/* deep11 A-P2-9：清陈旧内嵌条目。以带 marker 的 baked artifact
 * 为母本 pack 且不加 --bake-marker 时，旧 ccs-audit.cp 与旧
 * profiles 模板曾残留，产物仍呈 bake_marker present / 旧画像
 * 可回落。keep 为本次将嵌入的条目名集；内嵌类条目（ccs-audit.conf、
 * ccs-audit.cp、fix_tier_defaults.conf、profiles/<单名>.conf）不在
 * keep 内即 zip -d 删除。条目名含 zip 通配字符时拒绝（zip -d 按
 * 模式匹配，通配名可能误删）。非 static 供自检断言。0=成功。 */
/* deep48 B-P1-4: single sensitive-entry table,
 * parity-locked with tools/cp-manifest-json.py
 * _looks_embedded, collector mixed scan and
 * .gitignore/.dockerignore (az parity test).
 * norm_lc is normalized lowercase entry path. */
int ccs_pack_entry_suspicious(const char *norm_lc, int embedded)
{
    static const char *const EXTS[] = {
        ".tar.gz", ".tgz", ".zip", ".inf", ".xml", ".env",
        ".exe", ".msi", ".yaml", ".yml", ".toml", ".ini",
        ".ps1", ".sh", ".bat", ".cmd", ".dll", ".so",
        ".deb", ".rpm", ".7z", ".rar", ".iso", ".img",
        ".key", ".pem", ".partial", ".bak", ".orig",
        ".p12", ".pfx", ".kdbx", ".log", ".json", ".txt",
        ".md", ".crt", ".der", ".htpasswd", ".jks",
        ".keystore", ".p8", ".ovpn", ".sqlite", ".db",
        ".sqlite3", ".gpg", ".asc", ".ppk", ".keytab",
        ".cer", ".p7b", ".dump",
        /* exec/config carriers (APE entries carry none
         * of these: verified .amd64/.arm64/.cosmo/
         * .conf/.cp/no-ext only) */
        ".com", ".scr", ".vbs", ".js", ".wsf", ".hta",
        ".cpl", ".ocx", ".efi",
        ".run", ".appimage", ".pkg", ".dmg", ".cab",
        ".bz2", ".xz", ".zst",
        ".properties", ".reg", ".pol", ".lnk", ".jar",
        ".vhd", ".vhdx", ".ova", ".psm1", ".psd1",
        /* deep49 B-P2-6 carriers */
        ".elf", ".ko", ".o", ".a", ".dylib", ".wasm",
        ".py", ".apk", ".class", ".pyc", ".sys", ".drv",
        ".bin", ".tar", ".gz", ".bundle",
        /* deep50 B-P2-5 carriers */
        ".msix", ".appx", ".appxbundle", ".nupkg", ".whl", ".msu", ".msp", ".jse", ".vbe", ".scf", ".url", ".msc", ".mof", ".sct", ".crx", ".xpi", ".vsix", ".mobileconfig", ".plist",
        /* deep52 B-P2-3 parity carriers */
        ".cfg", ".sql", ".service", ".timer", ".socket", ".desktop", ".rules", ".cnf", ".old", ".save", ".dpkg-old", ".ucf-old", ".rpmnew", ".swp", ".pdf", ".docx", ".xlsx", ".eml", ".pst", ".pcap", ".har", ".dmp", ".core", ".vdi", ".qcow2", ".vmdk", ".csr", ".crl", NULL
    };
    static const char *const BARE[] = {
        "scenario.txt", "scenario.ini", "vm-test-collect.sh",
        "vm-test-collect.ps1", ".env", ".netrc",
        ".git-credentials", "authorized_keys", "secrets.txt",
        "secrets", ".aws", ".gnupg", "shadow", "passwd",
        "token", "secret", "api_token", "scenario", "readme",
        ".envrc", "gshadow", "htpasswd", "private.key", NULL
    };
    static const char *const PREFIX[] = {
        "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
        "credentials", ".env.", NULL
    };
    /* deep49 B-P2-6: NTFS ADS (x.txt:stream) and
     * trailing dot/space aliases (scenario.txt. /
     * shadow.) normalize before table lookup;
     * profiles/ directory entries match manifest */
    if (!norm_lc || strlen(norm_lc) >= 1024) return 1;
    char norm_buf[1024];
    snprintf(norm_buf, sizeof(norm_buf), "%s", norm_lc);
    if (strchr(norm_buf, ':')) return 1;
    {
        size_t nl2 = strlen(norm_buf);
        while (nl2 > 0 && (norm_buf[nl2 - 1] == '.' ||
                           norm_buf[nl2 - 1] == ' '))
            norm_buf[--nl2] = '\0';
        /* per-component trailing dot/space */
        for (char *q = norm_buf; *q; q++)
            if (*q == '/' && q > norm_buf &&
                (q[-1] == '.' || q[-1] == ' '))
                return 1;
    }
    norm_lc = norm_buf;
    if (!embedded &&
        (strcmp(norm_lc, "profiles") == 0 ||
         strncmp(norm_lc, "profiles/", 9) == 0 ||
         strstr(norm_lc, "/profiles/") != NULL ||
         (strlen(norm_lc) > 9 &&
          strcmp(norm_lc + strlen(norm_lc) - 9,
                 "/profiles") == 0)))
        return 1;
    const char *base = strrchr(norm_lc, '/');
    base = base ? base + 1 : norm_lc;
    size_t blen = strlen(base);
    size_t nlen = strlen(norm_lc);
    if (strstr(norm_lc, "vm-test-report-")) return 1;
    if (strstr(norm_lc, "ccs-audit-out")) return 1;
    for (int i = 0; BARE[i]; i++)
        if (strcmp(base, BARE[i]) == 0) return 1;
    for (int i = 0; PREFIX[i]; i++)
        if (strncmp(base, PREFIX[i], strlen(PREFIX[i])) == 0)
            return 1;
    if (blen > 1 && base[blen - 1] == '~') return 1;
    for (int i = 0; EXTS[i]; i++) {
        size_t el = strlen(EXTS[i]);
        if (blen >= el && strcmp(base + blen - el, EXTS[i]) == 0)
            return 1;
    }
    if (strncmp(base, "manifest", 8) == 0 && blen > 5 &&
        strcmp(base + blen - 5, ".json") == 0)
        return 1;
    if (!embedded &&
        (strncmp(norm_lc, "profiles/", 9) == 0 ||
         strstr(norm_lc, "/profiles/") != NULL ||
         (nlen > 5 && strcmp(norm_lc + nlen - 5, ".conf") == 0) ||
         strncmp(base, "ccs-audit.", 10) == 0 ||
         strncmp(base, "fix_tier", 8) == 0))
        return 1;
    return 0;
}
int pack_purge_stale_entries(const char *zip_path, const char *const *keep, int nkeep)
{
    const char *av[] = { "zipinfo", "-1", zip_path, NULL };
    EngResult r = eng_shell_argv(av);
    if (r.rc != 0 || r.truncated || !r.out) { eng_result_free(&r); return -1; }
    char *copy = xstrdup(r.out);
    eng_result_free(&r);
    int rc = 0;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line && rc == 0;
         line = strtok_r(NULL, "\n", &save)) {
        size_t len = strlen(line);
        if (len && line[len - 1] == '\r') line[--len] = '\0';
        /* deep41 B-P2: control chars in entry names refuse
         * cleanup fail-closed (zipinfo line format cannot
         * represent newline names; tab/other controls here) */
        for (size_t ci = 0; ci < len; ci++) {
            unsigned char cc = (unsigned char)line[ci];
            if (cc < 32 || cc == 127) {
                fprintf(stderr, "pack: zip entry name contains "
                                "control characters, refusing\n");
                rc = -1;
                break;
            }
        }
        if (rc != 0) break;
        /* C-P2-6：别名路径（./profiles/x.conf、x/../profiles/x.conf）
         * 按归一化名判定内嵌类；删除仍用原名。 */
        char *norm = ccs_zip_entry_normalize(line);
        /* deep39 B-P2: unknown detection case-insensitive
         * (SCENARIO.TXT / bundle.ZIP / PROFILES/X.CONF);
         * embedded whitelist stays exact canonical */
        char *norm_lc = xstrdup(norm);
        for (char *q = norm_lc; *q; q++)
            *q = (char)tolower((unsigned char)*q);
        size_t nlen = strlen(norm_lc);
        int embedded = strcmp(norm, "ccs-audit.conf") == 0 ||
                       strcmp(norm, "ccs-audit.cp") == 0 ||
                       strcmp(norm, "fix_tier_defaults.conf") == 0 ||
                       (strncmp(norm, "profiles/", 9) == 0 &&
                        strchr(norm + 9, '/') == NULL &&
                        nlen > 14 && strcmp(norm + nlen - 5, ".conf") == 0);
        /* deep38 B-P2-9：未知内嵌条目（scenario/报告包/
         * tarball/collector/manifest/.env、profiles 深层、
         * 根级 .conf、ccs-audit. 前缀/fix_tier 前缀非白名单）
         * 一律删除，不因 keep 名单保留——场景与报告绝不
         * 进 artifact。APE 运行时条目不在此列。 */
        int suspicious = ccs_pack_entry_suspicious(norm_lc,
                                                   embedded);
        if (!embedded && !suspicious) { free(norm); free(norm_lc); continue; }
        int kept = 0;
        for (int i = 0; i < nkeep; i++) {
            char *kn = ccs_zip_entry_normalize(keep[i]);
            if (strcmp(kn, norm) == 0 && strcmp(keep[i], line) == 0) kept = 1;
            free(kn);
        }
        free(norm);
        free(norm_lc);
        if (kept && !suspicious) continue;
        if (strpbrk(line, "*?[") != NULL) {
            fprintf(stderr, "pack：内嵌条目名含通配字符，拒绝清理：%s\n", line);
            rc = -1;
            break;
        }
        /* zip -d pattern: backslash must be escaped to
         * match a literal backslash entry name */
        char *pat = xmalloc(strlen(line) * 2 + 1);
        char *pp = pat;
        for (const char *q = line; *q; q++) {
            if (*q == '\\') *pp++ = '\\';
            *pp++ = *q;
        }
        *pp = '\0';
        const char *dv[] = { "zip", "-d", zip_path, pat, NULL };
        EngResult dr = eng_shell_argv(dv);
        int ok = dr.rc == 0;
        eng_result_free(&dr);
        free(pat);
        if (!ok) {
            fprintf(stderr, "pack：删除陈旧内嵌条目 %s 失败\n", line);
            rc = -1;
        }
    }
    free(copy);
    return rc;
}

/* deep11 A-P2-9：两路径是否同一文件（dev+ino；任一不存在为否）。 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((unused))
#endif
static int pack_same_file(const char *a, const char *b)
{
    struct stat sa, sb;
    if (!a || !b) return 0;
    if (stat(a, &sa) != 0 || stat(b, &sb) != 0) return 0;
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

/* ---- H1 pack 输出安全（审查 §H1，2026-12-06 分片 D） ----
 * 与 count_zip_entries 同口径：非 static，供自检直接断言；定义在
 * __COSMOPOLITAN__ guard 之外，原生构建也可链接调用（cmd_pack 的
 * 完整打包分支仍只在 APE 内，但检查本身是平台无关的纯函数）。
 * 思路复用 forensics 的 nofollow 输出（forensics.c fr_open_output_nofollow）
 * 与 scan 输出目录信任检查（ensure_out_dir）：先验父目录与目标，
 * 再写父目录内 mkstemp 临时文件，写完校验后 rename 到目标。 */

/* M1：把缺件情况以 INCOMPLETE 标到 stderr（validate-only 用）。
 * set 上任一 missing 标记置位时调用；不置位时不调用。 */
static void pack_print_incomplete(const struct pack_embed_set *set)
{
    fprintf_term_line(stderr, "pack：校验未通过：INCOMPLETE（缺关键嵌入件：%s%s%s；"
                    "默认 fail-closed，如确需不完整 artifact 请用 pack --allow-incomplete-artifact 产出，"
                    "validate-only 仍判为不完整）\n",
            set->defaults_missing ? "fix_tier_defaults.conf" : "",
            (set->defaults_missing && set->fallback_missing) ? "、" : "",
            set->fallback_missing ? "profiles/generic.conf" : "");
}

/* D4-P1-12：gid 是否为当前用户的私有组——组员表（gr_mem）中除当前用户
 * 外无人，且 passwd 中以该 gid 为主组的用户只有当前用户一人。任一查询
 * 失败即判为非私有（fail-closed：0770 不放行，只是不便，不失守）。
 * D5-P1-6：本函数只用 POSIX passwd/group 接口（pwd.h/grp.h 在 main.c
 * 顶部只在 #ifndef _WIN32 时才引入；MinGW 不提供这两个头），定义本身
 * 须以 #ifndef _WIN32 包裹——Windows 分支根本用不到它，调用点
 * （pack_check_out_parent_trusted 内）已在 #ifndef _WIN32 分支内。
 * 无守卫时 MinGW 构建在 src/main.o 报 struct passwd/struct group 未定
 * 义硬错误，CI windows job 无法通过。 */
#ifndef _WIN32
static int pack_gid_is_private(gid_t gid)
{
    struct passwd *pw = getpwuid(geteuid());
    if (!pw || !pw->pw_name) return 0;
    const char *me = pw->pw_name;
    struct group *gr = getgrgid(gid);
    if (!gr) return 0;
    for (char **m = gr->gr_mem; m && *m; m++) {
        if (strcmp(*m, me) != 0) return 0;
    }
    int nprimary = 0;
    struct passwd *e;
    setpwent();
    while ((e = getpwent()) != NULL) {
        if (e->pw_gid == gid) {
            nprimary++;
            if (strcmp(e->pw_name, me) != 0) { endpwent(); return 0; }
        }
    }
    endpwent();
    return nprimary == 1;
}
#endif /* _WIN32 */ /* D5-P1-6：POSIX-only，见函数头注释 */

/* H1：输出父目录信任检查，与 scan 输出目录 ensure_out_dir() 同口径：
 * 真目录（lstat 下非符号链接）、属主为当前用户、非组/他人可写。
 * D4-P1-12 放宽：0770 单用户目录放行——仅组可写、他人零权限、且组为
 * 当前用户私有组（pack_gid_is_private）；0775/0707/1777（/tmp）与组
 * 共享目录仍拒绝，符号链接拒绝保留。
 * D4-P2-13：父路径中间分量逐段 openat 复验（只验末级会漏预置链接）。
 * 父目录不存在时拒绝，不自动创建（输出父目录须由调用方事先建好且可信；
 * 原行为里 cp 到不存在的父目录本就会失败，此处只是把失败提前并给明原因）。
 * 返回 0=可信，-1=拒绝（已向 stderr 说明）。 */
int pack_check_out_parent_trusted(const char *outp)
{
    char *parent = pack_dirname(outp);
    int rc = -1;
    if (!parent) {
        fprintf_term_line(stderr, "pack：拒绝写入输出 %s：无法确定父目录\n", outp ? outp : "(null)");
        return -1;
    }
#ifndef _WIN32
    struct stat st;
    if (lstat(parent, &st) != 0) {
        fprintf_term_line(stderr, "pack：拒绝写入输出 %s：父目录 %s 不存在或不可访问\n", outp, parent);
        goto done;
    }
    /* D4-P2-13：父路径中间分量逐段 openat 复验。 */
    if (!path_components_nofollow_ok(parent)) {
        fprintf_term_line(stderr, "pack：拒绝写入输出 %s：父路径 %s 中间分量存在符号链接、"
                        "不存在或不是目录\n", outp, parent);
        goto done;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
        fprintf_term_line(stderr, "pack：拒绝写入输出 %s：父目录 %s 须为属主是当前用户、非符号链接的目录\n",
                outp, parent);
        goto done;
    }
    int mode_ok = (st.st_mode & 022) == 0;
    if (!mode_ok) {
        /* D4-P1-12：0770 单用户目录放行——仅组可写、他人零权限、组为
         * 当前用户私有组；/tmp（1777，他人可写）与组共享目录仍拒绝。 */
        mode_ok = (st.st_mode & 007) == 0 && (st.st_mode & 020) != 0 &&
                  pack_gid_is_private(st.st_gid);
    }
    if (!mode_ok) {
        fprintf_term_line(stderr, "pack：拒绝写入输出 %s：父目录 %s 模式 %03o 不可信：须为非组/他人可写"
                        "（或 0770 单用户目录）；可用 chmod 755 %s 修复，或改用可信父目录\n",
                outp, parent, st.st_mode & 0777, parent);
        goto done;
    }
    rc = 0;
#else
    /* Windows：父目录不得是重解析点（符号链接/junction）；ACL 级校验
     *（他人可写）需随 Windows 真机验收补充，与 ensure_out_dir 同口径。 */
    DWORD attr = GetFileAttributesA(parent);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY) ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fprintf_term_line(stderr, "pack：拒绝写入输出 %s：父目录 %s 不是可信目录（不存在、非目录或是符号链接/junction）\n",
                outp, parent);
        goto done;
    }
    rc = 0;
#endif
done:
    free(parent);
    return rc;
}

/* H1：输出目标 lstat 检查（rename 前后各做一次，防 TOCTOU 预置）。
 * 符号链接一律拒绝——不提供 --force 覆盖 symlink 的路径（文档化：
 * 见 usage；操作者须自行删除链接或改用其他输出路径）；
 * 非常规文件（目录、FIFO 等）同样拒绝；不存在或常规文件可接受
 *（rename 原子替换常规文件）。返回 0=可接受，-1=拒绝（已向 stderr 说明）。 */
int pack_check_out_target_nofollow(const char *outp)
{
    if (!outp || !*outp) {
        fprintf_term(stderr, "pack：拒绝写入输出：输出路径为空\n");
        return -1;
    }
#ifndef _WIN32
    struct stat st;
    if (lstat(outp, &st) != 0) {
        if (errno == ENOENT) return 0;
        fprintf_term_line(stderr, "pack：无法检查输出路径：%s\n", outp);
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        fprintf_term(stderr, "pack：拒绝写入输出路径（符号链接）：%s\n"
                        "（pack 不跟随符号链接；请删除该链接或改用其他输出路径，"
                        "不存在 --force 覆盖 symlink 的选项）\n", outp);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf_term_line(stderr, "pack：拒绝写入输出路径（不是常规文件）：%s\n", outp);
        return -1;
    }
    return 0;
#else
    DWORD attr = GetFileAttributesA(outp);
    if (attr == INVALID_FILE_ATTRIBUTES) return 0; /* 不存在 */
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        fprintf_term(stderr, "pack：拒绝写入输出路径（符号链接/junction）：%s\n"
                        "（pack 不跟随符号链接；请删除该链接或改用其他输出路径，"
                        "不存在 --force 覆盖 symlink 的选项）\n", outp);
        return -1;
    }
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        fprintf_term_line(stderr, "pack：拒绝写入输出路径（不是常规文件）：%s\n", outp);
        return -1;
    }
    return 0;
#endif
}

/* D4-P2-21：临时文件改模式（fchmod 到已打开的 fd）：O_RDWR|O_NOFOLLOW
 * 打开 + fstat（常规文件且 nlink==1）+ fchmod。按路径 chmod 会在目标
 * 被换成链接的瞬间跟随（post-rename chmod(outp) 的残余窗口）；fd 上的
 * fchmod 只作用于已打开的 inode，不跟随路径。返回 0=成功，-1=失败
 *（已向 stderr 说明）。非 static（与 pack_* 检查函数同口径，供自检
 * 直接断言）。 */
int pack_chmod_temp(const char *workp, unsigned mode)
{
    if (!workp || !*workp) {
        fprintf_term(stderr, "pack：无法设置临时文件模式：路径为空\n");
        return -1;
    }
#ifndef _WIN32
    int fd = open(workp, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP)
            fprintf_term_line(stderr, "pack：拒绝设置临时文件模式（符号链接）：%s\n", workp);
        else
            fprintf_term_line(stderr, "pack：无法打开临时文件设置模式：%s\n", workp);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(fd);
        fprintf_term_line(stderr, "pack：拒绝设置临时文件模式（不是常规文件，或存在硬链接）：%s\n", workp);
        return -1;
    }
    if (fchmod(fd, (mode_t)mode) != 0) {
        close(fd);
        fprintf_term_line(stderr, "pack：设置临时文件模式失败：%s\n", workp);
        return -1;
    }
    close(fd);
    return 0;
#else
    /* Windows：0755 可执行位无等价物（可执行性由来决定），此处只验重解
     * 析点（拒绝跟随链接），模式设置本身是 POSIX 专属。 */
    (void)mode;
    DWORD attr = GetFileAttributesA(workp);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fprintf_term_line(stderr, "pack：拒绝设置临时文件模式（符号链接或不存在）：%s\n", workp);
        return -1;
    }
    return 0;
#endif
}

/* H1：在输出父目录内创建 mkstemp 临时文件（0600），路径写入 tmp_out。
 * 临时文件与目标同目录、同文件系统，rename 可原子替换。调用方须在
 * 成功后（rename 后）或失败时 unlink 临时文件。非 static（与上两个
 * 检查函数同口径，供自检直接断言）。返回 0=成功，-1=失败
 *（已向 stderr 说明）。 */
int pack_make_out_temp(const char *outp, char *tmp_out, size_t cap)
{
    char *parent = pack_dirname(outp);
    int n;
    int fd;
    if (!parent) {
        fprintf_term_line(stderr, "pack：无法确定输出父目录：%s\n", outp ? outp : "(null)");
        return -1;
    }
    n = snprintf(tmp_out, cap, "%s/.ccs-audit-pack-XXXXXX", parent);
    free(parent);
    if (n < 0 || (size_t)n >= cap) {
        fprintf_term_line(stderr, "pack：输出路径过长，无法创建临时文件：%s\n", outp);
        return -1;
    }
    fd = mkstemp(tmp_out);
    if (fd < 0) {
        fprintf_term_line(stderr, "pack：无法在输出父目录创建临时文件：%s\n", tmp_out);
        return -1;
    }
    close(fd);
    return 0;
}

/* P2-33：pack 临时目录统一入口。旧三处硬编码 /tmp/ccs-*-XXXXXX，
 * 不理会可信 TMPDIR；且 cmd_pack 一处 mkdtemp 失败未删已建的
 * 临时输出 workp（调用方现已补 unlink）。本函数：TMPDIR 为绝对
 * 路径、真目录（lstat 非链接）、属主当前用户、非组/他人可写时
 * 用它（与 main 启动时 TMPDIR 信任校验同口径，启动时不可信的
 * 已被 unset，这里再验一次防自检/进程内改 env）；否则回落 /tmp。
 * prefix 只许 [A-Za-z0-9_-]（内部常量，防路径注入）。成功把目录
 * 路径写入 buf 返回 0，失败返回 -1。非 static 供自检断言。 */
int pack_mkdtemp(const char *prefix, char *buf, size_t cap)
{
    if (!prefix || !*prefix || !buf || cap == 0) return -1;
    for (const char *p = prefix; *p; p++) {
        int ok = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
                 (*p >= '0' && *p <= '9') || *p == '_' || *p == '-';
        if (!ok) return -1;
    }
    const char *base = "/tmp";
#ifndef _WIN32
    const char *td = getenv("TMPDIR");
    if (td && td[0] == '/') {
        struct stat st;
        if (lstat(td, &st) == 0 && S_ISDIR(st.st_mode) &&
            st.st_uid == geteuid() && (st.st_mode & 022) == 0)
            base = td;
    }
#else
    /* pack staging only; ccs_win_temp_dir 验盘符/UNC 绝对+目录存在，
     * POSIX 形态 TEMP（MSYS2 /tmp）与相对路径一律不用。 */
    char tdbuf[512];
    if (ccs_win_temp_dir(tdbuf, sizeof(tdbuf)) == 0) base = tdbuf;
    else base = ".";
#endif
    int n = snprintf(buf, cap, "%s/%s-XXXXXX", base, prefix);
    if (n < 0 || (size_t)n >= cap) return -1;
    if (!mkdtemp(buf)) return -1;
    return 0;
}

#ifdef __COSMOPOLITAN__

/* 把继承链父模板（/zip/profiles/<basename>）、零匹配回落画像
 *（/zip/profiles/generic.conf，P1-1）与默认表
 *（/zip/fix_tier_defaults.conf）追加进 outp。幂等：旧同名条目先删再加；
 *任一步失败返回 -1（调用方删输出）。条目带目录前缀，故在 staging
 *目录内以相对路径 zip 加入（不用 -j，-j 会丢目录）。 */
static int pack_embed_extra(const char *outp, const struct pack_embed_set *set)
{
    /* P1-1：回落画像与链上父模板走同一批“profiles 文件”循环（借指针，
     * 不复制串）；默认表仍单独处理。 */
    int n_prof = set->n_chain + (set->fallback_path ? 1 : 0);
    const char **prof_files = NULL;
    const char **prof_entries = NULL;
    if (n_prof > 0) {
        prof_files = xmalloc((size_t)n_prof * sizeof(char *));
        prof_entries = xmalloc((size_t)n_prof * sizeof(char *));
        for (int i = 0; i < set->n_chain; i++) {
            prof_files[i] = set->chain_files[i];
            prof_entries[i] = set->chain_entries[i];
        }
        if (set->fallback_path) {
            prof_files[set->n_chain] = set->fallback_path;
            prof_entries[set->n_chain] = set->fallback_entry;
        }
    }
    int nent = n_prof + (set->defaults_path ? 1 : 0);
    /* 输出绝对路径（随后要 chdir 到 staging 目录再调 zip，相对路径会失效）。 */
    char *out_abs = NULL;
    if (outp[0] == '/') out_abs = xstrdup(outp);
    else {
        char cwd[4096];
        if (!getcwd(cwd, sizeof(cwd))) { fprintf_term(stderr, "pack：getcwd 失败\n"); free(prof_files); free(prof_entries); return -1; }
        out_abs = str_fmt("%s/%s", cwd, outp);
    }
    /* D5-P1-9：缺件时删陈旧条目——输出从自复制起步，pack-from-baked 时
     * 自身已带 /zip/fix_tier_defaults.conf 与 /zip/profiles/generic.conf；
     * 缺件（defaults_missing/fallback_missing）下只删不加，否则
     * --allow-incomplete-artifact 产出的“不完整”artifact 实际仍含旧件，
     * INCOMPLETE 标记与警告成假话（test_m1_full_pack D2/D4：count 须为 0）。
     * fallback_provided 时不删：generic 已由 baked conf 或链上文件定义，
     * 其 profiles/generic.conf 条目由链上循环正常替换。本段须在 nent==0
     * 提早返回之前执行（无链可嵌时缺件同样可能残留旧条目）。 */
    if (set->defaults_missing) {
        int c = count_zip_entries(out_abs, "fix_tier_defaults.conf");
        if (c < 0) { fprintf_term(stderr, "pack：读 artifact 条目失败（zipinfo）\n"); free(prof_files); free(prof_entries); free(out_abs); return -1; }
        if (c > 0) {
            const char *dv[] = { "zip", "-d", out_abs, "fix_tier_defaults.conf", NULL };
            EngResult dr = eng_shell_argv(dv);
            int ok = dr.rc == 0;
            eng_result_free(&dr);
            if (!ok) { fprintf_term(stderr, "pack：删除旧 fix_tier_defaults.conf 条目失败\n"); free(prof_files); free(prof_entries); free(out_abs); return -1; }
        }
    }
    if (set->fallback_missing) {
        int c = count_zip_entries(out_abs, "profiles/generic.conf");
        if (c < 0) { fprintf_term(stderr, "pack：读 artifact 条目失败（zipinfo）\n"); free(prof_files); free(prof_entries); free(out_abs); return -1; }
        if (c > 0) {
            const char *dv[] = { "zip", "-d", out_abs, "profiles/generic.conf", NULL };
            EngResult dr = eng_shell_argv(dv);
            int ok = dr.rc == 0;
            eng_result_free(&dr);
            if (!ok) { fprintf_term(stderr, "pack：删除旧 profiles/generic.conf 条目失败\n"); free(prof_files); free(prof_entries); free(out_abs); return -1; }
        }
    }
    if (nent == 0) { free(prof_files); free(prof_entries); free(out_abs); return 0; }
    char stage[4096];
    if (pack_mkdtemp("ccs-pack-stage", stage, sizeof(stage)) != 0) { fprintf_term(stderr, "pack：mkdtemp 失败\n"); free(prof_files); free(prof_entries); free(out_abs); return -1; }
    int rc = -1;
    char *profdir = str_fmt("%s/profiles", stage);
    if (mkdir(profdir, 0755) != 0) { fprintf_term_line(stderr, "pack：mkdir %s 失败\n", profdir); goto done; }
    for (int i = 0; i < n_prof; i++) {
        char *dst = str_fmt("%s/%s", profdir, pack_basename(prof_files[i]));
        const char *av[] = { "cp", prof_files[i], dst, NULL };
        EngResult r = eng_shell_argv(av);
        int ok = r.rc == 0;
        eng_result_free(&r);
        if (!ok) { fprintf_term_line(stderr, "pack：拷贝链上模板/回落画像失败：%s\n", prof_files[i]); free(dst); goto done; }
        free(dst);
    }
    if (set->defaults_path) {
        char *dst = str_fmt("%s/fix_tier_defaults.conf", stage);
        const char *av[] = { "cp", set->defaults_path, dst, NULL };
        EngResult r = eng_shell_argv(av);
        int ok = r.rc == 0;
        eng_result_free(&r);
        if (!ok) { fprintf_term(stderr, "pack：拷贝默认表失败\n"); free(dst); goto done; }
        free(dst);
    }
    /* deep11 A-P2-9：staged 副本回读指纹与校验时一致才 zip。 */
    for (int i = 0; i < n_prof; i++) {
        char *dst = str_fmt("%s/%s", profdir, pack_basename(prof_files[i]));
        unsigned long long h = 0;
        long long sz = 0;
        unsigned long long want_h = i < set->n_chain ? set->chain_fnv[i]
                                                     : set->fallback_fnv;
        long long want_sz = i < set->n_chain ? set->chain_size[i] : set->fallback_size;
        int bad = pack_file_fingerprint(dst, &h, &sz) != 0 ||
                  h != want_h || sz != want_sz;
        free(dst);
        if (bad) {
            fprintf(stderr, "pack：%s 内容在校验后发生变化，拒绝 bake\n",
                    prof_files[i]);
            goto done;
        }
    }
    if (set->defaults_path) {
        char *dst = str_fmt("%s/fix_tier_defaults.conf", stage);
        unsigned long long h = 0;
        long long sz = 0;
        int bad = pack_file_fingerprint(dst, &h, &sz) != 0 ||
                  h != set->defaults_fnv || sz != set->defaults_size;
        free(dst);
        if (bad) {
            fprintf(stderr, "pack：fix_tier_defaults.conf 内容在校验后发生变化，拒绝 bake\n");
            goto done;
        }
    }
    /* 旧同名条目先删（幂等关键；逐条 zipinfo -1 精确计数，-1 即 fail-closed）。 */
    for (int i = 0; i < n_prof; i++) {
        int c = count_zip_entries(out_abs, prof_entries[i]);
        if (c < 0) { fprintf_term(stderr, "pack：读 artifact 条目失败（zipinfo）\n"); goto done; }
        if (c > 0) {
            const char *dv[] = { "zip", "-d", out_abs, prof_entries[i], NULL };
            EngResult dr = eng_shell_argv(dv);
            int ok = dr.rc == 0;
            eng_result_free(&dr);
            if (!ok) { fprintf_term_line(stderr, "pack：删除旧 %s 条目失败\n", prof_entries[i]); goto done; }
        }
    }
    if (set->defaults_path) {
        int c = count_zip_entries(out_abs, "fix_tier_defaults.conf");
        if (c < 0) { fprintf_term(stderr, "pack：读 artifact 条目失败（zipinfo）\n"); goto done; }
        if (c > 0) {
            const char *dv[] = { "zip", "-d", out_abs, "fix_tier_defaults.conf", NULL };
            EngResult dr = eng_shell_argv(dv);
            int ok = dr.rc == 0;
            eng_result_free(&dr);
            if (!ok) { fprintf_term(stderr, "pack：删除旧 fix_tier_defaults.conf 条目失败\n"); goto done; }
        }
    }
    /* 在 staging 目录内以相对路径 zip 加入（条目即 profiles/... 与
     * fix_tier_defaults.conf）。 */
    {
        char orig[4096];
        if (!getcwd(orig, sizeof(orig))) { fprintf_term(stderr, "pack：getcwd 失败\n"); goto done; }
        if (chdir(stage) != 0) { fprintf_term_line(stderr, "pack：chdir %s 失败\n", stage); goto done; }
        const char **av = xmalloc((size_t)(nent + 3) * sizeof(char *));
        av[0] = "zip";
        av[1] = out_abs;
        int k = 2;
        for (int i = 0; i < n_prof; i++) av[k++] = prof_entries[i];
        if (set->defaults_path) av[k++] = "fix_tier_defaults.conf";
        av[k] = NULL;
        EngResult r = eng_shell_argv(av);
        int ok = r.rc == 0;
        if (!ok && r.err) fprintf_term_line(stderr, "pack：zip 加入链上模板/回落画像/默认表失败：%s\n", r.err);
        eng_result_free(&r);
        free(av);
        if (chdir(orig) != 0) { fprintf_term(stderr, "pack：chdir 回原目录失败\n"); goto done; }
        if (!ok) goto done;
    }
    /* 校验：每个新条目恰好一条（zipinfo -1 精确计数）。 */
    {
        int bad = 0;
        for (int i = 0; i < n_prof; i++) {
            int c = count_zip_entries(out_abs, prof_entries[i]);
            if (c != 1) {
                fprintf_term_line(stderr, "pack：校验失败：%s 条目数 = %d（期望 1）\n",
                        prof_entries[i], c);
                bad = 1;
            }
        }
        if (set->defaults_path) {
            int c = count_zip_entries(out_abs, "fix_tier_defaults.conf");
            if (c != 1) {
                fprintf_term(stderr, "pack：校验失败：fix_tier_defaults.conf 条目数 = %d（期望 1）\n", c);
                bad = 1;
            }
        }
        if (bad) goto done;
    }
    chmod(out_abs, 0755);
    rc = 0;
done:
    free(prof_files);
    free(prof_entries);
    free(profdir);
    rm_rf(stage);
    free(out_abs);
    return rc;
}
#endif /* __COSMOPOLITAN__ */

static int cmd_pack(const struct options *opt)
{
    /* --validate-only：只做 schema 校验，不打包；原生构建也可跑（M6-A）。
     * M6-B2：校验整套嵌入集（baked conf + 继承链父模板 + 默认表），
     * 任一失败即整体失败。 */
    if (opt->pack_validate_only) {
        /* B-P2-14：validate-only 下 -o/--bake-marker 无语义，
         * 报错不静默忽略。 */
        if (opt->seen & (OB(OB_PACK_OUT) | OB(OB_BAKE_MARKER))) {
            fprintf_term(stderr, "pack：--validate-only 只做校验，-o/--bake-marker "
                                 "在此模式下不生效，拒绝静默忽略\n");
            return 2;
        }
        if (opt->npos < 1) {
            fprintf_term(stderr, "pack：用法 pack <配置路径> --validate-only\n");
            return 2;
        }
        {
            const char *conf = opt->pos[0];
            if (!eng_exists(conf)) {
                fprintf_term_line(stderr, "pack：配置文件不存在：%s\n", conf);
                return 1;
            }
            struct pack_embed_set set;
            if (pack_resolve_embed_set(conf, &set, opt->pack_allow_incomplete_artifact) != 0) {
                if (set.defaults_missing || set.fallback_missing) {
                    /* M1：缺关键嵌入件——resolve 已 fail-closed，validate-only
                     * 再以 INCOMPLETE 标明（非 schema 失败）。
                     * C-建议-1：缺件不得掩盖 schema 错误，双报。 */
                    pack_print_incomplete(&set);
                    if (schema_validate_file(conf) != 0)
                        fprintf_term(stderr, "pack：另：配置文件 schema 校验亦失败：%s\n", conf);
                } else {
                    fprintf_term(stderr, "pack：schema 校验失败，未嵌入配置（未产出 artifact）\n");
                }
                pack_free_embed_set(&set);
                return 1;
            }
            if (set.defaults_missing || set.fallback_missing) {
                /* M1：--allow-incomplete-artifact 下 resolve 可成功（允许产出），
                 * 但 validate-only 验证的是完整性：缺件仍判 INCOMPLETE、返回非零。 */
                pack_print_incomplete(&set);
                pack_free_embed_set(&set);
                return 1;
            }
            fprintf_term_line(stdout, "pack：校验通过：%s（继承链父模板 %d 个%s%s）\n", conf, set.n_chain,
                   set.fallback_path ? "，含回落画像 generic" :
                   set.fallback_provided ? "，回落画像 generic 已提供（baked 配置/继承链）" : "，无回落画像 generic",
                   set.defaults_path ? "，含 fix_tier_defaults.conf" : "，无 fix_tier_defaults.conf");
            pack_free_embed_set(&set);
            return 0;
        }
    }
#ifndef __COSMOPOLITAN__
    /* B-P2-14：无参先报用法错误 rc=2，再报 APE 形态错误。 */
    if (opt->npos < 1) {
        fprintf_term(stderr, "pack：用法 pack <配置路径> [-o 输出]\n");
        return 2;
    }
    fprintf_term(stderr, "pack：需要 cosmocc 构建的 APE 产物（make cosmo）；当前为原生构建，无法内嵌 /zip 配置。\n");
    return 1;
#else
    if (opt->npos < 1) {
        fprintf_term(stderr, "pack：用法 pack <配置路径> [-o 输出]\n");
        return 2;
    }
    const char *conf = opt->pos[0];
    if (!eng_exists(conf)) {
        fprintf_term_line(stderr, "pack：配置文件不存在：%s\n", conf);
        return 1;
    }
    /* M6-A schema validation 前置：失败时不触碰输出、不产出 artifact。
     * M6-B2：校验整套嵌入集（baked conf + 继承链父模板 + 默认表）。 */
    struct pack_embed_set embed;
    if (pack_resolve_embed_set(conf, &embed, opt->pack_allow_incomplete_artifact) != 0) {
        if (embed.defaults_missing || embed.fallback_missing) {
            /* M1：缺关键嵌入件——resolve 已 fail-closed，此处只标明原因。 */
            pack_print_incomplete(&embed);
        } else {
            fprintf_term(stderr, "pack：schema 校验失败，未嵌入配置（未产出 artifact）\n");
        }
        pack_free_embed_set(&embed);
        return 1;
    }
    /* 自身路径：APE 下用 GetProgramExecutableName（/proc/self/exe 指向
     * loader 提取物，不是 .com 本身）；原生构建用 /proc/self/exe */
    char selfpath[4096];
#ifdef __COSMOPOLITAN__
    {
        extern const char *GetProgramExecutableName(void);
        const char *gp = GetProgramExecutableName();
        if (gp && *gp) snprintf(selfpath, sizeof(selfpath), "%s", gp);
        else selfpath[0] = '\0';
    }
    if (!selfpath[0]) {
#else
    ssize_t rl = readlink("/proc/self/exe", selfpath, sizeof(selfpath) - 1);
    if (rl > 0) selfpath[rl] = '\0';
    else {
#endif
        char dir[1024];
        if (eng_self_dir(dir, sizeof(dir)) != 0) {
            fprintf_term(stderr, "pack：无法确定自身路径\n");
            pack_free_embed_set(&embed);
            return 1;
        }
        snprintf(selfpath, sizeof(selfpath), "%s/ccs-audit.com", dir);
    }
    const char *outp = opt->pack_out ? opt->pack_out : "./ccs-audit-packed.com";
    /* H1（审查 §H1）：先验父目录与目标，再以父目录内 mkstemp 临时文件
     * 承接全部写操作，写完校验后 rename 到目标。失败只删临时文件，
     * 既有目标（常规文件）原样保留；符号链接目标直接拒绝。 */
    /* deep11 A-P2-9：输出不得与输入/自身同文件（别名守卫）。 */
    if (pack_same_file(outp, conf) || pack_same_file(outp, selfpath) ||
        pack_same_file(outp, embed.defaults_path) ||
        pack_same_file(outp, embed.fallback_path)) {
        fprintf(stderr, "pack：输出路径与配置/自身/嵌入件是同一文件，拒绝\n");
        pack_free_embed_set(&embed);
        return 1;
    }
    for (int i = 0; i < embed.n_chain; i++)
        if (pack_same_file(outp, embed.chain_files[i])) {
            fprintf(stderr, "pack：输出路径与链上模板是同一文件，拒绝\n");
            pack_free_embed_set(&embed);
            return 1;
        }
    if (pack_check_out_parent_trusted(outp) != 0) { pack_free_embed_set(&embed); return 1; }
    if (pack_check_out_target_nofollow(outp) != 0) { pack_free_embed_set(&embed); return 1; }
    char workp[4096];
    if (pack_make_out_temp(outp, workp, sizeof(workp)) != 0) { pack_free_embed_set(&embed); return 1; }
    /* 拷贝自身到临时文件（自复制起步；自复制若已带旧条目，下面的
     * zip -d 幂等逻辑仍会清掉——pack-from-packed 时必需）。 */
    {
        const char *av[] = {"cp", selfpath, workp, NULL};
        EngResult r = eng_shell_argv(av);
        int ok = r.rc == 0;
        if (!ok && r.err) fprintf_term_line(stderr, "pack：拷贝自身失败：%s\n", r.err);
        eng_result_free(&r);
        if (!ok) { unlink(workp); return 1; }
    }
    /* D4-P2-21：按路径 chmod(workp) 改 fchmod 到已打开的 fd（见
     * pack_chmod_temp），防临时文件被换链后跟随。 */
    if (pack_chmod_temp(workp, 0755) != 0) { unlink(workp); return 1; }
    /* deep11 A-P2-9：先清全部陈旧内嵌条目（不在本次嵌入集内的
     * 旧 marker/旧 profiles/旧默认表），再走既有同名替换流程。 */
    {
        const char **keep = xmalloc((size_t)(embed.n_chain + 4) * sizeof(char *)); /* conf+chain+fallback+defaults+marker */
        int nk = 0;
        keep[nk++] = "ccs-audit.conf";
        for (int i = 0; i < embed.n_chain; i++) keep[nk++] = embed.chain_entries[i];
        if (embed.fallback_entry) keep[nk++] = embed.fallback_entry;
        if (embed.defaults_path) keep[nk++] = "fix_tier_defaults.conf";
        if (opt->pack_bake_marker) keep[nk++] = "ccs-audit.cp";
        int prc = pack_purge_stale_entries(workp, keep, nk);
        free(keep);
        if (prc != 0) {
            fprintf(stderr, "pack：清理陈旧内嵌条目失败\n");
            pack_free_embed_set(&embed);
            unlink(workp);
            return 1;
        }
    }
    /* 已有条目先删（幂等关键；zipinfo -1 精确计数，-1 即 fail-closed）。
     * 临时文件从自复制起步：全新构建的自复制本无旧条目（计数 0 即跳过），
     * 但 pack-from-packed 时自复制已带旧条目，仍须先删再加。 */
    {
        int c = count_zip_entries(workp, "ccs-audit.conf");
        if (c < 0) { fprintf_term(stderr, "pack：读 artifact 条目失败（zipinfo）\n"); unlink(workp); return 1; }
        if (c > 0) {
            const char *dv[] = {"zip", "-d", workp, "ccs-audit.conf", NULL};
            EngResult dr = eng_shell_argv(dv);
            int ok = dr.rc == 0;
            eng_result_free(&dr);
            if (!ok) { fprintf_term(stderr, "pack：删除旧 ccs-audit.conf 条目失败\n"); unlink(workp); return 1; }
        }
    }
    /* conf 拷成临时名 ccs-audit.conf 后 zip -j 加入 */
    char tmpl[4096];
    /* P2-33：此处失败须删已建的临时输出 workp（旧代码漏删，残留
     * 一份完整自复制二进制在输出父目录）。 */
    if (pack_mkdtemp("ccs-pack", tmpl, sizeof(tmpl)) != 0) { fprintf_term(stderr, "pack：mkdtemp 失败\n"); unlink(workp); return 1; }
    char *tmpconf = str_fmt("%s/ccs-audit.conf", tmpl);
    {
        const char *av[] = {"cp", conf, tmpconf, NULL};
        EngResult r = eng_shell_argv(av);
        int ok = r.rc == 0;
        eng_result_free(&r);
        if (!ok) { fprintf_term(stderr, "pack：拷贝配置失败\n"); free(tmpconf); rm_rf(tmpl); unlink(workp); return 1; }
    }
    {
        /* deep11 A-P2-9：tmpconf 回读指纹与校验时一致才 zip。 */
        unsigned long long h = 0;
        long long sz = 0;
        if (pack_file_fingerprint(tmpconf, &h, &sz) != 0 ||
            h != embed.conf_fnv || sz != embed.conf_size) {
            fprintf(stderr, "pack：配置内容在校验后发生变化，拒绝 bake\n");
            free(tmpconf); rm_rf(tmpl); unlink(workp); return 1;
        }
    }
    {
        const char *av[] = {"zip", "-j", workp, tmpconf, NULL};
        EngResult r = eng_shell_argv(av);
        int ok = r.rc == 0;
        if (!ok && r.err) fprintf_term_line(stderr, "pack：zip 加入失败：%s\n", r.err);
        eng_result_free(&r);
        if (!ok) { free(tmpconf); rm_rf(tmpl); unlink(workp); return 1; }
    }
    free(tmpconf);
    rm_rf(tmpl);
    /* 校验：恰好一条 ccs-audit.conf（zipinfo -1 精确计数） */
    {
        int cnt = count_zip_entries(workp, "ccs-audit.conf");
        if (cnt != 1) {
            fprintf_term(stderr, "pack：校验失败：ccs-audit.conf 条目数 = %d（期望 1）\n", cnt);
            unlink(workp);
            return 1;
        }
    }
    /* D4-P2-21：同上，fchmod 到 fd。 */
    if (pack_chmod_temp(workp, 0755) != 0) { unlink(workp); return 1; }
    /* H1：“已嵌入”成功行挪到最后 rename 成功后打印——rename 之前
     * artifact 还不在目标路径，提前报成功是假话。 */
    /* M6-B2：追加嵌入继承链父模板 + 回落画像（P1-1）+ 默认表；任一步失败删临时文件。 */
    if (pack_embed_extra(workp, &embed) != 0) {
        fprintf_term(stderr, "pack：嵌入继承链/回落画像/默认表失败，未产出可用 artifact\n");
        pack_free_embed_set(&embed);
        unlink(workp);
        return 1;
    }
    for (int i = 0; i < embed.n_chain; i++)
        fprintf_term_line(stdout, "pack：已嵌入链上父模板 %s（/zip/%s）\n",
               embed.chain_files[i], embed.chain_entries[i]);
    if (embed.fallback_path)
        fprintf_term_line(stdout, "pack：已嵌入零匹配回落画像 %s（/zip/%s）\n",
               embed.fallback_path, embed.fallback_entry);
    if (embed.defaults_path)
        fprintf_term_line(stdout, "pack：已嵌入默认表 %s（/zip/fix_tier_defaults.conf）\n", embed.defaults_path);
    /* M1：--allow-incomplete-artifact 放行时缺件标记已在 resolve 里警告过；
     * 最终成功行再注明一次（embed 释放前记下缺了哪件）。 */
    int incomplete = embed.defaults_missing || embed.fallback_missing;
    int miss_dflt = embed.defaults_missing;
    int miss_fb = embed.fallback_missing;
    pack_free_embed_set(&embed);
    /* M6-B B1 --bake-marker：同时写入安全分诊标记 ccs-audit.cp（与 conf
     * 同款流程：旧条目先删、zip -j 加入、校验恰好一条；任一步失败删临时文件。
     * 标记只是“本产物是 CP 安全分诊 artifact”的显式声明：零参数语义
     * 仍为 scan + checklist + forensics-first 提示 + 交互式修复入口，
     * 绝不自动修复；不得沿用 pack --auto 高危默认（本树无此处理）。 */
    if (opt->pack_bake_marker) {
        char mtmpl[4096];
        char *tmpmark = NULL;
        FILE *mf = NULL;
        if (pack_mkdtemp("ccs-marker", mtmpl, sizeof(mtmpl)) != 0) { fprintf_term(stderr, "pack：mkdtemp 失败\n"); unlink(workp); return 1; }
        tmpmark = str_fmt("%s/ccs-audit.cp", mtmpl);
        mf = fopen(tmpmark, "wb");
        if (!mf) { fprintf_term(stderr, "pack：无法写标记临时文件\n"); free(tmpmark); rm_rf(mtmpl); unlink(workp); return 1; }
        fprintf(mf,
                "ccs-audit-cp-triage-marker v1\n"
                "schema_version: %s\n"
                "zero-arg: scan + checklist + forensics-first prompt + interactive fix entry\n"
                "never auto-fix on zero-arg; one-click fix only when baked config explicitly authorizes it\n",
                CCS_SCHEMA_VERSION);
        fclose(mf);
        {
            int c = count_zip_entries(workp, "ccs-audit.cp");
            if (c < 0) { fprintf_term(stderr, "pack：读 artifact 条目失败（zipinfo）\n"); free(tmpmark); rm_rf(mtmpl); unlink(workp); return 1; }
            if (c > 0) {
                const char *dv[] = {"zip", "-d", workp, "ccs-audit.cp", NULL};
                EngResult dr = eng_shell_argv(dv);
                int ok = dr.rc == 0;
                eng_result_free(&dr);
                if (!ok) { fprintf_term(stderr, "pack：删除旧 ccs-audit.cp 条目失败\n"); free(tmpmark); rm_rf(mtmpl); unlink(workp); return 1; }
            }
        }
        {
            const char *av[] = {"zip", "-j", workp, tmpmark, NULL};
            EngResult r = eng_shell_argv(av);
            int ok = r.rc == 0;
            if (!ok && r.err) fprintf_term_line(stderr, "pack：zip 加入标记失败：%s\n", r.err);
            eng_result_free(&r);
            if (!ok) { free(tmpmark); rm_rf(mtmpl); unlink(workp); return 1; }
        }
        free(tmpmark);
        rm_rf(mtmpl);
        {
            int cnt = count_zip_entries(workp, "ccs-audit.cp");
            if (cnt != 1) {
                fprintf_term(stderr, "pack：校验失败：ccs-audit.cp 条目数 = %d（期望 1）\n", cnt);
                unlink(workp);
                return 1;
            }
        }
        /* D4-P2-21：同上，fchmod 到 fd。 */
        if (pack_chmod_temp(workp, 0755) != 0) { unlink(workp); return 1; }
        printf("pack：已写入安全分诊标记 ccs-audit.cp（零参数安全分诊，绝不自动修复）\n");
    }
    /* H1：全部写操作与校验都在临时文件上完成，现 rename 到目标。
     * rename 前复核目标（防 TOCTOU 预置）：若此时目标变成符号链接或
     * 非常规文件，拒绝并删临时文件，目标原样不动；rename 本身对常规
     * 文件是原子替换，不跟随符号链接。 */
    if (pack_check_out_target_nofollow(outp) != 0) { unlink(workp); return 1; }
    if (ccs_rename_replace(workp, outp) != 0) {
        fprintf_term_line(stderr, "pack：rename 临时文件到输出失败：%s\n", outp);
        unlink(workp);
        return 1;
    }
    /* D4-P2-21：删掉 rename 后 chmod(outp, 0755)——目标在 rename 后被换
     * 成链接的瞬间它会跟随；模式已在 rename 前经 pack_chmod_temp
     *（fchmod 到临时文件 fd）设好，rename 后模式随 inode 一起过去。 */
    fprintf_term_line(stdout, "pack：已把 %s 嵌入 %s（/zip/ccs-audit.conf，校验通过）\n", conf, outp);
    if (incomplete)
        fprintf_term_line(stdout, "pack：注意：本次 artifact 不完整（缺 %s%s%s），仅因 --allow-incomplete-artifact 显式放行而产出\n",
               miss_dflt ? "fix_tier_defaults.conf" : "",
               (miss_dflt && miss_fb) ? "、" : "",
               miss_fb ? "profiles/generic.conf" : "");
    return 0;
#endif
}

static void print_checks_table(const struct check_item *all, int n)
{
    fprintf_term_line(stdout, "%-22s %-24s %-12s %-6s %s\n", "ID", "名称", "分组", "风险", "修复序");
    for (int i = 0; i < n; i++) {
        /* B-P2-5：custom 项 name/id/group 单行净化。 */
        char *sid = sanitize_terminal_line(all[i].id);
        char *sname = sanitize_terminal_line(all[i].name);
        char *sgrp = sanitize_terminal_line(all[i].group);
        printf("%-22s %-24s %-12s %-6s %d\n", sid ? sid : "",
               sname ? sname : "", sgrp ? sgrp : "",
               risk_name(all[i].risk), registry_fix_order_index(all[i].id));
        free(sid); free(sname); free(sgrp);
    }
    printf("共 %d 项\n", n);
}

static int cmd_list_checks(const struct options *opt)
{
    /* B-P2-3（deep11）：显式 --config/--custom-checks 加载失败
     * 一律 rc=1（旧行为打印错误后照常列项 rc=0，--platform all
     * 更静默忽略两者且不加载 custom）。三条路径统一先加载：
     * 显式 config 失败、ambient 配置解析失败（rc<0）、custom
     * 加载失败都 fail-closed；无配置文件（rc=1 且未显式指定）
     * 才用内置默认。 */
    if (opt->platform && strcmp(opt->platform, "linux") != 0 &&
        strcmp(opt->platform, "windows") != 0 &&
        strcmp(opt->platform, "bsd") != 0 &&
        strcmp(opt->platform, "all") != 0) {
        fprintf_term(stderr, "list-checks：--platform 仅支持 linux|windows|bsd|all\n");
        return 2;
    }
    if (!opt->platform && !registry_platform_supported())
        return unsupported_platform_error("列出默认检查项",
                "可用 list-checks --platform linux|windows|bsd|all 查看指名平台的检查表。");
    if (opt->custom_checks) {
        if (custom_load_file(opt->custom_checks) != 0) {
            fprintf_term_line(stderr, "list-checks：自定义检查项加载失败：%s\n",
                              opt->custom_checks);
            return 1;
        }
        /* 显式 custom 时仍须校验显式 config 可加载（不静默忽略） */
        if (opt->config_path && cfg_load_default_search(opt->config_path) != 0) {
            fprintf_term_line(stderr, "list-checks：配置文件加载失败：%s\n",
                              opt->config_path);
            return 1;
        }
    } else {
        int crc = cfg_load_default_search(opt->config_path);
        if (crc < 0 || (opt->config_path && crc != 0)) {
            fprintf_term_line(stderr, "list-checks：配置文件加载失败：%s\n",
                              opt->config_path ? opt->config_path : "(ambient)");
            return 1;
        }
        if (crc == 0) {
            const char *cf = cfg_get("core", "custom_checks_file");
            if (cf && *cf && custom_load_file(cf) != 0) {
                fprintf_term_line(stderr, "list-checks：自定义检查项加载失败：%s\n", cf);
                return 1;
            }
        }
    }
    if (opt->platform && strcmp(opt->platform, "all") == 0) {
        const char *plats[3] = {"linux", "windows", "bsd"};
        for (int i = 0; i < 3; i++) {
            int n = 0;
            const struct check_item *all = registry_platform_all(plats[i], &n);
            fprintf_term_line(stdout, "== 平台 %s（%d 项） ==\n", plats[i], n);
            print_checks_table(all, n);
        }
        int cn = 0;
        const struct check_item *cust = custom_checks_items(&cn);
        if (cn > 0) {
            printf("\n自定义检查项（custom，与平台无关）：\n");
            print_checks_table(cust, cn);
        }
        return 0;
    }
    if (opt->platform) {
        int n = 0;
        const struct check_item *all = registry_platform_all(opt->platform, &n);
        print_checks_table(all, n);
        int cn = 0;
        const struct check_item *cust = custom_checks_items(&cn);
        if (cn > 0) {
            printf("\n自定义检查项（custom，与平台无关）：\n");
            print_checks_table(cust, cn);
        }
        return 0;
    }
    int n = 0;
    const struct check_item *all = registry_all(&n);
    print_checks_table(all, n);
    return 0;
}

static int cmd_init_config(const char *path)
{
    const char *target = path ? path : "./ccs-audit.conf";
    /* D4-P2-10：eng_exists + fopen("w") 会跟随悬空符号链接创建任意文件；
     * 改走 O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW 原子创建（0600），已存在
     * （含悬空链接）一律拒绝，不覆盖。 */
#ifndef _WIN32
    int fd = open(target, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            struct stat st;
            if (lstat(target, &st) == 0 && S_ISLNK(st.st_mode))
                fprintf_term_line(stderr, "init-config：拒绝写入 %s：符号链接，不跟随\n", target);
            else
                fprintf_term_line(stderr, "init-config：%s 已存在，不覆盖\n", target);
        } else {
            fprintf_term_line(stderr, "init-config：无法写入 %s\n", target);
        }
        return 1;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        fprintf_term_line(stderr, "init-config：无法写入 %s\n", target);
        return 1;
    }
#else
    /* Windows：重解析点预检 + O_EXCL 独占创建（已存在即失败）。
     * 不用 fopen "wbx"：msvcrt fopen 不认 'x' 恒 EINVAL（CI run
     * #30 根因，见 util.c ccs_fopen_nofollow 同注）。 */
    DWORD attr = GetFileAttributesA(target);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT)
            fprintf_term_line(stderr, "init-config：拒绝写入 %s：符号链接，不跟随\n", target);
        else
            fprintf_term_line(stderr, "init-config：%s 已存在，不覆盖\n", target);
        return 1;
    }
    int fd = open(target, O_WRONLY | O_CREAT | O_EXCL | _O_BINARY, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "wb") : NULL;
    if (!f && fd >= 0) { close(fd); remove(target); }
    if (!f) {
        fprintf_term_line(stderr, "init-config：无法写入 %s\n", target);
        return 1;
    }
#endif
    cfg_write_default(f);
    /* B-P2-13：写/关失败不报“已生成”，删掉半成品。 */
    int bad = ferror(f);
    if (fflush(f) != 0) bad = 1;
    if (fclose(f) != 0) bad = 1;
    if (bad) {
#ifndef _WIN32
        unlink(target);
#else
        remove(target);
#endif
        fprintf_term_line(stderr, "init-config：写入失败：%s\n", target);
        return 1;
    }
    fprintf_term_line(stdout, "默认配置已生成：%s\n", target);
    return 0;
}

static int cmd_undo(const char *backup_dir, char **paths, int npaths, const struct options *opt)
{
    /* P2-36（deep9）：undo --dry-run 预览已实现（A1 的拒绝改为真
     * 预览）：只列将还原/将拒绝条目，不写盘，与 P1-17 的 manifest
     * Q 校验口径一致。预览只读，不取实例锁。 */
    /* undo 与 fix/auto 互斥：并发会同时操作同一批备份/目标路径；
     * dry-run 预览只读，不取锁。 */
    if (!opt->dry_run && acquire_instance_lock() != 0) return 1;
    /* High-2：备份目录信任口径与输出目录同款——lstat（stat 会跟随链接）、
     * 非符号链接、属主=euid、非组/他人可写；txn_undo 内会再验一次，
     * 此处先验以便早报错。 */
    struct stat st;
    if (lstat(backup_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf_term_line(stderr, "undo：备份目录不存在：%s\n", backup_dir);
        return 1;
    }
#ifndef _WIN32
    if (st.st_uid != geteuid() || (st.st_mode & 022)) {
        fprintf_term_line(stderr, "undo：拒绝使用备份目录 %s：须为属主是当前用户、非符号链接、"
                        "非组/他人可写的目录\n", backup_dir);
        return 1;
    }
#else
    {
        DWORD attr = GetFileAttributesA(backup_dir);
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY) ||
            (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
            fprintf_term_line(stderr, "undo：拒绝使用备份目录 %s：不是目录或是符号链接/junction\n", backup_dir);
            return 1;
        }
    }
#endif
    /* --yes：允许还原 denylist 敏感目标；--undo-allow-unregistered：
     * 允许还原 manifest 无记录但镜像存在的路径（默认关闭）。 */
    txn_undo_set_yes(opt->yes);
    txn_undo_set_allow_unregistered(opt->undo_allow_unregistered);
    txn_undo_set_dry_run(opt->dry_run);
    printf("注意：undo 按请求路径还原到该备份目录的快照状态，不保证跨项修改的全局一致性；\n"
           "需完全回退时请按时间戳逆序对每个备份目录整目录 undo。\n");
    int fails = txn_undo(backup_dir, paths, npaths, stdout);
    return fails ? 2 : 0;
}

static int is_positional_cmd(const char *cmd)
{
    return strcmp(cmd, "pack") == 0 || strcmp(cmd, "diff-scan") == 0 ||
           strcmp(cmd, "ff") == 0 || strcmp(cmd, "recent") == 0 ||
           strcmp(cmd, "user") == 0 || strcmp(cmd, "pkgs") == 0;
}

/* 分片 A（2026-12-09，默认 ASan 泄漏）：main() 参数解析的自有分配统一释放。
 *  - opt.pos / undo_paths：元素是指向 argv 的指针，只释数组本身；
 *  - 6 个 split_csv 结果（only/skip/overridden/excluded/disable/undismiss）：
 *    元素是 strdup 的 token，逐个 free 再释数组；
 *  - 其余 opt 字段（config_path/profile/custom_checks/platform/pack_out 等）
 *    均指向 argv，不是自有分配，绝不 free。
 * main() 内所有退出路径收敛到单一出口（rc + goto out），由此函数清理。 */
static void options_free(struct options *opt)
{
    free(opt->pos);
    opt->pos = NULL;
    char **lists[6] = { opt->only, opt->skip, opt->overridden,
                        opt->excluded, opt->disable, opt->undismiss };
    const int ns[6] = { opt->nonly, opt->nskip, opt->noverridden,
                        opt->nexcluded, opt->ndisable, opt->nundismiss };
    for (int k = 0; k < 6; k++) {
        for (int i = 0; i < ns[k]; i++) free(lists[k][i]);
        free(lists[k]);
    }
    opt->only = opt->skip = opt->overridden = opt->excluded =
        opt->disable = opt->undismiss = NULL;
}

/* B-P1-6（deep11）：列表选项重复出现取并集（去重），不再只保留
 * 最后一次静默缩小作用域。脚本分段拼 --only a --only b 即 a∪b。 */
/* 返回本次解析出的 id 数（去重前）；0 表示空列表，每次出现都
 * 须由解析层报错——先前已有 id 时也不能把空列表当重复吞掉。 */
static int merge_strvec(char ***dst, int *n, const char *s)
{
    int add_n = 0;
    char **add = split_csv(s, &add_n);
    for (int i = 0; i < add_n; i++) {
        if (cli_list_has(*dst, *n, add[i])) { free(add[i]); continue; }
        *dst = xrealloc(*dst, (size_t)(*n + 1) * sizeof(char *));
        (*dst)[(*n)++] = add[i];
    }
    free(add);
    return add_n;
}

/* P1-2/P2-1/P2-2（deep9）：“解析了但不用”全量 sweep 处置表。
 * 通用解析接受全部选项，但每个选项只在下表列出的子命令里真正
 * 生效；其余子命令收到即报用法错误（退出 2），绝不静默吞掉——
 * 与 A1 undo/--dry-run 同款 fail-closed。逐项处置：
 *  - --platform：仅 list-checks（P1-2：scan/fix/auto 曾静默按
 *    宿主平台执行，操作者以为在按指名平台扫描/修复）；
 *  - --show-config：scan/fix/auto/triage 均生效（P2-1：fix/auto
 *    补上打印，不再只 scan 生效）；
 *  - --all-safe：fix/auto/triage 生效（P2-2：auto 补齐 low-only
 *    过滤，与 fix 对齐；scan/show-config 收到报错）；
 *  - --validate-only/--bake-marker/--allow-incomplete-artifact/-o：
 *    仅 pack；--undo-allow-unregistered：仅 undo；
 *  - --dry-run：fix/auto/triage 生效；undo 保留 A1 专用报错
 *    （故 undo 表内放行、由 cmd_undo 拒绝）；scan 等报错
 *    （scan 本就只读，--dry-run 无语义）；
 *  - --json：scan/triage（fix/auto 无 JSON 输出，收到报错）；
 *  - --yes/--experimental-windows-fix/--allow-cmd-empty-shell/
 *    --confirm-recursive-delete：本次运行的通用确认态，scan/
 *    fix/auto/triage/show-config 均可解释（custom scan 消费
 *    allow-cmd-empty、fix/auto 消费其余），列为可接受；
 *    undo 只认 --yes；其余子命令收到报错；
 *  - --config/--profile/--custom-checks/--only/--skip/--override/
 *    --exclude/--disable/--undismiss/--all/--quiet/--no-color：
 *    scan 家族（scan/fix/auto/triage/show-config）生效；
 *    list-checks 只认 --config/--custom-checks/--platform
 *    （其余如 --only 曾被静默忽略，现报错）；
 *  - init-config/selftest 系列/diff-scan/ff/recent/listen/who/user/
 *    pkgs：不认任何通用选项（位置参数另行校验个数）。
 * 未知子命令不在此校验（分派末尾报未知子命令）。 */
static const char *const k_opt_names[OB_COUNT] = {
    "--config", "--profile", "--show-config", "--experimental-windows-fix",
    "--allow-cmd-empty-shell", "--confirm-recursive-delete", "--json",
    "--quiet", "--no-color", "--yes", "--dry-run", "--all-safe", "--all",
    "--only", "--skip", "--override", "--exclude", "--disable",
    "--undismiss", "--custom-checks", "--platform", "-o",
    "--validate-only", "--bake-marker", "--allow-incomplete-artifact",
    "--undo-allow-unregistered", "--scenario"
};

#define OB_SCAN_FAMILY (OB(OB_CONFIG) | OB(OB_PROFILE) | OB(OB_CUSTOM_CHECKS) | OB(OB_SCENARIO) | \
    OB(OB_ONLY) | OB(OB_SKIP) | OB(OB_OVERRIDE) | OB(OB_EXCLUDE) | \
    OB(OB_DISABLE) | OB(OB_UNDISMISS) | OB(OB_ALL) | OB(OB_QUIET) | \
    OB(OB_NO_COLOR) | OB(OB_YES) | OB(OB_EXP_WIN) | \
    OB(OB_ALLOW_CMD_EMPTY) | OB(OB_CONFIRM_RECURSIVE))

static unsigned allowed_options_for(const char *cmd, int *known)
{
    *known = 1;
    if (strcmp(cmd, "scan") == 0)
        return OB_SCAN_FAMILY | OB(OB_JSON) | OB(OB_SHOW_CONFIG);
    if (strcmp(cmd, "fix") == 0 || strcmp(cmd, "auto") == 0)
        return OB_SCAN_FAMILY | OB(OB_SHOW_CONFIG) | OB(OB_DRY_RUN) |
               OB(OB_ALL_SAFE);
    if (strcmp(cmd, "__triage__") == 0)
        return OB_SCAN_FAMILY | OB(OB_JSON) | OB(OB_SHOW_CONFIG) |
               OB(OB_DRY_RUN) | OB(OB_ALL_SAFE);
    if (strcmp(cmd, "show-config") == 0)
        return OB_SCAN_FAMILY | OB(OB_SHOW_CONFIG); /* 本命令即打印配置 */
    if (strcmp(cmd, "list-checks") == 0)
        return OB(OB_CONFIG) | OB(OB_CUSTOM_CHECKS) | OB(OB_PLATFORM);
    if (strcmp(cmd, "undo") == 0)
        return OB(OB_YES) | OB(OB_UNDO_ALLOW_UNREGISTERED) | OB(OB_DRY_RUN);
    if (strcmp(cmd, "pack") == 0)
        return OB(OB_PACK_OUT) | OB(OB_VALIDATE_ONLY) | OB(OB_BAKE_MARKER) |
               OB(OB_ALLOW_INCOMPLETE);
    if (strcmp(cmd, "init-config") == 0 || strcmp(cmd, "selftest") == 0 ||
        strcmp(cmd, "selftest-runtime") == 0 ||
        strcmp(cmd, "selftest-source") == 0 ||
        strcmp(cmd, "diff-scan") == 0 || strcmp(cmd, "ff") == 0 ||
        strcmp(cmd, "recent") == 0 || strcmp(cmd, "listen") == 0 ||
        strcmp(cmd, "who") == 0 || strcmp(cmd, "user") == 0 ||
        strcmp(cmd, "pkgs") == 0)
        return 0;
    *known = 0;
    return ~0u;
}

/* 返回 0=通过，2=用法错误（已向 stderr 逐项说明）。供自检直调：
 * 以 seen 位图构造 options 即可断言处置表，不必起子进程。 */
int ccs_cli_validate_options(const char *cmd, unsigned seen)
{
    int known = 0;
    unsigned allowed = allowed_options_for(cmd, &known);
    if (!known) return 0;
    unsigned bad = seen & ~allowed;
    if (!bad) return 0;
    for (int i = 0; i < OB_COUNT; i++)
        if (bad & OB(i))
            fprintf_term_line(stderr, "ccs-audit：选项 %s 对子命令 %s 不生效，拒绝静默忽略"
                            "（见 --help 各选项适用范围）\n",
                    k_opt_names[i],
                    strcmp(cmd, "__triage__") == 0 ? "（零参数分诊）" : cmd);
    return 2;
}

/* B-P1-1/B-P1-6/B-P2-7/B-P2-8（deep11）：主解析器口径——
 *  - 列表选项重复出现取并集（旧 replace_strvec 只剩最后一个，
 *    作用域静默缩小）；标量重复警告、后值覆盖；
 *  - 空值（--only ""/","/" "、--profile "" 等）一律用法错误 rc=2
 *    （旧空 only 静默变全量作用域，fix 时即全量修复）；
 *  - 值选项支持 --opt=value；-- 结束选项（其后皆位置参数，
 *    以 '-' 开头的路径/模式由此表达）；不做选项缩写；
 *  - 值不得吞已知选项（--config --json 报缺值，不把 --json 当路径）；
 *  - -h/--help/--version 在任意位置识别，但不短路：后续未知选项/
 *    多余参数仍报错（旧 scan --version --bogus rc=0 吞错误）；
 *  - 未知子命令/未知选项/多余参数统一用法错误 rc=2（B-P2-9）。 */
static const struct { const char *name; int bit; } k_main_value_opts[] = {
    { "--config", OB_CONFIG }, { "--profile", OB_PROFILE },
    { "--custom-checks", OB_CUSTOM_CHECKS }, { "--platform", OB_PLATFORM },
    { "--scenario", OB_SCENARIO },
    { "-o", OB_PACK_OUT }, { "--only", OB_ONLY }, { "--skip", OB_SKIP },
    { "--override", OB_OVERRIDE }, { "--exclude", OB_EXCLUDE },
    { "--disable", OB_DISABLE }, { "--undismiss", OB_UNDISMISS },
    { NULL, 0 }
};
static const struct { const char *name; int bit; } k_main_flag_opts[] = {
    { "--show-config", OB_SHOW_CONFIG }, { "--json", OB_JSON },
    { "--quiet", OB_QUIET }, { "--no-color", OB_NO_COLOR },
    { "--yes", OB_YES }, { "--experimental-windows-fix", OB_EXP_WIN },
    { "--allow-cmd-empty-shell", OB_ALLOW_CMD_EMPTY },
    { "--confirm-recursive-delete", OB_CONFIRM_RECURSIVE },
    { "--all", OB_ALL }, { "--dry-run", OB_DRY_RUN },
    { "--all-safe", OB_ALL_SAFE },
    { "--validate-only", OB_VALIDATE_ONLY },
    { "--bake-marker", OB_BAKE_MARKER },
    { "--allow-incomplete-artifact", OB_ALLOW_INCOMPLETE },
    { "--undo-allow-unregistered", OB_UNDO_ALLOW_UNREGISTERED },
    { NULL, 0 }
};
static int main_is_known_opt(const char *a)
{
    if (!a) return 0;
    for (int i = 0; k_main_value_opts[i].name; i++)
        if (strcmp(a, k_main_value_opts[i].name) == 0) return 1;
    for (int i = 0; k_main_flag_opts[i].name; i++)
        if (strcmp(a, k_main_flag_opts[i].name) == 0) return 1;
    return strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0 ||
           strcmp(a, "--version") == 0 || strcmp(a, "--") == 0;
}
static int main_is_known_cmd(const char *cmd)
{
    static const char *const cmds[] = {
        "scan", "show-config", "fix", "auto", "list-checks", "init-config",
        "selftest", "selftest-runtime", "selftest-source", "undo",
        "diff-scan", "pack", "ff", "recent", "listen", "who", "user",
        "pkgs", "forensics", "guesser", "__triage__", NULL
    };
    for (int i = 0; cmds[i]; i++)
        if (strcmp(cmd, cmds[i]) == 0) return 1;
    return 0;
}

static int main_run(int argc, char **argv)
{
    /* 注意：全程序不调用 setlocale —— C locale 锁定是 §3 正则方言规定的前提 */
    eng_set_argv0(argc > 0 ? argv[0] : NULL); /* OpenBSD eng_self_dir 回退依赖 */
#ifndef _WIN32
    /* D4-S7：TMPDIR 影响 forensics/guesser 的 tmpfile()——不可信的 TMPDIR
     *（不存在/非目录/非属主/组或他人可写）会让临时文件落进攻击者控制的
     * 目录；启动时即 unset，tmpfile() 回落到 /tmp。
     * P2-32（deep9）：TMPDIR 恰为 /tmp（或 /tmp/）时静默 unset。 */
    {
        const char *td = getenv("TMPDIR");
        if (td && (strcmp(td, "/tmp") == 0 || strcmp(td, "/tmp/") == 0))
            unsetenv("TMPDIR");
        else if (td && *td) {
            struct stat st;
            if (lstat(td, &st) != 0 || !S_ISDIR(st.st_mode) ||
                st.st_uid != geteuid() || (st.st_mode & 022)) {
                /* B-P2-5：TMPDIR 值走单行净化，不裸打印。 */
                fprintf_term_line(stderr, "ccs-audit：警告：TMPDIR %s 不可信（须为属主是当前用户、"
                                "非符号链接、非组/他人可写的目录），已忽略，临时文件改用 /tmp\n", td);
                unsetenv("TMPDIR");
            }
        }
    }
#endif
    if (argc < 2) {
        /* 零参数安全分诊：扫描 + checklist + 风险提示 + 交互式修复入口，
         * 绝不自动修复（详见 cmd_triage）。 */
        if (registry_check_unique_ids() != 0) return 1;
        struct options opt;
        memset(&opt, 0, sizeof(opt));
        return cmd_triage(&opt);
    }
    const char *cmd = argv[1];
    if (registry_check_unique_ids() != 0) return 1; /* 检查项 id 重复 = 内部错误，fail-fast */
    /* 仅标志、无子命令（如 ./ccs-audit --json）：同样走零参数分诊，
     * 标志照常解析（--json 配零参数只做 JSON 扫描，不提示）。 */
    int triage_mode = (cmd[0] == '-' && cmd[1] != '\0');
    if (triage_mode) cmd = "__triage__";

    /* forensics：选项由 forensics_cmd 自行解析，不走通用选项循环 */
    if (!triage_mode && strcmp(cmd, "forensics") == 0)
        return cmd_forensics(argc - 2, argv + 2);

    /* guesser：选项由 guesser_cmd 自行解析，不走通用选项循环 */
    if (!triage_mode && strcmp(cmd, "guesser") == 0)
        return cmd_guesser(argc - 2, argv + 2);

    struct options opt;
    memset(&opt, 0, sizeof(opt));
    const char *init_path = NULL;
    const char *undo_dir = NULL;
    char **undo_paths = NULL;
    int nundo = 0;
    int help = 0, version = 0, end_opts = 0;
    int rc = 1;

    for (int i = triage_mode ? 1 : 2; i < argc; i++) {
        const char *a = argv[i];
        if (!end_opts && strcmp(a, "--") == 0) { end_opts = 1; continue; }
        if (!end_opts && (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0)) {
            help = 1;
            continue;
        }
        if (!end_opts && strcmp(a, "--version") == 0) { version = 1; continue; }
        if (!end_opts && a[0] == '-' && a[1] != '\0') {
            /* 标志选项（--flag=value 报错） */
            int flag_bit = -1;
            const char *flag_name = NULL;
            for (int k = 0; k_main_flag_opts[k].name; k++) {
                size_t nl = strlen(k_main_flag_opts[k].name);
                if (strcmp(a, k_main_flag_opts[k].name) == 0) {
                    flag_bit = k_main_flag_opts[k].bit;
                    flag_name = k_main_flag_opts[k].name;
                    break;
                }
                if (strncmp(a, k_main_flag_opts[k].name, nl) == 0 && a[nl] == '=') {
                    fprintf_term(stderr, "选项 %s 不接受参数值\n",
                                 k_main_flag_opts[k].name);
                    rc = 2;
                    goto out;
                }
            }
            if (flag_bit >= 0) {
                opt.seen |= OB(flag_bit);
                switch (flag_bit) {
                case OB_SHOW_CONFIG: opt.show_config = 1; break;
                case OB_JSON: opt.json = 1; break;
                case OB_QUIET: opt.quiet = 1; break;
                case OB_NO_COLOR: opt.no_color = 1; break;
                case OB_YES: opt.yes = 1; break;
                case OB_EXP_WIN: opt.exp_win_fix = 1; break;
                case OB_ALLOW_CMD_EMPTY: opt.allow_cmd_empty_shell = 1; break;
                case OB_CONFIRM_RECURSIVE: opt.confirm_recursive_delete = 1; break;
                case OB_ALL: opt.all_flag = 1; g_all_flag = 1; break;
                case OB_DRY_RUN: opt.dry_run = 1; break;
                case OB_ALL_SAFE: opt.all_safe = 1; break;
                case OB_VALIDATE_ONLY: opt.pack_validate_only = 1; break;
                case OB_BAKE_MARKER: opt.pack_bake_marker = 1; break;
                case OB_ALLOW_INCOMPLETE: opt.pack_allow_incomplete_artifact = 1; break;
                case OB_UNDO_ALLOW_UNREGISTERED: opt.undo_allow_unregistered = 1; break;
                default: break;
                }
                (void)flag_name;
                continue;
            }
            /* 值选项：--opt value / --opt=value / -o value / -o=value / -ovalue */
            int val_bit = -1;
            const char *val_name = NULL, *value = NULL;
            for (int k = 0; k_main_value_opts[k].name; k++) {
                const char *nm = k_main_value_opts[k].name;
                size_t nl = strlen(nm);
                if (strcmp(a, nm) == 0) {
                    val_bit = k_main_value_opts[k].bit;
                    val_name = nm;
                    break;
                }
                if (strncmp(a, nm, nl) == 0 && a[nl] == '=') {
                    val_bit = k_main_value_opts[k].bit;
                    val_name = nm;
                    value = a + nl + 1;
                    break;
                }
                if (strcmp(nm, "-o") == 0 && strncmp(a, "-o", 2) == 0 && a[2]) {
                    val_bit = OB_PACK_OUT;
                    val_name = "-o";
                    value = a + 2;
                    break;
                }
            }
            if (val_bit < 0) {
                fprintf_term_line(stderr, "未知选项：%s\n", a);
                usage(stderr);
                rc = 2;
                goto out;
            }
            if (!value) {
                if (i + 1 >= argc || main_is_known_opt(argv[i + 1])) {
                    fprintf_term(stderr, "选项 %s 需要一个参数值\n", val_name);
                    usage(stderr);
                    rc = 2;
                    goto out;
                }
                value = argv[++i];
            }
            if (!*value) {
                fprintf_term(stderr, "选项 %s 的值不得为空（空作用域/空路径拒绝，"
                                     "防脚本变量为空时静默放大作用域）\n", val_name);
                rc = 2;
                goto out;
            }
            int repeat = (opt.seen & OB(val_bit)) != 0;
            opt.seen |= OB(val_bit);
            switch (val_bit) {
            case OB_CONFIG:
                if (repeat) fprintf_term(stderr, "警告：--config 重复给出，后值覆盖前值\n");
                opt.config_path = value; break;
            case OB_PROFILE:
                if (repeat) fprintf_term(stderr, "警告：--profile 重复给出，后值覆盖前值\n");
                opt.profile = value; break;
            case OB_CUSTOM_CHECKS:
                if (repeat) fprintf_term(stderr, "警告：--custom-checks 重复给出，后值覆盖前值\n");
                opt.custom_checks = value; break;
            case OB_SCENARIO:
                if (repeat) fprintf_term(stderr, "警告：--scenario 重复给出，后值覆盖前值\n");
                opt.scenario_path = value; break;
            case OB_PLATFORM:
                if (repeat) fprintf_term(stderr, "警告：--platform 重复给出，后值覆盖前值\n");
                opt.platform = value; break;
            case OB_PACK_OUT:
                if (repeat) fprintf_term(stderr, "警告：-o 重复给出，后值覆盖前值\n");
                opt.pack_out = value; break;
            case OB_ONLY: case OB_SKIP: case OB_OVERRIDE: case OB_EXCLUDE:
            case OB_DISABLE: case OB_UNDISMISS: {
                char ***dst; int *ndst;
                if (val_bit == OB_ONLY) { dst = &opt.only; ndst = &opt.nonly; }
                else if (val_bit == OB_SKIP) { dst = &opt.skip; ndst = &opt.nskip; }
                else if (val_bit == OB_OVERRIDE) { dst = &opt.overridden; ndst = &opt.noverridden; }
                else if (val_bit == OB_EXCLUDE) { dst = &opt.excluded; ndst = &opt.nexcluded; }
                else if (val_bit == OB_DISABLE) { dst = &opt.disable; ndst = &opt.ndisable; }
                else { dst = &opt.undismiss; ndst = &opt.nundismiss; }
                int before = *ndst;
                int parsed = merge_strvec(dst, ndst, value);
                if (parsed == 0) {
                    fprintf_term(stderr, "选项 %s 的值解析出 0 个 id（空列表拒绝，"
                                         "防静默变全量作用域）\n", val_name);
                    rc = 2;
                    goto out;
                }
                if (*ndst == before)
                    fprintf_term(stderr, "警告：选项 %s 本次给出的 id 与先前完全重复，已去重\n",
                                 val_name);
                break;
            }
            default: break;
            }
            continue;
        }
        /* 位置参数 */
        if (strcmp(cmd, "init-config") == 0) {
            if (init_path) {
                fprintf_term_line(stderr, "init-config：多余参数：%s\n", a);
                rc = 2; goto out;
            }
            init_path = a;
        } else if (strcmp(cmd, "undo") == 0) {
            if (!undo_dir) undo_dir = a;
            else {
                undo_paths = xrealloc(undo_paths, (size_t)(nundo + 1) * sizeof(char *));
                undo_paths[nundo++] = argv[i];
            }
        } else if (is_positional_cmd(cmd)) {
            opt.pos = xrealloc(opt.pos, (size_t)(opt.npos + 1) * sizeof(char *));
            opt.pos[opt.npos++] = argv[i];
        } else {
            fprintf_term_line(stderr, "多余参数：%s（子命令 %s 不接受位置参数）\n",
                              a, triage_mode ? "（零参数分诊）" : cmd);
            rc = 2;
            goto out;
        }
    }

    if (!main_is_known_cmd(cmd)) {
        fprintf_term_line(stderr, "未知子命令：%s\n", cmd);
        usage(stderr);
        rc = 2;
        goto out;
    }
    if (help) { usage(stdout); rc = 0; goto out; }
    if (version) { fprintf_term_line(stdout, "ccs-audit %s (build %s)\n", CCS_VERSION, CCS_BUILD_ID); rc = 0; goto out; }

    if (ccs_cli_validate_options(cmd, opt.seen) != 0) { rc = 2; goto out; }

    ui_init(opt.quiet, opt.no_color);

    /* P1-5：cmd_empty 二次确认——配置 bool 是第一道门，本旗标是第二道。 */
    custom_set_cmd_empty_confirmed(opt.allow_cmd_empty_shell);

    /* M2：递归操作二次确认——配置 allow_recursive_delete 是第一道门，
     * 本旗标是第二道；隔离开启时确认门不拦截（删除已优先走隔离）。 */
    txn_set_recursive_delete_confirmed(opt.confirm_recursive_delete);

    if (triage_mode) { rc = cmd_triage(&opt); goto out; }
    if (strcmp(cmd, "scan") == 0) { rc = cmd_scan(&opt); goto out; }
    if (strcmp(cmd, "show-config") == 0) { rc = cmd_show_config(&opt); goto out; }
    if (strcmp(cmd, "fix") == 0) { rc = cmd_fix(&opt); goto out; }
    if (strcmp(cmd, "auto") == 0) { rc = cmd_auto(&opt); goto out; }
    if (strcmp(cmd, "list-checks") == 0) { rc = cmd_list_checks(&opt); goto out; }
    if (strcmp(cmd, "init-config") == 0) { rc = cmd_init_config(init_path); goto out; }
#ifndef CCS_NO_SELFTEST
    if (strcmp(cmd, "selftest") == 0) { ccs_enable_test_root_hooks(); rc = run_selftests(); goto out; }
    if (strcmp(cmd, "selftest-runtime") == 0) { ccs_enable_test_root_hooks(); rc = run_selftests_mode(CCS_ST_MODE_RUNTIME); goto out; }
    if (strcmp(cmd, "selftest-source") == 0) { ccs_enable_test_root_hooks(); rc = run_selftests_mode(CCS_ST_MODE_SOURCE); goto out; }
#else
    if (strcmp(cmd, "selftest") == 0 ||
        strcmp(cmd, "selftest-runtime") == 0 ||
        strcmp(cmd, "selftest-source") == 0) {
        fprintf_term(stderr, "selftest: not included in production build\n");
        rc = 2; goto out;
    }
#endif
    if (strcmp(cmd, "undo") == 0) {
        if (!undo_dir) { fprintf_term(stderr, "undo：需要备份目录参数\n"); rc = 2; goto out; }
        rc = cmd_undo(undo_dir, undo_paths, nundo, &opt);
        goto out;
    }
    if (strcmp(cmd, "diff-scan") == 0) {
        if (opt.npos != 2) { fprintf_term(stderr, "diff-scan：用法 diff-scan <旧.json> <新.json>\n"); rc = 2; goto out; }
        rc = diff_scan_files(opt.pos[0], opt.pos[1], stdout);
        goto out;
    }
    if (strcmp(cmd, "pack") == 0) {
        if (opt.npos > 1) { fprintf_term_line(stderr, "pack：用法 pack <配置路径> [-o 输出]（多余参数：%s）\n", opt.pos[1]); rc = 2; goto out; }
        rc = cmd_pack(&opt); goto out;
    }
    if (strcmp(cmd, "ff") == 0) {
        if (opt.npos < 1 || opt.npos > 2) { fprintf_term(stderr, "ff：用法 ff <模式> [目录]（模式为子串匹配，非 glob）\n"); rc = 2; goto out; }
        rc = ops_ff(opt.pos[0], opt.npos > 1 ? opt.pos[1] : NULL);
        goto out;
    }
    if (strcmp(cmd, "recent") == 0) {
        if (opt.npos > 2) { fprintf_term(stderr, "recent：用法 recent [小时] [目录]\n"); rc = 2; goto out; }
        rc = ops_recent(opt.npos > 0 ? opt.pos[0] : NULL, opt.npos > 1 ? opt.pos[1] : NULL);
        goto out;
    }
    if (strcmp(cmd, "listen") == 0) { rc = ops_listen(); goto out; }
    if (strcmp(cmd, "who") == 0) { rc = ops_who(); goto out; }
    if (strcmp(cmd, "user") == 0) {
        if (opt.npos != 1) { fprintf_term(stderr, "user：用法 user <名>\n"); rc = 2; goto out; }
        rc = ops_user(opt.pos[0]);
        goto out;
    }
    if (strcmp(cmd, "pkgs") == 0) {
        if (opt.npos > 1) { fprintf_term(stderr, "pkgs：用法 pkgs [模式]\n"); rc = 2; goto out; }
        rc = ops_pkgs(opt.npos > 0 ? opt.pos[0] : NULL); goto out;
    }
    fprintf_term_line(stderr, "未知子命令：%s\n", cmd);
    usage(stderr);
    rc = 2;
out:
    options_free(&opt);
    free(undo_paths);
    return rc;
}

int main(int argc, char **argv)
{
    int rc = main_run(argc, argv);
    /* B-P2-13（deep11）：stdout 写失败（/dev/full、管道断开等）
     * 不得假成功——出口 fflush/ferror 检查；已有非零码保留原码
     * （更具体），rc=0 时改 1。 */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf_term(stderr, "ccs-audit：警告：stdout 写入失败，输出可能不完整\n");
        if (rc == 0) rc = 1;
    }
    return rc;
}
