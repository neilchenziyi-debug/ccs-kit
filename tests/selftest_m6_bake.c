/* selftest_m6_bake.c — M6 bake-in 自检（v3 §4.3 / §5.5）。
 *
 * 覆盖：schema validation（拒绝类 + 出厂模板通过）、链上父模板
 * profiles-only 强制校验（M6-C 新行为）、pack 嵌入集解析（原生
 * pack --validate-only 子进程缝）、baked-vs-ambient 分层加载、
 * auto 门禁谓语、fix_tier 生产路径、facts release、cosmocc 锁定，
 * 以及 APE 产物探针（有新鲜 ccs-audit.com 时才跑，否则 SKIP）。
 *
 * 覆盖边界（进程内原生自测测不到，见汇报与任务四终验）：
 *  - /zip baked 层本身只存在于 APE 内：原生进程内用 cfg_load_layered
 *    以 CFG_SRC_BAKED 来源模拟 baked 会话（E/F 组），锁定分层语义；
 *    真实 /zip 回落与 baked 值生效由 J 组 APE 探针与任务四隔离 smoke 覆盖。
 *  - manifest 的 embedded_entries 与产物内 sha256 的一致性：pack 不写
 *    manifest（Makefile 写），故在任务四对新鲜 cp-artifact 实测比对，
 *    不在本文件内假装覆盖。
 *  - ccs_zero_arg_should_fix 的 8 条判定已由 selftest_m1_cli.c 覆盖，
 *    本文件不重复；零参数“只扫描不修复（非交互）”由 J 组 APE 探针覆盖。
 *  - auto 门禁的接线（cmd_auto 调门禁）是 static 函数，本文件只锁定
 *    门禁谓语（F 组）；接线本身由 J 组 APE auto 探针覆盖，变异 ③ 亦以
 *    该探针为转红目标。
 *
 * 模式与 tests/selftest_m1_fixtier.c 一致：mkdtemp 沙箱 + 自有计数器；
 * 子进程探针只跑沙箱内文件与产物副本，不碰仓库根与 /etc。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/schema.h"
#include "../src/core/profile.h"
#include "../src/core/fix_tier.h"
#include "../src/core/facts.h"

/* schema_validate_profiles_only（src/core/schema.c，M6-C）：原型只在
 * main.c 内 extern 声明（不改 schema.h）；本文件同样 extern 声明。 */
extern int schema_validate_profiles_only(const char *path);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m6_bake: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 文件全文是否包含 needle（文件不存在返回 0）。 */
static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    int found = 0;
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return 0; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 0; }
    buf[n] = '\0';
    found = strstr(buf, needle) != NULL;
    free(buf);
    fclose(f);
    return found;
}

/* 文件全文中 needle 出现次数（不存在返回 -1）。 */
static int count_in_file(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    int cnt = 0;
    size_t nl = strlen(needle);
    const char *p;
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return -1; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return -1; }
    buf[n] = '\0';
    p = buf;
    while ((p = strstr(p, needle)) != NULL) { cnt++; p += nl; }
    free(buf);
    fclose(f);
    return cnt;
}

/* 两文件逐字节相等（任一不存在返回 0）。 */
static int files_equal(const char *a, const char *b)
{
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    int eq = 1;
    if (!fa || !fb) {
        if (fa) fclose(fa);
        if (fb) fclose(fb);
        return 0;
    }
    for (;;) {
        int ca = fgetc(fa), cb = fgetc(fb);
        if (ca != cb) { eq = 0; break; }
        if (ca == EOF) break;
    }
    fclose(fa);
    fclose(fb);
    return eq;
}

/* 运行 shell 命令，返回退出码（未正常退出返回 -1）。 */
static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

/* 运行命令并取其 stdout 第一 token（如 sha256sum 的 hex 串）。 */
static int cmd_first_token(const char *cmd, char *out, size_t cap)
{
    FILE *fp = popen(cmd, "r");
    char line[512];
    if (!fp) return -1;
    if (!fgets(line, sizeof(line), fp)) { pclose(fp); return -1; }
    pclose(fp);
    {
        char *sp = line;
        while (*sp && *sp != ' ' && *sp != '\t' && *sp != '\n' && *sp != '\r') sp++;
        *sp = '\0';
    }
    {
        size_t n = strlen(line);
        if (n >= cap) n = cap - 1;
        memcpy(out, line, n);
        out[n] = '\0';
    }
    return 0;
}

/* ---- A 组：schema validation 拒绝类与通过类 ---- */

#define SCHEMA_REJECT(content) do { \
    char *_p = spath("a.conf"); wfile(_p, content); \
    CHECK(schema_validate_file(_p) != 0); spath_release(_p); } while (0)

#define SCHEMA_ACCEPT(content) do { \
    char *_p = spath("a.conf"); wfile(_p, content); \
    CHECK(schema_validate_file(_p) == 0); spath_release(_p); } while (0)

static void test_schema_rejects(void)
{
    SCHEMA_REJECT("[core]\nbogus_key = 1\n");
    SCHEMA_REJECT("[bogus]\nkey = 1\n");
    SCHEMA_REJECT("[profiles.p]\nenabled_checks = no_such_check_xyz\n");
    SCHEMA_REJECT("[profiles.p]\ndisabled_checks = no_such_check_xyz\n");
    SCHEMA_REJECT("[checks.no_such_xyz]\nfix_tier_override = base\n");
    SCHEMA_REJECT("[fix_tier_defaults.base]\nincludes = none\nchecks.no_such_xyz.fix_enabled = 1\n");
    SCHEMA_REJECT("[core]\ndestructive = maybe\n");
    SCHEMA_REJECT("[core]\ndestructive = 2\n");
    SCHEMA_REJECT("[linux.password]\npass_max_days = abc\n");
    SCHEMA_REJECT("[linux.password]\npass_min_len = 3\n");
    SCHEMA_REJECT("[linux.password]\npass_min_len = 65\n");
    SCHEMA_REJECT("[linux.password]\npass_max_days = 0\n");
    SCHEMA_REJECT("[linux.password]\nlockout_attempts = 0\n");
    SCHEMA_REJECT("[core]\nfix_tier = ultra\n");
    SCHEMA_REJECT("[linux.files]\nmedia_action = purge\n");
    SCHEMA_REJECT("[linux.system]\numask = 888\n");
    /* placeholder 残留：以下 6 例均用自由串/列表键写占位值，排除其他
     * 校验的掩盖——只有 placeholder 检查能拒绝它们（变异 ① 的靶子）。 */
    SCHEMA_REJECT("[core]\nlocal_deb_dir = TODO\n");
    SCHEMA_REJECT("[scenario]\nnote = FIXME later\n");
    SCHEMA_REJECT("[core]\noutput_dir = CHANGEME\n");
    SCHEMA_REJECT("[linux.ssh]\nsshd_PermitRootLogin = <...>\n");
    SCHEMA_REJECT("[linux.accounts]\nexpected_users = xxx\n");
    SCHEMA_REJECT("[linux.accounts]\nexpected_users = alice TODO bob\n");
    SCHEMA_REJECT("[linux.accounts]\nremove_unexpected_users = true\n[core]\ndestructive = true\nquarantine_enabled = false\n");
    SCHEMA_REJECT("[linux.files]\nmedia_action = delete\n[core]\ndestructive = true\nquarantine_enabled = false\n");
    SCHEMA_REJECT("[profiles.p]\nenabled_checks = users firewall\ndisabled_checks = firewall\n");
    SCHEMA_REJECT("[profiles.a]\ninherits = zzz_unknown_parent\n");
    SCHEMA_REJECT("[profiles.a]\ninherits = b\n[profiles.b]\ninherits = a\n");
    SCHEMA_REJECT("[profiles.a]\ninherits = a\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.0.on_command = uname -s\ndetect.0.expect = Linux\ndetect.2.on_command = id\ndetect.2.expect = x\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.0.expect = Linux\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.0.on_command = uname -s\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.0.on_command = uname -s\ndetect.0.on_file = /etc/hostname\ndetect.0.expect = Linux\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.any.0.on_command = uname -s\ndetect.any.0.expect = Linux\ndetect.any.2.on_command = id\ndetect.any.2.expect = x\n");
    SCHEMA_REJECT("[checks.users]\nfix_enabled = 1\n");
    SCHEMA_REJECT("[checks.users]\nfix_tier = base\n");
    SCHEMA_REJECT("[checks.users]\nfix_tier_source = baked\n");
    SCHEMA_REJECT("[profile.effective]\nfix_tier = base\n");
    SCHEMA_REJECT("[fix_tier_defaults.base]\nincludes = none\nchecks.users.fix_enabled = 1\n[fix_tier_defaults.cp-core]\nincludes = base\n[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n[fix_tier_defaults.full]\nincludes = cp-aggressive\nchecks.users.fix_enabled = 0\n");
    SCHEMA_REJECT("[fix_tier_defaults.cp-core]\nincludes = none\n");
    SCHEMA_REJECT("[fix_tier_defaults.full]\nincludes = base\n");
    SCHEMA_REJECT("[guesser]\nnope_pattern.weight = 1\n");
    SCHEMA_REJECT("[guesser]\nrecent_modified_file.weight = 2.5\n");
    SCHEMA_REJECT("[guesser]\nrecent_modified_file.enabled = maybe\n");
    SCHEMA_REJECT("[checks.users]\nfix_tier_override = bogus\n");
    SCHEMA_REJECT("[checks.users]\ndifficulty = extreme\n");
    SCHEMA_REJECT("[linux.password]\nbogus_key = 1\n");
    SCHEMA_REJECT("[overrides]\ndismissed = no_such_check_xyz\n");
    SCHEMA_REJECT("[fix_tier_defaults.base]\nbogus = 1\n");
    SCHEMA_REJECT("[fix_tier_defaults.banana]\nincludes = none\n");
    SCHEMA_REJECT("[core]\ncmd_timeout_secs = 0\n");
    SCHEMA_REJECT("[core]\ncmd_timeout_secs = 3601\n");
    SCHEMA_REJECT("[linux.password]\npass_warn_age = 1000\n");
    SCHEMA_REJECT("[windows.password]\nlockout_threshold = 0\n");
    SCHEMA_REJECT("[bsd.login]\nmin_password_len = 3\n");
    SCHEMA_REJECT("[linux.system]\numask = 08\n");
    SCHEMA_REJECT("[guesser]\nrecent_modified_file.weight = 2.0001\n");
    SCHEMA_REJECT("[guesser]\nrecent_modified_file.weight = -0.1\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.0.on_command = uname -s\ndetect.0.expect_exit = abc\n");
    SCHEMA_REJECT("[profiles.p]\nfix_tier = bogus\n");
    SCHEMA_REJECT("[profiles.p]\ninherits = \n");
    SCHEMA_REJECT("[profiles.p]\nscenario_prompts. = x\n");
    SCHEMA_REJECT("[profiles.p]\nchecks.no_such.fix_tier_override = audit-only\n");
    SCHEMA_REJECT("[checks.users]\nexpected_values. = x\n");
    SCHEMA_REJECT("[linux.files]\nsuspicious_max_kb = -1\n");
    SCHEMA_REJECT("[windows.network]\nlm_compatibility_level = 6\n");
    SCHEMA_REJECT("[profiles.p]\ndetect.any.0.on_command = uname -s\n");
    /* 同一 id 分属两个 profile 的 enabled/disabled 不冲突（本文件内只有一个 profile 时不触发；
     * 此处是单 profile 内 enabled∩disabled 的对照：换名后无交集即通过，见 accepts 组）。 */
    SCHEMA_REJECT("[profiles.p]\nenabled_checks = users\ndisabled_checks = users\n");
}

static void test_schema_accepts(void)
{
    SCHEMA_ACCEPT("[core]\nfix_tier = cp-core\n");
    SCHEMA_ACCEPT("[core]\nfix_tier = cp-core\n[scenario]\nanything_goes = yes\n");
    SCHEMA_ACCEPT("[linux.ssh]\nsshd_PermitRootLogin = no\n");
    SCHEMA_ACCEPT("[linux.system]\numask = 027\n");
    /* deep11 A-P2-7：xxxx（x>=3 独立 token）触发 placeholder；
     * 数据键 known_passwords 豁免（合法弱口令数据）。 */
    SCHEMA_REJECT("[linux.accounts]\nexpected_users = xxxx\n");
    SCHEMA_ACCEPT("[linux.accounts]\nknown_passwords = xxxx TODO123 changeme\n");
    SCHEMA_REJECT("[core]\noutput_dir = todo\n");
    SCHEMA_REJECT("[linux.accounts]\nexpected_users = <password>\n");
    SCHEMA_ACCEPT("[linux.accounts]\nremove_unexpected_users = true\n[core]\ndestructive = true\nquarantine_enabled = true\n");
    SCHEMA_ACCEPT("[linux.files]\nmedia_action = delete\n[core]\ndestructive = true\nquarantine_enabled = true\n");
    /* destructive 开但无自动删除动作：不构成危险组合。 */
    SCHEMA_ACCEPT("[core]\ndestructive = true\nquarantine_enabled = false\n");
    SCHEMA_ACCEPT("[profiles.p]\nenabled_checks = users firewall\ndisabled_checks = sshd\n");
    SCHEMA_ACCEPT("[profiles.p]\ninherits = none\nfix_tier = base\n");
    SCHEMA_ACCEPT("[profiles.p]\ndetect.0.on_command = uname -s\ndetect.0.expect = Linux\n");
    SCHEMA_ACCEPT("[fix_tier_defaults.base]\nincludes = none\nchecks.users.fix_enabled = 0\n[fix_tier_defaults.cp-core]\nincludes = base\n[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n[fix_tier_defaults.full]\nincludes = cp-aggressive\nchecks.users.fix_enabled = 1\n");
    SCHEMA_ACCEPT("[fix_tier_defaults.base]\nincludes = none\n[fix_tier_defaults.cp-core]\nincludes = base\n[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n[fix_tier_defaults.full]\nincludes = cp-aggressive\n");
    SCHEMA_ACCEPT("[guesser]\nrecent_modified_file.weight = 1.5\nrecent_modified_file.enabled = true\n");
    /* fix_tier_defaults.conf 内已书面注明的前瞻声明（Windows 项待对齐）。 */
    SCHEMA_ACCEPT("[fix_tier_defaults.full]\nincludes = cp-aggressive\nchecks.lsass_ppl.fix_enabled = 1\nchecks.vbs_credguard.fix_enabled = 1\nchecks.asr_rules.fix_enabled = 1\n");
    SCHEMA_ACCEPT("[checks.users]\nfix_tier_override = audit-only\n");
    SCHEMA_REJECT("[checks.users]\ndifficulty = deep\n"); /* deep11 A-P2-4：顶层 difficulty 无消费方 */
    SCHEMA_ACCEPT("[overrides]\ndismissed = users\n");
    SCHEMA_ACCEPT("[core]\ncmd_timeout_secs = 3600\n");
    SCHEMA_ACCEPT("[core]\ncmd_timeout_secs = 1\n");
    SCHEMA_ACCEPT("[linux.password]\npass_min_len = 4\n");
    SCHEMA_ACCEPT("[linux.password]\npass_min_len = 64\n");
    SCHEMA_ACCEPT("[linux.system]\numask = 0277\n");
    SCHEMA_ACCEPT("[guesser]\nrecent_modified_file.weight = 0\n");
    SCHEMA_ACCEPT("[guesser]\nrecent_modified_file.weight = 2\n");
    SCHEMA_ACCEPT("[profiles.p]\ndetect.0.on_command = uname -s\ndetect.0.expect_exit = 0\n");
    SCHEMA_ACCEPT("[profiles.p]\ndetect.0.on_file = /etc/hostname\ndetect.0.exists = yes\n");
    SCHEMA_ACCEPT("[profiles.p]\nchecks.users.fix_tier_override = audit-only\n");
    SCHEMA_ACCEPT("[profiles.p]\nchecks.users.expected_values.foo = bar\n");
    SCHEMA_ACCEPT("[profiles.p]\nscenario_prompts.read_readme = read it\n");
    SCHEMA_ACCEPT("[linux.files]\nsuspicious_max_kb = 1048576\n");
    SCHEMA_ACCEPT("[windows.network]\nlm_compatibility_level = 5\n");
    /* 跨 profile 不冲突：p 启用 users、q 禁用 users，各自合法。 */
    SCHEMA_ACCEPT("[profiles.p]\nenabled_checks = users\n[profiles.q]\ndisabled_checks = users\n");
    /* inherits 可指向出厂模板名（单文件校验放行 builtin 父）。 */
    SCHEMA_ACCEPT("[profiles.team]\ninherits = cp-debian\nfix_tier = cp-core\n");
}

/* ---- B 组：链上父模板 profiles-only 强制校验（M6-C 新行为） ---- */

#define PONLY_REJECT(content) do { \
    char *_p = spath("b.conf"); wfile(_p, content); \
    CHECK(schema_validate_profiles_only(_p) != 0); spath_release(_p); } while (0)

#define PONLY_ACCEPT(content) do { \
    char *_p = spath("b.conf"); wfile(_p, content); \
    CHECK(schema_validate_profiles_only(_p) == 0); spath_release(_p); } while (0)

static void test_profiles_only(void)
{
    PONLY_ACCEPT("[profiles.base]\ninherits = none\nfix_tier = base\n");
    PONLY_ACCEPT("[profiles.a]\ninherits = none\n[profiles.b]\ninherits = a\n");
    PONLY_ACCEPT("");
    PONLY_ACCEPT("# only comments\n; and more comments\n");
    PONLY_ACCEPT("[profiles.p]\n# comment inside\ninherits = none\n");
    PONLY_REJECT("[profiles.p]\ninherits = none\n[core]\nfix_tier = base\n");
    PONLY_REJECT("[core]\nfix_tier = base\n[profiles.p]\ninherits = none\n");
    PONLY_REJECT("[profiles.p]\ninherits = none\n[checks.users]\nfix_tier_override = audit-only\n");
    PONLY_REJECT("[profiles.p]\ninherits = none\n[fix_tier_defaults.base]\nincludes = none\n");
    PONLY_REJECT("[profiles.p]\ninherits = none\n[scenario]\nnote = x\n");
    PONLY_REJECT("[profiles]\ninherits = none\n");
    PONLY_REJECT("[profiles.a.b]\ninherits = none\n");
    PONLY_REJECT("[profilesx]\ninherits = none\n");
    /* 出厂模板全部只含 profiles 段；默认表含非 profiles 段，须拒绝。 */
    {
        static const char *const names[] = {
            "generic.conf", "general-linux.conf", "debian12.conf", "mint21.conf",
            "win11.conf", "windows-server.conf",
            "cp-mint.conf", "cp-debian.conf", "cp-win11.conf", "cp-winsrv.conf",
        "cp-server2022.conf",
            "cp-server2022.conf",
        };
        size_t i;
        char path[PATH_MAX];
        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            snprintf(path, sizeof(path), "configs/profiles/%s", names[i]);
            CHECK(schema_validate_profiles_only(path) == 0);
        }
        CHECK(schema_validate_profiles_only("configs/fix_tier_defaults.conf") != 0);
    }
}

/* ---- C 组：11 个出厂模板全部通过 schema validation ---- */

static void test_factory_templates_schema(void)
{
    static const char *const names[] = {
        "generic.conf", "general-linux.conf", "debian12.conf", "mint21.conf",
        "win11.conf", "windows-server.conf",
        "cp-mint.conf", "cp-debian.conf", "cp-win11.conf", "cp-winsrv.conf",
        "cp-server2022.conf",
            "cp-server2022.conf",
    };
    size_t i;
    char path[PATH_MAX];
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        snprintf(path, sizeof(path), "configs/profiles/%s", names[i]);
        CHECK(schema_validate_file(path) == 0);
    }
    CHECK(schema_validate_file("configs/fix_tier_defaults.conf") == 0);
}

/* ---- D 组：pack 嵌入集解析（原生 pack --validate-only 子进程缝） ----
 * 子进程即本 selftest 二进制（./ccs-audit），cwd 切进沙箱以隔离
 * ./configs/profiles；CCS_AUDIT_PROFILES_DIR 先 unset，用后恢复。 */
static int ape_is_fresh(void); /* 定义在 J 组；D 组在 APE 内复用其新鲜度门 */

/* 子进程复用路径：原生构建用 /proc/self/exe；APE 内 /proc/self/exe
 * 指向 loader（~/.ape-1.10），复用它会令 loader 去找名为 pack 的程序
 *（“ape error: pack: not found”），故改用 GetProgramExecutableName()
 *（恒为 .com 的绝对路径）。APE 下另须 .com 新鲜，否则子进程是旧版，
 * 整组 SKIP（与 J 组同一新鲜度门）。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int m6_self_exe(char *buf, size_t cap)
{
#ifdef __COSMOPOLITAN__
    const char *gp = GetProgramExecutableName();
    if (!gp || !*gp) return -1;
    snprintf(buf, cap, "%s", gp);
    return 0;
#else
    ssize_t n = readlink("/proc/self/exe", buf, cap - 1);
    if (n < 0) return -1;
    buf[n] = '\0';
    return 0;
#endif
}

static int run_pack_validate(const char *self, const char *conf,
                             const char *out, const char *err)
{
    char *cmd = str_fmt("cd '%s' && '%s' pack --validate-only '%s' >'%s' 2>'%s'",
                        g_sandbox, self, conf, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    return rc;
}

static void test_pack_validate_only(void)
{
    char self[PATH_MAX];
    char *old_env = NULL;
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    if (e) old_env = xstrdup(e);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
#ifdef __COSMOPOLITAN__
    /* APE 内子进程即磁盘上的 .com：须新鲜，否则跳过本组（J 组同门）。 */
    if (!ape_is_fresh()) {
        SKIP("./ccs-audit.com 不存在或 stale，pack 子进程组在 APE 内跳过");
        goto restore;
    }
#endif
    if (m6_self_exe(self, sizeof(self)) != 0) {
        SKIP("无法取自身路径，pack 子进程组跳过");
        goto restore;
    }
    CHECK(access(self, X_OK) == 0);
    /* 准备 pack 沙箱：team → mid → base 三级链 + 默认表。 */
    wfile(spath("pack/team.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.team]\ninherits = mid\nfix_tier = cp-core\n");
    wfile(spath("pack/mid.conf"),
          "[profiles.mid]\ninherits = base\nfix_tier = base\n");
    wfile(spath("pack/base.conf"),
          "[profiles.base]\ninherits = none\nfix_tier = base\n");
    /* 2026-12-06d M1：pack 缺回落画像 generic.conf 即 fail-closed；
     * 本组固件须自带 generic.conf，否则好链用例在 M1 后被拒。 */
    wfile(spath("pack/generic.conf"),
          "[profiles.generic]\ninherits = none\nfix_tier = base\nenabled_checks =\n");
    wfile(spath("fix_tier_defaults.conf"),
          "[fix_tier_defaults.base]\nincludes = none\nchecks.users.fix_enabled = 1\n"
          "[fix_tier_defaults.cp-core]\nincludes = base\n"
          "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n"
          "[fix_tier_defaults.full]\nincludes = cp-aggressive\n");
    wfile(spath("pack/badparent.conf"),
          "[profiles.badparent]\ninherits = none\nfix_tier = base\n[core]\nfix_tier = base\n");
    wfile(spath("pack/team-bad.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.teambad]\ninherits = badparent\nfix_tier = cp-core\n");
    wfile(spath("pack/team-unknown.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.teamunk]\ninherits = nosuchparent\nfix_tier = cp-core\n");
    wfile(spath("pack/cyc-a.conf"),
          "[profiles.cyc-a]\ninherits = cyc-b\n");
    wfile(spath("pack/cyc-b.conf"),
          "[profiles.cyc-b]\ninherits = cyc-a\n");
    wfile(spath("pack/team-cyc.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.teamcyc]\ninherits = cyc-a\nfix_tier = cp-core\n");
    wfile(spath("pack/parentbadid.conf"),
          "[profiles.parentbadid]\ninherits = none\nfix_tier = base\nenabled_checks = no_such_check_xyz\n");
    wfile(spath("pack/team-badid.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.teambadid]\ninherits = parentbadid\nfix_tier = cp-core\n");
    /* 好链：2 个父模板 + 默认表。 */
    CHECK(run_pack_validate(self, "pack/team.conf", "pack/v.out", "pack/v.err") == 0);
    CHECK(file_contains(spath("pack/v.out"), "继承链父模板 2 个"));
    CHECK(file_contains(spath("pack/v.out"), "含 fix_tier_defaults.conf"));
    /* 链上父模板含非 profiles 段（M6-C 新行为）：拒绝，无产物。 */
    CHECK(run_pack_validate(self, "pack/team-bad.conf", "pack/vb.out", "pack/vb.err") != 0);
    CHECK(file_contains(spath("pack/vb.err"), "非 profiles 段"));
    CHECK(file_contains(spath("pack/vb.err"), "拒绝 bake"));
    /* 未知父：拒绝。 */
    CHECK(run_pack_validate(self, "pack/team-unknown.conf", "pack/vu.out", "pack/vu.err") != 0);
    CHECK(file_contains(spath("pack/vu.err"), "未找到对应的模板文件"));
    /* 继承成环：拒绝。 */
    CHECK(run_pack_validate(self, "pack/team-cyc.conf", "pack/vc.out", "pack/vc.err") != 0);
    CHECK(file_contains(spath("pack/vc.err"), "继承成环"));
    /* 父模板含未知 check id：拒绝。 */
    CHECK(run_pack_validate(self, "pack/team-badid.conf", "pack/vd.out", "pack/vd.err") != 0);
    CHECK(file_contains(spath("pack/vd.err"), "未知 check id"));
    /* validate-only 从不产出 artifact：沙箱内无任何 .com。 */
    CHECK(access(spath("pack/ccs-audit-packed.com"), F_OK) != 0);
    CHECK(access(spath("ccs-audit-packed.com"), F_OK) != 0);
    /* 无链的 team（inherits = none）：父模板 0 个，仍通过。 */
    wfile(spath("pack/team-solo.conf"),
          "[core]\nfix_tier = cp-core\n[profiles.solo]\ninherits = none\nfix_tier = cp-core\n");
    CHECK(run_pack_validate(self, "pack/team-solo.conf", "pack/vs.out", "pack/vs.err") == 0);
    CHECK(file_contains(spath("pack/vs.out"), "继承链父模板 0 个"));
    CHECK(!file_contains(spath("pack/vs.err"), "拒绝 bake"));
    /* 不存在的配置文件：拒绝。 */
    CHECK(run_pack_validate(self, "pack/no-such.conf", "pack/vn.out", "pack/vn.err") != 0);
    CHECK(file_contains(spath("pack/vn.err"), "配置文件不存在"));
restore:
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
}

/* ---- E 组：baked-vs-ambient 分层加载（cfg_load_layered 单元行为） ----
 * 原生进程内无 /zip，故以 CFG_SRC_BAKED 来源直接模拟 baked 会话；
 * 真实 /zip baked 层由 J 组 APE 探针与任务四隔离 smoke 覆盖。 */

static void test_baked_vs_ambient(void)
{
    char *amb, *bak, *exp;
    amb = spath("amb.conf");
    bak = spath("bak.conf");
    exp = spath("exp.conf");
    /* 1：baked 未显式允许 ambient → ambient 全部清除并计数。
     * 计数语义：baked 层加载时先覆写同名键（来源翻为 baked），清除时
     * 只计来源仍为 ambient 的条目——与 baked 同名的 ambient 键是被
     * “取代”而非“清除”，不计入 suppressed（此处 fix_tier 即此例）。 */
    wfile(amb, "[core]\nfix_tier = base\n[linux.password]\npass_min_len = 12\n");
    wfile(bak, "[core]\nfix_tier = cp-core\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_baked_loaded() == 1);
    CHECK(cfg_ambient_allowed_by_baked() == 0);
    CHECK(cfg_ambient_suppressed_count() == 1);
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    CHECK(cfg_get("linux.password", "pass_min_len") == NULL);
    CHECK(cfg_source_of("core", "fix_tier") == CFG_SRC_BAKED);
    /* 1b：与 baked 无交集的 ambient 键全部被清除，计数 = 条目数。 */
    wfile(amb, "[linux.password]\npass_min_len = 12\n[linux.ssh]\nmax_auth_tries = 5\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_ambient_suppressed_count() == 2);
    CHECK(cfg_get("linux.password", "pass_min_len") == NULL);
    CHECK(cfg_get("linux.ssh", "max_auth_tries") == NULL);
    /* 2：baked 显式允许 ambient → ambient 保留，baked 仍优先。 */
    wfile(amb, "[core]\nfix_tier = base\n[linux.password]\npass_min_len = 12\n");
    wfile(bak, "[core]\nfix_tier = cp-core\nallow_ambient_config = true\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_baked_loaded() == 1);
    CHECK(cfg_ambient_allowed_by_baked() == 1);
    CHECK(cfg_ambient_suppressed_count() == 0);
    {
        const char *v = cfg_get("linux.password", "pass_min_len");
        CHECK(v && strcmp(v, "12") == 0);
    }
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    CHECK(cfg_source_of("core", "allow_ambient_config") == CFG_SRC_BAKED);
    /* 3：ambient 自己写的 allow 不算允许（只认 baked 层自身的键）。 */
    wfile(amb, "[core]\nfix_tier = base\nallow_ambient_config = true\n[linux.password]\npass_min_len = 12\n");
    wfile(bak, "[core]\nfix_tier = cp-core\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_ambient_allowed_by_baked() == 0);
    CHECK(cfg_ambient_suppressed_count() == 2); /* allow 键 + pass_min_len；fix_tier 被取代不计 */
    CHECK(cfg_get("core", "allow_ambient_config") == NULL);
    CHECK(cfg_get("linux.password", "pass_min_len") == NULL);
    /* 4：显式 --config 在 baked 之后加载，不受清除影响且胜出。 */
    wfile(amb, "[core]\nfix_tier = base\n[linux.password]\npass_min_len = 12\n");
    wfile(bak, "[core]\nfix_tier = cp-core\n");
    wfile(exp, "[core]\nfix_tier = full\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_load_layered(exp, CFG_SRC_EXPLICIT) == 0);
    CHECK(cfg_ambient_suppressed_count() == 1); /* fix_tier 被取代不计，只计 pass_min_len */
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "full") == 0);
    }
    CHECK(cfg_source_of("core", "fix_tier") == CFG_SRC_EXPLICIT);
    spath_release(amb);
    spath_release(bak);
    spath_release(exp);
    cfg_reset();
    cfg_reset_load_audit();
}

/* ---- F 组：auto 门禁谓语（与 cmd_auto 的 baked 门禁同一谓语） ----
 * cmd_auto 本身是 static，本组锁定“什么来源的授权算数”；接线由
 * J 组 APE auto 探针覆盖（变异 ③ 的转红目标）。 */

static int m6_auto_gate_allows(void)
{
    int asrc = cfg_source_of("core", "auto_fix_authorized");
    return cfg_get_bool("core", "auto_fix_authorized", 0) &&
           (asrc == CFG_SRC_BAKED || asrc == CFG_SRC_EXPLICIT);
}

static void test_auto_gate_predicate(void)
{
    char *amb, *bak, *exp;
    amb = spath("amb.conf");
    bak = spath("bak.conf");
    exp = spath("exp.conf");
    /* baked 未授权 → 拒绝。 */
    wfile(bak, "[core]\nfix_tier = cp-core\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_baked_loaded() == 1);
    CHECK(m6_auto_gate_allows() == 0);
    /* baked 显式授权 → 放行，来源 baked。 */
    wfile(bak, "[core]\nfix_tier = cp-core\nauto_fix_authorized = true\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(m6_auto_gate_allows() == 1);
    CHECK(cfg_source_of("core", "auto_fix_authorized") == CFG_SRC_BAKED);
    /* baked 显式拒绝 → 拒绝。 */
    wfile(bak, "[core]\nfix_tier = cp-core\nauto_fix_authorized = false\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(m6_auto_gate_allows() == 0);
    /* ambient 授权、baked 未允许 ambient → 授权键随 ambient 被清除。 */
    wfile(amb, "[core]\nauto_fix_authorized = true\n");
    wfile(bak, "[core]\nfix_tier = cp-core\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_get("core", "auto_fix_authorized") == NULL);
    CHECK(m6_auto_gate_allows() == 0);
    /* baked 授权 + ambient 也写授权 → 仍以 baked 来源放行。 */
    wfile(bak, "[core]\nfix_tier = cp-core\nauto_fix_authorized = true\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(m6_auto_gate_allows() == 1);
    CHECK(cfg_source_of("core", "auto_fix_authorized") == CFG_SRC_BAKED);
    /* 显式 --config 授权 → 放行，来源 explicit。 */
    wfile(bak, "[core]\nfix_tier = cp-core\n");
    wfile(exp, "[core]\nauto_fix_authorized = true\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_load_layered(exp, CFG_SRC_EXPLICIT) == 0);
    CHECK(m6_auto_gate_allows() == 1);
    CHECK(cfg_source_of("core", "auto_fix_authorized") == CFG_SRC_EXPLICIT);
    /* 显式拒绝覆盖 baked 授权 → 拒绝。 */
    wfile(bak, "[core]\nfix_tier = cp-core\nauto_fix_authorized = true\n");
    wfile(exp, "[core]\nauto_fix_authorized = false\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_load_layered(exp, CFG_SRC_EXPLICIT) == 0);
    CHECK(m6_auto_gate_allows() == 0);
    /* 显式文件未写该键 → baked 授权保留。 */
    wfile(exp, "[core]\nfix_tier = full\n");
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(bak, CFG_SRC_BAKED) == 0);
    CHECK(cfg_load_layered(exp, CFG_SRC_EXPLICIT) == 0);
    CHECK(m6_auto_gate_allows() == 1);
    /* 无 baked 层时门禁谓语恒为拒绝（cfg_baked_loaded 亦为 0）。 */
    cfg_reset();
    cfg_reset_load_audit();
    CHECK(cfg_load_layered(amb, CFG_SRC_CONFIG) == 0);
    CHECK(cfg_baked_loaded() == 0);
    CHECK(m6_auto_gate_allows() == 0);
    spath_release(amb);
    spath_release(bak);
    spath_release(exp);
    cfg_reset();
    cfg_reset_load_audit();
}

/* ---- G 组：fix_tier 默认表生产路径 ----
 * profile_load_all(NULL, "cp-debian") 是真实生产路径：出厂默认表 +
 * 模板目录分层加载、选中 cp-debian、写入 profile 内 override、求值。
 * CCS_AUDIT_PROFILES_DIR 先 unset，用后恢复。 */

static void test_fixtier_production(void)
{
    char *old_env = NULL;
    const char *e = getenv("CCS_AUDIT_PROFILES_DIR");
    if (e) old_env = xstrdup(e);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    CHECK(profile_load_all(NULL, "cp-debian") == 0);
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    {
        const char *v = cfg_get("profile.effective", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    /* cp-core 档：services_strict 未开放；deep14 B 安全栈/
     * system_hardening/auditd_rules/aide 经 cp 画像 override 回 cp-core。 */
    CHECK(fix_tier_check_enabled("services_strict") == 0);
    CHECK(fix_tier_check_tier("services_strict") == 2);
    CHECK(fix_tier_check_enabled("system_hardening") == 1);
    CHECK(fix_tier_check_tier("system_hardening") == FIX_TIER_CP_CORE);
    CHECK(fix_tier_check_enabled("apparmor_status") == 0);
    CHECK(fix_tier_check_tier("apparmor_status") == 3);
    CHECK(fix_tier_check_enabled("auditd_rules") == 1);
    CHECK(fix_tier_check_tier("auditd_rules") == FIX_TIER_CP_CORE);
    CHECK(fix_tier_check_enabled("aide_integrity") == 1);
    CHECK(fix_tier_check_tier("aide_integrity") == FIX_TIER_CP_CORE);
    /* persistence_cron 自 deep13 B 起 cp 模板 override cp-core 放行。 */
    CHECK(fix_tier_check_enabled("persistence_cron") == 1);
    CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_CP_CORE);
    /* 未声明项缺省 base、启用。 */
    CHECK(fix_tier_check_enabled("users") == 1);
    CHECK(fix_tier_check_tier("users") == 0);
    /* 四档严格包含：逐档求值，5 项已知危险加固项的启用序列单调不减。 */
    {
        static const char *const tiers[4] = {
            "base", "cp-core", "cp-aggressive", "full"
        };
        static const char *const ids[5] = {
            "apparmor_status", "auditd_rules", "aide_integrity",
            "services_strict", "system_hardening"
        };
        static const int want[5][4] = {
            { 0, 0, 0, 1 }, { 0, 1, 1, 1 }, { 0, 1, 1, 1 },
            { 0, 0, 1, 1 }, { 0, 1, 1, 1 }
        };
        int t, k;
        for (t = 0; t < 4; t++) {
            cfg_set_sourced("core", "fix_tier", tiers[t], CFG_SRC_BUILTIN_TEMPLATE);
            CHECK(fix_tier_evaluate() == 0);
            for (k = 0; k < 5; k++)
                CHECK(fix_tier_check_enabled(ids[k]) == want[k][t]);
        }
        /* full 档下 persistence_cron 的 cp-core override 仍启用。 */
        CHECK(fix_tier_check_enabled("persistence_cron") == 1);
        CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_CP_CORE);
    }
    /* 其余出厂 CP 模板同样可加载（状态不依赖后续断言）。 */
    CHECK(profile_load_all(NULL, "cp-mint") == 0);
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    CHECK(fix_tier_check_enabled("persistence_cron") == 1);
    CHECK(fix_tier_check_tier("persistence_cron") == FIX_TIER_CP_CORE);
    CHECK(profile_load_all(NULL, "cp-win11") == 0);
    {
        const char *v = cfg_get("core", "fix_tier");
        CHECK(v && strcmp(v, "cp-core") == 0);
    }
    /* 未知显式 profile 拒绝加载。 */
    CHECK(profile_load_all(NULL, "no-such-profile") != 0);
    /* 生效启用集是展开后的全集：含 users 与 persistence_cron。 */
    CHECK(profile_load_all(NULL, "cp-debian") == 0);
    {
        const char *v = cfg_get("profile.effective", "enabled_checks");
        CHECK(v && strstr(v, "users") != NULL);
        CHECK(v && strstr(v, "persistence_cron") != NULL);
    }
    if (old_env) { setenv("CCS_AUDIT_PROFILES_DIR", old_env, 1); free(old_env); }
}

/* ---- H 组：facts release（行为级断言，不测泄漏数值） ---- */

static void test_facts_release(void)
{
    struct fact_set *f1, *f2, *fs;
    f1 = facts_collect_cached();
    CHECK(f1 != NULL);
    CHECK(facts_collect_cached() == f1);
    facts_cached_release();
    facts_cached_release(); /* 重复释放无害。 */
    f2 = facts_collect_cached();
    CHECK(f2 != NULL);
    facts_cached_release();
    facts_cached_release();
    CHECK(facts_collect_cached() != NULL);
    facts_cached_release();
    /* 注入 fake 事实集后释放、再采集仍可用。 */
    fs = facts_new_empty();
    CHECK(fs != NULL);
    facts_put(fs, "os.name", "Linux");
    facts_cached_inject(fs);
    CHECK(facts_collect_cached() == fs);
    {
        const char *v = fact_get(facts_collect_cached(), "os.name");
        CHECK(v && strcmp(v, "Linux") == 0);
    }
    facts_cached_release();
    facts_cached_release();
    CHECK(facts_collect_cached() != NULL);
    facts_cached_release();
    /* 裸采集/释放路径。 */
    fs = facts_collect();
    CHECK(fs != NULL);
    facts_free(fs);
    /* NULL 注入无操作；缺失键返回 NULL。 */
    facts_cached_inject(NULL);
    CHECK(facts_collect_cached() != NULL);
    CHECK(fact_get(facts_collect_cached(), "no.such.fact.key") == NULL);
    facts_cached_release();
}

/* ---- I 组：cosmocc 锁定（VERSION 文件与 Makefile 一致） ---- */

static int read_version_value(const char *path, const char *prefix,
                              char *out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    char *p, *e;
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return -1; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return -1; }
    buf[n] = '\0';
    fclose(f);
    p = strstr(buf, prefix);
    if (!p) { free(buf); return -1; }
    p += strlen(prefix);
    e = p;
    while (*e && *e != '\n' && *e != '\r' && *e != ' ' && *e != '\t') e++;
    if ((size_t)(e - p) >= cap) { free(buf); return -1; }
    memcpy(out, p, (size_t)(e - p));
    out[e - p] = '\0';
    free(buf);
    return 0;
}

static void test_cosmocc_lock(void)
{
    char v_file[64], v_make[64];
    CHECK(file_contains("tools/cosmocc/VERSION", "version: 4.0.2"));
    CHECK(file_contains("tools/cosmocc/VERSION", "sha256: "));
    CHECK(file_contains("tools/cosmocc/VERSION", "download_url: "));
    CHECK(file_contains("tools/cosmocc/VERSION", "install_path: "));
    CHECK(file_contains("Makefile", "COSMOCC_VERSION := 4.0.2"));
    CHECK(read_version_value("tools/cosmocc/VERSION", "version: ", v_file, sizeof(v_file)) == 0);
    CHECK(read_version_value("Makefile", "COSMOCC_VERSION := ", v_make, sizeof(v_make)) == 0);
    CHECK(strcmp(v_file, v_make) == 0);
    CHECK(strcmp(v_file, "4.0.2") == 0);
    CHECK(count_in_file("Makefile", "COSMOCC_VERSION :=") == 1);
    CHECK(count_in_file("tools/cosmocc/VERSION", "version: 4.0.2") == 1);
}

/* ---- J 组：APE 产物探针（仅当 ./ccs-audit.com 新鲜时跑） ----
 * 新鲜 = 存在、可执行、且 mtime 不早于任一相关产品源码；否则整组
 * SKIP（make selftest 通常先于 make cosmo 跑，.com  stale 时跳过是
 * 预期行为；任务四在 make cosmo 之后再跑一次 selftest 即覆盖本组）。
 * 本组覆盖：真实 pack 的内嵌条目集合、zip 唯一性、重复 pack 幂等、
 * 坏链拒绝且无产物、unzip -p 提取 sha256 与源文件一致、安全分诊
 * 标记有/无、隔离空目录 show-config、auto 门禁接线、零参数非交互
 * 只扫描。manifest 一致性不在此（manifest 由 Makefile 写，任务四验）。 */

static int ape_is_fresh(void)
{
    static const char *const srcs[] = {
        "src/main.c", "src/core/schema.c", "src/config.c",
        "src/core/profile.c", "src/core/fix_tier.c", "src/core/facts.c",
        "src/core/registry.c", "src/core/detect.c",
    };
    struct stat stc, sts;
    size_t i;
    if (access("./ccs-audit.com", X_OK) != 0) return 0;
    if (stat("./ccs-audit.com", &stc) != 0) return 0;
    for (i = 0; i < sizeof(srcs) / sizeof(srcs[0]); i++) {
        if (stat(srcs[i], &sts) == 0 && sts.st_mtime > stc.st_mtime) return 0;
    }
    return 1;
}

static int zip_entry_sha256(const char *artifact, const char *entry,
                            char *out, size_t cap)
{
    char *cmd = str_fmt("unzip -p '%s' '%s' | sha256sum", artifact, entry);
    int rc = cmd_first_token(cmd, out, cap);
    free(cmd);
    return rc;
}

static int file_sha256(const char *path, char *out, size_t cap)
{
    char *cmd = str_fmt("sha256sum '%s'", path);
    int rc = cmd_first_token(cmd, out, cap);
    free(cmd);
    return rc;
}

static void test_ape_pack(void)
{
    char *ape_dir, *iso_dir, *iso_auto_dir;
    char *cmd;
    char h_src[65], h_zip[65];
    if (!ape_is_fresh()) {
        SKIP("./ccs-audit.com 不存在或 stale（未随当前源码重建），APE 探针组跳过；任务四 make cosmo 后重跑即覆盖");
        return;
    }
    ape_dir = spath("ape");
    iso_dir = spath("ape/iso");
    iso_auto_dir = spath("ape/iso-auto");
    /* 产物副本 + 待 bake 的授权版 team config。 */
    cmd = str_fmt("mkdir -p '%s' '%s' '%s' && cp -p ./ccs-audit.com '%s/ccs-audit.com'",
                  ape_dir, iso_dir, iso_auto_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    wfile(spath("pack/team-auto.conf"),
          "[core]\nfix_tier = cp-core\nauto_fix_authorized = true\n"
          "[profiles.teamauto]\ninherits = mid\nfix_tier = cp-core\n");
    /* 真实 pack（含 --bake-marker）：team → mid → base + 默认表。 */
    cmd = str_fmt("cd '%s' && ./ccs-audit.com pack '%s/pack/team.conf' -o '%s/out.com' --bake-marker >'%s/pack.log' 2>'%s/pack.err'",
                  ape_dir, g_sandbox, ape_dir, ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(file_contains(spath("ape/pack.log"), "已把 "));
    /* zip 唯一性：每个内嵌条目恰好一条。 */
    cmd = str_fmt("unzip -l '%s/out.com' >'%s/list.txt' 2>/dev/null", ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(count_in_file(spath("ape/list.txt"), "ccs-audit.conf") == 1);
    CHECK(count_in_file(spath("ape/list.txt"), "ccs-audit.cp") == 1);
    CHECK(count_in_file(spath("ape/list.txt"), "profiles/mid.conf") == 1);
    CHECK(count_in_file(spath("ape/list.txt"), "profiles/base.conf") == 1);
    CHECK(count_in_file(spath("ape/list.txt"), "fix_tier_defaults.conf") == 1);
    CHECK(count_in_file(spath("ape/list.txt"), "badparent") == 0);
    /* unzip -p 提取的 sha256 与源文件一致（不是只比对源文件）。 */
    CHECK(file_sha256(spath("pack/team.conf"), h_src, sizeof(h_src)) == 0);
    CHECK(zip_entry_sha256(spath("ape/out.com"), "ccs-audit.conf", h_zip, sizeof(h_zip)) == 0);
    CHECK(strcmp(h_src, h_zip) == 0);
    CHECK(file_sha256(spath("pack/mid.conf"), h_src, sizeof(h_src)) == 0);
    CHECK(zip_entry_sha256(spath("ape/out.com"), "profiles/mid.conf", h_zip, sizeof(h_zip)) == 0);
    CHECK(strcmp(h_src, h_zip) == 0);
    CHECK(file_sha256(spath("pack/base.conf"), h_src, sizeof(h_src)) == 0);
    CHECK(zip_entry_sha256(spath("ape/out.com"), "profiles/base.conf", h_zip, sizeof(h_zip)) == 0);
    CHECK(strcmp(h_src, h_zip) == 0);
    CHECK(file_sha256(spath("fix_tier_defaults.conf"), h_src, sizeof(h_src)) == 0);
    CHECK(zip_entry_sha256(spath("ape/out.com"), "fix_tier_defaults.conf", h_zip, sizeof(h_zip)) == 0);
    CHECK(strcmp(h_src, h_zip) == 0);
    /* 标记内容：cp 分诊标记 v1，绝不自动修复。 */
    cmd = str_fmt("unzip -p '%s/out.com' ccs-audit.cp >'%s/marker.txt' 2>/dev/null", ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(file_contains(spath("ape/marker.txt"), "ccs-audit-cp-triage-marker v1"));
    CHECK(file_contains(spath("ape/marker.txt"), "never auto-fix"));
    /* 重复 pack 幂等：换输出重 pack 一次，条目清单与各条目 sha256 均一致；
     * 再对同一输出重 pack，清单仍不变。 */
    cmd = str_fmt("cd '%s' && ./ccs-audit.com pack '%s/pack/team.conf' -o '%s/out2.com' --bake-marker >'%s/pack2.log' 2>'%s/pack2.err'",
                  ape_dir, g_sandbox, ape_dir, ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    cmd = str_fmt("zipinfo -1 '%s/out.com' >'%s/l1.txt' && zipinfo -1 '%s/out2.com' >'%s/l2.txt'",
                  ape_dir, ape_dir, ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(files_equal(spath("ape/l1.txt"), spath("ape/l2.txt")));
    CHECK(zip_entry_sha256(spath("ape/out2.com"), "ccs-audit.conf", h_zip, sizeof(h_zip)) == 0);
    CHECK(file_sha256(spath("pack/team.conf"), h_src, sizeof(h_src)) == 0);
    CHECK(strcmp(h_src, h_zip) == 0);
    /* 再对同一输出重 pack：条目清单（仅名，不含 unzip -l 的日期列——
     * 跨分钟重 pack 会改日期，逐字节比对会误报）仍不变。 */
    cmd = str_fmt("cd '%s' && ./ccs-audit.com pack '%s/pack/team.conf' -o '%s/out.com' --bake-marker >'%s/pack3.log' 2>'%s/pack3.err' && zipinfo -1 '%s/out.com' >'%s/l3.txt' 2>/dev/null",
                  ape_dir, g_sandbox, ape_dir, ape_dir, ape_dir, ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(files_equal(spath("ape/l1.txt"), spath("ape/l3.txt")));
    CHECK(count_in_file(spath("ape/l3.txt"), "ccs-audit.conf") == 1);
    CHECK(count_in_file(spath("ape/l3.txt"), "ccs-audit.cp") == 1);
    /* 坏链真实 pack：拒绝且无产物（输出路径不存在）。 */
    cmd = str_fmt("cd '%s' && ./ccs-audit.com pack '%s/pack/team-bad.conf' -o '%s/bad.com' >'%s/packbad.log' 2>'%s/packbad.err'",
                  ape_dir, g_sandbox, ape_dir, ape_dir, ape_dir);
    CHECK(run_shell(cmd) != 0);
    free(cmd);
    CHECK(access(spath("ape/bad.com"), F_OK) != 0);
    CHECK(file_contains(spath("ape/packbad.err"), "非 profiles 段"));
    /* 无 --bake-marker 的产物：无标记条目，show-config 标注 absent。 */
    cmd = str_fmt("cd '%s' && ./ccs-audit.com pack '%s/pack/team.conf' -o '%s/out-nomark.com' >'%s/packnm.log' 2>'%s/packnm.err' && unzip -l '%s/out-nomark.com' >'%s/listnm.txt' 2>/dev/null",
                  ape_dir, g_sandbox, ape_dir, ape_dir, ape_dir, ape_dir, ape_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(count_in_file(spath("ape/listnm.txt"), "ccs-audit.cp") == 0);
    /* 隔离空目录 smoke：产物单独跑，选中 baked team 且链完整。 */
    cmd = str_fmt("cp -p '%s/out.com' '%s/out.com' && cd '%s' && ./out.com show-config --profile team >'%s/show.txt' 2>'%s/show.err'",
                  ape_dir, iso_dir, iso_dir, iso_dir, iso_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(file_contains(spath("ape/iso/show.txt"), "selected_profile: team"));
    CHECK(file_contains(spath("ape/iso/show.txt"), "bake_marker: present"));
    CHECK(file_contains(spath("ape/iso/show.txt"), "baked_config: present"));
    CHECK(file_contains(spath("ape/iso/show.txt"), "fix_tier: cp-core"));
    CHECK(!file_contains(spath("ape/iso/show.err"), "父 profile 未知"));
    cmd = str_fmt("cp -p '%s/out-nomark.com' '%s/out-nomark.com' && cd '%s' && ./out-nomark.com show-config --profile team >'%s/shownm.txt' 2>'%s/shownm.err'",
                  ape_dir, iso_dir, iso_dir, iso_dir, iso_dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    CHECK(file_contains(spath("ape/iso/shownm.txt"), "bake_marker: absent"));
    /* auto 门禁接线：未授权 baked artifact 的 auto 被门禁拒绝（非 TTY 门之前）。 */
    cmd = str_fmt("cp -p '%s/out.com' '%s/out.com' && cd '%s' && ./out.com auto </dev/null >'%s/auto.txt' 2>'%s/auto.err'",
                  ape_dir, iso_auto_dir, iso_auto_dir, iso_auto_dir, iso_auto_dir);
    CHECK(run_shell(cmd) != 0);
    free(cmd);
    CHECK(file_contains(spath("ape/iso-auto/auto.err"), "未显式授权"));
    /* 门禁在 TTY 门之前触发：未授权输出不得出现下一道门的消息。 */
    CHECK(!file_contains(spath("ape/iso-auto/auto.err"), "非 TTY 且未给 --yes"));
    /* 授权版 baked artifact：门禁通过，走到下一道非 TTY 门（消息不同）。 */
    cmd = str_fmt("cd '%s' && ./ccs-audit.com pack '%s/pack/team-auto.conf' -o '%s/out-auto.com' --bake-marker >'%s/packauto.log' 2>'%s/packauto.err' && cp -p '%s/out-auto.com' '%s/out-auto.com' && cd '%s' && ./out-auto.com auto </dev/null >'%s/auto2.txt' 2>'%s/auto2.err'",
                  ape_dir, g_sandbox, ape_dir, ape_dir, ape_dir, ape_dir, iso_auto_dir, iso_auto_dir, iso_auto_dir, iso_auto_dir);
    CHECK(run_shell(cmd) != 0);
    free(cmd);
    CHECK(file_contains(spath("ape/iso-auto/auto2.err"), "非 TTY 且未给 --yes"));
    CHECK(!file_contains(spath("ape/iso-auto/auto2.err"), "未显式授权"));
    /* 零参数非交互：只扫描 + checklist，不提示交互修复、不自动修复。 */
    cmd = str_fmt("cd '%s' && timeout 240 ./out.com </dev/null >'%s/triage.txt' 2>'%s/triage.err'",
                  iso_dir, iso_dir, iso_dir);
    {
        int trc = run_shell(cmd);
        CHECK(trc == 0 || trc == 2);
    }
    free(cmd);
    CHECK(file_contains(spath("ape/iso/triage.txt"), "零参数只做扫描"));
    CHECK(!file_contains(spath("ape/iso/triage.txt"), "是否进入交互式修复"));
    spath_release(ape_dir);
    spath_release(iso_dir);
    spath_release(iso_auto_dir);
}

int m6_bake_selftest_failures(void) { return g_fail; }
int m6_bake_selftest_skips(void) { return g_skip; }

void run_m6_bake_selftests(void)
{
    char tmpl[] = "/tmp/ccs-m6-bake-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m6_bake: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_schema_rejects();
    test_schema_accepts();
    test_profiles_only();
    test_factory_templates_schema();
    test_pack_validate_only();
    test_baked_vs_ambient();
    test_auto_gate_predicate();
    test_fixtier_production();
    test_facts_release();
    test_cosmocc_lock();
    test_ape_pack();
    printf("selftest_m6_bake: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    /* 清理沙箱：用进程内 rm_rf（APE 内 system("rm -rf ...") 会命中
     * loader 的 rm 替代品而报 illegal option -- r，见 M6-C 终验）。 */
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_m6_bake: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
    cfg_reset_load_audit();
}
