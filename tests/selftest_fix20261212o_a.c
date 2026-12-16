/* selftest_fix20261212o_a.c — deep11 分片 A 回归组。
 * A-P1-1 schema 键表补齐；A-P1-2 pack 层序/链文件一文件一画像；
 * A-P1-3 CWD 默认表/pack 找链去 CWD；A-P1-4 manifest 完整性；
 * A-P2-1 哈希索引/链深/detect 上限；A-P2-2 类型口径；A-P2-3 detect
 * 语义；A-P2-4 EV/scenario/sshd 注册表；A-P2-5 INI 截断；A-P2-6
 * profile 语义；A-P2-7 placeholder；A-P2-9 陈旧条目清理；
 * A-P2-10 bundle/migrate；建议 1-3（BOM/危险组合/schema_validation
 * 来源）。source 组：子进程探针用 ./ccs-audit 与树内工具脚本。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/schema.h"
#include "../src/core/profile.h"
#include "../src/engine/engine.h"

extern int count_zip_entries(const char *zip_path, const char *needle);
extern int pack_purge_stale_entries(const char *zip_path,
                                    const char *const *keep, int nkeep);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_tree[PATH_MAX];

int fix20261212o_a_selftest_failures(void) { return g_fail; }
int fix20261212o_a_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    spath_register(p);
    return p;
}

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261212o_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int g_seq = 0;
/* 写夹具并 schema_validate_file，返回其 rc。 */
static int schema_of(const char *content)
{
    char rel[64];
    snprintf(rel, sizeof(rel), "schema-%d.conf", g_seq++);
    char *p = spath(rel);
    wfile(p, content);
    int rc = schema_validate_file(p);
    spath_release(p);
    cfg_reset();
    return rc;
}

/* A-P1-1：15 个报告键 + 同类全扫间接消费键，strict 全接受。 */
static void test_schema_keys(void)
{
    CHECK(schema_of(
        "[linux.password]\nweak_password_mode = generate-unique\n"
        "[linux.firewall]\nrequire_ufw = true\n"
        "[windows.defender]\nconfirm_remove_exclusions = true\n"
        "enforce_asr_rules = true\nharden_defender = true\nexpected_maps = 1\n"
        "[windows.accounts]\nnever_expire_allowlist = svc\n"
        "[windows.persistence]\nstartup_allowlist = app\nquarantine_startup = true\n"
        "[windows.services]\ndisable_services = true\nremote_registry_startup_type = 4\n"
        "[windows.smb]\nrequire_signing = true\n"
        "[windows.lsa]\nenable_ppl = true\nuse_logon_credential = 0\n"
        "restrict_anonymous = 1\nrestrict_anonymous_sam = 1\n"
        "[windows.deviceguard]\nenable_credguard = true\n"
        "[windows.userrights]\nrevoke_rights = true\n"
        "[windows.winrm]\nharden = true\n"
        "[windows.hosts]\nallowed_hosts = example.com\n"
        "[windows.proxy]\nallowed_proxies = proxy:8080\n"
        "[windows.network]\nallowed_dns_servers = 1.1.1.1\n"
        "[windows.screenlock]\nmax_timeout_seconds = 900\n"
        "[windows.explorer]\nno_drive_type_autorun = 255\n"
        "[windows.smartscreen]\nenable_smartscreen = 1\nshell_smartscreen_level = Block\n"
        "[windows.remote]\nallow_unsolicited = 0\nallow_to_get_help = 0\n"
        "[windows.powershell]\nenable_module_logging = 1\nenable_script_block_logging = 1\n"
        "[windows.print]\nrestrict_driver_install = 1\n"
        "no_warning_no_elevation_install = 0\nno_warning_no_elevation_update = 0\n"
        "[windows.firewall]\nmin_log_size_kb = 4096\nlog_dropped = 1\n"
        "log_filename = C:\\pfirewall.log\n"
        "[windows.eventlog]\nmin_maxsize_kb = 32768\nmin_retention_seconds = 2592000\n"
        "[windows.logon]\nrequire_legal_notice = 1\nlegal_notice_caption = x\n"
        "legal_notice_text = y\ndont_display_last_username = 1\ndisable_cad = 0\n"
        "[windows.update]\nmax_days_since_scan = 30\n") == 0);
    /* 拼写错误仍拒绝（键表补齐不是放开未知键）。 */
    CHECK(schema_of("[windows.smb]\nrequire_signign = true\n") != 0);
    CHECK(schema_of("[linux.password]\nweak_password_mode = gen-unique\n") != 0);
}

/* A-P2-2/3/4/6/7 schema 语义。 */
static void test_schema_semantics(void)
{
    /* A-P2-2 类型口径 */
    CHECK(schema_of("[fix_tier_defaults.base]\nincludes = none\n"
                    "checks.users.fix_enabled = true\n") != 0);
    CHECK(schema_of("[fix_tier_defaults.base]\nincludes = none\n"
                    "checks.users.fix_enabled = 1\n") == 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.on_command = uname -s\n"
                    "detect.0.expect_exit = 99999999999999999999999\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.on_command = uname -s\n"
                    "detect.0.expect_exit = 256\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.256.on_command = uname -s\n"
                    "detect.256.expect = Linux\n") != 0);
    /* A-P2-3 detect 语义 */
    CHECK(schema_of("[profiles.p]\ndetect.0.on_command = rm -rf /\n"
                    "detect.0.expect_regex = [unclosed\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.on_command = uname -s\n"
                    "detect.0.expect_regex = [unclosed\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.fact = notakey\n"
                    "detect.0.expect =\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.on_file = /nope\n"
                    "detect.0.exists = false\ndetect.0.expect_regex = .\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.fact = os.name\n"
                    "detect.0.expect_exit = 0\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.on_command = hostname evil\n"
                    "detect.0.expect = x\n") != 0);
    CHECK(schema_of("[profiles.p]\ndetect.0.on_command = uname -s\n"
                    "detect.0.expect = Linux\n") == 0);
    /* A-P2-4 注册表警告 + 数值 EV 拒绝 + 顶层无消费键拒绝 */
    CHECK(schema_of("[profiles.p]\nchecks.passwd_policy.expected_values.minlen_typo = 12\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(schema_of("[profiles.p]\nchecks.passwd_policy.expected_values.minlen = 12abc\n") != 0);
    /* deep17：近似拼写未知键 = schema 错误 */
    CHECK(schema_of("[scenario]\nrequired_servicez = ssh\n") != 0);
    CHECK(schema_of("[linux.ssh]\nsshd_PermitRootLogn = no\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(schema_of("[checks.users]\ndifficulty = deep\n") != 0);
    CHECK(schema_of("[checks.users]\nexpected_values.foo = bar\n") != 0);
    /* A-P2-6 画像名 */
    CHECK(schema_of("[profiles.a/b c]\ninherits = none\n") != 0);
    CHECK(schema_of("[profiles.none]\ninherits = none\n") != 0);
    /* A-P2-7 placeholder */
    CHECK(schema_of("[core]\noutput_dir = todo\n") != 0);
    CHECK(schema_of("[linux.accounts]\nknown_passwords = xxxx <password> changeme\n") == 0);
    CHECK(schema_of("[linux.accounts]\nexpected_users = <password>\n") != 0);
    /* 建议 2 危险组合警告不拒绝 */
    CHECK(schema_of("[core]\ndestructive = true\nauto_fix_authorized = true\n") == 0);
    CHECK(schema_last_warnings() >= 1);
}

/* A-P2-5 INI 截断 + 建议 1 BOM。 */
static void test_ini_parse(void)
{
    char *p = spath("trailing.conf");
    wfile(p, "[core] destructive = true junk\nquarantine_enabled = true\n");
    cfg_reset();
    CHECK(cfg_load(p) != 0);
    spath_release(p);

    p = spath("nul.conf");
    {
        FILE *f = fopen(p, "wb");
        fputs("[core]\ndestructive = false", f);
        fputc('\0', f);
        fputs("true\n", f);
        fclose(f);
    }
    cfg_reset();
    CHECK(cfg_load(p) != 0);
    spath_release(p);

    p = spath("dup-pinned.conf");
    wfile(p, "[core]\ndestructive = false\ndestructive = true\n");
    cfg_reset();
    CHECK(cfg_load(p) != 0);
    spath_release(p);

    p = spath("dup.conf");
    wfile(p, "[linux.ssh]\nmax_auth_tries = 4\nmax_auth_tries = 2\n");
    cfg_reset();
    CHECK(cfg_load(p) == 0);
    CHECK(cfg_get_int("linux.ssh", "max_auth_tries", 0) == 2);
    spath_release(p);

    p = spath("bom.conf");
    {
        FILE *f = fopen(p, "wb");
        fputs("\xef\xbb\xbf[core]\ndestructive = false\n", f);
        fclose(f);
    }
    cfg_reset();
    CHECK(cfg_load(p) == 0);
    spath_release(p);
    cfg_reset();
}

/* A-P2-1 多键解析不二次爆炸（哈希索引）。 */
static void test_many_keys(void)
{
    char *p = spath("many.conf");
    FILE *f = fopen(p, "wb");
    fputs("[profiles.p]\n", f);
    for (int i = 0; i < 20000; i++)
        fprintf(f, "checks.sysctl.expected_values.net.ipv4.k%d = 1\n", i);
    fclose(f);
    cfg_reset();
    clock_t t0 = clock();
    int rc = cfg_load(p);
    double secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
    CHECK(rc == 0);
    CHECK(cfg_entry_count() == 20000);
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_UNDEFINED__)
    CHECK(secs < 20.0); /* sanitizer+共享 CPU 下计时放宽，二次爆炸仍远超 */
#else
    CHECK(secs < 5.0);
#endif
    spath_release(p);
    cfg_reset();
}

/* A-P2-6 运行时交集/链深 + A-P2-3 detect 头部计数。 */
static void test_profile_runtime(void)
{
    cfg_reset();
    cfg_set_sourced("profiles.p", "enabled_checks", "users", CFG_SRC_EXPLICIT);
    cfg_set_sourced("profiles.p", "disabled_checks", "users", CFG_SRC_EXPLICIT);
    CHECK(profile_build_candidates() != 0);
    cfg_reset();

    /* 继承链深度上限在 schema 层按完整链长拒绝（运行时 resolve 有
     * memo，逐个解析不累积递归深度）。 */
    {
        char *deep = xstrdup("");
        for (int i = 0; i < 80; i++) {
            char *next = i == 0
                ? str_fmt("%s[profiles.p0]\ninherits = none\n", deep)
                : str_fmt("%s[profiles.p%d]\ninherits = p%d\n", deep, i, i - 1);
            free(deep);
            deep = next;
        }
        CHECK(schema_of(deep) != 0);
        free(deep);
    }
    cfg_reset();

    /* detect 错误头部计数：坏 detect 画像 + 自动选择。 */
    char *conf = spath("detect-bad.conf");
    wfile(conf,
          "[profiles.zzbad]\ninherits = none\n"
          "detect.0.fact = nosuch.fact\ndetect.0.expect = x\n");
    CHECK(profile_load_all(conf, NULL) == 0);
    FILE *tmp = tmpfile();
    CHECK(tmp != NULL);
    if (tmp) {
        profile_print_selected_header(tmp);
        fflush(tmp);
        rewind(tmp);
        char buf[1024] = "";
        size_t n = fread(buf, 1, sizeof(buf) - 1, tmp);
        buf[n] = '\0';
        CHECK(strstr(buf, "detect_errors:") != NULL);
        fclose(tmp);
    }
    spath_release(conf);
    cfg_reset();
}

/* A-P1-3 CWD 默认表不注入。 */
static void test_cwd_defaults(void)
{
    char *dir = spath("cwd-inject");
    char *conf = spath("cwd-inject/configs/fix_tier_defaults.conf");
    wfile(conf, "[fix_tier_defaults.base]\nincludes = none\n"
                "checks.users.fix_enabled = 0\n");
    char cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL);
    CHECK(chdir(dir) == 0);
    cfg_reset();
    CHECK(cfg_load_fix_tier_defaults(NULL) == 0);
    { const char *v = cfg_get("fix_tier_defaults.base", "checks.users.fix_enabled");
      CHECK(!(v && strcmp(v, "0") == 0)); /* CWD 表的 0 未注入；exe 旁出厂表可为 1 */ }
    CHECK(chdir(cwd) == 0);
    spath_release(dir);
    spath_release(conf);
    cfg_reset();
}

static int run_shell(const char *cmd)
{
    const char *av[] = { "/bin/sh", "-c", cmd, NULL };
    EngResult r = eng_shell_argv(av);
    int rc = r.rc;
    eng_result_free(&r);
    return rc;
}

/* A-P1-2/A-P1-3 pack validate 子进程。 */
static void test_pack_validate(void)
{
    /* 链文件另定义子画像（覆盖 baked）须拒绝。 */
    char *base = spath("pack1");
    char *parent = spath("pack1/profiles/parent.conf");
    char *generic = spath("pack1/profiles/generic.conf");
    char *defaults = spath("pack1/fix_tier_defaults.conf");
    char *conf = spath("pack1/baked.conf");
    wfile(parent, "[profiles.parent]\ninherits = none\n"
                  "[profiles.child]\nenabled_checks = no_such_check_xyz\n");
    wfile(generic, "[profiles.generic]\ninherits = none\n");
    wfile(defaults, "[fix_tier_defaults.base]\nincludes = none\n");
    wfile(conf, "[core]\nfix_tier = base\n[profiles.child]\n"
                "inherits = parent\nenabled_checks = users\n");
    char *cmd = str_fmt("cd '%s' && '%s/ccs-audit' pack --validate-only '%s' "
                        ">/dev/null 2>&1", g_tree, g_tree, conf);
    CHECK(run_shell(cmd) != 0);
    free(cmd);

    /* 正常链通过。 */
    wfile(parent, "[profiles.parent]\ninherits = none\n");
    cmd = str_fmt("cd '%s' && '%s/ccs-audit' pack --validate-only '%s' "
                  ">/dev/null 2>&1", g_tree, g_tree, conf);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    spath_release(base); spath_release(parent); spath_release(generic);
    spath_release(defaults); spath_release(conf);

    /* generic/defaults 只在 CWD configs/ 时不得取用（缺件拒绝）。 */
    char *cwd2 = spath("pack2");
    char *cg = spath("pack2/configs/profiles/generic.conf");
    char *cd2 = spath("pack2/configs/fix_tier_defaults.conf");
    char *conf2 = spath("pack2/baked.conf");
    wfile(cg, "[profiles.generic]\ninherits = none\n");
    wfile(cd2, "[fix_tier_defaults.base]\nincludes = none\n");
    wfile(conf2, "[core]\nfix_tier = base\n[profiles.child]\n"
                 "inherits = none\nenabled_checks = users\n");
    cmd = str_fmt("cd '%s' && '%s/ccs-audit' pack --validate-only '%s' "
                  ">/dev/null 2>&1", cwd2, g_tree, conf2);
    CHECK(run_shell(cmd) != 0);
    free(cmd);
    spath_release(cwd2); spath_release(cg); spath_release(cd2);
    spath_release(conf2);
}

/* A-P1-4 manifest + A-P2-10 migrate/bundle 子进程。 */
static void test_tools(void)
{
    char *cmd = str_fmt(
        "python3 - '%s' '%s' <<'PYEOF'\n"
        "import zipfile,os,subprocess,sys\n"
        "tree,sand=sys.argv[1],sys.argv[2]\n"
        "cfg=os.path.join(sand,'claimed.conf')\n"
        "open(cfg,'w').write('[core]\\ndestructive = false\\n')\n"
        "def run(entries):\n"
        " art=os.path.join(sand,'a.com')\n"
        " with zipfile.ZipFile(art,'w') as z:\n"
        "  [z.writestr(n,c) for n,c in entries]\n"
        " env=dict(os.environ,CP_ARTIFACT=art,CP_CONFIG=cfg,CP_LABEL='cp-artifact',"
        "COSMOCC_VERSION='4.0.2',SCHEMA_VERSION='v3-m1',CP_MF_SOURCE_COMMIT='abcdef1',"
        "CP_MF_SOURCE_DIRTY='clean',CP_MF_SOURCE_TREE_SHA256='b'*64,"
        "CP_MF_FULL_BUILD_INPUT_SHA256='a'*64,"
        "CP_MF_BUILD_HOST='h',CP_MF_COMPILER_VERSION='c',"
        "CP_MF_BUILT_AT_UTC='2026-12-15T00:00:00Z',CP_MF_CI_RUN_ID='local',CP_MF_SELFTEST_SUMMARY='s',CP_MF_ARTIFACT_SELFTEST_RC='0')\n"
        " return subprocess.run(['python3',os.path.join(tree,'tools/cp-manifest-json.py')],"
        "env=env,capture_output=True).returncode\n"
        "good=open(cfg).read()\n"
        "assert run([('ccs-audit.conf','x'),('ccs-audit.conf',good)])!=0\n"
        "assert run([('ccs-audit.conf','[core]\\ndestructive = true\\n')])!=0\n"
        "assert run([('ccs-audit.conf',good),('profiles/sub/deep.conf','x')])!=0\n"
        "assert run([('ccs-audit.conf',good),('profiles/generic.conf','x')])==0\n"
        "print('manifest-ok')\nPYEOF", g_tree, g_sandbox);
    { int trc = run_shell(cmd);
      if (trc != 0) printf("o_a test_tools manifest rc=%d tree=%s sandbox=%s\n",
                           trc, g_tree, g_sandbox);
      CHECK(trc == 0); }
    free(cmd);

    char *src = spath("old.conf");
    char *out = spath("migrated.conf");
    wfile(src, "destructive = maybe\n");
    cmd = str_fmt("python3 '%s/tools/migrate-conf.py' '%s' -o '%s' 2>/dev/null",
                  g_tree, src, out);
    CHECK(run_shell(cmd) != 0);
    CHECK(access(out, F_OK) != 0);
    free(cmd);
    wfile(src, "destructive = true\n");
    cmd = str_fmt("python3 '%s/tools/migrate-conf.py' '%s' -o '%s'",
                  g_tree, src, out);
    { int trc = run_shell(cmd);
      if (trc != 0) printf("o_a test_tools migrate rc=%d tree=%s\n", trc, g_tree);
      CHECK(trc == 0); }
    free(cmd);
    cmd = str_fmt("python3 '%s/tools/migrate-conf.py' '%s' -o '%s' 2>/dev/null",
                  g_tree, src, out);
    CHECK(run_shell(cmd) != 0); /* 独占创建 */
    free(cmd);
    spath_release(src); spath_release(out);
}

/* A-P2-9 陈旧条目清理。 */
static void test_purge_stale(void)
{
    char *zip = spath("stale.zip");
    char *cmd = str_fmt(
        "cd '%s' && mkdir -p profiles && printf x > ccs-audit.cp && "
        "printf x > profiles/old.conf && printf x > profiles/generic.conf && "
        "printf x > unrelated.zzz && "
        "zip -q '%s' ccs-audit.cp profiles/old.conf profiles/generic.conf unrelated.zzz",
        g_sandbox, zip);
    if (run_shell(cmd) != 0) {
        g_skip++;
        printf("SKIP %s (zip unavailable)\n", __func__);
        free(cmd);
        spath_release(zip);
        return;
    }
    free(cmd);
    const char *keep[] = { "profiles/generic.conf" };
    CHECK(pack_purge_stale_entries(zip, keep, 1) == 0);
    CHECK(count_zip_entries(zip, "ccs-audit.cp") == 0);
    CHECK(count_zip_entries(zip, "profiles/old.conf") == 0);
    CHECK(count_zip_entries(zip, "profiles/generic.conf") == 1);
    CHECK(count_zip_entries(zip, "unrelated.zzz") == 1);
    spath_release(zip);
}

void run_fix20261212o_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261212o-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212o_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    if (eng_self_dir(g_tree, sizeof(g_tree)) != 0 &&
        !getcwd(g_tree, sizeof(g_tree)))
        snprintf(g_tree, sizeof(g_tree), ".");
    test_schema_keys();
    test_schema_semantics();
    test_ini_parse();
    test_many_keys();
    test_profile_runtime();
    test_cwd_defaults();
    test_pack_validate();
    test_tools();
    test_purge_stale();
    cfg_reset();
    rm_rf(g_sandbox);
}
#else
void run_fix20261212o_a_selftests(void)
{
    g_pass = g_fail = 0;
    g_skip = 1;
    printf("SKIP fix20261212o_a (POSIX-only)\n");
}
#endif
