/* selftest_fix20261213x_a.c — deep20 修复回归组（P1x5 + P2 小修）。
 * 就绪优先小改的断言面：txn rc=5、元包收窄、purge 目标豁免、
 * scenario 重复键拒绝、apt.conf 注释、apt_sources 顺序、
 * Server 防火墙结构化覆盖、装包错误细节。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261213x_a_selftest_failures(void) { return g_fail; }
int fix20261213x_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_x_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644);
}
static void vwfile(const char *abs, const char *content)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    wfile(p, content);
    free(p);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_x_a: cfg_load failed\n");
        exit(1);
    }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
}

/* P1-1：keepalive 失败 = rc 5，已提交动作不回滚、finally 照跑 */
static int g_cb_flag = 0;
static int cb_set_flag(void *ctx, char *reason, size_t reason_sz)
{
    (void)ctx; (void)reason; (void)reason_sz;
    g_cb_flag++;
    return 0;
}
static void test_txn_deferred_rc5(void)
{
    reset_env();
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, "test_deferred", 0);
    char *marker = spath("committed_marker");
    const char *tav[] = {"touch", marker, NULL};
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = tav; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    txn_queue_svc_keepalive(t, ENGSVC_START, "ccs-nonexistent-xyz.service");
    g_cb_flag = 0;
    txn_queue_callback(t, cb_set_flag, NULL, NULL, "finally cb", 0);
    txn_mark_last_finally(t, txn_action_count(t));
    CHECK(txn_commit(t) == 5);
    CHECK(access(marker, F_OK) == 0); /* 已提交，未回滚 */
    CHECK(g_cb_flag == 1);
    CHECK(txn_last_rollback_bad(t) == 0);
    spath_release(marker);
    txn_free(t);
    txn_round_end(r);
}

/* P1-5：hard/meta 分层 + removals 两遍判定 */
static void test_meta_narrowing(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = cups-browsed\n"
            "required_software = ftp\n");
    /* 精确桌面/会话/关键包 hard */
    CHECK(ccs_pkg_protected_hard("gnome-shell"));
    CHECK(ccs_pkg_protected_hard("lightdm"));
    CHECK(ccs_pkg_protected_hard("gdm3"));
    CHECK(ccs_pkg_protected_hard("cinnamon-session"));
    CHECK(ccs_pkg_protected_hard("openjdk-17-jre"));
    CHECK(ccs_pkg_protected_hard("default-jre"));
    CHECK(ccs_pkg_protected_hard("postfix"));
    /* required 声明 hard */
    CHECK(ccs_pkg_protected_hard("cups-browsed"));
    CHECK(ccs_pkg_protected_hard("ftp"));
    CHECK(ccs_pkg_required_declared("ftp"));
    CHECK(!ccs_pkg_required_declared("postfix"));
    /* 元包模式 meta、非 hard；protected 旧口径仍含 meta */
    CHECK(ccs_pkg_meta_pattern("mint-meta-cinnamon"));
    CHECK(ccs_pkg_meta_pattern("task-xfce-desktop"));
    CHECK(ccs_pkg_meta_pattern("ubuntu-desktop"));
    /* deep21 P1-3：headless 真实运行时归 hard、非 meta */
    CHECK(!ccs_pkg_meta_pattern("openjdk-21-jre-headless"));
    CHECK(ccs_pkg_meta_pattern("openjdk-21-jre"));
    CHECK(!ccs_pkg_protected_hard("mint-meta-cinnamon"));
    CHECK(!ccs_pkg_protected_hard("task-xfce-desktop"));
    CHECK(ccs_pkg_protected_hard("openjdk-21-jre-headless"));
    CHECK(ccs_pkg_protected("mint-meta-cinnamon"));
    CHECK(!ccs_pkg_meta_pattern("libfoo"));
    CHECK(!ccs_pkg_protected("libfoo"));
    CHECK(!ccs_pkg_meta_pattern("linux-image-6.1.0-1-amd64"));

    char bad[128], warn[128];
    /* meta 单独删除（full-upgrade 非 strict）：不拦 + WARN 明示 */
    CHECK(ccs_apt_removals_bad_ex("Remv mint-meta-cinnamon [1]\nInst foo [2]\n",
                                  NULL, 0, 0, 0, bad, sizeof(bad),
                                  warn, sizeof(warn)) == 0);
    CHECK(strcmp(warn, "mint-meta-cinnamon") == 0);
    /* deep21 P1-3：headless 连带删除硬拦（旧 WARN-only 已改） */
    CHECK(ccs_apt_removals_bad_ex("Remv openjdk-21-jre-headless [1]\n",
                                  NULL, 0, 0, 0, bad, sizeof(bad),
                                  warn, sizeof(warn)) == 1);
    CHECK(strcmp(bad, "openjdk-21-jre-headless") == 0);
    CHECK(ccs_apt_removals_bad("Remv ubuntu-desktop [1]\n",
                               NULL, 0, 0, bad, sizeof(bad)) == 0);
    /* meta + 真实桌面/会话：硬拦，bad 报 hard 包 */
    CHECK(ccs_apt_removals_bad_ex(
              "Remv mint-meta-cinnamon [1]\nRemv cinnamon-session [1]\n",
              NULL, 0, 0, 0, bad, sizeof(bad), warn, sizeof(warn)) == 1);
    CHECK(strcmp(bad, "cinnamon-session") == 0);
    CHECK(ccs_apt_removals_bad_ex(
              "Remv task-xfce-desktop [1]\nRemv xfce4-session [1]\n",
              NULL, 0, 0, 0, bad, sizeof(bad), warn, sizeof(warn)) == 1);
    CHECK(strcmp(bad, "xfce4-session") == 0);
    /* meta + hard 关键包：硬拦 */
    CHECK(ccs_apt_removals_bad_ex(
              "Remv mint-meta-core [1]\nRemv postfix [1]\n",
              NULL, 0, 0, 0, bad, sizeof(bad), warn, sizeof(warn)) == 1);
    CHECK(strcmp(bad, "postfix") == 0);
    /* strict（purge 级联）meta 连带删除仍算额外删除 */
    CHECK(ccs_apt_removals_bad_ex("Purg telnet [1]\nPurg mint-meta-cinnamon [1]\n",
                                  (const char *const[]){"telnet"}, 1, 1, 1,
                                  bad, sizeof(bad), warn, sizeof(warn)) == 1);
    CHECK(strcmp(bad, "mint-meta-cinnamon") == 0);

    /* required 声明的元包升 hard */
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_software = mint-meta-cinnamon\n");
    CHECK(ccs_pkg_protected_hard("mint-meta-cinnamon"));
    CHECK(ccs_apt_removals_bad("Remv mint-meta-cinnamon [1]\n",
                               NULL, 0, 0, bad, sizeof(bad)) == 1);
}

/* P2-8：purge 目标本身豁免（required 声明目标不豁免），连带全查 */
static void test_purge_target_exempt(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_software = ftp\n");
    char bad[128];
    /* 目标是元包：可 purge */
    CHECK(ccs_apt_purge_removals_bad("Purg mint-meta-cinnamon [1]\n",
                                     "mint-meta-cinnamon",
                                     bad, sizeof(bad)) == 0);
    /* 目标是 crit 包但未 required 声明：可 purge（级联干净时） */
    CHECK(ccs_apt_purge_removals_bad("Purg postfix [1]\n", "postfix",
                                     bad, sizeof(bad)) == 0);
    /* 目标是 required 声明包：仍硬拦 */
    CHECK(ccs_apt_purge_removals_bad("Purg ftp [1]\n", "ftp",
                                     bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "ftp") == 0);
    /* 连带删 hard 仍拦 */
    CHECK(ccs_apt_purge_removals_bad(
              "Purg telnet [1]\nPurg gnome-shell [1]\n", "telnet",
              bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "gnome-shell") == 0);
    /* 连带删额外包仍拦（strict） */
    CHECK(ccs_apt_purge_removals_bad("Purg telnet [1]\nPurg libfoo [1]\n",
                                     "telnet", bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "libfoo") == 0);
    /* 非 purge 口径 allowed 含 hard 仍 protected-first */
    CHECK(ccs_apt_removals_bad("Purg ftp [1]\n",
                               (const char *const[]){"ftp"}, 1, 1,
                               bad, sizeof(bad)) == 1);
}

/* P1-3：[scenario] 同键重复拒绝加载（scenario 文件与 config 同口径） */
static void test_scenario_dup_reject(void)
{
    reset_env();
    char *p = spath("scenario-dup.txt");
    wfile(p, "[scenario]\nauthorized_users = alice bob\n"
             "admins = alice\nauthorized_users = carol\n");
    cfg_reset();
    CHECK(cfg_load_scenario_file(p) != 0);
    spath_release(p);

    p = spath("scenario-ok.txt");
    wfile(p, "[scenario]\nauthorized_users = alice bob\nadmins = alice\n");
    cfg_reset();
    CHECK(cfg_load_scenario_file(p) == 0);
    int n = 0;
    char **list = cfg_get_list("scenario", "authorized_users", &n);
    CHECK(n == 2);
    cfg_free_list(list, n);
    spath_release(p);

    /* --config 内 [scenario] 重复同样拒绝 */
    p = spath("config-dup.conf");
    wfile(p, "[core]\ndestructive = false\n[scenario]\n"
             "required_services = ssh\nrequired_services = apache2\n");
    cfg_reset();
    CHECK(cfg_load(p) != 0);
    spath_release(p);

    /* 非 scenario 段重复仍警告后写生效（不扩大拒绝面） */
    p = spath("config-dup2.conf");
    wfile(p, "[linux.ssh]\nsshd_PermitRootLogin = yes\n"
             "sshd_PermitRootLogin = no\n");
    cfg_reset();
    CHECK(cfg_load(p) == 0);
    const char *v = cfg_get("linux.ssh", "sshd_PermitRootLogin");
    CHECK(v && strcmp(v, "no") == 0);
    spath_release(p);
}

/* P2-5：apt.conf 双斜杠与块注释不误判危险开关 */
static void test_apt_conf_comments(void)
{
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99example",
           "// Acquire::AllowInsecureRepositories \"true\";\n"
           "/* APT::Get::AllowUnauthenticated \"true\"; */\n"
           "/* Acquire::https::Verify-Peer \"false\"; */\n"
           "# APT::Get::AllowUnauthenticated \"true\";\n"
           "APT::Periodic::Update-Package-Lists \"1\"; // 示例注释\n");
    CHECK(ccs_apt_conf_danger_present() == 0);
    /* 真危险行（带行尾 // 注释）仍判危险 */
    vwfile("/etc/apt/apt.conf.d/99bad",
           "APT::Get::AllowUnauthenticated \"true\"; // 现场开启\n");
    {
        char *bp = str_fmt("%s/etc/apt/apt.conf.d/99bad", g_vroot);
        CHECK(access(bp, F_OK) == 0);
        char *bc = NULL;
        CHECK(eng_read(bp, &bc, NULL) == 0 && bc &&
              strstr(bc, "AllowUnauthenticated") != NULL);
        free(bc);
        free(bp);
    }
    CHECK(ccs_apt_conf_danger_present() == 1);
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    /* 块注释后同行真语句仍判危险 */
    vwfile("/etc/apt/apt.conf.d/99bad2",
           "/* note */ Acquire::AllowInsecureRepositories \"true\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
}

/* P2-5 顺序 + P2-9 装包错误细节 */
static void test_order_and_install_err(void)
{
    CHECK(registry_fix_order_index("apt_sources") >= 0);
    CHECK(registry_fix_order_index("apt_sources") <
          registry_fix_order_index("pam_lockout"));
    CHECK(registry_fix_order_index("apt_sources") <
          registry_fix_order_index("pwquality_config"));
    CHECK(registry_fix_order_index("apt_sources") <
          registry_fix_order_index("required_services"));
    CHECK(registry_fix_order_index("apt_sources") <
          registry_fix_order_index("updates"));
    const char *bad_pkgs[] = {"-oProxyCommand=x", NULL};
    char err[256] = "";
    CHECK(txn_pkg_install_now_ex(bad_pkgs, 1, NULL,
                                 err, sizeof(err)) != 0);
    CHECK(err[0] != '\0');
    CHECK(eng_pkg_install_last_error() != NULL);
}

/* P2-13：Server 防火墙结构化覆盖 */
static void test_fw_covered2(void)
{
    const char *ok =
        "PORT=389|PROTO=TCP|PROFILE=Domain,Private|REMOTE=Any|PROGRAM=Any\n";
    CHECK(win_server_fw_port_covered2(ok, 389, "TCP") == 1);
    CHECK(win_server_fw_port_covered2(ok, 389, "UDP") == 0);
    CHECK(win_server_fw_port_covered2(ok, 636, "TCP") == 0);
    /* Public-only 不覆盖域流量 */
    CHECK(win_server_fw_port_covered2(
              "PORT=389|PROTO=TCP|PROFILE=Public|REMOTE=Any|PROGRAM=Any\n",
              389, "TCP") == 0);
    /* 限定 Remote/Program 判未覆盖（MANUAL 裁决） */
    CHECK(win_server_fw_port_covered2(
              "PORT=389|PROTO=TCP|PROFILE=Any|REMOTE=10.0.0.0/8|PROGRAM=Any\n",
              389, "TCP") == 0);
    CHECK(win_server_fw_port_covered2(
              "PORT=389|PROTO=TCP|PROFILE=Any|REMOTE=Any|PROGRAM=C:\\Windows\\lsass.exe\n",
              389, "TCP") == 0);
    /* Any 协议/profile + 端口范围 */
    CHECK(win_server_fw_port_covered2(
              "PORT=49152-65535|PROTO=Any|PROFILE=Any|REMOTE=Any|PROGRAM=Any\n",
              50000, "TCP") == 1);
    CHECK(win_server_fw_port_covered2("", 53, "UDP") == 0);
    CHECK(win_server_fw_port_covered2(NULL, 53, "UDP") == 0);
    CHECK(win_server_fw_port_covered2(ok, 0, "TCP") == 0);
}

/* source-lock：main 三处 crc=5 文案、auto UNSUPPORTED rc、
 * upgrade/autoremove 守卫口径、selftest 封顶 */
static int count_occ(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) n++;
    return n;
}
static void test_source_locks(void)
{
    struct { const char *file, *needle; int min; } locks[] = {
        {"src/main.c", "已提交，保活失败，未回滚，见复扫", 3},
        {"src/main.c", "crc != 0 && crc != 5", 3},
        {"src/main.c", "final_unsup > 0)) return 2", 1},
        {"src/main.c", "adopt_commit_skip_reason(&partial_reason)", 3},
        {"src/vendor/linux/checks_m2.c", "strcmp(verb, \"autoremove\") == 0", 1},
        {"src/core/txn.c", "partial_fail", 1},
        {"tests/selftest.c", "total_fail > 100 ? 100", 1},
        {NULL, NULL, 0}};
    for (int i = 0; locks[i].file; i++) {
        char *c = NULL;
        if (eng_read(locks[i].file, &c, NULL) != 0 || !c) {
            g_skip++;
            printf("SKIP source-lock %s\n", locks[i].file);
            free(c);
            continue;
        }
        CHECK(count_occ(c, locks[i].needle) >= locks[i].min);
        free(c);
    }
    /* upgrade 不再映射 full-upgrade 模拟 */
    char *c = NULL;
    if (eng_read("src/vendor/linux/checks_m2.c", &c, NULL) == 0 && c) {
        CHECK(strstr(c, "strcmp(verb, \"upgrade\") == 0\n"
                        "                                   ? \"full-upgrade\"") == NULL);
    } else {
        g_skip++;
        printf("SKIP upgrade source-lock\n");
    }
    free(c);
}

void run_fix20261213x_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213x-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261213x_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_txn_deferred_rc5();
    test_meta_narrowing();
    test_purge_target_exempt();
    test_scenario_dup_reject();
    test_apt_conf_comments();
    test_order_and_install_err();
    test_fw_covered2();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213x_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261213x_a_selftests(void)
{
    printf("SKIP-GROUP fix20261213x_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
