/* selftest_fix20261213y_a.c — deep21 修复回归组（P1x4 + P2x11）。
 * collector 成对门/键表、Linux 无消费键 WARN、元包收窄、
 * 中断 finally+break、退出码口径、apt 块注释、Server 双协议、
 * scenario 交叉/类型校验、装包摘要清缓冲。 */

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
#include "../src/core/schema.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261213y_a_selftest_failures(void) { return g_fail; }
int fix20261213y_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_y_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_y_a: cfg_load failed\n");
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
static int count_occ(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) n++;
    return n;
}
static void source_lock(const char *file, const char *needle, int min)
{
    char *c = NULL;
    if (eng_read(file, &c, NULL) != 0 || !c) {
        g_skip++;
        printf("SKIP source-lock %s\n", file);
        free(c);
        return;
    }
    CHECK(count_occ(c, needle) >= min);
    free(c);
}

/* P1-3：元包收窄精确形态，headless/真实桌面库归 hard/非 meta */
static void test_meta_narrow(void)
{
    reset_env();
    CHECK(ccs_pkg_meta_pattern("openjdk-17-jre"));
    CHECK(ccs_pkg_meta_pattern("openjdk-21-jre"));
    CHECK(!ccs_pkg_meta_pattern("openjdk-17-jre-headless"));
    CHECK(!ccs_pkg_meta_pattern("openjdk-21-jre-headless"));
    CHECK(ccs_pkg_protected_hard("openjdk-17-jre-headless"));
    CHECK(ccs_pkg_protected_hard("openjdk-8-jre-headless"));
    CHECK(ccs_pkg_protected_hard("openjdk-99-jre-headless"));
    CHECK(ccs_pkg_meta_pattern("ubuntu-desktop"));
    CHECK(ccs_pkg_meta_pattern("kubuntu-desktop"));
    CHECK(ccs_pkg_meta_pattern("task-gnome-desktop"));
    CHECK(ccs_pkg_meta_pattern("mint-meta-xfce"));
    CHECK(!ccs_pkg_meta_pattern("mate-desktop"));
    CHECK(!ccs_pkg_meta_pattern("cinnamon-desktop"));
    CHECK(!ccs_pkg_meta_pattern("gnome-desktop"));
    char bad[128], warn[128];
    CHECK(ccs_apt_removals_bad_ex("Remv openjdk-17-jre-headless [1]\n",
                                  NULL, 0, 0, 0, bad, sizeof(bad),
                                  warn, sizeof(warn)) == 1);
    CHECK(strcmp(bad, "openjdk-17-jre-headless") == 0);
    /* openjdk-17-jre 在 hard 精确清单；非清单版本元包只 WARN */
    CHECK(ccs_apt_removals_bad_ex("Remv openjdk-25-jre [1]\n",
                                  NULL, 0, 0, 0, bad, sizeof(bad),
                                  warn, sizeof(warn)) == 0);
    CHECK(strcmp(warn, "openjdk-25-jre") == 0);
}

/* P1-2：Linux 无消费键 WARN 明示，prohibited_items 已消费 PASS */
static void test_baseline_platform_keys(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "remote_access = ssh-only\n"
            "prohibited_items = telnet\n"
            "prohibited_services = telnet\n"
            "required_roles = DNS\n");
    const struct check_item *it = registry_find("scenario_baseline");
    CHECK(it != NULL);
    if (!it) return;
    struct findings f = {0};
    it->scan(&f);
    int remote_warn = 0, prohib_pass = 0, win_warn = 0, remote_pass = 0;
    for (int i = 0; i < f.n; i++) {
        const char *d = f.v[i].detail;
        if (!d) continue;
        if (strstr(d, "remote_access") && strstr(d, "无消费方") &&
            f.v[i].status == F_WARN) remote_warn = 1;
        if (strstr(d, "remote_access") && f.v[i].status == F_PASS)
            remote_pass = 1;
        if (strstr(d, "prohibited_items") && strstr(d, "包名精确匹配") &&
            f.v[i].status == F_PASS) prohib_pass = 1;
        if (strstr(d, "prohibited_services") && strstr(d, "无消费方") &&
            f.v[i].status == F_WARN) win_warn++;
        if (strstr(d, "required_roles") && strstr(d, "无消费方") &&
            f.v[i].status == F_WARN) win_warn++;
    }
    CHECK(remote_warn);
    CHECK(!remote_pass);
    CHECK(prohib_pass);
    CHECK(win_warn == 2);
    findings_free(&f);
    /* 消费面 source-lock：prohibited_items 并入 prohib_collect、
     * shares 并入 samba_shares */
    source_lock("src/vendor/linux/checks_v1.c",
                "cfg_get_list(\"scenario\", \"prohibited_items\"", 1);
    source_lock("src/vendor/linux/checks_m2.c",
                "cfg_get_list(\"scenario\", \"required_shares\"", 1);
    source_lock("src/vendor/linux/checks_m2.c",
                "cfg_get_list(\"scenario\", \"allowed_shares\"", 1);
}

/* P2-6/P2-10：mail 三键登记、布尔值域、交叉矛盾警告 */
static int validate_text(const char *name, const char *text)
{
    char *p = spath(name);
    wfile(p, text);
    int rc = schema_validate_file(p);
    spath_release(p);
    cfg_reset();
    return rc;
}
static void test_schema_scenario(void)
{
    reset_env();
    CHECK(validate_text("sc-mail.conf",
                        "[scenario]\nmail_server = true\n"
                        "external_mail = false\nallow_network = yes\n") == 0);
    CHECK(schema_last_warnings() == 0);
    CHECK(validate_text("sc-bool-bad.conf",
                        "[scenario]\nmail_server = maybe\n") != 0);
    CHECK(validate_text("sc-bool-bad2.conf",
                        "[scenario]\nreset_last_change = banana\n") != 0);
    CHECK(validate_text("sc-cross.conf",
                        "[scenario]\nauthorized_users = bob\n"
                        "admins = alice\n"
                        "required_services = ssh\n"
                        "prohibited_services = ssh\n"
                        "required_software = telnet\n"
                        "prohibited_items = telnet\n") == 0);
    CHECK(schema_last_warnings() >= 3);
    CHECK(validate_text("sc-ok.conf",
                        "[scenario]\nauthorized_users = alice bob\n"
                        "admins = alice\nrequired_services = ssh\n") == 0);
    CHECK(schema_last_warnings() == 0);
}

/* P2-8：apt.conf 跨行块注释中间行不误判，块后真语句仍判 */
static void test_apt_block_comment(void)
{
    reset_env();
    vwfile("/etc/apt/apt.conf.d/99example",
           "/*\n"
           "APT::Get::AllowUnauthenticated \"true\";\n"
           "Acquire::AllowInsecureRepositories \"true\";\n"
           "*/\n"
           "APT::Periodic::Update-Package-Lists \"1\";\n");
    CHECK(ccs_apt_conf_danger_present() == 0);
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    vwfile("/etc/apt/apt.conf.d/99bad",
           "/* 示例\n"
           "APT::Get::AllowUnauthenticated \"false\";\n"
           "*/\n"
           "APT::Get::AllowUnauthenticated \"true\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    vwfile("/etc/apt/apt.conf.d/99bad2",
           "/* note */ Acquire::AllowInsecureRepositories \"true\";\n");
    CHECK(ccs_apt_conf_danger_present() == 1);
}

/* P2-7：Server 防火墙双协议 + InterfaceType */
static void test_fw_iface_dual(void)
{
    const char *any_iface =
        "PORT=53|PROTO=UDP|PROFILE=Domain|REMOTE=Any|PROGRAM=Any|IFACE=Any\n"
        "PORT=53|PROTO=TCP|PROFILE=Domain|REMOTE=Any|PROGRAM=Any|IFACE=Any\n";
    CHECK(win_server_fw_port_covered2(any_iface, 53, "UDP") == 1);
    CHECK(win_server_fw_port_covered2(any_iface, 53, "TCP") == 1);
    const char *udp_only =
        "PORT=53|PROTO=UDP|PROFILE=Domain|REMOTE=Any|PROGRAM=Any|IFACE=Any\n";
    CHECK(win_server_fw_port_covered2(udp_only, 53, "TCP") == 0);
    const char *wired =
        "PORT=389|PROTO=TCP|PROFILE=Domain|REMOTE=Any|PROGRAM=Any|IFACE=Wired\n";
    CHECK(win_server_fw_port_covered2(wired, 389, "TCP") == 0);
    const char *no_iface =
        "PORT=389|PROTO=TCP|PROFILE=Domain|REMOTE=Any|PROGRAM=Any\n";
    CHECK(win_server_fw_port_covered2(no_iface, 389, "TCP") == 1);
    source_lock("src/vendor/windows/checks_server.c",
                "FW_REQ(53, \"DNS\", \"TCP\")", 3);
    source_lock("src/vendor/windows/checks_server.c",
                "FW_REQ(88, \"Kerberos\", \"TCP\")", 1);
    source_lock("src/vendor/windows/checks_server.c",
                "FW_REQ(389, \"LDAP\", \"UDP\")", 1);
    source_lock("src/vendor/windows/checks_server.c",
                "FW_REQ(464, \"Kerberos 改密\", \"TCP\")", 1);
    source_lock("src/vendor/windows/checks_server.c",
                "Get-NetFirewallInterfaceTypeFilter", 1);
}

/* P1-4：中断后 finally 保活仍跑、回滚照常、rc=2 */
static int g_cb_flag = 0;
static int cb_set_flag(void *ctx, char *reason, size_t reason_sz)
{
    (void)ctx; (void)reason; (void)reason_sz;
    g_cb_flag++;
    return 0;
}
static void test_txn_interrupt_finally(void)
{
    reset_env();
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, "test_interrupt", 0);
    char *f = spath("interrupt.txt");
    wfile(f, "ORIGINAL\n");
    txn_queue_fs_write(t, f, "MODIFIED\n");
    g_cb_flag = 0;
    txn_queue_callback(t, cb_set_flag, NULL, NULL, "finally cb", 0);
    txn_mark_last_finally(t, txn_action_count(t));
    setenv("CCS_TXN_TEST_INTERRUPT_AT", "1", 1);
    int rc = txn_commit(t);
    unsetenv("CCS_TXN_TEST_INTERRUPT_AT");
    CHECK(rc == 2);
    CHECK(g_cb_flag == 1);
    char *c = NULL;
    CHECK(eng_read(f, &c, NULL) == 0 && c &&
          strcmp(c, "ORIGINAL\n") == 0);
    free(c);
    spath_release(f);
    txn_free(t);
    txn_round_end(r);
}

/* P1-1/P2-1..5/P2-9/P2-11 source-lock（main/collector/posix） */
static void test_source_locks(void)
{
    /* main：中断 break/跳补轮、dry-run 0 动作、WARN remain、
     * triage 验证进退出码、日志写失败 */
    source_lock("src/main.c", "interrupted = 1; break;", 4);
    source_lock("src/main.c", "if (!interrupted)", 2);
    source_lock("src/main.c", "dry-run 无动作（fix 未排队任何动作），FAIL", 2);
    source_lock("src/main.c", "WARN/MANUAL 剩余）", 4);
    source_lock("src/main.c", "if (fix_rc == 0 && n_bad > 0) return 2;", 1);
    source_lock("src/main.c", "log_failed = 1;", 4);
    source_lock("src/main.c", "if (log_failed) return 1;", 2);
    source_lock("src/main.c", "本轮被中断（Ctrl-C/SIGTERM）", 2);
    /* posix：入口清缓冲 + 无包管理器写明 + 逐包摘要带包名 */
    source_lock("src/engine/posix.c", "无可用包管理器", 1);
    source_lock("src/engine/posix.c", "last_fail", 3);
    /* collector（仓库外，缺席时 skip）：成对门/键表/sudo/画像/
     * forensics rc；ps1 ERROR */
    const char *coll = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    source_lock(coll, "allow_network external_mail mail_server", 1);
    source_lock(coll, "63 键", 1); /* deep33 键表 63 同步 */
    source_lock(coll, "FORENSICS_RC", 4);
    source_lock(coll, "SCAN_PROFILE", 3);
    source_lock(coll, "20-show-config \"${ART_SUDO[@]}\"", 2); /* deep45 B-P2-12 */
    source_lock(coll, "remote_access 在 Linux 无消费方", 1);
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    source_lock(ps1, "COLLECT-ERROR: native exit code", 2);
    source_lock(ps1, "(?m)^COLLECT-ERROR:", 1); /* deep43 HasError */
}

void run_fix20261213y_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213y-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261213y_a mkdtemp\n");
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
    test_meta_narrow();
    test_baseline_platform_keys();
    test_schema_scenario();
    test_apt_block_comment();
    test_fw_iface_dual();
    test_txn_interrupt_finally();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213y_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261213y_a_selftests(void)
{
    printf("SKIP-GROUP fix20261213y_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
