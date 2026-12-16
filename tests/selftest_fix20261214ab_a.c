/* selftest_fix20261214ab_a.c — deep24 真机 4 点 + 审查 P0/P1 回归组。
 * deep23 Debian TR2 fix 78/100 手动补 100 的四面：
 *  1. services_deny 整项回滚（无 .socket 单元 disable 失败
 *     拉起已停 apache2/vsftpd）→ 独立提交 + socket 存在门；
 *  2. prohibited 家族残留（wireshark-common/-qt 被 strict
 *     级联守卫跳过）→ 家族 allowed + 家族成员补收集 + rc 残留；
 *  3. updates 保活误拦（DM/boot 升级 Inst 硬拦整批 477 更新
 *     + ssh.socket 模型假失败 crc=5 + lightdm 误标 finally
 *     绕守卫 P0-1）→ hold DM/boot 升级、其余真执行、保活
 *     跳 DM/static/未装、validate 本体或 socket 任一活；
 *  4. 弱密码 MANUAL 明示（未声明静默漏改）→ baseline/fix
 *     汇总清单 + 入口提示，Win11 同口径。 */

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

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;
static int g_bkseq = 0;

int fix20261214ab_a_selftest_failures(void) { return g_fail; }
int fix20261214ab_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ab_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_ab_a: cfg_load failed\n");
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
static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}
static int scan_has_status(const struct check_item *it, int status,
                           const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle))
            found = 1;
    findings_free(&f);
    return found;
}
static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    /* 大文件分段找（源码 >64K 时逐段） */
    if (strstr(buf, needle)) return 1;
    f = fopen(path, "rb");
    if (!f) return 0;
    size_t nl = strlen(needle);
    char *big = NULL;
    size_t cap = 0, len = 0;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (len + n + 1 > cap) {
            cap = (len + n + 1) * 2;
            big = realloc(big, cap);
        }
        memcpy(big + len, buf, n);
        len += n;
        big[len] = '\0';
        if (len > nl && strstr(big, needle)) {
            fclose(f);
            free(big);
            return 1;
        }
    }
    fclose(f);
    free(big);
    return 0;
}

/* 1. 家族判定 + purge 级联 allowed 扩家族 */
static void test_family_purge(void)
{
    reset_env();
    CHECK(ccs_pkg_family_related("wireshark", "wireshark-common"));
    CHECK(ccs_pkg_family_related("wireshark-common", "wireshark"));
    CHECK(ccs_pkg_family_related("wireshark-common", "wireshark-qt"));
    CHECK(ccs_pkg_family_related("avahi-daemon", "avahi-utils"));
    CHECK(ccs_pkg_family_related("avahi-daemon", "ipp-usb"));
    CHECK(ccs_pkg_family_related("cups", "cups-daemon"));
    CHECK(ccs_pkg_family_related("cups-browsed", "cups-daemon"));
    CHECK(!ccs_pkg_family_related("wireshark", "aisleriot"));
    CHECK(!ccs_pkg_family_related("python3-cups", "python3-apt"));
    char bad[256];
    /* TR2 原样：purge wireshark-common 级联 wireshark/-qt 放行 */
    CHECK(ccs_apt_purge_removals_bad(
        "Purg wireshark [4.0.3-1]\nPurg wireshark-qt [4.0.3-1]\n"
        "Purg wireshark-common [4.0.3-1]\n",
        "wireshark-common", bad, sizeof(bad)) == 0);
    /* avahi 级联 avahi-utils/ipp-usb 放行 */
    CHECK(ccs_apt_purge_removals_bad(
        "Purg avahi-utils [0.8-10]\nPurg ipp-usb [0.9.23-1]\n"
        "Purg avahi-daemon [0.8-10]\n",
        "avahi-daemon", bad, sizeof(bad)) == 0);
    /* 无关额外删除仍 strict 硬拦 */
    CHECK(ccs_apt_purge_removals_bad(
        "Purg aisleriot [1:3.22]\nPurg gnome-shell [43.0]\n",
        "aisleriot", bad, sizeof(bad)) == 1);
    /* required 声明的家族成员仍硬拦（不误伤豁免） */
    set_cfg("[scenario]\nrequired_software = wireshark-qt\n");
    CHECK(ccs_apt_purge_removals_bad(
        "Purg wireshark-qt [4.0.3-1]\nPurg wireshark-common [4.0.3-1]\n",
        "wireshark-common", bad, sizeof(bad)) == 1);
    reset_env();
    /* 批量 purge 家族放行 */
    const char *batch[] = {"wireshark", "wireshark-common"};
    CHECK(ccs_apt_purge_batch_removals_bad(
        "Purg wireshark [4.0]\nPurg wireshark-qt [4.0]\n"
        "Purg wireshark-common [4.0]\n",
        batch, 2, bad, sizeof(bad)) == 0);
}

/* 2. DM/boot 升级解析：升级 hold、新装硬拦 */
static void test_dm_boot_upgrade(void)
{
    reset_env();
    struct strvec up = {0};
    char newbad[256];
    const char *sim_up =
        "Inst lightdm [1.26.0-8] (1.26.0-8+deb12u1 Debian:12 [amd64])\n"
        "Inst grub-common [2.06-13] (2.06-13+deb12u1 Debian:12 [amd64])\n"
        "Inst chromium [113.0] (156.0 Debian-Security [amd64])\n"
        "Conf lightdm (1.26.0-8+deb12u1 Debian:12 [amd64])\n"
        "Conf grub-common (2.06-13+deb12u1 Debian:12 [amd64])\n";
    CHECK(ccs_apt_dm_boot_upgrades(sim_up, &up, newbad,
                                   sizeof(newbad)) == 0);
    CHECK(up.n == 2);
    sv_free(&up);
    char bad[256], warn[256];
    /* hold 后升级判定放行（其余更新真执行） */
    CHECK(ccs_apt_upgrade_removals_bad(sim_up, bad, sizeof(bad),
                                       warn, sizeof(warn)) == 0);
    /* 新装 gdm3 硬拦 */
    const char *sim_new =
        "Inst gdm3 (43.0-1 Debian:12 [amd64])\n"
        "Conf gdm3 (43.0-1 Debian:12 [amd64])\n";
    up = (struct strvec){0};
    CHECK(ccs_apt_dm_boot_upgrades(sim_new, &up, newbad,
                                   sizeof(newbad)) == 1);
    CHECK(strcmp(newbad, "gdm3") == 0);
    sv_free(&up);
    CHECK(ccs_apt_upgrade_removals_bad(sim_new, bad, sizeof(bad),
                                       warn, sizeof(warn)) == 1);
    /* Conf-only 待配置残留硬拦 */
    const char *sim_conf = "Conf grub-pc (2.06-13 Debian:12 [amd64])\n";
    up = (struct strvec){0};
    CHECK(ccs_apt_dm_boot_upgrades(sim_conf, &up, newbad,
                                   sizeof(newbad)) == 1);
    sv_free(&up);
    /* 删除 DM 硬拦（upgrade 口径亦然） */
    CHECK(ccs_apt_upgrade_removals_bad("Purg lightdm [1.26.0-8]\n",
                                       bad, sizeof(bad),
                                       warn, sizeof(warn)) == 1);
    /* 连带删受保护包仍硬拦 */
    CHECK(ccs_apt_upgrade_removals_bad("Remv openssh-server [1:9.2]\n",
                                       bad, sizeof(bad),
                                       warn, sizeof(warn)) == 1);
}

/* 3. txn 独立提交：单动作失败不回滚同批 */
static void test_txn_independent(void)
{
    reset_env();
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, "ab_independent", 0);
    CHECK(t != NULL);
    if (!t) { txn_round_end(r); return; }
    char *target = spath("independent-target.txt");
    const char *fail_av[] = {"false", NULL};
    struct txn_step st = {0};
    st.argv = fail_av;
    st.onfail = ONFAIL_ABORT;
    int before = txn_action_count(t);
    CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
    CHECK(txn_action_count(t) == before + 1);
    CHECK(txn_mark_last_independent(t, txn_action_count(t)) == 0);
    CHECK(txn_queue_fs_write(t, target, "kept\n") == 0);
    /* 独立失败计 crc=5 partial，同批写文件不回滚 */
    CHECK(txn_commit(t) == 5);
    FILE *f = fopen(target, "rb");
    CHECK(f != NULL);
    if (f) fclose(f);
    spath_release(target);
    txn_free(t);
    txn_round_end(r);
    /* DM 服务独立排队仍被中央拦截拒绝 */
    bd = spath("bk-dm");
    r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    t = txn_new(r, "ab_dm", 1);
    CHECK(txn_queue_svc_independent(t, ENGSVC_DISABLE, "lightdm") == -1);
    CHECK(txn_queue_svc_independent(t, ENGSVC_DISABLE, "apache2") == 0);
    txn_free(t);
    txn_round_end(r);
}

/* 4. 弱密码 MANUAL 清单与入口提示 */
static void test_weak_manual(void)
{
    reset_env();
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$hash:19000:0:99999:7:::\n"
           "bob::19000:0:99999:7:::\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\n");
    const struct check_item *base = find_item("scenario_baseline");
    CHECK(base != NULL);
    if (!base) return;
    set_cfg("[scenario]\nauthorized_users = alice bob\nadmins = alice\n"
            "weak_password_users = alice\n");
    CHECK(scan_has_status(base, F_MANUAL, "弱密码用户 alice"));
    CHECK(scan_has_status(base, F_MANUAL, "空密码用户 bob"));
    /* 未声明弱密码：入口 TIP 明示（cfg_load 累积，先 reset） */
    cfg_reset();
    set_cfg("[scenario]\nauthorized_users = alice bob\nadmins = alice\n");
    CHECK(scan_has_status(base, F_MANUAL, "weak_password_users"));
    CHECK(scan_has_status(base, F_MANUAL, "空密码用户 bob"));
}

/* 5. source-lock：socket 门/保活跳 DM/rc 残留/Mint 画像 */
static void test_source_locks(void)
{
    CHECK(file_contains("src/vendor/linux/checks.c",
                        "ccs_unit_named_file_exists(unit)"));
    CHECK(file_contains("src/vendor/linux/checks.c",
                        "queue_svc_deny_unit"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c",
                        "txn_dm_pkg_forbidden(req[i])"));
    CHECK(file_contains("src/vendor/linux/checks_v1.c",
                        "deinstall ok config-files"));
    CHECK(file_contains("src/vendor/linux/checks_m2.c",
                        "apt-mark"));
    CHECK(file_contains("configs/profiles/mint21.conf",
                        "disabled_checks = debian_release_identity"));
    CHECK(file_contains("src/vendor/windows/checks_win_c.c",
                        "MANUAL 清单：弱密码用户"));
}

void run_fix20261214ab_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ab-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ab_a mkdtemp\n");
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
    test_family_purge();
    test_dm_boot_upgrade();
    test_txn_independent();
    test_weak_manual();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261214ab_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ab_a_selftests(void)
{
    printf("SKIP-GROUP fix20261214ab_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
