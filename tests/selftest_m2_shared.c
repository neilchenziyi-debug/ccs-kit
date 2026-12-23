/* selftest_m2_shared.c — M2 Linux 共享新增项（§3.3，checks_m2.c）自检。
 * 模式与 tests/selftest_linux3.c / selftest_m1_scenario.c 一致：mkdtemp
 * 沙箱 + CCS_AUDIT_ROOT 指向 vroot 假根，经 registry_platform_all("linux")
 * 按 id 找项做 scan/fix 断言。全部文件操作只发生在沙箱内；例外：
 * fake systemctl 只影响 PATH 查找（用后恢复），exportfs/dpkg-query 等
 * 宿主命令缺失时按“不可用则跳过”处理。
 * 每项覆盖 positive（应 FAIL/需处理）、negative（应 PASS）、
 * not-applicable（未安装/未声明时 INFO 或跳过，不误报）三种夹具；
 * 服务类 fix 用 dry 周期验证排队，FS 类 fix 用真实 commit + 复扫验证。
 * 用例：
 *  required_services：N/A（未声明→WARN 未验证）、positive（缺 unit→FAIL；
 *    disabled+inactive→FAIL 未启用/未运行）、negative（unit+fake
 *    systemctl enabled+active→PASS）、fix dry（disabled→排队 ENABLE/START，
 *    dry commit 成功；干净时 fix 返回 2）；
 *  user_password_age：N/A（无 shadow→UNSUPPORTED；无普通用户→PASS）、
 *    positive（永不过期+长期未改+3 人共享同一 stale last-change→FAIL/WARN，
 *    锁定/系统账户跳过）、negative（年龄内→PASS）、cfg 上限覆盖
 *    （max_days=5 时 10 天未改→FAIL）、fix 沙箱内返回 2；
 *  samba_shares：N/A（无 smb.conf/smbd→PASS/INFO）、positive（guest+可写
 *    FAIL、可写不限 valid users WARN、路径全局可写 FAIL）、negative
 *    （合规共享→PASS）、fix dry 排队 + 真实 commit 后 guest 消除、复扫 PASS；
 *  nfs_exports：N/A（无 /etc/exports→PASS/INFO）、positive（* FAIL、
 *    rw+/16 WARN、路径缺失 WARN）、negative（单机 ro→PASS）、fix 真实
 *    commit（* 行注释禁用；no_root_squash→root_squash、去 insecure 后复扫 PASS）；
 *  linux_update_reboot：N/A（无标记/无内核信息→PASS）、positive
 *    （reboot-required→FAIL，含触发包名）、WARN（待启内核）、negative
 *    （运行内核即最新→PASS）、fix 恒返回 2；
 *  linux_av_status：N/A（未要求→PASS/INFO）、positive（要求但未装→FAIL；
 *    签名 30 天未更新→FAIL）、negative（签名最新→PASS）、cfg 签名上限
 *    覆盖（max_sig_age_days=40 时 30 天→PASS）、fix 沙箱内返回 2。 */
#include "selftest_m2_shared.h"
#include "selftest.h" /* spath_register/spath_release/spath_free_all */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <utime.h>

#include "../src/util.h"
#include "../src/core/check_difficulty.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"

static int g_pass = 0, g_fail = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0;
static int g_cfgseq = 0;
static char g_old_path[4096];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }
static char *vpath(const char *abs) { return str_fmt("%s%s", g_vroot, abs); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m2_shared: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void vwfile(const char *abs, const char *content)
{
    char *p = vpath(abs);
    wfile(p, content);
    free(p);
}

static void vmkdir(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    mkdir_p(p, (mode_t)mode);
    chmod(p, (mode_t)mode);
    free(p);
}

static void vchmod(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    chmod(p, (mode_t)mode);
    free(p);
}

static void vremove(const char *abs)
{
    char *p = vpath(abs);
    remove(p);
    free(p);
}

/* 把 vroot 内文件的 mtime 设为 now + delta_secs（负值=过去）。 */
static void vset_mtime(const char *abs, long delta_secs)
{
    char *p = vpath(abs);
    struct utimbuf ub;
    time_t now = time(NULL);
    ub.actime = now + delta_secs;
    ub.modtime = now + delta_secs;
    utime(p, &ub);
    free(p);
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_m2_shared: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

static int scan_status(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int s = findings_status(&f);
    findings_free(&f);
    return s;
}

static int scan_count_status(const struct check_item *it, int status)
{
    struct findings f = {0};
    it->scan(&f);
    int c = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status) c++;
    findings_free(&f);
    return c;
}

static int scan_has_status(const struct check_item *it, int status, const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f);
    return found;
}

static struct txn *mk_txn(const char *item, int dry, struct txn_round **round_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, dry);
    if (round_out) *round_out = r;
    return t;
}

/* dry 周期：fix 排队成功且 dry commit 成功。 */
static void dry_fix_ok(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 1, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_action_count(t) > 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
}

/* 真实 commit 周期（只写沙箱内文件）：fix 返回 0 且 commit 成功。 */
static void real_fix_ok(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(it->id, 0, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_action_count(t) > 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
}

static long today_days(void)
{
    return (long)(time(NULL) / 86400);
}

int m2_shared_selftest_failures(void) { return g_fail; }

/* ---------- fake systemctl：按状态文件回答 is-enabled/is-active ---------- */
static void install_fake_systemctl(void)
{
    char *bindir = spath("bin");
    mkdir_p(bindir, 0755);
    char *script = spath("bin/systemctl");
    wfile(script,
        "#!/bin/sh\n"
        "# fake systemctl（selftest_m2_shared 专用）：按 $CCS_FAKE_SYSTEMCTL_STATE\n"
        "# 回答 is-enabled/is-active，未命中则透传真实 /usr/bin/systemctl；\n"
        "# 真实 systemctl 不存在（无 systemd 容器）时 exit 4（不可判定），\n"
        "# 不让 exec 失败的 127 冒充服务状态（P1-18）。\n"
        "verb=\"$1\"\n"
        "unit=\"$3\"\n"
        "state=\"$CCS_FAKE_SYSTEMCTL_STATE\"\n"
        "if [ -f \"$state\" ]; then\n"
        "  line=$(grep \"^$unit \" \"$state\" 2>/dev/null | head -n 1)\n"
        "  if [ -n \"$line\" ]; then\n"
        "    en=$(echo \"$line\" | awk '{print $2}')\n"
        "    ac=$(echo \"$line\" | awk '{print $3}')\n"
        "    if [ \"$verb\" = \"is-enabled\" ]; then\n"
        "      if [ \"$en\" = \"enabled\" ]; then echo enabled; exit 0; else echo disabled; exit 1; fi\n"
        "    fi\n"
        "    if [ \"$verb\" = \"is-active\" ]; then\n"
        "      if [ \"$ac\" = \"active\" ]; then echo active; exit 0; else echo inactive; exit 3; fi\n"
        "    fi\n"
        "  fi\n"
        "fi\n"
        "if [ -x /usr/bin/systemctl ]; then exec /usr/bin/systemctl \"$@\"; fi\n"
        "exit 4\n");
    chmod(script, 0755);
    spath_release(script);
    const char *old = getenv("PATH");
    snprintf(g_old_path, sizeof(g_old_path), "%s", old ? old : "/usr/bin:/bin");
    char *np = str_fmt("%s:%s", bindir, g_old_path);
    setenv("PATH", np, 1);
    free(np);
    spath_release(bindir);
    /* P1-18：桩在 PATH 期间注入 SVC_SYSTEMD——无 systemd 容器里
     * /run/systemd/system 不存在，真实探测恒 SVC_NONE，服务断言
     * 会假 FAIL；注入后由桩状态文件驱动，与有 systemd 宿主同口径。 */
    eng_probe_inject_svc(SVC_SYSTEMD);
}

static void remove_fake_systemctl(void)
{
    setenv("PATH", g_old_path, 1);
    unsetenv("CCS_FAKE_SYSTEMCTL_STATE");
    eng_probe_inject_clear();
}

static void set_systemctl_state(const char *text)
{
    char *p = spath("sysstate.txt");
    wfile(p, text);
    setenv("CCS_FAKE_SYSTEMCTL_STATE", p, 1);
    spath_release(p);
}

/* ================= 1. required_services ================= */
static void test_required_services(void)
{
    const struct check_item *it = find_item("required_services");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->id, "required_services") == 0);
    CHECK(strcmp(it->group, "services") == 0);
    CHECK(it->risk == RISK_MED);
    CHECK(it->scan != NULL && it->fix != NULL);

    /* deep25 A-P2-1：已显式声明为空 = 空基线 PASS 明示，
     * 不回落 EV（旧 WARN 未验证语义废止）；fix 返回 2。 */
    set_cfg("[scenario]\nrequired_services =\n"
            "[profile.effective]\n"
            "checks.required_services.expected_values.required_services =\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "已显式声明为空"));
    CHECK(it->fix(NULL) == 2);

    /* Positive：缺 unit → FAIL 未安装。 */
    set_cfg("[scenario]\nrequired_services = nosuchsvc\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "必需服务 nosuchsvc 未安装"));

    /* Positive：unit 存在但 disabled+inactive → FAIL 未启用/未运行。 */
    vwfile("/lib/systemd/system/ssh.service", "[Unit]\nDescription=SSH\n");
    set_systemctl_state("ssh.service disabled inactive\n");
    set_cfg("[scenario]\nrequired_services = ssh\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "必需服务 ssh 已安装但未启用"));
    CHECK(scan_has_status(it, F_FAIL, "必需服务 ssh 未运行（启用状态：未启用）")); /* deep11 建议16：按实际启用状态措辞 */
    dry_fix_ok(it);   /* 排队 ENABLE+START，dry commit 成功 */

    /* Negative：enabled+active → PASS；fix 无事可做返回 2。 */
    set_systemctl_state("ssh.service enabled active\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "必需服务 ssh：已安装、已启用、正在运行"));
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
    }

    /* 混合：一个好一个坏 → 总体 FAIL，好服务仍 PASS。 */
    set_cfg("[scenario]\nrequired_services = ssh nosuchsvc\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_PASS, "必需服务 ssh：已安装、已启用、正在运行"));
    CHECK(scan_has_status(it, F_FAIL, "必需服务 nosuchsvc 未安装"));

    set_cfg("[scenario]\nrequired_services =\n");
}

/* ================= 2. user_password_age ================= */
static void test_user_password_age(void)
{
    const struct check_item *it = find_item("user_password_age");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->group, "accounts") == 0);
    CHECK(it->risk == RISK_MED);
    CHECK(it->scan != NULL && it->fix != NULL);

    set_cfg("[linux.password_age]\nmax_days = 90\n");

    /* N/A：无 shadow → UNSUPPORTED。 */
    vwfile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "无法读取 /etc/shadow"));

    /* N/A：无普通用户 → PASS。 */
    vwfile("/etc/shadow", "root:$6$abc:19000:0:90:7:::\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "无普通用户"));

    /* Positive：alice 永不过期；bob/carol/dave 长期未改且共享同一 last-change；
     * eve 锁定、daemon 系统账户跳过，不产生 findings。 */
    long td = today_days();
    char *pw = str_fmt(
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n"
        "carol:x:1002:1002:Carol:/home/carol:/bin/bash\n"
        "dave:x:1003:1003:Dave:/home/dave:/bin/bash\n"
        "eve:x:1004:1004:Eve:/home/eve:/bin/bash\n"
        "frank:x:1005:1005:Frank:/home/frank:/bin/bash\n");
    char *sh = str_fmt(
        "root:$6$abc:%ld:0:90:7:::\n"
        "daemon:*:%ld:0:90:7:::\n"
        "alice:$6$abc:%ld:0:99999:7:::\n"
        "bob:$6$abc:%ld:0:90:7:::\n"
        "carol:$6$abc:%ld:0:90:7:::\n"
        "dave:$6$abc:%ld:0:90:7:::\n"
        "eve:!:%ld:0:90:7:::\n"
        "frank:$6$abc:%ld:0:90:7:::\n",
        td - 10, td - 500, td - 300, td - 200, td - 200, td - 200, td - 500, td - 10);
    vwfile("/etc/passwd", pw);
    vwfile("/etc/shadow", sh);
    free(pw);
    free(sh);
    CHECK(scan_status(it) == F_FAIL);
    /* P1-12：bob/carol/dave max=90 已正确设置、仅年龄超限 → WARN 不 FAIL。 */
    CHECK(scan_count_status(it, F_FAIL) == 1);
    CHECK(scan_has_status(it, F_FAIL, "用户 alice 密码永不过期"));
    CHECK(scan_has_status(it, F_WARN, "用户 bob 密码已 200 天未改"));
    CHECK(scan_has_status(it, F_WARN, "用户 carol 密码已 200 天未改"));
    CHECK(scan_has_status(it, F_WARN, "用户 dave 密码已 200 天未改"));
    CHECK(scan_count_status(it, F_WARN) == 4);
    CHECK(scan_has_status(it, F_WARN, "共享同一 last-change"));
    CHECK(!scan_has_status(it, F_FAIL, "eve"));
    /* chage 不感知沙箱根：沙箱内 fix 返回 2，不碰宿主。 */
    CHECK(it->fix(NULL) == 2);

    /* Negative：全部年龄内 → PASS。 */
    pw = str_fmt("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
                 "frank:x:1005:1005:Frank:/home/frank:/bin/bash\n");
    sh = str_fmt("alice:$6$abc:%ld:0:90:7:::\nfrank:$6$abc:%ld:0:90:7:::\n",
                 td - 10, td - 10);
    vwfile("/etc/passwd", pw);
    vwfile("/etc/shadow", sh);
    free(pw);
    free(sh);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "普通用户 2 个：shadow max 均 ≤90 天"));

    /* cfg 上限覆盖：max_days=5 时 shadow max=90 > 上限 → FAIL；改回 90 → PASS。 */
    set_cfg("[linux.password_age]\nmax_days = 5\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "超过上限 5 天"));
    set_cfg("[linux.password_age]\nmax_days = 90\n");
    CHECK(scan_status(it) == F_PASS);
}

/* ================= 3. samba_shares ================= */
static void test_samba_shares(void)
{
    const struct check_item *it = find_item("samba_shares");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->group, "network") == 0);
    CHECK(it->risk == RISK_MED);
    CHECK(it->scan != NULL && it->fix != NULL);

    /* N/A：无 smb.conf/smbd → PASS/INFO。 */
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "INFO：未安装 Samba"));

    /* Positive：guest+可写 FAIL、可写不限 valid users WARN、路径全局可写 FAIL。 */
    vmkdir("/srv/public", 0755);
    vmkdir("/srv/secret", 0755);
    vmkdir("/srv/open", 0755);
    vchmod("/srv/open", 0777);
    vwfile("/etc/samba/smb.conf",
        "[global]\n"
        "   workgroup = WORKGROUP\n"
        "[public]\n"
        "   path = /srv/public\n"
        "   guest ok = yes\n"
        "   writable = yes\n"
        "[secret]\n"
        "   path = /srv/secret\n"
        "   writable = yes\n"
        "[open]\n"
        "   path = /srv/open\n"
        "   valid users = @team\n"
        "   read only = yes\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "共享 [public]：guest 可访问且可写"));
    CHECK(scan_has_status(it, F_WARN, "共享 [secret]：可写但未限定 valid users"));
    CHECK(scan_has_status(it, F_FAIL, "共享 [open]：路径 /srv/open 全局可写"));
    dry_fix_ok(it);   /* 只修 guest ok，dry 排队成功 */

    /* Negative：合规共享 → PASS。 */
    vmkdir("/srv/team", 0755);
    vwfile("/etc/samba/smb.conf",
        "[global]\n"
        "   workgroup = WORKGROUP\n"
        "   map to guest = never\n"
        "   restrict anonymous = 2\n"
        "[team]\n"
        "   path = /srv/team\n"
        "   valid users = @team\n"
        "   read only = yes\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "Samba 共享 1 个：无 guest 访问"));

    /* Fix 真实周期：仅 guest 违规的共享，commit 后复扫 PASS，文件已改写。 */
    vwfile("/etc/samba/smb.conf",
        "[global]\n"
        "   workgroup = WORKGROUP\n"
        "[public]\n"
        "   path = /srv/public\n"
        "   guest ok = yes\n"
        "   writable = yes\n");
    CHECK(scan_status(it) == F_FAIL);
    real_fix_ok(it);
    /* guest 已消除（无 FAIL）；[public] 仍可写且不限 valid users，复扫为 WARN 而非 PASS。 */
    CHECK(scan_count_status(it, F_FAIL) == 0);
    CHECK(!scan_has_status(it, F_FAIL, "guest"));
    {
        char *c = NULL;
        char *p = vpath("/etc/samba/smb.conf");
        CHECK(eng_read(p, &c, NULL) == 0);
        free(p);
        if (c) {
            CHECK(strstr(c, "guest ok = no") != NULL);
            CHECK(strstr(c, "guest ok = yes") == NULL);
            free(c);
        } else {
            CHECK(0);
        }
    }

    /* 干净时 fix 返回 2。 */
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            txn_free(t);
        }
        txn_round_end(rd);
    }
    /* cw：[global] guest 默认继承——共享节不写 guest 也 FAIL，
     * fix 后复扫无 FAIL；last-wins：guest yes 后 no 不判 guest；
     * restrict anonymous 2 后 0 scan FAIL 且 fix 收敛；
     * 无 [global] 时 fix 补建。 */
    vwfile("/etc/samba/smb.conf",
        "[global]\n   map to guest = never\n   restrict anonymous = 2\n"
        "   guest ok = yes\n"
        "[team]\n   path = /srv/team\n   valid users = @team\n   read only = yes\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "[global] guest ok = yes"));
    CHECK(scan_has_status(it, F_FAIL, "共享 [team]：允许 guest 访问"));
    real_fix_ok(it);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    vwfile("/etc/samba/smb.conf",
        "[global]\n   map to guest = never\n   restrict anonymous = 2\n"
        "[team]\n   path = /srv/team\n   guest ok = yes\n   guest ok = no\n"
        "   valid users = @team\n   read only = yes\n");
    CHECK(scan_status(it) == F_PASS);
    vwfile("/etc/samba/smb.conf",
        "[global]\n   map to guest = never\n   restrict anonymous = 2\n"
        "   restrict anonymous = 0\n"
        "[team]\n   path = /srv/team\n   valid users = @team\n   read only = yes\n");
    CHECK(scan_status(it) == F_FAIL);
    real_fix_ok(it);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    vwfile("/etc/samba/smb.conf",
        "[team]\n   path = /srv/team\n   valid users = @team\n   read only = yes\n");
    CHECK(scan_status(it) == F_FAIL);
    real_fix_ok(it);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    vremove("/etc/samba/smb.conf");
}

/* ================= 4. nfs_exports ================= */
static void test_nfs_exports(void)
{
    const struct check_item *it = find_item("nfs_exports");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->group, "network") == 0);
    CHECK(it->risk == RISK_MED);
    CHECK(it->scan != NULL && it->fix != NULL);

    /* N/A：无 /etc/exports → PASS/INFO。 */
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "INFO：未配置 /etc/exports"));

    /* Positive：* FAIL、rw+/16 WARN、路径缺失 WARN。 */
    vmkdir("/data", 0755);
    vmkdir("/srv", 0755);
    vwfile("/etc/exports",
        "/data *(rw,no_root_squash,insecure)\n"
        "/srv 192.168.1.0/16(rw)\n"
        "/gone 192.168.1.10(ro,root_squash,secure)\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "NFS 导出 /data 对 * 开放"));
    CHECK(scan_has_status(it, F_WARN, "NFS 导出 /srv（192.168.1.0/16）：rw 且网段过宽"));
    CHECK(scan_has_status(it, F_WARN, "NFS 导出路径 /gone 不存在"));

    /* Fix 真实周期：* 行被注释禁用，复扫无 FAIL。 */
    real_fix_ok(it);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    {
        char *c = NULL;
        char *p = vpath("/etc/exports");
        CHECK(eng_read(p, &c, NULL) == 0);
        free(p);
        if (c) {
            CHECK(strstr(c, "# ccs-audit disabled wildcard export: /data *(rw,no_root_squash,insecure)") != NULL);
            free(c);
        } else {
            CHECK(0);
        }
    }

    /* Fix 变换周期：no_root_squash→root_squash、去 insecure，复扫 PASS。 */
    vwfile("/etc/exports", "/data 192.168.1.10(rw,no_root_squash,insecure)\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "no_root_squash"));
    CHECK(scan_has_status(it, F_FAIL, "insecure"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    {
        char *c = NULL;
        char *p = vpath("/etc/exports");
        CHECK(eng_read(p, &c, NULL) == 0);
        free(p);
        if (c) {
            CHECK(strstr(c, "192.168.1.10(rw,root_squash)") != NULL);
            CHECK(strstr(c, "no_root_squash") == NULL);
            CHECK(strstr(c, "insecure") == NULL);
            free(c);
        } else {
            CHECK(0);
        }
    }

    /* 审查 P2：括号内空格不得截断 opts——"(rw, no_root_squash, insecure)"
     * 须判 FAIL（旧实现按空白切分会造出幽灵 host 并漏掉 no_root_squash），
     * fix 后复扫 PASS 且文件已归一化。 */
    vwfile("/etc/exports", "/data 192.168.1.10(rw, no_root_squash, insecure)\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "no_root_squash"));
    CHECK(scan_has_status(it, F_FAIL, "insecure"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    {
        char *c = NULL;
        char *p = vpath("/etc/exports");
        CHECK(eng_read(p, &c, NULL) == 0);
        free(p);
        if (c) {
            CHECK(strstr(c, "192.168.1.10(rw,root_squash)") != NULL);
            CHECK(strstr(c, "no_root_squash") == NULL);
            free(c);
        } else {
            CHECK(0);
        }
    }

    /* cw：17 个 client 规格超限——scan WARN 不 PASS（第 17 个
     * no_root_squash 不得静默漏判），fix 原样保留该行不删规格。 */
    {
        char big[2048];
        strcpy(big, "/data");
        for (int i = 1; i <= 16; i++) {
            char h[64];
            snprintf(h, sizeof(h), " 10.0.0.%d(ro,root_squash)", i);
            strcat(big, h);
        }
        strcat(big, " 10.0.0.99(rw,no_root_squash)\n");
        vwfile("/etc/exports", big);
        CHECK(scan_status(it) != F_PASS);
        CHECK(scan_has_status(it, F_WARN, "规格过多/过长"));
        {
            struct txn_round *rd = NULL;
            struct txn *t = mk_txn(it->id, 1, &rd);
            CHECK(t != NULL);
            if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
            txn_round_end(rd);
        }
        char *c = NULL;
        char *pp = vpath("/etc/exports");
        CHECK(eng_read(pp, &c, NULL) == 0);
        free(pp);
        if (c) { CHECK(strstr(c, "10.0.0.99") != NULL); free(c); }
    }

    /* Negative：单机 ro → PASS；干净时 fix 返回 2。 */
    vmkdir("/srv/nfs", 0755);
    vwfile("/etc/exports", "/srv/nfs 192.168.1.10(ro,root_squash,secure)\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "NFS 导出 1 条：无 *、no_root_squash、insecure"));
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            txn_free(t);
        }
        txn_round_end(rd);
    }
    vremove("/etc/exports");
}

/* ================= 5. linux_update_reboot ================= */
static void test_linux_update_reboot(void)
{
    const struct check_item *it = find_item("linux_update_reboot");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->group, "updates") == 0);
    CHECK(it->risk == RISK_LOW);
    CHECK(it->scan != NULL && it->fix != NULL);

    /* N/A：无标记、无内核信息 → PASS。 */
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "无需重启"));

    /* Positive：reboot-required → FAIL，含触发包名。 */
    vwfile("/var/run/reboot-required", "");
    vwfile("/var/run/reboot-required.pkgs", "linux-image-6.8.0-40-generic\nopenssh-server\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "需要重启：/var/run/reboot-required 存在"));
    CHECK(scan_has_status(it, F_FAIL, "linux-image-6.8.0-40-generic"));

    /* WARN：无标记但已安装更新内核。 */
    vremove("/var/run/reboot-required");
    vremove("/var/run/reboot-required.pkgs");
    vwfile("/proc/sys/kernel/osrelease", "6.8.0-31-generic\n");
    vwfile("/boot/vmlinuz-6.8.0-31-generic", "");
    vwfile("/boot/vmlinuz-6.8.0-40-generic", "");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "已安装更新内核 6.8.0-40-generic（运行中 6.8.0-31-generic）"));

    /* Negative：运行内核即最新 → PASS。 */
    vwfile("/proc/sys/kernel/osrelease", "6.8.0-40-generic\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "无需重启"));

    /* 只读项：fix 恒返回 2。 */
    CHECK(it->fix(NULL) == 2);

    vremove("/proc/sys/kernel/osrelease");
    vremove("/boot/vmlinuz-6.8.0-31-generic");
    vremove("/boot/vmlinuz-6.8.0-40-generic");
}

/* ================= 6. linux_av_status ================= */
static void test_linux_av_status(void)
{
    const struct check_item *it = find_item("linux_av_status");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->group, "security") == 0);
    CHECK(it->risk == RISK_MED);
    CHECK(it->scan != NULL && it->fix != NULL);

    /* N/A：未要求 → PASS/INFO。 */
    set_cfg("[linux.av]\nrequired = false\nmax_sig_age_days = 7\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "INFO：场景未要求 Linux AV"));

    /* Positive：要求但未装 → FAIL。 */
    set_cfg("[linux.av]\nrequired = true\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "场景要求 ClamAV，但未安装"));

    /* Positive：已装但签名 30 天未更新 → FAIL。 */
    vwfile("/usr/bin/clamscan", "");
    vchmod("/usr/bin/clamscan", 0755);
    vwfile("/var/lib/clamav/daily.cvd", "ClamAV-VDB:31 Dec 2025 00-00 +0000\n");
    vset_mtime("/var/lib/clamav/daily.cvd", -30L * 86400L);
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "ClamAV daily 病毒库已 30 天未更新"));

    /* cfg 签名上限覆盖：上限 40 天时 30 天→PASS；改回 7 天→FAIL。 */
    set_cfg("[linux.av]\nmax_sig_age_days = 40\n");
    CHECK(scan_status(it) == F_PASS);
    set_cfg("[linux.av]\nmax_sig_age_days = 7\n");
    CHECK(scan_status(it) == F_FAIL);

    /* Negative：签名最新 → PASS。 */
    vset_mtime("/var/lib/clamav/daily.cvd", 0);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "ClamAV daily 病毒库最新"));

    /* cy：daily 过期但 main 最新不得假 PASS；daily 未来 mtime FAIL。 */
    vset_mtime("/var/lib/clamav/daily.cvd", -30L * 86400L);
    vwfile("/var/lib/clamav/main.cvd", "ClamAV-VDB\n");
    vset_mtime("/var/lib/clamav/main.cvd", 0);
    CHECK(scan_status(it) == F_FAIL);
    vset_mtime("/var/lib/clamav/daily.cvd", 10L * 86400L);
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "mtime 在未来"));
    vset_mtime("/var/lib/clamav/daily.cvd", 0);
    CHECK(scan_status(it) == F_PASS);

    /* 安装类动作不感知沙箱根：沙箱内 fix 返回 2。 */
    CHECK(it->fix(NULL) == 2);

    set_cfg("[linux.av]\nrequired = false\n");
}

/* 难度映射表（协调员补测）：M2 §3.3 的两项解析类为 mid，其余缺省 base。 */
static void test_difficulty_map(void)
{
    CHECK(check_difficulty("samba_shares") == DIFF_MID);
    CHECK(check_difficulty("nfs_exports") == DIFF_MID);
    CHECK(check_difficulty("required_services") == DIFF_BASE);
    CHECK(check_difficulty("users") == DIFF_BASE);
    CHECK(check_difficulty("nonexistent-id-xyz") == DIFF_BASE);
    CHECK(check_difficulty(NULL) == DIFF_BASE);
}

/* eng_listdir 空目录契约（协调员补测）：成功时 names 永不为 NULL，
 * n == 0；调用方直接 qsort(names, n) 不触发 UBSan nonnull 告警。 */
static int test_cmp_strp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void test_eng_listdir_empty_dir(void)
{
    char *d = spath("empty-dir");
    mkdir_p(d, 0755);
    char **names = NULL;
    size_t nn = 99;
    CHECK(eng_listdir(d, &names, &nn) == 0);
    CHECK(nn == 0);
    CHECK(names != NULL);
    qsort(names, nn, sizeof(char *), test_cmp_strp);
    eng_listdir_free(names, nn);
    CHECK(eng_listdir(spath("no-such-dir-xyz"), &names, &nn) != 0);
    spath_release(d);
}

void run_m2_shared_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest-m2sh-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m2_shared: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    {
        char *vr2 = str_fmt("%s/vx_m2", g_sandbox);
        snprintf(g_vroot, sizeof(g_vroot), "%s", vr2);
        free(vr2);
    }

    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stdout;

    char *vr = xstrdup(g_vroot);
    mkdir_p(vr, 0755);
    setenv("CCS_AUDIT_ROOT", vr, 1);
    free(vr);

    install_fake_systemctl();

    test_required_services();
    test_user_password_age();
    test_samba_shares();
    test_nfs_exports();
    test_linux_update_reboot();
    test_linux_av_status();
    test_difficulty_map();
    test_eng_listdir_empty_dir();

    remove_fake_systemctl();

    printf("selftest_m2_shared: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    if (g_devnull && g_devnull != stdout) fclose(g_devnull);
    unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
}
