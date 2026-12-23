/* selftest_linux2.c — Linux v2 扩围（37 项）自检。
 * 模式与 tests/selftest.c 一致：mkdtemp 沙箱 + CCS_AUDIT_ROOT，经
 * linux_checks[] 按 id 找项。分三类：
 *  A 全周期（FS/RP-chmod 类 fix）：scan FAIL → fix+commit → 复扫 PASS；
 *  B dry 周期（PKG/systemctl/usermod 类 fix 不感知沙箱根，禁止真执行）：
 *    scan FAIL → dry-run fix 排队数 >0 且 dry commit 成功 → 造合格夹具 → scan PASS；
 *  C 扫描契约（fix 按设计返回 2 的项）：不合格夹具 FAIL + fix==2 + 合格夹具 PASS。
 * 全部文件操作只发生在沙箱内；唯一的沙箱外动作是 aslr fix 中
 * ONFAIL_CONTINUE 的 sysctl -w（写回宿主机当前值 2，幂等）。 */
#include "selftest_linux2.h"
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
    if (!f) { fprintf(stderr, "selftest_linux2: cannot write %s\n", path); exit(1); }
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

static void vchmod(const char *abs, unsigned mode)
{
    char *p = vpath(abs);
    chmod(p, (mode_t)mode);
    free(p);
}

static const struct check_item *find_item(const char *id)
{
    for (int i = 0; i < linux_checks_count; i++)
        if (strcmp(linux_checks[i].id, id) == 0) return &linux_checks[i];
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

static struct txn *mk_txn2(const char *item, int dry, struct txn_round **round_out)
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

/* A 类：全周期 */
static void full_cycle(const char *id)
{
    const struct check_item *it = find_item(id);
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_status(it) == F_FAIL);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn2(it->id, 0, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
    if (scan_status(it) != F_PASS) {
        struct findings df = {0};
        it->scan(&df);
        fprintf(stderr, "full_cycle 复扫未 PASS：%s\n", id);
        for (int di = 0; di < df.n; di++)
            fprintf(stderr, "  detail: %s %s\n", status_name(df.v[di].status), df.v[di].detail);
        findings_free(&df);
    }
    CHECK(scan_status(it) == F_PASS);
}

/* B 类：dry 周期（fix 排队验证；合格夹具由调用方在 dry 后另行布置并复扫） */
static void dry_cycle(const char *id)
{
    const struct check_item *it = find_item(id);
    CHECK(it != NULL);
    if (!it) return;
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn2(it->id, 1, &rd);
    CHECK(t != NULL);
    if (!t) { txn_round_end(rd); return; }
    CHECK(it->fix(t) == 0);
    CHECK(txn_action_count(t) > 0);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    txn_round_end(rd);
}

/* ================= 夹具 ================= */
static const char *PASSWD_GOOD =
    "root:x:0:0:root:/root:/bin/bash\n"
    "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n";
static const char *SHADOW_GOOD =
    "root:$6$hash:19000:0:99999:7:::\n"
    "alice:$6$hash:19000:0:99999:7:::\n";
static const char *GROUP_GOOD =
    "root:x:0:\n"
    "alice:x:1000:\n"
    "wheel:x:1005:alice\n";

static void setup_vroot(void)
{
    char *p = NULL;
    p = spath("vroot"); snprintf(g_vroot, sizeof(g_vroot), "%s", p); spath_release(p);
    const char *dirs[] = {
        "/etc/security", "/etc/pam.d", "/etc/ssh", "/etc/systemd",
        "/etc/systemd/system/multi-user.target.wants", "/etc/sysctl.d",
        "/etc/modprobe.d", "/etc/audit/rules.d", "/etc/default", "/etc/profile.d",
        "/etc/gdm3", "/etc/chrony", "/etc/aide", "/etc/apparmor.d",
        "/etc/cron.d", "/boot/grub", "/lib/systemd/system",
        "/var/log", "/var/lib/aide", "/tmp", "/var/tmp", "/home/alice", "/root",
        "/usr/bin", "/sys/kernel/security/apparmor", NULL
    };
    for (int i = 0; dirs[i]; i++) {
        char *d = vpath(dirs[i]);
        mkdir_p(d, 0755);
        free(d);
    }
    vwfile("/etc/passwd", PASSWD_GOOD);
    vwfile("/etc/shadow", SHADOW_GOOD);
    vwfile("/etc/group", GROUP_GOOD);
    vwfile("/etc/login.defs", "UMASK 022\nPASS_MAX_DAYS 90\n");
    vwfile("/etc/profile", "# sandbox profile\n");
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
    vchmod("/home/alice", 0750);
    vchmod("/root", 0750);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
}

/* ================= A 类用例 ================= */
static void test_modules(void)
{
    vwfile("/etc/modprobe.d/50-base.conf", "# base\n");
    full_cycle("usb_storage_disabled");
    full_cycle("unused_fs_modules_disabled");
    /* cx：后排序文件 install 覆盖禁用、注释里 /bin/true 不算、
     * /bin/falsey 不算——scan 须 FAIL（旧子串判定假 PASS）。 */
    {
        const struct check_item *it = find_item("unused_fs_modules_disabled");
        CHECK(it != NULL);
        vwfile("/etc/modprobe.d/zzz-override.conf",
               "install cramfs /sbin/modprobe cramfs # /bin/true\n");
        CHECK(scan_status(it) == F_FAIL);
        vwfile("/etc/modprobe.d/zzz-override.conf",
               "install cramfs /bin/falsey\n");
        CHECK(scan_status(it) == F_FAIL);
        char *zp = vpath("/etc/modprobe.d/zzz-override.conf");
        unlink(zp);
        free(zp);
        CHECK(scan_status(it) == F_PASS);
    }
}

static void test_systemd_files(void)
{
    vwfile("/etc/systemd/coredump.conf", "[Coredump]\nStorage=external\nProcessSizeMax=1024\n");
    vwfile("/etc/security/limits.conf", "* soft core 0\n");
    full_cycle("coredump_disabled");
    vwfile("/etc/systemd/journald.conf", "[Journal]\nStorage=volatile\n");
    full_cycle("journald_persistent");
    /* cy：错误节的键不算、/run drop-in 坏值看得见 */
    {
        const struct check_item *it = find_item("journald_persistent");
        CHECK(it != NULL);
        vwfile("/etc/systemd/journald.conf.d/zzz-bad.conf",
               "[Foo]\nStorage=volatile\n");
        CHECK(scan_status(it) == F_PASS);
        char *bp = vpath("/etc/systemd/journald.conf.d/zzz-bad.conf");
        unlink(bp); free(bp);
        char *rd = vpath("/run/systemd/journald.conf.d");
        mkdir_p(rd, 0755); free(rd);
        vwfile("/run/systemd/journald.conf.d/zzz-bad.conf",
               "[Journal]\nStorage=volatile\n");
        CHECK(scan_status(it) == F_FAIL);
        full_cycle("journald_persistent");
    }
}

static void test_cron_perms(void)
{
    vwfile("/etc/systemd/system/multi-user.target.wants/cron.service", "");
    vwfile("/etc/crontab", "*/5 * * * * root /usr/bin/true\n");
    vchmod("/etc/crontab", 0666);
    vchmod("/etc/cron.d", 0777);
    full_cycle("cron_at_permissions");
}

static void test_aslr(void)
{
    /* 审查 P2（sysctl_current 走 RP）：运行时值读假根夹具 2；持久化缺失
     * → FAIL，fix 落盘后 PASS。旧实现读宿主 /proc/sys（当时宿主机为 2）。 */
    vwfile("/proc/sys/kernel/randomize_va_space", "2\n");
    full_cycle("aslr_enabled");
}

static void test_mount(void)
{
    vwfile("/etc/fstab",
           "tmpfs /tmp tmpfs defaults 0 0\n"
           "tmpfs /var/tmp tmpfs defaults 0 0\n"
           "tmpfs /dev/shm tmpfs defaults 0 0\n");
    full_cycle("mount_options");
}

static void test_password_files(void)
{
    vwfile("/etc/security/pwquality.conf", "minlen = 8\n");
    full_cycle("pwquality_config");
    vwfile("/etc/pam.d/common-password",
           "password requisite pam_pwquality.so retry=3\n"
           "password [success=1 default=ignore] pam_unix.so obscure use_authtok\n");
    full_cycle("pam_pwhistory");
    /* login.defs：UMASK 022 + profile 无 umask → FAIL */
    full_cycle("default_umask");
    /* 口令算法：先置弱算法 MD5（保留 UMASK 027 使上一项成果不回退） */
    vwfile("/etc/login.defs", "UMASK 027\nENCRYPT_METHOD MD5\n");
    full_cycle("password_hashing_algorithm");
    vwfile("/etc/default/useradd", "INACTIVE=-1\nSHELL=/bin/bash\n");
    full_cycle("account_inactivity_lock");
}

static void test_shell_and_su(void)
{
    full_cycle("shell_timeout_tmout");
    /* deep10 B-P1-9：wheel 组须存在且有成员、pam_wheel 须插在
     * common-auth include 之前，夹具按正确布局给组与 include */
    vwfile("/etc/pam.d/su", "auth sufficient pam_rootok.so\n#auth required pam_wheel.so use_uid\n@include common-auth\n");
    full_cycle("su_wheel_restriction");
}

/* 宿主 visudo 是否因不认识 fix 要追加的 Defaults 设置而拒绝校验。
 * 背景：fix_sudoers_hardening 在宿主有 visudo 时排 VALIDATE 步
 * （visudo -cf，ONFAIL_ABORT）。宿主 sudo 方言若不认识 logfile 设置
 * （如 sudo-rs：报 unknown setting: 'logfile'），VALIDATE 必然失败——
 * 此时产品的正确行为是提交失败并回滚（不把本机 sudo 读不懂的内容写进
 * sudoers），test_sudoers 据此分流断言。探测只认报错含 unknown 且点名
 * logfile/use_pty 的拒绝形态；其他结果（无 visudo、校验通过、别的错）
 * 一律返回 0，全周期照常跑、照常暴露失败。 */
static int host_visudo_rejects_sudoers_fix(void)
{
    if (!eng_exists("/usr/sbin/visudo")) return 0;
    char *probe = spath("visudo-probe.txt");
    wfile(probe, "root ALL=(ALL) ALL\n"
                 "Defaults use_pty\n"
                 "Defaults logfile=\"/var/log/sudo.log\"\n");
    const char *av[] = {"/usr/sbin/visudo", "-cf", probe, NULL};
    EngResult r = eng_shell_argv(av);
    spath_release(probe);
    int reject = 0;
    if (r.rc != 0) {
        const char *o = r.out ? r.out : "";
        const char *e = r.err ? r.err : "";
        if ((strstr(o, "unknown") || strstr(e, "unknown")) &&
            (strstr(o, "logfile") || strstr(e, "logfile") ||
             strstr(o, "use_pty") || strstr(e, "use_pty")))
            reject = 1;
    }
    eng_result_free(&r);
    return reject;
}

static void test_sudoers(void)
{
    vwfile("/etc/sudoers", "root ALL=(ALL) ALL\n");
    if (host_visudo_rejects_sudoers_fix()) {
        /* 宿主 visudo 方言拒绝：断言安全行为——fix 排队成功，但提交被
         * VALIDATE 拦下（commit != 0）、回滚后复扫仍 FAIL（文件未写坏）。
         * 与全周期的成功断言互为分支，覆盖的是同一契约的两种宿主结果。 */
        const struct check_item *it = find_item("sudoers_hardening");
        CHECK(it != NULL);
        if (!it) return;
        CHECK(scan_status(it) == F_FAIL);
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn2(it->id, 0, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 0);
            CHECK(txn_commit(t) != 0);
            txn_free(t);
        }
        txn_round_end(rd);
        CHECK(scan_status(it) == F_FAIL);
        return;
    }
    full_cycle("sudoers_hardening");
}

static void test_banners_autologin_sshkeys(void)
{
    vwfile("/etc/issue", "Debian \\m \\r \\s \\v\n");
    vwfile("/etc/issue.net", "\\m\n");
    full_cycle("login_banners");
    vwfile("/etc/gdm3/custom.conf",
           "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=baduser\n");
    full_cycle("desktop_autologin");
    vwfile("/etc/ssh/ssh_host_rsa_key", "PRIVATE\n");
    vchmod("/etc/ssh/ssh_host_rsa_key", 0644);
    vwfile("/etc/ssh/ssh_host_rsa_key.pub", "PUBLIC\n");
    vchmod("/etc/ssh/ssh_host_rsa_key.pub", 0666);
    full_cycle("ssh_host_key_perms");
}

static void test_logging_files(void)
{
    vwfile("/etc/logrotate.conf", "monthly\n");
    full_cycle("logrotate_config");
    /* cx：注释行子串不算配置、rotate 0 FAIL、include tab 写法认。 */
    {
        const struct check_item *it = find_item("logrotate_config");
        CHECK(it != NULL);
        vwfile("/etc/logrotate.conf",
               "# rotate weekly include /etc/logrotate.d\n"
               "rotate 0\nweekly\ninclude\t/etc/logrotate.d/\n");
        CHECK(scan_status(it) == F_FAIL);
        full_cycle("logrotate_config");
    }
    vwfile("/var/log/app.log", "log line\n");
    vchmod("/var/log/app.log", 0666);
    vwfile("/var/log/ok.log", "log line\n");
    vchmod("/var/log/ok.log", 0640);
    full_cycle("log_file_permissions");
}

static void test_world_writable(void)
{
    vwfile("/tmp/evil.sh", "#!/bin/sh\ntrue\n");
    vchmod("/tmp/evil.sh", 0666);
    full_cycle("world_writable_files");
    char *d = vpath("/tmp/wwdir");
    mkdir_p(d, 0755);
    free(d);
    vchmod("/tmp/wwdir", 0777);
    full_cycle("world_writable_dirs_sticky");
}

static void test_home(void)
{
    vchmod("/home/alice", 0777);
    full_cycle("home_directory_perms");
    vwfile("/home/alice/.netrc", "machine example login a password b\n");
    vchmod("/home/alice/.netrc", 0666);
    vwfile("/home/alice/.bashrc", "# bashrc\n");
    vchmod("/home/alice/.bashrc", 0664);
    full_cycle("home_dotfiles_perms");
    vwfile("/home/alice/.rhosts", "badhost alice\n");
    full_cycle("rhosts_absent");
}

static void test_legacy_and_ctrlaltdel(void)
{
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n+:::\n"
           "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
    vwfile("/etc/shadow", "root:$6$hash:19000:0:99999:7:::\n+:::\n");
    full_cycle("legacy_plus_entries");
    vwfile("/etc/passwd", PASSWD_GOOD);
    vwfile("/etc/shadow", SHADOW_GOOD);
    full_cycle("ctrl_alt_del_disabled");
}

/* ================= B 类用例（dry 排队 + 合格夹具复扫） ================= */
static void test_empty_password(void)
{
    const struct check_item *it = find_item("empty_password_fields");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/shadow",
           "root:$6$hash:19000:0:99999:7:::\n"
           "emptyuser::19000:0:99999:7:::\n");
    CHECK(scan_status(it) == F_FAIL);
    dry_cycle("empty_password_fields"); /* usermod -L 不感知沙箱根，只 dry 验证排队 */
    vwfile("/etc/shadow", SHADOW_GOOD);
    CHECK(scan_status(it) == F_PASS);
}

static void test_auditd(void)
{
    const struct check_item *it = find_item("auditd_config");
    CHECK(it != NULL);
    if (!it) return;
    vwfile("/etc/audit/auditd.conf",
           "space_left_action = ignore\naction_mail_acct =\n"
           "admin_space_left_action = ignore\nmax_log_file_action = ignore\n");
    CHECK(scan_status(it) == F_FAIL);
    dry_cycle("auditd_config"); /* 含 systemctl enable，只 dry */
    /* B-P2-7：admin_space_left_action=halt 磁盘满整机 halt，已判
     * FAIL；合格夹具改 syslog（旧夹具把 halt 当达标，期望过期）。 */
    vwfile("/etc/audit/auditd.conf",
           "space_left_action = email\naction_mail_acct = root\n"
           "admin_space_left_action = syslog\nmax_log_file_action = keep_logs\n"
           "max_log_file = 32\nnum_logs = 5\nspace_left = 75\nadmin_space_left = 50\n"
           "disk_full_action = syslog\ndisk_error_action = syslog\n");
    vwfile("/etc/audit/rules.d/10-base.rules", "-w /etc/passwd -p wa -k identity\n");
    vwfile("/etc/systemd/system/multi-user.target.wants/auditd.service", "");
    CHECK(scan_status(it) == F_PASS);
    /* cz：-e 0 生效 FAIL；disk_full_action=ignore FAIL */
    vwfile("/etc/audit/rules.d/99-off.rules", "-e 0\n");
    CHECK(scan_status(it) == F_FAIL);
    {
        char *op = vpath("/etc/audit/rules.d/99-off.rules");
        unlink(op); free(op);
    }
    vwfile("/etc/audit/auditd.conf",
           "space_left_action = email\naction_mail_acct = root\n"
           "admin_space_left_action = syslog\nmax_log_file_action = keep_logs\n"
           "max_log_file = 32\nnum_logs = 5\nspace_left = 75\nadmin_space_left = 50\n"
           "disk_full_action = ignore\ndisk_error_action = syslog\n");
    CHECK(scan_status(it) == F_FAIL);
}

static void test_rsyslog(void)
{
    const struct check_item *it = find_item("rsyslog_enabled");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_status(it) == F_UNSUPPORTED); /* 无 rsyslog.conf */
    vwfile("/etc/rsyslog.conf", "$FileCreateMode 0644\n");
    CHECK(scan_status(it) == F_FAIL);
    dry_cycle("rsyslog_enabled");
    vwfile("/etc/rsyslog.conf", "$FileCreateMode 0640\n");
    vwfile("/etc/systemd/system/multi-user.target.wants/rsyslog.service", "");
    CHECK(scan_status(it) == F_PASS);
}

static void test_time_sync(void)
{
    const struct check_item *it = find_item("time_synchronization");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(scan_status(it) == F_FAIL);
    dry_cycle("time_synchronization"); /* 含 PKG_INSTALL + systemctl，只 dry */
    vwfile("/etc/chrony/chrony.conf", "pool pool.ntp.org iburst\n");
    vwfile("/etc/systemd/system/multi-user.target.wants/chrony.service", "");
    CHECK(scan_status(it) == F_PASS);
}

static void test_scanner_aide_apparmor(void)
{
    const struct check_item *mit = find_item("malware_scanner_present");
    CHECK(mit != NULL);
    if (mit) {
        CHECK(scan_status(mit) == F_FAIL);
        dry_cycle("malware_scanner_present"); /* PKG_INSTALL 只 dry */
        vwfile("/usr/bin/clamscan", "");
        vchmod("/usr/bin/clamscan", 0755);
        CHECK(scan_status(mit) == F_PASS);
    }
    const struct check_item *ait = find_item("aide_integrity");
    CHECK(ait != NULL);
    if (ait) {
        CHECK(scan_status(ait) == F_FAIL);
        dry_cycle("aide_integrity");
        vwfile("/usr/bin/aide", "");
        vchmod("/usr/bin/aide", 0755);
        vwfile("/etc/aide/aide.conf", "# aide conf\n");
        /* cy：只有 .new 不算基线 */
        vwfile("/var/lib/aide/aide.db.new", "db\n");
        CHECK(scan_status(ait) != F_PASS);
        vwfile("/var/lib/aide/aide.db", "db\n");
        vwfile("/etc/cron.daily/aide", "#!/bin/sh\n");
        CHECK(scan_status(ait) == F_PASS);
    }
    const struct check_item *pit = find_item("apparmor_status");
    CHECK(pit != NULL);
    if (pit) {
        CHECK(scan_status(pit) == F_FAIL); /* 有 /etc/apparmor.d 但 profiles 未加载 */
        dry_cycle("apparmor_status");
        vwfile("/sys/kernel/security/apparmor/profiles", "sandbox-test (enforce)\n");
        CHECK(scan_status(pit) == F_PASS);
    }
}

/* ================= C 类用例（fix 按设计返回 2） ================= */
/* 读整个文件（夹具操作用，失败返回 NULL） */
static char *slurp_file(const char *path)
{
    char *buf = NULL;
    if (eng_read(path, &buf, NULL) != 0) return NULL;
    return buf;
}

/* passwd 行的第 3 字段（uid）解析 */
static int passwd_line_uid(const char *line, size_t len, long *uid_out)
{
    int colons = 0;
    const char *start = NULL;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || line[i] == ':') {
            if (colons == 2) {
                char tmp[24];
                size_t fl = (size_t)(line + i - start);
                if (fl == 0 || fl >= sizeof(tmp)) return 0;
                memcpy(tmp, start, fl);
                tmp[fl] = '\0';
                *uid_out = atol(tmp);
                return 1;
            }
            colons++;
            start = line + i + 1;
        }
    }
    return 0;
}

static int passwd_has_uid(const char *content, long uid)
{
    const char *p = content;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        long u;
        if (passwd_line_uid(p, len, &u) && u == uid) return 1;
        if (!eol) break;
        p = eol + 1;
    }
    return 0;
}

/* 返回去掉指定 uid 条目的新串（调用方 free） */
static char *passwd_without_uid(const char *content, long uid)
{
    struct sbuf sb;
    sb_init(&sb);
    const char *p = content;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        long u;
        int drop = passwd_line_uid(p, len, &u) && u == uid;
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

static void test_manual_items(void)
{
    const struct check_item *it = find_item("unowned_files");
    CHECK(it != NULL);
    if (it) {
        /* 扫描以夹具 passwd 判定属主：沙箱文件属当前运行身份，passwd 须
         * 含其 uid 才不误判无属主。root 运行时文件属 root、夹具本有
         * root；非 root 时临时补一行当前 uid，测后按原文恢复。旧版默认
         * 以 root 运行，非 root 下第一条扫描断言即误伤。 */
        char *pwpath = vpath("/etc/passwd");
        char *saved_pw = slurp_file(pwpath);
        CHECK(saved_pw != NULL);
        long myuid = (long)getuid();
        if (saved_pw && !passwd_has_uid(saved_pw, myuid)) {
            char *ext = str_fmt("%sselftest:x:%ld:%ld:selftest:/nonexistent:/usr/sbin/nologin\n",
                                saved_pw, myuid, (long)getgid());
            wfile(pwpath, ext);
            free(ext);
        }
        CHECK(scan_status(it) == F_PASS); /* 沙箱文件均有属主（passwd 含运行身份） */
        vwfile("/tmp/orphan.txt", "orphan\n");
        char *op = vpath("/tmp/orphan.txt");
        if (chown(op, 12345, 12345) != 0) {
            /* 非 root 无 CAP_CHOWN：改为把当前 uid 条目从夹具 passwd 摘除，
             * 使沙箱文件成为无属主——判定走同一扫描路径（测后恢复原文）。 */
            char *cur = slurp_file(pwpath);
            if (cur) {
                char *stripped = passwd_without_uid(cur, myuid);
                wfile(pwpath, stripped);
                free(stripped);
                free(cur);
            }
        }
        free(op);
        CHECK(scan_status(it) == F_FAIL);
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn2(it->id, 1, &rd);
        CHECK(it->fix(t) == 2); /* 无属主文件需人工处理 */
        txn_free(t);
        txn_round_end(rd);
        if (saved_pw) { wfile(pwpath, saved_pw); free(saved_pw); }
        free(pwpath);
        op = vpath("/tmp/orphan.txt");
        if (chown(op, 0, 0) != 0) { /* 非 root 运行时忽略：夹具属主断言在 scan 侧 */ }
        free(op);
    }
    it = find_item("bootloader_password");
    CHECK(it != NULL);
    if (it) {
        vwfile("/boot/grub/grub.cfg", "menuentry 'linux' { }\n");
        CHECK(scan_status(it) == F_FAIL);
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn2(it->id, 1, &rd);
        CHECK(it->fix(t) == 2); /* 需交互设置口令 */
        txn_free(t);
        txn_round_end(rd);
        vwfile("/boot/grub/grub.cfg",
               "set superusers=\"root\"\npassword_pbkdf2 root grub.pbkdf2.sha512.10000.ABCD\n");
        CHECK(scan_status(it) == F_PASS);
    }
    it = find_item("single_user_auth");
    CHECK(it != NULL);
    if (it) {
        vwfile("/lib/systemd/system/rescue.service", "[Service]\nExecStart=-/bin/sh\n");
        CHECK(scan_status(it) == F_FAIL);
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn2(it->id, 1, &rd);
        CHECK(it->fix(t) == 2); /* 需按发行版定制 override */
        txn_free(t);
        txn_round_end(rd);
        vwfile("/lib/systemd/system/rescue.service",
               "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\n");
        CHECK(scan_status(it) == F_PASS);
        /* cx：/etc 覆盖为免密 shell 时不得因 /lib 旧文件假 PASS；
         * 注释里 sulogin 不算。 */
        vwfile("/etc/systemd/system/rescue.service",
               "[Service]\n# sulogin\nExecStart=-/bin/bash\n");
        CHECK(scan_status(it) == F_FAIL);
        char *rp2 = vpath("/etc/systemd/system/rescue.service");
        unlink(rp2);
        free(rp2);
        CHECK(scan_status(it) == F_PASS);
    }
}

int run_linux2_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest2-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_linux2: mkdtemp failed\n");
        return 1;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stderr;

    setup_vroot();

    test_modules();
    test_systemd_files();
    test_cron_perms();
    test_aslr();
    test_mount();
    test_password_files();
    test_shell_and_su();
    test_sudoers();
    test_banners_autologin_sshkeys();
    test_logging_files();
    test_world_writable();
    test_home();
    test_legacy_and_ctrlaltdel();
    test_empty_password();
    test_auditd();
    test_rsyslog();
    test_time_sync();
    test_scanner_aide_apparmor();
    test_manual_items();

    printf("selftest_linux2: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    if (g_devnull != stderr) fclose(g_devnull);
    return g_fail;
}
