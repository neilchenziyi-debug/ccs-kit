/* selftest_fix20261214ai_a.c — deep31 双审查 A/B 回归组。
 * A: screen_lock uint32、默认浏览器歧义/.desktop/空 expected、
 *    UFW 双族/LIMIT/app profile、LMDE 第二信号、collector
 *    确认屏/dry-run 拒绝/段头（source-lock）。
 * B: whoami 白名单、中央防线 wrapper/盘符相对/caret/reg
 *    UTF-16/stdin/-File、ps1 脱敏/域计错/拆项（source-lock）。 */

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
#include "../src/vendor/windows/checks.h"
#include "../src/engine/winutil.h"
#include "../src/core/fix_tier.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;

int fix20261214ai_a_selftest_failures(void) { return g_fail; }
int fix20261214ai_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_ai_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_ai_a: cfg_load failed\n");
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
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n");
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
    if (!it) return 0;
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
    char *big = NULL;
    size_t cap = 0, len = 0, n;
    char buf[8192];
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (len + n + 1 > cap) {
            cap = (len + n + 1) * 2;
            big = realloc(big, cap);
        }
        memcpy(big + len, buf, n);
        len += n;
        big[len] = '\0';
    }
    fclose(f);
    int hit = big && strstr(big, needle) != NULL;
    free(big);
    return hit;
}

/* B-P1-4/P2-3 中央防线 wrapper/盘符/caret/词表/-File/reg UTF-16 */
static void test_txn_wrappers(void)
{
    static const char *const wrap_cases[][6] = {
        {"timeout", "5", "reboot", NULL},
        {"timeout", "-k", "5", "5", "reboot", NULL},
        {"timeout", "--signal=KILL", "5", "shutdown", NULL},
        {"nice", "-n", "10", "reboot", NULL},
        {"nice", "-10", "reboot", NULL},
        {"nohup", "reboot", NULL},
        {"setsid", "reboot", NULL},
        {"pkexec", "--user", "root", "reboot", NULL},
        {"doas", "-u", "root", "reboot", NULL},
        {"run0", "--user=root", "reboot", NULL},
        {"stdbuf", "-oL", "reboot", NULL},
        {"ionice", "-c", "2", "reboot", NULL},
        {"taskset", "-c", "0", "reboot", NULL},
        {"taskset", "1", "reboot", NULL},
        {"xargs", "-n", "1", "reboot", NULL},
        {"command", "reboot", NULL},
        {"exec", "-a", "foo", "reboot", NULL},
        {"flock", "/tmp/lock", "reboot", NULL},
        {"chroot", "/mnt", "reboot", NULL},
        {"unshare", "reboot", NULL},
        {"nsenter", "-t", "1", "reboot", NULL},
        {"systemd-run", "reboot", NULL},
        {"watch", "-n", "5", "reboot", NULL},
        {"time", "reboot", NULL},
        {"sudo", "timeout", "5", "reboot", NULL},
        {NULL}
    };
    for (int i = 0; wrap_cases[i][0]; i++)
        CHECK(txn_step_forbidden(wrap_cases[i]) == 1);
    const char *ok1[] = {"command", "-v", "reboot", NULL};
    CHECK(txn_step_forbidden(ok1) == 0);
    const char *ok2[] = {"timeout", "5", "ls", NULL};
    CHECK(txn_step_forbidden(ok2) == 0);
    /* 盘符相对 + caret */
    const char *d1[] = {"C:shutdown.exe", "/r", NULL};
    CHECK(txn_step_forbidden(d1) == 1);
    const char *d2[] = {"shut^down.exe", "/r", NULL};
    CHECK(txn_step_forbidden(d2) == 1);
    const char *d3[] = {"cmd", "/c", "shut^down /r", NULL};
    CHECK(txn_step_forbidden(d3) == 1);
    const char *d4[] = {"poweroff.exe", NULL};
    CHECK(txn_step_forbidden(d4) == 1);
    /* payload 词表补齐 */
    const char *w1[] = {"bash", "-c", "echo b > /proc/sysrq-trigger", NULL};
    CHECK(txn_step_forbidden(w1) == 1);
    const char *w2[] = {"bash", "-c", "init 6", NULL};
    CHECK(txn_step_forbidden(w2) == 1);
    const char *w3[] = {"bash", "-c", "telinit 0", NULL};
    CHECK(txn_step_forbidden(w3) == 1);
    const char *w4[] = {"bash", "-c", "rundll32 user32.dll,ExitWindowsEx", NULL};
    CHECK(txn_step_forbidden(w4) == 1);
    const char *w5[] = {"flock", "/tmp/lock", "-c", "reboot", NULL};
    CHECK(txn_step_forbidden(w5) == 1);
    /* powershell -File 内容同查、不可读 fail-closed */
    char *ps = spath("evil.ps1");
    wfile(ps, "Restart-Computer -Force\n");
    const char *f1[] = {"powershell", "-File", ps, NULL};
    CHECK(txn_step_forbidden(f1) == 1);
    const char *f2[] = {"powershell", "-File", "/nonexistent/x.ps1", NULL};
    CHECK(txn_step_forbidden(f2) == 1);
    char *psok = spath("ok.ps1");
    wfile(psok, "Get-Service wuauserv\n");
    const char *f3[] = {"powershell", "-File", psok, NULL};
    CHECK(txn_step_forbidden(f3) == 0);
    const char *f4[] = {"pwsh", "-CommandWithArgs", "Restart-Computer", NULL};
    CHECK(txn_step_forbidden(f4) == 1);
    spath_release(ps);
    spath_release(psok);
    /* reg import UTF-16LE 内容同查 */
    char *reg = spath("evil16.reg");
    {
        const char *txt = "[HKEY_LOCAL_MACHINE\\BCD00000000\\Objects]\n";
        FILE *fp = fopen(reg, "wb");
        fputc(0xFF, fp); fputc(0xFE, fp);
        for (const char *q = txt; *q; q++) { fputc(*q, fp); fputc(0, fp); }
        fclose(fp);
    }
    const char *r1[] = {"reg.exe", "import", reg, NULL};
    CHECK(txn_step_forbidden(r1) == 1);
    spath_release(reg);
}

/* B-P2-3 stdin 载荷：解释器查、chpasswd 不误拦 */
static void test_txn_stdin(void)
{
    char *bdir = spath("backup");
    mkdir_p(bdir, 0700);
    struct txn_round *rd = txn_round_begin(bdir, NULL);
    CHECK(rd != NULL);
    if (!rd) { spath_release(bdir); return; }
    struct txn *t = txn_new(rd, "ai-stdin", 1);
    const char *av1[] = {"bash", NULL};
    struct txn_step st1; memset(&st1, 0, sizeof(st1));
    st1.argv = av1; st1.stdin_data = "reboot\n"; st1.onfail = ONFAIL_ABORT;
    CHECK(txn_queue_run_steps(t, &st1, 1, 1) != 0);
    txn_free(t);
    t = txn_new(rd, "ai-stdin2", 1);
    const char *av2[] = {"chpasswd", NULL};
    struct txn_step st2; memset(&st2, 0, sizeof(st2));
    st2.argv = av2; st2.stdin_data = "alice:reboot-word-123\n";
    st2.onfail = ONFAIL_ABORT; st2.sensitive = 1;
    CHECK(txn_queue_run_steps(t, &st2, 1, 1) == 0);
    txn_free(t);
    txn_round_end(rd);
    spath_release(bdir);
}

/* A-P1-5 UFW 双族/LIMIT/app profile */
static void test_ufw_dual(void)
{
    int restricted = 0;
    CHECK(ccs_ufw_rule_present(
        "80/tcp (v6) ALLOW IN Anywhere (v6)\n", "allow 80/tcp", &restricted) == 0);
    CHECK(ccs_ufw_rule_present(
        "80/tcp ALLOW IN Anywhere\n80/tcp (v6) ALLOW IN Anywhere (v6)\n",
        "allow 80/tcp", &restricted) == 1);
    CHECK(ccs_ufw_rule_present(
        "80/tcp ALLOW IN Anywhere\n", "allow 80/tcp", &restricted) == 1);
    /* 有 v6 规则面但 80 只有 v4 → 不算放行 */
    CHECK(ccs_ufw_rule_present(
        "80/tcp ALLOW IN Anywhere\n22/tcp (v6) ALLOW IN Anywhere (v6)\n",
        "allow 80/tcp", &restricted) == 0);
    CHECK(ccs_ufw_rule_present(
        "22/tcp LIMIT IN Anywhere\n", "allow 22/tcp", &restricted) == 0);
    CHECK(ccs_ufw_rule_present(
        "Apache Full ALLOW IN Anywhere\n"
        "Apache Full (v6) ALLOW IN Anywhere (v6)\n",
        "allow 443/tcp", &restricted) == 1);
    CHECK(ccs_ufw_rule_present(
        "80 ALLOW IN Anywhere\n", "allow 80/tcp", &restricted) == 1);
    CHECK(ccs_ufw_deny_before_allow(
        "80/tcp DENY IN Anywhere\n80/tcp ALLOW IN Anywhere\n",
        "allow 80/tcp") == 1);
    CHECK(ccs_ufw_deny_before_allow(
        "80/tcp (v6) DENY IN Anywhere (v6)\n80/tcp ALLOW IN Anywhere\n",
        "allow 80/tcp") == 1);
    CHECK(ccs_ufw_deny_before_allow(
        "22/tcp LIMIT IN Anywhere\n22/tcp ALLOW IN Anywhere\n",
        "allow 22/tcp") == 0);
}

/* B-P1-1 whoami 白名单 + vendor 裸名全在表 */
static void test_whoami_whitelist(void)
{
    CHECK(win_system_exe_relpath("whoami.exe") != NULL);
    static const char *const bare[] = {
        "reg.exe", "net.exe", "sc.exe", "powershell.exe", "netsh.exe",
        "icacls.exe", "secedit.exe", "auditpol.exe", "schtasks.exe",
        "wevtutil.exe", "where.exe", "msiexec.exe", "cmd.exe",
        "dism.exe", "UsoClient.exe", "winrm.cmd", "whoami.exe", NULL
    };
    for (int i = 0; bare[i]; i++)
        CHECK(win_system_exe_relpath(bare[i]) != NULL);
}

/* A-P1-1 screen_lock uint32 0 不假 PASS */
static void test_screen_lock_uint32(void)
{
    const struct check_item *it = find_item("screen_lock");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/dconf/db/local.d/00-lock",
           "[org/cinnamon/desktop/screensaver]\n"
           "lock-enabled=true\nlock-delay=uint32 0\n"
           "[org/cinnamon/desktop/session]\n"
           "idle-delay=uint32 0\n"
           "[org/cinnamon/desktop/media-handling]\n"
           "automount=true\n");
    CHECK(scan_has_status(it, F_WARN, "idle-delay=uint32 0"));
    CHECK(!scan_has_status(it, F_PASS, "已部署系统级锁屏策略"));
}

/* A-P1-2 默认浏览器歧义/空 expected/.desktop 归一 */
static void test_default_browser(void)
{
    const struct check_item *it = find_item("default_browser");
    CHECK(it != NULL);
    reset_env();
    set_cfg("[scenario]\nrequired_software = firefox, chromium\n");
    CHECK(scan_has_status(it, F_WARN, "默认浏览器要求歧义"));
    set_cfg("[scenario]\nrequired_software = chromium, chromium-browser\n");
    CHECK(!scan_has_status(it, F_WARN, "默认浏览器要求歧义"));
    set_cfg("[scenario]\nexpected_default_browser =\n"
            "required_software = firefox, chromium\n");
    CHECK(scan_has_status(it, F_PASS, "显式空基线"));
    set_cfg("[scenario]\nexpected_default_browser = chromium.desktop\n");
    CHECK(!scan_has_status(it, F_WARN, "默认浏览器要求歧义"));
}

/* A-P2-8 LMDE 第二信号（无 info 文件） */
static void test_lmde_second_signal(void)
{
    const struct check_item *it = find_item("mint_release_identity");
    CHECK(it != NULL);
    reset_env();
    vwfile("/etc/os-release",
           "ID=linuxmint\nVERSION_ID=\"6\"\nVERSION_CODENAME=faye\n"
           "ID_LIKE=debian\n");
    CHECK(scan_has_status(it, F_FAIL, "LMDE"));
    /* Mint 21 形态不误判 */
    reset_env();
    vwfile("/etc/os-release",
           "ID=linuxmint\nVERSION_ID=\"21.2\"\nVERSION_CODENAME=victoria\n"
           "UBUNTU_CODENAME=jammy\nID_LIKE=\"ubuntu debian\"\n");
    vwfile("/etc/linuxmint/info",
           "RELEASE=21.2\nCODENAME=victoria\nEDITION=\"Cinnamon\"\n"
           "DESCRIPTION=\"Linux Mint 21.2 Victoria\"\n");
    CHECK(!scan_has_status(it, F_FAIL, "LMDE"));
}

/* source-lock：deep31 修复面 + collector */
static void test_source_locks(void)
{
    CHECK(file_contains("src/core/txn.c", "deep31 B-P1-4"));
    CHECK(file_contains("src/core/txn.c", "file_content_forbidden"));
    CHECK(file_contains("src/core/fix_tier.c", "create_expected_users"));
    CHECK(file_contains("src/vendor/windows/checks.c", "New-LocalUser"));
    CHECK(file_contains("src/vendor/windows/checks_win_d.c", "deep31"));
    CHECK(file_contains("configs/cp-win11-baked.conf",
                        "allowed_profiles = cp-win11 win11"));
    CHECK(!file_contains("configs/cp-win11-baked.conf",
                         "allowed_profiles = cp-win11 win11 generic"));
    const char *sh = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    FILE *f = fopen(sh, "rb");
    if (!f) {
        g_skip++;
        printf("SKIP collector source-lock (not in tree)\n");
        return;
    }
    fclose(f);
    CHECK(file_contains(sh, "SCENARIO_NO_HEADER"));
    CHECK(file_contains(sh, "allow_autologin_user"));
    CHECK(file_contains(ps1, "deep53-2026-12-22"));
    CHECK(file_contains(ps1, "41a-extra-surfaces"));
    CHECK(file_contains(ps1, "41b-browser-ad-surfaces"));
    CHECK(file_contains(ps1, "42-persistence-extra"));
    CHECK(file_contains(ps1, "allow_guest"));
    /* cpassword 先临时文件后移入，不直接写报告目录 */
    CHECK(!file_contains(ps1, "Get-GPOReport -All -ReportType Xml -Path $gpoXml"));
    CHECK(!file_contains(ps1, "gpresult /X $gpXml"));
}

void run_fix20261214ai_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214ai-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214ai_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_txn_wrappers();
    test_txn_stdin();
    test_ufw_dual();
    test_whoami_whitelist();
    test_screen_lock_uint32();
    test_default_browser();
    test_lmde_second_signal();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261214ai_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214ai_a_selftests(void) {}
#endif
