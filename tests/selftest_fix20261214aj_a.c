/* selftest_fix20261214aj_a.c — deep32 回归组。
 * Mint 真机防锁死误判：pam_lockout canonical faillock 布局
 * 被 pam_static_denied 误判全员拒绝。PAM 成功路径模拟矩阵 +
 * updates download-only 分片 source-lock。 */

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
static int g_cfgseq = 0;

int fix20261214aj_a_selftest_failures(void) { return g_fail; }
int fix20261214aj_a_selftest_skips(void) { return g_skip; }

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
    if (!f) { fprintf(stderr, "selftest_aj_a: cannot write %s\n", path); exit(1); }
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
        fprintf(stderr, "selftest_aj_a: cfg_load failed\n");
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
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:alice\nnopasswdlogin:x:130:alice\n"
           "alice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    /* deep37 B-P2: common only via service include; fixtures
     * declare the real login/sudo include stacks explicitly */
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n");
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

/* PAM 布局矩阵：断言可用管理员判定 */
static void test_pam_layout_matrix(void)
{
    /* Mint 原始 common-auth */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so nullok\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* deep32 P0-1 本次 bug：工具 canonical faillock 布局 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
           "auth [success=1 default=ignore] pam_unix.so nullok\n"
           "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900\n"
           "auth sufficient pam_faillock.so authsucc\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* AK success=end 布局 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_faillock.so preauth\n"
           "auth [success=end default=ignore] pam_unix.so\n"
           "auth [default=die] pam_faillock.so authfail\n"
           "auth requisite pam_deny.so\n"
           "auth required pam_permit.so\n"
           "auth required pam_faillock.so authsucc\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* deny 在 unix 前：真拒绝 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth requisite pam_deny.so\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* P1-1 success=ok 不是终止：其后 deny 可达 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=ok default=ignore] pam_unix.so\n"
           "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* 跳行跳过 listfile-deny */
    reset_env();
    vwfile("/etc/security/denylist", "alice\n");
    vwfile("/etc/pam.d/common-auth",
           "auth [success=1 default=ignore] pam_unix.so\n"
           "auth required pam_listfile.so item=user sense=deny file=/etc/security/denylist\n"
           "auth required pam_permit.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* 终止行后 listfile-deny 不可达 */
    reset_env();
    vwfile("/etc/security/denylist", "alice\n");
    vwfile("/etc/pam.d/common-auth",
           "auth sufficient pam_unix.so\n"
           "auth required pam_listfile.so item=user sense=deny file=/etc/security/denylist\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* listfile-deny 未跳过：真拒绝 */
    reset_env();
    vwfile("/etc/security/denylist", "alice\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_listfile.so item=user sense=deny file=/etc/security/denylist\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* sufficient succeed_if ingroup 命中终止（Mint lightdm 原生行） */
    reset_env();
    vwfile("/etc/pam.d/lightdm",
           "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n"
           "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* succeed_if required 条件不成立真拒绝 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_succeed_if.so user = root\n"
           "auth required pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* sshd 专属 deny 不否决本地管理员 */
    reset_env();
    vwfile("/etc/pam.d/sshd",
           "auth requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* common-account 标准布局 */
    reset_env();
    vwfile("/etc/pam.d/common-account",
           "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
           "account requisite pam_deny.so\n"
           "account required pam_permit.so\n"
           "account required pam_faillock.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 1);
    /* common-account 裸 deny 真拒绝 */
    reset_env();
    vwfile("/etc/pam.d/common-account",
           "account requisite pam_deny.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* required 失败后 sufficient 成功仍整体失败 */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_deny.so\n"
           "auth sufficient pam_unix.so\n");
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
    /* reset 清除 bad */
    reset_env();
    vwfile("/etc/pam.d/common-auth",
           "auth [success=reset default=bad] pam_deny.so\n"
           "auth required pam_unix.so\n");
    /* pam_deny 失败走 default=bad 置 bad，无 reset 行清除 -> 0 */
    CHECK(ccs_usable_admin_path(NULL, 1) == 0);
}

static void test_updates_source_lock(void)
{
    const char *src = "src/vendor/linux/checks_v1.c";
    if (!file_contains(src, "fix_updates")) {
        /* 解压树外运行：源码相对路径不可达时跳过 */
        g_skip++;
        printf("SKIP %s source-lock\n", __func__);
        return;
    }
    CHECK(file_contains(src, "--download-only"));
    CHECK(file_contains(src, "Acquire::http::Pipeline-Depth=5"));
}

void run_fix20261214aj_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261214aj-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261214aj_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_pam_layout_matrix();
    test_updates_source_lock();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261214aj_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261214aj_a_selftests(void) {}
#endif
