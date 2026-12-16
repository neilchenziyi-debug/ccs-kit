/* selftest_fix20261212m_a.c — 2026-12-12 复审 V1（分片 A）回归组。
 *
 * V1（中高）：真实 Mint 21.x（Ubuntu 22.04 系）的 /etc/debian_version
 * 是 bookworm/sid，而 mint21 继承 debian12 的 ^12\. 正则，AND 条件永不
 * 成立，自动选择落到 general-linux/base，Mint 专项检查与 cp-core 档位
 * 不生效。修法：mint21 以同 (kind,target) 谓词覆写该正则为 exists=true
 * （configs/profiles/mint21.conf detect.1）；/etc/linuxmint/info 存在是
 * 强 Mint 信号。
 * 同类全扫附带修复：general-linux 的 detect 由外部命令 uname -s 改为
 * os.name 事实（eng_probe 走 uname(2) 系统调用），靶机 uname 缺失/被
 * 替换时 Linux 画像链不再全落 generic。
 *
 * 本组测画像自动选择本身（profile_load_all(NULL, NULL) + 出厂模板 +
 * CCS_AUDIT_ROOT 假根），不只是发行版分类。Linux-only + source 组
 * （依赖源码树 configs/profiles 经 CWD 回落自家树判定为 builtin-template；
 * env 模板目录画像不参选，故必须 unset CCS_AUDIT_PROFILES_DIR）。
 * 宿主须为 Linux：os.name 事实取自 eng_probe 的真实探测。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/profile.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];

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
    if (!f) {
        fprintf(stderr, "selftest_fix20261212m_a: cannot write %s\n", path);
        exit(1);
    }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void vwfile(const char *abs, const char *content)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    wfile(p, content);
    free(p);
}

/* 重建假根：每例从空 /etc 开始，避免上一例文件残留串扰。 */
static void reset_vroot(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    char *etc = str_fmt("%s/etc", g_vroot);
    mkdir_p(etc, 0755);
    free(etc);
}

static int selected_is(const char *name)
{
    const char *sel = profile_selected_name();
    return sel && strcmp(sel, name) == 0;
}

static int selected_enabled_has(const char *id)
{
    const struct profile *p = profile_selected();
    if (!p) return 0;
    for (int i = 0; i < p->n_enabled; i++)
        if (strcmp(p->enabled[i], id) == 0) return 1;
    return 0;
}

static void write_mint_info(const char *release, const char *codename)
{
    char *c = str_fmt("RELEASE=%s\nCODENAME=%s\nEDITION=\"Cinnamon\"\n"
                      "DESCRIPTION=\"Linux Mint %s\"\n",
                      release, codename, release);
    vwfile("/etc/linuxmint/info", c);
    free(c);
}

/* 例 1：真实 Mint 21 形（bookworm/sid + linuxmint/info）→ cp-mint。
 * 修前实测落 general-linux（chroot 假根跑真实二进制复现，见 SUMMARY）。 */
static void test_mint21_shape(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "bookworm/sid\n");
    write_mint_info("21.2", "victoria");
    vwfile("/etc/os-release",
           "NAME=\"Linux Mint\"\nID=linuxmint\nVERSION_ID=\"21.2\"\n"
           "VERSION_CODENAME=victoria\nUBUNTU_CODENAME=jammy\n"
           "ID_LIKE=\"ubuntu debian\"\n");
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("cp-mint"));
    CHECK(!selected_is("general-linux"));
    const struct profile *p = profile_selected();
    CHECK(p && p->fix_tier && strcmp(p->fix_tier, "cp-core") == 0);
    /* Mint 专项与继承的 Debian 增量都在启用集内 */
    CHECK(selected_enabled_has("mint_vsftpd_anon"));
    CHECK(selected_enabled_has("mint_release_identity"));
    /* deep24 P1-5：Debian 专属六项在 Mint 禁用（恒
     * UNSUPPORTED 计 FAIL 假失败），不再继承启用 */
    CHECK(!selected_enabled_has("debian_security_sources"));
}

/* 例 2：Debian 12 形（12.x、无 linuxmint/info）→ cp-debian，不误选 mint。 */
static void test_debian12_shape(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "12.7\n");
    vwfile("/etc/os-release",
           "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n"
           "VERSION_CODENAME=bookworm\n");
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("cp-debian"));
    CHECK(!selected_is("cp-mint"));
    CHECK(!selected_enabled_has("mint_vsftpd_anon"));
}

/* 例 3：bookworm/sid 但无 linuxmint/info（纯 Ubuntu 22.04 形）→ 不选
 * mint，落 general-linux。覆写谓词只放宽 debian_version 内容，
 * linuxmint/info 仍是 mint 的必要条件。 */
static void test_ubuntu_shape_no_mint(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "bookworm/sid\n");
    vwfile("/etc/os-release",
           "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n"
           "VERSION_CODENAME=jammy\nID_LIKE=debian\n");
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("general-linux"));
    CHECK(!selected_is("cp-mint"));
    CHECK(!selected_is("mint21"));
}

/* 例 4（边界）：12.x + linuxmint/info（LMDE 6 形，Debian 系 Mint）
 * → cp-mint。理由：linuxmint/info 是强 Mint 信号，且 cp-mint 链长 4
 * 胜过同时命中的 cp-debian 链长 3，不判歧义、不误选 cp-debian。 */
static void test_lmde_shape_boundary(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "12.7\n");
    write_mint_info("6", "faye");
    vwfile("/etc/os-release",
           "NAME=\"LMDE\"\nID=linuxmint\nVERSION_ID=\"6\"\n"
           "VERSION_CODENAME=faye\nID_LIKE=debian\n");
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("cp-mint"));
    CHECK(!selected_is("cp-debian"));
}

/* 例 5：trixie/sid + linuxmint/info（Mint 22 形）→ 仍选 cp-mint。
 * detect 层不区分 Mint 版本（与修前仅查 info 存在性的设计一致）；
 * 非 21 版本由 mint_release_identity 检查 WARN 标注、其余 Mint 检查
 * 按通用语义执行。若将来要按版本分画像，应新增 mint22 画像而非让
 * 本例落回 general-linux/base。 */
static void test_mint22_shape_version_agnostic(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "trixie/sid\n");
    write_mint_info("22", "wilma");
    vwfile("/etc/os-release",
           "NAME=\"Linux Mint\"\nID=linuxmint\nVERSION_ID=\"22\"\n"
           "VERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n"
           "ID_LIKE=\"ubuntu debian\"\n");
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("cp-mint"));
}

/* 例 6：无 debian_version、无 linuxmint/info → general-linux。
 * 同时证明 general-linux 的 os.name 事实谓词不依赖假根内任何文件，
 * 更不依赖外部 uname 命令（结构断言见例 8）。 */
static void test_bare_linux_shape(void)
{
    reset_vroot();
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("general-linux"));
}

/* 例 7（残余锁定）：有 linuxmint/info 但 debian_version 文件缺失
 * → general-linux。覆写谓词仍要求该文件存在（真实 Mint/Ubuntu 恒有
 * 此文件，属 base-files）；若将来要连存在性一并去掉，须改继承结构
 * 或加谓词删除语义，并同步更新本断言——此断言使该行为变化显式化。 */
static void test_mint_info_without_debian_version(void)
{
    reset_vroot();
    write_mint_info("21.2", "victoria");
    CHECK(profile_load_all(NULL, NULL) == 0);
    CHECK(selected_is("general-linux"));
    CHECK(!selected_is("cp-mint"));
}

/* 例 8：展开后谓词结构——覆写确实生效、general-linux 无 on_command。 */
static void test_expanded_predicates(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "bookworm/sid\n");
    write_mint_info("21.2", "victoria");
    CHECK(profile_load_all(NULL, NULL) == 0);

    const struct profile *gl = profile_find("general-linux");
    CHECK(gl != NULL);
    CHECK(gl && gl->n_detect == 1);
    CHECK(gl && gl->n_detect == 1 && gl->detect[0].kind == 2 &&
          strcmp(gl->detect[0].target, "os.name") == 0 &&
          gl->detect[0].expect &&
          strcmp(gl->detect[0].expect, "Linux") == 0);

    const struct profile *mint = profile_find("mint21");
    CHECK(mint != NULL);
    /* os.name + debian_version(覆写) + linuxmint/info +
     * os_release.id=linuxmint（deep25 A-P2-7）= 4 条 AND */
    CHECK(mint && mint->n_detect == 4);
    int saw_debver = 0, saw_info = 0, saw_cmd = 0;
    if (mint) {
        for (int i = 0; i < mint->n_detect; i++) {
            const struct detect_pred *d = &mint->detect[i];
            if (d->kind == 0) saw_cmd = 1;
            if (d->kind == 1 &&
                strcmp(d->target, "/etc/debian_version") == 0) {
                saw_debver = 1;
                /* 覆写后：只查存在性，^12\. 正则必须已消失 */
                CHECK(d->has_exists && d->exists);
                CHECK(d->expect_regex == NULL);
            }
            if (d->kind == 1 &&
                strcmp(d->target, "/etc/linuxmint/info") == 0)
                saw_info = 1;
        }
    }
    CHECK(saw_debver);
    CHECK(saw_info);
    CHECK(!saw_cmd);

    /* debian12 本身的正则未被覆写波及（覆写只作用于 mint 子树） */
    const struct profile *deb = profile_find("debian12");
    int deb_regex_ok = 0;
    if (deb) {
        for (int i = 0; i < deb->n_detect; i++) {
            const struct detect_pred *d = &deb->detect[i];
            if (d->kind == 1 &&
                strcmp(d->target, "/etc/debian_version") == 0 &&
                d->expect_regex &&
                strcmp(d->expect_regex, "^12\\.") == 0)
                deb_regex_ok = 1;
        }
    }
    CHECK(deb_regex_ok);

    /* 链长：边界例 4 的裁决依据 */
    CHECK(profile_chain_len(profile_find("cp-mint")) == 4);
    CHECK(profile_chain_len(profile_find("cp-debian")) == 3);
}

/* 例 9：显式 --profile 通道不受 detect 影响（Debian 形上显式选 mint21）。 */
static void test_explicit_profile_still_works(void)
{
    reset_vroot();
    vwfile("/etc/debian_version", "12.7\n");
    CHECK(profile_load_all(NULL, "mint21") == 0);
    CHECK(selected_is("mint21"));
    CHECK(profile_selected_explicit() == 1);
}

void run_fix20261212m_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
#if !defined(__linux__) && !defined(__COSMOPOLITAN__)
    /* Linux-only：os.name 事实须为 Linux（APE 在 Linux 宿主同样跑）。 */
    g_skip++;
    printf("SKIP fix20261212m_a (Linux-only)\n");
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261212m-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261212m_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);

    /* 保存/恢复环境：env 模板目录画像不参选自动选择，必须 unset；
     * 假根经 CCS_AUDIT_ROOT 注入（selftest 闸门已由 runner 启用）。 */
    const char *old_root = getenv("CCS_AUDIT_ROOT");
    const char *old_tpl = getenv("CCS_AUDIT_PROFILES_DIR");
    char *saved_root = old_root ? xstrdup(old_root) : NULL;
    char *saved_tpl = old_tpl ? xstrdup(old_tpl) : NULL;
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    unsetenv("CCS_AUDIT_PROFILES_DIR");

    test_mint21_shape();
    test_debian12_shape();
    test_ubuntu_shape_no_mint();
    test_lmde_shape_boundary();
    test_mint22_shape_version_agnostic();
    test_bare_linux_shape();
    test_mint_info_without_debian_version();
    test_expanded_predicates();
    test_explicit_profile_still_works();

    if (saved_root) setenv("CCS_AUDIT_ROOT", saved_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    if (saved_tpl) setenv("CCS_AUDIT_PROFILES_DIR", saved_tpl, 1);
    else unsetenv("CCS_AUDIT_PROFILES_DIR");
    free(saved_root);
    free(saved_tpl);
    cfg_reset();
    printf("selftest_fix20261212m_a: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261212m_a: 清理沙箱失败：%s\n",
                g_sandbox);
#endif
}

int fix20261212m_a_selftest_failures(void) { return g_fail; }
int fix20261212m_a_selftest_skips(void) { return g_skip; }
