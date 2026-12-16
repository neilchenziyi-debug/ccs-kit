/* selftest_fix20251205c_sharde.c — 第三份审查（Devin，2026-12-05）
 * 分片 E 之 P1-5 回归自检：cmd_empty 在 scan 阶段执行 shell。
 *
 * 修复（保留原名、不改名——决策理由见 docs/custom-checks.md 与分片汇报）：
 *  (1) 标记：cmd_empty 项的项名（list-checks/checklist）与 scan 明细
 *      均带定值 "[executes shell]"；
 *  (2) 二次确认：配置 [core] custom_allow_cmd_empty=true 只是第一道门，
 *      本次运行另须显式确认（CLI --allow-cmd-empty-shell，或自检调
 *      custom_set_cmd_empty_confirmed(1)）；未确认时 scan 拒绝执行、
 *      不碰 shell，记 F_UNSUPPORTED。
 *
 * 覆盖：
 *  (A) 已确认 + noisy 命令：scan 为 FAIL，明细含 "[executes shell]" 与
 *      命令输出；项名含 "[executes shell]"。
 *  (B) 已确认 + quiet 命令（true）：scan 为 PASS，明细含 "[executes shell]"。
 *  (C) 未确认 + 有副作用命令（touch 哨兵文件）：scan 为 F_UNSUPPORTED，
 *      明细含 "[executes shell]" 与“拒绝执行”，且哨兵文件不存在——
 *      证明 shell 确实没跑（而非跑了但判了别的）。
 *  (D) CLI 旗标 --allow-cmd-empty-shell 的端到端接线不在进程内自检覆盖
 *      （main() 的选项解析是静态函数）：由分片汇报的动态验证覆盖——
 *      同一 custom 文件 + 配置，scan 不带旗标时拒绝执行、带旗标时执行。
 *
 * 模式与 tests/selftest_fix20251205b_header.c 一致：mkdtemp 沙箱 +
 * 自有计数器；只在 POSIX 跑（接线见 tests/selftest.c 的 #else 分支；
 * Windows 上 eng_shell 是 PowerShell，touch/true 无对应语义）。
 * 组末显式清零 allowed/confirmed，避免毒化后续用例（confirmed 是
 * 进程级运行决策，clear_specs() 不复位它，见 src/custom.c）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/custom.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20251205c_sharde: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17：umask 无关，防信任校验拒绝后空指针 */
}

static int findings_detail_contains(const struct findings *f, const char *needle)
{
    for (int i = 0; i < f->n; i++)
        if (f->v[i].detail && strstr(f->v[i].detail, needle)) return 1;
    return 0;
}

static void test_cmd_empty_shell_marking(void)
{
    char *sentinel = spath("sentinel");
    char *cf = spath("custom-sharde.txt");
    char *content = str_fmt(
        "sharde_noisy|cmd_empty|cmd=echo hello-ccs-sharde|none\n"
        "sharde_quiet|cmd_empty|cmd=true|none\n"
        "sharde_touch|cmd_empty|cmd=touch %s|none\n"
        "sharde_shutdown|cmd_empty|cmd=shutdown --help|none\n"
        "sharde_grub|cmd_empty|cmd=update-grub --help|none\n", sentinel);
    wfile(cf, content);
    free(content);

    /* (A)+(B)：两道门都开，执行并带标记。 */
    custom_set_cmd_empty_allowed(1);
    custom_set_cmd_empty_confirmed(1);
    CHECK(custom_load_file(cf) == 0);
    CHECK(custom_checks_count() == 5);

    const struct check_item *it = registry_find("sharde_noisy");
    CHECK(it != NULL);
    if (!it) { custom_set_cmd_empty_allowed(0); custom_set_cmd_empty_confirmed(0); return; }
    CHECK(it && it->name && strstr(it->name, "[executes shell]") != NULL);
    struct findings f1 = {0};
    it->scan(&f1);
    CHECK(findings_status(&f1) == F_FAIL);
    CHECK(findings_detail_contains(&f1, "[executes shell]"));
    CHECK(findings_detail_contains(&f1, "hello-ccs-sharde"));
    findings_free(&f1);

    it = registry_find("sharde_quiet");
    CHECK(it != NULL);
    if (!it) { custom_set_cmd_empty_allowed(0); custom_set_cmd_empty_confirmed(0); return; }
    CHECK(it && it->name && strstr(it->name, "[executes shell]") != NULL);
    struct findings f2 = {0};
    it->scan(&f2);
    CHECK(findings_status(&f2) == F_PASS);
    CHECK(findings_detail_contains(&f2, "[executes shell]"));
    findings_free(&f2);

    /* (C)：只开配置门、不二次确认——拒绝执行，哨兵文件必须不存在。 */
    custom_set_cmd_empty_confirmed(0);
    CHECK(access(sentinel, F_OK) != 0);
    it = registry_find("sharde_touch");
    CHECK(it != NULL);
    if (!it) { custom_set_cmd_empty_allowed(0); custom_set_cmd_empty_confirmed(0); return; }
    CHECK(it && it->name && strstr(it->name, "[executes shell]") != NULL);
    struct findings f3 = {0};
    it->scan(&f3);
    CHECK(findings_status(&f3) == F_UNSUPPORTED);
    CHECK(findings_detail_contains(&f3, "[executes shell]"));
    CHECK(findings_detail_contains(&f3, "拒绝执行"));
    findings_free(&f3);
    CHECK(access(sentinel, F_OK) != 0); /* shell 没跑：无副作用 */
    /* 再确认一次即执行：同一批已加载项、不用重载，确认态在 scan 时读。 */
    custom_set_cmd_empty_confirmed(1);
    struct findings f4 = {0};
    it->scan(&f4);
    CHECK(findings_status(&f4) == F_PASS);
    findings_free(&f4);
    CHECK(access(sentinel, F_OK) == 0); /* 这次 shell 跑了 */

    /* deep23：双门确认也不能执行重启/grub 类 custom shell */
    it = registry_find("sharde_shutdown");
    CHECK(it != NULL);
    if (it) {
        struct findings f5 = {0};
        it->scan(&f5);
        CHECK(findings_status(&f5) == F_UNSUPPORTED);
        CHECK(findings_detail_contains(&f5, "拒绝执行 shell"));
        findings_free(&f5);
    }
    it = registry_find("sharde_grub");
    CHECK(it != NULL);
    if (it) {
        struct findings f6 = {0};
        it->scan(&f6);
        CHECK(findings_status(&f6) == F_UNSUPPORTED);
        CHECK(findings_detail_contains(&f6, "grub 只查不改"));
        findings_free(&f6);
    }

    custom_set_cmd_empty_allowed(0);
    custom_set_cmd_empty_confirmed(0);
    spath_release(sentinel);
    spath_release(cf);
}

int fix20251205c_sharde_selftest_failures(void) { return g_fail; }
int fix20251205c_sharde_selftest_skips(void) { return g_skip; }

void run_fix20251205c_sharde_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205c-sharde-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205c_sharde: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_cmd_empty_shell_marking();
    printf("selftest_fix20251205c_sharde: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205c_sharde: 清理沙箱失败：%s\n", g_sandbox);
    custom_set_cmd_empty_allowed(0);
    custom_set_cmd_empty_confirmed(0);
}
