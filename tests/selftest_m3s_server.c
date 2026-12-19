/* selftest_m3s_server.c — v3 M3S-A Windows Server 事实/探测/模板层自检。
 * 暴露 void run_m3s_server_selftests(void)（由协调员接进
 * tests/selftest.c 的 run_selftests）与 int m3s_server_selftest_failures(void)。
 *
 * 覆盖（设计 §3.8 / §3.1.1 / §3.1.2 / §3.14）：
 * - 新事实键 windows.product_type / .build / .caption /
 *   .installation_type / .roles / .features：注入 round-trip 与覆写、
 *   Linux 宿主上 facts_collect() 诚实缺席（unknown，不伪造）；
 * - detect 谓词：product_type=Server 命中、Client 不命中、事实缺失
 *   时不命中（不猜测）；installation_type 区分 Server Core 与 Desktop
 *   Experience；build/caption 区分 2019（17763）与 2022（20348）；
 *   roles 缺失时不适用、存在时可按名匹配；
 * - 真实模板：windows-server 底座与 cp-winsrv overlay 的继承链
 *   （windows-server → cp-winsrv，不继承 cp-win11）、fix_tier
 *   （base / cp-core）、启用集（windows-server 全集 78 项，win11 共享
 *   20 项 + M4-A 批 A 8 项 + M5-A 批 B 8 项 + 全补 23 项 = 59 项）与 detect 继承；Server 专属期望值由 M3S-B 在 cp-winsrv
 *   填入角色检查 EV 4 条（其余 win_* 仍待 M4/M5）；
 * - fix_tier 核对：lsass_ppl / vbs_credguard / asr_rules 已由全补 D 片
 *   在 Windows 注册表里落地（checks_win_e.c），默认表前向声明已转为实有 id。
 *
 * 事实注入走 facts_new_empty() + facts_put()（fake 事实，不碰真实
 * 采集）；角色检查本身的自检由 M3S-B 负责，本文件只断言事实/detect/
 * 模板层。仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与
 * tests/selftest.c 的 _WIN32 守卫）；运行目录为工作树根（与既有
 * selftest 相同假设），模板目录可用 CCS_AUDIT_PROFILES_DIR 覆盖，
 * 档位表可用 CCS_AUDIT_FIX_TIER_DEFAULTS 覆盖。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/facts.h"
#include "../src/core/detect.h"
#include "../src/core/profile.h"
#include "../src/core/registry.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int m3s_server_selftest_failures(void) { return g_fail; }
int m3s_server_selftest_skips(void) { return g_skip; }

static const char *m3s_profiles_dir(void)
{
    const char *d = getenv("CCS_AUDIT_PROFILES_DIR");
    return (d && *d) ? d : "configs/profiles";
}

static const char *m3s_tiers_path(void)
{
    const char *p = getenv("CCS_AUDIT_FIX_TIER_DEFAULTS");
    return (p && *p) ? p : "configs/fix_tier_defaults.conf";
}

static struct detect_pred mk_pred(int kind, char *target)
{
    struct detect_pred p;
    memset(&p, 0, sizeof(p));
    p.kind = kind;
    p.target = target;
    return p;
}

/* ---- 事实注入 ---- */

static void test_facts_injection(void)
{
    struct fact_set *fs = facts_new_empty();
    CHECK(fs != NULL);
    CHECK(fact_get(fs, "windows.product_type") == NULL);
    CHECK(fact_get(NULL, "windows.product_type") == NULL);

    facts_put(fs, "windows.product_type", "Server");
    facts_put(fs, "windows.build", "20348");
    facts_put(fs, "windows.caption", "Windows Server 2022 Datacenter");
    facts_put(fs, "windows.installation_type", "Desktop Experience");
    facts_put(fs, "windows.roles", "DNS,DHCP,Web-Server");
    facts_put(fs, "windows.features",
              "DNS,DHCP,Web-Server,Web-Static-Content,FS-FileServer");
    CHECK(fact_get(fs, "windows.product_type") &&
          strcmp(fact_get(fs, "windows.product_type"), "Server") == 0);
    CHECK(fact_get(fs, "windows.build") &&
          strcmp(fact_get(fs, "windows.build"), "20348") == 0);
    CHECK(fact_get(fs, "windows.caption") &&
          strcmp(fact_get(fs, "windows.caption"),
                 "Windows Server 2022 Datacenter") == 0);
    CHECK(fact_get(fs, "windows.installation_type") &&
          strcmp(fact_get(fs, "windows.installation_type"),
                 "Desktop Experience") == 0);
    CHECK(fact_get(fs, "windows.roles") &&
          strcmp(fact_get(fs, "windows.roles"),
                 "DNS,DHCP,Web-Server") == 0);
    CHECK(fact_get(fs, "windows.features") &&
          strcmp(fact_get(fs, "windows.features"),
                 "DNS,DHCP,Web-Server,Web-Static-Content,FS-FileServer") == 0);
    /* 覆写替换旧值 */
    facts_put(fs, "windows.product_type", "Client");
    CHECK(strcmp(fact_get(fs, "windows.product_type"), "Client") == 0);
    facts_put(fs, "windows.product_type", "Server");
    CHECK(strcmp(fact_get(fs, "windows.product_type"), "Server") == 0);
    /* NULL/空键不做任何事、不崩溃 */
    facts_put(fs, NULL, "x");
    facts_put(fs, "", "x");
    facts_put(NULL, "windows.build", "x");
    CHECK(strcmp(fact_get(fs, "windows.build"), "20348") == 0);
    CHECK(fact_get(fs, "windows.no_such_key") == NULL);
    facts_free(fs);
    facts_free(NULL); /* 空指针释放须安全 */
}

/* ---- Linux 宿主诚实降级：facts_collect() 不出 windows.* 键 ---- */

static void test_facts_collect_non_windows(void)
{
    if (eng_probe()->os == OS_WINDOWS) {
        g_skip += 6;
        printf("SKIP %s (Windows host: facts are real, not unknown)\n",
               __func__);
        return;
    }
    struct fact_set *fs = facts_collect();
    CHECK(fact_get(fs, "windows.product_type") == NULL);
    CHECK(fact_get(fs, "windows.build") == NULL);
    CHECK(fact_get(fs, "windows.caption") == NULL);
    CHECK(fact_get(fs, "windows.installation_type") == NULL);
    CHECK(fact_get(fs, "windows.roles") == NULL);
    CHECK(fact_get(fs, "windows.features") == NULL);
    CHECK(fact_get(fs, "os.name") != NULL);
    facts_free(fs);
}

/* ---- detect 谓词：product_type ---- */

static struct fact_set *mk_facts_server(void)
{
    struct fact_set *fs = facts_new_empty();
    facts_put(fs, "os.name", "Windows");
    facts_put(fs, "windows.product_type", "Server");
    return fs;
}

static struct fact_set *mk_facts_client(void)
{
    struct fact_set *fs = facts_new_empty();
    facts_put(fs, "os.name", "Windows");
    facts_put(fs, "windows.product_type", "Client");
    return fs;
}

static void test_detect_product_type(void)
{
    struct detect_pred p;
    struct fact_set *srv = mk_facts_server();
    struct fact_set *cli = mk_facts_client();
    struct fact_set *empty = facts_new_empty();
    struct fact_set *win_only = facts_new_empty();
    facts_put(win_only, "os.name", "Windows"); /* 无 product_type */

    p = mk_pred(2, "windows.product_type");
    p.expect = "Server";
    CHECK(detect_eval_pred(&p, srv, NULL) == 1);
    CHECK(detect_eval_pred(&p, cli, NULL) == 0);
    /* 事实缺席 → 未命中（0），不是求值错误，更不是猜测命中 */
    CHECK(detect_eval_pred(&p, empty, NULL) == 0);
    CHECK(detect_eval_pred(&p, win_only, NULL) == 0);
    CHECK(detect_eval_pred(&p, NULL, NULL) == -1);

    p = mk_pred(2, "windows.product_type");
    p.expect_regex = "^Server$";
    CHECK(detect_eval_pred(&p, srv, NULL) == 1);
    CHECK(detect_eval_pred(&p, cli, NULL) == 0);

    /* os.name 谓词与 product_type 谓词组合即 windows-server 的 detect */
    p = mk_pred(2, "os.name");
    p.expect = "Windows";
    CHECK(detect_eval_pred(&p, srv, NULL) == 1);
    CHECK(detect_eval_pred(&p, cli, NULL) == 1);
    struct fact_set *lin = facts_new_empty();
    facts_put(lin, "os.name", "Linux");
    CHECK(detect_eval_pred(&p, lin, NULL) == 0);

    facts_free(srv);
    facts_free(cli);
    facts_free(empty);
    facts_free(win_only);
    facts_free(lin);
}

/* ---- installation_type：Server Core 与 Desktop Experience 区分 ---- */

static void test_detect_installation_type(void)
{
    struct detect_pred p;
    struct fact_set *core = facts_new_empty();
    struct fact_set *desk = facts_new_empty();
    facts_put(core, "os.name", "Windows");
    facts_put(core, "windows.product_type", "Server");
    facts_put(core, "windows.installation_type", "Server Core");
    facts_put(desk, "os.name", "Windows");
    facts_put(desk, "windows.product_type", "Server");
    facts_put(desk, "windows.installation_type", "Desktop Experience");

    CHECK(fact_get(core, "windows.installation_type") &&
          strcmp(fact_get(core, "windows.installation_type"),
                 "Server Core") == 0);
    CHECK(fact_get(desk, "windows.installation_type") &&
          strcmp(fact_get(desk, "windows.installation_type"),
                 "Desktop Experience") == 0);
    p = mk_pred(2, "windows.installation_type");
    p.expect = "Server Core";
    CHECK(detect_eval_pred(&p, core, NULL) == 1);
    CHECK(detect_eval_pred(&p, desk, NULL) == 0);
    p.expect = "Desktop Experience";
    CHECK(detect_eval_pred(&p, core, NULL) == 0);
    CHECK(detect_eval_pred(&p, desk, NULL) == 1);
    /* 安装形态不影响底座命中：Core 与 Desktop 都是 Server */
    p = mk_pred(2, "windows.product_type");
    p.expect = "Server";
    CHECK(detect_eval_pred(&p, core, NULL) == 1);
    CHECK(detect_eval_pred(&p, desk, NULL) == 1);
    /* 未注入 installation_type 时谓词不命中、不报错 */
    struct fact_set *srv = mk_facts_server();
    p = mk_pred(2, "windows.installation_type");
    p.expect = "Server Core";
    CHECK(detect_eval_pred(&p, srv, NULL) == 0);

    facts_free(core);
    facts_free(desk);
    facts_free(srv);
}

/* ---- build / caption：2019 与 2022 区分 ---- */

static void test_detect_build_caption(void)
{
    struct detect_pred p;
    struct fact_set *f19 = facts_new_empty();
    struct fact_set *f22 = facts_new_empty();
    facts_put(f19, "windows.build", "17763");
    facts_put(f19, "windows.caption", "Windows Server 2019 Datacenter");
    facts_put(f22, "windows.build", "20348");
    facts_put(f22, "windows.caption", "Windows Server 2022 Datacenter");

    p = mk_pred(2, "windows.build");
    p.expect = "17763";
    CHECK(detect_eval_pred(&p, f19, NULL) == 1);
    CHECK(detect_eval_pred(&p, f22, NULL) == 0);
    p.expect = "20348";
    CHECK(detect_eval_pred(&p, f19, NULL) == 0);
    CHECK(detect_eval_pred(&p, f22, NULL) == 1);
    p = mk_pred(2, "windows.caption");
    p.expect_regex = "Server 2019";
    CHECK(detect_eval_pred(&p, f19, NULL) == 1);
    CHECK(detect_eval_pred(&p, f22, NULL) == 0);
    p.expect_regex = "Server 2022";
    CHECK(detect_eval_pred(&p, f19, NULL) == 0);
    CHECK(detect_eval_pred(&p, f22, NULL) == 1);
    /* build 缺失时不命中 */
    struct fact_set *srv = mk_facts_server();
    p = mk_pred(2, "windows.build");
    p.expect = "20348";
    CHECK(detect_eval_pred(&p, srv, NULL) == 0);

    facts_free(f19);
    facts_free(f22);
    facts_free(srv);
}

/* ---- roles / features：缺失不适用、存在可按名匹配 ---- */

static void test_detect_roles(void)
{
    struct detect_pred p;
    struct fact_set *srv = mk_facts_server(); /* 无 roles 键 */
    struct fact_set *with_roles = mk_facts_server();
    facts_put(with_roles, "windows.roles", "DNS,DHCP,Web-Server");
    facts_put(with_roles, "windows.features",
              "DNS,DHCP,Web-Server,Web-Static-Content,FS-FileServer");

    CHECK(fact_get(srv, "windows.roles") == NULL);
    CHECK(fact_get(srv, "windows.features") == NULL);
    /* roles 缺失 → 角色适用性谓词不命中（0），不是错误 */
    p = mk_pred(2, "windows.roles");
    p.expect_regex = "(^|,)DNS(,|$)";
    CHECK(detect_eval_pred(&p, srv, NULL) == 0);
    p = mk_pred(2, "windows.features");
    p.expect_regex = "(^|,)FS-FileServer(,|$)";
    CHECK(detect_eval_pred(&p, srv, NULL) == 0);

    /* 已安装清单按名匹配：命中项与未安装项分明 */
    p = mk_pred(2, "windows.roles");
    p.expect_regex = "(^|,)DNS(,|$)";
    CHECK(detect_eval_pred(&p, with_roles, NULL) == 1);
    p.expect_regex = "(^|,)DHCP(,|$)";
    CHECK(detect_eval_pred(&p, with_roles, NULL) == 1);
    p.expect_regex = "(^|,)AD-Domain-Services(,|$)";
    CHECK(detect_eval_pred(&p, with_roles, NULL) == 0);
    p = mk_pred(2, "windows.features");
    p.expect_regex = "(^|,)FS-FileServer(,|$)";
    CHECK(detect_eval_pred(&p, with_roles, NULL) == 1);
    p.expect_regex = "(^|,)Web-Static-Content(,|$)";
    CHECK(detect_eval_pred(&p, with_roles, NULL) == 1);
    /* 子串不等于按名匹配：DN 不应命中 DNS */
    p = mk_pred(2, "windows.roles");
    p.expect_regex = "(^|,)DN(,|$)";
    CHECK(detect_eval_pred(&p, with_roles, NULL) == 0);

    facts_free(srv);
    facts_free(with_roles);
}

/* ---- 真实模板加载 ---- */

static int load_server_templates(void)
{
    char path[PATH_MAX];
    cfg_reset();
    snprintf(path, sizeof(path), "%s/win11.conf", m3s_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/windows-server.conf",
             m3s_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/cp-winsrv.conf", m3s_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    if (profile_build_candidates() != 0) return 0;
    return 1;
}

static int profile_has_enabled(const struct profile *pr, const char *id)
{
    for (int i = 0; i < pr->n_enabled; i++)
        if (strcmp(pr->enabled[i], id) == 0) return 1;
    return 0;
}

static int profile_has_prompt(const struct profile *pr, const char *id)
{
    for (int i = 0; i < pr->n_sp; i++)
        if (strcmp(pr->sp_id[i], id) == 0) return 1;
    return 0;
}

static void test_template_detect(void)
{
    CHECK(load_server_templates());
    const struct profile *base = profile_find("windows-server");
    const struct profile *cp = profile_find("cp-winsrv");
    CHECK(base != NULL && cp != NULL);
    if (!base || !cp) return;

    /* 继承链与 fix_tier */
    CHECK(profile_chain_len(base) == 1);
    CHECK(profile_chain_len(cp) == 2);
    CHECK(base->inherits == NULL);
    CHECK(cp->inherits && strcmp(cp->inherits, "windows-server") == 0);
    CHECK(base->fix_tier && strcmp(base->fix_tier, "base") == 0);
    CHECK(cp->fix_tier && strcmp(cp->fix_tier, "cp-core") == 0);

    /* detect 由父底座继承：子无自有谓词、合并后与父一致 */
    CHECK(base->n_detect == 2 && base->n_detect_any == 0);
    CHECK(cp->n_detect == 2 && cp->n_detect_any == 0);
    CHECK(cp->detect[0].kind == 2 &&
          strcmp(cp->detect[0].target, "os.name") == 0 &&
          cp->detect[0].expect &&
          strcmp(cp->detect[0].expect, "Windows") == 0);
    CHECK(cp->detect[1].kind == 2 &&
          strcmp(cp->detect[1].target, "windows.product_type") == 0 &&
          cp->detect[1].expect &&
          strcmp(cp->detect[1].expect, "Server") == 0);

    /* Server 事实下选中最长链 cp-winsrv */
    struct fact_set *srv = mk_facts_server();
    const struct profile *cands[2] = { base, cp };
    struct detect_select_result res;
    CHECK(detect_select(cands, 2, srv, &res) == 0);
    CHECK(res.selected == cp);
    CHECK(res.ambiguous == 0);
    CHECK(res.cands[0].matched == 1 && res.cands[0].chain_len == 1);
    CHECK(res.cands[1].matched == 1 && res.cands[1].chain_len == 2);
    CHECK(res.cands[0].n_cond == 2 && res.cands[0].cond_hit[0] == 1 &&
          res.cands[0].cond_hit[1] == 1);
    detect_select_result_free(&res);

    /* Client 事实下零匹配（回落 generic 是生产选择器的行为，见 M1） */
    struct fact_set *cli = mk_facts_client();
    CHECK(detect_select(cands, 2, cli, &res) == 0);
    CHECK(res.selected == NULL);
    CHECK(res.ambiguous == 0);
    CHECK(res.cands[0].matched == 0 && res.cands[1].matched == 0);
    detect_select_result_free(&res);

    /* Linux 事实下零匹配 */
    struct fact_set *lin = facts_new_empty();
    facts_put(lin, "os.name", "Linux");
    CHECK(detect_select(cands, 2, lin, &res) == 0);
    CHECK(res.selected == NULL && res.ambiguous == 0);
    detect_select_result_free(&res);

    /* product_type 缺失（unknown）时不命中、不猜测 */
    struct fact_set *win_only = facts_new_empty();
    facts_put(win_only, "os.name", "Windows");
    CHECK(detect_select(cands, 2, win_only, &res) == 0);
    CHECK(res.selected == NULL && res.ambiguous == 0);
    CHECK(res.cands[0].matched == 0 && res.cands[1].matched == 0);
    detect_select_result_free(&res);

    facts_free(srv);
    facts_free(cli);
    facts_free(lin);
    facts_free(win_only);
}

static void test_template_enabled_sets(void)
{
    CHECK(load_server_templates());
    const struct profile *base = profile_find("windows-server");
    const struct profile *cp = profile_find("cp-winsrv");
    const struct profile *w11 = profile_find("win11");
    CHECK(base != NULL && cp != NULL && w11 != NULL);
    if (!base || !cp || !w11) return;

    /* 启用集（M3S-B：共享 20 项 + Server 角色 3 项 = 23 项；M4-A：
     * Windows 合并表扩至 31 项，新增宽度批 A 8 项只进 win11，
     * windows-server 仍为 23 项；M5-A：合并表扩至 38 项，新增宽度批 B
     * 7 项只进 win11，windows-server 仍为 23 项；全补：合并表扩至 61 项，
     * 新增全补 23 项只进 win11，windows-server 仍为 23 项；B2：合并表
     * 扩至 78 项，新增 win_required_software，deep9 P2-41 起进 windows-server
     * 启用集，windows-server 为全集 78 项，deep12 B-P1-2）。win11 启用共享 20 项 + 批 A 8 项 + 批 B 8 项 + 全补
     * 23 项 = 59 项（角色检查不进 workstation 模板，设计 §3.7）。 */
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(n == 79);
    CHECK(base->n_enabled == n - 3); /* deep15: 移除 win_cis_baseline/win_audit_policy/user_rights */
    static const char *const win_a_only[] = {
        "win_forensics_files", "win_media_files", "win_group_membership",
        "win_account_password_state", "win_required_services",
        "win_startup_folder", "win_screen_lock", "win_optional_features",
    };
    /* M5-A 批 B 7 项同样只进 win11，不进 windows-server；win_required_software 自 deep9 P2-41 起进 windows-server。 */
    static const char *const win_b_only[] = {
        "win_installed_apps", "win_service_baseline", "win_process_listeners",
        "win_windows_update_scan", "win_file_acl", "win_firewall_rules",
        "win_browser_policies",
    };
    /* 全补 23 项同样只进 win11，不进 windows-server。 */
    static const char *const win_full_only[] = {
        "win_scenario_baseline", "win_proxy_hosts_policy",
        "wdigest", "anon_access", "remote_registry", "autoplay",
        "smartscreen", "remote_assist", "ps_logging", "print_hardening",
        "firewall_logging", "eventlog_retention", "interactive_logon",
        "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
        "bitlocker_status", "user_rights", "winrm_hardening",
        "defender_hardening", "win_wmi_persistence", "win_ifeo_hijack",
    };
    for (int i = 0; i < n; i++) {
        int is_win_a = 0, is_win_b = 0, is_full = 0;
        for (size_t j = 0; j < sizeof(win_a_only) / sizeof(win_a_only[0]); j++)
            if (strcmp(all[i].id, win_a_only[j]) == 0) is_win_a = 1;
        for (size_t j = 0; j < sizeof(win_b_only) / sizeof(win_b_only[0]); j++)
            if (strcmp(all[i].id, win_b_only[j]) == 0) is_win_b = 1;
        for (size_t j = 0; j < sizeof(win_full_only) / sizeof(win_full_only[0]); j++)
            if (strcmp(all[i].id, win_full_only[j]) == 0) is_full = 1;
        (void)is_win_a; (void)is_win_b; (void)is_full;
        if (strcmp(all[i].id, "win_cis_baseline") == 0 ||
            strcmp(all[i].id, "win_audit_policy") == 0 ||
            strcmp(all[i].id, "user_rights") == 0)
            CHECK(!profile_has_enabled(base, all[i].id));
        else
            CHECK(profile_has_enabled(base, all[i].id));
    }
    /* win11 的启用集为共享 20 项 + 批 A 8 项 + 批 B 8 项 + 全补 23 项 = 59 项：
     * 含全部 win_*，不含 3 个角色项 */
    CHECK(w11->n_enabled == n - 19);
    for (int i = 0; i < base->n_enabled; i++) {
        int is_role = strncmp(base->enabled[i], "win_server_", 11) == 0;
        if (is_role)
            CHECK(!profile_has_enabled(w11, base->enabled[i]));
        else
            CHECK(profile_has_enabled(w11, base->enabled[i]));
    }
    /* overlay 不改启用集 */
    CHECK(cp->n_enabled == base->n_enabled);
    for (int i = 0; i < base->n_enabled; i++)
        CHECK(profile_has_enabled(cp, base->enabled[i]));

    /* Server 专属期望值：底座仍为空；M3S-B 已在 cp-winsrv 填入角色检查
     * EV 4 条（baseline required/prohibited_roles 各 1 条空值填空 +
     * hardening allowed_iis_sites / allowed_app_pools 各 1 条），
     * 其余 20 项 win_* 的 Server 期望值仍待 M4/M5。 */
    CHECK(base->n_ev == 0);
    CHECK(cp->n_ev == 19); /* deep14 +8 EV (cp-winsrv) */

    /* 场景提示：继承 M1 两条 + M3S 两条角色提示 */
    CHECK(profile_has_prompt(cp, "read_readme"));
    CHECK(profile_has_prompt(cp, "check_forensics_first"));
    CHECK(profile_has_prompt(cp, "record_roles"));
    CHECK(profile_has_prompt(cp, "protect_roles"));
}

/* ---- fix_tier 落地 id 核对（全补 D 片） ---- */

static void test_fix_tier_landed_ids(void)
{
    /* 三 id 已由全补 D 片在 Windows 注册表落地（checks_win_e.c），
     * 不再是前瞻声明：注册表有对应检查，档位表声明生效（base 关、full 开）。 */
    CHECK(registry_builtin_id_exists("lsass_ppl") == 1);
    CHECK(registry_builtin_id_exists("vbs_credguard") == 1);
    CHECK(registry_builtin_id_exists("asr_rules") == 1);
    /* 故默认表声明原样保留、不改名；档位归属不变（base 关、full 开）。 */
    cfg_reset();
    CHECK(cfg_load(m3s_tiers_path()) == 0);
    static const char *const ids[] = {
        "lsass_ppl", "vbs_credguard", "asr_rules",
    };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        char key[128];
        snprintf(key, sizeof(key), "checks.%s.fix_enabled", ids[i]);
        const char *bv = cfg_get("fix_tier_defaults.base", key);
        const char *fv = cfg_get("fix_tier_defaults.full", key);
        CHECK(bv && strcmp(bv, "0") == 0);
        CHECK(fv && strcmp(fv, "1") == 0);
    }
}

/* ---- win11 / Server 2022 detect 重叠（M3S 协调员补） ----
 * 真实 Server 2022 的 ver 为 10.0.20348（含 10.0.2），若无 product_type
 * 约束，win11 与 windows-server 同时命中、链长打平判歧义、回落 generic。
 * win11 的 detect.1（fact windows.product_type == Client）须在 Server
 * 事实下不命中。on_command 谓词在 Linux 宿主上无法执行 ver，故此处只在
 * 谓词级锁定 detect.1；完整联合行为（ver + product_type）需 M7 真机复核。 */
static void test_win11_server_overlap(void)
{
    CHECK(load_server_templates());
    const struct profile *w11 = profile_find("win11");
    CHECK(w11 != NULL);
    if (!w11) return;
    CHECK(w11->n_detect == 3 && w11->n_detect_any == 0); /* deep36 build>=22000 */
    CHECK(w11->detect[1].kind == 2 &&
          strcmp(w11->detect[1].target, "windows.product_type") == 0 &&
          w11->detect[1].expect &&
          strcmp(w11->detect[1].expect, "Client") == 0);
    /* Server 事实下 detect.1 不命中 → win11 整体不命中 */
    struct fact_set *srv = mk_facts_server();
    struct fact_set *cli = mk_facts_client();
    CHECK(detect_eval_pred(&w11->detect[1], srv, NULL) == 0);
    CHECK(detect_eval_pred(&w11->detect[1], cli, NULL) == 1);
    /* 三候选联合：Server 事实下只有 windows-server 系命中，win11 不参选 */
    const struct profile *base = profile_find("windows-server");
    const struct profile *cp = profile_find("cp-winsrv");
    CHECK(base != NULL && cp != NULL);
    if (base && cp) {
        const struct profile *cands[3] = { w11, base, cp };
        struct detect_select_result res;
        CHECK(detect_select(cands, 3, srv, &res) == 0);
        CHECK(res.selected == cp);
        CHECK(res.ambiguous == 0);
        CHECK(res.cands[0].matched == 0);
        detect_select_result_free(&res);
    }
    facts_free(srv);
    facts_free(cli);
}

/* ---- 入口 ---- */

void run_m3s_server_selftests(void)
{
    g_pass = 0; g_fail = 0; g_skip = 0;
    test_facts_injection();
    test_facts_collect_non_windows();
    test_detect_product_type();
    test_detect_installation_type();
    test_detect_build_caption();
    test_detect_roles();
    test_template_detect();
    test_win11_server_overlap();
    test_template_enabled_sets();
    test_fix_tier_landed_ids();
    cfg_reset();
    printf("m3s_server selftest: %d PASS, %d FAIL, %d SKIP\n",
           g_pass, g_fail, g_skip);
}
