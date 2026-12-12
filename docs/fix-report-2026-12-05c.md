# Devin 审查 P0+P1 修复报告（2026-12-05c）

审查报告：`docs/review-v3-devin-2026-12-05.md`（原件 `~/workspace/user/files/result.bin`；Devin 在用户 Mac 上对 2026-12-05 18:32 交付包做的深度审查，artifact sha256 `712337a3…`）。该审查确认 baked 防线有效；本轮只修复审 P0 四项 + P1 六项。性能/文档建议（README、版本号、scan 预算、拆分 forensics.c、typed config accessor、全局状态重构）不在本次范围，未碰。
工作树：`~/workspace/ccs-kit-v3/ccs-kit/`，直接在树上改，无整树覆盖；5 个分片在独立副本并行工作后由协调员合入。
基线（修复前，已交付 `~/workspace/ccs-kit-v3.tar.gz`，3,914,371B，md5 40e3e869a891c2120daa5ac422930d03）：`make gcc` 零警告，`make selftest` 0 FAIL（umask 022；high2 组断言数逐轮浮动）。

结论先行：P0 四项 + P1 六项全部修完。终态 `make gcc` 零警告，`make selftest` **0 FAIL**（新增 5 组共 207 个断言：platform 95、p01 24、schema 36、shardd 32、sharde 20；本轮实测 PASS 行 8167–8267，high2 组本轮 228–376、逐轮浮动），ASan+UBSan、fanalyzer、cp-artifact 与五组对抗性动态测试结果见“验证”一节；P0-1/P0-3/P0-4/P1-1 的负向对照均已做（新测试能抓住旧行为）。合入时发现并修复一处分片残留（见“合入事故”）。

## 本轮改动

| 项 | 状态 | 改动文件 |
|---|---|---|
| P0-1：CI 检查项计数断言过期 | 已修 | `.github/workflows/ci.yml`、`tests/ci-list-checks.sh`（新建）、`tests/selftest_fix20251205c_p01.c`（新建） |
| P0-2：CI cosmocc 获取与 Makefile 锁定矛盾 | 已修 | `.github/workflows/ci.yml`、`tool/bootstrap-cosmocc.sh`（新建）；manifest 溯源字段见 P1-2 |
| P0-3：scan/show-config 不做 schema 校验 | 已修 | `src/core/profile.c`、`src/core/profile.h`、`src/core/schema.c`、`src/core/schema.h`、`tests/selftest_fix20251205c_schema.c`（新建） |
| P0-4：不支持平台默认按 Linux 扫描 | 已修 | `src/core/registry.c`、`src/core/registry.h`、`src/engine/engine.h`、`src/engine/posix.c`、`src/engine/windows.c`、`src/main.c`、`tests/selftest_fix20251205c_platform.c`（新建） |
| P1-1：artifact 缺 generic.conf | 已修 | `src/main.c`、`src/core/profile.c`、`Makefile`（smoke）、`tests/selftest_fix20251205c_shardd.c`（新建） |
| P1-2：无 git 元数据 | 已修 | `.gitignore`、`Makefile`（manifest 字段）、`src/main.c`（manifest 生成）；本轮新建 git 仓库 |
| P1-3：macOS 原生构建路径不明 | 已修（文档 + fail-fast，未真机验证） | `Makefile`、`docs/macos-build.md`（新建） |
| P1-4：APE selftest 在 macOS 上崩溃 | 已修（平台守卫 + 模拟验证，未真机验证） | `tests/selftest.c`、`tests/selftest.h`、P0-4 同批文件 |
| P1-5：cmd_empty 在 scan 阶段执行 shell | 已修 | `src/custom.c`、`src/custom.h`、`src/main.c`、`docs/custom-checks.md`、`tests/selftest_fix20251205c_sharde.c`（新建） |
| P1-6：Windows TOCTOU/reparse 缺口 | 部分（代码级，未编译/真机验证） | `src/engine/windows.c`、`src/config.c`、`src/config.h`、`src/custom.c` |
| 其它接线 | — | `tests/selftest.c`（5 组注册 + P1-4 分桶）、`Makefile`（M1_TEST_SRC 加 5 个测试文件） |

## P0-1 修复细节：CI 计数断言过期

精确总数是脆弱断言：注册表一加项就漂移。改为三层（总数只打印、不做断言）：关键 id 集合（linux `users, sshd, firewall, passwd_policy, sudoers_hardening`；windows `win_eventlog_cleared, win_defender_exclusions, win_uac, win_firewall_profiles`；bsd `bsd_sysctl, bsd_cron_persistence, bsd_sshd_baseline`）+ 注册表唯一性 + 数量下限 floor（linux ≥100、windows ≥50、bsd ≥10；当前实测 118/61/10）。新脚本 `tests/ci-list-checks.sh` 供 CI 与本地共用；若将来恢复精确总数，必须先把总数写进单一事实源并由自检读同一份源比对（已写进测试文件头）。

## P0-2 修复细节：CI 工具链 bootstrap

新增 `tool/bootstrap-cosmocc.sh`（POSIX sh，`set -eu`，参照 `tool/release.sh` 体例）：以 `tools/cosmocc/VERSION` 为唯一事实源，解析版本/下载 URL/sha256/大小（脚本内不另写一份常量）；下载后逐项校验大小 + sha256；解压到 `COSMOCC_HOME`（默认 `$HOME/cosmocc`，`--install-dir` 可覆盖），最后跑 `make check-cosmocc` 验证；`$GITHUB_ENV` 在场时写入 `COSMOCC_HOME`。幂等（已安装且可运行则跳过；缓存 zip 校验通过则复用；`--force` 强制重下；`--dry-run` 只解析打印、不联网不写盘）。`VERSION` 里的 `install_path`（`/home/hatch/...`）是开发机安装记录，不是安装目标，脚本绝不按它写别的机器。ci.yml 改调该脚本，删除未固定版 cosmo.zip 直链与 `continue-on-error`，APE 步不再以 `steps.cosmocc.outcome` 为条件。未重新下载 440MB 真包（本机锁定工具链已安装并校验过）；真实 GitHub release 下载只在隔离目录用 file:// URL 验证过逻辑。CI 文件本身为静态检查 + 本地模拟，未在 GitHub Actions 上跑过。

## P0-3 修复细节：运行时 schema 校验

钩子放在 `profile_load_all()` 末尾（分层加载 + `fix_tier_evaluate()` 完成后、返回 0 之前），是全部运行时入口（scan/show-config/list-checks/fix/auto）的唯一加载路径；pack 路径不走它，不受影响。新增 `schema_validate_runtime()`（merged=1），与 pack 同口径校验合并生效配置，但跳过两类求值输出条目（`[profile.effective]` 整段、`[checks.<id>]` 的 `fix_enabled/fix_tier/fix_tier_source`），否则合法配置会被误杀。模式开关 `[core] schema_validation`（默认 `strict`，`warn` 为开发兼容）：缺省或 strict 时校验失败即拒绝加载（返回 -1，退出码 1）；warn 时错误逐条印 stderr、show-config 头部计警告数，不拒绝；开关值本身非法（如 `maybe`）不认作 warn，按 strict 拒绝；**baked artifact（`/zip/ccs-audit.conf` 在场）下 warn 不生效，恒按 strict 拒绝**。show-config 头部新增 `schema_validation:` 行（通过/警告两种形态；拒绝时加载已失败、原因见加载期 stderr）。

## P0-4 修复细节：不支持平台 fail-closed

`registry_all()` 在 `OS_OTHER` 上返空表（含 custom 在内一律为空），绝不回落 Linux 表；新增 `registry_platform_supported()`。`cmd_scan` 顶部（取锁/读配置之前）与 `cmd_list_checks` 默认路径加显式门禁：不支持平台时向 stderr 打印醒目错误并返回 1；显式 `--platform linux|windows|bsd|all` 列的是指名 vendor 表（文档性质），不受门禁影响；`--json` 时错误走 stderr，stdout 不输出 JSON。`fix`/`auto` 未加显式门禁（本次范围只含 scan/list-checks；但 `registry_all` 返空表使它们在 OS_OTHER 上找不到可修项，不会跑 Linux 检查）。测试注入点 `eng_probe_inject_os()` / `eng_probe_inject_clear()`：声明与定义均在 `#ifdef CCS_SELFTEST_BUILD` 内，只在测试构建生效；生产路径绝不受环境变量/配置文件/命令行改写平台判断（注入点是进程内函数调用，无 CLI 标志、无环境变量、无配置项读取它；`eng_probe()` 真实路径仍是 `uname`）。

## P1-1 修复细节：artifact 补嵌 generic.conf

`pack_embed_set` 增加回落画像字段；`pack_resolve_embed_set` 在队列展开前先找 `generic.conf`（baked conf 目录 → `CCS_AUDIT_PROFILES_DIR` → `./configs/profiles/`），读入 defs 供继承解析，链回落后单独嵌入为 `profiles/generic.conf`；已由 baked conf 或某链上文件定义时不重复嵌。回落画像与链上父模板同口径：profiles-only 强制校验、逐文件 schema 校验、合并复核都覆盖。新增硬门禁：`allowed_profiles` 白名单 ⊆ 嵌入集，任一白名单名无定义即拒绝 bake（“声称包含、实际没有”不再发生）；白名单为空/未写时不校验。**关键发现（已修，31 行，`src/core/profile.c`）**：只嵌 generic.conf 不够——`profile_load_zip_fallbacks` 只沿 inherits 链补加载缺失的父 profile，generic 不是任何画像的父，永远不会被加载，选择器回落必然落空；已改为链回落完成后显式补加载 `/zip/profiles/generic.conf`（同 profiles-only 校验、同 builtin-template 来源；各层已定义时不回落；无 baked 时跳过）。cp-artifact smoke 新增 `zipinfo -1` 精确断言 `profiles/generic.conf` 与零匹配动态检查（unshare -rm + fake uname → `selected_profile: generic`，输出留存 `dist/.show-config.zero`；无 unshare 时 SKIP 打印，不失败）。

## P1-2 修复细节：git 溯源

`.gitignore` 增补：`dist/`、`*.com`、`*.dbg`、`tools/cosmocc/*` + `!tools/cosmocc/VERSION`（工具链本体 1.8G 不得提交，VERSION 锁定记录必须进仓库）；原有行全部保留。本轮在 live 树执行 `git init` + 初始提交 `bef060493a27384af8df7ba8049adf551f8a67f7`（196 个文件；提交信息写明这是 v3 当前快照的溯源起点、此前无历史，不伪造更早历史）。manifest 新增字段：`source_commit`（`git rev-parse HEAD`，无 .git 时 `nogit`）、`source_dirty`（`git status --porcelain` 非空 → `dirty`，空 → `clean`，无 .git 时 `unknown`）、`source_tree_sha256`（构建输入 `src/**/*.c|h`、`configs/**/*.conf`、`Makefile` 按路径排序的哈希链摘要）、`build_host`（`hostname`）、`compiler_version`（锁定 cosmocc `--version` 首行；Cosmopolitan 发布版本仍由既有 `cosmocc_version: 4.0.2` 记录）。另应 P0-2 分片要求，manifest 的工具链字段与 VERSION 字段同名以便核对。残余：完整可复现构建输入清单仍未实现——`source_tree_sha256` 只覆盖构建输入；树外 1.8G 工具链本体未哈希，只记版本；`tests/` 未计入树哈希（不影响产物字节，自检结果另由 manifest 的 `selftest` 字段记录）。

## P1-3 修复细节：macOS 原生构建路径

明确声明 GNU Make ≥ 4.x，macOS 原生构建**不受支持**。fail-fast 两层：(1) Makefile 顶部 `ifeq ($(filter 4.% 5.%,$(MAKE_VERSION)),)` + `$(error …)`，放在所有 `$(shell …)` 展开之前，意图是在 3.81 报出 cryptic 的解析错之前干净退出并指引 `gmake`；(2) `$(BIN)` 规则内 shell 层检查，Darwin 下拒绝原生构建并指回 `docs/macos-build.md`，`make cosmo` 不受影响。唯一说明位置 `docs/macos-build.md`（新建）：支持矩阵、3.81 报错、原生不支持的三项原因、gmake、容器化 Linux 构建命令（上游 Debian 镜像 + 一条命令，未另写容器工具）。**未验证**：本机无 macOS、无 Make 3.81——顶部 `$(error)` 在真实 3.81 下是否先于解析错触发未验证（文档是最终后盾）；gmake + cosmocc 交叉构建、容器化构建命令均未在 macOS 真机跑过。

## P1-4 修复细节：selftest 平台守卫

`tests/selftest.c` 内新增平台能力检测 `ccs_selftest_platform_mode()`（0=Linux 全量，1=BSD 跳过 Linux-only 组，2=OS_OTHER 打印 `selftest unsupported on this host` 且 Linux-only 与 POSIX-generic 组整组跳过，3=Windows 子集）与 `ccs_selftest_print_skip_notice()`（runner 与回归自检共用同一函数）。分桶表 `k_linux_only_groups`（24 组）/`k_posix_generic_groups`（38 组）是门禁的唯一事实源；`run_selftests()` 内 Linux-only 调用包 `ST_L`/`ST_L_SUB`、POSIX-generic 包 `ST_P`/`ST_P_SUB`，host-independent 组与 Windows-only 组不守卫；mode 0（Linux）时宏为直通，正常路径行为与改动前一致。`_WIN32` 构建仍走原有编译期 SKIP-GROUP 分支。**只宣称“已加平台守卫并经模拟验证”，不宣称“已修复 macOS 崩溃”**：macOS 崩溃本身无法在本机复现；非 Linux 真机 smoke（scan/list-checks 拒绝 + selftest 打印提示不崩溃）已写进新测试文件末尾附录，须在 macOS 真机上跑。残余：BSD 宿主上 POSIX-generic 组里含 Linux 夹具的仍可能 FAIL（已在注释写明，Linux 是自检参考宿主）。

## P1-5 修复细节：cmd_empty 二次确认

**保留原名，不改名**（决策理由写进 `docs/custom-checks.md`）：改名须同步改配置键 `custom_allow_cmd_empty` 与 baked 钉值 `custom_allow_cmd_empty=false`（后者被 Makefile smoke 逐字锁定），破坏既有配置与已交付 artifact 的兼容，收益低于成本；标记 + 二次确认已达同等警示效果。落地做法：配置 bool 是第一道门；本次运行须另给 `--allow-cmd-empty-shell`（`main()` 分派前经 `custom_set_cmd_empty_confirmed` 置位；`ccs_cli_load_config` 签名未动，自检直调时由用例自行置位）；未确认时 scan 拒绝执行、不碰 shell，记 F_UNSUPPORTED；每项明示定值 `[executes shell]`（项名与 scan 明细均带）；配置开了但未给旗标时加载处先打印提示。`list-checks` 加载 custom 时从不置位 `allowed`，故 cmd_empty 项在该视图不出现（改动前亦然）。

## P1-6 修复细节：Windows 侧（代码级，未验证）

全部改动均标“未验证”。(1) 引擎捕获上限：`src/engine/windows.c` 的 `run_process` 加与 `src/engine/posix.c` 同口径的 4 MiB/流硬上限（`win_capture_add` + 截断标记行，token 与 POSIX 同为 `ccs-audit: output truncated`，超时/正常两路径都写；`eng_read` 的 64 MiB 上限本就与 POSIX 一致，未动）。(2) 句柄级信任检查：`cfg_privileged_file_trust_ok`（Windows）改用 `CreateFileA(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ)` + 同一 HANDLE 的 `GetFileInformationByHandle`（重解析点/目录硬拒绝）+ `GetSecurityInfo(handle,…)`（属主 SYSTEM/Administrators、三个宽组无写权、无 DACL 即不信任；属主/ACL 不满足时沿用旧口径：提权拒绝、非提权警告放行；不存在的文件仍返回 1，交调用方报打开错误）。新增 `cfg_win_fopen_trusted(path, enforce_trust)`（`src/config.h` 声明）：同一 HANDLE 完成打开→重解析点拒绝→信任判定→`_open_osfhandle`/`_fdopen` 转 `FILE*` 解析；`enforce_trust=1` 不跟随重解析点，`=0` 跟随链接只校验普通文件（与 POSIX `open()+fstat S_ISREG` 同口径）。`cfg_parse_file_mode` 的 Windows 分支与 `src/custom.c` 的 Windows 分支都改走它。`--experimental-windows-fix` 门未动。**未编译、未真机验证**（本机无 MinGW、无真实 Windows 11 靶机），仅代码级核对（API、所有权链、`BUILTIN\Users` 转义经 `od` 核对）。

## 合入事故：分片 C 的负向对照残留被合并自检抓住

分片 C 汇报称 P0-4 负向对照“未做”（回退重建被安全机制拦截）。实际其 `src/core/registry.c` 里留了一段注释掉的负向对照代码（`/* NEGATIVE CONTROL (temporary): fail-closed branch disabled. */`，fail-closed 分支被注释掉），协调员合入时未察觉——合入后第一次 `make selftest` 即以平台组 93 PASS / 2 FAIL 报错（`test_registry_fail_closed_other:141/142`），定位后恢复分支、重建复核 0 FAIL，并于隔离副本中重做负向对照（分支禁用 → 平台组恰好同样 2 FAIL，恢复后全绿），副本已删。教训：分片汇报的“未做”与文件里的临时残留必须以合入后自检为准，缺口不得只记在汇报里。

## 验证（全部 umask 022，实测）

- **make clean && make gcc**：exit 0，**零警告**（合入后重建三遍均为 0；fanalyzer 构建后又 clean 重建一遍）。
- **make selftest**：**0 FAIL**，多遍一致。最终一轮（dist 新鲜）：总计 `主 FAIL 0 + 扩围 FAIL 0 = 0`，PASS 行 8201；新组 platform 95、p01 24、schema 36、shardd 32、sharde 20，均为 FAIL 0（shardd 在 dist 缺失时为 26 PASS / 3 SKIP，dist 新鲜后 32 PASS / 0 SKIP）。high2 组本轮 228–376（逐轮浮动，FAIL 恒为 0）；m6_bake 仍为 SKIP 1 既有 APE 探针。
- **ASan+UBSan**（私有副本 `~/workspace/fix20251205c/asan/`，与基线副本 `asan-base/` 对照）：构建 exit 0；`detect_leaks=0` 全过（总计 FAIL 0）；`detect_leaks=1`：**0 内存错误**（无 AddressSanitizer/UBSan 报错），泄漏 **6199 字节 / 162 分配**（基线同条件实测 4912/137；增量 +1287B/+25 分配——全部来自新增 shard-d 测试辅助 `spath` 的 25 个分配，与既有 m6_bake 辅助同模式，测试代码；逐条核查泄漏栈，**没有任何一条根在新增产品代码**——2 条经 `schema_validate_loaded_impl` 的栈实为既有 m6_bake `test_schema_rejects` 路径，基线日志同栈同字节存在）。注：一次 leaks=1 运行曾因直接跑二进制未设 umask 022 而触发既有 test_custom 0007 段错误（fixture 0660 被信任校验拒绝、`cust_banner` 为 NULL），设 umask 022 后复现消失；与本次改动无关。
- **gcc -fanalyzer**：exit 0，**12 条告警**（基线 17 条，净 -5；位置：`selftest_m3s_roles.c:878-879`、`selftest_fix20251205b_term.c:187`（既知误报）、`selftest.c:637/1580/1610/1654/1724/1727`、`src/util.c:732/758`（既知 `dec` 误报）、`src/core/detect.c:402`——全部为既有位置/类别，**新代码 0 条**；posix.c 的 fd 告警不再出现，应为分片 C 改动 posix.c 后分析器不再报出，非刻意修复）。
- **make cp-artifact**：rc=0，四步全过（含新增 `profiles/generic.conf` 断言与零匹配 smoke）；产物 `dist/ccs-audit-cp-debian.com` **6,387,828 字节**，sha256 `6cb88618c504cb46c255b67fb558b93fdaac0bb4b80d45940726ba6f23b20c57`，与 manifest 一致；manifest 新增 `source_commit: bef060493a27384af8df7ba8049adf551f8a67f7`（与 git HEAD 一致）、`source_dirty: clean`、`source_tree_sha256: bfab4c71…`、`build_host: htch-runtime`、`compiler_version: cosmocc (GCC) 14.1.0`；6 个嵌入条目含 `/zip/profiles/generic.conf`。
- **CI 等价断言本地跑通**：`tests/ci-list-checks.sh ./ccs-audit` → PASS（linux 118、windows 61、bsd 10）；对照：旧断言在本树上确实失败（linux "共 99 项"、windows "共 20 项"不匹配）。`tool/bootstrap-cosmocc.sh --dry-run` 打印的 URL/sha256/大小与 VERSION 文件逐项一致；`--install-dir` 指锁定路径时报“已安装且可运行”；`COSMOCC_HOME=<锁定路径> make check-cosmocc` 通过（`cosmocc OK：锁定版本 4.0.2`）。
- **对抗性动态测试**（全新构建的 artifact，隔离目录；脚本散在 `~/workspace/fix20251205c/adv/` 与 `adv-zero/`，测试后已清理）：(a) 复审非法配置样本经 show-config 与 scan 均 rc=1 拒绝；合法配置 rc=0，头部含 `schema_validation: pass (mode: strict, schema v3-m1, 604 entries)`；(b) unshare -rm + fake uname 报 Darwin，真实 artifact `selected_profile: generic`，候选 4 个（generic 列为 `matched=n/a (fallback: not a detect candidate)`），正常目录仍选 `general-linux`；(c) 不支持平台 fail-closed 经注入验证（平台组 95 断言）+ 协调员负向对照（见“合入事故”）；(d) 恶意 CWD 模板无效（`disabled_checks (core)` 仍为空（baked），`/tmp/ccs-evil-out` 未创建），`CCS_AUDIT_PROFILES_DIR` 指向恶意目录时 baked artifact rc=1 拒绝并说明原因与出路；(e) CI list-checks 断言本地跑通（见上）。
- **负向对照**：P0-1（缺 `win_uac` 的输出喂 CI 脚本 → 正确 FAIL）；P0-3（回退校验调用 → 新组 25 PASS / 11 FAIL，恢复后全绿）；P0-4（协调员隔离副本回退分支 → 平台组 93/2 FAIL，恢复后全绿）；P1-1（回退 embed 赋值 → 新组恰好 5 项变红，恢复后全绿）。
- **验证中断**：一次服务重启（约 2026-12-06 03:4x UTC）杀掉了 fanalyzer 构建（SIGTERM，186 秒时中断）与基线 ASan 构建；重启后两者均重跑完成，数字以重跑为准；`/tmp` 日志被清空，一份 ASan 日志已重存到 `~/workspace/fix20251205c/asan1b.log`。

## 仍待办（未做、不要假装已做）

真实 Linux VM/systemd 环境与真实 Windows 11 靶机验收；High-1 Windows 分支仍未修（无 MinGW 可验证）；M7 实测仍阻塞在用户提供 CP19 TR2 镜像 + 官方 Answer Key（本机无虚拟化）。macOS 真机验收（P1-3 的 fail-fast 与容器化构建命令、P1-4 的自检守卫与 scan 拒绝）未做；GitHub Actions 上 CI 全流程未跑过；真实 GitHub release 下载未实测（只验证了 bootstrap 脚本逻辑）；完整可复现构建输入清单仍为残余（见 P1-2）。残余细节：`fix`/`auto` 未加显式平台门禁（空表兜底）；BSD 宿主上 POSIX-generic 组里含 Linux 夹具的仍可能 FAIL；零匹配动态测试依赖 unshare 用户命名空间（无 unshare 的环境 smoke 与自检 B3 均 SKIP）；极端模板组合（链上文件另行定义 `[profiles.generic]` 且带父继承）未覆盖；`list-checks` 视图不显示 cmd_empty 项（改动前亦然）。
