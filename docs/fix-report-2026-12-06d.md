# 修复报告 2026-12-06d（第四轮深度审查 deep3）

- 日期：2026-12-06
- 基线：`ac22440`（docs: add fix report 2026-12-05c）
- 审查原文：`docs/review-v3-deep3-2026-12-06.md`（随本次一并提交）
- 范围：审查路线图全部项，含 P2（H1、H2、M1、M2、M3、M4、L1、L2、L3、L4、P0-4、P2-5）
- 不打新包、不交付（用户只说“修好再叫我”；打包另等用户开口）

## 逐项

### H1 pack -o 跟随符号链接（P0）
- 改动（`src/main.c`）：pack 输出改走父目录内 mkstemp 临时文件 + 写完校验后 rename；rename 前后各做一次 lstat 目标检查，符号链接一律拒绝（不提供 `--force` 覆盖 symlink 的路径，usage 与报错中已文档化）；输出父目录做与 scan 输出目录同口径的信任检查（真目录、非 symlink、属主为当前用户、非组/他人可写）。
- 回归测试：新测试组 `selftest_fix20261206d_pack.c`，127 个 CHECK（原生跑 65 + 跳过 2 个 APE-only，APE 全量 127）。
- 动态复现（集成副本，`dyn-repro.sh`，17 项全过）：旧 APE（ac22440 预编译）`pack conf/good.conf -o out.com`（`out.com -> victim.txt`）exit 0，victim 被覆盖（漏洞复现）；新 APE 同场景 exit 1，victim 内容不变、链接仍在，报错明确写“符号链接”；父目录为 symlink 时拒绝；正常 pack 成功且产物可执行。
- 注意：原生 `./ccs-audit` 本来就不能 pack（需 cosmocc APE 产物内嵌 /zip 配置），H1/M1 的完整 pack 复现一律用 APE 产物做。

### H2 malformed JSON 越界读（P0）
- 改动（`src/vendor/linux/checks_v1.c`，`json_upsert_in_object`）：先判 `strchr(s,'{')` 为空再算 index（按审查给出的修复代码）；同函数另一处同类计算（约 5514 行）一并修复。审计还发现并顺手修了 2 处同类问题：`SIZE_MAX` memchr 越界（`json_match_brace` 返回 −1 未判即转 `size_t`）、`json_find_key_value` 不跳字符串字面量（键名出现在字符串值里会被误认为真键）；另修 `json_upsert_in_object` 的 ownership 混淆（正常合并路径 double-free，统一约定 upsert 永不释放入参）；`json_match_brace` 入口与 `json_skip_string` 加 NULL guard。
- 回归测试：新测试组 `selftest_fix20261206d_json.c`，77 个断言，覆盖无 `{`、未闭合字符串、嵌套损坏、键名在字符串值里；走真实触发路径（`/etc/firefox[/-esr]/policies/policies.json` 缺 PopupBlocking 时的调用）。
- ASan+UBSan 下全量 selftest 干净（见“验证”）；负向对照：同一测试组在原代码上于 UBSan 下在原 5443 行 abort（null-pointer load in `s[open]`）。
- 残余（B 注，未修，超出范围）：`json_str_after` 的 `if (L >= bufsz) L = bufsz - 1;` 在 `bufsz==0` 时下溢；调用方均传 32/512，未触发。协调员另补了 `json_str_after` 的 bufsz==0 入口 guard。

### M3 真实 Windows 验证（P0-3）——本机做不了，未硬做
- 新建 `docs/release-checklist.md`：28 项 + 1 个 release blocker RB-1（M7 真镜像验收：Windows 11/Server + CP19 TR2 Debian 12 + 官方 Answer Key）。
- 全树措辞审计：**没有任何地方把 Windows fix/undo 表述成已验证能力**；3 处最容易误读的点已列出并给出建议改法（W1 `design-v1.md:439`、W2 `design-v1.md:414-416`、W3 §9 验收表），设计文档正文未改。
- M7 仍阻塞：无虚拟化、无 CP19 TR2 镜像、无官方 Answer Key。

### P0-4 明确事务边界（措辞）
- “事务”文案全树改为准确的“文件级快照 + 部分服务逆向恢复”：main.c help 与 Windows guard 提示、ui.c fix 提示、`[%s] 修复失败，已回滚本项`（×2）→`已按文件级快照还原本项`、`事务快照目录创建失败`→`文件级快照目录创建失败`、`事务创建失败`→`本项快照创建失败`；txn.c/txn.h 日志与头注释；engine 注释（posix.c ×9、windows.c ×3、engine.h ×1）；活文档 `docs/verb-semantics.md` 全文改写（加命名说明：“还原”= 文件级快照还原 + 部分服务逆向恢复；“事务”不再承诺完整回滚）、`docs/design-v1.md` 语义句 + §3 澄清注（组件名“事务引擎”作为模块名保留）。
- 未改：带日期的历史报告、测试内部注释、既定的“（不可回滚）”dry-run 标记。grep 核实：无测试断言依赖被改的用户文案。

### M1 pack 缺关键嵌入件 fail-closed（P1）
- 改动（`src/main.c`）：默认缺 `fix_tier_defaults.conf` 或 `profiles/generic.conf` 即拒绝 bake（非零退出）；新增显式 `--allow-incomplete-artifact` 才允许产出不完整 artifact；`pack --validate-only` 对缺失关键嵌入件返回非零并在输出中标为 `INCOMPLETE`；P1-1 allowlist 检查先于缺件检查跑。
- 回归测试：pack 测试组覆盖三种情况（全缺、只缺 generic、件齐全）+ validate-only 两种；动态复现 17 项中的 M1 六项全过（缺件拒绝、validate-only 非零 + INCOMPLETE、flag 放行、只缺 generic 拒绝、件齐全成功、validate-only 件齐全为 0）。
- 集成注记：`tests/selftest_m6_bake.c` 的 D 组 fixture 缺 generic.conf，M1 会打破 8 个原生 + 37 个 APE 项；已按 A 提供的 snippet 给 `test_pack_validate_only()` 补 wfile。

### M2 递归删除/递归权限修改确认门（P1）
- 改动（`src/core/txn.c`、`src/core/txn.h`、`src/config.c`、`src/core/schema.c`、`src/vendor/linux/checks_v1.c`）：所有删除优先强制 quarantine；`quarantine_enabled=false` 时递归删除须同时满足 `[core] allow_recursive_delete=true`（默认 false）**且** CLI `--confirm-recursive-delete`，否则拒绝（return −2，文件级快照还原本项）；`rm -rf`（web root 与 sshd 两处）与 `chown -R`、两处 `find … -exec chmod`、`userdel -r` 均经统一门（`txn.c` `exec_chain`，全部 argv 步骤的唯一执行入口）；双重确认后执行前做受限目录树快照：上限 **512 文件 / 32 MiB / 深度 32**，超限或遍历失败则整项拒绝；只登记常规文件与 symlink 本身，不跟随 symlink、不跨挂载，跳过设备/管道/socket；`restore_entry` 补了父目录 `mkdir_p`（删目录后还原其下文件不再失败）。
- 默认 baked artifact（destructive=false、quarantine_enabled=true、auto_fix_authorized=false）下行为不变（quarantine 开时删除本就走隔离，不拦截）。
- 回归测试：新测试组 `selftest_fix20261206d_txn.c`，111 个断言；动态验证（F 在其副本）：quarantine 关 + 无确认时拒绝且目标完好；双重确认后放行；超限（513 文件、2×17 MiB）拒绝；删后失败能从快照还原因子文件（含子目录与 0600 文件）。
- 残余：还原后的目录重建为 0755（原目录 mode/owner 不还原）；quarantine 关时超限 web root 即使双重确认也无法修权限（正确路径是重新打开 quarantine）；`userdel -r` 无真实删账号 e2e 测试（触真实账号）；`cmd_static` 形式在门外（零调用点）；Windows/MinGW 构建未验证；`txn_queue_run_static`/`validate_static` 零调用点，不走 `exec_chain`（已注释说明）。

### L2 CI 供应链加固（P1）
- 改动（`.github/workflows/ci.yml`）：顶层加 `permissions: contents: read`；4 处 `uses` 全部 pin 到 40 位 commit SHA：`actions/checkout` → `11d5960a326750d5838078e36cf38b85af677262`（v4.4.0，`v4` 标签所指提交，已多源核实）、`msys2/setup-msys2` → `3c51bf698df1e37b2261f53cb67797b97761185c`（v2.34.0，已核实）。
- YAML 语法校验通过；**未在 GitHub Actions 上跑过**（已记录）。

### L3 签名/attestation 与校验根（P1）
- `tools/cosmocc/VERSION` 补下载时间、下载者、独立复核记录字段——只写真相，不编造：`downloaded_at: 2026-12-02（具体时刻未知）`、`downloaded_by: 未知`、`independent_verification: 无（未做独立复核）`。
- manifest 新增 `ci_run_id` 字段（CI 取真实 run id，本地构建填 `local`）。
- 新建 `docs/release-signing.md`：release 步骤（cosign 首选 + GPG + GitHub artifact attestation 的具体操作），明确标注“本次本地构建未签名”；未生成任何假密钥或假签名。

### P1-5 Linux 容器内可重复构建与 selftest 证明
- 新增 `Containerfile`（podman 原生命名，`docker build -f` 同样可用）、`.dockerignore`、`tool/repro-container.sh`、`docs/container-build.md`。
- **容器执行未在本机跑通**：docker/podman/nerdctl/buildah 全部不存在、无 socket（与上轮审查说的“Docker 连接卡住”不同：这里是运行时根本不存在）；`tool/repro-container.sh` 诚实地 exit 2 并说明需在装有 docker/podman 的机器上重跑（已实测 rc=2）。

### M4 selftest 拆分（P2）
- 改动：新增 `selftest-runtime`（只跑运行时组，不依赖源码树，可在 artifact 内运行）与 `selftest-source`（只跑源码组，依赖完整源码树）；普通 `selftest` 保持全量不变。15 个源码组（m1_templates、m1_profile、m1_fixtier、m1_cli、m3_debian、m3s_server、m3s_roles、m4_win_a、m5_win_b、m6_bake、fix20251205_crit1、fix20251205b_profile、fix20251205b_header、fix20251205c_schema、win11_e），其余为运行时组。
- 源码组门禁 `ccs_source_gate()`：原生构建 + CWD 源码树 4 个标记齐全（`configs/cp-debian-baked.conf`、`configs/fix_tier_defaults.conf`、`configs/profiles/`、`configs/profiles/generic.conf`）+ 未 baked，否则整组 SKIP-GROUP 并说明原因（`no source tree` / `baked artifact` / `APE build`）；非支持平台（mode 2）开头直接输出“平台不支持，selftest 不适用”并返回 0，不再跑硬编码 Linux 断言。
- 验收（隔离空目录，原生 / 普通 APE / baked APE 各一份，`selftest` + `selftest-runtime`）：全部 exit 0、0 FAIL、15 行 SKIP-GROUP。修复前基线：baked 在 Linux 隔离目录 646 FAIL（审查者在 macOS mode 2 下看到 112 FAIL），原生/普通 APE 在 `b_profile` 处崩溃 exit 139。
- 关键发现（C，APE 门禁）：APE 构建中源码组被整组跳过，因为 APE 移除了 `./configs/profiles` 的 CWD 回落（Critical-1 信任边界），所以即使在树内，`.com` 也无法像源码测试期望的那样加载出厂模板（m4_win_a/m5_win_b 22/26 FAIL、m6_bake 27 FAIL、b_profile 在 `strcmp(NULL)` 崩溃）。门禁掩盖了这一点，但未修复底层测试期望与 APE 行为的错位。
- 残余（C 注，未修，测试代码 bug）：`tests/selftest_fix20251205b_profile.c` 的 `test_shipped_templates_auto_select` 在 CHECK 后仍对可能为 NULL 的 `profile_selected_name()` 做 `strcmp`，会崩溃；现被门禁掩盖，未来任何无模板跑该组的改动都会重新暴露。协调员已补 NULL guard（先取 `sel` 一次，`CHECK(sel && strcmp(sel, "generic") != 0)`，失败仍计分、不崩溃）。

### M4 SKIP 汇总修正（P2）
- 改动：总汇总行改为 `g_skip + Σ *_selftest_skips()`（约 30 个子组文件各加一行 accessor）；兼容性整组 SKIP 计 1。
- 验证：全量 selftest 总行 SKIP 与各子组 SKIP 之和一致（本次实测总行 SKIP 6 = ape_pack 1 + artifact_probes 3 + pack 2，dist 缺失时；dist 齐全时总行 SKIP 2）。

### L1 macOS fail-fast 时机（P2）
- 改动（`Makefile`）：Darwin 检查前移到解析阶段（`_NATIVE_GOALS` + `$(error)`，目标含 all/gcc/selftest/cp-artifact 且 `uname -s` 为 Darwin 时在解析期即错）；旧检查保留作 fallback。
- 逻辑验证：`make gcc UNAME_S=Darwin` 解析期 exit 2、零编译。**未在 macOS 真机验证**（已标注）。

### L4 git bundle / 溯源（P2）
- 新增 `tool/make-source-bundle.sh`（bundle 生成 + 校验 + HEAD 与 manifest source_commit 对照），D 在其副本端到端验证过（bundle 1.4M；bundle HEAD = 本地 HEAD = manifest source_commit = ac22440…）。本次提交后在主树重跑一次（见“验证”）。
- manifest 已有字段（source_commit/source_dirty/source_tree_sha256）与 bundle 对应；本次不打新包。

### P2-5 forensics 全局时间预算
- 改动（`src/core/forensics.c/h`）：默认预算 **120 s**；优先级 CLI `--time-budget <秒>`（允许小数，0=不限）> 环境变量 `CCS_AUDIT_FORENSICS_TIME_BUDGET` > 默认 120 s；0/负数=不限；非法 env 静默回落默认；单调时钟（Linux CLOCK_MONOTONIC / Windows GetTickCount64）；截止时间钳制到 now+100y；检查点在 `fr_walk_rec` 每子目录项 + 每 64 个 dirent；覆盖全部 walk 收集器（timeline、cluster、find-media、search），故 report + chains + antiforensics 均受控；超时是干净停止而非错误，每节 + 报告摘要均有明确提示。
- 回归测试：新测试组 `selftest_fix20261206d_forensics_budget.c`，62 个断言（7 个测试函数：15+6+6+4+4+17+10）；动态验证：6000 个空文件 + 0.001 s 预算时干净停止并提示，120 s 时跑完 6000 个。
- 残余：guesser 直接调 `forensics_run_timeline*` 时绕过预算（超出范围）。

## 验证（集成副本 + 主树，两边都跑过）

### 构建
- 主树 `make clean && make gcc`：rc=0，**0 警告/错误**（`grep -ci "warning|error"` = 0）。
- ASan+UBSan 构建（集成副本，CI sanitizers 口径 `-fsanitize=address,undefined`，`ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`）：rc=0；6 条 warning 均为 -O1 下既有（3 条系统头 stdio2.h + 3 条 forensics.c format-truncation，基线树上同样存在，非本次引入）。

### selftest（主树，umask 022）
- `make selftest`：exit 0，**FAIL 0**，总行 SKIP 6（dist 被 make clean 删掉时；dist 齐全时 SKIP 2）。
- 计数口径（分开报，不混合加总）：
  - 断言行口径：`^PASS ` 行 **8452**，`^FAIL ` 行 **0**。
  - summary 口径：各组汇总行加总 **PASS 6498、FAIL 0、SKIP 6**（含 3 个非标准格式组 m2_cp19/m2_depth/m3_debian 共 681，以及无汇总行的 forensics_budget 组按函数 PASS 行计 62）。
  - 新组：pack 65 PASS / 0 FAIL / 2 SKIP（原生；APE 全量 127 CHECKs）、json 77/77 PASS、txn 111 PASS / 0 FAIL / 0 SKIP、forensics_budget 62 PASS（无组汇总行，按函数计）。新增 CHECK 总数 377（APE 口径）/ 315（原生实跑口径）。
  - 注：high2 组断言数随并发浮动（历史区间 264–560），故行总数在不同次运行间有 ± 百行级浮动，属已知现象，不视为缺测试。
- `selftest-runtime`：rc=0，FAIL 0，SKIP 2，新组齐全。`selftest-source`：rc=0，FAIL 0，总行 SKIP 0，35 行 SKIP-GROUP。
- ASan+UBSan 全量 selftest：exit 0，FAIL 0，SKIP 6，**0 sanitizer 报错**（日志中无 AddressSanitizer/runtime error；7 处 "ERROR" 命中均为测试函数名 `test_validation_errors`/`test_single_errors_rejected`）。

### 动态复现（集成副本 `dyn-repro.sh`，umask 022）
- **17/17 PASS**：H1 旧 APE 复现漏洞 / 新 APE 拒绝 symlink 且 victim 完好 / 拒绝信息提符号链接 / 父目录 symlink 拒绝 / 正常 pack 成功；M1 缺件拒绝 / validate-only 非零 + INCOMPLETE / `--allow-incomplete-artifact` 放行 / 只缺 generic 拒绝 / 件齐全成功 / validate-only 件齐全为 0；M4 隔离空目录原生、普通 APE、baked APE 的 `selftest` 与 `selftest-runtime` 各 0 FAIL。
- M2 动态验证见 M2 一节（F 在其副本完成）；H2 动态验证见 H2 一节（ASan 套件 + 负向对照）。

### 小项检查
- L1：`make gcc UNAME_S=Darwin` 解析期 exit 2、零编译（集成副本）。
- L2：ci.yml YAML 语法校验通过；两 SHA 已独立核实（见 L2 一节）。
- P1-5：`tool/repro-container.sh` exit 2，诚实报告无容器运行时。
- `make cp-artifact`：rc=0，产物 sha256 与 manifest `artifact_sha256` 一致；manifest `ci_run_id: "local"`，`source_dirty: dirty`（提交前预期，提交后重打见下）。

## 残余与未验证项

1. **Windows 真机验证仍阻塞**（M7）：无虚拟化、无 CP19 TR2 镜像、无官方 Answer Key；`docs/release-checklist.md` 的 RB-1 为 release blocker。Windows 方向全部标注“未验证”，未声称任何真机行为。
2. **macOS 真机未验证**（L1 只做逻辑验证）；**GitHub Actions 全流程未跑过**；**容器执行未在本机跑通**。
3. **APE 完整 selftest 在本机跑不完**：基线即有 segfault（`test_shipped_templates_auto_select:432`）与 82 个既有 APE FAIL（与本次无关）；C 的 APE 门禁使树内 `./ccs-audit.com selftest` 为 0 FAIL（SKIP 15），但这不等于 APE 全量自检通过——不把 APE selftest 当交付门禁。
4. **umask 0007 下 selftest segfault（既有缺陷，非本次引入）**：根因已定位——umask 0007 使 `wfile` 建出的 `custom-checks.txt` 为 0660，custom 信任检查拒绝加载，随后 `registry_find("cust_banner")` 返回 NULL，`tests/selftest.c:1896` 解引用。基线 ac22440 同样复现（exit 139）；`(umask 022 && ./ccs-audit selftest)` exit 0。Makefile 的 `selftest` 目标本身已设 umask 022。
5. 并行跑时全局 instance lock（`/run/ccs-audit/instance.lock`）偶发 flake（`test_instance_lock` 2 FAIL），ASan 跑时须等机器安静，出现即重跑一次。
6. M2 残余见 M2 一节（目录 mode 不还原、超限 web root 须重开 quarantine、`userdel -r` 无真实 e2e、Windows 未验证）。
7. forensics 预算 guesser 绕过；H2 `json_str_after` bufsz==0 下溢已加 guard；b_profile NULL guard 已加（见 H2/M4）。
8. 本次只修代码与文档，**未打新 tarball**；`~/workspace/ccs-kit-v3.tar.gz` 与备份包未动。

## 变更规模

- 54 个文件改动，+1348/−208；新增 12 个文件（4 个测试文件、Containerfile、.dockerignore、`docs/container-build.md`、`docs/release-checklist.md`、`docs/release-signing.md`、`docs/selftest-split-m4.md`、`tool/make-source-bundle.sh`、`tool/repro-container.sh`）+ 审查文件本身。
- 六路并行工人（pack、json、selftest、infra、forensics、txn）各在独立副本完成，协调员在集成副本 `~/workspace/v3-fix-d-integrate/` 合并验证后镜像到主树，两树除协调员的验证脚本外逐字节一致。
