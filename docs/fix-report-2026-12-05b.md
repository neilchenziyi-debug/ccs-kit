# 独立复审新发现修复报告（2026-12-05b）

复审报告：`docs/review-v3-verify-2026-12-05.md`（原件 `~/workspace/user/files/review-v3-verify-2026-12-05.md`）。该复审确认前 6 项修复（`docs/fix-report-2026-12-05.md`）全部真实有效；本轮只修复审新发现的 2 项新问题 + 5 项次要问题，前 6 项修复未动。
工作树：`~/workspace/ccs-kit-v3/ccs-kit/`，直接在树上改，无整树覆盖。
基线（修复前，已交付 `~/workspace/ccs-kit-v3.tar.gz`，10,852,975B，md5 a7b773dfe4305ac7f496b2f932f743c0）：`make gcc` 零警告，`make selftest` 7887 PASS / 0 FAIL（umask 022；high2 组断言数逐轮浮动）。

结论先行：新发现 2 项 + 次要 5 项全部修完。终态 `make gcc` 零警告，`make selftest` **0 FAIL**（新增 5 组共 265 个断言：profile 56、term 71、minor12 21、minor345 83、header 34；本轮实测 PASS 行 8078，high2 组本轮 338、逐轮浮动），ASan+UBSan、fanalyzer、cp-artifact 与三组对抗性动态测试结果见“验证”一节；新发现 1 与新发现 2 的负向对照均已做（新测试能抓住旧行为）。

## 本轮改动

| 项 | 状态 | 改动文件 |
|---|---|---|
| 新发现 1（高）：终端转义注入面广泛存在 | 已修 | `src/util.h`、`src/util.c`（新增统一出口）、`src/core/forensics.c`、`src/core/guesser.c`、`src/ops.c`、`src/report.c`、`tests/selftest_fix20251205b_term.c`（新建） |
| 新发现 2（中）：恶意 profile 自动选择绕过 baked 画像层 | 已修（(a)(b)(c)(d) 全做） | (a)(c)(d)：`src/core/profile.c`、`src/core/profile.h`、`src/core/schema.c`、`configs/cp-debian-baked.conf`、`tests/selftest_fix20251205b_profile.c`（新建）；(b)：`src/core/profile.c`、`src/core/profile.h`、`src/main.c`、`src/report.c`、`tests/selftest_fix20251205b_header.c`（新建） |
| 次要 1：pipe 失败 fd 泄漏 | 已修 | `src/engine/posix.c`、`tests/selftest_fix20251205b_minor12.c`（新建） |
| 次要 2：配置路径无 S_ISREG 检查 | 已修 | `src/config.c`、`tests/selftest_fix20251205b_minor12.c`（同上） |
| 次要 3：sed 快照启发式不精确 | 已修 | `src/core/txn.c`、`tests/selftest_fix20251205b_minor345.c`（新建） |
| 次要 4：userdel -r 修复面风险 | 已修 | `src/core/txn.c`、同上测试文件 |
| 次要 5：清理口径 | 已修 | `tests/cli-smoke.sh`、`Makefile`（cp-artifact smoke trap）、`tests/selftest_fix20251205_crit1.c`（仅注释） |
| 其它接线 | — | `tests/selftest.c`（5 组 runner 声明+调用）、`Makefile`（M1_TEST_SRC 加 5 个测试文件；cp-artifact [3/4] smoke 加 `allowed_profiles` 钉值核对一行） |

## 新发现 1 修复细节：终端转义注入已收敛到统一出口

`sanitize_terminal()` 此前全树只在 `src/ui.c:51`（ui_print_findings）一处调用；forensics、guesser、ops、report 全部裸打印攻击者可控数据（文件名、utmp、gecos 等），复审已用含 ANSI 转义的文件名动态实证 `forensics timeline` 原样吐到终端。

- 新增统一出口（`src/util.h`/`src/util.c`）：`vfprintf_term` / `fprintf_term` / `fputs_term`——先格式化、再过 `sanitize_terminal` 剥离 ANSI/控制字符、最后写出。
- `src/core/forensics.c` 全部 275 处 `fprintf` + 6 处命令输出直通 `fputs`、`src/core/guesser.c` 18 处 `fprintf` + JSON `fputs`、`src/ops.c` 全部 `printf`/`fprintf`/`fputs`、`src/report.c` 全部 17 处 `fprintf` 全部改走该出口；转换后四文件内裸 `fprintf(`/`printf(`/`puts(` 经 grep 验证为 0。
- `src/ui.c` 的 `mask_secrets` → `sanitize_terminal` 组合顺序（先脱敏后净化）与自有 ANSI 颜色码原样保留，未动。
- 文件格式转义：JSON（`report_print_json`、`fr_json_escape`、`gr_json_escape`）本来就把 `<0x20` 转义为 `\u00XX`（测试断言 JSON 含 `\u001b` 且无原始 ESC 字节）；TXT 报告经 `fprintf_term` 剥离 ESC/控制字符；HTML 报告写入器树内不存在（grep 仅命中 `checks_v1.c` 里的测试夹具 HTML 串），无物可转义。
- 残余：`main.c` 的 stdout/stderr 打印点未纳入本次范围（多为算子可控的配置值与注册表 id/name，恶意配置值如 `output_dir` 理论上可经个别报错行到达终端），如需全覆盖可作后续分片；`ops who` 无注入夹具（utmp 无法进程内伪造，只做了真实输出无 ESC 的烟雾断言；who 与 ff/recent/user 共用同一出口，注入语义由单元测试与 user 端到端测试覆盖）；user 夹具直接写 `/etc/passwd`（测后按原文写回还原，三次运行均验证无残留；若测试进程中途被杀可能残留一行，已在测试文件头注释说明）；`fr_copy_tmp` 用 `fwrite` 直拷 tmpfile 到报告文件（内容在生产时已全部经 `fprintf_term` 净化，代码核查，未另立专测）；show-config 本身仍用裸 `fprintf`（含 ESC 的画像名会在其中原样打印，属既有行为），不在本次范围——新发现 2 (b) 的头部已走 sanitize 路径。

## 新发现 2 修复细节：画像层自动选择已关死并可见

复审实证：无 detect 条件的恶意 profile 永远命中自动选择，`effective_disabled_checks` 可禁 users/admins/firewall/sshd，而 baked 只钉 `[core] disabled_checks`；且 scan/report 完全不显示当前 profile，替换无感。

- **(a) baked + `CCS_AUDIT_PROFILES_DIR` 改 fail-closed 拒绝**：`profile_load_all()` 入口，`profile_baked_env_conflict()`（env 非空且 `/zip/ccs-audit.conf` 存在）为真即返回 -1，stderr 明确报错原因 + `unset` / 改用显式 `--profile` / `--config` 的出路。决策：拒绝，不是警告——baked 的意义就是自包含；env 是持久的隐性环境状态（可藏在共享 playbook、wrapper、CI、被污染的 shell 配置里），与每次调用的显式 `--config` 有本质区别；警告会放行一次静默画像替换，与 baked 信任模型相悖。显式 `--profile` 亦不豁免（模板层先加载，恶意父画像可经 inherits 混入）。
- **(c) 无 detect 的 template 来源 profile 排除出自动选择**：新增 `profile_auto_select_eligible()`：`generic` 之外，无 detect 条件（展开后 `n_detect==0 && n_detect_any==0`）且来源为 `CFG_SRC_BUILTIN_TEMPLATE` 的 profile 排除出自动选择，只能显式 `--profile` 选中；show-config 对这类候选印 `matched=n/a (not a detect candidate: no detect conditions, template source -- explicit --profile only)`。
- **(d) 画像层白名单钉值**：新增 `profile_active_allowlist()` + `configs/cp-debian-baked.conf` 钉值 `allowed_profiles = cp-debian debian12 general-linux generic`（`[core]` 钉值由 9 个变 10 个）。只认 baked 或显式 `--config` 来源的 `[core] allowed_profiles`，模板/ambient 来源一律忽略，空值/缺省 = 不限制；自动选择只留白名单内候选，显式 `--profile` 不受限，滤空后回落 generic；show-config 打印 `allowed_profiles (pin, source: baked): …` 一行。schema 用 `K_LIST`（自由列表）而非 `KLI`（`KLI` 会按已知 check id 校验每个 token，会误杀画像名）。cp-artifact [3/4] smoke 加了一行 `allowed_profiles` 钉值核对。
- **(b) scan/report 头部始终显示 selected_profile 及其来源**：新增 `profile_print_selected_header()`（只读 `g_selected`/`g_explicit`，不另起选择逻辑），输出 `selected_profile: <名> (source: <来源>, explicit: yes/no)`，未选中时为 `(none)` / `-`，经 `fprintf_term` 输出（画像名来自配置文件，须过 sanitize）。`cmd_scan` 在 `load_config_or_die` 后调用一次（scan stdout 头部；`--json` 时走 stderr，保 stdout 为单一 JSON 数组；`--quiet` 亦不抑制）；`report_write_text` 在标题行后调用一次（文本报告文件第二行）。格式口径与 show-config 一致（来源 = 画像定义层，explicit = 选择方式，两者正交——如 baked artifact 上 `--profile general-linux` 显示 `(source: builtin-template, explicit: yes)`，因 general-linux 经 `/zip/profiles/` 父模板回落进入）。JSON 报告 stdout 不加头部行（v2 冻结契约：stdout 是单一 JSON 数组，元素仅 `{id,sev,msg}`，diff-scan 直接解析；JSON 模式的头部由 `cmd_scan` 打到 stderr，与 `--show-config` 同一做法）。
- **残余**：(c) 只挡无 detect 画像；继承真实底座、有 detect 的恶意画像仍能以更长链赢过底座（测试 C1 实证），baked 形态由 (a)+(d) 兜底，非 baked 形态只有操作员经显式 `--config` 设白名单才兜底；(c) 看展开后来源（链上最高层），模板子画像继承 baked 无 detect 父画像时会逃逸（出厂集里无此种父画像，baked 形态另有 (d) 兜底）；(d) 白名单不约束显式 `--profile`（有意设计，逃生口，show-config 会标注 `selected_explicit`）；(a) 只守 `profile_load_all` 路径，`pack` 时的 `pack_find_profile_file` 另读 env，那是打包期操作员动作，不属运行时信任边界，未动；fix/auto 子命令的 stdout 未加头部（超出本项范围），但它们落盘的 txt 报告经 `report_write_text` 同样带头部行；baked 来源进程内不可覆盖（原生构建无 `/zip`，且绝不在宿主伪造 `/zip`），`cfg_source_name()` 的 baked 映射已由 (a) 组 C6 与 cp-artifact smoke 锁定。

### Windows discrepancy 核实（复审称 High-1“Windows 侧用安全描述符，fail-closed”）

核实结论：**我方修复报告正确，复审表述有误导**。复审描述对应的是早已存在的 High-4 等价实现：`src/config.c` 约 583–680 行 `#else /* _WIN32 */` 分支的 `cfg_privileged_file_trust_ok`（`GetNamedSecurityInfoA` 取安全描述符，属主须 SYSTEM/Administrators，三宽组无写权限，API 失败即不信任），注释原文就是“Windows 口径（高-4 的等价实现）”。High-1 本身（stat→fopen TOCTOU 改同一 fd 校验+读取）Windows 侧确实未修：`src/config.c` 约 405–412 行 `cfg_parse_file_mode` Windows 分支注释原文是“Windows 侧暂无 fd 级原语：沿用路径式校验 + fopen，与旧行为一致；reparse point/TOCTOU 缺口仍在，待 Windows 侧修复”。即描述符“检查”存在且 fail-closed，但“检查后按路径再打开”的 TOCTOU 仍在，且无 reparse point 检查。修复报告“`src/engine/windows.c` 没有任何信任检查”也属实（`windows.c` 仅 97 行一个 `SECURITY_ATTRIBUTES`，信任代码在 `src/config.c`，不在该文件）。两处说法讲的是不同东西，不矛盾；**不要声称 High-1 Windows 已修，仍列为已知限制**。

## 次要问题修复细节

1. **pipe 失败 fd 泄漏**（`src/engine/posix.c` run_argv）：新增 `close_pipe_pair()` helper，`pipe()` 短路失败与 `fork()` 失败两条返回路径都关闭 4 对 pipe 中已打开的全部 fd（fork 失败是同一泄漏的同类路径，顺带同法清理，测试只覆盖 pipe 路径）。
2. **配置路径无 S_ISREG 检查**（`src/config.c`）：`cfg_parse_file_mode` 非信任分支（显式/模板/baked）open 后在同一 fd 上 `fstat` 校验 `S_ISREG`，非普通文件打印拒绝并拒绝加载——复用 High-1 的同 fd 判定口径，未另起 `stat()` 检查；`src/custom.c` 未改（`custom_open_checked` 已走 `cfg_open_nofollow` + `cfg_privileged_fd_trust_ok`，同一 fd 上已有 `S_ISREG` 判定）。有意行为变化：`--config` 指向 `/dev/stdin` 等非普通文件现在会被拒绝加载（fail-closed），此前会当作（空）配置读入。Windows 分支仍是路径式校验 + `fopen`，无 fd 级 `S_ISREG` 检查，与 High-1 的 Windows 侧状态一致，本机无 MinGW 可验证。
3. **sed 快照启发式**（`src/core/txn.c`）：新增 `sed_file_operands()`，按 sed 选项语义精确切分 `-i` 改写的文件（`-e` 表达式、`-f` 脚本、首个脚本参数不再被当文件登记）。比报告说的更严重：旧启发式下 `sed -i -e '表达式' 文件` 的表达式是相对路径，`txn_path_safe` 拒绝后整步被拒——该形态实际不可用；目前 vendor 代码里没有真实 `sed` 步骤在排队，是潜伏缺陷，无线上影响。
4. **userdel -r 修复面**（`src/core/txn.c`）：新增 `txn_home_dir_under_root()` + `txn_account_delete_guard()`，`exec_chain` 执行 `userdel -r`/`pw userdel -r` 前校验家目录，不合规返回 `-2` 拒绝并回滚本项。触发范围只限带 `-r`/`--remove` 的 `userdel` 与 `pw userdel -n … -r`（含 `-rf` 簇、绝对路径形态）；无 `-r` 的 `userdel -f`（checks_v1 用）不删家目录，不拦截。家目录来源是与检查层同一 RP 前缀的目标 passwd（`ccs_audit_root()` + `/etc/passwd`，逐行 `ccs_split_colon` 恰好 7 段才采信），不用 `getpwnam`（那会读宿主 NSS，与检查层看到的靶机 passwd 不一致）。校验：字面须在 `/home/` 之下且非 `/home` 本身、不得含 `.`/`..`/空分量；存在时须为目录、非符号链接，且 `realpath` 后仍在 `/home/` 之下；不存在时只做字面校验；查不到用户/读不到 passwd/带 `-R/--root/-P/--prefix` 一律 fail-closed 拒绝。账户修复逻辑本身未动（checks.c/checks_v1.c/bsd checks.c 零改动），只在事务层 `exec_chain` 加了一道执行前守卫。残余：校验与执行之间的 TOCTOU 仍在（已写进代码注释）；未做 uid 校验（如系统用户伪造出 `/home/` 下家目录）；`usermod -d` 改家目录指向不在本次范围。
5. **清理口径**：本机核查（多次确认）`/tmp` 下无 `ccs-cwdtest2-injected-out2`、无 `evil-debs`——复审报告说的残留确为第一份审查在其 Mac 上的复现残留，本机不存在；新测试 C 组把这两处不存在锁成回归断言。`tests/cli-smoke.sh`：`mktemp -d` 唯一目录 + `trap 'rm -rf "$T"' EXIT`，INT/TERM 的 trap 另带 `exit 130/143`（实测中途 SIGTERM：旧写法下 dash 会等前台 scan 子命令跑完才执行 trap 且跑完继续执行，正是 INT/TERM trap 必须带 exit 的原因）；`Makefile` cp-artifact [3/4] smoke：`mktemp -d /tmp/ccs-smoke-XXXXXX` + 同款 trap。既有 C 测试（m6_bake/crit1/high1/high2）本身已是唯一 mkdtemp + 末尾 `rm_rf`，未动它们，只把 crit1 文末手工 smoke 步骤的注释补上了 trap 写法。

## 新增测试

5 个新测试文件，共 **265 个新断言**：profile 56、term 71、minor12 21、minor345 83、header 34。

- profile：A 组 (c) 4 级无 detect 恶意链自动选择不选中、只留底座、显式 `--profile` 仍选中且禁用如实生效、show-config 明示未参选、无底座时回落 generic；B 组 (a) 谓语无 baked 时恒 0、无 baked 时 env 仍正常加载；C 组 (d) 有 detect 恶意画像无白名单时获胜（(c) 残余缺口，如实记录）、显式白名单滤出它、显式 `--profile` 不受限、空白名单不限、模板层同名键被忽略、baked 模拟来源确为 baked、baked 文件过 schema 且含钉值行；D 组出厂模板自动选择不受影响（除 generic 外全部展开后有 detect）。
- term：A 组统一出口单元（CSI/OSC/BEL/ST/DCS/裸 ESC/DEL/其他控制字符剥离，合法文本与 `\n \t` 保留）；B 组 forensics timeline/find-media/startup（含转义的文件名与 crontab 命令夹具）；C 组 guesser `recent_modified_file` 候选；D 组 ops ff/recent（dup2 捕获 stdout）、user、who（烟雾断言）；E 组 report txt（`password=***` 且无 ESC）与 JSON（`\u001b`）。
- minor12：A 组显式/模板路径拒绝 `/dev/null`（×2 来源）、目录、FIFO，阳性对照普通文件两路可加载且拒绝不污染 store；A2 组 `/dev/zero` 在 fork 子进程 + RLIMIT_AS 1 GiB + alarm 15s 保护下测拒绝；B 组 `custom_load_file("/dev/null")` 拒绝 + 好文件对照；C 组 pipe 泄漏：子进程关 >2 的 fd、RLIMIT_NOFILE=6（第 2 个 pipe 恰好失败，复审原文场景），事后 fd 数须仍为 3。Cosmopolitan 头文件无 `mkfifo` 声明，APE 编译报错，照 high1 的现成做法把 FIFO 两断言包在 `#ifndef __COSMOPOLITAN__` 里、APE 下记 2 个 SKIP（原生自检仍跑这 2 项）。
- minor345：A 组 sed（10 例真实 txn 提交）；B 组家目录校验（纯函数 + 守卫直调 + 端到端拦截）；C 组清理口径（本机两处残留不存在锁成断言 + 唯一沙箱清理）。
- header：A 模板自动选择 `base-linux (source: builtin-template, explicit: no)`（逐字相等）；B 显式 `--profile zz-evil`（`explicit: yes`）；C 显式 `--config` 定义画像 `exp-prof (source: explicit, explicit: no)`；D 报告文件头部（紧跟标题行、只出现一次，两例）；E JSON 保持纯净；F 未选中 `(none) (source: -, explicit: no)`；G 画像名含 ANSI 转义时头部无原始 ESC 字节。

## 验证（全部 umask 022，实测）

- **`make clean && make gcc`**：exit 0，**零警告**。
- **`make selftest`**：**0 FAIL**（PASS 行 8078；新增 5 组共 265 断言全绿：profile 56、term 71、minor12 21、minor345 83、header 34；high2 组本轮 338、逐轮浮动，FAIL 恒为 0；m6_bake 组仍为 SKIP 1 既有 APE 探针跳过）。
- **负向对照**：新发现 1——把 `src/ops.c` ff_walk 一处 `fprintf_term` 临时改回裸 `printf`，新组 69 PASS / **2 FAIL**，恢复后全绿；新发现 2 (c)——回退排除逻辑，新组 47 PASS / **9 FAIL**，恢复后全绿；新发现 2 (d)——回退白名单，新组 54 PASS / **2 FAIL**，恢复后全绿；新发现 2 (b)——helper 函数体置空，新组 24 PASS / **10 FAIL**，只删 `report_write_text` 调用点则 30 PASS / **4 FAIL**（恰为 D 组），恢复后全绿；次要 1+2——`posix.c`/`config.c` 回退到基线保留新测试，新组 15 PASS / **6 FAIL**（恰为 `/dev/null`×2、目录、FIFO、`/dev/zero`、pipe 泄漏），恢复后全绿；次要 3——修复前新测试 A1/A3/A7/A8/A10 共 18 个 FAIL，修复后全绿。
- **ASan+UBSan 构建跑自检**（私有副本 `~/workspace/fix20251205b/verify/ccs-kit`，与共享树同源）：构建 exit 0；`detect_leaks=0` 全过（总计 FAIL 0，0 行 FAIL）；`detect_leaks=1`：**0 内存错误**（无 AddressSanitizer ERROR、无 UBSan runtime error），泄漏 **4912 字节 / 137 分配**（上轮 4193B/123；增量 +719B/+14 来自新测试文件的辅助分配——minor345 `setup_fake_root`、minor12 `spath`，与既有 `spath` 测试辅助泄漏同款模式；逐条核查泄漏栈，**没有任何一条的根在新产品代码**——新函数 `profile_print_selected_header`、`fprintf_term`/`vfprintf_term`、`close_pipe_pair`、`sed_file_operands`、`txn_home_dir_under_root`、`txn_account_delete_guard`、`profile_auto_select_eligible`、`profile_active_allowlist`、`profile_baked_env_conflict` 均未出现在泄漏栈里；src/ 侧栈帧只在既有泄漏点 util.c/main.c/checks.c）。
- **`gcc -fanalyzer` 构建**：exit 0，**17 条告警**（上轮基线 19 条，净 -2）：`src/engine/posix.c:347` fd 泄漏 ×4（上轮同类 ×7 在 posix.c:328——次要 1 的 pipe 关闭修复顺带消掉了 3 条）、`src/util.c:758/732` `dec` 误报 ×2（v2 已复核）、`tests/selftest.c` ×7、`tests/selftest_m3s_roles.c:878-879` ×2（M3S 已知误报）、`src/core/detect.c:402` ×1（M1 已知误报），以及新测试文件 `tests/selftest_fix20251205b_term.c:187` ×1——已复核为误报：`cap_stdout_begin` 经 `dup2` 把 tmpfile 接到 stdout，`cap_stdout_end` 里 `fclose(tf)` 会关闭该底层 fd，分析器追踪不到 dup2 后的 fd 同一性；与既有测试代码 fd 告警同类，不改测试逻辑。
- **`make cp-artifact`**：rc=0，四步全过（含新增的 `allowed_profiles` 钉值 smoke 核对）。产物 `dist/ccs-audit-cp-debian.com` **6,280,700 字节**，sha256 `52d6d50fee4cce492793330bae33a1899e140ba1475dc088336e9899521707b6`，与 `dist/manifest.json` 的 `artifact_sha256` 一致；`baked_config` 为 `configs/cp-debian-baked.conf`；manifest 的 selftest 行为 FAIL 0；内嵌 5 条目（`/zip/ccs-audit.conf`、两个父模板、`fix_tier_defaults.conf`、`ccs-audit.cp`）。
- **对抗性动态测试（全新构建的 artifact，隔离目录；脚本 `~/workspace/fix20251205b/verify/adv.sh`，结果 FAIL=0）**：(a) 含 ANSI 转义的文件名（`evil\033[31mINJECTED\033[0m.txt`）经 `forensics timeline --path` 与 `ops ff`：输出 0 行原始 ESC 字节，文件名净化后仍显示；(b1) 原生二进制 + `CCS_AUDIT_PROFILES_DIR` 指向含恶意无 detect profile（`disabled_checks=users,admins,firewall,sshd`，`fix_tier=full`）的目录：自动选择未选中它（`selected_profile: (none)`，该目录无其它画像、无 generic 底座），`effective_disabled_checks` 未禁 users；(b2) baked artifact `scan --profile cp-debian`：stdout 首行即 `selected_profile: cp-debian (source: baked, explicit: yes)`，报告文件头部同样含该行；另测 baked artifact 无 `--profile` 自动选择扫描：首行 `selected_profile: general-linux (source: builtin-template, explicit: no)`（本机 Ubuntu，debian12 的 `^12\.` 不命中，符合预期），头部可见；(c) baked + `CCS_AUDIT_PROFILES_DIR` 指向恶意目录：`show-config` rc=1 拒绝，stderr 明确说明拒绝原因与 `unset` / 显式 `--profile` / `--config` 出路。测试后已清理隔离目录，本机 `/tmp` 无 `ccs-cwdtest2-injected-out2`、`evil-debs`、`ccs-smoke-*` 残留。
- **其它**：分片验证中途服务重启两次（各分片日志改放 workspace 后重跑，无数据丢失）；profile 分片的 `make cp-artifact` 在私有副本未跑绿（其自检门禁在 `test_instance_lock` 挂 2 个 FAIL，因当时另一并行分片持有机器全局锁 `/run/ccs-audit/instance.lock`，与改动无关）——协调员已在共享树合入全部 5 组后、机器空闲时重跑完整 `make cp-artifact`，rc=0（见上）。

## 已知限制 / 待办

- 真实 Linux VM/systemd 环境跑完整 selftest、scan/fix/auto、rollback/undo；真实 Windows 11 靶机验收后再解除或保留 experimental 标记。M7 实测仍阻塞在用户提供 CP19 TR2 镜像 + 官方 Answer Key（本机无虚拟化）。
- High-1 Windows 分支仍未修（见上节 discrepancy 核实）；Medium-2 Windows 引擎 `run_process` 无上限（sbuf 256 MiB 上限仅作纵深防御）；次要 2 Windows 分支无 fd 级 `S_ISREG` 检查。
- `main.c` 的 stdout/stderr 打印点仍走裸打印（见新发现 1 残余）；show-config 本身仍用裸 `fprintf`。
- 新发现 2 (c) 残余缺口：有 detect 的恶意画像仍能以更长链赢过底座；模板子画像继承 baked 无 detect 父画像时会逃逸（见上节）。
- 次要 4 残余：家目录校验与执行之间的 TOCTOU；未做 uid 校验；`usermod -d` 不在范围。
- v2 语义保持：authorized_keys 白名单仍是完整 key blob 或 MD5 指纹；sudoers afix 链未动；复审报告 §3 的好设计均未倒退。
