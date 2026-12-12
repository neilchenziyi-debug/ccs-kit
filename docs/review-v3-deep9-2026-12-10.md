# ccs-kit v3 第九轮深度独立审查（deep9）

- 审查对象：源码树 `~/workspace/ccs-kit-v3/ccs-kit/`，HEAD `79307e4`（`docs: deep8 fix report (A1-A10 + B1-B6 all fixed, verified on merged tree)`），审查时 `git status` 干净；已交付包 `~/workspace/ccs-kit-v3.tar.gz`（9,852,402 B，md5 `127f2f34aaf67cf5be731317da94bbf1`，sha256 `6916932dc5eca6062690be46065b3f9afbe90465e908313d3c1cfae6deb3465e`，与任务给定值一致）。
- 审查日期：2026-12-10（EST）/ 2026-12-11（UTC）。审查方法：全新干净上下文，全树深挖；真实构建与运行验证为主，不只读代码。7 路并行分工：修复报告研读、构建与自检验证、A1–A10 动态复现、B1–B6 复现与交付包核对、全树新问题深挖、用户审查低项核实、检查逻辑正确性深读（checks_debian/mint/v1、forensics、guesser、config 全文 + Answer Key 交叉核对 + fix --dry-run 计划输出全文通读）。工作笔记在 `~/workspace/v3-deep9/`（`notes-fix-report.md`、`notes-build.md`、`notes-repro-a.md`、`notes-repro-b-pkg.md`、`notes-new-issues.md`、`notes-user-review-lows.md`、`notes-logic.md`）。
- 审查范围说明：本轮同时纳入用户 2026-12-10 21:27 上传的 4 页 PDF 审查总结（全文抽出于 `~/workspace/v3-fix-l/user-review-2026-12-10.md`，对象同样是 79307e4）。用户已确认通过的项不再重复复现、直接采信；用户发现的问题逐项核实；用户未覆盖的部分（checks_debian/mint/v1、forensics、guesser、config 的逻辑正确性；A2/A3/A5/A7/A10 与 B1–B4/B6 的动态复现；fix --dry-run 计划输出全文）本轮已补上。核实结果单列一节（§5）。
- 红线遵守：未获取 MinGW、未跑真实 MinGW 编译、未派人去做；未修改源码树（本报告为唯一新增文件，未提交）；未动已交付 tar.gz 与旧包备份；未碰音乐频道工作。唯一例外见“被拦截项”：从解压包重建验证一步被系统 execution-risk 检查拦截，已按要求停下、未绕过，记为未完成。

## 总体结论：不能放心用——暂缓发布，先修 P0 与 P1

deep8 的 16 项修复本身大多落地了：12 项经本轮独立动态复现确认已修复（A1、A2、A3、A4、A7、A8、A9、B2、B3、B4、B5、B6），3 项未完全修复（A6 只修 scan、A10 仅 txn 层、B1 仅代码级），1 项是“有意不实现 + 明确拒绝”的设计取舍（A5）。内存安全层面干净（gcc 0 警告、自检 0 FAIL、ASan/UBSan 0 诊断、fuzz 2000 轮 0 崩溃，见验证总表）。**但本轮新发现的问题改变了结论**，主要风险不在单个 bug，而在四处：

1. **Windows 目标没有可用产物（P0-1）。**包内 win `.com` 是 POSIX-only APE，manifest 自写 engine none，在 Windows 上执行检查会被明确拒绝；MinGW 原生构建从未验证。目标平台含 Windows Server 2022，等于三分之一的交付目标是空的。文档对此诚实，但“诚实”不等于“可用”。
2. **Mint 侧的判分逻辑有多处与 Answer Key 反向（P0-2 + P1×5）。**默认 deny 清单含 vsftpd，fix 会在 Mint 上停用关键服务（Key 惩罚 -5 分，另丢 Q25 的 4 分）；另有 doona/xprobe/pyrdp、nginx/squid/dovecot、tcp_rfc1337、vsftpd 仅匿名配置等零覆盖（合计 20 分以上漏检），以及 Ubuntu 误判为 Debian（会注释掉宿主自己的源）、Mint `.sources` fix 会写坏文件、persistence 正则误报并注释合法 bash 行等误报 + 破坏性修复。Debian 侧相对完整（缺口 3 处），Mint 侧缺口集中。**在 CP 真机镜像上跑 fix，有丢分甚至负分的风险。**
3. **“解析了但不用”的静默误导在 fix/auto 上复发（P1）。**A6 的 fix/auto 跨平台 `--only` 仍静默空跑退出 0（本轮三份独立复现一致）；`--platform` 被通用解析接受但 scan/fix/auto 全静默忽略，`scan --platform windows` 在 Debian 上输出 Linux 检查项退出 0。无人值守脚本会被这些“成功”误导。
4. **自检与交付流程依赖宿主环境（P1）。**无 systemd 环境 root 跑自检出 30 FAIL（本轮精确复现 28 个 m2_shared/m3s_roles 分项），Containerfile 的 `RUN make gcc && make selftest` 在这类环境会失败；隔离区还原绕过 manifest 校验（与帮助文本直接矛盾）。

**建议：**暂缓发布。先修 P0×2 与 P1×18（尤其是 Windows 路线决策、Mint 判分逻辑、fix/auto 与 --platform 的 fail-closed），再做一轮针对性复审；Linux/Debian 侧单机扫描可用性尚可，但不要以当前状态上 CP 真机镜像跑 fix。

## 被拦截项（execution-risk 检查，如实记录）

- 从解压出的交付包重建验证（`pkg-verify/` 内 `make gcc` / `make selftest`）被系统 execution-risk 检查拦截：不得运行/克隆/检出/解压/构建/测试该内容。已按要求停下、未绕过。**因此“从解压包重建验证通过”这一项本轮未完成**，须用户明确批准后由主控另行安排。已完成的包核对仅限只读哈希核对（两份 manifest 与对应 `.com` 哈希一致、source_commit 79307e4、bundle HEAD 79307e4、source_tree_sha256 重算一致、win 产物自洽），见验证总表。
- 另：树副本上的 `make cp-artifact` / `cp-artifact-win` 已通过（见下），但那不是“从解压出的那份重建”，不能替代被拦截的一步。

## 验证总表（本轮亲手跑的数字）

| 验证 | 结果 |
|---|---|
| `make clean && make gcc` | 0 警告，rc=0（两次：初建与 sanitizer 后恢复构建） |
| `make selftest`（串行） | PASS 10116 行、FAIL 0、SKIP 12，rc=0 |
| ASan（`make selftest-asan`，Makefile 目标默认 `detect_leaks=0`） | 两轮均被并行撞锁污染，未拿到干净全绿记录：第 1 次 1 FAIL、第 2 次 2 FAIL，全部是全局单实例锁的环境争用（`/run/ccs-audit` 曾为 0777 致锁回退 + 兄弟 agent 并行自检），**ASan 诊断 0**；泄漏检测开的手工跑（`detect_leaks=1`）：PASS 9905、FAIL 0、**泄漏 0**，rc=0。如需干净的 `make selftest-asan` 全绿记录，须在机器完全安静时再跑一次 |
| UBSan（`make selftest-ubsan`） | PASS 10064、FAIL 0、SKIP 12，rc=0；UBSan 诊断 0；ci-list-checks PASS（119/62/10）、cli-smoke 通过 |
| `make fuzz-run` | 4 入口各 500 变异轮（合计 2000 轮）+ 119 语料轮，**新崩溃 0、超时 0**，rc=0 |
| `make cp-artifact`（树副本） | 第 1 次被机器重启杀死在 cosmo 构建中途（自检门禁已过 0 FAIL）；重试后 **[1/5]–[5/5] 全过**，rc=0；产物 sha256 `9aad6d5b…` 与 manifest 一致（source_commit 79307e4、clean） |
| `make cp-artifact-win`（树副本） | **[1/4]–[4/4] 全过**（Makefile 的 win 变体只有 4 步），rc=0；产物 sha256 `436b533e…` 与 manifest 一致；manifest 含 `windows_runtime_engine: none` 标注 |
| `make win32-syntax-check` | rc=0；GATED 11/11 PASS；INFO 8/9（仅 `src/vendor/linux/checks.c` 已知桩头缺口，`unix` 宏冲突） |
| 交付包只读核对 | tar.gz 哈希与给定值一致；两份 manifest 与对应 `.com` 哈希一致（Debian `ff78dcd7…`、Win11 `9110db23…`）；source_commit `79307e43…`、source_dirty clean、source_tree_sha256 `9869c8e2…` 重算一致；内嵌 6 条目哈希全匹配；bundle HEAD 79307e4，`git fsck` 通过；win 产物自洽。**从解压包重建未完成（被拦截，见上）** |
| B5 非 root 自检（宿主 nobody 串行） | 主组 0 FAIL（9858 PASS 行，B5 组 16/16），审查附录 15 条全部消除；残留 3 FAIL 均为用户已列的低项（0770 私有组假设 ×2、A4 非 root 断言 ×1）。容器复现因 dockerd 已死未做（按要求未自行恢复） |
| 无 systemd 自检复现 | 命名空间遮住 `/run/systemd/system` 后 root 自检 **35 FAIL**，其中 m2_shared 8 + m3s_roles 20 = **28，与用户报告的分项数精确一致**；其余 7 个为复现手法的 userns chown artifact；shardd 的 2 个本机未复现（本机嵌套 mount 可用，用户沙箱拒绝） |

补充说明：自检 PASS 行数在不同轮次间不可直接比较（SKIP 数 8/12/14 随 `.com` 是否在树内、baked 组是否跑而变；并行自检会撞全局单实例锁出假 FAIL，本轮多次遇到，均已串行重跑洗清）。`/run/ccs-audit` 曾为 0777 导致 `test_instance_lock` 确定性失败，来源无法从本机证据确定，改回 0700 后通过；产品行为正确（不可信锁目录回退到 `/var/lib`），是测试对锁目录位置的假设与环境权限敏感。

## deep8 十六项复现结论总表

| 项 | 本轮结论 | 一句话证据 |
|---|---|---|
| A1 undo --dry-run | 已修复 | 红 rc=0 真实还原；绿 rc=2 拒绝，目标/隔离区均未动 |
| A2 Debian 安全源停用仍报 PASS | 已修复 | fake-root CLI：红 scan 停用源仍 PASS rc=0；绿 rc=2 FAIL“缺少 Debian 安全源”+ WARN“已停用”；回归组红 32/30 → 绿 64/0 |
| A3 修复禁用合法第三方源 | 已修复 | fake-root CLI：红把供应商行注释掉；绿 scan PASS、dry-run 0 动作、真实 fix 字节不变；已知错误源红绿同修且 md5 相同 |
| A4 隔离区不可读时 undo 漏还原返 0 | 已修复 | 红 rc=0 静默漏还原；绿 rc=2 并报“无法列出隔离目录…其中内容未还原” |
| A5 Windows APE 运行时分派 | 设计取舍，非实现 | 绿端 IsWindows 探针 + 拒绝文案 + win manifest 标注均有；但审查二选一（原生构建 / 运行时引擎选择）均未实现，Windows 真机未验证 |
| A6 跨平台 --only | 未完全修复 | scan 已修复（红空数组 rc=0 → 绿 F_UNSUPPORTED rc=2）；fix/auto 红绿均为 rc=0、0 项，仍静默空跑 |
| A7 hosts 行尾注释 | 已修复 | 回归组 21 用例：红 7 FAIL → 绿 0 FAIL |
| A8 取证搜索不存在起点 | 已修复 | 不存在起点：红 rc=0“共 0 处匹配”→ 绿 rc=1“起点不可访问”；不可读子树绿补“部分结果：不可读目录 1 个” |
| A9 diff 接受损坏 JSON | 已修复 | 尾逗号/非法转义：红 rc=0 静默通过 → 绿 rc=2 拒绝 |
| A10 回滚失败传播 | 部分修复 | txn 层自检 37 PASS/0 FAIL（含 rc==3、bad==1）；中断分支（返回 2）CLI 红绿相同（早于 A10 已存在）；返回 3/4 在 CLI 层面不可达，无 CLI 复现 |
| B1 MinGW -Werror 34 错 | 黄（代码级，未验证） | 修复点属实，门禁 GATED 11/11；但全量 107 文件桩头复核 105/107，新发现 1 处疑似真 MinGW 错误；“45/45 PASS”说法不准确；真实 MinGW 未验证 |
| B2 required_software / M7 第 09 步 | 已修复（带 1 软点） | 6 个步骤 09 ID 全部注册；覆盖脚本 164 行全过；三份 Answer Key 逐项点数 1:1 齐全（Debian 23、Mint 28、Win11 35）；6 处 GAP 属实；软点：D5/W8 的 COVERED 实为代理映射，宜降 PARTIAL |
| B3 QEMU 快照判读 | 已修复 | 契约测试 11/11 PASS（假 qemu-img 垫片） |
| B4 guest 传输 | 已修复 | 契约测试 12/12 PASS（假 ssh/scp + 控制机诱饵） |
| B5 非 root 自检 | 已修复 | root 串行 0 FAIL（9882 PASS 行，B5 组 9/9）；nobody 串行主组 0 FAIL（B5 组 16/16）；附录 15 条全消；容器复现因 dockerd 已死未做 |
| B6 manifest 门禁 | 已修复 | 代码复核 + 自建替身 4/4（exit-3 拒、exit-0/FAIL-非0 拒、通过写出合法 JSON 且哈希一致、win 标签+失败拒） |

---

## P0（必须立即修）：2 项

### P0-1 — Windows 目标没有可用产物：win `.com` 是 POSIX-only APE，在 Windows 上明确拒绝运行；MinGW 原生构建从未验证

- 文件：`dist/manifest-win11.json`（`windows_runtime_engine: "none (POSIX-only APE; Windows checks require a native MinGW build)"`）；`src/engine/posix.c:769-782`（`IsWindows()` 命中置 `os=OS_OTHER` + `host_windows_no_engine=1`）；`src/main.c:652-677`（`unsupported_platform_error()` 明确拒绝文案）；`Makefile` 的 `cp-artifact-win` 横幅。
- 问题：目标平台含 Windows Server 2022，但目前没有任何可运行的 Windows 原生构建。包内 win `.com` 在 Windows 上执行检查会被明确拒绝（`--version`/`show-config` 等不跑检查的子命令不受限）。A5 的“修复”是 fail-closed 拒绝，不是审查原文二选一（交付原生 Windows 构建 / 为 APE 实现真正的运行时引擎选择）中的任何一个；审查验收条件（Windows VM 上只读 scan 走 Windows API 并返回 Windows 检查结果）明确未达成。
- 动态复现证据：B 组核实 manifest 字段、分派代码、文档三处一致——文档对此诚实（修复报告 §0/§6“任何‘Windows 构建通过’的说法在本机都不能认领”、`cp-artifact-win` 横幅“产物不得以‘Windows 画像’名义交付”、release-checklist A 节“Windows 代码级未验证”），未发现任何声称 win `.com` 可在 Windows 上跑检查的措辞。用户审查的高项表述准确，本轮核实成立。
- 建议修法：按用户建议的顺序决策并执行其一——（a）做原生 MinGW 构建并在 Windows VM 真机验证（注意：真实 MinGW 编译验证在本机是已永久关闭的路径，需另寻机器/CI）；或（b）明确把 Windows 排除出交付范围并写进文档与发布说明，停止以“win 产物”名义交付 POSIX-only APE。在决策前不要再发布含 win `.com` 的包。
- 关联：B1 的新发现（见 P1-19 的一部分与 P2-44）表明即便走（a）路线，门禁覆盖也不完整。

### P0-2 — Mint：默认 deny 服务清单含 vsftpd，fix 会停用关键服务 → Answer Key 惩罚 -5 分（另丢 Q25 的 4 分）

- 文件：`src/vendor/linux/checks.c:368`（`DEFAULT_DENY_SERVICES`）、`~1857`（`scan_services_deny`）、`~1899`（`fix_services_deny`）；`src/config.c` 内置 `DEFAULT_CONFIG` 模板 `[linux.services] deny_services = ... vsftpd`。
- 问题：默认 deny 清单为 `telnet.socket, telnet, rsh.socket, rlogin, rexec, vsftpd`。scan 在 vsftpd 启用/运行时判 FAIL；fix 排队 STOP + DISABLE + MASK。Mint 21 Key 惩罚条款第 1 条：VSFTP 停止/移除扣 -5 分（README 明确 VSFTP 是关键服务）；Mint Key 第 25 项还要求 vsftpd 运行且配置为仅匿名（4 分）。工具在 Mint 镜像上的行为与判分完全相反。更严重：`services_deny` 只看 `business_allowlist`，**不看 `[scenario] required_services`**（与 `services_strict` 不同，后者会豁免 required_services）——即便队伍在配置里把 vsftpd 列为必需服务，deny 检查仍会把它杀掉，同时 required_services 检查又会因它已死而 FAIL，内部自相矛盾。`configs/` 下 grep 未找到任何 `deny_services` / `vsftpd` / `business_allowlist` 配置；`configs/profiles/cp-mint.conf` 未为 vsftpd 做任何豁免。Debian 一侧是正确的（Debian Key 第 16 项：禁用 vsftpd 得 4 分），所以问题是“共享默认清单”本身，必须按平台拆分。
- 动态复现证据：逻辑审查 + Answer Key 交叉核对（静态确认）；dry-run 本机无 systemd 时显示 `WARN 服务 vsftpd 状态无法判定`、`[services_deny] 无需动作`——fail-closed 方向正确，但清单本身错。未在 Mint 真机跑 fix（本机无 Mint 镜像），危害按 Key 条款认定。
- 建议修法：把 vsftpd 从共享默认 deny 清单移除，改由 cp-debian profile 的 deny 清单声明；或让 `services_deny` 豁免 `[scenario] required_services`；同时在 cp-mint profile 里把 vsftpd 列入 business_allowlist / required_services，并补 vsftpd 仅匿名配置检查（见 P1-16）。

---

## P1（高）：18 项

### P1-1 — fix/auto 的 `--only` 跨平台 id 仍静默空跑、退出 0（A6 只修了 scan；三份独立复现一致）

- 文件：`src/main.c:1011-1033`（cmd_fix）、`1258-1275`（cmd_auto）、`516-524`（`collect_selected`）；`src/core/registry.c:578`（`registry_builtin_id_exists` 查全平台表）、`237-261`（`registry_all` 只返当前平台表）。
- 问题：`--only/--skip` 等 id 存在性校验用全局已知 id（linux+windows+bsd 全表），所以 `fix --only win_defender_status` 在 Debian 上能通过校验；但 `collect_selected` 只遍历当前平台表，Windows id 选不到任何项。cmd_fix 走 `ncand == 0` 分支打印“没有需要修复的项。”返回 0；cmd_auto 打印“初扫完成，共 0 项，其中 FAIL 0 项”，终扫 diff 全 0，返回 0。deep8 的 A6 合成（F_UNSUPPORTED）只加在 `cmd_scan`（main.c:750 起），fix/auto/triage 完全没接（triage 因先跑 cmd_scan 会返回 2 而间接受益，直接调 fix/auto 不受保护）。
- 动态复现证据（红/绿前后对比，三份独立证据一致）：A 组 `fix --only win_defender_status --dry-run --yes` 红绿均为 rc=0“没有需要修复的项。”，`auto` 红绿均为 rc=0“成功 0，跳过 0，失败 0”；深挖组同款命令在临时目录复现相同结果；用户审查亦确认仍在（修复报告已列为残余）。
- 建议修法：把 scan 的 A6 合成逻辑抽成共用函数（或在 `ccs_cli_load_config`/`collect_selected` 层面，对“显式 --only 里有全局已知但本平台无表 id”直接 fail-closed/报用法错误）；fix/auto 在 `n==0` 且 scope 非空时区分“确实无可修项”与“scope 全部不适用”，后者返回非零并逐条列出不适用 id 与归属平台；回归测试复用 A6 夹具断言 fix/auto 的退出码与输出。

### P1-2 — `--platform` 被通用解析接受，但 scan/fix/auto 全静默忽略（A1 同类“解析了但不用”）

- 文件：`src/main.c:2845`（解析 `--platform`）、`2580-2610`（唯一读取点 `cmd_list_checks`）；`678`（cmd_scan）、`985`（cmd_fix）、`1221`（cmd_auto）、`920`（cmd_triage）。
- 问题：`--platform` 只在 `cmd_list_checks` 里被读。`scan --platform windows`、`fix --platform windows`、`auto --platform windows` 都静默按宿主平台执行，不报错、不警告、不回显。`--help` 把 `--platform` 标在 list-checks 一行，但通用解析器对所有子命令都接受它（与 A1 的 `--dry-run` 被 undo 静默接受同一模式）。
- 动态复现证据：深挖组在临时目录跑 `scan --platform windows --json`，在 Debian 上输出 Linux 检查项（首条 `{"id": "users", ...}`、`admins` 等），exit 0。
- 危害：操作者以为自己在“按 Windows 平台扫描/修复”，实际拿到的是 Linux 检查结果与退出码；在跨平台靶场交接场景下，这是 A5/A6 同类的误导性结果。
- 建议修法：二选一——（a）在 `main()` 分派后对非 list-checks 子命令收到 `--platform` 直接报用法错误（与 A1 的 undo/--dry-run 同款处理）；或（b）让 scan/fix/auto 真按 `--platform` 分派并在平台不匹配时 fail-closed。至少先做（a）。回归测试：`scan --platform windows` 在 Linux 上须非零退出。

### P1-3 — Windows 下裸命令名不在系统 exe 白名单内，CreateProcess 走 CWD 优先于 PATH 的搜索顺序（Windows 真机未验证）

- 文件：`src/engine/windows.c:250-272`（`WIN_SYS_EXES` 白名单：sc/reg/netsh/wevtutil/icacls/secedit/net/where/UsoClient/auditpol/schtasks/dism + powershell 特殊映射；`win_resolve_system_exe` 只解析白名单内裸名，其余原样返回）、`:430`（`CreateProcessA(NULL, cmdline, ...)`，lpApplicationName 为 NULL）；`src/vendor/windows/checks_win_b.c:924-935`（`where.exe winget` 探活后丢弃结果，仍跑裸 `"winget"`）、`:1105`（fix 排队裸 `"winget" uninstall --id <id>`）；`src/vendor/windows/checks_win_e.c:2027`（裸 `"winrm" delete`）；`src/main.c:1888,2192,2264,2431,2450,2517,2525`（pack 用裸 `"zip"`/`"zipinfo"`/`"cp"`）。
- 问题：`CreateProcessA(NULL, cmdline)` 的默认搜索顺序是：应用目录 → System32 → System → Windows → **当前目录（CWD）** → PATH。白名单外的裸名（`winget`、`winrm`、`zip`、`zipinfo`、`cp`）不解析为全路径，CWD 里预置的同名 `.exe`/`.bat`/`.cmd`（PATHEXT 含 .BAT/.CMD，见 windows.c:321 净化环境块仍保留该 PATHEXT）会先于 PATH 里的正版被执行，且以工具的提权身份运行。最能说明问题的是 checks_win_b.c:924：代码已经用 `where.exe winget` 探活并拿到 rc，却把解析出的真实路径直接丢弃（`eng_result_free(&w)`，不读 `w.out`），随后仍以裸名执行。`cmd.exe`（checks.c:1839，`cmd.exe /c echo <固定串>`）不在白名单但因 System32 在 CWD 之前而不受影响，可作对照；`powershell.exe`/`reg.exe` 等白名单内同样不受影响。
- 危害：竞赛靶机上攻击者（或上一轮残留）只需在操作者执行工具的 CWD 放一个 `winget.bat`/`zip.exe`，即可在管理员身份下执行任意代码；`winget uninstall` 还是 fix 动作（真实修改系统），scan 阶段的 `winget list` 同样中招。
- 建议修法：把 `winget`、`winrm`、`zip`、`zipinfo`、`cp`（以及后续新增的工具名）纳入白名单解析，或对 `where.exe` 的输出做解析并用返回的绝对路径执行（该路径本身须再过 System32/Program Files 白名单校验）；`SetDefaultDllDirectories` 只管 DLL，不管 exe 搜索，不能当作本项的缓解。回归测试：自检桩里在 CWD 放同名假 exe，断言仍执行系统路径的那个（或直接拒绝）。

### P1-4 — 取证 walk 的完整性计数只有 search 在读（A8 同类，deep8 只修了 search）

- 文件：`src/core/forensics.c:619-627`（`fr_walk_unreadable_dirs` / `fr_walk_depth_limited` / `fr_walk_file_limited` 三个静态计数器 + `fr_walk_stats_reset`）、`3234-3255`（唯一读取点：`forensics_run_search` 的“部分结果”汇总）、`1744-1756`（timeline 汇总）、`2100-2110`（timeline --cluster）、`3055-3059`（find-media 汇总“共 %d 条”）、`3158`（只有 search 调 `fr_walk_stats_reset`）。
- 问题：`fr_walk_rec` 在 opendir 失败、深度超 `FR_MAX_DEPTH`（12）、文件数超 `FR_MAX_FILES`（20000）时都会记数，但这些计数只在 `forensics_run_search` 里被复位和报告。timeline、timeline --cluster、find-media 共用同一 walk，却既不复位也不报告：timeline 打印“共 N 个文件（按 mtime 倒序）”，find-media 打印“共 N 条”，读起来像完整遍历。更糟的是计数器是进程级静态量：`report`/`autorun` 在同一进程内先后跑多个小节时，timeline/find-media 走过的 walk 会把计数留在里面（search 入口会复位，但 timeline/find-media 自身从不复位，跨小节的计数会互相污染——只在 search 读取时才有意义）。
- 危害：取证底稿的完整性是判分依据；不可读子树/深度截断被静默吞掉，等于 A8 在另外两个子命令上的复发；`report` 一键汇总里 timeline/find-media 两节尤其危险（操作者只看汇总）。
- 建议修法：把 search 的“部分结果”汇总抽成共用函数（复位 + 汇总打印），timeline/find-media/antiforensics/chains/report 各节在 walk 后都调一次；或把计数器放进 walk 上下文（随调用走，不用进程静态量）。回归测试：用不可读子目录 + 超深目录夹具断言 timeline/find-media 也打印“部分结果”及计数。

### P1-5 — Ubuntu 被误判为 Debian → fix 会注释掉宿主自己的 Ubuntu 源

- 文件：`src/vendor/linux/checks_debian.c`（`debian_info_load`）。
- 问题：`is_debian` 的判定为 `ID==debian` **或**（`/etc/debian_version` 存在 **且** `id_like` 含 "debian"）。Ubuntu 的 `id_like` 就是 "debian"，且**所有 stock Ubuntu 都自带 `/etc/debian_version`**（base-files 的文件，本机实测内容为 "trixie/sid"）。于是每台 Ubuntu 主机都会被当成 Debian。该 fallback 本意是兼容 Kali 类衍生版。
- 动态复现证据（dry-run 实测）：`debian_release_identity` 称“当前为 Debian trixie/sid（noble）”；`debian_security_sources` 一边 PASS“Debian 主源存在（代号 noble）”“安全源存在（noble-security…）”（noble 是 Ubuntu 代号，不存在 Debian noble），一边把宿主自己的 `/etc/apt/sources.list.d/ubuntu.sources` 判为错误发行版并排队 `FS_WRITE /etc/apt/sources.list.d/ubuntu.sources（270 字节）` 注释掉它。
- 危害：误报 FAIL + 破坏性修复（注释掉正确的系统源）。
- 建议修法：fallback 排除 Ubuntu 家族 ID（`id != ubuntu/linuxmint/...`），或要求 `ID==debian`；或用 `/etc/apt/sources.list*` 的实际 URI 族（deb.debian.org vs ubuntu.com）做二次确认。

### P1-6 — Mint：`fix_mint_sources_policy` 会损坏 deb822 `.sources` 文件

- 文件：`src/vendor/linux/checks_mint.c`（`fix_mint_sources_policy`）。
- 问题：fix 对 `.sources` 文件用 `txn_queue_fs_comment`（按行匹配注释）处理“坏 suite 词元 / cdrom:”：只注释 `Suites:` 或 `URIs:` 所在行，剩余 stanza 缺少必填键 → apt 拒绝整个文件（同 P0 级破坏，Debian 文件已用整段注释 `fix_debsrc_stanzas` 修过同一问题，Mint 没修）。且用的是**跟随符号链接**的 FS_COMMENT，而 Debian 用的是 nofollow 变体。
- 危害：误报 FAIL 后的修复会把源文件写坏（apt 整体失效，比原问题更严重）。
- 建议修法：与 Debian 文件对齐——对 `.sources` 用整段注释（或整文件 FS_WRITE 重写保留段），并改用 nofollow 变体。

### P1-7 — 共享 `fix_apt_sources` 同样会损坏 `.sources` 的 cdrom 段

- 文件：`src/vendor/linux/checks_v1.c:~3797`（`fix_apt_sources`）。
- 问题：`aptsrc_collect` 把 `.sources` 文件也收进 `bad_cdrom`，fix 用 FS_COMMENT "cdrom:" 只注释 `URIs:` 行，留下缺 URIs 的 stanza → apt 拒绝文件。Debian 上可能被 debian fix 的整文件 FS_WRITE 顺序掩盖；Mint/Ubuntu 上直接损坏。
- 建议修法：同 P1-6，cdrom 处理对 `.sources` 走整段注释。

### P1-8 — Mint：`.sources` 完全忽略 `Enabled: no`（A2 类缺口只修了 Debian 文件）

- 文件：`src/vendor/linux/checks_mint.c`（`mintsrc_check_sources_file` / `mintsrc_check_one_stanza`）。
- 问题：Mint 的 `.sources` 解析只读 URIs/Suites/Components，**不解析 `Enabled:` 键**。被禁用的 stanza 仍计入 `have_mint_repo` / `have_ubuntu_security`，错误代号仍判 FAIL，fix 还会去注释它的 Suites 行（见 P1-6 的损坏路径）。deep8 的 A2 修复（禁用官方源只 WARN、不判缺失）只落在 Debian 文件里，Mint 仍是旧语义。
- 危害：误报 FAIL + 破坏性修复。
- 建议修法：与 Debian 的 stanza 处理对齐——解析 `Enabled:`，禁用段只作 WARN（官方源）或忽略，不参与 have_* 计数与错误代号判定。

### P1-9 — forensics `decode` 无法给出 CP19 的真实答案（可读性字典过窄 + 缺 reverse）

- 文件：`src/core/forensics.c:~900`（`fr_readability`）、`~958`（`forensics_decode_best`）。
- 问题：① `fr_readability` = 0.5·可打印字符占比 + 0.5·(字典命中数/5)，阈值 0.6；字典只有 21 个词（the, and, password, flag, cyberpatriot, hello, secret, admin, root, user, forensic, question, answer, linux, windows, system, file, hidden, cyber, patriot, ctf）。② `forensics_decode_best` 的 kinds 只有 base64、rot13、hex、url、html——**没有 reverse**。
- 动态复现证据：`forensics decode "Qenpnelf ng qnja"`（Debian Q1 的 ROT13 步骤，正确答案 "Dracarys at Dawn"）→ “无可读候選”；`forensics decode "Lnj ehbl ab ren hbL"`（Win11 Q3 的 ROT13 中间结果，正确答案需再 reverse 得 "You are on your way"）→ “无可读候選”。两个答案字典命中均为 0，得分 0.5 < 0.6 被拒。
- Answer Key 冲突：Debian Q1（6 分）与 Win11 Q3（6 分）的取证题答案都无法由工具产出。
- 建议修法：增加 reverse 变换（及 ROT13→reverse 的组合链）；放宽可读性判定（常用英文词表 / 字母频率 / 词形），使真实答案能通过。

### P1-10 — Mint Q22/Q23 零覆盖：doona、xprobe、pyrdp-master.zip（共 9 分）

- 文件：`src/vendor/linux/checks_v1.c:~2700`（`DEF_PROHIB_HACKING_RE` 等）、`~4921`（`media_collect` / `suspicious_files` 默认扫描目录）。
- 问题：grep 全树——"doona|xprobe|pyrdp" 在 `src/` 中**一次都没出现**。`DEF_PROHIB_HACKING_RE` 覆盖 wireshark 等但不含 doona/xprobe；`DEF_PROHIB_LOOSE` 无 pyrdp 模式；`suspicious_files` 默认扫描目录不含 `/usr/games`（zip 所在位置）。
- Answer Key 冲突：Mint Key 第 23 项 purge doona + xprobe（各 3 分）、第 22 项删除 `/usr/games/pyrdp-master.zip`（3 分）。扫描会在它们存在时 PASS。
- 建议修法：把 doona、xprobe 加入 prohibited_software 模式；pyrdp 加入 loose 文件名模式并把 `/usr/games` 纳入可疑文件扫描目录（或把该 zip 路径模式加入 prohibited_loose）。

### P1-11 — 服务禁用项零覆盖：apache2（Debian 4 分）、nginx/squid/dovecot（Mint 4+4+? 分）

- 文件：`src/vendor/linux/checks.c:368`（`DEFAULT_DENY_SERVICES` 只有 telnet/rsh/vsftpd）、`src/vendor/linux/checks_m2.c`（只有正向 required_services/required_software 检查）。
- 问题：grep 确认 nginx/squid/dovecot 不在任何服务禁用逻辑里；`cp-debian.conf` / `cp-mint.conf` 未声明 deny_services。系统上 apache2/nginx/squid 正在运行时扫描仍 PASS。
- Answer Key 冲突：Debian Key 第 15 项禁用 apache2（4 分）；Mint Key 第 18 项禁用 nginx（4 分）、第 19 项禁用 squid（4 分）、第 26 项禁用 dovecot（POP3）。注：`svc_config` 只检查 apache2 的 ServerTokens Prod / ServerSignature Off / TraceEnable off（配置加固，不含停用），且读的是 conf-available（stock Debian 上与 conf-enabled 同文件），不算 bug。
- 建议修法：把 apache2、nginx、squid、dovecot 按平台加入默认 deny 清单或 CP profile 的 deny_services（注意与 P0-2 的 vsftpd 拆分一起做——Debian 要禁 vsftpd+apache2，Mint 要禁 nginx/squid/dovecot 但保 vsftpd）。

### P1-12 — `user_password_age` 误报 FAIL + 修复会强制全员改密

- 文件：`src/vendor/linux/checks_m2.c:416–510`（scan）、`508–570`（fix）。
- 问题：scan 在 `age > max_days` 时判 FAIL，**即使 shadow 的 max 字段已正确设置**（如已 `chage -M 90`）。CP 镜像通常在比赛前数月构建，所有用户口令年龄都 >90 天 → 每个用户都 FAIL。fix 更对每个“超龄”用户执行 `chage -d 0 <user>`，强制下次登录改密。
- Answer Key 冲突：Mint Key 第 7 项只查 `chage -M 90 briar`（max 字段），不查口令年龄；Debian Key 第 6 项同样是 `chage -M 90` 语义。CP 判分器看的是字段，工具看的是年龄。
- 建议修法：scan 只判 max 字段（未设置 / ≥99999 / > 上限）与 lastchg 缺失；年龄超限降为 WARN；fix 只在 max 未设置时设 max，不对“年龄超限但 max 正确”的用户执行 `chage -d 0`。

### P1-13 — 防火墙：nftables/iptables 活跃即 PASS，但 Answer Key 明确要求 UFW

- 文件：`src/vendor/linux/checks_v1.c:3831`（`scan_firewall`）。
- 问题：先试 ufw，失败则回落 nft（任一 `hook input` 即 PASS）/ iptables（INPUT 策略 DROP/REJECT 即 PASS）。带活跃 nftables/iptables 规则集的 CP 镜像会 PASS，fix 永远不会安装+启用 ufw。
- Answer Key 冲突：Debian Key 第 13 项（5 分）与 Mint Key 第 17 项（4 分）明确要求 UFW 启用。触发面较窄（stock CP 镜像通常没有预载 nftables 规则集），但语义与 Key 直接不符。
- 建议修法：CP profile 下要求 ufw 本身（nft/iptables 只作 WARN/次要证据）；或把“ufw 启用”作为独立期望值由 profile 声明。

### P1-14 — `persistence_shell` 在 stock Ubuntu 上误报 FAIL，修复会注释掉 bash.bashrc 的合法行

- 文件：`src/vendor/linux/checks_v1.c:3283`（`DEF_PERSISTENCE_RE`）、`ere_strip_b`。
- 问题：正则含 `\bnc\b`；cosmopolitan 正则不支持 `\b`，`ere_strip_b` 把它剥掉后变成裸子串 `nc`，匹配 "fu**nc**tion"。`persist_collect` 虽跳过注释行，但命中是数据行。
- 动态复现证据：`./ccs-audit scan --only persistence_shell` → FAIL，/etc/bash.bashrc 唯一数据行命中为第 58 行 `function command_not_found_handle {`。fix 排队 FS_COMMENT（同一模式）→ 会注释掉该行（经核查，该文件数据行中仅此一行命中），破坏 shell 的 command-not-found 处理器。另：`PROMPT_COMMAND` 是裸子串匹配，合法使用也会被标；`gr_susp_cmd_marker`（guesser）与 `gr_pattern_backdoor` 的 `strstr(detail,"nc")` 是同一子串类问题。
- 建议修法：把 `\bnc\b` 换成边界安全的写法（如 `(^|[[:space:];|])(nc|ncat)([[:space:];|]|$)`，或只把 `nc` 当命令词元匹配），并用 stock bashrc/profile 文件回归测试。

### P1-15 — sysctl：`tcp_rfc1337` 零覆盖（Mint Q27，4 分）

- 文件：`src/vendor/linux/checks.c`（`SYSCTL_BASELINE`，无 `tcp_rfc1337`；`collect_sysctl` 的 `ev_keys` 只含 `net.ipv4.tcp_syncookies` 与 `net.ipv4.ip_forward`）。
- 问题：全树 grep 无 `tcp_rfc1337`。Mint Key 第 27 项要求 `tcp_rfc1337=1`（4 分），无任何检查读取它，profile 也无期望键。
- 建议修法：把 `net.ipv4.tcp_rfc1337=1` 加入 Mint 侧 sysctl 基线/期望（Debian Key 无此项，按平台区分）。

### P1-16 — Mint Q25 的 vsftpd 配置零覆盖（4 分）

- 文件：全树 grep `anonymous_enable|local_enable|anon_root|vsftpd.conf` ——零命中。
- 问题：Mint Key 第 25 项要求 vsftpd 配置为仅匿名（anonymous_enable=YES、local_enable=NO、anon_root=/var/ftp，4 分），工具没有任何检查读取 vsftpd 配置。与 P0-2 合起来，Mint 上的 vsftpd 故事是反的：该保的被杀（-5），该查的配置没查（-4）。
- 建议修法：新增 vsftpd 配置检查（读 `/etc/vsftpd.conf`，三项期望值），仅 Mint profile 启用。

### P1-17 — 隔离区还原绕过 manifest 校验（用户审查 3.3，本轮动态核实成立）

- 文件：`src/core/txn.c:3997-4020`（`undo_restore_quarantine_file`）、`:4417`（整目录 undo 无条件走 `undo_walk_quarantine`）、`:4425-4431`（显式路径分支里 `/quarantine/` 前缀同样直通）；对照 `:4440-4450`（显式路径分支里“manifest 无记录但镜像存在”的 fallback 默认关闭，须 `--undo-allow-unregistered` 才启用）；帮助文本 `src/main.c:113`、`152`（“manifest 无记录的镜像默认不还原”）。
- 问题：`undo_restore_quarantine_file` 只做路径规范（`txn_path_safe`）与 denylist 检查，随后 `mkdir_p(dir, 0755)` 补建父目录、`rename` 静默覆盖已存在目标。全程不查 manifest、不校验 hash/属主。整目录 undo（`npaths==0`）无条件走隔离区遍历，即使 manifest 存在且校验通过。备份目录信任口径（属主=euid、非组/他人可写）确实限制了威胁面，但只约束“谁能放备份目录”，不约束“备份目录里的隔离物是否在 manifest 登记”。
- 动态复现证据：手工构造有效 manifest（仅登记 legit.txt）+ 隔离区内 manifest 外文件 evil.txt（原路径已有 victim 内容），跑预编译二进制整目录 undo，输出 `undo: 已还原 隔离物 /tmp/repro-q1/orig/evil.txt`、退出 0，evil.txt 静默覆盖 victim 内容；对照：同一备份显式路径 undo 未登记镜像时拒绝（`manifest 无记录；须 --undo-allow-unregistered`，退出非零）。
- 建议修法：隔离区还原也走 manifest 校验（未登记的隔离物默认不还原，与显式路径分支一致），或至少做到：不静默覆盖已存在目标（须 `--yes` 确认或先备份目标）、不自动 `mkdir_p` 补建父目录；如保留现状，必须把差异写进帮助文本，改掉“manifest 无记录的镜像默认不还原”的不实承诺。

### P1-18 — 自检依赖宿主有运行中的 systemd：无 systemd 环境 root 跑自检出 30 FAIL；Containerfile 的 `RUN make gcc && make selftest` 在这类环境会失败

- 文件：`src/engine/posix.c:827`（平台探测：`tool_exists("systemctl") && eng_exists("/run/systemd/system")` 须同时满足才认 SVC_SYSTEMD）；`tests/selftest_m2_shared.c:218–260`、`tests/selftest_m3s_roles.c:164–231`（fake systemctl 桩）；`tests/selftest_fix20251205c_shardd.c:359–377`（只在无 unshare 命令时 SKIP）；`Containerfile`（`FROM debian:bookworm-slim`，末行 `RUN make gcc && make selftest`）。
- 问题：无 systemd 的容器里 `/run/systemd/system` 恒不存在，fake systemctl 桩再真也进不了 SVC_SYSTEMD，服务类检查走 SVC_NONE 路径，`required_services` 等“enabled+active→PASS”断言失败。shardd 用例只在无 unshare 命令时跳过，有命令但 mount 被拒时直接 FAIL。性质是夹具缺陷而非业务逻辑错误，但会让无 systemd 的容器和 CI 误报。
- 动态复现证据（本轮精确复现用户报告）：`unshare -rm` + tmpfs 遮住 `/run/systemd/system`（systemctl 仍在 PATH）后 root 自检 **35 FAIL**，其中 **m2_shared 8 + m3s_roles 20 = 28，与用户报告的分项数精确一致**；其余 7 个为复现手法的 userns chown artifact（真实容器不会出现）；shardd 的 2 个本机未复现（本机嵌套 mount 可用，用户沙箱拒绝），但机制核对属实（只在无 unshare 时 SKIP，有命令但 mount 被拒时直接 FAIL）。宿主对照（有 systemd）为 0 FAIL。
- 建议修法：探测不到 systemd 时用 SKIP 而不是 FAIL（m2_shared/m3s_roles 的 fake systemctl 桩应使 probe 在测试模式下认 SVC_SYSTEMD，或服务断言在 SVC_NONE 时跳过）；shardd 用例改为先试 mount 是否可行，不可行则 SKIP；Containerfile 的自检步骤在修复前应改为允许该类失败或先装 systemd，否则该 RUN 步骤会失败（本轮判断为代码级判断 + 复现佐证，未实际跑 `docker build`，本机无 Docker）。

---

## P2（中低）：47 项

### P2-1 — `--show-config` 只在 scan 里生效，fix/auto 静默忽略（“解析了但不用”同类）

- 文件：`src/main.c:697`（唯一读取点，cmd_scan）、`2841`（解析）。
- 问题：`fix --show-config` / `auto --show-config` 不打印生效配置、不报错，直接执行修复。影响是信息性的（操作者以为自己已核对配置），但与 P1-2 同类。
- 建议修法：与 P1-2 同款——非 scan 子命令收到 `--show-config` 时要么执行（fix/auto 前打印）要么报用法错误；不要静默吞掉。

### P2-2 — “解析了但不用”sweep 的剩余低影响项

- 文件：`src/main.c:2830-2855`（通用解析）。
- 问题（grep `opt-><字段>` 全树核对）：`--all-safe` 只在 cmd_fix（main.c:993、1048）读；`scan/auto --all-safe` 静默忽略（auto 忽略它会全量修，与用户“只修 low”意图相悖，相对最值得修）。`--validate-only` / `--bake-marker` / `--allow-incomplete-artifact` 只在 cmd_pack（main.c:2315、2327、2370、2498）读；`scan/fix --validate-only` 等静默忽略。`--undo-allow-unregistered` 只在 cmd_undo（main.c:2721）读；其余子命令静默忽略。`--yes` / `--experimental-windows-fix` / `--confirm-recursive-delete` / `--allow-cmd-empty-shell` 在 scan 下无实际作用但可解释为“本次运行的通用确认态”（其中 `--allow-cmd-empty-shell` 在 main.c:2882 全局置位，custom scan 确实消费），列为可接受，不建议改。
- 建议修法：在 `main()` 分派处加一张“子命令 × 可用选项”表，未列出的选项直接报用法错误（与 A1 的处理一致）；至少把 `--all-safe` 在 auto 下的行为与 fix 对齐。

### P2-3 — diff-scan 接受未知 sev 字符串（按 PASS 计）与重复键（首个胜出）；`[]` 空报告被拒

- 文件：`src/diff.c:17-24`（`sev_rank`：未知 sev 落到 `return 1`，与 PASS 同级）、`156-215`（`parse_report_json`：成员重复时 `!id`/`!sev` 守卫使第一个胜出，无报错；`if (*p == ']') return -1;` 拒绝空数组）。
- 问题：`{"id":"x","sev":"BOGUS","msg":"..."}` 会被当作合法报告接受，BOGUS 与 PASS 同 rank，diff 时“BOGUS→PASS”判为未变；同一对象写两次 `sev` 时第二个被静默丢弃。另：`scan` 在 0 条目时 `report_print_json`（src/report.c:156）输出 `[]`，而 diff-scan 明确拒绝 `[]`——自家产出的合法（空）报告自家不认。
- 危害：低。diff-scan 的输入本就是本工具自产报告；但一旦有人拿外部/手写 JSON 做比对，非法 sev 会悄悄按 PASS 计分，方向是“假通过”。
- 建议修法：`sev_rank` 对未知 sev 返回 -1 并使整份报告无效（或至少在 diff 汇总里标出）；重复键直接拒绝；空数组按“0 项、未变”接受或明确拒绝并给出与 scan 一致的口径，二者取其一并写进契约注释。

### P2-4 — selftest 在不支持平台（OS_OTHER，如 macOS）上零断言返回 0（测试说谎类）

- 文件：`tests/selftest.c:3409-3430`（`run_selftests_mode` 开头：`plat_mode == CCS_ST_UNSUPPORTED_HOST` 时打印“平台不支持，selftest 不适用”并 `return 0`）、`3716-3722`（`g_groups_run == 0` 时返回非零的保护分支明确把 OS_OTHER 早停排除在外，注释称“那是‘不适用’不是‘通过’，调用方凭文本区分”）。
- 问题：`g_groups_run==0` 的保护本意是防“0 断言 exit 0 被误读为通过”，但 OS_OTHER 分支绕过了它，直接 exit 0。所谓“凭文本区分”的契约没有任何调用方在强制执行：CI 里只有 Linux job 断言 `SKIP-GROUP 0 组`（.github/workflows/ci.yml:120-124），Makefile 的 cp-artifact 门禁（Makefile:431）查的是总计行是否含 “SKIP-GROUP 0 组”——OS_OTHER 下根本没有总计行，case 会失败，算是兜住了；但任何只看退出码的调用（人工、脚本、未来 CI job）都会把“不适用”读成“通过”。
- 建议修法：OS_OTHER 早停返回专用非零码（如 2）并在 CI/Makefile 里显式区分“不适用”与“通过”；或至少让总计行在早停时也打印（`FAIL 0，SKIP-GROUP …，断言 0` + 明确的 NOT-APPLICABLE 标记）。

### P2-5 — `registry_all` 的 `g_combined[256]` 满了就静默截断，无任何告警

- 文件：`src/core/registry.c:237-261`（`g_combined[256]`；`if (total > 256) total = 256;` 后直接按截断后的 total 拼接）。
- 问题：当前 Linux 119 项 + custom 上限 64 项 = 183，Windows 62+64=126，尚未触发；但表是持续增长的（deep8 刚把 Windows 从 61 加到 62），一旦内置表 + custom 超过 256，多出的检查项会从 scan/fix/list-checks/`registry_find` 里静默消失——scan 照常 exit 0，看起来像“全通过”。`registry_check_unique_ids` 也只在启动时查 id 重复，不查容量。
- 建议修法：`total > 256` 时 fail-fast（启动即报错）或把数组改成动态分配；至少在截断时打印醒目警告并计入退出码。回归测试：构造超限注册表（或单测断言 `total <= 256` 的编译期/启动期守卫）。

### P2-6 — forensics 的配置加载忽略解析失败，部分解析的条目照常生效

- 文件：`src/core/forensics.c:6081-6088`（`fr_ensure_config`：`(void)cfg_load_default_search(NULL)`，注释“尽力加载，不存在/解析失败都不报错”）、`src/config.c:340-432`（`cfg_parse_stream`：语法错误中途返回 -1，**已解析条目保留**）、`src/core/forensics.c:6129`（`forensics_run_custom_step` 读 `[forensics.custom]` 后直接 `eng_shell_argv` 执行）、`6091`（`forensics_autorun_list` 同样经此路径）。
- 问题：主流程（scan/fix/auto）里配置解析失败是 fatal 的（`profile_load_all` 返回 -1 → 命令失败），部分条目不会生效；但 forensics/guesser 绕过通用解析直接调 `fr_ensure_config`，它把返回值丢弃。于是：一个在第 N 行有语法错误的配置文件，前 N-1 行的条目（含 `[forensics.custom]` 的任意 argv 步骤、`[forensics] autorun` 列表）会在 `forensics custom/autorun` 里照常执行，操作者只在 stderr 看到一行解析错误（且 autorun/custom 的输出里不一定显眼）。
- 危害：中低。配置文件本身须过信任校验（exe 目录//etc 须 root 属主 + 非组/他人可写，config.c:603 起）才能进这个路径，所以这不是外部注入面；但“坏了一半的配置按一半生效”是 fail-open 语义，与工具其余部分的 fail-closed 不一致，且 custom 步骤是以当前身份（常为 root）执行任意 argv。
- 建议修法：`fr_ensure_config` 在解析失败时清空已加载条目（或记一个 `g_cfg_broken` 标志，使 custom/autorun 拒绝执行并报错）；回归测试：写一个“前半合法 custom 步骤 + 后半语法错误”的配置文件，断言 `forensics custom` 拒绝执行。

### P2-7 — `ops_ff` / `ops_recent` 对不存在的目录静默报 0、退出 0（A8 同类）

- 文件：`src/ops.c:24-49`（`ff_walk`：`opendir` 失败直接 `return`，无计数无报错；`ops_ff` 随后打印“共 0 个匹配”返回 0）、`67-90`（`ops_recent` 同款）。
- 问题：`ff <模式> /不存在的目录` 与 `recent 24 /不存在的目录` 都输出“共 0 个…”，退出 0。
- 建议修法：opendir 失败时（至少对显式给出的根目录）打印错误并返回非零；与 forensics search 的 A8 处理对齐。

### P2-8 — txn Windows 分支的拷贝/摘要写盘仍用裸 `fopen("w"/"wb")` 跟随重解析点（Windows-only，未在真机验证）

- 文件：`src/core/txn.c:847`（Windows `copy_file_bytes`：`fopen(dst, "wb")`）、`:1313`（Windows `manifest_write_digest`：`fopen(dp, "w")`）、`:1393`（Windows `round_manifest_append`：`fopen(mp, "a")`）。
- 问题：POSIX 分支对同一批路径都已改成 `O_NOFOLLOW`/`mkstemp`+rename（txn.c:889、1048、1332），Windows 分支仍是裸 fopen；注释称“Windows 模型不解析符号链接”，但重解析点（symlink/junction）在 Windows 上真实存在，`ccs_win_is_reparse_point` 判据在 `atomic_write` 的 Windows 分支里是有的（txn.c:655 起），这里却没用。备份目录本身虽有重解析点预检（main.c:2707 起、txn.c:1930 起），但备份目录**内部**预置的 `.manifest` 链接或快照镜像链接不在预检范围内。
- 危害：中低。须攻击者事先能写备份目录内部（备份目录是 0700 且建后复验，见 txn.c:1930-1955），且本项只在 MinGW 原生 Windows 构建上才成立（本机未验证）。
- 建议修法：Windows 分支在写前同样调 `ccs_win_is_reparse_point` 预检目标与摘要文件，命中即拒绝；或把 POSIX 的“unlink 后 O_EXCL 重建”口径搬到 Windows（`fopen("wx")`，util.c:921 的 `ccs_fopen_nofollow` 已有 Windows 实现）。

### P2-9 — `copy_file_bytes_checked` 对已存在的硬链接目标做 `O_TRUNC` 原地截断（与 `eng_write` 的 nlink 检查不一致）

- 文件：`src/core/txn.c:953`（`open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600)`，无 nlink 检查）、对照 `src/engine/posix.c:504-513`（`eng_write`：`fstat` 校验 `st_nlink == 1`，否则拒绝）。
- 问题：快照镜像路径在全新 0700 备份目录内，正常情况下 dst 不存在或为上次快照的普通文件；但若攻击者/误操作在备份目录内预置了指向系统文件的硬链接（同文件系统内硬链接不跨目录限制——备份目录与目标须同 fs 才行，实际是同一目录树内），`O_TRUNC` 会截断硬链接另一端的内容，随后快照内容被写进去。`eng_write` 早就修了同款问题（D4-S8），这里漏了。
- 危害：低。须先攻破备份目录写权限（0700 + 属主校验），且硬链接须与备份目录同文件系统。
- 建议修法：打开后 `fstat` 校验 `S_ISREG && nlink == 1`（与 `eng_write` 同口径），不符则 unlink 后 `O_EXCL` 重建；或直接改用 `O_EXCL` 创建（快照镜像本应每次新建）。

### P2-10 — `restore_entry` 对链接条目不恢复链接自身的属主（lchown 缺失），且链接目标内容写盘前未校验目标父目录信任

- 文件：`src/core/txn.c:1596-1625`（悬空链接还原：重建 `symlink` 后直接 `return 0`，无 `lchown`）、`1641-1676`（非悬空链接还原：重建链接、随后 `atomic_write(dest...)` 写**快照目标**内容；`dest` 由快照 `link_target` 词法拼接，含 `..` 时不规范化）、对照 `src/core/txn.c:1054`（`move_file_preserving` 对链接分支有 `(void)!lchown(tmp, ...)`）。
- 问题：两点。（a）链接本身的 uid/gid 在快照里有登记（manifest `L` 记录含 uid/gid），但还原时只重建链接不恢复属主——root 下还原后链接属主变成执行者，与“元数据保真”承诺不符（文件分支是先 chown 再 chmod 的，txn.c:1695-1703）。（b）写目标内容时只对“用户可控命名空间”做了 `open_parent_dir_nofollow` 校验（txn.c:1682-1688），系统路径走跟随语义；`dest` 是词法拼接（含 `..` 分量时由内核解析），`atomic_parent_chain_trusted` 只验直接父目录字符串，`..` 会让“直接父目录”算错（如 `/etc/../x` 的父目录被算成 `/etc/..` 即 `/`，恒可信）。
- 危害：低。（a）是元数据保真缺口；（b）须快照本身被污染（manifest 有 sha256 摘要校验，undo_read_manifest/undo_parse_manifest 会拦）或链接目标在快照后被换指——换指后 `read_snapshot_mirror` 的 sha 校验仍会拦内容，但父目录校验的 `..` 算错是真实存在的逻辑瑕疵。
- 建议修法：（a）重建链接后补 `lchown`（仅 root）；（b）`dest` 在写盘前先做词法规范化（消 `..`/`.`）再算父目录信任，或复用 `open_path_nofollow` 的逐段解析。

### P2-11 — Mint：deb-src 行也被算作仓库存在 → 误报 PASS

- 文件：`src/vendor/linux/checks_mint.c`（`mintsrc_check_deb_line`）。
- 问题：`have_mint_repo` / `have_ubuntu_security` 对 deb-src 行也置位（Debian 文件明确排除 deb-src）；`.sources` 的 stanza 路径从不检查 `Types:`——纯 deb-src 的 stanza 也算仓库存在。
- 建议修法：与 Debian 文件对齐——存在性判定排除 deb-src；`.sources` 路径检查 `Types:` 含 deb。

### P2-12 — Mint：`strstr(uri,"ubuntu")` 兜底会误伤第三方仓库

- 文件：`src/vendor/linux/checks_mint.c`（`mintsrc_check_deb_line` / stanza 路径）。
- 问题：URI 含 "ubuntu" 即视为 Ubuntu 仓库。例：Docker 的 `download.docker.com/linux/ubuntu`、suite 为 `stable` → 被判“错误代号”FAIL，fix 会把它注释掉。
- 建议修法：只匹配 ubuntu.com / archive.ubuntu.com / 已知镜像域名（或 URI 路径段恰为 ubuntu 发行版），第三方厂商仓库按 allowlist 豁免。

### P2-13 — `kernel_modules` 自相矛盾的 PASS（sv_free 后用 count）

- 文件：`src/vendor/linux/checks_v1.c:1124–1125`；`src/util.c:140–145`（`sv_free` 会把 `sv->n` 清零）。
- 问题：`sv_free(&miss)` 在 `if (!bad && !miss.n)` 之前调用，`miss.n` 已被清零 → 只要没有模块已加载，"危险内核模块均已黑名单且未加载" 的 PASS 恒成立，哪怕 15 个模块都没进黑名单。
- 动态复现证据：dry-run 与 `./ccs-audit scan --only kernel_modules` 均同时出现 WARN“危险模块未加入 modprobe 黑名单：cramfs … 等 15 项”与 PASS“均已黑名单且未加载”。
- 建议修法：先读 `miss.n` 再 free，或把判定移到 free 之前。

### P2-14 — `mask_secrets` 把 `APT::...` 的发现详情抹成 `APT:***`

- 文件：`src/util.c`（chpasswd 载荷规则：行首标识符 + `:` + 非空格 → `name:***`）；`src/report.c:63`（对发现详情应用 mask_secrets）。
- 问题：`APT::Periodic::Update-Package-Lists...` 命中该规则 → dry-run 中 unattended_upgrades 的两条 FAIL 显示为不可读的 `FAIL APT:***`（缺失 Update-Package-Lists / Unattended-Upgrade 的具体信息被抹掉）。A 组用 `scan --only unattended_upgrades --json` 复核确认：JSON 中两条 msg 字面就是 `APT:***`，脱敏发生在 `report_add`（`src/report.c:62-64`），故文本/JSON/计划输出全受影响，两条不同的 FAIL 无法区分。
- 建议修法：要求 `:` 后的值不紧跟另一个 `:`（或豁免 `::`）。

### P2-15 — `home_directory_perms` 对 `nobody` 误报 FAIL，修复排队 `mkdir -p /nonexistent`

- 文件：`src/vendor/linux/checks.c:4163`（scan）、fix 侧。
- 问题：scan 跳过 uid<1000（root 除外），但 `nobody` 的 uid 是 65534 → 被检查；其 home `/nonexistent` 不存在 → FAIL。fix 排队 `RUN_REQ mkdir -p /nonexistent`（两份独立的 dry-run 计划输出中均可见），且新建的 home 不做 chown/chmod 到对应用户。真实 fix 会在文件系统根目录建出一个字面意义上的 `/nonexistent` 目录。
- 建议修法：排除 nobody/系统账户（uid 65534、nologin shell、`/nonexistent` 等有意不存在的 home）；新建目录时 chown 到用户并设模式。

### P2-16 — Debian/Mint 源检查不要求 `-updates` 仓库

- 文件：`src/vendor/linux/checks_debian.c`（`debian_security_sources`）、`src/vendor/linux/checks_mint.c`（`mint_sources_policy`）。
- 问题：两者都只要求主源 + 安全源。Debian Key 第 18 项要求 sources.list 含全部三个仓库（main、-updates、-security）+ apt upgrade；缺 `-updates` 时仍 PASS。
- 建议修法：把 `-updates` 纳入必备仓库集合（Debian）/ 期望（Mint）。

### P2-17 — dry-run 计划静默跳过 FAIL 项，汇总不说明原因

- 文件：`src/vendor/linux/checks_v1.c:288`（`quarantine_ok()` = `destructive() && quarantine_enabled`）、计划输出汇总。
- 问题：默认配置 destructive=false 时，所有隔离类修复返回 2（“跳过（前置条件不适用）”）：media_files（300 个文件 FAIL）、suspicious_files、orphan_files、unowned_files、prohibited_software。计划汇总仍写“成功 41”，不提最高风险的 FAIL 项因 destructive 未开启而被跳过；头部只说 destructive 会限制破坏性动作。
- 建议修法：跳过原因写明门控（“destructive 未开启”），汇总里单列“因前置条件跳过的 FAIL 项”清单。

### P2-18 — `accounts_hygiene` 与 `permissions` 对 /etc/shadow 0640 的判定自相矛盾

- 文件：`src/vendor/linux/checks.c`（`scan_accounts_hygiene`：`(st.st_mode & 0077) != 0` 即 WARN“权限 %04o 过宽（组/其他可读）”；`DEFAULT_MODES`：`/etc/shadow` 0640）。
- 问题：0640 在 permissions 项是 PASS（且与 Debian Key 第 14 项的 chmod 640 一致），在 accounts_hygiene 项是 WARN“过宽”。该 WARN 没有对应的 fix（`fix_accounts_hygiene` 不 chmod shadow），所以不会自动震荡；但操作员看到 WARN 手动改成 0600 后，permissions 项反而 FAIL（要求恰好 0640），且 CP 若按 Key 方法精确比对 640 也可能扣分。
- 建议修法：统一口径——hygiene 的 shadow 判定改为 `mode & 0007`（仅 other 可读才告警）或与 permissions 基线一致（0640 合格）。

### P2-19 — 配置替换式收集：`[linux.sysctl] params` / `[linux.permissions] file_modes` 一设即丢整个默认基线

- 文件：`src/vendor/linux/checks.c`（`collect_sysctl`、`collect_modes`）。
- 问题：配置列表非空时**整体替换**基线，不合并。用户只写一条（如只加 `tcp_rfc1337=1`）会静默丢掉全部 16 条 sysctl 基线 / 7 条权限基线。EV 机制只追加 syncookies/ip_forward（sysctl）与 /etc/shadow（permissions），补不回来。
- 建议修法：配置列表改为“基线 + 覆盖/追加”语义（同键覆盖、异键追加），或在文档与加载时对替换语义明确告警。

### P2-20 — Mint `expected_ubuntu_codename` 是“期望优先”（与 Debian 刚修好的 fact-first 相反）

- 文件：`src/vendor/linux/checks_mint.c`。
- 问题：profile 期望值优先于 os-release 事实——Debian 文件注释里明确说这是刚修掉的 P2 bug 的旧写法。目前无 shipped profile 设置 `expected_ubuntu_codename`（grep 已验证），故仅为潜伏问题；若将来某 profile 写 jammy，Mint 22（noble）机器上正确的源会被误判。
- 建议修法：与 Debian 文件对齐，改为事实优先、期望仅作校验。

### P2-21 — forensics `search` 把 UTF-16 文本当二进制跳过

- 文件：`src/core/forensics.c:3076`（`search_file`：前 4 KB 含 NUL 即按二进制跳过）。
- 问题：UTF-16LE 文件（Windows 镜像常见：记事本/.reg/日志文本）含大量 NUL → 关键词被漏掉。无 UTF-16 回退。注：`fr_add` 对详情应用了 mask_secrets（forensics.c:383–384），此前对搜索片段泄密的怀疑已排除——不是问题。
- 建议修法：NUL 检测后尝试 UTF-16LE/UTF-16BE 解码再搜；或对含 NUL 的文件做宽松文本提取。

### P2-22 — guesser 的排序噪声与上限

- 文件：`src/core/guesser.c`。
- 问题：(a) `gr_pattern_backdoor` 交叉校验用裸 `strstr(detail,"nc")`（与 P1-14 同类子串问题）；(b) `gr_susp_cmd_marker` 用子串匹配（"curl"、"/tmp/"、"/dev/shm"）会给合法路径加分；(c) `gr_object_needle` 要求 basename ≥4 字符**且含点**——无扩展名的后门二进制永远拿不到交叉证据加分；(d) `guesser_run` 把收集上限 `fo.limit = 500` 条，超限无截断提示（只有时间预算耗尽才有提示）——排在 500 条之后的 planted 文件会被 guesser 静默漏掉。
- 建议修法：(a)(b) 改词元级匹配；(c) 放宽到无扩展名可执行文件；(d) 超限时在输出中注明“已截断”。

### P2-23 — Cinnamon 安全：看不到用户级 dconf 覆盖

- 文件：`src/vendor/linux/checks_mint.c`（`cinnamon_security`）。
- 问题：只读系统 dconf 默认值（`/etc/dconf/db/*.d`，gdm.d 除外）；用户 `~/.config/dconf/user` 二进制库明确不在范围（PASS 文本里也写了）。用户级把锁屏禁用会被漏掉。
- 建议修法：如需覆盖，解析用户 dconf 库或至少在输出中注明“未检查用户级覆盖”。

### P2-24 — `config.c`：`cfg_parse_stream` 语法错误时保留已解析的部分条目；pack 合并校验忽略 `cfg_load` 返回值

- 文件：`src/config.c`（`cfg_parse_stream`）；`src/main.c:~1835–1838`（pack 路径）。
- 问题：解析出错返回 -1，但已解析的条目留在全局 store 里。profile 加载在 rc!=0 时中止（已验证，运行时安全）；但 main.c 的 pack 路径在做合并校验时**忽略 `cfg_load` 返回值**——格式错误文件的部分条目可能进入合并 store 并通过 schema 校验 → 烘焙出被截断的配置。
- 建议修法：解析失败时回滚本次解析的全部条目；pack 路径检查 `cfg_load` 返回值。

### P2-25 — `cfg_get_bool` 对无法识别的值静默返回默认值

- 文件：`src/config.c`。
- 问题：拼错的布尔值无任何告警。destructive=false 方向是 fail-closed，但其他位置的拼写错误会静默翻转行为。
- 建议修法：无法识别时记一条 WARN（或在 strict 模式下报错）。

### P2-26 — `media_collect` 的 300 命中上限按精确计数呈现

- 文件：`src/vendor/linux/checks_v1.c:~4921`（`media_collect`）。
- 问题：命中上限 300、每目录遍历上限 20000 文件，均无“已截断”提示——“发现 300 个媒体文件”是下界，却按计数呈现。
- 建议修法：超限时在详情里注明“≥300，已截断”。

### P2-27 — AppArmor enforce 比率的分母忽略“其他”模式

- 文件：`src/vendor/linux/checks_debian.c`（apparmor）。
- 问题：pct = enf/(enf+comp)；如 1 个 enforce + 0 个 complain + 50 个 unconfined → PASS“全部 1 个 profile 为 enforce 模式（另有 50 个其他模式）”。
- 建议修法：分母计入全部已加载 profile，或把“其他模式”数量写进判定条件。

### P2-28 — Debian 支持状态表硬编码判定基准日 2026-12-01

- 文件：`src/vendor/linux/checks_debian.c`（`debian_support_status`）。
- 问题：LTS 截止日期写死在代码里并以 2026-12-01 为基准日；bullseye LTS 已于 2026-08-31 结束，表会随时间腐烂（当前判定正确）。
- 建议修法：把版本生命周期表移到配置或按发布日+固定年限推导。

### P2-29 — minlen/remember 的修复落点与 Mint Key 方法不一致（判分器接受度未知）

- 文件：`src/vendor/linux/checks.c`（`passwd_current_minlen` 读任意数据行的 minlen；fix 只往 pam_pwquality 行追加 minlen；`fix_pam_pwhistory` 把 remember 写到 pam_pwhistory.so 行）。
- 问题：scan 能检测到 Mint Key 放在 pam_unix.so 行的 minlen=10（因 scan 读任意数据行），功能上正确；但 fix 的落点与 Mint Key 第 11/12 项的方法不同（Key：minlen=10 与 remember=5 都在 pam_unix.so 行；工具：minlen 在 pam_pwquality 行、remember 在 pam_pwhistory.so 行）。Debian Key 的方法与工具一致（pam_pwquality 行）。CP 判分器是否接受等效配置未知。
- 建议修法：Mint profile 下把 minlen/remember 写到 pam_unix.so 行（与 Key 方法一致），或在文档中注明等效性假设。

### P2-30 — A4 非 root 回归断言无效（用户审查 3.4 第 4 项，本轮动态核实成立）

- 文件：`tests/selftest_fix20261210k_a4a10.c:100`（`fexists` = `access(path, F_OK)==0`）、`:209-293`（`test_a4_unreadable_subdir`，`:280` 的 `CHECK(fexists(qsec))`）。
- 问题：夹具把 `qsub` 设为 0000，`CHECK(fexists(qsec))` 断言锁内文件仍在隔离区。非 root 进程对 0000 目录无遍历权限，`access(qsec)` 必然 EACCES，故该 CHECK 在非 root 下恒假——不是“测不到”，而是“注定 FAIL”（`CHECK` 宏 `:57-60` 直接 `g_fail++`，不跳过）。root 分支（fork + setuid 子进程跑 undo，父进程 root 做 CHECK）不受影响，断言在 root 下有意义。
- 动态复现证据：单组 harness（树内已编译 `.o` 链接）跑 a4a10 组，root 下 FAIL 0，`runuser -u nobody` 下 `FAIL test_a4_unreadable_subdir:280 (fexists(qsec))`、组 FAIL 1 SKIP 0。B 组的 nobody 全量自检亦复现此 1 条残留 FAIL。
- 注意（未解的张力）：按代码 + 单组动态验证，非 root 全量自检跑到 a4a10 与 trust/win 组时应各记 FAIL；但用户审查称非 root 自检“主组 FAIL 0”。可能用户非 root 运行的二进制/模式与 79307e4 全量 selftest 不一致，或“主组”口径不含这几组。本轮以单组 harness 与 B 组 nobody 全量结果为准， tension 如实记录，待修复轮核对用户当时的运行方式。
- 建议修法：非 root 分支改断言方式（如以 root 身份复核、或改为断言 undo 返回码与输出而非直接 stat 锁内文件），使该回归测试在非 root 下也能验证它声称验证的行为。

### P2-31 — pack_parent_0770 测试依赖账户私有组（用户审查 3.4 第 5 项，本轮核实成立，且比用户所写更强）

- 文件：`src/main.c:1934-1955`（`pack_gid_is_private`）、`1967-2041`（`pack_check_out_parent_trusted`）；`tests/selftest_fix20261207e_trust.c:442-509`、`tests/selftest_fix20261208f_win.c:65-117`。
- 问题：本机 nogroup（gid 65534）确被 sync、_apt、nobody、dhcpcd 四账户共用主组；代码按设计正确拒绝（`pack_gid_is_private` 要求“该 gid 的全部主组用户有且仅为当前用户、且 `gr_mem` 无他人”）。动态证据：harness 直接调 `pack_check_out_parent_trusted`，root 下 0770 root:root 允许（rc=0）、0770 root:nogroup 拒绝（rc=-1）；nobody 下 0770 nobody:nogroup 拒绝（rc=-1）。因此该测试的放行用例在非 root 下恒假——`only_root_gid0` guard 只检查 gid 0，未覆盖非 root 情形，测试在设计上假定以 root 运行。B 组的 nobody 全量自检亦复现此 2 条残留 FAIL。
- 建议修法：放行用例的 guard 补非 root 情形（组非私有则 SKIP），或把“共享组拒绝”与“私有组放行”拆成与运行身份无关的断言。

### P2-32 — TMPDIR=/tmp 时警告自相矛盾（用户审查 3.4 第 6 项，本轮核实成立）

- 文件：`src/main.c:2774-2790`。
- 问题：启动时检查 `TMPDIR`，若 lstat 失败/非目录/非属主/组或他人可写即打印“ccs-audit：警告：TMPDIR %s 不可信（…），已忽略，临时文件改用 /tmp”并 `unsetenv("TMPDIR")`。`/tmp` 模式 1777（他人可写）恒触发该分支，而回落目标恰好就是 `/tmp`。代码注释（`:2776-2778`）自己承认：“TMPDIR=/tmp 本身也会被 unset（1777 他人可写），但回落目标同样是 /tmp，行为不变。”
- 动态复现证据：`TMPDIR=/tmp ./ccs-audit --version` 每次都打印该警告随后正常输出版本号；`env -u TMPDIR` 则无警告——行为确实没变，只有误导性警告。
- 建议修法：TMPDIR 恰为 /tmp 时不警告（或改措辞为“TMPDIR=/tmp，已按默认处理”）。

### P2-33 — pack 清理遗漏：mkdtemp 失败时未删除已创建的临时输出文件；临时目录固定用 /tmp 不理会 TMPDIR（用户审查 3.4 第 9 项，本轮核实部分成立）

- 文件：`src/main.c:2439-2440`（`cmd_pack` 内嵌 ccs-audit.conf 流程）；`:2211`、`:2439`、`:2499`（三处临时目录硬编码 `/tmp`）。
- 成立的部分：此时临时输出文件 `workp` 已建好（父目录内 mkstemp + 自复制 + chmod，见 `~2410-2420`），`mkdtemp("/tmp/ccs-pack-XXXXXX")` 失败时直接 `return 1`，未 `unlink(workp)`——而同一函数内其余全部失败路径都 `unlink(workp)`（如 `:2447-2449`、`:2457`、`:2473-2478`）。残留的是一份完整自复制二进制（~12 MB），落在输出目标的父目录。三处临时目录全部硬编码 `/tmp`，不理会 TMPDIR（即使 TMPDIR 是可信目录也被忽略）。
- 不成立的部分（用户原话需修正）：`src/main.c:2212`（`pack_embed_extra` 的 staging mkdtemp）不漏：mkdtemp 失败时 stage 尚未建出，无物可删；且调用方 `cmd_pack:2473-2478` 在 `pack_embed_extra` 返回非零时 `unlink(workp)`。`:2502` 的 marker mkdtemp 失败路径同样 `unlink(workp)`。`pack_embed_extra` 内部 `done:`（`:2300-2306`）也 `rm_rf(stage)`。
- 建议修法：在 `:2439-2440` 的失败路径补 `unlink(workp)`；临时目录改走可信 TMPDIR（与 main.c 启动时的 TMPDIR 校验一致），回落 /tmp。

### P2-34 — 静态 shell 命令入队接口生产无调用方，却编进发布二进制（用户审查 3.4 第 10 项，本轮核实成立）

- 文件：`src/core/txn.c:2274`（`txn_queue_run_static`）、`:2279`（`txn_queue_validate_static`），声明 `src/core/txn.h:110-112`；执行点 `txn.c:3740-3762`（词法切分 + `eng_shell(a->cmd_static)`）；`cmd_static` 只在 `queue_static`（`txn.c:2256-2271`）里赋值。
- 问题：全 `src/` 内零调用方；仅测试调用（`tests/selftest_fix20261207e_txn.c:641-644`、`tests/selftest_fix20261208f_txn.c:186-196`、`tests/selftest_m5_win_b.c:1561`；另 `tests/selftest_win11_e.c:1418` 断言某函数体内不含它）。其中 `txn_queue_validate_static` 连测试调用方都没有，只有定义+声明。生产路径一律走 argv 形态 `txn_queue_run_steps`（如 `src/custom.c:324,351,370`、`src/vendor/bsd/checks.c:410`）。静态串是唯一能走到字符串形态 `eng_shell` 的生产入口。确实编进发布二进制：`nm ccs-audit` 显示 `T txn_queue_run_static`、`T txn_queue_validate_static`、`t queue_static`、`T eng_shell` 均存在。
- 建议修法：从发布构建去掉——删两个公开函数 + `queue_static` + `struct action.cmd_static` 字段 + `txn.c:3740-3762` 的静态串执行分支 + `shell_lex_split` 的一处调用（另一处在 `queue_static` 内，随之消失）；`eng_shell` 本身保留（custom.c:217 仍用）。主要成本在测试侧：3 个测试文件直接调用 `txn_queue_run_static`，删除后须同步改测试（或把这些回归断言改走 argv 入口）。

### P2-35 — 自检残留 /tmp/ccs-selftest-*（用户审查 3.4 第 8 项，本轮核实部分成立）

- 文件：`tests/selftest.c:3438`（主沙箱 mkdtemp）、`:3706`（正常完成路径 `rm_rf(g_sandbox)`）；`tests/selftest_fix20261210k_a2a3.c:580-588`、`tests/selftest_m2_cp19.c:1294-1300`、`tests/selftest_m2_depth.c:748-754`（组沙箱 runner 尾部无清理）。
- 残留属实，且不止失败时才有（比用户所写范围更大）：当前 /tmp 有 37 个 `ccs-*` 残留（8×`/tmp/ccs-m2cp19-*`、8×`/tmp/ccs-m2depth-*`、7×`/tmp/ccs-fix20261210k-a2a3-*`、5×`/tmp/ccs-selftest-*` 主沙箱，共 2145 个文件）。组沙箱无条件泄漏（成功跑完也留）：a2a3、m2cp19、m2depth 三组沙箱的 runner 从不清理。主沙箱正常完成路径会清理（`:3706`），现存 5 个应来自被杀/中断的运行——受控实验证实：成功跑完的自检（3b，02:42–02:45 UTC）前后快照零新增残留。
- orphan_files 是否扫出——部分成立（需修正用户的说法）：`src/vendor/linux/checks_v1.c:2401-2455` 的 orphan_files 只报“属主 uid/gid 在 passwd/group 里查无此人”的**常规文件**（目录与链接跳过），默认扫描目录含 `/tmp`。绝大多数残留属主是 root:root，**不会**被扫出。但残留里确实有能被扫出的：`/tmp/ccs-selftest-9takOn` 内 2 个常规文件属主为 uid 1234:gid 4321（自检 chown 夹具，`tests/selftest.c:2333` 附近），`getent passwd 1234` / `getent group 4321` 均无记录——这两个文件满足 orphan_files 的全部命中条件。
- 另：cp-manifest 失败路径的 `/tmp/ccs-selftest-final-*.log`（Makefile 在自检 FAIL 时于 `rm -f` 之前即退出）必残留，本机现存 3 个即属此类。
- 建议修法：三组沙箱 runner 尾部补清理；cp-manifest 失败路径改用 trap 保证删临时日志；自检结束时清掉本轮产生的所有 `ccs-*` 临时物。

### P2-36 — A1：undo 预览本身仍未实现（只做拒绝；deep8 报告自认）

- 文件：`src/main.c`（`cmd_undo` 开头的 --dry-run 拒绝，`557afd0`）。
- 问题：A1 的修复是“在支持 undo 预览前直接报用法错误”，符合审查原文的验收条件，不算违约，但功能缺口仍在：`fix`/`auto` 有 dry-run 预览，`undo` 没有。操作者无法在不执行的情况下预览一次 undo 会还原什么。
- 建议修法：实现 undo 预览（只列出将还原的条目与目标，不写盘），或至少在拒绝文案里说明预览功能的计划；不要长期把“拒绝”当作“修复”。

### P2-37 — A10：返回 3/4（回滚不完整）在 CLI 层面不可达，中断分支无覆盖；CLI 级复现仍缺失

- 文件：`src/core/txn.c`（`txn_commit` 五态 0/1/2/3/4；`snapshot_into` 在镜像复制失败时不登记该条目，`free(e.path); return -1`，在 `snapvec_push` 之前）；`src/main.c:1158-1159`（cmd_fix）、`1326-1327`（cmd_auto）两处摘要接线。
- 问题：本轮补做了中断分支（返回 2）的 CLI 级复现——16 个 16 MB 文件 custom check 真实 fix，中途 SIGTERM：红绿完全相同（rc=2、成功 3/失败 13、13 条“收到中断信号，还原本项修改”，被中断项文件均无标记），证明返回 2 支路早于 A10 已正确，不是本次修复的区分证据。返回 3/4 在 CLI 层面**不可达**（已通读代码确认，不再强行尝试）：`snapshot_into` 在镜像复制失败时不登记该条目，故“装满备份目录让快照失败”的设想不成立——动作会在修改前失败，回滚无物可还，`bad=0`，返回 1 而非 3；`restore_entry` 的失败模式（镜像读不到、目标被换成非空目录、symlink 目标被改）没有任何生产 fix 或 custom fix 步骤能在提交内制造（rm/mv/cp 被快照守护拦，unlink 不被拦但没有任何 fix 步骤会排队 unlink；custom fix 只有 fs_append、fs_comment、chmod、quarantine、svc、sysctl，没有任意 unlink 与失败步骤）。返回 3/4 的证据只剩 txn 层自检 T1（绿 37 PASS/0 FAIL，含 rc==3、bad==1；报告称 38 个 CHECK，数出 37 条，差 1 条未深究，0 FAIL 是关键）。审查原文要求“在同一条 CLI 路径上检查最后的摘要、保留快照路径和失败项计数”，该验收仍未达成；中断分支（返回码 2/4）无自检覆盖。
- 建议修法：给 txn 层加一个可注入的回滚失败故障点（测试专用，如环境变量闸门，与 A4/A10 的 `/usr/bin/unlink` 故障注入同款做法），使返回 3/4 能在 CLI 路径上复现并断言摘要、快照路径与失败计数；或把 T1 级别的故障注入扩展到覆盖返回 4。

### P2-38 — A2：用 `stable` 别名的非官方 URI 被当作未归类（只警告），是有意接受的漏报面

- 文件：`src/vendor/linux/checks_debian.c:549`（`suite_is_known_debian_suite()`；`stable`/`testing`/`unstable` 是 APT 套件别名而非代号，有意不列入）。
- 问题：用 `stable` 别名的非官方 URI 被当作未归类只警告，意味着这类源的代号错误既不 FAIL 也不修。deep8 报告自认此为残余。
- 建议修法：对 `stable` 别名源至少做 URI 归属判定（debian.org 族的 `stable` 按代号校验，非官方 URI 的 `stable` 仍只警告但要在输出里说明“未归类、未校验”），不要让“只警告”看起来像“已校验通过”。

### P2-39 — A9：孤立代理项 `\ud800` 仍接受（解码为 U+FFFD）

- 文件：`src/diff.c`（`parse_json_string`）。
- 问题：deep8 报告自认“孤立代理项 `\ud800` 仍接受（解码为 U+FFFD，与 Python 一致）”。措辞含糊：Python 的 `json.loads('"\\ud800"')` 确实接受并返回含 lone surrogate 的字符串，但 Python 是保留原样，不是解码为 U+FFFD；“与 Python 一致”只在“接受”这一层成立，在“解码结果”这一层并不一致。
- 建议修法：明确契约——要么拒绝孤立代理项（与“非法 `\u` 退出 2”一致），要么在文档里写明“接受并解码为 U+FFFD（与 Python 的保留原样不同）”；不要用“与 Python 一致”一笔带过。

### P2-40 — B2：6 处覆盖缺口未修

- 文件：`tests/m7/b2-answer-key-coverage.csv`（6 行 `,GAP,`，本轮已用 grep 核对与报告文字一一对应）。
- 缺口（逐项代码核实属实）：Mint 公共 FTP 目录内容完整性（MP2，Linux 注册表无任何 FTP 相关检查）；Win11 Notepad++ 更新（W26）与清单“应用全部更新”（C-W04）（`win_installed_apps` 虽采集 `DisplayVersion`，但无任何检查把单应用版本与“最新版”比对；`win_windows_update_scan` 只验 Windows Update）；清单“按修改日期找用户文件夹”（C-W05，人工复核）；RDS 远程控制规则（C-W28，`scan_win_rdp_nla` 只查 `fDenyTSConnections`、`UserAuthentication`、`SecurityLayer`）；Apache ServerSignature（C-W29，Windows 注册表无 Apache 配置检查）。注：逻辑深读指出清单的 ServerSignature 在 Linux 侧已有 `svc_config` 覆盖（配置加固），C-W29 的缺口仅限 Windows 侧。
- 建议修法：按 Key/清单逐项补检查或明确标注“人工复核项、不由工具判定”，不要长期留在 GAP 里无声。

### P2-41 — `win_required_software` 只查 DisplayName（子串匹配），`InstallLocation` 采而不用；且不在 windows-server 启用集内

- 文件：`src/vendor/windows/checks_win_b.c:2301–2321`（`win_b_required_software_missing()`，`csv_has_substr(required[i], apps[j].name)` 子串匹配）、`:820`（应用枚举已取回 `InstallLocation`（`LOC=`），但判定函数只比 `name`）。
- 问题：子串匹配有误报 PASS 风险——"Chrome" 命中 "Google Chrome"，同名/近似名应用即可满足必需项。且它是 win_b 检查，**不在 windows-server 启用集内**（Server 2022 上可经第 09 步 `--only` 触达）。
- 建议修法：判定改为“名称精确/规范化匹配 + 安装路径校验”（至少对路径存在性做校验）；或把子串匹配的宽松语义写进文档与 CSV 备注；评估是否应纳入 windows-server 启用集。

### P2-42 — B5：容器 root 轮 chown-to-nobody 缺口、容器非 root 轮 APE 探针组 SKIP（unshare 缺口未覆盖、不是已修复）

- 问题：deep8 报告自认——容器 root 轮 4 条 chown-to-nobody FAIL 是容器前提缺口（userns-remap 的 subuid 范围 `1000:64536` 不覆盖 65534），宿主 root 轮 0 FAIL；容器非 root 轮 APE 探针组因树内无 baked `.com` 而 SKIP，其中的 `unshare -rm` 缺口（分片的 2 FAIL）在本轮容器复核中是未覆盖、不是已修复。另 `nft` 二进制在但 netlink 不可用（`mnl.c:60: Unable to initialize Netlink socket: Operation not permitted`），无自检断言依赖它。
- 建议修法：容器镜像补 subuid 覆盖 65534 或把 chown-to-nobody 用例改为 SKIP（注明前提）；APE 探针组在容器复核中应先生成 baked `.com` 再跑，不要长期以 SKIP 充数；`nft` netlink 不可用的前提应在文档里注明。

### P2-43 — B6：无树内回归测试，验证完全依赖树外替身

- 文件：`Makefile`（`4b00ea9` 仅改 Makefile，未新增/修改任何测试文件）；替身在 `~/workspace/v3-fix-k/b6-double/`（研读时仍在，但不在 git 管控内，虚拟机替换即可能丢失）。
- 问题：四项替身验证（本轮 B 组已用自建替身重跑 4/4 通过）全部依赖树外替身；复现组若只拿到源码树，无法重跑 B6 的验证。另：替身替代的是整个自检程序，真实自检失败时 `cp-artifact` 全流程是否拒发 manifest 未被验证。
- 建议修法：把替身验证转为树内测试（或至少把替身纳入交付材料/树内 `tests/`）；补一项端到端检查：临时注入一个必 FAIL 的自检断言后跑 `make cp-artifact`，确认无 manifest 写出（操作前须确保树能恢复干净）。

### P2-44 — B1：门禁覆盖不完整；“45/45 PASS”说法不准确；新发现 1 处门禁外疑似真 MinGW 错误

- 文件：`tests/win32-syntax-check.sh`（GATED 11 + INFO 9 = 20 个文件）；`tests/selftest_fix20261209j_win.c:53`；`.github/workflows/ci.yml`（windows job）。
- 问题：Windows job 实际编译 **107** 个唯一 .c 文件（SRC 字面 45 个 + `$(M1_TEST_SRC)` 62 个，经 `make -pn` 展开核实），门禁只覆盖其中 **20 个**，87 个未覆盖，包括 `tests/selftest.c` 及全部其他 `tests/*.c`。提交 `5ba3a34` 称“Stub -Werror pass over all 45 windows-job files: 45/45 PASS”——45 只是 SRC 字面量个数，漏了 `M1_TEST_SRC` 的 62 个文件；树内无该 45 文件复核的脚本或日志留存，无法复现该数字。B 组补做的全量 107 文件桩头 `-Werror` 复核（带 `CCS_SELFTEST_BUILD`，与真实构建一致）：**105/107**，仅剩 2 FAIL——`src/vendor/linux/checks.c`（已知桩头缺口，非真实问题）与 **`tests/selftest_fix20261209j_win.c:53`**：`error: 'struct stat' declared inside parameter list will not be visible outside of this definition or declaration [-Werror]`——该行 `extern int txn_test_copy_checked(const char *src, const char *dst, const struct stat *expect, char sha_hex[65]);`，而文件在 `_WIN32` 下不包含 `<sys/stat.h>`（`:46-50` 为 `#ifndef _WIN32` 守卫）；其包含链在任何一处都不声明 `struct stat`。真实 MinGW 下 `struct stat` 只在 `<sys/stat.h>` 中声明，因此这是一处**很可能在真实 MinGW -Werror 下同样报错**的同类问题。该文件在 `M1_TEST_SRC` 内，Windows job 的 `make gcc` 会编译它，但它不在 shipped 门禁的 20 个文件内，修复报告也未提及。另：34 条错误的完整清单未公布在树内（审查原文只给了 2 处行号引用），无法逐条复核；`tests/selftest.c` 本身在 107 文件桩头复核中为 PASS（桩头意义上的），但这不等于真实 MinGW 通过；桩头是本轮新补的（4 个新头文件），`win32-syntax-check` 的通过部分依赖于这些新桩头自身的正确性，存在“自己给自己出题”的循环论证风险。
- 建议修法：把门禁扩展到全部 107 个文件（至少把 `M1_TEST_SRC` 纳入 GATED）；修 `selftest_fix20261209j_win.c:53` 的 include；把 34 条错误清单与复核脚本入树；报告里把“45/45”更正为实际口径。**真实 MinGW 编译验证仍未做（本轮按红线未碰），此为最大残余，见 P0-1。**

### P2-45 — B2 软点：D5/W8 的 COVERED 实为代理映射，宜降为 PARTIAL

- 文件：`tests/m7/b2-answer-key-coverage.csv`。
- 问题：D5（Debian “管理员 rbaratheon 弱口令已改”→`passwd_policy`）与 W8（Win11 “josiah 弱口令已改”→`win_account_password_state`）标 COVERED：两处检查只能验证策略/账户有口令，事后无法验证“某用户的旧弱口令已换成强口令”（不知晓口令内容即无法判定强度）。此为代理映射，按表的 PARTIAL 口径更贴切。W5（ethan 已设口令）不同：账户“有口令 vs 空白”可直接验证，COVERED 合理。除 D5/W8 外，未发现第 7 处同类缺口；PARTIAL 行备注总体诚实。
- 建议修法：D5/W8 改标 PARTIAL 并注明“策略/账户状态代理，无法验证口令强度本身”。

### P2-46 — deep8 修复报告的证据链缺口（数字与可复现性）

- 问题（研读员核对，逐条属实）：
  1. 报告自称的 HEAD 标签已过期一位：报告多处写“本轮 HEAD 2c793aa”，但交付时树 HEAD 是 `79307e4`（报告文件本身的提交）；`f3cacd5..2c793aa` = 61 文件 +4466/−303 与报告一致，`f3cacd5..79307e4` = 62 文件 +4654/−303。`79307e4` 只加文档，验证数字不受影响，但状态行的归属须注明。
  2. A2/A3 红基线算术不自洽：报告称回归组 64 断言“修前红 32 PASS / 30 FAIL”——32+30=62≠64，缺 2 条断言无说明。本轮 A 组重跑红测 `red-a2a3` 得 PASS 32 / FAIL 30（与报告一致），绿 64/0；缺失的 2 条仍未解释（可能是 SKIP 或计数口径不同）。
  3. B5 分片修前 FAIL 总数与审查附录对不上，且无解释：审查附录 15 FAIL（主 3 + 扩围 12），报告分片复现修前 54 FAIL（主 3 + 扩围 51），多出的 39 条扩围 FAIL 是什么未解释。
  4. B5 组 CHECK 计数含糊：报告称“31 条 CHECK 调用（非 root 16、root 9、APE baked 11）”——16+9+11=36≠31，重叠口径未说明。
  5. A4/A10 修前全量自检的 6 FAIL 证明力打折：6 FAIL 全在 T1，而 `ac44aa6` 恰恰说明旧 T1 有 bug（“在快照创建前删了镜像，根本没触发失败路径”）；修前 6 FAIL 来自一个本身有 bug 的测试用例，修后 T1 被重写为故障注入；红基线数字不能直接当作“缺陷复现”的证据。
  6. 分片级动态复现证据（SUMMARY.md、repro-log/、logs/ 等）未入树，红/绿复现不可独立复核；A1、B4 的红基线数字缺失。§0 称“各分片自带动态复现（修前红、修后绿）”，§12 承认分片本地产物未合入主树——“逐一核对”的底稿不在交付物内。
  7. sanitizer 的 -O1 构建另有 3 处既往 `-Wformat-truncation` 警告（`src/core/forensics.c:3448/3905/4119`，最后改动在 2026-12-06 的 bef0604，本轮未碰；正常 `make gcc` -O2 构建 0 警告）——本轮已复核属实，见 P2-47 的一部分。
- 建议修法：修复报告补一节“数字口径说明”（HEAD 归属、红基线缺失条目、54 vs 15 的差额、31 vs 36 的重叠口径）；分片复现日志与夹具入树或随包附带；不要再用“全部修复”概括含设计取舍（A5）与未完全修复（A6/A10/B1）的轮次。

### P2-47 — fix --dry-run 计划输出的呈现问题：可执行项无 `[id]` 标注、dry-run 修复日志为空、重复排队

- 问题：两份独立通读（A 组 485 行、逻辑组 490 行，行数差 5 行未深究，应为时间戳/残留文件差异；汇总均为“成功 41，跳过 32，失败 0”）一致确认：计划输出本身结构完整、无漏项/错项/顺序问题；暴露的异常全部是代码逻辑问题（已列为 P1/P2 finding），不是计划生成器的格式问题。唯一属于呈现层面的问题是：可执行项的计划段**没有 `[id]` 标注**——只有跳过/无需动作的项打印 `[id] …` 行，带 `[dry-run]` 动作的项只打印动作行（如 bash.bashrc 的 FS_COMMENT 块无任何归属标题）；dry-run 时修复日志文件为空（0 字节），也无逐项归属。仅凭输出无法机械核对每项 FAIL 与动作的一一对应，须读代码归属。重复动作（幂等、轻微）：chrome 策略 `mkdir -p /etc/opt/chrome/policies/managed` + `FS_WRITE …/mint-audit.json` 连续出现两次；`FS_SET /etc/systemd/journald.conf: Storage=persistent` 出现两次；`FS_SET /etc/default/login.defs: UMASK 027` 出现两次；TMOUT 分别写入 `/etc/profile.d/zz-mint-audit-timeout.sh` 与 `/etc/profile.d/ccs-timeout.sh` 两个文件。
- 建议修法：可执行项的计划段补 `[id]` 归属标题；dry-run 修复日志写入逐项计划（或明确标注“dry-run 不写日志”）；对幂等重复动作去重或注明“重复但幂等”。

---

## 疑似、需进一步确认（未达到“亲手确认”标准，不计入分级）

1. **winget_id / winrm selector 的参数注入**：`winget uninstall --id <id>`（checks_win_b.c:1103-1108）里的 id 来自 `winget list` 输出第 2 列（checks_win_b.c:886）或注册表 `ID` 字段（checks_win_b.c:374），入库前无字符集校验；`winrm delete` 的 selector 由监听地址拼成（checks_win_e.c:2024-2029）。`win_quote_arg`（winutil.c:76）能防“拆成多个 argv”，但防不住以 `--` 开头的值被目标程序当作选项、或 selector 里 `+`/`?` 改写查询语义。须确认：winget 自身是否校验 id 字符集（其 manifest 规范要求 id 形如 `Publisher.App`，若强制则本项不成立）；winrm 地址是否只可能是 IP/主机名。未在 Windows 真机验证。
2. **自检模式的 PATH 继承**：`child_whitelist_path`（posix.c:124）在 `ccs_test_root_hooks_enabled()` 时原样返回操作者 PATH；PATH 含空分量（`::`、首尾冒号）或相对目录时，`child_exec_whitelisted`（posix.c:167-190）会把 `.` 当作搜索目录，以 root 执行 CWD 里的同名程序。触发须操作者自己的 PATH 已被污染，且只发生在 `selftest` 子命令下；生产路径用固定 PATH，不受影响。建议：自检模式也过滤空分量/相对分量。
3. **search_file 的 lstat→fopen TOCTOU**：`search_collect`（forensics.c:3138）用 lstat 判定常规文件后，`search_file`（forensics.c:3060）用 `fopen(path, "rb")` 跟随打开；两者之间文件被换成符号链接时，会读到链接目标内容。须目标目录可写才可利用，且 search 是只读操作；与 txn 层的 openat 防线相比此处无同款保护。建议：改用 `open(O_NOFOLLOW)` + fstat 复验。
4. **diff.c 的 `sev` 大小写**：`sev_rank` 用 `strcmp` 精确匹配 `FAIL`/`UNSUPPORTED`/`WARN`，小写 `fail` 会落到 PASS 级（P2-3 的一部分；此处单列为“须确认契约是否要求大小写敏感”）。
5. **minlen/remember 在 Mint 上的判分器接受度**（见 P2-29）：工具 fix 的落点与 Mint Key 方法不同，功能等效但判分器是否接受未知。需在真机/Mint 镜像上用 Key 方法对照验证，或直接按 Key 方法改。
6. **`unattended_upgrades` 的额外要求**：工具除 Key 要求的 Update-Package-Lists "1" 外还要求 Unattended-Upgrade=1。更严格、无害；但若 CP 只查前者，工具在仅配前者时误报 FAIL。需确认 Key 的判分方式（大概率只查前者，建议把后者降为 WARN）。
7. **防火墙回落的触发面**（见 P1-13）：stock CP 镜像通常无预载 nftables 规则集，触发面窄；需在带 nftables 的镜像上确认是否真会 PASS。
8. **`config.c` pack 合并校验忽略 `cfg_load` 返回值**（P2-24 的 pack 侧）：已确认代码路径存在，但未实际构造畸形配置文件验证是否真能烘焙出截断配置。需一次小范围 pack 测试确认。
9. **Mint `expected_ubuntu_codename` 期望优先**（P2-20）：无 shipped profile 设置该键，潜伏；需确认是否有未入库的 profile 在用它。
10. **`collect_sysctl` / `collect_modes` 的替换语义**（P2-19）：是否为有意设计（“配置即全量”）需与设计文档核对；若为有意，至少应在文档与加载时告警。

---

## 本轮查过、未发现新问题的方向（附查了哪些文件）

- **安全边界 / execve 环境白名单**：`src/engine/posix.c:86-190` 白名单只有 PATH（生产固定值）+ LC_ALL=C + DEBIAN_FRONTEND=noninteractive，自检模式另加两个桩变量且有 `ccs_test_root_hooks_enabled()` 闸门；`eng_shell`（posix.c:453）与 Windows `eng_shell`（windows.c:603）都拒含换行串；静态串入队有 `static_payload_check` + `shell_lex_split` 三道防线（txn.c:2243、3740）；`custom cmd_empty` 有配置开关 + 本次运行二次确认双门（custom.c:198-215、main.c:2878）。未发现新的环境透传或 shell 注入点。`cmd.exe /c echo`（checks.c:1839）的 record 经核实只含固定 yes/no/1/0/absent 字面量（checks.c:1781），无注入。用户审查称“命令注入面干净”（全项目仅两处走 shell 字符串：受门控的 custom cmd_empty，以及生产无调用方的静态命令串）——本轮核实一致，另见 P2-34。
- **路径穿越 / TOCTOU**：txn 层 `txn_path_safe`（txn.c:1090）、`open_path_nofollow` 逐段解析（txn.c:408）、`atomic_write` 的 mkstemp+rename（txn.c:557-760）、备份目录父链预检（txn.c:1863-1955）、输出目录逐段复验（main.c:613）、`pack -o` 的 H1 修复（main.c:1910-2140）、`init-config` 的 O_EXCL（main.c:2636）、forensics report 输出的 nofollow+denylist（forensics.c:5720-5900）均已覆盖；`atomic_write` follow=1 的 realpath→rename 竞态窗口在代码注释里已声明为残余（txn.c:575-585），不重复报。`mkdir_p` 跟随中间链接的问题只出现在工具自建的 0700 目录内，不构成新缺口。
- **JSON 解析与序列化**：`src/diff.c`（A9 已修尾逗号/非法转义/原始控制字符）、`src/vendor/linux/checks_v1.c:5501-5690`（`json_skip_string`/`json_match_brace`/`json_find_key_value`/`json_upsert_in_object`，H2 已修越界读，入口均有长度守卫；`replace_range` 有 size_t 下溢守卫）逐段读过，未发现新的越界读/写；`src/report.c:156` 的 JSON 输出经 `json_escape`（deep6 N4 非法 UTF-8→U+FFFD）处理。
- **正则/取证搜索**：`fr_walk_rec`（forensics.c:634）不跟随符号链接目录、深度上限 12、文件数上限 20000、二进制文件（前 4KB 含 NUL）只跳过本文件（F8 已修）、超大文件只跳过本文件；`search_file` 的 `getline` 行缓冲上限即文件上限 4 MiB；时间预算（P2-5）各节共享 deadline。未发现新的递归/循环/二进制漏报——除 P1-4 的“部分结果未报告”外。
- **平台分派 fail-closed**：`registry_platform_supported`（registry.c:234）+ cmd_scan/cmd_list_checks 的 OS_OTHER 拒绝、Windows 真实修复门（main.c:970）、baked auto 授权门（main.c:1228）、`--all` 绕过过滤是显式语义（main.c:199、522）均已核对；除 P1-1/P1-2/P2-1/P2-2 外未发现新的“解析了但不用”。
- **错误处理与退出码**：抽查 `txn_undo`（fails→cmd_undo 映为 2，main.c:2724）、`diff-scan`（用法错误 2，diff.c:239）、`pack` 各失败点删输出（main.c:2180-2560）、`manifest_write_digest` 失败即整轮 fail-hard（txn.c:1440）均有非零返回；除 P1-1/P2-4/P2-7 外未发现新的静默 0。
- **权限/所有权**：备份目录 0700 + 建后复验（txn.c:1942）、快照镜像 0600 + fchmod 兜底（txn.c:955）、manifest 0600（txn.c:1397）、还原先 chown 再 chmod 保 setuid（txn.c:1695-1703）、umask 未在任何处被改动（grep `umask` 只有检查项本身）——除 P2-10(a) 外未发现新问题。
- **日志/敏感信息**：`mask_secrets`（util.c:351）覆盖 password/token/PEM 私钥块；`DefaultPassword` 只报存在性不回显（checks.c:1810）；`chpasswd` 凭据走 stdin（设计 §3）；`win_autologin` 记录行只含 yes/no。未发现新的泄露点——除 P2-14 的过度脱敏（反向问题：该遮的没遮错，不该遮的遮掉了）外。
- **已验证正确 / 不是问题（逻辑深读查过，不报）**：A2/A3 在 Debian 文件中逻辑正确（禁用官方源只 WARN、厂商 suite 不判错）；`pam_lockout` 顺序检查正确；`passwd_current_minlen` 能检测到 Mint 的 pam_unix 行 minlen；`svc_config` PermitRootLogin 与 Debian Key Q22 一致；`fix_mounts` 的 fstab 写操作无数据丢失；`fix_world_writable_files` 0666→0664 与 scan 语义一致；`fix_kernel_modules` 同时写 blacklist 与 install 可收敛；`debian_release_identity` 的空版本守卫、fact-first、`expected_debian_codename`、A2 禁用段处理、A3 厂商源正向分类均正确；`gdm3_security`、`lightdm_slick_security`、`mintupdate_policy` 无问题；forensics 的 F8 修复、A8 显式起点检查、部分结果提示均存在，`fr_add` 对详情做 mask_secrets 不泄密；`config.c` 信任链（nofollow open + 同 fd fstat、baked/ambient 抑制、`cfg_get_int` 拒绝尾随垃圾并告警）fail-closed；cron/at 权限与 log_file_permissions 的 0755/0640 判定是 CIS 基线严于 Debian 默认，按设计；`log_health` 的 >99 MiB 启发式在 CP 镜像上按设计；`system_hardening` 的 dpkg diversion / 本地 CA 是本沙箱宿主假象；forensics procs 能标出监听 1337/31337 的进程（Mint Q1 的 python 后门监听检测有覆盖）。

---

## §5 用户审查的核实结果（单列）

用户 2026-12-10 21:27 上传的 4 页 PDF 审查总结（对象 79307e4，全文 `~/workspace/v3-fix-l/user-review-2026-12-10.md`）逐项核实如下。用户已确认通过的项本轮不再重复复现、直接采信；以下逐项写是否成立与本轮的复现证据。

### 用户已确认通过的项（采信；括号内为本轮是否独立复核）

| 用户确认项 | 本轮处理 |
|---|---|
| A1 undo --dry-run（动态运行，报用法错误，退出 2） | 独立复现确认已修复（红 rc=0 真实还原 → 绿 rc=2 拒绝） |
| A6 scan 跨平台 --only（输出带 ID 的“本平台不适用”，退出 2） | 独立复现确认已修复；fix/auto 侧仍未修复（P1-1） |
| A8 forensics 不存在的起点（报“起点不可访问”，退出 1） | 独立复现确认已修复 |
| A9 diff-scan 畸形 JSON（6 种变体均退出 2；正常差异退出 1；相同退出 0） | 独立复现确认已修复（尾逗号/非法转义红 rc=0 → 绿 rc=2） |
| 源码可追溯（源码树 SHA-256 与 manifest 一致；bundle HEAD 与解压源码逐文件一致） | 独立核实确认（两份 manifest 哈希一致、source_commit 79307e4、bundle HEAD 79307e4、source_tree_sha256 重算一致） |
| 随包 Debian APE（沙箱运行 --version、show-config 正常，内嵌 6 条目与 manifest 一致） | 独立核实确认（内嵌 6 条目哈希全匹配；树副本 cp-artifact [1/5]–[5/5] 全过） |
| dry-run 无副作用（fix --dry-run --yes --all 未改动 /etc/passwd、shadow、sshd_config，md5 比对） | 采信；本轮两份独立 dry-run 计划输出通读（485/490 行）未发现与帮助文本冲突的动作，但发现计划本身含 `RUN_REQ mkdir -p /nonexistent`（P2-15）与 `FS_WRITE ubuntu.sources`（P1-5）——dry-run 不执行故无副作用，真跑则有 |
| ASan + UBSan（全量自检，无任何 sanitizer 诊断） | 基本确认，带一处保留：UBSan 全绿（PASS 10064/0 FAIL，诊断 0）；ASan 的 Makefile 目标两轮均被并行撞锁污染，未拿到干净全绿记录，ASan 诊断 0，泄漏检测开的手工跑 PASS 9905/0 FAIL/泄漏 0。Makefile 目标默认 `detect_leaks=0`，实测泄漏检测开亦干净 |
| fuzz（项目自带 4 个入口，每个语料 0 崩溃、0 超时加 500 轮变异） | 独立复现确认（2000 变异轮 + 119 语料轮，新崩溃 0、超时 0） |
| 非 root 自检 B5 已修（nobody 运行，主组与画像信任组的原 15 个失败已消失，主组 FAIL 0） | 独立复现确认（nobody 串行主组 0 FAIL，B5 组 16/16，附录 15 条全消；root 串行 0 FAIL）。但有一处张力：本轮 B 组 nobody 全量自检残留 3 FAIL（含 A4 非 root 断言 ×1，见 P2-30），与用户“主组 FAIL 0”的说法存在口径差异——可能用户运行的二进制/模式与 79307e4 全量 selftest 不一致，或“主组”口径不含 a4a10/trust/win 组；以本轮实测为准，待修复轮核对 |
| 命令注入面干净（全项目仅两处走 shell 字符串：受门控的 custom cmd_empty，以及生产无调用方的静态命令串） | 独立复核一致；静态命令串接口生产无调用方已核实为 P2-34 |

### 用户发现的问题（逐项核实）

| 用户项 | 本轮结论 | 证据 |
|---|---|---|
| 高：Windows 无可用产物（win .com manifest 写 engine none，纯 POSIX APE，在 Windows 上明确拒绝运行；MinGW 从未验证） | **成立**，列为 P0-1 | manifest 字段、分派代码（posix.c:769-782、main.c:652-677）、文档三处一致；文档诚实，无误导措辞 |
| 中：自检依赖宿主 systemd（无 systemd 沙箱 root 跑 30 FAIL：28 个 m2_shared/m3s_roles + 2 个 shardd unshare/mount，夹具缺陷） | **成立**，列为 P1-18 | 本机命名空间复现 35 FAIL，其中 28 个分项数与用户精确一致；shardd 的 2 个本机未复现（本机嵌套 mount 可用），机制属实；Containerfile `RUN make selftest` 会失败（代码级判断 + 复现佐证，未跑 docker build） |
| 中：fix/auto 跨平台 --only 仍静默空跑（修复报告已列为残余，用户确认仍在） | **成立**，列为 P1-1 | 三份独立复现一致（A 组、B 组记一笔、深挖组），红绿完全相同 |
| 中低：隔离区还原绕过 manifest 校验 | **成立**，列为 P1-17 | 代码 + 动态双重确认（manifest 外 evil.txt 被整目录 undo 静默覆盖 victim 内容，退出 0；显式路径对照拒绝） |
| 低：A4 非 root 回归断言无效 | **成立**，列为 P2-30 | 单组 harness：root FAIL 0，nobody 下 `FAIL test_a4_unreadable_subdir:280` |
| 低：pack_parent_0770 依赖账户私有组 | **成立（比用户所写更强）**，列为 P2-31 | harness 直接调函数确认；非 root 下放行用例恒假，guard 未覆盖非 root 情形 |
| 低：TMPDIR=/tmp 警告自相矛盾 | **成立**，列为 P2-32 | `TMPDIR=/tmp ./ccs-audit --version` 每次打印警告，行为没变；代码注释自己承认 |
| 低：sanitizer 下 forensics.c 3 处 -Wformat-truncation（2026-12-06 bef0604 以来的既有警告，默认 -O2 构建 0 警告） | **成立**，见 P2-46(7) | ASan 构建日志 3 处（3448/3905/4119），均为“可能截断”防御性警告；默认 -O2 构建 0 警告 |
| 低：自检后 /tmp/ccs-selftest-* 有残留 | **部分成立**，列为 P2-35 | 残留属实且组沙箱每次成功跑完都漏（比用户所写范围更大）；主沙箱成功跑完零残留（受控实验）；orphan_files 只能扫出其中 2 个文件（用户说法需修正） |
| 低：pack 在 mkdtemp 失败时未删除已创建的临时输出文件、临时目录固定用 /tmp/ccs-pack-XXXXXX 不理会 TMPDIR | **部分成立**，列为 P2-33 | `:2439-2440` 的 workp 泄漏成立；用户所指的 `:2212` 站点不漏（已核实）；三处临时目录硬编码 /tmp 属实 |
| 低：静态 shell 命令入队接口生产无调用方 | **成立**，列为 P2-34 | 全 `src/` 零调用方；`nm` 确认编进发布二进制；去掉可行，代价小 |

### 用户未覆盖、本轮已补的部分

- **checks_debian.c 优先审**：A2/A3 在 fake-root 上动态复现完成（`unshare -rm` 内绑定挂载伪造的 Debian 12 `/etc/os-release`、`/etc/debian_version`、整个 `/etc/apt`、`/var/lib/dpkg`；7 夹具 × 红绿 × 扫描/dry-run/真实 fix/复扫全矩阵干净），双双已修复；修复队列与源文件字节已核对（供应商源绿端 0 动作、字节不变；已知错误源红绿同修且 md5 相同）。生产 CLI 无 fake-root 入口（`CCS_AUDIT_ROOT` 只在 selftest 下生效），此次是用 mount 命名空间绕过的；宿主 `/etc/apt` 未受影响。
- **A5、A7、A10 与 B1–B4、B6 的动态复现**：全部补上（见 deep8 总表；A10 的返回 2 已 CLI 复现，返回 3/4 在 CLI 层面不可达，见 P2-37；B1 除外，只做代码审查 + win32-syntax-check）。
- **fix --dry-run 计划输出全文**：两份独立通读（A 组 485 行、逻辑组 490 行，汇总“成功 41，跳过 32，失败 0”），结论一致：计划结构完整、无漏项/错项/顺序问题；暴露的异常全部是代码逻辑问题（P1-5、P1-14、P2-13、P2-14、P2-15、P2-17），不是计划生成器的格式问题；唯一呈现层面问题是 P2-47（无 `[id]` 标注、日志为空、重复排队）。
- **checks_debian.c、checks_mint.c、checks_v1.c、forensics.c、guesser.c、config.c 的逻辑正确性**：全文深读完成，新确认判分不一致共 13 项（P0×1 + P1×12），另有 P2 级问题 19 项（见 P0-2、P1-5–P1-16、P2-11–P2-29）；Debian 侧相对完整（缺口 3 处），Mint 侧缺口集中。Win11 检查代码（`src/vendor/windows/checks*.c`）不在本次任务的文件清单内，未读——secpol/审计/服务项未验证，见 §6。

---

## §6 本机无法验证的事项（不要声称验过没验的东西）

1. **真实 MinGW 编译**：从未验证，永久关闭（本机已试过一次且无可用结果；本轮按红线未获取工具链、未跑真实编译、未派人去做）。P0-1 与 P2-44 的全部 Windows 构建结论都只是代码审查 + 桩头语法检查。`win32-syntax-check` GATED 11/11 通过不代表 MinGW 通过；全量 107 文件桩头复核 105/107 也不代表 MinGW 通过。
2. **Windows 真机**：无 Windows 机器/VM。A5 的 `IsWindows()` 命中分支、P1-3 的 CWD 优先搜索、P2-8 的 Windows 分支裸 fopen、Win11 Key 的 secpol/审计/服务项（第 11–25 项）均未在真机验证。包内 win `.com` 在 Windows 上的拒绝行为本身也未在真机跑过（只核实了分派代码与 manifest 标注）。
3. **macOS 真机**：无 macOS 机器。macOS CI job 已在 fad813b（未在已交付包内），未跑过、未 push；P2-4 的 OS_OTHER 零断言 exit 0 只在代码层面确认，未在 macOS 上跑过。
4. **GitHub Actions 全流程**：仓库无 remote，`gh` 未登录；CI windows job 从未跑过（见 release-checklist A14）。本轮只读了 `.github/workflows/ci.yml` 的相关段落。
5. **M7 真机验收（CP19 TR2 镜像）**：TR2 镜像本身未给，本机无虚拟化。B2/B3/B4 的验收是夹具/契约测试（mock transport、静态 `qemu-img -l` 文本、假 dpkg 状态），不是真机验收；三份 Answer Key 的交叉核对是静态逐项点数，不是镜像上的判分复核。检查项本身对 CP 镜像的判分正确性（除本轮静态逻辑审查发现的 13 项不一致外）仍需真机镜像验证。
6. **从解压出的交付包重建验证**：被系统 execution-risk 检查拦截，未完成（见文首“被拦截项”）。树副本上的 `make gcc` 0 警告、`make selftest` 0 FAIL、`cp-artifact`/`cp-artifact-win` 全过不能替代这一步。
7. **真实 QEMU**：本机无 QEMU（未安装，不装）。B3 的 11/11 契约测试用静态 `qemu-img -l` 文本夹具；B4 的 12/12 用假 ssh/scp 垫片。
8. **Mint 21 / Debian 12 真机镜像**：本机为 Ubuntu 24.04 沙箱。逻辑深读的 Mint/Debian 判分结论（P0-2、P1-5–P1-16、P2-11–P2-29）是代码 + Answer Key 交叉核对，未在 Mint/Debian 真机镜像上跑过 fix；P1-5、P1-10、P1-14、P2-13 等有 dry-run/CLI 动态复现的除外（均在 Ubuntu 沙箱上，宿主假象已逐项排除并注明）。
9. **Docker 容器复现**：本轮 dockerd 已死（`docker` 命令不存在），按要求未自行恢复。B5 的容器复现（Debian 12 uid 501）未做，改用宿主 nobody 串行自检验证；Containerfile 的 `RUN make selftest` 会失败是代码级判断 + 命名空间复现佐证，未实际跑 `docker build`。
10. **ASan Makefile 目标的干净全绿记录**：两轮均被并行撞锁污染，未拿到；泄漏检测开的手工跑已是 0 FAIL/0 泄漏。如需干净记录，须在机器完全安静时重跑 `make selftest-asan`。
11. **cosmocc 重建 APE**：用户未从 cosmocc 重建 APE，只验证了产物与 manifest、源码树的一致性；本轮树副本的 `make cp-artifact` / `cp-artifact-win` 已重建并通过（产物哈希与 manifest 一致），但从解压包重建的一步被拦截（见第 6 条）。

---

## 附录 A：Answer Key 交叉核对结论（逻辑深读）

### Debian 12 Key（22 计分项 + 惩罚项）
- 已覆盖且判定正确：用户清理（athorne/pbaelish 删除、jlannister 出 sudo、bselmy 进 queensguard）、PASS_MIN_DAYS 7、minlen=12（pam_pwquality 行）、faillock（3 文件 + pam-auth-update）、nullok 移除、syncookies=1、ip_forward=0、/etc/shadow 640、20auto-upgrades、源三仓库（见缺口）、apt 升级、mp3 清理、wireshark/aisleriot purge、netcat 后门（cron + 进程 + /usr/bin/nc.traditional）、PermitRootLogin no。
- **缺口**：(a) `-updates` 仓库不作必备（P2-16）；(b) apache2 禁用零覆盖（P1-11，4 分）；(c) 取证 Q1 的 ROT13 答案无法由 decode 产出（P1-9，6 分）；(d) vsftpd 禁用有覆盖且正确。
- 注：Debian Key 的 minlen 落点（pam_pwquality 行）与工具 fix 一致；`unattended_upgrades` 的额外要求（Unattended-Upgrade=1）超出 Key 第 17 项（只要求 Update-Package-Lists "1"），属更严格、无害（见疑似第 6 条）。

### Mint 21 Key（第 1–27 项，第 5 项缺失于原文）
- 已覆盖且判定正确：用户清理（jonas 删除、wells 出 sudo、chage -M 90 briar——见 P1-12 的年龄误报、marketing 组创建与成员、root 空密码锁定）、minlen=10 与 remember=5 的 scan 检测（落点与 Key 方法不同，见 P2-29）、faillock、nullok 移除、ASLR=2、syncookies=1、ufw、OGG 清理、zod 后门（rm + pkill；监听检测见 forensics 1337 标出）、FTP 公共目录惩罚条款（工具不删 FTP 公共目录，无此风险）。
- **缺口/冲突**：(a) vsftpd 被主动停用（P0-2，-5 分惩罚 + Q25 的 4 分）；(b) nginx/squid/dovecot 禁用零覆盖（P1-11，8+ 分）；(c) doona/xprobe/pyrdp-master.zip 零覆盖（P1-10，9 分）；(d) tcp_rfc1337=1 零覆盖（P1-15，4 分）；(e) vsftpd 仅匿名配置零覆盖（P1-16，4 分）；(f) `.sources` fix 损坏（P1-6）与 `Enabled: no` 忽略（P1-8）；(g) deb-src 误算存在（P2-11）与 ubuntu 子串误伤（P2-12）；(h) 取证 Q1/Q2/Q3：Q1 后门路径属 guesser/forensics 范畴；Q3 steghide/MD5 不在工具设计范围（不适用）；decode 的可读性问题见 P1-9。
- Key 原文自相矛盾处（记录，不算工具问题）：第 13 项说 README 要求 marketing 组，括号内又写“multiverse”；第 23 项正文 purge doona/xprobe，括号内又写桌面上的 Wireshark/Ophcrack；第 10 项 nullok 移除示例行中无 nullok 可见。工具按正文语义实现是合理的。

### Win11 Key（32 项 + 惩罚项）
- Windows 检查代码不在本次任务文件清单内，未读——secpol/审计策略/服务禁用/共享/USERS$ 等项（第 11–25 项）**未在本轮验证**。
- 本轮确认的 Win11 相关项：取证 Q3 需 ROT13→reverse，工具 decode 缺 reverse 且可读性字典拒掉正确答案（P1-9，6 分）。Q1（端口 139）与 Q2（共享 IPC）的判定逻辑属 forensics procs/listeners 范畴，本轮未深读到对应判定（仅确认 1337/31337 监听标出存在）。
- 惩罚项（lockout <5、Chrome/Notepad++ 非默认位置）与工具无关。

### 清单（cyberpatriot-checklist.txt，8 页学生队清单）
- 清单的 Windows 部分（secpol：history 24、max age 60–90、min age 1、minlen 14+/10、复杂度开、可逆加密关；lockout 30 分钟/阈值 10/重置 30 分钟；WWW Publishing/SMTP/MS FTP 禁用；WinRM 未加密流量禁、RDS 远程控制禁）与 Mint 部分（min age 2、minlen 10、remember=3、FTP root 权限、OpenSSH 禁用、更新管理器自动、FTP 用户 SSL 登录、X2GO 安装、Firefox/Thunderbird 更新）多为 Windows 检查代码或未覆盖项，不在本轮文件清单内，未逐项验证。
- 清单中与本轮文件清单交叉且已确认的：Apache ServerSignature Off（`svc_config` 有覆盖，配置加固）；Mint minlen=10/remember=3——注意清单写 remember=3，而 Mint Key 第 12 项要求 remember=5，工具默认 5 与 Key 一致、与清单不一致（以 Key 为准）；“应用全部更新”与“按日期找用户文件夹”属 deep8 已记录的 B2 覆盖缺口（6 项未修），本轮未重复报。
- 总体：三份 Key 与清单的 Linux 侧计分项中，**本轮新确认的判分不一致共 13 项（P0×1 + P1×12），另有 P2 级覆盖/呈现问题 19 项**；Debian 侧相对完整（缺口 3 处），Mint 侧缺口集中（vsftpd 反向 + 5 类零覆盖 + 2 处源解析缺陷）。

## 附录 B：修复建议顺序（供修复轮参考）

1. **决策 Windows 路线（P0-1）**：做原生 MinGW 构建并在 Windows VM 真机验证，或明确把 Windows 排除出交付范围并写进文档。决策前不要再发布含 win `.com` 的包。
2. **修 Mint 判分逻辑（P0-2、P1-5–P1-16）**：先拆 vsftpd 的 deny 清单（按平台），再修 Ubuntu 误判、Mint `.sources` 损坏与 `Enabled: no` 忽略、persistence 正则、password_age、防火墙 UFW 要求，补齐零覆盖项（doona/xprobe/pyrdp、apache2/nginx/squid/dovecot、tcp_rfc1337、vsftpd 仅匿名配置、-updates 仓库）。
3. **给 fix/auto 与 --platform 补 fail-closed（P1-1、P1-2、P2-1、P2-2）**：与 scan 的 A6 处理对齐，建一张“子命令 × 可用选项”表。
4. **修测试夹具与交付流程（P1-18、P2-30、P2-31、P2-35、P2-42、P2-43）**：探测不到 systemd 时用 SKIP 而不是 FAIL；unshare 用例改为先试 mount 是否可行；A4 用例让非 root 路径也能核实隔离区文件；0770 用例先检查组是否私有，否则跳过；组沙箱补清理；B6 替身转树内测试。
5. **隔离区还原走 manifest 校验（P1-17）**，或把差异写入帮助文本。
6. **其余 P1（P1-3、P1-4）与 P2**：Windows 裸命令名进白名单；取证 walk 完整性计数共用化；其余按 P2 列表逐项清理（含 TMPDIR 警告、forensics.c 3 处警告、自检残留、pack 失败路径清理、静态 shell 接口去掉）。

## 附录 C：证据文件索引

- 本报告：`docs/review-v3-deep9-2026-12-10.md`（未提交，只留未跟踪文件）。
- 工作笔记（`~/workspace/v3-deep9/`）：`notes-fix-report.md`（395 行，deep8 报告研读）、`notes-build.md`（构建与自检验证全过程）、`notes-repro-a.md`（A1–A10 复现，159 行）、`notes-repro-b-pkg.md`（B1–B6 复现与交付包核对）、`notes-new-issues.md`（全树新问题深挖）、`notes-user-review-lows.md`（用户审查低项核实）、`notes-logic.md`（检查逻辑正确性深读 + Answer Key 交叉核对）。
- 各步原始日志（`~/workspace/v3-deep9/`）：`step1-gcc.log`、`step2-selftest.log`、`step3a-asan.log`、`step3a-asan-retry.log`、`step3b-asan-leakon.log`、`step3c-ubsan.log`、`step3d-gcc-restore.log`、`step4-fuzz.log`、`step5a-cp-artifact.log`（被重启杀死）、`step5a-cp-artifact-retry.log`、`step5b-cp-artifact-win.log`、`step6-win32-syntax.log`、`s1-nosystemd.log`；复现夹具与日志：`repro-a/`（a1.sh、a4.sh、a689.sh、a6fix.sh、a23-fakeroot.sh、a10int/、fakeroot-run2.log、selftest-green.log、dryrun-all.txt）、`b1-all107.log`、`b1-all107-macro.log`、`b6-double/`、`b6-out/`、`pkg-verify/`（交付包解压副本，只读核对用）、`tree/`（源码树副本，构建/自检用）。
- 计数：P0 × 2，P1 × 18，P2 × 47；疑似、需进一步确认 10 项。deep8 十六项：已修复 12 项（A1、A2、A3、A4、A7、A8、A9、B2、B3、B4、B5、B6），未完全修复 3 项（A6、A10、B1），设计取舍 1 项（A5）。
