# 深度审查 deep4（2026-12-06）

- 审查对象：`~/workspace/ccs-kit-v3/ccs-kit/`，git 提交 `42f8cbc`，工作树干净
- 审查方式：五路并行分工（回归验证 / 内存安全·解析器 / 信任边界·TOCTOU·子进程·终端 / 事务·取证·自检 / Windows·CI·供应链）+ 协调员独立抽查验证
- 只审不修：未改 `src/`、`Makefile`、CI、`configs`；未提交、未打包
- 本报告路径：`docs/review-v3-deep4-2026-12-06.md`

---

# 结论

项目整体仍是 deep3 判断的延续：工程质量明显高于一般脚本型 CyberPatriot 工具，前四轮的高危修复绝大多数真实兜住（本轮逐项复核，见“已验证有效的部分”），且本轮在原生构建 + ASan 下跑出 **0 FAIL、0 sanitizer 报错**。

但本轮发现 **1 个 P0（功能性，非安全漏洞）与 13 个 P1**，其中 5 个有动态验证。最值得先修的三件事：

1. **P0：`install -d -m 0755 /run/sshd` 被自家快照防线恒拒，sshd 修复在真机上永远失败**——`step_operands` 把 `-m` 的值 `0755` 当成文件操作数，`txn_path_safe("0755")` 拒绝相对路径 → 整项失败回滚；且 dry-run 与沙箱自检都走不到这条路，失败只会在真机上暴露。
2. **P1：M2 递归操作分类器只认精确 token，`rm -fr` / `find -delete` / `chmod -Rf` 等拼写同时绕过确认门、快照与 dry-run 不可回滚标记**——协调员用链接真实 `txn.o` 的 harness 动态证实 6 个向量全部漏网。
3. **P1：原生构建的 CWD 模板仍可经 `detect` + 继承链劫持画像**（Critical-1 残余）——恶意 `zz-evil.conf` 在原生构建下被自动选中并禁用检查项；baked APE 不受影响。

其余 P1 包括 forensics `--output` 硬链接截断、dry-run/日志换行注入、默认配置下递归权限修改零快照、fix_tier fail-open、guesser 时间预算从未启动、M4 拆分后“0 FAIL”掩盖未跑的组、H1 父目录检查误伤 0770 目录、Windows `%TEMP%` 可预测临时文件与子进程环境/超时问题、CI 从未跑过。

最终判断与 deep3 一致：**仍不适合直接认定为“生产可信/一键满分工具”**，但问题已从“信任边界有洞”转向“新修的防线自身有缺口 + 真实平台验证仍缺席”。P0 修好之前，不建议把 sshd 修复当作已验证能力。

---

# 一、本轮实际验证结果

## 协调员独立验证（git archive 副本 `~/workspace/deep4-scratch/verify/`，umask 022）

| 验证 | 结果 |
|---|---|
| `make clean && make gcc` | rc=0 |
| `make selftest` | rc=0，`^PASS` 行 **8516**，`^FAIL` 行 **0**，总行 SKIP 6 |
| harness（链接真实 `txn.o`，#include `txn.c` 调静态函数） | 见 P0/P1-4：`install -d -m 0755 /run/sshd` 在非 dry-run txn 下 guard 返回 **-2**（拒绝），dry-run 下返回 **0**（防线不生效）；`rm -fr`/`rm -rfv`/`chmod -Rf`/`find -execdir`/`find -delete`/`userdel -fr` 分类器全部返回 0（漏网），对照 `rm -rf`→1、`chmod -R`→2 正常 |
| 代码抽查 | P1-5（`fix_web_root` 在非 destructive 下也排队 `chown -R`/`find -exec chmod`，`txn_recursive_op_guard` 隔离开启即放行）、P1-6（`fix_tier.c:462-464` 未声明项默认启用，文件头注释第 13 行明文写着该语义）、P1-11（`forensics_budget_start` 只在 `forensics.c` 内 5 处，`guesser.c`/`main.c` 零命中）均与分工报告一致 |

## 回归验证方向的动态验证（独立副本，umask 022）

| 验证 | 结果 |
|---|---|
| 原生构建 + `make selftest` | rc=0，**PASS 8570 / FAIL 0 / SKIP 6**（与协调员的 8516 差值在 high2 组已知浮动区间内，两次均为 0 FAIL） |
| ASan+UBSan 构建（CI 口径 `-fsanitize=address,undefined -O1`，`detect_leaks=0`，`UBSAN_OPTIONS=halt_on_error=1`）+ 全量 selftest | rc=0，**PASS 8455 / FAIL 0，0 条 sanitizer 报错** |
| APE：`make cosmo` | rc=0，`ccs-audit.com` 5,537,972 B；其上做 H1/M1/Critical-1 真实产物复现全部跑通 |
| 34 个畸形配置 fuzz（截断/随机翻转/NUL 注入/重复拼接/10 万字符长行/去括号/空文件/5000 字符键值/二进制字节）经 `show-config` | 全部无 sanitizer 命中、无崩溃 |
| 恶意取证树（ANSI 文件名、250 字符文件名、13 层深目录、symlink 循环）经 `forensics timeline`/`guesser`/`find-media` | 全部 rc=0、0 sanitizer 命中 |
| 隔离空目录 `selftest` / `selftest-runtime` / `selftest-source` | 均为 rc=0、0 FAIL；但 `selftest-source` 为 **0 断言 exit 0**，总行 SKIP 不含 15 行 SKIP-GROUP（见 P1-10） |

## 信任边界方向的动态验证（独立副本，日志在 `~/workspace/deep4-scratch/trust/logs/`）

- forensics `--output` 硬链接截断复现成功（见 P1-1）；符号链接被正确拒绝作对照。
- 原生构建 CWD 恶意画像 `zz-evil.conf` 被自动选中、`users` 项被禁用（见 P1-2）；baked APE 下同场景无效。
- 含换行/ANSI 的文件名伪造出裸 `[PASS] FORGED-LOG-LINE` 行（见 P1-3）；`show-config` 画像名含 2 个原始 ESC 字节。

## 方法受限说明（诚实记录）

- 内存安全方向与事务/取证方向的两名审查员在开局 `cp -a` 复制含 `.git/hooks` 的主树时被执行风险检查拦截，按指示未对该副本执行构建/运行，故这两路的结论为**静态审计**（文件:行号 + 代码路径精确）；协调员随后在 `git archive` 副本（不含 `.git`）里独立动态验证了其中最强的两项（P0、P1-4），回归方向也在自有副本里跑了 ASan 全量自检与 fuzz。本报告中每个发现都标注了“动态”或“静态”，静态发现未冒充动态结论。
- 其余未能验证的部分见文末清单。

---

# 二、已验证有效的部分（前四轮修复逐项复核）

回归方向逐项核对了 deep（2026-12-05）、verify、Devin、deep3 四轮的全部发现。结论：**绝大多数已兜住**，下表只列关键项与残余；完整逐项表见分工汇报。

| 前轮发现 | 验证结论 |
|---|---|
| Critical-1 CWD 模板注入 baked 层 | **已兜住（baked）**。真实 APE 动态验证：恶意 `./configs/profiles/zz-evil.conf`（`[core]` 注入 + 恶意画像）完全无效，`disabled_checks (core)` 为空；`CCS_AUDIT_PROFILES_DIR` + baked 时 rc=1 拒绝；恶意 CWD 档位表与无恶意表时 `show-config` 输出逐字节无差异。残余只在原生构建（见 P1-2） |
| High-1 config/custom stat→fopen TOCTOU | **已兜住（POSIX）**。`config.c:406-452` 同 fd 打开+fstat+解析；`custom.c` 同口径。Windows 侧句柄级实现只在代码里，未编译、未真机验证 |
| High-2 undo 备份/manifest 无校验 | **已兜住**。`txn.c:1126-1180` manifest v2 + sha256 摘要；`main.c` cmd_undo 目录信任检查；high2 组实测 PASS 314 / FAIL 0。残余：`round_manifest_append` 先 O_NOFOLLOW 读首行、再 `fopen(mp,"a")` 跟随打开（P2，同 uid 外无窗口） |
| Medium-1 快照 symlink 竞态 | **已兜住**。`txn.c:744-792` lstat→nofollow→fstat 三重比对 |
| Medium-2 子进程输出无上限 | **已兜住（POSIX）**。`posix.c:115,130-160` 每流 4 MiB 截断 + 标记；`util.c:67-105` sbuf 256 MiB 上限与溢出守卫 |
| Medium-3 pack zip 子串计数 | **已兜住**。`main.c:1679-1702` 整行精确比较 |
| Devin P0-1 CI 计数断言 | **已兜住**。`tests/ci-list-checks.sh` → linux 118、windows 61、bsd 10，PASS |
| Devin P0-2 cosmocc 锁定 | **已兜住（逻辑层）**。`--dry-run` 与 VERSION 逐项一致；脚本读后校验大小 + sha256。真实 440 MB 下载未重跑 |
| Devin P0-3 运行时 schema 校验 | **已兜住**。`profile.c:1536-1557` baked 下恒 strict；34 个畸形配置 fuzz 全部干净拒绝/通过 |
| Devin P0-4 不支持平台默认按 Linux 扫 | **已兜住（代码 + 注入测试）**。`registry.c:233-243` OS_OTHER 返空表；macOS 真机未验证 |
| Devin P1-1 artifact 缺 generic.conf | **已兜住（APE 动态）**。正常 pack 产物含 generic.conf + fix_tier_defaults.conf；缺件时 allowlist 门禁触发 |
| Devin P1-2 git 元数据 | **已兜住**。bundle HEAD = manifest `source_commit` = `42f8cbce5bc343796d366efc3fb9a07f36d380e0`；产物 sha256 与 manifest 一致；`source_dirty: clean` |
| Devin P1-5 cmd_empty scan 期执行 shell | **已兜住**。`custom.c:183-202` 未二次确认时拒绝执行记 F_UNSUPPORTED |
| deep3 H1 pack -o symlink | **已兜住（核心攻击面）**。真实 APE 复现：`out.com -> victim.txt` 时 rc=1，victim 内容不变、链接仍在；正常 pack rc=0。修出两个新问题：0770 目录误拒（P1-12）、中间段 symlink 未检（P2） |
| deep3 H2 JSON 越界读 | **已兜住**。`checks_v1.c:5534-5549` 先判空；`-1` 不再转 `size_t`；`json_match_brace`/`json_skip_string` 入口 NULL guard；`json_find_key_value` 跳字符串字面量；upsert 所有权统一不再 double-free。ASan 下 json 组 77 断言全过。同类未修全：三处取值 helper 仍首个 `strstr` 匹配（P2） |
| deep3 M1 pack 缺件只警告 | **已兜住（APE + 原生动态）**。缺件时 validate-only rc=1 + `INCOMPLETE`，pack rc=1 无产物；件齐全时 rc=0 |
| deep3 M2 事务语义/递归删除 | **部分兜住**。门与树快照代码在位，超限拒绝非截断，txn 组 111 断言通过。但确认门可被簇拼写绕过（P1-4，动态证实）；目录自身 mode/owner 不还原（fix-d 自认）；`cmd_static` 不走门（树内 0 调用点，潜伏） |
| deep3 M4 selftest 拆分 | **部分兜住**。拆分本身工作，隔离下 0 FAIL 目标达成；但 SKIP-GROUP 行不计入总数、隔离 `selftest-source` 0 断言仍 exit 0（P1-10）；APE 下 source 组整组跳过掩盖底层错位（m4/m5/m6 在 APE 下 22/26/27 FAIL、`b_profile` 的 `strcmp(NULL)` 潜伏崩溃）未修——测试文件本身已补 NULL guard |
| deep3 L1 macOS fail-fast | **已兜住（逻辑验证，未真机）**。`make gcc UNAME_S=Darwin` 解析期即 `$(error)`、零编译 |
| deep3 L2 CI pin SHA | **checkout 已兜住**（`11d5960a…` 多源核实为 v4.4.0）；**msys2 未能核实**（见 P2，API 直查 403，未重试） |
| deep3 L3 签名/attestation | **部分兜住**。VERSION 如实写“下载者未知、独立复核无”；`ci_run_id` 已接入。但仍无任何签名/attestation（P2） |
| deep3 L4 git bundle | **已兜住**（bundle HEAD 与 manifest 一致） |
| deep3 P0-4 事务措辞 | **已兜住**。grep 未见残留的用户文案（历史报告除外） |
| deep3 P2-5 forensics 时间预算 | **部分兜住**。report/chains/antiforensics/CLI 分发均启动预算，62 断言通过。但 guesser 直调的收集器全无预算（P1-11：预算从未启动，比“绕过”更彻底） |
| verify 新发现 1 终端转义注入 | **部分兜住**。forensics/guesser/ops/report 已走 `fprintf_term`；但 `show-config` 仍裸打印（P2，动态证实 2 个原始 ESC 字节）；`main.c` 约 190 处裸打印未收敛 |
| verify 新发现 2 画像层自动选择绕过 | **已兜住（baked）**。残余：有 detect 条件的恶意画像仍能以更长继承链赢过底座（P1-2 证实原生构建）；非 baked 形态无白名单兜底 |

---

# 三、P0：发布前必须修

## D4-P0-1　`install -d -m 0755 /run/sshd` 被自家快照防线恒拒，sshd 修复在真机上永远失败（功能性）

位置：`src/core/txn.c:2199-2210`（`step_operands`）、`2262-2290`（`run_step_snapshot_guard` 的 mv/cp/install 分支）、`src/vendor/linux/checks_v1.c:4527-4530`（调用点）。

代码路径：

1. sshd 修复在 `!in_sandbox()`（即真机）时排队 `install -d -m 0755 /run/sshd`（`ONFAIL_CONTINUE`），随后是 `sshd -t` 校验（`ONFAIL_ABORT`）与 `systemctl reload`。
2. `step_operands` 只跳过 `-` 开头的 token，不识别 `-m` 这种带值选项，于是 `0755` 被当成文件操作数收集，操作数为 `["0755", "/run/sshd"]`。
3. mv/cp/install 分支先对 `0755` 调 `snap_operand` → `lstat` 失败 → `ensure_snapshots` → `txn_path_safe("0755") == 0`（相对路径）→ 返回 `-1` → 防线返回 `-2`。
4. `exec_chain`（`txn.c:2686`）对 `-2` 直接返回，不受步骤的 `ONFAIL_CONTINUE` 保护；`exec_steps` 原样上传 `-2`；`exec_action` 的 `V_RUN` 分支（`txn.c:2814`）对 `-2` 返回 `-1` → 本项失败并按快照回滚，**此前已排队的 sshd_config 修改也被一并回滚**。

动态验证（协调员，git archive 副本，链接真实 `txn.o` 的 harness）：

```text
install -d -m 0755 /run/sshd guard: got=-2 want=-2 OK
install -m 0755 /tmp/file guard: got=-2 want=-2 OK   # 同类：任何 install -m 形态都被拒
install -d /tmp/dir guard: got=0 want=0 OK           # 对照：无 -m 时通过
cp src dst guard: got=0 want=0 OK
```

为什么至今无人发现——三重盲区：

- 该步骤只在 `!in_sandbox()` 时排队，**沙箱自检永远走不到**；
- dry-run 下 `t->snap_dir` 为 NULL，防线首行即返回 0，**`--dry-run` 也看不出失败**（harness 在 dry-run txn 下测得 guard 返回 0）；
- `/run/sshd` 在多数真机上本来就存在，操作员会以为是环境问题而非工具 bug。

影响：只要 sshd_config 需要改动（该检查的 fix 主路径），真机上的修复项**必定失败**，且已做的配置修改被回滚，检查保持 FAIL。不是安全漏洞，是核心检查的修复能力在交付形态下系统性失效。

修复建议：`install` 分支按选项语义解析（`-d` 后、`-m`/`-o`/`-g` 的值都不是操作数），与 `sed_file_operands()` 同口径；补一条 `install -d -m 0755 <dir>` 的回归用例；顺带审计 `truncate -s` 之外其他带值选项命令。同类模式 `install -m 0755 <file>` 也会被同一 bug 误杀，一并覆盖。

---

# 四、P1：比赛使用前应当修

## D4-P1-1　forensics `--output` 可经硬链接截断任意可硬链接文件，且无父目录信任检查、无敏感目标拦截

位置：`src/core/forensics.c:5449-5480`（`fr_open_output_nofollow`）；同函数用于 `--json-output`/`--ndjson-output`（`forensics.c:5612-5628`）。

`open(path, O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW, 0600)` + 事后 `fstat` 只验 `S_ISREG`：符号链接被挡住了，但**硬链接不被挡**（`nlink` 未验），且没有任何父目录信任检查（与 scan 的 `ensure_out_dir`、`pack -o` 的 H1 修复口径不一致），也没有敏感目标拦截。

动态验证（信任方向，独立副本）：`victim.txt`（内容 SENTINEL）→ `ln victim.txt report.txt`，`forensics report --output report.txt`，rc=0，同一 inode 被 31018 字节报告覆盖，原内容销毁。对照：符号链接被正确拒绝（rc=1）。利用条件：攻击者须对 `--output` 所在目录可写，并能硬链接到目标（`protected_hardlinks=1` 时须对目标可写才可建链，面比 symlink 窄，故定 P1 非 P0）。同函数的另一面：`--output /etc/passwd` 以 root 身份执行会直接截断该文件（代码路径确认，未在真实敏感文件上复现）。

修复建议：复用 scan 输出目录信任检查（父目录 lstat、属主、非组/他人可写）；打开后验 `st_nlink == 1`；复用 `txn_undo_target_needs_yes` 的 denylist 拒绝敏感目标；已存在文件默认拒绝覆盖，须显式 `--force` 才截断；或改走父目录内 mkstemp + rename。

## D4-P1-2　原生构建 CWD 模板仍可经 detect + 继承链劫持画像（Critical-1 残余）

位置：`src/core/profile.c:184-214`（非 APE 保留 `./configs/profiles` 回退，仅 root 警告）、`src/core/detect.c:368-446`（最长链唯一命中即选中）、`profile_auto_select_eligible` 只排除无 detect 的 template 画像。

profiles-only 校验（`src/core/schema.c:1200`）只禁 `[core]` 等段，挡不住画像级字段：`disabled_checks`、`detect`、`inherits` 都在 `[profiles.*]` 段内，合法。

动态验证（信任方向，独立副本；CWD = 出厂 profiles + 攻击者文件）：`zz-evil.conf`（`inherits = general-linux`，`detect.0.on_command = uname -s / expect = Linux`，`disabled_checks = users`）→ `scan --only users --show-config` 输出 `selected_profile: zz-evil (source: builtin-template)`，`effective_disabled_checks: users`，users 项 DISABLED。范围：**baked APE 不受影响**（CWD 回退已移除，`CCS_AUDIT_PROFILES_DIR` 在 baked 下 fail-closed）；影响原生构建与未 bake 的 APE。注：继承 `cp-debian` 的版本因链上 `debian12` 的 detect（`/etc/debian_version` 须为 12.x）在本机不命中，需继承链上 detect 全命中才生效——攻击者可针对目标镜像调 detect 条件。

修复建议：template 来源画像不得参与自动选择（只允许显式 `--profile` 选中），或 template 画像的 `disabled_checks`/`enabled_checks` 须经 allowlist；原生构建以 root 运行时 CWD 回退也应 fail-closed，而不只是警告。

## D4-P1-3　换行注入：文件名可伪造扫描/修复输出行

位置：`src/util.c:558-590`（`sanitize_terminal` 只剥 ESC/控制字符，**保留 `\n`、`\t`**）；`src/core/txn.c:472-486`（`logf_` 只 `mask_secrets`，**完全不 sanitize**）；`txn_commit` dry-run 经 `logf_` 打到 stdout（`txn.c:2861`），真实修复经同一函数写 `fix-*.log`。

动态验证（信任方向）：世界可写文件取名为 `evil\n[PASS] FORGED-LOG-LINE\n\x1b[31mRED-INJECTED\x1b[0m.txt`，`fix --dry-run --only world_writable_files`：stdout 里干运行动行在 `evil` 后断行，随后出现裸的伪造行 `[PASS] FORGED-LOG-LINE`；od 证实干运行动行含裸 ESC 序列。扫描 finding 行同样在 `evil` 后断行、伪造行裸露（`grep -c FORGED-LOG-LINE` = 2：finding 一处 + dry-run 一处）。ANSI 在 ui/report 面已被 `sanitize_terminal` 挡住，只剩 dry-run/日志面裸奔。影响：比赛镜像里带换行/ANSI 的文件名是现实向量；伪造的 PASS 行可误导操作员与报告阅读者。

修复建议：`logf_` 改走 `sanitize_terminal`（或 `vfprintf_term`）；`sanitize_terminal` 对输出行内的 `\n` 转义/折叠（至少在单行语义的 finding/detail 行）。

## D4-P1-4　M2 确认门可被选项簇拼写绕过（动态证实）

位置：`src/core/txn.c:2543-2562`（`recursive_op_kind`）、`1697-1724`（`step_is_irreversible`，同一启发式复用）。

分类器只做精确 token 匹配：`"-R"/"--recursive"/"-r"/"-rf"`、`find` 只认 `"-exec"`。漏掉：`rm -fr`、`rm -rfv`、`rm -vrf`、`chmod -Rv`、`chown -RH`、`find … -delete`、`find … -execdir`、`find … -ok`、`userdel -fr`。其中 `find /path -delete` 最严重：门不拦、树快照不做、`irreversible` 标记也不打（dry-run 里不显示“（不可回滚）”）。

动态验证（协调员，harness 链接真实 `txn.o`）：

```text
rm -fr kind: got=0 (应为 ROP_RM=1)        rm -rfv kind: got=0 (应为 1)
chmod -Rf kind: got=0 (应为 ROP_PERM=2)    find -execdir kind: got=0 (应为 3)
find -delete kind: got=0 (应为 3)          userdel -fr kind: got=0 (应为 1)
rm -rf kind: got=1 OK                      chmod -R kind: got=2 OK
rm -fr irreversible: got=0 (应为 1)        find -delete irreversible: got=0 (应为 1)
```

树内调用点目前只用 `-rf`/`-R` 精确形式，故当前不可直接触发，属潜伏缺口；但它是公开的分类逻辑，任一新增调用点（或 custom 检查）都会无声绕过。另：`cp -r` 同样返回 `ROP_NONE`，且 `tests/selftest_fix20261206d_txn.c:247` 的 `test_d_classifier` 明确断言 `cp -r == 0`，等于把该口径锁死了（`cp -r` 的树复制只靠 `run_step_snapshot_guard` 登记操作数，而目录操作数被跳过）。

修复建议：选项解析改为簇展开（短选项逐字符拆，`-fr` 含 `r` 即递归；长选项 `--recursive` 已覆盖）；`find` 增加 `-execdir/-ok/-okdir/-delete/-fls` 等；`cp -r`/`mv` 目录形态纳入 `ROP_PERM` 类快照或显式拒绝；分类器测试补上述向量，并修正 `cp -r == 0` 的锁定断言。

## D4-P1-5　M2 确认门在默认配置下对递归权限修改是空转的：`chown -R` / `find -exec chmod` 零快照覆盖

位置：`src/core/txn.c:2629-2631`（门入口）；`src/vendor/linux/checks_v1.c:2923-2955`（`fix_web_root`）；`src/core/txn.c:2267-2320`（`run_step_snapshot_guard`）。

代码路径（静态，路径精确）：`txn_recursive_op_guard()` 在 `recursive_op_kind` 非 NONE 后，第一行即 `if (cfg_get_bool("core", "quarantine_enabled", 1)) return 0;`——隔离开启时直接放行，不做目录树快照。该逻辑只对**删除**有意义（删除在排队侧改走 quarantine），权限修改没有隔离等价物。`fix_web_root()` 在 `destructive()==false` 时也会排队 `chown -R -h root:root /var/www/html`（`ONFAIL_CONTINUE`）和两条 `find <rp> -xdev -type d/f -exec chmod 755/644 {} +`，即**默认 baked 配置也会执行**。此时快照防线：`chown` 分支对目录操作数 `snap_operand()` 直接跳过（目录不登记），`find` 在 `run_step_snapshot_guard` 里根本没有分支（返回 0）。本项后续动作失败触发 `rollback_item()` 时，这些权限变更没有任何快照可还。dry-run 虽标“（不可回滚）”，但 fix-d 宣称的“门”在默认配置下对这类操作等于不存在。

修复建议：门不应按 `quarantine_enabled` 一刀切放行：对 `ROP_PERM` / `ROP_FIND_EXEC` 即使隔离开启也做受限目录树快照（文件模式/属主进快照；目录自身模式也需登记，见 P2）；或把 `find -exec chmod` 改写为可快照的 FS 动词。

## D4-P1-6　fix_tier fail-open：未声明项默认启用，且 defaults 表里的打错 id 只警告跳过

位置：`src/core/fix_tier.c:461-464`（默认分支）、`288-300`（未知 id 处理）、文件头注释第 13 行（明文写着该语义）。

逐项求值时，四个档位都未声明某检查项 → `results[i].enabled = 1; results[i].source = "builtin-template";`。同时读 defaults 表时遇到未知 id 只打印“已跳过（前瞻 id，留待 M2-M5 注册）”并 `continue`；而包含校验把“无声明”按 0 计，于是**把某项写错 id 想在高档位禁用它时，校验看不出问题、求值默默把它当启用**。注册表新增检查项而 defaults 表漏写时同样自动启用（含 `base` 档）。这与 M1 “缺件 fail-closed” 的方向相反：出厂表的一个拼写错误就能让本应禁用的修复在 `base` 档执行。注意：这是**有文档的设计选择**，不是无意的 bug，修它是一次策略决定。

修复建议：二选一——(a) 未声明项默认 `fix_enabled=0`（fail-closed，需同步改出厂表把有意启用的项显式声明）；或 (b) 至少让 defaults 表未知 id 从“警告跳过”改为拒绝（与 override 段未知 id 硬拒绝同口径，第 5 节已有先例），并对“未声明即启用”的项在求值时打一条显眼日志。另加 CI 断言“每个注册检查 id 必须在 fix_tier_defaults.conf 或画像 override 中出现”。

## D4-P1-7　Windows `%TEMP%` 下可预测临时文件名 + 提权进程写文件 → 本地提权/任意文件覆盖（未在真机验证）

位置（四处同类实例）：`src/vendor/windows/checks_win_e.c:1805`（`fix_user_rights` 用固定名 `$env:TEMP\ccs-secedit-fix.inf` / `ccs-secedit-backup.inf` / `ccs-secedit.sdb`，secedit 提权写、`Copy-Item -Force` 复制，无随机成分、无 O_EXCL）、`src/vendor/windows/checks_win_b.c:1779`（`fix_win_file_acl` 备份 `%TEMP%\ccs-acl-<seq>.txt`，seq 从 0 递增，`icacls /save` 提权写入；回滚 `icacls /restore` 又读回该文件，备份被换则回滚应用攻击者 ACL）、`src/vendor/windows/checks_win_f.c:1092,1121`（`fix_win_ifeo_hijack` 备份 `%TEMP%\ccs-ifeo-<seq>.reg` / `ccs-appinit-<seq>.reg`，`reg.exe export $k $b /y` 提权、无条件覆盖、跟随符号链接）、`src/vendor/windows/checks_win_e.c:1629-1645`（scan 的 `collect_privileges` 用 `%TEMP%\ccs-secedit-<pid>.inf`，虽有 `O_EXCL` 占位，但占位后立即 `close(fd)`，secedit 再按路径重开——O_EXCL 只保护创建瞬间，close 到 secedit 打开之间存在 TOCTOU 窗口；pid 可枚举、可批量预埋）。

攻击模型：同一用户的非提权进程（或比赛镜像预置物）可写该用户自己的 `%TEMP%`；操作员随后提权运行本工具，提权写入跟随预置符号链接。另：`checks_win_e.c:1631` 的回退 `C:\Windows\Temp` 是共享目录，威胁面比 per-user `%TEMP%` 更大，应避免。

修复建议：备份/导出中间文件改用随机后缀（`CryptGenRandom` 或 mkstemp 风格）+ 写后校验文件身份（`GetFileInformationByHandle` 的 FileId + 重解析点拒绝）；或改放到工具自己的信任校验备份目录（txn round backup dir）而不用 `%TEMP%`；`reg export /y` 与 `icacls /save` 不对可预测路径做无条件覆盖。

## D4-P1-8　Windows 子进程继承完整父环境（未在真机验证）

位置：`src/engine/windows.c:164-165`（`CreateProcessA(..., NULL /* lpEnvironment */, ...)`，无 PATH 固定、无变量清理；`powershell.exe` 本身经父 PATH 解析；`-NoProfile` 不阻止模块自动加载）。与 POSIX 侧 `posix.c:92-101`（固定 PATH、清 `LD_PRELOAD`/`LD_LIBRARY_PATH`/`BASH_ENV`/`IFS` 等）形成鲜明对比。

修复建议：传显式净化后的 environment block（固定 `PATH`、清 `PSModulePath` 等）或至少用绝对路径解析 powershell。

## D4-P1-9　Windows 超时只杀直接子进程，孙进程存活（未在真机验证）

位置：`src/engine/windows.c:236-243`（超时仅 `TerminateProcess(pi.hProcess, 1)`，无 Job Object、无进程组；POSIX 侧 `posix.c:287,314` 用 `kill(-pid, SIGTERM/SIGKILL)` 杀整组）。PowerShell 脚本拉起的 `sc.exe`/`reg.exe` 等子进程在超时后继续运行，可能继续改系统。

修复建议：建 Job Object（`AssignProcessToJobObject` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），或超时后枚举子进程终止。

## D4-P1-10　M4 拆分后“0 FAIL”会掩盖未跑的组：隔离 `selftest-source` 以 0 断言 exit 0

位置：`tests/selftest.c:3444-3453`（总行 SKIP = 主组 `g_skip` + 各子组 `*_selftest_skips()`，但整组 `SKIP-GROUP` 行本身不计入总数；退出码只取决于 FAIL 总数）。

动态验证（回归方向）：隔离空目录 `selftest` 总行只报 SKIP 6，实际 15 个整组（约 4000 断言）未跑；隔离 `selftest-source` 以 **0 断言、exit 0** 结束，操作者极易误读为“通过”。`selftest-runtime` 隔离 PASS 4655 > 仓库内 4594 的原因是 high2 组计数浮动与探针 SKIP 差异，非缺口。另总行没有聚合 PASS 数（只有主组 `selftest: %d/%d PASS`），PASS 总数只能数 `^PASS` 行。

修复建议：总行增加 `SKIP-GROUP <n> 组` 计数；`selftest-source` 在全部组被跳过时返回非零或打印醒目“未执行任何断言”；至少让 CI 断言“SKIP-GROUP 行数为 0”（树内原生跑）；APE 下 source 组跳过的原因行应注明底层错位仍未修。

## D4-P1-11　guesser 的 8 个收集器完全绕过时间预算——预算从未启动

位置：`src/core/guesser.c:734,749`（直调 `forensics_run_timeline` / `forensics_run_timeline_cluster`）；`guesser.c:720-760`（`guesser_run` 先后调 8 个收集器：timeline、users、find-media、startup、procs、browser、logs、timeline-cluster）；`src/core/forensics.c:6111`（预算只在 `forensics_cmd` 分发处启动）。

代码核对（协调员抽查）：`forensics_budget_start` 在全树只出现在 `forensics.c` 内 5 处（`5495,5888,5953,6025,6111`），`guesser.c`/`guesser.h`/`main.c` 里零命中；`guesser.h`/`main.c` 里也没有 `--time-budget` 选项透传。CLI 直接跑 `forensics timeline` 受预算保护，但 `guesser` 入口把 8 个收集器各跑一遍全量 walk（每收集器上限 20000 文件、深度 12），预算 120 秒默认形同虚设；大树上最坏耗时约 8 倍于单次 timeline。fix-d 报告只写了“guesser 绕过预算”，实际比“绕过”更彻底：预算从未启动。另：预算只卡 `fr_walk_rec`，非 walk 收集器（logs/browser/users/procs）完全在预算外（P2）。

修复建议：`guesser_run()` 入口 `forensics_budget_start(NULL)`、出口 `finish()`；`guesser_opts` 增加 `time_budget_ms` 并从 CLI `--time-budget` 透传；补一个 guesser 级 tiny-budget 回归用例。

## D4-P1-12　H1 父目录信任检查误伤正常流程：0770 目录与 /tmp 恒被拒（修出新问题，动态证实）

位置：`src/main.c:1730-1760`（`pack_check_out_parent_trusted` 要求父目录 `mode & 022 == 0`）。

动态验证（回归方向，APE + 原生 harness 双份）：本机默认 umask 0007 下 `mkdir` 新建目录为 **0770**，`pack` 直接拒绝；`/tmp`（1777）恒拒绝。实测：770 目录 `pack` rc=1（“父目录须为属主是当前用户、非符号链接、非组/他人可写的目录”）；755 目录 rc=0；相对路径 `.` 在 755 CWD 下通过、在 770 CWD 下拒绝。影响：用户在新目录里 `pack` 默认失败，须先 `chmod 755`；与 `ensure_out_dir` 同口径，但 `pack` 是构建期操作，误伤面比扫描输出目录大。fix-d 自检没发现的原因：自检用的 `mkdtemp` 恒为 0700。

修复建议：父目录信任检查改为“属主为当前用户且非 symlink，且（非组/他人可写，或属主明确可信的单用户目录）”——或至少在报错中给出 `chmod` 出路；自检补一个 0770 父目录的用例。

## D4-P1-13　CI 从未在 GitHub 上跑过，且仓库根本没有 remote

`git remote -v` 为空；CI 在现有形态下无法运行；L2 的 pin 改动同样只做了 YAML 语法校验（fix-d 已承认）。直接后果：windows job 的 MinGW 构建本身从未被验证过——release-checklist A1/A2 的“未编译、未真机验证”现状未变；所有 Windows 构建结论仍是“应能编译”。另：`msys2/setup-msys2@3c51bf69…` 的 SHA 未能独立核实（公开搜索只确认 v2.34.0 发布于 2026-11-21，未见该 SHA 绑定记录；GitHub API 直查被 403 拒绝，未重试；既未证实也未证伪）。

修复建议：先给仓库配 remote 并在 GitHub 上跑一次 CI，再谈覆盖率；那一次运行本身就能验证 windows job 是否编译、pin 是否正确；同时用 `git ls-remote` 复核 setup-msys2 的 SHA。

---

# 五、P2：工程成熟度（紧凑表）

下表每行均含位置与修复方向；“动态/静态”栏说明证据等级。Windows 相关行结论一律为“未在真机验证”。

## 内存安全 / 解析器

| ID | 发现 | 位置 | 证据 | 修复方向 |
|---|---|---|---|---|
| D4-P2-01 | manifest 数字字段 `strtoul` 截断可绕过 `mode > 07777` 检查（八进制 `"100000000000"` 截断后 mode=0；uid `"4294967296"` 截断后 uid=0） | `src/core/txn.c:3171-3174,3186-3189` | 静态 | 解析前限长度，或检查 `errno==ERANGE` 且值 fits 目标类型后再 cast。影响限定：manifest 受 sha256 + 可信文件检查保护 |
| D4-P2-02 | 符号链接目标含 `\t`/`\n` 会污染 manifest，导致整轮 undo 被拒绝（可用性） | `src/core/txn.c:1016-1018,1167,3204-3210` | 静态 | 快照时拒绝含控制字符的链接目标（只拒该项）；或 manifest 转义/升级格式版本；`readlink` 返回 `PATH_MAX-1` 时按失败处理 |
| D4-P2-03 | INI 解析无文件大小/单行长度上限，且 `getline` 出错与 EOF 无法区分（半截配置当成功加载） | `src/config.c:337-347,406-450`、`src/custom.c:665` | 静态 | `fstat` 后加大小上限（如 64 MiB，同 `eng_read` 口径）+ 行长上限；循环结束后 `ferror(f)` 则返回 -1 |
| D4-P2-04 | `replace_range` 无参数校验，`b<a` 或 `b>sl` 时 `size_t` 下溢导致巨额分配 → 进程 abort | `src/vendor/linux/checks_v1.c:5520-5530` | 静态（5 个调用点已核对均安全，目前不可触发） | 入口加 `if (!s \|\| !rep \|\| a > b \|\| b > sl) return NULL` |
| D4-P2-05 | `json_num_after` / `json_bool_after` 缺 NULL guard（`json_str_after` 已有） | `src/vendor/linux/checks_v1.c:5217-5235` | 静态（调用方已核对非 NULL，目前不可触发） | 照 `json_str_after` 同款加 guard |
| D4-P2-06 | `text_replace_all_dup` 空 `needle` 时死循环挂起 | `src/vendor/linux/checks_v1.c:5638-5649` | 静态（唯一调用方传非空常量，目前不可触发） | 入口 `if (!needle \|\| !*needle) return xstrdup(in);` |
| D4-P2-07 | `parse_int_strict` 把 `long` 截断成 `int` 无范围检查（`expect_exit = 4294967296` 静默变 0，fail-open） | `src/core/profile.c:299-306`，调用方 `:926` | 静态 | `v > INT_MAX \|\| v < INT_MIN` 时返回 -1；或 `expect_exit` 限 0–255 |
| D4-P2-08 | JSON 取值三 helper 仍是首个 `strstr` 匹配，键名在字符串值里会被误读（正确性） | `src/vendor/linux/checks_v1.c:5215-5252` | 静态 | 复用已修的 `json_find_key_value` 做结构化定位，或要求匹配前有 `{`/`,`/空白边界 |
| D4-P2-09 | 三处无溢出守卫的倍增扩容（与已修的 `sb_reserve` 同类模式，均需天文级输入才可达） | `src/util.c:122-125`（`sv_push`）、`src/engine/winutil.c:12-18`（`wb_reserve`）、`src/compat.c:863-886`（`ccs_getline`） | 静态 | 照 `sb_reserve` 口径加守卫，纵深防御 |

## 信任边界 / TOCTOU / 子进程 / 终端

| ID | 发现 | 位置 | 证据 | 修复方向 |
|---|---|---|---|---|
| D4-P2-10 | `init-config` 跟随符号链接写任意新文件（目标不存在时） | `src/main.c:2299-2312` | 动态（`ccs-audit.conf -> victim.txt`，rc=0，12025 字节写入 victim） | `open(O_WRONLY\|O_CREAT\|O_EXCL\|O_NOFOLLOW, 0600)`，已存在直接拒绝 |
| D4-P2-11 | `show-config` 用裸 `fprintf`，画像名里的 ANSI 原样上终端 | `src/core/profile.c:1655-1748` | 动态（画像名含 ESC，`candidate:` 行 od 可见裸 `033`；头部行已被净化） | 全面改 `fprintf_term`；或画像名加 `[A-Za-z0-9_.-]` 白名单 |
| D4-P2-12 | `output_dir` 中间分量是符号链接时不被发现 | `src/main.c:536-565`（只 lstat 校验末级） | 动态（`linkdir/out` 落在链接目标） | 逐段 openat 解析输出目录，或写报告前复验整条路径 |
| D4-P2-13 | pack 父路径中间段 symlink 未检（H1 修复残余） | `src/main.c:1730-1800` | 动态（`linkdir -> real`，检查返回 0 接受） | 对父路径逐段 `openat(O_NOFOLLOW)` 解析，或 `realpath` 后比对 |
| D4-P2-14 | `CCS_AUDIT_OUT_DIR` 把副作用文件引到配置输出目录之外：弱口令重置记录（含明文生成口令）无父目录信任检查 | `src/vendor/linux/checks.c:684`（无校验） vs `:756-761`（`.shadowfp` 有校验） | 动态（0777 目录被信任校验跳过；0700 evil 目录被写入） | 删除该环境钩子，或统一走 `report_output_dir()` + `ensure_out_dir()` 口径 |
| D4-P2-15 | 父进程 PATH 污染可改变平台探测（执行面已净化） | `src/engine/posix.c:574`（`tool_exists` 用未净化的父 PATH） | 动态（假 `ufw` 使 fw 误判为 UFW；无一假工具被执行） | `tool_exists` 用固定系统 PATH；或探测结果在子进程净化后复核 |
| D4-P2-16 | `report_write_text` 与 fix 日志用裸 `fopen("w")`（跟随 symlink 与硬链接） | `src/report.c:90`、`src/main.c:941,1111` | 静态（缓解：路径在校验过的输出目录内） | 统一用 `fr_open_output_nofollow` 模式（+ `O_EXCL` 语义） |
| D4-P2-17 | 子进程 argv 缺 `--`：选项注入面 | `src/vendor/linux/checks.c:908,2998,4030`、`checks_v1.c:707,820,856`（用户名取自 `/etc/passwd`，可含 `-` 开头）、`checks_v1.c:6056-6060`（`watch_runtimes` 条目直接当 `argv[0]`） | 静态 | 所有“数据作参数”的 argv 在数据前加 `--`；`watch_runtimes` 条目校验（禁 `/`、禁 `-` 开头） |
| D4-P2-18 | POSIX 子进程环境净化有缺口 | `src/engine/posix.c:92-101`（未清 `LD_DEBUG`、`GCONV_PATH`、`LOCPATH`、`HOSTALIASES`、`SHELLOPTS`/`BASHOPTS`、`PS4`、`MALLOC_*` 等） | 静态 | 补清上述变量（或改用 `execve` + 白名单环境） |
| D4-P2-19 | `mask_secrets` 不脱敏 PEM 私钥块 | `src/util.c:340-416`（只认 `key=value` 形态） | 静态 | 脱敏规则加 PEM 块（`-----BEGIN [A-Z ]*PRIVATE KEY-----` 至 `-----END …-----` 整体遮盖） |
| D4-P2-20 | manifest 摘要临时文件可预测且跟随链接 | `src/core/txn.c:1096-1098`（`.manifest.sha256.tmp.<pid>` + `fopen(tmp, "w")`） | 静态 | `mkstemp` + `O_EXCL` 语义 |
| D4-P2-21 | pack 残余窗口（H1 修复后）：rename 后 `chmod(outp, 0755)` 在目标被换成链接的瞬间会跟随 | `src/main.c:2230` 附近 | 静态 | `chmod` 改 `fchmod` 到已打开的临时文件 fd（rename 前完成），或 rename 后 `lstat` 复验非链接再 chmod |
| D4-P2-22 | root 备份目录无信任检查 | `src/main.c:826-836`（root 下固定 `/var/backups/ccs-audit/<时间戳>`）、`src/core/txn.c:1486-1487`（只 `mkdir_p` + `chmod`） | 静态（`mkdir_p` 对已存在的链接末级用 `stat` 跟随，不报错） | 备份目录创建前/后做与 `ensure_out_dir` 同口径的信任检查，或收进输出目录树 |

## 事务 / 回滚 / 取证 / 自检

| ID | 发现 | 位置 | 证据 | 修复方向 |
|---|---|---|---|---|
| D4-P2-23 | SVC 回滚只有半边：ENABLE / START / UNMASK 没有逆操作（活调用点已存在，如 `checks_m2.c:301,306,1168-1169`） | `src/core/txn.c:2828-2837,1395-1440` | 静态 | 对三类同样记录原状态，回滚时逆向 DISABLE/STOP/MASK；或在文档与 dry-run 里明确标为单向操作 |
| D4-P2-24 | `restore_entry()` 的“新建文件”分支忽略 unlink 失败：回滚报成功，实际残留目录/复制树 | `src/core/txn.c:1256-1260`（对比 undo 路径 `:2916` 会检查） | 静态 | 检查 unlink 返回值，失败时返回 -1 计入 `bad`；目录型新建物失败时尝试 `rmdir` 空目录 |
| D4-P2-25 | 快照与还原的大小口径不对称：快照无上限，超 64 MiB 的文件快照了却还不回来 | `src/core/txn.c:755-800`（流式复制无上限） vs `1215-1230`（还原 `> CCS_ENG_MAX_READ_BYTES` 即 -1） | 静态 | 快照入口加单文件上限（与 64 MiB 还原上限对齐，超限 fail-hard）；或还原路径改流式写盘；整轮备份目录加总字节预算 |
| D4-P2-26 | 目录树快照的字节账只算常规文件：符号链接目标内容不计入 32 MiB 上限，且目录自身模式/属主永不进快照（还原重建 0755 的成因） | `src/core/txn.c:2566-2585,2591-2610` | 静态（超限行为本身是 fail-closed，无静默截断） | 链接分支把解析后目标文件大小计入 `nbytes`；目录条目登记 mode/uid/gid，`restore_entry` 还原时恢复目录元数据 |
| D4-P2-27 | `cmd_static` 形态绕过全部三道防线（递归门、快照防线、账户删除守卫） | `src/core/txn.c:2760-2770,1676-1690` | 静态（生产调用点为零，防线缺口而非活漏洞） | 删除 `cmd_static` 入队 API，或执行前过一次基于 shell 词法切分的递归分类与快照登记；生产构建对含 `$(`/`` ` ``/`;` 的串从警告改为拒绝 |
| D4-P2-28 | 预算只卡 `fr_walk_rec`：非 walk 收集器（logs / browser / users / procs）完全在预算外 | `src/core/forensics.c:530-541,4815,5316` | 静态 | 在各收集器循环内也查 `forensics_budget_expired()`（每 N 个条目或每次子进程调用前） |
| D4-P2-29 | 浏览器历史/下载以明文打印进 stdout 与文本报告：`mask_secrets` 只走了证据快照那条路 | `src/core/forensics.c:4825-4840,4790-4810` | 静态 | 浏览器与 logs 的打印点统一过 `mask_secrets`（或给 `fprintf_term` 增加脱敏变体并在 forensics 输出全用它）；URL 查询串整体脱敏 |

## Windows 引擎（全部结论标注：未在真机验证）

| ID | 发现 | 位置 | 修复方向 |
|---|---|---|---|
| D4-P2-30 | txn 的 symlink/nofollow 防线在 Windows 上是编译期空实现：`lstat`→`stat`、`S_ISLNK` 恒假、`atomic_write_impl` 的 follow=0 分支在 `#ifndef _WIN32` 内；`eng_realpath` 只做词法规范化 | `src/util.h:34-36`、`src/core/txn.c:513-523,506,577,842`、`src/engine/windows.c:352-362` | Windows 下用 `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` 拒绝重解析点，或把 nofollow 分支补 Windows 等价实现。注意：这是 M2 残余“Windows 未验证”之外更进一步的问题——不是没验证，是检查本身不存在 |
| D4-P2-31 | Windows 上 fix 中断无收口：信号安装代码整体在 `#ifndef _WIN32` 内，`eng_interrupted()` 恒为 0，Ctrl-C 直接终止进程不回滚 | `src/main.c:497-520` | 用 `SetConsoleCtrlHandler` 安装 CTRL_C_EVENT 处理置 engine 旗标，或在文档中明确声明 Windows 中断=直接退出、无回滚 |
| D4-P2-32 | ANSI API 全线 + MAX_PATH 260：系统代码页外字符的路径/用户名会被 mangling；超 260 字符路径直接失败；全树无 `\\?\` 前缀支持 | `src/engine/windows.c:164,358,381,414` 等 | 改 W 版 API + UTF-8↔UTF-16 转换（`win_ps_encoded_command` 已有 UTF-8 解码器可复用思路），或至少对超长/非 ASCII 路径返回明确 `F_UNSUPPORTED` |
| D4-P2-33 | 本地化解析：`reg query`/`sc qc`/`netsh`/`wevtutil` 输出按英文标签解析；`win_wevtutil_count_events` 在 `Date:` 行缺失时 `count=0`，会把“日志被清空（1102/104）”误报为“无事件”，是 false PASS 方向 | `src/vendor/windows/checks.c:284-340`、`src/engine/windows.c:551-557`、`checks_win_c.c:365`、`src/engine/winutil.c:214-251` | wevtutil 改 `/f:xml` 或按事件 ID 数字解析；其余解析失败统一 `F_UNSUPPORTED`；把本地化限制补进 release-checklist（清单自称“唯一集中清单”，此处有遗漏） |
| D4-P2-34 | 同一动词跨平台语义分叉：`ENGSVC_MASK`（Win=禁用+停止，逆向不恢复原始启动类型）、`ENGSVC_KILL`（Win=`sc stop`，不是杀进程）、`ENGSVC_RELOAD`（Win=`sc stop + sc start`）、`eng_fw_rule`/`eng_pkg_install`（Win 恒 -1）、`CT_CMD_EMPTY`（POSIX 走 `/bin/sh`、Win 走 PowerShell，stderr 丢弃、退出码忽略）、`CT_PERM`/`CT_MODE`（Win 下 mode 位只是只读标志近似，不反映 ACL）、`eng_listdir`（Win 用 `FindFirstFileA` 拼 `path\*`，目录名含 `[`/`]` 会被当通配符类解析） | `src/engine/windows.c:574-607,610-653,678-701,374-382`、`src/custom.c:165-180,202,235-250` | 在 `docs/verb-semantics.md` 补“同一动词跨平台语义对照表”，KILL/MASK 的降级在 dry-run 明细里标注；CT_PERM/CT_MODE 在 Windows 下直接 `F_UNSUPPORTED` |
| D4-P2-35 | 无提权预检：非提权运行 fix 时逐项失败，整轮呈部分成功/部分失败 | 全树（仅 `src/compat.c:944-959` 的 `win_elevated()` 查 `TokenElevation`） | fix/auto 入口先查 `TokenElevation`，非提权时拒绝或明确警告并要求提权后重跑 |
| D4-P2-36 | 外部 exe 均以裸名调用，无显式 System32 路径 | `powershell.exe`/`sc.exe`/`reg.exe`/`netsh.exe`/`wevtutil.exe`/`icacls.exe`/`secedit.exe`/`net.exe`/`where.exe`/`UsoClient.exe`（`CreateProcessA(NULL, cmdline)` 默认搜索顺序，System32 在 CWD 之前，当前默认下安全） | 拼 `%SystemRoot%\System32\<exe>` 全路径调用；显式 `SetDefaultDllDirectories` |
| D4-P2-37 | `TerminateThread` 用在 stdin 写线程上（可能在线程持有堆锁/关键段时终止，导致后续分配死锁；此处线程只调 `WriteFile`/`CloseHandle`，风险低但非零） | `src/engine/windows.c:264-268` | 用事件/超时让线程自行退出，或 `CloseHandle(in_w)` 制造 broken pipe 后 Join |
| D4-P2-38 | 全部 vendor PowerShell 调用加 `-ExecutionPolicy Bypass`（工具自身脚本绕过执行策略是设计选择，但与 `-EncodedCommand` 联合意味着机器级执行策略对本工具脚本不生效） | `src/vendor/windows/checks_win_a.c:178-179`、`checks_win_b.c:181-182` 等 | 文档中明确该取舍（已有注释），并对含动态值的脚本在 dry-run 中明示 |
| D4-P2-39 | 没有 Windows baked 配置：`configs/` 下只有 `cp-debian-baked.conf`；`make cp-artifact` 默认只产 Debian artifact；Windows 打包须操作员自供 `[core]` 配置，钉值无出厂默认值、无 smoke 校验 | `configs/`、`Makefile:285-385` | 补 `cp-win11-baked.conf` + cp-artifact 的 Windows 变体/smoke，或在文档中声明 Windows artifact 不由本仓库产出 |

## CI / 供应链

| ID | 发现 | 位置 | 修复方向 |
|---|---|---|---|
| D4-P2-40 | windows job 不用 `-Werror`（linux job 显式传 `CFLAGS="... -Werror ..."`，windows job 只跑 `make gcc` 默认 CFLAGS） | `.github/workflows/ci.yml:52-54` vs windows job | windows job 同样加 `-Werror` |
| D4-P2-41 | windows/sanitizers job 覆盖窄于 linux job：windows job 不跑 `tests/cli-smoke.sh`；sanitizers job 不跑 list-checks/cli-smoke；sanitizers 只覆盖 Linux 原生 selftest，无 Windows sanitizer、无 scan/fix 端到端 ASan | `.github/workflows/ci.yml` | 补齐 smoke/list-checks；sanitizers 覆盖 Windows 构建与 e2e |
| D4-P2-42 | `cp-artifact` 全程不在 CI 内（已知，ci.yml 注释 + checklist B3，现状无变化） | `.github/workflows/ci.yml` | pack/bake/manifest/smoke 进 CI，否则 manifest 生成逻辑改坏了 CI 不会发现 |
| D4-P2-43 | 工具链版本未锁定：linux job `apt-get install` 未 pin 版本；windows job `setup-msys2` 用 `update: true` + 未 pin 包版本 | `.github/workflows/ci.yml` | apt 用版本 pin 或快照，MSYS2 固定包版本或校验安装后 `gcc --version` |
| D4-P2-44 | job 无 `timeout-minutes` 与 `concurrency` 控制：selftest 挂起时 job 可无限跑；并发 push 可并行跑多份 | `.github/workflows/ci.yml` | 加 `timeout-minutes` 与 `concurrency` |
| D4-P2-45 | `check-cosmocc` 从不重验已安装工具链：只检查锁定路径存在 + VERSION `version:` 行 + PATH 同一文件 + `--version` 能跑；从不拿 VERSION 里的 sha256 去校验已安装的 `bin/cosmocc` | `Makefile:256-280` | 增加一步：对已安装树（至少 `bin/cosmocc` 与关键库）做哈希复核，或 bootstrap 时对安装目录做一份 manifest 哈希、构建时比对 |
| D4-P2-46 | `check-cosmocc` 的同一文件判定在 macOS 上恒真：用 `readlink -f`，macOS 的 readlink 无 `-f`，命令输出为空，两边空串恒等，判定被旁路（Linux 不受影响；未在 macOS 验证） | `Makefile:270-276` | 用 python3/perl 的 realpath 或 `[ -ef ]` / stat 比对 inode，或在 Darwin host 上直接报错 |
| D4-P2-47 | manifest 溯源字段无签名、无防伪（已知 L3，现状无变化）：`source_commit`/`source_dirty`/`ci_run_id`/`source_tree_sha256` 均可手工改写；`dist/` 下无 `.sig`/`.asc`；`release-signing.md` 步骤未执行；GitHub attestation 未接入 CI（且 CI 从未跑过） | `dist/manifest.json`、`docs/release-signing.md` | 按 release-signing.md 执行签名/attestation；manifest 溯源字段只覆盖 src+configs 的 `*.c`/`*.h`/`*.conf` + Makefile（`Makefile:397`），不含 tests/、tool/、`.github/`、`tools/cosmocc/VERSION`，改 CI workflow 或工具链记录不会改变该哈希——口径应在文档中写明 |
| D4-P2-48 | `msys2/setup-msys2@3c51bf69…` pin SHA 未能独立核实：既未证实也未证伪（公开搜索只确认 v2.34.0 发布于 2026-11-21；GitHub API 直查 403；`git ls-remote` 两次挂起） | `.github/workflows/ci.yml` | 在能访问 GitHub 的机器上跑 `git ls-remote` 复核后再认领 |

---

# 六、做得比较好的部分

deep3 列出的 10 项依然成立，本轮又确认了以下几点：

1. **baked artifact 的信任边界是真实的**：真实 APE 动态验证恶意 CWD 模板与环境变量注入均无效，`allowed_profiles` 白名单钉死。
2. **schema 校验不是摆设**：34 个畸形配置 fuzz 全部干净拒绝/通过，无崩溃；baked 下恒 strict。
3. **子进程执行环境净化（POSIX）扎实**：固定 PATH、清危险变量、超时后杀整个进程组（SIGTERM→2 秒宽限→SIGKILL）、每流 4 MiB 上限、exec 失败经 CLOEXEC 管道回传 errno、僵尸回收——均在位；`kill(-pid)` 前父子双向 `setpgid` 防竞态。
4. **事务文件写实现较成熟**：同目录临时文件、fsync、rename、父目录 fsync、xattr/mode/owner 保留、nofollow 变体；快照 `copy_file_bytes_checked` lstat→nofollow→fstat 三重比对。
5. **forensics 输出防 symlink 是正确模板**：`fr_open_output_nofollow` 的 `O_NOFOLLOW` + 同 fd `S_ISREG` 校验齐全——P1-1 的问题正在于它只防了 symlink 这一半。
6. **取证 walk 有资源界**：深度 12、文件数 20000、单文件扫描 4 MiB、结果数限制；不跟随符号链接目录；根下第一层跳过 `proc/sys/dev/run`。
7. **敏感信息脱敏有两道**：`mask_secrets` 覆盖 findings、取证条目、日志片段、修复日志统一出口；敏感步骤 stdin 在 dry-run/日志中脱敏（`[stdin: *** 已脱敏]`）。
8. **单实例锁实现完整**：lstat 目录、O_NOFOLLOW + fstat + nlink==1、flock——本轮并行验证时亲眼看到它挡住第二次扫描（rc=1）。
9. **账户删除家目录守卫**：字面须在 `/home/` 下、须为目录非链接、`realpath` 后仍在 `/home/` 下；查不到用户/读不到 passwd 一律 fail-closed。
10. **自检体系本身在变好**：M4 拆分后隔离下 0 FAIL 的目标达成；SKIP 汇总口径已修（总行 SKIP 与各子组之和一致）；新测试组 pack 65/127、json 77、txn 111、forensics_budget 62 断言均在位且通过。

---

# 七、值得再看的疑点（无证据，不列为发现）

- S1：`winutil.c:13-22` 的 `wb_reserve` 中 `b->len + extra + 1` 与 `nc *= 2` 无溢出守卫，理论上 `nc` 溢出归零会导致死循环；但需先分配到 ~9 EiB 量级，实际不可达（已列为 P2-09，顺手修即可）。
- S2：`checks_v1.c:1160` 的 umask 解析 `strtol(t1, NULL, 8)` 饱和为 `LONG_MAX` 时 `(v & 0020)` 恒为真，会把天文数字 umask 判为“正常”；文件本身须 root 可写才有意义。
- S3：`checks_v1.c:430` 的 `gr_load` 对 `/etc/group` 的 gid 不做数字校验（`"abc"` → `strtol` 得 0，即 root 组）；与 `pw_load` 的严格校验不一致，属逻辑口径问题。
- S4：启发式按 `argv[0]` 基名识别命令：经 `sudo` / `env` / `busybox` 前缀调用的 `rm -rf` 会同时绕过 `step_is_irreversible`、`recursive_op_kind`、`run_step_snapshot_guard`。树内未见此类调用点，未验证。
- S5：`undo_restore_quarantine_file`（`txn.c:2949-2967`）对由 `readdir` 名字拼出的原路径未做 `txn_path_safe` 校验；利用前提是攻击者已能往备份目录的 quarantine 树里写名字，而备份目录本身有属主/模式信任门，风险低。
- S6：`find -exec` 的快照只取 `argv[1]` 为根：多根 `find a b -exec …` 只快照第一个根。
- S7：`TMPDIR` 影响 forensics `tmpfile()`；`atomic_write` 默认 follow=1（`txn.c:488`）：经 `realpath` 解析链接后写目标，中间目录不校验；用户可控命名空间已强制 nofollow，文件头注释自认 exec 层跟随写 `/tmp` 是残余缺口。
- S8：`eng_write`（`posix.c:397-414`）是 `stat` + `access` + `fopen` 的 check-then-open 且跟随链接，但生产代码零调用点（仅自检调用），属 latent 代码。
- S9：`reg_query_value` 按空白切 token0 取值名，值名含空格时会错配——现有被查值名均无空格，属潜在而非现实问题。
- S10：`HOME`（`txn.c:302`）只用于扩大 nofollow 集合（更严格），无绕过；`NO_COLOR` 只影响颜色；`CCS_AUDIT_ROOT` 只在 `selftest*` 入口开闸（`main.c:2466-2468`），生产不生效；`cmd_timeout_secs` 经 schema 限 1–3600 且 `main.c:362-369` 回落 60；`CCS_AUDIT_FORENSICS_TIME_BUDGET` 可由环境设 0=不限，属操作员环境变量——均已核实无问题。

---

# 八、优先级修复路线图

## P0：发布前必须修

1. **D4-P0-1**：`install` 分支按选项语义解析（`-m`/`-o`/`-g` 的值不是操作数），补 `install -d -m 0755 <dir>` 回归用例；顺带审计其他带值选项命令。

## P1：比赛使用前应当修

1. **D4-P1-4**：递归分类器改为选项簇展开 + `find -delete/-execdir/-ok`；修正 `cp -r == 0` 的锁定断言。
2. **D4-P1-5**：`ROP_PERM`/`ROP_FIND_EXEC` 即使隔离开启也做受限目录树快照（或改写为可快照的 FS 动词）。
3. **D4-P1-2**：template 画像不得参与自动选择（或其 `disabled_checks`/`enabled_checks` 须经 allowlist）；原生构建 root 下 CWD 回退 fail-closed。
4. **D4-P1-1**：`fr_open_output_nofollow` 补父目录信任检查 + `st_nlink == 1` + 敏感目标 denylist。
5. **D4-P1-3**：`logf_` 走 `sanitize_terminal`；输出行内 `\n` 转义/折叠。
6. **D4-P1-11**：`guesser_run` 入口启动预算并透传 `--time-budget`；非 walk 收集器循环内也查预算（P2-28 一并做）。
7. **D4-P1-6**：fix_tier 未声明项默认改为 0（或 defaults 表未知 id 改为拒绝）+ CI 断言注册 id 全覆盖。
8. **D4-P1-10**：总行增加 `SKIP-GROUP <n> 组` 计数；`selftest-source` 零断言时非零退出或醒目提示。
9. **D4-P1-12**：pack 父目录信任检查放宽误伤（或至少报错给 `chmod` 出路）+ 0770 用例。
10. **D4-P1-7/8/9**：Windows `%TEMP%` 随机化 + 信任备份目录；子进程传净化环境块；超时杀进程树（Job Object）。
11. **D4-P1-13**：给仓库配 remote，在 GitHub 上跑一次 CI；复核 msys2 pin SHA。
12. M7 真镜像验收仍是 release blocker（RB-1，未变）。

## P2：工程成熟度提升

1. P2 表按批次修：内存安全组（P2-01–09）→ 信任边界组（P2-10–22）→ 事务/取证组（P2-23–29）→ Windows 组（P2-30–39）→ CI/供应链组（P2-40–48）。
2. `docs/verb-semantics.md` 补“同一动词跨平台语义对照表”（P2-34）。
3. release-checklist 补本地化限制（P2-33）。
4. `check-cosmocc` 增加已安装工具链哈希复核（P2-45）；macOS `readlink -f` 旁路（P2-46）。
5. release artifact 签名/attestation 按 `release-signing.md` 执行一次（P2-47）。

---

# 九、最终判断

这个项目不是“粗糙危险脚本”，相反，它已经具备相当多的安全工程意识；前四轮的高危问题绝大多数确实被修掉了，本轮逐项复核 + ASan 全量自检 0 报错就是证据。当前最主要的问题已经变了形：

- **新修的防线自身有缺口**：H1 的父目录检查误伤 0770（P1-12）、M2 的确认门可被簇拼写绕过（P1-4）、M4 的拆分让“0 FAIL”掩盖未跑的组（P1-10）、P2-5 的预算在 guesser 路径上从未启动（P1-11）；
- **一条核心修复路径在真机上是断的**（P0：sshd），且 dry-run、沙箱、CI 三重盲区都看不见它；
- **真实平台验证落后于代码量与功能宣称**：Windows 方向本轮新增 10 余项代码级发现，全部未在真机验证；CI 从未跑过；M7 仍阻塞。

如果只能先做三件事，按顺序：

1. **立即修 P0（`install -d -m 0755` 误杀）**——一行选项解析的事，但它决定了 sshd 修复在真机上能不能跑。
2. **立即修 P1-4（递归分类器簇展开）**——M2 门是本轮修复的核心卖点，绕过它等于门不存在。
3. **跑一次 CI + 启动 M7 真镜像验收**——没有这一次运行，Windows 构建、pin SHA、sanitizers job 是否真实有效都还是未知数。

---

# 十、本轮未能验证的部分

- **Windows 真机**：全部 Windows 结论均为代码审查，未在真机验证（本机无虚拟化、无 Windows 镜像、无 MinGW；MinGW 构建本身从未被验证过）。M7 仍阻塞（RB-1：无 CP19 TR2 镜像、无官方 Answer Key）。
- **macOS 真机**：L1 fail-fast、P1-3/P1-4 平台守卫、`check-cosmocc` 的 `readlink -f` 旁路均未在 macOS 真机验证。
- **GitHub Actions 全流程**：从未跑过；仓库无 remote。
- **容器执行**：本机无 docker/podman 运行时，`tool/repro-container.sh` 未跑通。
- **真实 440 MB cosmocc 下载**：未重跑（只验证了 bootstrap 脚本的校验逻辑与 `--dry-run` 一致性）。
- **msys2 pin SHA**：未能独立核实（既未证实也未证伪）。
- **`--yes` 还原敏感目标的端到端成功路径**：未测（进程内测会真写系统文件）。
- **`userdel -r` 真实删账号 e2e**：未测（触真实账号）。
- **APE 全量自检**：门禁后 0 FAIL ≠ 全量通过（基线 segfault + 82 既有 FAIL 未修）。
- **内存安全/事务两路的动态验证**：两名审查员被执行风险检查拦截后只做了静态审计；协调员在 `git archive` 副本里独立动态验证了其中最强的两项（P0、P1-4），回归方向在自有副本里跑了 ASan 全量自检与 fuzz；其余静态发现（P2 表中标注“静态”的行）未逐项动态复现。
- **`forensics --output /etc/passwd` 截断**：只确认了代码路径，未在真实敏感文件上复现（有意不做）。

---

# 附录：计数口径与复现位置

- 自检计数口径：协调员实测 `^PASS` 行 8516 / `^FAIL` 行 0 / 总行 SKIP 6；回归方向同次测量为 8570 / 0 / 6。差值在 high2 组已知浮动区间内（历史区间 264–560），两次均为 0 FAIL，不视为缺测试。
- 协调员 harness：`~/workspace/deep4-scratch/verify/harness_install.c`（git archive 副本内编译运行，主树未动；副本同时含 `build.log`、`selftest.log`）。
- 信任方向动态验证日志：`~/workspace/deep4-scratch/trust/logs/`（t4/t4b/t5/t6/t7/t8 的 stdout/stderr）与各 `t1/t2/t4/t5/t6/t7/t8` 目录。
- 回归方向副本：`~/workspace/deep4-scratch/regression/`（原生构建、ASan 构建、APE、`ape-h1/`、`ape-crit1/`、`iso/`）。
- 内存安全方向副本：`~/workspace/deep4-scratch/memsafe/`（`tree/` 与 `ccs-kit/` 两个 60M 副本均为同一源码树复制，无主树污染）。
- 事务方向副本：`~/workspace/deep4-scratch/txn/ccs-kit-copy/`（静态审计用，未在其上构建/运行）。
- 供应链方向只建了空目录 `~/workspace/deep4-scratch/supply/`。
- 主树状态：审查全程只写了本报告文件（`docs/review-v3-deep4-2026-12-06.md`），未改源码、未提交、未打包。
