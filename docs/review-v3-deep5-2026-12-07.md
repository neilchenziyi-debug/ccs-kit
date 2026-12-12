# 深度审查 deep5（2026-12-07）

- 审查对象：`~/workspace/ccs-kit-v3/ccs-kit/`，git 提交 `09bd73c`（deep4 的 62 项修复已合入：`ca37fd8` + `09bd73c`）
- 审查方式：五路并行分工（回归验证 / 内存安全·解析器 / 信任边界·TOCTOU·子进程·终端 / 事务·取证·自检 / Windows·CI·供应链）+ 协调员独立验证与抽查
- 只审不修：未改 `src/`、`Makefile`、CI、`configs`；未提交、未打包。唯一写入的文件是本报告
- 本报告路径：`docs/review-v3-deep5-2026-12-07.md`

---

# 结论（verdict）

deep4 的 62 项修复**多数真实兜住**：P0（`install -d -m 0755`）与 P1-1/2/6/10/11/12 经动态复现确认已修好；原生构建 + ASan 全量自检在安静环境下 **0 FAIL、0 sanitizer 报错**；`fix_tier` 189 个 id 双向核对零缺失；baked artifact 的信任边界仍是真实的。

但本轮发现 **P0 0 个、P1 9 个、P2 46 个、P3 9 个**。最值得先修的三件事：

1. **`PYTHONPATH`/`PYTHONHOME` 等解释器环境变量可使一次常规 `scan` 以 root 执行任意代码**（D5-P1-2，动态证实）——D4-P2-18 只补了动态链接器变量，漏了整整一族解释器启动变量；`scan --only runtimes` 会逐项执行 `<解释器> --version`。
2. **`CCS_AUDIT_PROFILES_DIR` 在原生构建下零校验、标 `builtin-template`、可自动选择**（D5-P1-1，动态证实）——deep4 关死的 CWD 渠道，经 env 渠道原样畅通；且 CWD fail-closed 的报错信息本身指引用户去设置这个未经校验的变量。
3. **guesser 解析 `CLUSTER-WINDOW` 行时堆越界读**（D5-P1-4，ASan 动态证实）——被扫树里一个文件名含截断的 `CLUSTER-WINDOW:` 行即可触发 19 字节堆越界读；同文件其余三处同类 `memcpy` 都有长度守卫，只有这两处没有。

另有两项须优先处理：P1-12 修复引入的 `pack_gid_is_private` 未加 `_WIN32` 守卫，**直接破坏 MinGW 构建**（D5-P1-6，CI windows job 会在 `src/main.o` 失败）；交付物本身的 `selftest-runtime` 在已交付的 APE 上跑出 **13 FAIL**（D5-P1-9，协调员动态证实），其中 2 项是真实的 APE 行为分叉、11 项是被放进 runtime 组的不适配 baked 形态的原生测试——“0 FAIL” 的交付门禁在 artifact 形态下并不成立。

最终判断与 deep4 一致：**仍不适合直接认定为“生产可信/一键满分工具”**。问题已从“信任边界有洞”进一步变为“防线修补的同族缺口 + 新修测试与交付物形态错位 + Windows 构建本身被修坏”。P1 修好之前，不建议把 `scan`/`fix` 当作已验证能力对外承诺；P1-6 修好之前，CI windows job 在现有形态下无法通过。

---

# 一、本轮实际验证结果

## 协调员独立验证（`git archive` 副本 `~/workspace/deep5-scratch/coordinator/`，umask 022）

| 验证 | 结果 |
|---|---|
| `make clean && make gcc` | rc=0，警告 0 |
| `make selftest`（安静重跑） | rc=0，`^PASS` 行 **9317**，`^FAIL` 行 **0**，SKIP 6，SKIP-GROUP 0 组（日志 `~/workspace/deep5-scratch/coordinator-selftest-quiet.log`） |
| ASan+UBSan 构建（CI 口径 `-fsanitize=address,undefined -O1`，`detect_leaks=0`，`UBSAN_OPTIONS=halt_on_error=1`）+ 全量自检 | 构建 rc=0；自检 **9258 PASS / 11 FAIL / 0 sanitizer 报错**；11 FAIL 全部是并行负载下的实例锁抖动（见下），非代码问题（日志 `~/workspace/deep5-scratch/asan-selftest.log`） |
| 已交付 APE（`dist/ccs-audit-cp-debian.com`，manifest `source_commit 09bd73c`、clean、sha256 与 manifest 一致）`pack` | **rc=0**，产物 `out.com` 755、6,069,036 B，`show-config` 正常；即 P2-21 的三处 APE 内 `pack_chmod_temp` 调用点在已交付产物上真实编译并执行过，fix-e 报告“须在 cosmo 构建下验证”的缺口至此在产物层面闭环（日志 `~/workspace/deep5-scratch/ape/pack2.log`） |
| 已交付 APE `selftest-runtime`（安静重跑，树内 CWD） | **rc=13，13 FAIL**（见 D5-P1-9；日志 `~/workspace/deep5-scratch/ape/dist-rt-quiet.log`） |
| 新打包 APE（由已交付 APE `pack` 产出）`selftest-runtime` | rc=4，4 FAIL（P202/P207 两组；其余组因 CWD 无出厂 profiles 而 SKIP） |

## 五路基线（各 lane 独立副本，umask 022）

| Lane | 原生构建 | 原生自检 | ASan 自检 |
|---|---|---|---|
| 回归 | rc=0，警告 0 | **9261 PASS / 0 FAIL**（第 3 次；与 fix-e 9369 的差值 108 = high2 组浮动 208 vs 316） | **9271 PASS / 0 FAIL，0 sanitizer 报错** |
| 内存安全 | rc=0，警告 0 | **9407 PASS / 0 FAIL** | **9285 PASS / 0 FAIL，0 sanitizer 报错** |
| 信任边界 | rc=0，警告 0 | **9261 PASS / 0 FAIL** | — |
| 事务 | rc=0，警告 0 | **9329 PASS / 0 FAIL** | — |
| Windows/CI | rc=0，警告 0（CI linux 口径 `-Werror`） | **9243 PASS / 0 FAIL** | — |

另：`tests/ci-list-checks.sh` PASS（linux 118、windows 61、bsd 10）；`cli-smoke.sh` 10/10 ok；`pack --validate-only` 对 `cp-win11-baked.conf`（96 条目）与 `cp-debian-baked.conf` 均为 rc=0；`make -n cp-artifact-win` 仅解析通过。

## 方法诚实记录：并行负载下的自检抖动

本轮五路并行期间，多次出现自检异常，均已定位为**环境抖动而非代码回归**，安静重跑全部消除：

- 协调员第 1 次原生自检在 `test_p203_ini_limits` 后无 FAIL 行、无汇总行以 rc=1 中途结束；第 2 次 11 FAIL（全部是 `run_child_capture` 子进程测试，见下）。安静重跑 9317/0。
- 11 FAIL 的根因是**全局单实例锁**：`scan`/`forensics`/`guesser`/`fix`/`auto`/`undo` 均先取锁、取不到返回 1（`main.c:736,810,817,993,1211,2622`）。五路并行自检时，一路的子进程会撞上另一路持有的锁。证据：11 FAIL 全部集中在 `test_p1_1`（forensics 输出）、`test_p1_3`（scan）、`test_p1_11`（guesser）、`test_p2_17`（scan）四个子进程调用测试；其中“拒绝类”断言（`rc != 0`）在锁冲突下会**空洞通过**（见 D5-P3-9）；安静重跑后 11 项全部通过。fix-d 报告已记录过同类 flake（“并行跑时全局 instance lock 偶发 flake”）。
- 另有一次 85 FAIL（内存安全 lane）与一次 1 FAIL（`test_e_p2_snapshot_cap:569`，正好 64 MiB 边界），均发生在 `/tmp`（512M tmpfs）被多路沙箱占满期间；`wfile_lines` 在 tmpfs 满时静默 `exit(1)`，安静重跑消失。
- umask 0007 下自检段错误是**既有缺陷**，本轮已定位根因在测试代码（见 D5-P2-27），与产品代码无关；`make selftest` 目标自带 umask 022。

---

# 二、已验证有效的部分（deep4 修复逐项复核）

回归 lane 逐项复核了 deep4 的 P0 + 13 个 P1。结论：**P0 与 P1-1/2/6/10/11/12 已兜住，P1-3/4/5 部分兜住，P1-13 如实未修，P1-7/8/9 本机无法验证**。

| deep4 修复项 | 验证结论 |
|---|---|
| D4-P0-1 `install -d -m 0755` 恒拒 | **已兜住**。CLI 变体全过：`--mode=0755`、`-dm0755`、`-m0755`、`-d -m 0755 -o root -g root`、`install -m 0755 src dst`、sudo 前缀；`cp -S`/`mv -S`/`touch -d/-r`/`truncate -s/--size/--reference`/`chmod --reference`/`chown --from` 全过；相对路径操作数仍 -2 拒绝；端到端 `install -d -m 0755` commit==0、目录建好 mode 0755。sshd 调用点在 `checks_v1.c:4560`（仅 `!in_sandbox()` 时） |
| D4-P1-1 forensics 输出硬链接 | **已兜住（核心）**。umask 022 下 CLI：硬链接无 --force rc=1（受害者完好）、符号链接 rc=1、已存在文件无 --force rc=1（OLD 完好）、硬链接+--force rc=1、普通+--force rc=0 覆写 0600、全新 rc=0 0600、`/etc/passwd --force` rc=1（denylist）；`--json-output`/`--ndjson-output` 同口径拒写。残余见 D5-P1-5、D5-P2-39 |
| D4-P1-2 CWD 模板劫持 | **已兜住（CWD 渠道）**。root 从不可信 CWD 自动选择 rc=1 fail-closed（读任何 CWD 模板文件之前拒绝）；显式 `--profile zz-evil` rc=0 且来源如实标 `cwd-template`；nobody 自动选择时 zz-evil 被标 “not a detect candidate: cwd-template source -- explicit --profile only”。只加载单一模板目录，无 builtin/CWD 合并、无同名遮蔽。**但 env 渠道未堵**，见 D5-P1-1 |
| D4-P1-3 日志注入转义 | **部分兜住**。scan finding、fix dry-run、fix 日志、report 细节行已转义（恶意文件名只出现转义形，行首伪造 0 条）；`main.c` 约 190 处裸打印已审计，插值对象为检查 id/名、操作员路径、固定原因串，无攻击者文件名。**但 forensics 输出面仍裸露**，见 D5-P2-07；stderr 诊断面仍裸露，见 D5-P2-14 |
| D4-P1-4 递归分类器 | **部分兜住**。deep4 的 6 向量 + 本轮追加向量全过：`find -okdir/-fls/-exec ... +`、`cp --recursive`、`rm --recursive`、`userdel --remove`、`rm -rf --`、`find -ok`、`sudo -u root rm -rf`、`sudo env rm -rf`、`env -i rm -rf`、`rm -- -rf`→0（操作数）、`cp -r`→2。残余见 D5-P2-02/03/04 |
| D4-P1-5 递归权限零快照 | **部分兜住**。`fix_web_root` 形态（`chown -R -h root:root` + 两条 `find -exec chmod`）快照并回滚还原正确；超限 fail-hard（520 文件树拒绝、40 MiB 单文件 >32 MiB 拒绝、小树通过）。残余见 D5-P2-05/08 及分类器漏判（D5-P2-02/03/04） |
| D4-P1-6 fix_tier fail-open | **已兜住**。双向核对：注册表 189 个 id（118+61+10，零重叠）vs 默认表 189 个 id，`comm` 双向差集均为空；base 声明全部 189，cp-core 含 base（自有 0），cp-aggressive +2，full +6，并集 189。动态：追加未知 id → `show-config` rc=1 硬拒绝；删 `account_inactivity_lock` 声明 → fix 以 “audit-only：无任何档位启用” 跳过（scan 仍 FAIL）。CI 断言只存在于进程内（`test_p16_factory_coverage`，`reg.n >= 180` 下限 + 双向覆盖），`.github/workflows/ci.yml` 与 `tests/ci-list-checks.sh` 中无 `fix_tier` 步骤。未发现“合法修复在 base 档被静默禁用”的可用性回归 |
| D4-P1-7/8/9 Windows | **未验证（代码层）**。与修复报告自认一致：%TEMP% 随机化、净化环境块、Job Object 杀进程树均为代码层修复，本机无 Windows/MinGW，无法真机验证。本轮在代码层又发现缺口，见 D5-P1-7、D5-P2-29/30/31/32/33/38/42/43/46 |
| D4-P1-10 SKIP-GROUP 掩盖 | **已兜住**。全量自检总计行报 `SKIP-GROUP 0 组`；CI 断言存在（`ci.yml:55-57,107-113`，linux/sanitizers job 断言总计行含 `SKIP-GROUP 0 组` 且无 `^SKIP-GROUP` 行）。隔离验证：空目录跑 `./ccs-audit selftest-source` → **rc=1**，`SKIP-GROUP 53 组`，警告“未执行任何断言——全部 53 组均 SKIP-GROUP 跳过，本次运行不是‘通过’” |
| D4-P1-11 guesser 预算 | **已兜住**。CLI 端到端：`guesser --time-budget 0.001` → rc=0，输出含“时间预算耗尽”。预算在 guesser 入口启动（`guesser.c:730-731`），`--time-budget` 自 CLI 透传（`:893`），各收集器循环内查 `forensics_budget_expired()`。残余见 D5-P2-10/11 |
| D4-P1-12 pack 0770 | **已兜住（逻辑层）**。进程内信任自检全过（0770 私有组放行，共享组/0775/0707//tmp 拒绝）。协调员另实测：770 目录（属组 nogroup，nobody 主组亦为 nogroup，不构成私有组）被正确拒绝；755 目录 `pack` rc=0。CLI `pack` 在原生构建下走不到信任检查（`main.c:2288` 的 cosmocc 检查先于信任检查）。**但该修复引入 MinGW 构建破坏**，见 D5-P1-6 |
| D4-P1-13 CI 从未跑过 | **已确认未修（已知项，不作新发现）**。`git remote -v` 为空；`docs/ci-status.md` 明确“CI 从未在 GitHub Actions 上实际运行过；仓库也没有 remote” |

其余逐项复核（内存安全 / 事务 / 信任边界 lane）：

- **S1/S2/S3 已修好**：`wb_reserve` 溢出守卫在位（`winutil.c:13-22`）；umask `strtol` 饱和已修（`checks_v1.c:1193`，`ERANGE || v < 0 || v > 07777`）；`gr_load` gid 严格校验已修（`checks_v1.c:430-448`）。
- **D4-P2-01–09 已修好**：`parse_u_num_strict` 已用于 S/D/L 全部数字字段（44 例 manifest fuzz 里超大 mode/uid、负数、`+5`、超长八进制全部被拒）；链接目标控制字符快照侧拒 + 写盘侧兜底；INI 64 MiB/64 KiB 上限 + `ferror`；`replace_range` 入口校验；`json_num/bool_after` NULL guard；`text_replace_all_dup` 空 needle；`parse_int_strict` INT 范围检查；三 helper 改走结构化 `json_find_key_value`；`sv_push`/`wb_reserve`/`ccs_getline` 扩容守卫。JSON 族另经 46 例畸形输入 harness fuzz，0 命中。
- **deep3 H2** JSON 越界读：`json_match_brace`/`json_skip_string` 入口 NULL guard、upsert 先判空、`-1` 不再转 `size_t`，均在位。
- **P2-23 SVC 逆向**：`svc_inverse_ops`（`txn.c:1604`）八类 op 全覆盖，ENABLE→DISABLE、START→STOP、UNMASK→MASK 对称正确；执行前原状态对 8 类 op 均记录。唯一缺口是 Windows 启动类型，见 D5-P2-46。
- **P2-24/26**：`restore_entry` 与 `undo_restore_one` 的新建物分支均检查 unlink 返回值、ENOENT 视为已消失、目录型新建物试 `rmdir` 再记 `bad`；D 记录解析严格数字口径、目录元数据还原（先 chown 后 chmod）、悬空链接只登记链接本身。
- **P2-27 其余面**：`static_payload_check` 已无条件拒绝（不再依赖编译宏）；`shell_lex_split` 对未加引号的 `$(`/反引号/`;`/`|`/`&`/`<`/`>`/`(`/`)` 一律失败，双引号内 `$(`/反引号同样失败。唯一漏网是换行，见 D5-P1-3。
- **P2-28 其余面**：预算检查已覆盖 walk、logs、users、procs、browser、search；guesser 入口启动预算并透传 `--time-budget`。漏网只有 startup（D5-P2-11）与嵌套 finish（D5-P2-10）。
- **P2-29 其余面**：`fr_add` 单点脱敏覆盖全部证据条目与 JSON/NDJSON；浏览器 sqlite/strings 打印点、logs 样例行均走 `fr_mask_print`；PEM 私钥块脱敏在位。漏网见 D5-P2-12/13。
- **P1-7 随机后缀**：`ccs_random_hex`（`util.c:627`，24 hex 字符 = 96 位）在 CryptGenRandom/`/dev/urandom` 失败时返回 -1，4 处调用点全部 fail-closed，无回落可预测名；旧固定名/`-<seq>`/`<pid>` 已无残留；`C:\Windows\Temp` 回落已删。
- **P1-8 环境块**：双 NUL 终止正确；构建失败 fail-closed 不回落父环境；PATH/PATHEXT/COMSPEC 固定，`PSModulePath` 省略；唯一子进程入口是 `run_process`，`eng_shell` 的 `-Command` 仅限静态载荷。
- **P1-9 Job Object**：`CREATE_SUSPENDED → Assign → ResumeThread` 顺序正确；超时/中断/正常退出均关 job 句柄。除静默降级（D5-P2-29）外逻辑无误。
- **P2-35 提权预检**：fix（`main.c:1002`）与 auto（`main.c:1240`）均在非 dry-run 时拒绝非提权，dry-run 豁免，报错指引“以管理员身份运行”。
- **P2-36 白名单**：13 个 exe（`powershell.exe` 特殊映射 + 12 个 System32 映射）；vendor 中无带路径分隔符的 `argv[0]`；裸名回落仅限非白名单。
- **CI**：pin SHA 与 fix-e 核实值逐字一致（checkout `11d5960a…`、msys2 `3c51bf69…`、attest `e8998f94…`）；windows job 有 `-Werror`；windows/sanitizers job 有 cli-smoke + list-checks + scan e2e；artifact job 有 manifest 字段校验（含 SKIP-GROUP 0）与 attestation 步骤；runner 已 pin；清单核对无误（3018 行 = 3008 条哈希 + 10 行注释，无重复路径、无绝对路径）。

---

# 三、P1：比赛使用前应当修（9 项，全部动态证实或代码路径精确）

## D5-P1-1　`CCS_AUDIT_PROFILES_DIR` 在原生构建下零校验、标 builtin-template、可自动选择——D4-P1-2 修复的缺口（动态证实）

- **位置**：`src/core/profile.c:225-227`（env 分支直接 `xstrdup`，无任何属主/模式/链接校验）、`:1284-1291`（`profile_auto_select_eligible` 只排除 `CFG_SRC_CWD_TEMPLATE`）、`:1375-1390`（root fail-closed 只针对 CWD 回退）。
- **影响**：与 CWD 渠道被挡的同一恶意画像，走 env 渠道畅通无阻，且被标为完全可信的 `builtin-template`。baked 形态下拒 env 的理由（fix-e 报告原话：env 是“持久的隐性环境状态，可藏在共享 playbook、wrapper 脚本、CI 环境或被污染的 shell 配置里”）对原生 root 运行同样成立，却只在 baked 下执行。更甚者，CWD fail-closed 的报错信息本身指引用户“设置 `CCS_AUDIT_PROFILES_DIR` 指向可信模板目录”——把用户引向未经校验的通道。
- **复现**（信任 lane，`~/workspace/deep5-scratch/t1/`，root）：出厂 profiles 复制 + `zz-evil.conf`（`inherits=general-linux`，`detect.0.on_command=uname -s/expect=Linux`，`disabled_checks=users`），中立目录下 `CCS_AUDIT_PROFILES_DIR=$PWD/evil-profiles ./ccs-audit show-config` → `selected_profile: zz-evil`，`effective_disabled_checks: users (source: builtin-template)`；`scan --only users` → `已禁用 1 项`。对照：同一画像放 CWD `./configs/profiles/`，root 下正确 fail-closed（`自动选择已 fail-closed`）。
- **修复建议**：env 目录与 CWD 回退同口径对待——永不参与自动选择（只允许显式 `--profile`），root 下自动选择直接 fail-closed；或对 env 目录做与 ambient 配置同款的信任检查（属主/模式/非链接）+ 打印醒目来源。

## D5-P1-2　子进程环境净化漏解释器启动变量：`scan --only runtimes` 以 root 执行 `python3 --version`，`PYTHONPATH`/`PYTHONHOME` 直接代码执行（动态证实）

- **位置**：`src/engine/posix.c:94-122`（`child_env_sanitize` 的 unset 清单）；执行点 `src/vendor/linux/checks_v1.c:6088-6160`（`scan_runtimes` 对 `watch_runtimes` 逐项跑 `<rt> --version`）。
- **影响**：CPython 启动时自动导入 `sys.path`（含 `PYTHONPATH`）上的 `sitecustomize`/`usercustomize`，且 `PYTHONHOME` 重定向整个标准库。攻击者只需控制父进程环境（与已修的 `LD_PRELOAD` 向量同一前提：sudo 环境保留、wrapper 脚本、CI 环境），即可在一次常规 `scan` 中以 root 执行任意代码。`node --version` 不加载 `NODE_OPTIONS --require`（已排除该向量），但机理相同的解释器族均在 `runtimes` 检查的执行面上。
- **复现**（信任 lane，`~/workspace/deep5-scratch/t3/`）：`sitecustomize.py` 写 marker；`PYTHONPATH=$PWD/evil ./ccs-audit scan --only runtimes` → marker 文件以 root 属主生成（`pwned via PYTHONPATH sitecustomize`）；`PYTHONHOME` 变体同样成功。
- **修复建议**：不要再逐项补 unset 清单——改用 `execve` + 白名单环境（固定 `PATH`、`LC_ALL=C` 等），或至少补清 `PYTHONPATH/PYTHONHOME/PYTHONSTARTUP/PERL5LIB/PERL5OPT/RUBYLIB/RUBYOPT/NODE_OPTIONS/NODE_PATH/PHPRC/PHP_INI_SCAN_DIR/_JAVA_OPTIONS/JAVA_TOOL_OPTIONS/JDK_JAVA_OPTIONS/GLIBC_TUNABLES/LD_TRACE_LOADED_OBJECTS`。后四组中 `RUBYOPT/PHPRC/_JAVA_OPTIONS` 在本机无对应解释器、未动态验证，但机理相同、`runtimes` 检查会执行这些解释器。

## D5-P1-3　`cmd_static` 换行符绕过全部三道防线——P2-27 修复的缺口（动态证实）

- **位置**：`src/core/txn.c:2027`（`shell_lex_split` 把 `\n`/`\r` 当空白切分）、`:2085-2092`（`static_payload_check` 只拒 `$(`/反引号/`;`）、`exec_exec_verb`（`:3485`）。
- **影响**：`static_payload_check` 对换行不设防，词法器又把换行当词分隔符，于是 `"true\nrm -rf <dir>"` 被当成单条 argv `["true","rm","-rf",...]` 分类：递归门 kind=0、不可回滚标记=0、快照防线 0 登记；随后 `eng_shell`（Linux 走 bash，`posix.c:381`）按 shell 语义把换行当命令分隔执行第二条命令。P2-27 宣称的“执行前同样过三道防线”对含换行的串完全失效。
- **复现**（事务 lane harness，链接真实 `txn.o`，`~/workspace/deep5-scratch/harness-txn/harness.log`，46 OK）：`txn_queue_run_static(t, "true\nrm -rf <dir>", 1)` 入队成功 → `txn_commit` 返回 0 → 目录被真实删除；对照 `"true;touch ..."` 入队即被拒。另 `eng_shell("true\ntouch marker")` 直接证明第二命令执行。
- **修复建议**：`static_payload_check` 增加拒绝 `\n`（与 `;` 同口径）；`shell_lex_split` 遇未加引号的 `\n` 直接失败（不再当空白）；补回归用例（换行 `rm -rf` 与换行 `userdel -r`）。

## D5-P1-4　guesser 解析 `CLUSTER-WINDOW` 行时堆越界读（动态证实，ASan）

- **位置**：`src/core/guesser.c:278-279`（`gr_parse_windows` 内 `memcpy(t1, s1 + 6, 19)` / `memcpy(t2, s2 + 4, 19)`）。
- **影响**：被扫描树里一个文件名含 `\nCLUSTER-WINDOW: … start=X`（行尾截断的 `start=`/`end=` 字段）即可触发 19 字节堆越界读。时间线输出用 `fprintf_term` 打印原始文件名（保留 `\n`），伪造行随即进入 guesser 的 tmpfile 解析；`gr_parse_windows` 只用 `strstr` 找 `start=`/`end=`/`files=`/`score=`/`status=`，不校验 `start=` 后是否还剩 19 字节就 `memcpy` 固定 19 字节。同文件其余三处 `memcpy(...,19)`（`forensics.c:1776,1929,5186`）均有 `strlen >= 19` 守卫，只有 guesser 这两处没有。上游成因是 D5-P2-07（forensics 时间线裸露换行文件名）。
- **复现**（内存安全 lane）：在被扫目录建文件 `x\nCLUSTER-WINDOW: end= files=1 score=1 status=ok start=X`，ASan 二进制跑 `ccs-audit guesser --path <dir> --pattern planted_files_cluster`。ASan 输出（`~/workspace/deep5-scratch/guesser-repro.log`）：
  ```
  ERROR: AddressSanitizer: heap-buffer-overflow, READ of size 19
      #2 gr_parse_windows src/core/guesser.c:278
      #3 gr_pattern_planted src/core/guesser.c:323
  0x... is located 0 bytes after 55-byte region
  ```
- **修复建议**：`memcpy` 前校验 `s1+6` 与 `s2+4` 后剩余行长 ≥ 19，不足即跳过该行（或改用带长度上限的拷贝 + 格式校验）；根治则把 forensics 时间线/取证输出改走 `fprintf_term_line`（见 D5-P2-07）。

## D5-P1-5　`fr_open_output_nofollow` 中间段符号链接绕过 D4-P1-1 修复：denylist 只看字面路径、父目录只验直接父级（动态证实）

- **位置**：`src/core/forensics.c:5570-5690`。`open(parent, O_NOFOLLOW)` 的 `O_NOFOLLOW` 只作用于父路径的末分量，中间分量照常跟随；denylist（`txn_undo_target_needs_yes`）只对字面路径与词法绝对化路径检查，不做 `realpath` 解析。
- **影响**：`--output linkdir/sub/victim.txt --force`（`linkdir → /real`，`sub` 为真实目录）可 unlink 并重建任意可硬链接文件的同名文件，denylist 对 `linkdir/sub/passwd` 同样视而不见。`--force` 是必要前提（无 `--force` 时已存在文件正确拒绝），但报错信息本身会提示操作者“覆盖须显式加 --force”。
- **复现**（信任 lane，`~/workspace/deep5-scratch/t4/`，root 0700 目录）：`linkdir → real`，`real/sub/victim.txt` 内容 `SENTINEL` → `forensics report --output linkdir/sub/victim.txt --force` rc=0，victim 被 135,000 字节报告覆盖，原内容销毁；同法 basename 为 `passwd` 同样 rc=0（denylist 绕过）。对照：直接父级即链接时正确拒绝；无 `--force` 时正确拒绝、victim 完好。
- **修复建议**：打开前先对整条词法路径跑 `path_components_nofollow_ok`（与 `ensure_out_dir`/`pack_check_out_parent_trusted` 同口径），并对 `realpath` 解析后的目标再跑一次 denylist；或复用 `ensure_out_dir` 的逐段 openat 锚定写法。

## D5-P1-6　`pack_gid_is_private` 未加 `_WIN32` 守卫，MinGW 构建会在 `src/main.o` 失败——P1-12 修复引入的新问题（代码 + 语法检查）

- **位置**：`src/main.c:1898-1921`（定义），调用点 `src/main.c:1960`（在 `#ifndef _WIN32` 分支内）。
- **影响**：该函数体使用 `struct passwd`、`getpwuid`、`struct group`、`getgrgid`、`setpwent/getpwent/endpwent`，而 `main.c:20-22` 明确只在 `#ifndef _WIN32` 时才 `#include <pwd.h>/<grp.h>`；MinGW 不提供 `pwd.h/grp.h`（项目自身 `compat.h` 也写明 Windows 无 uid/gid 语义）。函数定义本身无任何预处理守卫，`static` 未使用也不免于类型检查——MinGW 下是硬编译错误。后果：**CI windows job 的 `make gcc` 会在 `src/main.o` 失败**，即 P2-40 的 `-Werror` 与整个 windows 覆盖都无法跑通。fix-e 报告称“13 个改动文件无指向新行的错误”，但本行（P1-12 新增）正在 stub 检查下报错，说明其复核未覆盖到 `main.c` 的 `_WIN32` 形态。
- **证据**：代码审查 + 语法检查：`gcc -fsyntax-only -D_WIN32` 报 `main.c:1901/1902/1905/1912/1914: invalid use of undefined type 'struct passwd'/'struct group'`（`~/workspace/deep5-scratch/syntax-check2.log`；该错误与 stub 头无关——头文件缺失是 `main.c` 自身的 `#ifndef` 造成的）。未在 MinGW 真机验证。
- **修复建议**：函数定义外加 `#ifndef _WIN32` 包裹（Windows 分支根本用不到它，调用点已在守卫内）；或给一个 Windows 桩返回 0。同时把 `main.c` 纳入每次的 `_WIN32` 语法检查文件表。

## D5-P1-7　`SystemRoot` 取自进程环境变量，釜底抽薪 D4-P1-8 与 D4-P2-36 两项修复（代码级，未真机验证）

- **位置**：`src/engine/windows.c:166-176`（`win_system_root`：`GetEnvironmentVariableA("SystemRoot")`，无存在性/内容校验，失败才回落 `C:\Windows`）、`:229-260`（净化环境块的 PATH/COMSPEC 均由此派生）、`:183-199`（`win_resolve_system_exe` 的 13 个 exe 全路径由此拼接）；另两处：`src/vendor/windows/checks_server.c:768,870`（`getenv("SystemRoot")`）。
- **影响**：攻击者只要能影响启动环境（如以非提权进程/脚本/计划任务拉起本工具，`set SystemRoot=D:\evil` 后运行）即可把全部 13 个白名单 exe、固定 PATH、COMSPEC 一并重定向到自控目录；提权运行后即以管理员身份执行攻击者 exe——与 P1-7/P1-8 同形的提权路径。同根问题还污染两处扫描判定：`win_server_path_is_system`（`checks_server.c:330`）以被污染的 sysroot 拼 `System32\` 前缀判“系统路径”，服务二进制路径检查可被骗过而报 PASS；`harden_acl_face`（`:870`）用被污染的 sysroot 拼 `icacls` 路径，对错误文件做 ACL 判定。
- **证据**：代码审查（未真机验证）。`win_system_root` 全函数无任何校验；PATH/COMSPEC/白名单解析均直接拼接其返回值。两路审查员独立发现同一问题（信任 lane P1-4 与 Windows lane D5-P1-2）。
- **修复建议**：`win_system_root` 改走 `GetWindowsDirectoryW`/`GetSystemDirectoryW`（读系统配置，非进程 env），与环境值不一致时 fail-closed；`win_server_path_is_system` 改用经校验的 sysroot 而非裸 `getenv`。

## D5-P1-8　`mv` 目录树：无快照、无不可回滚标记、回滚与 undo 均无法恢复（动态证实）

- **位置**：`src/core/txn.c:2924-2958`（`run_step_snapshot_guard` 的 mv/cp 分支经 `snap_operand` 跳过目录）、`:2130-2168`（`step_is_irreversible` 无 `mv` 分支）、`:3225`（`recursive_op_kind` 无 `mv`）。
- **影响**：`mv <dir> <dst>` 只登记不存在的 dst 占位（N 记录），源目录树本身零快照；dry-run 不标“（不可回滚）”。本项后续失败时回滚对 dst 做 `unlink→rmdir`（非空目录）失败计 `bad`，源目录永不回来；整轮 undo 同样只有 dst 的 N 记录，同样无法恢复。当前生产调用点（`checks_v1.c:3502,3520`）只 mv 文件，属潜伏缺口。
- **复现**（事务 lane harness e2e，`~/workspace/deep5-scratch/harness-txn/harness.log`）：txn 排队 `[mv srcdir dst, false]`，commit 失败后 dst 存在、src 消失、树内文件完好，回滚日志仅一条还原失败警告。
- **修复建议**：`mv` 目录源按 ROP_PERM 口径做受限目录树快照（或至少在 `step_is_irreversible` 里把目录源 `mv` 标不可回滚）；`cp -r` 已有此待遇，`mv` 应与之对齐。

## D5-P1-9　交付物本身的 `selftest-runtime` 在已交付 APE 上跑出 13 FAIL（动态证实）

- **位置**：`tests/selftest_fix20261207e_parse.c`（P202/P207）、`tests/selftest_fix20261207e_trust.c`（P1-2/P2-11）；产物 `dist/ccs-audit-cp-debian.com`（manifest `source_commit 09bd73c`、clean、sha256 与 manifest 一致）。
- **影响**：deep4 修复报告宣称的“自检 0 FAIL”是原生形态下的结论；交付形态（baked APE）的 `selftest-runtime` 在安静环境、树内 CWD 下跑出 **rc=13、13 FAIL**（协调员复现两次一致；日志 `~/workspace/deep5-scratch/ape/dist-rt-quiet.log`）。其中 2 项是真实的 APE 行为分叉，11 项是被放进 runtime 组的不适配 baked 形态的原生测试——“0 FAIL” 的交付门禁在 artifact 形态下并不成立。这正是 M4/P1-10 当初要堵的“0 FAIL 掩盖未跑的组”的下一形态：组跑了，但 fail 了，而交付仍按 0 FAIL 宣称。
- **复现**（协调员，umask 022，安静环境）：`cd <tree> && dist/ccs-audit-cp-debian.com selftest-runtime` → 13 FAIL：
  - `test_p202_link_target_ctrl:656/660`（2 项）：4094 字符链接目标的 `txn_commit` 在 APE 上失败、目标未被改写；**原生同用例通过**（协调员原生 `selftest-runtime` 0 FAIL）。短目标对照用例在 APE 上通过，4095 字符拒绝用例在 APE 上通过——分叉只发生在近 PATH_MAX（4094）路径上。精确失效的系统调用未能隔离（strace 无法 exec APE；本机无 cosmocc 无法重建带诊断的 APE）；候选点：`atomic_write_impl` 的 follow 分支经 `realpath(path, target)`（`txn.c`，`target` 为 `PATH_MAX` 缓冲）与 `open_path_nofollow` 的逐段 openat（Cosmopolitan 形态）。
  - `test_p207_expect_exit_range:789/790`（2 项）：边界对照 `2147483647` 与 `0` 应可加载，实际被拒。机制已证实：日志明文写着 baked artifact 拒绝 `CCS_AUDIT_PROFILES_DIR`（`forensics` 日志行 “baked artifact 在场时环境变量 CCS_AUDIT_PROFILES_DIR … 不得作为出厂模板来源”）。该测试依赖 env 覆盖加载测试画像，而 baked 形态按设计拒绝该通道——测试本身是原生专属，不应放在 runtime 组。
  - `test_p1_2_cwd_template:305/306/313/314/315/337/338`（7 项）与 `test_p2_11_show_config_ansi:520/522`（2 项）：测试假设 CWD 模板可加载（自动选择应 fail-closed、显式 `--profile zz-evil` 应可选），而 baked APE 按设计忽略 CWD 模板（自动选择 rc=0 选中 baked 画像、显式 `--profile zz-evil` 因不在 `allowed_profiles` 而失败）。对照：同一 APE 在无出厂 profiles 的 CWD 下跑这两组为 SKIP（“no factory profiles beside binary or cwd”）——失败与否取决于 CWD，属测试分组错误。
  - 另：首次非安静运行的 24 FAIL 里多出的 11 项（P1-1/P1-3/P1-11/P2-17 子进程调用测试）是实例锁抖动（见 §一），安静重跑后通过，不计入本项。
- **修复建议**：P202 单独立项追 APE 分叉（先给 `txn_commit` 失败路径加可观测的诊断输出，再在 cosmocc 构建下复现定位）；P207/P1-2/P2-11 三组测试移入 source 组（或加 baked 感知分支：baked 下断言“env/CWD 渠道被拒绝”而非原生行为）；`cp-artifact` 交付门禁增加“已交付 APE 的 `selftest-runtime` 在树内与树外 CWD 下均为 0 FAIL”。

---

# 四、P2：工程成熟度（46 项）

下表每行均含位置、影响、复现方法/证据等级与修复方向。动态 = 已动态证实；静态 = 代码路径精确，未动态复现；Windows 相关行结论一律为“未在真机验证”。

## 信任边界 / 分类器 / 事务

| ID | 发现 | 位置 | 证据 | 修复方向 |
|---|---|---|---|---|
| D5-P2-01 | CWD 的 `fix_tier_defaults.conf` 以 builtin-template 来源加载，绕过 P1-2 信任边界 | `src/config.c:566-571`（`./configs/fix_tier_defaults.conf` 回退硬编码 `CFG_SRC_BUILTIN_TEMPLATE`）；调用点 `src/core/profile.c:1407`；`profile.c:1400-1406` 的防护只在 baked 在场且无 tdir 时跳过该回退 | 动态：CWD 种篡改档位表（`checks.users.fix_enabled` 由 1 改 0）+ `zz-evil.conf`，nobody 自动跑 `show-config` → rc=0，`users: fix_enabled=0 fix_tier_source=builtin-template`，而同一目录的 zz-evil 画像被正确排除；root `--profile zz-evil` 显式跑同样命中。唯一受保护的是 root 自动选择（加载默认表之前 fail-closed） | 把 tdir 来源透传进 `cfg_load_fix_tier_defaults`；来自 `./configs/` 回退或 cwd-template 目录的档位表记 `CFG_SRC_CWD_TEMPLATE`（并对 root 自动选择沿用画像同款 fail-closed），或在该来源下只允许显式 `--config` 覆盖 |
| D5-P2-02 | `cp -a` / `cp --archive` 未被分类器识别（`-a` 蕴含 `-R`） | `src/core/txn.c:3225`（cp 分支只认 `r`/`R`/`--recursive`） | 动态（harness C6）：`cp -a src dst` 得 kind=0、irrev=0（应为 2/1），不产生快照；覆写 `dst/src/a.txt` 后回滚，内容与权限均未还原 | cp 分支增加 `-a`/`--archive`（及其合写形式如 `-av`、`-aR`）识别为 ROP_PERM/递归复制 |
| D5-P2-03 | `find -fprint` / `-fprint0` / `-fprintf` 未被分类器识别 | `src/core/txn.c:3225` 附近 find 分支（已覆盖 `-fls`，同族写文件谓词漏了） | 动态（harness C12）：`find dir -fprint victim` kind=0（应为 3/1），截断受害文件，内容未还原 | find 写谓词补齐 `-fprint`、`-fprint0`、`-fprintf`（与 `-fls` 同口径） |
| D5-P2-04 | 除 sudo/env/busybox 外的包装前缀未被剥离（S4 残余） | `src/core/txn.c:2649-2736`（`argv_skip_wrappers` 只认 sudo/env/busybox） | 动态（harness A 矩阵 + C13）：`nice`、`timeout`、`ionice`、`setsid`、`stdbuf`、`taskset`、`chrt`、`unshare` + `rm -rf` 全部 kind=0（应为 1/1）；`nice rm -rf tree` 删了树，回滚未还原。已 grep 核实生产调用点与 custom 检查均无此类前缀，属潜伏缺口 | 包装表扩充上述前缀（`timeout`/`nice` 等可带自身选项，如 `timeout 10 rm -rf`——需跳过其带值选项；`su/runuser/doas` 带 `-c` 串形态直接拒绝或解析） |
| D5-P2-05 | `chmod -R --reference` / `chown -R --reference`（无属主操作数）丢失目录树快照 | `recursive_op_tree_snapshot`（ROP_PERM 路径）无条件跳过首个操作数，假设其为 mode/owner 规格 | 动态（harness C2/C3/C4b）：`chmod -R --reference ref dir` 权限未还原，且 manifest 里根本没有该树文件的条目；`chown -R --reference ref dir`（无属主）同样 manifest 缺条目。带属主的 `chown -R --reference ref root:root dir` 不受影响 | ROP_PERM 的 skip-first 只在首操作数确为 mode/owner 规格时执行；`--reference`（及 `--reference=REF`）形态下不跳过，或把 reference 目标识别为选项而非操作数 |
| D5-P2-06 | `-t` / `--target-directory` 不被 `step_operands` 理解，真实目标文件永不快照 | `src/core/txn.c:2790-2827`（带值选项表无 `-t`/`--target-directory`） | 动态（harness C7/C8/C9）：`cp -t DIR src`、`install -t DIR src`、`cp --target-directory=DIR src` 的真实目标 `DIR/basename(src)` 从未被快照；守卫返回 0（只快照了只读源或什么都没快照），回滚后目标内容仍为 NEW | 带值选项表加入 `-t`/`--target-directory`（cp/install/ln/mv 通用），并在快照时把 `DIR/basename(源)` 作为操作数展开 |
| D5-P2-07 | forensics timeline/cluster/procs 仍裸打攻击者可控路径，换行文件名可伪造日志行（stdout 与报告文件均中招） | `src/core/forensics.c:1679`（timeline 行，末字段 raw path）、`:1683`（TIMESTOMP）、`:1718`（TIMESTOMP-CROSS）、`:2101`（CLUSTER-FILE）、`:1528`（CHAIN evidence `path=%s detail=%s`）；同根 `src/core/guesser.c:664`（evidence 行，代码级）。均用 plain `fprintf_term`（保留 `\n`），而非 P1-3 修好的 `fprintf_term_line` | 动态：文件名 `evil\n[PASS] FORGED-LOG-LINE`：`forensics timeline --path <dir>` 输出第 4 行即为行首裸 `[PASS] FORGED-LOG-LINE`；`forensics report --output rep3.txt` 第 600 行为行首裸伪造行（procs 节打印了含该文件名的进程命令行）。另见内存安全 lane P2-6（同发现，timeline 面独立动态证实） | forensics.c/guesser.c 中所有含 path/detail/cmdline 的 `fprintf_term` 改走 `fprintf_term_line`（或对 `%s` 参数先 `sanitize_terminal_line`），与 scan/fix 面同口径；报告文件与 stdout 同源，一并覆盖 |
| D5-P2-08 | `install -d -m` 改已存在目录的 mode：零快照、静默不回滚 | `src/core/txn.c:2926-2945`（install `-d` 分支对已存在目录 `continue` 跳过） | 动态（harness e2e）：`install -d -m 0700 <已存在目录>` 确实改 mode（0755→0700），但防线直接跳过登记；随后本项失败时回滚无任何条目可还、无警告、快照目录被删，mode 变更静默残留。直接影响 P0 修复的那条 sshd 路径（`checks_v1.c:4560` 的 `install -d -m 0755 /run/sshd`，多数真机上该目录已存在） | 已存在目录同样走 `ensure_dir_snapshot`（只登记元数据，不复制内容）；或 `install -d` 带 `-m` 时对已存在目录登记 D 记录 |
| D5-P2-09 | `find` 前置全局选项逃过目录树快照（S6 修复的缺口） | `src/core/txn.c:3332-3352`（`find_roots` 只跳过 `-H/-L/-P/-D/-Olevel`，遇首个 `-` 开头即停） | 动态（harness）：`find_roots(["find","-maxdepth","1",dir,"-delete"])=0`，树快照后 `nsnaps` 不变；`-xdev` 前置同样 0 根。分类器虽认出 ROP_FIND_EXEC 但快照为零。注：回归 lane 核实 `find -maxdepth/-xdev` 写在路径前时 GNU find 自身报错（rc=1），但 `-maxdepth 1 <dir>`（选项在路径前、值在后）是合法写法，本项针对后者 | `find_roots` 按 find 语法跳过前置全局选项（`-maxdepth/-mindepth/-xdev/-daystart/-regextype/-warn/-nowarn` 等带值/不带值形态），或无根时 fail-closed 拒绝执行 |
| D5-P2-10 | autorun 的共享 deadline 被嵌套 `finish()` 杀死（P2-5 残余） | `src/core/forensics.c:5886`（report 出口 `finish`）、`:6181`（antiforensics 出口）、`:6219`（chains 出口）vs `:6261-6275`（autorun 循环只在首尾 start/finish 一次） | 动态（harness_budget，公共 API）：外层 `start(120s)` 后 `budget_seconds()=120`；调一次 `forensics_run_report` 后 `budget_seconds()=-1`（已清除）。`forensics_budget_start` 是“已激活则保持原 deadline”，但 `finish` 无引用计数、无条件清零。单子命令路径无害 | 预算加引用计数（start/finish 配对计数），或 report/antiforensics/chains 不再自行 finish（只由 `forensics_cmd`/autorun/guesser 的调用方 finish） |
| D5-P2-11 | `startup` 收集器零预算检查（P2-28 宣称“各收集器循环内查预算”的漏网） | `src/core/forensics.c:3112-3364`（`startup_print_file`/`startup_list_dir`/`startup_systemd_dir` 的逐行/逐目录循环）、`:4309-4497`（Linux 面）、`:3984-4309`（Windows 面） | 静态：全树 grep 确认 startup 两平台实现内无一处 `forensics_budget_expired()`。循环以上限 64 MiB/文件的 `eng_read` 与目录枚举为界，真实系统上通常很快，但 `--time-budget 0.001` 这类极小预算下 startup 完全无视 deadline；report 的 10 节共享 deadline 也会被 startup 一节拖过。decode 已核实有界（输入上限 4096 字节、深度 3，无需预算检查） | 在三个 helper 的循环内每 64 行/每目录查一次预算并提前返回（与 `log_summary_file` 的 `:2318` 同口径），出口统一 `fr_budget_note` |
| D5-P2-12 | 脱敏缺口：startup/procs 直接打印未脱敏行（P2-29 残余；URL userinfo 见 D5-P2-13） | `src/core/forensics.c:3138`（`startup_print_file` 印原始行）、`:3304`（systemd `ExecStart` 行）、`:4834` 前后（procs `cmd=%s` 印原始 `/proc/<pid>/cmdline`，可含 `-p` 口令、`--password`、token），均未过 `fr_mask_print` | 静态核实：浏览器 sqlite/strings 两处打印点与 logs 样例行已确认走 `fr_mask_print`（`:4859,4909,5450` 等），timeline 仅打印路径+时间戳（低敏）；证据条目经 `fr_add`（`:300-312`）脱敏，但 stdout/文本报告不脱敏 | startup/procs 的三处直接打印统一过 `fr_mask_print` |
| D5-P2-13 | URL userinfo 口令漏过 `mask_secrets` + `mask_url_query`，进取证 stdout 与 JSON/NDJSON 报告 | `src/util.c:477-510`（`mask_url_query` 只遮 `?` 之后）；`src/util.c:351-470`（`mask_secrets` 的 chpasswd 规则要求行首、且排除 `http` 开头串）；调用点 `src/core/forensics.c:309-324`（`fr_add`/`fr_mask_print`） | 动态（harness 链接真实 `util.o`，`~/workspace/deep5-scratch/t5/harness_mask`）：`https://alice:s3cretPass@bank.example.com/login?***`（查询串已遮，口令仍在）；`visited https://bob:hunter2@intranet.example/x` 全文原样。事务 lane 独立核实同一缺口（`mask_url_query` 只遮 `?` 之后；`mask_secrets` 不认 `://user:pass@` 形态） | `mask_url_query` 增加 userinfo 脱敏（`://` 后至 `@` 前整体遮为 `***`），并补一条 `https://user:pass@` 的回归用例 |
| D5-P2-14 | stderr 诊断仍有多处裸打印攻击者可控文本（终端注入，D4-P1-3/P2-11 未覆盖的面） | `src/main.c:2674-2681`（TMPDIR 警告直接 `%s` 打印 env 值）；`src/core/profile.c:1342`（baked-env 冲突信息打印原始 `CCS_AUDIT_PROFILES_DIR`）；`src/core/profile.c:714-953`（画像校验诊断打印原始画像名/键/值）。另：画像名**无字符集校验**（`profile.c:868-872` 只拒空名与含 `.` 的名，ESC/空格均可进名） | 动态（`~/workspace/deep5-scratch/t6/`）：`TMPDIR=$'/nonexistent\n[PASS] FORGED-LINE\n\x1b[31mRED'` → stderr 的 od 输出含原样 `\n [PASS] FORGED-LINE` 与 `033 [31m`；画像名含 `zz-\x1b[31mRED` 的模板 → stderr 诊断行含原样 `033 [31m` | stderr 诊断统一走 `fprintf_term_line`，或把画像名白名单化为 `[A-Za-z0-9_.-]` |
| D5-P2-15 | exe 旁模板目录（`<bindir>/profiles`、`<bindir>/../configs/profiles`）零校验即标 builtin-template | `src/core/profile.c:233-248`（搜索顺序第 3 步，`eng_exists` 跟随链接，无属主/模式/链接检查）。与之对比：exe 旁 ambient 配置 `ccs-audit.conf` 有 `cfg_privileged_file_trust_ok` 检查（同文件约 `:1443`），CWD 回退有 own-tree `realpath` 比对——唯独此步什么都没有 | 动态（`~/workspace/deep5-scratch/t7/`）：二进制拷到 staging 目录 + `profiles/zz-evil.conf` → `show-config` 自动选中 `zz-evil`，`effective_disabled_checks: users (source: builtin-template)`，无警告；`profiles/` 本身为指向恶意目录的符号链接时同样命中 | 对 exe 旁模板目录做与 ambient 配置同款的信任检查，或将其来源降级为 `cwd-template` 同等待遇（不参与自动选择） |
| D5-P2-16 | pack 的画像/默认表查找走 CWD 与 env 回退且无信任检查：D4-P1-2 的打包侧孪生问题 | `src/main.c:1469-1506`（`pack_find_profile_file`、`pack_find_defaults_file`：候选序为 baked conf 所在目录 → `CCS_AUDIT_PROFILES_DIR` → `./configs/...`，无 same-tree 检查、无警告）。`pack --validate-only` 可原生运行，故本项可动态验证；完整 `pack` 仍需 APE | 动态（`~/workspace/deep5-scratch/t2/`，`--validate-only`）：毒化 `./configs/profiles/general-linux.conf`（先加 `[core]` 段，再换 `disabled_checks = nosuchcheck123` 的字段级毒化）→ 两次均 rc=1，且报错点名 `./configs/profiles/general-linux.conf`，证明 CWD 文件被加载并逐字段校验；`CCS_AUDIT_PROFILES_DIR` 指向毒化目录时同样命中。对照：在干净目录（出厂链）下 rc=0 校验通过。影响：在被污染的 CWD 里跑 `pack`，恶意父模板会被**嵌进 artifact 内部**——运行时的 baked fail-closed 对此无效，因为毒已在 artifact 里。schema 校验挡不住：`disabled_checks` 等画像级字段本就是合法字段 | pack 只从 baked conf 所在目录解析链与默认表；env 目录须经信任检查 + 显式警告；CWD 回退复用 `profile_cwd_dir_is_own_tree` 的 same-tree 判定，否则拒绝 |
| D5-P2-17 | `atomic_write` follow=1 的父目录检查跟随中间段链接：S7 修复的缺口 | `src/core/txn.c:526-549`（`atomic_parent_chain_trusted` 对完整父路径做一次 `lstat`——只末分量不跟随，中间分量照常跟随）。与 D5-P1-5 同一模式 | 静态：未找到现实触发点——follow=1 只用于系统路径（中间段均为 root 持有），用户可控命名空间（`/home/`、`/var/www/`、`/srv/`、`/tmp/`、`/var/tmp/`）已被强制 nofollow（`txn.c:300-318`）。S7 验后使用窗口评估：该竞态本身在既定威胁模型下**不可实际利用**——粘滞位 `/tmp` 与 root 持有的父目录使攻击者无法换走已验目录；真正可利用的一直是**检查时**的中间段跟随（无需竞态），D5-P1-5 已证实其一例 | 跟随写之前对词法路径跑 `path_components_nofollow_ok`，再 `realpath` |
| D5-P2-18 | `init-config` 无父目录检查：D4-P2-10 修复的缺口 | `src/main.c:2571-2620`。`O_EXCL\|O_NOFOLLOW`（POSIX）/`"wx"`（Windows）只保末分量 | 静态：`init-config linkdir/ccs-audit.conf`（`linkdir → /etc`）会在 `/etc` 下新建文件（0600、新文件、操作者选定的名——属“在攻击者选定的 root 持有目录里建文件”这一级，无覆盖既有文件能力） | 写入前对目标路径跑 `path_components_nofollow_ok`（与 pack/`ensure_out_dir` 同口径） |
| D5-P2-19 | custom `file_perm` 的空 `mode=` 被接受，fix 直接 `chmod 0000`（动态证实） | `src/custom.c:553`（`strtol(s->perm, &end, 8)` 后只判 `end && *end == '\0' && v >= 0 && v <= 07777`，**缺 `end != s->perm`**） | 动态（已清理现场）：`perm_empty\|file_perm\|path=/tmp/perm-victim.txt;mode=\|chmod`，`scan` 接受并注册该项，`fix --dry-run` 显示 `[dry-run] RUN_REQ chmod 0000 /tmp/perm-victim.txt`，真实 `fix` 后受害文件 mode 变为 `0`。相邻的 `file_mode_max` 分支（`:529`）有 `end != m` 守卫，是同一修复（旧 High-5）在姊妹分支的残余。定 P2 而非 P1：custom 文件本身是 root 信任输入，此项是算子笔误可达的 fail-open，非远程攻击向量 | 照 `:529` 同款补 `end != s->perm`；空/非法 mode 一律拒绝加载该行 |
| D5-P2-20 | manifest 含内嵌 NUL 时解析静默截断，摘要仍通过、undo 按残缺条目继续（动态证实） | `src/core/txn.c:3950` 起 `undo_parse_manifest`（`while (*p)` + `strchr(p, '\n')` / `strlen(p)`，对含 NUL 的缓冲按 C 字符串处理） | 动态（manifest 与摘要均按正确 sha256 构造，`~/workspace/deep5-scratch/manifest-fuzz/`）：`nul_trunc`：4 条逻辑记录解析为 **3 条**，NUL 后的 S 行（`/etc/evil2`）被静默丢弃，undo 照常执行；`nul_in_first`：首行 `V\t2\x00` 后全部丢弃，解析为 **共 0 条**，`undo` rc=0，什么都没还原却报成功。诚实说明可达性：工具自身写盘路径永不写 NUL（路径无 NUL、控制字符已拒），事后单文件损坏会被摘要挡住；触发须攻击者同时改写 manifest 与摘要（即已控制备份目录），或未来写盘侧出 bug——属 fail-open 纵深缺陷，非活漏洞 | 长度感知解析（用已知的 `mdata` 字节长而不用 `strlen`/`strchr` 的 NUL 语义），或解析前 `memchr` 查 NUL，有则整轮拒绝 |
| D5-P2-21 | INI 加载 O(n²)：`cfg_add_sourced` 逐键线性扫全表（动态证实） | `src/config.c:157-168`（每次 `cfg_add_sourced` 线性扫描全部已有条目查重） | 动态（原生二进制，`show-config`）：5000 键 0.62 s、10000 键 1.98 s、20000 键 7.11 s、40000 键 28.6 s（翻倍 ≈ 4 倍）；40000 个**相同键**仅 21 ms，证明热点就是 `cfg_add_sourced` 的查重扫描而非 schema 校验。64 MiB 文件上限内可放约 1600 万个短键，届时加载基本挂死；scan/fix 启动都走同一加载路径 | 给 cfg store 加哈希索引（或加载后排序去重）；或设条目数上限 fail-closed |
| D5-P2-22 | D4-P2-21 修复缺口：`pack_embed_extra` 内仍有按路径 `chmod(out_abs, 0755)`（静态，APE 专属代码） | `src/main.c:2231`（`pack_embed_extra` 末尾，zip 写入校验之后）。P2-21 修复删掉了 `cmd_pack` 的 rename 后 `chmod(outp)` 并改用 `pack_chmod_temp`，但同一函数族的 APE 专属嵌入路径里仍有一次按路径 chmod | 静态：目标在 zip 操作后被换成链接的瞬间会跟随。与原 P2-21 同一信任包络（父目录已验可信，仅同 uid/root 能换链），故定 P2。本机无 cosmocc，APE 体无法原生编译——fix 报告自己也承认 cosmo 构建未跑过。协调员注：已交付 APE 的 `pack` 端到端成功（见 §一），说明 `cmd_pack` 的三处 `pack_chmod_temp` 调用点已真实执行；但 `pack_embed_extra` 的这处 chmod 是否被执行到未单独确认 | 改为打开 fd 后 `fstat` 复验 + `fchmod`，或 rename/zip 后 `lstat` 复验非链接再 chmod |
| D5-P2-23 | `json_upsert_in_object` 遇标量 `policies` 时静默跳过修复（动态证实，fail-closed 但无提示） | `src/vendor/linux/checks_v1.c:5582-5608` | 动态（harness）：`{"policies": "scalar"}`、`{"policies": 123}`、`{"a": {"policies": "x"}, "policies": {...}}` 三例 `UPSERT: (null)`。`policies` 已存在但为标量时，函数先插入一个重复的 `"policies":{}`，随后 `json_find_key_value` 永远命中第一个（标量）而 `json_match_brace` 返回 -1，函数返回 NULL；调用方（`fix_chrome_policies:5812`）把 NULL 当“本文件跳过”，不写坏 JSON、不崩溃，但 fix 对该文件静默不做事 | objkey 已存在但非对象时，直接返回可区分的错误（或原地把标量替换为对象），调用方据此向用户明示“策略文件结构异常、未修复”，而不是静默跳过 |
| D5-P2-24 | undo 还原隔离物时父目录符号链接不校验（动态证实，CLI） | `src/core/txn.c:3740-3763`（`undo_restore_quarantine_file`：只对原路径做词法 `txn_path_safe`，随后 `mkdir_p` + `rename` 直接跟随父目录链接）。与 `restore_entry`（对用户可控目标做 `open_parent_dir_nofollow`）不对称 | 动态（CLI）：备份目录仅含 quarantine 树（无 manifest），原路径父目录 `/tmp/d5q` 为指向 `/tmp/d5target` 的符号链接；`./ccs-audit undo <备份>` 报告“已还原 隔离物 /tmp/d5q/victim.txt”rc=0，文件实际落在 `/tmp/d5target/victim.txt`。利用前提是攻击者能在还原时控制父目录链接 | 还原前对原路径父链做 `open_parent_dir_nofollow` 校验（用户可控命名空间口径），或 rename 前 `lstat` 复验父链无链接分量 |
| D5-P2-25 | 整轮快照仍无总字节/条数预算（P2-25 残余，有精确机制） | `src/core/txn.c:1072`（`snapshot_into` 仅单文件 64 MiB 上限）、`:1298`（`ensure_snapshots` 向整轮 + 本项双份复制，无计数）、`:1233`（`round_manifest_append` 无上限追加）、`:3787`（`undo_read_manifest` 要求 manifest ≤ 64 MiB） | 静态：单文件上限已对齐，但条数无上限：每项树快照上限 512 文件/32 MiB 是“每树”而非“每轮”，多项累加可达数百 MiB（峰值双份：整轮 + 本项快照目录）；manifest 超 64 MiB 后整轮 undo 被永久拒绝（读入即失败）。默认 baked 配置下 destructive 动作受限，现实触发面在 aggressive/destructive 档 | 整轮加总字节 + 总条数预算（超限 fail-hard），manifest 追加前预检大小；或 undo 侧对超大 manifest 流式解析 |
| D5-P2-26 | high2 竞态 soak 测试可空洞通过 | `tests/selftest_fix20251205_high2.c:928-949`（`test_m1_copy_race_concurrent`：2000 次尝试，每次成功才 `CHECK(sha==good)`，无最少成功数断言） | 静态：PASS 数浮动 202–412 的成因正在于此；若复制路径回归为“恒失败”，soak 仍以 ~0 race PASS 通过（确定性用例 `test_m1_copy_race` 覆盖成功路径，但竞态窗口覆盖即失效）。FAIL 计数不受影响 | 加一条 `CHECK(n_success >= K)`（如 ≥100/2000）下限断言，使 soak 不可空洞通过 |
| D5-P2-27 | umask 0007 下自检 SIGSEGV：根因已定位（测试代码空指针解引用）——动态证实 | `tests/selftest.c:1939-1957`（`test_custom`） | 动态：umask 0007 下 `wfile` 建 `custom-checks.txt` 得 mode 0660（组可写）→ `custom_load_file` 信任校验拒绝（日志两行 “搜索路径配置须属主为 root 且非组/其他可写”）→ `CHECK(custom_load_file(cf)==0)` 只记 FAIL 不中止 → `registry_find("cust_banner")` 返回 NULL → `it->scan(&f1)` 解引用 NULL → SIGSEGV。协调员另证实：同一缺陷在 APE `selftest-runtime` 下同样触发（umask 0007 时 rc=139，3 项 `test_custom` FAIL 后崩溃）。产品侧拒绝 0660 文件的行为是正确的；本机默认 umask 恰为 0007，故直接跑 `./ccs-audit selftest` 即崩溃 | `wfile` 建自检夹具文件时显式 `chmod 0600`（或 `custom_load_file` 失败后 `return`）；`it` 使用前判空 return |
| D5-P2-28 | 旧版 undo 读新版备份：D 记录导致整轮拒绝（兼容性） | `src/core/txn.c:4030-4045`（新版解析器 D 分支）vs `git show 42f8cbc:src/core/txn.c` 旧解析器（无 D 分支，未知类型 `else ok = 0` → 整轮拒绝） | 静态：新版备份（含 D 记录的任何一轮）用上一版二进制 undo 时整轮拒绝，连其中可正常还原的 S/L/N 条目也被堵住；报错文案指引“用生成该备份的版本 undo”是对的，但拒绝粒度过粗（D 记录本身只是目录元数据，旧版忽略它即可按旧行为还原） | 旧版解析器对未知记录类型改为“跳过该行并告警”（至少对 D），或发版说明中明确新旧备份不可跨版 undo |
| D5-P2-29 | Job Object 失败时静默降级，P1-9 的杀进程树在关键场景下无声失效（代码级，未真机验证） | `src/engine/windows.c:347-376`（`CreateJobObjectA` 失败、`SetInformationJobObject` 失败、`AssignProcessToJobObject` 失败三处均只 `CloseHandle + hjob=NULL`，无任何日志/diag/返回值区分）；另 `windows.c:480` 附近注释与代码矛盾（stdin 线程 Join 超时分支注释称“不释放其 job”，紧随其后的无条件 `if (hjob) CloseHandle(hjob);` 实际仍释放） | 静态：进程已在某个 Job 内时（CI runner、服务宿主、部分启动器均可能如此；嵌套 Job 默认不被允许），`AssignProcessToJobObject` 必然失败，超时/中断退化为只杀直接子进程——即 P1-9 宣称修复的问题在这些环境下原样存在，且无任何可观测信号，操作员与 CI 都无法发现。超时路径的 `EngResult` 也不注明“无 Job 保护” | 任一建 Job/Assign 失败时向 `stderr`/diag 写一条明确警告（“Job Object 不可用，超时仅杀直接子进程”）；考虑嵌套 Job 场景（Win8+ 嵌套 Job 需父 Job 允许 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`，或改用进程组枚举作后备）；修正过时注释 |
| D5-P2-30 | `atomic_write_nofollow` 在 Windows 下被包装函数旁路，P2-30 的 follow=0 分支不可达（代码级，未真机验证） | `src/core/txn.c:682-700`（`atomic_write_nofollow` / `atomic_write_nofollow_mode` 在 `#ifdef _WIN32` 下直接 `return atomic_write(...)`，即 follow=1；`(void)mode` 丢弃强制模式）；`txn.c:577-650` 的 follow=0 分支（含 `ccs_win_is_reparse_point` 检查与 rename 前复核）在 Windows 下无任何调用方。协调员独立核实：包装函数确为上述形态 | 静态：Windows 上所有 nofollow 调用方实际走 follow 语义。`follow=1` 分支经 `lstat→stat` 替身（`S_ISLNK` 恒假，`util.h:39-40`）完全不做重解析点检查；随后 `MoveFileExA(REPLACE_EXISTING)` 会**静默替换链接本身所在目录项**而非拒绝——不写透目标文件（此点比 POSIX 跟随写安全），但会无声销毁用户/系统的符号链接，且不留任何拒绝记录；另 `0600` 强制模式（如弱口令记录）在 Windows 下被丢弃。`util.h:28-30` 的注释称 follow=0 分支是 Windows 等价实现，与包装行为矛盾，属误导性注释 | Windows 下的 `atomic_write_nofollow[_mode]` 改走 `atomic_write_impl(..., follow=0, ...)`（该分支的 Windows 实现已写好）；或至少在 follow=1 入口先做 `ccs_win_is_reparse_point` 检查并拒绝；修正 `util.h` 注释 |
| D5-P2-31 | P2-32 的 `win_path_usable` 只覆盖 `eng_*` 文件原语，argv/PS 脚本路径仍走 ANSI 静默 mangling（代码级，未真机验证） | 守卫仅在 `src/engine/windows.c:553,582,605,631,646`（`eng_read/eng_write/eng_realpath/eng_exists/eng_listdir`）；无守卫的路径入口：`eng_service` 的服务名（`svc_startup_type` 拼进 PS 脚本）、`eng_shell_argv` 的全部 argv 元素（经 `win_build_cmdline` 走 ANSI 命令行）、vendor fix 脚本中的文件路径（如 `checks_win_b.c:1789` 的 `icacls "$p"`、`checks_win_f.c` 的 `reg export $k $b`）；环境块中的 `USERPROFILE`/`COMPUTERNAME` 透传（`windows.c:251-256`）同样未经 ASCII 校验，CJK 用户名会在 ANSI 块内被 mangling | 静态：含非 ASCII 字节的路径/服务名/用户名在 fix 路径上仍可能指向错误对象，且无 `F_UNSUPPORTED` 拒绝；两个仅非 ASCII 字节不同、ANSI 映射后相同的名字可发生混淆。P2-32 的“直接拒绝”只堵住了文件原语一层 | 在 `run_process` 入口对全部 argv 元素做 `win_path_usable` 式 ASCII/长度检查（或至少对已知路径类参数），失败返回错误而非执行；环境块透传值含非 ASCII 时省略该变量或 fail-closed；长远仍是 W 版 API 迁移 |
| D5-P2-32 | “系统路径”判定用无锚点子串匹配，可被含 `Windows\System32` 段的攻击者路径骗过（false PASS 方向）（代码级，未真机验证） | `src/vendor/windows/checks_server.c:336-360`（`win_server_path_is_system`：`starts_with(lower, "%systemroot%")` 直接返 1，不要求其后是 `\system32\`——`%SystemRoot%\Temp\evil.exe`、`%SystemRoot%\evil.exe` 均判系统；而同函数的非 `%` 分支却要求 `System32\`/`SysWOW64\`/`Program Files\`，口径自相矛盾）；`src/vendor/windows/checks_win_b.c:724-736`（`win_b_path_is_system` 用 `find_ci(path, "\\Windows\\System32\\")` 子串匹配——`C:\Users\Public\Windows\System32\evil.exe` 亦命中）；`src/vendor/windows/checks_win_f.c:735-751`（`win_f_debugger_is_system` 同款 `strstr` 子串匹配）。协调员独立核实：`%systemroot%` 前缀分支确为无条件返 1 | 静态：服务二进制路径劫持（`checks_server.c:789`）、服务伪装（`checks_win_b.c:1225/1265`）、防火墙规则程序（`:1923/1977`）、IFEO 调试器（`checks_win_f.c:794`）等判定中，攻击者预置含该路径段的目录即可让恶意二进制被判“系统”而 PASS | 统一锚定到经校验的系统根（见 D5-P1-7）：路径归一化后须以 `<sysroot>\System32\` 或 `<sysroot>\SysWOW64\` 开头（`%SystemRoot%` 展开后同样比对）；`win_b/win_f` 的子串匹配改为同口径 |
| D5-P2-33 | P2-38 文档失实且行为分裂：`checks.c`/`checks_server.c` 的 PS 调用根本没有 `-ExecutionPolicy Bypass`（代码级，未真机验证） | 有 Bypass 的 9 处全在 `checks_win_a.c:178,206`、`checks_win_b.c:181,209`、`checks_win_c.c:170`、`checks_win_e.c:183,211`、`checks_win_f.c:154,182`（`run_ps_static` + `q_ps` 各一）；无 Bypass 的是 `src/vendor/windows/checks.c:264-281` 与 `checks_server.c:144-161` 的 `run_ps_static`（仅 `-NoProfile -NonInteractive -EncodedCommand`）。`docs/verb-semantics.md:197` 却写“全部 vendor PowerShell 调用加 `-ExecutionPolicy Bypass`”。协调员核实：全树 `"ExecutionPolicy Bypass"` 共 9 处，与该分布一致 | 静态：默认/加固镜像的执行策略为 Restricted/AllSigned 时，`checks.c`/`checks_server.c` 的 PS 脚本（Defender、防火墙、服务等核心检查）会被策略拦截而失败，而 `win_a–f` 的检查正常——同一工具两种行为，且失败方向虽为 fail-closed，却会让一批核心 Windows 检查在加固镜像上成批不可用。未发现新增 Bypass 调用点 | 两处 `run_ps_static` 补齐 `-ExecutionPolicy Bypass`（与 `win_*` 同口径），或在文档中如实写明分裂及影响；修正 verb-semantics.md 的“全部”措辞 |
| D5-P2-34 | 新增的 windows-sanitizers job 未加 `-Werror`，P2-40 的缺口在新 job 里重现（配置审查，未实际跑过） | `.github/workflows/ci.yml` 的 windows-sanitizers job（ASan 构建 CFLAGS 只有 `-Wall -Wextra`，无 `-Werror`、无 `-Wpedantic`）；同问题也存在于 linux sanitizers job（既有）。`grep -Werror ci.yml` 全文件仅 2 处（linux job 与 windows job） | 静态：新 job 的 MinGW ASan 构建出现警告时不会失败，P2-40 的修复口径未覆盖新增 job。另 windows-sanitizers job 无 SKIP-GROUP 断言（与 linux/sanitizers job 不对称；Windows 上 Linux-only 组本就会跳过，断言缺失本身合理但未在文档中说明，容易被后人“补齐”成误报） | 两 sanitizers job 的 CFLAGS 补 `-Werror`（与 `-Wpedantic` 对齐）；在 ci.yml 注释中写明 windows job 不做 SKIP-GROUP 断言的原因 |
| D5-P2-35 | windows job 的 cli-smoke 符号链接用例在 Windows 上是空断言（配置审查，未实际跑过） | `tests/cli-smoke.sh` 末段用 `scan --only sysctl --quiet` 测输出目录符号链接劫持；`sysctl` 是 Linux-only 检查 id，在 Windows 注册表（61 项）中不存在 | 静态：Windows 上该命令在 id 校验阶段即 rc=1（与“不存在的 id”用例同一退出码），脚本的判定条件（`rc != 0 && rc != 2` 即通过）恒成立——**无论输出目录检查是否生效都会通过**，劫持防护在 windows job 里实际零覆盖。CI 文件头注释只提到了 MSYS2 `ln -s` 行为风险，未提 id 本身跨平台无效 | 该用例改用 Windows 注册表实有 id（如 `win_uac`）或按平台分支选 id；并在 CI 注释中说明 |
| D5-P2-36 | `check-cosmocc` 的哈希复核查不出“新增文件”，bootstrap 跳过路径不复核（配置审查，未实际跑过） | `Makefile:277-321`（`check-cosmocc` 用 `sha256sum -c --status` 比对 `tools/cosmocc/installed-manifest.sha256` 的 3008 条记录；只校验清单内文件，安装树里多出来的文件不会被发现；清单只记内容哈希不记文件类型，符号链接被换成同内容常规文件也查不出）；`tool/bootstrap-cosmocc.sh` 的“已安装且可运行即跳过”分支直接退出，未跑 `make check-cosmocc`（与其文件头“最后跑 make check-cosmocc 验证”不符；后续 `cosmo`/`cp-artifact` 目标会间接触发复核，单独跑 bootstrap 时无复核） | 静态：能写安装树者可植入未列入清单的二进制而不触发复核；清单的防篡改语义弱于“整树一致”。清单本身核对无误：3018 行 = 3008 条哈希（2970 文件 + 38 链接，与 fix-e 报告一致）+ 10 行注释，无重复路径、无绝对路径 | 复核时另做 `find $COSMOCC_HOME -type f -o -type l | sort` 与清单路径集合的双向比对；清单增加文件类型列；bootstrap 跳过分支也跑一次 `make check-cosmocc`（或至少注明“本次未复核”） |
| D5-P2-37 | `cp-artifact-win` 在 CI 中零覆盖（配置审查，未实际跑过） | `.github/workflows/ci.yml` 的 artifact job 只跑 `make cp-artifact`（Debian 产物 `dist/ccs-audit-cp-debian.com`），无任何步骤跑 `make cp-artifact-win`；`Makefile` 的 `cp-artifact-win` smoke 也是在 Linux 上跑 APE（`dist/ccs-audit-cp-win11.com`），只换 baked 配置与画像名 | 静态：P2-42“cp-artifact 进 CI”只覆盖了 Debian 变体；win11 baked 配置、win11 manifest（`dist/manifest-win11.json`）从未在任何自动化中生成或校验过，回归无感知。`make cp-artifact-win` 依赖 cosmocc APE 构建，本机同样未跑过（fix-e 报告已承认仅 parse 检查） | artifact job 增加 `make cp-artifact-win` 及 `dist/manifest-win11.json` 的同款字段校验（复用现有 Python 校验块，产物名换成 win11）；或在 `ci-status.md` 中明确记为缺口 |
| D5-P2-38 | `SetConsoleCtrlHandler` 安装失败静默无提示（P2-31 残余）（代码级，未真机验证） | `src/main.c:1099/1283`（`fix_signals_install_win()` 返回值只用于决定是否 restore，失败时无警告）；`main.c:529-549`（`CTRL_CLOSE_EVENT`/`CTRL_LOGOFF_EVENT` 返回 FALSE，控制台关闭仍直接终止、无回滚——verb-semantics.md 已如实记载） | 静态：无控制台上下文（服务/计划任务/重定向启动）中 handler 安装失败时，fix 在无中断收口状态下静默运行，Ctrl-C 行为退回直接终止；操作员无法从输出得知保护缺失 | 安装失败时打印明确警告（“中断收口未安装，Ctrl-C 将直接终止、无回滚”）；或在该场景下拒绝进入真实 fix（与提权预检同口径） |
| D5-P2-39 | `--json-output`/`--ndjson-output` 拒写硬链接时仍退出 rc=0（`--output` 为 rc=1）（动态证实） | `src/core/forensics.c:~5570`（`fr_open_output_nofollow`）同一打开函数，错误传播不一致 | 动态：`forensics report --json-output <hardlink>` → 打印拒绝信息、受害者完好，但 rc=0；对照 `--output <hardlink>` rc=1。写操作本身被拒、受害者完好（与 `--output` 同口径），但以 rc 判成功的自动化会误以为报告已生成。仅退出码不一致，非写穿 | json/ndjson 路径的打开失败与 `--output` 同口径返回非零退出码 |
| D5-P2-40 | `fr_open_output_nofollow` 与 `ensure_out_dir` 未应用 P1-12 的 0770 私有组放行（动态证实） | `src/core/forensics.c:~5570`（只查直接父目录的严格 `mode & 022`）；`src/main.c:685`（`ensure_out_dir` 同） | 动态：0770 root:root 目录（私有组）下 `forensics report --output …` → rc=1。pack 接受的 0770 私有组目录，forensics `--output` 会拒绝。操作摩擦与口径不一致，非安全漏洞。注：早期一次 0770 root:nogroup 测试无效——nobody 的主组就是 nogroup，不构成私有组（协调员独立核实：770 属组 nogroup 的目录被 pack 正确拒绝，见 §一） | 两处复用 `pack_gid_is_private` 的判定（getgrgid 成员 + getpwent 主组扫描），与 pack 同口径 |
| D5-P2-41 | `path_components_nofollow_ok` 对 `..` 做词法折叠，符号链接+`..` 可绕过检查路径（代码级，未动态验证） | `src/main.c:594`（折叠时弹出上一分量，而内核对 `symlink/..` 按链接目标解析） | 静态：如 `linkdir/../out.com` 在折叠后的路径上通过检查，实际写入落在链接目标的父目录。仅操作员自供路径，场景刻意，风险低 | 逐分量 openat 时用 `O_NOFOLLOW` 打开并对 `..` 按已解析的实际目录回退，或在含 `..` 的路径上用 `realpath` 后再校验 |
| D5-P2-42 | `collect_privileges` 的 close→secedit 竞态残余：D4-P1-7 修复的缺口（代码级，未真机验证） | `src/vendor/windows/checks_win_e.c:1633-1680`。`O_EXCL` 占位后立即 `close(fd)`，secedit 再按路径重开；注释自认“占位关闭到 secedit 打开之间的残余 TOCTOU 窗口因名不可预测而基本消除”——但名在创建后即对目录可见，同用户攻击者可用目录监听抢在 secedit 之前换链；写后重解析点校验只丢弃读取结果，拦不住提权写穿链接本身 | 静态 | 临时文件改放工具自有信任备份目录而非 `%TEMP%`，或占位后不关闭、导出后立即校验文件身份（FileId + 重解析点）再读 |
| D5-P2-43 | `PROGRAMDATA` 取自进程环境 + Windows 备份目录无信任检查（代码级，未真机验证） | `src/main.c:964`、`src/config.c:869`、`src/core/profile.c:1451`（均 `getenv("PROGRAMDATA")`，回落 `C:\ProgramData`）；`src/core/txn.c:1780-1830`（P2-22 的备份目录信任检查全在 `#ifndef _WIN32` 内，Windows 分支只有 `mkdir_p`） | 静态：伪造 `PROGRAMDATA` 可把备份目录（内含系统文件快照）重定向到攻击者可读目录。经 `PROGRAMDATA` 的 ambient 配置加载有 `cfg_privileged_file_trust_ok` 文件检查兜底，故配置注入一侧已堵住，备份目录一侧没有 | `SHGetKnownFolderPath(FOLDERID_ProgramData)` 取代 env；给 Windows 的 `txn_new` 补备份目录信任检查 |
| D5-P2-44 | undo 的备份目录信任只验末级，与 `txn_new` 的逐段检查口径不一致（代码级，低） | `src/core/txn.c:427`（`txn_trusted_dir_ok`：只 `lstat` 末级 + 属主/模式）、`src/main.c` 的 `cmd_undo`（同款末级检查）；对比 `txn_new` 的 `txn_backup_parent_chain_ok`（`txn.c:1711-1760`，逐段 `lstat`） | 静态：无现实触发点——manifest 有 sha256 整轮摘要 + 属主/模式门，恶意 manifest 仍需一个 root 持有的目录才能通过；属纵深防御不一致 | `txn_undo`/`cmd_undo` 复用 `txn_backup_parent_chain_ok` |
| D5-P2-45 | `ZIPOPT` 等工具专属环境变量未清：D4-P2-18 修复的缺口（代码级，工具链路已实测） | `src/engine/posix.c:94-122`（无 `ZIPOPT`）；调用点 `src/main.c:2383,2458`（`zip -j`）、`:2362,2402,2476`（`zip -d`）、`:1859`（`zipinfo -1`），均经 `eng_shell_argv` 继承父环境 | 机理已证实：直接测试 `ZIPOPT="-P pwnpass" zip` 产出的条目置加密位（`flag_bits 0x9`，`~/workspace/deep5-scratch/t8/`）。控制父环境者可使 pack 的 artifact 条目被加密/改写。pack 本体需 APE 才能运行，故工具链路为代码级，未在 `pack` 上端到端复现 | 同 D5-P1-2，子进程环境改白名单；或至少清 `ZIPOPT`/`UNZIP`/`TAR_OPTIONS` 等工具 env 钮 |
| D5-P2-46 | Windows SVC 逆向丢失原始启动类型（Manual 变 Disabled）（静态，未真机验证） | `src/engine/windows.c:814-829`（`IS_ENABLED` 把 START_TYPE 3 DEMAND 与 4 DISABLED 都折叠为 1）、`:948-965`（ENABLE/UNMASK 逆向一律恢复 `Automatic`） | 静态：原为 Manual 的服务经 ENABLE/UNMASK 操作后回滚得到 Disabled，比操作前更禁用；diag 文本自认“原始启动类型未记录，可能是 Manual”。POSIX systemd 侧无此问题（`is-enabled` 的 static/indirect 语义下 disable 为空操作）；FreeBSD/OpenBSD 为布尔语义，无 Manual 概念 | prev-state 捕获时记录原始 START_TYPE（0/1/2/3/4），逆向按原值恢复（Manual→`Manual`、Disabled→`Disabled`） |

## 已核实为残余、未立新项的两点

- **`round_manifest_append` 仍是 O_NOFOLLOW 读首行 + `fopen(mp,"a")` 跟随打开**（deep4 §二已注明的未修残余，`txn.c:1233-1300`）：窗口须有备份目录写权限（0700、属主为 euid），异 uid 攻击者无法利用；修复 trivial（改走 `O_NOFOLLOW|O_APPEND` 的 fd 写）。两路审查员独立确认现状未变，不重复立项。
- **ROP_RM 在隔离开启时仍依赖排队侧隔离改道**（fix-e §八自认残余，`txn.c:3383`）：`txn_recursive_op_guard` 对 ROP_RM 隔离开启即放行，`exec_chain` 无法区分“已改道隔离”与“原始 rm -rf 步骤”。已核实：唯一 `rm -rf` 排队源是 `queue_recursive_delete`（`checks_v1.c:298`，隔离开启时改走 `txn_queue_quarantine`）；custom 检查不排队 rm。故无活调用点，仍为潜伏缺口，建议后续在执行层对 ROP_RM 隔离开启时校验“本项已有对应 quarantine 动作”或直接拒绝原始 rm。

---

# 五、P3：低危 / 工程质量（9 项）

| ID | 发现 | 位置 | 证据 | 修复方向 |
|---|---|---|---|---|
| D5-P3-1 | `eng_realpath` 的重解析点解析落在零调用点的死代码上，且 UNC 前缀处理有误（代码级，未真机验证） | `src/engine/windows.c:596-623`；全树除定义外零调用点。`GetFinalPathNameByHandleA` 失败时回落词法 `GetFullPathNameA`，把未解析路径当“已解析”返回；`\\?\` 前缀剥离只处理 4 字符，对 `\\?\UNC\server\share\...` 会产出非法的 `UNC\server\...` | 静态：P2-30 宣称的“真实解析”实际无人调用；若后人接用，UNC 路径与拒绝访问路径会得到错误结果 | 要么给 `eng_realpath` 补真实调用点并加自检，要么删除/标注死代码；修复 UNC 前缀剥离（`\\?\UNC\` → `\\`）与回落语义（解析失败返回 -1 而非词法路径） |
| D5-P3-2 | `SetDefaultDllDirectories` 只影响当前进程，对子进程无效（代码级，未真机验证） | `src/engine/windows.c:302-311`（`static int dll_dirs_set` 守卫 + 失败忽略） | 静态：P2-36 宣称的“DLL 搜索限定 System32”实际只约束本进程自身的 `LoadLibrary`，不约束被拉起的 powershell/sc/reg 等子进程（子进程有自己的默认 DLL 搜索顺序）；真正的缓解是 exe 全路径解析与净化 PATH，这两点本身没问题，注释夸大了本调用的作用 | 修正注释；如需约束子进程，改用 `CreateProcessA` 的 `LOAD_LIBRARY_SEARCH_SYSTEM32` 进程创建标志（`dwCreationFlags`）或在子进程启动前设置 DLL 目录 |
| D5-P3-3 | `run_process` 在 `CreatePipe` 失败时泄漏 `envblock`/`resolved0`（代码级，未真机验证） | `src/engine/windows.c:330-338`（失败分支只 `free(cmdline)`） | 静态：仅内存泄漏（进程退出即回收），低 | 失败分支补 `free(envblock); free(resolved0);` |
| D5-P3-4 | `docs/release-checklist.md` H1 已过时（协调员独立核实） | `release-checklist.md:149` 仍写“GitHub artifact attestation 未接入 CI”，而 `docs/release-signing.md:15-19` 与 `ci.yml` artifact job 已接入 attestation（YAML 层，未跑过） | 文档自相矛盾；清单自称“唯一集中清单”，此处滞后于实际状态 | H1 改为“attestation 已接入 CI YAML，未跑过；本地构建仍未签名” |
| D5-P3-5 | `ccs_open_memstream` 是死代码（附带说明，非问题） | `src/compat.c:1010-1045`（`GetTempFileNameA(dir, "ccs", 0, path)` + `fopen(path, "w+b")`）；全树除 `compat.h` 声明外零调用点 | 静态：其临时文件可预测性（`GetTempFileNameA` 的时间/序号熵）目前不可达；若后人启用，需改用随机名 + `O_EXCL` 占位 | 标注死代码或删除；启用前按 P1-7 口径改造 |
| D5-P3-6 | wevtutil XML 解析的两处未验证细节（疑问，非定论） | `src/engine/winutil.c:214-251`（`win_wevtutil_count_events` 以字面 `<EventID>` 搜索；带属性的 `<EventID Qualifiers="...">` 会漏计）、`src/vendor/windows/checks.c:1920`（`wevtutil qe` 无匹配事件时的退出码未在真机核实：若返回非零，调用方会把干净日志报为 `F_UNSUPPORTED` 而非 PASS，是保守方向的噪音） | 静态，未真机验证 | 真机核对 wevtutil 的空查询行为与 `EventID` 属性形态；解析改容 `<EventID` + `>` 边界匹配 |
| D5-P3-7 | `sudo` 前缀的 `sed -i` 被误拒（可用性）——动态证实 | `src/core/txn.c:2979`（`run_step_snapshot_guard` 的 sed 分支把未剥离包装的 `argv` 传给 `sed_file_operands`，而后者从 `j=1` 开始解析） | 动态：`["sudo","sed","-i","s/x/y/",file]` 里 `"sed"` 被当成脚本、`"s/x/y/"` 被当成文件 → `txn_path_safe` 拒 → 整步 `-2`。无前缀对照通过。无安全影响（fail-closed 方向），但与 S4“包装前缀一律剥离”的宣称不一致 | sed 分支传剥离后的 `a`（与 mv/cp/install 分支一致） |
| D5-P3-8 | 自检总计行仍无 PASS 总数聚合 | `tests/selftest.c:3528-3542`（总计行只印 FAIL/SKIP/SKIP-GROUP；P1-10 只补了 SKIP-GROUP 计数与零组非零退出） | 静态：总 PASS 仍须 `grep -c '^PASS'` 人工数（本轮 9261–9407，浮动来自 high2）；主组 `519/519` 只覆盖主组。high2 浮动使“两次 PASS 数不同”无法从总计行判断是否为回归 | 总计行加 `PASS <总数>`（主组 + 各子组 `PASS N` 汇总行相加，口径写明） |
| D5-P3-9 | 否定类自检断言可空洞通过：只断言 `rc != 0`，不核对失败原因（协调员独立发现） | `tests/selftest_fix20261207e_trust.c` 的 `test_p1_1_forensics_output_links` 等（拒绝类断言均为 `CHECK(rc != 0)`） | 动态：协调员并行负载下的自检里，实例锁冲突使 `forensics report`/`scan`/`guesser` 子进程以 rc=1 失败——6 项“拒绝类”断言空洞通过，5 项“接受类”断言失败。命令因任何原因失败都会让拒绝测试变绿，防线本身是否生效无法从测试区分 | 否定断言同时核对 stderr/输出中的拒绝原因串（如“符号链接”“硬链接”“已存在”），或核对受害文件完好（后者已有，前者缺） |

---

# 六、优先修复路线图

## P0：无

本轮未发现 P0（远程可利用的高危漏洞或核心功能系统性失效）。

## P1：比赛使用前应当修（按顺序）

1. **D5-P1-6**（`pack_gid_is_private` 未守卫，MinGW 构建失败）：一行 `#ifndef _WIN32` 的事，但它决定了 CI windows job 能不能跑；不修它，后续一切 Windows 验证都无从谈起。修后在 `_WIN32` 语法检查里把 `main.c` 固定进检查表。
2. **D5-P1-2**（解释器环境变量 RCE）：子进程环境改白名单（`execve` + 固定环境）是根治；短期先补清解释器变量清单并加回归用例（`PYTHONPATH` sitecustomize marker）。同批处理 D5-P2-45（`ZIPOPT` 等工具 env 钮）。
3. **D5-P1-1**（env 画像渠道）：env 目录与 CWD 回退同口径——永不参与自动选择；root 下自动选择 fail-closed。同批处理 D5-P2-01（CWD 档位表同款问题）与 D5-P2-15/16（exe 旁模板、pack 侧）。
4. **D5-P1-4**（guesser 堆越界读）：`memcpy` 前校验剩余行长 ≥ 19；根治 forensics 输出改走 `fprintf_term_line`（同批处理 D5-P2-07）。
5. **D5-P1-3**（`cmd_static` 换行绕过）：`static_payload_check` 拒 `\n`；`shell_lex_split` 遇未加引号换行直接失败；补回归用例。
6. **D5-P1-5**（forensics 输出中间段链接）：打开前整条路径跑 `path_components_nofollow_ok`，`realpath` 后再跑 denylist。同批处理 D5-P2-17（`atomic_write` 同族）与 D5-P2-41（`..` 折叠）。
7. **D5-P1-7**（`SystemRoot` 环境来源）：改走 `GetWindowsDirectoryW`，不一致时 fail-closed；`win_server_path_is_system` 改用经校验的 sysroot。同批处理 D5-P2-32（系统路径子串匹配）与 D5-P2-43（`PROGRAMDATA`）。
8. **D5-P1-8**（`mv` 目录树无快照）：目录源按 ROP_PERM 口径做受限目录树快照。同批处理 D5-P2-02/03/04/05/06（分类器补齐：`cp -a`、find 写谓词、包装前缀、`--reference`、`-t`）与 D5-P2-08（`install -d -m` 已存在目录）。
9. **D5-P1-9**（交付物自检 13 FAIL）：P202 单独立项追 APE 分叉；三组原生测试移入 source 组或加 baked 感知分支；`cp-artifact` 交付门禁增加“已交付 APE 的 `selftest-runtime` 树内与树外均为 0 FAIL”。

## P2：按批次修

1. 信任边界组（D5-P2-01/13/14/15/16/17/18/40/41/44）→ 分类器与事务组（D5-P2-02/03/04/05/06/08/09/10/11/12/24/25/28）→ 解析器与内存安全组（D5-P2-19/20/21/22/23）→ Windows 组（D5-P2-29/30/31/32/33/38/42/43/46）→ CI/供应链与自检组（D5-P2-26/27/34/35/36/37/39）。
2. `docs/verb-semantics.md` 修正两处失实（D5-P2-33 的“全部 Bypass”、D5-P2-30 的 follow=0 注释）；`docs/release-checklist.md` H1 更新（D5-P3-4）。
3. 每次修复后在**安静环境**重跑原生全量自检 + ASan 全量自检 + 已交付 APE 的 `selftest-runtime`（树内与树外 CWD 各一次），三者均为 0 FAIL 才算闭环；并行跑自检时实例锁抖动会污染结果（见 §一）。

## P3：随手修

D5-P3-1–9 与上轮 P2 表的剩余项同批处理；其中 D5-P3-9（否定断言核对失败原因）应在下次修测试时一并改掉，否则同类“空洞通过”还会重演。

---

# 七、值得再看的疑点（无证据，不列为发现）

- S1：`checks_v1.c:1160` 的 umask 解析 `strtol(t1, NULL, 8)` 饱和为 `LONG_MAX` 时 `(v & 0020)` 恒为真——deep4 已修（S2），本轮核实已修好，不再列项。
- S2：`checks_v1.c:430` 的 `gr_load` 对 `/etc/group` 的 gid 不做数字校验——deep4 已修（S3），本轮核实已修好。
- S3：`profile.c:868-872` 画像名只拒空名与含 `.` 的名，ESC/空格均可进名——已列为 D5-P2-14 的一部分。
- S4：`sqlite3` 的 `file:<dbpath>?mode=ro` URI 未对 `?`/`#` 做百分号编码——目录名含 `?` 的 crafted image 可注入 URI 参数，属低危边缘，未单独列项（见信任 lane 报告）。
- S5：`LD_TRACE_LOADED_OBJECTS` 作用于父进程自身时工具直接不运行（fail-obvious，非子进程问题）；`LD_PROFILE` 直接测试未写出任何文件，无现实效应。
- S6：`round_manifest_append` 的 O_NOFOLLOW 验首行 + `fopen(mp,"a")` 跟随打开——见 §四末“已核实为残余”，不重复立项。
- S7：`txn.c:302` 的 `HOME` 只用于扩大 nofollow 集合（更严格），无绕过；`HOME=/` 至多破坏合法链接跟随写（fix DoS），不构成 bypass。
- S8：`CCS_AUDIT_FORENSICS_TIME_BUDGET=0` 不限是操作者自己的旋钮；`NO_COLOR` 只影响颜色；`CCS_AUDIT_OUT_DIR` 已无任何 `getenv` 残留（仅注释提及删除）。

---

# 八、做得比较好的部分

deep4 列出的 10 项依然成立，本轮又确认了以下几点：

1. **baked artifact 的信任边界是真实的**：真实 APE 动态验证恶意 CWD 模板与环境变量注入均无效（P1-2 的 CWD 渠道、P207 的 env 拒绝均有日志为证），`allowed_profiles` 白名单钉死。
2. **schema 校验不是摆设**：34 个畸形配置 fuzz（deep4）与本轮 23 个 INI / 46 个 JSON / 44 个 manifest 畸形输入全部干净拒绝/通过，无崩溃；baked 下恒 strict。
3. **子进程执行环境净化（POSIX）扎实**（除解释器变量一族外）：固定 PATH、清危险变量、超时后杀整个进程组（SIGTERM→2 秒宽限→SIGKILL）、每流 4 MiB 上限、exec 失败经 CLOEXEC 管道回传 errno、僵尸回收——均在位；`kill(-pid)` 前父子双向 `setpgid` 防竞态。
4. **事务文件写实现较成熟**：同目录临时文件、fsync、rename、父目录 fsync、xattr/mode/owner 保留、nofollow 变体；快照 `copy_file_bytes_checked` lstat→nofollow→fstat 三重比对；manifest v2 + sha256 摘要 + 严格数字解析。
5. **forensics 输出防 symlink 是正确模板**：`fr_open_output_nofollow` 的 `O_NOFOLLOW` + 同 fd `S_ISREG` 校验齐全——D5-P1-5 的问题正在于它只防了末级与直接父级这一半。
6. **取证 walk 有资源界**：深度 12、文件数 20000、单文件扫描 4 MiB、结果数限制；不跟随符号链接目录；根下第一层跳过 `proc/sys/dev/run`。
7. **敏感信息脱敏有两道**：`mask_secrets` 覆盖 findings、取证条目、日志片段、修复日志统一出口；敏感步骤 stdin 在 dry-run/日志中脱敏（`[stdin: *** 已脱敏]`）。
8. **单实例锁实现完整**：lstat 目录、O_NOFOLLOW + fstat + nlink==1、flock——本轮并行验证时亲眼看到它挡住第二次扫描（rc=1），也正是它造成了并行自检的抖动。
9. **账户删除家目录守卫**：字面须在 `/home/` 下、须为目录非链接、`realpath` 后仍在 `/home/` 下；查不到用户/读不到 passwd 一律 fail-closed。`/home` 本身为链接时 `realpath` 比对失败（fail-closed）。
10. **自检体系本身在变好**：M4 拆分后隔离下 0 FAIL 的目标达成；SKIP 汇总口径已修；新测试组 pack 65/127、json 77、txn 111、forensics_budget 62、fix-e 三组 795 断言均在位且原生通过；`test_p16_factory_coverage` 把 fix_tier 双向覆盖钉进了进程内自检。

---

# 九、本轮未能验证的部分

- **Windows 真机**：全部 Windows 结论均为代码审查，未在真机验证（本机无虚拟化、无 Windows 镜像、无 MinGW；MinGW 构建本身从未被验证过——且本轮发现 P1-12 的修复把它弄坏了，见 D5-P1-6）。M7 仍阻塞（RB-1：无 CP19 TR2 镜像、无官方 Answer Key）。
- **macOS 真机**：L1 fail-fast、P1-3/P1-4 平台守卫、`check-cosmocc` 的 `[ -ef ]` 改动均未在 macOS 真机验证。
- **GitHub Actions 全流程**：从未跑过；仓库无 remote。CI YAML 的全部结论均为配置审查。
- **容器执行**：本机无 docker/podman 运行时，`tool/repro-container.sh` 未跑通。
- **真实 440 MB cosmocc 下载**：未重跑（只验证了 bootstrap 脚本的校验逻辑与 `--dry-run` 一致性）；本机甚至没有 cosmocc 工具链（`tools/cosmocc/` 只有 VERSION 与 manifest），`make cosmo` / `make cp-artifact` 无法执行——P2-21 调用点的编译验证是靠已交付的 09bd73c APE 产物 `pack` 端到端成功间接证实的，而非重新构建。
- **msys2 pin SHA**：fix-e 已核实（本轮复核 pin 值与 fix-e 核实值逐字一致，未重复独立核实）。
- **`--yes` 还原敏感目标的端到端成功路径**：未测（进程内测会真写系统文件）。
- **`userdel -r` 真实删账号 e2e**：未测（触真实账号）。
- **APE 全量自检**：门禁后 0 FAIL ≠ 全量通过；`selftest-runtime` 在已交付 APE 上为 13 FAIL（D5-P1-9），`selftest` 全量在 APE 上未跑通（基线 segfault + 既有 FAIL 未修）。
- **P202 的精确失效系统调用**：未能隔离（strace 无法 exec APE；本机无 cosmocc 无法重建带诊断的 APE）。现象本身（APE 失败、原生通过、仅 4094 字符用例失败）已两次复现。
- **`ferror` 分支（P2-03）**：无确定性触发手段，未动态覆盖。
- **forensics `--output /etc/passwd` 截断**：只确认了代码路径与 denylist 拒绝（rc=1），未在真实敏感文件上复现（有意不做）。

---

# 附录：计数口径与复现位置

- 计数口径：P0 0、**P1 9、P2 46、P3 9**，合计 63 项新发现；另有 2 项已核实为残余未立新项（见 §四末）。与 deep4 的“P0 1、P1 13、P2 48”口径一致：P1/P2/P3 按“比赛使用前应当修 / 工程成熟度 / 低危”分级；动态证实的项在正文标注“动态证实”，静态项标注“静态”或“代码级”。
- 自检计数口径：协调员安静重跑 `^PASS` 行 9317 / `^FAIL` 行 0；各 lane 实测 9243–9407（差值在 high2 组已知浮动区间内，两次均为 0 FAIL，不视为缺测试）。ASan 自检 9258–9285 / 0 FAIL / 0 sanitizer 报错。
- 协调员工作副本与日志：`~/workspace/deep5-scratch/coordinator/`（原生构建/自检）、`~/workspace/deep5-scratch/asan/`（ASan 构建/自检：`asan-build.log`、`asan-selftest.log`）、`~/workspace/deep5-scratch/ape/`（`pack2.log`、`pack3.log`、`rt022.log`、`dist-rt022.log`、`dist-rt-quiet.log`、`rt.log`）。
- 各 lane 工作副本与日志：
  - 回归：`~/workspace/deep5-scratch/regression/`、`regression-asan/`；harness `~/workspace/deep5-scratch/harness/h5.c`；日志 `~/workspace/deep5-scratch/logs/`（`gcc-build.log`、`selftest-native3.log`、`asan-build.log`、`asan-selftest.log`、`h5-tmp.log`）；CLI 夹具 `~/workspace/deep5-scratch/p11/`、`p12/`、`p13/`、`p10-empty/`。
  - 内存安全：`~/workspace/deep5-scratch/memsafe/`、`memsafe-asan/`；日志 `~/workspace/deep5-scratch/` 下 `build-native.log`、`build-asan.log`、`selftest-native2.log`、`selftest-asan.log`、`guesser-repro.log`、`json-fuzz/`、`cfg-fuzz/`、`manifest-fuzz/`、`evil-tree/`、`evil-tree2/`、`harness_json.c`、`print_json.c`。
  - 信任边界：`~/workspace/deep5-scratch/trust/`（`build.log`、`selftest3.log`）；夹具 `~/workspace/deep5-scratch/t1/`（画像劫持）、`t2/`（pack）、`t3/`（解释器环境变量）、`t4/`（forensics 输出）、`t5/harness_mask`（脱敏 harness）、`t6/`（stderr 注入）、`t7/`（exe 旁模板）、`t8/`（ZIPOPT）。
  - 事务：`~/workspace/deep5-scratch/txn/`；基线 `~/workspace/deep5-scratch/txn-selftest.log`；harness `~/workspace/deep5-scratch/harness-txn/harness.c`（46 OK）、`harness_budget.c`（4 OK）；umask 0007 日志 `txn-selftest-umask0007b.log`。
  - Windows/CI：`~/workspace/deep5-scratch/win-ci/`；stub 头 `~/workspace/deep5-scratch/winstub/`；日志 `~/workspace/deep5-scratch/syntax-check.log`、`syntax-check2.log`、`syntax-check3.log`、`yaml-parse.log`、`build2.log`、`selftest.log`、`scan.json`。
- 主树状态：审查全程只写了本报告文件（`docs/review-v3-deep5-2026-12-07.md`），未改源码、未提交、未打包。
