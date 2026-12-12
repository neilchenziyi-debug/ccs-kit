# 修复报告 deep4（2026-12-07e）

- 审查报告：`docs/review-v3-deep4-2026-12-06.md`（本轮审查原文，随本次修复一并提交）
- 基线：`42f8cbc`（deep3 修复后）；本轮修复范围：P0 × 1、P1 × 13、P2 × 48，**共 62 项全部处理**（见逐项表；其中 2 项为“部分处理，原因写明”，其余全部完成）
- 执行方式：5 个分片并行修复（txn 核心 / 信任边界·取证·终端 / 解析器·内存安全+fix_tier / Windows 引擎 / CI·供应链+自检），再由协调员在 `~/workspace/v3-fix-e/integrate/` 合并、逐项回归、独立验证后提交
- 计数口径（写清楚，不混合加总）：**断言行总数** = 自检日志里 `^PASS` 行数；**summary 加总数** = 各组 `PASS N` 汇总行相加（两组数字口径不同，不可混用；上轮 7411 就是混合口径造成的误会）。`fix20251205_high2` 组为 4 子进程翻转 victim 文件的竞态测试，PASS 数随调度浮动（本轮实测 310–412），FAIL 均为 0，非回归

## 一、验证总结果（集成副本，协调员独立验证）

| 检查 | 结果 |
|---|---|
| `make gcc`（clean 重建，umask 022） | rc=0，**警告 0** |
| `make selftest`（原生构建） | rc=0，**FAIL 0**，SKIP 6，SKIP-GROUP 0 组；**断言行总数 9369**；high2 组 316（浮动范围内） |
| 新增自检组（3 组，见 §二） | fix20261207e_txn 145/0；fix20261207e_trust 122/0；fix20261207e_parse 528/528；合计 **795 个新断言，全部通过** |
| ASan+UBSan 全量自检（CI sanitizers 口径 `-fsanitize=address,undefined -O1`，`ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`） | rc=0，**FAIL 0**，SKIP 6，SKIP-GROUP 0 组；断言行总数 9255；**0 条 sanitizer 报错**；high2 组 202（竞态测试，ASan 下执行慢、窗口内成功拷贝数少，FAIL 0） |
| 动态复现：P0 sshd 路径 + P1-4 六向量 + P1-2 CWD 劫持（修复前/后对照） | 见 §四，**修复前全部复现、修复后全部挡住** |
| `v3-design.md` §3.14 | fail-open 描述已更新为 fail-closed（`fix_enabled=0`，见 §五；该文件在 git 树外，随包交付，不进 commit） |

## 二、新增自检组与断言数

| 组 | 断言数 | 口径 | 覆盖 |
|---|---|---|---|
| `fix20261207e_txn`（分片 A，txn 核心） | 145 | `PASS 145 FAIL 0 SKIP 0` | P0-1、P1-4、P1-5、P2-23–27、S4/S5/S6 |
| `fix20261207e_trust`（分片 B，信任边界/取证/终端） | 122 | `PASS 122 FAIL 0 SKIP 0` | P1-1、P1-2、P1-3、P1-11、P1-12、P2-10–22、P2-28/29、S7/S8（Linux-only） |
| `fix20261207e_parse`（分片 C，解析器/内存安全+fix_tier） | 528 | 组内汇总行 `528/528 PASS` | P1-6、P2-01–09、S2/S3 |
| 合计 | **795** | — | — |

其余既有组断言数变化：`fix20251205_high2` 316（浮动，基线 310–412）；`selftest_fix20261206d_txn.c` 一处既有断言随 `cp -r` 重分类由 0 改为 2（P1-4，见下）；其余组无回归性断言增减。

## 三、ASan+UBSan

- 构建：独立副本 `~/workspace/v3-fix-e/asan/`（与集成树同源，tar 复制），CI sanitizers 口径 `make gcc CFLAGS="-std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd" LDFLAGS="-fsanitize=address,undefined -lcrypt"`，构建 rc=0；日志 `~/workspace/v3-fix-e/asan-build.log`。
- 自检：`ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./ccs-audit selftest`，**rc=0，FAIL 0，SKIP 6，SKIP-GROUP 0 组，断言行总数 9255**；日志 `~/workspace/v3-fix-e/asan-selftest.log`。
- Sanitizer 报错：**0 条**（日志中无 `AddressSanitizer` / `UndefinedBehaviorSanitizer` / `runtime error` 字样）。
- 新组在 ASan 下：fix20261207e_txn 145/0、fix20261207e_trust 122/0、fix20261207e_parse 528/528，全部通过。
- high2 组 202（原生构建 316；竞态测试，PASS 数随调度浮动，ASan 下执行慢、窗口内成功拷贝数少；FAIL 0，非回归）。
- 构建警告：`-O1` 下 6 条，均为既有（3 条系统头 stdio2.h + 3 条 forensics.c format-truncation，基线树上同样存在，非本次引入）；原生 `make gcc`（-O2）警告 0。

## 四、动态复现（修复前 / 修复后对照）

### P0-1：`install -d -m 0755 /run/sshd` 被自家快照防线恒拒

- 手段：harness 链接真实 `txn.o`（`~/workspace/v3-fix-e/harness/harness_e.c`），走非 dry-run 真实执行路径；日志 `~/workspace/v3-fix-e/harness-base.log`（修复前）与 `~/workspace/v3-fix-e/harness-integrate.log`（修复后）。
- 修复前（基线 42f8cbc）：harness **32 处 MISMATCH，fails=32，exit=1**；其中 P0 端到端 `install -d -m 0755` 提交返回 1（应为 0），目录未创建、mode 未达 0755。
- 修复后（集成树）：harness **43 行 OK、0 MISMATCH，fails=0，exit=0**；P0 端到端提交返回 0，目录真实创建且 mode 为 0755（493）。

### P1-4：递归分类器 6 个绕过向量

- 同一 harness，6 个向量（`rm -fr` / `rm -rfv` / `chmod -Rf` / `find -delete` / `find -execdir` / `userdel -fr` 等拼写）：
  - 修复前：6 个向量全部漏网（分类 kind=0、irreversible=0），另加 S4 wrapper 前缀（`sudo`/`env`/`busybox`）向量同样漏网。
  - 修复后：6 个向量全部正确分类并触发确认门/快照/dry-run 标记；`sudo`/`env`/`busybox` 前缀同样被剥离后分类。harness 中 P1-4 与 S4 相关断言全部 OK。

### P1-2：原生构建 CWD 模板 detect + 继承链劫持（CLI 层复现）

- 夹具：`~/workspace/v3-fix-e/p12-cli/evil/`（出厂 profiles 复制 + 恶意 `zz-evil.conf`：`inherits = general-linux`，`detect.0` 命中 Linux，`disabled_checks = users`），从该目录运行 `show-config`。
- 修复前（基线二进制）：自动选择命中 `zz-evil`，rc=0，`effective_disabled_checks: users`——劫持成立。
- 修复后（集成二进制）：自动选择 rc=1，输出明确 `自动选择已 fail-closed`；显式 `--profile zz-evil` 仍可选（rc=0，`selected_profile: zz-evil`，`effective_disabled_checks: users (source: cwd-template)`，为有意保留的显式意图通道）；nobody 自动选择回落 `generic`（自检组内断言覆盖）。
- baked APE 行为不变（CWD 回退在 baked 下本就已移除）。

## 五、集成说明（协调员合并时处理）

分片 A–E 各自在独立副本完成并通过本片验证；协调员用 `diff -ruN` 生成各片 patch，依次合入 `integrate/`，冲突全部手工解开（无一处静默覆盖）：

- `Makefile` 与 `tests/selftest.c` 的注册区：A、B、C 三片都在同一处加行，patch 冲突后手工补齐三组注册（Makefile 测试文件表 + decl + ST_RUN + `k_linux_only_groups` 列表），三组在集成自检中全部跑到。
- `src/core/txn.c`：A（大改）、B（4 处：`logf_`、S7 `atomic_write`、`manifest_write_digest`、P2-22 `txn_new`）、C（P2-01/02）、D（P2-34 dry-run 标注）四片同文件不同区域，patch 仅 C 的 manifest 解析 hunk 冲突；手工合入时把 C 的严格解析同样用到 A 新增的 D 记录（目录元数据行，同属 `strtoul` 截断问题，C 的 patch 写于 D 记录之前、未覆盖）。
- `src/core/profile.c`：B（P1-2 自动选择）与 C（P2-07）同文件不同区域；C 的 `#include <errno.h>` 与 fail-closed 注释 hunk 冲突后手工补入。
- `src/engine/windows.c`：B（S8）与 D（P2-32 等）同文件；D 的 `eng_write` 入口 `win_path_usable` 检查手工合入 B 的 S8 注释块之后。
- `src/compat.c`：D 的 `#include <wincrypt.h>` 手工补入 C 改过的同一区域。
- `docs/verb-semantics.md`：A 的快照/SVC/cmd_static 段落与 D 的跨平台对照表（D4-P2-34）均在，无冲突。
- 集成时 `patch` 在 14 个文件旁生成 `.orig` 备份文件（各分片副本中均无）；已全部删除，不进 commit、不进包。
- `v3-design.md` §3.14（Worker C 标记）：原句“未声明项按内建缺省显示为归属 `base`、`fix_enabled=1`”已改为 `fix_enabled=0`，并注明 fail-closed（D4-P1-6）与“出厂默认表须显式声明全部注册 id、未知 id 覆写直接拒绝”。该文件在 git 树外（与 `V3_PLAN.md` 同为包级文件），随 tarball 交付。

## 六、逐项状态

### P0

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P0-1 `install -d -m 0755 /run/sshd` 恒拒 | ✅ 完成 | `step_operands` 按命令语义解析带值选项（`install` 的 `-m/-o/-g/-S` 与 `--mode/--owner/--group/--suffix/--strip-program`，`cp/mv/ln` 的 `-S`，`truncate -s/-r`，`touch -d/-t/-r`，`chmod/chown/chgrp --reference`，`chown --from`）；harness 真实执行路径验证，见 §四 |

### P1

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P1-1 forensics `--output` 硬链接截断 | ✅ 完成 | 新 `fr_open_output_nofollow`：父目录信任检查 + 打开前 `nlink==1`/`S_ISREG` 预检 + 敏感目标 denylist（复用 `txn_undo_target_needs_yes`）+ 已存在文件默认拒绝、须 `--force`；覆盖一律 unlink + O_EXCL 重建，永不 O_TRUNC；新文件 0600；同函数覆盖 `--json-output`/`--ndjson-output` |
| D4-P1-2 CWD 模板 detect+继承劫持 | ✅ 完成 | 新来源 `CFG_SRC_CWD_TEMPLATE=6`；同树判别（`./configs/profiles` 与 `<bindir>/configs/profiles` realpath 比对）决定 CWD 回退是否可信；CWD 模板永不参与自动选择，root 下 CWD 回退 + 自动选择直接 fail-closed（rc=1）；显式 `--profile` 仍可选；`fix_tier.c` 来源名镜像表同步扩到 7 项；CLI 层动态对照见 §四 |
| D4-P1-3 换行注入伪造 `[PASS]` 行 | ✅ 完成 | `logf_` / 终端输出路径统一转义 `\n`/`\t` 等控制字符；含换行文件名在 scan 与 `fix --dry-run` 输出里不再裸露伪造行 |
| D4-P1-4 M2 递归分类器选项簇绕过 | ✅ 完成 | `recursive_op_kind`/`step_is_irreversible` 按选项语义解析簇（`rm -fr`/`-rfv`、`chmod -Rf`、`find -delete/-execdir/-ok/-okdir/-fls` 等）；`cp -r` 重分类为 ROP_PERM=2；6 个向量逐一回归测试，见 §四 |
| D4-P1-5 递归权限修改零快照 | ✅ 完成 | `txn_recursive_op_guard` 对 ROP_PERM/ROP_FIND_EXEC 不再因隔离开启而 blanket 放行，改为受限目录树快照（失败即 −2）；`fix_web_root` 的 `chown -R`/`find -exec chmod` 由此获得快照覆盖 |
| D4-P1-6 fix_tier fail-open | ✅ 完成（选方案 a：fail-closed） | 未声明项默认 `fix_enabled=0`；defaults 表未知 id 现硬拒绝；出厂表显式声明全部 **189 个注册 id**（linux 118 + windows 61 + bsd 10，零重叠，双向核对）；`v3-design.md` §3.14 同步更新（见 §五） |
| D4-P1-7 Windows `%TEMP%` 可预测临时文件 | ✅ 完成（代码层；未在真机验证） | 临时名加 96 位随机后缀（新 `ccs_random_hex`：POSIX `/dev/urandom`，Windows `CryptGenRandom`，随机源失败时 fail-closed）；`%TEMP%`/`C:\Windows\Temp` 回落删除 |
| D4-P1-8 Windows 子进程继承完整父环境 | ✅ 完成（代码层；未在真机验证） | `CreateProcessA` 改传显式净化环境块（固定 PATH/PATHEXT/COMSPEC、SystemRoot/windir、每用户 TEMP/TMP、透传身份类变量，其余不传）；构建失败时 fail-closed，不回落完整父环境 |
| D4-P1-9 Windows 超时只杀直接子进程 | ✅ 完成（代码层；未在真机验证） | Job Object（KILL_ON_JOB_CLOSE）收容子进程树，超时连孙进程一起杀 |
| D4-P1-10 M4 拆分后“0 FAIL”掩盖未跑组 | ✅ 完成 | 总计行现计 `SKIP-GROUP <n> 组`；零组执行时非零退出 + 醒目警告；CI 断言树内 SKIP-GROUP 为 0；APE 下跳过原因注明底层未对齐仍未修 |
| D4-P1-11 guesser 收集器绕过时间预算 | ✅ 完成 | 预算在 guesser 入口即启动，各收集器循环内查 `forensics_budget_expired()`；`--time-budget 0.001` 即停并注明预算耗尽 |
| D4-P1-12 pack 父目录信任检查误伤 0770 与 /tmp | ✅ 完成 | 父目录须属主=euid、非链接，且（`mode&022==0`，或仅组可写且组是单用户私有组——`getgrgid` 成员 + `getpwent` 主组扫描双重确认）；/tmp（1777）仍拒绝；报错给出 `chmod 755` 出路 |
| D4-P1-13 CI 从未跑过、仓库无 remote | ⚠️ 部分完成（见残余） | CI 本身已补齐（见 P2-40–48）；**无 remote 可配、CI 未实际跑过**——本机无可信的 GitHub remote 可配，状态写入 `docs/ci-status.md` 与 ci.yml 头部；未宣称已跑 |

### P2 — 内存安全 / 解析器

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P2-01 manifest `strtoul` 截断 | ✅ 完成 | 新 `parse_u_num_strict()`（全串数字 + ERANGE + fits 类型检查）；S/L 行改用它，集成时同口径补到 A 新增的 D 记录行 |
| D4-P2-02 链接目标控制字符污染 manifest | ✅ 完成 | 快照时拒绝含控制字符的链接目标（只拒该项）；`readlink` 返回 PATH_MAX−1 按失败处理 |
| D4-P2-03 INI 无大小/行长上限、`ferror` 不分 | ✅ 完成 | INI 64 MiB 文件 / 64 KiB 行上限 + `ferror` → −1（`ferror` 分支无确定性触发，未覆盖，见残余） |
| D4-P2-04 `replace_range` 无参数校验 | ✅ 完成 | 入口 `if (!s \|\| !rep \|\| a > b \|\| b > sl) return NULL` |
| D4-P2-05 `json_num_after`/`json_bool_after` 缺 NULL guard | ✅ 完成 | 照 `json_str_after` 同款加 guard |
| D4-P2-06 `text_replace_all_dup` 空 needle 死循环 | ✅ 完成 | 入口空 needle 返回 `xstrdup(in)` |
| D4-P2-07 `parse_int_strict` 截断成 int | ✅ 完成 | INT 范围检查，超限返回 −1 |
| D4-P2-08 JSON 取值首个 `strstr` 误读 | ✅ 完成 | 三 helper 改用结构化 `json_find_key_value` 定位 |
| D4-P2-09 三处无溢出守卫的倍增扩容 | ✅ 完成 | `sv_push` / `wb_reserve` / `ccs_getline` 照 `sb_reserve` 口径加守卫（EiB 级输入才可达，未做伪造触发，见残余） |

### P2 — 信任边界 / TOCTOU / 子进程 / 终端

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P2-10 `init-config` 跟随符号链接 | ✅ 完成 | `open(O_WRONLY\|O_CREAT\|O_EXCL\|O_NOFOLLOW, 0600)`，已存在直接拒绝 |
| D4-P2-11 `show-config` 画像名 ANSI 原样上终端 | ✅ 完成 | 全面改 `fprintf_term`；画像名转义后输出，零裸 ESC 字节 |
| D4-P2-12 `output_dir` 中间分量符号链接 | ✅ 完成 | 逐段校验输出目录路径，中间链接拒绝（残余：`mkdir_p` 在检查前已在链接目标内建一个空目录，见残余） |
| D4-P2-13 pack 父路径中间段 symlink | ✅ 完成 | 父路径逐段 `openat(O_NOFOLLOW)` 解析/比对 |
| D4-P2-14 `CCS_AUDIT_OUT_DIR` 劫持副作用文件 | ✅ 完成 | 副作用文件统一走 `report_output_dir()` + `ensure_out_dir()` 口径，不再直信环境变量 |
| D4-P2-15 父 PATH 污染平台探测 | ✅ 完成 | `tool_exists` 生产行为用固定 PATH；自检闸门开启时保留父 PATH（闸门只在自检子命令下开启） |
| D4-P2-16 `report_write_text`/fix 日志裸 `fopen("w")` | ✅ 完成 | 新共享 `ccs_fopen_nofollow()`（O_NOFOLLOW + fstat 复验 + unlink+O_EXCL 重建），两处改用它 |
| D4-P2-17 子进程 argv 缺 `--` / `watch_runtimes` 当 `argv[0]` | ✅ 完成 | 数据作参数的 argv 在数据前加 `--`；`watch_runtimes` 条目校验（禁 `/`、禁 `-` 开头），非法条目跳过告警（验证中发现并修复一处引入的堆损坏：插入 `--` 后两处清理循环 free 索引错位，见 §七） |
| D4-P2-18 POSIX 子进程环境净化缺口 | ✅ 完成 | 补清 `LD_DEBUG`、`GCONV_PATH`、`LOCPATH`、`HOSTALIASES`、`SHELLOPTS`/`BASHOPTS`、`PS4`、`MALLOC_*` 等 10 个变量 |
| D4-P2-19 `mask_secrets` 漏 PEM 私钥块 | ✅ 完成 | 脱敏规则加 PEM 块（`-----BEGIN [A-Z ]*PRIVATE KEY-----` 至 `-----END …-----` 整体遮盖） |
| D4-P2-20 manifest 摘要临时文件可预测且跟随链接 | ✅ 完成 | `mkstemp` + O_EXCL 语义（无新增专属回归测试，仅代码审查，见残余） |
| D4-P2-21 pack rename 后 `chmod(outp)` 跟随换链 | ✅ 完成（带构建验证缺口） | 新 `pack_chmod_temp()`（open + fstat + fchmod，rename 前完成）；`cmd_pack` 内三处 `chmod(workp, 0755)` 改用它，rename 后 `chmod(outp, 0755)` 已删除；**三处调用点在 `#ifdef __COSMOPOLITAN__` 的 APE 体内，本机无 cosmocc，无法原生编译——集成时须在 cosmo 构建下验证**（见 §七） |
| D4-P2-22 root 备份目录无信任检查 | ✅ 完成 | `txn_new` 内备份目录创建前后做与 `ensure_out_dir` 同口径的信任检查 |

### P2 — 事务 / 回滚 / 取证 / 自检

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P2-23 SVC 回滚只有半边 | ✅ 完成 | ENABLE/START/UNMASK 同样记录原状态，回滚时逆向 DISABLE/STOP/MASK（新 `svc_inverse_ops()`） |
| D4-P2-24 `restore_entry()` 忽略 unlink 失败 | ✅ 完成 | 检查 unlink 返回值：ENOENT 视为已消失，其余先试 `rmdir` 再记 −1 入 `bad` |
| D4-P2-25 快照与还原大小口径不对称 | ✅ 完成（选 fail-hard 口径） | 快照单文件上限 64 MiB，与还原上限对齐，超限 fail-hard；未做流式还原或整轮字节预算（见残余） |
| D4-P2-26 目录树快照字节账 + 目录元数据 | ✅ 完成 | 链接分支把解析后目标文件大小计入 `nbytes`；目录条目登记 mode/uid/gid（新 manifest D 记录），undo 读取并恢复；旧 undo 读到 D 记录时整轮 fail-closed 拒绝 |
| D4-P2-27 `cmd_static` 绕过三道防线 | ✅ 完成 | `cmd_static` 执行前做 shell 词法切分，同样过递归确认门、快照防线、账户删除守卫；`static_payload_check` 无条件拒绝 `$(`/反引号/`;`；静态 `rm -rf` 即使隔离开启也补一次受限目录树快照；API 本身保留（未删除，见残余） |
| D4-P2-28 预算只卡 `fr_walk_rec` | ✅ 完成 | 各收集器循环内查 `forensics_budget_expired()`（与 P1-11 同批）；未逐收集器单测，由 P1-11 端到端用例 + 既有 `fix20261206d_forensics_budget` 组覆盖 |
| D4-P2-29 浏览器历史/下载明文打印 | ✅ 完成 | 浏览器与 logs 打印点统一过 `mask_secrets`；URL 查询串整体脱敏（新 `mask_url_query`） |

### P2 — Windows 引擎（全部结论标注：未在真机验证）

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P2-30 txn nofollow 防线 Windows 上是编译期空实现 | ✅ 完成（代码层；未在真机验证） | Windows 下重解析点等价实现：`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` 拒绝重解析点；`atomic_write` follow=1 分支跟随链接是既定语义（见 verb-semantics.md） |
| D4-P2-31 Windows fix 中断无收口 | ✅ 完成（代码层；未在真机验证） | `SetConsoleCtrlHandler` 安装 CTRL_C_EVENT 处理，置 engine 旗标 |
| D4-P2-32 ANSI API + MAX_PATH 260 | ✅ 完成（代码层；未在真机验证） | 非 ASCII / 超 MAX_PATH 路径直接返回 `F_UNSUPPORTED`（未做 W 版 API 迁移） |
| D4-P2-33 本地化解析（wevtutil false PASS） | ✅ 完成（代码层；未在真机验证） | wevtutil 改 `/f:xml` + 按事件 ID 数字解析，消除“日志被清空误报无事件”的 false PASS；其余解析失败统一 `F_UNSUPPORTED`；限制补进 release-checklist（A12–A14） |
| D4-P2-34 同一动词跨平台语义分叉 | ✅ 完成（文档 + 干预点；未在真机验证） | `docs/verb-semantics.md` 新增“同一动词跨平台语义对照表”（11 行）；KILL/MASK 降级在 dry-run 明细里标注；CT_PERM/CT_MODE 在 Windows 下直接 `F_UNSUPPORTED` |
| D4-P2-35 无提权预检 | ✅ 完成（代码层；未在真机验证） | fix/auto 入口先查 `TokenElevation`，非提权时拒绝或明确警告并要求提权后重跑 |
| D4-P2-36 外部 exe 裸名调用 | ✅ 完成（代码层；未在真机验证） | 裸 exe 名在 `run_process` 内解析为 `%SystemRoot%\System32\<exe>` 全路径（13 个白名单 exe） |
| D4-P2-37 `TerminateThread` 用在 stdin 写线程 | ✅ 完成（代码层；未在真机验证） | 改用事件/超时让线程自行退出（`CloseHandle(in_w)` 制造 broken pipe 后 Join），`TerminateThread` 已删除 |
| D4-P2-38 PowerShell 调用 `-ExecutionPolicy Bypass` | ✅ 完成（文档） | 文档中明确该取舍（工具自身脚本绕过执行策略是设计选择），含动态值的脚本在 dry-run 中明示 |
| D4-P2-39 无 Windows baked 配置 | ✅ 完成（代码层；未在真机验证） | 新 `configs/cp-win11-baked.conf`（validate-only 通过，96 条；`show-config --profile cp-win11` 选中它，链 `cp-win11 <- win11`）；新 `make cp-artifact-win`（仅 parse 检查，未完整运行——依赖 cosmocc APE 构建） |

### P2 — CI / 供应链

| 项 | 状态 | 改动要点 |
|---|---|---|
| D4-P2-40 windows job 不用 `-Werror` | ✅ 完成 | windows job 同 linux job 加 `-Werror` CFLAGS |
| D4-P2-41 windows/sanitizers 覆盖窄 | ✅ 完成（YAML 层；未实际跑过） | windows job 加 cli-smoke；sanitizers job 加 list-checks/cli-smoke/scan e2e ASan；新增 windows-sanitizers job |
| D4-P2-42 `cp-artifact` 不在 CI 内 | ✅ 完成（YAML 层；未实际跑过） | 新增 artifact job（`make cp-artifact` + manifest 字段检查，含 SKIP-GROUP 0 + attestation） |
| D4-P2-43 工具链版本未锁定 | ⚠️ 部分完成（见残余） | runner 镜像已 pin；apt/pacman 未硬 pin 版本（滚动仓库硬 pin 会断 CI），改为 pin runner 镜像 + 记录/检查已装版本 |
| D4-P2-44 job 无 `timeout-minutes`/`concurrency` | ✅ 完成 | 顶层 `concurrency` + 各 job `timeout-minutes`（30，artifact 45） |
| D4-P2-45 `check-cosmocc` 不重验已安装工具链 | ✅ 完成 | 新 `tools/cosmocc/installed-manifest.sha256`（3018 行，2970 文件 + 38 链接）与逐文件重验（篡改 `bin/cosmocc` 可检出；PATH 外来 cosmocc 拒绝；指向锁定安装的符号链接放行） |
| D4-P2-46 `check-cosmocc` 同一文件判定 macOS 上恒真 | ✅ 完成 | 同一文件检查改用 `[ -ef ]`（inode 比对），rc=2 fail-closed，不再用 `readlink -f` |
| D4-P2-47 manifest 溯源字段无签名/防伪 | ⚠️ 部分完成（见残余） | CI YAML 已加 attestation（未跑过）；**未伪造本地签名/`.sig`/`.asc`**（无 cosign/密钥）；manifest 口径已在文档中写明（只覆盖 src+configs 的 `*.c`/`*.h`/`*.conf` + Makefile，不含 tests/、tool/、`.github/`、`tools/cosmocc/VERSION`） |
| D4-P2-48 msys2 pin SHA 未能独立核实 | ✅ 完成（已核实） | 2026-12-07 经 GitHub API 核实：`refs/tags/v2.34.0` → commit `3c51bf698df1e37b2261f53cb67797b97761185c`，与 ci.yml pin 一致；`actions/checkout@v4` → `11d5960a…` 一致；`actions/attest-build-provenance@v2` 注解 tag `96b4a1ef…`，对象 commit `e8998f949152b193b063cb0ec769d69d929409be`（已 pin） |

### 疑点 S1–S10（报告 §七，无证据，不列为发现）

| 项 | 状态 |
|---|---|
| S2 umask `strtol` 饱和 | ✅ 完成（umask 范围检查，随 P2-03 批处理） |
| S3 `gr_load` gid 未校验 | ✅ 完成（`gr_load` 严格 gid 校验，对齐 `pw_load`） |
| S4 `sudo`/`env`/`busybox` 前缀绕过 | ✅ 完成（分类器/守卫剥离 wrapper 前缀；harness 动态验证） |
| S5（`find` 多根快照） | ✅ 完成（`find_roots` 快照全部根） |
| S6 `find -exec` 快照只取 `argv[1]` | ✅ 完成（同 S5，一并处理） |
| S7 `TMPDIR` 影响 `tmpfile()`；`atomic_write` follow=1 | ✅ 完成（口径有调整：`main()` 启动时不可信 TMPDIR 直接 unset + 告警；`atomic_write` follow=1 的链接/目标父目录检查收敛为**直接父目录口径**——初版逐级验整条父链，回放时把既有 sp6/sp7 符号链接快照用例打断（沙箱在 /tmp 1777 下），已收敛；直接父目录可信即链接与目标只能由 root/当前用户放置；验后与使用之间的竞态窗口仍在，见残余） |
| S8 `eng_write` check-then-open 且跟随链接 | ✅ 完成（POSIX 加固 + Windows best-effort；Windows 分支未经编译验证，残余 check-then-open TOCTOU 已在注释写明；生产代码零调用点） |
| S1、S9、S10 | 未在报告中找到可落地的修复动作（S1/S9/S10 在审查原文中无对应修复建议或证据不足），本次未动；见残余 |

## 七、验证中发现并修复的回归（集成前各分片内已修好、全绿后交付）

1. **S7 全链检查打断既有自检**（分片 B）：初版逐级验整条父链，首次全量自检出现 `test_txn_special:775/778/793` FAIL（sp6/sp7 符号链接快照 `txn_commit` 失败），根因是全链检查把 `/tmp`（1777）判不可信。已收敛为直接父目录口径，sp6/sp7 恢复通过。
2. **P2-17 引入堆损坏段错误**（分片 B）：首次全量自检在 `test_vendor_extended` 段错误。ASan 定位到 `checks.c:3017` 与 `:4045`：插入 `"--"` 后用户名从 `av[2]` 移到 `av[3]`，清理循环仍 `free(av[2])`——释放了字面量 `"--"`。两处均已改为 `free(av[3])`；其余 P2-17 改点已逐一排查无同类索引错位。
3. **集成合并 `.orig` 残留**（协调员）：`patch` 在 14 个文件旁生成 `.orig` 备份；已全部删除，不进 commit、不进包。
4. **APE 构建新警告**（协调员，集成后 `make cp-artifact` 时发现）：`src/core/profile.c:199` 的 `profile_cwd_dir_is_own_tree` 在 APE 构建（`__COSMOPOLITAN__`）下报 `-Wunused-function`——该函数只在原生构建的 CWD 回退分支调用，APE 构建无该分支。已在定义外加 `#ifndef __COSMOPOLITAN__` 包裹；原生构建与自检重跑通过（见“验证”），APE 构建在第二次 `make cp-artifact` 时重验。
5. **`.git` 误删与恢复**（协调员，集成后镜像到主树时）：`rsync --delete-excluded` 误删主树 `.git`（及 `dist/` 产物与 `*.o`）。`.git` 从 `~/workspace/deep4-scratch/regression/ccs-kit/.git`（HEAD 正好是 42f8cbc）恢复，`git fsck --full` 无报错，`git reset` 后状态与集成树逐文件一致；`dist/` 产物由随后 `make cp-artifact` 重建；此后镜像一律不用 `--delete-excluded`。

## 八、残余与未验证项（诚实记录）

- **Windows 真机**：P1-7/8/9 与 P2-30–39 全部为代码层修复，**未在真机验证**（本机无 Windows、无 MinGW；仅用最小 Win32 stub 头做 `gcc -fsyntax-only -D_WIN32` 语法检查，13 个改动文件无指向新行的错误）。P2-21 的三处 `cmd_pack` 调用点在 `#ifdef __COSMOPOLITAN__` 的 APE 体内，本机无 cosmocc，无法原生编译，仅 `pack_chmod_temp` 本体已编译且有进程内回归测试——**集成时须在 cosmo 构建下验证**（本次 cosmo 构建同样未跑：无 cosmocc 工具链，`make cp-artifact-win` 仅 parse 检查）。
- **macOS 真机**：未验证（P2-46 的 `[ -ef ]` 改动为 POSIX 通用写法，同样未在 macOS 真机验证）。
- **GitHub Actions 全流程**：未跑过（P1-13：仓库无 remote 可配；P2-41/42 的 job 增补只在 YAML 层完成）。状态见 `docs/ci-status.md`。
- **M7 真镜像**：仍阻塞（须用户提供 CP19 TR2 Debian 12 镜像 + 官方 Answer Key，本机无虚拟化）。
- **容器执行**：未验证。
- **P2-43 部分**：apt/pacman 未硬 pin 版本（滚动仓库硬 pin 会断 CI）；已 pin runner 镜像 + 记录/检查已装版本。
- **P2-47 部分**：未伪造本地签名/`.sig`/`.asc`（无 cosign/密钥）；attestation 只加进 CI YAML，未跑过。
- **P2-20 / P2-28**：无新增专属回归测试——P2-28 由 P1-11 端到端用例 + 既有 `fix20261206d_forensics_budget` 组覆盖；P2-20 仅代码审查。
- **P2-03**：`ferror` 分支无确定性触发，未覆盖。
- **P2-09**：溢出守卫本身未做伪造触发（EiB 级输入才可达）。
- **P2-12 残余副作用**：`mkdir_p` 在检查前已在链接目标内建一个空目录（旧行为，检查前即如此），无文件写入；彻底消除需“先验已存在前缀、再建缺失后缀”，未做。
- **P2-25**：未做流式还原或整轮字节预算（选了 fail-hard 单文件上限口径）。
- **P2-27**：`cmd_static` API 本身保留（未删除）；argv 步骤形态下 ROP_RM 在隔离开启时仍依赖排队侧隔离改道（可能后续跟进）。
- **S7 残余**：直接父目录口径下，验后与使用之间的竞态窗口仍在（与 `atomic_write` 的 rename 窗口同一口径）；可写非粘滞祖先目录被替换的可能属 misconfiguration（系统临时目录均为粘滞位）。
- **S1、S9、S10**：审查原文中无可落地的修复动作或证据不足，本次未动。
- **ASan 构建警告**：`-O1` 下 6 条 warning 均为既有（3 条系统头 stdio2.h + 3 条 forensics.c format-truncation，基线树上同样存在，非本次引入）；原生 `make gcc`（-O2）警告 0。
- **APE 全量 selftest**：本机跑不完（基线即有 segfault + 82 个既有 APE FAIL，与本次无关）；umask 0007 下自检 segfault 是既有缺陷；`make cp-artifact` 须先 `umask 022`。

## 九、改动统计

- 新增文件：`tests/selftest_fix20261207e_txn.c`、`tests/selftest_fix20261207e_trust.c`、`tests/selftest_fix20261207e_parse.c`、`configs/cp-win11-baked.conf`、`docs/ci-status.md`、`tools/cosmocc/installed-manifest.sha256`、`docs/fix-report-2026-12-07e.md`（本报告）、`docs/review-v3-deep4-2026-12-06.md`（审查原文）
- 修改文件：约 62 个（`src/core/txn.c`、`src/core/profile.c`、`src/core/fix_tier.c`、`src/core/forensics.c`、`src/core/guesser.c`、`src/engine/posix.c`、`src/engine/windows.c`、`src/engine/winutil.c`、`src/main.c`、`src/util.c`、`src/config.c`、`src/custom.c`、`src/compat.c`、`Makefile`、`.github/workflows/ci.yml`、`configs/fix_tier_defaults.conf`、`docs/verb-semantics.md`、`docs/release-checklist.md`（28→31 项）、`docs/release-signing.md`、`docs/selftest-split-m4.md`、`tests/selftest.c` 等；完整清单见 git diff）
- 新增断言：795（§二）；既有断言调整 1 处（`cp -r` 重分类，`tests/selftest_fix20261206d_txn.c:247` 由 0 改为 2）

## 十、交付

- 本报告随修复一并提交到 git（commit 信息见 `git log`；manifest 的 `source_commit` 以 `make cp-artifact` 时的 HEAD 为准，须与提交一致——打包前核对）。
- tarball 由协调员在主树 `make cp-artifact`（umask 022）后打包，旧包先备份；新包的路径/大小/文件数/md5/sha256 与解压重建验证记录（`~/workspace/v3-fix-e-verify/verify.log`）见主聊的交付消息，不写入本报告（写入即与提交哈希循环依赖）。
- 验证日志：`~/workspace/v3-fix-e/integrate-selftest.log`（原生自检）、`~/workspace/v3-fix-e/asan-selftest.log`（ASan 自检）、`~/workspace/v3-fix-e/asan-build.log`（ASan 构建）、`~/workspace/v3-fix-e/harness-base.log` / `harness-integrate.log`（P0/P1-4 动态对照）、`~/workspace/v3-fix-e/p12-cli-int-auto.log` / `p12-cli-int-explicit.log`（P1-2 CLI 对照）。
