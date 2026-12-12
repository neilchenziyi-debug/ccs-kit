# 修复报告 2026-12-09j：第七轮独立审查（deep7）F1–F8 全部修复

- 轮次：第七轮独立审查（deep7，用户 2026-12-09 18:33 上传 `review-2026-12-09-independent.md`；首次含真实构建与运行验证）
- 基线：6926372（emit_node 修复点）+ a348336（ASan 泄漏修复，已合入）
- 报告日期：2026-12-09（UTC）
- 状态：已修复、已验证、已提交；打包与交付见主聊回报
- 审查原文：`docs/review-v3-deep7-2026-12-09.md`（与用户上传件逐字节一致，md5 f216f794…）

## 0. 范围与说明

- 本轮修完审查报告的全部 8 项：F1（高）Windows 构建确定性破坏、F2（中高）自检“0 FAIL”干净环境不可复现、F3（中）DEBIAN_FRONTEND 失效回归、F4（低）guesser 越界读、F5（低）detect 理论空指针、F6（低）Makefile Darwin 检查误杀跨编译、F7（信息）profile 死存储、F8（高）forensics search 静默截断整棵树。另定性了报告 §十末尾的遗留簇（runtimes 检测 ×8、newline_filename ×1）。
- 本轮与 ASan 泄漏修复（fix-report-2026-12-09i.md，提交 a348336）合为**一个包**交付：ASan 协调员未单独打包（其 pack 窗口内 deep7 分片已合入工作区，建出的.com 60abc6fb… 是混合树产物，不能当 ASan 包发）。i 报告的状态行已随本提交更正（“未单独打包——与 deep7 合为一个包交付”）。
- **最大残余（先说清楚）：F1 的真实 MinGW 编译验证未在本机做成。** 本机无 MinGW 工具链、无 KVM、无容器；一次获取 MinGW 的尝试未返回可用结果，该路不再继续。F1 的修复经代码审查 + `win32-syntax-check.sh`（桩头语法检查，已明确标注其局限）+ Linux 原生构建与自检验证。任何“Windows 构建通过”的说法在本机都不能认领。

## 1. F8（高）：forensics search 遇二进制/超大/打不开文件静默截断整棵树

- 根因：`src/core/forensics.c` 的 `search_file()` 三处“跳过”分支错误地 `return 0`（超大文件、fopen 失败、二进制文件）。回调约定是 `return 1` = 跳过本文件继续、`return 0` = 停止整个 walk（仅用于匹配上限已达，见同文件 `fm_collect` 的“停 walk：已达上限”）。旧代码遇首个二进制/超大/不可读文件即停掉整棵 walk，后续目录不再扫描，用户看到“共 0 处匹配”会误以为系统干净（漏报型缺陷）。2026-12-08 的 P1 停信号传播改动把影响面从目录放大到整棵树。
- 修复：三处 `return 0` 改 `return 1`（`search_file`，forensics.c:3061/3072/3075 附近）。同文件其余 `fr_walk` 回调已逐一核对：`tl_collect` 全程 `return 1`（无上限停止语义）；`fm_collect` 仅在 `shown>=limit` 时 `return 0`（已达上限，正确）；`search_collect` 非正则文件 `return 1`、其余委托 `search_file`；`search_file` 末尾 `return c->shown < c->limit`（上限到即停，正确）。`fr_walk_rec` 自身返回值是另一套口径（1=已停、0=继续），未动。
- 回归测试：新组 `fix20261209j_f8`（`tests/selftest_fix20261209j_f8.c`，466 行，41 断言）。三明治夹具（跳过类文件两端各放，目标居中）：B 组二进制（4+8+4，断言匹配 8、已扫 17、跳过二进制 8）、O 组超大（2 个 5MB+1 稀疏 + 6 文本 + 1 稀疏，断言匹配 6、跳过超大 3）、U 组无权限（chmod 000 文件两端各 1、6 文本居中；root 下 fork 降权 nobody 子进程跑）、L 组上限语义守卫（limit=1 时恰好 1 处匹配、已扫 1，防止把 return 0 全改 return 1 矫枉过正）、M 组 find-media 防回归。三明治布局的由来：/tmp 是 tmpfs，readdir 按创建顺序的逆序返回；只放一端时旧代码可能恰好先扫完目标再撞上跳过文件，红验证失效。
- 动态复现（红绿）：旧代码下新组红——`red2-runtime.log` 26 行 FAIL（B/O/U 三组）；修复后绿——`selftest_fix20261209j_f8: PASS 41 FAIL 0 SKIP 0`（主树 waiter 全量自检与 pack-build3 均同）。既有 m4/m5 的 test_search/test_find_media 在合并后全量自检中全部通过（本机 readdir 顺序下它们此前也可能恰好通过，见审查报告“顺序运气”一节；新回归组不依赖顺序）。

## 2. F1（高）：Windows 构建确定性破坏（5 文件 23+ 硬错误）

审查首次用真实 mingw-w64 完整编译，5 个文件 23+ 硬错误；`win32-syntax-check.sh` 的桩头声明了真实 MinGW 不存在的 POSIX 符号，给了虚假信心。

- `src/core/forensics.c`：`pwd.h` 加 `#ifndef _WIN32` 守卫；`_WIN32` 下补最小缺失件——`#define getline ccs_getline`、`#define strptime ccs_strptime`（本文件最小实现，仅覆盖实际用的 `"%Y-%m-%d %H:%M:%S"` 与 `"%Y-%m-%d"`，字段范围校验与 glibc 一致）、`uid_t` 占位（仅 `!__GLIBC__` 时 typedef，避免桩头下与 glibc 重定义冲突）；`fr_owner` Windows 分支直接写数字 uid；`near` 变量改名 `near_ts`（避 windows.h 的 `near` 宏冲突，三处调用点同步）。
- `src/core/txn.c`：`uid_t`/`gid_t` 占位加 `__uid_t_defined`/`__gid_t_defined` 守卫；新增 `txn_mkdir(p, m)` 宏（Windows 下 `_mkdir` 单参数，`<direct.h>`；POSIX 下原 `mkdir(p, m)`），`restore_entry` 两处双参数 mkdir 改走它；Windows 分支 `open_path_nofollow` 去掉 `O_CLOEXEC`（MinGW 无此标志）；补 `copy_file_bytes_checked` 的 Windows 等价实现（源须普通文件、expect 只比 size/mode、整块 `eng_read` + 写盘 + 同块算 sha256、写盘失败删目标、mode 0600；与 POSIX 版同名同契约，供 `snapshot_into` 两处共享调用点在 Windows 下链接）；测试缝 `txn_test_copy_checked` 移到 `#endif` 后的共享区（双分支均有定义）。
- `src/vendor/linux/checks.c`：`_WIN32` 下 `fsync` 走 `_commit`（仅 `<io.h>` 存在时纳入，真实 MinGW 有 io.h；桩头环境无 io.h 时沿用 glibc fsync，只验语法）、`O_NOFOLLOW` 退化为 0（Windows 模型不解析符号链接）、`uid_t` 占位 int（`__uid_t_defined` 守卫）。
- `src/vendor/bsd/checks.c`：`uid_t` 占位 int（同口径守卫）。本文件在 Windows 构建中仍参与编译（Makefile SRC 无条件列入），检查项在 Windows 宿主上永不被选中执行，只求可编译。
- `src/core/profile.c`：补 `#define getline ccs_getline`（与 custom.c/ops.c/ui.c/config.c 同模式）；F7 见 §7。
- `tests/win32-syntax-check.sh`：头注释改写——明确“只验语法/类型，不链接、不跑、绝不代表 MinGW/真机验证通过；通过也不等于真实 MinGW 能通过；真实 MinGW 编译验证仍缺失（deep7 F1），在此之前任何‘Windows 构建通过’的说法都是错的”。`profile.c` 进 GATED 集；`linux/checks.c` 与 `bsd/checks.c` 新入 INFO 集（既有桩头缺口：util.h 的 ccs_chown/ccs_getuid 等与 glibc 头类型冲突；另 linux/checks.c 有局部变量 `unix` 与宿主 gcc 预定义宏 `unix` 冲突——真实 MinGW 不预定义 `unix`；两文件的 F1 缺陷已修掉，桩头缺口使它们仍过不了本脚本，故留 INFO，勿为“全绿”顺手改生产代码）。脚本结果：GATED 全过（`win32-syntax-check: OK`），INFO 4 项（linux/checks.c、checks_v1.c、bsd/checks.c、checks_win_e.c，均为桩头缺口）。
- 回归测试：新组 `fix20261209j_win`（`tests/selftest_fix20261209j_win.c`，199 行）：`txn_test_copy_checked` 直测共享契约——正向复制内容一致、sha256 稳定且随内容变化、空文件 sha 为已知常量、目标 0600；负向源不存在、expect 尺寸/模式被改、源为符号链接时拒绝。Windows 分支本体（O_CLOEXEC 去掉后的 open、_mkdir、_commit、ccs_getline 映射、checks.c 垫片）记 6 项 SKIP（`_WIN32` 专属，本机无 MinGW；形态由 win32-syntax-check 覆盖）。平台差异说明：符号链接源在 POSIX 分支被拒绝，在 Windows 模型下跟随复制（util.h lstat→stat、S_ISLNK 恒假），属既定模型差异。结果：`selftest_fix20261209j_win: PASS 19 FAIL 0 SKIP 6`。
- **未验证（最大残余）**：真实 MinGW 编译、Windows 真机运行、CI windows job 实际运行。`--` 本机无 MinGW/真机，桩头检查不能发现真实 MinGW 才有的问题（如 windows.h 的 near 宏冲突——本次是按审查报告的错误清单逐项修掉的，不是桩头发现的）。

## 3. F2（中高）：自检“0 FAIL”干净环境不可复现

审查在干净 Debian 12 aarch64 上：非 root/无 nft 时 9443 PASS / 24 FAIL / 3 主 FAIL；root + nft 后 9507 PASS / 16 FAIL / 0 主 FAIL；文档称 9562 / 0。原因：宿主工具硬编码（`selftest_fix20261207e_trust.c:633` 注释承认“本机有 /usr/sbin/nft”并断言 `eng_probe()->fw == FW_NFT`）、root 依赖（信任夹具需 chown 敌对属主）、search/media 失败实为 F8（见 §1）。

- 修复：P2-15 防火墙期望改为按固定系统 PATH（`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`）上实际存在的工具动态折算（ufw > firewall-cmd > nft）；三种工具皆无时对应两项 SKIP 而非硬断言 FW_NFT。`docs/ci-status.md` 新增“自检的环境要求”一节：必须单独跑（单实例锁：并发时后到的子进程 rc=1，表现为 scan_runtimes/watch_runtimes/newline_filename 等成簇 FAIL，不是产品缺陷；2026-12-09 本机实测并发跑 28 FAIL、单独重跑遗留簇全过）、root 要求（部分断言只在 root 下成立，非 root 时 SKIP）、防火墙工具动态断言规则、python3 要求（runtimes 清点要求固定 PATH 上有 python3，缺失时该组会 FAIL 不是 SKIP——无 python3 的宿主上不要认领该组通过）、umask（`make selftest` 已强制 umask 022；直接跑 `./ccs-audit selftest` 也请用 umask 022，0007 下 test_config 信任路径已知段错误）。
- 遗留簇定性（报告 §十末尾 runtimes ×8 + newline ×1）：本机单独跑全过（waiter 全量自检 0 FAIL）；并发跑因单实例锁成簇 FAIL（基线并发跑 baseline-fails.txt 150 行 FAIL 含 runtimes/newline 簇，单独重跑即全过）。审查方 VM 的 16 FAIL（root + nft）无法在本机复现——无干净 VM/容器；其根因（宿主硬编码 + F8）在本轮已修（§1、§3），但“干净环境首次跑即绿”仍未在本机以外验证，记为残余。
- 注意：pack-build2 的 3 FAIL（test_ape_pack 989/997/1004）已查明是并行单实例锁冲突（当时 deep7 基线自检正在并行跑），不是回归——安静窗口重跑（pack-build3）0 FAIL。验证中遇到类似 FAIL，先查有无并行自检进程，不要当回归修。

## 4. F3（中）：DEBIAN_FRONTEND 失效回归

- 根因：`src/engine/posix.c:1443` 原先在父进程 `setenv("DEBIAN_FRONTEND","noninteractive",1)`，但 D5-P1-2 后子进程环境恒由 `child_exec_whitelisted` 的白名单构造（execve），父进程设置的值到不了 apt-get 子进程；交互式 debconf 安装（tzdata 等）可能阻塞/失败。修复报告 f 未提及。
- 修复：白名单固定纳入 `DEBIAN_FRONTEND=noninteractive`（envp 5→6 槽：PATH + LC_ALL=C + DEBIAN_FRONTEND + 2 桩变量 + NULL）；该变量是 apt/debconf 的行为开关、非注入类变量，固定值纳入白名单安全性可接受；且子进程环境恒由此白名单构造，父进程的值不会透传。`eng_pkg_install` 里原先的 `setenv` 是死代码，已删除。
- 回归测试：`fix20261209j_small` 的 F3 组（父进程 unset 时子进程输出含 `DEBIAN_FRONTEND=noninteractive`；父进程设为 `interactive` 时子进程仍为 `noninteractive` 且不含 `interactive`）。结果在 small 组内通过（`selftest_fix20261209j_small: PASS 21 FAIL 0 SKIP 0`）。

## 5. F4（低）：guesser.c:610 越界读风险

- `gr_pattern_browser` 里 `cand[1] == ':' && cand[2] == '/'`，`cand` 可能来自短 detail（空串/1–2 字符）；安全依赖非局部不变量（detail 有 4+ 字符扩展名）。修复：先算 `strlen(cand)`，Windows 盘符分支加 `clen >= 3` 守卫再索引。回归测试在 small 组（浏览器短 detail：sqlite `.sh`/`x`/空串行 + strings 最短 URL，不崩）。

## 6. F5（低）：detect.c:402 理论空指针

- `cr->n_cond = n_top + n_any` 的 int 溢出路径：溢出时回绕成小值/负值，`cond_hit` 按回绕长度分配、后续按真实下标写即堆越界（clang 报告的 NULL-store-then-deref 即此路径的静态投影）。实际单份配置到不了溢出（parse_detect_key 拦 idx > 4096），但 `detect_select` 接受任意 struct profile，继承合并/程序化构造不受该上限约束。修复：`n_top > INT_MAX - n_any` 时 fail-closed（`detect_select_result_free` + memset + 返回 -1，调用方按参数非法处理），纵深防御。回归测试在 small 组（`detect_select` 溢出 fail-closed）。

## 7. F6（低）+ F7（信息）

- F6：Makefile Darwin 检查按目标平台而非宿主平台判断。`MINGW` 谓词移到 Darwin 检查之前求值（三条路线共用：CC 含 mingw → 交叉编译；uname 含 MINGW 或 MSYSTEM → 原生 MSYS2；三者皆无 → 非 MinGW）；MINGW=1 时解析期检查与 `$(BIN)` 规则内的运行时后备检查均跳过，只拦原生 macOS 构建。实测（副本内 `make -n`）：`make gcc UNAME_S=Darwin` 仍报解析期 Darwin 错误；`make gcc UNAME_S=Darwin CC=x86_64-w64-mingw32-gcc` 不再报（随后因本机无真实 MinGW 编译器而失败是预期的，只确认 Darwin 错误不再出现；运行期守卫 `[ -z "1"]` 同样放行）。`docs/macos-build.md` 已同步写明跨编译例外与模拟对照。
- F7：`profile.c` 的 `profile_zip_entry_profiles_only` 里 `getline` 返回值存入 `llen` 再比较，`llen` 除条件外从未被读（clang DeadStores）；改为直接比较返回值，语义不变。Linux 下行为与改前同一；getline 映射在 Linux 下是 no-op（`#ifdef _WIN32` 内）。本机无 clang，以 gcc -fanalyzer 复核无告警（见 win 组 SKIP 说明）。

## 8. 新增测试组与断言

- `fix20261209j_f8`：41 PASS / 0 FAIL / 0 SKIP（F8 回归，runtime 组，Linux-only）。
- `fix20261209j_win`：19 PASS / 0 FAIL / 6 SKIP（F1 共享契约 + Windows 专属 SKIP，runtime 组，Linux-only；`_WIN32` 下整组 SKIP）。
- `fix20261209j_small`：21 PASS / 0 FAIL / 0 SKIP（F3/F4/F5 回归，runtime 组）。
- 合计新增 81 条 PASS 断言（另 6 项诚实 SKIP）。三组均在 `tests/selftest.c` 与 Makefile `M1_TEST_SRC` 登记。
- 另：`tests/win32-syntax-check.sh` 的 GATED 集新增 `src/core/profile.c`。

## 9. 验证结果（合并树）



- 主树 waiter 全量自检（`~/workspace/v3-fix-j/main-selftest-f2.log`，合并后主树，gcc 构建）：**9966 个 `^PASS` 行、0 FAIL、SKIP 8、SELFTEST_EXIT=0**；主 FAIL 0 + 扩围/win/compat/M1/M2 FAIL 0 = 0。新三组 f8 41/0/0、win 19/0/6、small 21/0/0。无 test_search/test_find_media 非 PASS 行。
- ASan 协调员 pack-build3（`~/workspace/v3-fix-i/pack-build3.log`，同一合并树，`make cp-artifact` 内自检）：**9935 个 `^PASS` 行、0 FAIL、SKIP 12**（多出的 4 个 SKIP 是 dist stale 时的 artifact/ape 探针组；waiter 运行时 dist 已建成，探针跑通，PASS 行 +31、SKIP 12→8）。cp-artifact [1/5]–[5/5] 全过，[4/5] 门禁（APE selftest-runtime 树内与树外 CWD 均为 0 FAIL）通过；产物.com sha256 60abc6fb…、manifest source_commit a348336、source_dirty dirty（deep7 未提交，预期内；该产物不交付）。
- clean gcc 重建零警告：`main-gcc.log`，GCC_RC=0、警告 0；恢复构建 `main-gcc-restore.log` 同样 RC=0、警告 0（验证链第 1、7 步）。
- 默认 ASan（leak 检测开启，验收口径；`main-asan-default.log`）：**9602 个 `^PASS` 行、0 FAIL、0 行含 "leaked"、0 行 AddressSanitizer 报错、SKIP 13、RC=0**；主 FAIL 0 + 扩围 FAIL 0 = 0。新三组全绿。ASan-only 树（a348336）的同一口径为 9539 行，合并树 +63 行与新增 j 断言及探针口径差一致。
- UBSan 单独（`main-ubsan.log`）：9649 个 `^PASS` 行、0 FAIL、0 行 runtime error/UBSan 报错、SKIP 12、RC=0；新三组全绿。
- ASan+UBSan 合并（CI 口径 detect_leaks=0；`main-sanitizers.log`）：9638 个 `^PASS` 行、0 FAIL、SKIP 13、RC=0；其后 ci-list-checks、cli-smoke、scan --json 均通过（scan 输出为纯净 `[{id,sev,msg}]` 数组）。新三组全绿。
- fuzz-run（2000 轮；`main-fuzz.log`）：4 引擎（config/regex/detect/diff_json）各 2000 mutation 轮，**新 crash 0、timeout 0、known crash 0，4× result: PASS，FUZZ_RC=0**。
- cp-artifact（提交后干净树）：待跑，见主聊交付回报（`main-cp-artifact.log`）。
- post-clean 自检（`main-selftest2.log`）：9781 个 `^PASS` 行、0 FAIL、SKIP 12、RC=0；新三组同样全绿（f8 41/0/0、win 19/0/6、small 21/0/0）。与 waiter 的 9966 行之差（185 行）是已知 high2 组按次浮动 + dist stale 时探针组 SKIP 的口径差，两次均为 0 FAIL。
- 中途插曲：验证链第 1–2 步完成后机器重启（2026-12-10 00:50 UTC 左右，uptime 证实），链被杀；已从第 3 步续跑完成（verify-j2.sh），第 1–2 步结果保留在 `verify-j.log`。另：第一次等 waiter 自检时，waiter 的 pgrep 曾被另一条 watch 链的命令行误匹配（其 grep 模式含 "ccs-audit selftest" 字面串）拖住 20+ 分钟，后自行触发；已确认 waiter 日志为主树全量结果。
- 参照：ASan-only 树（a348336，ASan 协调员验证）：gcc 零警告、自检 0 FAIL、默认 ASan 0 FAIL 且 0 泄漏（9539 个 `^PASS` 行）、UBSan 0 FAIL、fuzz-run 通过、cp-artifact [1/5]–[5/5] 全过（日志 `~/workspace/v3-fix-i/`）。本轮在合并树上全部重跑（上列数字为准）。

## 10. 改动清单

- 修改 15 文件（+364/−46）+ 新增 5 文件（审查文档 250 行、测试文件 982 行、本报告），合计 20 文件、+1692/−46。提交哈希见 git log（主聊交付回报中写明）。

## 11. 残余与未验证项（诚实清单）

- **F1 真实 MinGW 编译未验证（最大残余）**：本机无 MinGW 工具链；获取 MinGW 的尝试未返回可用结果，该路不再继续。Windows 真机运行、CI windows job 实际运行亦未验证。建议用户在有 mingw-w64 的 Mac 上对交付包跑一次真实交叉编译（审查方即用 brew mingw-w64 做的）。
- Windows 11 真机、macOS 真机、GitHub Actions 全流程、容器执行：均未验证（本机无虚拟化、无容器运行时）。
- 审查方 VM 的干净环境自检数（16–24 FAIL）无法在本机复现；本机单独跑 0 FAIL，并发跑的成簇 FAIL 已定性为单实例锁干扰（见 §3）。
- M7 真镜像测试仍阻塞（待用户提供 CP19 TR2 镜像 + 官方 Answer Key，另需可虚拟化的机器；本机无 /dev/kvm）。
- APE 全量 selftest 本机跑不完（基线即有 segfault + 既有 APE FAIL，与本次无关）；umask 0007 下自检 segfault 是既有缺陷；`test_p1_1_forensics_output_links:260` 偶发抖动；`050-deep-nest-40000` 仍在已知崩溃清单（其实已不崩，只未同步移除）；N2 写路径未动（fake-root `sysctl -w` 仍排队写真实内核，仅测试用）；`cp-artifact-win` 无 APE 运行时门禁；CI 未接 `fuzz-run`；libFuzzer/AFL++ 未验证（本机无 clang）。
- 本轮未动审查报告之外的长期建议（巨型文件拆分、首次跑通 CI 等）。
