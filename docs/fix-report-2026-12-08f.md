# ccs-kit v3 deep5 P1 修复报告（2026-12-08f）

- 审查报告：`docs/review-v3-deep5-2026-12-07.md`（全新上下文 agent，2026-12-08 完成；P0 0 个、P1 9 个、P2 46 个、P3 9 个；树基线 09bd73c）
- 修复范围：**P1 的 9 项全部修完**（用户 2026-12-08 16:13 选定）。P2/P3 本轮未动。
- 提交（09bd73c 之上，集成树 `~/workspace/v3-fix-f/integrate/` 合入主树）：
  - `deadedf` P1-1 + P1-2（环境变量通道）
  - `c03a52c` P1-3 + P1-8（txn 静态命令换行绕过、mv 目录树）
  - `a41004c` P1-4 + P1-5（guesser 堆越界读、forensics 输出链接绕过）
  - `c135633` P1-6 + P1-7（Windows 引擎）
  - `d69591a` P1-9（已交付 APE selftest-runtime 13 FAIL）
  - `276731e` P1-9 门禁补丁（env 测试组 baked 感知分支）
  - 本报告随审查文件一并提交。
- 分片工作区与报告：`~/workspace/v3-fix-f/{a,b,c,d,e}/`、`a-REPORT.md` ~ `e-REPORT.md`；集成验证报告 `~/workspace/v3-fix-f/verify-f-REPORT.md`、门禁补丁报告 `~/workspace/v3-fix-f/verify-f-gatefix-REPORT.md`。

## 一、逐项修复

### D5-P1-1：`CCS_AUDIT_PROFILES_DIR` 零校验可自动选中恶意画像
- env 目录与 CWD 回退同口径：永不参与自动选择，只允许显式 `--profile`；root 下自动选择直接 fail-closed；CWD fail-closed 报错不再指引用户去设置 `CCS_AUDIT_PROFILES_DIR`；baked 形态下拒 env 的行为不变。
- env 画像来源如实标 `env-template`（不再冒充 `builtin-template`）；新增 `CFG_SRC_ENV_TEMPLATE = 7`。
- 动态复现（分片 A，`repro-p1-1.log`）：修前 `show-config` 自动选择 `selected_profile: zz-evil`（source: builtin-template），rc=0；修后 fail-closed rc=1，报错明言 env 目录未经校验、自动选择已关闭；显式 `--profile zz-evil` 仍可选，来源 `env-template`。

### D5-P1-2：子进程环境净化漏解释器启动变量，scan 可 root 执行任意代码
- 方案：**execve + 白名单环境**（不是再补 unset 清单）。D4-P2-18 补清单后仍漏整整一族解释器变量；清单模式每漏一个新解释器/工具 env 钮就是一个新缺口。`run_argv` 是唯一 fork/exec 点，所有子进程（`eng_shell`/`run_cap`/`scan_runtimes` 等）都经它 funnel。
- 白名单：生产固定 PATH `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`（自检模式保留父 PATH，与 `tool_exists` 闸门同口径）+ `LC_ALL=C`；其余一律不带。`argv[0]` 不含 `/` 时按白名单 PATH 逐目录查找（等价 execvp 语义）。
- 取舍：白名单掐断了自检桩通信——fake systemctl/sc 桩脚本靠 `CCS_FAKE_SYSTEMCTL_STATE` / `CCS_FAKE_SC_STATE` 传状态文件路径。已在白名单中补救：仅自检闸门开启时把这两个变量（存在时）追加进白名单；生产模式下它们与其它变量一样到不了子进程。
- 动态复现（分片 A，`repro-p1-2.log`）：修前 PYTHONPATH 变体下 `sitecustomize.py` marker 以 root 属主生成，scan rc=0；修后污染环境（PYTHONPATH/PYTHONHOME 指空目录、ZIPOPT、LD_PRELOAD）下 `scan --only runtimes` 仍检出 `python3: Python 3.12.3` 与 pip3，rc=0；新组断言 19 个变量在子进程 `env` 中全缺席。
- 残余见第三节第 4 条：PYTHONHOME 载荷变体修前未复现成功、修后未用载荷重跑（改由白名单机制证明）。

### D5-P1-3：`cmd_static` 换行绕过静态命令检查
- `static_payload_check` 拒 `\n`/`\r`（与 `;` 同口径，拒绝分支不回显原串以防日志注入）；`shell_lex_split` 遇未加引号换行直接失败（引号内换行仍为字面量）；`eng_shell` 拒含 `\n`/`\r` 的命令串（执行入口最后一道防线；posix.c 与 windows.c 同口径）。
- 动态复现（分片 B，harness 链接真实 `txn.c`，`repro-p1-3.log`）：修前 OK 14 / MISMATCH 21——`txn_queue_run_static("true\nrm -rf <dir>")` 入队成功、`txn_commit` 返回 0、目录被真实删除；`eng_shell("true\ntouch marker")` 第二命令执行。修后 OK 34 / MISMATCH 0，换行/CRLF 串入队即拒，受害目录完好。

### D5-P1-4：guesser `CLUSTER-WINDOW` 解析堆越界读
- `src/core/guesser.c` 的 `gr_parse_windows` 在两处固定 19 字节 `memcpy` 前校验 `strlen(s1+6) >= 19 && strlen(s2+4) >= 19`，不足即跳过该行（其余解析逻辑不变）。
- 动态复现（分片 C，ASan 二进制，`repro-p1-4-{pre,post}.log`）：修前 `AddressSanitizer: heap-buffer-overflow, READ of size 19`，`guesser.c:278`，guesser rc=1；修后 0 sanitizer 报错，guesser rc=0，该行被跳过。

### D5-P1-5：`fr_open_output_nofollow` 中间段链接绕过
- 打开前先对整条父路径跑 `path_components_nofollow_ok`（中间分量链接一律拒绝，与 `pack_check_out_parent_trusted` / `ensure_out_dir` 同口径），再对 `realpath` 解析后的目标重跑 denylist（目标尚不存在时解父目录 + 末分量拼接后再查）。
- 动态复现（分片 C，`repro-p1-5-{pre,post}.log`）：修前中间段链接 + `--force` 下 rc=0、victim 被 135KB 报告覆盖、原内容销毁；经链接解析到 `/usr/bin/` 前缀时 denylist 被绕过、探针文件被新建。修后两腿均 rc=1、victim 仍为 `SENTINEL`、不建文件；正常全新写 / `--force` 覆盖仍放行。

### D5-P1-6：`pack_gid_is_private` 缺 `_WIN32` 守卫，破坏 MinGW 构建
- `src/main.c` 中该函数定义外加 `#ifndef _WIN32` 包裹（调用点原本已在守卫内；函数只用 `pwd.h`/`grp.h` 的 POSIX 接口，MinGW 不提供）。
- 验证：`_WIN32` 语法检查（`make win32-syntax-check`，门禁集 10 文件）修前 `main.c` rc=1、恰好 5 处错误（`struct passwd`/`struct group` 未定义，与报告原文一致）；修后 `main.c`、`windows.c`、`checks_server.c` 全部 rc=0、0 错误，门禁集 10/10 PASS。另补 `tests/win32stub/windows.h` 桩头声明与 `tests/win32-syntax-check.sh` 脚本。
- 未验证：MinGW 真机构建、Windows 真机（本机无 MinGW/Windows，仅代码层与桩头语法检查）。

### D5-P1-7：`win_system_root` 采信环境变量
- 删 `win_system_root` 的环境变量实现，改走 `GetWindowsDirectoryW` + `GetSystemDirectoryW` 父目录交叉校验 + 环境值不一致时 fail-closed 的 `win_verified_system_root`（导出）；白名单 exe 解析与净化环境块的调用点改调它；`checks_server.c` 服务二进制路径面与角色关键文件 ACL 面在 `_WIN32` 下取经校验的系统根，校验失败时整面 WARN 跳过、不回落 `C:\Windows`。
- 代码层核对：树内 `getenv("SystemRoot")` 的运行时调用已清零（`windows.c` 旧实现已删；`checks_server.c` 仅剩两处，均在 `#else` 非 Windows 分支内）；环境变量在新实现里只读来做交叉比对，永不采信为系统根。
- 未验证：Windows 真机（`GetWindowsDirectoryW`/`GetSystemDirectoryW` 实际行为、WOW64、非 `C:` 系统盘等形态均须在有 Windows 的环境复核）；MinGW 构建。

### D5-P1-8：mv 目录树无快照、无不可回滚标记
- 新增 `mv_target_opt_value` / `mv_source_operands` / `mv_has_dir_source`（含 `-t`/`--target-directory` 形态）；`step_is_irreversible` 把目录源 mv 标不可回滚；新增 `ROP_MV_DIR`；`txn_recursive_op_guard` 对目录源 mv 按 ROP_PERM 口径做受限目录树快照（隔离开启时快照后执行，隔离关闭时同样过双确认门）；`recursive_op_tree_snapshot` 增加 ROP_MV_DIR 分支（只快照源，目标不登记）。
- 动态复现（分片 B，`repro-p1-8.log`）：修前目录源 mv 无快照登记、不标不可回滚；e2e `[mv srcdir dst, false]` 失败后 dst 存在、src 消失；超限（513 文件）mv 直接执行、源树被移走。修后同一 harness OK 34 / MISMATCH 0：守卫登记树快照、动作行标“（不可回滚）”、e2e 失败后源目录与全部文件内容恢复、超限 mv 守卫明确拒绝且源树完好、目标未建出。
- 附带修复：重排引入的空 argv 边界（`argv_base(NULL)` 解引用），已修并加回归用例。

### D5-P1-9：已交付 APE `selftest-runtime` 13 FAIL，交付门禁在 artifact 形态下不成立
- 根因定位（分片 E，探针隔离）：失效点是 Cosmopolitan libc 的 `realpath()`——它内部以 `PATH_MAX=1024` 定缓冲，与调用方缓冲大小无关；4094 字符链接目标的 `txn_commit` 在 APE 上失败、原生通过。微探针（`probe/probe.c`，gcc 与 cosmocc 对照）证实：gcc 0 FAIL；cosmocc 仅 `realpath(link)` 与 `realpath(target)` 均 `ENAMETOOLONG`，readlink/open/openat 逐段 walk/mkstemp/rename 全部 PASS。
- 修复：`txn.c` 路径缓冲一律改用新常量 `CCS_TXN_PATH_MAX=4096`；`atomic_write_impl` 的 follow 分支在 `realpath` 报 `ENAMETOOLONG` 时退化为 readlink 链式解析（`resolve_link_final`，最多 8 层）；其余 errno（ENOENT/ELOOP 等）不回落，直接失败（悬空链接仍失败）；4095 字符目标仍按设计拒绝。
- 另修：`pack --allow-incomplete-artifact` 缺件时，删除从已 baked 的运行二进制自拷进来的残留内嵌项 `fix_tier_defaults.conf` / `profiles/generic.conf`（否则“缺件”产物实际仍含旧件，INCOMPLETE 标记是假的）。
- 测试分组修正：P207/P1-2/P2-11 加 baked 感知分支（以 `stat("/zip/ccs-audit.conf")` 判定，与 `ccs_baked_artifact_present` 同口径），而非整组移入 source 组；`make cp-artifact` 由 `[1/4]..[4/4]` 改为 `[1/5]..[5/5]`，新增 `[4/5]` 门禁——跑已交付 APE 的 `selftest-runtime`（树内 + 树外空目录），两边都须 rc=0、无 `^FAIL` 行、有 `selftest 总计` 行、至少一行 `^PASS` 行。
- 门禁补丁（`276731e`）：集成验证发现新 env 组（分片 A）同样缺 baked 感知分支，致 [4/5] 树内侧 12 FAIL（baked 下 env 画像一律拒绝、连显式 `--profile zz-evil` 也 rc=1；CWD 画像直接忽略）。已按分片 E 同款模式给 `tests/selftest_fix20261208f_env.c` 的 3 个子进程探针测试补 baked 分支（只改测试断言，不改产品代码、不改 baked 语义）。
- 动态复现（分片 E，`repro-p1-9.log`）：修前未改源码的 APE 树内跑出 15 FAIL（报告 13 项 + pack D2/D4 2 项）；修后 APE 树内 5208 PASS / 0 FAIL、树外空目录 4646 PASS / 0 FAIL。门禁在本轮实测中已起作用——第一轮修复后它拦截了一次 rc=8 的产物（仅剩 P202 的 8 FAIL），第二轮修复后才放行。

## 二、验证结果（集成树，收尾验证员独立复核）

| 检查 | 结果 |
|---|---|
| `make gcc`（clean 重建） | rc=0，**警告 0 条** |
| `make selftest`（原生，最终代码） | rc=0，**9739 PASS / 0 FAIL**（断言行总数口径；SKIP 6） |
| ASan+UBSan 全量自检（CI 口径 `-fsanitize=address,undefined -O1`，`ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`） | rc=0，**9507 PASS / 0 FAIL，0 sanitizer 报错**；构建警告 6 条全部既有（3× 系统头 stdio2.h null format string + 3× forensics.c format-truncation），新增 0 条 |
| `make win32-syntax-check` | 门禁集 **10/10 PASS**，rc=0 |
| `make cp-artifact`（含新增 [4/5] 门禁） | [1/5]–[5/5] 全过；**树内 5374 PASS / 0 FAIL，树外空目录 4791 PASS / 0 FAIL**；产物 6,191,394 B |
| 动态复现 | 9 项逐项修前/修后对照（见第一节），P1-1/P1-3/P1-4/P1-5/P1-8 修后 harness 均为 0 MISMATCH；P1-9 修前 15 FAIL → 修后 0 FAIL |

新增测试组与断言数（原生与 ASan 一致，全部通过）：

| 组 | 断言数 | 内容 |
|---|---|---|
| `fix20261208f_env` | 57 | P1-1 env 自动选择 fail-closed、来源标注；P1-2 子进程白名单（19 变量缺席）与污染环境 scan |
| `fix20261208f_txn` | 69 | P1-3 换行拒绝、P1-8 目录 mv 快照/回滚/超限 |
| `fix20261208f_forensics` | 29 | P1-4 截断 CLUSTER-WINDOW 行、P1-5 中间段链接与 denylist 腿 |
| `fix20261208f_win` | 11 | P1-6 0770 口径回退钉、P1-7 sysroot 忠实采用 |
| `fix20261208f_ape` | 26 | P1-9 长链接目标 1100/2048/4094 提交、4095 拒绝、txn_undo 还原 |
| 合计 | **192** | |

计数口径说明：断言行总数与 summary 加总数分开报，不混合加总；high2 组 PASS 数随调度浮动是已知现象。

## 三、残余与未验证项

1. **P1-2 PYTHONHOME 载荷变体**：修前未复现成功（PYTHONHOME 指向无标准库的目录时 python3 启动即失败）、修后未用载荷重跑（一次调试工具调用被系统安全检查标记并移除，此后决定不再继续任何 sitecustomize 载荷复现）。修后证明改用无载荷方式：白名单自检（19 变量在子进程 env 中全缺席）+ 污染环境 scan 正常检出。
2. **Windows 侧未在真机/MinGW 下验证**：P1-6 仅 `_WIN32` 桩头语法检查；P1-7 仅代码层核对。MinGW 构建（CI windows job）与真机自检均须在有 Windows/MinGW 的环境复核。
3. **`cp-artifact-win` 没有 APE `selftest-runtime` 门禁**（只改了 `cp-artifact`）。
4. **`src/engine/posix.c` 的 `eng_realpath` 仍用 `PATH_MAX` 缓冲**（不在 P202 流程内，流程内已确认无其他 realpath 调用；profile.c 的 own-tree 检查与 `txn_home_dir_under_root` 均为短路径）。
5. **mv 目录树 e2e 回滚后 dst 残留（已知、按设计）**：源树完整恢复，但目标目录仍留有被移过去的副本；原因：`restore_entry` 对新建物只删空目录、绝不递归删（D4-P2-24 的既有安全策略，与 `cp -r` 落点残留同款）。验收口径是“src 恢复”，已满足。
6. **`mv -t` 形态的单文件快照防线仍有既有不精确**：`run_step_snapshot_guard` 的 mv 分支一律把最后一个操作数当目标，`-t` 形态下会把源目录误当目标登记一个无害的 N 占位。树快照本身（本次新增）对 `-t` 处理正确，e2e 恢复已验证；防线侧的 `-t` 精确化不在 D5-P1-8 范围内，未动。
7. **既有抖动用例 `test_p1_1_forensics_output_links:260`**（deep4 trust 组）：断言对现场生成的取证底稿做全文件子串匹配 `!file_contains(plain, "OLD")`，而底稿含实时进程命令行转储，任一进程命令行含 `OLD` 子串即触发；在各分片验证中多次偶发失败，单独跑通过，与本次改动无关。建议后续换 marker 串，本轮未动。
8. **默认 ASan 配置（leak 检测开启）下 20 个 pack FAIL**：唯一 sanitizer 报告是 LeakSanitizer——`main.c:2795` 经 `xrealloc` 的 8 字节 argv 泄漏（pack 路径累计 8775 字节/216 处），致 pack 子进程被 LeakSanitizer 以 exit 1 结束且丢弃 stdout。CI 口径（`detect_leaks=0`）下全部通过。本轮未修（既有问题，见 deep6 报告记录）。
9. **P1-1 相关**：env 目录旁的档位表仍以 builtin-template 来源加载（D5-P2-01 相关，不在本轮范围）；`main.c` 的 pack 路径 `pack_find_profile_file` / `pack_find_defaults_file` 仍直接读 env 目录（pack 为显式操作，未动）。
10. **P1-5 相关**：检查与使用之间仍有 TOCTOU 窗口（`path_components_nofollow_ok` 验后、打开前父目录被换链），与 `ensure_out_dir` / `pack_check_out_parent_trusted` 同口径；`fr_open_output_nofollow` 的 `openat` 锚定 + `O_EXCL` 重建仍是第二道防线。
11. **P2/P3 未修**：deep5 报告的 P2 46 项、P3 9 项均不在本轮范围；M7 真镜像、macOS 真机、GitHub Actions 全流程、容器执行仍未验证（既有阻塞）。
