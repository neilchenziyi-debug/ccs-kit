# Release Checklist — 全部“未验证 / 未覆盖 / 手动”项集中清单（M3，2026-12-06）

## 用途与规则

- 本文件是全树“未验证”注释的**唯一集中清单**（审查 deep3 §三 M3 要求：
“所有当前‘未验证’注释集中到 release checklist，不允许隐含通过”）。
- 任何一项未闭环，不得在 release 说明、README 或对外口径中暗示它已验证。
- 闭环一项时：在原文件处删/改注释，**同时**在本文件对应条目后写
“已闭环（日期 + 证据）”，不要只改一处。
- 生成方法（2026-12-06，分片 D）：
`grep -rn -E "未验证|未真机|未在||不在.{0,6}覆盖|手动"` 全树
（排除 `.git/`、`dist/`、二进制产物；原始输出见副本内
`verify-logs/grep-unverified.txt`，95 行原始命中，本文为去重去噪后的
31 条 + 1 个 release blocker；A12–A14 为 2026-12-06 deep4 分片 D 新增）。
- 去噪说明：finding 文案、纯逻辑注释（如“未在…声明则回落缺省”）、
已做过的一次性手动验证，不计入条目；见文末“已排除的命中”。

## Release Blocker（未闭环不得发布）

### RB-1. M7 真镜像验收未完成

- **内容**：Windows 11 干净镜像、Windows Server 典型角色镜像、CP19 TR2
Debian 12 练习镜像上的真实验收——每项高风险项至少验证 scan 判定、
dry-run 输出、fix 后实际状态、undo/rollback 后状态、Defender/SmartScreen
行为；并与官方 Answer Key 对照。
- **现状**：阻塞。官方公开页面拿不到 CP19 TR2 Debian 12 镜像（链接由教练
在轮次前一周发给教练、非公开），仍须用户提供其合法持有的镜像 + 官方
Answer Key；且本机不能跑虚拟机（无 /dev/kvm、CPU 无 vmx/svm、内存
7.7 GiB 不足官方最低 8 GiB），即使镜像送到也须在他机或云主机执行。
Harness（`tests/m7/run-round.sh` + `snapshot.sh`）、CP19 TR2 逐项对照表
（23 行，100 分）、验收报告模板均已就绪，镜像一到即可执行。
- **来源**：`docs/v3-m7-report.md`；审查 deep3 §三 M3；`docs/m2-m5-gap-audit.md:84`。

### RB-2. Windows 目标没有可运行产物（deep9 P0-1，最大残余）

- **内容**：目标平台含 Windows Server 2022，但目前没有任何可运行的
  Windows 原生构建。包内 win `.com` 是 POSIX-only APE（manifest 写
  `windows_runtime_engine: none`、`windows_runnable_on_windows:
  false`），在 Windows 上执行检查会被明确拒绝（fail-closed，
  已核实分派代码 posix.c/main.c 与 manifest/文档三处一致）。
- **现状**：阻塞。需要原生 MinGW 构建 + Windows 真机验证，两者均
  未做（本机无 MinGW 工具链、无 Windows 机器/VM；CI windows job
  从未在 GitHub Actions 上跑过）。`win32-syntax-check` 只是桩头
  语法检查（全量文件，107 GATED + 1 INFO，当前共 108），绝不代表 MinGW
  编译或真机运行验证通过。
- **决策点（需用户决定，不擅自排除）**：(a) 在有 MinGW 与 Windows
  VM 的机器/CI 上做原生构建与真机验证；或 (b) 明确把 Windows
  排除出交付范围并同步 README/发布说明。在决策前不得把 win
  `.com` 作为 Windows 构建交付。详见 README.md 与
  docs/win32-b1-34-errors.md。

## 未验证 / 未覆盖清单（31 条）

### A. Windows 代码级未验证（未编译 / 未真机）

- **A1** `src/engine/windows.c:26-28` — CreateProcess/PowerShell 的实际行为
与编码（设计文档验证项 5），以及 P1-6 的 Windows 改动（捕获上限、
`config.c` 的 handle-based 信任检查）：无 MinGW 工具链、未编译、未真机
验证；不要解除 `--experimental-windows-fix` 门。
- **A2** `src/engine/windows.c:88` — 子进程 stdout/stderr 各 4 MiB 硬上限
（P1-6）：本机无 MinGW、无真实 Windows 11 靶机，本段未编译、未真机验证。
- **A3** `src/custom.c:595,642` — Windows 分支 FILE* 解析：未验证
（无 MinGW、未编译、未真机验证）。
- **A4** `src/config.c:644,753` + `src/config.h:72-73` — Windows 分支
handle-based 信任检查（`cfg_win_fopen_trusted`）：未验证（无 MinGW、
未编译、未真机验证）。
- **A5** `src/vendor/windows/checks.c:63` — 四项真机行为均未验证
（本机无 Windows），留 M7 实测。
- **A6** `src/vendor/windows/checks.c:1902` — wevtutil 输出格式/权限的真机
行为未验证（本机无 Windows）。
- **A7** `docs/fix-report-2026-12-05c.md:61-63` — P1-6 Windows 侧全部改动
（引擎捕获上限 + 句柄级信任检查）：代码级，未验证；未编译、未真机验证，
仅代码级核对（API、所有权链、转义经 `od` 核对）。
- **A8** `docs/final-fix-report-2026-11-28.md:63` — 未在真机验证：Windows
全部改动（含第一轮）、BSD。
- **A9** `docs/review-fix-report-2026-11-20.md:30` — 高-2 子进程执行无超时，
已修，但 Windows 侧未真机验证。
- **A10** `docs/review-v3-deep-2026-12-05.md:431` — Windows 语义主要靠 fake
文本/parser 测试，未在真实 Windows 验收。
- **A11** `docs/code-review-2026-11-20-xiaoxuan.md:12,181` — Windows 引擎与
BSD 引擎都没有真机验证；Windows 路线“代码写完了、真机没验过”。
- **A12** 本地化解析限制（D4-P2-33，2026-12-06）：`reg query` / `sc qc` /
`net accounts` / `netsh` 输出按英文标签解析，非英文系统上标签找不到
时返回失败/WARN/F_UNSUPPORTED（不编造判定，但覆盖缺失）；wevtutil 已改
`/f:xml` 按 `<EventID>` 数字解析（语言无关），输出无 `<EventID>` 时
返回 -1 → F_UNSUPPORTED（旧 /f:text 的 false PASS 方向已修）。
XML 形态与数字解析只在 Linux 上以样本单测验证，未在真机验证。
- **A13** D4 本轮 Windows 改动（2026-12-06）：P1-7（%TEMP% 随机备份名 +
写前存在/写后重解析点校验）、P1-8（净化环境块）、P1-9（Job Object 杀
进程树）、P2-30（txn nofollow 重解析点等价实现 + eng_realpath 真实解析）、
P2-31（SetConsoleCtrlHandler 中断收口）、P2-32（非 ASCII / 超 MAX_PATH
路径拒绝）、P2-34（CT_PERM/CT_MODE Windows 下 F_UNSUPPORTED、eng_listdir
通配符拒绝、dry-run 降级标注）、P2-35（提权预检措辞）、P2-36（System32
全路径 + SetDefaultDllDirectories）、P2-37（不再 TerminateThread）、
S9（reg 值名前缀精确匹配）——全部只做了代码级核对 + Linux 构建/
自检，未编译（无 MinGW）、未真机验证；留 M7 实测。
- **A14** `configs/cp-win11-baked.conf` + `make cp-artifact-win`
（D4-P2-39，2026-12-06）：Windows baked 配置与 artifact 变体已补，
smoke 只在 Linux 上以 APE 形态跑过 baked 配置 schema 校验
（show-config 回读）；artifact 本身未在 Windows 上运行验证，
Windows 侧的 MinGW 构建亦未验证（CI windows job 从未跑过，见 B3）。

### B. CI 覆盖缺口与“从未跑过”

- **B1** `.github/workflows/ci.yml:17` — fix 的真机执行不在 CI 内
（设计 §9：fix 部分手动）。
- **B2** `.github/workflows/ci.yml:18` — APE 形态在 Windows 的实际加载与
Defender 行为CI 覆盖内，留 M2 VM 验收。
- **B3** `.github/workflows/ci.yml:31`、`docs/m2-m5-gap-audit.md:21`、
`docs/v1-port-report.md:91`、`docs/review-fix-report-2026-11-20.md:70` —
CI 从未在 GitHub Actions 上实际运行过（含本轮 L2 的 pin SHA 改动；
L2 只做了 YAML 语法校验，未在 GitHub Actions 上跑过）。
- **B4** `docs/m2-m5-gap-audit.md:84` — 验证项 5 + M2 Windows VM 闭环 +
Windows 20 项真机 scan/fix：无 Windows 机器；CI 未在 GitHub 实际跑过。
条件：Windows VM（CyberPatriot 靶场），或把仓库推上 GitHub 先跑一次 CI。

### C. macOS 未验证

- **C1** `Makefile:26` + `docs/macos-build.md:29` — GNU Make 3.81 拦截
（顶部 `$(error)` 是否先于解析错触发）未在真实 3.81 上验证过
（本机无 macOS、无 3.81）；文档是最终后盾。
- **C2** `Makefile:33,54,60` + `docs/macos-build.md:51` — L1 解析期 Darwin
fail-fast（`_NATIVE_GOALS` 检查 + `$(BIN)` 后备）未在 macOS 真机验证
（本机无 macOS）；可用 `make gcc UNAME_S=Darwin` 在 Linux 上模拟触发。
- **C3** `docs/macos-build.md:13` + `docs/fix-report-2026-12-05c.md:51` —
Homebrew `gmake` + cosmocc 交叉构建 APE，意图支持，但未在 macOS 真机
上验证；容器化构建命令亦未在 macOS 真机跑过。
- **C4** `docs/fix-report-2026-12-05c.md:19-20` — P1-3（macOS 原生构建路径
不明）与 P1-4（APE selftest 在 macOS 上崩溃）：已修（文档 + fail-fast /
平台守卫 + 模拟验证），未真机验证。

### D. BSD 未验证

- **D1** `docs/fix-report-2026-12-01.md:141-142` — `eng_read` 上限仅在
Linux 下编译通过，未真机验证；BSD `checks.c` 镜像修复仅 Linux 下编译
与 selftest 验证，未在 BSD 真机验证。

### E. 文件级快照 / undo 语义边界（不在覆盖内）

- **E1** `src/core/txn.c:1679` + `src/core/txn.h:18` — 账户删除、进程终止、
递归目录操作等副作用不在快照覆盖内；账户/进程/服务/包管理/挂载类命令
与递归操作（`rm -rf`、`chown/chmod -R`）、`find -exec` 均不在覆盖内
（M2：标为不可回滚只影响 dry-run/日志的明示，不改变执行语义）。
- **E2** `docs/fix-report-2026-12-05.md:224,347` — 敏感目标的端到端成功
还原未在进程内测（那会真实写 `/etc/passwd`）；undo 的整轮备份生成时
若 manifest 已是旧格式，未在进程内测。

### F. 其他“只在单测覆盖，未在端到端复现”

- **F1** `docs/v3-m4-report.md:145` — “mtime 双双落窗”的强信号形态只在
纯函数单测里覆盖，未在端到端夹具里复现。
- **F2** `docs/v3-m5-report.md:242`、`docs/v3-m6-report.md:383` — 真实
ctime 语义需真机复核（覆盖，未在端到端夹具里复现）。

### G. 手动项（不在自动化内）

- **G1** `tests/selftest_fix20251205b_term.c:35`、
`tests/selftest_fix20251205b_header.c:541`、
`tests/selftest_fix20251205c_platform.c:413` — 负向对照（手动，不在
自检内）：改源码特定行后人工确认翻红，未编入自动化回归。
- **G2** `.github/workflows/ci.yml:17`、`docs/design-v1.md:414` —
Windows fix 部分手动（与 B1 同源，此处按“手动”口径另记）。

### H. 信任根 / 签名 / 容器（本轮分片 D 新增记录）

- **H1** `docs/release-signing.md` — 本地构建未签名；cosign/GPG 均未在
本机实测；GitHub artifact attestation 未接入 CI。
- **H2** `tools/cosmocc/VERSION` — cosmocc 哈希为自测值（上游无官方校验和
或签名）；下载者未知、无独立复核记录。
- **H3** `docs/container-build.md` — 容器执行未在本机跑通
（docker/podman/nerdctl/buildah 均未安装）；P1-5 容器证明待在有容器
运行时的机器上重跑。

## 措辞审计：README / 设计文档是否把 Windows fix/undo 表述成已验证能力

结论：**全树未发现把 Windows fix/undo 表述成已验证能力的地方。**
以下三处是计划/历史表述缺少现状限定、最易被误读的点（措辞修正由协调员
定，本文件只列清单 + 建议改法，不改设计文档正文）：

- **W1** `docs/design-v1.md:439`（§10 M2 行）：“engine/windows + Windows
13 项 + 验证项 5 + Windows CI | Windows VM 靶场闭环”——这是完成定义
（计划），不是已完成声明，但行内无状态标注，易被误读为已达成。
建议改法：行尾加“（状态：未完成，留 M7 真镜像验收；见
`docs/release-checklist.md` RB-1）”。
- **W2** `docs/design-v1.md:414-416`（§9 CI 段）：“M2 起 Windows selftest
进 CI（windows-latest runner，至少 txn 引擎 + Windows 项 scan 断言，
fix 部分手动；……APE 形态在 Windows 的实际加载与 Defender 行为留给
M2 VM 验收，CI 不覆盖）”——计划表述本身诚实，但现状是 CI 从未在
GitHub 跑过，段落无现状句。
建议改法：段首加现状句“现状：CI 从未在 GitHub 上实际运行过
（见 `docs/release-checklist.md` B3），以下为计划而非现状。”
- **W3** `docs/design-v1.md` 验收标准表（§9）：“M1 退出条件：已迁移 16 项
逐项 PASS/FAIL/WARN 判定一致”——历史结论，仅指 Linux 16 项，未限定范围。
建议改法：加限定“（仅 Linux 16 项；Windows/BSD 不在此列）”。
- **正面例子（不用改）**：`docs/v3-win11-full-report.md:211`（“全部
Windows 侧行为只在 Linux 上以 fake 文本 + 纯解析器验证；真实 Windows
11 上的 scan/fix 回路须 M7 实测”）、`docs/v3-m3s-report.md:118`
（“全部 Server 语义只用 fake 事实验证”）、`.github/workflows/ci.yml:17-18`
（“fix 的真机执行不在 CI 内”“CI 覆盖内”）——均已明确免责。

## 已排除的命中（grep 命中但不是缺口，备查）

- finding 文案与用户可见输出（如 `src/vendor/linux/checks_v1.c:4643`
“fail2ban 未在必需清单且未安装”、`src/vendor/linux/checks_m2.c:652`
“场景必需共享未在 smb.conf 中声明”、`src/vendor/windows/checks_win_a.c:754`
“未在桌面/文档/下载……发现 README”）——是运行时判定文案，不是验证缺口。
- 纯逻辑注释（如 `src/core/fix_tier.h:87`、`src/core/fix_tier.c:359`
“未在任何档声明的项回落缺省”、`src/main.c:1417` 父模板须在磁盘找到、
`src/core/forensics.c:3116` timer 文案）——是语义说明，不是验证缺口。
- `tests/selftest_m3s_roles.c:498`（fake systemctl 透传说明）、
`tests/selftest_compat.c:299`（compat 引擎未启用分支说明）——测试实现
说明，不是验证缺口。
- 历史条目（已过时，仅备查）：`docs/m2-readiness.md:17`（“未验证项仍是
APE 相关（本机无 cosmocc 工具链）”——m2 时期记录，cosmocc 现已安装，
APE 构建已跑通）；`docs/code-review-2026-11-20-xiaoxuan.md:154`
（若干“未验证”标注在 v1 之后已验证，如 migrate-conf 11/11）；
`docs/v3-m6-report.md:231,482`（一次性手动验证，已做过，非缺口）。
