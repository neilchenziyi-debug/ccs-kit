# M2–M5 差距审计与补写记录

日期：2026-11-18 夜 – 11-19 凌晨（EST）
触发：用户指出此前"M2–M5 代码完成"的汇报水分大——验收门槛没过，M1 也只是最小可跑原型。本文件按设计文档 §9/§10 的验收口径逐项重审：**每批次的完成定义是"对应环境测试通过"，不是"代码存在"**。
语义来源红线：bash 语义只取设计文档与本仓库已转写文档/注释；`mint-audit.sh` 未打开、未运行、未复制。

## 差距表（补写前 → 补写后）

### M1（复核）

- 代码面齐全：框架 + txn 引擎 + engine/posix + Linux 16 项 + 全部 M1 子命令；selftest 含 txn 语义迁移用例与 engine 原语边界用例。
- 验收面缺口（**至今未过**）：
  1. 构建期验证项 1 的基线是 Debian 12，本机是 Ubuntu 24.04——结论只对本机成立（build-verification.md 已注明）。本机无 docker/podman/qemu，补不了。
  2. systemd 项（persistence_systemd / services_deny / services_strict）的特权 systemd 容器或 QEMU debian 靶场语义一致验收未做。
  3. "语义一致"逐项与 bash 报告对照无法复验：bash 原件按红线不可用；M1 当时的依据是转写语义表 + selftest。
- 结论：M1 = 本机可验范围内通过、靶场验收未过。称其为最小可跑原型不为过。

### M2（Windows）

- engine/windows.c 存在（534 行）；设计 13 项拆 14 项全部实现。
- **Windows CI：审计时不存在**（无 `.github/`）→ 本轮已补 `.github/workflows/ci.yml`（见补写清单）。注意：该 CI 从未在 GitHub 上实际运行过；且按设计 §9，它只覆盖 txn 引擎 + winutil 纯函数 + Windows 项输出解析逻辑，**不覆盖** APE 在 Windows 的加载、Defender 行为与真机 fix。
- **验证项 5**（APE 在 Windows 上调 powershell.exe 的行为与编码）：未做——无 Windows 环境。仍缺。
- Windows VM 靶场闭环：未做——无 Windows VM。仍缺。

### M3（BSD）

- 设计 6 项全部实现（bsd_login_conf / bsd_sshd_baseline / bsd_rc_services / bsd_sysctl / bsd_pkg_audit / bsd_core_perms）。
- **bsd-native 构建：未做**，卡点具体化：
  1. 本机无 clang；`apt-get update` 后 clang 可安装，但安装动作的审批在 2026-11-19 00:3x 超时未获批准——需用户批准装 clang 才能试 `make bsd-native`。
  2. 即便装上，本机是 Linux 主机，在此跑 `make bsd-native` 产出的也只是 clang 静态 Linux 二进制，不是 FreeBSD 原生包；设计 §8 的 bsd-native 本应在 BSD 主机上构建。
- 本轮替代验证（语法级，不是构建、更不是运行）：`gcc -fsyntax-only -D__FreeBSD__ -Itests/bsdstub` 对 `src/vendor/bsd/checks.c` 与 `src/engine/posix.c` 均 rc=0，FreeBSD 分支语法检查通过。
- **验证项 4**（APE 在 FreeBSD/OpenBSD 当前稳定版加载）：未做——无 BSD 机器。仍缺。
- FreeBSD VM 跑通：未做。仍缺。

### M4（Linux 其余 45 项 + 工具面）

- 工具面（auto / pack / diff-scan / custom_checks / 运维小工具 ff/recent/listen/who/user/pkgs）：全部存在，本轮逐个实跑通过（证据见下）。
- **检查项迁移：45 项未迁，且缺项名单无法从合规来源枚举。** 账目：bash 共 61 项；设计文档 §4 只逐项列出首版 16 项（已迁）；其余 45 项的名单只存在于 mint-audit.sh 内（红线文件）。现有 Linux 53 项 = 迁移 16 + v2 新增 37（CIS/Lynis 来源，逐项登记于 docs/v2-expansion.md）——**v2 新增不是 bash 迁移，不能充数**。等条件：用户提供 45 项名单/语义，或授权读取 bash 原件。
- **"逐字一致"验收**（detail 行格式/排序/空行与 bash 版 diff 对齐）：无法验收——没有 bash 版输出可对照（同上红线）。记为不可验收，不编造。
- 本轮补的相邻缺口：`known_passwords` 死键——设计 §7 声明该键语义继承、config 模板与键映射都有它，但此前没有任何检查消费。本轮在 passwd_policy 内实现消费（见补写清单）。明确标注：bash 侧该键的确切消费项与判定细节不在转写来源内，本实现是按键语义（已知/默认口令清单）的语义对齐，**非逐字迁移**。

### M5

- BSD 账户基线 + 持久化：bsd_accounts_baseline + bsd_authorized_keys + bsd_cron_persistence + bsd_rc_local = 4 项，在设计要求的 4–6 项区间内 ✓（构成逐项核对无误）。
- Windows §4 候选清单（6 项）：LLMNR/NetBIOS ✓、Defender 排除项 ✓、hosts 劫持 ✓、Windows 自动登录 ✓、账户基线比对 ✓、**事件日志清空取证 ✗（审计时唯一缺项）→ 本轮补齐 `win_eventlog_cleared`**。至此候选 6/6 代码齐全（真机未验，同 M2）。
- conf 迁移工具：已有，本轮复跑自检 11/11 PASS ✓。

## 本轮补写清单（文件 + 行数变化）

| 文件 | 变化 | 内容 |
|---|---|---|
| src/vendor/windows/checks.c | 1617 → 1671 | win_eventlog_cleared（wevtutil argv 直传查 Security 1102 / System 104；fix 返回 2 取证契约）+ 注册 + 头注释 |
| src/engine/winutil.c / .h | 203 → 251 / +7 行 | win_wevtutil_count_events 纯函数解析器（计数 + 首条日期回填） |
| tests/selftest_win.c | 94 → 160 | wevtutil 解析用例 9 条（win 组 29 → 38） |
| src/vendor/linux/checks.c | 3805 → 3870 | known_passwords：crypt 比对 helper + scan 判定段 + fix 并入 chpasswd 重置链；无 crypt.h 构建走 F_UNSUPPORTED 降级 |
| tests/selftest.c | 1717 → 1811 | test_known_passwords（11 条断言：命中 FAIL / 不误报 / fix dry-run 排队 / 复扫 PASS） |
| src/core/registry.c | 215 → 216 | FIX_ORDER 日志组补 win_eventlog_cleared |
| src/vendor/windows/checks.h | 注释 | 项数 19 → 20 |
| src/config.c / docs/config-key-mapping.md | 注释/文档 | known_passwords 消费方由"暂未消费"改为 passwd_policy |
| Makefile | +3 行 | 原生构建 LDFLAGS += -lcrypt（crypt 比对链接）；cosmo 规则不引用 LDFLAGS，不受影响 |
| .github/workflows/ci.yml | 新增 | linux job（gcc -Werror 构建 + selftest + 计数断言 + cosmocc APE 步骤）+ windows job（windows-latest + MSYS2/MinGW 构建 + selftest + Defender 排除预案步骤）；YAML 已本地解析校验 |
| docs/m2-m5-gap-audit.md | 新增 | 本文件 |

## 验证原始结果（2026-11-19 本机实跑）

- `make clean && make`（gcc 原生 + cosmocc APE）：rc=0，**warning 计数 0**。
- 原生 selftest：主 **290/290**、linux2 **232/232**、win **38/38**，合计 **560 PASS / 0 FAIL / 0 SKIP**（补写前为 540）。
- APE selftest：主 288/288（2 SKIP 为既有 T_LINUX 机制：cosmo 下两条 Linux 专属断言跳过）、linux2 232/232、win 38/38，0 FAIL。
- list-checks：**linux 53 / windows 20 / bsd 10**（合计 83；补写前 windows 为 19）。
- migrate-conf 自检：**11/11 PASS**。
- diff-scan：连续两次 `scan --json` 比对 rc=0（53 项，未变 53）。
- custom_checks：示例文件 3 项注册成功（list-checks 共 56 项）。
- auto --dry-run --only sysctl,auditd_config：初扫 → dry 修复 → 终扫差异全流程跑通，未改系统。
- pack（新 APE）：内嵌配置恰 1 条；带内嵌配置 scan 得 52 项（disabled_checks=sysctl 生效，证明 /zip 配置命中）。
- 运维小工具：user / pkgs / recent / ff 实跑有输出；listen 输出表头（本机无监听套接字捕获）；who 报告无登录会话。
- BSD 语法级：`gcc -fsyntax-only -D__FreeBSD__ -Itests/bsdstub` 对 bsd/checks.c、engine/posix.c 均 rc=0。

## 仍未验证 / 未完成（等什么条件，逐项写清）

| 项 | 卡点 | 等什么 |
|---|---|---|
| 验证项 1 的 Debian 12 基线 | 本机 Ubuntu 24.04，无 docker/qemu | Debian 12 容器或 VM |
| M1 systemd 项靶场语义一致 | 需特权 systemd 容器或 QEMU debian | 同上 |
| 验证项 5 + M2 Windows VM 闭环 + Windows 20 项真机 scan/fix | 无 Windows 机器；CI 未在 GitHub 实际跑过 | Windows VM（CyberPatriot 靶场）；或把仓库推上 GitHub 先跑一次 CI |
| 验证项 4 + bsd-native 真构建 + FreeBSD VM 跑通 | 无 BSD 机器；本机 clang 安装审批未获批准 | FreeBSD/OpenBSD VM（靶场）；clang 批准后可先做 Linux 主机上的 clang 构建尝试（产物仍非 BSD 原生） |
| Linux 其余 45 项迁移 + 逐字一致验收 | 名单/语义只在 mint-audit.sh（红线不可读）；无 bash 输出可对照 | 用户提供 45 项名单与语义，或授权读取原件 |
| 全量真实（非 dry-run）fix 回归 | 本机是工作 VM，不宜对真实系统跑全量 fix | 靶场环境 |

源码包：`~/workspace/ccs-kit-m1.tar.gz` 已按本轮代码重新打包（文件名沿用历史命名，内容已覆盖 M1–M5 代码面 + CI + 本文件）。

## 2026-11-19 追加：clang 安装与 bsd-native 构建（用户已批准安装）

- clang 18.1.3 已装（用户 2026-11-19 在聊天里批准安装卡）。
- 首次 `make bsd-native` 链接失败：undefined reference to `crypt`——昨晚给原生构建加的 `-lcrypt`（known_passwords 用）漏到了 bsd-native 目标上；且旧配方链接失败仍打印 "BSD native built"（假成功）。已修：bsd-native 先带 `-lcrypt` 链接（Linux/FreeBSD），失败再不带重试（OpenBSD 的 crypt 在 libc），两次都失败才 exit 1；成功提示只在链接成功后打印。
- 修复后 `make bsd-native` 成功：产出 ccs-audit.bsd（1,939,816 B，clang -static 全量源码）。在本机运行验证：`list-checks --platform bsd` 列出 10 项；`selftest` 全过（linux2 232/232、win 38/38、总 FAIL 0）。
- **如实边界**：ccs-audit.bsd 是在 Linux 主机上用 clang 编出的 Linux ELF，不是 FreeBSD/OpenBSD 二进制；它证明的是"clang 全量构建+链接+自检可跑通"，不是 BSD 真机运行。真 bsd-native 构建与验证项 4（APE 在 FreeBSD/OpenBSD 加载）仍需 BSD 主机/靶场。
- 注：clang 装在 /usr/bin，VM 更换会清掉，届时需重装。
