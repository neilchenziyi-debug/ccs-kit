# 修复报告 2026-12-10k：第八轮独立审查（deep8）A1–A10 + B1–B6 全部修复

- 轮次：第八轮独立审查（deep8，用户 2026-12-10 06:47 上传 `ccs-kit-v3-review.md`；对象已交付包 commit 7feb16a，结论：暂缓跨平台自动加固发布）
- 基线：f3cacd5（fad813b macOS CI job + 审查原文已入树）→ 本轮 HEAD 2c793aa；共 21 提交，61 文件，+4466/−303
- 报告日期：2026-12-11（UTC）
- 状态：已修复、已验证、已提交；打包与交付见主聊回报
- 审查原文：`docs/review-v3-deep8-2026-12-10.md`（与用户上传件逐字节一致，md5 2f1d7a5434603ce07a6903d3359fe8b6）
- 目标平台（用户 2026-12-10 16:59 定）：Windows Server 2022 / Mint 21 / Debian 12。Win11 Answer Key 只是训练用的，不再写 Win11 是目标平台

## 0. 范围与说明

- 本轮修完审查报告的全部 16 项：A1–A5（高）、A6–A10（中）、B1–B2（高）、B3–B6（中）。审查建议先修 A1–A4，用户定为全部修完。
- 本轮包含 fad813b 的 macOS CI job（macos-14，gmake + 锁定版 cosmocc APE 交叉构建与 `--version` 验证；原生 macOS 构建按设计不受支持，故不含原生自检；未跑过、未 push——仓库无 remote，`gh` 未登录）。
- 补充输入：用户同日提供的三份官方 Answer Key（CP19_Debian12_Training_Answer_Key.pdf、CP19_Mint21_Training2_Answer_Key.pdf、CP19_Win11_Training_Answer_Key.pdf，均为真实 PDF 1.7），B2 用 Debian 12 那份交叉核对；另有 CyberPatriot.pdf（8 页学员队加固清单，用户明说“可以用来参考但是不全”），只作 A5/B1/B2 的交叉参考，不当完整需求。CP19 TR2 镜像本身用户还没给，本机无虚拟化（无 /dev/kvm、无 vmx/svm），M7 完整真机验收仍阻塞，见 §20。
- **最大残余（先说清楚）：B1 的真实 MinGW 编译验证未在本机做成。** 这条路已试过一次且无可用结果，永久关闭，不再尝试、不再派人、不换说法重提。B1 的修复经代码级修复 + `win32-syntax-check.sh`（桩头语法检查，已明确标注其局限）+ Linux 原生构建与自检验证。任何“Windows 构建通过”的说法在本机都不能认领。Windows/macOS 真机、GitHub Actions 全流程、M7 真机验收亦未验证，见 §20。
- 修复分 7 个分片并行做（A1、A2+A3、A4+A10、A5+B1、A6–A9、B2+B3+B4、B5+B6），各分片自带动态复现（修前红、修后绿）与回归组；协调员逐一核对提交/diff/数字后合入主树。合入时另有 2 处集成修复，见 §17。
- 自检口径：并行自检会撞全局单实例锁（`/run/ccs-audit`）出假 FAIL，本轮全部自检均串行（`flock ~/workspace/v3-fix-k/selftest.lock`）或确认无并发自检进程后才跑。

## 1. A1（高·实测）：undo --dry-run 真实还原

- 根因：通用参数解析收了 `--dry-run`，但 undo 路径从来不读它，直接 rename 还原。主聊已从交付包亲手复现确认：加 `--dry-run` 与真 undo 行为一模一样——目标文件出现、隔离区原件消失、退出 0，交付的 APE 也中招。
- 修复（`557afd0`）：为子命令规定可用选项；undo 遇到 `--dry-run` 在任何还原前直接报用法错误、退出 2（在锁/备份校验之前完成校验，绝不碰隔离区）。
- 动态复现（修前红、修后绿）：分片先在树上重走一次复现（红：目标文件出现、隔离区原件消失、退出 0），修复后绿（用法错误、退出 2，目标文件与隔离区均未动）。回归测试同时断言目标文件和隔离区状态。
- 回归测试：新组 `fix20261210k_a1`（`tests/selftest_fix20261210k_a1.c`，21 断言）：`selftest_fix20261210k_a1: PASS 21 FAIL 0 SKIP 0`。分片全量自检 9674 PASS 行 / 0 FAIL / SKIP 12。
- 残余：undo 预览本身仍未实现（本轮只做拒绝，符合审查要求）。

## 2. A2（高·实测）+ A3（高·实测）：Debian 安全源停用仍报 PASS；修复会禁用合法第三方仓库

- A2 根因：deb822 解析不读 `Enabled` 字段，停用的安全源段（`Enabled: no`）仍计入二进制包源可用性，报 PASS。
- A2 修复（`a2d31c2`）：解析器按段跟踪 `Enabled`（缺省启用；yes/no/true/false/1/0，大小写不敏感）；整段停用则整段跳过；停用的官方安全源另报 WARN（不应静默消失）。
- A2 验收（APT 对照，`apt-get update --print-uris`，apt 2.8.4）：仅停用配置 0 条 `bookworm-security` URI（APT 不读停用段）；停用+一个启用 7 条；未写 `Enabled` 7 条（缺省启用）。三者与本工具判定一致。
- A3 根因：修复队列按代号不匹配一律禁用，把独立供应商仓库也当成坏掉的 Debian 镜像修掉。
- A3 修复（同提交）：代号不匹配只对“明确是 Debian 发行版镜像”的源生效——URI 在 debian.org，或套件属于已知 Debian/衍生套件表（新增 `suite_is_known_debian_suite()`；`stable`/`testing`/`unstable` 是 APT 套件别名而非代号，有意不列入）。未明确归类的供应商仓库只提示，永不 FAIL、永不进修复队列；已知错误的 Debian 源仍能修。验收：检查整个修复队列与源文件字节（修复前后 diff），供应商 `.list` 与 deb822 段无代号 FAIL、整体 PASS、dry-run 0 动作；已知错误 Debian 源仍可修。
- 回归测试：新组 `fix20261210k_a2a3`（`tests/selftest_fix20261210k_a2a3.c`，64 断言）：修前红 32/30（PASS 32 / FAIL 30），修后绿 64/0。分片全量自检 9700 PASS 行 / 0 FAIL / SKIP 12。另修了一个 m3 回归插曲（分片内处理，见分片总结）。
- 残余：生产 CLI 没有 fake-root 端到端复现（`CCS_AUDIT_ROOT` 只在 `selftest` 下生效）；用 `stable` 别名的非官方 URI 被当作未归类（只警告）。

## 3. A4（高·实测）+ A10（中·源码）：隔离区部分不可读时 undo 漏还原返 0；回滚部分失败仍宣称“已按文件级快照还原本项”

- A4 根因：`undo_walk_quarantine` 遇到已发现目录的访问/遍历错误直接跳过、不计数，整轮 undo 漏还原仍返回 0。
- A4 修复（`4504915`）：只把“可选隔离根不存在”视为无事可做；对已发现目录的访问或遍历错误累计失败、输出未还原路径、CLI 返回非零（退出 2）。复现用 `nobody` 用户跑（root 下 chmod 000 拦不住）。
- A10 根因：`txn_commit` 只返回成功/失败两态，回滚不完整时调用方仍按成功打印“已按文件级快照还原本项”。
- A10 修复（同提交）：`txn_commit` 返回 0 成功 / 1 动作失败+回滚成功 / 2 中断+回滚成功 / 3 动作失败+回滚不完整 / 4 中断+回滚不完整；`txn_last_rollback_bad()` / `txn_last_rollback_snap_dir()` 传回失败计数与保留的快照目录；fix/auto 在回滚不完整时改打“回滚未完全成功”摘要，附快照路径与失败项计数。
- 回归测试：新组 `fix20261210k_a4a10`（`tests/selftest_fix20261210k_a4a10.c`，38 个 CHECK，全绿）。续跑发现一个测试 bug 并已修（`ac44aa6`）：旧 T1 在快照创建前删了镜像，根本没触发失败路径；改用提交内 `/usr/bin/unlink` 故障注入。分片全量自检 9715 PASS / 0 FAIL / SKIP 12（修前 9718 PASS / 6 FAIL，全在 T1）。
- A10 验收缺口（诚实记录）：没有 CLI 级别的 before/after 复现。已穷尽的安全手段：`CCS_AUDIT_ROOT` 只在 selftest 下生效；全部供应商文件系统动作都指向真实系统路径；碰 `/etc/sudoers` 或往 `/etc/passwd`、`/etc/shadow` 里植入数据是禁区（早先一次往 `/etc/sudoers` 的尝试被系统安全检查拦截，该路线永久关闭）。验收以 txn 层自检（38 CHECK 全绿，含摘要文案出现在日志里）+ 二进制/源码对照为准。中断分支（返回码 2/4）无自检覆盖（需信号注入，见测试文件头注释）。

## 4. A5（高·源码）：Windows 画像 APE 缺少运行时 Windows 引擎分派

- 背景：`cp-artifact-win` 复用 Debian 的 `.com`。审查要求二选一：交付已实现的原生 Windows 构建，或为 APE 实现真正的运行时引擎选择。
- 结论：走 fail-closed 路线，不把原生引擎塞进 APE。原生 Windows 引擎无法在 cosmocc 下编译进 APE（NT API 是 UTF-16/int64 句柄风格，与 MinGW `windows.h` 模型不同，约 1000+ 行，且本机零手段测试）；硬塞一个测不了的引擎比明确拒绝更危险。
- 修复（`d230ca2`）：APE 运行时探针 `IsWindows()` 命中时置 `os=OS_OTHER` + `host_windows_no_engine=1`，并给出明确拒绝信息，绝不静默跑 Linux/Windows 表；`cp-artifact-win` 的 manifest 携带 `windows_runtime_engine: "none (POSIX-only APE; Windows checks require a native MinGW build)"`，并有 grep 自检（该字段由 §17 的 `CP_EXTRA_JSON` 机制合入 win manifest，Debian manifest 不带该字段）。CyberPatriot 清单里的 Windows 检查项已对照注册表：多数已有覆盖；已知未覆盖的记在 §20（远程协助邀请设置、squid/nginx 专属禁用检查、zod 后门与 `.ogg` 删除等竞赛专属内容，不宜泛化）。
- 回归测试：平台组新增 15 个 CHECK（`test_windows_host_no_engine`，95→110 PASS）。`make cosmo` 退出 0、0 警告，`.com` 6,290,952 B；APE 在 Linux 上正常扫描（`IsWindows()=0`）。
- 残余：Windows 真机验证未做；原生引擎不在 APE 内。

## 5. A6（中·实测）+ A7（中·组件实测）+ A8（中·实测）+ A9（中·实测）

- A6 根因：`scan --only win_defender_status` 在 Debian 上输出空数组、退出 0。修复（`64946e5`，含前置纯辅助 `7e33936` 的 `ccs_cli_id_platform()`）：区分全局已知与本机可执行；显式请求的检查无法执行时输出带 ID 的 `F_UNSUPPORTED` 结果、退出 2；混合 `--only` 扫描本地 ID 正常。残余：A6 只修了 `scan`；`fix`/`auto` 的跨平台 `--only` 仍会静默空跑。
- A7 根因：Windows hosts 检查把行尾注释当作生效映射。修复：谓词重写——剥离 `#` 注释后解析 IP 与主机名字段，按域名边界判定。21 个用例通过：匹配的真实映射、仅注释命中、同一行多个别名、`fakemicrosoft.com`、`microsoft.com.evil.com`。Linux 侧谓词级测试；Windows 上 hosts 从不被改写。
- A8 根因：取证搜索把不存在的显式起点报告为正常零匹配。修复：显式起点不可访问即失败（退出 1）；子树不可读、命中深度（13）/文件数（20000）上限时标为部分结果，分别报告原因与计数。F8 的“跳过单文件后继续遍历”行为保留。
- A9 根因：`diff-scan` 接受损坏的 JSON（对象末尾多一个逗号仍返回 0）。修复：逗号后必须有下一个成员，同时校验字符串转义与输入结束位置；对象/数组末尾逗号、非法转义 `\x`、非法 `\u`、裸控制字符一律退出 2。11 个样本与 Python `json` 交叉验证，`ALL AGREE`。孤立代理项 `\ud800` 仍接受（解码为 U+FFFD，与 Python 一致）。
- 回归测试：新组 `fix20261210k_a6a9`（`tests/selftest_fix20261210k_a6a9.c`，67 条断言：A6 12、A7 21、A8 24、A9 10）：修前红 42/25，修后绿 67/0。

## 6. B1（高·实测）：Windows 构建达不到仓库自己的 CI 门槛

- 审查：真实 MinGW `-Werror` 下 34 条错误（23 条在 `tests/selftest.c`，其余未使用函数/变量、带符号比较等）。
- **禁令遵守：本轮没有尝试获取 MinGW 工具链、没有运行真实 MinGW 编译、没有派人去做、没有换说法重提。** 该路已试过一次且无可用结果，永久关闭。34 条错误无法在本机复现（Linux gcc + 桩头看不到 MinGW 专属诊断；`tests/selftest.c` 已逐项核对，无一条成立）——**不声称 34 条已全修**。
- 修复（`5ba3a34`，代码级，按审查给出的错误类别）：`src/config.c` 3 处 `SID_IDENTIFIER_AUTHORITY` 缺花括号；`src/pathutil.c` 缺 `#include <direct.h>`；win32 桩头补齐 `direct.h`/`io.h`/`aclapi.h`/`wincrypt.h`；`win32-syntax-check.sh` 的 GATED 循环改用与 CI Windows job 相同的 `-Werror` 旗标。
- 验证：`win32-syntax-check` 全过（见 §19：GATED 11 文件全 PASS；INFO 集 9 文件中 8 PASS，1 个已知桩头缺口见下）。`make gcc` 干净重建 0 警告；全量自检 0 FAIL。
- **最大残余（再说一遍）：真实 MinGW 编译未验证。** `win32-syntax-check` 只验语法/类型，绝不代表 MinGW 验证通过。INFO 集里 `src/vendor/linux/checks.c` 仍 FAIL，是已知的唯一残留桩头缺口：局部变量 `unix` 与宿主 gcc 预定义宏 `unix` 冲突（真实 MinGW 不预定义 `unix`，生产代码无须改；脚本头注释已写明，勿为“全绿”顺手改生产代码）。

## 7. B2（高·实测）：M7 正向验证第 09 步使用两个未注册检查 ID

- 审查：第 09 步用了 `required_group_members`、`required_software` 两个未注册 ID。
- 修复（`4f9e767` + `934e59e` + `2e24966` 计数同步）：
  - 账户组核对采用注册表中的 `group_members`（已有检查，不新增 ID）。
  - 必需软件做了实际的正向验证实现：Linux `required_software`（`src/vendor/linux/checks_m2.c`，dpkg + `/usr/bin` 回落；fix 恒返回 2，永不自动安装）；Windows `win_required_software`（`src/vendor/windows/checks_win_b.c/.h`，DisplayName 判定）。
  - 第 09 步 ID 表改用已注册 ID（Linux `required_services,group_members,required_software`；Windows `win_required_services,win_group_membership,win_required_software`）。
  - 新增 `validate_positive_ids()` 预检 + 第 03 步双重检查：缺失 ID 即退出 2、停住。第 09 步 Python JSON 覆盖检查。
  - 注册表计数：Linux 119、Windows 62、BSD 10（`tests/ci-list-checks.sh` PASS）。
- 回归测试：`tests/selftest_m2_cp19.c` 新增 `test_cp19_required_software()`（未声明 INFO PASS；假 dpkg 状态 chromium 已装 PASS；`/usr/bin/handtool` 回落 PASS；`missing-pkg` FAIL；整体 FAIL；fix 返回 2）；`tests/selftest_m5_win_b.c` 新增 `test_win_required_software()`（纯判定函数 + `win_a_scenario_list` EV 优先读回 + 难度/分类/fix-tier 断言）。m2_cp19 244/0、m5_win_b 537/0。计数断言同步更新：Linux 118→119、windows-server 启用 `n-38`→`n-39`（仍 23 项）、cp-debian 启用 112→113、cp-win11 EV 68→69、Windows 合并表 61→62、win11 启用 58→59、配对比较 6903→7021。
- Answer Key 交叉核对（`tests/m7/b2-answer-key-coverage.csv`，164 行 + 校验脚本 `tests/m7/b2-check-coverage.sh`，全部 COVERED/PARTIAL 的 ID 均已注册）：

  | 来源 | 行数 | COVERED | PARTIAL | FORENSICS | GAP | PROCEDURE |
  |---|---|---|---|---|---|---|
  | Debian 12 Answer Key（目标平台） | 23 | 21 | 0 | 2 | 0 | 0 |
  | Mint 21 Answer Key（目标平台） | 28 | 22 | 2 | 3 | 1 | 0 |
  | Win11 Answer Key（仅训练参考） | 35 | 28 | 3 | 3 | 1 | 0 |
  | CyberPatriot 学员清单（交叉参考，不全） | 78 | 64 | 7 | 2 | 4 | 1 |
  | 合计 | 164 | 135 | 12 | 10 | 6 | 1 |

  COVERED=注册表检查直接验证；PARTIAL=近似覆盖（见备注）；GAP=无注册表检查可验；FORENSICS=取证子命令验证；PROCEDURE=人工流程，机器不可验。
- 6 处 GAP 未修（诚实记录）：Mint 公共 FTP 目录内容完整性、Win11 Notepad++ 更新、清单“应用全部更新”、清单“按修改日期找用户文件夹”、清单 RDS 远程控制规则、清单 Apache ServerSignature。
- 残余：`win_required_software` 只查 DisplayName，不查安装路径；它是 win_b 检查，不在 windows-server 启用集内（Server 2022 上可经第 09 步 `--only` 触达）。

## 8. B3（中·实测）：QEMU 验收把确实存在的 clean 快照判为缺失

- 根因：`tests/m7/snapshot.sh` 的 TAG 列判读错。
- 修复（`d52800f`）：严格读 TAG 列 + 精确字符串匹配。
- 契约测试：`tests/m7/test-snapshot-fixtures.sh` 11/11 PASS（修前 6/11；`verify clean` 假阴性 + 名字 `0` 假阳性已修；覆盖已有/缺失两个名字、ICONT 干扰、警告行前置四类情形，分别校验退出码）。本机无 QEMU（未安装，不装），夹具用现成的 `qemu-img -l` 输出；真实 QEMU 验收未做。

## 9. B4（中·源码）：M7 远程执行与手工交接协议均会中断

- 根因：未加引号的 `~/` 在控制机展开；manual/vmrun 分支没有读取人工执行结果的通道。
- 修复（`6ada01a`）：新增 `tests/m7/guest-transport.sh`（`guest_run`/`guest_get`/手工完成记录/`guest_rc`）；远端路径在 guest 求值（引号/转义）；手工模式等待带退出码与实际产物的完成记录；步骤 05 须 `guest_rc` 回读 + `guest_get` 取回两个文件成功后才记“取证底稿已生成并取回”；步骤 04/06–10 均有完成记录与产物门禁。
- 契约测试：`tests/m7/test-run-round-transports.sh` 12/12 PASS（宿主与 guest 用户名不同的夹具，完整流程：guest 侧摘要、guest USER/HOME、guest rc=2 回读、scp 取回、手工无 `.done` 时超时失败、有 `.done` 时 rc=2、手工 `guest_get` 复制前失败/复制后成功、缺 `rc=` 行失败、完整 04→05→06 流程只碰 guest 文件）。
- 残余：M7 真机验收仍阻塞（无 CP19 TR2 镜像、无虚拟化）。

## 10. B5（中·实测）：Linux 普通用户全量自检有 15 个失败断言

- 审查环境：Debian 12.15、uid 501、umask 022、有 nft 和 Python 3；主组 3 FAIL、扩围组 12 FAIL。
- 根因（实测定位，`f2e5f47`）：
  1. 12 条扩围断言是错的测试期望：`profile_load_all` 的 fail-closed 分支以 `geteuid() == 0` 为条件（`src/core/profile.c` CWD 模板分支约 1395 行、env 模板分支约 1416 行）。非 root 时模板画像不参选自动选择、回落 `generic`；测试却在两身份下都断言 root 专用的 `-1`/fail-closed。产品逻辑正确，测试期望错。
  2. 3 条主组断言是夹具 bug：authorized_keys 夹具 passwd 硬编码 `alice`/`att` uid 1000，而 `fix_authorized_keys`（`src/vendor/linux/checks.c:1805`）要求密钥文件与 `~/.ssh` 属主为所列用户或 root 才排队写入。root 运行时夹具文件属主 0 恰好通过；uid 501 时 501≠1000 且≠0，fix 跳过该用户，复扫仍 FAIL、内容不变。产品逻辑正确，夹具错。修复：夹具 uid/gid 取 `geteuid()`/`getegid()`。
  3. 其余 `1000:1000` 夹具点已排查并保留原样：`accounts_hygiene`（只扫不修）、shadow 指纹测试、`test_ak_symlink`（symlink 检查先于属主检查）、pw 解析单元字面量。
- 新门槛定义：root——画像自动选择遇模板来源 fail-closed（`profile_load_all` 返回 `-1`，`show-config` 子进程 `rc!=0` + 输出含 `fail-closed`）；显式 `--profile zz-evil` 两身份一致可用，且其 `disabled_checks` 如实生效。非 root——自动选择不 fail-closed（返回 `0`），回落 `generic`；`zz-evil` 不得被选中；输出无 `fail-closed`；须含 `not a detect candidate: env-template source` 或 `not a detect candidate: cwd-template source`；`users` 检查保持启用。密钥内容验证保留：AK 夹具修复后，非 root 下 fix 正常排队写入、复扫通过、内容断言全部通过；无任何“删除密钥内容不断言”的改动。
- 回归测试：8 处断言点改为 root/non-root 双分支；新组 `tests/selftest_fix20261210k_b5.c`（31 条 CHECK 调用；非 root 跑 16、root 跑 9、APE baked 跑 11——baked 分支是集成时补的，见 §12）。无任何断言被悄悄删除——所有旧断言都保留在 root 分支内。
- 容器复现（Debian 12，uid 501 tester，umask 022；镜像 `ccs-b5:work`，见 §17）：分片复现修前非 root 9554 PASS / 主 3 + 扩围 51 = 54 FAIL / SKIP 24，其中审查附录 15 条一条不差全部在列；修后非 root 9642 PASS / 2 FAIL / SKIP 24、root 9652 PASS / 6 FAIL / SKIP 14，仅剩的 2 条是 `test_artifact_probes:373/375`（`unshare -rm` 容器前提缺口，见下）；15 条 B5 已全部消除。合并树复核（§19）：容器非 root **9843 PASS / 0 FAIL / SKIP 29**（B5 组 16/16），容器 root **9859 PASS / 4 FAIL / SKIP 20**（B5 组 9/9；4 条全是 chown-to-nobody 容器前提缺口），宿主 root **10058 PASS / 0 FAIL / SKIP 8**（B5 组 9/9）。容器非 root 0 FAIL 而非 2 FAIL 的原因是本轮容器树里没有 baked `.com`，APE 探针组（含 unshare 测试）整体 SKIP——unshare 缺口是未覆盖，不是已修复，见 §20。
- 容器前提（须如实记录）：`--network=none`（容器内 apt 不可用）；`/proc` 是宿主的；无 cgroup 限制；`docker exec` 损坏（一律用一次性 `docker run`）；`gcc:12-bookworm` 镜像 `docker load` 曾报 `write /usr/share/mime/application/sql.xml: operation not permitted`（已绕过：宿主 curl 下 .deb，容器内 `dpkg -i` 装工具链）；`nft` 二进制在但 netlink 不可用（`mnl.c:60: Unable to initialize Netlink socket: Operation not permitted`），无自检断言依赖它；镜像只存于 tmpfs 数据盘，虚拟机替换即丢，重建输入为 `~/workspace/docker-install/images/*.tar` + `~/workspace/v3-fix-k/debs/` 里的 81 个 .deb；宿主与容器工具链不同（宿主 Ubuntu 24.04 gcc 13.3/glibc 2.39，容器 Debian 12 gcc 12.2.0/glibc 2.36），两边分别干净重建。

## 11. B6（中·源码）：发布 manifest 的最后一次自检复核吞掉非零退出码

- 根因：`cp-artifact` [5/5] 与 `cp-artifact-win` [4/4] 把自检接入 `grep "selftest 总计" | head -1`，只要求总计行非空；管道退出码是 `head` 的（0），程序非零退出被吞掉，仍可写出 manifest。CI（`.github/workflows/ci.yml` ~307）另有字段断言，本地 release 入口无等价兜底。
- 修复（`4b00ea9`，仅 `Makefile`）：抽出新目标 `cp-manifest`（已入 `.PHONY`，由 `BIN`/`CP_ARTIFACT`/`CP_CONFIG`/`CP_MANIFEST`/`CP_LABEL` 参数化，默认 `cp-artifact`）。完整自检输出写 mktemp 日志，**先查程序退出码**，再查 `^FAIL` 行，再查总计行（须含 `= 0，SKIP` 且 `SKIP-GROUP 0 组`，与 CI 同口径）；通过则把日志拷到 `<manifest-dir>/.selftest-final.log`，失败则保留 mktemp 日志并打印路径；manifest 经 `printf > "$(CP_MANIFEST).tmp"` + `mv` 原子发布。两配方均经 `$(MAKE) --no-print-directory cp-manifest` 调用（win 传 `CP_CONFIG_WIN`/`CP_ARTIFACT_WIN`/`CP_MANIFEST_WIN`/`CP_LABEL="cp-artifact-win"`）。
- 替身验证（替身在 `~/workspace/v3-fix-k/b6-double/`；`/tmp` 为 noexec，且 `./` + 绝对 BIN 路径会误解析，须传相对路径）：失败替身（打印总计 FAIL 1，退出 3）被拒（make rc 2），无 manifest、无 `.tmp` 写出，报错 `selftest 门禁复核失败：退出 3`；退出 0 但总计 FAIL 非 0 的替身在总计断言处被拒（`总计行 FAIL 非 0`）；win 标签 + 失败替身同样被拒；通过替身（总计 FAIL 0 + `SKIP-GROUP 0 组`，退出 0）成功，写出合法 JSON manifest，无 `.tmp` 残留，`artifact_sha256` 与当前 `.com` 一致。以上四项已在合并树上重验（§17 后的 Makefile）。

## 12. 集成说明（协调员合入与复核）

- 合入顺序：A1 → B → C → D → E → F → G，cherry-pick 19 提交；冲突只出现在 `Makefile` 与 `tests/selftest.c` 的加法登记处（两侧都保留）。分片本地产物（SUMMARY.md、repro-log/、repro/、logs/、evidence/ 日志、selftest-*.log、gcc-clean.log）未合入主树；A10 的 CLI 复现脚本未入树；Answer Key 文本抽出未入树；B2 的 durable 产物是 `tests/m7/b2-answer-key-coverage.csv` + `tests/m7/b2-check-coverage.sh`。
- 集成修复 1（`1cdcc54`）：合入后全量自检 1 FAIL——`test_windows_host_no_engine:390` 断言 Windows 注册表 61 项；B2 新增 `win_required_software` 后应为 62（`ci-list-checks.sh` 核对：Linux 119、Windows 62、BSD 10）。改断言 61→62 并注原因。
- 集成修复 2（`2c793aa`，B5 门槛组漏了 APE baked 分支）：合入后 `make cp-artifact` 在 [4/5] 门禁失败——交付 APE 的 selftest-runtime 退出 4，4 条 FAIL 全在新 B5 组（`test_b5_env_threshold:243/244/245`、`test_b5_cwd_threshold:282`）。根因是产品既有设计（2026-12-05 新发现 2(a)），不是 B5 回归：baked 在场时 `CCS_AUDIT_PROFILES_DIR` 触发入口 fail-closed 拒绝（显式 `--profile` 亦不豁免，见 `src/core/profile.c:1345` 注释），CWD 磁盘模板一律忽略、走 baked 画像。已用 baked APE 亲手验证两条：`CCS_AUDIT_PROFILES_DIR` + `--profile zz-evil` 被拒（rc=1，baked 冲突文案）；CWD 放 zz-evil 时选中 `general-linux`、users 启用、`baked_config: present`、zz-evil 出现 0 次。修复：B5 组加 `b5_baked()` 分叉（`/zip/ccs-audit.conf` 在场时 env 组自动与显式均断言 `-1`、zz-evil 不得被选中；CWD 组断言自动选择成功、选中 baked/出厂画像而非 zz-evil、users 启用）。随后 `make cp-artifact` [1/5]–[5/5] 全过。
- Makefile 合并细节：B6 的共享 `cp-manifest` 目标与 A5 的 `windows_runtime_engine` 标注经新 `CP_EXTRA_JSON` 机制合并——默认空；`CP_LABEL=cp-artifact-win` 时置为 `,\n "windows_runtime_engine": "none (POSIX-only APE; Windows checks require a native MinGW build)"`；`cp-manifest` 的 printf 用 `%b` 展开；win 配方委托 `cp-manifest` 后再 grep 核查该字段。已验证：Debian manifest 无该字段、win manifest 有该字段、两者均为合法 JSON、`artifact_sha256` 与对应 `.com` 一致（见 §19）。
- Docker 恢复插曲：集成验证中途虚拟机被替换过一次（dockerd 死亡、dockremap 用户丢失、`/home/hatch` 的 o+x 被重置、tmpfs 卸载）。按 `~/AGENTS.md` 恢复：重建 dockremap（uid/gid 1000）与 subuid/subgid（只留 `dockremap:1000:64536`；注意 tmpfs 须带 `uid=1000,gid=1000`，否则 dockerd 的 chown 报 EPERM）、补 o+x、重挂 tmpfs 2G、重启 dockerd、重载 debian:12 与 gcc:12-bookworm 镜像；`ccs-b5:work` 镜像随 tmpfs 丢失，用 `~/workspace/v3-fix-k/debs/` 的 81 个 .deb + 新下的 zip/libmnl0/libxtables12 一次重建（含 systemd 252、lsb-release、nft、tester uid 501、`/run/systemd/system` 标记目录，见下）。
- 容器 harness 改良（相对分片 G 的旧镜像）：新镜像补齐了旧镜像缺的三件东西——systemd（`systemctl` 二进制；旧镜像的 fake systemctl 回落 `exec /usr/bin/systemctl` 找不到文件，致 28 条服务测试 FAIL）、lsb-release（`lsb_release -i` 缺失致 `test_on_command:261` FAIL）、`--add-host b5host:127.0.1.1`（`--network=none` 下 Docker 不写 /etc/hosts  entry，`hostname -f` 不可解析致 `test_on_command:280` FAIL）；另把 `/run/systemd/system` 烘进镜像（探针 `eng_probe()` 要求 `systemctl` 存在且 `/run/systemd/system` 存在才认 SVC_SYSTEMD；真实 Debian 12 宿主上 systemd 是 PID 1、该目录恒在，容器里须由 harness 模拟——这是环境模拟，不是产品改动）。改良后容器非 root 0 FAIL（见 §19）。旧镜像的 28 条服务 FAIL 与 2 条 on_command FAIL 均为环境缺口，不是产品回归。

## 13. 新增测试组与断言

| 组 | 断言 | 结果（合并树） |
|---|---|---|
| `fix20261210k_a1`（A1） | 21 | PASS 21 / FAIL 0 |
| `fix20261210k_a2a3`（A2+A3） | 64 | PASS 64 / FAIL 0 |
| `fix20261210k_a4a10`（A4+A10） | 38 | PASS 38 / FAIL 0 |
| `fix20261210k_a6a9`（A6–A9） | 67 | PASS 67 / FAIL 0 |
| `fix20261210k_b5`（B5 门槛契约） | 31 条 CHECK 调用（非 root 跑 16、root 跑 9、APE baked 跑 11） | 非 root 16/0、root 9/0、APE baked 11/0 |
| 平台组 A5（`test_windows_host_no_engine`） | 15 | 平台组 110/0 |
| `test_cp19_required_software`（B2，m2_cp19 内） | — | m2_cp19 244/0 |
| `test_win_required_software`（B2，m5_win_b 内） | — | m5_win_b 537/0 |
| B3 契约 `tests/m7/test-snapshot-fixtures.sh` | 11 | 11/11 PASS |
| B4 契约 `tests/m7/test-run-round-transports.sh` | 12 | 12/12 PASS |
| B2 覆盖 `tests/m7/b2-check-coverage.sh` | 164 行 | 全部 COVERED/PARTIAL ID 已注册 |

- 合计新增断言约 240 条（另有 B2/B3/B4 的脚本契约测试与覆盖表）。三组新自检文件均在 `tests/selftest.c` 与 Makefile 登记；`tests/win32-syntax-check.sh` 的 GATED 集改用与 CI Windows job 相同的 `-Werror` 旗标。
- 另：`tests/m7/b2-answer-key-coverage.csv`（164 行）+ `tests/m7/b2-check-coverage.sh` 为 durable 产物；`tests/m7/guest-transport.sh`、`tests/m7/snapshot.sh`（B3 修复）为 M7 验收脚本改动。

## 14. 验证结果（合并树，HEAD 2c793aa）

| 检查 | 结果 |
|---|---|
| `make clean && make gcc`（宿主 Ubuntu 24.04，gcc 13.3，umask 022） | 退出 0，**0 警告** |
| `make selftest`（宿主 root，串行） | **10058 PASS 行 / 0 FAIL / SKIP 8 / SKIP-GROUP 0 组**，退出 0；B5 组 9/9 |
| 默认 ASan（CI 口径，`detect_leaks=0`） | 0 FAIL，SKIP 13，退出 0 |
| 默认 ASan（泄漏检测开，默认 `ASAN_OPTIONS`） | **0 FAIL / 0 泄漏**，SKIP 13，退出 0 |
| UBSan（`halt_on_error=1`） | 0 FAIL，SKIP 12，退出 0 |
| `make fuzz-run`（4 入口，2000 轮） | config 39、regex 36、detect 24、diff_json 20 轮语料，**0 新崩溃、0 超时，4/4 PASS**，退出 0 |
| `make cp-artifact` | **[1/5]–[5/5] 全过**，退出 0；[4/5] 门禁：树内 rc=0、树外空目录 rc=0、FAIL 均为 0；[5/5] manifest 原子发布 `dist/manifest.json` |
| `make cp-artifact-win` | **[1/4]–[4/4] 全过**，退出 0；`dist/manifest-win11.json` 含 `windows_runtime_engine` 字段；Debian manifest 不含该字段；两 manifest 均为合法 JSON，`artifact_sha256` 与对应 `.com` 一致，`source_commit` 2c793aa、`source_dirty` clean，自检行均为 0 FAIL / SKIP 8 |
| `make win32-syntax-check` | **OK（GATED 11 文件全 PASS）**；INFO 集 9 文件中 8 PASS，1 个已知桩头缺口（`src/vendor/linux/checks.c` 的 `unix` 宏冲突，见 §6） |
| B6 替身（合并后 Makefile 重验） | 4/4：exit-3 替身拒、无写出；exit-0/FAIL-非0 替身在总计断言处拒、无写出；通过替身成功写出合法 JSON、`artifact_sha256` 与当前 `.com` 一致、无 `.tmp` 残留；win 标签 + 失败替身拒、无写出 |
| 容器非 root 自检（Debian 12，`ccs-b5:work`，uid 501，umask 022） | **9843 PASS / 0 FAIL / SKIP 29**，退出 0；`make gcc` 0 警告；B5 组 16/16 |
| 容器 root 自检（同上） | **9859 PASS / 4 FAIL / SKIP 20**；4 条全是 chown-to-nobody 容器前提缺口（`test_trust_predicate:135/136`、`test_custom_trust_nofollow:421/426`；userns-remap 的 subuid 范围 `1000:64536` 不覆盖 65534）；B5 组 9/9；`make gcc` 0 警告 |

- 说明：sanitizer 的 -O1 构建另有 3 处既往 `-Wformat-truncation` 警告（`src/core/forensics.c:3448/3905/4119`，最后改动在 2026-12-06 的 bef0604，本轮未碰这些行；正常 `make gcc` -O2 构建 0 警告）。自检 SKIP 8 与此前 12 之差是 `.com` 已在树内，m6_bake 组由 SKIP 变跑（PASS 293 / SKIP 1）；high2 浮动是既有行为。`make cp-artifact` 第一轮曾在 [4/5] 失败（B5 组 4 FAIL），原因与修复见 §12，已重跑通过。
- 分片级验证数字（各分片自带，协调员核对过）：A1 组 21/0、分片全量 9674/0；A2+A3 组 64/0（红 32/30）、分片全量 9700/0；A4+A10 组 38/0、分片全量 9715/0；A5 平台组 110/0、`make cosmo` 6,290,952 B；A6–A9 组 67/0（红 42/25）；B2/B3/B4 分片全量 9778/0、B3 11/11、B4 12/12；B5/B6 分片容器复现见 §10。

## 15. 残余清单（未验证 / 已知未覆盖 / 接受的设计取舍）

1. **最大残余：真实 MinGW 编译未验证。** B1 的 34 条错误无法在本机复现，只做了代码级修复；`win32-syntax-check` 只验语法。Windows 真机、macOS 真机、GitHub Actions 全流程均未验证（仓库无 remote，`gh` 未登录；macOS CI job 已加但未跑过、未 push）。
2. **M7 真机验收仍阻塞：** CP19 TR2 镜像本身未给；本机无虚拟化。B2/B3/B4 的验收是夹具/契约测试，不是真机验收。M7 仍缺 TR2 镜像 + 可跑虚拟化的机器。
3. A1：undo 预览本身未实现（只做拒绝）。
4. A2：生产 CLI 没有 fake-root 端到端复现；用 `stable` 别名的非官方 URI 被当作未归类（只警告）。
5. A6：只修了 `scan`；`fix`/`auto` 的跨平台 `--only` 仍会静默空跑。
6. A9：孤立代理项 `\ud800` 仍接受（解码为 U+FFFD，与 Python 一致）。
7. A10：中断分支（返回码 2/4）无自检覆盖（需信号注入）；没有 CLI 级别的 before/after 复现（原因见 §3）。
8. B2：6 处 GAP 未修（Mint 公共 FTP 目录内容完整性、Win11 Notepad++ 更新、清单“应用全部更新”、清单“按修改日期找用户文件夹”、清单 RDS 远程控制规则、清单 Apache ServerSignature）；`win_required_software` 只查 DisplayName、不查安装路径，且不在 windows-server 启用集内。
9. B3：无真实 QEMU（未安装，不装）；夹具用现成的 `qemu-img -l` 输出。
10. B5：容器 root 轮 4 条 chown-to-nobody FAIL 是容器前提缺口（subuid 范围不覆盖 65534），宿主 root 轮 0 FAIL；容器非 root 轮 APE 探针组因树内无 baked `.com` 而 SKIP，其中的 `unshare -rm` 缺口（分片 G 的 2 FAIL）在本轮容器复核中是未覆盖、不是已修复；`nft` 二进制在但 netlink 不可用，无断言依赖它。
11. APE 全量自检本机跑不完（基线即有 segfault + 既有 APE FAIL，与本次无关）；umask 0007 下自检 segfault 是既有缺陷；并行自检撞全局单实例锁会出假 FAIL（须串行跑）。
12. A5：Windows 真机验证未做；原生 Windows 引擎不在 APE 内（fail-closed 拒绝是既定设计）。
13. CyberPatriot 清单已知未覆盖：远程协助邀请设置、squid/nginx 专属禁用检查、zod 后门与 `.ogg` 删除等竞赛专属内容（不宜泛化）；清单本身用户已明说“不全”。
14. 本轮打包与交付见主聊回报；旧包备份与新包校验见主聊独立核实。

## 16. 数字口径说明（2026-12-11 deep9 P2-46 勘误，不改写上文历史数字）

deep9 审查指出本报告证据链有以下口径缺口，逐项说明如下；无法从
现存材料重建的，明确标为未解，不编造解释。

1. **HEAD 归属**：§14 表头与多处写“合并树 HEAD 2c793aa”，交付时
   树 HEAD 为 79307e4（本报告文件本身的提交，只加文档）。
   `f3cacd5..2c793aa` = 61 文件 +4466/−303（报告口径）；
   `f3cacd5..79307e4` = 62 文件 +4654/−303。验证数字在 2c793aa
   树上取得，79307e4 只加本文档、不改代码，数字不受影响；但
   “本轮 HEAD”应读作 79307e4，验证树为 2c793aa。
2. **A2/A3 红基线算术**：§2 写新组 64 断言“修前红 32 PASS /
   30 FAIL”，32+30=62≠64，缺 2 条。deep9 重跑红测得同样
   32/30、绿 64/0。缺失的 2 条在红测时未执行或未计数（可能为
   依赖前置断言的分支），现存材料无法确定是哪 2 条——标为未解；
   红基线应读作“至少 30 条断言修前 FAIL”，不读作完整 64 条的
   红/绿对照。
3. **B5 修前 FAIL 总数**：审查附录 15 FAIL（主 3 + 扩围 12，
   uid 501 环境）与 §10 分片容器复现 54 FAIL（主 3 + 扩围 51）
   差 39 条。§10 已注明 15 条审查项一条不差全部在列；多出的
   39 条是分片容器环境（旧镜像缺 systemd/lsb-release/hosts
   条目等，见 §12 harness 改良）额外触发的夹具 FAIL，不是审查
   环境的数字，两者口径不同、不可直接相减归因于 B5 本身。
   deep9 P1-18 已把这类环境前提改为注入/SKIP，容器口径自
   2026-12-11l 起与宿主对齐（见该轮报告）。
4. **B5 组 CHECK 计数**：§13 写“31 条 CHECK 调用（非 root 跑
   16、root 跑 9、APE baked 跑 11）”，16+9+11=36≠31。31 是
   源码中 CHECK 调用点数，16/9/11 是各身份实际执行数——同一
   调用点在不同身份分支下可执行多次或不执行，两口径不可相加。
   应读作：调用点 31 处；非 root 执行 16 条、root 9 条、baked
   11 条。
5. **A4 修前 6 FAIL 的证明力**：§3 写“修前 9718 PASS / 6 FAIL，
   全在 T1”，但 `ac44aa6` 说明旧 T1 本身有 bug（快照创建前删
   镜像、未触发失败路径）。该 6 FAIL 来自有 bug 的用例，不能
   当作 A4 缺陷的红基线证据；A4 的有效证据是修后 T1 故障注入
   用例与 nobody 降权子测（T2）。红基线数字保留仅为历史记录。
6. **分片证据未入树**：§0 称各分片自带动态复现、§12 承认分片
   本地产物（SUMMARY/repro-log/logs/evidence）未合入主树，
   “逐一核对”的底稿不在交付物内，红/绿复现不可独立复核；
   A1、B4 红基线数字缺失。自 2026-12-11l 起，B6 替身验证已
   转为树内 `tests/cp-manifest-gate.sh`（P2-43），同类验证不再
   依赖树外替身；其余分片日志仍未入树，此缺口不追溯补造。
7. **sanitizer 警告**：§14 说明已记录 -O1 sanitizer 构建 3 处
   既往 `-Wformat-truncation`（forensics.c:3448/3905/4119，
   2026-12-06 bef0604 以来既有，默认 -O2 构建 0 警告）。该
   说明与数字口径无关，deep9 复核属实，维持原记录。
8. **章节引用悬空**：§10/§12 引用的 §17/§19/§20 在本文中不存在
   （正文只到 §15，原为合并多份分片报告时残留的编号）。相关
   数字以 §10/§14 表格为准，悬空引用不构成额外证据。
9. **“全部修复”措辞**：标题与 §0 的“全部修复”应读作 A1–A10 +
   B1–B6 逐项处理完毕，其中含设计取舍（A5 fail-closed 标注、
   非 Windows 引擎实现）与未完全修复（A6 fix/auto 跨平台
   --only、A10 中断分支无覆盖、B1 真实 MinGW 未验证），残余
   见 §15；不得读作无残余。
