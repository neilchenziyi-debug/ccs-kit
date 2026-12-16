# ccs-kit v3 deep16 修复报告（2026-12-13）

两份全新上下文审查：A（测试就绪度：scenario / vm-test-collector / Server 诊断面，P0×3、P1×10、P2×6）与 B（收敛/速度/构建拆分，P0 无、P1×8、P2×10，另 audit-only 可安全自动修清单）。修复提交 2b5e68f..0106dc2（core / A+linux / windows / prod-profile-docs / regression 五提交，55 文件）；新增回归组 tests/selftest_fix20261213t.c（64 pass）。原则不变：能安全自动修的补 fix（幂等、备份硬门、防误伤、防锁死），场景依赖面 scenario 门控，手动项走 scenario+人工不硬编码，Server 无真机下不确定伤 AD/DC 的维持 audit-only/MANUAL。

## 审查 A（测试就绪度）

- P0 collector `--fix` 确认提示被重定向盲答、无 scenario 也照常盲修、Server `.ps1` 诊断面撑不起定位丢分：collector 侧修复见下节；工具侧 scenario 同意门（deletion gate/typo brake）落地，删除类动作须 scenario 明确同意。
- P1 scenario 只写 admins 会批量删授权用户：删除门+拼写刹车（typo brake），授权名单不全时不批量删。
- P1 Mint 预备单 scenario 与 cp-mint 画像冲突（ssh / Chromium vs Firefox）：模板计数与画像口径对齐，冲突项以 scenario 声明为准并在模板注明。
- P1 密码老化 max 收紧在 scenario 流程下不可达：stale 用户不再整批跳过收紧路径（仍不重置 last-change、不取消强制改密）。
- P1 scenario 行内注释被当用户名：行内注释解析修复。
- P1 faillock fix 不查模块 .so 就挂 required 行、operator_user 死键：挂行前查 pam_faillock.so 存在性，operator_user 接通消费方。
- P1 每次运行刷 8 行假「未知 EV 键」警告：EV 键注册表补全，合法键不再误报。
- P1 Server audit-only 面与无引擎标注 README 未同步：文档与 manifest 标注同步（manifest M notes）。
- P2：CURRENT_STATUS 更新至 deep16；collector「只读」措辞、CCS Client 状态捕获、admins 名单分隔等文案/诊断项随 collector 修复处理；required union 无 scenario 减项通道记录在案（用 --config/--skip/--override）。

## 审查 B（收敛/速度/构建拆分）

- P1-1 Windows 注册表 fix 无回滚、Win11 无备份、失败谎称已还原：注册表备份硬门+txn 逆操作（inverse ops），rollback 如实报告未回滚项（unreversed truthful rollback），备份路径进 manifest notes。
- P1-2 audit 行永不收敛、永计失败、partial 原因被吞：新增 F_MANUAL 部分完成记账，audit/MANUAL 行单列不计 FAIL，partial 原因（skip_reason）打印。
- P1-3 win_cis_baseline 自动写场景面键无豁免：场景面键改 scenario 门控（WinRM/打印/RDP/CredSSP 类与 Server 裁决对齐）。
- P1-4 AllowEncryptionOracle 键路径写错假收敛：CredSSP 键路径修正至 CIS 原文路径，同类跨表键差异 deep17 经 CIS 原文裁决全为错键/错号并已改键，allowlist 整表删除（见残余更正）。
- P1-5/P1-6 artifact 未切生产二进制、生产含测试注入点：CCS_NO_SELFTEST 注入守卫（故障注入/test hooks 在 prod 不生效）、cosmo-prod 目标与 manifest production/selftest 字段就绪；dist 实际切换待用户确认（见残余）。
- P1-7 auditd space_left 关系项 fix 不收敛：fix 按关系抬高 space_left，幂等。
- P1-8 子进程输出截断无人检查可假 PASS：EngResult 增加 truncated 字段，解析类调用方截断即 WARN/UNSUPPORTED 不判 PASS。
- P2：line_token 静默截断、v2_walk 深度/条目截断、dpkg 包表缓存统一（weak pkg symbols）、strstr 指针比较 UB 残余、配置加载静默吞点、profile fail-closed、aide timer、pam_motd、NTLM 审计自动、secedit 三值自动、Deny Guests 追加等逐项处理；Windows 逐行 reg.exe 进程风暴、遍历缓存 fix 阶段覆盖、apt 调用粒度合并未做（见残余）。

## collector 修复

vm-test-collector 新包 14,026 B（md5 c29267fae303421e8c6426d258481325）：Server `.ps1` 诊断面扩至 36 项、UTF-8 BOM（PowerShell 5.1 中文不乱码）；无 scenario 时拒绝 `--fix`（不盲修）；`--fix` 确认提示前台可见（不再被重定向进文件盲答）；报告与 fix 日志入包、陈旧 scenario/产物不静默选中。

## 门禁（本机 x86_64，umask 022 串行）

- make gcc：0 警告。
- 全量 selftest：0 FAIL（PASS 行 24,690，SKIP 15，SKIP-GROUP 0；fix20261213t 组 64 pass）。
- ASan selftest：0 FAIL（SKIP 16）；UBSan selftest：0 FAIL（SKIP 15）。sanitizer 构建下有 -Wformat-truncation 类编译警告（普通 gcc 构建为 0），无 sanitizer 运行期报错。
- fuzz-run：4 入口（config/regex/detect/diff_json）各 500 轮变异+语料，0 新崩溃、0 超时，全 PASS。
- win32-syntax-check：桩头语法检查 gated 139/139 PASS（非 MinGW 构建、非 Windows 运行验证）。
- production：构建 0 警告，`selftest` 返回 2，list-checks 正常。

## 残余

- Windows/Server 无真机、无原生引擎：注册表/auditpol/secedit 语义为代码级实现，域面 audit-only 恢复前置为真机验证；`.ps1` 未经 Windows 机检（36 项与 BOM 为静态核对）。
- dist 四 artifact 未切 prod（cosmo-prod 与 manifest 字段已就绪），切换待用户确认；当前 dist 仍含 selftest。
- apt 调用合并（逐项 install/purge 分散）未做；Windows 逐行 reg.exe、遍历缓存 fix 阶段覆盖亦未做，属速度项不影响正确性。
- CIS 跨表键差异（deep17 更正）：原 15 条 allowlist 经 CIS 原文逐条裁决全为真 bug（14 条改键、1 条编号错位补 SearchCompanion 行），已全部修复并删除 allowlist；同编号同值名键/接受集/写目标不一致一律回归 FAIL，唯一写目标分歧 18.10.16.1 AllowTelemetry（Win 写 1、Server 写 0）逐条注明理由。同类全扫另修正 SMB 审计键互换、DNSClient/防火墙/PowerSettings 多余前缀等。Server 多字符串行改集合判定、fix 维持 MANUAL；MANUAL 可转项已转 scenario 门控/自动（见 cis-coverage-server2022 头注）。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
