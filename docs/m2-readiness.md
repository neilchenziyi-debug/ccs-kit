# M2 就绪简报（草稿）

> **已被取代（2026-11-19）**：本文的"M2 未开工"状态已过时。M2–M5 的
> 逐项审计、补写与未验证清单见 `docs/m2-m5-gap-audit.md`（为准）。
> 本文仅保留作 M2 开工前的调研记录。

日期：2026-11-15（M1 交付当晚）
状态：草稿——M2 未开工，等用户定“M2 还是先扩 Linux 剩余项”后再动手。
依据：设计文档 v1（`~/workspace/user/files/2026-11-15-ccs-audit-c-rewrite-design_1.md`）§4/§5/§8/§9/§10，
用户 2026-11-15 方向：v2 参照 CIS Benchmark、各平台官方文档（Microsoft Learn、Arch Wiki 等）、
最佳实践、同类安全工具扩大覆盖面。

## M1 复验（2026-11-15 22:57 UTC，本机实测）

- `make` 构建产物 `./ccs-audit` 可用；`selftest: 122/122 PASS`（与交付汇报一致）
- `list-checks` 正好 16 项；`--json` 已带 schema 版本字段（评审缺口 #2 已在 M1 闭合）
- 未验证项仍是 APE 相关（本机无 cosmocc 工具链，`make cosmo` 会明确报错退出 1）

## M2 范围（设计 §10）

`engine/windows.c` + Windows 13 项 + 构建期验证项 5（APE 在 Windows 上调 powershell.exe
子进程的行为与编码）+ Windows CI。Windows VM 靶场闭环验收。

## 13 项 × 实现路径 × 对照来源

设计 §5 铁律：优先 argv 直传原生 exe（net.exe / auditpol.exe / netsh.exe / sc.exe / schtasks.exe /
reg.exe / secedit.exe 均可脱离 PowerShell）；PowerShell 只用于确实需要脚本语义的场景，
动态值经 -EncodedCommand 或逐参数引号转义——规则须在 M2 前定死并配 selftest。

| # | Windows 检查项（设计 §4） | 首选实现路径 | 对照来源 |
|---|---|---|---|
| 1 | 密码/锁定策略 | 原生 `net.exe accounts`（argv 直传） | CIS Win11 v3.0.0 §1–2（账户/锁定策略）；Microsoft Learn：net accounts。注意：`/minpwlen` 上限 14，与 M1 默认 `pass_min_len=14` 对齐；secedit 负责 net accounts 盖不到的复杂度/历史项 |
| 2 | 来宾与管理员账户 | 原生 `net.exe user` / `net.exe localgroup` | CIS §2（本地账户/内置 Guest 禁用、Administrators 成员） |
| 3 | 危险服务禁用（RemoteRegistry 等） | `sc.exe`（query/config/stop）经 `eng_service` 分派 | CIS §5（系统服务清单）；见下“待定 1：MASK 映射” |
| 4 | 防火墙三 profile | 原生 `netsh.exe advfirewall`（vendor 直调 `eng_shell_argv`，不进 `eng_fw_rule`，设计 §5 已定） | CIS §9（Windows Defender Firewall 三 profile） |
| 5 | 审核策略 | 原生 `auditpol.exe /get /set`；细粒度项走 `secedit.exe /export → 改文件 → /configure` | CIS §17（高级审核策略）；Microsoft Learn 有 auditpol 命令参考 |
| 6 | UAC | `reg.exe`（argv）读写 `HKLM\…\Policies\System`（EnableLUA 等） | CIS §2.3/§18（UAC 相关策略） |
| 7 | SMBv1 / LanMan | `reg.exe` / `sc.exe`（LanmanServer、mrxsmb10 服务 + 注册表开关） | CIS §18（SMBv1 禁用、NTLMv2）；Microsoft Learn SMBv1 文档 |
| 8 | RDP 强制 NLA | `reg.exe`（Terminal Server 注册表 UserAuthentication） | CIS §18（远程桌面 NLA） |
| 9 | 自动更新 | 注册表探测（`WindowsUpdate\AU`）+ 组策略路径；无原生 exe 可直传，fix 走注册表/策略写 | CIS §18（自动更新策略）；Microsoft Learn Windows Update 策略 |
| 10 | 计划任务持久化 | 原生 `schtasks.exe /query`（argv）取证；删除走 `/delete` | CIS 持久化相关 + 竞赛考点；同类工具对照见 §v2 |
| 11 | Run 键持久化 | `reg.exe query`（`HKLM/HKCU …\Run`）取证 | 同上 |
| 12 | 共享资源 | 原生 `net.exe share` 取证/删除 | CIS §2（默认共享/匿名共享限制） |
| 13 | Defender 状态 | **必须 PowerShell**：`Get-MpComputerStatus` 无原生 exe 等价物；PS 单会话批处理以省 spawn 开销 | CIS §18（Defender 实时防护、云保护等） |

## CIS 对照来源（已核实的版本与获取方式）

- CIS Windows 11 Benchmark **v3.0.0**（L1/L2）；CIS Windows Server 2022 Benchmark **v5.0.0**、
  Server 2025 **v2.0.0**。官方 PDF 经 CIS WorkBench 获取（需免费注册账号），不是公开直链。
- 适用边界（重要）：Server 版 Benchmark 明确面向**域加入 / Entra 混合加入、经组策略下发**的机器，
  不面向独立工作组机；CyberPatriot 靶场多为独立机，所以对照时要把 GPO 语义翻译成
  本地策略（secedit / net accounts / 注册表），不能直接照搬 GPO 导入包。
- Microsoft 自家的 Windows Security Baseline 与 CIS L1 大面积重叠、分歧处 CIS 更严；
  M2 以 CIS 为准、Baseline 为交叉核对。
- 本机无 Windows、无 CIS 账号：上述版本号与获取方式经公开资料核实，
  逐条控制点的编号对照（§1/§2/§5/§9/§17/§18 为大类）须在 M2 实施时拿正式 PDF 逐条钉死，
  本表不冒充已逐条核对。

## M2 开工前必须先定的 5 件事

1. **ENGSVC_MASK 在 Windows 的映射**（评审缺口 #1）：Windows 没有 mask 语义。
   建议：MASK → FAIL-with-reason（不静默降级为 disable，二者不等价）；等用户拍板。
2. **Windows 备份目录与配置文件路径**（设计 §6/§7 要求 M2 前定死）：
   建议备份 `%PROGRAMDATA%\ccs-audit\backups\<时间戳>\`、配置 `%PROGRAMDATA%\ccs-audit\ccs-audit.conf`，
   非管理员回退到输出目录；等用户拍板。
3. **PowerShell 编码与引号转义规则**（设计 §5）：`[Console]::OutputEncoding` 统 UTF-8；
   动态值走 -EncodedCommand 或逐参数引号转义二选一，定死后配 selftest；另需定 PS 单会话批处理
   的范围（13 项 × N 条命令，每条 spawn 一个 PS 的启动开销是 M2 性能观察项）。
4. **单实例锁**（评审缺口 #3）：设计未规定；建议 M2 起全平台补一个锁文件，避免两个进程
   同时 fix 互踩备份目录与 TXN 快照——在 Windows 上与 Linux 同一份语义实现。
5. **Windows CI 与 APE 的 Defender 误报**（设计 §9）：runner 上 Defender 可能隔离 MZqFpD 魔数的
   APE 二进制；预案为 runner 配 Defender 排除路径或以 assimilate 后的原生 PE 跑 CI（只验
   txn + Windows scan 逻辑），APE 形态在 Windows 的实际加载与 Defender 行为留给 M2 VM 验收。

## v2 扩项候选（设计 §4 M5 清单，已有 CIS 锚点）

LLMNR/NetBIOS 投毒防护、Defender **排除项**（排除目录/进程是常见后门，仅查状态不够）、
hosts 劫持、事件日志清空取证、Windows 自动登录（AutoAdminLogon，对应 desktop_autologin_users）、
账户基线比对（expected_users 等价语义）。以上按用户方向在 M2 后、M5 选型时对照 CIS 逐条补。

## 本机做不了、留待 M2 VM 的事

- 验证项 5：APE 在 Windows 上调 powershell.exe 的行为与编码（本机无 Windows、无 cosmocc）。
- Windows 13 项的真机 scan/fix 闭环（需 Windows VM 靶场）。
- CIS 正式 PDF 的逐条编号对照（需 CIS WorkBench 账号下载）。
