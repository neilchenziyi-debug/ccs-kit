# v3-M5 里程碑报告（2026-12-02）

基线：M4 收尾状态（`docs/v3-m4-report.md`；`make gcc` 零警告，selftest
分组口径 4355 PASS / 0 FAIL，umask 022）。M5 只做 Windows 宽度批 B +
决赛深度取证扩展；不做 M6 的 bake-in 与 M7 的真实镜像实测。设计文档依
据：§3.7 批 B、§3.2.1 deep、§3.12、§3.13、§5.5、§6 的 M5 行。北星不
变：写完 config → pack → 发送到靶机 → 运行 → 一键满分（取证题不算）；
满分是目标不是承诺，唯一可信证明是真实公开练习镜像实测 + answer
key/writeup 对照 + penalty 0（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| Windows 宽度批 B 7 项（M5-A） | `src/vendor/windows/checks_win_b.{c,h}`（新建，2285 行 + 201 行）：win_installed_apps（Policy violations / Malware，deep，audit-only）、win_service_baseline（Insecure services / Malware，deep，audit-only）、win_process_listeners（Malware / Insecure services，mid，只读优先）、win_windows_update_scan（Updates，mid，扫描可触发、安装/重启绝不默认）、win_file_acl（File sharing and permissions，deep，audit-only）、win_firewall_rules（Firewall，mid，cp-core）、win_browser_policies（Access control，mid，cp-core）。注册表 Windows 合并表 31→38 项；win11 启用集 28→35 项；cp-win11.conf 新增 13 条空值 EV；windows-server/cp-winsrv 未动（仍 23 项） |
| 决赛深度取证扩展（M5-B） | `src/core/forensics.{c,h}`（5870 行）+ `src/core/guesser.c`（885 行，`guesser.h` 未动）：D1 Windows 深度持久化（WMI 订阅三元组、Run 键变体 RunOnce/Policies/IFEO/AppInit_DLLs/Winlogon、fileless 链 12 种、伪装名服务/任务、Linux systemd timer 链/path 触发）；D2 反取证检测（log-clear 三联、RecordID/seq 缺口量化、批量时间戳、timestomp 三方矛盾，均只对定义形态报警）；D3 跨证据痕迹链关联（R1/R2/R3 规则表，见下）+ Guesser 跨证据加权。全部 deep 项默认 audit-only，只报告候选，不判定为确定后门，不修复、不删除 |
| 批 B 自检 + 变异测试（M5-C） | `tests/selftest_m5_win_b.c`（新建，1567 行，500 断言）：元数据/模板/fix_tier/纯解析器正负例/Linux 门控/双开门/行为决策表/场景回落/干运行/源码锁 11 组。另落地协调员决策：cp-win11.conf 的 `[profiles.cp-win11]` 内给 3 项 deep 批 B 检查加 `fix_tier_override = audit-only`（双锁），`n_ov` 1→4 |
| 自检接线 | `Makefile`（M1_TEST_SRC 增 `tests/selftest_m5_deep_forensics.c`、`tests/selftest_m5_guesser_deep.c`、`tests/selftest_m5_win_b.c`；另增 `src/vendor/windows/checks_win_b.c` 一行 SRC，否则 `registry.c` 引用的 `windows_win_b_checks` 无法链接）、`tests/selftest.c` 接入 |
| 模板（M5-A + M5-C） | `configs/profiles/win11.conf` 启用集 28→35 项；`configs/profiles/cp-win11.conf` 共 22 条 EV（9 条批 A + 13 条批 B 空值，场景驱动、留空回落 `[scenario]`）+ 4 条 `fix_tier_override`（win_forensics_files + 3 项 deep 批 B，均逐 profile 作用域，`source: cp-win11`）；windows-server/cp-winsrv 未动 |

## 7 项批 B 检查语义与 fix 姿态（M5-A）

| id | 类别 / 难度 | 语义 | fix 姿态 |
|---|---|---|---|
| `win_installed_apps` | Policy violations / Malware / DEEP | PS 枚举 3 处卸载键（HKLM/HKLM-WOW6432Node/HKCU）+ 桌面/公共桌面/Downloads 的 .lnk（WScript.Shell 解析目标）与 .exe + 开始菜单 .lnk；winget 只作增强输入（`where.exe winget` 探活，不可用时 WARN、仅用注册表清点；`winget list` 表头本地化，按 2+ 空格切列、切不出 3 列的行静默丢弃）；与场景必需软件比对；伪装系统名 standalone exe 按 §3.2.1 deep 判 FAIL | audit-only 默认（代码级双开门 + 模板 override 双锁）。fix 须 `[windows.apps] uninstall_apps` + `[core] destructive` 双开；仅 MSI（`msiexec /x {GUID} /quiet /norestart`）与 winget 已知 id（结构化 argv，绝不拼 UninstallString 原串）可排队卸载；standalone exe 只隔离（quarantine） |
| `win_service_baseline` | Insecure services / Malware / DEEP | `Get-CimInstance Win32_Service`，路径去引号/参数；System32 外的 .exe/.sys 逐个 `Get-AuthenticodeSignature`（单服务验签失败只记 `SIG=ERR`）；唯一消费事实的批 B 项：`facts_collect_cached()` 取 `windows.roles`/`windows.features`，角色相关服务只 INFO、不自动禁用；伪装判定：名或二进制 basename 为系统二进制名但路径不在 System32 或签名非 Microsoft，finding 写明误报面（企业代理/定制服务） | audit-only 默认（双锁）。fix 须 `[windows.services] disable_services` + `[core] destructive` 双开，**只对场景明确禁止的服务**排队 STOP+DISABLE；伪装名/可疑路径服务绝不自动禁用 |
| `win_process_listeners` | Malware / Insecure services / MID | `Get-NetTCPConnection -State Listen` + `Get-NetUDPEndpoint`，一次 `Get-CimInstance Win32_Process` 建表关联父进程/路径；系统监听只计数，第三方监听 WARN，伪装名/用户可写目录监听 FAIL，孤儿监听（父已退出）WARN；`Get-NetTCPConnection` 不可用 → F_UNSUPPORTED + `netstat -ano` 人工核查说明 | 只读优先。**fix 恒返回 2**：PID 瞬时，排队执行时可能复用，自动 kill 有误杀 forensics/必需服务风险；kill/卸载/隔离一律人工按取证线索裁决 |
| `win_windows_update_scan` | Updates / MID | 注册表 Detect/Install `LastSuccessTime`（PS 内算天数）+ 三处重启待定（RebootRequired / Component Based Servicing / PendingFileRenameOperations）+ `Microsoft.Update.Session` COM 搜索待安装数；COM 失败 → `PENDING=-1`，WARN 降级为仅报告最后扫描时间与重启状态；**不依赖 PSWindowsUpdate 模块**；最后扫描超期（EV `max_days_since_last_scan`，缺省 30 天）或待安装更新 >0 → FAIL；待重启 → WARN | 扫描可交互触发，安装/重启绝不默认。fix 只在 `[windows.update] trigger_scan` 显式开启时排队 `UsoClient.exe StartScan`（仅扫描）；**没有任何安装/重启排队路径** |
| `win_file_acl` | File sharing and permissions / DEEP | `Get-Acl` 审计固定目录（`C:\Users\Public`、`C:\ProgramData`、`C:\Windows\Temp`、`C:\Windows\System32\config`）+ `Get-SmbShare` 枚举的共享根；`Get-SmbShare` 不可用（Home 版）→ WARN 后仅审计固定目录；单目录 `Get-Acl` 失败 → `ACL_ERR` 行 WARN；Everyone/Guests/匿名可写、宽松属主、关键配置目录 Everyone 可读 → FAIL | audit-only 默认（双锁）。fix 须 `[windows.acl] repair_acl` + `[core] destructive` 双开，**且** EV `repair_paths` 逐项列明路径才修；每路径先排队 `icacls /save %TEMP%\ccs-acl-<n>.txt` 备份（失败则 ONFAIL_ABORT 阻断改权），再 `icacls /remove:g *S-1-1-0 *S-1-5-32-546 *S-1-5-7`；回滚为 `icacls <path> /restore <备份文件>` |
| `win_firewall_rules` | Firewall / MID | `Get-NetFirewallRule` + Application/Port/Address Filter（单个 Filter 取不到只留空）；`Get-NetFirewallRule` 不可用 → F_UNSUPPORTED + `netsh advfirewall firewall show rule name=all` 人工核查说明；内置组（`@FirewallAPI.dll,…` 或内置组名表）只计数；非默认 allow rule、程序路径、端口与场景例外逐条判定 | cp-core。fix 须 `[windows.firewall] disable_rules` + `[core] destructive` 双开，**只禁用 scan 判 FAIL 的规则**（场景禁止/可疑程序/程序缺失），按唯一名 `Disable-NetFirewallRule -Name` 精确禁用；WARN 级规则绝不自动禁用 |
| `win_browser_policies` | Access control / MID | `reg.exe` 直读策略键（Edge SmartScreen/DownloadRestrictions、Chrome SafeBrowsing/DownloadRestrictions、Edge/Chrome ExtensionInstallForcelist、Firefox Extensions\Install）与 App Paths 安装探测；默认浏览器读 HKCU UserChoice ProgId（EV 有值才判 FAIL）；HKCU 反映运行扫描的账户，计分账户可能不同，需 M7 复核（与 `win_screen_lock` 同 caveat） | cp-core。fix 只写策略键（Edge `SmartScreenEnabled=1`、`DownloadRestrictions=1`；Chrome `SafeBrowsingEnabled=1`、`DownloadRestrictions=1`，仿照 `win_screen_lock` 模式，仅对已安装浏览器）；扩展 forcelist 条目绝不自动删除，只提示人工删除 |

通用纪律（与批 A 一致）：各 scan 首行即非 Windows 宿主诚实降级
F_UNSUPPORTED、各 fix 返回 2（Linux 本机 CLI 上 Windows 表本就不可达，
与既有 Windows 检查一致）；destructive 一律走 txn/确认/隔离；场景基
线缺失一律 INFO/TIP 不误判 FAIL（EV 优先、其次 `[scenario]`，
`[scenario]` 键只按逗号切分以保留含空格的名字）；PS 一律 `-NoProfile
-NonInteractive -ExecutionPolicy Bypass -EncodedCommand` 静态脚本，动态
值经单引号转义（`ps_sq_escape`），脚本首行置 UTF-8 输出编码；枚举按
SID/枚举名取值（ACL 主体按 SID 翻译、服务 StartMode/State 为 CIM 枚举
名、布尔 True/False），规避非英文系统本地化。

## 决赛深度取证扩展（M5-B）

### D1. Windows 深度持久化（startup 面 + Guesser 输入）

- **WMI event subscription**（`fr_win_wmi_text`）：解析
  `Filter:/Consumer:/Binding:` 文本夹具格式与真机 PowerShell
  `Get-CimInstance root/subscription … | Format-List` 双格式；三元组齐全
  → `WMI-TRIPLE: status=complete` + fileless/可疑标记 + 记入 Guesser
  输入；缺任一部件 → `WMI-ORPHAN`，**只打印、不进 Guesser**。真机分支把
  三条 `Get-CimInstance` 输出拼成一个缓冲再解析，避免孤儿误报。
- **Run 键变体**：RunOnce / Policies 下 Run 复用 runkeys 解析；**IFEO**
  （`fr_win_ifeo_text`）：reg-query 子键头 + `Debugger REG_SZ` 行与紧凑
  `ImageFileExecutionOptions\<image>\Debugger` 形式；仅当调试器在
  System32/SysWOW64 之外才 SUSPECT；**AppInit_DLLs**：仅
  `LoadAppInit_DLLs=1` 且 DLL 非空才报，Load=0 不报；**Winlogon**：
  Shell 必须为 `explorer.exe`，Userinit 首项必须以 `userinit.exe` 结尾，
  额外逗号项才报。
- **Fileless 链**：`forensics_fileless_classify` 识别 12 种
  （`powershell-encoded/download/remote`、`mshta-remote`、
  `wscript-remote`、`rundll32-script`、`bitsadmin/certutil-download`、
  `regsvr32-script`、`shell-dev-tcp`、`shell-pipe-download`、
  `shell-base64-pipe`）；fileless 行即使不命中其他可疑规则也强制打印
  `FILELESS-CANDIDATE: <kind>` + “只报告，不判定为确定后门”，并写入
  collect detail（Guesser 输入）。普通 `powershell -File x.ps1`、普通
  `curl` **不是** fileless。误报面（合法管理脚本）已写进 finding 文本。
- **伪装名服务/任务**：`fr_win_masquerade`——名与系统名（22 个：svchost、
  spoolsv、lsass、csrss 等）编辑距离 ≤2 **且**路径在用户可写目录才报；
  精确同名永不报（二进制替换不在 scope）；System32 路径的服务/任务为负
  对照（`Spooler`、`Reboot` 任务均不报）。
- **Linux 等价面**：systemd 目录解析重写为先收单位再关联——
  `timer-chain:`（timer→`Unit=` 服务，缺省同名 `.service`，缺失写
  `unknown`）、`path-trigger:`（`PathExists/Changed/Modified`→
  `Unit=`）；链本身是中性事实（合法 timer 也有链），只打印链接不标
  SUSPECT；`.bashrc` 等 shell-pipe 命令行同样走 fileless 分类。

### D2. 反取证检测（logs/timeline 面）——每种形态的定义与 negative 对照

| 形态 | 报警定义（写进代码注释与自测） | Negative 对照（锁定不报） |
|---|---|---|
| **log-clear 三联** | 清除事件 **+** 相邻缺口 **+** 残留索引 三者齐全才 `LOG-CLEAR-TRIPLE`。Windows 相邻：缺口末记录时间到清除时间 ≤3600s，或清除 RecordID 在缺口末后 10 条内；Linux：清除 audit seq 在缺口末 seq 后 10 内，或清除行与时间跳变行 syslog 分钟差 ≤60。残留索引：首 RecordID/seq > 1，或轮转/归档日志文件存在（`auth.log.1` 行数、`Security.txt.1`/`System.txt.1` 存在） | 任一单信号只印 SINGLE-SIGNAL 注记不报警：Windows 仅轮转（RecordID 500–502 无清除无缺口）、Linux 仅清除（首 seq=1 无缺口）均已锁定 |
| **事件缺口** | `forensics_record_gaps`：仅前向跳变计缺口，乱序/重复忽略；输出起止 RecordID + 缺失条数（`missing = rec-prev-1`）。Linux 同理（audit seq 前向缺口 + syslog 时间跳变分钟数） | 乱序/重复记录不产生缺口（纯函数断言） |
| **批量时间戳** | ≥3 文件共享同一 mtime 秒 **且** ≥2 个不同 ctime（ctime 全相同可能是同秒正常创建，不成组）。排除规则：包管理/更新日志在 [mtime, mtime+3600) 内 ≥3 行 **且** 组内多数文件在系统路径 → `BATCH-TIMESTAMP-EXCLUDED`，否则为候选 | `/usr/lib` 3 文件同 mtime + dpkg.log 3 行 → EXCLUDED；`/home/athorne` 3 文件同 mtime 无包日志 → 候选 |
| **timestomp 三方矛盾** | ctime−mtime > 30 天 **且** 第三方来源（日志时间或 USN/journal 时间）落在 ctime 前后 7 天内（佐证 ctime、mtime 为离群值）才 `TIMESTOMP-CROSS`；第三方佐证 mtime → 不报（备份恢复/归档解压的 mtime 可能是真实的）；无第三方来源 → 仅 M4 的 `TIMESTOMP?` 注记 | 备份恢复文件（alice，ctime 2026-11-29、mtime 2020-06-01、无 alice 日志事件）不报；Linux 与 Windows 各一对正/负 |

- Linux logs：`log_summary` 新增 seq 缺口统计
  （`first_seq/prev_seq/seq_gaps/seq_missing/seq_gap_list/gap_end_seq/
  clear_seq/clear_minutes/time_gap_minutes/rotated_lines`），新增读取
  `/var/log/audit/audit.log`；`first_ts/last_ts` 不再采集 `type=` audit
  行。Windows：`win_evt_summary` 新增
  `first_record/gap_list/clear_record/clear_time/gap_end_record/
  gap_end_time/rotated_exists`，Security+System 共用一个 summary
  （prev_record 跨文件，乱序忽略）。
- **反取证汇总入口**：新增 `forensics_run_antiforensics`（跑 logs +
  timeline + timeline `--cluster`，统计 `LOG-CLEAR-TRIPLE` /
  `RECORD-GAP:` / `SEQ-GAP:` / 候选 `BATCH-TIMESTAMP:` /
  `TIMESTOMP-CROSS:` 信号数并判读）与 `forensics_run_chains`，均已接入
  `fr_run_named`、known 白名单与 `forensics_usage`。`--cluster` 分支不
  重复计 BATCH/TIMESTOMP，避免双计。

### D3. 跨证据痕迹链 + Guesser 跨证据加权

**链规则表**（`forensics_trace_chains`；每条证据至多入一条链，贪心按最大
组优先；缺失要素写字面 `unknown`）：

| 规则 | 准入条件 | 时间窗 |
|---|---|---|
| R1 | 同一对象（路径 basename，或 detail 中最长带点路径 token）出现在 ≥2 节 **+** 同一用户（一方 `unknown` 可容忍）**+** ≥2 条已知时间 | 已知时间跨度 ≤24h |
| R2 | 同一用户出现在 ≥3 节 | 已知时间 <2 条时窗写 `unknown` 仍可成链；≥2 条时跨度 ≤24h |
| R3 | 同一对象出现在 ≥2 节，不限时间 | `unknown` 或实际跨度，由人工判断 |

链输出：`CHAIN: id=N rule=… object=… user=… window=… sections=N (…)
evidence=N` + 逐条证据行。报告新增第 10 节 chains（“未决问题”顺延为
11 节）；报告内链用 collect 快照（深拷贝，JSON/NDJSON 输出的 collect
表不受影响）；独立 `chains` 子命令自带 collect/reset 周期。

**Guesser 加权**（仅 `backdoor_persistence`，`unauthorized_user` 分数未
动——M4 测试锁定）：≥3 类证据 +0.15，≥4 类 +0.25（取代 +0.15）；既有
成对 startup↔procs +0.30 与 procs `listen=` +0.20 保持独立；fileless
标记 +0.40。对象 needle = detail/path 中最长路径 token 的 basename，
须 ≥4 字符且含 `.`（M4 的 cron `curl …/x | sh` 产 needle `x` 无效，M4
分数不变）。实测 ground truth（自测锁定）：EvilRun **0.95**
（0.30+0.40+0.25 四类：timeline+startup+procs+find-media——find-media
亦标 `.exe`）；AgentRun **0.85**（三类对照：timeline+startup+procs，
`.dat` 不在 find-media 媒体扩展名表内）；WMI/fileless 无路径条目 0.70；
mshta ≥0.65。注意：Guesser 每 pattern 默认只印 top 3，自测用
`--limit 10` 印全量。

## 入口 fixture（M5-B，ground truth）

- WMI 订阅三元组（Filter/Consumer/Binding 齐全为正例，缺任一部件为孤儿
  负例）；Run 键变体（RunOnce/Policies/IFEO 各一）；fileless 命令链
  （powershell `-enc`、mshta 远程、bitsadmin/certutil 下载等）；
  log clear + RecordID 缺口（Windows）与 audit seq 缺口（Linux）；
  批量时间戳正/负对（`/home/athorne` 候选 vs `/usr/lib` + dpkg.log
  排除）；timestomp 三方矛盾正/负对（Linux 与 Windows 各一对）；
  跨 3 类证据的痕迹链（timeline + 登录 + 持久化 + 进程至少三类同对象，
  EvilRun 0.95 / AgentRun 0.85 ground truth）。
- M4 的决赛深度夹具（Linux 安装峰/埋点峰/更新峰 + dpkg.log、timestomp
  文件、athorne 跨 3 证据痕迹链、2 类反取证）与 Windows 假根夹具全部
  复用，未回归。

## 协调员裁决（M5 期间）

| 裁决 | 内容 |
|---|---|
| M5-A 的 Makefile 越权编辑接受 | 任务允许清单未含 Makefile，但 `SRC` 是显式列表，不加 `src/vendor/windows/checks_win_b.c` 则 `registry.c` 引用的 `windows_win_b_checks` 无法链接。只加了一行 SRC，测试源接线未动，留给 M5-C。接受 |
| deep 项模板层双锁 | M5-A 未加 deep 项的 `fix_tier_override`（audit-only 由代码级双开门执行，`n_ov` 仍为 1）。协调员决定：与 `win_forensics_files` 先例一致，在 `[profiles.cp-win11]` 内给 3 项 deep 批 B 检查加 `fix_tier_override = audit-only`，与代码级双开门形成双锁、并在 `show-config` 中可见（disabled/dismissed/overridden/excluded 全部可见的设计要求）。由 M5-C 落地，`n_ov` 1→4，已验 `show-config --profile cp-win11` 输出 4 条 override（`source: cp-win11`）。注意 M2 的全局生效教训：本批 override 全部写在 profile 节内、逐 profile 作用域；M5-C 已锁定“只选中 `win11` 时 3 项 deep `fix_enabled=1`”作为反例 |
| §3.7 末尾 4 项“升级而非新增”不在本批范围 | win_hosts（只读→可修）、win_autologon（→禁用自动登录/清除明文）、win_defender_exclusions（→交互式删除）、win_name_resolution（与 netbt_nodetype 合并展示）未做，留待后续项。M5 报告列为已知缺口，不冒充已完成 |
| §5.5 独立终审（M5-B deep 项，协调员逐项复核） | ① D1 解析器的真机格式假设（WMI/IFEO/AppInit/Winlogon）只能在 fake 根上验证，接受现状，列入 M7 真机复核项。② 三联/批量/timestomp 三条排除规则的代码实现与报告一致（批量排除为 `nsys*2 >= nmem` 即多数系统路径；汇总正确过滤 `BATCH-TIMESTAMP-EXCLUDED`，结论文本明确“单信号不构成报警”），接受。③ 链规则 R1/R2/R3 的代码实现与报告表一致（24h 窗、user 一方 unknown 容忍、贪心去重），接受。④ Guesser 跨证据权重与报告一致，分数已锁定在测试断言中；`listen=` 加分是 M4 既有 quirk（detail 恒含该前缀），本次未改，接受现状并记入报告。⑤ 变异自证：`/tmp/m5-mutations/` 10 份自测日志的 `^FAIL` 行数与报告逐项一致（M1=4、M2=7、M3=2、M4=3、M5=11、M6=5、M7=10、M8=3、M9=6、M10=1），全部转红，接受。⑥ 已知限制 4（链 user=unknown，测试注释已标明）接受；5（listen= quirk）接受；6（RunOnce 分支未用变量 `const char *key = NULL;` + `(void)key;`）由协调员直接清理（删两行），`make gcc` 复验零警告 |
| M5-B 调试中修复的 4 个产品真 bug 接受 | `fr_is_interpreter` 漏末尾 `\| sh`（M4 自身夹具的 cron 行即为此形态，属真漏报）；`fr_line_has_user` 的 `USER=root` sudo 目标误判为行为者；IFEO 紧凑形式（无空格）未匹配；`forensics_name_distance(NULL,…)` 返回 7 而非 <0（测试期望已修正）。均在 M5-B 允许文件内，M4 各组自检未回归 |
| M5-C 运行事故（服务重启）已复核 | 变异 M-B3b 执行中服务重启，`/tmp` 被清空且删除当时仍挂在 `checks_win_b.c` 上（还原步骤未执行）。M5-C 精确恢复该行并验证与重启前快照 md5 完全一致，随后重建变异目录、6 个变异全部重跑。协调员独立复核：`checks_win_b.c` md5 `91c403a80a5089198401b24b9c6aabeb` 与 M5-C 汇报一致；`/tmp/m5b-mutations/` 6 份自测日志 `^FAIL` 行数与报告逐项一致（MB1=2、MB2=1、MB3=2、MB3b=1、MB4=3、MB5=2），全部转红；终验自检 0 FAIL。`/tmp` 证据是易失的，本报告与 M5-C 汇报为 durable 记录 |
| 计数口径 | M5-A 汇报后协调员复核分组总计 4424 PASS（M4 4355 +69：m1-templates +14、m3s_server +7、m3s_roles +14、m4_win_a +34）；M5-B 汇报后复核 4652 PASS（+228：m5_deep_forensics 201、m5_guesser_deep 27）；M5-C 汇报后终验复核 **5154 PASS**（+502：m5_win_b 500、m4_win_a +2）。`^PASS` 行 4206→4435→4937，差 217 = win/compat 汇总行（38+179）。M5-B 汇报的“4435 PASS”与 M5-C 汇报的“4937”均为 `^PASS` 行数，报告中已按分组口径换算 |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，终验）：-Wall -Wextra
  -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，终验）：**5154 PASS / 0 FAIL，SKIP 0**。
  分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 298/298 |
| m1_profile | 152/152 |
| m1_detect | 115/115 |
| m1_report | 68/68 |
| m1_fixtier | 122/122 |
| m1_cli | 84/84 |
| m2_forensics | 75/75 |
| m2_shared | 148/148 |
| m2_mint | 148/148 |
| m2_cp19 | 188/188 |
| m2_depth | 91/91 |
| m3_debian | 319/319 |
| m3s_server | 202/202 |
| m3s_roles | 307/307 |
| m4_forensics | 118/118 |
| m4_guesser | 64/64 |
| m4_win_a | 500/500 |
| m5_deep_forensics | 201/201 |
| m5_guesser_deep | 27/27 |
| m5_win_b | 500/500 |

  口径：M4 基线 4355；M5 增量 +799（m5_win_b +500、
  m5_deep_forensics +201、m5_guesser_deep +27、m4_win_a +36、
  m1_templates +14、m3s_server +7、m3s_roles +14）。`^PASS` 行 4937
  条，差 217 = win/compat 汇总行。v2 基线与 M1/M2/M3/M3S/M4 行为未回
  归；generic 回落行为不回归。
- ASan+UBSan（M5-B 一次性构建，`detect_leaks=0`，树内运行，M5-A+M5-B
  时点 4435 行口径）：**0 FAIL、零 ASan 错误、零 UBSan runtime 错误**；
  `detect_leaks=1` 时泄漏 **4074 字节 / 142 分配，与 M1–M3 评审基线完
  全一致**（M5-B 无新增泄漏；forensics 聚类与 Guesser 全流程在
  `detect_leaks=1` 下零泄漏）。M5-C 未改产品代码（仅测试 + 3 条模板
  override + 断言更新），故该 sanitizer 结论覆盖终态产品代码。附注：
  树外运行的 338 FAIL 为已知 CWD 伪影（M1 配置测试用相对路径加载
  profiles），非回归。
- §5.5 变异自证：M5-B 10 个变异（WMI 三元组 `&&`→`||`、fileless 去
  `-enc`、伪装阈值 ≤2→≤0、缺口计数 −1→−2、三联 `&&`→`||`、包日志排除
  阈值 3→999、timestomp 去第三方佐证、链 24h 窗取消、Guesser 跨证据加
  分阈值→99、Guesser 去 `mshta` 标记）**全部转红**（FAIL 4/7/2/3/11/
  5/10/3/6/1），还原后全绿，驱动与日志在 `/tmp/m5-mutations/`，说明文
  件 `tests/m5-deep-mutation-notes.md`（188 行）；M5-C 6 个变异（伪装
  阈值放宽、ACL 备份顺序颠倒、防火墙禁用条件放宽到 WARN、字面删除
  `if (!fail) continue;`、update 允许排队安装、apps 拼 UninstallString
  原串）**全部转红**（FAIL 2/1/2/1/3/2），驱动与日志在
  `/tmp/m5b-mutations/`。变异过程还抓出并修好了两个测试本身的弱点
  （M-B1 行为表下标指错、M-B2 断言命中函数内注释而非实际调用行）。
- 二进制冒烟（终验）：`list-checks --platform windows` 38 项，含 7 个
  批 B id；`show-config --profile cp-win11` 35 项启用、22 条 EV、4 条
  fix_tier_override（`source: cp-win11`）；`ccs-audit guesser --limit 1`
  正常输出、无崩溃。

## 已知限制 / M6 交接事项

- **全部 Windows 语义只用 fake 文本/解析器/假根验证**：Linux 宿主无法跑
  真实 `reg.exe`/`sc.exe`/`net.exe`/`Get-CimInstance`/
  `Get-NetFirewallRule`/`UsoClient`/COM 搜索/`icacls`/`winget`。需 M7
  真实 Windows 11/Server 镜像复核：PS 5.1 输出格式与字段名、非英文系
  统编码与执行策略、组 SID 枚举、DISM 功能名、`net localgroup` 本地化
  组名、注册表值类型、WinNT ADSI 强制改密、事件日志/tasklist/schtasks
  的真机分支、WMI `Format-List` 真实输出、IFEO/AppInit/Winlogon 的
  reg-query 真实格式与值类型、RecordID 缺口与 1102/104 的真实事件文本、
  Update COM 搜索耗时（待安装更新多时可能数分钟且无超时控制；若 M7 实
  测过慢，建议改为 `[windows.update] deep_scan` 门控）、防火墙逐规则
  三次 Filter 调用的耗时、服务验签逐个调用的耗时、ACL 备份
  `%TEMP%\ccs-acl-<n>.txt` 的多轮/多用户同名覆盖风险、Firefox
  `Extensions\Install` 的注册表布局（编号值 vs REG_MULTI_SZ 变体）未
  核实可能漏报、`windows.roles/features` 与服务名的子串启发式匹配边界、
  `win_b_service_is_masquerade` 只做精确名比对（近似名 `svch0st` 不触
  发，M7 复核是否需编辑距离判定）、UDP 端点失败时静默跳过（TCP 失败才
  报 `LISTEN_ERR`）。
- 测试环境 ctime 退化（utime 改不了 ctime，夹具 ctime 恒为“现在”）；聚
  类与 timestomp 的生产信号“ctime 与 mtime 双双落窗”只在纯函数单测里
  覆盖，未在端到端夹具里复现；真实 ctime 语义需真机复核。
- Linux 安装时间是 `/etc/machine-id` mtime 代理值，非真实安装事实。
- Guesser 每次运行重走全盘收集（timeline + cluster 等），比单条子命令慢；
  `--path` 可缩小范围。
- `win_forensics_files` 只扫顶层目录，深层嵌套不覆盖；`win_media_files`
  只按后缀清点文件，已安装游戏的清点现由 `win_installed_apps` 覆盖；
  `.iso` 计入违规后缀。
- `win_screen_lock` 与 `win_browser_policies` 的 HKCU 反映运行扫描的账
  户，CP 计分账户可能不同，需真机复核。
- 链 user=unknown 的已知限制：tasklist 的 `DOMAIN\user` 形式与路径派生
  裸用户名不匹配，`test_chains_win` 的 evil.exe 链 user 写 `unknown`
  （测试注释已标明）；真机上用户归一化规则待定。
- 全量 leak 检测的 4074 字节既有泄漏未修（不在本批范围）。
- **设计口径偏差（M3S 已发现，M5 收尾重申）**：Windows 注册表实测 20
  项共享（非设计 §1.2/§3.6 称的 41 项）；批 B 落地后 cp-win11 为 35 项，
  距设计 "58±5" 仍差约 23 项。M4/M5 按命名高价值检查推进；是否追加检查
  项以接近 58，请主控在 M5 收尾时根据覆盖率复核再定夺——北星是真实镜
  像对照，不是数字本身。另有 §3.7 末尾 4 项“升级而非新增”（win_hosts、
  win_autologon、win_defender_exclusions、win_name_resolution）未做，
  列为后续项。
- **M1–M3 独立审查快照（外部并行工作，非本批）**：快照
  `~/workspace/ccs-kit-v3-review/`（报告
  `docs/review-m1-m3-report.md`）共发现并修复 31 个 bug（P0×3、P1×17、
  P2×11），修复按报告 §6 文件清单逐 hunk 合入正式树的时间在 M7 协调员
  完工之后，正式树不可整树覆盖——本批未合入。其中 P0“fix_tier 默认表
  从未被加载”与本批 fix_tier 工作相关：M5 的逐 profile override 走
  M3-C 机制（已验证生效），不受该缺陷影响，记入后续项。
- M2 已知限制仍未解：§7.3 Q9 trio 的 "notify" 含义未解（M2 用
  preauth/authfail/authsucc；如真实键不同，只改模板值）；`fix_tier
  _defaults.conf` 未接入生产加载路径（M6 项）；`cfg_add_sourced` 纯
  last-write-wins 无层优先级（M6 项）；facts-cache 生产 release 调用点
  缺失（M6 项）。
- M6 入口：cosmocc 版本锁定、`cp-artifact` 目标（selftest 门禁 → APE
  build → schema validate → pack/bake → 回读/`--show-config` smoke →
  sha256/manifest）、schema validation 前置、`--show-config`、准备包、
  sha256/manifest、安全零参数标记（不得沿用 `pack --auto` 高危默认；新
  标记语义为 scan + checklist + forensics-first 提示 + 交互式修复入
  口）、Linux/Windows 直跑验收；必要时启动 musl/MinGW spike（先 spike，
  不阻塞 APE 主线；Windows 原生 `_WIN32` 执行体目前是 stub，做 PE
  fallback 须先完成引擎真身）。M6 还须接 M5 交接的 fix_tier 默认表、
  `cfg_add_sourced` 层优先级、facts-cache release 点三项。
- M7 真实练习镜像实测需要用户提供 CP19 TR2 Debian 12 训练镜像，尚未提供。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
