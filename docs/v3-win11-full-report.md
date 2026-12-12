# v3 cp-win11 全补报告（选项 D：35 → 58 项）+ `--bake-marker` 默认化

- 日期：2026-12-02（UTC）
- 范围：cp-win11 补到 58 项（用户 2026-12-02 16:38 EST 决定“都要”之其一）+ `make cp-artifact` 默认带 `--bake-marker`（其二）；M7 实测不在本次范围（见 §11）。
- 基线：终审树 5719 PASS / 0 FAIL（`docs/merge-review-m1-m3-report.md`）。
- 终态：**7411 PASS / 0 FAIL**，`make gcc` 零警告，`make cp-artifact` rc=0。
- 依据：`~/workspace/ccs-kit-v3-review/cp-win11-coverage-review.md`（缺口分解与工作量估算）、设计文档 §3.7 / §3.14 / §5.5（只读，未改动）。

## 1. 结论总览

- cp-win11 启用 **35 → 58 项**。注册表 Windows 合并表 **38 → 61 项**（共享 20 + Server 角色 3 + 批 A 8 + 批 B 7 + 全补 23）；win11 画像启用 58 项（61 − 3 角色项）；windows-server / cp-winsrv 仍为 **23 项**，未变。
- 58 = 35（原有，内含 4 项升级残差，均已闭合）+ 2（§3.7 新项）+ 19（v2 基线缺口：中低难度 11 + 高难度 8）+ 2（新立项，诚实标注“新增立项”）。
- `--bake-marker` 已进默认产物：`make cp-artifact` 默认写 `ccs-audit.cp` 安全分诊标记，隔离 smoke 断言 `bake_marker: present`，产物自包含、manifest 完好。
- 自检 **5719 → 7411 PASS（+1692），0 FAIL**。增量构成：新测试组 B 片 236 + C 片 368 + D 片 723 + F 片 186 = 1513，另加模板循环随注册表 38→61 项扩大（m4_win_a、m1-templates、m3s_server、m3s_roles）及 A 片升级残差测试 42。
- 第一轮验证出 123 FAIL，已全部修到 0 FAIL 再交付，无带病项（修复经过见 §8）。

## 2. 逐项表（58 项）

fix 状态栏为 **cp-win11 画像下的生效状态**（模板级 `fix_tier_override` 优先于档位表）：
`audit-only` = 模板 override 锁定，只审计不修复；`可修` = 缺省归属 base，cp-core 档下 fix_enabled=1（代码级确认键另行约束的见备注）。

### 2.1 原有 35 项（共享 20 + 批 A 8 + 批 B 7）

| id | 来源 | 难度 | cp-win11 fix 状态 | 备注 |
|---|---|---|---|---|
| win_password_policy | 共享 | base | 可修 | |
| win_account_lockout | 共享 | base | 可修 | |
| win_guest_admin_accounts | 共享 | base | 可修 | |
| win_dangerous_services | 共享 | base | 可修 | |
| win_firewall_profiles | 共享 | base | 可修 | |
| win_audit_policy | 共享 | base | 可修 | |
| win_uac | 共享 | base | 可修 | |
| win_smbv1_lanman | 共享 | base | 可修 | 与 smb_signing 无重叠（仅 SMBv1 + LmCompatibilityLevel） |
| win_rdp_nla | 共享 | base | 可修 | |
| win_auto_update | 共享 | base | 可修 | |
| win_schedtasks_persistence | 共享 | base | 可修 | |
| win_runkeys_persistence | 共享 | base | 可修 | |
| win_shares | 共享 | base | 可修 | |
| win_defender_status | 共享 | base | 可修 | 与 defender_hardening 的 6 维无重叠 |
| win_llmnr_netbios | 共享 | base | 可修 | 升级残差已闭合（见 §3） |
| win_defender_exclusions | 共享 | base | 可修 | 升级残差已闭合（见 §3） |
| win_hosts_hijack | 共享 | base | 可修 | 升级残差已闭合（见 §3） |
| win_autologin | 共享 | base | 可修 | 升级残差已闭合（见 §3） |
| win_account_baseline | 共享 | base | 可修 | |
| win_eventlog_cleared | 共享 | base | 可修 | |
| win_forensics_files | 批 A | base | audit-only | 模板 override（M4-A 先例） |
| win_media_files | 批 A | base | 可修 | |
| win_group_membership | 批 A | base | 可修 | |
| win_account_password_state | 批 A | base | 可修 | |
| win_required_services | 批 A | base | 可修 | |
| win_startup_folder | 批 A | base | 可修 | |
| win_screen_lock | 批 A | base | 可修 | |
| win_optional_features | 批 A | base | 可修 | |
| win_installed_apps | 批 B | deep | audit-only | 模板 override + 代码双开门 |
| win_service_baseline | 批 B | deep | audit-only | 模板 override + 代码双开门 |
| win_process_listeners | 批 B | mid | 可修 | |
| win_windows_update_scan | 批 B | mid | 可修 | |
| win_file_acl | 批 B | deep | audit-only | 模板 override + 代码双开门 |
| win_firewall_rules | 批 B | mid | 可修 | |
| win_browser_policies | 批 B | mid | 可修 | |

### 2.2 §3.7 新项 2 项（B 片，`checks_win_c.c`）

| id | 来源 | 难度 | cp-win11 fix 状态 | 备注 |
|---|---|---|---|---|
| win_scenario_baseline | §3.7 新项 | base | audit-only | 只读 7 键汇总，fix 恒返回 2，从不 FAIL |
| win_proxy_hosts_policy | §3.7 新项 | mid | 可修 | 只 FAIL 已确认的 proxy+hosts 联动；独立 hosts 行留给 win_hosts_hijack |

### 2.3 v2 基线中低难度 11 项（C 片，`checks_win_d.c`）

| id | 来源 | 难度 | cp-win11 fix 状态 | 备注 |
|---|---|---|---|---|
| wdigest | v2 基线 | base | 可修 | cp-core 判定见 §8.4（未改 audit-only） |
| anon_access | v2 基线 | base | 可修 | RestrictAnonymous=1、RestrictAnonymousSAM=1 |
| remote_registry | v2 基线 | base | 可修 | StartupType=4 |
| autoplay | v2 基线 | base | 可修 | NoDriveTypeAutoRun=255 |
| smartscreen | v2 基线 | base | 可修 | 启用=1、Shell 级别 Block |
| remote_assist | v2 基线 | base | 可修 | 两键均为 0 |
| ps_logging | v2 基线 | base | 可修 | 模块日志 + 脚本块日志均为 1 |
| print_hardening | v2 基线 | mid | 可修 | 驱动安装限制 + 非提升警告组合 |
| firewall_logging | v2 基线 | mid | 可修 | 丢包日志语义；EV log_dropped=1 时未开丢包日志即 FAIL（有意设计） |
| eventlog_retention | v2 基线 | mid | 可修 | 最小 32768 KB、保留 30 天 |
| interactive_logon | v2 基线 | base | 可修 | 法律提示 + 隐藏上次用户名 + 不禁用 Ctrl+Alt+Del |

### 2.4 v2 基线高难度 8 项（D 片，`checks_win_e.c`，全部 DEEP，§5.5）

| id | 来源 | 难度 | cp-win11 fix 状态 | 档位表归属 | 备注 |
|---|---|---|---|---|---|
| smb_signing | v2 基线 | deep | audit-only | base 缺省 | 须 `[windows.smb] require_signing` + `[core] destructive` 双开 |
| lsass_ppl | v2 基线 | deep | audit-only | full | 只写 RunAsPPL=2；绝不写 1（UEFI 锁不可逆）与 RunAsPPLBoot |
| vbs_credguard | v2 基线 | deep | audit-only | full | 只写 VBS=1 + LsaCfgFlags=2；绝不写 RequirePlatformSecurityFeatures |
| asr_rules | v2 基线 | deep | audit-only | full | 19 条规则，缺省期望集仅 3 条 Standard；非法 GUID 绝不写 |
| bitlocker_status | v2 基线 | deep | audit-only | 永久 audit-only | 无 fix 路径（fix 恒返回 2）；自动加密会锁死磁盘 |
| user_rights | v2 基线 | deep | audit-only | base 缺省 | secedit 导出→备份→改写→configure；回滚用备份 .inf |
| winrm_hardening | v2 基线 | deep | audit-only | base 缺省 | 只删 HTTP 监听器，HTTPS 不动 |
| defender_hardening | v2 基线 | deep | audit-only | base 缺省 | 6 维；Tamper Protection 最后写 |

统一判定语义（fail-closed）：未配置/缺失 → WARN（非 PASS、非 FAIL）；显式不安全值 → FAIL；显式安全值 → PASS。例外：`user_rights` 某权限不在 secedit 导出中 = 无人持有 → 该权限 PASS；`asr_rules` 期望规则缺席 → WARN。

### 2.5 新立 2 项（F 片，`checks_win_f.c`，**新增立项**）

| id | 来源 | 难度 | cp-win11 fix 状态 | 备注 |
|---|---|---|---|---|
| win_wmi_persistence | 新增立项 | deep | audit-only | WMI 三元组（EventFilter/EventConsumer/FilterToConsumerBinding） |
| win_ifeo_hijack | 新增立项 | mid | 可修 | IFEO Debugger + AppInit_DLLs；txn 备份，ONFAIL_ABORT |

## 3. 升级残差 4 项（A 片，`src/vendor/windows/checks.c` 内补残差，不新增 id）

复核结论逐项核实后闭合（设计文档 §3.7 的“4 项升级未做”表述已修正为“残差已闭合”，只改 `docs/` 下说明文字——实际是 `configs/profiles/win11.conf` 与本报告的注释文字，设计决策未动）：

| id | 残差内容 | 闭合方式 |
|---|---|---|
| win_hosts_hijack | 场景豁免清单缺失 | EV `allowed_hosts`（空 = 未声明，回落 `[windows.hosts]`） |
| win_autologin | 修复前无预删除记录动作 | 增加存在性记录动作（只记存在，不读凭据值）；诚实注明：注册表删除不在文件快照回滚覆盖内 |
| win_defender_exclusions | 逐条确认门缺失 | 每条排除项修复前须确认；缺省无确认时 fix 返回 2；allowlist 移入 EV |
| win_llmnr_netbios | 不读 NodeType 值；LLMNR 与 NetBIOS 各判一条 | 读 NodeType 值判定；同时 FAIL 时合并为一条 finding |

A 片自检新增 42 断言（`test_win11_upgrades_a`），独立全量自检 0 FAIL。另：`tests/selftest_winengine.c` 中过时的 llmnr 注释（“按 NetBT 接口逐条 FAIL”）已由协调员同步修正。

## 4. §3.7 新项 2 项（B 片）

- `win_scenario_baseline`：场景输入齐备性只读汇总（7 键：authorized_users / admins / required_services / required_software / required_shares / rdp_requirement / prohibited_items），从不 FAIL，fix 恒返回 2；模板级 audit-only。
- `win_proxy_hosts_policy`：WinHTTP/IE 代理 + hosts + DNS 联动审计。只在“代理指向异常且 hosts 含对应劫持行”时 FAIL；代理异常但无 hosts 联动时 WARN；代理异常且 DNS 同时异常时 WARN（企业代理 + 自定义 DNS 是合法组合）；独立 hosts 行留给 `win_hosts_hijack`，不重复判 FAIL。
- B 片自检 236 PASS / 0 FAIL（独立链接运行）。

## 5. v2 基线 19 项

### 5.1 中低难度 11 项（C 片）

8 base + 3 mid（print_hardening / firewall_logging / eventlog_retention），全部 fix_tier cp-core（缺省 base，cp-core 档下可修），模板 expected_values 已按 §2.3 填入（有精确期望的写值，无明确期望的留空 = 未声明，回落 `[windows.*]` 配置段 / 代码内置缺省）。自检 368 PASS / 0 FAIL（独立链接运行）。

### 5.2 高难度 8 项（D 片，§5.5 纪律）

- 8 项全部 DEEP：宽误报面（lsass 两处来源、vbs 固件维、asr 19 规则、user_rights 持有者基线）+ 大修复 blast radius（UEFI 锁、虚拟化重启、权限回收、磁盘加密）。
- 变异自证：8 个单点变异全部翻红（harness 68 断言基线全过；变异只改 /tmp 副本，树文件 md5 不变）。E-M6 第一版只禁一侧规范化未翻红，已修正为双侧禁用后翻红（教训已记入测试注释）。
- 7 项确认键（另需 `[core] destructive`）：`windows.smb/require_signing`、`windows.lsa/enable_ppl`、`windows.deviceguard/enable_credguard`、`windows.defender/enforce_asr_rules`、`windows.userrights/revoke_rights`、`windows.winrm/harden`、`windows.defender/harden_defender`；bitlocker 无确认键（无 fix 路径）。
- ASR 缺省期望集（Microsoft 部署指南 Standard 3 条）：`56a863a9-875e-4185-98a7-b882c64b5ce5`、`9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`、`e6db77e5-3df2-4cf1-b95a-636979351e5b`；状态语义 1=拦截 PASS、0=禁用 FAIL、2=审核/6=警告 WARN。
- 自检 361 个 CHECK 调用点，22 组；合入后全量自检 723 PASS / 0 FAIL（含模板/fix_tier/行为/干运行/源码锁各组）。
- **行为变化（须知）**：`src/main.c:705` 的 `k_scenario_verify_ids` 列表早已含 `"winrm_hardening"`，此前 `registry_find` 查不到该 id 而被静默跳过；本次注册后，修复后场景验证会真实检查 winrm_hardening，不再静默跳过。若场景中 WinRM 未加固，修复后验证会多报一项——这是预期行为变化。

## 6. 新立 2 项的选择理由（F 片，**新增立项**）

设计原先未点名这两项，须诚实标注为“新增立项”。从三个候选来源中选择，理由如下：

- **选中来源：取证 D1/D2 deep 检测的提升**。`win_wmi_persistence`（WMI 事件订阅持久化）与 `win_ifeo_hijack`（IFEO 调试器劫持 + AppInit 注入）直接对应取证 deep 面已有的 D1/D2 检测，有现成检测逻辑 + 201 断言的 deep 取证自检作证据，误报面已被取证侧验证过，是三个来源中证据最硬的一个。
- **否决来源一：拆分已合并的检查对**。把已合并的检查拆成两项只会虚增计数，不增加检测面，且会破坏既有检查的判定完整性。
- **否决来源二：从 §3.2.1 矩阵新立无现成检测的项**。无现成检测、无取证证据的新项需要从零建立判定语义与误报基线，风险高于提升已有检测。
- F 片自检 186 PASS / 0 FAIL（独立链接运行）；3 个变异变体全部翻红，锚点已锁定为回归测试。

## 7. `--bake-marker` 进默认 cp-artifact 产物（G 片）

- **变更**：Makefile `cp-artifact` 的 pack 调用默认带 `--bake-marker`（原为 opt-in）。`tool/release.sh` 无自己的 pack 调用（只调 `make cp-artifact`），无需改动。
- **含义与适用范围**：默认产物写 `ccs-audit.cp` 安全分诊标记（218 字节），即零参数运行只做安全分诊（scan + checklist + forensics-first 提示），绝不自动修复。bake 是按靶机定制的：标记只说明“这份产物以安全分诊为默认入口”，不改变 baked 的 profile/期望值/档位本身；`--bake-marker` 仍可显式关闭（opt-out 保留）。
- **验证**：smoke 新增 2 断言（show-config 输出含 `bake_marker: present`；artifact zip 内含 `ccs-audit.cp`），与无标记对照组正确区分；`make cp-artifact` rc=0，产物自包含（sha256 与 `unzip -p` 逐项一致）、隔离 smoke 选中正确 profile 且链完整、manifest 完好；M6 报告已写 addendum 段落说明行为变更。

## 8. 接线与协调员裁定

中央接线（协调员做，各片互不碰同一文件）：`src/core/registry.c`（4 表合并 + id 唯一守卫 + `registry_builtin_id_exists` + FIX_ORDER，见下）、Makefile（主 `SRC` 加 4 个新 `.c` 文件——各片接线清单未提及，首次构建即暴露为链接失败；另 `M1_TEST_SRC` 加 4 个新测试文件）、`tests/selftest.c`（4 组声明 + 调用）、`configs/profiles/win11.conf`（启用集 +23）、`configs/profiles/cp-win11.conf`（EV 68 条、override 14 条）、`src/core/check_difficulty.c`、`src/core/cp_categories.c`、`configs/fix_tier_defaults.conf`、形状守卫常量（38→61、35→58）与注释。

### 8.1 档位表裁定（D 片标签与合入态的差异）

- D 片把 `lsass_ppl` / `vbs_credguard` / `asr_rules` 标为 cp-aggressive，但合入态档位表为 base 0 / full 1。**维持合入态**：放宽到 cp-aggressive 会扩大修复可用面，属行为变更，不在本轮范围；cp-win11 画像的 audit-only override 已双锁，CP 接受档（cp-core）下三项均禁修。归属档（`fix_tier_check_tier` 返回“首次启用”档）为 full（3），见 §8.3。
- D 片其余 4 项（smb_signing / user_rights / winrm_hardening / defender_hardening）**不在档位表声明**，缺省归属 base、fix_enabled=1（cp-win11 画像的 audit-only 由模板 override 执行）。这是 D 片自检的设计意图（其 `test_fix_tier` 第 2 组断言 win11 底座下 5 项缺省可修），协调员初版误将 4 项写入档位表 base 0 / cp-aggressive 1，第一轮自检即暴露，已撤销。
- `bitlocker_status` / `win_wmi_persistence` 在档位表 base 档 fix_enabled=0，**永久 audit-only**（继承闭合，全档 0）。

### 8.2 FIX_ORDER 显式 placement

- `user_rights` 进账户组段、`lsass_ppl` / `vbs_credguard` / `asr_rules` / `defender_hardening` 进安全组段（显式序优先于 group 兜底）。`smb_signing` / `winrm_hardening`（network 组）与 `bitlocker_status`（system 组）留在 group 兜底——这是 D 片元数据测试 `wrm == smb`（同 network 组顺序号相同）成立的前提。
- C 片建议的 11 项进 security-policy 段**本次未做**：无测试断言其顺序，group 兜底已给出确定顺序；如需显式 placement，列为后续可选工作（见 §10）。

### 8.3 D 片自检的 4 处修正（测试从未执行过，与 D 片自有材料冲突）

D 片因并行纪律未跑 `make selftest`，其测试文件含 4 处与 D 片自有接线清单/报告/实现冲突的断言，协调员按“实现与报告为准、修正测试”处理：

1. `test_fix_tier` 第 2 组：`WIN_E_DECLARED` 在 win11 底座下的 tier 断言。原断言 `FIX_TIER_AUDIT_ONLY`（-2），实测 tier 为 full（3）——`fix_tier_check_tier` 返回的是该项“首次启用”的归属档位（base 0、full 1 → full），-2 只由显式 audit-only override 产生（第 1 组 cp-win11 下已断言通过）。已改为 `FIX_TIER_FULL`。
2. `test_fix_tier` 第 2 组 REST 循环：`bitlocker_status` 原断言 win11 下可修（enabled=1），与 D 片接线清单“bitlocker 永久 audit-only，fix_enabled=0”及报告、代码锁（fix 恒返回 2）冲突。已改为 bitlocker 单独断言 enabled=0、tier=base。
3. `test_verdict_bitlocker`：已加密 + 豁免原断言 PASS（0），与实现（豁免卷一律 WARN）及 D 片报告判定细节（“豁免卷=WARN”）冲突。已改为 WARN（2）。
4. `test_source_locks` 两处 needle：`secedit /configure` 命中函数头注释（1788 行）而非代码行（1823 行），改为 `secedit /configure /db $db`；`"?Address=%s+Transport=HTTP"` 带前引号，代码实为 `Listener?Address=…`（引号在 `winrm/config/` 之前），改为 `Listener?Address=%s+Transport=HTTP`。
5. 另修：`test_templates` EVS 循环断言 8 条 EV 均为空值声明——协调员初版把 `expected_block_rules` 写成 3 条 GUID 实值、`expected_maps` 写成 1，致 2 FAIL；已按 D 片设计改为空声明（回落代码内置缺省：3 条 Standard GUID / MAPS=1），并补 `expected_holders.SeDebugPrivilege` / `.SeImpersonatePrivilege` 两条空声明（带点 EV 键受 `profile_ev_val` 支持）。
6. 另修：`selftest_win11_e.c` 内两个未使用静态函数（`wfile`、`w11e_find_ci`）致 `make gcc` 2 警告，已删除（定义处外无任何引用）。

### 8.4 其余协调员裁定

- `wdigest` 维持 cp-core（C 片判定：可修；单项改 audit-only 无需改代码，如需收紧只需加模板 override）。
- F 片 `AppInit Load=0` 也判 FAIL（休眠风险）且 AppInit 无系统目录豁免、IFEO 修复只有 `[core] destructive` 单门（无专用确认键）：维持原样，记入 §10 限制。
- A 片 `win_defender_exclusions` 修复缺省无确认时返回 2：维持（必需的行为变更）。
- `win_scenario_baseline` 的 7 键 EV 与 `win_proxy_hosts_policy` 的 2 键 EV 在 cp-win11.conf 中均为空声明（回落 `[scenario]` / `[windows.*]` 同名键）。
- C 片 EV 全部按表写值（24 条，含 2 条空声明 `legal_notice_caption` / `legal_notice_text`），与 D 片“空声明回落缺省”的做法不同——各按各片自检设计，不强求统一。

## 9. 验证数字对照表

| 检查 | 合入前（5719 PASS 基线） | 全补后 | 结论 |
|---|---|---|---|
| `make clean && make gcc` | 零警告 | 零警告 | 通过 |
| `(umask 022) make selftest` | 5719 PASS / 0 FAIL | **7411 PASS / 0 FAIL** | 通过（+1692；m6_bake 组 1 个 APE 探针 SKIP，与基线一致，live 树与解包验证均出现，非本轮引入） |
| 注册表 Windows 合并表 | 38 项 | **61 项** | 自检断言 |
| win11 启用集 | 35 项 | **58 项** | 自检断言 |
| windows-server 启用集 | 23 项 | 23 项 | 未变，自检断言 |
| cp-win11 EV / override | 22 条 / 4 条 | **68 条 / 14 条** | 自检断言 |
| ASan+UBSan（detect_leaks=0） | 0 内存错误 | 0 内存错误，全程通过 | 通过 |
| ASan+UBSan（leaks=1） | 3767 字节 / 112 分配（由 interim tarball 快照实测，非合入报告数字） | **3831 字节 / 113 分配**，0 内存错误 | 增量 +64 字节 / +1 分配，来源唯一：新测试多调用一次既有 `win_a_scenario_list`（`sb_add` 路径，pre-existing helper）；新代码本身的 1 处测试侧泄漏（`win_e_expected_holders` 返回值未 free）已修复并复测确认消失 |
| `gcc -fanalyzer` | 19 告警（17 已知 + 2 M3S 测试代码） | **19 告警**，全部位于既有文件/行位（posix.c:278 ×7、selftest.c ×7、util.c ×2、selftest_m3s_roles.c ×2、detect.c ×1），新文件 0 告警 | 无新增 |
| `make cp-artifact` | rc=0，`dist/ccs-audit-cp-debian.com` 5,277,318B | **rc=0，`dist/ccs-audit-cp-debian.com` 5,920,132B**，sha256 `f0e0bf161b265571355abbe477ca5bf1cafa4b33de59d21adbb45fe7555c326b`，manifest 完好 | 通过 |
| cp-artifact 默认 marker | 无（opt-in） | **有**：`/zip/ccs-audit.cp`（218B，sha256 `8de7cb79dc1076f3044010d6ad2c9ca649de9bd0834eb34c054e40df840472ec`），smoke `bake_marker: present`，`selected_profile: cp-debian` | 通过 |
| 逐组自检（终态） | — | 主 519、linux2 232、linux3 495、win 38、compat 179、m1 59+95+119+122+166+345、m2 99+148+159+235+97、m3 349、m3s 225+353、m4 118+64+579、m5 201+27+500、m6 293、win11-c 236、win11-d 368、win11-e 723、win11-f 186，合计 7411，0 FAIL | 通过 |

第一轮验证（123 FAIL）的分布与修复：enabled-set 测试 3 组（m1_templates / m3s_roles / m3s_server 各 24）+ m4_win_a 26 + m5_win_b 2（windows-server 排除表未含全补 23 项；cp-win11 EV/override 计数未更新）；fix_tier 测试 12 + 前向 id 测试 3 + 更名 id 测试 1（档位表与测试设计对齐）；D 片自检 19（§8.3 的 6 项修正）。全部修到 0 FAIL 后复测三轮（`make gcc` + `make selftest`）均为 0 FAIL。

## 10. 剩余限制

- **全部 Windows 侧行为只在 Linux 上以 fake 文本 + 纯解析器验证**；真实 Windows 11 上的 scan/fix 回路须 M7 实测（见 §11）。
- **secedit 临时文件残余 TOCTOU 窗口**：`%TEMP%\ccs-secedit-<pid>.inf` 以 O_EXCL 占位，但 secedit 进程本身以普通路径打开该文件——占位与 secedit 启动之间存在残余窗口（代码注释已写明，M7 复核）。
- **输出格式假设**：`reg query` 行格式、Get-BitLockerVolume 结构化行、`Get-WSManInstance` 输出、Get-MpPreference 字段名均按当前 Windows 11 行为假设；格式漂移时解析器 fail-closed（丢弃未知行→WARN），不误判 PASS。
- **ASR/WinRM/Defender 通道假设**：ASR 规则写策略键即生效（需 gpupdate/重启视策略而定）；WinRM 监听器删除需 WinRM 服务运行；Defender 修 prefs 时 Tamper Protection 若开且为非托管设备，Set-MpPreference 会被拦截（Event 5013）——fix 脚本先写 prefs、Tamper 最后，但仍可能整批失败，此时 txn 回滚，须人工处理。
- **F 片遗留**：AppInit Load=0 也判 FAIL（休眠风险），AppInit 无系统目录豁免；IFEO 修复只有 `[core] destructive` 单门，无专用确认键。
- **C 片遗留**：`firewall_logging` 在 EV `log_dropped=1` 时，未开丢包日志即 FAIL（有意设计）；C 片 11 项未进 FIX_ORDER 显式表（group 兜底已给确定顺序，如需显式 placement 可后续补）。
- **D 片档位口径**：`lsass_ppl` / `vbs_credguard` / `asr_rules` 归属档为 full（非 D 片所标 cp-aggressive），放宽到 cp-aggressive 需另行定夺（见 §8.1）。
- **ASan 泄漏**：现存 3831 字节 / 113 分配全部为 pre-existing argv/字符串泄漏类（`v2_queue_chmod`、`prohib_collect`、`fix_permissions`、`win_a_scenario_list` 等），无一处来自新代码的生产路径；新增测试只多暴露 1 处既有 helper 调用。本轮不修既有泄漏（与审计合入态一致）。
- **fanalyzer**：19 告警全部为既有误报/既有问题（与合入态同类同位置），未修。
- **`test_custom` umask 0007 段错误**：pre-existing v2 缺陷（与本次改动无关），自检一律在 `umask 022` 下跑。
- **M6 遗留**：CWD fallback hard gate 仍为 warning-only（M6 已做未落地）；Q22 `Match` 块未实现；find-media 残余缺口；审计 P2-9 原文不可恢复；cosmocc 无上游官方 sha256。
- **Q9 “notify”含义未决**（M2 遗留），与本轮无关。
- **`src/main.c:705` 行为变化**：`winrm_hardening` 在修复后场景验证中由静默跳过变为真实检查（见 §5.2）。

## 11. M7 实测

仍阻塞，待镜像。
