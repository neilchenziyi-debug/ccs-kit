# v3-M3S 里程碑报告（2026-12-02）

基线：M3 收尾状态（`docs/v3-m3-report.md`；`make gcc` 零警告，selftest
3198 PASS / 0 FAIL，umask 022）。M3S 只做 Windows Server profile；不做
M4 及以后的 Windows 宽度批、bake-in、真实镜像实测。设计文档依据：§3.8、
§3.1.1、§3.1.2、§3.14、§5.5、§6 的 M3S 行。北星不变：写完 config → pack
→ 发送到靶机 → 运行 → 一键满分（取证题不算）；满分是目标不是承诺，唯一
可信证明是真实公开练习镜像实测 + answer key/writeup 对照 + penalty 0
（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| Windows Server 通用事实（M3S-A） | `src/core/facts.{c,h}`：新增 6 个 `windows.*` 事实键，进通用 facts/schema，求值器零改动。`windows.product_type`（reg ProductOptions）、`windows.build` / `windows.caption`（CurrentVersion）、`windows.installation_type`（Server Core / Desktop Experience）、`windows.roles` / `windows.features`（一次 PowerShell `Get-WindowsFeature` 编码调用，逗号串）。只在 `OS_WINDOWS` 时采集；非 Windows 宿主六键一律缺席；任一通道失败只缺失对应键，不编造。另新增 `facts_new_empty()` + `facts_put()` 注入接口供自检 |
| windows-server 底座 + cp-winsrv overlay（M3S-A） | `configs/profiles/windows-server.conf`（底座，`fix_tier=base`，启用集 = Windows 注册表全集 20 项 win_*，与 win11 逐项一致）；`configs/profiles/cp-winsrv.conf`（overlay，`fix_tier=cp-core`，不改启用集，新增 `record_roles` / `protect_roles` 场景提示）。继承链 windows-server → cp-winsrv，不继承 cp-win11 |
| 声明式 detect（M3S-A） | windows-server 两谓词均为 fact 原语（`os.name=Windows` + `windows.product_type=Server`），删除 M1 骨架的 ver 近似值（Server 2022 的 10.0.20348 不含 10.0.1 会漏检；版本串亦无法区分 Server 2025 与 Win11 24H2 的 26100）；product_type 缺失时不命中、回落 generic，不用版本串猜测。复用 M1 求值器，无 Server 专用回调/引擎特判 |
| win11 detect 重叠修复（协调员） | 真实 Server 2022 的 ver 亦为 10.0.20348（含 10.0.2），若无约束，win11 与 windows-server 同时命中、链长打平判歧义、回落 generic。win11.conf 增加 `detect.1.fact = windows.product_type` / `detect.1.expect = Client`；补自测 `test_win11_server_overlap`（结构断言 + 谓词级断言 + 三候选联合选中 cp-winsrv 且 win11 不参选；on_command 在 Linux 宿主上无法执行 ver，完整联合行为需 M7 真机复核） |
| Server 角色检查 3 项（M3S-B） | `src/vendor/windows/checks_server.{c,h}`（新建，约 37 KB）：win_server_role_baseline（Miscellaneous，base，audit-only，只读）、win_server_role_services（Insecure services，base，cp-core）、win_server_role_hardening（Malware，deep，audit-only，只读审计）。角色事实缺失时一律 F_UNSUPPORTED |
| 正向保护集成（M3S-B） | `src/vendor/windows/checks.c`：`win_dangerous_services` 扫描与 fix 各加一个豁免分支——某 deny-list 服务若是已安装角色的必需服务，且（角色在场景 `required_roles` 内，或角色已安装且场景无禁止声明），豁免 FAIL→INFO，fix 跳过排队。判定：`required_roles` 成员资格优先于 `prohibited_roles`（角色在跑、服务就必须活着；禁止声明应被理解为“不希望装这个角色”，而不是“杀掉正在跑的角色服务”）。其余语义未动 |
| 事实缓存（M3S-B） | `src/core/facts.{c,h}`：`facts_collect_cached()`（首次采集并缓存，后续返回同一指针）、`facts_cached_release()`、`facts_cached_inject()`（仅供测试/fake 注入）。3 项角色检查与豁免逻辑共用，一次扫描最多一次 `Get-WindowsFeature` 探测。生产释放调用点缺失（`main.c` 未动，短生命周期扫描进程无实际影响；长生命周期调用方须显式释放）——见已知限制 |
| 模板期望值（M3S-B） | `configs/profiles/cp-winsrv.conf`：`checks.win_server_role_baseline.expected_values.required_roles` / `prohibited_roles`（空，填空；空值时回落 `[scenario]`）、`checks.win_server_role_hardening.expected_values.allowed_iis_sites = Default Web Site` / `allowed_app_pools = DefaultAppPool`（逗号分隔，条目可含空格）。EV 优先于 `[scenario]` 同名键。`windows-server.conf` 启用集追加 3 个新 id，共 23 项；`win11.conf` 未动，仍为共享 20 项。`fix_tier_override`：baseline audit-only、services cp-core、hardening audit-only |
| 注册表与接线（M3S-B） | `src/core/registry.c`：Windows 合并表 23 项、唯一 id 守卫、FIX_ORDER（services 在 `win_dangerous_services` 之后，baseline 在系统余项组，hardening 在 `win_eventlog_cleared` 之后）。`src/core/check_difficulty.c`：仅 hardening 登记 DEEP，其余默认 BASE。`src/core/cp_categories.c`：baseline→Miscellaneous、services→Insecure services、hardening→Malware |
| 自检接线 | `Makefile`（M1_TEST_SRC 增 `tests/selftest_m3s_server.c`、`tests/selftest_m3s_roles.c`）、`tests/selftest.c` 接入。模板测试按需更新（见裁决表） |

## 3 项角色检查语义与 fix 姿态（M3S-B）

| id | 类别 / 难度 / 档位 | 语义 | fix 姿态 |
|---|---|---|---|
| `win_server_role_baseline` | Miscellaneous / base / audit-only | 读 `windows.roles` ∪ `windows.features` 事实列出已安装角色（FS-FileServer 的 FeatureType 是 "Role Service"，只出现在 features 里，故取并集）；与场景 `[scenario] required_roles` / `prohibited_roles` 比对；场景未声明时只 INFO/TIP，绝不误判 FAIL | 只读，fix 恒返回 2 |
| `win_server_role_services` | Insecure services / base / cp-core | 对每个已安装角色做必需服务正向验证：installed + enabled + running（三态由 `eng_service` IS_ENABLED/IS_ACTIVE 判定：0=真、1=假、-1=不可判定）；服务停用/未运行 → FAIL；不可判定 → WARN 不误判；多角色共用服务只验一次（DNS 同时是 DNS 角色与 AD DS 的必需服务） | 只排队 ENABLE/START，绝不排队 RESTART/STOP；fix 前用 `sc.exe query` 探测服务确实已安装（rc==0）才排队；无可排队时返回 2 |
| `win_server_role_hardening` | Malware / deep / audit-only | 角色链与服务器特有面审计，六个面：未授权 IIS 站点/应用池（仅 Web-Server 角色命中时）、服务二进制路径（`sc.exe qc` 解析，须在 System32/SysWOW64/Program Files 内）、WMI 事件订阅（PowerShell `__FilterToConsumerBinding`/`__EventConsumer`，可疑标记与既有 `checks.c` 同表）、角色事件日志缺口（`wevtutil.exe el`：DNS→"DNS Server"，AD DS→"Directory Service"）、角色关键文件 ACL（`icacls.exe`：DNS→`System32\dns`、AD DS→`NTDS`、Web-Server→`applicationHost.config`；仅 (F)/(M) 授予 Everyone / BUILTIN\Users / Authenticated Users 算过宽）、计划任务链。所有探测失败时 WARN，Linux 宿主上只出 WARN 不伪造 FAIL/PASS。误报面已写进 finding 文本：企业监控代理、合法管理工具（WMI/服务路径/ACL 面均提示人工复核） | 只读审计，fix 恒返回 2（§5.5 deep 纪律） |

角色→服务映射表（写死在代码数据表，公开知识，可测、可扩展；匹配大小写
不敏感、精确名、逗号边界——"DN" 不命中 "DNS"；未知角色返回 0/NULL，不
猜测；经 `win_server_role_services_for()` 暴露给自检）：

- DNS → `DNS`
- DHCP → `DHCPServer`
- Web-Server → `W3SVC`、`WAS`
- FS-FileServer → `LanmanServer`
- AD-Domain-Services → `NTDS`、`KDC`、`Netlogon`、`DNS`

## fix_tier 前向 id 核对（M3S-A）

`lsass_ppl`、`vbs_credguard`、`asr_rules` 在 Windows 注册表里**均无对应
检查**（20 项全为 `win_*` 前缀），前向声明原样保留（base 关、full 开，
档位归属不变）；`configs/fix_tier_defaults.conf` 未改动。核查依据：全表
20 项均为 `win_*` 前缀（`registry_builtin_id_exists` 三 id 均为 0），设计
文档 §1.2 所称 41 项含此三 id 为旧口径。新建检查实现是 M4/M5 的事，本批
未建。另：设计文档 §1.2/§3.6 的 Windows 41 项清单与注册表实测（20 项）
不符——M1 已在 win11.conf 注释中注明“以注册表实测为准”；后果见“已知
限制 / M4 交接事项”。

## 协调员裁决（M3S 期间）

| 裁决 | 内容 |
|---|---|
| win11 detect 重叠修复 | 见上。M3S-A 指出问题、建议 win11.conf 补 detect.1；协调员定夺实施（M3S 范围内的 detect 正确性问题），并补自测锁定。复核：`make gcc` 零警告，`make selftest` 0 FAIL，m3s_server 167→178 PASS；`show-config --profile cp-winsrv` 与 `--profile win11` 均正确选中 |
| 模板测试更新接受 | M3S-B 更新了 `tests/selftest_m1_templates.c` 与 `tests/selftest_m3s_server.c` 中的三处旧断言（M1 测试断言 cp-winsrv 无 expected_values、win11 与 windows-server 启用集都等于注册表 Windows 全集；M3S-A 测试断言 cp-winsrv `n_ev == 0`）。按任务要求（新检查必须注册并启用、cp-winsrv 必须填 EV、win11.conf 不动），没有任何设计能同时保持这些断言为绿；已按 M2 更新 M1 模板测试的先例做最小更新：win11=20 项共享、windows-server/cp-winsrv=23 项、cp-winsrv `n_ev == 4`（+ 3 个 `fix_tier_override`） |
| IIS 允许清单 bug 接受修复 | M3S-B 自查发现：允许清单原用 `csv_has`（逗号/空白分隔）匹配，"Default Web Site" 会被拆成三个 token，默认站点会在真机上被误判为未授权。已改为仅逗号分隔的精确匹配 `win_server_list_has()`（条目可含空格、大小写不敏感），并加 10 条回归断言锁定；另修 `win_server_parse_iis_names` 在 `names_out==NULL` 时返回 0 的计数 bug。两次修复后全量自检重新跑绿 |
| 事实缓存生产释放点缺失 | 接受为已知限制：`main.c` 不在 M3S-B 改动范围内；短生命周期扫描进程无实际影响；长生命周期调用方须显式释放。M6 加载接线时一并复核 |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，终验）：-Wall -Wextra
  -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，终验）：**3670 PASS / 0 FAIL，SKIP 0**。
  分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 269/269 |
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
| m3s_server | 187/187 |
| m3s_roles | 277/277 |

  口径：M3 基线 3198；M3S 增量 +472（m3s_server +187、m3s_roles +277、
  m1_templates +8）。其中 m3s_server 187 = M3S-A 167 + 协调员补的 overlap
  测试 11 + M3S-B 模板断言更新 9。另：`^PASS ` 行 3451 条，与分组求和之
  差 219 = win/compat 两组只打印汇总行（38+179）与 2 条格式交错行（同
  M2 报告的口径说明）；分组总计 3670 为准。v2 基线与 M1/M2/M3 行为未回
  归；generic 回落行为不回归。
- ASan+UBSan（M3S-B 副本构建，`/tmp/ccs-asan3`，`-O1
  -fsanitize=address,undefined`）：`detect_leaks=0` 下 selftest exit 0、
  0 FAIL、零 sanitizer 报错。默认开启 LSan 时 exit 1，唯一原因是 LSan
  检出 4074 字节 / 142 处泄漏——全部位于既有 Linux 代码路径
  （`checks_v1.c` fix_persistence_shell、`checks.c` fix_permissions、
  `config.c` cfg_get_list 等），零处栈帧涉及 checks_server.c /
  selftest_m3s_roles.c / facts.c；属既有泄漏存量（与 M2 的 4074/142 一
  致），非本批引入。另：ASan 构建（-O1）下有 3 条 `-Wformat-truncation`
  警告，均在既有文件（`util.c` str_fmt、`txn.c` logf_、`registry.c`
  findings_add 的运行时格式串），正常 `make gcc` 构建为零警告，本批未新增。
- 二进制冒烟（终验）：`list-checks --platform windows` 23 项，含 3 个
  新 id；`show-config --profile cp-winsrv`：23 项启用、4 条 EV、3 条
  override，tier 解析为 baseline audit-only/fix_enabled=0、services
  cp-core/1、hardening audit-only/0；`--profile win11` 有效启用 20 项
  win_*、0 个角色 id。

## 已知限制 / M4 交接事项

- **全部 Server 语义只用 fake 事实验证**：Linux 宿主上无法跑真实
  `Get-WindowsFeature` / `sc.exe` / PowerShell / `wevtutil` / `icacls`。
  需 M7 真实 Windows Server 镜像复核：角色事实的逗号格式与 FeatureType
  取值、服务三态在真实 `sc.exe` 下的判定、`sc.exe qc` 路径解析、WMI
  订阅的 PS 输出格式、事件日志名、icacls 授权格式。尤其 IIS 默认允许
  清单与角色事件日志名以真机为准。
- **Windows 注册表实为 20 项，设计文档所称 41 项为旧口径**：后果——
  设计文档 §3.7 的“41 + 14–18 ≈ 58±5”目标建立在错误基线上；按 M4 批
  A（8 项）+ M5 批 B（7 项）的命名清单，cp-win11 只能到 20+15=35 项，
  距 58±5 还差约 23 项。M4/M5 仍按设计文档的命名清单做高价值项；是否
  追加检查项以接近 58，需主控在 M5 收尾时根据覆盖率复核再定夺——满分
  北星看的是真实镜像对照，不是数字本身。
- `win_server_role_hardening` 的 deep 独立终审：变异自证已做（6 个解析
  器翻转用例 + audit-only fix==2 + Linux WARN-only），但按 §5.5 仍需
  独立终审人复核误报面（企业监控代理、合法管理工具）与 finding 措辞。
- 事实缓存生产释放点缺失（见裁决表）；`facts_collect` 每次调用都重新
  探测，不缓存——角色检查已共用缓存访问器；M4 的 Windows 检查亦应复用，
  不得每项各调一次。
- M2 遗留未决：§7.3 Q9 trio 的 "notify" 含义未解（用
  preauth/authfail/authsucc；如 CP19 真实键不同只改模板值）。
- `configs/fix_tier_defaults.conf` 目前未被生产加载路径读入（M6 事项）；
  `cfg_add_sourced` 纯后写获胜、无层优先级（潜在隐患，M6 事项）。
- 本机 exec 默认 umask 为 0007（非 022），umask 0007 下基线自检会在
  `test_custom` 段错误（前置缺陷，与本批无关）；所有验证均用显式
  `umask 022` 执行。
- M4 入口：Windows 宽度批 A（win_forensics_files、win_media_files、
  win_group_membership、win_account_password_state、win_required_services、
  win_startup_folder、win_screen_lock、win_optional_features）+
  forensics/guesser 核心（含时间聚类找埋点）；模板状态：cp-win11 尚无
  expected_values（M3S 只填了 cp-winsrv 的 4 条 EV），留给 M4/M5。
- M7 真实练习镜像实测需要用户提供 CP19 TR2 Debian 12 训练镜像，尚未提供。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
