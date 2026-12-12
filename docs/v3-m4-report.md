# v3-M4 里程碑报告（2026-12-02）

基线：M3S 收尾状态（`docs/v3-m3s-report.md`；`make gcc` 零警告，selftest
分组口径 3670 PASS / 0 FAIL，umask 022）。M4 只做 Windows 宽度批 A +
forensics/guesser 核心；不做 M5 及以后的 Windows 宽度批 B、bake-in、真实
镜像实测。设计文档依据：§3.7 批 A、§3.12、§3.13、§3.2.1、§5.5、§6 的
M4 行。北星不变：写完 config → pack → 发送到靶机 → 运行 → 一键满分
（取证题不算）；满分是目标不是承诺，唯一可信证明是真实公开练习镜像实测
+ answer key/writeup 对照 + penalty 0（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| Windows 宽度批 A 8 项（M4-A） | `src/vendor/windows/checks_win_a.{c,h}`（新建，约 72 KB）：win_forensics_files（Forensics Questions，base，audit-only，只读）、win_media_files（Policy violations: files，base，cp-core）、win_group_membership（User Policy，base，cp-core）、win_account_password_state（Password Policy，base，cp-core）、win_required_services（Insecure services，base，cp-core）、win_startup_folder（Malware，base，cp-core）、win_screen_lock（Login Policy，base，cp-core）、win_optional_features（Insecure services，base，cp-core）。全部 BASE，无 deep 项 |
| forensics Windows 适配（M4-B） | `src/core/forensics.{c,h}`：同一子命令面，`forensics_windows_available()` 分发；timeline（`C:/Users` 缺省根、owner 从路径取）、users（`C:/Users` + NTUSER.DAT mtime，真机回落 `net user`）、logs（Security/System.txt 解析或真机 `wevtutil`，含 RecordID 缺口计数）、startup（Run 键 + Startup 文件夹 + 计划任务 + 服务，复用既有 `win_*_persistence` 通道）、procs（tasklist CSV + netstat 按 PID join）、browser（复用既有 profile 解析）、find-media/search（同 Linux 语义）。除 decode 外全部只读；候选带时间/用户/路径或显式 `unknown` |
| 时间聚类找埋点（M4-B） | `timeline --cluster`：全盘 ctime/mtime 聚类，窗宽 3600 秒、最少 5 文件、ctime 权重 1.0 / mtime 0.5；以 mtime 分桶、ctime 同窗佐证；峰值须同时满足桶内 ≥5 文件与加权分 ≥ 其余桶加权分下中位数的 2 倍；安装时间取 machine-id mtime / Windows InstallDate，缺失写 `unknown`；误报排除两条（安装峰 ± 窗、更新/批量安装峰须包管理日志窗内 ≥3 行且多数文件在系统目录）；fix_tier audit-only，只输出清单 |
| Guesser 核心（M4-B） | `src/core/guesser.{c,h}`（新建），独立子命令 `ccs-audit guesser`：7 个 pattern（§3.13 的 6 个 + 新增 `planted_files_cluster`），静态表 + config 可覆写权重（`[guesser] <id>.weight`，钳制 0..2；`<id>.enabled=false` 停用）；置信度只用于排序，文本头与 JSON 均明示“不是正确答案概率”；不写答案文件、不改系统、不访问 scoring service；`--limit` 缺省 3 上限 20、`--pattern` 单项、`--json` 带 `"draft":true` |
| 自检接线 | `Makefile`（M1_TEST_SRC 增 `tests/selftest_m4_forensics.c`、`tests/selftest_m4_guesser.c`、`tests/selftest_m4_win_a.c`）、`tests/selftest.c` 接入。`src/main.c` 接入 `guesser` 子命令与 usage 文案 |
| 模板（M4-A） | `configs/profiles/win11.conf` 启用集 20→28 项；`configs/profiles/cp-win11.conf` 填 9 条 EV（`max_password_age_days=365`、`max_timeout_seconds=900` 有值；其余 7 条空值回落 `[scenario]`）+ `win_forensics_files` 的 `fix_tier_override=audit-only`；windows-server/cp-winsrv 未动（仍 23 项） |

## 8 项批 A 检查语义与 fix 姿态（M4-A）

| id | 类别 / 难度 | 语义 | fix 姿态 |
|---|---|---|---|
| `win_forensics_files` | Forensics Questions / base | PS 枚举桌面/文档/下载/公共桌面/C:\ 根目录的 README、*Forensics*、Scored Questions、Scoring Report、pcap/pcapng、evtx、b64/base64 文件与取证目录（一层）；pcap 单独 WARN 提醒备份；未找到只 WARN | audit-only，fix 恒返回 2，绝不改答案 |
| `win_media_files` | Policy violations: files / base | PS `-Recurse -Include` 按后缀清点用户目录/Desktop/Downloads/Music/Videos/Pictures/Public 的音视频/种子/镜像（默认 18 个后缀，`[windows.media] extensions` 可覆盖，仅接受字母数字后缀）；排除 `\Windows\`、`\Program Files*` 与场景白名单（EV `allowed_paths` 优先、`[windows.media] allowlist` 其次） | 默认隔离（quarantine），不直接删除；路径含 Forensics 的只报告、不隔离（取证优先） |
| `win_group_membership` | User Policy / base | 按 SID 枚举 Remote Desktop Users（S-1-5-32-555）、Backup Operators（551）、Power Users（547）成员（本地化无关；Administrators 仍归 `win_guest_admin_accounts`）；EV/`[scenario]` 基线比对，基线缺失只 INFO | 组员增删（`net localgroup … /delete`、`/add`）须 `[windows.groups] manage_membership` 与 `[core] destructive` 双开，否则返回 2 |
| `win_account_password_state` | Password Policy / base | `Get-LocalUser` 取 PasswordRequired/PasswordExpires/NeverExpires/密码年龄（天）+ 注册表 LimitBlankPasswordUse；空密码可登录迹象、未要求密码、永不过期、超龄（EV `max_password_age_days`=365）均 FAIL；明确提示无法验证真实强度 | 只做 `net user /passwordreq:yes`、取消永不过期、WinNT PasswordExpired 强制下次改密；绝不写入统一密码，批量改密留人工 |
| `win_required_services` | Insecure services / base | EV/`[scenario] required_services` 声明服务做 installed/enabled/running 正向验证，三态判定与 `win_server_role_services` 一致；未声明只 INFO | 只排队 ENABLE/START（`sc.exe query` 探活后），绝不 restart；无可排队返回 2 |
| `win_startup_folder` | Malware / base | 用户 + 公共 Startup folder 清点，补 Run keys 盲区；不在 `[windows.persistence] startup_allowlist` 内的条目一律 FAIL（可疑路径另标“可疑”） | 隔离（quarantine，可 undo）须 `[windows.persistence] quarantine_startup` 显式确认，默认不隔离 |
| `win_screen_lock` | Login Policy / base | 读 REG_SZ 三值（ScreenSaveActive/ScreenSaverIsSecure/ScreenSaveTimeOut，组策略值优先于 HKCU）+ 机器锁 InactivityTimeoutSecs（REG_DWORD）；显式关闭/超期 FAIL，缺失 WARN；超时上限 EV `max_timeout_seconds`=900 | 只修策略键（REG_SZ/DWORD 的 `reg.exe add`，只改错值/缺失值） |
| `win_optional_features` | Insecure services / base | `Get-WindowsOptionalFeature -Online` 枚举；默认禁用表（TelnetClient、TFTP、SMB1Protocol 家族、PowerShell v2）启用即 FAIL；场景 `prohibited_features` 启用 FAIL、`required_features` 未启用 FAIL；IIS/FTP 启用未声明时 WARN | 只做禁用（`dism.exe /Online /Disable-Feature /NoRestart`），须 `[windows.features] disable_features` 与 `[core] destructive` 双开；不自动启用必需功能 |

通用纪律：各 scan 首行即非 Windows 宿主诚实降级 F_UNSUPPORTED、各 fix
返回 2（Linux 本机 CLI 上 Windows 表本就不可达，与既有 Windows 检查一
致）；destructive 一律走 txn/确认/隔离；场景基线缺失一律 INFO/TIP 不误
判 FAIL（EV 优先、其次 `[scenario]`，`[scenario]` 键只按逗号切分以保留含
空格的名字）；PS 一律 `-NoProfile -NonInteractive -ExecutionPolicy
Bypass -EncodedCommand` 静态脚本，动态值经单引号转义，脚本首行置 UTF-8
输出编码；本批 8 项语义全部由 reg/sc/net/PS 直探决定，不消费
`windows.*` 事实键，故不调用 `facts_collect`（需要事实的检查仍须走
`facts_collect_cached()`）。

## Guesser pattern 库（M4-B）

| pattern | 输入 | 排序依据（权重） |
|---|---|---|
| `recent_modified_file` | timeline | 0.45·新近度 1/(1+age_h/24) + 0.25·用户目录 + 0.20·可疑扩展 + 0.10 |
| `planted_files_cluster` | timeline 聚类（仅非排除窗） | 0.4 + 0.3·偏离安装时间 min(1, 天数/30)（安装时间 unknown 时 0.5 中性）+ 0.3·集中度 min(1, 窗文件数/10) |
| `unauthorized_user` | users + scenario 授权集 | 0.30 + 0.25 不在授权集 + 0.25 UID 0 + 0.20 跨证据（timeline 有该用户 home 下条目） |
| `malicious_media` | find-media | 0.10 + 0.50 magic/扩展名不符 + 0.25 隐藏路径 + 0.15 >100MB + 0.10 可执行/压缩类型 |
| `backdoor_persistence` | startup + procs | 0.30 + 0.40 可疑命令标记 + 0.30 procs 跨证据（procs 有 listen= 时 +0.20） |
| `decoded_message` | decode | 条目置信度 − 0.05·(链步数−1)，下限 0.10；候选为解析出的 `plain=` |
| `browser_download` | browser + find-media | 0.35 高危扩展 + 0.30 文件仍存在（非文件系统路径时 0.15 中性）+ 0.20 有时间戳（unknown 时 0.15 中性） |

同候选去重取最高置信度、证据最多合 3 行；按置信度倒序、候选名升序决胜。

## 入口 fixture（M4-B，ground truth）

- Linux 决赛深度夹具：安装代理 `/etc/machine-id` mtime 2026-01-01；埋点
  峰 6 文件 mtime 2026-11-29 18:05–18:28（3 个共享 18:15:00）；安装峰
  5 文件 2026-01-01 02:05–02:40；更新峰 6 个 `/usr/lib` 文件
  2026-11-20 10:05–10:40 + dpkg.log 窗内 3 行；timestomp 文件 mtime
  2020-06-01；痕迹链同一对象 athorne（timeline home 文件 + auth.log
  登录痕迹 + cron 持久化）；反取证两类（audit log cleared 标记 + >30 天
  日志时间跳变；批量时间戳与 timestomp 为补充信号）；negative 对照
  alice（授权用户）、song.mp3（magic 与扩展名一致）、散布正常文件。
- Windows 独立假根夹具（`C/` 树：双账户、Run 键/计划任务/服务、tasklist
  +netstat 4444、Security 事件 4625×2/4624/4720/1102 + RecordID 缺口、
  Chrome History 含 malware.exe、埋点峰与更新峰）。
- 夹具注意：utime 改不了 ctime——未显式定时的夹具文件 mtime 都是“现
  在”，用散布（2026-10-01 起每 5 小时）避免“现在”时刻聚成假峰；批量
  时间戳三文件建时隔 1 秒（ctime 须相差 ≥1 秒注记才触发）；`wfile` 用
  fputs、内容不得含 `\0`。

## 协调员裁决（M4 期间）

| 裁决 | 内容 |
|---|---|
| 并行冲突处理 | M4-A 验证通过后，M4-B 进行中的改动落入共享树致 `make gcc` 失败（`src/main.c` usage() 字符串缺左引号；`tests/selftest_m4_guesser.c` 引用未定义的 `struct guesser_pattern`）。协调员核实后给 M4-B 发去提醒（修好再汇报）；M4-B 修复并全树复核通过。M4-C 待全树复核通过后再派 |
| 计数口径纠正 | M4-B 汇报的“3674 PASS”是 `^PASS` 行数，不是分组总计。协调员复核：分组求和 = **3891 PASS / 0 FAIL**（M4-A 时 3709 + M4-B 的 118+64），`^PASS` 行 3673 条，差 218 = win/compat 汇总行（38+179）+ 1 条格式交错行。已把正确口径写进 M4-C 任务书。M4-C 汇报的分组口径 4355 与行数 4138（差 217）亦按此口径复核一致 |
| M4-B 修复的 4 个产品真 bug 接受 | `forensics_install_time` use-after-free（`strtol` 的 `end` 指针指向 `buf` 内部，`free(buf)` 后才判 `*end`——glibc free 覆写该字节，Windows 安装时间恒返回 -1；改为先判后 free）；`forensics_run_procs_win` 空指针段错误（无监听端口的进程使 `lb.buf` 为 NULL）；Windows 路径 `C/` 盲点（`fr_win_user_from_relpath` 与 `fr_is_system_path` 只认 `C:/...`，不认假根剥离后余下的 `C/...`；新增共享 helper `fr_win_skip_drive`，三处统一使用）；`startup_list_dir` 不读文件内容（cron.d/periodic/init.d 只列文件名；改为按内容模式读行）。均在本批允许文件内，M2 startup 自检不受影响 |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，终验）：-Wall -Wextra
  -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，终验）：**4355 PASS / 0 FAIL，SKIP 0**。
  分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 284/284 |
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
| m3s_server | 195/195 |
| m3s_roles | 293/293 |
| m4_forensics | 118/118 |
| m4_guesser | 64/64 |
| m4_win_a | 464/464 |

  口径：M3S 基线 3670；M4 增量 +685（m4_win_a +464、m4_forensics
  +118、m4_guesser +64、m1_templates +15、m3s_server +8、m3s_roles
  +16）。`^PASS` 行 4138 条，差 217 = win/compat 汇总行。v2 基线与
  M1/M2/M3/M3S 行为未回归；generic 回落行为不回归。
- ASan+UBSan（M4-B 一次性构建，`detect_leaks=0`）：3674 行口径 0 FAIL、
  零 sanitizer 报错（分组口径 3891 时点）；`detect_leaks=1` 时 4074
  字节 / 142 处泄漏，完整栈回溯确认全部来自既有代码
  （`checks_v1.c`、`config.c`、`main.c` 的 `ccs_cli_load_config`），M4
  代码无一处；M4 两条孤立路径（forensics 聚类、Guesser 全流程）在
  `detect_leaks=1` 下均为 rc=0 零泄漏。附注：首次 ASan 运行从 `/tmp`
  起出现 307 FAIL，系 CWD 伪影（M1 测试依赖工作树布局）；改从树内运行
  后全绿。
- 二进制冒烟（终验）：`list-checks --platform windows` 31 项，含 8 个
  批 A id；`show-config --profile cp-win11` 28 项启用、9 条 EV；`ccs-audit
  guesser --limit 1` 正常输出、无崩溃、JSON 形态正确。

## 已知限制 / M5 交接事项

- **全部 Windows 语义只用 fake 文本/解析器/假根验证**：Linux 宿主无法跑
  真实 `reg.exe`/`sc.exe`/`net.exe`/`Get-LocalUser`/
  `Get-WindowsOptionalFeature`/DISM/`wevtutil`/`schtasks`/`tasklist`。
  需 M7 真实 Windows 11/Server 镜像复核：PS 5.1 输出格式与字段名、非英
  文系统编码与执行策略、组 SID 枚举、DISM 功能名、`net localgroup` 本地
  化组名、注册表值类型、WinNT ADSI 强制改密、事件日志/tasklist/schtasks
  的真机分支。
- 测试环境 ctime 退化（utime 改不了 ctime，夹具 ctime 恒为“现在”）；聚
  类算法已按此设计（mtime 分桶、ctime 同窗佐证），但生产环境“ctime 与
  mtime 双双落窗”的强信号形态只在纯函数单测里覆盖，未在端到端夹具里复现。
- Linux 安装时间是 `/etc/machine-id` mtime 代理值，非真实安装事实。
- Guesser 每次运行重走全盘收集（timeline + cluster 等），比单条子命令慢；
  `--path` 可缩小范围。
- `win_forensics_files` 只扫顶层目录（桌面/文档/下载/公共桌面/C:\ 根 +
  取证目录一层），深层嵌套不覆盖；`win_media_files` 只按后缀清点文件，
  已安装游戏的清点属 M5 `win_installed_apps`；`.iso` 计入违规后缀。
- `win_screen_lock` 的 HKCU 反映运行扫描的账户，CP 计分账户可能不同，需
  真机复核。
- 全量 leak 检测的 4074 字节既有泄漏未修（不在本批范围）。
- M5 入口：Windows 宽度批 B（win_installed_apps、win_service_baseline、
  win_process_listeners、win_windows_update_scan、win_file_acl、
  win_firewall_rules、win_browser_policies）+ 决赛深度取证扩展；模板状态：
  cp-win11 已填 9 条 EV；Windows 注册表 31 项，距设计文档 §3.7 的
  58±5 目标仍差约 20 项（批 B 7 项落地后 38 项）——是否追加检查项以接近
  58，需主控在 M5 收尾时根据覆盖率复核再定夺。
- M7 真实练习镜像实测需要用户提供 CP19 TR2 Debian 12 训练镜像，尚未提供。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
