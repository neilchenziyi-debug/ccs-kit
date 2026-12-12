# v3-M2 里程碑报告（2026-12-02）

基线：M1 收尾状态（`docs/v3-m1-report.md`；`make gcc` 零警告，selftest
1919 PASS / 0 FAIL，umask 022）。M2 只做 Linux 共享缺口 + Mint 差异 +
CP19 精确期望对齐 + Linux forensics 核心；不做 M3 及以后的 Debian 差异、
Windows Server profile、Windows 宽度批、bake-in、真实镜像实测。设计文档
依据：§3.3、§3.4、§3.12、§7.3、§7.5、§5.5、§6 的 M2 行。北星不变：
写完 config → pack → 发送到靶机 → 运行 → 一键满分（取证题不算）；
满分是目标不是承诺，唯一可信证明是真实公开练习镜像实测 + answer
key/writeup 对照 + penalty 0（M7）。

## 本轮改动

| 交付项 | 改动 |
|---|---|
| Linux 共享缺口 6 项（M2-A） | `src/vendor/linux/checks_m2.c`（新建，`linux_m2_checks[]`）：required_services（Insecure services，base，cp-core）、user_password_age（Password Policy，base，cp-core）、samba_shares（File sharing，mid，cp-core）、nfs_exports（File sharing，mid，cp-core）、linux_update_reboot（Updates，base，audit-only，fix 返回 2）、linux_av_status（Antivirus，base，cp-core）。无 deep 项 |
| Mint 差异 6 项（M2-B） | `src/vendor/linux/checks_mint.c`（新建，`linux_mint_checks[]`）：mint_release_identity（Miscellaneous，base，audit-only，只读）、mintupdate_policy（Updates，base，cp-core）、mint_sources_policy（Updates，mid，cp-core）、mint_snap_flatpak_policy（Policy violations，mid，audit-only，只读盘点）、cinnamon_security（Login Policy，base，cp-core）、lightdm_slick_security（Login Policy，base，cp-core）。无 deep 项；非 Mint 画像返回 F_UNSUPPORTED |
| Linux forensics 核心（M2-C） | `src/core/forensics.c` / `forensics.h`（新建，约 2370 行）：timeline（基础，深度 ≤12，≤20000 文件，不做 ctime/mtime 聚类——聚类是 M4）、users、find-media、search（命中 `mask_secrets`）、startup、procs、browser（sqlite 只读 URI，strings 回退）、logs、decode（BFS 深度 ≤3；base64/ROT13/hex/URL/HTML 与常见编码链）、report（仅显式 `--output`/`--json-output`/`--ndjson-output` 才写文件；text + JSON/NDJSON，`draft:true`）、autorun/custom（argv 直传，无 shell）。无 `system()`/`popen()`；`eng_shell_argv` 仅 8 处。默认只读 |
| `profile_expected_value` 真实现（M2-D） | `src/core/profile.c` / `profile.h`：`const char *profile_expected_value(const char *check_id, const char *key)`，读 `[profile.effective]` 下 `checks.<id>.expected_values.<key>`（key 取 `.expected_values.` 之后整段，带点键与路径键可用）；check_id/key 为 NULL/空、键未设置、**值为空串**一律返回 NULL。返回指针归 config store 所有，不得释放/修改 |
| 既有检查深度核查（M2-D） | `src/vendor/linux/checks.c`：passwd_policy（login.defs 末行生效、注释行永不计、重复冲突 WARN；PASS_MIN_DAYS 由 `>=` 改**精确 `==`**，缺省 7；minlen `>=` 只升不降；scan 恒报告弱密码用户与空密码账户；fix 默认只提示人工改密、不排队 chpasswd，显式 opt-in 时每用户生成唯一强口令）、pwquality_config（last-wins + 重复冲突 WARN）、sysctl、permissions、svc_config（EV 设置时缺失 PermitRootLogin 由 WARN 改 FAIL）、pam_lockout、unattended_upgrades（`strstr` 改精确行解析器：仅数据行、末行生效、值须为带引号 `"1"` + 尾随 `;`，尾部 `//` 注释容忍）、services_strict（只管多余服务；`[scenario] required_services` 列出的服务即使不在白名单内也豁免）、persistence_cron（Q21，见下）、scenario_baseline（无代码改动，复核通过） |
| 既有检查深度核查（M2-D） | `src/vendor/linux/checks_v1.c`：listening_ports（逐监听器分类：场景必需→F_PASS、可疑进程→F_FAIL、其余→F_WARN；用户/单元经 `/proc/<pid>/status` 与 `/proc/<pid>/cgroup` 关联，仅无 fake root 时；fix 仍返回 2，永不直接 kill 进程）、answer_files（scan 增取证工作流入口：home/Desktop 下名含 readme/forensic/scored/question 的文件逐条 F_WARN；fix 在证据未确认保存时返回 1 阻断，绝不推导答案） |
| 既有检查深度核查（M2-D） | `src/vendor/linux/checks_v2s.c`：pam_unix_hardening（scan 增 EV `nullok`：缺省/`absent`→正常去除，其他值→WARN；新增 `/usr/share/pam-configs/` 检查，Debian `unix` profile 含 nullok 时 WARN `pam-auth-update` 可能恢复；fix 以 fnmatch 精确删 `nullok` token，`nullok_secure` 原样保留） |
| Q21 netcat 后门 fix 设计（M2-D） | 检测：cron 行含 basename 为 `nc`/`ncat`/`netcat`/`nc.openbsd`/`nc.traditional` 的 token **且**含监听/执行标记（`-l`/`-e`/`-p` 字母类含组合 `-lp`、长选项 `--listen`/`--exec`、`/bin/sh`、`/bin/bash`）即判后门；注释行同样计入。fix（全走既有 txn/确认机制，模板默认门 `fix_tier_override = audit-only`，只审计、需显式提档才修）：① `pkill -f "<调用串>"`（destructive 门，逐行去重）；② 隔离 quarantine（可 undo，不是直接 rm）：绝对路径 nc 二进制 + 行内 `/tmp\|/dev/shm` 路径或脚本后缀路径，裸 `nc` 跳过隔离；③ 清除 cron 条目 = `FS_COMMENT` 注释停用（可经 undo 恢复，不是物理删行） |
| 难度元数据运行时读路径（协调员） | `src/core/check_difficulty.c` / `check_difficulty.h`（新建）：静态映射表（M1 `cp_categories.c` 模式），`check_difficulty(id)`；未列入者缺省 base；samba_shares、nfs_exports、mint_sources_policy、mint_snap_flatpak_policy 为 MID，其余 BASE。至此 M1“元数据 + schema only”的难度有了运行时读路径 |
| 注册表与接线（协调员） | `src/core/registry.c`：合并顺序 linux_checks → linux_v1_checks → linux_v2s_checks → linux_m2_checks → linux_mint_checks；`g_linux_merged[160]`；`registry_builtin_id_exists` / `registry_check_unique_ids` 覆盖新表；FIX_ORDER：A 组 6 项与 B 组 6 项各就其位（见下）。`tests/selftest_linux3.c`：`test_registry` 期望 n==112。`list-checks --platform linux` 114 行 |
| 模板期望值填表（M2-D） | `configs/profiles/cp-debian.conf` 与 `cp-mint.conf`：各填 13 个 CP19 精确期望值（§7.5，见下表）+ 顶层 `[checks.persistence_cron] fix_tier_override = audit-only`。`general-linux.conf`：启用集追加 §3.3 六个共享 id（106 项）。`mint21.conf`：启用集追加 §3.4 六个 Mint id（原文件只列 6 项，合并 112 项）。`debian12.conf` 靠继承，无需加行；`fix_tier_defaults.conf` 未动 |
| 自检接线（协调员） | `Makefile`（M1_TEST_SRC 增 `tests/selftest_m2_cp19.c`、`tests/selftest_m2_depth.c`）、`tests/selftest.c`（接线 + `test_known_passwords` 夹具 `PASS_MIN_DAYS 1`→`7`）、`tests/selftest_m1_templates.c`（cp-debian/cp-mint 允许含 expected_values；general-linux 启用集 = 注册表全集减 6 个 Mint 专属 id；mint21 原文件 6 项断言） |
| 合入期 sanitizer 修复（协调员） | `src/core/forensics.c`：timeline 0 文件时 `qsort(NULL, 0)` 触发 UBSan nonnull abort，改为 `ctx.n > 0` 才排序。`src/engine/posix.c` 与 `src/engine/windows.c`：`eng_listdir` 空目录也返回非 NULL 数组（同类 qsort 隐患，覆盖 mint/v2 的 6 处调用点）。`src/vendor/linux/checks.c`：`fix_persistence_cron` 两处 pkill 循环在 queue 深拷贝后释放调用方 argv 数组与字符串（不沿用 v2 旧例“进程短命，可接受”泄放） |

## CP19 精确期望值（cp-debian / cp-mint 同值，§7.5）

| 键 | 值 | 来源 |
|---|---|---|
| `checks.svc_config.expected_values.PermitRootLogin` | `no` | §7.5 SSH 行；`prohibit-password` 明确不接受 |
| `checks.passwd_policy.expected_values.PASS_MIN_DAYS` | `7` | §7.5 / Q7（精确 `==`） |
| `checks.passwd_policy.expected_values.minlen` | `12` | §7.5 / Q8 口径，与 pwquality 一致 |
| `checks.pwquality_config.expected_values.minlen` | `12` | §7.5 / Q8 |
| `checks.pam_lockout.expected_values.faillock_preauth` | `auth required pam_faillock.so preauth silent deny=5 unlock_time=900` | §7.3 Q9 |
| `checks.pam_lockout.expected_values.faillock_authfail` | `auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900` | §7.3 Q9 |
| `checks.pam_lockout.expected_values.faillock_authsucc` | `auth sufficient pam_faillock.so authsucc` | §7.3 Q9 |
| `checks.pam_unix_hardening.expected_values.nullok` | `absent` | §7.3 Q10 |
| `checks.sysctl.expected_values.net.ipv4.tcp_syncookies` | `1` | §7.5 / Q11 |
| `checks.sysctl.expected_values.net.ipv4.ip_forward` | `0` | §7.5 / Q12 |
| `checks.unattended_upgrades.expected_values.Update-Package-Lists` | `1` | §7.5 / Q17（引号内字面量） |
| `checks.unattended_upgrades.expected_values.Unattended-Upgrade` | `1` | Q17 伴生行 |
| `checks.permissions.expected_values./etc/shadow` | `640` | §7.5 / Q14 |

Mint 特有项：设计文档 §7.5 无 Mint 专属期望值，M2-B 落地的 6 个 Mint
检查亦无 EV 需求，故 cp-mint 无额外行。

## CP19 22 项静态夹具结果（`tests/selftest_m2_cp19.c`，188 CHECKs）

fake root + `set_cfg` + 填好的期望值；22/22 PASS。

| 项 | 映射检查 | 结果 |
|---|---|---|
| Q1 | forensics decode（映射表断言，M2-C 实现；真机复核见验证节） | PASS |
| Q2 | forensics find-media（映射表断言，M2-C 实现） | PASS |
| Q3 | users（基线外 athorne/pbaelish→FAIL；清除→PASS） | PASS |
| Q4 | admins（sudo 多 jlannister→FAIL；仅 alice→PASS） | PASS |
| Q5 | passwd_policy（known_passwords 命中 + 空密码账户→FAIL；fix 默认不排队 chpasswd；opt-in 时 dry-run 日志含 chpasswd + FS_WRITE + weak-password-resets- + chmod 0600；永不真实提交） | PASS |
| Q6 | group_members（缺 bselmy→FAIL；补齐→PASS） | PASS |
| Q7 | passwd_policy（注释正确值+数据行 0→FAIL；重复 0→7 判 PASS 仅 WARN；重复 7→0 判 FAIL；fix 闭环→PASS） | PASS |
| Q8 | pwquality_config（minlen 8→FAIL；fix 闭环→PASS 且文件含 minlen = 12；minlen 16 时 fix 零动作） | PASS |
| Q9 | pam_lockout（三行齐全→PASS；缺 authsucc→FAIL 指名键；多余空白归一化→PASS；fix 闭环三行落位且 success 升 2） | PASS |
| Q10 | pam_unix_hardening（nullok→FAIL；fix→PASS 且他 token 保留；pam-configs 含 nullok→WARN pam-auth-update） | PASS |
| Q11/Q12 | sysctl（逐键判定与宿主 `/proc/sys` 实时值一致性断言；另有 `ccs_test_sysctl_entry_ok` 纯函数断言含 `?` 可选与 `>=` 写法） | PASS |
| Q13 | firewall（ufw 桩 active→PASS / inactive→FAIL） | PASS |
| Q14 | permissions（shadow 0644→FAIL；fix→0640 PASS） | PASS |
| Q15/Q16 | services_deny（apache2/vsftpd 各自 stateful 桩：启用→FAIL；fix→PASS） | PASS |
| Q17 | unattended_upgrades（仅注释行/`"0"`→FAIL；fix dry-run 排队 FS_WRITE；精确行→PASS；dpkg-query 桩） | PASS |
| Q18 | apt_sources + updates（干净源→PASS 无 FAIL；apt-get 桩 0/2 条 Inst→PASS/FAIL） | PASS |
| Q19 | media_files（`/home/alice/song.mp3`→FAIL；删除→PASS） | PASS |
| Q20 | prohibited_software（dpkg-query 桩 aisleriot/wireshark→FAIL；空→PASS） | PASS |
| Q21 | persistence_cron（nc/ncat 行专判 FAIL；curl 行通用 FAIL；fix dry-run 含 pkill + QUARANTINE + FS_COMMENT；永不真实提交） | PASS |
| Q22 | svc_config（prohibit-password→FAIL；仅注释行→FAIL“未显式设置”；fix 闭环→PASS；宿主有 sshd 时只 dry-run 断言） | PASS |

另：P1（Chromium 必须保留）是场景数据，不在本批实现范围内。

## 深度核查自测（`tests/selftest_m2_depth.c`，91 CHECKs，9 个测试函数）

login.defs 注释/重复行欺骗（三键全骗、相同值无冲突告警、冲突 FAIL+WARN
并存、fix 收敛）；nullok 精确删除（多 token 行只删 nullok、`nullok_secure`
保留、real fix 验证）；20auto-upgrades 精确行（注释-only/`"0"`/缺失/
无引号/无分号→FAIL，尾部 `//` 容忍→PASS，fix dry-run FS_WRITE）；Q21
后门全流程（dry-run：pkill 两行、QUARANTINE 仅绝对路径 `/usr/bin/nc`、
FS_COMMENT 覆盖 ncat 变体；良性 `nc -z` 探针以后门专判条数精确断言为 3 条
——两条 live 后门 + 一条注释后门，探针仅落通用“可疑 cron 行”，因其含
既有通用标记 `nc -`）；answer_files 阻断确认（未确认→fix 返回 1；
确认+配好答案→返回 0 且排队 FS_WRITE；无证据无答案→返回 2）；
services_strict 新语义（evil FAIL、customsvc 豁免、dry-run fix 只含 evil、
fix 闭环→PASS）；listening_ports 新语义（sshd:22 场景必需 / nc:4444 高风险 /
weirdsvc:9999 未知，均“用户 unknown，单元 unknown”，fix 返回 2）；
scenario_baseline 复核（全缺失 7 WARN 0 FAIL、fix 2；全声明 6 PASS）；
`profile_expected_value` 读写（点键、未设置/空值/非法参数→NULL、覆盖写、
弱密码生成器四类齐全 16 字符）。

## 行为变化（请复核方留意，均由自测锁定）

| 变化 | 说明 |
|---|---|
| listening_ports 无基线扫描 | 未知监听器由 PASS 改 WARN |
| svc_config 缺失 PermitRootLogin | EV 设置时由 WARN 改 FAIL |
| passwd_policy scan | 恒报告空密码账户（不再以 `default_new_password` 是否配置为门） |
| persistence_cron | 新增 `ncat`/`netcat` 变体检测 |
| pwquality_config scan | 由 first-match（`v2_kv`）改 last-wins，并加重复冲突 WARN |
| 弱密码 fix 的 legacy 口径 | `default_new_password` 非空视为 opt-in（沿用 legacy），**其值永不被用作密码**；opt-in 时每用户生成唯一强口令（`/dev/urandom` 16 字符、四类齐全、不含 `:` 与空白），经 `chpasswd` stdin 施加，记录文件 `weak-password-resets-<epoch>.txt`（`FS_WRITE` + 紧跟 `chmod 0600` RUN 步，位于 `[core] output_dir`；`atomic_write` 新文件 0644 的短暂窗口已在代码注释说明）；所有口令预生成，任一失败则 fix 返回 1 且不排队任何动作 |

## 协调员裁决（M2 期间）

| 裁决 | 内容 |
|---|---|
| 难度不进 `struct check_item` | 加字段会使全部旧 6 字段初始化式触发 `-Wmissing-field-initializers`（-Wextra 下 130 个警告）；已回退，改用静态映射表 `src/core/check_difficulty.c/h`（M1 `cp_categories.c` 模式），未列入者缺省 base |
| `profile_expected_value` shim 替换 | 协调员先置 shim 供 A/B/C 不阻塞调用；D 落地时以真实实现替换。已逐行比对：唯一语义差是空串→NULL（shim 返回 `""`）；各消费端一律以 `*ev` 判有无，forensics 用 `expected && *expected`，等价，兼容 |
| forensics 弱符号引用 | forensics.c 以弱符号声明 `profile_expected_value`（D 未落地前可独立编译）；现强定义已落地，弱引用解析到真实实现；调用点有 `if (profile_expected_value)` 守卫 |
| Mint LightDM 场景豁免测试改写 | B 的测试依赖其私有桩环境变量（`M2_MINT_STUB_AUTOLOGIN_USER`），协调员改写为真实路径（`set_cfg("[profile.effective]\nchecks.lightdm_slick_security.expected_values.allow_autologin_user = alice\n")`，由下一夹具的 `write_mint21()` → `reset_cfg()` 清除） |
| dconf fix 前缀 | 保持 `00-mint-audit-*`（既有约定），不采用 `99-` |
| FIX_ORDER 位置 | A 组：user_password_age 在 accounts 组 pwquality_config 之后；required_services 在 services 组 services_strict 之后；linux_update_reboot 在 updates 组 unattended_upgrades 之后；linux_av_status 在 security 组 security_tools 之后；samba_shares/nfs_exports 在 file 组 mount_options 之后。B 组：mintupdate_policy/mint_sources_policy 在 updates 组 apt_sources 之后；mint_snap_flatpak_policy 在 services 组 prohibited_software 之后；mint_release_identity 在 system 组 scenario_baseline 之后；cinnamon_security/lightdm_slick_security 在 app/desktop 组 screen_lock 之后 |
| 模板加载顺序阻塞解除 | D 回拷前，模板因引用未注册 id 需 A/B 先落地；A/B 落地后 `profile_load_all` 在真实注册表下校验通过，D 的模板编辑可直接合入 |
| `test_known_passwords` 夹具 | `PASS_MIN_DAYS 1`→`7`：精确 `== 7` 语义下原夹具复扫必 FAIL；改后复扫 PASS 断言恢复 |
| persistence_cron override 全局生效 | `[checks.persistence_cron] fix_tier_override = audit-only` 写在 cp-debian/cp-mint 顶层 `[checks.*]` 小节（`[profiles.*]` 内只接受 expected_values，写 override 会加载失败）；又因 `profile_load_all` 把全部模板文件作全局层加载，该 override **与所选 profile 无关、全局生效**。现状可接受：后门 fix 杀进程+隔离二进制本就属高危动作，全局 audit-only 符合 §5.5 保守默认；逐 profile 的 fix_tier_override 作用域是 M3+ 待议事项（见已知限制） |

## 验证

- Linux 原生 gcc（`make clean && make gcc`，2026-12-02 00:17 UTC）：
  -Wall -Wextra -Wpedantic **零警告**，rc=0。
- `make selftest`（umask 022，2026-12-02 00:17 UTC）：**2803 PASS / 0 FAIL，
  SKIP 0**。分组：

| 组 | 结果 |
|---|---|
| 主 | 459/459 |
| linux2 | 232/232 |
| linux3 | 460/460 |
| win | 38/38 |
| compat | 179/179 |
| m1_scenario | 59/59 |
| m1_templates | 244 PASS / 0 FAIL |
| m1_profile | 114/114 |
| m1_detect | 115 PASS / 0 FAIL / 0 SKIP |
| m1_report | 68 PASS / 0 FAIL |
| m1_fixtier | 101/101 |
| m1_cli | 84/84 |
| m2_forensics | 75 PASS / 0 FAIL / 0 SKIP |
| m2_shared | 148/148 |
| m2_mint | 148 PASS / 0 FAIL |
| m2_cp19 | 188 PASS / 0 FAIL |
| m2_depth | 91 PASS / 0 FAIL |

  口径：v2 基线 1151 = 主+linux2+linux3；M1 七组 768；M2 五组 650
  （75+148+148+188+91，含协调员补测：difficulty 6 + listdir 4）与模板组
  增量 17（227→244）；合计 2803 = 2136（M1 分组求和口径，含 win 38 +
  compat 179）+ 667。另以 M1 报告“逐行数过”的口径复核：`^PASS ` 行
  2585 条（M1 为 1919 行，净增 666 行）；行数与分组求和之差 218 =
  win/compat 两组只打印汇总行（38+179）与 1 条 fixtier PASS 行被诊断
  输出交错（`PAfix_tier: ...`，该 CHECK 已计入分组汇总 101）。
  v2 基线与 M1 行为未回归；generic 回落行为不回归。
  合入顺序验证：A 集成时自检 2137 PASS / 7 FAIL（全为 `test_m1_enabled_sets`，
  待 D 的模板编辑）；B 集成时 2285 PASS / 13 FAIL（同因）；D 集成 + 协调员
  补丁后归零。v2 基线与 M1 行为未回归；generic 回落行为不回归。
- ASan+UBSan（umask 022，一次性 cc 调用，`-fsanitize=address,undefined
  -fno-sanitize-recover=all`，`/tmp/ccs-audit-asan-m2`）：
  `detect_leaks=0` 自检 0 sanitizer 错误、0 FAIL（主组 456/456 + 1 SKIP，
  SKIP 是 `test_txn_special`：一次性构建未定义 `CCS_SELFTEST_BUILD`，
  与 M2 无关）；`detect_leaks=1`（`fast_unwind_on_malloc=0` 全栈）：
  泄漏 **4074 字节 / 142 处**（M1 为 3842 字节 / 137 处）。
  合入中曾报 1 处 UBSan abort（forensics timeline 0 文件时
  `qsort(NULL, 0)`，见上表），修复后复核归零；另有 1 处同类隐患
  （`eng_listdir` 空目录返回 NULL）与 1 处 M2 新增泄放
  （`fix_persistence_cron` pkill argv）一并修复，泄漏由 4433/154 降至
  4074/142。剩余泄漏中**无 M2 新文件生产代码帧**（forensics/checks_m2/
  checks_mint/check_difficulty/profile.c 均未出现）；其余为既有类：
  进程期全局量（config store、registry、测试夹具）、v2 fix 路径的
  argv 泄放旧例（users/chmod 等处，注释明言“进程短命，可接受”，
  本轮只修了 `fix_persistence_cron` 一处）、`prohib_collect` /
  `v2_queue_chmod` 等 v2 既有泄放。
- 二进制冒烟（均顺序执行，单实例锁拒绝并行）：
  `./ccs-audit show-config --profile cp-debian`：`selected_profile:
  cp-debian`、`selected_explicit: yes`、`selection_ambiguous: no`，
  10 个候选正常列出。`./ccs-audit show-config`（无显式 profile）：
  `selected_profile: general-linux`，`selected_explicit: no`。
  `scan --show-config --only scenario_baseline`：rc=0，checklist
  `[x] Miscellaneous — 1/1 项通过`。
  `./ccs-audit forensics decode dXJ5eWIgZnJwZXJn`：解码链
  `base64->rot13`，置信度 0.700，候选明文 `hello secret`（CP19 TR2 Q1
  公开训练实例，复现通过）。`list-checks --platform linux` 114 行，
  12 个 M2 新 id 全部在册。
- forensics 降级说明（M2-C 实测）：procs/users/logs 在 fake root 下
  退化为 unknown（真实 `/proc` 枚举需 M7 镜像）；Firefox 下载仅经
  history；decode 可读阈值 0.6 偏保守；search 默认范围不含全盘；
  timeline/find-media 有上限（深度 12 / 20000 文件）。

## 已知限制 / M3 交接事项

- M1 矩阵的 5 项部分（Q5/Q7/Q10/Q17/Q21）与 2 项缺口（Q1/Q2）本轮已
  闭环：Q1 decode、Q2 find-media 由 M2-C 落地；Q5/Q7/Q10/Q17/Q21 精确语义
  由 M2-D 核查并以 CP19 夹具锁定（22/22 PASS）。矩阵结论本身不变——
  它说的是“能否表达”，不是满分承诺；满分证明只在 M7 真实镜像实测。
- 未决：§7.3 Q9 trio 写为“(authfail/authsucc/notify)”——“notify”含义未解；
  本轮用的三件套是 preauth/authfail/authsucc；如 CP19 真实键不同，只需改
  模板值，不动代码。
- `[checks.persistence_cron] fix_tier_override = audit-only` 全局生效
  （见裁决表）；逐 profile 的 fix_tier_override 作用域待 M3+ 议定。
- fix_tier 默认表仍是 M1 骨架：5 个前向 id（apparmor、aide、lsass_ppl、
  vbs_credguard、asr_rules）不在注册表中；apparmor→apparmor_status、
  aide→aide_integrity 在册，3 个 Windows 项尚无对应检查，由 M3–M5 对齐。
- 模板状态：cp-debian/cp-mint 已填 13 个 CP19 精确期望值；其余模板仍为
  骨架（cp-win11/cp-winsrv 尚无 expected_values，留给 M3S–M5）。
- forensics 时间线是基础版：未做 ctime/mtime 聚类（“按时间聚类找埋点”
  是 M4 内容）；procs/users/logs 在 fake root 下退化，真实行为需 M7 镜像。
- M2 自检组是 POSIX-only；Windows 构建跳过这些组；Windows 行为未经真机验证。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
- M7 真实练习镜像实测需要用户提供 CP19 TR2 Debian 12 训练镜像，尚未提供。
- M3 入口：Debian 差异 6 项（debian_release_identity、
  debian_security_sources、gdm3_security、debian_desktop_session_policy、
  debian_apparmor_enforce、debian_network_stack）+ CP19 TR2 Debian 12
  fixture 化；出口为 cp-debian 模板 fixture 通过、Ubuntu/Mint 规则不误套
  Debian。本轮的 cp-debian 期望值与 depth 核查是 M3 的直接输入。
