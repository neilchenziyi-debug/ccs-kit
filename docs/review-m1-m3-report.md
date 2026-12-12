# ccs-kit v3 M1–M3 独立审查报告

- 审查对象：快照树 `~/workspace/ccs-kit-v3-review/`（2026-12-01 晚自工作树复制，含已完成的 M1、M2、M3）
- 审查员：独立审计协调员（与 M1–M3 实现、M3S–M7 正式线无关）
- 审查日期：2026-12-02
- 结论：**共发现并修复 31 个 bug（P0×3、P1×17、P2×11），全部在快照内修复并验证通过；自检 0 FAIL。**另有 1 个审查员报告条目（A P2-9）原文不可恢复，记为待确认；若干设计级问题记为待确认/延期，不擅自改行为。
- 本报告只覆盖快照；正式工作树 `~/workspace/ccs-kit-v3/ccs-kit/` 未碰。修复合入方式见 §6。

## 1. 独立验证数字总表

### 1.1 构建 / 自检 / Sanitizer / fanalyzer（前后对比）

| 项目 | 审查基线（2026-12-02 02:56） | 审查结束（2026-12-02） | 结论 |
|---|---|---|---|
| `make clean && make gcc`（-Wall -Wextra -Wpedantic） | exit 0，0 警告 | exit 0，**0 警告** | 通过 |
| `make selftest`（umask 022） | **3198 PASS / 0 FAIL**，SKIP 0 | **3391 PASS / 0 FAIL**，SKIP 0 | 通过（+193，全部为审查新增断言） |
| ASan+UBSan（detect_leaks=1） | 0 内存错误；泄漏 4074 字节 / 142 分配 | 0 内存错误；泄漏 **2753 字节 / 84 分配** | 通过，泄漏 −32% |
| ASan+UBSan（detect_leaks=0） | 未单独跑 | exit 0，0 FAIL（3191 行 `^PASS`） | 通过 |
| `gcc -fanalyzer` 全量构建 | 17 告警 | **17 告警**（同类同位置，无新增） | 通过，见 §1.3 |

说明：

- 自检只认 umask 022 的结果。本机默认 umask 0007 下 `test_custom` 段错误是 v2 已记录的前置缺陷（夹具 0660 被信任校验拒绝后 `registry_find` 返回 NULL 未判空），审查未碰，仍记入已知限制。
- `^PASS` 行数 3191 与总计 3391 的差额是各组汇总行（部分组只打印汇总，不逐条打印 PASS 行）；总计以各组汇总为准。
- ASan `detect_leaks=1` 下三次运行均在自检末尾（m3 夹具测试 `test_cp19_debian12_fixture` 中段）截断 stdout 尾部约 51 行、exit 1。已查明是 **ASan/LSan 的已知表现**：检出泄漏后 LSan 经 `Die()`/`_exit` 路径退出，不再执行 libc 的 stdio 冲刷，末尾一个 stdio 缓冲区（约 2300 字节）丢失；证据：同一二进制 `detect_leaks=0` 下完整跑完、exit 0、0 FAIL；三次 leak-on 运行均无任何 sanitizer 错误报告（无 heap-buffer-overflow / use-after-free / SEGV / UBSan runtime error）。这不是程序 bug，不计入 bug 清单。

### 1.2 自检分组数字（审查结束）

| 组 | PASS / FAIL |
|---|---|
| selftest（主组） | 474 / 0 |
| selftest_linux2 | 232 / 0 |
| selftest_linux3 | 495 / 0 |
| selftest_m1_profile | 166 / 0 |
| m1_detect | 119 / 0 |
| m1_report | 82 / 0 |
| m1-templates | 262 / 0 |
| selftest_m1_scenario | 59 / 0 |
| selftest_m1_fixtier | 122 / 0 |
| selftest_m1_cli | 95 / 0 |
| selftest_m2_forensics | 97 / 0 |
| selftest_m2_shared | 159 / 0 |
| selftest_m2_mint | 148 / 0 |
| selftest_m2_cp19 | 235 / 0 |
| selftest_m2_depth | 97 / 0 |
| selftest_m3_debian | 349 / 0 |
| **总计** | **3391 / 0，SKIP 0** |

### 1.3 fanalyzer 17 告警逐条复核

17 条与基线同类同位置，无新增：

| 位置 | 内容 | 结论 |
|---|---|---|
| `src/core/detect.c:402`（`detect_select`） | `cr->cond_hit[j]` 可能 NULL 解引用 | **误报**（已知 M1 误报）：循环仅在 `n_top > 0` 时执行，此时 `n_cond = n_top + n_any > 0`，`cond_hit` 必已分配 |
| `src/engine/posix.c:278`（`run_argv`，7 条） | `inp/outp/errp/xpipe` 文件描述符泄漏 | v2 既有（子进程路径的 fd 管理，M1–M3 未改）；不修（超出审查范围、非 M1–M3 引入） |
| `src/util.c:671/697`（`ccs_ssh_key_blob`/`ccs_ssh_key_md5_fp`，2 条） | `dec` 泄漏 | v2 既有；不修 |
| `tests/selftest.c`（7 条） | `test_txn_special`/`test_vendor_extended` 中 `ms` 可能 NULL | 测试代码既有；不修 |

### 1.4 与三份里程碑报告的数字核对

| 里程碑 | 报告声称 | 审查复核 | 结论 |
|---|---|---|---|
| M1 | 1919 PASS | 审查基线时全套自检为 3198（M3 时点），M1 时点数字无法在当前树上重放（树已含 M2/M3）；1919→2803→3198 单调递增，与各报告的增量描述一致 | 数字链自洽，未发现虚报 |
| M2 | 2803 PASS；CP19 静态夹具 22/22 | 同上；当前 `m2_cp19` 组 235/235，`test_cp19_debian12_fixture` 覆盖全部 CP19 项且通过；22 项夹具无一 FAIL | 相符 |
| M3 | 3198 PASS | 审查基线实测 **3198 PASS / 0 FAIL**，与报告完全一致 | 相符 |
| 审查后 | — | **3391 PASS / 0 FAIL**（+193，全部为审查新增断言，见 §2） | — |

## 2. Bug 清单（31 项，全部已修复并验证）

严重度：P0 = 安全 / 错误结果 / 数据损坏；P1 = 功能偏离设计 / 错误判定；P2 = 健壮性 / 泄漏 / 测试缺口。修复后每项均重新构建（零警告）并跑相关自检，0 FAIL。

### P0（3 项）

#### P0-1 fix_tier 默认表从未被加载

- 文件：`src/core/profile.c`（`profile_load_all`）、`configs/fix_tier_defaults.conf`
- 描述：`profile_load_all` 只加载模板目录 + ambient/baked/explicit，从不读入同目录的 `fix_tier_defaults.conf`；`main.c` 也无引用。M3 报告已知限制亦承认“档位表实际生效依赖后续 bake-in/加载接线”。结果：所有 `fix_tier` 默认档位不生效，`[checks.persistence_cron] fix_tier_override = audit-only` 等默认表条目形同虚设。
- 修复：`profile_load_all` 先把同目录 `fix_tier_defaults.conf` 作为 builtin-template 层加载；base 模板补 `checks.persistence_cron.fix_enabled = 0`。
- 验证：`tests/selftest_m1_profile.c` 新增断言；全套自检 0 FAIL。

#### P0-2 deb822 `.sources` 修复会破坏整个 stanza

- 文件：`src/vendor/linux/checks_debian.c`
- 描述：对 deb822 `.sources` 文件的修复只改单行，未按 stanza 整体处理；`deb-src`-only stanza 被误算为二进制源；续行未拼接；`ppa.launchpad.net` 不在错误发行版列表中。
- 修复：`debsrc_state` 增加 `bad_stanzas`；修复对 `.sources` 用 nofollow 整体 stanza FS_WRITE、`.list` 用 nofollow FS_COMMENT；deb-src-only stanza 不计入二进制源；续行拼接；`ppa.launchpad.net` 加入错误发行版列表。
- 验证：`tests/selftest_m3_debian.c` 新增用例；0 FAIL。

#### P0-3 forensics 报告输出跟随符号链接

- 文件：`src/core/forensics.c`
- 描述：三处报告输出（JSON/NDJSON/文本）用普通写路径，用户可控输出路径被预埋符号链接时会把取证报告写到任意文件，违反 v2 nofollow 纪律。
- 修复：新增 `fr_open_output_nofollow`（O_NOFOLLOW + 常规文件校验，新文件 0600；Windows 下 reparse-point 校验），三处输出全部改走它。
- 验证：`tests/selftest_m2_forensics.c` 新增用例；0 FAIL。

### P1（17 项）

#### P1-1 已禁用检查项在文本/JSON 报告中被计为 PASS

- 文件：`src/core/registry.h`、`src/core/registry.c`、`src/ui.c`、`src/main.c`
- 描述：无独立的“已禁用”状态，已禁用项在报告中按 PASS 统计，误导“满分”判定。
- 修复：新增 `F_DISABLED = 4` 状态；`report_counts` 增加 disabled 出参；`cp_display_status` 映射 F_DISABLED→CP_DISABLED；checklist 按 §3.11 把 F_WARN 计为 manual；`main.c` 的 synthetic disabled 条目改为 F_DISABLED；`ccs_cli_fix_skip` 先跳过 CP_DISABLED。
- 验证：`m1_report` 68→79、`m1_cli` 84→88；全套 0 FAIL。验证中发现并顺手修复了自检自身的一个 bug：`tests/selftest_m1_report.c` 的 `json_text` helper 把 `report_print_json(f, r)` 的参数写反（正确顺序是 `(r, out)`），曾导致自检段错误（exit 139）。

#### P1-2 detect 白名单放行带任意参数的 `hostname`

- 文件：`src/core/detect.c`（`cmd_whitelisted`）
- 描述：`hostname` 被整体放行，`hostname <新主机名>`（改主机名）也能通过谓词求值。
- 修复：仅放行只读用法（无参数、`-f`/`--fqdn`、`-s`/`--short`、`-d`/`--domain`、`--help`）；`hostname <新名>`/`-F`/`--set-hostname` 为谓词错误。
- 验证：`tests/selftest_m1_detect.c`；顺手把宿主相关的 `lsb_release -i` 断言 "Ubuntu" 改为 "Distributor ID:"（E P3-18）。0 FAIL。

#### P1-3 Q21 netcat 后门判定多处错误

- 文件：`src/vendor/linux/checks.c`（`cron_collect`/`cron_line_*`/`cron_content_has_nc_backdoor`）
- 描述：(a) 注释行（`#` 开头）被计入；(b) 良性 `nc -z`/`-v` 探测被当成后门（仅含 `nc -` 即命中）；(c) 发行版自带 nc（`/usr/bin/` 等系统目录）会被隔离（quarantine）；(d) 两处 `pkill -f` 模式未转义正则元字符；(e) `CRON_SUSPICIOUS_ERE` 中 `nc -` 过宽。
- 修复：新增 `cron_line_is_comment`/`cron_line_suspicious`/`cron_content_has_active_hit`，`cron_collect` 改为按行处理（crontab/cron.d/脚本）；删除未用的 `cron_content_has_nc_backdoor`；`nc -z`/`-v` 探测豁免；系统目录 nc 永不隔离（新增 `path_in_system_bin_dirs`）；两处 `pkill -f` 模式用 `ere_escape_dup` 转义；ERE 由 `nc -` 收窄为 `nc -[a-zA-Z]*[lep]`（长选项由步骤 3 的调用注释覆盖）。FS_COMMENT 本就跳过注释行（`src/core/txn.c` 已验证）。另修 `src/main.c` `ccs_cli_fix_skip` 的误导性跳过原因：当某项在任何档位都未启用（`fix_enabled==0`）时，原因改为“audit-only：无任何档位启用，只审计”，而非“所属档位 base 未开放”；`fix_tier_evaluate` 本身的规则（“从未启用→最高声明档位”，故 persistence_cron 档位为 base）未改。
- 验证：`tests/selftest_m2_cp19.c` Q21（探测 `10.0.0.1` 与已注释的 `9999` 不上报；`QUARANTINE /tmp/nc` 出现、`QUARANTINE /usr/bin/nc` 不出现；`evil\.sh` 转义；已修复 crontab 复扫 PASS）、`tests/selftest_m2_depth.c` `test_depth_q21_backdoor_flow`（旧断言写的是错误行为，已按修正后行为更新）、`tests/selftest_m1_cli.c` `test_q21_gate_under_generic`（generic 下 Q21 门控；`fix_tier_check_enabled("persistence_cron")==0`，`ccs_cli_fix_skip==1`）。0 FAIL。

#### P1-4 Q9 faillock 只查存在、不查顺序，且无锚点时修复静默失败

- 文件：`src/vendor/linux/checks.c`
- 描述：只检查三行存在，不检查顺序（要求 preauth < pam_unix < authfail < authsucc）；`pam_unix.so` 锚点缺失时修复静默失败。
- 修复：新增 `pam_exact_line_index`（替代 `pam_has_exact_line`）+ `pam_unix_line_index`；顺序错误或缺 pam_unix 时报 F_FAIL“顺序错误”；修复在需插入 auth 行而锚点缺失时返回 1 并写 stderr。
- 验证：`tests/selftest_m2_cp19.c`（preauth 在 unix 之后、authsucc 在 authfail 之前、无 pam_unix 锚点三种用例）。0 FAIL。

#### P1-5 Q22 sshd `Include` 不展开

- 文件：`src/vendor/linux/checks.c`
- 描述：只读主 `sshd_config`，`sshd_config.d/*.conf` 的覆盖值被忽略，导致漏报与修错文件。
- 修复：新增 `sshd_expand_lines`（按文件顺序内联展开 Include，glob 用 `fnmatch` + 排序后的 `eng_listdir`，相对模式按配置文件所在目录解析，深度上限 4，seen-set 防环，不匹配的 glob 静默跳过）、`sshd_effective_content`、`sshd_key_source_file`、`sshd_queue_fs_set`；扫描按合并后的有效内容判定（sshd 的 first-match-wins），FAIL 消息注明来源文件；修复把 FS_SET 写到值实际所在的 drop-in 文件。`fnmatch` 引入处沿用 `src/core/txn.c` 的 `#if __has_include` 写法（首版曾因隐式声明告警）。`Match` 块语义仍为已知限制。
- 验证：`tests/selftest_m2_cp19.c`（drop-in `yes` → FAIL 并点名 `sshd_config.d/50-test.conf`；dry-run FS_SET 目标为 drop-in 而非主文件；反向 → PASS）。0 FAIL。

#### P1-6 listening_ports 同一监听端口自相矛盾的严重度

- 文件：`src/vendor/linux/checks_v1.c`（`scan_listening_ports`）
- 描述：同一监听端口同时得 F_WARN“未知”与基线 F_FAIL“基线外监听端口”（如 9999/`weirdsvc`）；4444/`nc` 得三个 FAIL。
- 修复：逐监听器判定为准；删除基线段的“多余端口”F_FAIL（多余端口已由逐监听器判定覆盖）与 `procs` 汇总 FAIL（并入逐监听器 FAIL，删除 `procs` 收集块）；保留“缺失端口”F_FAIL；“监听端口与基线一致”PASS 仅在既无缺失又无多余时出现；无基线时保留信息性 F_PASS“当前监听端口”。
- 验证：`tests/selftest_m2_depth.c` `test_depth_listening_ports`（`scan_count_needle(it, F_FAIL, "监听 4444") == 1`，`scan_count_needle(it, F_WARN, "监听 9999") == 1`，无“出现基线外监听端口”）。0 FAIL。

#### P1-7 20auto-upgrades 修复整文件覆写

- 文件：`src/vendor/linux/checks.c`（`fix_unattended_upgrades`）
- 描述：用 FS_WRITE 写死 `"1"`，覆写整个文件（销毁 `Download-Upgradeable-Packages`、`AutocleanInterval` 等），且忽略期望值（EV）。
- 修复：读-改-写保留其他行（新增 `apt_line_is_key`）；删除两键的全部已有数据行（APT 取最后一行，旧行必须清除），再按 EV 值追加两行（缺省 `"1"`）；注释行保留。FS_SET 被否决：它是 first-match，APT 是 last-wins，重复行下不收敛。
- 验证：`tests/selftest_m2_cp19.c` Q17（PATH 桩目录补 `apt-get` 桩使 `real_fix_ok` 安全；收敛用例：额外设置 + 重复旧 `"0"` 行 → PASS、设置保留、每键恰好出现 1 次；EV 用例：EV `"0"` → 修复写 `"0"`）。0 FAIL。

#### P1-8 minlen 取 first-match，与 libpwquality/PAM 的 last-wins 语义相反

- 文件：`src/vendor/linux/checks.c`（`passwd_current_minlen`）
- 描述：`pwquality.conf` 用 first-match `kv_find`，`common-password` 用 first-match `strstr`；但 libpwquality/PAM 是 last-wins。Q8 自身的 `scan_pwquality_config` 已是 last-wins，只有 `passwd_current_minlen`（`scan_passwd_policy` + `fix_passwd_policy` 共用）错了。
- 修复：新增 `kv_find_last`（与 `kv_find` 同构、保留最后一次匹配）；common-password 分支改按行处理、跳过注释行、最后一次 `minlen=` 获胜；`fix_passwd_policy` 的 minlen 部分先注释全部已有 minlen 数据行再 FS_SET（与 login.defs 模式一致；FS_SET 单独用在重复行下不收敛）。`fix_pwquality_config` 本就先注释。
- 验证：`tests/selftest_m2_cp19.c` Q7（重复 minlen 8→12 PASS / 12→8 FAIL + 修复收敛；common-password 回退：pam 行 8→12 PASS、反向 FAIL、已注释的 `#... minlen=14` 被忽略）。0 FAIL。

#### P1-9 弱口令重置记录文件：跟随符号链接 + 0644 窗口

- 文件：`src/core/txn.c`、`src/core/txn.h`、`src/vendor/linux/checks.c`
- 描述：记录文件（`<outdir>/weak-password-resets-<epoch>.txt`，可预测名、明文口令）先用跟随模式 FS_WRITE 写、再单独 `chmod 0600`：预埋符号链接可重定向口令，且存在 0644 窗口。
- 修复：新增 `txn_queue_fs_write_nofollow_mode(t, path, content, mode)`（action 新增 `write_mode` 字段；`atomic_write_impl` 增加 `force_mode` 参数；新增 `atomic_write_nofollow_mode`；exec_fs 的 V_FS_WRITE 走 nofollow 分支；`action_desc` 追加“（模式 %04o）”；`txn.h` 增加 `#include <sys/stat.h>`/`<sys/types.h>` 以引入 `mode_t`——首版构建曾因此报错）。记录写改用 nofollow + 建时即 0600；删除 chmod 步骤；更新头注释。
- 验证：`tests/selftest.c` 新增 `test_atomic_write_nofollow_mode`（新文件 → 0600；预置 0644 常规文件 → 0600；符号链接 → 提交失败、目标 untouched）；`tests/selftest_m2_cp19.c` Q5 dry-run 断言更新（日志含“不跟随符号链接”与“模式 0600”，无“chmod”）。0 FAIL。

#### P1-10 GDM3 在 Debian 下读错配置文件

- 文件：`src/vendor/linux/checks_debian.c`、`src/vendor/linux/checks.c`、`src/vendor/linux/checks_v2s.c`
- 描述：M3 项 `gdm3_security`（Debian 门控）把 `custom.conf` 当作生效配置，导致误报 FAIL 并修错文件。经 web 核实：Debian manpages（buster + stretch）称 **gdm3 读 `/etc/gdm3/daemon.conf`**；Ubuntu 用 custom.conf（Ubuntu changelog：“use upstream custom.conf instead of daemon.conf”）。同一缺陷存在于 v2 项 `desktop_autologin`（checks.c）与 `login_screen_hardening` 的 XDMCP（checks_v2s.c）。
- 修复：M3 项只读 daemon.conf 判定有效值；custom.conf 的值只产生“死配置”WARN（`custom_timed`/`custom_tcp_off` 替代原 `timed_in_custom`/`timed_in_daemon`/`tcp_in_custom`/`tcp_in_daemon` 字段）；修复只写 daemon.conf。v2 两项改为发行版感知：新增 `gdm_is_debian()`（走 fake-root 感知的 facts 系统 `os_release.id`，而非直接读宿主 os-release 的 `eng_probe()->distro`——后者会使 Debian 路径在 fake-root 自检中不可测）：Debian → daemon.conf，否则 custom.conf；被忽略的文件只报 WARN、永不修复。宿主 VM 为 Ubuntu（ID=ubuntu），既有 v2 测试仍覆盖 Ubuntu 路径。
- 验证：M3 测试夹具由 custom.conf 移至 daemon.conf + 新增 custom.conf-only BAD 用例（无 FAIL、两个 WARN、`fix_returns(it, 2)`）；`tests/selftest_linux3.c` v2 用例（desktop_autologin：Ubuntu 路径 + Debian 路径（fake `/etc/os-release` ID=debian，`vrm("/etc/os-release")` 清理）；login_screen_hardening Debian XDMCP 用例）。验证中两次失败均为自检自身的错误（修复后仍有死配置 WARN，故 `scan_status == F_PASS` 断言不对，应为 `!scan_has_fail(it)`；`vrm` 定义位置在首次使用之后，已上移），已修正。0 FAIL。

#### P1-11 AppArmor dhclient 名称归一化错误导致永久误报

- 文件：`src/vendor/linux/checks_debian.c`（`aa_normalize_name`）
- 描述：内核 profile 名实为 `/{,usr/}sbin/dhclient`（Debian Handbook aa-status 输出：`/usr/sbin/dhclient (473) /{,usr/}sbin/dhclient`，enforce 列表含 `/{,usr/}sbin/dhclient`）；归一化把它变成 `{,usr.}sbin.dhclient`，永不匹配期望的 `usr.sbin.dhclient` → 永久误报 WARN。
- 修复：`aa_normalize_name` 把开头的 `/{,usr/}` 或 `/{usr/,}` 映射到 `/usr/` 一侧（`usr.` 前缀 + 余部）。
- 验证：`tests/selftest_m3_debian.c`（原始 `/{,usr/}sbin/dhclient (enforce)` → PASS“关键服务 AppArmor profile 已 enforce：sshd、dhclient”；`/{usr/,}sbin/dhclient (complain)` → complain WARN、无 missing WARN）。验证中一次失败为自检自身的断言顺序错误（enforced 列表按 KEY_SERVICES 顺序：sshd 在 dhclient 之前），已修正。0 FAIL。

#### P1-12 forensics 搜索遍历 limit 到达后继续扫兄弟目录

- 文件：`src/core/forensics.c`（`fr_walk_rec`/`fr_walk_roots`）
- 描述：回调返回 0（到达上限，`fm_collect` 与 `search_file` 经 `search_collect`）只中断当前目录的 readdir 循环，兄弟目录继续被扫描（浪费 I/O，`files_scanned` 膨胀）。
- 修复：`fr_walk_rec` 改为返回 int（1 = 要求停止），停止信号逐层上传；`fr_walk_roots` 跨根停止，单文件根亦然。`tl_collect` 恒返回 1，不受影响。
- 验证：`tests/selftest_m2_forensics.c` `test_search`（5 个文件均含 "needle"，limit=1，专用 `--path /home/searchtest` → `rc == 1` 且摘要“共 1 处匹配；已扫文件 1，”。旧行为会扫全部 5 个）。0 FAIL。

#### P1-13 forensics 报告条目绕过 `mask_secrets`

- 文件：`src/core/forensics.c`（`fr_add`）
- 描述：只有搜索的 stdout 打印做了掩码；`fr_add` 把原始 snippet（以及其他段的原始详情/路径：启动行、浏览器 URL、解码内容）存入 JSON/NDJSON 报告。
- 修复：`fr_add` 在单一 choke 点对 `detail` 与 `path` 做 `mask_secrets`（覆盖三个 emitter；section/user/time 字段不变）。
- 验证：`tests/selftest_m2_forensics.c`（开启收集、搜索 "password"，断言收集到的 JSON 不含 "hunter2" 但仍含 "password="）。0 FAIL。

#### P1-14 find-media 只比粗分类，类内互换漏报

- 文件：`src/core/forensics.c`
- 描述：mismatch 只比粗分类（audio/video/image/archive/exec），类内互换全部漏报（jpg 内装 PNG、mp3 内装 WAV、zip 内装 RAR、sh 内装 ELF）。
- 修复：新增 `fr_ext_expected_magic` 表（jpg/jpeg→jpeg、png→png、gif→gif、mp3→mp3、wav→wav、mp4→mp4、mov→mp4（ftyp 共享）、zip→zip、rar→rar、gz→gzip；脚本 sh/py/pl/ps1/bat → "" 表示任何已知 magic 均为 mismatch）；未列出的扩展名（bmp/webp/flac/ogg/avi/mkv/wmv/7z/tar/iso/torrent、exe/dll）回退到粗分类比较。未新增 magic 检测（单独 MZ 太弱——以 MZ 开头的文本文件会误报；PE 需 e_lfanew 处的头，超出 12 字节 head）。`media &&` 守卫保留（隐藏的非媒体文件只保留“隐藏文件”NOTE）。
- 验证：`tests/selftest_m2_forensics.c`（photo.jpg/PNG、song2.mp3/WAV、data.zip/RAR、run.sh/ELF 均为 SUSPECT；clip.mov/ftyp 不为 SUSPECT；SUSPECT 总数 == 5）。0 FAIL。

#### P1-15 EV `bookworm-security` 覆盖机器真实代号，导致 trixie 机器源被误判缺失

- 文件：`src/vendor/linux/checks_debian.c`（`expected_debian_codename`、`expected_security_suite`）
- 描述：`expected_debian_codename` 的优先级是 profile 期望值 > os-release 事实；`expected_security_suite` 同样期望值优先。已发布的 `cp-debian.conf` 模板钉死 `security_suite = bookworm-security`。bookworm 模板套到 trixie 机器上时，其正确的 trixie 主源与 trixie-security 安全源会被误判为“缺少 Debian 主源（代号 bookworm）”/“缺少 Debian 安全源（bookworm-security）”——机器的源并没错，错的是模板版本；版本偏差本应只由 release-identity 项报告（WARN），不应再由 sources 项以 FAIL 重复报告并误导操作者去“修复”正确的源。
- 修复：事实优先——`expected_debian_codename` 改为 os-release 事实 > profile 期望值 > 主号映射；`expected_security_suite` 改为机器真实代号推导 > profile 期望值 > 代号推导。期望值仍保留补位作用（事实缺失时生效），不删除；函数注释同步更新。
- 验证：`tests/selftest_m3_debian.c`（trixie 机器 + trixie 源 + 两项期望值均写 bookworm → PASS，且消息为“代号 trixie”/“trixie-security”）。0 FAIL。

#### P1-16 `sysctl_current` 绕过 fake root，读宿主真实 `/proc/sys`

- 文件：`src/vendor/linux/checks.c`（`sysctl_current`）
- 描述：`eng_read` 本身不应用 RP（`src/engine/posix.c`），而 `sysctl_current` 拼出 `/proc/sys/...` 后直接 `eng_read`，不包 `RP()`。结果：自检无法夹具化、结果随宿主而变；`sysctl` 与 `aslr_enabled` 两项的扫描在 fake-root 下实际读的是宿主机。既有测试只能测条目解析语义（`test_sysctl_entry_semantics`），测不到扫描本身；`test_vendor_extended` 的 sysctl 段与 `test_aslr` 均显式依赖“读宿主实时值”（注释写明“降级”）。
- 修复：`eng_read(RP(path), ...)`；生产环境 RP 为恒等，行为不变。`fix_sysctl` 与 `scan_aslr_enabled` 共用 `sysctl_current`，一并受益。
- 验证：`tests/selftest_linux3.c` 新增 `test_sysctl_fake_root`（只设两个键 `net.ipv4.ip_forward=0 kernel.randomize_va_space=>=2`，夹具合规 → PASS“2 个内核参数全部符合基线”；夹具违规 → FAIL 逐项点名）；`tests/selftest.c` `test_vendor_extended` 的 sysctl 段改写假根夹具（`/proc/sys/kernel/randomize_va_space` = "2"，目标 999 → FAIL；不再依赖宿主实时值）；`tests/selftest_linux2.c` `test_aslr` 补假根夹具 `randomize_va_space` = "2"（运行时 PASS + 持久化 FAIL → F_FAIL；fix 落盘后 PASS）。注意：aslr fix 中 `sysctl -w` 仍对宿主机执行（`ONFAIL_CONTINUE`，写回当前值 2，幂等；文件头注释已写明这是唯一的沙箱外动作）。0 FAIL。

#### P1-17 `answer_parse` 泄漏（`|` 分支重复 `xstrdup`）

- 文件：`src/vendor/linux/checks_v1.c`（`answer_parse`，约 :5034）
- 描述：含 `|` 的条目先 `arr[m].path = xstrdup(e)`，随后在 `if (bar)` 内又 `arr[m].path = xstrdup(trim(e))` 覆盖而不释放前一次分配——每次解析含 `|` 的 answer_files 条目泄漏一次。
- 修复：只在分支内各 strdup 一次（有 `|` 时 path/answer 各一次，无 `|` 时只 path）。
- 验证：既有测试 `tests/selftest_linux3.c` `test_answer_files` 已用 `|` 条目（`/home/alice/answers.txt|flag{test}`），ASan 泄漏数随之下降（4074→2753 字节，见 §1.1）；0 FAIL。

### P2（11 项）

#### P2-1 `check_difficulty` 无调用者

- 文件：`src/report.c`（`report_print_checklist`）
- 描述：`check_difficulty()` 存在但零调用者；设计 §3.11 的难度分布无处体现。
- 修复：`report_print_checklist` 打印加性难度页脚（“难度分布（不含已禁用项）：base N 项（P 通过），mid …，deep …”），排除已禁用项；冻结的分类行格式不动；既有基于子串的 checklist 测试不受影响。JSON 报告未改——其 `{id,sev,msg}` 契约是冻结的 v2 契约。`checks.<id>.difficulty` 配置键仍为只写（无处读取；设计 §3.1.1 称 profile 不可改写难度语义），记为待确认（§4）。
- 验证：`tests/selftest_m1_report.c`；0 FAIL。

#### P2-2 配置段名过长被静默截断合并

- 文件：`src/config.c`（`cfg_parse_file`）
- 描述：段名 ≥128 字符被静默截断，可能把两个不同段合并。
- 修复：拒绝加载（报错）而非截断。
- 验证：`tests/selftest.c` `test_config`；0 FAIL。

#### P2-3 show-config 泄漏机密 + `mask_secrets` 覆盖不足

- 文件：`src/core/profile.c`（`key_is_secret`、`fprint_value_masked`）、`src/util.c`（`mask_secrets`）
- 描述：show-config 的机密键针集不足；`fprint_value_masked` 对值不回退到 `mask_secrets`；`mask_secrets` 的键表与词边界集不足，`?token=`、`&token=`、`?api_key=`、`client_secret=` 漏掩码。
- 修复：`key_is_secret` 针集扩展（passwd/pwd/credential/private_key/api_key/apikey/access_key）；`fprint_value_masked` 回退到 `mask_secrets()`；`mask_secrets` 键表扩展（api_key、apikey、access_token、client_secret、secret_key、private_key、access_key、authorization、bearer），词边界集扩展（`?`、`&`、`=`、`/`、`_`）。独立的 `Bearer <token>`（无 `Authorization:` 前缀）仍不掩码——按设计（散文过度掩码风险），记为限制（§4）。
- 验证：`tests/selftest.c` `test_mask`；0 FAIL。

#### P2-4 死 `explicit` 字段与恒绿测试

- 文件：`src/core/detect.h`、`src/core/detect.c`、`tests/selftest_m1_detect.c`
- 描述：`struct detect_select_result.explicit` 恒为 0，配套测试恒绿。
- 修复：删除该字段（头文件 + 2 处赋值 + 测试）。0 FAIL。

#### P2-5 重复加载配置泄漏

- 文件：`src/main.c`（`ccs_cli_load_config`）、`src/core/registry.c`（`registry_set_filters`）
- 描述：重复调用时旧的 `g_eff_only`/`g_merged_skip`/`g_core_dis`/`g_all_dis`（及 registry 的 `g_dis`）不释放。单进程生产运行不受影响（持有至退出是 v2 有意约定）；调用者拥有的数组不释放。
- 修复：重新赋值前释放旧值（新增静态追踪）。0 FAIL。

#### P2-6 注释与文档过期

- 文件：`src/main.c:142`（"(phase-2)" 注释；注：CLI 代码在 `src/main.c`，不在审查员 A 所写的 `src/core/cli.c`）、`configs/profiles/mint21.conf` + `general-linux.conf`（算术注释）、`src/config.c`（`cfg_add_sourced` 后写获胜已在注释中写明，审查员 C BUG-10）
- 描述：mint21 注释“112 项（106 共享 + 6 Mint）”与 general-linux“debian12/cp-debian 合并 106 项”均错误。实测 `--show-config`：cp-mint 有效启用 = **118**（112 共享 + 6 Mint），cp-debian = **112**，general-linux = **106**（= 100 个 v2 表项（54+39+7）+ 6 个 M2 共享检查）。
- 修复：注释按实测数字修正；`cfg_add_sourced` 后写获胜语义写入注释。0 FAIL。

#### P2-7 CWD 回退信任（仅警告；完整修复延期至 M6）

- 文件：`src/core/profile.c`（`profile_builtin_dir`）
- 描述：CWD 回退 `./configs/profiles` 无任何提示时信任当前目录的模板。
- 修复：回退时打印仅 root 可见的 stderr 警告。未做硬门控：模板文件 660、目录 770（root 所有），本 VM umask 0007 下门控会破坏开发流程与 M3 自检（依赖 CWD 回退）；完整修复（移除/门控该回退）是设计决策，延期至 M6 pack 布局。记为待定（§4）。

#### P2-8 `empty_password_accounts` 读失败时 fail-open

- 文件：`src/vendor/linux/checks_v2s.c`
- 描述：`/etc/shadow` 读不到时返回 0，`fix_pam_unix_hardening` 会继续剥离 nullok（可能锁死空口令账户），扫描也不告警。
- 修复：读失败返回 -1；扫描在 bad 且 -1 时 WARN“无法读取 /etc/shadow，无法确认是否存在空密码账户”；修复在 `n_empty != 0`（>0 与 <0 均含）时阻止剥离 nullok，仍加 use_authtok。
- 验证：`tests/selftest_linux3.c` `test_pam_unix_hardening`（删除 shadow + nullok 存在 → WARN + `fix_returns(it, 2)` + nullok 仍在文件）。其后无 linux3 测试再用 `/etc/shadow`。0 FAIL。

#### P2-9 空 `debian_version` 误判 PASS

- 文件：`src/vendor/linux/checks_debian.c`
- 描述：`/etc/debian_version` 存在但为空、且无 os-release VERSION_ID 时，`have_version_file` 为真使早期 WARN 守卫被跳过；`major` 为 ""，`debian_support_status("")` 返回 -1，落入 F_PASS“Debian （?），在支持期内”。
- 修复：守卫扩展为 `(!di.have_version_file || !di.version[0]) && !di.version_id[0]`，并更新消息。
- 验证：`tests/selftest_m3_debian.c`（os-release ID=debian、无 VERSION_ID + 空 debian_version → WARN“无法确认版本”，无“在支持期内”）。0 FAIL。

#### P2-10 NFS 导出行括号内空格导致危险选项漏报

- 文件：`src/vendor/linux/checks_m2.c`（`nfs_parse_line`）、`tests/selftest_m2_shared.c`
- 描述：`nfs_parse_line` 用 `strtok_r` 按空白切分，`(rw, no_root_squash)` 被切出幽灵主机 `no_root_squash)`、选项被截断为 `rw,`——危险选项被漏掉（误报 PASS）。
- 修复：自定义分词器（括号深度追踪，括号内不切分）；`opts_has` 本就处理逗号 token 内的空格；`fix_nfs_exports` 重建行时已规范化。
- 验证：新增用例 `/data 192.168.1.10(rw, no_root_squash, insecure)` → FAIL no_root_squash + insecure、无幽灵主机；`real_fix_ok` → PASS，文件含 `192.168.1.10(rw,root_squash)` 且无 `no_root_squash`。0 FAIL。

#### P2-11 PASS_MIN_DAYS 精确 `==` 守卫无超限夹具（测试缺口）

- 文件：`tests/selftest_m2_cp19.c`（Q7，仅测试修复）
- 描述：精确 `==` 比较（`x != tmin` → FAIL）是设计的 CP19 Q7 行为，但没有任何夹具的值 >7，变异为 `>=` 仍为绿。
- 修复：补夹具 PASS_MIN_DAYS 14 → FAIL“PASS_MIN_DAYS=14（目标精确为 7）”，PASS_MIN_DAYS 1 → FAIL。0 FAIL。

## 3. 已知限制复核（M2/M3 报告所列，逐项确认现状）

| 限制 | 现状（2026-12-02） |
|---|---|
| Q9 trio 的 "notify" 含义 | **未解**。设计 §7.3 写“(authfail/authsucc/notify)”，代码用 preauth/authfail/authsucc；`src/vendor/linux/checks.c:998` 注释已写明该出入。非代码修复，记待确认（§4） |
| `[checks.persistence_cron] fix_tier_override = audit-only` 全局生效 | **已解决**。M3 已将其移至 per-profile（`configs/profiles/cp-debian.conf:20`、`cp-mint.conf:20`）；且本次 P0-1 修复使默认表真正被加载 |
| fix_tier 默认表 M1 骨架 | **已解决**（本次 P0-1）：`profile_load_all` 现加载 `configs/fix_tier_defaults.conf`；M3 报告的“未被生产加载路径读入”已知限制至此解除 |
| cp-win11/cp-winsrv 尚无 expected_values | **未变**。模板注释明示“完整期望值与检查项增量（M2–M5）留给后续里程碑，模板里不写 expected_values”；M3S–M5 事项 |
| forensics 时间线基础版 | **未变**。`forensics_run_timeline` 只做 mtime 倒序 + 前 N 条展示（ctime/mtime 聚类在 M4，见 V3_PLAN 与设计 §3.12/§3.13） |
| M2 自检 POSIX-only | **未变**。M1 自检组用 `/tmp` mkdtemp 沙箱，属 POSIX-only；Windows 构建暂不编入（Makefile 注释，`_WIN32` 守卫） |
| M3 报告其他已知限制 | `cfg_add_sourced` 纯后写获胜（无层优先级）——已在注释中写明（P2-6），M6 事项，未改行为；Debian 语义只用 fake root 桩验证，无真实 Debian 12 镜像（GDM3 缺省行为、AppArmor 归一化、netplan 表现等均需 M7 真实镜像复核；`debian_apparmor_enforce` 的 80% 缺省阈值需按真实镜像默认 profile 构成校准）；`debian_release_identity` 支持期判定基准日为 2026-12-01；Kali 类衍生版被宽松判定为 Debian（有意为之）；`test_custom` 在 umask 0007 下段错误（前置缺陷，验证一律用 umask 022）；M7 实测需用户提供 CP19 TR2 Debian 12 训练镜像（尚未提供，已问两次，不再追问）；`V3_PLAN.md` 状态更新不在本次工作树内（计划文件只读，须由主控更新） |

## 4. 剩余已知限制 / 待确认项（审查未改行为）

1. **CWD 回退信任（P2-7）**：完整修复（移除/门控 `./configs/profiles` 回退）延期至 M6 pack 布局。当前仅警告。
2. **`checks.<id>.difficulty` 配置键只写**：无处读取；设计 §3.1.1 称 profile 不可改写难度语义。是否应接线或删除该键，待主控确认。
3. **Q9 trio "notify" 含义**：设计 §7.3 与代码三件套（preauth/authfail/authsucc）不一致的原因未解；如 CP19 真实键不同，只需改模板值，不动代码。待弥白/主控确认。
4. **A P2-9 原文不可恢复**：五位审查员的报告文件未存入快照，只有摘要存活；A 的 P2-9 条目无从查证。记为待确认——如后续找回原文，需补查。
5. **审查员待决问题 Q1–Q5（A）**：WARN→pass 契约、`--all` 绕过意图、`detect_any` 错误语义、M6 前风险提示、`hostname` 参数意图——最后一项已由 P1-2 的白名单修复解决；其余四项为设计问题，待确认。
6. **独立 `Bearer <token>` 不掩码**：无 `Authorization:` 前缀的独立 Bearer token 按设计不掩码（散文过度掩码风险），记为限制。
7. **Q22 `Match` 块语义**：sshd `Match` 块内的条件覆盖未实现，仍为已知限制。
8. **find-media 残余缺口**：12 字节 head 内无可检测 magic 的扩展名（bmp/webp/flac/ogg/avi/mkv/wmv/7z/tar/iso/torrent、exe/dll）回退到粗分类比较；exe/dll 与 ELF 的互换仍漏报（未引入 MZ 检测——单独 MZ 太弱）。
9. **相对 `--path` 不经过 fake root**：不是 bug。代码库约定明确且有意（`src/core/detect.c` `detect_rooted`、`src/core/facts.c` `facts_rooted`、`src/core/forensics.c` `fr_rooted` 均注明“相对路径不加前缀”）：相对路径一律按 CWD 解释，只有绝对路径才加 fake-root 前缀。审查员 D 的 P2 按此约定不改。
10. **Samba 共享路径权限只查叶子**：`rp_stat_mode` 查叶子 mode 的 world-writable 位（`stat` 跟随符号链接，RP 正确）；父目录权限不在设计 §3.3 范围内，未扩展。
11. **`fix_tier_evaluate` 规则未改**：“从未启用→最高声明档位”（故 persistence_cron 档位为 base）是既有规则；本次只修正了误导性的跳过原因文案（P1-3）。
12. **fanalyzer 既有告警**：17 条中 16 条为 v2 既有（`run_argv` fd、`ccs_ssh_key_*` 的 `dec`、测试代码的 NULL `ms`），1 条为 M1 误报（§1.3）；均未改。

### 审查中核查过、确认为非问题的项

- `fr_rooted` 相对路径约定（见上条 9）。
- Samba 路径权限检查本身（叶子 mode + RP，见上条 10）。
- `test_custom` umask 0007 段错误：v2 前置缺陷，与本次改动无关，验证一律用 umask 022。

## 5. 审查方法

- 五位审查员分工：A（M1 核心）、B（M2）、C（M3 Debian）、D（forensics/安全）、E（变异/测试质量）。其报告文件未存入快照，只有摘要存活；本报告的 bug 清单以代码实测为准重建，A P2-9 除外（见 §4.4）。
- 独立验证：`make clean && make gcc`、`make selftest`（umask 022）、ASan+UBSan（detect_leaks=0/1）、`gcc -fanalyzer` 全量构建；逐项核对 M1/M2/M3 报告数字（§1.4）。
- 外部事实核实（web）：Debian manpages（gdm3 读 `/etc/gdm3/daemon.conf`）、Debian Handbook aa-status（`/{,usr/}sbin/dhclient`）。
- 每修一处均在快照内重新验证（相关自检 + 构建零警告；内存相关加跑 ASan/UBSan）；修完一处未引入新 FAIL。自检总数演进：3198（基线）→ 3391（终态），+193 全部为审查新增断言。
- 未做事项：无新功能、无 M4+ 实现、无设计决策变更、无重构；未碰正式工作树、未碰 `V3_PLAN.md` 与 `v3-design.md`。

## 6. 快照与正式树的 diff / 合入方式（给主代理）

- 快照：`~/workspace/ccs-kit-v3-review/`；正式树：`~/workspace/ccs-kit-v3/ccs-kit/`（同布局：`Makefile`、`configs/`、`docs/`、`src/`、`tests/`、`tools/`）。
- 快照复制于 2026-12-01 晚；正式树此后已有 M3S–M7 的推进，**不可整树覆盖**，须按文件逐个合入。
- 建议的合入方法：对 §2 中每个修复涉及的文件做三方比对——以正式树当前文件为 base、快照文件为目标，逐 hunk 甄别（审查改动集中在 §2 所列的函数/用例内；正式树 M3S–M7 的改动在 Windows Server/取证深度等不重叠区域，冲突面小）。只含审查改动的文件清单：
  - `src/core/profile.c`、`src/core/registry.h`、`src/core/registry.c`、`src/core/forensics.c`、`src/core/detect.c`、`src/core/detect.h`、`src/report.c`、`src/config.c`、`src/util.c`、`src/main.c`、`src/core/txn.c`、`src/core/txn.h`
  - `src/vendor/linux/checks.c`、`src/vendor/linux/checks_v1.c`、`src/vendor/linux/checks_v2s.c`、`src/vendor/linux/checks_m2.c`、`src/vendor/linux/checks_debian.c`
  - `configs/fix_tier_defaults.conf`、`configs/profiles/mint21.conf`、`configs/profiles/general-linux.conf`
  - `tests/selftest.c`、`tests/selftest_linux2.c`、`tests/selftest_linux3.c`、`tests/selftest_m1_profile.c`、`tests/selftest_m1_detect.c`、`tests/selftest_m1_report.c`、`tests/selftest_m1_cli.c`、`tests/selftest_m2_forensics.c`、`tests/selftest_m2_shared.c`、`tests/selftest_m2_cp19.c`、`tests/selftest_m2_depth.c`、`tests/selftest_m3_debian.c`
- 合入后须在正式树上重跑：`make clean && make gcc`（零警告）+ `(umask 022; ./ccs-audit selftest)`（期望 0 FAIL；总数会因正式树 M3S–M7 新增用例而高于 3391，以 0 FAIL 为准）+ ASan+UBSan（detect_leaks=0 跑全程；detect_leaks=1 下 stdout 尾部丢失为 ASan 已知表现，见 §1.1，以“0 内存错误 + 泄漏数不高于 2753 字节 / 84 分配”为通过标准）。
- 本报告文件本身（`docs/review-m1-m3-report.md`）在快照内；合入时请一并拷入正式树 `docs/`（或由主控决定位置）。
