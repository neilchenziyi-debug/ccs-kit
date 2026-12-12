# 深度代码审查修复报告（2026-12-05）

审查报告：`docs/review-v3-deep-2026-12-05.md`（原件 `~/workspace/user/files/ad_1.md`）。
修复范围：报告 §2 的全部 6 项（Critical-1、High-1、High-2、Medium-1、Medium-2、Medium-3）。
工作树：`~/workspace/ccs-kit-v3/ccs-kit/`，直接在树上改，无整树覆盖。
基线（修复前，已交付 `~/workspace/ccs-kit-v3.tar.gz`）：`make gcc` 零警告，
`make selftest` 7411 PASS / 0 FAIL（umask 022）。

结论先行：6 项全部修完。终态 `make gcc` 零警告，`make selftest` **7887 PASS /
0 FAIL**（7411 + 476 个新断言），ASan+UBSan 无内存错误，`gcc -fanalyzer`
19 条告警全为既有位置/类别、新代码 0 条，`make cp-artifact` rc=0（产物
sha256 与 manifest 一致），隔离空目录与恶意 CWD 两组 smoke 全部通过，
Critical-1/High-1/High-2 的负向对照均已做（新测试能抓住旧行为）。

## 本轮改动

| 项 | 状态 | 改动文件 |
|---|---|---|
| Critical-1：CWD 出厂模板回退绕过 baked 信任边界 | 已修 | `src/core/profile.c`、`src/core/profile.h`（注释同步）、`Makefile`、`configs/cp-debian-baked.conf`（新建）、`tests/selftest_fix20251205_crit1.c`（新建） |
| High-1：config/custom 信任校验 stat()+fopen() TOCTOU | 已修（POSIX 侧）；Windows 侧未修（见“已知限制”） | `src/config.c`、`src/custom.c`、`tests/selftest_fix20251205_high1.c/.h`（新建） |
| High-2：undo 无备份/manifest 信任校验 | 已修（HMAC 未做，见设计决策） | `src/core/txn.c`、`src/main.c`（cmd_undo 区域与 CLI 旗标）、`tests/selftest_fix20251205_high2.c`（新建） |
| Medium-1：事务快照/回滚残余 symlink 竞态 | 已修（残余缺口见“已知限制”） | `src/core/txn.c`、同上测试文件 |
| Medium-2：子进程输出捕获无上限 | 已修（Windows 引擎未覆盖，见“已知限制”） | `src/engine/posix.c`、`src/util.c`、`src/util.h`、`tests/selftest_fix20251205_med2.c/.h`（新建） |
| Medium-3：pack zip 条目 substring 计数 | 已修 | `src/main.c`（count_zip_entries 及 8 处调用点）、同 High-2 测试文件 |

接线（协调员统一做）：`Makefile` 的 `M1_TEST_SRC` 加 4 个新测试文件；
`tests/selftest.c` 声明并调用 4 个 runner（POSIX `#else` 分支内，m6_bake 之后）。
另有两处协调员级小改动：`src/core/profile.h` 的 `profile_builtin_dir` /
`profile_load_all` 注释按新语义同步；High-1 测试文件里两处 FIFO 断言加
`#ifndef __COSMOPOLITAN__` 守卫（见“验证中发现的问题”）。

## Critical-1 修复细节：CWD 模板回退已关死

层优先级（低→高，写在 `profile_load_all` (a) 步注释里）：fix_tier 默认表
（builtin）< 出厂模板 `profiles.*`（builtin）< ambient（config）< baked
`/zip/ccs-audit.conf` < 显式 `--config` < CLI/overrides。钉值对低层胜出靠
三重机制：① 模板层根本不许带 `[core]`（预检+重放守卫）；② ambient 在
baked 未显式允许时由 `config.c` 清除（M6-B B2，已有）；③ 后加载层覆盖同名键。
只有显式 `--config` 能覆盖钉值——这是有意的显式意图通道，不是低层补写。

- **(a) CWD 回退移除**：`profile_builtin_dir()` 新顺序：①
  `CCS_AUDIT_PROFILES_DIR` 显式意图优先（不变）；② baked 在场
  （`eng_exists("/zip/ccs-audit.conf")`）时返回 NULL，不返回任何磁盘目录；
  ③ exe 旁 `profiles/`、`../configs/profiles`（仅未打包形态）；④
  `./configs/profiles` 仅原生开发构建保留，APE/release
  （`__COSMOPOLITAN__`）直接移除。打包形态下 exe 旁目录也不可达（第 ② 步
  先于它），已打包 artifact 的磁盘模板来源只剩显式环境变量。
- **root 取舍**：没有用 uid 单独做开关。自检以 root 在源码树内运行并依赖
  CWD 回退（`m1_cli` 8b、`m6` G 组），uid 门控会直接打红现有自检；而真正
  以 root 跑在靶机上的是 APE/baked artifact，该形态下回退已彻底关掉。原生
  开发构建保留回退时，注入本身仍是 fail-closed：恶意 `[core]` 键会被预检硬拒。
- **(b) profiles-only 校验，分两处**：模板目录用真正的
  `schema_validate_profiles_only()` 做加载前预检（任一 `.conf` 含非 profiles
  段即整轮 `-1`；该函数内部调 `cfg_reset()` 并留残留，预检后须再 `cfg_reset()`
  一次才能开始加载，已处理）。`/zip` 回落不能用它（分层加载中途调用会清空已
  加载的各层），另写行扫描器 `profile_zip_entry_profiles_only()`，段头解析与
  `config.c` 的 `cfg_parse_file` 同口径，只允 `[profiles.<单名>]`。
- **重放守卫（第二道防线）**：(d) 步重放时，来源为 `CFG_SRC_BUILTIN_TEMPLATE`
  的条目只允许 `profiles.*`（本来就跳过）与 `fix_tier_defaults.*`（档位表，
  `fix_tier_evaluate` 需要）；其余段丢弃并打印 stderr 告警。此处是“丢弃+告警”
  而非整轮失败：模板目录文件已由预检硬拒在前；守卫的语义是“恶意键绝不生效”。
- **(d) baked 钉值**：新建 `configs/cp-debian-baked.conf`，`[core]` 钉住 9 个键：
  `fix_tier = cp-core`、`destructive = false`、`quarantine_enabled = true`、
  `custom_allow_cmd_empty = false`、`local_deb_dir =`（空）、
  `output_dir = ./ccs-audit-out`（与 `main.c` 默认落点逐字一致）、
  `disabled_checks =`（空）、`auto_fix_authorized = false`、
  `allow_ambient_config = false`。空值合法性已核实：`local_deb_dir` 空串在
  `txn.c:1710` 与各 `checks.c` 消费端均以 `*ldd` 判空（等价于未设置，绝不写出
  `deb [trusted=yes]` 行）；`disabled_checks` 空列表在 schema `K_LIST_IDS`
  校验通过。`[profiles.cp-debian]` 段与 `cp-debian.conf` 逐字同步（`diff` 验证
  过从 `[profiles.cp-debian]` 起到文件尾逐字节相同），文件头写明了同步义务。
  `Makefile` 的 `CP_CONFIG` 默认改指该文件；`cp-artifact` 增加 9 项钉值 smoke。
- **(f) 超出 (a)–(e) 的一处扩展**：纯部署形态（无磁盘模板目录且 baked 在场）下，
  档位表只取内嵌 `/zip/fix_tier_defaults.conf`，不走
  `cfg_load_fix_tier_defaults()` 内含的 `./configs/` CWD 回退——否则 CWD 里的
  恶意档位表仍可在 artifact 运行时改写各档启用集。该文件在 `config.c` 里，
  这是在 `profile.c` 内能做到的最窄修复；其余形态沿用既有查找序。

## High-1 修复细节：信任校验改同一 fd 校验+读取

选的是“调用方打开后复核 + 加载函数内部分流”，而不是“信任函数返回 fd”
（后者要改 `profile.c`/`main.c` 的调用点，不在分片权限内）：

- **同一 fd 校验+读取**：所有加载都经 `cfg_parse_file_mode`，受信路径
  `cfg_open_nofollow()` 打开后，`cfg_privileged_fd_trust_ok(fd)` 对该 fd 做
  `fstat` 判定，再 `fdopen(fd)` 解析。校验与读取的对象同一，中间不存在按路径
  二次打开。
- **信任策略只对 ambient 生效**：`cfg_load_layered` 在 `source == CFG_SRC_CONFIG`
  时走受信路径。`CFG_SRC_CONFIG` 恰好就是 profile.c 三处 ambient 加载（exe 目录、
  `%PROGRAMDATA%`、`/etc`）的来源——无需改 `profile.c`，这三处也随之关闭了竞态。
  `cfg_load`（显式 `--config`、schema 校验）与模板/baked 层走非受信路径：普通
  `open`（仍允许符号链接，行为保留），但同样解析自同一 fd，不二次打开。
- **`cfg_privileged_file_trust_ok(path)` 保持原签名与原语义**（供 `profile.c`/
  `main.c`/`custom.c` 的既有调用点）：内部改为 `cfg_open_nofollow` + 同 fd
  `fstat` 判定。符号链接在 open 一步即被拒（ELOOP）；不存在的文件仍返回 1
  （交给加载方报打开错误，旧行为保留）。旧谓语没有 `S_ISREG` 检查（root-owned
  755 目录会通过），新版加了普通文件判定，属 fail-closed 收紧；旧实现对 FIFO
  配置会 `fopen` 阻塞，新版全程 `O_NONBLOCK` 打开，非普通文件由 `fstat` 拒绝。
- **父目录**：`cfg_open_nofollow(path, &parent_fd)` 用逐级 `openat` walk，每段
  `O_NOFOLLOW` 打开并持有 fd，下一段相对该 fd 解析；`custom.c` 的父目录规则
  （组/他人可写且无粘滞位拒；粘滞但非 root 所有拒）改为对持有的父目录 fd 做
  `fstat`，不再按路径重 `stat`。Linux 无父 fd 需求时优先一次
  `openat2(RESOLVE_NO_SYMLINKS)` 原子完成，失败退回逐级 `openat`（同等拒绝
  symlink，绝不退回 stat 方案）；需父 fd 时直接走逐级解析。逐级解析中间段若用
  `O_DIRECTORY|O_NOFOLLOW`，符号链接目录成分报 `ENOTDIR` 而非 `ELOOP`（实测
  确认），已改为中间段不用 `O_DIRECTORY`、目录性由随后 `fstat` 的 `S_ISDIR`
  判定；同时中间段加 `O_NONBLOCK` 防 FIFO 成分阻塞 open。
- **策略口径不变**：属主 root 且非组/他人可写才通过；root 下拒绝、非 root 下警告
  放行；root-owned 644 仍放行（未收紧到 600）。
- **Windows 侧未修**：`src/engine/windows.c` 经 grep 核实没有任何信任检查 /
  reparse point / ACL 相关代码；Windows 信任路径在 `src/config.c` 的
  `cfg_privileged_file_trust_ok` Windows 分支，仍是 `GetNamedSecurityInfoA(path)`
  路径式 ACL 判定 + 调用方按路径 `fopen`，与 POSIX 修复前同款 TOCTOU，且无
  reparse point 检查。本机无 MinGW 交叉工具链可编译验证 Windows 分支，写不可
  验证的 Windows 安全代码可能破坏 Windows 构建，故未动。后续方向：
  `CreateFile(..., FILE_FLAG_OPEN_REPARSE_POINT)` 打开后用
  `GetFileInformationByHandle` 查 `FILE_ATTRIBUTE_REPARSE_POINT` 拒绝，再用
  `GetSecurityInfo(handle, ...)` 对同一句柄做判定，最后经该句柄读取。

## High-2 修复细节：undo 全链路信任与完整性校验

- **备份目录**：undo 前按输出目录同口径验证（lstat、非 symlink、owner=euid、
  非组/他人可写）；不满足拒绝并报错。manifest 与快照文件同样口径。
- **manifest v2（破坏性格式变更）**：首行 `V\t2`；`S\t<mode8>\t<uid>\t<gid>\t
  <sha256hex>\t<path>`；`L\t<mode8>\t<uid>\t<gid>\t<sha256hex|->\t<target>\t
  <path>`（`-` = 悬空链接）；`N\t<path>` 不变。每追加一条即刷新
  `.manifest.sha256`（0600，临时文件 + rename）；manifest 本身 `fchmod 0600`。
  旧 manifest（无 `V\t2` 首行、S/L 只有 mode+path）会被 undo **明确拒绝并
  报错**（文案含“旧格式 manifest”），绝不按旧语义还原；追加时遇到旧 manifest
  同样拒绝。备份目录是时间戳新目录、旧备份只能由旧版本 undo，这是任务允许的决策。
- **摘要**：undo 时校验 `.manifest.sha256`，缺失/不符即整轮拒绝，摘要打印给用户
  （`undo: manifest sha256: <hex>（共 N 条，摘要校验通过）`）。v2 严格解析
  （字段数、八进制/十进制格式、sha256 格式、路径规范性、重复路径），任一问题整轮拒绝。
- **HMAC/签名：没做**。密钥若放备份目录，攻击者拿到备份即拿到密钥；单文件
  artifact 分发形态下没有可信本机密钥库，硬编码等于明文。只做无密钥 sha256 摘要：
  防单文件损坏/旧备份混用/误操作篡改，不防有准备的攻击者同时改 manifest 与摘要；
  真正的防篡改边界是备份目录信任检查 + 条目 hash 校验，摘要另打印给用户人工核对。
- **denylist**：精确匹配 `/etc/passwd`、`/etc/shadow`、`/etc/gshadow` 及其 `-`
  后缀、`/etc/sudoers`；前缀 `/usr/bin/`、`/usr/sbin/`、`/bin/`、`/sbin/`、
  `/usr/lib/`、`/lib/`、`/lib64/`、`/usr/local/bin/`、`/usr/local/sbin/`、
  `/boot/`、`/etc/sudoers.d/`、`/etc/ssh/`。命中须显式 `--yes`；N 条目（删除）和
  quarantine 还原同样过门。`--yes` 沿用已有全局旗标（fix/auto 的“免确认、允许
  高危项”），undo 时它只放开 denylist 门，不放开信任检查、摘要校验、hash 校验中
  任何一项。
- **无记录 fallback**：默认只还原 manifest 登记且 hash 匹配的文件；
  `--undo-allow-unregistered`（新增）启用后才按镜像还原无记录路径，启用后该条
  仍须镜像可信 + denylist 门，但无 hash/属主校验（已知降级，写在 help 与代码注释里）。
- **每条还原前**过 denylist 门与镜像 hash 校验，失败计入 fails、明确报错、不报成功。

## Medium-1 修复细节：快照/回滚 nofollow 化与 openat 化

- `copy_file_bytes_checked`：源文件经 `open_path_nofollow` 逐段打开（最终分量
  `O_NOFOLLOW`），fstat 与 lstat/expect 比对一致（dev/ino/mode/size）才复制，
  流式算源内容 sha256；镜像落盘 `fchmod 0600`。旧 `copy_file_bytes`（POSIX）
  已删除——唯一调用方就是 `snapshot_into`；Windows 分支原样保留。
- `snapshot_into`：链接目标解析到最终普通文件（最多 8 层，相对目标按链接所在
  目录解析）再 nofollow 复制；普通文件与非悬空链接目标的 sha256 记入快照。
- `read_snapshot_mirror` / `restore_entry`：镜像须过信任口径再经 openat 打开、
  fstat 比对、流式校验 sha256；用户可控命名空间的还原目标先经父目录 openat
  校验、再用 `atomic_write_nofollow` 写；其余路径沿用跟随写白名单；
  `unlink(e->path)` 全部改 `unlink_path_checked`（用户可控路径用已验证父目录
  fd + `unlinkat`）。
- `exec_fs`：`/home/`、Web 根（`/var/www/`、`/srv/`）、`/dev/shm/`、`$HOME` 下的
  路径即使排队用 follow 变体，执行层也强制升级为 nofollow（读 + 原子写），并写日志。
- **follow 白名单**：只有 `/etc` 等 root-owned 系统配置路径允许跟随语义。grep
  核实：生产检查里 follow 排队调用的目标全在 `/etc` 下；家目录
  （`authorized_keys`）、Web 根、Chrome 配置写早已用 nofollow 排队函数——调用方
  无需改，执行层再强制升级一次是纵深防御。

## Medium-2 修复细节：输出捕获上限与 sbuf 守卫

- **每流捕获上限 4 MiB**（`CCS_ENG_MAX_CAPTURE_BYTES`，`posix.c:115`）：取报告
  建议 1–4 MiB 的顶格。调用方实测输出都很小（`systemctl list-unit-files`、
  `ufw status`、单包 `dpkg-query`、`journalctl -n 200` 均 < 100 KiB）；最大的整表
  输出是 `ops` 的 `dpkg-query -W`/`rpm -qa` 全量包列表与 forensics 的
  `tasklist`/`netstat`，忙系统上可达数百 KiB～1 MiB，4 MiB 留 4 倍以上余量；
  同时远低于 `eng_read` 的 64 MiB，单次调用最多占 8 MiB。
- **截断标记**：定值 token `ccs-audit: output truncated`，以标记行追加到 `err`
  （如 `ccs-audit: output truncated: stdout exceeded 4194304 bytes; retained
  first 4194304 bytes of each truncated stream`），调用方用 `strstr(r.err, ...)`
  即可查询。放 `err` 而不是改 `EngResult` 加字段：`windows.c` 用未初始化局部量
  构造 `EngResult`，新增字段在 Windows 构建下会是栈垃圾；标记进 `err` 与现有
  超时注记同例。标记放在超时注记之前，两行并存。不掺进 `out`：调用方常逐行解析
  `out`，标记行会污染判定。超限后继续排空管道（子进程不因写满阻塞）；超时后
  2 秒宽限排空同样受上限约束；`rc=-1` 与普通非零退出的区分、SIGTERM 整个进程组
  →宽限→SIGKILL 均未动。唯一可量化偏差：上限约束的是保留的子进程输出字节，
  引擎自身诊断行（截断标记、超时注记各 < 200 字节）可使缓冲略高，单次总量仍有
  硬界（8 MiB + 约 400 字节）。
- **sbuf 单缓冲上限 256 MiB**（`CCS_SBUF_MAX_CAP`，`util.h:51`）：合法用途上限是
  `eng_read` 的 64 MiB；另核查到 forensics IFEO 节单 sbuf 累积 ≤32 次 `reg query`
  输出，截断后理论最坏约 128 MiB；guesser 整份取证报告回读是另一大额累积点，
  正常 KB～数 MiB。256 MiB 覆盖两处理论最坏且留 2 倍余量。超限/溢出时
  `sb_reserve` 返回 -1，缓冲保持追加前内容（仍 NUL 终止），不再增长，绝不 wrap。
  `sb_addn/sb_add/sb_addf` 由 void 改 int（0=成功/-1=失败）。
- **调用方核查**：`eng_shell/eng_shell_argv` 在 `src/` 下约 70 处调用点逐类核查，
  没有调用方需要超过 4 MiB 的完整输出，不存在“确实需要大输出”的场景——无需临时
  文件或流式解析方案。逐行解析类调用方（`list_enabled_services`、`ufw_status`、
  forensics `tasklist`/`netstat` 等）在截断时理论上会误判，但触发条件是单流输出
  > 4 MiB（正常值低 1–2 个数量级）；未改任何调用方文件，标记已可供后续在这些
  解析处加检查并降级为“不可判定”（见“已知限制”）。

## Medium-3 修复细节：pack 改 zipinfo 精确匹配

`count_zip_entries` 改用 `zipinfo -1` 逐行完整条目名精确比较；zipinfo 不可用/
失败返回 -1（fail-closed，绝不退回 substring）。`main.c` 里已无 `unzip -l`
计数用法；8 处调用点（pack_embed_extra 删旧与校验、cmd_pack ccs-audit.conf
删旧与校验、bake-marker ccs-audit.cp 删旧与校验）全部改传 zip 路径，`-1` 时按
失败处理。`zipinfo` 已确认可用（`/usr/bin/zipinfo`，与 unzip 同属 Info-ZIP）。

## 回归测试

4 个新测试文件，共 **476 个新断言**（统一验证实测；high2 组计数随并发测试成功
复制次数浮动，见下）：

| 组 | runner | 断言（统一验证实测） | 覆盖要点 |
|---|---|---|---|
| crit1 | `run_fix20251205_crit1_selftests` | 55 | 6 种违规模板（报告原文 payload、未选中 profile 尾部藏 `[core]`、顶层 `[checks.*]`、`[core]` 在前、`[scenario]`、档位表段）加载失败；档位表同级恶意 `[core]` 被丢弃；baked 文件 9 钉值锁定、画像段与 cp-debian.conf 尾部逐字节相等；低层恶意值 + baked 加载时钉值胜出 |
| high1 | `run_fix20251205_high1_selftests` | 103 | 谓语/打开/受信加载/custom/TOCTOU 五组：符号链接文件与链接链拒绝、符号链接父目录拒绝、相对路径、检查通过后替换链接再加载拒绝且旧值保留、持有 fd 读到打开时对象 |
| high2 | `run_fix20251205_high2_selftests` | 194（本轮实测；多轮 188–426 浮动） | 合法备份整轮 undo、manifest/镜像/摘要篡改、备份目录信任、旧格式 manifest、N/L 条目、denylist 17 命中 + 8 非命中、默认拒无记录 fallback、真实 txn 写出 v2 备份再 undo、快照 symlink/hardlink 竞态、并发 soak、zip 精确匹配 |
| med2 | `run_fix20251205_med2_selftests` | 124 | 6 MiB stdout/stderr 截断到 4 MiB 且有标记、恰好上限不截断、上限+1 截断、超时洪水截断、sbuf 溢出守卫、正常倍增 |

high2 组 PASS 数浮动是预期的：并发测试（4 子进程 × 50000 次切换 vs 父进程
2000 次复制）的成功复制次数随调度变化；FAIL 0 在所有轮次稳定。另：`--yes`
对敏感目标的端到端成功还原未在进程内测（那会真实写 `/etc/passwd`；本机跑
自检的是 root），只测了判定函数 + 无 `--yes` 拒绝 + 有 `--yes` 时普通还原正常；
敏感目标的 `--yes` 成功路径留待真机/VM 人工验证。

## 负向对照

- **Critical-1（协调员在最终树副本上统一做）**：临时回退预检调用
  （`profile_load_all` 内删掉 `profile_validate_template_dir` 调用）→ crit1
  组由 55 PASS / 0 FAIL 变为 **48 PASS / 7 FAIL**，7 个 FAIL 全在
  `test_template_dir_profiles_only`，其余三组不受影响（high1 103、med2 124 全过）。
  另分片 A 在私有副本实测：回退重放守卫 → 恰好 4 个 FAIL，全在 B 组（4 个恶意
  `[core]` 键全部生效）。
- **High-1（分片 B 私有副本，最终版文件）**：回退 `cfg_open_nofollow` 关键改动
  （openat2 resolve 改 0、逐级解析两处 `O_NOFOLLOW` 去掉）→ 本组由 103 PASS /
  0 FAIL 变为 **83 PASS / 20 FAIL**，20 个全在本组内；回退后仍通过的 E 组“持有
  fd 读到 ORIGINAL”断言符合预期（fd 在替换前已打开）。
- **High-2 / Medium-1 / Medium-3（分片 C 私有副本，最终版文件）**：对照 A 快照
  复制改回跟随 open → 仅 `test_m1_copy_openat` 变红 2 处；对照 B 跳过摘要校验 →
  仅缺摘要测试变红 2 处；对照 C 跳过镜像 hash 比对 → 镜像篡改两案变红 4 处；
  对照 D `count_zip_entries` 改回 strstr → `test_m3_zip_exact` 变红 3 处。
  另有一项未通过的对照尝试如实记录：最初的盲竞态 soak 测试（单进程切换）在回退
  后也未变红——窗口是 lstat→open 之间约 100ns，盲跑 400–2000 次命中概率太低；
  因此补加了确定性的 `test_m1_copy_openat`（中间路径 symlink）作为 openat 的
  可靠对照靶子；soak 测试保留作纵深防御，但其判定力有限，不应单独作为 Medium-1
  的证据。
- **Medium-2（分片 D 私有副本，最终版文件）**：对照 1 回退捕获上限（4 处
  `capture_add` 改回 `sb_addn`）→ 本组由 124 PASS / 0 FAIL 变为 **112 PASS /
  12 FAIL**，变红恰为预期的 12 个；对照 2 回退 `sb_reserve` 守卫 → 整轮自检在
  m6 组后段错误（`make: Error 139`）；独立小证明：基线 `util.c` 下
  `sb_addn(&sb, "x", SIZE_MAX)` → Segmentation fault（exit 139），修复版 →
  `rc=-1 len=0 buf=(nil)`（exit 0）。即旧代码不是“测试变红”，而是直接崩溃——
  守卫把崩溃变成了干净失败。

## 验证中发现的问题（修复时顺带处理）

- **Cosmopolitan 头文件无 `mkfifo` 声明**：`make cp-artifact` 的 cosmo 构建在
  High-1 测试文件两处 `mkfifo` 调用上报 `implicit declaration of function
  'mkfifo'` 而失败（原生 gcc 构建通过；全树 grep 证实此前没有任何文件用过
  `mkfifo`/`mknod`，Cosmopolitan 头文件里两者均无声明）。修复：两处 FIFO 断言
  加 `#ifndef __COSMOPOLITAN__` 守卫、APE 构建下 SKIP（2+4 个断言），原生自检仍
  跑它们；与 `selftest_m6_bake.c` 已有的 `__COSMOPOLITAN__` 守卫同例。修复后
  `make cp-artifact` 全过。
- **并行自检抢全局单实例锁**：分片 D 私有副本验证期间出现
  `test_instance_lock:921/927` 2 FAIL，证实为多份自检并行抢机器全局锁的瞬时争用
  （`ccs_instance_lock` 不用 sbuf/引擎，D 的 diff 够不到它）；协调员统一验证
  单独跑，无此问题。
- **分片 D 私有副本期间 `test_txn_special:740` 1 FAIL**：经“改动全部回退”对照
  证实与 D 无关，系其拷贝时分片 C 正在改共享树 `txn.c`（拷贝到一半的中间态）；
  统一验证单独跑，无此问题。

## 验证

全部在 umask 022 下，逐项记录真实数字（自检命令前加 `umask 022`；本机 shell
默认 umask 0007 下 `test_custom` 段错误是前置缺陷，与本次改动无关）。

- **`make clean && make gcc`**：exit 0，**零警告**。
- **`make selftest`**：**7887 PASS / 0 FAIL**，SKIP 0（组级 summary 求和口径，与
  基线 7411 同口径；新增 476 = crit1 55 + high1 103 + high2 194 + med2 124；
  high2 组计数随并发测试浮动，多轮实测 188–426，FAIL 0 恒定）。m6_bake 组仍为
  SKIP 1（既有 APE 探针跳过，与基线一致）。
- **ASan+UBSan 构建跑自检**（私有副本）：`detect_leaks=0` 全过（总计 FAIL 0，
  4 个新组全绿）；`detect_leaks=1`：**0 内存错误**（无 AddressSanitizer ERROR、无
  UBSan runtime error），泄漏 **4193 字节 / 123 分配**（基线约 3831B/113；
  增量来自新测试文件的 `spath` 测试辅助分配，与 m6_bake/m1_cli/linux2 既有
  `spath` 泄漏同款模式；逐条核查泄漏栈，**没有任何一条的根在新产品代码**
  ——新函数 `profile_validate_template_dir`、`ccs_open_nofollow`、
  `custom_open_checked`、`copy_file_bytes_checked`、`manifest_write_digest`、
  `capture_add` 均未出现在泄漏栈里）。其余泄漏栈均为既有路径（`v2_queue_chmod`
  等 v2 已知 argv 泄漏、`spath` 测试辅助）。
- **`gcc -fanalyzer` 构建**：exit 0，**19 条告警**，与基线 19 条一致，**新代码
  0 条**：`src/engine/posix.c:328` fd 泄漏 ×7（与基线 `posix.c:278` 同类同位置
  族，行号因 Medium-2 新增代码前移；eng_shell 既有管道）、`src/util.c:692/718`
  `dec` 泄漏 ×2（v2 已复核的误报）、`tests/selftest.c` ×6、
  `tests/selftest_m3s_roles.c:878-879` ×2（M3S 已知误报）、
  `src/core/detect.c:402` ×1（M1 已知误报）。
- **`make cp-artifact`**：rc=0，四步全过（含新增的 9 项内嵌钉值 smoke）。
  产物 `dist/ccs-audit-cp-debian.com` **6,101,901 字节**，sha256
  `f7e8ba65a13052f23673acee075138b3607507501d3280d77b34b3d5f410124f`，
  与 `dist/manifest.json` 的 `artifact_sha256` 一致；manifest 的 selftest 行
  为 FAIL 0；内嵌条目 5 个：`/zip/ccs-audit.conf`（即新 baked 文件）、
  `/zip/profiles/debian12.conf`、`/zip/profiles/general-linux.conf`、
  `/zip/fix_tier_defaults.conf`、`/zip/ccs-audit.cp`；`baked_config` 字段为
  `configs/cp-debian-baked.conf`。
- **两组 smoke（全新构建的 artifact，隔离目录）**：
  - (a) 隔离空目录：`show-config --profile cp-debian` rc=0，
    `selected_profile: cp-debian`、`fix_tier: cp-core (source: baked)`、
    `disabled_checks (core): (空) (source: baked)`、`bake_marker: present`、
    `baked_config: present`；`scan` rc=2（有 findings，预期），报告写进默认
    `./ccs-audit-out`。
  - (b) 隔离空目录 + 恶意 CWD `configs/profiles/zz-evil.conf`（报告原文 payload：
    `disabled_checks = users`、`output_dir = /tmp/ccs-cwdtest2-injected-out2`、
    `destructive = true`、`quarantine_enabled = false`、
    `custom_allow_cmd_empty = true`、`local_deb_dir = /tmp/evil-debs`）：
    `show-config` rc=0，`disabled_checks (core)` 仍为空（baked）、输出与 stderr
    中 0 处 `evil` 字串；`scan` rc=2，`users` 检查为 `[PASS]`（不是
    `[DISABLED]`）；`/tmp/ccs-cwdtest2-injected-out2` 与 `/tmp/evil-debs` 均未
    生成；报告写进默认 `./ccs-audit-out`。审查报告的复现场景已被堵死。
    （注：smoke 脚本初版用 `--show-config` 旗标形式调用，实际跑的是 scan
    附 show-config 前导，rc=2 是 scan 有 findings 的退出码；已另用纯子命令形式
    `show-config --profile cp-debian` 复核，两组均为 rc=0。）
  - 同一 smoke 对修复前（pristine tarball）artifact 的负向对照（分片 A 私有
    副本实测）：`show-config` 显示 `disabled_checks (core): users (source:
    builtin-template)`，扫描把报告写进 `/tmp/ccs-cwdtest2-injected-out2/`，
    报告内 `users` 为 `[DISABLED]`——审查报告的复现被原样重现，证明 smoke 能
    抓住这个 bug；事后已清理全部 smoke 目录与恶意输出目录。

## 已知限制 / 待办

- **Windows 侧缺口**：High-1 Windows 分支未修（无 MinGW 工具链可验证；见上）；
  Medium-2 Windows 引擎 `run_process`（`src/engine/windows.c:190`）的
  `sb_addn` 同样无上限，未覆盖——sbuf 256 MiB 上限对它构成纵深防御（每流最多
  256 MiB 而非无限），但 4 MiB 精确上限与截断标记未覆盖 Windows；需另派
  Windows 分片。
- **模板文件仍以路径 `fopen` 打开（无 `O_NOFOLLOW`）**：Critical-1 预检只约束
  内容，不约束打开方式；符号链接/TOCTOU 属于 High-1 的领地，但 High-1 的受信
  路径只覆盖了 `CFG_SRC_CONFIG` 来源，模板（`CFG_SRC_BUILTIN_TEMPLATE`）层仍
  是普通 open（单 fd 解析，不二次打开）。残余风险已被预检 + 重放守卫兜底
  （换入的恶意 `[core]` 仍会被丢弃），完整 nofollow 化模板加载是后续工作。
- **档位表 CWD 回退报告没提**：`config.c` 的 `cfg_load_fix_tier_defaults()`
  在找不到 sibling 表时会读 `./configs/fix_tier_defaults.conf`；Critical-1 (f)
  只在 `profile.c` 内堵了纯部署形态这条路，其余形态（显式 env / exe 旁 /
  原生开发）仍走既有查找序，残余风险已写进代码注释。
- **HMAC/签名未做**（见 High-2 设计决策）；`--yes` 对敏感目标的端到端成功还原
  未在进程内测（见“回归测试”）；undo 的整轮备份生成时若 manifest 已是旧格式则
  拒绝追加（v2 破坏性变更，旧备份只能由旧版本 undo）。
- **Medium-1 残余缺口**（已写进代码注释）：① `atomic_write` 内部 mkstemp/rename
  仍按路径字符串操作，父目录校验与 rename 之间仍有竞态窗口（但 rename 替换的是
  目录项本身，不会写到链接目标）；② mirror 父目录的 `mkdir_p` 仍按路径创建
  （受备份目录信任检查约束）；③ quarantine 移动仍用 rename/
  `move_file_preserving` 路径语义（无 hash 可验，以备份目录信任为边界）；④
  exec 层强制 nofollow **不含 `/tmp` 与 `/var/tmp`**：工具自检沙箱与既有“经
  链接写目标”语义测试都在 `/tmp` 下，且生产检查无 follow 动词写 `/tmp`；
  `/tmp` 的快照/还原仍受 nofollow 复制 + openat 父目录校验保护，exec 层跟随写
  `/tmp` 是已知残余缺口。
- **Medium-2 后续跟进点**：逐行解析类调用方（`list_enabled_services`、
  `ufw_status`、forensics `tasklist`/`netstat` 等）截断时理论上会误判，应在这些
  解析处加 `strstr(r.err, "ccs-audit: output truncated")` 检查并降级为“不可判定”；
  `ops.c` 的 `ops_pkgs` 只在 `rc != 0` 时才打印 `r.err`，`who` 回退分支完全不打印
  `err`——这两处即使有标记也不会展示给用户。同类隐患 `sv_push`（`util.c`，
  `sv->cap *= 2` 后 `xrealloc`）与旧 `sb_reserve` 是同一类乘法溢出模式，不在
  Medium-2 范围内，未动。
- **macOS**：审查报告 Medium-4 的 87 FAIL 不是回归（macOS 不是声明支持平台），
  本次未追 macOS 的失败；但交付前仍须在**真实 Linux VM/systemd 环境**跑完整
  selftest、scan/fix/auto、rollback/undo，以及在**真实 Windows 11 靶机**验收后
  再解除或保留 experimental 标记。M7 实测仍阻塞在用户提供 CP19 TR2 Debian 12
  镜像 + 官方 Answer Key（本机无虚拟化），本次未假装已做。
- **其余既有延期项未变**：CWD fallback hard gate 已由本次 Critical-1 关闭（不再是
  延期项）；`test_custom` umask 0007 段错误（前置缺陷）、fanalyzer 19 条既有告警、
  既有 LSan 泄漏、secedit 残余 TOCTOU、Q9 “notify” 语义未定、M6 资源预算未完全
  落地、cosmocc 无上游官方 sha256，均与本次改动无关，未动。
- **v2 语义保持**：authorized_keys 白名单仍是完整 key blob 或 MD5 指纹（未恢复子串
  匹配）；已冻结的 sudoers afix 链未动；报告 §3 列出的好设计（argv 直传、子进程
  环境净化、超时进程组终止、输出目录信任检查、单实例锁、终端脱敏、schema
  validation、Windows 修复默认禁用）均未倒退。
