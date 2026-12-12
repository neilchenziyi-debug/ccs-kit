# BSD 路径与语义定死（M3 + M5）

日期：2026-11-15
范围：`src/vendor/bsd/checks.c`（10 项）、`src/engine/posix.c` 的 BSD 分派、
`make bsd-native` 构建。FreeBSD 为主，OpenBSD 兼顾（原生构建是主路径，见 §6）。
本文档把设计文档（v1）§4/§5/§6/§7 在 BSD 侧未写细的路径与语义一次定死；
与本文冲突时以本文为准（BSD 侧）。

## 1. 检查项与配置键（[bsd.*] 分段）

| id | 名称 | 配置键（段.键，缺省） |
|---|---|---|
| bsd_login_conf | login.conf 账户策略 | `bsd.login.min_password_len`（14）、`bsd.login.max_password_days`（90） |
| bsd_sshd_baseline | sshd 基线 | `bsd.ssh.max_auth_tries`（4） |
| bsd_rc_services | rc 服务基线 | `bsd.services.deny_services`（telnetd ftpd nfsd rpcbind）、`bsd.services.business_allowlist`（空） |
| bsd_sysctl | 内核参数 | `bsd.sysctl.params`（空=内置 FreeBSD 基线） |
| bsd_pkg_audit | 软件包漏洞审计 | —（检测项，fix 恒返回 2 跳过） |
| bsd_core_perms | 核心文件权限 | `bsd.permissions.file_modes`（空=内置基线） |
| bsd_accounts_baseline | 账户基线 | `bsd.accounts.expected_users`（空=不比对）、`bsd.accounts.wheel_members`（空=仅报告现状）、`bsd.accounts.remove_unexpected_users`（false，还需 `[core] destructive=true`） |
| bsd_authorized_keys | SSH 授权密钥 | `bsd.ssh.authorized_keys_whitelist`（空=不判定，fix 跳过；条目=完整 key blob 或 MD5 指纹，可带 MD5: 前缀；注释不参与判定；无法解析的行视为未授权） |
| bsd_cron_persistence | cron 持久化 | `[core] destructive` / `quarantine_enabled`（同 Linux 语义） |
| bsd_rc_local | rc.local 持久化 | `[core] quarantine_enabled` |

路径根钩子：全部文件路径经 `CCS_AUDIT_ROOT` 环境变量加前缀（与 Linux checks
同名同语义），默认恒等；仅供 VM 沙箱/离线验证，正式 ROOT_PREFIX 支持与否
仍是设计 §11 开放问题。

BSD 特有路径约定：

- 口令数据库文件是 `/etc/master.passwd`（0600），`/etc/passwd` 是其公开投影
  （口令字段应为 `*`）；组文件 `/etc/group`，wheel 组语义等价 root 组。
- cron spool 是 `/var/cron/tabs`（兼容 `/var/spool/cron/crontabs`）；
  周期脚本目录 `/etc/periodic/{daily,weekly,monthly}`。
- sysctl 持久化文件 `/etc/sysctl.conf`（`key=value` 行，启动时由 rc 应用）。
- login.conf 变更后必须 `cap_mkdb /etc/login.conf` 重建数据库才生效
  （fix 已排队为 RUN_REQ 步骤，argv 直传）。

## 2. 配置查找（沿用设计 §7，不另设 BSD 路径）

查找顺序不变：`--config` 显式指定 → `/zip/ccs-audit.conf` 内嵌（仅
cosmopolitan 构建）→ **exe 所在目录**的 `ccs-audit.conf` → `/etc/ccs-audit.conf`。
不用 cwd（防不可信目录植入配置）。BSD 上不存在 Windows 的 `%PROGRAMDATA%`
等价问题：系统级配置就定死为 `/etc/ccs-audit.conf`，exe 目录级由
`eng_self_dir`（§4）支撑。

## 3. 备份与输出路径（沿用设计 §6）

- 备份目录：`/var/backups/ccs-audit/<时间戳>/`（chmod 700）；非 root 运行
  时回退到输出目录 `./ccs-audit-out/` 下，与 Linux 同一协议。
- 报告 `./ccs-audit-out/report-<时间戳>.txt`、修复日志
  `./ccs-audit-out/fix-<时间戳>.log`；undo 协议不变
  （`undo <备份目录> [绝对路径...]`，含 `/quarantine/` 前缀还原）。
- BSD 的 `/var/backups/` 本就是系统自带备份目录惯例，无需另设路径。

## 4. eng_self_dir 各系统实现（posix.c 定死）

| 系统 | 实现 |
|---|---|
| Linux | `readlink("/proc/self/exe")` 后取目录（M1 既有，不变） |
| FreeBSD | `sysctlbyname("kern.proc_pathname", ...)` 取全路径后取目录（NetBSD 同名 sysctl，将来同路） |
| OpenBSD | 无该 sysctl：`argv[0]` + PATH 搜索回退。argv[0] 由 main 启动时经 `eng_set_argv0(argv[0])` 保存到 engine 全局；含 `/` 时直接 `realpath` 取目录，否则逐 PATH 目录找同名可执行文件再 `realpath`。未设置 argv[0] 时回退 `getprogname()` 再走 PATH 搜索；全部失败返回 -1（配置查找自动落到 `/etc/ccs-audit.conf` 一级，不算致命） |
| 其他 | 返回 -1 |

注意：OpenBSD 路线的结果可信度低于 sysctl 路线（argv[0] 可被调用方伪造），
它只影响"exe 目录级配置查找"这一级的命中，不影响 `/etc` 级与显式 `--config`。

## 5. 服务语义：eng_service 的 BSD 分派（posix.c 定死）

vendor 不分叉：scan 用 `ENGSVC_IS_ENABLED/IS_ACTIVE` 查询，fix 经 SVC 动词
排队 `STOP/DISABLE`。engine 内部按编译期系统分派（argv 直传）：

| op | FreeBSD | OpenBSD |
|---|---|---|
| DISABLE | `sysrc <unit>_enable=NO` + `service <unit> stop` 组合步骤（stop 非零可容忍，仅 exec 失败算错）。变量名清洗：非字母数字转 `_`，`.service` 后缀先剥离 | `rcctl disable <unit>` |
| STOP | `service <unit> stop`，失败再试 `onestop` | `rcctl stop <unit>` |
| IS_ENABLED | `sysrc -n <unit>_enable`，输出 YES/TRUE/ON/1 为启用；变量未设/其他值一律"未启用"（返回 1） | `rcctl get <unit> status`，输出 `on` 为启用，否则返回 1 |
| IS_ACTIVE | `service <unit> status` 的 rc：0=运行（返回 0），非 0=未运行/不存在（返回 1） | `rcctl check <unit>` 的 rc：0=运行，非 0=未运行（返回 1） |
| MASK | **降级**：见下 | **降级**：见下 |
| KILL | 不支持：返回负值并在 diag 注明（无 cgroup 范围语义，不 pkill 全机） | 同左 |

**MASK 降级语义（定死）**：BSD 的 rc 体系没有 systemd mask（"禁用且不可被
依赖拉起"）的等价物。`ENGSVC_MASK` 在 FreeBSD/OpenBSD 上执行与 DISABLE
相同的动作（FreeBSD：sysrc 禁用 + service stop；OpenBSD：rcctl disable +
stop），返回 0，并在 `diag.err` 中写入" MASK 降级：…无 mask 语义，已按
禁用+停止执行"的说明（此场景 diag 在成功时也填充，是"成功置空"常规约定的
明示例外；txn 层当前仅在失败时打印 diag，故该说明主要供直接调用方与
将来 txn 层展示）。被其他单元依赖拉起的风险在 BSD 上无法完全消除，
报告/验收时不得把 MASK 写成与 systemd 等价。

查询回退：`bsd_rc_services` 的 scan 在 engine 查询返回负值时（例如在
非 BSD 构建上做沙箱验证），回退解析 `/etc/rc.conf.local` → `/etc/rc.conf`
的 `<unit>_enable`（后者文件优先），只能判定启用状态，运行状态未知时
降为 WARN，不冒充已判定。

## 6. 防火墙语义：eng_fw_rule 的 pf 降级（定死）

FreeBSD/OpenBSD 的防火墙是 pf，但 `eng_fw_rule` 的规则载荷抽象
（统一格式 vs 平台原生串）是设计 §5 留给 M3 的前置决定，本期**不定**，
故 pf 分派如实降级：

| op | 实现 |
|---|---|
| STATUS | `pfctl -s info`：输出含 `Status: Enabled` 返回 0，否则 1；exec 失败返回负值 |
| ENABLE | `pfctl -e`；输出/错误含 "already enabled" 视为成功 |
| ADD / DEL | **返回负值（不支持）**。理由写死：pf 规则是带锚点/表/状态的规则集文件语义，与 ufw 的"一条规则串"模型不等价；在载荷抽象定案前透传任何串都是盲目执行。将来定案路径：规则集文件经 FS_WRITE 落盘 + `pfctl -f` 加载 + VALIDATE，届时再开放 ADD/DEL |

BSD vendor 当前没有任何检查项排队 FW 的 ADD/DEL（bsd 包内无防火墙项），
故该降级不影响 10 项的 scan/fix 闭环。

## 7. pkg audit 的离线语义（定死）

- FreeBSD：`pkg audit`（argv 直传）。输出/错误含 `vulnxml` 不可用特征
  （离线或未 `pkg audit -F` 同步）→ `F_UNSUPPORTED` 并注明原因；
  pkg 工具 exec 失败 → `F_UNSUPPORTED`；汇总行 `N problem(s)` 的 N>0 →
  FAIL 并摘录命中行；N=0 或 rc=0 无问题行 → PASS。
- OpenBSD：无 pkg audit 等价物（`pkg_check` 只做文件系统一致性），
  恒 `F_UNSUPPORTED` 并注明原因。
- fix 恒返回 2（跳过）：升级受影响包涉及版本与停机窗口决策，不自动排队。

## 8. bsd-native 构建（OpenBSD 主路径）

设计 §8：APE 在 OpenBSD 的官方支持窗口约 7.0–7.4，现行稳定版几乎必走
原生构建，故 **OpenBSD 以 bsd-native 为主路径**；FreeBSD 视验证项 4
（APE 加载实测）结果决定 APE 还是原生。

原生构建命令形态（在 BSD 主机上，clang 静态编译）：

```sh
clang -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
      -Wall -Wextra -Wpedantic -O2 -static \
      -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/bsd \
      -o ccs-audit.bsd <源文件清单>
```

应包含的源文件清单（协调者集成 Makefile 时用；与 Linux 构建的差异只有
vendor 换成 bsd、且 registry 需要按平台选表）：

```
src/util.c
src/engine/posix.c
src/config.c
src/core/txn.c
src/core/registry.c      （需协调者把 registry_all 改为按 eng_probe 选 bsd_checks 表）
src/ui.c
src/report.c
src/vendor/bsd/checks.c
tests/selftest.c
src/main.c               （需在启动时调 eng_set_argv0(argv[0])，OpenBSD eng_self_dir 依赖它）
```

注意（集成待办，不在本期文件所有权内）：

1. `registry.c` 当前写死拼接 `linux_checks`；BSD 构建需按平台选表
   （`eng_probe()->os` 为 FreeBSD/OpenBSD 时用 `bsd_checks`/`bsd_checks_count`），
   且 registry 的修复依赖序表应补 BSD id（未命中默认靠后，不影响正确性）。
2. `main.c` 需在启动早期调用 `eng_set_argv0(argv[0])`（全平台无害，
   仅 OpenBSD 路径消费）。
3. `config.c` 的默认配置模板（init-config 输出）宜补 `[bsd.*]` 段注释，
   键名以本文 §1 表为准。
4. Makefile 的 `bsd-native` 目标当前仍用 Linux vendor 与 `-Isrc/vendor/linux`，
   集成时按上表替换为 bsd vendor，并给 SRC 做平台变量化。

## 9. 本期验证状态（如实标注）

- 已做：`checks.c` 原生 gcc `-fsyntax-only`（项目 flags + `-Isrc/vendor/bsd`）
  零警告；`posix.c` Linux 构建零警告；`posix.c` 的 FreeBSD/OpenBSD
  `#ifdef` 区块用 `-D__FreeBSD__`/`-D__OpenBSD__` + `tests/bsdstub/`
  最小桩头（`sys/sysctl.h`、`sys/_types.h`）做 `-fsyntax-only`，均零警告。
- 未做（无 BSD 环境）：FreeBSD/OpenBSD 真机/VM 运行验证（scan/fix 闭环、
  sysrc/rcctl/pfctl 实际行为、cap_mkdb、pw/useradd argv 形态）；
  设计验证项 4（APE 在 FreeBSD/OpenBSD 当前稳定版的加载情况）。
  这些结论不得在 VM 验收前宣称已通过。
