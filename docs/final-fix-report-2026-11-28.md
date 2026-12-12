# 终修报告（2026-11-28）

基线：用户提供的第二份工程（"y"，已含 manifest fail-hard、SIGINT/SIGTERM 收口、
systemd 输出白名单、strict 先 STOP、sshd 先校验后 reload、离线 PKG_INSTALL 按设计、
JSON {id,sev,msg}、RUN 步骤快照防线等）。本轮在其上补齐外部审查剩余项。

## 本轮改动

| 项 | 改动 |
|---|---|
| RUN 快照防线补全 | `ln`（只登记链接名，目标如 /dev/null 不快照）、`truncate`、`tee`、`touch` 纳入 `run_step_snapshot_guard` |
| 还原写文件加固（新发现） | 回滚被 `ln -sf` 替换成符号链接的原文件时，旧逻辑会顺着链接写到目标（实测覆盖了 /dev/null）。现：`atomic_write` 拒绝写非普通文件；`restore_entry` 还原普通文件前先摘掉当前符号链接。`snap_operand` 不再快照设备/管道/套接字 |
| custom 文件信任 | 加载前过 `cfg_privileged_file_trust_ok`（与配置文件同口径），root 运行另查父目录不被组/他人写；失败拒绝加载 |
| 输出目录安全 | 须为真目录、属主=当前用户、非组/他人可写，新建 0700；备份目录跟随 `output_dir`；不满足拒绝使用 |
| id 唯一守卫 | `registry_check_unique_ids()`：同表/跨平台重复 id 启动即 fail-fast；selftest 守护 |
| txn id 校验 | `txn_new` 统一校验 item id（`[A-Za-z0-9_.-]`，不含 `..`），内置与 custom 共用 |
| Windows stdin | 写线程并发喂 stdin，与双管排空同时进行（原先先写后读，存在死锁风险） |
| Windows 配置路径 | 增加 `%PROGRAMDATA%\ccs-audit\ccs-audit.conf`（缺失回退 `C:\ProgramData`），同样过信任校验 |
| Windows 账户识别 | Guest/Administrator 按 RID 501/500 经 `Get-LocalUser` 识别；Administrators 组按 SID S-1-5-32-544；不再依赖账户名与英文 `net user` 输出 |

## 已知限制 / 声明

- **scan 并非严格只读**：`users` 检查会把 shadow 指纹写入输出目录（继承 bash 版语义）。
  这是对"scan 不改任何东西"的显式豁免，仅写输出目录，不改系统。
- RUN 快照防线只覆盖按操作数可识别的文件；目录级操作（`rm -rf` 目录、`chown -R`、
  `find -exec`）无法逐文件回滚，仅记警告。
- Windows 代码（含本轮三项）未经真机验证：本环境无 Windows/mingw，仅 Linux 下编译通过与
  既有 selftest 通过。Windows 备份根仍使用 POSIX 路径分支，需随 M2 真机验收一并改为
  `%PROGRAMDATA%\ccs-audit\backups\`。
- 未做：设计文档终审中提出的 REG_SET 类动词（Windows 注册表/策略类修改的快照与回滚）、
  `ONFAIL_TRY_NEXT` 真值表、RUN 动作 `touches[]` 显式声明等文档级补充。

---

# 第二轮：深入审查报告（H1–H5 / M1–M8 / 低危）处理情况

| 编号 | 状态 | 处理 |
|---|---|---|
| H1 超时旁路 | 已修 | 三路管道关闭后改为带截止/中断检查的 `waitpid(WNOHANG)` 轮询，超时落入统一终止分支（SIGTERM 进程组→宽限→SIGKILL）。回归：`sh -c 'exec 1>&- 2>&-; sleep 30'` + 2s 超时必须在 10s 内返回 rc=-1 |
| H2 非 TTY 绕过高危确认 | 已修（未端到端触发） | 高危项无 `--yes` 时，TTY 下逐项确认、非 TTY 一律跳过。`--only` 只表示选谁。容器内 `users` 无可修复项，无法实跑触发，仅代码审阅 |
| H3 quarantine 跨文件系统 | 已修 | 流式复制（64KiB 块）→ fsync → 恢复 mode/owner/group/时间戳/xattr（含 POSIX ACL）→ rename → 全部成功才删原件；符号链接按链接本身重建；undo 还原共用同一函数。回归在 /dev/shm（独立 tmpfs）上实测属主/权限/mtime。**未做**：超大文件阈值/显式确认 |
| H4 单实例锁 | 已修 | root 用 `/run/ccs-audit`（回退 `/var/lib/ccs-audit`），非 root 用 `$XDG_RUNTIME_DIR` 或 `/tmp/ccs-audit-<uid>/`；目录须真目录、属主=euid、非组/他人可写；锁文件 `O_NOFOLLOW`，校验普通文件/属主/nlink；"已有实例"与"锁位置不可信"分开报错；`undo` 也取锁 |
| H5 Windows 事务缺失 | **仅保守处理** | `REG_SET`/`POLICY_SET` 事务动词**未实现**。Windows 真实 `fix`/`auto` 默认拒绝，需 `--experimental-windows-fix`（`--dry-run` 不受影响）；备份根改 `%PROGRAMDATA%\ccs-audit\backups\`；输出目录拒绝重解析点 |
| M1 路径规范 | 已修 | `txn_path_safe`：绝对、无 `..`、无空分量、无控制字符，在快照/quarantine/undo（含 manifest 条目与用户给的路径）入口 fail-closed。manifest 仍是 tab 分隔，靠入口拒绝含 tab/换行的路径保证可解析（未换编码） |
| M2 Windows 输出目录 | 部分 | 已拒绝重解析点；ACL（他人可写）校验未做 |
| M3 custom | 已修 | `file_contains` 的 text 含正则元字符时不再追加原文（跳过并提示人工）；`list-checks --platform` 现在加载并列出 custom；custom id 与内置/文件内重复报错 |
| M4 findings 截断 | 已修 | 按实际长度动态分配，单条 1MiB 上限并显式标注"已截断" |
| M5 diff-scan | 已修 | 严格解析 `[{id,sev,msg}]`（逐对象成员、字符串值内的 `"id"` 不再误匹配、代理对正确、尾部多余内容/缺字段/非数组一律拒绝）、16MiB 上限 |
| M6 扫描资源预算 | **未做** | 统一遍历缓存、条目数/耗时预算、流式读未实现 |
| M7 OOM / 回滚失败 | 部分 | 回滚有文件还原失败时保留本项快照目录并输出恢复指引。`xmalloc` OOM 仍直接 exit(1)，未改成可返回错误的分配 |
| M8 CI | 已修 | APE 步骤拆成"获取工具链（容忍失败）"与"构建+selftest（成功获取后失败即红）"；新增 ASan/UBSan 作业。BSD/Windows 真机验证仍无 |
| 低危 1 | 已修 | `cfg_get_int` 含尾部垃圾时报警并回落默认值 |
| 低危 3 | 已修 | chpasswd 后校验的 grep 对用户名做 ERE 转义 |
| 低危 4/5 | 已修 | 终端 UI 与报告同一脱敏出口；`mask_secrets` 带引号值遮到配对引号，无引号值遮到行尾 |
| 低危 9 | 已修 | scan 提示改为注明 `users` 会写 shadow 指纹 |
| 低危 2/6/7/8/10/11 | 未做 | 系统文件 strtol 全量校验、LSan 泄漏、父目录 fsync/xattr、`eng_write` 非原子、init-config/pack 输出路径、`registry_fix_order_index` 复杂度 |

## 验证

- Linux 原生 gcc：selftest 0 FAIL；ASan+UBSan 构建 selftest 0 FAIL / 无 runtime error（`detect_leaks=0`）。
- 新增回归：超时旁路、跨文件系统 quarantine、锁文件符号链接、路径规范、custom 冲突、
  findings 长证据、diff 严格解析、mask 含空格。
- 未在真机验证：Windows 全部改动（含第一轮）、BSD。
