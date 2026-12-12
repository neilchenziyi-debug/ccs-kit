# Windows 等价路径定死（M2）

设计文档 §6/§7 要求 M2 前定死 Windows 侧路径。本文件即定案，
与 Linux 布局同构（同一语义、同一相对结构，只换根与分隔符）；
`src/engine/windows.c` 与 `src/vendor/windows/checks.c` 按此实现，
后续不得另起一套。

## 总表（Linux → Windows）

| 用途 | Linux（§6/§7） | Windows（定死） |
|---|---|---|
| 系统级配置 | `/etc/ccs-audit.conf` | `%PROGRAMDATA%\ccs-audit\ccs-audit.conf` |
| exe 同目录配置 | `<exe 目录>/ccs-audit.conf` | `<exe 目录>\ccs-audit.conf`（同名） |
| pack 内嵌配置 | `/zip/ccs-audit.conf` | `/zip/ccs-audit.conf`（zipos 路径不变） |
| 备份根 | `/var/backups/ccs-audit/<时间戳>/` | `%PROGRAMDATA%\ccs-audit\backups\<时间戳>\` |
| 报告 | `./ccs-audit-out/report-<时间戳>.txt` | `.\ccs-audit-out\report-<时间戳>.txt` |
| 修复日志 | `./ccs-audit-out/fix-<时间戳>.log` | `.\ccs-audit-out\fix-<时间戳>.log` |
| 单实例锁 | （M2 起全平台补，见下） | `%TEMP%\ccs-audit-<user>.lock` |

时间戳格式与 Linux 相同：`%Y%m%d-%H%M%S`（本地时间）。
`%PROGRAMDATA%` 环境变量缺失时回退字面量 `C:\ProgramData`。

## 配置查找顺序（§7 的 Windows 映射）

1. `--config` 显式指定（压倒一切，与 Linux 相同）
2. `/zip/ccs-audit.conf`（pack 产物内嵌，仅 cosmopolitan 构建）
3. exe 所在目录下的 `ccs-audit.conf`（经 `eng_self_dir` /
   `GetModuleFileName` 取得，与 Linux 同一级）
4. `%PROGRAMDATA%\ccs-audit\ccs-audit.conf`（对应 `/etc/ccs-audit.conf` 级）

**不用 cwd**：与 Linux 同一理由——避免在不可信目录以管理员身份运行
`ccs-audit` 时被该目录植入配置。报告/日志落在 `.\ccs-audit-out\`
是输出而非输入，不受此限（与 §6 Linux 行为一致）。

## 备份目录与权限（chmod 700 的 Windows 对应）

- 主路径：`%PROGRAMDATA%\ccs-audit\backups\<时间戳>\`。备份含
  shadow 等价敏感副本（注册表导出、hosts、配置文件），权限语义
  与 Linux 的 chmod 700 对齐为 **ACL**：
  - 禁用继承（protected DACL）；
  - 仅 `NT AUTHORITY\SYSTEM`、本地 `Administrators` 组与创建者
    （owner）授予 Full Control，其余主体无任何权限。
  - 实现注记：M2 代码层只负责建目录与落文件；ACL 收紧动作
    （`icacls /inheritance:r /grant:r SYSTEM:F Administrators:F` 等价
    API 调用）在 txn_round 落地 Windows 时按本节执行，VM 验收时核对。
- 非管理员回退（对应 §6「非 root 时回退到输出目录」）：
  无权写 `%PROGRAMDATA%\ccs-audit` 时，备份根回退为
  `.\ccs-audit-out\backups\<时间戳>\`，并在报告中注明回退
  （回退目录的 ACL 继承 cwd，不再保证 700 等价，报告须提示风险）。

## undo 布局（与 Linux 同构）

备份目录内部结构逐项对应，`undo` 协议不变：
`ccs-audit undo <备份目录> [绝对路径...]`。

```
<备份目录>\
├── manifest            快照清单（格式与 Linux 相同：每行一条
│                       「原路径<TAB>mode」；mode 列在 Windows 存
│                       文件属性低位，仅用于还原只读属性，
│                       不做 POSIX 权限语义）
├── .txn-<检查项id>\    逐项文件级快照（与整轮快照的关系、fail-hard
│                       规则与 Linux 相同；undo 时不参与整目录还原）
├── quarantine\         隔离区，保留原路径结构；盘符展开为顶层目录：
│   └── C\Users\...     原路径 C:\Users\... → quarantine\C\Users\...
└── <原路径镜像>        普通文件快照同理（盘符 → 顶层目录，冒号去掉）
```

- 路径参数以 `/quarantine/` 前缀还原隔离物的协议在 Windows 上
  写作 `quarantine\` 前缀（命令行给出 `/quarantine/C:\...` 时
  按剥离前缀后映射 `quarantine\C\...` 处理，两种写法都接受，
  还原目标均为原绝对路径）。
- 一致性声明与 Linux 相同：按请求路径还原到该备份目录快照状态，
  不保证跨项修改的全局一致性；完全回退按时间戳逆序整目录 undo。

## 单实例锁

- 路径：`%TEMP%\ccs-audit-<user>.lock`，`<user>` 为 `%USERNAME%`
  经清洗后的值（只保留 `[A-Za-z0-9._-]`，其余字符替换为 `_`；
  `%USERNAME%` 缺失时用 `unknown`）。
- 语义（与 Linux 同一份）：以独占创建（`CREATE_NEW`）取得，
  进程退出删除；已存在则拒绝第二个实例进入 fix（scan 只读不加锁）。
  锁文件内容写 PID 与启动时间，仅供人工排查，程序不据此抢锁
  （陈旧锁由用户确认后手动删除，不做自动过期——与防互踩的
  保守取向一致）。

## 已知限制（留 M2 VM 验收）

- 长路径：M2 不使用 `\\?\` 前缀，路径按 `< 260` 字符（MAX_PATH）
  假设；深层 quarantine 路径可能超限，VM 验收时实测，超限再议。
- `%TEMP%` 在服务/计划任务上下文中指向系统 Temp，与交互用户
  的锁文件不在同一目录——单实例锁只防同一用户会话内的并发，
  跨会话并发由备份目录时间戳隔离兜底（与 Linux 的 /tmp 锁同一边界）。
