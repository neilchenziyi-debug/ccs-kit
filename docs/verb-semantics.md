# 动词语义表（txn.c 实现规格）

来源：设计文档 §3 对 bash 版 `apply_actions`/`_apply_one` 语义的迁移规定。
bash 原版按用户红线不作实现期参考，本表即 C 版的唯一规格；每条均有 selftest 守护。

## 通用规则

- 本表所称“还原”即**文件级快照还原 + 部分服务逆向恢复**（best-effort）；
  “事务”一词不再用于承诺全量回滚：递归删除、账户、包管理、防火墙、
  挂载等变更不在快照覆盖内（见下）。
- 一批 = 一个检查项的动作队列，按排队顺序执行；逐项提交，不存在合并批次。
- 写文件一律：先快照（本项 `.txn-<item>` + 整轮备份目录各一份，整轮只记首次）→
  同目录临时文件写 + fsync + rename（原子替换）。默认 FS 动词（跟随模式）：
  符号链接写其真实目标，不替换链接本身（仅用于 root 持有目录下的系统文件）。
  用户可控命名空间（用户家目录、Web 根等）上的 FS 动词用 nofollow 变体：
  目标是符号链接时拒绝执行（不跟随写、不替换链接本身），返回失败。
- RUN_REQ / VALIDATE / PKG_INSTALL / FS / SVC / FW 任一失败 → 立即停本项队列，
  用本项文件级快照还原本项文件修改（新建文件删除），本项计失败；上层继续下一项。
  还原覆盖边界：快照覆盖文件内容、链接本身、属主与 mode，以及目录自身的
  mode/uid/gid（目录树快照，见下）；服务、防火墙、包管理、账户/进程等不在
  快照还原覆盖内——这类动作在 dry-run 与日志中标注“（不可回滚）”；SVC 的
  DISABLE/MASK/STOP/KILL/RELOAD/ENABLE/START/UNMASK 在失败时尝试按记录的原
  active/enabled 状态做逆向恢复（DISABLE↔ENABLE、MASK↔UNMASK、STOP/KILL→START、
  START→STOP、RELOAD→STOP；best-effort，失败计入还原失败数，不谎报“已还原”）。
  递归权限修改（`chmod -R`/`chown -R`/`chgrp -R`/`cp -r`）与 `find -exec` 有
  受限目录树快照覆盖（文件内容+模式/属主、目录自身模式/属主；上限 512 个文件、
  共 32 MiB，超限拒绝执行）；递归删除在隔离开启时走隔离、隔离关闭时须双确认
  （配置 `allow_recursive_delete=true` + 本次运行 `--confirm-recursive-delete`）
  + 树快照。
- RUN 失败只记日志，不中止、不还原。
- 前序项已成功的修改永不被后项失败撤销（还原只用本项快照）。
- 本项快照目录创建失败 → txn_new 返回 NULL（fail-hard），本项直接计失败，不降级。
- QUARANTINE 不参与还原：隔离物留在 `<备份目录>/quarantine/<原绝对路径>`，走 undo 还原。

## FS 动词

| 动词 | 参数 | 语义 | 幂等判据 |
|---|---|---|---|
| FS_SET | path, key, line | 首个 key token（空白或 `=` 分隔，跳过注释行）匹配的行整行替换为 line；无匹配则追加。key token 比较为 ASCII 大小写不敏感（与读侧 kv_find_ci 一致：文件中键的大小写写法不影响命中） | 目标行已等于 line 时无修改 |
| FS_APPEND | path, line | 行尾追加 line | 整行已存在则无修改 |
| FS_WRITE | path, content | 整文件替换；文件不存在则新建（还原时删除） | 内容相同无修改 |
| FS_COMMENT | path, ere | 匹配 ere 的未注释行加 `#` 前缀 | 已注释行跳过 |
| FS_INSERT_BEFORE | path, anchor_ere, line | 在首个匹配锚点的行前插入 line；**锚点未命中 = 无操作**（返工 #2，bash 语义，禁止追加到文件末尾） | line 已存在则无修改 |
| FS_INSERT_AFTER | path, anchor_ere, line | 同上，插到锚点行后 | 同上 |
| FS_BUMP_SUCCESS | path, ere, delta | **bash 事故语义**（返工 #1）：仅当锚点行含 `[success=1` 且其**下一行**同时含 `pam_faillock` 与 `authfail` 时，才把该行 success 置 2；已是 2 不动（幂等）；下一行不匹配不动；前视行无论命中与否必须原样写回（防吞 pam_deny 行）。delta 仅为兼容旧签名保留，不做通用算术 | 幂等（success=2 后再执行不变） |
| FS_STRIP_TOKEN | path, line_ere(可 NULL), glob | 命中行（NULL=全部行）内删除与 glob（fnmatch）匹配的空白分隔 token，余 token 以单空格重组 | 无命中 token 则无修改 |
| FS_TOKEN_APPEND | path, line_ere, key_prefix, token | 首个命中行：若任一 token 以 key_prefix 开头则不追加（同键前缀判重），否则行尾追加 token | 前缀判重 |

编辑类动词（COMMENT/INSERT/BUMP/STRIP/TOKEN_APPEND）作用于不存在的文件 → **返回成功、无操作**（返工 #2，bash 语义，不再 fail-hard）。
FS_SET/FS_APPEND/FS_WRITE 作用于不存在的文件 → 视为新建。

## 执行类动词

| 动词 | 载荷 | 失败语义 |
|---|---|---|
| RUN | 静态串或 argv 步骤序列 | 失败只记日志 |
| RUN_REQ | 同上 | 失败停本项 + 还原 |
| VALIDATE | 同上 | 失败同 RUN_REQ |
| PKG_INSTALL | 包名列表 + 可选 local_deb_dir | 失败同 RUN_REQ；离线模式展开为枚举 `*.deb` → `apt-get install -y -- <files>`（argv 直传） |
| SVC | {EngSvcOp, unit} | 执行体 eng_service；负值返回 = 失败同 RUN_REQ；dry-run 输出语义化描述 |
| FW | {EngFwOp, rule} | 执行体 eng_fw_rule；非 0 = 失败同 RUN_REQ；dry-run 输出语义化描述 |

步骤序列（argv 形态）求值：顺序执行；每步 onfail：
- ABORT：本步非零 → 整条动作失败。
- CONTINUE：本步非零 → 吞错继续，不计失败。
- TRY_NEXT：下一步是本步的备选——本步失败改走下一步；本步成功则跳过下一步。
stdin_data 喂本步 stdin（步骤间无管道）；sensitive 步在 dry-run/日志中只显示 argv[0] 与脱敏标记。

静态串形态纪律：入队函数 `txn_queue_run_static` / `txn_queue_validate_static`；
含 `$(`、反引号或 `;` 一律拒绝入队（D4-P2-27：无条件拒绝，不再分自检/生产构建）。
执行前对静态串做 shell 词法切分，同样过递归确认门、快照防线、账户删除守卫；
静态 `rm -rf` 即使隔离开启也补一次受限目录树快照（静态串不经过排队侧的隔离
改道）。树内生产调用点为零，新增调用点须走 argv 步骤形态。

## ENGSVC_RELOAD 语义（返工 #5 定死）

| 平台 | ENGSVC_RELOAD 实现 |
|---|---|
| systemd（Linux） | 先 `is-active`：未运行无操作成功（不拉起）；运行中 `systemctl reload`（不支持 reload 返回失败，不静默 restart） |
| FreeBSD | 先 `service <unit> status`：未运行无操作成功；运行中 `service <unit> reload`（不回退 restart） |
| OpenBSD | 先 `rcctl check`：未运行无操作成功；运行中 `rcctl reload`（不回退 restart） |
| Windows | 无 reload 概念：降级为 `sc stop` + `sc start`，并在 diag 注明降级 |

svc_config 在 sshd/apache 配置变更动作后排 SVC RELOAD（服务名 sshd/apache2；
沙箱根 CCS_AUDIT_ROOT 下不排队，避免对宿主真实服务发 reload）。

## 修复依赖序（registry，返工 #3）

依据外部审查转述的 bash 实际位置：persistence 保持最先；permissions 归
环境组（约第 8 位）；unattended_upgrades 在服务组之后；setuid 接近末尾；
其余按设计 §2 分组序补齐（含 BSD/Windows/扩围项，见 registry.c 的
FIX_ORDER 表）。未列 id 走 group 兜底序（persistence→system→accounts→
services→network→ssh/security→desktop/logging→files→custom），显式序优先。

## 输出脱敏（返工 #6）

`mask_secrets()`（util.c）对文本中的口令类模式脱敏：`password=xxx`、
`known_passwords` 清单值、chpasswd 载荷（`user:secret` 行）等，值替换为
`***`。接入点：report 的 detail 入库（文本/JSON 报告统一）、txn 修复日志
出口（logf_ 全量过脱敏），与既有的 txn 步骤级 sensitive 脱敏叠加。

## 正则方言

- 动词正则一律 POSIX ERE（regcomp，REG_EXTENDED）。bash 版 `\b` 改写为字符类边界：
  `(^|[^[:alnum:]_])词` … `词([^[:alnum:]_]|$)`；不用 `[[:<:]]`（BSD 扩展，glibc 返回 REG_ECTYPE）。
- 词参数（STRIP_TOKEN）一律 fnmatch glob，与 bash glob 对齐。
- 全程序禁止 setlocale：进程恒为 C locale，字符类按 ASCII 展开，与环境变量无关（selftest 有用例守护）。

## ENGSVC_MASK 跨平台语义（定死）

SVC 动词的 ENGSVC_MASK 在各平台的含义在此定死，各平台 engine 实现与 vendor 描述必须遵守：

| 平台 | ENGSVC_MASK 实现 | 说明 |
|---|---|---|
| systemd（Linux） | 原生 `systemctl mask` | 保持不变：单元被链接到 /dev/null，禁用+防手动/依赖拉起 |
| Windows 服务 | 无 mask 概念 → 映射为「禁用 + 停止」组合动作（启动类型 Disabled + 停止服务） | 降级映射 |
| BSD rc（FreeBSD rc.conf / OpenBSD rcctl） | 无 mask 概念 → 映射为「禁用 + 停止」组合动作（rc 禁用项 + service stop） | 降级映射 |

降级平台的附加要求：

- 组合动作的两步（禁用、停止）必须都执行；任一步失败按 SVC 失败语义处理（负值返回 → txn 按 RUN_REQ 还原本项）。
- findings 与 dry-run 动作描述中必须注明「mask 降级为禁用+停止」，不得只写「mask/屏蔽服务」冒充原生语义——降级后防拉起强度弱于原生 mask（依赖关系仍可能拉起已禁用服务之外的替代路径），审计结论必须让读者看到这一差别。
- 查询类 op 不受影响：ENGSVC_IS_ENABLED 在降级平台以「是否禁用」判定，不存在「是否 mask」的独立状态。

## 同一动词跨平台语义对照表（D4-P2-34，2026-12-06 deep4）

同一动词名在不同平台的实现语义不同，下表定死；不得用一个平台的语义
去读另一个平台的 dry-run 或 findings。Windows 列全部结论标注
“未在真机验证”（无 MinGW、未编译、未真机验证）。

| 动词 / 原语 | Linux（systemd 等） | Windows |
|---|---|---|
| ENGSVC_MASK | 原生 `systemctl mask`（链接到 /dev/null，禁用+防拉起） | 无 mask 概念 → 降级为禁用+停止（Set-Service Disabled + sc stop）；逆向 UNMASK 降级为启用（Automatic，不拉起；原始启动类型未记录）。dry-run 明细标注降级（txn.c action_desc），成功时 diag 也注明 |
| ENGSVC_KILL | 杀进程（组） | 无服务进程 kill 语义 → 降级为 `sc stop`（未强制终止进程；1062=已停止视为达成）。dry-run 明细与成功 diag 均标注降级 |
| ENGSVC_RELOAD | 未运行无操作；运行中 `systemctl reload` | 无 reload 概念 → 降级为 `sc stop + sc start`。dry-run 明细与成功 diag 均标注降级 |
| ENGSVC_ENABLE / START / UNMASK | 原生语义 | 仅供失败后逆向恢复：ENABLE/UNMASK → Automatic（原始启动类型未记录，可能是 Manual）；START → sc start（1056=已运行视为达成） |
| eng_fw_rule | 按探测到的防火墙分派（ufw/firewalld/nft） | 恒 -1（不支持；Windows 防火墙由 vendor 直调 netsh advfirewall argv，不走本函数） |
| eng_pkg_install | 按包管理器安装 | 恒 -1（无统一包管理器；winget/Chocolatey 非系统必备，不实现） |
| CT_CMD_EMPTY | 走 `/bin/sh`，只看 stdout（stderr 丢弃，退出码忽略） | 走 PowerShell（eng_shell），同样只看 stdout、stderr 丢弃、退出码忽略；执行前须 `[core] custom_allow_cmd_empty=true` + 本次 `--allow-cmd-empty-shell` 二次确认，否则 F_UNSUPPORTED |
| CT_PERM / CT_MODE | lstat mode 位与上限比较 | 直接 F_UNSUPPORTED——Windows 下 mode 位只是只读标志近似，不反映 ACL，数值比较无意义（D4-P2-34） |
| eng_listdir | readdir 枚举 | FindFirstFileA 拼 `path\*`：路径含 `[`/`]`/`*`/`?` 时直接 -1（FindFirstFile 把 `[`/`]` 当通配符字符类，无转义机制，不静默枚举错误集合） |
| eng_realpath | realpath 真实解析符号链接 | GetFinalPathNameByHandleA 真实解析重解析点（符号链接/联接），失败回落 GetFullPathNameA 词法规范化；超 MAX_PATH 或含非 ASCII 字节直接 -1 |
| atomic_write_nofollow | lstat 判符号链接 + rename 前复核 | 重解析点等价实现：GetFileAttributes 判重解析点 + MoveFileEx 前复核（D4-P2-30；lstat→stat 的 Windows 替身本身不动，follow=1 分支跟随链接是既定语义） |

### Windows 引擎补充语义（同批 D4 修复，全部未在真机验证）

- **子进程环境（D4-P1-8）**：`run_process` 不再传完整父环境，改传显式
  净化环境块——固定 PATH（`%SystemRoot%\System32;%SystemRoot%;%SystemRoot%\System32\Wbem`）、
  PATHEXT/COMSPEC 固定值、SystemRoot/windir、TEMP/TMP（GetTempPathA 的
  每用户临时目录）、USERPROFILE/COMPUTERNAME（父进程原值透传，身份类
  变量）；PSModulePath 等其余变量一律不传（PowerShell 回落内置默认模块
  路径）。环境块构建失败时 fail-closed，不以完整父环境回落执行。
- **子进程路径（D4-P2-36）**：裸 exe 名在 `run_process` 内解析为全路径——
  powershell.exe → `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`，
  其余白名单 exe（sc/reg/netsh/wevtutil/icacls/secedit/net/where/UsoClient/
  auditpol/schtasks/dism）→ `%SystemRoot%\System32\<exe>`；已含路径分隔符
  或不在白名单的裸名原样不动。并调 `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`
  （进程级，失败忽略）。
- **超时杀进程树（D4-P1-9）**：Job Object（KILL_ON_JOB_CLOSE），
  CREATE_SUSPENDED 起进程 → AssignProcessToJobObject → ResumeThread；
  超时/中断后除 TerminateProcess 外立即关 job 句柄杀净孙进程；正常退出
  也关 job 句柄杀净残留孙进程。job 建立/assign 失败时降级为无 job 运行
  （超时仍只杀直接子进程，行为与修前一致）。
- **中断收口（D4-P2-31）**：fix/auto 在 Windows 上用 SetConsoleCtrlHandler
  接 CTRL_C_EVENT / CTRL_BREAK_EVENT，只置 engine 旗标并返回 TRUE（进程
  不直接退出）；run_process 轮询中杀子进程、fix 在动作边界消费旗标做
  回滚。CTRL_CLOSE_EVENT / CTRL_LOGOFF_EVENT 等不拦截——控制台关闭仍
  直接终止进程、无回滚。
- **提权预检（D4-P2-35）**：fix/auto 入口的 `geteuid() != 0` 门在 Windows
  上即提权检查（ccs_geteuid() 在已提权时为 0，TokenElevation，见 compat.c
  win_elevated）；非提权直接拒绝，不逐项部分成功/部分失败。措辞上
  Windows 分支说“以管理员身份运行”，不说“需要 root”。
- **stdin 写线程（D4-P2-37）**：不再 TerminateThread——写线程靠 broken
  pipe 自行退出，Join 等 10 秒；超时只关线程句柄、不释放其 job（防
  use-after-free），句柄与 job 泄漏给进程退出时回收。
- **路径限制（D4-P2-32）**：含非 ASCII 字节（>=0x80，含 UTF-8 多字节）
  或长度 >= MAX_PATH（260）的路径，eng_read/eng_write/eng_realpath/
  eng_listdir 直接 -1，eng_exists 报“不存在”——A 版 API 按系统代码页
  解释路径会 mangling，宁可拒绝不写错文件。W 版迁移（全树 UTF-8↔UTF-16）
  是后续工作。
- **临时备份文件（D4-P1-7）**：secedit/icacls/reg export 的备份/导出
  中间文件不再用可预测名（固定名、`-<pid>`、`-<seq>`），改用 96 位随机
  后缀（ccs_random_hex：POSIX /dev/urandom，Windows CryptGenRandom；
  随机源失败即本项失败，不回落可预测名）；TEMP/TMP 未设置时 fail-closed，
  不再回落共享目录 `C:\Windows\Temp`；脚本内写前判存在（已存在即 throw，
  不无条件覆盖；Copy-Item 去掉 -Force，reg export 的 /y 只消提示）、
  写后判重解析点；scan 的 secedit 导出另保留 O_EXCL 占位 + 导出后重解析
  点校验。随机名可从修复日志的 base64 步骤解码找回（回滚仍须该备份路径；
  回滚注册本身是既有缺口，不在本轮范围）。
- **本地化解析（D4-P2-33）**：wevtutil 改 `/f:xml`，按 `<EventID>` 数字
  解析 + 首个 SystemTime 回填；输出中完全没有 `<EventID>`（空输出/格式
  不对）时返回 -1，调用方按 F_UNSUPPORTED 处理，不再把“解析不到”报成
  count=0（旧实现会把“日志被清空”误报为“无事件”，false PASS 方向）。
  其余英文标签解析（reg query / sc qc / net accounts / netsh proxy）
  保持：标签找不到时返回失败/WARN/F_UNSUPPORTED，不编造判定；非英文
  系统上的解析失败是已知限制，见 release-checklist A12。
- **PowerShell -ExecutionPolicy Bypass 取舍（D4-P2-38）**：全部 vendor
  PowerShell 调用加 `-ExecutionPolicy Bypass` 是设计选择（本工具自身
  脚本绕过机器级执行策略），不是疏忽：脚本一律静态或 -EncodedCommand
  编码传输，动态值须先经单引号转义（ps_sq_escape）再进脚本，绝不拼
  -Command 字符串；Bypass 只作用于本次子进程（-ExecutionPolicy 进程
  参数），不改机器/用户级策略。含动态值的脚本在 dry-run 中明示——
  dry-run 的步骤明细原样打印完整 argv（含 `-ExecutionPolicy Bypass`
  与 -EncodedCommand 载荷；敏感 stdin 另行脱敏），操作者可在 dry-run
  里看到每条 PowerShell 步骤都带 Bypass。

## undo 协议

`undo <备份目录> [绝对路径...]`：
- 无路径：按 `.manifest` 整目录还原全部快照 + 还原 quarantine 全部隔离物。
- 路径以 `/quarantine/` 开头：还原该隔离物到去掉前缀的原路径。
- 普通路径：在 manifest 中查记录还原；记录为 N（修复时新建）则删除该文件
  （目录型新建物删空目录）；记录为 D（目录元数据快照）则恢复该目录的
  mode/uid/gid（目录被删则重建）。
- `.txn-*` 目录不参与 undo（提交成功即删除，失败还原后删除）。
- 一致性声明：按路径还原到该备份的快照状态，不保证跨项全局一致性；完全回退按时间戳逆序整目录 undo。
