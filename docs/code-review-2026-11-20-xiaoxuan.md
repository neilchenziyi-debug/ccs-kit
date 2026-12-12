# ccs-kit-v1 代码审查报告（2026-11-20）

审查对象：~/workspace/ccs-kit-v1/ccs-kit/（ccs-audit，版本字符串仍为 0.1.0）
审查方式：只读审查，不改源码；方法参照 superpowers requesting-code-review skill（先给结论、按严重度分级、每条给文件:行与修复方向、列出未予判断的范围）。
审查人：小玄（worker-3）
（本文件为审查原文存档，2026-11-20 由用户转交小墨。修复进展见 review-fix-report-2026-11-20.md。）

结论（先说结果）
M1 的 Linux 核心可以放心用，但有两个前提：先修“高”级问题，且 fix 之前先看 dry-run。
Scan（只读扫描）可放心用：构建零警告、自检 938/938 通过、92 项 Linux 检查全部真实可用、报告脱敏已做、失败时多为“报不出”而非“报错误”。
Fix（自动修复）可用，但不要盲目跑：事务引擎（快照/回滚/隔离/原子写）本身扎实，dry-run、备份目录、undo 都在；但发现 1 个会让检查“静默漏报”的高危 bug（run_cap 恒返回 0），以及配置信任、超时缺失等隐患。修好高级别问题之前，fix 建议只在看过 --dry-run 输出后执行。
M2/M3/M4 的“已实现”程度比旧包好得多，但 Windows/BSD 仍是“代码写完了、真机没验过”：vendor 检查表真实存在（Linux 92、Windows 20、BSD 10），diff-scan / auto / pack / custom-checks / ff·recent·listen·who·user·pkgs 六个小工具全部已实现且接线（不是 stub）；但 Windows 引擎与 BSD 引擎都没有真机验证，CI 也从未在 GitHub 上跑通过（且 Linux 计数断言已过期，跑起来就是红的）。
严重（Critical）：0 条。高：5 条。中：8 条。低：其余。

核实过的事实（审查的证据底座）
项目
结果
证据
构建
make gcc rc=0，0 警告（-Wall -Wextra -Wpedantic）
在 /tmp/ccs-v1-review 副本构建，源码树未动
自检
938/938 PASS，0 FAIL，0 SKIP（主 327 + linux2 232 + linux3 341 + win 38）
./ccs-audit selftest
检查项数量
Linux 92、Windows 20、BSD 10
list-checks --platform 实测；表内 RISK_ 计数一致（checks.c 53 + checks_v1.c 39 = 92；bsd 10；windows 20）
id 唯一性
三平台均 0 重复 id
list-checks 输出去重核对
bash 移植账目
59 个 bash 命名项全部有着落：16 已迁移 + 39 独立移植 + 4 拆分为 6 个新 id（apparmor→apparmor_status；desktop→desktop_autologin + ctrl_alt_del_disabled；empty_passwd→empty_password_fields；world_writable→world_writable_dirs_sticky + world_writable_files），61 个 LINUX_BASH_ORDER 槽位全部解析、无缺失
registry.c 61 槽位 vs docs/bash-check-list.md 59 项逐项比对；6 个拆分 id 均在 checks.c 中实现、且在 v2-expansion.md 登记
diff-scan
可用
自制两份 schema-1 JSON 实测：正确报出 FAIL→PASS、新增项与汇总（有差异时 rc=1）
auto / pack
已实现，非 stub
auto 非 TTY 无 --yes 时拒绝真实修复；pack 在原生构建上明确拒绝（需 cosmocc APE），不冒充成功
custom-checks
可用
自制 3 项文件实测：list-checks 从 92 变 95 项（group=custom）；docs/custom-checks.md 示例格式与 custom.c 解析一致
migrate-conf
11/11 PASS
tools/test-migrate-conf.py 实测
ff/recent/listen/who/user/pkgs
已在 ops.c 中定义，不再是未定义语义
ff=按名子串找文件；recent=最近修改文件；listen=/proc/net 监听端口；who=utmp 登录会话（fallback who）；user=getpwnam/getgrent 信息；pkgs=按包管理器列出已装包
完整扫描
可跑完
本 VM 上 scan 实测 75 秒完成，报告落盘 ./ccs-audit-out/report-<时间戳>.txt
文档 59 vs 61 之谜已解开：docs/m2-m5-gap-audit.md 称 bash 共 61 项是旧设计文档的概数（写于 bash 名单提取之前）；docs/bash-check-list.md（2026-11-19 经用户授权只读 mint-audit.sh 注册表提取）明确以 59 为准，并说明差 2 是 custom 计入口径；代码侧 61 = 59 − 4 + 6（4 项拆分）。三方对得上，不是代码 bug，只剩 gap-audit 一处数字过期（见“低-9”）。

高（High）
高-1　run_cap / run_cap2 恒返回 0：约 30 个调用点分不清命令失败与成功
位置：src/vendor/linux/checks_v1.c:171-179（run_cap）、5568-5581（run_cap2）
问题：两个 helper 都是 eng_result_free(&r); return r.rc;，而两平台的 eng_result_free（src/engine/posix.c:37-44、src/engine/windows.c:39-46）都会把 r->rc 置 0。于是只要子进程能 spawn，返回值永远是 0，子进程的真实退出码被丢掉；只有 spawn 失败才返回 -1。
影响（安全审计工具最忌讳的失效模式是“静默漏报”，这正是）：
scan_listening_ports（checks_v1.c:2392）：use_ss = (rc >= 0 && sout)——ss 存在但执行失败（如老版本不支持 -H）时返回 0、输出为空，解析空输出后报“无监听端口”，且永远走不到 netstat 兜底分支。
kernel_modules 的 lsmod 分支（checks_v1.c:1012）：run_cap(...) == 0 即视为成功；容器内 lsmod 失败（exit 1、无输出）时，已加载的危险模块查不到，直接漏报。
scan_pkg_tamper（checks_v1.c:1705）：dpkg --verify 出错（exit 1）与成功无法区分，rc < 0 的“无 dpkg，跳过”分支对退出码失败是死代码。
三处 have_dpkg 探针（checks_v1.c:1847、3142、3525）：run_cap(...) >= 0 在 dpkg-query 存在但查询失败时也为真。
多数调用点靠解析 stdout 兜底（如 pkg_installed 靠 strstr(out, "install ok installed")），所以目前多为“运气好才对”；但凡只依赖返回值的分支都是错的。
修复方向：在 eng_result_free 之前先保存退出码（int rc = r.rc; eng_result_free(&r); return rc;），两个 helper 各改 2 行；顺带给 eng_result_free 加注释说明“会清零 rc，调用方须先保存”。自检应补一个“命令 exit 1 时 run_cap 返回非 0”的用例（现在自检全过恰恰说明这个 bug 没被覆盖到）。
高-2　两个引擎的子进程执行都没有超时
位置：src/engine/posix.c（run_argv 的 poll 循环）、src/engine/windows.c（run_process 的 PeekNamedPipe 轮询循环）
问题：子进程挂住（网络超时的包管理调用、卡住的 systemctl、等待输入的命令），scan/fix 就永远挂住，没有任何超时、kill 或进度反馈。
影响：本 VM 上一次完整 scan 实测 75 秒（user 10.3s + sys 13.5s，其余时间在等子进程），已能感受到等待；真机上一个挂住的子进程会让整轮扫描/修复无限期卡死，而单实例锁（见中-3）又会挡住后续所有执行。
修复方向：给 run_argv / run_process 加可配置超时（默认如 30–60 秒），超时后 kill 进程组、返回 -1 并在 findings 里写明“命令超时”；scan 结束时汇总各检查耗时，方便定位慢项。
高-3　CI 的 Linux 计数断言已过期，且 CI 从未跑通过
位置：.github/workflows/ci.yml（linux job 的 list-checks 断言）
问题：CI 断言 ./ccs-audit list-checks --platform linux | tail -1 | grep -q "共 53 项"，而当前树实测是 “共 92 项”，直接跑就是红的（已实测 CI-53-FAIL）。Windows（20 项）与 BSD（10 项）断言目前是对的。docs/m2-m5-gap-audit.md 也承认“CI 从未在 GitHub 上跑过”。
影响：CI 不是安全网而是摆设；v1 移植这种大规模改动没有任何自动化回归门禁。Windows job（MSYS2/MinGW 构建 + selftest）同样从未验证过。
修复方向：把 53 改成 92；至少把 linux job 在 GitHub 上跑通一次；把“CI 绿”作为 M2 动工的前置条件（见文末 M2–M5 前置事项）。
高-4　配置信任边界：exe 目录配置可被 planted，且从不校验配置文件权限
位置：src/config.c（cfg_load_default_search：--config → /zip 内嵌 → exe 所在目录 → /etc/ccs-audit.conf）；cfg_load 全程不检查文件属主/权限
问题：配置能携带 default_new_password（明文初始密码）、local_deb_dir（离线 .deb 目录，安装时不验签）、custom_checks_file（自定义检查文件，含经 shell 执行的 cmd_empty）、disabled_checks、destructive。如果二进制放在用户可写的目录（常见于解压即用的场景），攻击者预置一个 ccs-audit.conf 就能在下一次 root 运行 fix 时拿到任意命令执行/密码设置能力；且即使是 /etc/ccs-audit.conf，权限过宽（如 0666）也不会有任何警告。
影响：以 root 身份运行的加固工具自身的配置成为提权路径，与工具“加固系统”的目标直接冲突。
修复方向：exe 目录与 /etc 的配置文件只在“属主为 root 且非组/其他可写”时加载，否则拒绝并报错；加载任一配置时把属主/权限记入日志；文档中明确写出配置文件的信任要求（0600、root 属主）。
高-5　custom-checks：; 截断命令不报错，file_mode_max 垃圾 mode 可致 chmod 0000
位置：src/custom.c（parse_line / param_get；file_mode_max 的 mode 解析）
问题：
docs/custom-checks.md 明确规定“cmd 里不得含 | 和 ;”，但 parse_line 从不校验 ;——param_get 按 ; 切分参数，cmd 里的 ; 会静默截断命令，执行的命令与文件里写的不一样，且加载不报错。
file_mode_max 的 mode 用未校验的 strtoul 解析，垃圾值（如 abc）得 0，随后 chmod 到 0000；同文件的 file_perm 有完善校验，对比之下是遗漏。
影响：自定义检查文件是用户手写的高频出错点；静默语义变化 + 0000 权限都是“写错一个字符就锁文件”的脚手架缺陷。
修复方向：加载时校验并拒绝含 | 或 ; 的 cmd（带行号报错，与现有坏行处理一致）；mode 解析用 strtoul + endptr 全量校验，非法值按坏行拒绝。

中（Medium）
中-1　MASK/RELOAD/KILL 的“降级说明”在成功路径上被丢弃
位置：src/core/txn.c（exec_action 的 V_SVC 分支）；src/engine/posix.c 与 src/engine/windows.c 的 eng_service（成功时也填 diag->err 作降级说明）
问题：FreeBSD/OpenBSD/Windows 上 MASK、RELOAD、KILL 都是降级实现（MASK→禁用+停止，RELOAD→stop+start，KILL→stop），引擎按约定在成功时也把说明写进 diag->err；但 exec_action 只在 rc < 0 时记录 diag.err，成功时直接 eng_result_free(&diag) 丢弃；dry-run 的动作描述也只写“屏蔽服务（mask）”，不提降级。头文件与注释要求的“须注明降级”在任何执行路径上都落不了地。
影响：用户以为服务被 mask 了，实际只是禁用+停止；依赖拉起时行为不同，且无人能从日志里发现。
修复方向：exec_action 在成功时也把 diag.err（如有）记入 findings 或日志；或在 V_SVC 的 dry-run 描述里直接写“mask（本平台降级为禁用+停止）”。
中-2　报告与修复日志的落点无视 [core] output_dir
位置：src/main.c:193-194（scan 报告硬编码 ./ccs-audit-out/report-<ts>.txt）、src/main.c:294（fix 日志硬编码 ./ccs-audit-out/fix-<ts>.log）；对照 src/main.c:163-168 的 ensure_out_dir() 会按 [core] output_dir 建目录
问题：配了 output_dir 后，只有 .shadowfp 指纹和目录创建走配置，报告与日志仍写 ./ccs-audit-out；用户去配置目录收报告会扑空。
修复方向：scan 与 fix 共用一个“解析后的输出目录”helper，报告/日志/指纹三者一致。
中-3　单实例锁：可预测的 /tmp 路径、无 O_EXCL、无 O_NOFOLLOW，undo/pack/diff-scan 不加锁
位置：src/util.c:162-173（ccs_instance_lock：open("/tmp/ccs-audit-<uid>.lock", O_RDWR|O_CREAT, 0600) + flock(LOCK_EX|LOCK_NB)）；src/main.c:173、216、384（仅 scan/fix/auto 加锁）
问题：攻击者预先创建该文件并持有 flock，LOCK_NB 会让所有后续 scan/fix/auto 立即失败（拒绝服务，且 fail-closed，危害有限）；open 跟随符号链接；undo/pack/diff-scan 不加锁——undo 与 fix 并发时可能互相覆盖同一份备份。
修复方向：open 加 O_NOFOLLOW（遇链接即失败并提示），锁失败时区分“已有实例运行”与“锁文件异常”两种提示；undo 也加锁（pack/diff-scan 只读可不加）。
中-4　diff.c 是手写 JSON 解析器：代理对、越界匹配、无 schema 校验、无体积上限
位置：src/diff.c
问题：
\uXXXX 代理对（surrogate pair）被逐个独立解码，产出非法 UTF-8；
extract_after 用无界 strstr，可在字符串值内部误匹配键名；注释承诺的 [from, limit) 界根本不存在；
不校验 schema 字段，未来 schema 升级时旧解析器会静默误读；
整个报告文件一次性读入内存，无体积上限。
影响：目前只解析本工具自己生成的报告，风险可控；但 diff-scan 的输入是用户指定的任意文件，解析器的健壮性就是攻击面。
修复方向：校验 schema == 1 再解析；给 extract_after 加上界；代理对成对解码或拒绝；加文件体积上限（如 64MB）；长期看换一个小型 JSON 解析库。
中-5　txn 引擎的若干健壮性缺口
位置：src/core/txn.c（queue_steps、atomic_write、FS_SET、FS_INSERT、FS_WRITE、txn_undo、exec_quarantine）
问题（逐条均已在代码中核实）：
FS_WRITE 不创建父目录，调用方必须自己排 mkdir 步骤——有的调用点排了，有的没排，漏排即失败；
CRLF 文件：行尾 \r 被保留，键匹配静默失败；
FS_SET 只替换第一个匹配行，重复键留在原地；
OOM 时 xmalloc 直接 exit(1)，中途退出且无回滚；
回滚失败后仍删除本项快照目录，恢复只能靠整轮备份；
txn_undo 有死代码（struct undo_entry tmp = *e; (void)tmp;）、未检查返回值的 unlink、一个 str_fmt 泄漏、manifest 用 strtok 解析（路径含 Tab 即断裂）；
exec_quarantine 不做快照（txn.h 中有文档说明，属于已知取舍）。
修复方向：按“先修会丢数据的，再修会误报的”排序：undo 的 manifest 解析改用行式解析并检查 unlink 返回值；FS_WRITE 缺父目录时明确报错而非静默失败；CRLF 行先剥 \r 再匹配；xmalloc 的 OOM 路径改为返回错误并触发回滚。
中-6　list-checks --platform 静默忽略 --custom-checks
位置：src/main.c（cmd_list_checks：--platform 分支直接 registry_platform_all 后返回，未加载 custom 文件）
问题：--platform linux --custom-checks 文件 被接受但 custom 文件完全不加载，输出仍是 92 项，不报错也不提示；文档称 list-checks 支持 --custom-checks。
影响：用户以为已加载自定义项，实际没有；与“无 --platform 时 92→95 项”的实测行为不一致。
修复方向：--platform 分支也加载 custom 文件（或明确拒绝该组合并提示改用默认分支）。
中-7　registry：合并表容量静默截断、重复 id 静默取首表、比较器里调 registry_all
位置：src/core/registry.c（g_linux_merged[160]、g_combined[256]；重复 id 取首表；registry_fix_order_index 的 qsort 比较器内调用 registry_all）
问题：当前 92+3 项离上限尚远，但超限时是静默截断而非报错；Linux 两表或 custom 与内置出现重复 id 时静默取第一个（custom id 撞内置 id 会被影子化，文档只警告“请避开”，无报错）；比较器每次比较都调一次 registry_all，是 O(n² log n) 级别的浪费。
修复方向：超限时报错退出；注册时发现重复 id 即报错（带双方来源）；比较器改为预计算的 rank 表。
中-8　custom-checks file_contains 的 fix 会把正则原样追加成文件内容
位置：src/custom.c（CT_CONTAINS 的 fix：FS_APPEND 追加 pattern）
问题：file_contains 的 text 是 POSIX ERE 正则（2026-11-19 已从子串匹配改为 ERE 以对齐 bash），但 fix 追加的是 pattern 本身；pattern 含 ^、.* 等元字符时，文件里多出一行垃圾正则文本，复扫仍可能 FAIL。
修复方向：fix 追加前校验 pattern 是否为纯字面量，非字面量时拒绝自动修复并返回人工处理（或要求数据文件另给 line= 字面量）。

低（Low）
低-1　PASS_MAX_DAYS 垃圾值判 PASS
src/vendor/linux/checks.c（scan_passwd_policy）：strtol("abc") 得 0，0 ≤ 90 判 PASS。应校验数值解析（endptr 全量 + 范围），解析失败判 FAIL 或 WARN。同类 strtol 未校验散见于多处 scan（如 PASS_MIN_DAYS 靠方向侥幸正确），建议统一加一个 parse_long_strict helper。
低-2　chpasswd 校验 grep 的用户名未转义
src/vendor/linux/checks.c（fix_passwd_policy，约 435 行）：pat = "^<用户名>:[^:]" 直接拼进 grep -E；含 . 等元字符的用户名可误匹配其他账户，校验可能对错的账户放行。应转义用户名中的正则元字符。
低-3　file_perm 只认 3 位 mode，4 位 mode（setuid/setgid/sticky）恒 FAIL
src/custom.c（perm_le_str）：文档已注明这是 bash 原行为，属于有意保留；但对用户而言是“4755 永远修不好”的惊讶点。建议文档示例中加一句提醒。
低-4　custom-check id 未校验路径穿越
src/custom.c：id 含 / 或 .. 时会进入 txn_new 的 .txn-<id> 快照目录名。id 来自用户自己的数据文件（可信边界内），危害有限；仍建议加载时校验 id 字符集 [A-Za-z0-9_-]。
低-5　ops 小工具的若干小毛病
src/ops.c：ff/recent 无输出上限（大树上输出可观）；ops_recent 的 strtol 忽略尾部垃圾；ops_pkgs 不支持 zypper/apk（引擎层已认识它们，见 eng_probe）。建议：输出上限 + 计数提示；mode/数字解析统一严格化；补齐包管理器。
低-6　posix 引擎的加固项
src/engine/posix.c：tool_exists 用 getenv("PATH") 查工具（root 运行时 PATH 劫持面）；eng_self_dir 在 n==0 时有 size_t 下溢；eng_write 有 TOCTOU/跟随符号链接问题；eng_read 无体积上限；每次 run_argv 都调 signal(SIGPIPE, SIG_IGN)（应在进程启动时做一次）。逐项危害都低，但都是一行级修复。
低-7　防火墙端口校验不验上限
src/engine/posix.c（fw_valid_port_proto）：99999/tcp 通过校验，运行时才被 firewall-cmd 拒绝——失败方向是安全的，只是报错不够早。加 ≤65535 校验即可。
低-8　BSD 侧两处小缺口
src/engine/posix.c：OpenBSD 的 eng_self_dir 回退（argv[0]+PATH 查找）在 PATH/argv0 被操纵时可定位到错误的二进制；bsd_clean_unit 把超长单元名静默截断到 127 字符，可能映射到另一个服务。截断时应报错而非静默。
低-9　文档过期
docs/m2-m5-gap-audit.md 的“bash 共 61 项”（写于 bash 名单提取之前，已被 bash-check-list.md 的 59 项纠正）；另有若干“未验证”标注在 v1 之后已验证（如 migrate-conf 11/11、diff-scan/auto/pack 已跑通），建议在文档头加“截至 v1 哪些条目已闭环”的小节。
docs/m2-readiness.md 标注“2026-11-19 已 superseded”，但仍被多处引用，建议归档或在头上标明继任文档。
低-10　Windows 引擎的已知局限（均已在源码注释中承认）
src/engine/windows.c：stdin 先写完再排空双管——大 stdin 会死锁（目前 stdin 恒为小载荷凭据，文档已注明）；无超时（同高-2）；eng_self_dir 在路径 ≥ MAX_PATH 时失败；eng_realpath 只是词法规范化，不解析 junction/重解析点，快照层的符号链接双快照语义在 Windows 上是近似实现（已记入 M2 VM 验收清单）。
低-11　构建小项
Makefile：LDFLAGS += -lcrypt 无条件，缺 libcrypt-dev 的原生目标直接构建失败（CI 里装了依赖，本地构建需手动装）；CCS_SELFTEST_BUILD 被注入所有构建的 txn.o（按 txn.h 文档是刻意为之——正式构建也走严格静态检查，无宏构建才仅警告），建议在 Makefile 注释里写明这一选择的意图，避免后人“优化”掉。
低-12　cfg_get_int / cfg_get_bool 的静默默认值
src/config.c：cfg_get_int 忽略尾部垃圾（90abc → 90）；cfg_get_bool 对未知值（如大写 TRUE）静默返回默认值。建议：非法值记一条警告日志；bool 接受大小写不敏感的 true/false。

优点（值得保留的做法）
argv 优先的纪律是全代码库最扎实的一点：vendor 检查全部走 eng_shell_argv 直传参数，grep 确认 vendor 内除 custom.c 的 cmd_empty 外没有任何 eng_shell( 动态调用；Windows 侧 Set-Service 走 -EncodedCommand（UTF-16LE + base64，服务名单引号加倍转义），win_quote_arg 正确实现了 MSVC 引号/反斜杠规则，win_ps_encoded_command 的 UTF-8 解码（含 overlong/代理区/超范围拒绝）与 base64 均正确。
事务引擎扎实：atomic_write（同目录 mkstemp + fsync + rename、感知符号链接、保留原 mode）；queue_steps 深拷贝 argv 与 stdin（custom.c 的栈上 argv 与已释放指针因此安全）；每项快照/回滚、dry-run 只打印不执行；chpasswd 经 stdin 喂凭据并标 sensitive=1（不进日志、不进 argv）。
敏感信息处理到位：report.c 输出前统一 mask_secrets 脱敏；known_passwords 命中只报账户名，绝不写出口令明文；crypt 比对用 crypt() 且无 crypt 时明确报 F_UNSUPPORTED。
诚实降级：能力缺失一律 F_UNSUPPORTED 并注明原因；pf 的 ADD/DEL 明确返回 -1 而不是把 pf 原生串当 ufw 串透传；Windows 的 eng_fw_rule/eng_pkg_install 明确返回 -1；pack 在原生构建上明确拒绝；auto 非 TTY 无 --yes 时拒绝真实修复。
自检是真覆盖：selftest_linux2.c 与 selftest_linux3.c 对移植项做 A/B/C 三类覆盖（全周期 scan FAIL → fix+commit → 复扫 PASS；dry 周期；fix 返回 2 的人工契约），不是只跑冒烟。
文档账目对得上：bash-check-list.md 是经用户授权从真实 bash 注册表提取的；v1-port-report.md 的算术（16+37+39=92）与代码实测一致；已知差异（chrome Preferences fix 回滚盲点、FS_WRITE 不建父目录、quarantine 默认 true vs bash 0）都如实列出，没有报喜不报忧。

未予判断的范围（Declined to judge）
按 superpowers 审查方法，以下内容本轮不做结论，不是因为不重要，而是没有验证手段或不在审查范围内：
Windows 真机行为：windows.c / winutil.c / windows/checks.c 只做了代码审查（逻辑、转义、解析均已核对）；CreateProcess/PowerShell 实际行为、wevtutil 输出格式、Defender 对 APE 的反应、注册表写入的真实效果，均无 Windows 主机可验证，留待 M2 VM 验收。
BSD 真机行为：posix.c 的 FreeBSD（sysrc/service）与 OpenBSD（rcctl）分派、pf 的 STATUS/ENABLE 均只做了代码审查；无 BSD 主机，bsd-native 构建产物是 clang 交叉出的 Linux ELF，不是 BSD 二进制。
39 项移植检查与 bash 原版的逐字语义一致性：包里没有 bash 原件（mint-audit.sh 未提供），只有经授权提取的 id 名单；逐项语义比对做不了。
设计文档 §2–§8：不在包里（只有 §3 verb-semantics.md 与 §7 config-key-mapping.md），无法对照。
大规模部署性能：75 秒是本 VM 的单机扫描耗时；多主机/大文件树下的表现未测。

M2–M5 动工前必须先定的事项
先修高级别问题再开新活：高-1（run_cap）是两行修复，但影响全部 v1 移植项的可信度；高-4（配置信任）决定 root 运行的安全边界；高-3（CI）是后续一切改动的回归门禁。
Windows 路线要明确拍板：代码上 M3 实际已走“原生分支 B”（windows.c + winutil.c + 20 项检查表全套），但从未真机验证。需定：M2 是否先做 Windows VM 验收（§5 的 5 项验证：CreateProcess/PowerShell 行为、编码、Defender、APE 加载、wevtutil 格式），还是暂缓 Windows、只把 Linux/BSD 做实。
BSD 路线要明确拍板：pf 规则载荷抽象至今未定（ADD/DEL 明确返回 -1）；OpenBSD eng_self_dir 的 PATH 回退是否接受；FreeBSD 与 OpenBSD 是否都要真机验收，还是只验其一。
设计文档 §2–§8 的下落：Linux 侧已有 bash-check-list.md 与 v1-port-report.md 部分替代，但 §2（架构）、§4（除 59 项外的完整语义）、§5（Windows）、§6、§8 仍缺失。需定：是向用户要原文，还是以现有 v1 文档 + 代码注释为准、不再等。
CI 必须先绿：把 linux job 跑通一次（先修 53→92 的断言），再谈 M2 的合并节奏；Windows job 是否进 CI（MSYS2/MinGW）也需定。
超时与扫描耗时预算：定一个单次 scan 的耗时上限与子进程超时默认值（高-2），否则真机上的挂起会在生产环境重现。
旧的 4 个问题更新：M2–M5 草稿里的 4 问已有 2 个被新包回答——六个小工具的语义由 ops.c 定义（不再是“不要猜”）；M3 Windows 实际已按原生分支实现（待追认）。剩下 2 个（设计文档、实施顺序）仍需用户定：建议顺序为“修高级别问题 → CI 变绿 → BSD/Windows 真机验收 → 再谈 M4 扩展与 M5 迁移工具收尾”。

附：审查覆盖说明
通读：src/main.c、src/core/registry.c、src/core/txn.c、src/ops.c、src/diff.c、src/custom.c、src/config.c、src/report.c、src/engine/engine.h、src/engine/windows.c、src/engine/winutil.c、src/util.c（部分）；src/engine/posix.c 与旧包逐行 diff（567 行差异）+ 关键段通读。
抽查：src/vendor/linux/checks.c（passwd_policy 全段、apparmor 等）、src/vendor/linux/checks_v1.c（grep 全覆盖 + 30 余处 run_cap 调用点抽查 + runtimes/sshd 段）、src/vendor/bsd/checks.c（注册表 + sysctl 段）、src/vendor/windows/checks.c（注册表 + 防火墙 + win_eventlog_cleared 全段）。
未逐行通读：src/vendor/linux/checks_v1.c 全文 5,953 行（以 grep + 抽查代替，报告中已注明）；src/vendor/linux/checks.c 4,096 行同理。抽查未发现除高-1 外的系统性问题，但不排除个别检查项内有未发现的局部 bug——建议 M2 立项时对 checks_v1.c 做一次以 run_cap 调用点为线索的专项复查。
文档核对：docs/m2-m5-gap-audit.md、docs/m2-readiness.md、docs/v1-port-report.md、docs/bash-check-list.md、docs/v2-expansion.md、docs/custom-checks.md、docs/bsd.md（部分）、docs/windows-paths.md（部分）、tools/test-migrate-conf.py、Makefile、.github/workflows/ci.yml；文档说法均以代码为准复核，不只信文档。
