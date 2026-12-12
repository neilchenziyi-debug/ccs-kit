
 ccs-kit-v3 深度代码审查报告

 审查对象： /Users/qiao/Downloads/ccs-kit-v3/ccs-kit
 审查方式：只读静态审查 + 构建/自检日志核对 + 针对关键风险的真实 artifact 动态验证。未修改项目文件。

 一、总体结论

 项目工程质量明显高于一般脚本化审计工具：事务引擎、分层配置、schema 校验、命令执行环境净化、输出目录信
 任检查、终端脱敏、Windows 修复默认禁用等设计都比较成熟。

 但当前仍不建议把  dist/ccs-audit-cp-debian.com  直接作为 root 工具交付到靶机使用。核心原因是：

 │ 单文件 artifact 在真实部署形态下仍可能从当前工作目录加载“出厂模板”，而这些模板里的非 profile 配置会
 │ 进入最终生效配置。攻击者可通过恶意 CWD 模板关闭检查、重定向输出、提高修复档位、打开破坏性动作，甚至
 │ 借助离线 apt 源获得 root 代码执行。

 这个问题在旧审查中被记为 “CWD fallback 仍 warning-only” 的延期项，但我本次用真实 artifact 验证了它不
 是单纯的健壮性问题，而是可实际触发的信任边界绕过，应升级为最高优先级。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 二、按严重级别排序的问题

 🔴 Critical-1：CWD“出厂模板”回退可绕过 baked artifact 信任边界，已在真实 artifact 上复现

 位置

   • CWD fallback：profile.c:154-179
   • 模板目录所有  .conf  全量加载：profile.c:1037-1070
   • 非  profiles.*  配置重新进入生效配置：profile.c:1174-1196
   • 默认 artifact 只 bake  configs/profiles/cp-debian.conf ：Makefile:227-236
   • 离线 apt 源以  [trusted=yes]  安装：txn.c:1713-1724

 问题

  profile_builtin_dir()  在以下顺序中查找模板：

   1. exe 旁  profiles/
   2. exe 旁  ../configs/profiles
   3. 当前工作目录  ./configs/profiles

 第三个 fallback 对 root 仅打印警告，不拒绝。

 加载时， profile_load_all()  会把该目录下所有  .conf  都作为  CFG_SRC_BUILTIN_TEMPLATE  读入。更关键
 的是，最终生效阶段只排除  profiles.*  与  profile.effective  段；模板文件中的  [core] 、 [checks.*]
 等其他段会被原样重放进最终配置。

 这意味着恶意  ./configs/profiles/zz-evil.conf  不需要被选择为 profile，也能注入：


   [core]
   disabled_checks = users
   output_dir = /tmp/attacker-controlled
   destructive = true
   quarantine_enabled = false
   custom_allow_cmd_empty = true
   local_deb_dir = /tmp/evil-debs


 为什么 baked artifact 不能挡住

  make cp-artifact  默认 bake 的是：


   CP_CONFIG ?= configs/profiles/cp-debian.conf


 而这个文件本质上是 profile overlay，几乎不含  [core]  安全钉值。baked 层只会覆盖它实际写出的同名键；
 baked 没写的  [core]  键不会被“清空”。

 同时，ambient 抑制逻辑只清理  CFG_SRC_CONFIG  来源的 exe 目录/ /etc  配置，不会清理  CFG_SRC_BUILTIN_
 TEMPLATE 。因此恶意 CWD 模板注入的 core 键可存活到最终生效配置。

 实际验证

 我把真实  dist/ccs-audit-cp-debian.com  拷入隔离空目录，在其运行 cwd 下放置恶意  configs/profiles/zz-
 evil.conf ，并没有用  --profile  选择恶意 profile。结果：

   • 报告被写入恶意配置指定的  /tmp/ccs-cwdtest2-injected-out2
   •  users  检查被  disabled_checks  禁用
   • scan 正常结束，退出码为 0

 这证明攻击不依赖恶意 profile 被选中；非 profile 配置本身已经生效。

 影响升级路径

 最低影响：

   • 关闭任意检查，造成扫描全绿假象；
   • 重定向报告/备份输出；
   • 提高  fix_tier ，扩大修复面；
   • 修改期望值，制造假 PASS/FAIL。

 更严重影响：

   • 打开  destructive 、关闭 quarantine；
   • 设置  local_deb_dir  为攻击者控制的本地 apt repo。 PKG_INSTALL  离线路径会写入：


       deb [trusted=yes] file:<local_deb_dir> ./



   然后执行 `apt-get update/install`。恶意 Debian 包的 maintainer script 可以 root 身份执行，形成直
   接本地提权/ root RCE。

   - `custom_allow_cmd_empty=true` 本身还受 custom 文件信任检查保护，但结合下一项 trust-check 缺陷，
   风险进一步放大。

   ### 修复方向

   建议按以下顺序处理：

   1. **release/APE 构建直接移除 `./configs/profiles` fallback**。单文件 artifact 必须优先使用 `/zi
   p/profiles`；磁盘模板只能来自显式环境变量或显式命令行选项。
   2. 对所有“模板目录”文件强制 `profiles-only` 校验，复用 `schema_validate_profiles_only()` 的语义；
   模板目录不得携带 `[core]`、顶层 `[checks.*]` 等全局配置。
   3. 若保留开发期 fallback，则 root 或 baked artifact 场景下必须 fail-closed，而不是 warning-only。
   4. baked artifact 应包含一份完整团队配置，至少钉住安全关键 core 键：`destructive`、`quarantine_en
   abled`、`custom_allow_cmd_empty`、`local_deb_dir`、`output_dir`、`disabled_checks`、`auto_fix_aut
   horized`。
   5. 增加对抗性回归测试：隔离 artifact + 恶意 CWD 模板，断言恶意 core 键不得生效。

   ---

   ## 🟠 High-1：配置文件/custom 文件信任校验仍是 `stat()` + 事后 `fopen()`，存在符号链接与 TOCTOU
   绕过面

   ### 位置

   - POSIX trust check：[config.c:340-355](file:///Users/qiao/Downloads/ccs-kit-v3/ccs-kit/src/confi
   g.c)
   - custom 文件加载与父目录检查：[custom.c:551-580](file:///Users/qiao/Downloads/ccs-kit-v3/ccs-ki
   t/src/custom.c)
   - `cmd_empty` scan 阶段 shell 执行：[custom.c:166-185](file:///Users/qiao/Downloads/ccs-kit-v3/cc
   s-kit/src/custom.c)

   ### 问题

   `cfg_privileged_file_trust_ok()` 使用：

   ```c
   stat(path, &st)


  stat()  会跟随符号链接。随后真正读取时又使用路径重新  fopen() 。这形成典型 check-then-open TOCTOU：

   1. 检查时路径指向一个看似 root-owned、权限正确的文件；
   2. 打开前攻击者替换或重指符号链接；
   3. 实际读到另一份内容。

  custom_load_file()  对父目录也使用  stat(dir) ，同样会跟随目录符号链接，并且检查与打开分离。

 影响

  cmd_empty  在 scan 阶段通过  eng_shell(s->cmd)  执行完整 shell 命令。若信任边界被绕过，后果不是普通
 配置污染，而是 root shell 命令执行。

 现实利用需要一定条件，例如攻击者能影响搜索路径所在目录或利用可写目录中的竞态；因此我没有把它评为
 Critical。但它是安全关键原语本身的实现缺陷，应当在交付前修复。

 修复方向

 POSIX 侧建议：

   • 对最终文件使用  open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) ；
   • 打开后用  fstat()  判断 owner/mode/type；
   • 校验和读取使用同一个 fd；
   • 父目录用  openat() / fstatat()  从已验证目录 fd 逐级解析，避免路径重解析；
   • Linux 可优先考虑  openat2(..., RESOLVE_NO_SYMLINKS) ，并提供兼容 fallback；
   • custom 文件父目录同样拒绝符号链接，不能仅  stat() 。

 Windows 侧需统一检查 reparse point，并确保 ACL 检查与打开的是同一对象。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 🟠 High-2： undo  对备份目录、manifest、快照内容没有信任/完整性校验，root 还原可被恶意备份目录引导成
 任意写

 位置

   •  cmd_undo  只检查目录存在：main.c:1868-1880
   • manifest 解析与还原：txn.c:1919-2005
   • 单条还原：txn.c:1850-1879

 问题

  cmd_undo  对备份目录只执行：


   stat(backup_dir, &st) != 0 || !S_ISDIR(st.st_mode)


 没有检查：

   • 是否为符号链接；
   • 属主是否为当前 root 用户；
   • 是否组/他人可写；
   • manifest 是否被篡改；
   • 快照镜像文件是否被替换；
   • manifest 与镜像内容是否一致。

 manifest 中的目标路径虽然经过  txn_path_safe() ，可防止  .. /控制字符/相对路径，但合法绝对路径本身不
 受限制。恶意备份目录完全可以写入：


   S   644 /etc/passwd
   S   755 /usr/bin/something


 然后 root 执行 undo 时把攻击者准备的镜像内容写到这些路径。

 影响

 如果用户只对工具自己刚生成、仍位于受保护输出目录中的备份立即执行 undo，实际风险较低。但 undo 是显式
 root 写操作，一旦运维人员把备份移动、拷贝到共享目录，或攻击者能预置/篡改备份目录，就可能形成任意文件
 覆盖。

 修复方向

   • undo 前按输出目录同口径验证备份目录： lstat 、非 symlink、owner=euid、非 group/world writable；
   • manifest 与快照文件也要求 owner/mode 可信；
   • 在 manifest 中记录条目 sha256、文件类型、uid/gid/mode，并在还原前校验；
   • 更好：整轮备份生成 manifest HMAC/签名，密钥不放入备份目录；至少做 sha256 manifest 摘要并单独展示
     给用户确认；
   • 对 restore 目标增加默认 denylist/confirm：如  /etc/passwd 、 /etc/shadow 、系统二进制路径需显式
     --yes ；
   • 默认只还原 manifest 明确登记且 hash 匹配的文件，不支持“manifest 无记录但镜像存在”的宽松
     fallback，或至少要求显式 opt-in。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 🟡 Medium-1：事务快照/回滚已明显加固，但仍有符号链接竞态与中间路径跟随残余

 位置

   • 快照：txn.c:555-604
   • 还原：txn.c:641-735
   • follow/nofollow 原子写说明：txn.c:147-175

 现状

 事务层已做了很多正确设计：

   •  atomic_write()  采用同目录临时文件 + rename；
   • nofollow 变体拒绝最终符号链接；
   • 还原时会识别“原状是普通文件、当前被换成 symlink”的情况；
   • 原状是 symlink 时记录并恢复快照 target；
   • 路径进入事务前有规范化检查。

 残余问题

   snapshot_into()  先  lstat() ，随后  copy_file_bytes()  内部用：


   open(src, O_RDONLY)


 没有  O_NOFOLLOW 。因此 regular-file 判断与实际打开之间仍有竞态。

 还原路径也只保护最终组件的一部分语义；中间目录仍可被符号链接重定向。对  /etc  这类 root-owned 目录风
 险较低，但对用户家目录、Web root、临时目录等 attacker-writable 树，回滚完整性仍依赖路径执行时的瞬时状
 态。

 影响

 主要影响是：

   • 快照内容与实际被修改对象不一致；
   • rollback/undo 不能可靠恢复攻击者持续竞态下的状态；
   • 在特定用户可控目录中可能把内容写到非预期位置。

 这不是像 Critical-1 那样的直接配置信任绕过，但属于事务引擎承诺的边界缺口。

 修复方向

   • 快照读取统一  open(..., O_RDONLY | O_NOFOLLOW) ，再用  fstat  确认与  lstat  结果一致；
   • 用户可控命名空间全部强制 nofollow 动词；
   • 对中间路径逐段  openat  解析，至少对  /home 、Web root、临时目录路径这样做；
   • 对 follow 语义建立白名单：只允许  /etc  等 root-owned 系统配置路径；
   • 增加竞态回归测试：修复过程中并发替换 symlink/hardlink。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 🟡 Medium-2：子进程 stdout/stderr 捕获无大小上限，root 扫描可被大输出耗尽内存

 位置

   • 捕获循环持续  sb_addn() ：posix.c:152-170
   • 超时后仍继续排空输出：posix.c:218-264
   •  sbuf  倍增无溢出/上限保护：util.c:67-83

 问题

  eng_read()  已有 64 MiB 文件读取上限，但  eng_shell_argv() / eng_shell()  的 stdout/stderr 没有类似
 上限。子进程在超时前可以持续输出，全部进入内存。

 此外  sb_reserve()  使用倍增：


   while (nc < sb->len + extra + 1) nc *= 2;


 没有  SIZE_MAX  溢出检查；虽然现实中通常先耗尽内存或被 OOM killer 杀掉，但这仍是资源安全薄弱点。

 影响

 本地攻击者如果能影响被扫描命令的输出，或系统上存在输出异常大的服务/文件/进程信息，可以让 root 扫描进
 程消耗大量内存，造成扫描失败或系统压力。

 修复方向

   • 给 stdout/stderr 分别设置硬上限，例如 1–4 MiB；
   • 超限后保留截断标记，不继续分配；
   • scan 判定只消费结构化/rc 信号，避免必须完整保存输出；
   • 对确实需要大输出的场景改为临时文件或流式解析；
   •  sbuf  增加容量上限与乘法溢出检查。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 🟡 Medium-3：pack 的 zip 条目唯一性校验用 substring 计数，可能误判/漏判

 位置

   •  count_zip_entries() ：main.c:1460-1469
   • pack 流程：main.c:1472-1488

 问题

  count_zip_entries()  直接在  unzip -l  全文本中  strstr()  计数。它不是按 zip 条目字段精确匹配。

 例如以下条目都会错误影响计数：


   profiles/ccs-audit.conf
   xccs-audit.conf
   backup/ccs-audit.conf


 同样，链上模板条目如果存在前缀包含关系，也可能误报重复或漏报。

 影响

 主要后果是 pack 幂等性/校验误判：

   • 该删的旧条目未删；
   • 误删相似条目；
   • 正确 artifact 被误判失败；
   • 错误 artifact 在特殊命名下被误判通过。

 因为 pack 输入通常是受控构建机与自身 artifact，实际安全影响有限，定 Medium/Low 之间。我按 Medium 记录
 是因为 artifact 是分发信任根。

 修复方向

   • 改用  zipinfo -1 ，逐行精确比较完整条目名；
   • 或使用 libzip/minizip 直接读中央目录；
   • 不应解析人类可读  unzip -l  表格文本作为安全校验依据。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 🟡 Medium-4：测试验证链很强，但当前环境无法复现实测 Linux 全绿；macOS 运行出现大量预期外失败，不能作
 为交付证据

 本次验证情况

 项目中最近文档记录的 Linux 基线是：

   • 7411 PASS / 0 FAIL
   • zero-warning build
   • ASan/UBSan 通过
   •  cp-artifact  rc=0

 我在当前 macOS 主机运行自检时得到：

   • 主 FAIL 37 + 扩围/win/compat/M1/M2 FAIL 50，总计 87 FAIL

 其中大量失败与 Linux/systemd/firewalld/nft/ufw fake 环境、交易语义、平台 probe 有关。考虑到项目目标平
 台是 Linux/Windows/BSD，macOS 不是声明支持平台，所以这些失败不能直接定性为产品回归。

 但这同时说明：当前 macOS 环境不能替代 Linux CI/VM 验收。尤其是交易、防火墙、服务管理、APT 安装等核心
 路径，必须在真实 Linux 上重新跑。

 测试缺口

 建议新增以下对抗性测试：

   1. 恶意 CWD profiles 注入 core 键——本次已手工验证，必须自动化；
   2. config/custom trust 的 symlink replacement race；
   3. undo 使用被篡改备份目录/manifest；
   4. 超大命令输出截断；
   5. pack zip 相似条目名；
   6. 真实 Linux systemd 环境修复/回滚；
   7. 真实 Windows 11 靶机验收。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 三、做得比较好的部分

 以下设计值得保留，不应在修复时倒退：

   1. 命令执行默认 argv 直传
       eng_shell_argv()  通过  execvp  传参数，不拼 shell 字符串，显著降低注入面。
   2. 子进程环境净化
      child 内固定 PATH、设置  LC_ALL=C 、清理  LD_PRELOAD 、 LD_LIBRARY_PATH 、 BASH_ENV  等。posix.
      c:83-102
   3. 命令超时与进程组终止
      超时后 TERM 整个进程组，宽限后 KILL，且 rc=-1 与普通非零退出区分。
   4. 输出目录信任检查
      输出目录必须是非 symlink、owner 正确、非组/他人可写。main.c:521-547
   5. 单实例锁实现较严谨
      POSIX 侧检查锁目录/文件 owner、mode、nlink，使用  O_NOFOLLOW  与  flock 。util.c:187-240
   6. 终端输出脱敏与控制字符净化
       ui_print_findings()  同时调用  mask_secrets()  与  sanitize_terminal() ，能避免攻击者控制文本直
      接打 ANSI escape 到终端。ui.c:39-57
   7. schema validation 与 pack 前置校验较完善
      覆盖未知键、类型、inherits 环、危险组合、placeholder 等；链上父模板 profiles-only 的方向是正确
      的，只是尚未覆盖运行时磁盘模板。
   8. Windows 修复默认 fail-closed
      在注册表/策略事务快照未完成前，真实 fix/auto 默认拒绝，必须显式  --experimental-windows-fix 。ma
      in.c:786-800

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 四、已知/延期项的核对结论

 以下问题在文档中已有记录，我没有把它们当作“新发现”重复计数，但需要在交付决策中继续跟踪：

   • CWD fallback hard gate 未完成——本次升级为 Critical；
   • Windows 语义主要靠 fake 文本/parser 测试，未在真实 Windows 验收；
   • Windows 修复无事务快照，当前靠默认禁用兜底；
   • ASan 少量历史泄漏、 -fanalyzer  误报/既定告警；
   • secedit 残余 TOCTOU 窗口；
   • ctime 无法 fixture；
   • Q9 “notify” 语义未定；
   • M6 资源预算未完全落地；
   • cosmocc 无上游官方 sha256。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 五、建议修复优先级

 立即处理（交付 blocker）

   1. 移除或硬门控  ./configs/profiles  fallback。
   2. 运行时模板目录强制 profiles-only。
   3. baked artifact 钉住安全关键  [core]  键，或禁止低层补写这些键。
   4. 修复 config/custom trust check 的 symlink/TOCTOU。
   5. 为恶意 CWD 模板添加强制回归测试。

 下一批

   6. undo 备份目录与 manifest 信任/完整性校验。
   7. stdout/stderr 捕获上限。
   8. 事务快照/回滚 nofollow/openat 化。
   9. pack 改用  zipinfo -1  精确条目匹配。

 交付前必须重新验证

   10. 真实 Linux VM/systemd 环境跑完整 selftest、scan/fix/auto、rollback/undo。
   11. 真实 Windows 11 靶机验收后再解除或保留 experimental 标记。
   12. 用全新构建的 artifact 在“隔离空目录 + 恶意 CWD”两种场景分别 smoke。

 ─────────────────────────────────────────────────────────────────────────────────────────────────────

 最终判断

 当前代码库的基础架构和测试投入都很好，但信任边界仍有一个已被实证击穿的部署形态漏洞。如果只修一件事，
 必须先修 Critical-1；它决定单文件 artifact 是否真的能安全地从任意目录以 root 运行。