# deep33 修复报告（2026-12-14）

背景：双全新审查 A（collector ps1 与 Windows 引擎防锁死）
+ B（中央拦截、可用管理员、HKCU 身份）全部 P1/P2 处置，
同类全扫并加回归。铁律不变：fix 绝不重启/关机/切显示
管理器；scenario 声明覆盖 baked/profile 预声明、绝不
并集；grub/bootloader 只查不改；分层按配置修复。

## A：collector ps1 与 Windows 防锁死

- 脱敏 fail-closed：GPO/gpresult XML 的 cpassword 与
  DefaultPassword 属性、元素文本、Name/Data 注册表值
  三种形态统一脱敏，逐匹配残留校验，未识别形态拒绝
  入包并计 COLLECT-ERROR；临时 XML 带 job PID，超时、
  打包前与 finally 清理本轮残留。命令行、任务参数、
  服务路径、账户描述、WMI 脚本中的手敲凭据形态逐行
  在 Tee 落盘前脱敏，partial 文件不落明文。
- 角色判定 fail-closed：DomainRole 查询失败（未知）
  不再当工作组静默跳过 AD/GPO/域策略/OU/gMSA/信任面，
  一律计 COLLECT-ERROR；引擎侧 Guest/账户基线/组
  成员 fix 在 DC 状态未知时按 DC 保守跳过。DNS/DHCP/
  IIS 服务探针区分不存在与无权限未知。
- 防锁死与 HKCU 身份：collector 身份只认 token，
  基线 diff 点名当前运行账户勿删/勿摘管理员，消费
  `operator_user` 并核对 token，账户面已声明却缺
  `operator_user` 计 ERROR；只声明 admins 或
  authorized_users 之一时警告。HKCU 归属头补齐
  持久化、额外面与持久化补充项。引擎侧期望管理员
  须 Enabled 且密码状态正常才算可用救援管理员，
  嵌套组/禁用/过期不计数；当前操作员按 SID 永不
  自动删除或摘组；组基线无期望成员在场时不清空
  现有成员，嵌套组与未知类成员永不自动摘除。
- 诊断盲区补采：新增 37f（WDigest、EventLog 保留/
  大小、Tcpip6、pku2u、SAM、ObCaseInsensitive、
  EarlyLaunch、Winreg AllowedPaths、SilentProcessExit、
  WOW6432Node IFEO/AppInit、App Paths 浏览器探针、
  Wintrust、Print LanMan、SNMP 存在性、SYSVOL GPP
  文件存在性、IIS 应用池身份、取证文件位置）。
  SNMP community 值不入包，只记存在、计数、默认名
  与 ACL；SYSVOL GPP 只列路径不读内容。
- 超时部分输出：媒体、可疑文件、注册表树流式输出，
  媒体项超时档提高；防火墙分阶段进度；AD 查询限量；
  递归扫描不跟 junction。超时宽限后杀已校验 job
  进程本身，打包前复查 `.partial` 残留并计 ERROR。
  进度行给全程最坏剩余上界；关窗/杀进程时 partial
  包不保证生成的口径已改正。
- 非管理员退出码：交互答 y 与输入重定向自动继续
  同计 ERROR 并升退出码。缺 scenario 计 ERROR；
  scenario 解析与工具口径对齐（段头前键忽略并警告、
  非 scenario 段警告、引号内注释不剥、双 scenario
  文件警告、非 UTF-8 回落系统编码并明示、占位符
  覆盖必需服务与禁止项）；禁止项匹配扩到服务显示名、
  已装功能/角色与计划任务；RID 503/504 单独报告；
  报告目录唯一新建、取消只删本轮新建空目录。
- 六个特权组期望成员 scenario 键登记进工具 schema、
  collector 已知键表与示例说明；Win11 画像 detect
  不再绑 build 段前缀，靠 product_type 与 Server 区分。

## B：中央拦截与可用管理员

- custom `cmd_empty`：危险词命中时任一 shell 元字符
  即拒绝，只读前缀链式拼接不再放行；`service` 只
  放行恰为 status 的三 token 形态。
- argv 承载工具：find 执行族、su/runuser/capsh、
  parallel、systemd-nspawn、toybox/setpriv/
  s6-setuidgid/chpst、sudo 赋值前缀、loginctl/
  machinectl 带值选项、kill 家族指向显示管理器、
  daemon-reexec/soft-reboot、init/telinit 非 q/u
  档位、解释器脚本文件与 at/batch 文件内容、stdin
  承载面均纳入中央拦截；执行期与回滚逆操作执行前
  复检，关闭同事务写后执行的时间差。
- payload 词表与结构判定：补 Win32Shutdown、bcdboot、
  reagentc、grub2 族、terminate 族、debconf 等词；
  systemctl 带选项动词位、service 动词、包管理器
  安装/卸载显示管理器与 boot 包（含包文件词干）、
  update-alternatives 会话管理器、cmd 拼接 payload
  均结构判定；动态执行与 Base64 解码执行在排队
  payload 中 fail-closed。变量拼接、字符数组 join、
  格式串构造等混淆仍属纵深防御残余，不宣称完备。
- 可用管理员：PAM 判定由六文件合取改为路径析取
  （tty、实际显示管理器、sudo 按需），common 与
  system-auth 残留口径对齐，sufficient 终止须无
  先行 required 失败；UID0 只需登录可达，sudo 密码
  栈只否决需密码 grant。Cmnd_Alias 的 runas 与
  内外 PASSWD/NOPASSWD 标签按段求值。faillock
  扫描全部 PAM 文件，unlock 只取锁定行且取最严，
  显式禁用不再回落配置；pam_wheel、pam_tally2、
  pam_access EXCEPT、pam_time 服务/终端/星期、
  succeed_if 未建模字段、required 未知二次验证
  模块均建模或保守否决。autologin 的 UID0 路径
  补 home、faillock、access 与显示管理器 PAM 检查。
- HKCU 身份：whoami 失败回落 env 时不再冒充已验证
  身份，声明 `operator_user` 即判不一致；机器名
  改读注册表，不再信任环境变量。
- 其余 P2：包管理器与模板实例、受保护路径、stdin
  宿主补全；fix-tier 注解与启动文件夹门对齐、多门
  注解全列；注册表 DWORD 严格解析单实现、值行只认
  已知类型分隔、父键子键判定防重复组件误报；
  Windows 引擎绝对路径与环境净化收紧、服务等待
  总期限、stdin 写线程失败不死锁、批处理空格路径
  拒绝；updates 下载/安装预算按包量缩放并加 HTTPS
  选项、下载失败继续安装；collector manifest
  双候选混放与严格哈希形态，ps1 同口径组装检查。

## 回归与门禁

- 新增 `tests/selftest_fix20261214ak_a.c`：custom
  链式、argv 承载与 payload 结构、stdin/脚本文件、
  PAM 路径析取与 Cmnd_Alias 标签、wheel/tally2/
  二次验证/access/time、Windows 期望管理员与注册表
  解析、collector 与画像 source-lock。
- 门禁结果见当轮交付汇报（gcc 警告、串行 selftest、
  ASan、UBSan、fuzz、win32 语法检查）；本报告正文
  不写包数值。

## 残余

- Windows/Server 无可运行产物与真机验证：Win11 只验
  ps1 诊断面，不推断 Server 的 AD/DC/DNS/DHCP/
  SYSVOL fix 收敛；ps1 本机无 PowerShell 可执行
  验证，语法与真机行为仍待 Win11 实测。
- payload 混淆（变量拼接、字符数组、格式串）无法
  静态完备拦截，中央拦截为纵深防御；faillock tally
  记录尺寸异常时保守判锁，可能假阳性但不假放行。
- 注册表值名本身含双空格加已知类型名的形态仍有
  解析歧义；collector 直接关窗/杀进程时 partial
  包不保证生成，已采文件留在报告目录。
