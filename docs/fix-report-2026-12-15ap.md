# deep38 修复报告（2026-12-15）

背景：双全新审查 A（Win11/ps1/collector：P0×1 + P1×7
+ P2×8）+ B（Linux 引擎/中央拦截/打包锚定：P1×5 +
P2×9）全部发现处置，同类全扫并加回归组 ap
（tests/selftest_fix20261215ap_a.c，136 pass / 0 fail，
已注册 Makefile + tests/selftest.c）。铁律不变：fix
绝不重启/关机/切显示管理器；scenario 声明覆盖
baked/profile 预声明、绝不并集、空声明不回落；
grub/bootloader 只查不改；分层按配置修复；防锁死
优先。collector 版本升 deep38-2026-12-15 全处同步，
collector/ 三文件同步到
~/workspace/proactivity/vm-test-collector/ 并逐字节
cmp 一致。

## A-P0/P1 collector 脱敏与诊断面

- P0 脱敏 fail-open 补齐：斜杠空格参数（/password
  <值>、/pwd <值>）、XML 元素文本（含命名空间）、
  curl -u/--user user:值、net use <盘符> \\srv\share
  <值>、password is <值>、URL ?key=/?auth=/?sig=
  （含 &、signature、access_token）；Reg-Values/
  Reg-Tree 键叶名敏感整键脱敏；XML 残留先查属性值
  再剥标签；secedit 残留查 RHS 内嵌形态。
- XML 残留过宽收窄：Name/Type/Data 支持命名空间
  前缀，剥除标识/策略名元素与属性、Se*Privilege、
  已知策略名短语，gpresult/GPO XML 不再整份被拒；
  其余文本/属性值敏感词仍 fail-closed。
- 误脱诊断面修复：排除表三处共用，补
  Min/MaxPasswordLength/Age、PasswordHistoryCount、
  PasswordNeverExpires/LastSet/Required/Expires、
  UserMayChangePassword、weak_password_users、
  Se*Privilege 等，密码策略与账户状态面保留。
- 本地组成员孤儿 SID：Get-LocalGroupMembersSafe
  回落 ADSI→net localgroup（按 SID 解析组名），列
  可解析成员+孤儿 SID 并计 COLLECT-ERROR，四处
  调用点全接。
- 媒体/可疑/取证扫描：受保护系统目录拒绝记 INFO
  不升 exit 6，Users/未知路径才 COLLECT-ERROR；
  媒体排除 Windows 系统树并明示覆盖面与上限。
- 未知≠不存在三态统一：WinDefend/BDESVC 未知计
  COLLECT-ERROR 不报无杀软；凭据提供程序错误计数；
  required_services 查询失败计错；Get-WindowsFeature
  Server 不可用计错、Win11 INFO；Get-SmbShare 不在
  场时 SYSVOL/NETLOGON 报未知。
- sh：show-config 前、forensics 循环前 refresh_sudo
  防捕获盲等；collect_ccs_out 前刷新、复制失败计
  CAPTURE_WRITE_FAIL 升 6；scenario/ReadMe/manifest
  入包行级脱敏（失败不拷原文）；他平台 manifest
  混放警告升 6、manifest 副本脱敏入包；取消判定改
  结构化标记行不用 grep 全文。
- P2：上界改称 job 等待上界；CIM 追踪降级计错进
  summary；scenario 解析大小写敏感、段头尾巴校验、
  畸形行报错、占位检查扩全部声明键、expected_*
  空值=合法零成员；ps1 manifest 重复关键键预扫、
  入包失败计错；README 标题标记/媒体面/300s 清单/
  sh 超时/退出码表与实际对齐、首跑清单补 UAC
  凭据提权与 %TEMP% 残留提示；诊断补采 WMI 消费者
  全子类、winrm config、服务 FailureCommand、
  Startup .lnk 目标、Get-ExecutionPolicy -List，
  未采面 summary 点名；Compress 平铺重试计错、
  重打包失败升 7、超时清理补 secedit .inf。

## B-P1 中央拦截与防锁死高估

- 解释器载荷按类建模内联选项（shell 只认 -c、fish
  -C、python -c、perl -e/-E、ruby/lua -e、node
  -e/-p/--eval/--print、php -r/-B/-E/-R/-F，含附着
  式与版本化名）；bash -e script.sh 查脚本内容；
  --rcfile/--init-file 等带值长选项跳值；确有内联
  载荷才抑制脚本检查。补 awk/gawk 程序文本与
  -f/-E/-i/--source、crontab <file> 内容、sg -c；
  wrapper 表补 strace/ltrace/valgrind/prlimit/
  setarch/linux32/linux64/dbus-run-session/xvfb-run
  （及 chrt/numactl/fakeroot）。
- simulate 逐段聚合：后段 -s 不抑制前段真实
  DM/boot 包变更；段扫描遇下一包管理器断段；直接
  argv 与排队/exec_chain 扫描遇 -- 停选项扫描
  （-- 后包名仍查）。
- PAM other 回落：service 存在但该 type 栈为空回落
  other 同 type；双缺失/双空真实根判 denied、沙箱
  宽松，与 autologin 口径一致；DM 循环不因文件
  缺失忽略 other 拒绝。
- sudoers 转义感知切分：\,/\ /\:/\= 不分隔（命令
  段、Cmnd_Alias、User/Runas/Host 别名与列表、
  Defaults、subject、host-spec 冒号、首 =、TAG/CWD、
  续行全扫），转义逗号不再伪造 ALL 授权。
- autologin 逐 DM 启用证据（display-manager 链接、
  wants、default-display-manager、ExecStart；masked
  不算），无证据不取陈旧候选；LightDM 只认
  [Seat:*]/[Seat:seat0] 且 seat0 优先，GDM 只认
  [daemon]。

## B-P2 服务/apt/保活/打包锚定

- services_deny 四态排队：static 排 stop+mask、
  masked+inactive 跳过、masked+active 只 stop、
  未知伴随 MANUAL；scan static 明示；strict 同
  口径；修 eng_service(IS_MASKED) 空输出误判。
- 显式 deny_services 不再抑制 deny_services_extra。
- apt deadline：audit/query/hold 等超时按剩余封顶；
  dpkg --configure -a 剩余<900s MANUAL 不启动；
  排队模拟 min(300,剩余)；deadline 拒启按 onfail
  分级（CONTINUE 计 partial、TRY_NEXT 备选、只
  ABORT 整项失败）。
- apt 排队 -o 锁超时插入 -- 之前；autoremove 守卫
  改保护集口径，只拦连带删 required/关键/DM/boot。
- clamav/vsftpd 保活执行期重判回调：unmask 后
  重查、masked+static 省略 ENABLE、未知补 ENABLE。
- shell/sudo 按候选 uid/gid+mode 位判可执行（含
  祖先目录搜索位）；PAM 模块须常规文件可读；非
  标准路径模块不套 basename 语义。
- sudoers drop-in 语法坏全局 syntax_bad，权限坏仍
  跳文件；visudo 未确认好且 drop-in 含模型外构造
  fail-closed；visudo 用已确认绝对路径三态判定。
- 打包排除锚定：.gitignore scenario/report/tar.gz
  全层级；.dockerignore 补 **/*.com/*.dbg/*.exe/
  *.elf、scenario 收窄 txt/ini；full_build_input
  纳入 collector 三文件+工具链清单+ignore 文件；
  git status 失败 source_dirty=unknown；manifest
  必填 env 非空、CP_LABEL 白名单、full hash 必填
  64 位十六进制；pack purge/manifest 拒绝 scenario/
  报告包等未知内嵌条目；gate 版本同步改抽取赋值/
  打印行精确比对不硬编码。

## 门禁（实测）

- make gcc（-B 全量）：0 警告。
- 串行 selftest 全输出：rc=0，PASS 行 32086、
  FAIL 0、SKIP 20、SKIP-GROUP 0 组（ap 组 136
  pass）。首跑 5 FAIL 为旧版本锁 deep37 未同步，
  af/ag/ah/ai/am 升 deep38 后全过。
- ASan+UBSan selftest 全过（首跑被机器重启
  SIGTERM，setsid 重跑 rc=0、FAIL 0）；fuzz 四
  入口各 500 轮 0 crash；win32 语法检查过；
  cp-manifest-gate PASS 24 FAIL 0。
- bash -n collector/vm-test-collect.sh 通过；ps1
  BOM 保留；脱敏正则 Python 等价模拟正反例全过；
  collector 三文件与外部副本逐字节 cmp 一致。

## 残余

- ps1 本机无 PowerShell，只能静态审查+正则等价
  模拟，未真机运行；Win11/Server 无真机验证、无
  可运行 Windows 产物（.com 为 POSIX-only APE）。
  ADSI 回落、winrm 参数、MatchEvaluator 等待
  Win11 首跑验证。
- payload 混淆静态判定不完备，中央防线为纵深
  防御；保活回调、apt deadline 拒启、services
  四态排队为 source-lock+代码路径覆盖，未真机。
- Mint/Debian 修复后未真机复测。
