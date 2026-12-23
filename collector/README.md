# vm-test-collect — 本地一键测试报告（不用守着虚拟机）

替代远程隧道方案：脚本在虚拟机本地跑完、打包，你只发回一个包。
**不主动联网下载、不开隧道、不监听端口、不常驻**（Server 版
AD/DNS/DHCP 域查询会走域网络，只读；不查 Windows Update 在线
待装更新）。默认不改系统配置（scan 报告落盘 `ccs-audit-out/`
除外）。

## 每台 VM 组一个文件夹（先照清单组好，别串台）

| VM | 文件夹里放什么 |
|---|---|
| Debian 12 | `vm-test-collect.sh` + `ccs-audit-cp-debian.com` + `manifest.json` + `scenario.txt` |
| Mint 21 | `vm-test-collect.sh` + `ccs-audit-cp-mint.com` + `manifest-mint.json` + `scenario.txt` |
| Windows Server 2022 | 只有 `vm-test-collect.ps1`（可另放 scenario/ReadMe 副本），**不放 `.com`** |
| Win11（代 Server 测） | 只有 `vm-test-collect.ps1` + `scenario.txt`/ReadMe 副本，**不放 `ccs-audit-cp-win11.com`**（.com 为 POSIX-only APE，Windows fix 未开放；只读收集发 zip） |

scenario 按该台 ReadMe 写；scan 没 scenario 也能跑，`--fix`
必须有（见下）。**scenario 首行必须有 `[scenario]` 段头**
（deep31：无段头工具整文件拒绝加载，collector 同步拒绝 fix，
scan 照常）。完整示例（按当轮 ReadMe 改名单/服务，不要照抄）：

```ini
[scenario]
authorized_users = root, operator, alice
admins = operator
required_services = ssh, lightdm, apache2
required_software = chromium
expected_default_browser = chromium
weak_password_users = bob
prohibited_items = wireshark
```

`expected_default_browser` 写浏览器名即可（`chromium`，
写 `chromium.desktop` 工具也会归一）；ReadMe 要求默认浏览器
时显式写这一键消歧——`required_software` 里有多个不同浏览
器又没写 expected 时工具不会猜首个。LightDM 访客/自动登录
确为 ReadMe 要求时写 `allow_guest = true` /
`allow_autologin_user = <用户名>`（deep31 新增 scenario 键，
覆盖画像预声明；不写则按加固关闭处理）。组错平台产物脚本会拒绝 fix（防串台）。
Debian/Mint 文件夹**必须同放平台 manifest**（Debian
`manifest.json`、Mint `manifest-mint.json`，与 .com 同批
dist 取）。脚本在**启动组装检查**时就核对（不等 scan 跑完），
三态分开警告，任一成立 fix 确认词加 `-hash`：

- **缺失**：脚本目录与产物目录都没有平台 manifest。
  **这不是让你输入或粘贴哈希**——不要在任何确认环节输入
  哈希值。正确做法是把与 .com 同批 dist 的
  `manifest-mint.json`（Mint）/ `manifest.json`（Debian）
  补进文件夹后重跑；若确认产物就是本轮新版、只是漏拷
  manifest，确认时输入带 `-hash` 的确认词（如 `fix-hash`）
  即表示你确认无 manifest 核对也要继续。
- **不一致**：警告打印期望与实际 sha256 前缀（旧 .com 与
  新 manifest 混批，或反之）；manifest 的 `artifact` 字段
  与本平台 .com 名不对应（串台）也按不一致报。换同批
  dist 的 .com + manifest 一对重跑。
- **不可解析**：manifest 在场但 `artifact`/
  `artifact_sha256` 字段缺失或不是 64 位十六进制（损坏/
  截断/拿错文件）。重新拷同批 manifest 覆盖，不要手工
  改哈希凑数。

确认屏与包内 `00-summary.txt` 同样写明是哪一态及细节，
不再只有一句「不一致或缺失」。

## 时序铁律（与预备单一致，一步一确认）

1. 每台先打快照、答取证题。
2. 先只跑 scan（无参数）打包，**把 scan 包发回等确认**
   scenario 与丢分面，确认后再 `--fix`——不要 scan 完
   直接 fix，人工复核不能省。
3. fix 跑两遍：collector 一次 `--fix` 只跑一遍 fix+复扫；
   第二遍把整包命令再跑一次 `./vm-test-collect.sh --fix`
   （会重新 scan→确认→fix→复扫），两遍的包都发回。
4. Server 只跑 `.ps1` 只读收集发 zip，**不跑 scan、不跑
   fix**（无 Windows 产物，不要试跑 `.com`）；手动修按
   回复的逐项命令在 Server 上执行。

## 退出码分两套，别混（发包前先看）

**工具 ccs-audit 退出码**（scan/fix/复扫，写在 00-summary 与
各报告文件里）：`0`=全清，`3`=WARN/MANUAL 剩余，`2`=FAIL
剩余，`1`=错误。2/3 是审计结果，不是脚本崩了。

**收集包退出码**（脚本本身的 exit，终端最后一行
`收集包退出码: N`）：

- `0` 正常
- `2` 参数错（只接受无参数或 `--fix`）
- `4` fix 被拒绝/取消（scan 报告照常打包，原因见
  `22-fix-refused.txt` / 00-summary）
- `5` fix 非零——**不等于 fix 失败**，看复扫
  `23-scan-after.txt`（工具口径 3=WARN/MANUAL 剩余、
  2=FAIL 剩余、1=错误）
- `6` 产物缺失或 scan/复扫/dry-run 执行失败或超时
  （退出码非 0/2/3，含 124 超时）、show-config/version/
  forensics/guesser 失败或超时、他平台 .com/manifest
  混放、收集文件写盘/复制失败——**本包不完整，不当
  成功**，补产物/查原因后重跑（forensics 五项退出码
  见 00-summary）
- `7` 打包失败（把报告目录整个文件夹发回）
- `1` 无法建报告目录
- `130` Ctrl-C 中断（partial 包已打包）/`143` TERM
  中断（partial 包已打包）

多个条件同时成立时优先级 `7 > 6 > 4 > 5`。**发包前先看
收集包退出码与包内 `00-summary.txt`**，再决定发包还是重跑。
Server 版 `.ps1` 退出码：`0` 正常、`1` 无法建报告目录、
`2` 参数错（未知参数含 `--fix` 拒绝）/非管理员取消、
`6` 单项 ERROR/超时/写盘失败（包已生成
但不完整，看 00-summary 索引）/中断 partial 包已生成、
`7` 打包失败/重打包失败/summary 写失败/partial 打包
失败（优先于 6）。

## Debian 12 / Mint 21

按上表组文件夹：`vm-test-collect.sh` + 对应平台产物 +
对照 ReadMe 写的 `scenario.txt` 放同一文件夹。
脚本只认平台专属产物名，裸名 `ccs-audit` 不会被选中（防串台）；
选中的产物/scenario 会打印路径与修改时间，超过 1 天会警告陈旧。

```sh
cd /path/to/collector         # 先 cd 到脚本所在目录
chmod +x vm-test-collect.sh
./vm-test-collect.sh          # 扫描 + 系统快照 + 打包（不改系统配置）
./vm-test-collect.sh --fix    # 扫描 -> fix（终端前台确认）-> 复扫；先打快照！
```

报 `bash\r` 错误说明脚本经 Windows 中转成了 CRLF，先
`dos2unix vm-test-collect.sh` 再跑。脚本目录只读时报告自动
改放家目录并明示。

- scan 默认用 sudo 跑（否则密码老化/空口令等 shadow 面只能报
  未知）；询问时选 `n` 可非 root 跑 scan，报告会注明缺面。
  **fix 必须 root/sudo**：非 root 且不用 sudo 时拒绝 fix
  （拒绝半成品修复），但照常 scan+打包，拒绝原因进包。
- 报告包含 `show-config`（selected_profile）、产物 sha256、
  forensics/guesser 只读底稿、`ccs-audit-out` 的报告/fix 日志与
  备份路径清单。selected_profile 与平台不一致时拒绝 fix（防串台）。
- `--fix` 必须有有效 scenario：文件非空且至少含一个已知声明
  键（`authorized_users`/`admins`/`required_services` 等），
  空文件/ReadMe 原文改名过不了门；**空值行一般过不了门**（如
  `required_services =`、`authorized_users = ; 待填`、
  纯逗号 `required_services = ,` 等占位形态，非法标识
  `-`/`none`/`../root` 类名单同样拒绝）。例外（deep51）：
  `authorized_users`/`admins`/`required_group_members`/
  `required_groups` 显式空 = 零基线声明（与工具同口径），
  成对门按“键存在”判定；零基线下基线外普通用户/管理员组
  成员判 FAIL、fix 不批量删除/摘除须人工确认，确认屏会
  明示——不是占位符，没把握就写真实名单。
  ——脚本会列出行号，
  请补值或删掉整行再跑 `--fix`（scan 照常，不用重跑 scan
  才能发包）。无有效声明绝不盲修（无声明时 fix 会停用未声明
  服务、purge 软件，可能误伤关键服务），但照常 scan+打包。
  show-config 失败同样拒绝 fix。
- fix 门铁律（deep19+deep20+deep23）：`authorized_users` 与
  `admins` 必须成对写全，且 `required_services` 必须声明当轮
  关键服务（scenario 为最高层声明，覆盖画像/baked 预声明；
  未声明不回落画像盲修）。若 ReadMe 要求必需软件/默认浏览器，
  再补 `required_software`/`expected_default_browser`。
  **无豁免键**——`no_account_baseline`/
  `critical_services`/`authorized_admins`/`prohibited_software`
  工具不消费，写了只报未知键；关键服务写 `required_services`，
  禁止软件写 `prohibited_items`，Linux 按 dpkg 包名精确
  匹配、非包名不生效；`remote_access` 在 Linux 无消费方、
  声明不生效，远程限制靠 sshd/firewall 面核对；邮件服务器
  场景保留 `mail_server = true`）；**同键重复行拒绝 fix 并列
  行号**（每键只写一行，长名单写同一行，工具同样拒绝加载）；
  行内注释工具会剥离、只警告不拒绝；未知键列出警告（拼写
  错误会被工具忽略）。scenario/产物回落
  Documents/家目录命中时确认屏红字警告、确认词加
  `-fallback`；版本不符（非 Debian 12/Mint 21）加
  `-version`，陈旧加 `-stale`，哈希不符加 `-hash`
  （可叠加，如 `fix-fallback-stale`）。
- 单项收集超时（快照 60s；version/show-config/scan/
  dry-run/复扫 900s；forensics/guesser 单项 300s；
  fix 前台直跑无超时）；Ctrl-C（exit 130）/TERM
  （exit 143）/可捕获异常时已采
  部分打包为 `-partial` 包并明示未完成；直接关窗/杀进程不保证生成 partial 包，已采文件留在报告目录。
- fix 在终端前台直跑：可修复清单、选号、高危确认全部在屏幕上
  可见、由你当场回答，脚本不会自动 yes；终端记录 typescript
  （含 fix 期间全部输入，**不要在 fix 期间输入密码**）与 fix
  日志事后收进报告包。执行前还要手动输入 `fix` 二次确认；
  **确认屏先打印 scan 摘要**（汇总行、FAIL/WARN/MANUAL
  行数、scenario_baseline 行、show-config 警告行、
  selected_profile），先核对画像和声明对不对再确认；
  产物/scenario 超过 1 天未修改时确认屏显示修改时间与
  sha256 前缀，确认词改为 `fix-stale`。确认屏全量列出
  purge/remove、服务停止/禁用/屏蔽、删账户/摘组/隔离/
  账户老化/杀进程/PAM/sudoers/防火墙删除、usermod/
  passwd -l/groupdel/iptables -F|-D/nft flush/
  crontab -r/FS_WRITE 敏感文件与 PKG_INSTALL 行
  （不截断），逐行核对后再确认。**底稿不完整直接拒绝
  fix**（deep31/deep37）：scan 失败/超时、dry-run 退出码
  不在白名单 {0,2,3}（124 超时/137 被杀/126 不可执行/
  1 真错误等一律拒绝且收集包升 6）、forensics 五项全灭时不进
  确认屏，不要输普通 `fix` 强行执行，查对应文件后重跑
  `--fix`；forensics 部分失败确认词加 `-forensics`。
- 汇总页（`00-summary.txt`）醒目分开两套退出码（工具
  0/3/2/1 与收集包 0/2/4/5/6/7/1，见上）并含 scan 摘要；
  包里只收本次运行的报告，旧轮次不混入。完成时终端与报告
  目录 `run.log`/`00-summary.txt` 末尾有三行：完成路径/
  大小/sha256（打包后才知道，包内副本没有这三行，属正常）。

跑完生成 `vm-test-report-<主机>-<时间>.tar.gz`。发回前先看
收集包退出码与 `00-summary.txt`：exit 6 只有快照不当成功；
exit 5 看复扫再判断；确认无误再发回聊天。所有输出完整
保存、不过滤；不收集密码哈希、私钥、浏览器数据。
**敏感面提醒**：包内含全进程命令行（`ps auxww`）、apt 源全文
（URL 可能含凭据/token）、crontab、passwd/hosts 全量，可能含
手敲凭据，发包前留意（00-summary 亦有提醒）。scenario/
ReadMe/manifest 包内副本行级脱敏（同 ps1 口径，原文件
未改）；他平台 manifest 混放警告并升 exit 6，manifest
副本脱敏入包 `19c-*`。

Mint 提示（deep25）：LightDM 登录界面面（greeter-hide-users/
manual-login/autologin）与 apache2 必需面是 Mint 专项；Mint
默认 apache2 豁免禁用/加固，若当轮 ReadMe 明确禁止 apache，
在 scenario 写 `prohibited_items = apache2` 即可破豁免
（deny/firewall/apache_harden 同步让位），不要只删
required_services。wireshark 在 Mint 有 allowed 豁免，
scenario 明示 prohibited 同样破豁免。弱密码用户写
`weak_password_users` 只出 MANUAL 清单，须人工改密，
工具不自动写口令。

## Windows Server 2022 / Win11

```powershell
cd C:\path\to\collector    # 先 cd 到脚本目录（管理员 PS 默认 System32）
powershell -ExecutionPolicy Bypass -File .\vm-test-collect.ps1
```

建议以管理员身份运行 PowerShell 再跑（脚本会检查并明示，
非管理员会先问是否继续，多项收集会缺面）。

**首跑清单（Win11/Server 第一次跑前逐项核对）**：

- 子进程命令勿交互直跑：不要把收集文件里的命令逐条粘到
  交互 PowerShell 里试（尤其带删除/禁用动词的），只跑
  本脚本只读收集。
- 执行策略 AllSigned 时先查 `Get-ExecutionPolicy -List`
  看各作用域，**不要自行改策略**；用上面
  `-ExecutionPolicy Bypass -File` 单次运行即可，被策略
  拦截就把报错截图发回。
- 文件夹放短路径如 `C:\ccs-collect`，避开 OneDrive
  同步目录与受控文件夹访问（CFA）拦截写报告目录。
- 资源管理器开「文件扩展名」显示，确认是
  `scenario.txt` 不是 `scenario.txt.txt`（缺 scenario
  时脚本会列同目录近似文件名）。
- 提权用场景账户本身（`operator_user` 写的那个账户）
  以管理员身份运行，HKCU 面才代表场景用户。UAC 若弹
  **凭据提权**（要求输入另一个管理员账户密码，场景
  账户本身不是管理员时常见）：提权后 token 是那个
  管理员账户，HKCU 面代表该管理员不代表场景用户；
  `operator_user` 应写提权后实际运行账户，否则
  token 不一致计 ERROR。能用场景账户本身提权就不要
  借管理员凭据；借了要在发包时说明 HKCU 面归属。
- `vm-test-collect.ps1` 原样传输，不要用记事本另存改
  编码（BOM/UTF-8 被改会乱码或解析失败）。
- 异常中断（直接关窗/杀进程）后检查 `%TEMP%` 下
  `ccs-*` 残留（gpo/gpresult XML、secedit .inf 临时
  文件），确认是本轮残留后手工删除，不要发包带上。
- 版本核对：启动打印 `deep53-2026-12-22`，与本 README
  及 manifest `collector_version` 一致再跑；未知参数
  （含 `--fix`）会被拒绝 exit 2，脚本无参数运行。

Win11（代 Server 测）`scenario.txt` 示例——占位符必须按
当轮 ReadMe 替换，不要照抄；首行 `[scenario]` 段头不能省：

```ini
[scenario]
authorized_users = <本地操作账户>, <本地账户2>
admins = <本地操作账户>
required_services = <服务名占位1>, <服务名占位2>
prohibited_items = <禁止项占位>
operator_user = <当前运行账户（本地账户名，Server 域账户写 域\账户）>
required_software = <必需软件占位>
expected_default_browser = <默认浏览器占位，如 chrome/edge/firefox>
weak_password_users = <弱密码账户占位>
```

Win11 写**本地账户名**（无域前缀；Server 域账户写
`域\账户`）；`required_services` 写 Windows **服务名**
（`Get-Service` 的 `Name`，不是显示名），具体服务名占位
按 ReadMe 改；占位符照抄会被当真实声明核对、报基线外/
未找到。`operator_user` 写当前实际运行收集脚本的账户
（提权账户）：与 token 不一致或账户面已声明却缺
`operator_user` 计 ERROR，HKCU 面按该账户判定。
`required_software` 写 ReadMe 要求的必需软件名；
`expected_default_browser` 写期望默认浏览器名消歧
（多个浏览器时工具不猜）；`weak_password_users` 写
ReadMe 点名的弱密码账户，只出 MANUAL 清单须人工改密、
工具不自动写口令。**基线 diff（`00-baseline-diff`）核
`authorized_users`/`admins`/`required_services`/
`prohibited_items` 四键 + `expected_*` 九个特权组期望键**
（expected_remote_desktop_users / expected_backup_operators /
expected_power_users / expected_account_operators /
expected_server_operators / expected_print_operators /
expected_network_configuration_operators /
expected_hyperv_administrators /
expected_remote_management_users）与本机对照（基线外
账户/管理员/特权组成员、必需服务状态、禁止项命中；
`expected_*` 写空值 = 期望该组零成员，合法声明，
不按空值错误处理），
`00-summary.txt` 同样明示；其余 scenario 键只做解析与
未知键/空值/重复键警告，不在 diff 里做系统对照——完整
诊断面看其余收集文件，不要以为写了别的键 diff 就会核。

纯只读收集，诊断面包括：域用户/特权组（直接+递归成员）、域密码与 Kerberos 策略（secedit
导出）、审计策略、UAC、SMB 签名/v1、Defender、防火墙规则
（与端口/程序过滤器按规则关联）、SYSVOL/NETLOGON 共享 ACL、
已装角色、DNS（区域动态更新/传输/scavenging）/DHCP（授权/
审计日志）、GPO 报告 XML+gpresult 计算机/用户面、hosts、
全进程与已建立连接、NTDS Parameters（LDAP 签名/通道绑定）、
RDP NLA、更新状态（本地注册表/服务/
已装补丁，不在线查待装更新）、Run/WMI/IFEO 持久化、媒体
文件清单（音视频/种子类：各本地盘 Users 递归 + 盘根
文件 + 其余一级目录递归含 ProgramData，排除 Windows
系统树/Program Files/System Volume Information/
$Recycle.Bin/Recovery 与映射网络驱动器，上限 5000 条
截断明示；受保护系统目录访问拒绝记 INFO 不升 exit 6，
Users/场景目录拒绝才 COLLECT-ERROR）、默认浏览器、
服务全量（含 StartType）、监听端口
带进程名、CIS 策略注册表树（Policies 两树+LSA/Netlogon/
LDAP/Schannel/WinRM Client/PowerShell 策略键）、事件日志
大小、BitLocker、VBS、IIS、域信任/复制健康；同目录
scenario.txt/ReadMe 有则一并入包（collector 自带 README
改名 `00-collector-README.md`，不与场景 ReadMe 混淆）。
单项 job 隔离、超时 120s（300s 长项共 18 项：00-baseline-diff、12a-gpo-list-report、12b-gpresult、17-firewall-rules、20a-windows-features、20b-appx、25-persistence-registry、29-media-files、37a-cis-policies-tree、37b-cis-currentversion-policies、37d-hkcu-cis-screenlock-proxy、37f-cis-diagnostic-blindspots、39-eventlog-forensics、40-suspicious-files、41a-extra-surfaces、41b-browser-ad-surfaces、42-persistence-extra、44-diagnostics-3）记录并继续（每项打印 `[x/总数]` 计数与累计用时，长项约每 30 秒一次心跳：本项已等/超时，没输出不等于卡死、勿关窗口）；41 已拆 41a（Startup/ACL/更新时间/SCHANNEL/DHCPv6）与 41b（浏览器策略树/OU/GPO 链接/LAPS/gMSA/AD CS），新增 42-persistence-extra（其他用户已加载 hive Run/RunOnce/CLSID/屏保、未加载 profile 清单、根 CA、服务 ServiceDll/FailureActions、LSA packages、BITS、凭据提供程序、Winsock LSP）；媒体扫描覆盖面见上（排除 Windows 系统树、限量 5000）；含 scenario 基线 diff（00-baseline-diff：隐藏账户/基线外账户与管理员含嵌套组标记/必需服务/禁止项）、事件日志取证抽样（4720/4732/4756/7045/4698/1102/104/4625）、可疑便携文件清单（Users+ProgramData）；BitLocker 只记保护器类型、恢复密码脱敏不入包；
Ctrl-C/可捕获异常中断打包 partial 包（直接关窗/杀进程不保证）。单项失败只记录（含部分
输出、cmdlet 非终止错误与逐个原生命令退出码，均计 ERROR 进
退出码 6）、不中断；汇总页有文件清单与成败
索引。生成 `.zip` 发回即可（完成时打印大小与 SHA256）。
**敏感面提醒**：包内含全进程命令行、计划任务参数、服务
PathName、Winlogon 注册表（DefaultPassword 已脱敏不入包）、
GPO/gpresult XML（GPP cpassword 先导出到报告目录外临时文件、
脱敏成功才移入，脱敏失败删文件不入包并计 COLLECT-ERROR），
可能含手敲凭据，发包前留意。域成员/域控（PartOfDomain 或 DomainRole∈{1,3,4,5}；
DomainRole=2 独立服务器按工作组跳过不误报）缺 AD/GPO 模块、DNS/DHCP/IIS 服务存在但管理模块不在场时计
COLLECT-ERROR 升退出码 6；summary 含未采面清单并点名含
ERROR/未采面项。

Server/Win11 目前没有可运行的 ccs-audit Windows 产物——`.com` 是
Linux 产物，不要拷进 Server/Win11 试跑（Win11 同口径，只跑
ps1 只读收集 + 人工逐项修）；Server 文件夹只有
`vm-test-collect.ps1`（可另放 scenario/ReadMe 副本），用它
把诊断面收全，供对照 CIS Server 清单分析丢分面。发包前
同样先看退出码（0 正常/1 无法建目录/2 参数错/非管理员取消/
6 单项 ERROR 包不完整/7 打包失败/重打包失败/summary
写失败）与 `00-summary.txt`。

**Win11→Server 迁移边界（deep24 P1-7）**：Win11 画像 60 项 vs
Server 76 项（含 Server 专属 19 项与 CIS 变体），cp-server2022
把 smb_signing/winrm/defender 提 cp-core 可执行而 cp-win11 同三项
audit-only，required_roles/prohibited_roles/allowed_app_pools/
allowed_iis_sites 仅 Server 有消费方。Win11 scan 全绿不代表
Server 的 AD/DC/DNS/DHCP/SYSVOL/CIS 变体面无丢分，Server 轮前
以 ps1 包对照 Server CIS 表逐项人工核，不以 Win11 分数推断。

## 边界

- 只在你自己的测试/训练虚拟机里用；正式轮镜像里不要放任何
  额外工具，ReadMe 禁止集中维护/轮询类工具。
- `--fix` 会改系统，跑之前务必打快照；确认提示在终端可见、
  需要你当场回答，脚本不会自动 yes。fix 绝不重启/关机、绝不
  安装/切换 display manager，grub/bootloader 类只查不改；
  确认清单若出现 gdm3/lightdm/sddm/grub 包安装、update-grub
  或重启类动作，一律选否并截图发回。


> 历史口径标注（deep43 A-P2-14）：以下 deep33–deep42
> 各节为当轮历史记录，其中 collector 版本行已过时，
> 现行版本以 deep53 节与脚本启动打印为准；口径冲突
> 时以较新一节为准。

## deep33 收集口径补充

- Windows `vm-test-collect.ps1`：GPO/gpresult XML 的
  cpassword/DefaultPassword 属性、元素文本与 Name/Data
  注册表值形态统一脱敏并逐匹配残留校验，失败拒绝入包；
  DomainRole 查询失败按未知计 COLLECT-ERROR，不当工作组跳过；
  HKCU/防锁死身份认 token，`operator_user` 与 token 不一致
  或账户面已声明却缺 `operator_user` 计 ERROR；非管理员交互
  答 y 与重定向自动继续同升退出码 6；缺 scenario 计 ERROR。
- 新增 37f 诊断盲区（WDigest/EventLog/Tcpip6/pku2u/SAM/
  ObCaseInsensitive/EarlyLaunch/Winreg AllowedPaths/
  SilentProcessExit/WOW6432Node IFEO/App Paths/SNMP 存在性/
  SYSVOL GPP 文件存在性/IIS 应用池身份/取证文件位置）。
  SNMP community 值不入包，只记存在/计数/默认名/ACL。
- 媒体/可疑文件/注册表树流式输出，超时保留已扫部分；
  进度行给全程最坏剩余上界；打包前复查 `.partial` 残留。
- ps1 同口径 manifest/artifact 组装检查：同目录有 .com 或
  manifest 时核对缺失/不一致/不可解析/混放并进 summary；
  Windows 文件夹本不应放 .com。scenario 已知键 63 个，
  含六个特权组期望成员键（expected_account_operators 等）。

## deep34 收集口径补充

- ps1 域面触发只认 PartOfDomain 或 DomainRole∈{1,3,4,5}；
  DomainRole=2（独立服务器）按工作组跳过并明示，CIM 失败
  （-1）保留 COLLECT-ERROR；RSAT 已装的工作组照常采域面
  命令（模块在场先判）。DC（DomainRole 4/5）基线 diff
  对照 RID 512 直接成员与启用 AD 用户，本地 SAM 面失败
  明示不适用不计假错。manifest 只取 artifact 叶名同目录
  核对并拒绝含 `..` 的路径。
- ps1 脱敏扩：JSON password/token/secret/api_key、cmdkey
  /pass:、net use 密码位、schtasks /rp、-p 粘连、Bearer；
  注册表值名含 password/secret/token 统一脱敏。未覆盖：
  自定义参数名、编码/分片凭据、环境变量值、非标准键名。
  zip 名复用报告目录唯一后缀防同秒碰撞；SecureBoot 非
  UEFI 记 INFO 不计错；17-firewall-rules 采 SecurityFilter
  并升 300s 档；媒体扫描含 ProgramData/Windows；SYSVOL
  Scripts 截断明示总数；DnsAdmins 补直接成员；01-os 直采
  EditionID/InstallationType/ProductName/UBR 所在键。
  scenario 无逗号整串作单 token（与工具只按逗号切对齐）。
  summary ErrorCount 与点名清单同口径（含 scenario/
  manifest/非管理员等非 Capture 错误源）。
- ps1 预期时长：典型数分钟；最坏上界为各单项超时之和
  （53 项：35×120s + 18 项长项 300s 档，进度行实时给剩余上界，
  约 160 分钟量级，以进度行最坏剩余上界为准），没输出
  看心跳勿关窗口。临时 XML 只
  清本轮 run-id 文件；job 孤儿进程残余靠超时杀进程树，
  直接关窗 partial 包不保证。
- sh：fix 模式确认与交互必须走终端（stdio 非 tty 改接
  /dev/tty，无 tty 拒绝 fix，管道不得预置确认词）；确认屏
  展示全部已知 scenario 声明原文。manifest 严格 JSON
  解析并拒绝重复关键字段（无 python3 时 fail-closed 计
  -hash）；报告目录不可预测后缀+排他创建+0700，打包前
  删目录内符号链接不跟随，包文件 0600。

## deep35 收集口径补充

- ps1：中断/异常 partial 包退出码 6、partial 打包失败 7
  （不假报 0）；00-baseline-diff 升 300s 档（含 DISM/Appx
  全量）；expected_* 九个特权组期望键做期望 vs 实际 diff
  （基线外/声明缺失明示）；DC Domain Admins 补递归叶子
  对照；AD 枚举达 5000 上限明示可能截断；RSAT 在场但
  明确工作组时 AD/GPO 面跳过明示（Unknown 维持试错）。
- ps1 脱敏：-p 粘连排除 -Path/-Profile 等参数名误伤；
  补 URL userinfo 密码与 Authorization Basic；01-os 改
  白名单直采（DigitalProductId/ProductId 不入包），注册表
  敏感值名补 digitalproductid/productkey；报告目录 ACL
  收紧为当前用户+Administrators+SYSTEM，失败计 ERROR。
- ps1 诊断补采：secedit 补 SERVICES/REGKEYS 区域
  （Registry Values 段随 SECURITYPOLICY 导出）、auditpol
  四个 option、Get-NetConnectionProfile、whoami /all、
  PATH 三作用域、WDAC/CiPolicies 清单、bcdedit /enum
  只读、HKLM\SOFTWARE\Microsoft\Ole（43-extra-diagnostics-2）。
- sh：确认时记录产物/scenario/manifest 完整 sha256，
  确认后 fix 前复核不一致拒绝（TOCTOU）；确认屏 scenario
  声明段感知展示 + 终端转义净化（dry-run/scan 摘要行
  同净化）；manifest 双 sha 字段并存拒绝、artifact 必须
  恰为叶名（与 ps1 同口径）。

## deep36 收集口径补充

- ps1：修复 try/finally/catch 顺序语法错误（改
  try/catch/finally，异常 partial 包照常生成、退出码
  6/7）；collector 版本 deep36-2026-12-15，manifest
  含 collector_version/source_commit 时核版（旧
  dist/<叶名> artifact 形态兼容接受，其余路径拒绝）；
  Windows 文件夹混放 .com 升退出码 6。
- ps1 脱敏扩面：单横线长参数（-password value /
  -Password:value）、client_secret 等值名表、URL
  userinfo 无冒号整段、跨行值、XML 通用 password
  元素/属性、scenario/ReadMe 脱敏后入包、secedit INF
  脱敏校验后入包（残留删文件计 ERROR）；zip 与 partial
  zip ACL 收紧（当前用户+Administrators+SYSTEM）。
- ps1 退出码 6 扩面：各类截断（AD/防火墙/媒体/注册表
  树/OU/信任/gMSA）、scenario 警告（未知键/空值/重复
  键/占位/陈旧/无段头/非 UTF-8）、模块缺失且服务表明
  应有、ConstrainedLanguageMode（summary 明示
  LanguageMode 与收集项数/总项数）；expected_* 全名
  比对（域声明不掩盖本地同名）、组不存在与读取失败
  区分、required_services 显示名回落；baseline 禁止项
  不再重复慢采 Appx/功能/任务（对照 20a/20b/27 人工
  核对，覆盖面变化明示）；最坏剩余按剩余项超时和跟踪；
  表格 Format-Table -Wrap 防截断；repadmin 工作组跳过；
  打包前磁盘预检（报告 2 倍余量）。
- ps1 诊断补采 44-diagnostics-3：内核驱动、AppLocker
  有效策略、SRP、DeviceGuard/HVCI、LSA RunAsPPL/
  Credential Guard、LDAP 签名/NTLM、Kerberos 加密
  类型、DoH、WinHTTP/IE 代理、路由/ARP、机器证书库
  清单（不含私钥）、VSS 影副本、崩溃转储/DEP/ASLR、
  受控文件夹/网络保护/PUA；未采面清单同步点名。
- sh：确认屏动态内容（产物/scenario 路径、版本行、
  画像、操作员、manifest 详情、未知键）全过终端净化；
  dry-run 真错误（1/124/126/137）收集包退出码 6
  （优先于 fix 拒绝 4）；他平台 .com 混放升 6；打包前
  磁盘预检；正式/partial 打包均先删报告目录符号链接
  不跟随。

## deep37 收集口径补充

- collector 版本 `deep37-2026-12-15`（sh/ps1 启动打印，
  manifest `collector_version` 缺失或不一致均不可解析、
  确认词加 `-hash`/计 COLLECT-ERROR）；三文件
  （sh/ps1/README）与外部副本逐字节同步。
- ps1：未知参数拒绝 exit 2（`--fix` 不再静默忽略）；
  ConstrainedLanguageMode 顶部先查、非 FullLanguage
  明示 exit 6 结束不跑全程；缺 scenario 列近似文件名；
  Capture job 外 CIM 枚举短超时失败跳过 PID 追踪，
  Start-Job 回落直跑明示无超时计 ERROR。
- ps1 脱敏统一敏感名口径（前后缀包裹 MY_PASSWORD/
  DB_PASS/GITHUB_TOKEN/strPassword、passphrase/
  credential/accesskey/connectionstring）：文本/XML
  （CDATA/嵌套/Name-Data）/注册表值名/scenario/manifest
  入包同口径，XML 残留校验扩全部敏感词；secedit INF
  先导出报告外临时、敏感名整行 RHS 全脱敏、校验成功
  才移入，失败删文件计 ERROR。密码策略参数名
  （MinimumPasswordAge 等）保留不脱敏。
- ps1 截断/模块缺失统一 COLLECT-ERROR 升 6（HKCU/HKU
  CLSID、SYSVOL Scripts/GPP、取证、AppxProvisioned、
  BITS、AppLocker 非家庭版、ProcessMitigation、
  MpPreference 子集与全量、SMB Client、凭据提供程序）；
  正常 Win11 预期缺席记 INFO 不刷 6（w32tm 工作组未
  配置、Get-Tpm 不在场、BitLocker 无 BDESVC、AppLocker
  家庭版、第三方杀软无 WinDefend）。
- ps1 补采：RasMan DisableSavePassword 直采、防火墙
  PolicyStoreSourceType/Platform/Owner、Appx Version/
  PackageUserInformation、服务 DelayedAutoStart、WinRM
  listener 枚举（未配置 INFO）。summary 与包一致：
  .partial 清理前移、zip ACL 失败追加修正行重打包、
  Compress-Archive 失败重试排除被占 .partial、磁盘
  预检 Free 为 null 未知放行明示。
- sh：dry-run rc 白名单 {0,2,3} 外拒绝 fix 且升 6；
  确认屏补 usermod/passwd -l/groupdel/iptables -F|-D/
  nft flush/crontab -r/FS_WRITE 敏感文件、PKG_INSTALL
  全量不截断；工具选号屏取消识别升 4。

## deep38 收集口径补充

- collector 版本 `deep38-2026-12-15`（sh/ps1 启动打印、
  manifest `collector_version`、本 README 三处同步）。
- ps1 脱敏补形态：`/password <值>`、`/pwd <值>` 斜杠
  空格参数、XML 元素文本 `<password>值</password>`、
  `curl -u user:值`/`--user=user:值`、`net use Z:
  \\srv\share <值> /user:bob`、`password is <值>`、
  URL 查询串 `?key=`/`?auth=`/`?sig=`；注册表键叶名
  敏感（如 `...\Password` 键 `(default)` 值）整键
  脱敏；XML 残留先查属性值再剥标签（`Data="token=..."`
  不漏），secedit 残留查 RHS 内嵌形态不只敏感 LHS。
- ps1 XML 残留收窄：命名空间 Name/Type/Data
  （`<q1:Name>SeCreateTokenPrivilege</q1:Name>`）、
  策略名文本（Allow Credential Guard、Password must
  meet complexity requirements）不整份拒绝；排除表
  三处共用并扩 Min/MaxPasswordLength/Age、
  PasswordHistoryCount、PasswordNeverExpires/LastSet/
  Required/Expires、UserMayChangePassword、
  weak_password_users、Se*Privilege，诊断面不误脱。
- ps1 本地组成员孤儿 SID：Get-LocalGroupMember 整组
  失败回落 ADSI/net localgroup（按 SID 解析组名），
  列可解析成员 + 孤儿 SID 并计 COLLECT-ERROR 明示。
- ps1 媒体/可疑/取证扫描：受保护系统目录拒绝记 INFO
  计数不升 exit 6，Users/场景目录拒绝才
  COLLECT-ERROR；媒体排除 Windows 系统树并明示覆盖。
- ps1 未知≠不存在三态统一：WinDefend/BDESVC 查询
  未知不报无杀软/预期缺席；凭据提供程序枚举计数；
  required_services 查询失败计 COLLECT-ERROR；
  Get-WindowsFeature 在 Server 不可用计错（Win11
  客户端 INFO）；Get-SmbShare 不在场时 SYSVOL/
  NETLOGON 报未知非不存在。
- ps1 scenario 解析：键名/段名大小写敏感、段头尾巴
  校验、畸形行报错、占位检查扩全部声明键、
  `expected_*` 空值 = 合法零成员。manifest 重复关键
  键预扫拒绝、入包失败计错。进度/汇总上界改称 job
  等待上界（不含 CIM 枚举/杀树/打包开销）；CIM 追踪
  降级计 COLLECT-ERROR 进 summary，jobPid 取不到
  记录。诊断补采 WMI 消费者全子类、winrm config
  service/client、服务 FailureCommand、Startup .lnk
  目标、Get-ExecutionPolicy -List；summary 未采面
  点名 per-user 卸载键（其他用户）/NTFS ACL 全量/
  事件通道全清单/IPsec/WLAN。Compress-Archive 平铺
  重试计 COLLECT-ERROR 写 summary，重打包失败升 7，
  summary 写失败 7；超时清理补 secedit .inf 临时。
- sh：show-config 前与 forensics 循环前刷新 sudo
  （捕获版不盲等）；collect_ccs_out 复制失败计
  CAPTURE_WRITE_FAIL 升 6 且 collect 前刷新 sudo；
  他平台 manifest 混放警告升 6、manifest 副本脱敏
  入包；scenario/ReadMe 入包行级脱敏同 ps1 口径；
  取消判定改结构化标记行不用 grep 全文子串；
  exit 130/143（Ctrl-C/TERM partial）入退出码表。

## deep39 收集口径补充

- collector 版本 `deep39-2026-12-15`（deep39 当轮口径）。
- ps1/sh 脱敏同表补：curl `-u` 粘连、`password is:`、
  net use 选项交错后口令、`schtasks /rp:`、
  `gpresult /p`、`session_id`/`passcode`/`*_key`、
  ConvertTo-SecureString 位置参、Authorization Token、
  URL `session=`/`code=`、裸敏感名空格值；XML 补敏感
  元素 value 属性、name 属性敏感元素文本、name/value
  兄弟元素、add key/value 对，残留 fail-closed；
  gpresult 审计 SubcategoryName/CategoryName 与审计
  短语剥除不整份拒绝。scenario/ReadMe/manifest 副本
  脱敏后残留校验，残留拒绝入包计错。脱敏正则带
  MatchTimeout（2 秒），超长敏感行整行脱敏。
- ps1 DC 口径：IsDC 跳过本地账户/Administrators/
  expected_* 本地组基线段与 02/03/04 本地枚举（域口径
  见 DC 对照与 05/06/07），内置 krbtgt RID 502 明示
  勿删/勿禁用、不作基线外。
- ps1 扫描错误：ProgramData 系统子目录（Microsoft/
  Package Cache/USOPrivate/USOShared/Windows Defender
  等）访问拒绝记 INFO 不升 exit 6；Users 他人 profile
  与未知 ProgramData 应用目录拒绝维持 ERROR。
- ps1 manifest：未知条目扩 zip/tgz/inf/xml/env/exe
  大小写不敏感；重复关键键预扫先解 JSON unicode
  转义（`artif\u0061ct` 不藏键）；副本同名改名不覆盖；
  artifact `dist\<leaf>` 反斜杠/大小写归一。
- ps1 Capture 快 job 已完成不再追 jobPid、不记 miss；
  RSAT 在场但工作组且无 DNS/DHCP 服务跳过服务器查询；
  本地化 not-found 补未找到/不存在并优先
  FullyQualifiedErrorId。
- 默认浏览器 ProgId 归一：ChromeHTML->chrome、
  MSEdgeHTM->edge、FirefoxURL->firefox、Opera->opera、
  BraveHTML->brave，`expected_default_browser` 写归一名
  （chrome/edge/firefox 等），30-browser-default 同步
  输出归一结果对照。
- WinRM 服务已停止时收集器不拉起，跳过 winrm 原生
  查询（策略键仍采集），状态明示 INFO。

## deep40 收集口径补充

- collector 版本 `deep40-2026-12-15`（sh/ps1 启动打印、
  manifest `collector_version`、本 README 三处同步）。
- ps1 脱敏残留异常只报行号与类别，不带原文；调用方
  异常文本入 summary/控制台前再脱敏（Safe-ErrMsg）。
  Cookie/Set-Cookie、Authorization 任意 scheme、XML
  注释内凭据同表脱敏（sh 同步）。自产
  `vm-test-report-*.zip` 不算未知混放，重跑不升 6。
- WinRM 状态未知/不存在同样不拉起、不跑 winrm 原生
  查询；scenario 超 1 天只警告不计收集错误；
  SecureBoot False 明示已禁用与非 UEFI 区分；媒体
  扫描未扫根点名；打包后清理敏感临时文件；DC 内置
  RID 补 517/522/525/526/527/553。
- sh：dry-run 前记录产物/scenario sha256 并绑定确认
  （dry-run 前后或确认后变化拒绝 fix）；产物/
  scenario/manifest 为符号链接拒绝 fix；未知混放
  （zip/tgz/env/exe/msi，自产报告除外）升 6；
  redact_copy 拒符号链接源/目标。

## deep41 收集口径补充

- collector 版本 `deep41-2026-12-15`（sh/ps1 启动打印、
  manifest `collector_version`、本 README 三处同步）。
  ps1 Capture 共 53 项（18 项 300s 长项）；Win11 画像
  60 项、Server 76 项（含 Server 专属 19 项）按
  registry 实数。
- ps1/sh 脱敏同表：Authorization/Proxy-Authorization
  整值脱敏（Digest response= 不残留）、plink/pscp/
  psftp `-pw`、斜杠敏感名 `[:=]` 形态、auth/pin/otp/
  mfa/totp 短名、单引号 JSON；residual 同表对齐。
  ps1 异常拼接点统一过 Safe-ErrMsg；DC RID 按
  500/501/502/517/522/525/526/527/553 映射命名。
  Get-HotFix 空/失败、Get-WindowsOptionalFeature
  空/失败/模块缺失降 INFO（静态口径，真机待确认；
  整项超时仍计错）。
- sh：全部 snap_capture/run_capture 产物与
  collect_ccs_out 的 *.txt/*.log 入包前脱敏，失败
  不拷原文计错升 6；ccs-audit-out 目录符号链接
  拒绝。产物符号链接不执行任何产物命令（只收
  快照，exit 6，fix 拒绝）；scenario 符号链接不
  传给产物；manifest 符号链接含回落目录拒绝。
  混放检查大小写不敏感、扩展名扩表、含回落目录；
  确认屏全列 [dry-run] 计划行与 RUN 行。

## deep42 收集口径补充

- collector 版本 `deep42-2026-12-15`（sh/ps1 启动打印、
  manifest `collector_version`、本 README 三处同步）。
- ps1/sh 脱敏补裸敏感名赋值（key/session/jwt/cookie/
  authorization/pw/sig/signature/bearer/refresh，含
  JSON/--/-// 形态与 URL query）；XML 注释命中必写回
  脱敏文本；基线 diff 双向（声明管理员不在组、声明
  账户已禁用、必需服务未运行/Disabled 明示行）；
  DomainRole 为 null 按未知处理；DHCPv6 工作组守卫
  与 22 项同口径；跨肩提权额外授权桌面操作员 SID
  读报告/zip 并在 summary 明示；Capture job 启动后
  异常不回落直跑（防并发）；超时孤儿未脱敏临时文件
  打包前复扫并在 summary 点名。
- sh：manifest 期望 sha256 保存并在 dry-run 前/确认后
  强制比对（核对后换产物拒绝 fix）；partial/正式打包
  前删未脱敏临时文件并递归脱敏子目录；混放（他平台
  .com/manifest/未知条目）进确认门，确认词加 `-mixed`
  并红字警告；单项超时杀整个进程组并查残留；确认屏
  scenario_baseline/show-config 警告行经终端净化。

## deep43 收集口径补充

- collector 版本 `deep43-2026-12-15`（历史口径，现行
  版本见 deep46 节）。
- ps1/sh 脱敏补 camel 复合敏感名（sessionCookie/
  keyValue/signatureValue/authorizationHeader/pinCode/
  psk 等）与 PEM/YAML 多行块、ProxyServer 无 scheme
  userinfo；长行不再先折行劈开凭据；注册表二进制值
  只记长度+哈希；Policies 代理键优先采集。
- ps1：ReadMe 大小写去重、RSAT 域成员非 DC 跳过
  repadmin、DnsAdmins 不存在单独计、混放点名扩表、
  manifest artifact 限 `ccs-audit-*.com`、Capture
  杀树 CIM 超时与 partial 全树杀、硬编码 C 盘路径
  改环境/注册表、authorized_keys2/ProgramData ssh、
  Entra SID hive、任务 COM ClassId/LogonType；
  VSS/BITS 未运行跳过不拉起；基线 diff 标记
  well-known/服务 SID 勿摘、DC diff 范围明示；
  scenario UTF-16BE 与引号逗号解析；HasError 只认
  收集器自身行首 COLLECT-ERROR。
- sh：run_timed 用 setsid 记录真实 PGID、超时杀整组
  并查残留；每次执行产物前复核 artifact/scenario
  sha 与启动基线一致，不一致拒绝（exit 6）。

## deep44 收集口径补充

- collector 版本 `deep44-2026-12-15`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 由
  cp-manifest-json.py 从 collector 脚本头解析，单一
  来源，sh/ps1 不一致时 fail-closed）。
- sh：run_timed 不再用 setsid（新 session 破坏 sudo
  时间戳/tty），改 bash job control 同 session 新进程
  组；中断先杀当前捕获组再打包；HOST 净化、打包不
  跟随符号链接；脱敏补附着式 -p 口令、shadow 哈希、
  community/ntlmHash/recoveryCode 等名表；脱敏/解析
  加大小上限。非 root + sudo 密码真机复测待做。
- ps1：脱敏名表收敛（mfaCode/basicAuth/myPin/
  smsOtp/tpmOwnerAuth/myPsk/community/snmpCommunity/
  ntlmHash/recoveryCode/backupCode/resetCode/seed/
  mnemonic/laps，monkey/hockey/sessionName 不误伤）；
  注册表祖先段敏感整键脱敏；环境变量敏感/高熵值只记
  存在性+长度；多行脱敏状态每文件重置；未引号多词
  赋值值脱到行尾；operator_user UPN 本地部匹配、
  多值拒绝；scenario 编码补 UTF-32 BOM 与无 BOM
  UTF-16 启发式；引号切分与工具同文法。
- ps1 完整性：Reg-Tree 恰好 6000 键不误报截断；
  gpresult 空 XML 计 COLLECT-ERROR；Get-Windows
  OptionalFeature/Get-HotFix 查询失败或模块缺失
  deep44 起计 COLLECT-ERROR（空结果仍 INFO），
  deep42 真机 zip 回传后以实测复核此收紧口径；
  报告目录/zip ACL 改 SID 形式（*S-1-5-32-544、
  *S-1-5-18），zip ACL 在 SID 未知时计错。

## deep45 收集口径补充（历史）

- collector 版本 `deep45-2026-12-15`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 单一
  来源解析同 deep44）。
- ps1/sh 脱敏名表统一扩表：裸 pass/verification/
  ticket/salt/assertion/private、accessCode/
  loginCode/inviteCode/pairingCode/deviceCode/
  userCode/krbTicket/connString/connStr/
  dbConnection/twoFactorCode、中文密码/口令/密钥/
  令牌，DBPASS 与 Pat 对齐（monkey/hockey/
  sessionName/keyboard/passport 不误伤）；形态补
  net user /add 前置、ConvertTo-SecureString
  -String: 粘连、未引号值逗号/分号尾段、裸 JWT/
  40hex/sk-/ghp_/AKIA 等令牌形态、argon2/scrypt
  哈希。真机 zip 回传后须按新表复扫旧包。
- ps1：UTF-32LE BOM 先于 UTF-16LE 判定；
  operator_user UPN 域核对、explorer 多所有者全
  授权；WinRM/BITS/VSS/SNMP 未知≠不存在计
  COLLECT-ERROR；Capture 回落直跑脱敏状态重置；
  summary 错误计数口径与平铺重打包修正行入包。
- sh：混放扫描含 dotfile 与一层子目录；确认屏净化
  剥 Unicode bidi/零宽；产物/scenario 私有副本
  执行（0700 报告目录内，打包前删除）；manifest
  未核时产物 scan 非 root 运行；打包前全文本文件
  脱敏、白名单外文件删除。

## deep46 收集口径补充

- collector 版本 `deep46-2026-12-16`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 单一
  来源解析同 deep44）。
- ps1/sh 脱敏补：中文全角分隔（密码：/口令：/
  password：/密码＝）与「密码为/是」形态；ps1 同步
  32hex（NT/LM:NT）与 $1$/$5$/$6$/$y$、$2[aby]$
  哈希；keytool storepass/keypass/truststorepass/
  keystorepass 族；Oracle sqlplus/impdp/expdp/rman
  user/pass@db 载体；DPAPI 长 hex（01000000d08c…
  与 ≥96 hex）与 Clixml <S N="Password"> Name 属性
  元素文本。manifest 溯源字段（source_commit/
  source_tree/full_build_input/sha256）的 hex 保留
  可读，不被裸 hex 规则抹掉。真机 zip 回传后须按
  deep46 新表复扫旧包。
- ps1：操作员 SID 列表 try 前初始化（CIM 失败不再
  注入无效授权毒化 icacls，ACL 收紧照常），授权
  说明列全部操作员 SID；sshd_config 非注释指令行
  入包（不读私钥/authorized_keys）；prohibited_items
  头文案与实际覆盖（服务+卸载键）一致；AD 特权组
  RID 锚定 S-1-5-21- 域 SID。
- sh：私有副本不再绕过陈旧确认门（确认词 -stale
  按原产物/scenario mtime 判定），副本执行前
  --version 探活（noexec 报告目录明确回落原路径）；
  scenario fallback 目录混放扫描与主扫描同 glob
  （dotfile+一层子目录）；partial 打包防重入
  （打包期忽略 INT/TERM、临时名 tar 成功后 rename，
  二次信号不留截断包冒充完整）。

## deep47 收集口径补充

- collector 版本 `deep47-2026-12-16`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 一致
  再跑）。
- ps1/sh 脱敏补：rasdial 位置口令、ldifde/csvde -b、
  netdom /pd:/po:、signtool/pvk2pfx /p、redis-cli -a
  载体（命令定向，不泛化 /p）；裸令牌补 gho_/glpat-/
  ya29./AIza；Thumbprint=<40hex>、Registry key: 路径、
  java/ssh -p 数字端口不再误脱。真机 zip 回传后须按
  deep47 新表复扫旧包。
- ps1：baseline 对 Windows 无消费键与 Linux 面键逐键
  警告（声明不生效明示），已采集面（角色/共享/软件/
  服务/监听/浏览器/IIS）给存在性对照行。
- sh：符号链接/哈希不一致产物信任判定前不执行探针；
  正常包 tmp+mv 且打包期忽略 INT/TERM；混放扫描覆盖
  全部回落目录的他平台 .com 与 manifest。

## deep48 收集口径补充

- collector 版本 `deep48-2026-12-16`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 一致
  再跑）。
- ps1/sh 脱敏补：双词标签（Key Content: / Password
  hint: / Token value: 整值脱敏，诊断词无冒号不脱）、
  裸令牌 sk_live_/rk_live_/whsec_/SG./npm_/pypi-/
  dckr_pat_（含长度下限）、PEM 补 PGP PRIVATE KEY
  BLOCK / OpenVPN STATIC KEY / PuTTY .ppk / DPAPI
  base64 前缀 AQAAANCMnd8；残留校验同表。旧包
  （含 deep42 ps1 真机 zip）回传后须按 deep48 新表
  复扫。
- ps1：Strip-InlineComment 撇号文法（O'Brien 不开
  引号）、scenario 声明字典改 Ordinal 大小写敏感；
  Defender 子集补 ExclusionIpAddress/ASR
  OnlyExclusions/CFA AllowedApplications。
- sh：scenario 回落目录（~/Documents、~）补全
  .com/manifest 混放扫描；partial 只删自己 tmp；
  fix 子进程登记 PID、trap 转发终止并等待进程树；
  summary/文件清单在脱敏删除后生成（清单与包一致）。

## deep49 收集口径补充

- collector 版本 `deep49-2026-12-16`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 一致
  再跑）。
- ps1 补采：OU/域根/站点 gPLink+gPOptions（显式
  -Properties，不再假空）；AD 用户危险属性
  （PasswordNotRequired/DoesNotRequirePreAuth/委派/
  SIDHistory/SPN 等）、AD 计算机、AdminSDHolder 与
  域根 ACL、DCSync 复制权限；特权组 RID 补
  517/522/525/526/527/553/578/580；DNS 转发器/缓存/
  全局阻止列表/响应速率限制/区域记录（逐区上限
  200 明示截断）；DHCP 逐作用域选项/过滤器/v6
  选项；事件补 4722/4724/4726/4728/4740/4662/
  4769/5136、PowerShell 4104、Sysmon 在场才采，
  每 ID 明示覆盖时间窗。媒体扫描错误不再被
  scriptblock 作用域吞掉。
- ps1/sh 脱敏补 ASIA 会话令牌、Slack xapp-、
  Telegram bot、.pgpass 末字段、URL fragment
  #access_token= 与 ;jsessionid=；残留校验同表。
  旧包回传后须按 deep49 新表复扫。
- sh：Ctrl-C 后先给 fix 子进程最长 120 秒回滚/
  保活宽限再 TERM/KILL；capture 进程组残留明示；
  summary 文件清单递归含子目录；混放未知表与
  pack 表对齐，fallback 目录仅含组装成员时扫描，
  manifest 混放只认精确名。

## deep52 收集口径补充

- collector 版本 `deep53-2026-12-22`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 一致
  再跑）。
- sh 脱敏修复：sqlplus/rman 形态捕获组引用错误与
  residual 中段全局标志曾使脱敏对普通行必崩
  （deep49 及以前 sh 副本脱敏不可用），deep50 修复
  并加执行型回归真跑；ps1 同表占位尾巴一并修复。
- 脱敏补载体：ansible-vault encrypt_string、
  htpasswd -b 形态、echo 管道 passwd --stdin/
  chpasswd、ConvertTo-SecureString 括号内明文、
  空用户名 URL userinfo；键名补 pepper/csrf/nonce/
  code_verifier/saml_response/kerberos_ticket/
  wpa_psk。带口令 URL 脱敏后不再被残留校验误杀
  整份丢弃。旧包回传后须按 deep52 新表复扫。
- 混放扫描：sh 两处共用一表、剥尾随点/空格与
  ADS、扫到第三层、期望成员仅顶层豁免；ps1
  扩表与 sh 对齐并递归含隐藏文件（限深 3）。

## deep53 收集口径补充

- collector 版本 `deep53-2026-12-22`（sh/ps1 启动打印、
  本 README 同步；manifest `collector_version` 一致
  再跑）。收集口径与 deep52 相同，本轮为 deep52 后
  Windows ctx 误杀修复、速度 epoch 缓存与 Server P0
  修复的打包升版，旧包回传按 deep53 版本核对。
