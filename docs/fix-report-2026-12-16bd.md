# deep52 修复报告（2026-12-16，bd 组）

双全新审查 A（Windows/ps1/中央防线，P0×1+P1×10+P2×8=19 项）+
B（Linux/collector/打包，P1×4+P2×11=15 项）共 34 项全部处置：
真问题全修 + 同类全扫 + 合法配对放行回归（bd 组）。
collector 版本 deep52-2026-12-16。

## A 组处置

- A-P0-1 ps1 未脱敏临时文件入 zip：`Compress-ReportBundle`
  打包前查报告目录内 secedit/gpo/gpresult 残留，非空即 throw
  拒绝打包（覆盖 partial 路径）；平铺重试分支显式排除敏感
  tmp 名；打包后 ZipFile 列条目复核，命中删 zip 抛错（exit 7
  口径）；复扫警告文案改报告目录。TEMP 残留不入 zip 不阻断。
- A-P1-1 成员参数唯一前缀（-M/-Mem）与 positional 成员扫描：
  Add-LocalGroupMember/Add-ADGroupMember 不再遇 `-` 即 break，
  命名组不占 positional 槽，剩余 positional（含逗号数组、
  `$` 变量、≤2 字符 fail-closed）逐个查 admins 声明；
  Add-ADPrincipalGroupMembership positional Identity 同判；
  `-MemberOf` 值是组不是成员，已排除（member 前缀误匹配修复）。
- A-P1-2 账户过期/禁改密弱化：Set-LocalUser/Set-ADUser/
  Set-ADAccountControl/Set-ADAccountExpiration 的
  -AccountExpires/-AccountExpirationDate 非 $null/never、
  -CannotChangePassword 非 false、-UserMayChangePassword
  非 true 对声明/内置目标拦；net user /expires:<日期>、
  dsmod -acctexpires <非 never> 同拦；Clear-ADAccountExpiration、
  /expires:never、-acctexpires never 放行。
- A-P1-3 reg delete 整键：Control\Lsa、Winlogon、
  Session Manager、Policies\System、Services\<critical|required>
  整键删拦，/v BootExecute、保护键 /v Start 拦；
  `reg delete ...\Run /v evil` 定向清理放行。Remove-Item/
  Clear-Item 整键删保护注册表键同拦。
- A-P1-4/A-P1-5 中央载体补齐（step + payload 双面）：
  setcap cap_* +/=、pkill/killall 会话进程与声明用户、
  update-initramfs -d/-c、installkernel、mkinitcpio -D、
  uv pip/tool/run、auditctl -D/-e 0、journalctl vacuum/flush/
  rotate、truncate/shred/rm 日志路径、netdom/ksetup 变更族、
  w32tm /config、net setsntp、timedatectl set-time/set-ntp false、
  hwclock 设置形态、date 设置形态、env/export 预载变量与
  PATH 劫持、winhlp32/appvlp/bginfo 带目标、installutil 带参；
  payload 嵌套 powershell/pwsh -EncodedCommand 解码同判
  （路径形态 \PowerShell 不误伤）、export/declare/readonly
  预载赋值、裸预载赋值语句。forfiles /c powershell 载荷
  bd 回归实证已拦。
- A-P1-8 证书/GPO/事件日志/DISM：Import-Certificate/
  Import-PfxCertificate/New-SelfSignedCertificate 入
  Root/TrustedPublisher 拦（My 存储放行，有意口径）；
  Set-GPPermission 编辑级权限任何目标拦（GpoApply/GpoRead
  放行）；Set-WinEvent -Enabled 非 true、-MaximumSizeInBytes
  <8MB/不可解析、-LogMode Circular 拦；Set-Date 带参拦；
  DISM apply/mount/commit/delete/unmount/append/capture/
  export-image 拦，disable-feature/remove-package/
  remove-capability 与 enable 同 NoRestart 口径（生产 fix
  带 /NoRestart），危险功能 enable 即使 /norestart 也拦。
  New-GPO 未链接单独形态放行（有意口径）。
- A-P1-9 脱敏位置口令载体（sh/ps1/residual 三处同表，
  通用规则之前）：htpasswd -b/-nb 簇、mongosh/mongo/sqlcmd
  -p/-P、az login -p、Oracle sqlplus/impdp/expdp/sqlldr
  user/pass 无 @、rman target 无 @、echo/printf 管道
  docker login --password-stdin/kinit、zip/unzip -P、
  7z/rar -p 粘连、ldap* -w、smbclient 位置口令与
  -U user%pass、snmp* -c community。合法配对
  （snmpwalk 无 -c、zip -r、htpasswd -D）bd 执行型回归放行。
- A-P1-10 Windows 账户策略三态：Lockout duration=0 认最严
  （锁定至管理员解锁）scan PASS、fix 不抬到 15；
  Password history=None fix 写 uniquepw；pass_max_age=0
  scan WARN/MANUAL（AD 语义 0=永不过期，本地口径待真机），
  fix 不盲写。
- A-P2-1 ps1 路径函数无限递归：Get-SystemRootPath/
  Get-PublicPath/Get-AppDataPath 回落 env 并明示。
- A-P2-3/A-P2-7 审计/日志/cron/时间同步 unit：新增
  is_audit_unit + stop/disable/mask/kill 等动词拦，
  restart/reload 放行（生产 fix 有 systemctl restart rsyslog，
  故不入 is_critical_unit）；直连/payload × systemctl/service
  五站点接入。
- A-P2-4 windows pass_min_len schema 上限 64→14（linux 保持
  64），scan 侧钳 14 兜底；旧配置 windows pass_min_len >14
  将被 schema 拒绝，须改带内。
- A-P2-5 解锁口径：usermod -U/passwd -u 仅声明保护集
  （admin/operator，root 不在集内仍拦）放行；chage -E -1/
  never 放行、-E 0 保持拦；Unlock-ADAccount 放行。
- A-P2-6 防火墙规则定向：Disable/Remove/Set-NetFirewallRule
  按 -Name/-DisplayName 命中 required 服务名拦（Set 仅
  -Enabled False），定向清理其他规则放行。
- A-P2-8 installutil 取消 /u 单目标放行（regasm/regsvcs /u
  保持）。

## B 组处置

- B-P1-1 apt DM/boot 形态：dm_bare_name 剥尾随 +/-/^ 标记；
  task 形态 name^（-desktop 结尾或桌面 task 名判 DM，
  plain gnome-desktop 包名放行，有意口径）；glob/pattern
  候选词判定 + 前/后缀与已知 DM/meta/boot 名比对
  fail-closed（g*/l*/task-* 拦，普通 foo* 放行）；
  apt purge 保护包裸名 + glob stem 前缀比对（sudo* 拦）。
- B-P1-2 apt 守卫操作数保真：原始操作数（pkg=ver、pkg/suite、
  pkg:arch=ver、pkg+/pkg-/task^、glob）传模拟，安全字符集
  校验；guarded verb 提取后为空 fail-closed 拒绝排队。
  satisfy 依赖串提取模拟失败即拦截（fail-closed，可接受）。
- B-P1-3 collector 混放误伤：sh/ps1 混放扫描排除
  vm-test-report-*/、ccs-audit-out/，dist/ 期望产物/manifest
  同顶层口径豁免；空组装目录不再恒 MIXED_UNKNOWN。
- B-P1-4 内核升级 hold（口径 a）：新版本化内核 Inst
  （linux-image-/modules- 等数字后缀，区别 generic 元包）
  入 hold 清单并连带 hold linux-image-generic，不再整批
  bad；Conf-only 保持 bad；hold 后重模拟 DM/boot 硬拦
  兜底保留；updates MANUAL 文案写明人工 unhold 择时升级、
  不重启。非 upgrade install 路径内核 Inst 仍拦。
- B-P2-1 Apache 豁免共用谓词 ccs_apache_waived()：
  prohibited apache2 && !required apache2 && !required httpd；
  deny_exempt、hard protected 双查、apache_harden、监听判定、
  防火墙关键端口全部改用谓词（prohibited=apache2 +
  required=httpd 时 apache2 仍 hard protected）。
- B-P2-2 回滚快照保留：finish_rollback 仅 bad==0 且
  unreversed==0 才删快照，否则保留 + 日志。
- B-P2-3 敏感条目表 parity：collector 混放表补 .conf/.cfg
  及 .aws/.gnupg；四表（collector/pack/manifest）共同补
  .sql/.service/.timer/.socket/.desktop/.rules/.cnf/.old/
  .save/.dpkg-old/.ucf-old/.rpmnew/.swp/.pdf/.docx/.xlsx/
  .eml/.pst/.pcap/.har/.dmp/.core/.vdi/.qcow2/.vmdk/.csr/.crl
  （pack .conf 仅非 embedded 分支，embedded 白名单不变）。
- B-P2-4 脱敏载体 parity：见 A-P1-9（三处同表）。
- B-P2-5 scan_users 零基线：sys_fail 计数，PASS 须
  !humans && !sys_fail && !uid0_bad，否则 WARN 明示。
- B-P2-6 TMOUT 引号词法：引号闭合后尾随只能空白/;/注释，
  未引号 token 超缓冲截断判非法。
- B-P2-7 manifest collector_version 增加 README 版本
  一致性校验（README 须含当前版本号）。
- B-P2-8 .gitignore/.dockerignore 锚定：**/README 收窄 /README，
  .ccs-cflags/.ccs-build-id 根锚定；git check-ignore 验证
  docs/README、src/.ccs-cflags 不再命中、根部仍命中。
- B-P2-9 CP_ARTIFACT/CP_MANIFEST 路径限制 dist/ 内
  （拒 .. 组件），树外须 CP_ALLOW_EXTERNAL_PATH=1；
  cp-manifest-gate 同步传开关。
- B-P2-10 build provenance：tmp 名带 PID、编译成功后才
  mv 发布；cp-artifact* 快照 label 文件，cp-manifest
  REQUIRE_PROVENANCE 读 label 文件。
- B-P2-11 pw_list 畸形行：NIS compat 行与畸形行计数 +
  scan WARN 明示，uid/gid 严格解析；同类裸 strtol 全扫
  （GID 0、主组匹配、shadow last-change、group 成员 gid、
  rsyslog FileCreateMode、checks_m2 二十处）。

## 有意偏差/保持口径

- update-initramfs -u、dracut、mkinitcpio -P 预设再生放行
  （deep51 口径）；plain gnome-desktop 包名放行；New-GPO
  未链接单独形态放行；证书 My 存储放行；chage -E 0 保持
  拦；passwd/usermod 解锁仅保护集；windows pass_min_len
  >14 旧配置被 schema 拒绝；maxage=0 WARN 待真机；audit
  服务 restart/reload 放行而 stop/mask 拦。

## 旧测试语义更新

- installutil /u 期望 0→1（A-P2-8）；chage -E -1 期望 1→0、
  Unlock-ADAccount 1→0、usermod --unl 保护集 1→0、
  chage --exp -1 1→0（A-P2-5）；dism disable-feature
  SMB1 无 /norestart 0→1（A-P1-8 NoRestart 口径）；
  collector 版本锁 deep51→deep52 全组同步（absent 锁保留）。

## 门禁（实测）

- gcc 全树重建 0 警告；串行 selftest rc=0、PASS 59258、
  FAIL 0、SKIP 20（bd 组 135 pass）；ASan+UBSan rc=0
  FAIL 0 SKIP 21；fuzz 四入口各 500 轮 0 crash；
  win32 语法 gated 177/177；cp-manifest-gate PASS 66
  FAIL 0；bash -n 通过、ps1 BOM 保留、collector 三文件
  与外部副本逐字节一致；四 artifact 重建 manifest 一致
  clean。

## 残余

- Win11 zip 待回传：回传后按 deep52 脱敏表复扫，不用换包重跑。
- Windows 无可运行产物：cp-win11/cp-server2022 .com 为
  POSIX-only APE，Windows 自动修复路线待用户决定。
- Mint/Debian 修复后未真机复测；ps1 结论为源码级 +
  sh 同表执行回归（本机无 pwsh，ps1 以静态锁代跑）。
- 包大小/条目/哈希只写交接汇报，不写本报告正文。
