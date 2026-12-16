# deep48 修复报告（2026-12-16 az）

基线提交 cf986a9（deep47）。双全新审查无 P0：
A P1×7+P2×10，B P1×4+P2×14。全部真项修复、
同类全扫，新增回归组 az
（tests/selftest_fix20261216az_a.c，155 pass）。
无误报项；两处口径收窄见下（pack 通用扩展、
schema 上限）。

铁律保持：fix 绝不重启/关机/切 DM；scenario
声明覆盖 baked、不取并集、空声明不回落；grub
只查不改；分层按配置；打包排除锚定。合法面
放行保持：regedit /e 导出、gpupdate /force、
wsl --list/--status、powercfg /list、hh 裸调用、
netsh show、shutdown -a//a、Token value is
valid 类诊断词（无冒号不脱）、Deny Everyone:Full
共享、SDDM/GDM 允许清单内 autologin。

collector 版本 deep48-2026-12-16（sh/ps1/README
与外部副本逐字节一致，manifest
collector_version 单一来源）。

## A P1

- A-P1-1 中央防线载体：regedit/regini/gpupdate/
  wsl 入 known 表+dispatcher（三承载）。regedit
  导入形态查文件内容、不可读 fail-closed，/e
  导出放行；regini 逐文件查内容、-m 远程拦；
  gpupdate 只拦 /boot、/logoff；wsl 拦
  --shutdown/--terminate/-t/--unregister，
  -e/--exec/-- 与裸命令载荷递归判定，
  --list/--status/--version 放行。同扫
  powercfg（delete/import/setactive/
  restoredefault/duplicatescheme 拦、查询放行）、
  hh/ieexec/dfsvc/presentationhost/xwizard/
  appinstaller（带目标参数拦、裸调用放行）。
- A-P1-2 netsh 窗口截断：payload 与直接 argv
  两处固定 12 token 窗口扩到段尾/argv 尾，
  -r/-u/-p/-c 前缀不再把 advfirewall 尾部推出
  窗口。同扫 txn 固定窗口：身份参数 mi+7、
  chmod/chown i+4、required 服务名 join
  i+6/j+8 全部扩到段尾。
- A-P1-3 scenario 引号逗号名：config 剥外层
  引号时引号内含逗号且有其它内容则保留引号，
  "Smith, John" 保持一项（纯逗号值仍剥，
  schema 警告口径不变）；win_a/win_c
  scenario_list 重组对含逗号 token 加引号，
  二次切分不再拆名（空格名不加引号，保持既有
  重组形态）。
- A-P1-4 scenario 引号内注释：config 改引号
  感知扫描（单/双引号状态、O'Brien 撇号文法），
  alice, "Smith # Jr" 不再截断，与 ps1
  Strip-InlineComment 同表。
- A-P1-5 双词标签脱敏：敏感名/裸名 +
  content|hint|value|values|data|material|
  text|string|code + [:=] 整值脱冒号后
  （Key Content: / Password hint: / Token
  value:）；诊断词无冒号不脱。ps1 脱敏+残留、
  sh redact+residual 四处同表。
- A-P1-6 Defender 排除三类：采集扩
  ExclusionIpAddress（IP:）、
  AttackSurfaceReductionOnlyExclusions（ASR:）、
  ControlledFolderAccessAllowedApplications
  （CFA:），allowlist 同口径，fix
  Remove-MpPreference 对应参数；ps1
  15-defender 全量 Format-List * 已覆盖，子集
  采集补三属性。
- A-P1-7 裸令牌：sk_live_/sk_test_/rk_live_/
  rk_test_/whsec_（16+）、SG.（双段 16+）、
  npm_（30+）、pypi-（20+）、dckr_pat_（16+）
  入 ps1/sh 脱敏与残留四处同表。

## A P2

- shutdown /a 豁免补 /h 与 - 前缀两处
  （payload+直接 argv）：-a/-? 安全，
  danger 集加 h/H 且认 - 前缀，/a /h 组合拦。
- win_autologin 补 ForceAutoLogon（scan FAIL、
  fix 设 0）；reg 查询三态：未知 WARN 不 PASS
  （AutoAdminLogon/ForceAutoLogon/
  DefaultPassword）。
- 共享 ACL 带 Allow/Deny+SID：PS 输出
  Account:Type:Right:SID，broad 判定按条目
  解析、只认 Allow、认 broad 名与 SID
  （S-1-1-0/S-1-5-11/S-1-5-32-545），旧
  Everyone:Full 形态兼容。
- hosts 路径由校验 sysroot 派生（真 Windows
  win_verified_system_root，校验失败
  fail-closed 不回落 C:\Windows；沙箱 rp 口径
  保持）；UTF-16/NUL 内容解码视图判定+WARN，
  fix 不盲写（MANUAL）。
- lockout_threshold fix 钳 ≤10、schema 收
  1..10；pass_max_age fix 钳 ≤365、schema
  1..365；password_history fix 钳 0..24。
  注：既有配置写超限值会被 schema 拒绝加载，
  须改到带内（fix 钳制兜底旧配置直读路径）。
- operator_user=root 大小写 strcasecmp
  （declared+SUDO_USER），Administrator 同拒；
  Windows operator 声明 root/Administrator
  判 mismatch（WARN+不写 HKCU）。
- ps1 Strip-InlineComment 撇号文法
  （O'Brien 不开引号）；decl 字典改 Ordinal
  大小写敏感。
- PEM 表补 BEGIN PGP PRIVATE KEY BLOCK、
  OpenVPN STATIC KEY、PuTTY .ppk
  （PuTTY-User-Key-File-/Private-MAC:）、
  DPAPI base64 前缀 AQAAANCMnd8，ps1/sh 同步。
- windows.c USERPROFILE 非 ASCII：试 8.3 短
  路径，仍非 ASCII 则省略+stderr 明示+
  CCS_USERPROFILE_DEGRADED=1 标记；补固定
  变量 OS=Windows_NT、PROCESSOR_ARCHITECTURE
  （系统 API）、NUMBER_OF_PROCESSORS。

## B P1

- B-P1-1 GDM usable_admin 只读发行版生效文件
  （共用 gdm_effective_conf，Debian
  daemon.conf、其余 custom.conf），死配置
  autologin 不再计可用管理员；LightDM 已共用
  清单，SDDM 见 B-P2。
- B-P1-2 apt update 部分失败：加
  APT::Update::Error-Mode=any 并解析
  Failed to fetch/Some index files failed，
  rc=0 的 partial 不记成功；freshness 须
  _Packages 新鲜，InRelease/Release 单独不
  证新鲜、不清失败记账（只有 Release 的源
  判不新鲜触发 update，fail-closed）；
  updates 侧 uav 同加 Error-Mode 并明示
  partial 不计成功。同扫：dnf/pacman 无
  update 新鲜判定路径，无同类记账。
- B-P1-3 sudoers Defaults 引号值：
  sudoers_tok_r 引号+转义感知，
  logfile="/var/log/a,!rootpw" 不再伪造开关；
  strip 处裸 strtok_r 改同一 tokenizer；
  全部调用点同享。
- B-P1-4 pack purge 敏感表：抽
  ccs_pack_entry_suspicious 表驱动（扩展名/
  裸名/前缀三表）并导出自检；补
  shadow/passwd/gshadow/authorized_keys/
  id_*/credentials*/.netrc/.envrc/htpasswd/
  token/secret 及 .p12/.pfx/.kdbx/.log/.json/
  .txt/.md/.crt/.der/.db/.sqlite3/.gpg/.asc/
  .ppk/.keytab/.cer/.p7b/.dump 等，与 manifest
  py 同表；collector 混放表、.gitignore/
  .dockerignore 同步（含 corpus/fixtures
  再锚定防复活），az parity 锁四处。
  同扫可执行/配置扩展补 .scr/.vbs/.js/.wsf/
  .hta/.cpl/.ocx/.efi/.run/.appimage/.pkg/
  .dmg/.cab/.bz2/.xz/.zst/.properties/.reg/
  .pol 等；.bin/.sys/.drv/.cfg/.tar/.gz 为
  通用扩展（APE/夹具 unrelated.bin 合法面），
  不入表——口径收窄明示。无扩展名 APE 本体
  条目（99 条 zoneinfo 等）不 purge，只认
  裸敏感名表。

## B P2

- autologin_user_allowed 子串改精确解析：
  agetty --autologin/-a 用户名 token、greetd
  [initial_session] user= 精确相等才 allowed。
- pam_time 跨夜窗真实求值：抽
  ccs_pam_time_window_hit 导出自检，2200-0600
  窗午夜后按昨日星期判定，2400 终点处理。
- faillock_scan 查 truncated（faillock/
  include/substack 行）+深度/visited 溢出
  fail-closed（table_overflow）。
- NOPASSWD scan/strip 作用域逗号续接共用
  defaults_opts_offset（Defaults:alice, bob
  !authenticate 的 bob 是作用域）；include
  行尾注释共用 sudoers_include_target
  （collect 与指纹两处，evaluator 已同口径）。
- masked-runtime 独立状态 4：keepalive 两处
  （checks_v1/checks_m2）试 unmask --runtime
  +unmask 并复查，仍 4 则 MANUAL/partial
  明示；deny 侧不把 runtime 当 persistent
  mask。旧 as 组断言 masked-runtime==0 更新
  为 4。
- 事务回滚未知 prev（active/enabled/masked
  =-1）计 unreversed/bad 并日志明示，不宣称
  已还原。
- atomic_write xattr 改 chown/chmod 后复制
  并读回校验 critical xattr，ACL mask 漂移
  时恢复 mode 后重拷重验。
- collector scenario 回落目录（~/Documents、
  ~）补全 .com/manifest 混放扫描。
- partial 只删自己 tmp（partial 与正常包
  tmp），不删他人。
- fix 子进程登记 FIX_CHILD_PID（同进程组
  后台+wait，保 tty 交互），trap 转发终止
  进程树并等待再打包。
- summary/文件清单在脱敏删除后写（sh 重排：
  清理+递归脱敏+whitelist 删除→summary→
  清单→脱敏 summary/run.log→tar）；ps1
  .partial 清理已在 summary 前、索引按采集
  记录，核对无同类问题。
- build-input-hash __pycache__ 只排除锚定
  位置（tools/tests/tool/probe/collector），
  顶层目录未分类 fail-closed（repro 明示为
  本地 scratch 非输入）。
- ignore 表与 manifest 同步 parity（B-P1-4）。
- SDDM 补 /usr/lib/sddm/sddm.conf.d：共用
  sddm_conf_files 有序清单（usr/lib conf.d→
  etc conf.d→etc 主文件）usable/scan/fix
  三处共用；release.sh 缺 manifest/artifact
  报错退出非零。

## 门禁

gcc -B 0 警告；串行 selftest rc=0、PASS 行
58637、FAIL 0、SKIP 20（az 组 155 pass）；
ASan+UBSan rc=0 FAIL 0 SKIP 21；fuzz 四入口
各 500 轮 0 crash；win32 语法 gated 173/173；
cp-manifest-gate PASS 66 FAIL 0；bash -n
通过、ps1 BOM 保留、collector 三文件与外部
副本逐字节一致；四 artifact 重建 manifest
一致 clean。

## 残余

- Mint/Debian deep32 后修复未真机复测；
  Win11/Server 未真机验证；Windows 无可运行
  产物（cp-win11/cp-server2022.com 为
  POSIX-only APE）。
- ps1 deep42 版已在真机启动收集、zip 未回传，
  回传后须按 deep48 新脱敏表复扫。
- masked-runtime unmask、wsl/gpupdate/
  regedit 等 Windows 命令形态无真机验证，
  只能代码层+自检。
- cosmocc 哈希为自测值非上游信任根；
  Containerfile apt 包未钉版。
