# deep30 修复报告（2026-12-14）

背景：双审查 A（Mint/Linux + collector，P1×2 P2×5）+ B
（Windows/Server/engine/configs/ps1，P0×3 P1×7 P2 多条），
起始提交 d04ecfb（deep29）。全部修复、同类全扫、新增回归组
`tests/selftest_fix20261214ah_a.c`。铁律不变：绝不重启/关机/
切 DM、scenario 覆盖 baked（空声明不回落）、grub/bootloader
只查不改、分层按配置修复。

## 中央防线（B-P0/P1，src/core/txn.c）

- 程序名规范化比对 `base_is`：全路径（反斜杠）、尾随点/空格、
  `.exe/.com/.bat/.cmd/.ps1` 后缀、ADS 冒号、8.3 短名
  （`POWERS~1.EXE`）全认，防线/分类处 strcmp 全换。
- payload 去混淆：去反引号/引号/`+`、反斜杠→斜杠、多空白
  折叠；词表加 `restart -computer`、`stop -computer`、
  `bcdedit`；PowerShell `-Command` 后全部 token 逐个+拼接
  同查（`& shutdown.exe /r` 不再漏）。
- EncodedCommand 无条件双路解码（原始字节 + UTF-16LE，
  U+0100 不截断），中文注释占多数不再绕过；参数认
  en/em dash。
- 受保护路径剥 ADS 与尾随点/空格；裸 `efi` 全锁收窄为
  `efi/boot|microsoft|systemd|refind` + 末组件 + 8.3 组件。
- `reg import/restore/load` 读 .reg 文件内容同查
  protected/payload，不可读 fail-closed。

## A 面（Mint/Linux + collector sh）

- P1-1 collector 确认屏新增服务停止/禁用/屏蔽行全列段，
  提醒补业务服务清单（smbd、bind9、slapd、dovecot、
  nfs-server、dnsmasq、nginx、apache2、sshd、postfix、
  vsftpd 等）。
- P1-2 telnet：`.socket/.timer/.path` 条目字面去重不
  canonical 合并，本体与 socket 都保留。
- P2-1 未知键确认词加 `-unknown` 后缀；P2-4 README 明示
  Debian/Mint 文件夹必须同放平台 manifest、Win11 代测
  组包口径、敏感面清单。
- P2-2 LMDE：工具 identity 报 FAIL 明示 cp-mint 不适用；
  collector 检测 LMDE 强拒绝 fix（scan 照常）。
- P2-3 密码时效：last-change 在 min 窗口内（含未来）跳过
  min 同步防挡自助改密，超龄用户 min 同步保留。
- P2-5 updates：`apt-get update` 改 ONFAIL_CONTINUE，
  单坏源不整项 ABORT，full-upgrade 执行期守卫仍硬拦。

## B 面（Windows/Server/engine/configs）

- P1-2 fix_tier 门控注册表重写：STRICT/CP/CONFIRM/
  DESTRUCTIVE/EV_CONFIRM/CODE_AUDIT/PARTIAL 分型登记全，
  win_service_baseline 纠正为 GATE_CP；标注文案改
  “门控关/门控开”，audit-only 明示须改 fix_tier_override；
  六项 code audit base 1→0 不重开（210 项、base0=33、
  base1=177）。
- P1-3 HKCU 归属以 whoami 令牌用户为准（失败回落 env 并
  标注未验证、不缓存回落）；operator_user 只认可信来源；
  已声明账户面未声明 operator_user 判 mismatch；域比对
  域+名全等、UPN 本地部+域前缀、裸名只比名；baseline
  新增未声明 operator_user WARN。
- P1-4 Server reg 三分类（缺失/采集失败/类型不符 -3），
  锚定类型 token 防值数据误解析；类型不符不达标、采集
  失败不盲写、截断跳过；LDAP/PS 转录同口径。
- P1-7 winget 锚定系统盘与当前 profile，拒绝
  Public/Default 等形态。
- P2：USERPROFILE/COMPUTERNAME/USERNAME 形态校验透传；
  batch 参数元字符补全；main 直扫改中央包装、三轮 fix
  排队拒绝原因全带出；reg 键长 ≥512 不探针、needle 整
  组件命中；server baked allowed_profiles 去 generic；
  win11 baked 补 smb/winrm/defender 关闭声明与注释；
  cp-server2022 注释与 baked 同步。

## collector ps1（B-P0-1/P1-5/P1-6/P2）

- P0-1 Capture 超时只杀本 job 进程树（启动前后子 PID
  差集定 job PID+创建时间，杀前校验防 PID 复用），删除
  全机枚举 powershell.exe 杀子进程逻辑。
- Receive-Job 错误计 COLLECT-ERROR；partial 更长时不丢
  落盘；Tee 前 Out-String -Width 10000 防表格截断；
  非管理员+重定向自动继续升退出码 6。
- Svc-Probe 区分服务不存在/无权限；模块不在场按角色/
  服务计错（DC 缺 AD、域成员缺 GPO、DNS/DHCP/IIS 服务
  在而模块缺）；静默 catch 补 COLLECT-ERROR。
- P1-5 baseline 本地账户只与无域/同机声明比对，域/UPN
  声明只作同名待核。
- scenario 55 已知键表、未知键/空值/非法 token/缺段头/
  陈旧警告；GPP cpassword 脱敏；编号 37d/37e 对调；
  事件日志禁用明示不计错；新增 41-extra-surfaces
  （Startup、ACL、WU、SCHANNEL、DHCPv6、浏览器策略、
  AD OU/gPLink、LAPS/gMSA/AD CS 存在性）；summary 加
  未采面清单。

## 残余 MANUAL

- Mint 21 / Win11 / Server 真机未验（下午 Mint 测试，
  Win11 代 Server 在后）；ps1 无 pwsh，语法未经真机验证，
  job PID 差集在并发子进程时可能取不到（此时只 Stop-Job
  不误杀，保守方向）。
- HKCU whoami、winget env 锚定依赖真机环境；域面、
  LMDE、updates/aging 行为改动待真机确认。
