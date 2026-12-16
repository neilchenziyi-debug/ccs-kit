# deep28 修复报告（2026-12-14）

背景：双审查 A（Mint 就绪 P1×4 P2×6）+ B（Windows/防锁死
P1×8 P2×10），起始提交 28d3c14（deep27）。全部修复、同类
全扫、新增回归组 `tests/selftest_fix20261214af_a.c`。铁律不变：
绝不重启/关机/切 DM、scenario 覆盖 baked 不取并集、grub 只查
不改、分层按配置修复；collector（sh/ps1）同步修。

## A 面（Mint 就绪）

- P1-1 LightDM `[Seat:seat0]` drop-in 坏值假 PASS：collect 改
  两遍读（全部通配节先、seat0 节后覆盖，与真实 LightDM 同
  口径），fix 恒写 `[Seat:*]`+`[Seat:seat0]` 双节好值 drop-in
  （主文件原地改后仍写，通配好值压不过 seat0 坏值）。同类
  checks_v2s lightdm_hide_users 同修（原地改选节优先 seat0）。
- P1-2 确认屏看不到包级动作：collector fix 确认词前先捕获
  `fix --dry-run --yes` 全计划入包（21b-fix-dry-run.txt），
  确认屏节选 purge/install/remove/服务/DM/grub 相关行；main
  交互选择列表附状态/风险/首条明细、选择后打印 scenario 五键
  原文与 services_deny purge 面警告，高危确认前打印至多 6 条
  明细。
- P1-3 弱密码 MANUAL 被复扫 FAIL 掩盖：声明弱密码 scan 改
  F_MANUAL（空口令仍 FAIL），collector summary 区分 MANUAL
  剩余与自动失败。
- P1-4 baked 保护性豁免靠省略关不掉：scenario_baseline 末尾
  三条 WARN 按名明示生效豁免与破豁免写法（allowed_packages
  wireshark、required_services apache2+UFW 80/443、sshd_config
  存在时 SSH 开洞）。
- P2-1 full-upgrade 内核钩子可重写 grub.cfg：updates 高危
  确认前明示此例外（工具不直发 update-grub/不重启/不切 DM，
  新内核人工择时重启）。
- P2-2 `--version` 无构建标识：Makefile 注入
  `CCS_BUILD_ID`（git short hash，dirty 加后缀），`--version`
  与 show-config 头部打印；collector 确认屏/summary 打印版本
  行，manifest 按平台定名（Mint 只认 manifest-mint.json、
  Debian 只认 manifest.json），旧包+旧 manifest 不再任一
  匹配过哈希门。
- P2-3 collector 确认屏逐字打印 scenario 关键键行，核对当前
  操作员是否在 authorized_users/admins 名单，不在明示警告；
  工具侧 scenario_baseline 已声明行附名字表。
- P2-4 Linux collector 收 ReadMe 副本入包（19b-readme-*，
  限 1MB，与自带 README.md 区分）、dry-run 计划入包、快照
  补 DM 指向与 fix 前 apt-mark showhold 与 Seat:seat0 grep
  （18b-dm-hold）。
- P2-5 交互补轮保活剩余：collector summary 检出 typescript
  补轮字样明示须再跑一遍 fix。
- P2-6 show-config 末尾打印 scenario 声明值原文（脱敏）与
  生效口径 note，不再只打印 baked EV。
- 附带：collector 不再 source /etc/os-release，只解析
  ID/VERSION_ID。

## B 面（Windows/防锁死）

- P1-1 reg 缺失分类只看 stdout+只认英文：classify 双查
  out/err、认中英文缺失/拒绝文案；文案不可判时结构化探针
  （查键/父键存在性，与本地化无关，结果缓存）区分缺失与
  采集失败。CIS 表 5 调用点与 win_c 同类统一走
  `win_reg_query_classify_key`。
- P1-2 win_cis_baseline 行不可操作：FAIL/MANUAL 三类统一
  「键\值名 现值=X/缺失，目标 Y」格式并附手动修法，与
  Server CIS 表同口径。
- P1-3 audit-only/门控不标注：文本报告与 ui 项头追加
  fix 档位标注（audit-only/[fix档位 X]/未开放）；win_e 六
  fix 双开门关时 skip reason 点名确认键与 destructive 两键
  及当前值；cp-server2022 baked 显式写三确认键=false，
  scenario_prompt 明示提档不产生可执行面。
- P1-4 lsass/vbs Policies 覆盖永不收敛：fix 有效值按 scan
  口径（Policies 优先）判定，策略面禁用值同写本地 Policies
  键，skip reason 明示域 GPO 覆盖与 gpupdate 复扫。
- P1-5 ps1 批量枚举 SilentlyContinue 缺面静默：防火墙全
  规则、Reg-Tree 递归、媒体/可疑文件递归、Active Setup/
  Print Monitors/IFEO/CLSID 子键、baseline 禁止项、本地组、
  共享等批量面改 ErrorVariable 计数并写 COLLECT-ERROR 明示
  不可读子项数；单服务/单键有意探针保留。
- P1-6 ps1 Capture 超时丢部分输出：job 内逐行 Tee 落盘
  部分输出文件，超时保留已落盘部分；回落直跑收窄到
  Start-Job 本身失败，Wait/Receive 异常记 COLLECT-ERROR
  不重跑。
- P1-7 autologin 可用管理员判定过宽：非 UID0 候选补齐
  home 可用、faillock 未锁、PAM access/static 不拒绝；
  sudoers 求值跟踪 NOPASSWD/PASSWD TAG，口令不可用时须
  NOPASSWD 授权才计可用（PASSWD 型遇锁口令不计）。
- P1-8 HKCU 归属不明：ps1 summary 与 HKCU 相关面记录当前
  运行账户并明示 HKCU=运行账户 hive；工具 win_screen_lock
  与 Server CIS HKCU 行在 operator_user 与运行账户不一致
  时降 WARN/MANUAL，fix 跳过 HKCU 写（Policies/机器面照修）
  不假收敛。
- P2-1 注册表值解析静默截断：win_a_parse_reg_value 截断
  返回 1，Server reg_raw_s 同口径；fix 逆操作面遇截断跳过
  该行降 MANUAL 不写回截断值，old_data 缓冲扩到 4096。
- P2-2 Windows 采集 truncated 大面积未查：vendor/windows
  全扫，88 处判定补查 truncated（清单类截断判不可判定，
  不假 PASS）。
- P2-3 ps1 Reg-Values/Reg-Tree 附值类型（GetValueKind，
  DWORD 与同字面 SZ 可区分）。
- P2-4 ps1 域面本地化与工作组噪声：AD 特权组按 SID RID
  解析（DnsAdmins 无 well-known RID 按名回落明示）；
  net accounts /domain 仅域成员才跑，工作组明示跳过不计错。
- P2-5 ps1 baseline diff 口径对齐工具：认 [scenario]
  section、重复键明示只用首行、剥 ; 注释与引号、authorized
  域前缀两边剥裸名、禁止项补查 Appx 与 HKCU 卸载键、禁用
  基线外账户与内置管理员（RID 500）启用明示。
- P2-6 ps1 summary 写失败升退出码 7，scenario/ReadMe 入包
  失败或超 1MB 计入 ErrorCount（退出码 6）。
- P2-7 ps1 CollectorVersion bump 到 deep28-2026-12-14，
  af 回归 source-lock 断言。
- P2-8 Reg-Tree 一级子键计数限量（达 6000 停并明示 ≥），
  不再无界全递归计数。
- P2-9 txn protected path 只查排队路径：atomic_write 执行
  期对 resolved target 复查 protected，符号链接落到引导/
  DM 选择文件拒绝写。
- P2-10 sudoers 语法形态级判定：DefaultsXYZ 前缀、别名行
  无 =、含 = 垃圾行（左侧无 subject/host 分隔或右侧为空）
  判语法坏；真实根且 visudo 在场时跑 visudo -c 只读校验
  （结果缓存，沙箱不查宿主 sudoers）。

## 回归与门禁

- 新增 `tests/selftest_fix20261214af_a.c`：LightDM seat0
  scan FAIL/fix 双节 drop-in/复扫收敛、弱密码 F_MANUAL、
  scenario 名字与豁免 WARN（破豁免后消失）、reg 分类
  err/中文/结构探针、reg 截断返回、HKCU mismatch、txn
  符号链接 protected 拒绝、autologin 锁口令/NOPASSWD/
  sudoers 形态、collector sh/ps1 source-lock。
- 门禁与包数值见交付汇报（不写报告正文）。

## 残余

- Windows/Server 无真机、ps1 未在 PowerShell 实跑，相关修复
  为静态判定；reg 结构探针、Policies 同写、HKCU 跳过、ps1
  Tee 部分输出与 RID 组解析待真机复核。
- Mint 真机（LightDM）seat0 双节 drop-in 待现场复扫确认。
