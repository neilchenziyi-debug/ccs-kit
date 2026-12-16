# deep27 修复报告（2026-12-14）

背景：双审查 A（Mint 就绪面 P1×7 P2×9）+ B（账户/分层/Windows
诊断面 P1×7 P2×7），起始提交 00b3ff0（deep26）。全部修复、同类
全扫、新增回归组 `tests/selftest_fix20261214ae_a.c`。铁律不变：
绝不重启/关机/切 DM、scenario 覆盖 baked 不取并集、正向义务只认
当轮声明、grub 只查不改、分层按配置修复。

## A 面（Mint 优先）

- P1-1 collector 复扫显式 900s（旧继承 forensics 后 60s，慢机必被
  杀误判不完整）；快照项复位 60s，scan 类一律 900 不靠继承。
- P1-2 required_services 每服务回调独立提交（mark independent）：
  单服务失败只计 partial，不中止其余关键服务、不整项回滚。
- P1-3 services_deny 级联跳过 purge 前按动作增量更新 queued；
  同类中央兜底：main 三处 fix 已排动作却返回 2 时按 partial 提交
  已排动作，不整项丢弃。
- P1-4 Wireshark 家族豁免：scenario prohibited_items 撤销 EV
  allowed 豁免改家族语义（tok 或 tok+"-"），collect/rc 两处 pi
  匹配同口径，prohibited_items=wireshark 覆盖 -common/-qt。
- P1-5 updates 保活恢复 scenario 门：已注入未声明
  required_services 只 MANUAL 明示、不排保活回调（baked Apache
  不再被 enable --now）；无 scenario 保留 CP 分组优化口径。
- P1-6 DM validate 核声明 DM 本体 active + display-manager.service
  链接目标 + enabled（纯判定 `ccs_dm_validate_decide`，reqsvc 与
  updates keepalive 共用）：装错 DM 明示实际 DM、active 但
  disabled/masked 计 MANUAL partial 并排 validate 回调；绝不自动
  enable/切换 DM。
- P1-7 fix 选号取消/无效三次在有可修候选时返回 3（旧返回 0 冒充
  成功）；collector summary 检出 typescript「已取消」明示。
- P2-1 显式空声明不回落全覆盖：账户五入口、allowed_hosts（与
  B-P1-1 同改）。
- P2-2 collector 已知键表补 exclusion_allowlist/
  required_cron_users/required_at_users，与 schema 机械 diff 一致。
- P2-3 prohibited purge 去排队期级联预检，执行期 apt 守卫逐包
  重模拟拦截，家族一遍收敛。
- P2-4 mintupdate 新鲜度取日志与 apt lists 两者最新；stale-only
  明示 MANUAL 不静默跳过。
- P2-5 Mint deb822 坏段回滚补 have_ubuntu_base 与
  mint_missing_upstream。
- P2-6 Cinnamon 检查在 MATE/Xfce 版 Mint 返回 PASS 不适用
  （旧 UNSUPPORTED 恒 exit 2 假失败）。
- P2-7 vsftpd 可写 anon 根未声明也修 chmod（不拉起服务），
  目录缺失未声明仍不创建。
- P2-8 dconf 后置 drop-in 坏键注释全覆盖：mintupdate 补
  level*-is-safe/visible=false 与刷新间隔任意值，Cinnamon 补
  lock-delay/idle-delay 任意值。
- P2-9 prohibited 扫描收半配置/未解包状态包（unpacked/half-*/
  triggers-*）判 FAIL，fix 排 purge 与 dpkg 恢复协调。

## B 面（分层/防锁死/Windows）

- P1-1 Linux 账户五入口：键在场（含空）以 scenario 为准，已注入
  未声明同样不回落 [linux.accounts] 预声明；仅完全无 scenario
  保留旧回落。authorized 并入 admins 同源判定。
- P1-2 required 名单已注入未声明时 EV 不再驱动 scan 判定与保护
  豁免（fix 面门控扩到 scan/保护面）；scan 未声明 WARN 文案同步。
- P1-3 scenario 名单 getter 查来源：baked/模板来源 [scenario]
  视同未声明（Linux 账户/required/prohibited/allowed_hosts/
  shares/reset_last_change 同意/浏览器基线，Windows win_a 统一
  入口 + any 判定只认 config/explicit/CLI）。
- P1-4 win_server_scenario_roles 改走 win_a_scenario_list 统一
  口径（scenario 覆盖 EV、空声明不回落、required_roles 正向
  义务、prohibited_roles 保留 EV 回落），EV-first 潜伏槽消除。
- P1-5 Windows 空声明不回落 EV/槽位：win_a 判键存在而非值非空，
  槽映射只在原键不存在时看槽键；win_c_allowed_list 同口径；
  rdp_requirement 纳入正向义务（已注入未声明/空声明不回落 EV，
  scan WARN、fix 只加固 NLA/安全层/Shadow 不写 fDeny 双键；
  完全无 scenario 保留 AK 默认禁用口径）。
- P1-6 可用管理员假阳性三修：sudoers host 否定按序末匹配胜；
  pam_deny 建模（auth/account required/requisite/default=die，
  sufficient/success=done/ok/end 与 success=N 跳转后的 deny
  不可达不否决，Mint common-auth 形态不误伤）；sudoers/drop-in
  属主非 root（真实根）或组/他人可写、基本语法坏（数据行无 =）
  时授权不计（沙箱只判 mode 位）。
- P1-7 autologin 只取最终生效值：LightDM conf.d 字典序合并+
  主文件覆盖+空值取消，GDM custom.conf 优先且 enable/user
  同文件判定，链接目标已知只认该 DM；autologin 账户
  expire/inactive 锁定与 PAM 静态拒绝不计可用。
- P2-1 faillock 三行参数合并（deny 取最小正数、unlock 取大、
  dir 不一致两目录都查）。
- P2-2 Windows CIS reg 查询区分值缺失与采集失败
  （`win_reg_query_classify`）：win_d 基线与 Server CIS 表失败行
  计 UNSUPPORTED 并汇总明示，不冒充未达标。
- P2-3 CIS scenario 门控整词匹配（`win_cis_alias_match`，
  fingerprint 不命中 print）+ 统一 scenario 名单入口（含 EV
  角色回落口径），win_d 与 Server 同改。
- P2-4 报告 difficulty 通过数只计 F_PASS，WARN 不计通过。
- P2-5 scan --json 输出目录不可写只警告跳过文本报告，JSON 照常
  输出、退出码按判定合成。
- P2-6 Windows 角色/功能事实 64KiB 堆缓冲+截断标记事实
  （截断降 UNSUPPORTED 不误判未安装）；采集成功零角色写空串
  事实与采集失败区分。
- P2-7 scan/fix 初扫无产出合成 F_UNSUPPORTED，不静默 PASS。

## collector

- .sh：复扫 900s、已知键表补三键、取消明示（见 A-P1-1/P2-2/
  P1-7）。重打包 vm-test-collector.tar.gz（数值见交付汇报）。

## 门禁

见交付汇报（gcc 0 警告、全量 selftest 全输出、ASan/UBSan、fuzz
四入口、win32 桩头、四 artifact manifest=最终提交）。包数值不写
正文防提交循环。

## 残余 MANUAL / 下午 Mint 测试人工兜底

- Win11/Server 无可运行产物、未真机验证；collector .ps1 未真机跑。
- sudoers 语法判定为基本形态（无 = 数据行），复杂语法错误仍可能
  漏判；pam_deny 只建模静态可达形态。
- Mint 测试前：scenario 关键服务（ssh/lightdm/apache2 按 ReadMe）
  声明齐全、authorized_users/admins 成对写全；先 scan 发回核对、
  打快照、再 --fix；确认屏高风险逐项看（摘 SUID 不批、重启/装
  gdm3 出现不批截图）；fix 后看复扫与 DM 存活人工确认。
