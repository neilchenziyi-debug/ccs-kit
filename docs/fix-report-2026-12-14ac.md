# ccs-kit v3 deep25 修复报告（2026-12-14）

背景：全新上下文双审查（对象 deep24 提交 `1eb0d19`）：A 面 Mint 无 P0、P1×3、P2×10；B 面 Win11/Server 无新 P0、P1×9、P2×9。deep25 全部发现修复、同类全扫，新增回归组 tests/selftest_fix20261214ac_a.c；collector（仓库外）同步更新并重打包 vm-test-collector.tar.gz。包数值见收尾汇报，不写正文避免提交循环。铁律不变：绝不重启/关机、绝不切 DM、grub/bootloader 只查不改、scenario 基线覆盖 baked 不取并集、分层按配置修复、Server 域面保守。

## A 面 Mint（P1×3 + P2×10）

- A-P1-1 apt 守卫孤儿：txn 新增中央预检 txn_step_forbidden（重启/关机/切 DM/grub/DM-boot 包）；ccs_queue_apt_step 改返回 int——排守卫前先预检，被拒明示 skip reason 且绝不留孤儿守卫，守卫排队失败不裸排 apt 步，apt 步排队失败用新增 txn_drop_last_callback 回收守卫。prohibited_software queued 只在排队成功时计数，防假成功。
- A-P1-2 updates DM/boot hold：hold 前先 apt-mark showhold 区分既有 hold 与本轮新钉（既有 hold 绝不 unhold）；hold 后重模拟并以新输出判定删除集与 DM/boot 面，重模拟失败或仍含 DM/boot 安装/升级则硬拦；判定 bad 时只回滚本轮新钉并明示清单；hold 清单经累积型 skip reason 明示（4096 B、去重、溢出明示）。
- A-P1-3 LightDM 不收敛：主段选择优先 Seat:seat0，其次 Seat:*、SeatDefaults；greeter-hide-users 坏而 manual 未开时独立修 manual（含主文件原地改同口径），later drop-in 坏键补 greeter-show-manual-login=false 注释模式，修后复扫收敛。
- A-P2-1/10 scenario 口径：空声明=显式空基线，不回落 EV/baked（required_services/software scan 空声明 PASS 明示）；any_declared 计空声明为已注入；baked 来源不再计可信 scenario（declared_trusted/any_declared/operator_user）；txn_mark_last_independent/finally 带 expected_count 校验，计数不符不误标；deny_services_list 全路径 canonical 去重（telnet 与 telnet.socket 不合并）；loose 散落文件 50 上限只对确认命中计 truncated 并去重；LightDM present 须配置/drop-in/unit/可执行体任一证据，残留空目录不算已装。
- A-P2-2 updates 保活：scenario 已注入但未声明 required_services 时只 MANUAL 明示、不排 enable/validate。
- A-P2-3 Apache 破豁免：scenario 明示 prohibited 且未声明 required 时，deny 豁免、firewall 80/443+Listen、svc_config apache_harden、pkg_protected_hard 同步让位（只放 apache2；两者都声明时 required 保护优先）。
- A-P2-4 cp_purge 伴随单元扩到 .socket/.timer/.path，存在性门同 deep24 socket 口径，全部独立提交。
- A-P2-5 家族父包方向收窄：父包只认策展根（avahi/cups/wireshark/squid/transmission/tigervnc/openvpn/rsync/bluez），gnome-games→gnome、steam-installer→steam 不再放行；子包与已知根兄弟保留。
- A-P2-6 prohibited 豁免统一：抽 prohib_pkg_exempt，已装与 rc 残留共用 keep/required 家族/EV allowed_packages/scenario 破 EV 豁免/xrdp 端口口径。
- A-P2-7 画像识别：mint21 detect 补 os_release.id=linuxmint；LMDE 判定（无 UBUNTU_CODENAME 且代号不在 Ubuntu 映射表）下 sources policy scan 降级 WARN、fix 不补 Ubuntu 源。
- A-P2-8 Xfce 锁屏：探测 Xfce 桌面证据，screenlock 取声明∩已装，scan WARN 明示未覆盖，fix MANUAL 明示、只剩 Xfce 时返回 2 不写错桌面键。
- A-P2-9 collector .sh/README：超时口径同步（快照 60s、scan 900s、forensics/guesser 单项 300s），18-mint-dm-apache 逐单元查询恒 exit 0 不计噪声，README 补 Mint 提示与 Apache 破豁免写法。

## B 面 Win11/Server 与 collector .ps1（P1×9 + P2×9）

- B-P1-1 collector baseline diff：新增 00-baseline-diff，只读解析同目录 scenario（逗号切分保留空格名），输出声明、SpecialAccounts UserList 隐藏账户、基线外启用本地账户（含 $ 结尾标记）、基线外 Administrators 成员含 ObjectClass 与嵌套组标记、必需服务状态、禁止项命中。
- B-P1-2 collector 持久化补采：Policies Explorer Run、RunServices/Once、SpecialAccounts UserList、Session Manager/AppCertDlls、LSA、NetSh helper、Active Setup StubPath、Print Monitors Driver、HKCU CLSID 服务器（限量）、PowerShell 四 profile 只记存在/大小/时间、ProgramData\ssh 只列名与 sshd_config 存在性、各用户 authorized_keys 只记存在/大小不读内容、SYSVOL scripts 清单限量；计划任务补 Actions WorkingDirectory、Triggers、Settings.Hidden。
- B-P1-3 collector 取证：新增 39-eventlog-forensics（Security 4720/4732/4756/1102/4625、System 7045/104、TaskScheduler Operational 4698，各最近 50 条，只采时间/ID/Provider/截断消息）与 40-suspicious-files（Users+ProgramData 可疑扩展名限量，只列路径/大小/时间）。
- B-P1-4 collector 拆项超时：Capture 支持单项超时；GPO/gpresult、Windows features/Appx、CIS 注册表树拆项并放宽 300s，超时文案明示缓冲型命令部分输出可能为空。
- B-P1-5 嵌套组摘除：管理员成员输出带 ObjectClass/SID，纯函数判定组/用户/未知；scan 基线外嵌套组只 WARN/MANUAL、用户 FAIL、未知 WARN；fix 永不摘组类/未知类，只摘用户类，防清空逻辑保留。
- B-P1-6 C 侧持久化盲区：非系统落点普通 exe/script 至少弱信号；计划任务解析 State，Disabled 降 WARN 且 fix 不自动删，\Microsoft\ 前缀不再无条件信任；RUN_KEYS 扩 WOW RunOnce、Policies Explorer Run、RunServices/Once；scan 新增 Winlogon Shell/Userinit 坏值、SpecialAccounts 隐藏账户、Active Setup、BootExecute、AppCertDlls、Print Monitors、HKCU CLSID 服务器判定，fix 对 Shell/Userinit 在 destructive 门开时重置标准值，其余 MANUAL。
- B-P1-7 Startup desktop.ini：纯函数排除 basename desktop.ini（大小写不敏感），collect 统一过滤，scan/fix 同口径。
- B-P1-8 scenario 键消费统一：Windows scenario 列表委托统一入口后逗号切分（保留含空格名称如 John Smith、DOMAIN\Domain Admins），空声明计已注入、正向义务键不回落 EV；schema split_list 含逗号只按逗号切分，exclusion_allowlist 登记；allowed_shares/allowed_hosts/allowed_paths/exclusion_allowlist scenario 并入对应 allowlist，无消费方 WARN 清单同步移除。
- B-P1-9 Server/DC 保守：net accounts /minpwage:1 加 DC 守卫（DC 或身份未知只 MANUAL，文案指 Default Domain Policy/GPO）；CIS 本地 Policies 写明示可能被 GPO 覆盖、须 gpupdate 后复扫；cp_destructive=true 醒目 WARN 明示旁路 baked destructive=false（保留 CP 轮放行语义，取舍见残余）；Server 画像判定改读已选画像名，不再借 EV 存在性。
- B-P2-1 BitLocker 脱敏：只选 MountPoint/VolumeStatus/ProtectionStatus/EncryptionPercentage/KeyProtectorTypes，恢复密码类敏感面不入包。
- B-P2-2/3/4/5 collector summary：补脚本版本、脚本 SHA256、PSVersion、OS Caption/Build、按 OS 区分 Win11/Server 模式文案、scenario/ReadMe 入包结果清单与敏感提醒；README 改名只认标题含 vm-test-collector 的自带 README；HasError 收窄为脚本自产 COLLECT-ERROR: 前缀；防火墙优先导出启用+入站 allow 子集并先报未截断总数，Reg-Tree 先列一级子键分段计数。
- B-P2-6 共享 ACL：纯函数判 Everyone/Authenticated Users/BUILTIN\Users 的 Full/Change，allowed/required 共享也判 ACL；默认管理共享 WARN 补 AutoShareWks/AutoShareServer=0 MANUAL 路径，fix 不自动删 C$/ADMIN$。
- B-P2-7 fix 假成功：guest_admin/account_baseline queued 才返回 0，无动作/MANUAL 剩余返回 2 并设 skip reason；Server CIS 部分 MANUAL 且已排队时 partial 明示。
- B-P2-8 Windows Update scan 只读：新增 [windows.update] deep_scan 门，缺省关——只读注册表最后扫描/重启标记，未核查 WARN 明示，不跑 Microsoft.Update COM、不跑 winget；deep_scan 开才跑原 COM/winget 面。
- B-P2-9 媒体枚举：根扩到各用户 profile 根/AppData、ProgramData、其他盘根+Users，脚本侧限量，collect 去重防重复 findings。

## collector 重打包

collector .ps1/.sh/README 已按上述更新，vm-test-collector.tar.gz 重新打包。collector 在仓库外，不入本提交；流程不变：快照→取证→scan 包发回确认→fix 两遍→Win11/Server 只跑 .ps1 只读收集。

## 门禁

gcc 全量干净构建 0 警告；全量 selftest 0 FAIL（全输出汇总核查，不用 grep 过滤下结论）；ASan、UBSan 单 sanitizer 自检；fuzz 四入口；win32 桩头语法检查。数值见收尾汇报，不写正文避免提交循环。打包与四 artifact 重建在最终提交上做，manifest source_commit 与最终提交 clean 哈希一致。

## 残余（MANUAL）

- Windows 无可运行产物：cp-win11/cp-server2022 .com 为 POSIX-only APE，Win11 代 Server 只能验诊断面、验不了 fix 收敛，不能以 Win11 包推断 Server 分数；原生构建路线归用户决定，本地 MinGW 不重开。
- collector .ps1 未在 PowerShell 实跑验证语法（本机无 pwsh，静态核对+BOM 在场）；Win11 包回来后抽查单项文件大小与 COLLECT-ERROR 行，exit 0 也别只看退出码。
- Xfce 锁屏只 WARN/MANUAL 未自动修；Program Files/Windows 落点未知 exe 的签名判定未做（保留干净判定）；LMDE 只降级判定不补源。
- cp_destructive 出厂保留预开（CP 轮放行语义），只在 scan 醒目 WARN 明示旁路 baked destructive=false；是否改出厂为关归用户决定。
- Mint / Win11 / Server 真机未完全验证：判定与 fix 收敛为代码级+夹具验证，Mint 测后对照丢分项，Server 轮前以 ps1 包对照 Server CIS 表逐项人工核。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
