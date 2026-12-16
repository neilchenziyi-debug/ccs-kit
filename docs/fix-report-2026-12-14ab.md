# ccs-kit v3 deep24 修复报告（2026-12-14）

背景：deep23 在 Debian Training Round 2 真机 fix 自动 78/100、手动补齐 100/100，待修 4 点（services_deny 整项回滚、prohibited_software 家族 purge、updates 保活门误拦真 upgrade、弱密码 MANUAL 清单明示）；全新上下文审查（Mint / Win11 就绪面 + 真机 4 点同类面，对象 deep23 提交 `4537f1f`）另报 P0×2、P1×8。deep24 全修 4 点 + P0×2 + P1×8，新增回归组 tests/selftest_fix20261214ab_a.c（44 条 CHECK，source 组同 aa 口径）；collector（仓库外）同步更新并重打包 vm-test-collector.tar.gz。包数值见收尾汇报，不写正文避免提交循环。铁律不变：绝不重启/关机、绝不切 DM、grub/bootloader 只查不改、scenario 基线覆盖 baked 不取并集。

## 真机 4 点 + P0×2

- services_deny 拆项独立提交（真机点 1 + P0-2）：txn 新增 independent 动作语义（txn_queue_svc_independent / txn_queue_quarantine_independent / txn_mark_last_independent）——自身失败只计本项 partial（txn_commit 返回 5）、不中止队列、不回滚同批已成功动作，后续回滚亦不逆向已成功的独立动作（no_inverse 同口径）。services_deny 全部 stop/disable/mask 改独立排队，且排 .socket 动作前先查 unit 文件存在（bluetooth/ModemManager/squid 无 .socket 单元不再无条件排队失败整项回滚、把已停危险服务拉起）。同类全扫：custom CT_SVC、BSD rc_services、Windows dangerous_services/smbv1/server_service_hardening/service_baseline、多文件 quarantine（orphan_files/client_hygiene/autostart/prohibited loose/坏证书等）一并改独立提交；依赖序列（写配置+重启校验）不标独立。DM 服务独立排队仍被中央拦截拒绝（回归锁定）。
- prohibited 家族 purge（真机点 2 + P1-1）：新增家族包判定 ccs_pkg_family_related（子包 target-*、父包、同根家族成员，如 wireshark↔wireshark-common/-qt、avahi-daemon↔avahi-utils/ipp-usb、cups↔cups-daemon）；purge 级联 allowed 扩为同家族成员（批量 purge 同口径），无关额外删除与 required 声明的家族成员仍 strict 硬拦。prohibited 收集补家族子包（-common/-qt/-data/-gtk/-gui/-cli/-utils/-daemon/-client/-server/-core/-bin/-libs/-plugins/-modules/-tools/-runtime/-base 后缀，正则未覆盖也一并 purge，防只删元包残留）；远程表 x11vnc 扩为 x11vnc.*（覆盖 x11vnc-data）。dpkg rc 状态（deinstall ok config-files）单独收集：命中正则/prohibited_items/家族且非 required/allowed 豁免者 scan 报 FAIL 明示、fix 排队 purge 残留配置，不再 PASS 假收敛。散落文件 50 上限截断时明示 truncated WARN，不再静默截断。
- updates 保活与 DM/boot hold（真机点 3 + P0-1 + P1-2）：q_step 改返回排队结果；保活循环跳过 DM（只 MANUAL 明示 audit、不排 enable --now，与 required_services 同口径），排队失败或动作计数未 +1 绝不 txn_mark_last_finally，堵住 full-upgrade 被误标 finally 绕 apt 守卫、失败不回滚的铁律旁路。未装 required 服务只 MANUAL 明示、不计保活失败（装包面由 required_services 项负责）；static/indirect 单元改 start+validate，masked 先 unmask 再 enable；validate 改 service 本体 active 或 socket 模型下 socket active 且本体未 masked 任一活即成功（TR2 ssh 本体在跑、socket 未激活的假失败 crc=5 不再发生）。full-upgrade 模拟含已装 DM/boot 包普通升级（Inst 带旧版）时先 apt-mark hold 钉住（只查不改、不重启）、其余更新真执行，hold 清单 MANUAL 明示、人工 unhold 后升级，hold 失败 fail-closed 拦截整步；新装 DM/boot（Inst 无旧版）、Conf-only 待配置残留、删除 DM、连带删受保护包仍硬拦。
- 弱密码 MANUAL 清单明示（真机点 4 + P1-3）：passwd_policy / nopasswd_sudo 面逐人明示——声明的弱密码用户、空密码用户、命中 known_passwords 的已知弱密码用户、root 空密码各进 MANUAL 清单（sudo passwd 改密、改完从 weak_password_users 移除后复扫，fix 不自动重置）；scenario 未声明 weak_password_users 时入口 TIP WARN 提示对照 ReadMe 声明（哈希看不出口令长度）。默认配置模板 weak_password_users 注释补明此口径。Win11 基线对 weak_password_users 逐人 MANUAL 明示（net user 改密、域账户在 DC 上改），不再静默无效。collector 同步：声明了明示手动改密步、未声明提示核对 ReadMe。

## P1 其余

- P1-4 Mint Apache 保护不对称：Mint 上 apache2 为必需服务硬编码豁免禁用，scenario 漏声明 apache2 时 UFW 关键端口同口径补 80/443（unit 存在且 enabled/active 时），不被防火墙封死；collector 按 PLATFORM=mint 提示核对 required_services 是否含 lightdm/apache2（只提示不拒绝，并明示漏声明时 required 存活判定不覆盖 Apache）。
- P1-5 Mint 继承 Debian 专项 6 项恒 UNSUPPORTED：mint21 画像 disabled_checks 摘除 debian_release_identity/debian_security_sources/gdm3_security/debian_desktop_session_policy/debian_apparmor_enforce/debian_network_stack（分层口径，Mint 不是 Debian 12，安全源/AppArmor 面由 Mint 项判定），Mint scan 不再恒退出 2 混杂真实丢分面。
- P1-6 Win11 ps1 诊断缺口：20-windows-features 加 Get-WindowsOptionalFeature -Online 回落（SMB1/TelnetClient 等判定面）；新增 Appx 已装包（Get-AppxPackage -AllUsers）与预配包（Get-AppxProvisionedPackage -Online）只读清单；均为只读采集、不可用时明示。
- P1-7 Win11→Server 迁移边界：collector README 明示 Win11 画像与 Server 画像/档位/检查集不等价（Server 专属项、cp-server2022 三项可执行 vs cp-win11 audit-only、Server 专属 scenario 键在 Win11 无消费方），Win11 分数不推断 Server，Server 轮前以 ps1 包对照 Server CIS 表逐项人工核。
- P1-8 collector Mint 流程：scan/forensics 超时 300s 放宽到 900s（apt 模拟+全盘遍历慢盘 VM 不被 timeout 杀判包不完整）；快照补 18-mint-dm-apache（/etc/linuxmint/info + lightdm/apache2 服务状态，只读）。

## collector 重打包

collector .sh/.ps1/README 已按弱密码 MANUAL 提示、Mint lightdm/apache2 核对提示、900s 超时、Mint 快照、Win11 可选功能/Appx、Win11→Server 迁移边界更新，vm-test-collector.tar.gz 重新打包。collector 在仓库外，不入本提交；流程不变：快照→取证→scan 包发回确认→fix 两遍→Win11/Server 只跑 .ps1 只读收集。

## 门禁

gcc 全量干净构建 0 警告；全量 selftest 0 FAIL（全输出汇总核查，不用 grep 过滤下结论）；ASan、UBSan 单 sanitizer 自检；fuzz 四入口；win32 桩头语法检查 + object-compile。数值见收尾汇报，不写正文避免提交循环。打包与四 artifact 重建在最终提交上做，manifest source_commit 与最终提交 clean 哈希一致。

## 残余（MANUAL）

- DM/boot 包升级被 apt-mark hold 钉住：fix 后须人工确认并 apt-mark unhold 再升级，hold 清单在 fix 输出 MANUAL 明示；不处理则 DM/boot 包停在旧版（只查不改口径的代价）。
- 弱密码不自动改密（设计取舍）：声明/空/已知弱密码用户须人工 sudo passwd（Win11 net user）改强口令、移除声明后复扫，不处理分数原地踏步。
- 审查 P2 未在本轮修：Mint 21 vs 22 差异面（22 轮前须新开 mint22 层）、scenario 覆盖的保护性并集残留（Mint baked wireshark 豁免，collector 已提示核对）、Win11 其余 scenario 键静默无效面（required_roles 等 Server 专属键）、ps1 只读性小项、cp-win11 artifact 可用性口径（已诚实标注，勿误用）。
- collector .ps1 未真机运行（无 Windows 环境，静态核对+BOM 在场）；P1-6 可选功能/Appx 新采集面为静态核对，Win11 包回来后抽查单项文件大小与 ERROR 行，exit 0 也别只看退出码。
- Mint / Win11 真机未测：判定与 fix 收敛为代码级+夹具验证，Mint 测后对照定位，Win11 结论向 Server 2022 迁移有明确边界（见 P1-7）。
- Windows 无可运行产物：cp-win11/cp-server2022 .com 为 POSIX-only APE，manifest 标注 windows_runnable_on_windows=false；原生构建路线归用户决定，本地 MinGW 不重开。dist 四 artifact 未切 prod（仍含 selftest），切换待用户确认。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
