# ccs-kit v3 deep23 紧急修复报告（2026-12-13）

真机实测 P0：Debian Training Round 2（LightDM + sshd，scenario 声明 `required_services = sshd,lightdm`）fix 时，baked cp-debian 画像预声明 `required_services = ssh postfix gdm3` 与 scenario 取并集，required_services 判定 postfix/gdm3 未安装，fix 安装 gdm3 切换 display manager 并重启登录界面，登录循环锁死。用户明确要求：以后绝不重启。

deep23 两条防线全修：scenario 声明覆盖 baked 预声明（同类全扫），fix 全程禁止重启/禁止切换 DM（txn 中央拦截）。用户补充参考新版源码 src_2.zip（只读解压参考、未覆盖当前树）的分层机制与按配置修复机制：配置声明什么修什么、分组 CP 专用优化、grub 类只查不改、绝不重启/关机。当前树已有 template < ambient < baked < explicit config 分层、fix_tier 与 CP 分组画像；deep23 把 live scenario 定为基线清单最高层，并把 grub/bootloader 锁为 audit-only。新增回归组 tests/selftest_fix20261213aa_a.c（source 组同 z_a 口径）；collector（仓库外）同步提示并重打包。包数值见收尾汇报，不写正文避免提交循环。

## 防线一：scenario 覆盖，不取并集

判定原则：清单是「当轮完整基线/正向义务」（缺失要装、要建、要拉起，基线外要删/摘）时，scenario 一声明就整单覆盖 baked/profile EV/config 预声明，未声明才回落。保护性豁免并集（operator/SUDO_USER、媒体豁免前缀等）保留——那类并集只多保护、不会触发安装/删除。

- required_services / required_software（checks_m2 required_list_fallback）：scenario 非空即只用 scenario，EV 预声明不再叠入。TR2 原样复现回归：scenario sshd,lightdm + EV ssh postfix gdm3，结果恰为 ssh+lightdm，postfix/gdm3 不出现；required_software 同口径（chromium 预声明不再叠入）。
- 账户类（checks.c ccs_scenario_*）：authorized_users/admins/required_group_members/required_groups/weak_password_users 均为 scenario 声明覆盖 config expected_*/force_password_reset_users，未声明回落；authorized 内部仍并入 scenario admins（同源声明，管理员必为授权用户）。旧并集会把上一轮名单叠进本轮：多保护未授权用户、多授 sudo、多重置密码。
- samba required_shares/allowed_shares、hosts allowed_hosts：scenario 声明覆盖 EV，未声明回落。
- default_browser：scenario 已声明 required_software/expected_default_browser 时不再回落 baked 浏览器基线。
- Windows 同病（EV 优先于 scenario）：win_a_scenario_list 与 checks_server scenario_list_s 改为 scenario 声明覆盖 EV，未声明回落 EV。旧口径 baked EV 值直接盖掉现场 scenario。
- 直读 EV 绕过覆盖口径的同类：unit_is_critical 不再直读 EV required_services（ccs_required_services_list 已含覆盖口径）；prohibited_software 的 EV allowed_packages 豁免不再豁免 scenario prohibited_items 明示禁止的包；schema 矛盾警告中已被 scenario 覆盖的 EV required 不再参与矛盾判定（避免误报）。
- 旧并集/EV 优先断言同步更新：selftest_fix20261212o_e（required/firewall/deny-strict）、selftest_fix20261212q_a（账户并集）、selftest_m4_win_a、selftest_m5_win_b、selftest_win11_c。

## 防线二：绝不重启、绝不切 DM

拦截层放在 txn 队列（所有 check 的 RUN/SVC/PKG 动作必经此处），不靠各 check 自觉：

- queue_steps 拒绝入队：reboot/shutdown/poweroff/halt/kexec、init/telinit 0|6、systemctl reboot/poweroff/halt/kexec/isolate/set-default/挂起类、systemctl 对 DM/display-manager/graphical|multi-user|rescue|emergency target 的变更类 verb、service <DM>、apt/dpkg/yum/dnf/zypper/pacman/pkg 的 DM 包 install/purge/remove（含离线 .deb 直传形态，模拟 -s 放行）、debconf-set-selections、update-alternatives 改 display-manager/x-session-manager、ln/rm/mv/cp 改 display-manager.service/default-display-manager。sudo/env/busybox 包装前缀剥离后判定，逆操作同查。
- txn_queue_pkg_install 含 DM 包整批拒绝；txn_queue_svc 对 DM/display-manager 的变更类 op（start/stop/enable/disable/mask/unmask/reload/kill）拒绝，查询类放行。
- 直装入口同步：exec_pkg_install（txn_pkg_install_now 路径）剔除 DM 包并计失败明示，同批其余包照常；ccs_queue_pkg_install_guarded 排队期剔除 DM 包。
- apt 执行期模拟守卫：模拟输出出现 DM 包 Inst 行（新装或升级）即硬拦整步——新装 DM 经 debconf 切默认 DM 并重启登录界面（本次实测），升级 DM 维护脚本亦可重启 DM 踢掉会话。拦截原因文案与连带删除区分，skip_reason 明示须人工处理。
- required_services 的 DM 项 audit-only：scan 仍 FAIL 明示「display manager 不自动安装（防切 DM 锁死），请人工确认 ReadMe 的 DM 要求」，fix 不装 DM、不 enable/start/unmask DM。已装且运行的 DM 照常 PASS 验证存活。
- DM 包判定表：gdm/gdm3/lightdm/sddm/xdm/lxdm/slim/entrance/mdm/kdm/wdm/nodm/greetd/ly/lemurs/display-manager + 桌面元包（ubuntu-desktop 类、task-*-desktop、gnome-core/gnome/kde-*-desktop 等，会连带拉入 DM）。
- collector 确认屏同步：fix 前明示「绝不重启/关机、绝不安装/切换 display manager、grub 只查不改；确认清单若出现 gdm3/lightdm/sddm/grub 包安装、update-grub 或重启类动作，一律选否并截图发回」。
- CP 分组画像不再把 DM 预声明为必需服务：cp-debian required_services 只保留 ssh/postfix，cp-mint 只保留 apache2（profile 与 baked 同步）；chromium 等分组优化仍是低层声明，scenario 声明覆盖。collector fix 门新增 required_services 必填，未声明不回落画像预声明盲修；required_software/expected_default_browser 未声明时提醒补 ReadMe 要求。

## 防线三：grub/bootloader 只查不改

- grub 检查 audit-only：scan 仍报告危险/缺失启动参数并明示 MANUAL，fix 恒跳过、零排队；enable_fix_grub/enable_grub_add_params 只保留兼容解析，不再授权自动改 /etc/default/grub 或运行 update-grub。fix_tier_defaults 将 grub/bootloader_password 设为 base=0 且高档不重开，cp-debian/cp-mint profile 与 baked 再加 audit-only override 双锁。
- txn 中央拦截引导面写动作：FS 写/追加/注释/插入/token/隔离不得触碰 etc/default/grub、etc/grub.d、boot/grub、boot/grub2、boot/efi 组件路径；argv 拒绝 update-grub、grub-mkconfig、grub-install、grub-reboot、grub-set-default、grub-editenv、efibootmgr、bootctl/bcdedit 变更，以及 chmod/chown/rm/mv/ln/install/touch/dd/sed/tee 等触碰引导路径的动作。只读备份 cp 源文件放行，普通 grub-notes.txt 不误伤。
- permissions 的 grub.cfg 0600 只查不改：scan FAIL 明示 audit-only/MANUAL，fix 跳过 grub.cfg 的 chmod/chown 且不拖累其余权限修复，skip_reason 明示人工处理。
- apt/包入口同步：grub*/shim*/systemd-boot/efibootmgr 等引导包不得自动安装/升级/删除；apt 模拟出现 DM/引导包 Inst 或删除行即硬拦整步，人工处理。custom cmd_empty 即使双门确认，也拒绝重启/关机/切 DM/grub 改动类 shell，只读查询放行。

## 收尾残余逐项处理（1-6）

1. 正向义务回落：scenario 已注入但 required_services/required_software 未声明时，baked 预声明只作 scan/保护参考，fix 返回 audit-only、零排队，不驱动非 DM 服务安装/启用/启动与 chromium 安装；default_browser 在 scenario 已注入而浏览器键未声明时不再回落 baked 浏览器。无 scenario 时保留 CP 分组优化口径。Windows 正向键（required_*/expected_default_browser/authorized/admins）同口径不回落 baked EV。保护性清单（required 保护集、allowed/prohibited）仍保留回落，只多保护。
2. Windows/Server EV-first 潜伏槽：windows/checks.c scenario_slot_list/value 与 win_c_allowed_list 改为 scenario 优先、未声明回落 EV（win_a/server 此前已改）。
3. apt/dpkg 闭包旁路：apt 模拟 Conf 行与 Inst 同拦 DM/引导包；local_deb_dir 离线装包先以同源选项模拟闭包，Inst/Conf/Remv/Purg 含 DM/引导包或模拟失败整批拒绝；dpkg --configure -a 前预检待配置集，含 DM/引导包或无法判定拒绝自动配置（MANUAL），排队步 dpkg --configure -a 一律拒绝。
4. systemctl/wrapper 变体：reboot/poweroff/halt/kexec/suspend 等 danger unit 与 graphical/multi-user/rescue/emergency/default target 变更同锁；systemctl 带值选项（--host foo/-H foo/--root=/x/-p 等）正确跳值判 verb，--global enable gdm3 不绕过；loginctl/machinectl 电源/终止会话类动词拒绝；env -S 与 sh/python/powershell/cmd 解释器承载载荷含重启/切 DM/grub 命令词拒绝；systemd-run 承载递归判定。
5. DM 选择面 FS 路径：default-display-manager、display-manager.service、systemd 单元目录下 default.target/graphical.target 的 FS 写/隔离/文件变更命令（chmod/ln/cp 覆盖等）一律拒绝；普通 /tmp/default.target 不误伤，只读 scan 放行。
6. fix_tier 重开面：grub/bootloader_password 在 fix_tier 求值层硬锁 audit-only，显式 override=base/full 或 defaults 高档 fix_enabled=1 均不得重开。

仍为 MANUAL：DM/引导包的安装、升级、删除、配置（Conf/待配置集）；grub 参数与权限；apt 闭包含 DM/引导包时整步拦截后的人工拆分；解释器编码载荷（PowerShell -EncodedCommand）无法静态判定，生产只发策略脚本、custom 双门仍拒明文危险词。

## 门禁

gcc 全量干净构建 0 警告；全量 selftest 0 FAIL（全输出汇总核查）；ASan、UBSan 单 sanitizer 自检；fuzz 四入口；win32 桩头语法检查。打包与四 artifact 重建在最终提交上做，manifest source_commit = 最终提交。

## 残余（MANUAL）

- DM 缺失/未启用/未运行只 audit 不自动修：ReadMe 要求某 DM 而机器上没有或没启用时，须人工按 ReadMe 处理并打快照，工具不会代装代启（防锁死优先于该项得分）。
- apt 升级若含 DM/引导包升级，整步 full-upgrade 被守卫拦截（其余安全更新同批被拦，skip_reason 明示）；须人工确认后单独处理 DM/grub 升级或排除后重跑。grub 启动参数、grub.cfg 权限、引导器口令均为 MANUAL，工具只报告不自动改。
- 保护性并集保留：operator_user 与 SUDO_USER 双保护、媒体豁免前缀、prohibited 通用模式与 scenario prohibited_items 叠加——只多保护/多禁止，不触发安装与切换。
- 三平台真机复测待用户恢复快照后重跑 TR2 验证；Windows 无可运行产物、dist 未切 prod、cosmocc 哈希自测值等既有残余不变。
