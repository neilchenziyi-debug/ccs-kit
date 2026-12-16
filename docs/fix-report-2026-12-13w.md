# ccs-kit v3 deep19 修复报告（2026-12-13）

审查重点两面：A apt/升级守卫与服务保活终扫（P0×2、P1×14、P2×7），B Windows Server audit-only 诊断完整性 + collector 下午流程（P1×10、P2×14，无 P0）。两面全部修复，新增回归组 tests/selftest_fix20261213w_a.c（106 pass）、tests/selftest_fix20261213w_b.c（81 pass）；collector 单独更新（仓库外，不入提交）。原则不变：能安全自动修的补 fix（幂等、备份硬门、防误伤、防锁死），场景依赖面 scenario 门控，手动项不硬编码，Server 无真机下不确定伤 AD/DC 的维持 audit-only/MANUAL，但诊断必须给现值/目标/手动路径。

## 审查 A：apt/升级守卫与服务保活

- P0-1 full-upgrade 执行期守卫：新增 txn 执行期回调动作，full-upgrade 模拟排在 apt-get update 之后用新 lists 重跑，命中受保护包拦截升级但不回滚已完成的 update；purge/install 守卫同机制消除排队-执行时点漂移（P1-12）。
- P0-2 保活 finally 语义：required 服务 ENABLE/START/UNMASK 标 keepalive——前序 apt 步失败回滚后仍执行、回滚永不逆向停/禁用/重 mask 刚救活的服务、单服务失败只计本项失败不拖累同批；updates 的 enable --now + is-active validate 改 finally 收尾步，validate 同时查本体 masked（socket active 不再掩盖本体 masked）。
- P1-1/P1-2 装包守卫唯一入口 ccs_queue_pkg_install_guarded：linux 侧全部装包改走此入口——执行期逐包模拟级联删除（连带删受保护包的包单独剔除上报）、已装包默认不排队 install（防顺带升级+重启服务开无保活通道，force 仅重装修复类）、合并装包失败逐包重试，坏包不拖累同批。
- P1-3 离线源不落盘残留：离线 install 改临时源（-o Dir::Etc::sourcelist= 口径）不留 trusted=yes file 源，argv 补 `--` 分隔，包名合法性校验防 scenario token 注入 apt 选项；死豁免名修正。
- P1-4 scenario required_services=postfix 不再当「对外邮件」：external 只认显式键（external_mail 等），保活声明与 loopback/mynetworks 加固并存（正式轮口径）；旧 v_b 断言同步更新并补显式 external_mail=true 对照。
- P1-5 snapshot 源按 URI 解析替换（剥时间戳段、去 check-valid-until、不改注释/仿冒域名）；同文件 FS_SET + FS_WRITE 合并单写，Debian 源与 Apache security.conf 不再互相覆盖。
- P1-6 dpkg 中断恢复：fix 首个 apt 步前检测 dpkg --audit 非空先 dpkg --configure -a（force-confold、长超时、进程内一次）；SIGHUP 与 SIGTERM 同收口（杀子进程组+回滚），终端关闭不留孤儿 apt。
- P1-7 apt.conf.d 危险开关可修：AllowUnauthenticated/AllowInsecureRepositories/Verify-Peer false 等 fix 注释改写（整文件写防覆盖），updates 不再在校验关闭状态下升级；has_security 缺失补齐、trusted.gpg.d 非包密钥处置同口径。
- P1-8/P2-4 豁免口径统一：prohibited/legacy purge 与 bluetooth 统一认 scenario required_software ∪ required_services（精确匹配为主、前缀只对已知家族），取证授权声明不再被 purge；legacy purge 全部 CONTINUE 逐包容错。
- P1-9 mask 残留复活：installed 判定排除指向 /dev/null 的 mask 链接（同时查 dpkg 包状态），required 复活先装包再 unmask，purge+mask 后下一轮声明 required 能真正装回。
- P1-10 自动升级面：unattended-upgrades 查 Automatic-Reboot/Remove-Unused-Dependencies/Allowed-Origins，cp 画像收敛为 false；mintupdate 非 security-only 自动升级降 WARN。比赛期间定时器不再占锁/重启服务/autoremove/自动重启。
- P1-11 UFW 顺序与覆盖：firewall/firewall_rules 统一 allow→default→enable，allow 步失败不改默认；端口映射补 squid/openvpn/rsync/cups/dhcp/slapd/snmpd/tftp/rpcbind/postfix 465 并读 Apache Listen/Postfix master.cf 实际端口；既有 DENY/REJECT 在 ALLOW 前判未生效并处置（删或 insert 1）。
- P1-12 purge 守卫 allowed 名单不再放行受保护包：allowed 命中仍过 protected 检查，required/关键包永不放行。
- P1-13 源注释后补替代源：have_* 只统计不会被本轮注释的行/段，Mint 错代号、Debian 多 suite 段注释后按终态重算补官方源，本轮收敛不靠重跑。
- P1-14 保护包清单补桌面/会话/系统基础包与元包模式（gnome-shell、mint-meta-*、task-*-desktop、xserver-xorg、accountsservice、polkitd、udisks2、libpam-systemd 等），full-upgrade 连带删桌面不再放行。
- P2：lists 新鲜度只看 Packages/InRelease 类文件且拒未来 mtime、update 成功才置 once、apt_sources 提前到首个装包项前；apt 预算与整轮 deadline 落到步级（超时取 min，deadline 过 apt 步不启动），预算键注册 schema；apt-daily 改查 .timer；services_strict 模板 allowlist 与内置默认表同步（并集口径）；模拟/scan 侧 apt 给锁等待与更长超时、apt clean 默认关可配置、fail2ban jail port 读 sshd 实际端口且 validate 前查二进制；required 状态未知仍尝试 enable/start、socket 放行只对已知 socket 模型服务。

## 审查 B：Server 诊断 + collector 下午流程

- P1-1 CIS 通用行 finding 带键路径\值名、现值、目标值与类型，MANUAL 行带 GPO 路径/理由，不再只有标签。
- P1-2 域策略补锁定持续时间/观察窗口/最小密码期限三行判定（采而未判关闭）；每条 FAIL 附 GPMC 具体路径与建议值，MAXAGE 收紧附全员密码到期警告。
- P1-3 特权组扩到 Account/Server/Print Operators、DnsAdmins（特别标）、Group Policy Creator Owners、域内置 Administrators；FAIL 带手动移除命令与嵌套组/服务账户确认提示，直接成员与递归叶子同时输出。
- P1-4 Credential Guard 口径统一：CIS 18.9.5.5 成员机启用（LsaCfgFlags∈{1,2}）/ 18.9.5.6 DC 禁用（=0），vbs_credguard 加角色门控，对照表 scope 与代码三处对齐，不再必有一项 FAIL。
- P1-5 防火墙 fix 启用 profile+默认 Block 前清点必需入站 allow 规则（AD/DNS/DHCP/RDP 等场景面 + scenario required），缺失降 MANUAL 并列将断的面，DC 默认 MANUAL。
- P1-6 collector .ps1 补 NTDS Parameters（LDAP 签名/通道绑定）、hosts、进程+已建立连接、GPO 报告导出（XML 入包）、DHCP audit/DNS scavenging/区域传输。
- P1-7 两脚本单项超时 + 中断部分打包：单项超时记录继续，Ctrl-C/关窗 trap 打包已采部分并明示未完成项，采集阶段限量。
- P1-8 collector .sh scenario/产物默认只认脚本同目录，回落命中 fix 须额外确认词且确认屏红字标注，防串台授权名单。
- P1-9 .sh fix 门三查：authorized+admins 成对（或显式声明无账户面）、行内注释检测列行号拒绝、未知键警告；已知键表补 prohibited_roles/required_shares/rdp_requirement。
- P1-10 下午流程文档与脚本对齐：Server 只 ps1 不试跑 .com、两遍 fix 重跑方式写明、scan 包先发等确认再 fix 的时序一步一确认。
- P2：域用户补采 PasswordNeverExpires/AdminCount/LastLogon/SPN 且文案改 MANUAL+手动命令；DNS 动态更新逐区域判定、DHCP 自授权 FQDN 精确匹配（SRV1 不误认 SRV10）；禁用软件补 HKCU 卸载键与版本/路径/卸载串；共享 finding 带路径+ACL 摘要、过宽主体补 Authenticated Users/Domain Users 且 Change 级也报；防火墙出站非默认 allow 列 WARN、高危内置组查 RemoteAddress 范围；LDAP/Netlogon 缺失降 WARN 并注默认有效值、显式弱值才 FAIL；CIS 对照表状态改真五态（自动修/条件自动修/audit-only/MANUAL/不适用）可筛手动清单；用户权限 SID 附 well-known 名字映射；collector .sh 快照补 passwd 全量（不含 shadow）、ss -tulnp、cron/timers、进程清单，产物 sha256 与期望值比对、版本不符警告，.ps1 本地化组名兜底、媒体扩展名补全、SecureBoot/TPM/w32tm 采集；预备单改当天口径、取证答案标注仅对照勿照抄；role_baseline FAIL 附安装/卸载手动指引与 AD DS 降级警告、不存在服务合并汇总、SNMP 补权限/管理器、转录 FAIL 附 OutputDirectory 建议。

## 收尾冲突裁决（deep19 收尾员）

- audit-only fix 语义定版（B P2-19 落地后的冲突）：fix 不使用 txn（NULL 安全），返回值只由复扫决定——无 FAIL/MANUAL 返回 0，有 FAIL/MANUAL 返回 2 并 set skip reason；F_UNSUPPORTED（事实缺失/本项不适用）也返回 2，否则主流程 fr=0+0 动作+复扫 UNSUPPORTED 会计「失败」而非「跳过」。role_baseline/sysvol_guard/prohibited_apps/dns_dhcp 四项共用 audit_only_fix_rc 同口径；旧 test_role_baseline 两条 fix(NULL)==2 断言一条保留（UNSUPPORTED 态）、一条改 0（PASS 态）并补 FAIL 态 ==2 断言；其余三项无旧 fix 断言，全扫确认。
- A 工人 ccs_apt_conf_danger_present 改非 static 后与直含 checks_v1.c 的旧测试重复定义、链接失败：按该测试既有模式加改名宏修复。
- A 工人模板 allowlist 扩长使 DEFAULT_CONFIG 超 4095 字节（-Woverlength-strings）：按 DEFAULT_CONFIG2..5 既有模式拆 DEFAULT_CONFIG1B，输出顺序不变。

## 门禁（本机 x86_64，umask 022 串行，收尾员独立复跑，全输出落盘核对）

- make gcc：0 警告。
- 全量 selftest：0 FAIL（PASS 行 25,539，SKIP 15，SKIP-GROUP 0；w_a 组 106 pass，w_b 组 81 pass）。
- ASan selftest：0 FAIL（PASS 行 25,538，SKIP 16，w_a 106 / w_b 81），无 sanitizer 内存报错（一条 printf interceptor `%′` 格式警告源于测试夹具，非内存错误）；UBSan selftest：0 FAIL（PASS 行 25,526，SKIP 15，w_a 106 / w_b 81），无 runtime error。
- fuzz-run：4 入口（config/regex/detect/diff_json）语料 39/36/24/20 + 各 500 轮变异，0 新崩溃、0 超时，全 PASS。
- win32-syntax-check：object-compile 44/44、gated 144/144 PASS（桩头语法检查，非 MinGW 构建、非 Windows 运行验证）。
- 四 artifact（debian/mint/win11/server2022）在最终提交上重建，manifest source_commit 与最终提交一致、artifact_sha256 与 .com 匹配、source_dirty=clean（数值见收尾汇报，不写正文避免提交循环）。

## 残余

- 三平台真机未复测：Debian/Mint/Server 判定与 fix 收敛为代码级+夹具验证，下午测试回包后对照定位；collector .ps1 未真机运行（静态核对+BOM），.sh 现场流程待回包确认。
- Windows 无可运行产物：cp-win11/cp-server2022 .com 为 POSIX-only APE，manifest 标注 windows_runnable_on_windows: false；原生构建路线（MinGW+真机 / 排除出范围）归用户决定，本地 MinGW 不重开。dist 四 artifact 未切 prod（仍含 selftest），切换待用户确认。
- 执行期守卫与 finally 保活为新 txn 机制：dry-run 清单、回滚快照与守卫拦截的组合路径经夹具覆盖，真机 apt 锁/超时/半配置状态下的实际收口待回包验证；dpkg --configure -a 恢复在沙箱根下不碰宿主。
- deadline 默认关：core.round_deadline_secs 默认 0，不设则长 apt 步仍可能拖长整轮；现场若设值，超限项跳过上报、保活补轮不受限。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
