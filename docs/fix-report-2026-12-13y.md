# ccs-kit v3 deep21 修复报告（2026-12-13）

审查对象 deep20 提交 `1929e5d`，结论无 P0、P1×4、P2×11，均为误报/门绕过/声明静默无效类。deep21 全修 P1×4 与 P2×11（低风险口径，不大改判定语义），新增回归组 tests/selftest_fix20261213y_a.c（68 新断言，source 组同 x_a 口径）；collector（仓库外）同步更新并重打包 vm-test-collector.tar.gz，目录与包内逐文件一致。下午真机测试前就绪优先：不新增自动处置面，只把「声明了等于没声明、门被占位绕过、退出码误报完成」三类口径收口。

## P1×4 修法

- P1-1 collector 成对门被 `;` 注释/空引号绕过：scenario_has_key 与 scenario_empty_lines 与工具解析对齐——值首字符不得为 `#`/`;`、整值不得为空引号 `""`/`''`，`authorized_users = ; 待填`、`admins = ""` 均判空值行、fix 拒绝（scan 照常）。实测夹具核对：占位形态两道正则均拦截，真实名单（含引号包裹）照常放行。
- P1-2 Linux 无消费键静默无效却报 PASS：分两路——能低风险并入消费的并入：`prohibited_items` 按 dpkg 包名精确匹配并入 prohibited_software（required 豁免统一过滤、矛盾时保留优先），`required_shares`/`allowed_shares` 与 profile EV 取并集并入 samba_shares；不能消费的明示：`remote_access` 与约 30 个 Windows/Server 专用键（prohibited_services/required_roles 等）在 scenario_baseline 逐键 WARN「Linux 本平台无消费方、声明不生效」，不再报 PASS「已声明」、不计入已声明数。collector 确认屏同步提示 remote_access 不生效、prohibited_items 须写包名。现场口径：禁止软件写 prohibited_items 时条目必须是 dpkg 包名，非包名不生效；远程访问限制靠 sshd/firewall 检查面与 required_services 核对。
- P1-3 元包模式误降真实运行时：meta 收窄为已知元包精确形态——mint-meta 前缀、task-*-desktop、已知发行版桌面元包名（ubuntu-/kubuntu-/xubuntu-/lubuntu- 等）、openjdk-<ver>-jre 精确结尾；`openjdk-*-jre-headless`（任意版本）归 hard 连带删除硬拦，`mate-desktop`/`cinnamon-desktop` 类真实库包不再被 `*-desktop` 通配降 WARN。deep20 回归组对应断言同步更新。
- P1-4 中断后 finally 保活不跑+主循环继续排队：txn 中断分支回滚后仍跑未执行的 finally 保活动作（只保活、不跑其余动作，rc 2/4 口径不变）；main fix/auto/补轮三处检出 crc 2/4 或中断旗标即 break 主循环、跳过补轮，汇总单列「本轮被中断…finally 保活已跑，required 服务状态见复扫；整轮退出 2（中断单列，不等于普通 FAIL 剩余）」。退出码保持 2，help 同步。

## P2 修法

- P2-1 退出码与 scan 一致：dry-run 0 动作 FAIL/UNSUPPORTED 计未完成（rc=2）、WARN/MANUAL 计 remain（rc=3）；真跑 all-safe 未选/deadline/cli 跳过/高危未确认的 WARN/MANUAL 统一入 remain（rc=3），dry-run remain 照常列清单计码。实测 `fix --dry-run --only scenario_baseline` 由 rc=0 改 rc=3，与 scan 一致；交互明确未选保留原口径并已明示。help 同步。
- P2-2 triage 验证 FAIL 进退出码：triage_post_fix_verify 返回未通过数，fix rc=0 且验证未通过时整进程退出 2。
- P2-3 collector 画像一致性：show-config 与 scan/fix 同身份（sudo）跑；scan 后复核 21-scan-before 头部 selected_profile 与平台期望，不一致拒绝 fix。
- P2-4 collector forensics/guesser 五项 rc 逐项记录，任一非 0（含 124 超时）进 00-summary 并判收集包 exit 6。
- P2-5 collector .ps1 ERROR 漏检：HasError 放宽为行首空白容忍（Reg-Tree 缩进 `  ERROR:` 计错）；原生命令 LASTEXITCODE 非 0 追加 `ERROR: native exit code N` 计错（job 与回落直跑两路同口径，BOM 保留）。
- P2-6 mail 三键登记：allow_network/external_mail/mail_server 补入工具 SCENARIO_KEYS 与 collector 已知键表（49→52 键双向一致），不再误报未知键；邮件服务器场景保留 `mail_server = true`。
- P2-7 Server 防火墙双协议：DC 必需集 53/88/464 双协议、389 补 UDP（CLDAP），DNS 角色/服务声明同样双协议；采集补 InterfaceType（IFACE 字段），限定接口类型规则判未覆盖，旧采集文本无 IFACE 字段兼容不拦；缺失清单带协议区分。仍为 audit-only/MANUAL 方向，无新增自动改 AD/DC 路径。
- P2-8 apt.conf 跨行块注释：apt_conf_bool_bad 改逐文件块注释状态机，三处调用点（danger_present/scan/fix 注释整写）统一推进状态；`/*` 独占一行、中间示例危险键、再 `*/` 不再误判，块后同行/后续真语句仍判危险。
- P2-9 eng_pkg_install 摘要串话：入口清缓冲，无包管理器写明原因；逐包重试只保留最后一个失败包摘要并带包名，全成功清缓冲。
- P2-10 scenario 交叉/类型校验：cross_field_checks 加 required∩prohibited 五对同名矛盾警告（服务/软件/角色/功能/应用）、admins 不在 authorized_users 警告；布尔型 scenario 键（reset_last_change/allow_network/external_mail/mail_server）非法值 schema_err 拒绝。
- P2-11 collector 键正则 + 日志写失败：未知键正则纳入连字符键，重复键检查大小写不敏感、连字符纳入、只数 [scenario] 段内（跨段同键不误报）；fix/auto 日志打开回落 stderr 或 fclose 失败时终局退出至少 1，已有 2/3 保留更具体码并汇总明示。

## collector 重打包

collector .sh/.ps1/README 已按 P1-1/P1-2、P2-3/4/5/6/11 更新（成对门对齐、52 键表、show-config 同身份、scan 画像复核、forensics rc 进 exit 6、ps1 ERROR 口径、README 现场口径同步），vm-test-collector.tar.gz 重新打包，目录与包内逐文件一致。collector 在仓库外，不入本提交；下午流程不变：快照→取证→scan 包发回确认→fix 两遍→Server 只跑 .ps1。

## 门禁

gcc 全量干净构建 0 警告；全量 selftest 0 FAIL（全输出汇总核查，不用 grep 过滤下结论）；ASan+UBSan 双 sanitizer 自检；fuzz 四入口；win32 桩头语法检查。数值见收尾汇报，不写正文避免提交循环。打包与四 artifact 重建由主聊在最终提交上做。

## 残余

- collector .ps1 与 Server PowerShell 采集未真机运行（无 Windows 环境，静态核对+BOM 在场）；原生命令非零退出新计 ERROR 后，个别诊断命令在非域控/缺角色时可能使收集包 exit 6，看 00-summary 索引定位单项即可，不等于整包无用。
- remote_access 与 Windows 专用键在 Linux 仍不消费（已 WARN 明示，未做语义猜测式消费）；prohibited_items 只认 dpkg 包名精确匹配，非包名条目（应用名/类别名）不生效，基线与确认屏均已明示。
- collector forensics/guesser 串行 300s、CAPTURE_TIMEOUT 不复位、partial 包 130/143 未入退出码表、ps auxww 入包（deep20 已声明残余，本轮只补 rc 进退出码，未改串行结构）。
- 三平台真机未复测：Debian/Mint/Server 判定与 fix 收敛为代码级+夹具验证，下午测试回包后对照定位；scan 包先看 scenario_baseline 是否有无消费键 WARN、updates 是否有元包 WARN 再决定 fix。
- Windows 无可运行产物：cp-win11/cp-server2022 .com 为 POSIX-only APE；原生构建路线归用户决定，本地 MinGW 不重开。dist 四 artifact 未切 prod（仍含 selftest），切换待用户确认。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
