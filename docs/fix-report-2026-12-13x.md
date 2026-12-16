# ccs-kit v3 deep20 修复报告（2026-12-13）

审查重点：下午真机测试前全新上下文就绪审查（对象 deep19 `43de88b` + closeout `4485bf1` 及 collector），结论无 P0、P1×5、P2×13，均为「误判/误报/门承诺与工具不一致」类，未发现误伤关键服务或锁死的新通道。deep20 修复提交 `4b1da7d` 全修 P1×5 与 P2（P2-10 未动，见残余），新增回归组 tests/selftest_fix20261213x_a.c（87 新断言，source 组同 w_a 口径）；collector（仓库外）同步更新并重打包 vm-test-collector.tar.gz。就绪优先：不改检查判定语义本身，只修文案/退出码/守卫分层/键表一致性等误报面。

## P1×5 修法

- P1-1 保活失败误报「已回滚」：txn_commit 新增返回码 5（已提交但保活/validate 失败、未回滚），与 1（动作失败已回滚）不再撞码；main 三处（fix/auto/补轮）单独文案「已提交，保活失败，未回滚，见复扫」，计 committed，partial/failed 由复扫判定，保活原因并入 partial 不覆盖。finally 保活语义本身未改。
- P1-2 collector 认工具不消费的 4 个 scenario 键：collector 已知键表删除 critical_services/no_account_baseline/authorized_admins/prohibited_software，写了报未知键警告并明示改写（关键服务写 required_services、禁止软件写 prohibited_items）；no_account_baseline 豁免成对门的逻辑删除——authorized_users 与 admins 必须成对写全，无豁免键。
- P1-3 scenario 同键重复行后写覆盖截断名单：工具侧 [scenario] 同键重复拒绝加载（config.c）；collector 侧加重复键检查，fix 门拒绝并列行号（scan 照常），每键合并为一行后重跑。
- P1-4 collector scan 超时误报正常：collector_rc 把 scan/复扫退出码非 {0,2,3}（含 1 错误、124 超时）一律判收集包 exit 6，show-config/version 同口径；00-summary 与终端明示报告不完整。
- P1-5 元包删除整批拦截 full-upgrade：受保护集分两层——hard 层（真实桌面/会话/系统包精确清单 + required 声明）维持硬拦；meta 层（mint-meta-*、task-*-desktop、*-desktop、openjdk-*-jre* 等元包/过渡模式）单独删除只 WARN 明示、不拦截整批升级，删除集同时含 hard 包时仍硬拦。scan 侧 updates 同口径（元包单独删除只 WARN 不 FAIL）。

## P2 修法

- P2-1 auto 终扫 UNSUPPORTED 退出码与 scan/fix 对齐为 2，help 同步（终扫 FAIL/UNSUPPORTED 均 2）。
- P2-2 selftest 返回失败断言数封顶 100，防 256 个 FAIL 回绕 exit 0，help 同步。
- P2-3 README 退出码段同步现行 0/3/2/1 口径，与 help/collector 一致。
- P2-4 guard 拦截原因不再被已有 partial_reason 吞：commit 后一律重读全量 skip_reason 采纳（排队期 + commit 期 guard 原因都在追加式缓冲内），noop 串不采纳。
- P2-5 apt.conf 注释解析认 `//` 与 `/* */` 块注释，示例行不再误判危险开关拦截装包；FIX_ORDER 软件源组提前到账户组之前，pam_lockout/pwquality 装包不再排在 apt_sources 之前，第一遍即收敛不靠第二遍整跑。
- P2-6 collector 已知键表与工具 schema SCENARIO_KEYS 同步（补 required_groups/remote_access/operator_user/reset_last_change*/expected_default_browser/allowed_services 等真键），不再误报未知键、只写 required_groups 不再被判无效声明。
- P2-7 collector 行内注释门与工具对齐：工具已剥 scenario 行内 ` #`/` ;` 注释，collector 改警告口径不再拒绝 fix，预备单过期文案同步。
- P2-8 purge 目标本身豁免 protected-first（连带删除集仍全查，required 声明目标不豁免），配置禁用正则命中受保护包名时不再恒跳过且原因不再误写「连带删除」。
- P2-9 守卫装包失败细节带回：新增 txn_pkg_install_now_ex + eng_pkg_install_last_error，回调 reason 带回末个 apt stderr 摘要（在线/离线/非法包名三路），不再只剩「装包失败」一句。
- P2-11 collector .ps1 单项 ERROR/超时进退出码口径与 00-summary 索引对齐（发包前看 ERROR 索引的提示保留）；Reg-Tree 截断明示保留。
- P2-12 潜伏口径收口：ccs_queue_apt_step 的 upgrade 按 upgrade 本身模拟（不再映射 full-upgrade 模拟假拦截）；autoremove 挂级联守卫。当前仍无调用方排队这两 verb。
- P2-13 Server 防火墙必需端口覆盖改结构化判定：采集 PORT/PROTO/PROFILE/REMOTE/PROGRAM 多维核对，不再只看 LocalPort 假放行；仍为 audit-only/MANUAL 方向，无新增自动改 AD/DC 路径。

## collector 重打包

collector .sh/.ps1/README 已按 P1-2/3/4、P2-6/7/11 更新（键表同步、重复键拒 fix、scan 超时 exit 6、行内注释警告口径），vm-test-collector.tar.gz 重新打包，目录与包内逐文件一致。collector 在仓库外，不入本提交；下午流程不变：快照→取证→scan 包发回确认→fix 两遍→Server 只跑 .ps1。

## 门禁

收尾员在最终提交（本报告提交）上独立复跑全门禁：gcc 0 警告、全量 selftest 0 FAIL（看全输出汇总，不用 grep 过滤下结论）、ASan、UBSan、fuzz、win32 桩头语法检查；四 artifact（debian/mint/win11/server2022）在最终提交上重建，manifest source_commit 与最终提交一致、artifact_sha256 与 .com 匹配、source_dirty=clean。数值见收尾汇报，不写正文避免提交循环。

## 残余

- collector .ps1 与 Server PowerShell 采集未真机运行（无 Windows 环境，静态核对+BOM 在场）；Server 下午只读收集，.ps1 单项 ERROR 须看 00-summary 索引。
- P2-10 未动：collector .sh forensics/guesser 各 300s 超时在 fix 确认前串行跑（最坏多等约 25 分钟，只是慢）、CAPTURE_TIMEOUT 不复位、Ctrl-C partial 包退出 130/143 未写进退出码表、ps auxww 进程命令行入包（发包回聊天前留意手敲的敏感参数）。
- scenario 现场手写口径：关键服务一律写 required_services（critical_services 工具不消费、不会保活）；authorized_users 与 admins 必须成对写全、无豁免键；每键只写一行（重复键工具拒绝加载、collector 拒绝 fix）；确认屏核对基线外清单与 show-config 警告行再输确认词。
- 三平台真机未复测：Debian/Mint/Server 判定与 fix 收敛为代码级+夹具验证，下午测试回包后对照定位；scan 包先看 updates 是否有 protected 行与 scan 退出码是否为 124 再决定 fix。
- Windows 无可运行产物：cp-win11/cp-server2022 .com 为 POSIX-only APE，manifest 标注 windows_runnable_on_windows: false；原生构建路线归用户决定，本地 MinGW 不重开。dist 四 artifact 未切 prod（仍含 selftest），切换待用户确认。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
