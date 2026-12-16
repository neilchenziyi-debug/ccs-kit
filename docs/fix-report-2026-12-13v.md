# ccs-kit v3 deep18 修复报告（2026-12-13）

审查重点四面：账户/PAM 防锁死（可用管理员终态不变量、sudoers 真实生效面、faillock 边界）、关键服务与 apt（级联删除守卫、超时、Postfix/Apache 生效值、Server 角色门控）、collector/scenario 现场演练口径（组文件夹、防串台、scan 先行）、速度（服务状态批量缓存、装包合并、遍历缓存共享、补轮收敛）。A 提交 d82138b（P0×2 + P1-1/2/3/8/9 + P2），B 提交 11b3791（P1-4/5/6/7/10 + P2 + 速度），collector 单独更新。新增回归组 tests/selftest_fix20261213v_a.c（83 pass）、tests/selftest_fix20261213v_b.c（88 pass）。原则不变：能安全自动修的补 fix（幂等、备份硬门、防误伤、防锁死），场景依赖面 scenario 门控，手动项不硬编码，Server 无真机下不确定伤 AD/DC 的维持 audit-only/MANUAL。

## 审查 A：账户/PAM 防锁死

- P0-1 sudoers 整文件隔离终态模拟：隔离（quarantine）任一 sudoers drop-in 前，先模拟「该文件全部授权不存在」的终态，仍须留有可用管理员路径才放行；唯一授权文件不整删，只剥 NOPASSWD token 保留授权行；两文件互相掩护时至多隔离一份。未知（shadow/passwd/group 不可读）= 不可证明，按不可用处理，不高估。
- P0-2 可用管理员判定收紧到真实生效面：drop-in 只在 includedir 实际位置展开（无 includedir 不生效、位置决定末条胜）；受限命令、Cmnd_Alias 参数、host/runas 非 ALL 不算完整管理员；User_Alias 环路不挂死不授权；Defaults rootpw 且 root 口令锁定时 sudo 路径判不可用；shell 未列入 /etc/shells 或不可执行不计；pam_access 按首条胜建模（user/ALL/(group) 主体、EXCEPT）；名为 root 但 UID≠0 不算直登；faillock 锁定、口令老化 inactive/expire 计入不可用。
- P1-1 可用管理员终态不变量贪心增量模拟：批量锁定/删除/剥权逐个候选模拟「已排队锁定集 + 本候选」终态，最后一个可用管理员（含系统段账户、自定义 admin_groups 全部组）绝不被同轮组合动作锁死；声明授权/管理员/required 服务账户降 WARN 不硬动。
- P1-2 operator 并集保护：破坏性账户动作保护「声明 operator_user ∪ 合法 SUDO_USER」并集，逐个 reset/豁免；users 清单不全时整批拒绝删除（基线外 SUDO_USER 不删），empty_password 不锁正在用的 SUDO_USER。
- P1-3 faillock 边界与 tally 实读：读实际 dir/deny/unlock_time 判锁定（记录数、年龄超 unlock_time 已解锁、unlock=0 永不解锁）；deny=1/2 过严判 FAIL，fix 收敛到 EV 精确值，无 EV 时 deny 下限 3、unlock 上限 3600（0=永不解锁判过严），faillock.conf 与 PAM 行同口径，保留既有 account 行与 tally reset 并集。
- P1-8 required_group_members 豁免：`user:group` 声明成员在 users/admins/accounts_hygiene（shadow/GID0 强力组）中保留不删不锁，required 服务运行账户（如 postgres）同豁免。
- P1-9 PAM profile 实际启用态：禁用 profile 不算已维护（faillock/pwquality/nullok 判定只认启用 profile）；无启用 profile 承载时 fix 建 ccs 自有三段式 profile 并清 seen，禁用 profile 里的弱值不再假 PASS、也不再被当会再生。
- P2 pwquality/nullok/chage：pwquality 只在首个 pam_unix 之后视为未挂载，fix 移到 unix 前并去重弱行；nullok_secure 漏检补上；chage 判定计入 inactive/expire 真实锁因，不只看 max。

## 审查 B：服务/apt/主流程

- P1-4 补轮 + 整轮 deadline：终扫发现「初扫 PASS 被修复副作用打坏」或保活类已尝试再坏的项，同一备份轮内自动补修一轮（只补一轮防 ping-pong），补轮资格为纯函数可测；`--all-safe` 仅低风险、高危无 `--yes` 不补、交互模式不自动补，均明示剩余。整轮 deadline 由 `core.round_deadline_secs` 控制，超限剩余项跳过上报，保活补轮不受限。
- P1-5 apt 级联守卫：purge/full-upgrade 模拟解析 Remv/Purg 连带删除清单，连带删受保护包（required 家族、关键服务、桌面/浏览器等）即拦截；purge strict 口径下连带任何额外包即拒绝；模拟输出截断即拒绝。needrestart 只列不重启，升级后逐个 required 服务 enable+is-active 验证恢复。
- P1-6 apt 超时统一：apt/dpkg 步统一排队 helper，超时下限 900 秒 + 锁超时（DPkg::Lock::Timeout 注入），txn 中央兜底抬升过短预算，旧 purge 步 timeout=0 被 60 秒全局上限截断的问题关闭；服务 start/stop/reload 超时分级 180 秒。
- P1-7 Postfix 生效值：scenario 声明对外邮件时 mynetworks 不判 loopback、fix 不收缩；非对外保留既有 relay 策略并补 permit_mynetworks；master.cf `-o` 覆盖的键逐键判定，不盲改被覆盖的 main.cf 键；任一 main.cf 键变更且 postfix 运行中先 reload 再验证。
- P1-10 Server 角色门控：AD DS 提升判定看 ProductType（DC/成员机明确区分）；角色服务只拉起 required_roles 声明内（或未声明且非关键域服务）的，只验证可拉起角色；prohibited 检查覆盖 critical 域/系统服务，scenario 声明的域服务不误停。
- P2 服务家族与生效判定：别名家族身份归一（nfs-kernel-server、smbd 伴随单元等同一守护进程家族口径，保护/豁免/装包映射统一）；masked/alias 符号链接 unit 认已安装不误报未安装，socket OK 但 service 本体 masked 时判连接面未就绪；Apache 按生效合并值判定（conf-enabled 普通文件、后加载 zzz.conf 覆盖，scan 判生效值、fix 改末次设定文件）。
- 速度：服务状态批量缓存（epoch 内一次 systemctl 查多 unit，缓存命中免子进程）；required 本体+socket 伴随一次查；缺失必需服务先收集映射包名、合并一次装包（旧逐包 apt）；目录遍历缓存键放宽（记录 base/深度/cap/prune，深遍历后浅遍历复用不重走）。

## collector 修复与下午现场一页纸

collector 新包 22,556 B（md5 648f7e7911e5c3f7a221d8533c908e86），含 README + vm-test-collect.sh + vm-test-collect.ps1。修复面：README 重写为现场口径（组文件夹表、两套退出码分开说明、Server 只收诊断）；`.sh` 只认平台专属产物名防串台，选中产物/scenario 打印路径+修改时间，超 1 天确认词改 `fix-stale`；`--fix` 必须 root/sudo + 有效 scenario（非空、含已知声明键、空值行列行号拒绝）+ selected_profile 与平台一致，任一不过拒绝 fix 但照常 scan+打包并写明原因；fix 前确认屏先打 scan 摘要（FAIL/WARN/MANUAL 行数、scenario_baseline、画像），终端前台确认、脚本不自动 yes；汇总 00-summary 分开工具退出码（0 全清/3 WARN·MANUAL/2 FAIL/1 错误）与收集包退出码（0 正常/2 参数错/4 fix 拒绝/5 fix 非零看复扫/6 只有快照不当成功/7 打包失败），只收本次运行报告。`.ps1` 纯只读诊断（域用户/特权组、secedit、审计、UAC、SMB、Defender、防火墙、SYSVOL/NETLOGON ACL、角色、DNS/DHCP、RDP NLA、本地更新状态、CIS 策略注册表树、媒体清单等），不在线查 Windows Update，单项失败记录不中断，scenario/ReadMe 副本入包。

下午现场一页纸：

1. 组文件夹，别串台：Debian 放 `vm-test-collect.sh` + `ccs-audit-cp-debian.com` + `scenario.txt`；Mint 放 `vm-test-collect.sh` + `ccs-audit-cp-mint.com` + `scenario.txt`；Server 只放 `vm-test-collect.ps1`（可加 scenario/ReadMe 副本），不放 `.com`。
2. scenario 按该台 ReadMe 写：authorized_users/admins/required_services 等声明写全写对，空值行删掉或补值；scan 没 scenario 也能跑，fix 没有效 scenario 脚本会拒绝。
3. scan 先行：先 `./vm-test-collect.sh` 只读跑一遍，看 00-summary 的 selected_profile、FAIL/WARN/MANUAL 与 scenario_baseline 对不对，再决定 fix。
4. 快照：`--fix` 前务必打 VM 快照；fix 在终端前台逐项确认，确认屏先核对 scan 摘要，产物/scenario 超 1 天要输 `fix-stale`；fix 期间不要输入密码（typescript 会记录输入）。
5. fix 后看复扫：收集包退出码 5 不等于失败，看 `23-scan-after.txt`（工具口径 3=WARN/MANUAL 剩余、2=FAIL 剩余）；退出码 6 只有快照、补产物重跑；发包前看收集包退出码 + 00-summary。
6. Server 只收诊断：管理员 PowerShell 先 cd 到脚本目录，`powershell -ExecutionPolicy Bypass -File .\vm-test-collect.ps1`，生成 zip 发回；不试跑 `.com`、不改系统。

## 门禁（本机 x86_64，umask 022 串行，收尾员独立复跑，全输出落盘核对）

- make gcc：0 警告。
- 全量 selftest：0 FAIL（PASS 行 25,360，SKIP 15，SKIP-GROUP 0；fix20261213v_a 组 83 pass，fix20261213v_b 组 88 pass），real 2m43s。
- ASan selftest：0 FAIL（PASS 行 25,367，SKIP 16，v_a 83 / v_b 88），无 sanitizer 内存报错（一条 printf interceptor `%′` 格式警告源于测试夹具，非内存错误）；UBSan selftest：0 FAIL（PASS 行 25,392，SKIP 15，v_a 83 / v_b 88），无 runtime error。
- fuzz-run：4 入口（config/regex/detect/diff_json）语料 39/36/24/20 + 各 500 轮变异，0 新崩溃、0 超时，全 PASS。
- win32-syntax-check：object-compile 44/44、gated 142/142 PASS（桩头语法检查，非 MinGW 构建、非 Windows 运行验证）。
- artifact 重建时 cosmocc 暴露真 bug：v_a 组用 open_memstream 而 cosmocc libc 无此符号，APE 构建失败；按既有同类垫片（selftest_m2_depth.c）给 v_a 加 `__COSMOPOLITAN__` fmemopen 垫片最小修复，原生路径不变，修复后重跑 gcc+全量 selftest 并重建四 artifact。

## 残余

- 三平台真机未复测：Debian/Mint/Server 判定与 fix 收敛为代码级+夹具验证，下午测试回包后对照定位；collector `.ps1` 未真机运行（静态核对+BOM），`.sh` 现场 sudo/scenario 流程待回包确认。
- Windows 无可运行产物：cp-win11/cp-server2022 `.com` 为 POSIX-only APE，manifest 标注 windows_runnable_on_windows: false；原生构建路线（MinGW+真机 / 排除出范围）归用户决定，本地 MinGW 不重开。dist 四 artifact 未切 prod（仍含 selftest），切换待用户确认。
- purge strict 副作用：strict 口径连带任何额外包即拒绝 purge，现场可能留 FAIL 需人工判断连带包是否可删，工具不替用户放行；full-upgrade 非 strict 只拦保护集。
- deadline 默认关：`core.round_deadline_secs` 默认 0（关），不设则长 apt 步（单步下限 900 秒）仍可能拖长整轮；现场若设值，超限项跳过上报、保活补轮不受限，剩余项需重跑。补轮只补一轮，第二轮连锁打坏靠终扫剩余清单明示。
- 速度残余：Windows 逐行 reg.exe、遍历缓存 fix 阶段覆盖未做；服务状态缓存为 epoch 内共享，跨轮不复用。不影响正确性。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
