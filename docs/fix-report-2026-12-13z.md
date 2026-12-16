# ccs-kit v3 deep22 修复报告（2026-12-13）

审查对象 deep21 提交 `b5c9559` + 仓库外 collector，结论无 P0、P1×4、P2×12，均为成对门占位绕过、保护性声明被误报不生效、非法标识名单开删除门、collector 退出码假报正常类。deep22 全修 P1×4 与 P2×12（低风险口径，不新增自动处置面，只收口「声明了等于没声明、门被占位绕过、退出码误报完成」）；新增回归组 tests/selftest_fix20261213z_a.c（64 CHECK、83 pass，source 组同 y_a 口径）；collector（仓库外）同步更新并重打包 vm-test-collector.tar.gz。修复提交 `123008a`，本报告为最终提交。

## P1×4 修法

- P1-1 collector 成对门被纯逗号值绕过：collector scenario_has_key 改为与工具同判——值按逗号/空白切分后须有合法 token，纯逗号/引号逗号（`,`、`, ,`、`','`、`", ,"`）判 0 项未声明，scenario_empty_lines 同步补纯逗号形态并段感知；工具侧 schema 对已知 scenario 键切分后 0 项且原文非空时警告「纯分隔符/占位，按未声明处理」。真实名单（含前导逗号后跟真值、引号包裹）照常放行。
- P1-2 allowed_paths/media_exempt_paths 被误报 Linux 无消费：两键移出 scenario_baseline 的 win_only_keys（deep21 同类全扫漏了 checks_v1 media_path_never_touch 媒体永不处置豁免表），改为 PASS 明示「Linux 媒体豁免前缀，命中路径永不进媒体处置集，请保留此声明」；其余 Windows 专用键 WARN 口径不变。现场口径：这两条声明是保护性豁免，不要删。
- P1-3 非法标识符名单开删除/摘组门：schema 新增账户类键标识符校验——authorized_users/admins/weak_password_users/reset_last_change_users/required_groups/expected_remote_desktop_users/expected_backup_operators/expected_power_users/exempt_holders 及 required_group_members 的 user:group 两侧，任一 token 非法（`-`、`../root`、`alice;id`、`$(id)`、`*`、none/null/unknown/tbd 类占位）整单 schema_err 拒绝；标识符校验分平台放宽 Windows 形态（DOMAIN\user、user@domain、机器账户尾 $ 合法），不误杀 Server 声明。消费侧兜底：ccs_scenario_declared_trusted 对 authorized_users/admins/operator_user 含非法 token 整单不算已声明（schema_validation=warn 模式同样不开门，root 直跑无 operator 兜底亦然），scenario_baseline 对非法名单改 WARN「按未声明处理，删除/摘组门不开」不再报 PASS。collector 成对门同步：authorized_users/admins 任一 token 非法整单不算声明，并定位打印非法行、fix 拒绝。
- P1-4 collector .ps1 单项 cmdlet 失败不进 ERROR 判定：Capture job 与回落直跑两路统一把 ErrorRecord 改写为 `ERROR: ...` 行计入 HasError/退出码（原生命令 stderr 的 NativeCommandError 不算 cmdlet 错误，成败由退出码判定；-ErrorAction SilentlyContinue 的有意探针不进错误流、不计数）；原生命令改逐个 Check-Native 记录退出码，不再只看最后一个 $LASTEXITCODE，同项前面的失败不被后面的成功掩盖。单项缺面进 exit 6，不再假报 0 正常。

## P2 修法

- P2-1 auto --dry-run 退出码与 scan/fix 不一致：auto 初扫 WARN/MANUAL 项 dry-run 计 remain（rc=3）、UNSUPPORTED 计未完成（rc=2），汇总列明「auto 只修 FAIL，本项初扫 WARN/MANUAL 剩余」；真跑仍由终扫计数不重复。deep11 回归组对应旧期望（auto dry-run rc=0）同步改为 3。
- P2-2 跨文件 scenario 覆盖静默截断 + warn 模式被复验推翻：--scenario 加载前快照已有 [scenario] 键，覆盖已有非空声明时逐键警告旧/新项数（空值覆盖明示「基线变未声明」）；合并复验尊重 schema_validation=warn（与 profile.c 同判定：explicit/baked 来源且非 baked artifact 时仅告警不拒绝），先静默计数、无新增问题不重复打印同一批错误，strict 拒绝时再打印明细。
- P2-3 矛盾交叉校验认别名/EV/大小写：required 与 prohibited 服务/软件面走服务名归一（sshd=ssh=openssh-server、服务名与包名跨面同判，schema 本地副本与 checks_m2 别名表同口径）并纳入画像 EV 清单（EV required_services/allowed_packages/win required 与 scenario prohibited 矛盾不再被豁免静默保留），同一规范名只警告一次；角色/功能/应用三对保持同名比对。prohibited_items/required_software 条目含大写字母警告「dpkg 包名全小写精确匹配，此条目不生效」；required_shares/allowed_shares 含大写警告核对 smb.conf 原文大小写。
- P2-4 标量/枚举型 scenario 键值域校验：root_authorized_keys 只认 exempt/allow/true/deny/false，写 exempted/yes 整单拒绝（消费侧 declared_trusted 同判）；operator_user 多 token 警告只取首个、非法或 root 整单拒绝；expected_default_browser 多值/路径形态警告不生效；rdp_requirement 首项无法识别警告（消费方按要求禁用判定）。
- P2-5 Windows 基线补无消费键 WARN：win_scenario_baseline 与 Linux deep21 口径对称，Linux 专用键（required_group_members/required_groups/root_authorized_keys/operator_user/reset_last_change*/mail 三键/remote_access/media_exempt_paths 及 Windows 只读 EV 不读 scenario 的 allowed_paths/allowed_hosts/allowed_shares）声明了逐键 WARN「Windows 本平台无消费方、声明不生效」，纯 findings 文案。
- P2-6 collector .sh 快照失败与重定向失败：run_capture/run_capture_here 显式检查重定向成败，写盘失败（磁盘满等）计数并判收集包 exit 6，rc 本地化不残留旧值；快照单项失败计数进 00-summary 明示项数与明细（不升 exit 6，见残余）。
- P2-7 collector manifest 比对遍历全部：同目录 manifest*.json 全部比对、任一匹配即一致，整套 manifest 拷入时别平台 manifest 不再误报 -hash 确认词；全不匹配才警告。
- P2-8 collector 敏感面收口：ps1 Winlogon DefaultPassword 脱敏不入包（Reg-Values 与 Reg-Tree 两路，只记存在性）；README 与两边 00-summary 补敏感面提醒（全进程命令行、apt 源全文可能含凭据/token、crontab、passwd/hosts、计划任务参数、服务 PathName，发包前留意）。敏感面本身保留，见残余。
- P2-9 ps1 防火墙导出补维度：17-firewall-rules 补 InterfaceType/InterfaceAlias/Service/LocalAddress（Get-NetFirewallInterfaceFilter/ServiceFilter），与工具 Server 防火墙多维判定口径对齐；改 Format-List 逐行导出，长 Program 路径不截断。
- P2-10 apt 块注释长行截断与桌面元包保护真空：apt_conf_bool_bad 行缓冲改按原行长度动态分配，危险键/`*/` 落在 2048 字节后不再漏判或 in_block 残留吞真语句；mate-desktop/cinnamon-desktop 入 hard 精确表连带删除硬拦（deep21 收窄后既非 meta 也非 hard 的真空补上）。
- P2-11 超长声明与清单规模：schema 对 scenario 单项 >128 字符、清单 >512 项警告（截断成另一名字、O(n²) 交叉比对拖慢 scan）；unit_file_exists 拒绝含 `/` 或超长服务名，`../../etc/passwd` 类路径形态不再判已安装。
- P2-12 退出码边角与 collector 杂项：help 明示 scan 报告写失败优先级 FAIL/UNSUPPORTED(2) > 写失败(1) > WARN/MANUAL(3)；collector summary 明示 fix rc=1 可能是日志写失败、复扫干净时 exit 5 不等于 fix 失败；collector .sh/.ps1 同秒重跑目录碰撞加 PID 后缀不混包；collect_ccs_out 清单文案标注深度上限 4 层；collector scenario 键检查（valid/has_key/empty/unknown/bad-account）统一段感知，键写在 [core] 段下不再过成对门。

## collector 重打包

collector .sh/.ps1/README 已按 P1-1/P1-3/P1-4、P2-6/7/8/9/12 更新（纯逗号成对门、非法标识定位、ps1 ERROR 改写与逐命令退出码、快照/写盘失败口径、manifest 全遍历、敏感面提醒与 DefaultPassword 脱敏、防火墙维度、段感知与同秒防碰撞），vm-test-collector.tar.gz 重新打包。collector 在仓库外，不入本提交；下午流程不变：快照→取证→scan 包发回确认→fix 两遍→Server 只跑 .ps1。

## 门禁

gcc 全量干净构建 0 警告；全量 selftest 0 FAIL（全输出汇总核查，不用 grep 过滤下结论）；ASan、UBSan 单 sanitizer 自检；fuzz 四入口；win32 桩头语法检查。数值见收尾汇报，不写正文避免提交循环。打包与四 artifact 重建在最终提交上做。

## 残余（MANUAL）

- collector .ps1 与 Server PowerShell 采集未真机运行（无 Windows 环境，静态核对+BOM 在场）；P1-4 的 ErrorRecord 改写、逐命令退出码、P2-9 防火墙新维度均为静态核对，下午 Server 包回来后抽查 00-summary 索引与单项文件大小，exit 0 也别只看退出码。
- collector .sh 快照单项失败只进 summary 明示、不升 exit 6（crontab/apt 源等缺失属常见缺面；写盘失败才升 6）；分析时注意对应快照文件缺面。
- 万级 scenario 清单只警告不拒绝（>512 项、单项 >128 字符均为 schema_warn）；手写名单不触发，误粘贴超大清单仍可能把 scan 拖慢，警告出现时先核对。
- collector 包内敏感面保留 + 提醒：全进程命令行、apt 源全文、crontab、passwd/hosts、计划任务参数、服务 PathName 仍入包（诊断需要），仅 DefaultPassword 脱敏；README/summary 已提醒可能含手敲凭据，发包前留意。
- ps1 Reg-Tree 探针静默：Get-ChildItem -Recurse 带 -ErrorAction SilentlyContinue，无权限子树静默跳过不计 ERROR（有意探针口径），注册表树可能缺面且不进退出码，分析时注意。
- remote_access 与 Windows 专用键在 Linux 仍不消费（已 WARN 明示）；Linux 专用键在 Windows 同样只 WARN（P2-5）；prohibited_items 只认 dpkg 包名精确匹配。
- collector forensics/guesser 串行 300s、CAPTURE_TIMEOUT 不复位、partial 包 130/143 未入退出码表（deep20 已声明残余，本轮未改串行结构）。
- 三平台真机未复测：Debian/Mint/Server 判定与 fix 收敛为代码级+夹具验证，下午测试回包后对照定位。
- Windows 无可运行产物：cp-win11/cp-server2022 .com 为 POSIX-only APE；原生构建路线归用户决定，本地 MinGW 不重开。dist 四 artifact 未切 prod（仍含 selftest），切换待用户确认。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
