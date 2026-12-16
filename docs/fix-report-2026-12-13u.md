# ccs-kit v3 deep17 修复报告（2026-12-13）

两份全新上下文审查（基线 8b31ef9）：A（fix 收敛性/截断静默失败/测试就绪，P0 无、P1×6、P2×12）与 B（CIS 跨表 allowlist 裁决/collector/Server MANUAL 复核，P0×2、P1 collector×11 + MANUAL 可转清单、P2 若干）。原则不变：能安全自动修的补 fix（幂等、备份硬门、防误伤、防锁死），场景依赖面 scenario 门控，手动项走 scenario+人工不硬编码，Server 无真机下不确定伤 AD/DC 的维持 audit-only/MANUAL。新增回归组 tests/selftest_fix20261213u_a.c（43 pass），fix20261213t 组扩至 132 pass。

## 审查 A（P1×6 / P2×12）

- P1-1 Apache Indexes 混写非法配置致 svc_config 整 txn 回滚：Options 指令行级解析（无符号行删 Indexes token、带符号行 +Indexes→-Indexes、跳过注释），scan/fix 覆盖 apache2.conf + conf-enabled/sites-enabled 等全部生效配置，security.conf 启用链接失败不再假收敛。
- P1-2 apt purge 依赖模拟守卫匹配不到真实 `Purg` 行：守卫解析 Purg/Remv 两种行（含架构后缀），模拟输出截断即拒绝 purge，crit 清单补 vsftpd/桌面/浏览器并纳入 required 包名，级联删关键包可拦截。
- P1-3 main 复扫 WARN 计成功退出 0：复扫 WARN 单列计数并列剩余 id，WARN/partial/MANUAL 剩余退出码 3（与全 PASS 的 0、FAIL 剩余的 2 区分），fix/auto 两路同口径。
- P1-4 collect_dir_files 静默 cap：返回截断标记，调用方（pam.d/apt.conf.d/profile.d/ssh_config.d 等）截断时 WARN/UNSUPPORTED，不再假 PASS。
- P1-5 Postfix mynetworks 假收敛：任一 main.cf 键变更且 postfix 运行中即 reload；mynetworks 按 CIDR 列表逐项判 loopback（子串绕过关闭），main.cf 续行逻辑行解析。
- P1-6 required_services 别名口径不一致：服务别名归一收敛为唯一入口（apache/httpd→apache2、mail/smtp→postfix、sshd→ssh、gdm→gdm3、dns/named→bind9、ftp→vsftpd），required/firewall/deny 豁免统一口径。
- P2-1 子进程输出截断残余：解析型调用方统一查 truncated→WARN/UNSUPPORTED（同类全扫）。
- P2-2 v1_walk cap/depth 静默截断：walk 结果带 truncated 标记（cap/深度/不可读），调用方上报。
- P2-3 LightDM/GDM/dconf drop-in 字典序覆盖：段感知 INI 取值（末值胜）、后序 drop-in 坏键注释、Mint 亦扫 conf.d、dconf 按字典序合并求生效值，后排坏文件不再盖掉修复。
- P2-4 sshd Include 深度>4 静默放弃：Include 展开带不完整标记，一行多模式逐个展开，与 firewall 侧同口径；值取首 token、尾注释不参与比较。
- P2-5 RELOAD 实为 reload-or-restart：ENGSVC_RELOAD 改真 reload——未运行无操作成功（不拉起），运行中只 reload 不静默 restart（systemd/BSD 同口径，verb-semantics.md 同步）。
- P2-6 sysctl 只查运行时：全部基线键落盘核对，不再仅 EV 键+ASLR。
- P2-7 mounts/mount_options 不收敛：extra 点 remount 生效、重复挂载点保留首条注释后续（none/swap 除外），文案与行为对齐。
- P2-8 Chromium/Firefox 策略假 PASS：Chromium 弱 managed 文件逐个 FAIL、合并按字典序后文件覆盖；Firefox 结构化判定 policies.PopupBlocking.Default==true，不再子串判 PASS。
- P2-9 skip_reason 单槽覆盖+假 partial：多原因累积去重，不再只剩最后一个；「已达标」类原因不再冒充 partial。
- P2-10 MANUAL/partial 记账口径：随 P1-3 退出码与剩余清单统一汇总口径（MANUAL 单列、剩余 id 明示）。
- P2-11 line_token/eng_read 残余：动态 token（长字段不截断、不整行忽略）；eng_read 文本调用方遇内嵌 NUL 失败关闭。
- P2-12 配置加载静默吞与防锁死模拟残余：scenario 值以 #/; 开头按整值注释、纯非数字不静默回落默认、非法值告警去重表动态扩容、默认表缺失明示（仍 fail-closed）、近似拼写键提示；可用管理员模拟计入 faillock 锁定、operator_user 优先于 SUDO_USER；selftest 夹具失败不再空指针解引用（umask 0007 下亦干净收尾）。

## 审查 B（P0×2 / collector / MANUAL 复核）

- P0-1 allowlist 15 条全为真 bug：14 条两基准原文完全一致、一边写错键（Win 表错 12、Server 表 RPC 错 2），1 条编号错位（18.9.20.1.9 改号 18.9.20.1.10 并补 SearchCompanion 行）。全部改键到 CIS 原文，allowlist 整表删除；同编号同值名键/接受集/写目标不一致一律回归 FAIL，唯一写目标分歧 18.10.16.1 AllowTelemetry（Win 写 1、Server 写 0）逐条注明理由。18.10.81.2 判定改收 {0,1}。同类全扫另修正 SMB 审计键互换、DNSClient/防火墙/PowerSettings 多余前缀等。cis-coverage 两表与 deep16 报告相关标注已同步更正。
- P0-2 Server CIS_ABSENT 多字符串语义错误：NullSessionPipes（DC 三管道集合/MS 空或 BROWSER）、AllowedExactPaths/AllowedPaths（系统默认清单）、NullSessionShares（空）改 REG_MULTI_SZ 集合判定，正确配置可收敛 PASS；fix 维持 MANUAL 且硬锁绝不删除 NullSessionPipes。CIS_ABSENT 只剩 VulnerableChannelAllowList 与 DisableBkGndGroupPolicy。
- Server MANUAL 可转清单落地：WinRM AllowAutoConfig/AllowRemoteShellAccess、RPC RestrictRemoteClients、SMB MinSmb2Dialect/RequireEncryption、Public 防火墙本地规则合并、成员机 NTP Server、LAPS 18.9.26.2-26.8 转 scenario 门控自动修（声明 winrm/rpc/smb/firewall/ntp/laps 依赖时 MANUAL，未声明自动写，备份+逆操作）；RestrictRemoteSAM 成员机自动、DC MANUAL。剩余 MANUAL 17 行（VBS 五条、IPv6、Kerberos 加密类型、LAPS BackupDirectory、DevicePKInit、多字符串五条、域面等）维持，理由见 cis-coverage-server2022.md 头注。
- collector P1×11 与 P2：见下节。

## collector 修复

vm-test-collector 新包 19,332 B（md5 77a2fa8102c69e74e62ac4732eec2f74）：`.sh` fix 必须 root（sudo）且 scenario 非空含已知声明键才放行（空/错 scenario 拒绝 fix 但照常打包出报告）；选中产物/scenario 打印路径+修改时间+sha256 前缀，超 1 天陈旧文件 fix 确认词改为 fix-stale；scan/fix 退出码进汇总、失败醒目警告；ccs-audit-out 只收本次运行报告；脚本目录只读回落家目录、产物不可执行明示；参数个数校验、root 身份汇总修正、CRLF 提示。`.ps1` 删除 Windows Update 在线查询（「不联网」声明属实，域查询除外已注明）；收集 scenario/ReadMe 入包，导出 CIS 策略注册表树（Policies 两树及 Lsa/Netlogon/LDAP/Kerberos/Schannel/WinRM 等）；Capture 部分输出不丢、原生命令退出码与「（无输出）」标记、建目录失败即停；媒体/防火墙收集限面；非管理员须确认才继续；汇总附文件清单。README 补先 cd 到脚本目录与 dos2unix 提示。`.ps1` 仍为静态核对（UTF-8 BOM），未真机运行。

## 门禁（本机 x86_64，umask 022 串行，收尾员独立复跑）

- make gcc：0 警告。
- 全量 selftest：0 FAIL（PASS 行 25,297，SKIP 15，SKIP-GROUP 0；fix20261213u_a 组 43 pass，fix20261213t 组 132 pass）。全输出落盘核对，非过滤结论。
- ASan selftest：0 FAIL（PASS 25,199，SKIP 16）；UBSan selftest：0 FAIL（PASS 25,199，SKIP 15），无 sanitizer 运行期报错（ASan 有一条 printf interceptor 格式警告，源于测试夹具的 %' 格式串，非内存错误）。
- fuzz-run：4 入口（config/regex/detect/diff_json）各 500 轮变异+语料，0 新崩溃、0 超时，全 PASS。
- win32-syntax-check：桩头语法检查 gated 140/140 PASS（非 MinGW 构建、非 Windows 运行验证）。

## 残余

- 三平台真机未复测：Debian/Mint/Server 判定与 fix 收敛为代码级+夹具验证，下午测试回包后对照定位。
- collector `.ps1` 未真机运行（静态核对+BOM）；`.sh` 沙箱模拟通过，现场 sudo/scenario 流程待回包确认。
- Windows 无可运行产物：cp-win11/cp-server2022 `.com` 为 POSIX-only APE，manifest 标注 windows_runnable_on_windows: false；原生构建路线（MinGW+真机 / 排除出范围）归用户决定，本地 MinGW 不重开。
- dist 四 artifact 未切 prod（cosmo-prod 与 manifest 字段已就绪），切换待用户确认；当前 dist 仍含 selftest。
- cosmocc 哈希为自测值非上游信任根；CI 已跑过未跑通，口径见 docs/ci-status.md。
- 速度项未做：apt 调用合并、Windows 逐行 reg.exe、遍历缓存 fix 阶段覆盖，不影响正确性。
